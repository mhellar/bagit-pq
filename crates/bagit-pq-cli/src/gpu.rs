use anyhow::{anyhow, bail, Result};
use bytemuck::{Pod, Zeroable};
use wgpu::util::DeviceExt;

pub const MAX_GPU_FILE_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB per file for batched VRAM dispatch
const MAX_BATCH_BYTES: usize = 32 * 1024 * 1024; // 32 MiB per GPU compute dispatch

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct FileDesc {
    word_offset: u32,
    num_blocks: u32,
}

pub struct GpuHasher {
    device: wgpu::Device,
    queue: wgpu::Queue,
    pipeline: wgpu::ComputePipeline,
    bind_group_layout: wgpu::BindGroupLayout,
    pub adapter_name: String,
    pub backend_name: String,
}

impl GpuHasher {
    /// Initialize cross-platform GPU compute backend (DX12 / Vulkan / Metal) and run NIST FIPS 180-4 self-test.
    pub fn try_new() -> Result<Self> {
        let instance = wgpu::Instance::default();
        let adapter = pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
            power_preference: wgpu::PowerPreference::HighPerformance,
            compatible_surface: None,
            force_fallback_adapter: false,
        }))
        .ok_or_else(|| anyhow!("no hardware GPU adapter available"))?;

        let info = adapter.get_info();
        let adapter_name = info.name.clone();
        let backend_name = format!("{:?}", info.backend);

        let limits = wgpu::Limits::downlevel_defaults().using_resolution(adapter.limits());
        let (device, queue) = pollster::block_on(adapter.request_device(
            &wgpu::DeviceDescriptor {
                label: Some("bagit-pq-gpu"),
                required_features: wgpu::Features::empty(),
                required_limits: limits,
                memory_hints: wgpu::MemoryHints::Performance,
            },
            None,
        ))
        .map_err(|e| anyhow!("GPU device init failed: {e}"))?;

        let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("sha256_batch.wgsl"),
            source: wgpu::ShaderSource::Wgsl(include_str!("sha256_batch.wgsl").into()),
        });

        let bind_group_layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("sha256_bgl"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::COMPUTE,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Storage { read_only: true },
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::COMPUTE,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Storage { read_only: true },
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 2,
                    visibility: wgpu::ShaderStages::COMPUTE,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Storage { read_only: false },
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
            ],
        });

        let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("sha256_pl"),
            bind_group_layouts: &[&bind_group_layout],
            push_constant_ranges: &[],
        });

        let pipeline = device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
            label: Some("sha256_pipeline"),
            layout: Some(&pipeline_layout),
            module: &shader,
            entry_point: Some("main"),
            compilation_options: Default::default(),
            cache: None,
        });

        let hasher = Self {
            device,
            queue,
            pipeline,
            bind_group_layout,
            adapter_name,
            backend_name,
        };
        hasher.self_test()?;
        Ok(hasher)
    }

    /// Verify GPU WGSL SHA-256 output bit-for-bit against NIST FIPS 180-4 test vectors.
    fn self_test(&self) -> Result<()> {
        let vectors: &[(&[u8], &str)] = &[
            (
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
        ];
        let inputs: Vec<&[u8]> = vectors.iter().map(|(b, _)| *b).collect();
        let got = self.sha256_batch(&inputs)?;
        for ((_, expected), actual) in vectors.iter().zip(got.iter()) {
            if actual != expected {
                bail!("GPU SHA-256 self-test FAILED: expected {expected}, got {actual}");
            }
        }
        Ok(())
    }

    /// Hash a batch of byte slices concurrently on the GPU via WGSL compute shader.
    pub fn sha256_batch(&self, items: &[&[u8]]) -> Result<Vec<String>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let mut results = Vec::with_capacity(items.len());
        let mut idx = 0usize;

        while idx < items.len() {
            let mut words: Vec<u32> = Vec::new();
            let mut descs: Vec<FileDesc> = Vec::new();
            let mut batch_bytes = 0usize;

            while idx < items.len() {
                let data = items[idx];
                let padded_bytes = ((data.len() + 9 + 63) / 64) * 64;
                if !descs.is_empty() && batch_bytes + padded_bytes > MAX_BATCH_BYTES {
                    break;
                }
                let word_offset = words.len() as u32;
                let num_blocks = (padded_bytes / 64) as u32;
                append_sha256_padded_words(data, &mut words);
                descs.push(FileDesc {
                    word_offset,
                    num_blocks,
                });
                batch_bytes += padded_bytes;
                idx += 1;
            }

            let digests = self.dispatch_chunk(&words, &descs)?;
            results.extend(digests);
        }
        Ok(results)
    }

    fn dispatch_chunk(&self, words: &[u32], descs: &[FileDesc]) -> Result<Vec<String>> {
        let count = descs.len();
        let out_size = (count * 8 * std::mem::size_of::<u32>()) as u64;

        let data_buf = self
            .device
            .create_buffer_init(&wgpu::util::BufferInitDescriptor {
                label: Some("sha256_data"),
                contents: bytemuck::cast_slice(words),
                usage: wgpu::BufferUsages::STORAGE,
            });
        let desc_buf = self
            .device
            .create_buffer_init(&wgpu::util::BufferInitDescriptor {
                label: Some("sha256_descs"),
                contents: bytemuck::cast_slice(descs),
                usage: wgpu::BufferUsages::STORAGE,
            });
        let out_buf = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("sha256_out"),
            size: out_size,
            usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_SRC,
            mapped_at_creation: false,
        });
        let staging_buf = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("sha256_staging"),
            size: out_size,
            usage: wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });

        let bind_group = self.device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("sha256_bg"),
            layout: &self.bind_group_layout,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: data_buf.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: desc_buf.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: out_buf.as_entire_binding(),
                },
            ],
        });

        let mut encoder = self
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("sha256_enc"),
            });
        {
            let mut pass = encoder.begin_compute_pass(&wgpu::ComputePassDescriptor {
                label: Some("sha256_pass"),
                timestamp_writes: None,
            });
            pass.set_pipeline(&self.pipeline);
            pass.set_bind_group(0, &bind_group, &[]);
            let workgroups = ((count as u32) + 63) / 64;
            pass.dispatch_workgroups(workgroups, 1, 1);
        }
        encoder.copy_buffer_to_buffer(&out_buf, 0, &staging_buf, 0, out_size);
        self.queue.submit(Some(encoder.finish()));

        let slice = staging_buf.slice(..);
        let (tx, rx) = std::sync::mpsc::channel();
        slice.map_async(wgpu::MapMode::Read, move |res| {
            let _ = tx.send(res);
        });
        self.device.poll(wgpu::Maintain::Wait);
        rx.recv()
            .map_err(|e| anyhow!("GPU readback channel error: {e}"))?
            .map_err(|e| anyhow!("GPU map_async failed: {e}"))?;

        let mapped = slice.get_mapped_range();
        let raw_u32: &[u32] = bytemuck::cast_slice(&mapped);
        let mut hexes = Vec::with_capacity(count);
        for i in 0..count {
            let mut bytes = [0u8; 32];
            for j in 0..8 {
                let w = raw_u32[i * 8 + j].to_be_bytes();
                bytes[j * 4..(j + 1) * 4].copy_from_slice(&w);
            }
            hexes.push(hex::encode(bytes));
        }
        drop(mapped);
        staging_buf.unmap();
        Ok(hexes)
    }
}

fn append_sha256_padded_words(data: &[u8], out: &mut Vec<u32>) {
    let bit_len: u64 = (data.len() as u64) * 8;
    let total_bytes = ((data.len() + 9 + 63) / 64) * 64;
    let mut padded = Vec::with_capacity(total_bytes);
    padded.extend_from_slice(data);
    padded.push(0x80);
    padded.resize(total_bytes - 8, 0u8);
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(4) {
        out.push(u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
    }
}
