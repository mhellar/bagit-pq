use anyhow::{anyhow, bail, Result};
use bytemuck::{Pod, Zeroable};
use rayon::prelude::*;

pub const MAX_GPU_FILE_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB per file for batched VRAM dispatch
const DEFAULT_MAX_BATCH_BYTES: usize = 96 * 1024 * 1024; // 96 MiB per GPU compute dispatch

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct FileDesc {
    vec4_offset: u32,
    num_blocks: u32,
}

struct GpuBuffers {
    data_buf: wgpu::Buffer,
    data_cap_bytes: u64,
    desc_buf: wgpu::Buffer,
    desc_cap_bytes: u64,
    out_buf: wgpu::Buffer,
    staging_buf: wgpu::Buffer,
    out_cap_bytes: u64,
    bind_group: wgpu::BindGroup,
}

pub struct GpuHasher {
    device: wgpu::Device,
    queue: wgpu::Queue,
    pipeline: wgpu::ComputePipeline,
    bind_group_layout: wgpu::BindGroupLayout,
    buffers: Option<GpuBuffers>,
    words_scratch: Vec<u32>,
    pub max_batch_bytes: usize,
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
        let max_binding = limits.max_storage_buffer_binding_size as usize;
        let max_batch_bytes = DEFAULT_MAX_BATCH_BYTES.min(max_binding.saturating_sub(64 * 1024)).max(16 * 1024 * 1024);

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

        let mut hasher = Self {
            device,
            queue,
            pipeline,
            bind_group_layout,
            buffers: None,
            words_scratch: Vec::new(),
            max_batch_bytes,
            adapter_name,
            backend_name,
        };
        hasher.self_test()?;
        Ok(hasher)
    }

    /// Verify GPU WGSL SHA-256 output bit-for-bit against NIST FIPS 180-4 test vectors.
    fn self_test(&mut self) -> Result<()> {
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

    fn ensure_buffers(&mut self, data_bytes: u64, desc_bytes: u64, out_bytes: u64) -> &GpuBuffers {
        let need_alloc = match self.buffers {
            None => true,
            Some(ref b) => {
                data_bytes > b.data_cap_bytes
                    || desc_bytes > b.desc_cap_bytes
                    || out_bytes > b.out_cap_bytes
            }
        };
        if need_alloc {
            let prev_data = self.buffers.as_ref().map_or(0, |b| b.data_cap_bytes);
            let prev_desc = self.buffers.as_ref().map_or(0, |b| b.desc_cap_bytes);
            let prev_out = self.buffers.as_ref().map_or(0, |b| b.out_cap_bytes);

            let data_cap = data_bytes.max(prev_data).max(64);
            let desc_cap = desc_bytes.max(prev_desc).max(64);
            let out_cap = out_bytes.max(prev_out).max(64);

            let data_buf = self.device.create_buffer(&wgpu::BufferDescriptor {
                label: Some("sha256_data"),
                size: data_cap,
                usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_DST,
                mapped_at_creation: false,
            });
            let desc_buf = self.device.create_buffer(&wgpu::BufferDescriptor {
                label: Some("sha256_descs"),
                size: desc_cap,
                usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_DST,
                mapped_at_creation: false,
            });
            let out_buf = self.device.create_buffer(&wgpu::BufferDescriptor {
                label: Some("sha256_out"),
                size: out_cap,
                usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_SRC,
                mapped_at_creation: false,
            });
            let staging_buf = self.device.create_buffer(&wgpu::BufferDescriptor {
                label: Some("sha256_staging"),
                size: out_cap,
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
            self.buffers = Some(GpuBuffers {
                data_buf,
                data_cap_bytes: data_cap,
                desc_buf,
                desc_cap_bytes: desc_cap,
                out_buf,
                staging_buf,
                out_cap_bytes: out_cap,
                bind_group,
            });
        }
        self.buffers.as_ref().unwrap()
    }

    /// Hash a batch of byte slices concurrently on the GPU via WGSL compute shader.
    /// Uses parallel CPU word packing (zero intermediate byte copies) and reuses VRAM buffers.
    pub fn sha256_batch(&mut self, items: &[&[u8]]) -> Result<Vec<String>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let mut results = Vec::with_capacity(items.len());
        let mut idx = 0usize;

        while idx < items.len() {
            let start = idx;
            let mut total_words = 0usize;
            let mut descs: Vec<FileDesc> = Vec::new();
            let mut batch_bytes = 0usize;

            while idx < items.len() {
                let data = items[idx];
                let padded_bytes = ((data.len() + 9 + 63) / 64) * 64;
                if !descs.is_empty() && batch_bytes + padded_bytes > self.max_batch_bytes {
                    break;
                }
                descs.push(FileDesc {
                    vec4_offset: (total_words / 4) as u32,
                    num_blocks: (padded_bytes / 64) as u32,
                });
                total_words += padded_bytes / 4;
                batch_bytes += padded_bytes;
                idx += 1;
            }

            // Reuse scratch buffer (avoids 96 MiB malloc/free/memset per batch) and pack directly in parallel
            if self.words_scratch.len() < total_words {
                self.words_scratch.resize(total_words, 0);
            }
            let words = &mut self.words_scratch[..total_words];
            let chunk_items = &items[start..idx];
            if chunk_items.len() >= 16 && total_words >= 65536 {
                // Disjoint slice views per file using split_at_mut for safe lock-free parallel writes
                let mut slice_ptrs: Vec<(&[u8], &mut [u32])> = Vec::with_capacity(chunk_items.len());
                let mut rest: &mut [u32] = words;
                for (data, d) in chunk_items.iter().zip(descs.iter()) {
                    let wlen = (d.num_blocks as usize) * 16;
                    let (head, tail) = rest.split_at_mut(wlen);
                    slice_ptrs.push((*data, head));
                    rest = tail;
                }
                slice_ptrs.into_par_iter().for_each(|(data, dst)| {
                    pack_sha256_padded_words(data, dst);
                });
            } else {
                for (data, d) in chunk_items.iter().zip(descs.iter()) {
                    let off = (d.vec4_offset as usize) * 4;
                    let wlen = (d.num_blocks as usize) * 16;
                    pack_sha256_padded_words(data, &mut words[off..off + wlen]);
                }
            }

            let digests = self.dispatch_chunk(total_words, &descs)?;
            results.extend(digests);
        }
        Ok(results)
    }

    fn dispatch_chunk(&mut self, total_words: usize, descs: &[FileDesc]) -> Result<Vec<String>> {
        let count = descs.len();
        let data_bytes_slice: &[u8] = bytemuck::cast_slice(&self.words_scratch[..total_words]);
        let desc_bytes_slice: &[u8] = bytemuck::cast_slice(descs);
        let out_size = (count * 8 * std::mem::size_of::<u32>()) as u64;

        self.ensure_buffers(
            data_bytes_slice.len() as u64,
            desc_bytes_slice.len() as u64,
            out_size,
        );
        let bufs = self.buffers.as_ref().unwrap();
        let data_bytes_slice: &[u8] = bytemuck::cast_slice(&self.words_scratch[..total_words]);

        self.queue.write_buffer(&bufs.data_buf, 0, data_bytes_slice);
        self.queue.write_buffer(&bufs.desc_buf, 0, desc_bytes_slice);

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
            pass.set_bind_group(0, &bufs.bind_group, &[]);
            let workgroups = ((count as u32) + 127) / 128;
            pass.dispatch_workgroups(workgroups, 1, 1);
        }
        encoder.copy_buffer_to_buffer(&bufs.out_buf, 0, &bufs.staging_buf, 0, out_size);
        self.queue.submit(Some(encoder.finish()));

        let slice = bufs.staging_buf.slice(0..out_size);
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
        bufs.staging_buf.unmap();
        Ok(hexes)
    }
}

/// Directly pack raw bytes into big-endian SHA-256 padded `u32` words inside `dst` (already zeroed).
/// Zero intermediate heap allocations!
#[inline]
fn pack_sha256_padded_words(data: &[u8], dst: &mut [u32]) {
    let full_words = data.len() / 4;
    let rem = data.len() % 4;
    for (i, chunk) in data[..full_words * 4].chunks_exact(4).enumerate() {
        dst[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    let mut tail = [0u8; 4];
    tail[..rem].copy_from_slice(&data[full_words * 4..]);
    tail[rem] = 0x80;
    dst[full_words] = u32::from_be_bytes(tail);

    let n = dst.len();
    dst[full_words + 1..n - 2].fill(0);

    let bit_len: u64 = (data.len() as u64) * 8;
    dst[n - 2] = (bit_len >> 32) as u32;
    dst[n - 1] = bit_len as u32;
}
