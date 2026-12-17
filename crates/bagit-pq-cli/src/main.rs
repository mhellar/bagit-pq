mod gpu;

use anyhow::{anyhow, bail, Context, Result};
use bagit_pq_core::{
    build_merkle_manifest, format_bag_info_pairs, format_bagit_txt, format_fetch_txt,
    format_manifest, hash_bytes_selected, hash_file_selected, hash_file_with_len, keygen,
    parse_bag_info,
    parse_bagit_txt, parse_fetch_txt, parse_manifest, sign_bytes, verify_bytes, FetchEntry,
    HashAlg, HashSelection, MerkleManifest, PayloadEntry, PqcAlg, PqcKeypairFile,
    PqcPublicKeyFile, PqcSignatureFile,
};
use chrono::Utc;
use clap::{Args, Parser, Subcommand};
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use walkdir::WalkDir;

#[derive(Parser)]
#[command(
    name = "bagit-pq",
    version,
    about = "Drop-in modern RFC 8493 BagIt (bagit-python replacement) in Rust with parallel 512-bit multi-hashing, legacy MD5/SHA-1 verification, SHA3-512 Merkle roots, CIDv1, and NIST FIPS 205/204 post-quantum signatures."
)]
struct Cli {
    /// Number of parallel worker threads (equivalent to bagit.py --processes)
    #[arg(long, global = true)]
    processes: Option<usize>,

    /// Enable cross-platform GPU compute acceleration (wgpu: DX12 / Vulkan / Metal) for batched SHA-256
    #[arg(long, global = true)]
    gpu: bool,

    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Args, Default, Clone)]
struct BagInfoArgs {
    /// Source-Organization (RFC 8493)
    #[arg(long, visible_alias = "source-org")]
    source_organization: Option<String>,
    /// Organization-Address (RFC 8493)
    #[arg(long)]
    organization_address: Option<String>,
    /// Contact-Name (RFC 8493)
    #[arg(long)]
    contact_name: Option<String>,
    /// Contact-Phone (RFC 8493)
    #[arg(long)]
    contact_phone: Option<String>,
    /// Contact-Email (RFC 8493)
    #[arg(long)]
    contact_email: Option<String>,
    /// External-Description (RFC 8493)
    #[arg(long, visible_alias = "description")]
    external_description: Option<String>,
    /// External-Identifier (RFC 8493)
    #[arg(long)]
    external_identifier: Option<String>,
    /// Bag-Group-Identifier (RFC 8493)
    #[arg(long)]
    bag_group_identifier: Option<String>,
    /// Bag-Count (RFC 8493, e.g. "1 of 3")
    #[arg(long)]
    bag_count: Option<String>,
    /// Internal-Sender-Identifier (RFC 8493)
    #[arg(long)]
    internal_sender_identifier: Option<String>,
    /// Internal-Sender-Description (RFC 8493)
    #[arg(long)]
    internal_sender_description: Option<String>,
    /// Arbitrary custom bag-info.txt tag in "Key: Value" format (repeatable)
    #[arg(long = "tag")]
    extra_tags: Vec<String>,
}

impl BagInfoArgs {
    fn to_pairs(&self) -> Result<Vec<(String, String)>> {
        let mut out = Vec::new();
        let fields = [
            ("Source-Organization", &self.source_organization),
            ("Organization-Address", &self.organization_address),
            ("Contact-Name", &self.contact_name),
            ("Contact-Phone", &self.contact_phone),
            ("Contact-Email", &self.contact_email),
            ("External-Description", &self.external_description),
            ("External-Identifier", &self.external_identifier),
            ("Bag-Group-Identifier", &self.bag_group_identifier),
            ("Bag-Count", &self.bag_count),
            ("Internal-Sender-Identifier", &self.internal_sender_identifier),
            ("Internal-Sender-Description", &self.internal_sender_description),
        ];
        for (k, v) in fields {
            if let Some(val) = v {
                out.push((k.to_string(), val.clone()));
            }
        }
        for raw in &self.extra_tags {
            let (k, v) = raw
                .split_once(':')
                .ok_or_else(|| anyhow!("--tag must be 'Key: Value', got: {raw}"))?;
            out.push((k.trim().to_string(), v.trim().to_string()));
        }
        Ok(out)
    }
}

#[derive(Args, Default, Clone)]
struct HashFlags {
    /// Comma-separated manifest hashes: md5,sha1,sha256,sha512,sha3-512,blake3
    #[arg(long)]
    hashes: Option<String>,
    /// Generate manifest-md5.txt (bagit-python compatibility)
    #[arg(long)]
    md5: bool,
    /// Generate manifest-sha1.txt (bagit-python compatibility)
    #[arg(long)]
    sha1: bool,
    /// Generate manifest-sha256.txt (bagit-python compatibility)
    #[arg(long)]
    sha256: bool,
    /// Generate manifest-sha512.txt (bagit-python compatibility)
    #[arg(long)]
    sha512: bool,
    /// Generate manifest-sha3-512.txt (NIST FIPS 202)
    #[arg(long = "sha3-512")]
    sha3_512: bool,
    /// Generate manifest-blake3.txt
    #[arg(long)]
    blake3: bool,
}

impl HashFlags {
    fn resolve(&self, default_algs: &[HashAlg]) -> Result<Vec<HashAlg>> {
        let mut set = BTreeSet::new();
        if let Some(ref csv) = self.hashes {
            for tok in csv.split(',').filter(|s| !s.trim().is_empty()) {
                set.insert(HashAlg::parse(tok)?);
            }
        }
        if self.md5 {
            set.insert(HashAlg::Md5);
        }
        if self.sha1 {
            set.insert(HashAlg::Sha1);
        }
        if self.sha256 {
            set.insert(HashAlg::Sha256);
        }
        if self.sha512 {
            set.insert(HashAlg::Sha512);
        }
        if self.sha3_512 {
            set.insert(HashAlg::Sha3_512);
        }
        if self.blake3 {
            set.insert(HashAlg::Blake3);
        }
        if set.is_empty() {
            for a in default_algs {
                set.insert(*a);
            }
        }
        Ok(set.into_iter().collect())
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a NIST FIPS 205 (SLH-DSA-SHAKE-256s) or FIPS 204 (ML-DSA-87) keypair
    Keygen {
        /// Algorithm: slh-dsa-shake-256s (default, FIPS 205) or ml-dsa-87 (FIPS 204)
        #[arg(long, default_value = "slh-dsa-shake-256s")]
        alg: String,
        /// Output path prefix (writes <prefix>.key.json and <prefix>.pub.json)
        #[arg(long, short)]
        out: PathBuf,
    },
    /// Package a directory into an RFC 8493 BagIt 1.0 bag with multi-hash fixity & optional PQC signature
    Create {
        /// Target directory to bag in-place (moves files into data/ unless already a bag)
        dir: PathBuf,
        #[command(flatten)]
        hash_flags: HashFlags,
        /// Optional path to a PQC private keypair JSON (*.key.json) to sign pqc-merkle.json
        #[arg(long)]
        sign: Option<PathBuf>,
        /// Skip writing pqc-merkle.json (strict classic RFC 8493 bag only)
        #[arg(long)]
        classic_only: bool,
        #[command(flatten)]
        info: BagInfoArgs,
    },
    /// Validate an RFC 8493 bag (supports --fast, --completeness-only, legacy MD5/SHA-1, Merkle & PQC)
    #[command(visible_alias = "verify")]
    Validate {
        /// Path to BagIt directory
        dir: PathBuf,
        /// RFC 8493 fast check: verify Payload-Oxum (file & byte count) without re-hashing payload
        #[arg(long)]
        fast: bool,
        /// RFC 8493 completeness check: verify all manifest & tag files exist without re-hashing payload
        #[arg(long)]
        completeness_only: bool,
        /// Optional out-of-band public key JSON (*.pub.json) to pin signer identity (fail-closed)
        #[arg(long)]
        pubkey: Option<PathBuf>,
    },
    /// Update an existing bag's metadata, manifests, tagmanifests, and optional PQC signature (bagit.py --save)
    Update {
        /// Path to existing BagIt directory
        dir: PathBuf,
        #[command(flatten)]
        hash_flags: HashFlags,
        /// Optional PQC keypair JSON (*.key.json) to (re-)sign pqc-merkle.json
        #[arg(long)]
        sign: Option<PathBuf>,
        #[command(flatten)]
        info: BagInfoArgs,
    },
    /// Generate or validate RFC 8493 fetch.txt for holey bags
    Fetch {
        /// Path to BagIt directory
        dir: PathBuf,
        /// Generate fetch.txt pointing every payload file under data/ to <BASE_URL>/<rel_path>
        #[arg(long)]
        generate: Option<String>,
        /// Validate existing fetch.txt syntax and alignment with manifests
        #[arg(long)]
        validate: bool,
    },
    /// Inspect bag metadata (bagit.txt, folded bag-info.txt, manifests, fetch.txt, Merkle & PQC)
    Info {
        /// Path to BagIt directory
        dir: PathBuf,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Audit payload files in data/ against manifest (shows MODIFIED, MISSING, UNTRACKED)
    Diff {
        /// Path to BagIt directory
        dir: PathBuf,
    },
}

fn to_posix_rel(base: &Path, path: &Path) -> Result<String> {
    let rel = path.strip_prefix(base)?;
    Ok(rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_string())
        .collect::<Vec<_>>()
        .join("/"))
}

fn collect_files_with_sizes(root: &Path) -> Result<Vec<(PathBuf, u64)>> {
    let mut files = Vec::new();
    for entry in WalkDir::new(root).follow_links(false) {
        let entry = entry?;
        if entry.file_type().is_file() {
            let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
            files.push((entry.into_path(), len));
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

fn move_into_data_if_needed(bag_dir: &Path) -> Result<PathBuf> {
    let data_dir = bag_dir.join("data");
    if data_dir.is_dir() && bag_dir.join("bagit.txt").is_file() {
        return Ok(data_dir);
    }
    if !data_dir.exists() {
        fs::create_dir_all(&data_dir)?;
    }
    let entries: Vec<PathBuf> = fs::read_dir(bag_dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    for p in entries {
        if p == data_dir {
            continue;
        }
        let name = p
            .file_name()
            .ok_or_else(|| anyhow!("missing filename for {}", p.display()))?;
        let name_str = name.to_string_lossy();
        if name_str == "bagit.txt"
            || name_str == "bag-info.txt"
            || name_str == "fetch.txt"
            || name_str.starts_with("manifest-")
            || name_str.starts_with("tagmanifest-")
            || name_str.starts_with("pqc-")
        {
            continue;
        }
        fs::rename(&p, data_dir.join(name))
            .with_context(|| format!("moving {} into data/", p.display()))?;
    }
    Ok(data_dir)
}

fn find_manifests(dir: &Path, prefix: &str) -> Result<Vec<(HashAlg, PathBuf)>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(rest) = name.strip_prefix(prefix) {
            if let Some(alg_name) = rest.strip_suffix(".txt") {
                if let Ok(alg) = HashAlg::parse(alg_name) {
                    found.push((alg, entry.path()));
                }
            }
        }
    }
    found.sort_by_key(|(a, _)| *a);
    Ok(found)
}

fn write_bag_manifests_and_tags(
    dir: &Path,
    algs: &[HashAlg],
    entries: &[PayloadEntry],
    classic_only: bool,
    sign_key: Option<&Path>,
    merged_info_tags: Vec<(String, String)>,
) -> Result<(usize, u64, Option<String>)> {
    let mut sorted_entries = entries.to_vec();
    sorted_entries.sort_by(|a, b| a.path.cmp(&b.path));
    let payload_files = sorted_entries.len();
    let payload_bytes: u64 = sorted_entries.iter().map(|e| e.bytes).sum();
    let mut tag_files: BTreeSet<String> = BTreeSet::new();

    // Remove stale manifest-*.txt / tagmanifest-*.txt that aren't in `algs`
    for (_, old) in find_manifests(dir, "manifest-")? {
        let _ = fs::remove_file(old);
    }
    for (_, old) in find_manifests(dir, "tagmanifest-")? {
        let _ = fs::remove_file(old);
    }

    // Write RFC 8493 payload manifests
    for alg in algs {
        let lines: Vec<(String, String)> = sorted_entries
            .iter()
            .map(|e| (e.get_hash(*alg).to_string(), e.path.clone()))
            .collect();
        let fname = format!("manifest-{}.txt", alg.as_bagit_name());
        fs::write(dir.join(&fname), format_manifest(&lines))?;
        tag_files.insert(fname);
    }

    let mut auto_tags: Vec<(String, String)> = vec![
        ("Bagging-Date".into(), Utc::now().format("%Y-%m-%d").to_string()),
        (
            "Payload-Oxum".into(),
            format!("{payload_bytes}.{payload_files}"),
        ),
        (
            "Bag-Size".into(),
            format!("{:.2} MB", (payload_bytes as f64) / (1024.0 * 1024.0)),
        ),
        (
            "Bag-Software-Agent".into(),
            format!(
                "bagit-pq/{} (Rust RFC 8493 + NIST PQC)",
                env!("CARGO_PKG_VERSION")
            ),
        ),
    ];

    let mut merkle_root_opt: Option<String> = None;
    if !classic_only || sign_key.is_some() {
        let merkle = build_merkle_manifest(sorted_entries)?;
        let merkle_json = serde_json::to_string_pretty(&merkle)? + "\n";
        fs::write(dir.join("pqc-merkle.json"), &merkle_json)?;
        tag_files.insert("pqc-merkle.json".to_string());
        auto_tags.push((
            "Merkle-Root-SHA3-512".into(),
            merkle.merkle_root_sha3_512.clone(),
        ));
        merkle_root_opt = Some(merkle.merkle_root_sha3_512);

        if let Some(key_path) = sign_key {
            let kp: PqcKeypairFile = serde_json::from_str(
                &fs::read_to_string(key_path)
                    .with_context(|| format!("reading keypair {}", key_path.display()))?,
            )?;
            let sig = sign_bytes(&kp, "pqc-merkle.json", merkle_json.as_bytes())?;
            let pubf = PqcPublicKeyFile {
                schema: "bagit-pq.pubkey/v1".to_string(),
                algorithm: kp.algorithm,
                standard: kp.standard.clone(),
                public_key_b64: kp.public_key_b64.clone(),
                public_key_sha512: kp.public_key_sha512.clone(),
            };
            fs::write(
                dir.join("pqc-signature.json"),
                serde_json::to_string_pretty(&sig)? + "\n",
            )?;
            fs::write(
                dir.join("pqc-pubkey.json"),
                serde_json::to_string_pretty(&pubf)? + "\n",
            )?;
            tag_files.insert("pqc-signature.json".to_string());
            tag_files.insert("pqc-pubkey.json".to_string());
            auto_tags.push(("Post-Quantum-Signature-Algorithm".into(), kp.standard));
            auto_tags.push(("Post-Quantum-PubKey-SHA512".into(), kp.public_key_sha512));
        }
    }

    // Include fetch.txt in tagmanifests if present
    if dir.join("fetch.txt").is_file() {
        tag_files.insert("fetch.txt".to_string());
    }

    fs::write(dir.join("bagit.txt"), format_bagit_txt())?;
    tag_files.insert("bagit.txt".to_string());

    // Combine auto-generated tags + user tags (filtering out stale auto-generated keys from merged tags)
    let auto_keys: BTreeSet<&str> = [
        "Bagging-Date",
        "Payload-Oxum",
        "Bag-Size",
        "Bag-Software-Agent",
        "Merkle-Root-SHA3-512",
        "Post-Quantum-Signature-Algorithm",
        "Post-Quantum-PubKey-SHA512",
    ]
    .into_iter()
    .collect();
    for (k, v) in merged_info_tags {
        if !auto_keys.contains(k.as_str()) {
            auto_tags.push((k, v));
        }
    }
    fs::write(dir.join("bag-info.txt"), format_bag_info_pairs(&auto_tags))?;
    tag_files.insert("bag-info.txt".to_string());

    // Compute tagmanifests covering all tag files (only hashing the active algorithms)
    let tag_sel = HashSelection::from_algs(algs, false);
    let tag_list: Vec<String> = tag_files.into_iter().collect();
    let tag_hashes: Vec<(String, bagit_pq_core::MultiDigest)> = tag_list
        .par_iter()
        .map(|tf| -> Result<(String, bagit_pq_core::MultiDigest)> {
            let md = hash_file_selected(&dir.join(tf), tag_sel)?;
            Ok((tf.clone(), md))
        })
        .collect::<Result<Vec<_>>>()?;

    for alg in algs {
        let lines: Vec<(String, String)> = tag_hashes
            .iter()
            .map(|(tf, md)| (md.get(*alg).to_string(), tf.clone()))
            .collect();
        let fname = format!("tagmanifest-{}.txt", alg.as_bagit_name());
        fs::write(dir.join(&fname), format_manifest(&lines))?;
    }

    Ok((payload_files, payload_bytes, merkle_root_opt))
}

fn hash_payload_parallel(
    bag_dir: &Path,
    use_gpu: bool,
    sel: HashSelection,
) -> Result<Vec<PayloadEntry>> {
    let data_dir = bag_dir.join("data");
    if !data_dir.is_dir() {
        bail!("missing data/ payload directory");
    }
    let mut payload_files = collect_files_with_sizes(&data_dir)?;
    // Longest-Processing-Time-first (LPT) scheduling: dispatch largest files first to eliminate
    // multi-core stragglers on mixed collections (final entries are sorted alphabetically below).
    payload_files.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let sha256_only =
        sel.sha256 && !sel.md5 && !sel.sha1 && !sel.sha512 && !sel.sha3_512 && !sel.blake3;

    let mut gpu_ctx = if use_gpu && sel.sha256 {
        match gpu::GpuHasher::try_new() {
            Ok(g) => {
                println!(
                    "  ⚡ GPU compute active: {} ({}) · NIST FIPS 180-4 SHA-256 self-test PASS",
                    g.adapter_name, g.backend_name
                );
                Some(g)
            }
            Err(e) => {
                eprintln!("  [gpu] {e} — falling back to CPU rayon");
                None
            }
        }
    } else {
        None
    };

    if let Some(ref mut gpu_hasher) = gpu_ctx {
        let mut small_paths: Vec<(PathBuf, u64)> = Vec::new();
        let mut large_paths: Vec<(PathBuf, u64)> = Vec::new();
        for (p, len) in payload_files {
            if len <= gpu::MAX_GPU_FILE_BYTES {
                small_paths.push((p, len));
            } else {
                large_paths.push((p, len));
            }
        }

        let mut entries: Vec<PayloadEntry> = Vec::with_capacity(small_paths.len() + large_paths.len());

        if !small_paths.is_empty() {
            // Partition small files into bounded-RAM batches (<= max_batch_bytes) and overlap
            // disk reads for batch N+1 with GPU compute for batch N.
            let batch_cap = gpu_hasher.max_batch_bytes;
            let mut batches: Vec<Vec<PathBuf>> = Vec::new();
            let mut cur_batch: Vec<PathBuf> = Vec::new();
            let mut cur_bytes: usize = 0;
            for (p, len) in small_paths {
                let padded = (((len as usize) + 9 + 63) / 64) * 64;
                if !cur_batch.is_empty() && cur_bytes + padded > batch_cap {
                    batches.push(std::mem::take(&mut cur_batch));
                    cur_bytes = 0;
                }
                cur_batch.push(p);
                cur_bytes += padded;
            }
            if !cur_batch.is_empty() {
                batches.push(cur_batch);
            }

            let sel_without_sha256 = HashSelection {
                sha256: false,
                ..sel
            };

            let mut total_gpu_files = 0usize;
            let mut total_gpu_bytes = 0usize;
            let mut total_gpu_time = std::time::Duration::ZERO;

            // Bounded channel of depth 1: at most 1 pre-loaded batch in flight while GPU runs
            let (tx, rx) = std::sync::mpsc::sync_channel::<Result<Vec<(String, Vec<u8>)>>>(1);
            std::thread::scope(|scope| -> Result<()> {
                scope.spawn(move || {
                    for batch in batches {
                        let loaded: Result<Vec<(String, Vec<u8>)>> = batch
                            .par_iter()
                            .map(|full| -> Result<(String, Vec<u8>)> {
                                let bytes = fs::read(full)
                                    .with_context(|| format!("reading {}", full.display()))?;
                                let rel = to_posix_rel(bag_dir, full)?;
                                Ok((rel, bytes))
                            })
                            .collect();
                        if tx.send(loaded).is_err() {
                            break;
                        }
                    }
                });

                for loaded_res in rx {
                    let loaded = loaded_res?;
                    let batch_bytes: usize = loaded.iter().map(|(_, b)| b.len()).sum();
                    let slices: Vec<&[u8]> = loaded.iter().map(|(_, b)| b.as_slice()).collect();
                    let gpu_t0 = Instant::now();
                    let gpu_sha256 = gpu_hasher.sha256_batch(&slices)?;
                    total_gpu_time += gpu_t0.elapsed();
                    total_gpu_files += loaded.len();
                    total_gpu_bytes += batch_bytes;

                    let batch_entries: Vec<PayloadEntry> = loaded
                        .into_par_iter()
                        .zip(gpu_sha256.into_par_iter())
                        .map(|((rel, bytes), sha256_gpu)| {
                            if sha256_only {
                                PayloadEntry {
                                    path: rel,
                                    bytes: bytes.len() as u64,
                                    md5: String::new(),
                                    sha1: String::new(),
                                    sha512: String::new(),
                                    sha3_512: String::new(),
                                    sha256: sha256_gpu,
                                    blake3: String::new(),
                                    cidv1: String::new(),
                                }
                            } else {
                                let md = hash_bytes_selected(&bytes, sel_without_sha256);
                                PayloadEntry {
                                    path: rel,
                                    bytes: md.bytes,
                                    md5: md.md5,
                                    sha1: md.sha1,
                                    sha512: md.sha512,
                                    sha3_512: md.sha3_512,
                                    sha256: sha256_gpu,
                                    blake3: md.blake3,
                                    cidv1: md.cidv1,
                                }
                            }
                        })
                        .collect();
                    entries.extend(batch_entries);
                }
                Ok(())
            })?;

            println!(
                "  ⚡ GPU hashed {} file(s) ({:.2} MB) in {:.2?}",
                total_gpu_files,
                (total_gpu_bytes as f64) / (1024.0 * 1024.0),
                total_gpu_time
            );
        }

        if !large_paths.is_empty() {
            let large_entries: Vec<PayloadEntry> = large_paths
                .par_iter()
                .map(|(full, len)| -> Result<PayloadEntry> {
                    let md = hash_file_with_len(full, *len, sel)
                        .with_context(|| format!("hashing {}", full.display()))?;
                    let rel = to_posix_rel(bag_dir, full)?;
                    Ok(PayloadEntry {
                        path: rel,
                        bytes: md.bytes,
                        md5: md.md5,
                        sha1: md.sha1,
                        sha512: md.sha512,
                        sha3_512: md.sha3_512,
                        sha256: md.sha256,
                        blake3: md.blake3,
                        cidv1: md.cidv1,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            entries.extend(large_entries);
        }

        entries.sort_by(|a, b| a.path.cmp(&b.path));
        return Ok(entries);
    }

    let mut entries: Vec<PayloadEntry> = payload_files
        .par_iter()
        .map(|(full, len)| -> Result<PayloadEntry> {
            let md = hash_file_with_len(full, *len, sel)
                .with_context(|| format!("hashing {}", full.display()))?;
            let rel = to_posix_rel(bag_dir, full)?;
            Ok(PayloadEntry {
                path: rel,
                bytes: md.bytes,
                md5: md.md5,
                sha1: md.sha1,
                sha512: md.sha512,
                sha3_512: md.sha3_512,
                sha256: md.sha256,
                blake3: md.blake3,
                cidv1: md.cidv1,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

fn cmd_keygen(alg_str: &str, out_prefix: &Path) -> Result<()> {
    let alg = PqcAlg::parse(alg_str)?;
    let t0 = Instant::now();
    let (kp, pubf) = keygen(alg)?;
    if let Some(parent) = out_prefix.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let stem = out_prefix.to_string_lossy();
    let priv_path = PathBuf::from(format!("{stem}.key.json"));
    let pub_path = PathBuf::from(format!("{stem}.pub.json"));

    fs::write(&priv_path, serde_json::to_string_pretty(&kp)? + "\n")?;
    fs::write(&pub_path, serde_json::to_string_pretty(&pubf)? + "\n")?;

    println!("Generated {} keypair in {:.2?}", alg.standard(), t0.elapsed());
    println!("  Private key (KEEP OFFLINE): {}", priv_path.display());
    println!("  Public key  (PUBLISHABLE):  {}", pub_path.display());
    println!("  Public key SHA-512:         {}", pubf.public_key_sha512);
    Ok(())
}

fn cmd_create(
    dir: &Path,
    hash_flags: &HashFlags,
    sign_key: Option<&Path>,
    classic_only: bool,
    info: &BagInfoArgs,
    use_gpu: bool,
) -> Result<()> {
    if !dir.is_dir() {
        bail!("target is not a directory: {}", dir.display());
    }
    let algs = hash_flags.resolve(&[HashAlg::Sha512, HashAlg::Sha3_512, HashAlg::Sha256])?;
    let user_tags = info.to_pairs()?;
    let sel = HashSelection::from_algs(&algs, !classic_only || sign_key.is_some());

    let t0 = Instant::now();
    move_into_data_if_needed(dir)?;
    let entries = hash_payload_parallel(dir, use_gpu, sel)?;
    let (payload_files, payload_bytes, merkle_root_opt) = write_bag_manifests_and_tags(
        dir,
        &algs,
        &entries,
        classic_only,
        sign_key,
        user_tags,
    )?;

    let elapsed = t0.elapsed();
    let mb = (payload_bytes as f64) / (1024.0 * 1024.0);
    println!(
        "Bag created in {:.2?} ({} files, {:.2} MB, {:.1} MB/s)",
        elapsed,
        payload_files,
        mb,
        if elapsed.as_secs_f64() > 0.0 {
            mb / elapsed.as_secs_f64()
        } else {
            0.0
        }
    );
    println!(
        "  Manifests:       {}",
        algs.iter()
            .map(|a| a.as_bagit_name())
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("  Payload-Oxum:    {payload_bytes}.{payload_files}");
    if let Some(root) = merkle_root_opt {
        println!("  Merkle SHA3-512: {root}");
    }
    if sign_key.is_some() {
        println!("  PQC Signature:   pqc-signature.json");
    }
    Ok(())
}

fn cmd_update(
    dir: &Path,
    hash_flags: &HashFlags,
    sign_key: Option<&Path>,
    info: &BagInfoArgs,
    use_gpu: bool,
) -> Result<()> {
    if !dir.join("bagit.txt").is_file() || !dir.join("data").is_dir() {
        bail!("{} is not an existing BagIt directory", dir.display());
    }
    // Preserve existing manifest algorithms unless overridden by flags
    let existing_algs: Vec<HashAlg> = find_manifests(dir, "manifest-")?
        .into_iter()
        .map(|(a, _)| a)
        .collect();
    let fallback = if existing_algs.is_empty() {
        vec![HashAlg::Sha512, HashAlg::Sha3_512, HashAlg::Sha256]
    } else {
        existing_algs
    };
    let algs = hash_flags.resolve(&fallback)?;

    // Merge existing bag-info.txt tags with newly passed flags
    let mut existing_tags = if dir.join("bag-info.txt").is_file() {
        parse_bag_info(&fs::read_to_string(dir.join("bag-info.txt"))?)?
    } else {
        Vec::new()
    };
    let new_tags = info.to_pairs()?;
    let override_keys: BTreeSet<String> = new_tags.iter().map(|(k, _)| k.clone()).collect();
    existing_tags.retain(|(k, _)| !override_keys.contains(k));
    existing_tags.extend(new_tags);

    let classic_only = !dir.join("pqc-merkle.json").is_file() && sign_key.is_none();
    let sel = HashSelection::from_algs(&algs, !classic_only || sign_key.is_some());
    let t0 = Instant::now();
    let entries = hash_payload_parallel(dir, use_gpu, sel)?;
    let (payload_files, payload_bytes, _) = write_bag_manifests_and_tags(
        dir,
        &algs,
        &entries,
        classic_only,
        sign_key,
        existing_tags,
    )?;
    println!(
        "Bag updated in {:.2?} ({} files, Payload-Oxum {}.{})",
        t0.elapsed(),
        payload_files,
        payload_bytes,
        payload_files
    );
    Ok(())
}

fn cmd_validate(
    dir: &Path,
    fast: bool,
    completeness_only: bool,
    pubkey_override: Option<&Path>,
    use_gpu: bool,
) -> Result<()> {
    let t0 = Instant::now();
    let bagit_raw = fs::read_to_string(dir.join("bagit.txt"))
        .context("missing bagit.txt — not a valid RFC 8493 BagIt directory")?;
    let decl = parse_bagit_txt(&bagit_raw)?;

    let payload_manifests = find_manifests(dir, "manifest-")?;
    if payload_manifests.is_empty() {
        bail!("no manifest-*.txt files found");
    }

    let data_dir = dir.join("data");
    if !data_dir.is_dir() {
        bail!("missing data/ payload directory");
    }

    let disk_files = collect_files_with_sizes(&data_dir)?;
    let mut errors: Vec<String> = Vec::new();

    // Parse bag-info.txt (RFC 8493 folded + repeated tags)
    let mut info_oxum: Option<String> = None;
    let mut info_merkle_root: Option<String> = None;
    let mut info_pqc_pubkey_sha512: Option<String> = None;
    if dir.join("bag-info.txt").is_file() {
        let tags = parse_bag_info(&fs::read_to_string(dir.join("bag-info.txt"))?)?;
        for (k, v) in tags {
            match k.as_str() {
                "Payload-Oxum" => info_oxum = Some(v),
                "Merkle-Root-SHA3-512" => info_merkle_root = Some(v.to_ascii_lowercase()),
                "Post-Quantum-PubKey-SHA512" => {
                    info_pqc_pubkey_sha512 = Some(v.to_ascii_lowercase())
                }
                _ => {}
            }
        }
    }

    // Parse optional fetch.txt (RFC 8493 holey bags)
    let mut fetch_paths: BTreeSet<String> = BTreeSet::new();
    if dir.join("fetch.txt").is_file() {
        match parse_fetch_txt(&fs::read_to_string(dir.join("fetch.txt"))?) {
            Ok(fe) => {
                for e in fe {
                    if !e.path.starts_with("data/") {
                        errors.push(format!(
                            "INVALID fetch.txt path (must start with data/): {}",
                            e.path
                        ));
                    }
                    fetch_paths.insert(e.path);
                }
            }
            Err(e) => errors.push(format!("INVALID fetch.txt: {e}")),
        }
    }

    // Fast mode (RFC 8493 Payload-Oxum only — no hashing!)
    if fast {
        let total_bytes: u64 = disk_files.iter().map(|(_, len)| *len).sum();
        let actual_oxum = format!("{}.{}", total_bytes, disk_files.len());
        match info_oxum {
            None => errors.push("MISSING Payload-Oxum in bag-info.txt (required for --fast)".into()),
            Some(ref exp) if exp != &actual_oxum => errors.push(format!(
                "Payload-Oxum mismatch: expected {exp}, got {actual_oxum}"
            )),
            _ => {}
        }
        if !errors.is_empty() {
            for e in &errors {
                eprintln!("  ✗ {e}");
            }
            bail!("fast validation failed");
        }
        println!(
            "✓ BAG FAST-VALID in {:.2?} (BagIt {}, Payload-Oxum {})",
            t0.elapsed(),
            decl.version,
            actual_oxum
        );
        return Ok(());
    }

    // Completeness-only mode (check manifests, tagmanifests, file existence without hashing payload!)
    if completeness_only {
        let disk_set: BTreeSet<String> = disk_files
            .iter()
            .map(|(p, _)| to_posix_rel(dir, p))
            .collect::<Result<BTreeSet<_>>>()?;
        let total_bytes: u64 = disk_files.iter().map(|(_, len)| *len).sum();
        if let Some(ref exp) = info_oxum {
            let actual = format!("{}.{}", total_bytes, disk_files.len());
            if exp != &actual {
                errors.push(format!(
                    "Payload-Oxum mismatch: expected {exp}, got {actual}"
                ));
            }
        }
        for (alg, mpath) in &payload_manifests {
            let map = parse_manifest(&fs::read_to_string(mpath)?)?;
            let mkeys: BTreeSet<String> = map.keys().cloned().collect();
            for missing in mkeys.difference(&disk_set) {
                if !fetch_paths.contains(missing) {
                    errors.push(format!("MISSING ({}) {missing}", alg.as_bagit_name()));
                }
            }
            for extra in disk_set.difference(&mkeys) {
                errors.push(format!("UNTRACKED ({}) {extra}", alg.as_bagit_name()));
            }
        }
        for (alg, tmpath) in find_manifests(dir, "tagmanifest-")? {
            let map = parse_manifest(&fs::read_to_string(tmpath)?)?;
            for rel in map.keys() {
                if !dir.join(rel).is_file() {
                    errors.push(format!("MISSING TAG ({}) {rel}", alg.as_bagit_name()));
                }
            }
        }
        if !errors.is_empty() {
            for e in &errors {
                eprintln!("  ✗ {e}");
            }
            bail!("completeness validation failed");
        }
        println!(
            "✓ BAG COMPLETE in {:.2?} (BagIt {}, {} payload files, {} manifest(s))",
            t0.elapsed(),
            decl.version,
            disk_files.len(),
            payload_manifests.len()
        );
        return Ok(());
    }

    // Full cryptographic validation (parallel single-pass hashing, optional GPU batch SHA-256)
    let needs_merkle = dir.join("pqc-merkle.json").is_file()
        || info_merkle_root.is_some()
        || pubkey_override.is_some()
        || info_pqc_pubkey_sha512.is_some();
    let manifest_algs: Vec<HashAlg> = payload_manifests.iter().map(|(a, _)| *a).collect();
    let sel = HashSelection::from_algs(&manifest_algs, needs_merkle);
    let hashed = hash_payload_parallel(dir, use_gpu, sel)?;
    let by_path: BTreeMap<String, &PayloadEntry> =
        hashed.iter().map(|e| (e.path.clone(), e)).collect();

    // 1. Check Payload-Oxum if present
    if let Some(ref exp) = info_oxum {
        let actual = format!(
            "{}.{}",
            hashed.iter().map(|e| e.bytes).sum::<u64>(),
            hashed.len()
        );
        if exp != &actual {
            errors.push(format!(
                "Payload-Oxum mismatch: expected {exp}, got {actual}"
            ));
        }
    }

    // 2. Verify every payload manifest (MD5, SHA-1, SHA-256, SHA-512, SHA3-512, BLAKE3)
    for (alg, mpath) in &payload_manifests {
        let map = parse_manifest(&fs::read_to_string(mpath)?)?;
        let manifest_keys: BTreeSet<&String> = map.keys().collect();
        let disk_keys: BTreeSet<&String> = by_path.keys().collect();
        for missing in manifest_keys.difference(&disk_keys) {
            if fetch_paths.contains(*missing) {
                errors.push(format!(
                    "HOLEY BAG INCOMPLETE ({}) {} (listed in fetch.txt, not fetched)",
                    alg.as_bagit_name(),
                    missing
                ));
            } else {
                errors.push(format!("MISSING ({}) {}", alg.as_bagit_name(), missing));
            }
        }
        for extra in disk_keys.difference(&manifest_keys) {
            errors.push(format!("UNTRACKED ({}) {}", alg.as_bagit_name(), extra));
        }
        for (path, expected) in &map {
            if let Some(entry) = by_path.get(path) {
                if entry.get_hash(*alg) != expected {
                    errors.push(format!("CORRUPT ({}) {}", alg.as_bagit_name(), path));
                }
            }
        }
    }

    // 3. Verify every tagmanifest (deduplicated single-pass selective hashing)
    let tag_manifests = find_manifests(dir, "tagmanifest-")?;
    if !tag_manifests.is_empty() {
        let tag_algs: Vec<HashAlg> = tag_manifests.iter().map(|(a, _)| *a).collect();
        let tag_sel = HashSelection::from_algs(&tag_algs, false);
        let parsed_tms: Vec<(HashAlg, BTreeMap<String, String>)> = tag_manifests
            .iter()
            .map(|(alg, tmpath)| -> Result<(HashAlg, BTreeMap<String, String>)> {
                Ok((*alg, parse_manifest(&fs::read_to_string(tmpath)?)?))
            })
            .collect::<Result<Vec<_>>>()?;

        let mut unique_tags: BTreeSet<String> = BTreeSet::new();
        for (_, map) in &parsed_tms {
            for rel in map.keys() {
                unique_tags.insert(rel.clone());
            }
        }
        let existing_tags: Vec<String> = unique_tags
            .into_iter()
            .filter(|rel| dir.join(rel).is_file())
            .collect();
        let tag_digests: BTreeMap<String, bagit_pq_core::MultiDigest> = existing_tags
            .par_iter()
            .map(|rel| -> Result<(String, bagit_pq_core::MultiDigest)> {
                let md = hash_file_selected(&dir.join(rel), tag_sel)?;
                Ok((rel.clone(), md))
            })
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .collect();

        for (alg, map) in &parsed_tms {
            for (rel, expected) in map {
                match tag_digests.get(rel) {
                    None => errors.push(format!("MISSING TAG ({}) {}", alg.as_bagit_name(), rel)),
                    Some(md) if md.get(*alg) != expected => {
                        errors.push(format!("TAMPERED TAG ({}) {}", alg.as_bagit_name(), rel))
                    }
                    _ => {}
                }
            }
        }
    }

    // 4. Verify SHA3-512 Merkle root & NIST PQC signature (fail-closed against stripping)
    let merkle_path = dir.join("pqc-merkle.json");
    let sig_path = dir.join("pqc-signature.json");
    let mut merkle_verified = false;
    let require_sig = pubkey_override.is_some() || info_pqc_pubkey_sha512.is_some();

    if needs_merkle {
        let recomputed = build_merkle_manifest(hashed.clone())?;
        if let Some(ref declared_root) = info_merkle_root {
            if declared_root != &recomputed.merkle_root_sha3_512 {
                errors.push(format!(
                    "BAG-INFO MERKLE ROOT MISMATCH: declared {}, recomputed {}",
                    declared_root, recomputed.merkle_root_sha3_512
                ));
            }
        }

        if !merkle_path.is_file() {
            if require_sig || sig_path.is_file() {
                errors.push(
                    "MISSING pqc-merkle.json (required for signature verification)".to_string(),
                );
            }
        } else {
            let raw = fs::read(&merkle_path)?;
            let recorded: MerkleManifest = serde_json::from_slice(&raw)?;
            if recorded.merkle_root_sha3_512 != recomputed.merkle_root_sha3_512 {
                errors.push(format!(
                    "MERKLE ROOT MISMATCH: recorded {}, recomputed {}",
                    recorded.merkle_root_sha3_512, recomputed.merkle_root_sha3_512
                ));
            } else {
                merkle_verified = true;
            }

            if !sig_path.is_file() {
                if require_sig {
                    errors.push(
                        "MISSING pqc-signature.json (signature stripped or absent while verification required)"
                            .to_string(),
                    );
                }
            } else {
                let sig: PqcSignatureFile =
                    serde_json::from_str(&fs::read_to_string(&sig_path)?)?;
                let mut alg_ok = true;
                let pinned_pk = if let Some(pk_path) = pubkey_override {
                    let pf: PqcPublicKeyFile =
                        serde_json::from_str(&fs::read_to_string(pk_path)?)?;
                    if pf.algorithm != sig.algorithm {
                        errors.push(format!(
                            "PQC ALGORITHM MISMATCH: pinned pubkey is {:?}, signature is {:?}",
                            pf.algorithm, sig.algorithm
                        ));
                        alg_ok = false;
                    }
                    if let Some(ref declared_pk) = info_pqc_pubkey_sha512 {
                        if declared_pk != &pf.public_key_sha512 {
                            errors.push(format!(
                                "PQC PUBKEY MISMATCH: bag-info declares {}, pinned pubkey is {}",
                                declared_pk, pf.public_key_sha512
                            ));
                        }
                    }
                    Some(pf.public_key_b64)
                } else {
                    if let Some(ref declared_pk) = info_pqc_pubkey_sha512 {
                        if declared_pk != &sig.public_key_sha512 {
                            errors.push(format!(
                                "PQC PUBKEY MISMATCH: bag-info declares {}, signature uses {}",
                                declared_pk, sig.public_key_sha512
                            ));
                        }
                    }
                    None
                };

                if alg_ok {
                    let ok = verify_bytes(&sig, &raw, pinned_pk.as_deref())?;
                    if !ok {
                        errors.push(format!("PQC SIGNATURE INVALID ({})", sig.standard));
                    } else {
                        println!(
                            "  ✓ PQC Signature PASS ({}, pubkey sha512: {}…)",
                            sig.standard,
                            &sig.public_key_sha512[..16]
                        );
                    }
                }
            }
        }
    }

    if !errors.is_empty() {
        eprintln!("BAG VERIFICATION FAILED ({} issue(s)):", errors.len());
        for err in &errors {
            eprintln!("  ✗ {err}");
        }
        bail!("bag verification failed");
    }

    println!(
        "✓ BAG VALID in {:.2?} (BagIt {}, {} payload files, {} payload manifest(s), {} tagmanifest(s){})",
        t0.elapsed(),
        decl.version,
        hashed.len(),
        payload_manifests.len(),
        tag_manifests.len(),
        if merkle_verified {
            ", SHA3-512 Merkle PASS"
        } else {
            ""
        }
    );
    Ok(())
}

fn cmd_fetch(dir: &Path, generate_base: Option<&str>, validate: bool) -> Result<()> {
    if let Some(base_url) = generate_base {
        let data_dir = dir.join("data");
        if !data_dir.is_dir() {
            bail!("missing data/ directory in {}", dir.display());
        }
        let base = base_url.trim_end_matches('/');
        let mut entries = Vec::new();
        for (full, len) in collect_files_with_sizes(&data_dir)? {
            let rel = to_posix_rel(dir, &full)?;
            entries.push(FetchEntry {
                url: format!("{base}/{rel}"),
                length: Some(len),
                path: rel,
            });
        }
        fs::write(dir.join("fetch.txt"), format_fetch_txt(&entries))?;
        println!("Generated fetch.txt with {} entries", entries.len());
        return Ok(());
    }
    if validate || generate_base.is_none() {
        let fetch_path = dir.join("fetch.txt");
        if !fetch_path.is_file() {
            bail!("no fetch.txt found in {}", dir.display());
        }
        let entries = parse_fetch_txt(&fs::read_to_string(&fetch_path)?)?;
        for e in &entries {
            if !(e.url.starts_with("http://") || e.url.starts_with("https://")) {
                bail!("unsupported fetch.txt URL scheme: {}", e.url);
            }
            if !e.path.starts_with("data/") {
                bail!("fetch.txt path must start with data/: {}", e.path);
            }
        }
        println!("✓ fetch.txt valid ({} entries)", entries.len());
    }
    Ok(())
}

fn cmd_info(dir: &Path, as_json: bool) -> Result<()> {
    let decl = parse_bagit_txt(&fs::read_to_string(dir.join("bagit.txt"))?)?;
    let info_tags = if dir.join("bag-info.txt").is_file() {
        parse_bag_info(&fs::read_to_string(dir.join("bag-info.txt"))?)?
    } else {
        Vec::new()
    };
    let manifests: Vec<String> = find_manifests(dir, "manifest-")?
        .into_iter()
        .map(|(a, _)| a.as_bagit_name().to_string())
        .collect();
    let tagmanifests: Vec<String> = find_manifests(dir, "tagmanifest-")?
        .into_iter()
        .map(|(a, _)| a.as_bagit_name().to_string())
        .collect();
    let fetch_count = if dir.join("fetch.txt").is_file() {
        parse_fetch_txt(&fs::read_to_string(dir.join("fetch.txt"))?)?.len()
    } else {
        0
    };
    let pqc_sig: Option<PqcSignatureFile> = if dir.join("pqc-signature.json").is_file() {
        Some(serde_json::from_str(&fs::read_to_string(
            dir.join("pqc-signature.json"),
        )?)?)
    } else {
        None
    };

    if as_json {
        let obj = serde_json::json!({
            "bagit": decl,
            "manifests": manifests,
            "tagmanifests": tagmanifests,
            "fetch_entries": fetch_count,
            "bag_info": info_tags,
            "pqc_signature": pqc_sig.map(|s| serde_json::json!({
                "algorithm": s.algorithm,
                "standard": s.standard,
                "public_key_sha512": s.public_key_sha512,
                "signature_bytes": s.signature_bytes
            }))
        });
        println!("{}", serde_json::to_string_pretty(&obj)?);
    } else {
        println!("BagIt-Version: {} ({})", decl.version, decl.encoding);
        println!("Payload Manifests: {}", manifests.join(", "));
        println!("Tag Manifests:     {}", tagmanifests.join(", "));
        if fetch_count > 0 {
            println!("Fetch Entries:     {fetch_count}");
        }
        println!("--- bag-info.txt ---");
        for (k, v) in info_tags {
            println!("  {k}: {v}");
        }
        if let Some(s) = pqc_sig {
            println!("--- Post-Quantum Signature ---");
            println!("  Algorithm:     {}", s.standard);
            println!("  PubKey SHA512: {}", s.public_key_sha512);
            println!("  Sig Size:      {} bytes", s.signature_bytes);
        }
    }
    Ok(())
}

fn cmd_diff(dir: &Path) -> Result<()> {
    let payload_manifests = find_manifests(dir, "manifest-")?;
    let (alg, mpath) = payload_manifests
        .last()
        .ok_or_else(|| anyhow!("no manifest-*.txt found in {}", dir.display()))?;
    let expected = parse_manifest(&fs::read_to_string(mpath)?)?;
    let mut disk_files = collect_files_with_sizes(&dir.join("data"))?;
    disk_files.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut seen = BTreeSet::new();
    let mut to_hash: Vec<(PathBuf, u64, String, String)> = Vec::new();
    let mut untracked = Vec::new();

    for (full, len) in disk_files {
        let rel = to_posix_rel(dir, &full)?;
        seen.insert(rel.clone());
        match expected.get(&rel) {
            None => untracked.push(rel),
            Some(exp) => to_hash.push((full, len, rel, exp.clone())),
        }
    }
    untracked.sort();

    let diff_sel = HashSelection::from_algs(&[*alg], false);
    let mut modified: Vec<String> = to_hash
        .par_iter()
        .map(|(full, len, rel, exp)| -> Result<Option<String>> {
            let md = hash_file_with_len(full, *len, diff_sel)?;
            Ok(if md.get(*alg) != exp {
                Some(rel.clone())
            } else {
                None
            })
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .flatten()
        .collect();
    modified.sort();
    let missing: Vec<&String> = expected.keys().filter(|k| !seen.contains(*k)).collect();

    if modified.is_empty() && missing.is_empty() && untracked.is_empty() {
        println!(
            "CLEAN: 0 modified, 0 missing, 0 untracked ({})",
            alg.as_bagit_name()
        );
        return Ok(());
    }
    for m in &modified {
        println!("MODIFIED  {m}");
    }
    for m in &missing {
        println!("MISSING   {m}");
    }
    for u in &untracked {
        println!("UNTRACKED {u}");
    }
    bail!(
        "diff found {} modified, {} missing, {} untracked",
        modified.len(),
        missing.len(),
        untracked.len()
    );
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Some(n) = cli.processes {
        let _ = rayon::ThreadPoolBuilder::new()
            .num_threads(n.max(1))
            .build_global();
    }
    match cli.cmd {
        Commands::Keygen { alg, out } => cmd_keygen(&alg, &out),
        Commands::Create {
            dir,
            hash_flags,
            sign,
            classic_only,
            info,
        } => cmd_create(&dir, &hash_flags, sign.as_deref(), classic_only, &info, cli.gpu),
        Commands::Validate {
            dir,
            fast,
            completeness_only,
            pubkey,
        } => cmd_validate(&dir, fast, completeness_only, pubkey.as_deref(), cli.gpu),
        Commands::Update {
            dir,
            hash_flags,
            sign,
            info,
        } => cmd_update(&dir, &hash_flags, sign.as_deref(), &info, cli.gpu),
        Commands::Fetch {
            dir,
            generate,
            validate,
        } => cmd_fetch(&dir, generate.as_deref(), validate),
        Commands::Info { dir, json } => cmd_info(&dir, json),
        Commands::Diff { dir } => cmd_diff(&dir),
    }
}
