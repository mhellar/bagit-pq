pub mod custody;
pub mod premis;
pub mod rfc3161;

pub use custody::{
    append_custody_attestation, verify_custody_chain, CustodyAttestation, CustodyChainFile,
    CUSTODY_CONTEXT, CUSTODY_SCHEMA,
};
pub use premis::{build_premis_xml, PremisExportInput};
pub use rfc3161::{
    build_tsq_sha512, compute_renewal_imprint_sha512, verify_tsr_imprint, ParsedTsrInfo,
    TimestampManifestFile, TimestampRecord, DEFAULT_TSA_URL, TIMESTAMP_SCHEMA,
};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use data_encoding::BASE32_NOPAD;
use fips204::ml_dsa_87;
use fips204::traits::{SerDes as SerDes204, Signer as Signer204, Verifier as Verifier204};
use fips205::slh_dsa_shake_256s;
use fips205::traits::{SerDes as SerDes205, Signer as Signer205, Verifier as Verifier205};
use md5::Md5;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
#[cfg(all(feature = "asm", not(target_arch = "wasm32")))]
use keccak_asm::Sha3_512;
#[cfg(not(all(feature = "asm", not(target_arch = "wasm32"))))]
use sha3::Sha3_512;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use thiserror::Error;

pub const BAGIT_VERSION: &str = "1.0";
pub const PQC_CONTEXT: &[u8] = b"bagit-pq/v1";

#[derive(Debug, Error)]
pub enum BagPqError {
    #[error("unsupported hash algorithm: {0}")]
    UnsupportedHash(String),
    #[error("unsupported PQC algorithm: {0}")]
    UnsupportedPqc(String),
    #[error("key/signature decode error: {0}")]
    Decode(String),
    #[error("cryptographic error: {0}")]
    Crypto(String),
    #[error("invalid manifest line: {0}")]
    ManifestFormat(String),
    #[error("invalid bagit.txt: {0}")]
    BagItFormat(String),
    #[error("invalid bag-info.txt line: {0}")]
    BagInfoFormat(String),
    #[error("invalid fetch.txt line: {0}")]
    FetchFormat(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HashAlg {
    Md5,
    Sha1,
    Sha256,
    Sha512,
    Sha3_512,
    Blake3,
}

impl HashAlg {
    pub fn as_bagit_name(&self) -> &'static str {
        match self {
            HashAlg::Md5 => "md5",
            HashAlg::Sha1 => "sha1",
            HashAlg::Sha256 => "sha256",
            HashAlg::Sha512 => "sha512",
            HashAlg::Sha3_512 => "sha3-512",
            HashAlg::Blake3 => "blake3",
        }
    }

    pub fn parse(s: &str) -> Result<Self, BagPqError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "md5" | "md-5" => Ok(HashAlg::Md5),
            "sha1" | "sha-1" => Ok(HashAlg::Sha1),
            "sha256" | "sha-256" => Ok(HashAlg::Sha256),
            "sha512" | "sha-512" => Ok(HashAlg::Sha512),
            "sha3-512" | "sha3_512" | "sha3512" => Ok(HashAlg::Sha3_512),
            "blake3" => Ok(HashAlg::Blake3),
            other => Err(BagPqError::UnsupportedHash(other.to_string())),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PqcAlg {
    SlhDsaShake256s,
    MlDsa87,
}

impl PqcAlg {
    pub fn as_str(&self) -> &'static str {
        match self {
            PqcAlg::SlhDsaShake256s => "slh-dsa-shake-256s",
            PqcAlg::MlDsa87 => "ml-dsa-87",
        }
    }

    pub fn standard(&self) -> &'static str {
        match self {
            PqcAlg::SlhDsaShake256s => "NIST FIPS 205 (SLH-DSA-SHAKE-256s, Category 5)",
            PqcAlg::MlDsa87 => "NIST FIPS 204 (ML-DSA-87, Category 5)",
        }
    }

    pub fn parse(s: &str) -> Result<Self, BagPqError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "slh-dsa-shake-256s" | "slh-dsa" | "fips205" | "sphincs" => {
                Ok(PqcAlg::SlhDsaShake256s)
            }
            "ml-dsa-87" | "ml-dsa" | "fips204" | "dilithium" => Ok(PqcAlg::MlDsa87),
            other => Err(BagPqError::UnsupportedPqc(other.to_string())),
        }
    }
}

/// All six cryptographic digests (legacy RFC 8493 MD5/SHA-1 + modern SHA-256/SHA-512/SHA3-512/BLAKE3)
/// computed in a single streaming pass over the bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiDigest {
    pub bytes: u64,
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    pub sha512: String,
    pub sha3_512: String,
    pub blake3: String,
    pub cidv1: String,
}

impl MultiDigest {
    pub fn get(&self, alg: HashAlg) -> &str {
        match alg {
            HashAlg::Md5 => &self.md5,
            HashAlg::Sha1 => &self.sha1,
            HashAlg::Sha256 => &self.sha256,
            HashAlg::Sha512 => &self.sha512,
            HashAlg::Sha3_512 => &self.sha3_512,
            HashAlg::Blake3 => &self.blake3,
        }
    }
}

/// Compute raw 64-byte SHA-512 digest of a slice.
pub fn sha512_bytes(data: &[u8]) -> [u8; 64] {
    Sha512::digest(data).into()
}

/// Compute CIDv1 (0x01) + raw codec (0x55) + multihash sha3-512 (0x14, len 0x40) + base32lower.
pub fn cidv1_from_sha3_512(digest: &[u8; 64]) -> String {
    let mut raw = Vec::with_capacity(68);
    raw.extend_from_slice(&[0x01, 0x55, 0x14, 0x40]);
    raw.extend_from_slice(digest);
    format!("b{}", BASE32_NOPAD.encode(&raw).to_ascii_lowercase())
}

/// Bitmask of which hash algorithms to compute during streaming reads.
#[derive(Debug, Clone, Copy, Default)]
pub struct HashSelection {
    pub md5: bool,
    pub sha1: bool,
    pub sha256: bool,
    pub sha512: bool,
    pub sha3_512: bool,
    pub blake3: bool,
}

impl HashSelection {
    pub fn all() -> Self {
        Self {
            md5: true,
            sha1: true,
            sha256: true,
            sha512: true,
            sha3_512: true,
            blake3: true,
        }
    }

    pub fn from_algs(algs: &[HashAlg], include_sha3_merkle: bool) -> Self {
        let mut s = Self::default();
        for a in algs {
            match a {
                HashAlg::Md5 => s.md5 = true,
                HashAlg::Sha1 => s.sha1 = true,
                HashAlg::Sha256 => s.sha256 = true,
                HashAlg::Sha512 => s.sha512 = true,
                HashAlg::Sha3_512 => s.sha3_512 = true,
                HashAlg::Blake3 => s.blake3 = true,
            }
        }
        if include_sha3_merkle {
            s.sha3_512 = true;
        }
        s
    }

    pub fn active_count(&self) -> usize {
        [
            self.md5,
            self.sha1,
            self.sha256,
            self.sha512,
            self.sha3_512,
            self.blake3,
        ]
        .into_iter()
        .filter(|b| *b)
        .count()
    }
}

/// Single-pass streaming multi-hasher computing ONLY the requested algorithms.
/// When built with the `parallel` feature and multiple algorithms are active,
/// updates each active algorithm concurrently across CPU cores per 2 MiB chunk!
pub fn hash_reader_selected<R: Read>(
    mut reader: R,
    sel: HashSelection,
) -> Result<MultiDigest, BagPqError> {
    let mut hmd5 = sel.md5.then(Md5::new);
    let mut hsha1 = sel.sha1.then(Sha1::new);
    let mut h256 = sel.sha256.then(Sha256::new);
    let mut h512 = sel.sha512.then(Sha512::new);
    let mut h3 = sel.sha3_512.then(Sha3_512::new);
    let mut hb3 = sel.blake3.then(blake3::Hasher::new);

    let chunk_size = if sel.active_count() > 1 {
        2 * 1024 * 1024
    } else {
        512 * 1024
    };
    let mut buf = vec![0u8; chunk_size];
    let mut total = 0u64;

    loop {
        // Fill buffer up to chunk_size so parallel threads amortize sync overhead on big files
        let mut filled = 0usize;
        while filled < buf.len() {
            let n = reader.read(&mut buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }
        let slice = &buf[..filled];
        total += filled as u64;

        #[cfg(feature = "parallel")]
        let use_par = sel.active_count() > 1 && filled >= 256 * 1024;
        #[cfg(not(feature = "parallel"))]
        let use_par = false;

        if use_par {
            #[cfg(feature = "parallel")]
            rayon::scope(|s| {
                if let Some(ref mut h) = hmd5 {
                    s.spawn(move |_| h.update(slice));
                }
                if let Some(ref mut h) = hsha1 {
                    s.spawn(move |_| h.update(slice));
                }
                if let Some(ref mut h) = h256 {
                    s.spawn(move |_| h.update(slice));
                }
                if let Some(ref mut h) = h512 {
                    s.spawn(move |_| h.update(slice));
                }
                if let Some(ref mut h) = h3 {
                    s.spawn(move |_| h.update(slice));
                }
                if let Some(ref mut h) = hb3 {
                    s.spawn(move |_| {
                        h.update_rayon(slice);
                    });
                }
            });
        } else {
            if let Some(ref mut h) = hmd5 {
                h.update(slice);
            }
            if let Some(ref mut h) = hsha1 {
                h.update(slice);
            }
            if let Some(ref mut h) = h256 {
                h.update(slice);
            }
            if let Some(ref mut h) = h512 {
                h.update(slice);
            }
            if let Some(ref mut h) = h3 {
                h.update(slice);
            }
            if let Some(ref mut h) = hb3 {
                #[cfg(feature = "parallel")]
                {
                    if filled >= 256 * 1024 {
                        h.update_rayon(slice);
                    } else {
                        h.update(slice);
                    }
                }
                #[cfg(not(feature = "parallel"))]
                h.update(slice);
            }
        }
    }

    let (sha3_hex, cidv1) = if let Some(h) = h3 {
        let d3: [u8; 64] = h.finalize().into();
        (hex::encode(d3), cidv1_from_sha3_512(&d3))
    } else {
        (String::new(), String::new())
    };

    Ok(MultiDigest {
        bytes: total,
        md5: hmd5.map(|h| hex::encode(h.finalize())).unwrap_or_default(),
        sha1: hsha1.map(|h| hex::encode(h.finalize())).unwrap_or_default(),
        sha256: h256.map(|h| hex::encode(h.finalize())).unwrap_or_default(),
        sha512: h512.map(|h| hex::encode(h.finalize())).unwrap_or_default(),
        sha3_512: sha3_hex,
        blake3: hb3
            .map(|h| h.finalize().to_hex().to_string())
            .unwrap_or_default(),
        cidv1,
    })
}

/// Single-pass streaming multi-hasher over any `Read` source (computes all 6 algorithms).
pub fn hash_reader<R: Read>(reader: R) -> Result<MultiDigest, BagPqError> {
    hash_reader_selected(reader, HashSelection::all())
}

/// Selective multi-hash over an in-memory slice (zero chunk barriers; runs active algorithms
/// concurrently across cores when `parallel` is enabled and slice >= 256 KiB).
pub fn hash_bytes_selected(data: &[u8], sel: HashSelection) -> MultiDigest {
    let mut md5_out = String::new();
    let mut sha1_out = String::new();
    let mut sha256_out = String::new();
    let mut sha512_out = String::new();
    let mut sha3_out = String::new();
    let mut cidv1_out = String::new();
    let mut blake3_out = String::new();

    #[cfg(feature = "parallel")]
    let use_par = sel.active_count() > 1 && data.len() >= 256 * 1024;
    #[cfg(not(feature = "parallel"))]
    let use_par = false;

    if use_par {
        #[cfg(feature = "parallel")]
        rayon::scope(|s| {
            if sel.md5 {
                let out = &mut md5_out;
                s.spawn(move |_| *out = hex::encode(Md5::digest(data)));
            }
            if sel.sha1 {
                let out = &mut sha1_out;
                s.spawn(move |_| *out = hex::encode(Sha1::digest(data)));
            }
            if sel.sha256 {
                let out = &mut sha256_out;
                s.spawn(move |_| *out = hex::encode(Sha256::digest(data)));
            }
            if sel.sha512 {
                let out = &mut sha512_out;
                s.spawn(move |_| *out = hex::encode(Sha512::digest(data)));
            }
            if sel.sha3_512 {
                let s3 = &mut sha3_out;
                let cid = &mut cidv1_out;
                s.spawn(move |_| {
                    let d3: [u8; 64] = Sha3_512::digest(data).into();
                    *s3 = hex::encode(d3);
                    *cid = cidv1_from_sha3_512(&d3);
                });
            }
            if sel.blake3 {
                let out = &mut blake3_out;
                s.spawn(move |_| {
                    let mut h = blake3::Hasher::new();
                    h.update_rayon(data);
                    *out = h.finalize().to_hex().to_string();
                });
            }
        });
    } else {
        if sel.md5 {
            md5_out = hex::encode(Md5::digest(data));
        }
        if sel.sha1 {
            sha1_out = hex::encode(Sha1::digest(data));
        }
        if sel.sha256 {
            sha256_out = hex::encode(Sha256::digest(data));
        }
        if sel.sha512 {
            sha512_out = hex::encode(Sha512::digest(data));
        }
        if sel.sha3_512 {
            let d3: [u8; 64] = Sha3_512::digest(data).into();
            sha3_out = hex::encode(d3);
            cidv1_out = cidv1_from_sha3_512(&d3);
        }
        if sel.blake3 {
            #[cfg(feature = "parallel")]
            {
                if data.len() >= 256 * 1024 {
                    let mut h = blake3::Hasher::new();
                    h.update_rayon(data);
                    blake3_out = h.finalize().to_hex().to_string();
                } else {
                    blake3_out = blake3::hash(data).to_hex().to_string();
                }
            }
            #[cfg(not(feature = "parallel"))]
            {
                blake3_out = blake3::hash(data).to_hex().to_string();
            }
        }
    }

    MultiDigest {
        bytes: data.len() as u64,
        md5: md5_out,
        sha1: sha1_out,
        sha256: sha256_out,
        sha512: sha512_out,
        sha3_512: sha3_out,
        blake3: blake3_out,
        cidv1: cidv1_out,
    }
}

#[cfg(windows)]
fn open_sequential(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
        .open(path)
}

#[cfg(not(windows))]
fn open_sequential(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

thread_local! {
    static SMALL_FILE_BUF: std::cell::RefCell<Vec<u8>> =
        std::cell::RefCell::new(Vec::with_capacity(256 * 1024));
}

/// High-throughput file hasher when file length is already known (e.g. from `WalkDir`),
/// eliminating redundant `stat()` syscalls and per-file heap allocations on small files:
/// - Files <= 1 MiB: thread-local recycled scratch buffer + sequential scan hint (zero `malloc`/thread spawn).
/// - BLAKE3-only large files (> 1 MiB): `blake3::Hasher::update_mmap_rayon` (zero-copy multi-core SIMD).
/// - Large files (> 1 MiB) when `mmap` is enabled: zero-copy `memmap2` + barrier-free parallel multi-hashing.
pub fn hash_file_with_len(
    path: &Path,
    len: u64,
    sel: HashSelection,
) -> Result<MultiDigest, BagPqError> {
    if len == 0 {
        return Ok(hash_bytes_selected(&[], sel));
    }

    // Small & medium file fast path (<= 1 MiB): reuse thread-local buffer, zero extra stat()/malloc/thread spawn.
    // Move the buffer out via `take()` before hashing so nested `rayon::scope` work-stealing is 100% re-entrancy safe.
    if len <= 1024 * 1024 {
        let mut file = open_sequential(path)?;
        let mut buf = SMALL_FILE_BUF.with(|cell| cell.take());
        buf.clear();
        let target = len as usize;
        if buf.capacity() < target {
            buf.reserve(target);
        }
        let read_res = file.read_to_end(&mut buf);
        let out = read_res.map(|_| hash_bytes_selected(&buf, sel));
        SMALL_FILE_BUF.with(|cell| {
            let mut slot = cell.borrow_mut();
            if buf.capacity() > slot.capacity() {
                *slot = buf;
            }
        });
        return Ok(out?);
    }

    // BLAKE3-only zero-copy mmap + rayon fast path
    #[cfg(all(feature = "mmap", feature = "parallel"))]
    if sel.blake3 && sel.active_count() == 1 {
        let mut h = blake3::Hasher::new();
        if h.update_mmap_rayon(path).is_ok() {
            return Ok(MultiDigest {
                bytes: len,
                md5: String::new(),
                sha1: String::new(),
                sha256: String::new(),
                sha512: String::new(),
                sha3_512: String::new(),
                blake3: h.finalize().to_hex().to_string(),
                cidv1: String::new(),
            });
        }
    }

    // Large file zero-copy mmap path (> 1 MiB): avoids read() syscalls, user-space copies, and chunk barriers
    #[cfg(feature = "mmap")]
    {
        if let Ok(file) = open_sequential(path) {
            // SAFETY: Mapping is read-only for archival payload hashing. If the file cannot be
            // mapped (special file, pipe, network mount), we fall back cleanly to streaming I/O.
            if let Ok(mmap) = unsafe { memmap2::MmapOptions::new().map(&file) } {
                #[cfg(unix)]
                let _ = mmap.advise(memmap2::Advice::Sequential);
                return Ok(hash_bytes_selected(&mmap, sel));
            }
        }
    }

    // Fallback: double-buffered streaming only for large unmappable files (>= 4 MiB)
    let file = open_sequential(path)?;
    if len >= 4 * 1024 * 1024 {
        hash_reader_double_buffered(file, sel)
    } else {
        hash_reader_selected(file, sel)
    }
}

/// High-throughput file hasher (queries file length automatically).
pub fn hash_file_selected(path: &Path, sel: HashSelection) -> Result<MultiDigest, BagPqError> {
    let len = std::fs::metadata(path)?.len();
    hash_file_with_len(path, len, sel)
}

/// Double-buffered streaming multi-hasher: overlaps `Read` I/O on a background reader thread
/// with CPU multi-algorithm hashing on the current thread.
#[cfg(feature = "parallel")]
fn hash_reader_double_buffered<R: Read + Send>(
    mut reader: R,
    sel: HashSelection,
) -> Result<MultiDigest, BagPqError> {
    let chunk_size = if sel.active_count() > 1 {
        2 * 1024 * 1024
    } else {
        512 * 1024
    };

    let mut hmd5 = sel.md5.then(Md5::new);
    let mut hsha1 = sel.sha1.then(Sha1::new);
    let mut h256 = sel.sha256.then(Sha256::new);
    let mut h512 = sel.sha512.then(Sha512::new);
    let mut h3 = sel.sha3_512.then(Sha3_512::new);
    let mut hb3 = sel.blake3.then(blake3::Hasher::new);
    let mut total = 0u64;

    // Two recycled buffers passed between reader and hasher threads (zero per-chunk allocations)
    let (data_tx, data_rx) = std::sync::mpsc::sync_channel::<Result<(Vec<u8>, usize), std::io::Error>>(2);
    let (free_tx, free_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(2);
    let _ = free_tx.send(vec![0u8; chunk_size]);
    let _ = free_tx.send(vec![0u8; chunk_size]);

    let io_res: Result<(), BagPqError> = std::thread::scope(|scope| {
        scope.spawn(move || {
            while let Ok(mut buf) = free_rx.recv() {
                let mut filled = 0usize;
                let mut err: Option<std::io::Error> = None;
                while filled < buf.len() {
                    match reader.read(&mut buf[filled..]) {
                        Ok(0) => break,
                        Ok(n) => filled += n,
                        Err(e) => {
                            err = Some(e);
                            break;
                        }
                    }
                }
                if let Some(e) = err {
                    let _ = data_tx.send(Err(e));
                    break;
                }
                if filled == 0 {
                    break;
                }
                if data_tx.send(Ok((buf, filled))).is_err() {
                    break;
                }
            }
        });

        for msg in data_rx {
            let (buf, filled) = msg?;
            let slice = &buf[..filled];
            total += filled as u64;
            let use_par = sel.active_count() > 1 && filled >= 256 * 1024;
            if use_par {
                rayon::scope(|s| {
                    if let Some(ref mut h) = hmd5 {
                        s.spawn(move |_| h.update(slice));
                    }
                    if let Some(ref mut h) = hsha1 {
                        s.spawn(move |_| h.update(slice));
                    }
                    if let Some(ref mut h) = h256 {
                        s.spawn(move |_| h.update(slice));
                    }
                    if let Some(ref mut h) = h512 {
                        s.spawn(move |_| h.update(slice));
                    }
                    if let Some(ref mut h) = h3 {
                        s.spawn(move |_| h.update(slice));
                    }
                    if let Some(ref mut h) = hb3 {
                        s.spawn(move |_| {
                            h.update_rayon(slice);
                        });
                    }
                });
            } else {
                if let Some(ref mut h) = hmd5 {
                    h.update(slice);
                }
                if let Some(ref mut h) = hsha1 {
                    h.update(slice);
                }
                if let Some(ref mut h) = h256 {
                    h.update(slice);
                }
                if let Some(ref mut h) = h512 {
                    h.update(slice);
                }
                if let Some(ref mut h) = h3 {
                    h.update(slice);
                }
                if let Some(ref mut h) = hb3 {
                    if filled >= 256 * 1024 {
                        h.update_rayon(slice);
                    } else {
                        h.update(slice);
                    }
                }
            }
            let _ = free_tx.send(buf);
        }
        Ok(())
    });
    io_res?;

    let (sha3_hex, cidv1) = if let Some(h) = h3 {
        let d3: [u8; 64] = h.finalize().into();
        (hex::encode(d3), cidv1_from_sha3_512(&d3))
    } else {
        (String::new(), String::new())
    };

    Ok(MultiDigest {
        bytes: total,
        md5: hmd5.map(|h| hex::encode(h.finalize())).unwrap_or_default(),
        sha1: hsha1.map(|h| hex::encode(h.finalize())).unwrap_or_default(),
        sha256: h256.map(|h| hex::encode(h.finalize())).unwrap_or_default(),
        sha512: h512.map(|h| hex::encode(h.finalize())).unwrap_or_default(),
        sha3_512: sha3_hex,
        blake3: hb3
            .map(|h| h.finalize().to_hex().to_string())
            .unwrap_or_default(),
        cidv1,
    })
}

#[cfg(not(feature = "parallel"))]
fn hash_reader_double_buffered<R: Read>(
    reader: R,
    sel: HashSelection,
) -> Result<MultiDigest, BagPqError> {
    hash_reader_selected(reader, sel)
}

/// Single-pass multi-hash over an in-memory slice (used in WASM & tests).
pub fn hash_bytes(data: &[u8]) -> MultiDigest {
    hash_bytes_selected(data, HashSelection::all())
}

/// RFC 8493 Section 2.1.3 percent-encoding for manifest & fetch paths (% -> %25, LF -> %0A, CR -> %0D).
pub fn encode_manifest_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for ch in path.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            '\\' => out.push('/'),
            _ => out.push(ch),
        }
    }
    out
}

/// RFC 8493 Section 2.1.3 percent-decoding for manifest & fetch paths.
pub fn decode_manifest_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    let decoded = String::from_utf8_lossy(&out).replace('\\', "/");
    decoded
        .strip_prefix("./")
        .unwrap_or(&decoded)
        .to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BagItDeclaration {
    pub version: String,
    pub encoding: String,
}

/// Validate and parse RFC 8493 Section 2.1.1 `bagit.txt`.
pub fn parse_bagit_txt(text: &str) -> Result<BagItDeclaration, BagPqError> {
    let clean = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut version: Option<String> = None;
    let mut encoding: Option<String> = None;
    for line in clean.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(v) = trimmed.strip_prefix("BagIt-Version:") {
            version = Some(v.trim().to_string());
        } else if let Some(e) = trimmed.strip_prefix("Tag-File-Character-Encoding:") {
            encoding = Some(e.trim().to_string());
        } else {
            return Err(BagPqError::BagItFormat(format!(
                "unexpected line in bagit.txt: {trimmed}"
            )));
        }
    }
    let version =
        version.ok_or_else(|| BagPqError::BagItFormat("missing BagIt-Version".into()))?;
    let encoding = encoding
        .ok_or_else(|| BagPqError::BagItFormat("missing Tag-File-Character-Encoding".into()))?;
    Ok(BagItDeclaration { version, encoding })
}

/// Format RFC 8493 `bagit.txt`.
pub fn format_bagit_txt() -> String {
    format!("BagIt-Version: {BAGIT_VERSION}\nTag-File-Character-Encoding: UTF-8\n")
}

/// Parse RFC 8493 Section 2.2.2 `bag-info.txt` (supports repeated labels & indented folded lines).
pub fn parse_bag_info(text: &str) -> Result<Vec<(String, String)>, BagPqError> {
    let clean = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut tags: Vec<(String, String)> = Vec::new();
    for raw_line in clean.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some((_, last_val)) = tags.last_mut() {
                if !last_val.is_empty() {
                    last_val.push(' ');
                }
                last_val.push_str(line.trim());
                continue;
            } else {
                return Err(BagPqError::BagInfoFormat(format!(
                    "indented continuation before any tag: {line}"
                )));
            }
        }
        let (k, v) = line
            .split_once(':')
            .ok_or_else(|| BagPqError::BagInfoFormat(line.to_string()))?;
        let key = k.trim();
        if key.is_empty() {
            return Err(BagPqError::BagInfoFormat(line.to_string()));
        }
        tags.push((key.to_string(), v.trim().to_string()));
    }
    Ok(tags)
}

/// Format RFC 8493 `bag-info.txt` preserving tag order and sanitizing newlines via RFC 8493 folding.
pub fn format_bag_info_pairs(tags: &[(String, String)]) -> String {
    let mut out = String::new();
    for (k, v) in tags {
        let folded = v.replace("\r\n", "\n").replace('\n', "\n  ");
        out.push_str(&format!("{k}: {folded}\n"));
    }
    out
}

/// Convenience helper for standard + PQC `bag-info.txt`.
pub fn format_bag_info(
    bagging_date: &str,
    payload_bytes: u64,
    payload_files: usize,
    merkle_root: &str,
    extra_tags: &[(String, String)],
) -> String {
    let mut tags: Vec<(String, String)> = vec![
        ("Bagging-Date".into(), bagging_date.to_string()),
        (
            "Payload-Oxum".into(),
            format!("{payload_bytes}.{payload_files}"),
        ),
        (
            "Bag-Size".into(),
            format!("{:.2} MB", (payload_bytes as f64) / (1024.0 * 1024.0)),
        ),
        ("Merkle-Root-SHA3-512".into(), merkle_root.to_string()),
        (
            "Bag-Software-Agent".into(),
            format!(
                "bagit-pq/{} (Rust RFC 8493 + NIST PQC)",
                env!("CARGO_PKG_VERSION")
            ),
        ),
    ];
    tags.extend_from_slice(extra_tags);
    format_bag_info_pairs(&tags)
}

/// Format RFC 8493 manifest (`manifest-<alg>.txt` or `tagmanifest-<alg>.txt`) with percent-encoding.
pub fn format_manifest(entries: &[(String, String)]) -> String {
    let mut out = String::with_capacity(entries.len() * 160);
    for (digest, path) in entries {
        out.push_str(digest);
        out.push_str("  ");
        for ch in path.chars() {
            match ch {
                '%' => out.push_str("%25"),
                '\n' => out.push_str("%0A"),
                '\r' => out.push_str("%0D"),
                '\\' => out.push('/'),
                _ => out.push(ch),
            }
        }
        out.push('\n');
    }
    out
}

/// Parse RFC 8493 manifest lines (`<hex><whitespace>[*]<path>`), handling BOM, `*` binary flag, and percent-decoding.
pub fn parse_manifest(text: &str) -> Result<BTreeMap<String, String>, BagPqError> {
    let clean = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut map = BTreeMap::new();
    for line in clean.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let digest = parts
            .next()
            .ok_or_else(|| BagPqError::ManifestFormat(trimmed.to_string()))?
            .to_ascii_lowercase();
        let raw_path = parts
            .next()
            .ok_or_else(|| BagPqError::ManifestFormat(trimmed.to_string()))?
            .trim_start();
        let raw_path = raw_path.strip_prefix('*').unwrap_or(raw_path);
        let path = decode_manifest_path(raw_path);
        if digest.is_empty() || path.is_empty() {
            return Err(BagPqError::ManifestFormat(trimmed.to_string()));
        }
        map.insert(path, digest);
    }
    Ok(map)
}

/// RFC 8493 Section 2.2.3 `fetch.txt` entry (`URL LENGTH FILENAME`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchEntry {
    pub url: String,
    pub length: Option<u64>,
    pub path: String,
}

pub fn parse_fetch_txt(text: &str) -> Result<Vec<FetchEntry>, BagPqError> {
    let clean = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut out = Vec::new();
    for raw_line in clean.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(3, char::is_whitespace);
        let url = parts
            .next()
            .ok_or_else(|| BagPqError::FetchFormat(trimmed.to_string()))?
            .trim();
        let len_tok = parts
            .next()
            .ok_or_else(|| BagPqError::FetchFormat(trimmed.to_string()))?
            .trim();
        let raw_path = parts
            .next()
            .ok_or_else(|| BagPqError::FetchFormat(trimmed.to_string()))?
            .trim_start();
        if url.is_empty() || raw_path.is_empty() {
            return Err(BagPqError::FetchFormat(trimmed.to_string()));
        }
        let length = if len_tok == "-" {
            None
        } else {
            Some(
                len_tok
                    .parse::<u64>()
                    .map_err(|_| BagPqError::FetchFormat(trimmed.to_string()))?,
            )
        };
        out.push(FetchEntry {
            url: url.to_string(),
            length,
            path: decode_manifest_path(raw_path),
        });
    }
    Ok(out)
}

pub fn format_fetch_txt(entries: &[FetchEntry]) -> String {
    let mut out = String::new();
    for e in entries {
        let len_str = match e.length {
            Some(n) => n.to_string(),
            None => "-".to_string(),
        };
        out.push_str(&format!(
            "{} {} {}\n",
            e.url,
            len_str,
            encode_manifest_path(&e.path)
        ));
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayloadEntry {
    pub path: String,
    pub bytes: u64,
    #[serde(default)]
    pub md5: String,
    #[serde(default)]
    pub sha1: String,
    pub sha512: String,
    pub sha3_512: String,
    pub sha256: String,
    pub blake3: String,
    pub cidv1: String,
}

impl PayloadEntry {
    pub fn get_hash(&self, alg: HashAlg) -> &str {
        match alg {
            HashAlg::Md5 => &self.md5,
            HashAlg::Sha1 => &self.sha1,
            HashAlg::Sha256 => &self.sha256,
            HashAlg::Sha512 => &self.sha512,
            HashAlg::Sha3_512 => &self.sha3_512,
            HashAlg::Blake3 => &self.blake3,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleManifest {
    pub schema: String,
    pub hash_algorithm: String,
    pub leaf_rule: String,
    pub node_rule: String,
    pub payload_files: usize,
    pub payload_bytes: u64,
    pub merkle_depth: usize,
    pub merkle_root_sha3_512: String,
    pub entries: Vec<PayloadEntry>,
}

/// Build deterministic SHA3-512 binary Merkle tree (sorted by canonical POSIX path).
pub fn build_merkle_manifest(mut entries: Vec<PayloadEntry>) -> Result<MerkleManifest, BagPqError> {
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let payload_bytes: u64 = entries.iter().map(|e| e.bytes).sum();
    let payload_files = entries.len();

    let mut level: Vec<[u8; 64]> = Vec::with_capacity(payload_files.max(1));
    for e in &entries {
        let raw = hex::decode(&e.sha3_512)
            .map_err(|err| BagPqError::Decode(format!("bad sha3_512 hex: {err}")))?;
        let mut hasher = Sha3_512::new();
        hasher.update([0x00]);
        hasher.update(e.path.as_bytes());
        hasher.update([0x00]);
        hasher.update(&raw);
        level.push(hasher.finalize().into());
    }

    let (root, depth) = if level.is_empty() {
        let empty: [u8; 64] = Sha3_512::digest([]).into();
        (hex::encode(empty), 0)
    } else {
        let mut depth = 0usize;
        while level.len() > 1 {
            let mut next = Vec::with_capacity((level.len() + 1) / 2);
            for pair in level.chunks(2) {
                let left = pair[0];
                let right = if pair.len() == 2 { pair[1] } else { pair[0] };
                let mut hasher = Sha3_512::new();
                hasher.update([0x01]);
                hasher.update(left);
                hasher.update(right);
                next.push(hasher.finalize().into());
            }
            level = next;
            depth += 1;
        }
        (hex::encode(level[0]), depth)
    };

    Ok(MerkleManifest {
        schema: "bagit-pq.merkle/v1".to_string(),
        hash_algorithm: "SHA3-512 (NIST FIPS 202)".to_string(),
        leaf_rule: "SHA3-512(0x00 || utf8(path) || 0x00 || raw_sha3_512_digest)".to_string(),
        node_rule: "SHA3-512(0x01 || left || right)".to_string(),
        payload_files,
        payload_bytes,
        merkle_depth: depth,
        merkle_root_sha3_512: root,
        entries,
    })
}

/// Serializable NIST PQC Keypair JSON envelope (keep private key offline/local!).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcKeypairFile {
    pub schema: String,
    pub algorithm: PqcAlg,
    pub standard: String,
    pub public_key_b64: String,
    pub public_key_sha512: String,
    pub secret_key_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcPublicKeyFile {
    pub schema: String,
    pub algorithm: PqcAlg,
    pub standard: String,
    pub public_key_b64: String,
    pub public_key_sha512: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcSignatureFile {
    pub schema: String,
    pub algorithm: PqcAlg,
    pub standard: String,
    pub context: String,
    pub signed_file: String,
    pub signed_file_sha512: String,
    pub signed_file_sha3_512: String,
    pub public_key_b64: String,
    pub public_key_sha512: String,
    pub signature_b64: String,
    pub signature_bytes: usize,
}

pub fn keygen(alg: PqcAlg) -> Result<(PqcKeypairFile, PqcPublicKeyFile), BagPqError> {
    let (pk_bytes, sk_bytes): (Vec<u8>, Vec<u8>) = match alg {
        PqcAlg::SlhDsaShake256s => {
            let (pk, sk) = slh_dsa_shake_256s::try_keygen()
                .map_err(|e| BagPqError::Crypto(e.to_string()))?;
            (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
        }
        PqcAlg::MlDsa87 => {
            let (pk, sk) =
                ml_dsa_87::try_keygen().map_err(|e| BagPqError::Crypto(e.to_string()))?;
            (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
        }
    };

    let pk_sha512 = hex::encode(Sha512::digest(&pk_bytes));
    let pk_b64 = B64.encode(&pk_bytes);
    let sk_b64 = B64.encode(&sk_bytes);

    let full = PqcKeypairFile {
        schema: "bagit-pq.keypair/v1".to_string(),
        algorithm: alg,
        standard: alg.standard().to_string(),
        public_key_b64: pk_b64.clone(),
        public_key_sha512: pk_sha512.clone(),
        secret_key_b64: sk_b64,
    };
    let pub_only = PqcPublicKeyFile {
        schema: "bagit-pq.pubkey/v1".to_string(),
        algorithm: alg,
        standard: alg.standard().to_string(),
        public_key_b64: pk_b64,
        public_key_sha512: pk_sha512,
    };
    Ok((full, pub_only))
}

pub fn sign_bytes(
    keypair: &PqcKeypairFile,
    signed_file: &str,
    message: &[u8],
) -> Result<PqcSignatureFile, BagPqError> {
    let sk_raw = B64
        .decode(&keypair.secret_key_b64)
        .map_err(|e| BagPqError::Decode(e.to_string()))?;

    let sig_bytes: Vec<u8> = match keypair.algorithm {
        PqcAlg::SlhDsaShake256s => {
            let arr: [u8; slh_dsa_shake_256s::SK_LEN] = sk_raw.try_into().map_err(|_| {
                BagPqError::Decode("invalid SLH-DSA-SHAKE-256s secret key length".to_string())
            })?;
            let sk = slh_dsa_shake_256s::PrivateKey::try_from_bytes(&arr)
                .map_err(|e| BagPqError::Crypto(e.to_string()))?;
            sk.try_sign(message, PQC_CONTEXT, true)
                .map_err(|e| BagPqError::Crypto(e.to_string()))?
                .to_vec()
        }
        PqcAlg::MlDsa87 => {
            let arr: [u8; ml_dsa_87::SK_LEN] = sk_raw.try_into().map_err(|_| {
                BagPqError::Decode("invalid ML-DSA-87 secret key length".to_string())
            })?;
            let sk = ml_dsa_87::PrivateKey::try_from_bytes(arr)
                .map_err(|e| BagPqError::Crypto(e.to_string()))?;
            sk.try_sign(message, PQC_CONTEXT)
                .map_err(|e| BagPqError::Crypto(e.to_string()))?
                .to_vec()
        }
    };

    let md = hash_bytes(message);
    Ok(PqcSignatureFile {
        schema: "bagit-pq.signature/v1".to_string(),
        algorithm: keypair.algorithm,
        standard: keypair.algorithm.standard().to_string(),
        context: String::from_utf8_lossy(PQC_CONTEXT).to_string(),
        signed_file: signed_file.to_string(),
        signed_file_sha512: md.sha512,
        signed_file_sha3_512: md.sha3_512,
        public_key_b64: keypair.public_key_b64.clone(),
        public_key_sha512: keypair.public_key_sha512.clone(),
        signature_bytes: sig_bytes.len(),
        signature_b64: B64.encode(&sig_bytes),
    })
}

pub fn verify_bytes(
    sig_file: &PqcSignatureFile,
    message: &[u8],
    expected_pubkey_b64: Option<&str>,
) -> Result<bool, BagPqError> {
    let pk_b64 = expected_pubkey_b64.unwrap_or(&sig_file.public_key_b64);
    let pk_raw = B64
        .decode(pk_b64)
        .map_err(|e| BagPqError::Decode(e.to_string()))?;
    let sig_raw = B64
        .decode(&sig_file.signature_b64)
        .map_err(|e| BagPqError::Decode(e.to_string()))?;

    let ok = match sig_file.algorithm {
        PqcAlg::SlhDsaShake256s => {
            let pk_arr: [u8; slh_dsa_shake_256s::PK_LEN] = pk_raw.try_into().map_err(|_| {
                BagPqError::Decode("invalid SLH-DSA-SHAKE-256s public key length".to_string())
            })?;
            let sig_arr: [u8; slh_dsa_shake_256s::SIG_LEN] = sig_raw.try_into().map_err(|_| {
                BagPqError::Decode("invalid SLH-DSA-SHAKE-256s signature length".to_string())
            })?;
            let pk = slh_dsa_shake_256s::PublicKey::try_from_bytes(&pk_arr)
                .map_err(|e| BagPqError::Crypto(e.to_string()))?;
            pk.verify(message, &sig_arr, sig_file.context.as_bytes())
        }
        PqcAlg::MlDsa87 => {
            let pk_arr: [u8; ml_dsa_87::PK_LEN] = pk_raw.try_into().map_err(|_| {
                BagPqError::Decode("invalid ML-DSA-87 public key length".to_string())
            })?;
            let sig_arr: [u8; ml_dsa_87::SIG_LEN] = sig_raw.try_into().map_err(|_| {
                BagPqError::Decode("invalid ML-DSA-87 signature length".to_string())
            })?;
            let pk = ml_dsa_87::PublicKey::try_from_bytes(pk_arr)
                .map_err(|e| BagPqError::Crypto(e.to_string()))?;
            pk.verify(message, &sig_arr, sig_file.context.as_bytes())
        }
    };
    Ok(ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_multihash_and_merkle() {
        let d1 = hash_bytes(b"artwork master frame 1");
        let d2 = hash_bytes(b"artwork master frame 2");
        assert_eq!(d1.md5.len(), 32);
        assert_eq!(d1.sha1.len(), 40);
        assert_eq!(d1.sha256.len(), 64);
        assert_eq!(d1.sha512.len(), 128);
        assert!(d1.cidv1.starts_with('b'));
        let entries = vec![
            PayloadEntry {
                path: "data/a.bin".into(),
                bytes: d1.bytes,
                md5: d1.md5,
                sha1: d1.sha1,
                sha512: d1.sha512,
                sha3_512: d1.sha3_512,
                sha256: d1.sha256,
                blake3: d1.blake3,
                cidv1: d1.cidv1,
            },
            PayloadEntry {
                path: "data/b.bin".into(),
                bytes: d2.bytes,
                md5: d2.md5,
                sha1: d2.sha1,
                sha512: d2.sha512,
                sha3_512: d2.sha3_512,
                sha256: d2.sha256,
                blake3: d2.blake3,
                cidv1: d2.cidv1,
            },
        ];
        let m = build_merkle_manifest(entries).unwrap();
        assert_eq!(m.payload_files, 2);
        assert_eq!(m.merkle_depth, 1);
        assert_eq!(m.merkle_root_sha3_512.len(), 128);
    }

    #[test]
    fn test_rfc8493_escaping_folding_and_fetch() {
        let orig = "data/100% pure\nline2.txt";
        let enc = encode_manifest_path(orig);
        assert_eq!(enc, "data/100%25 pure%0Aline2.txt");
        assert_eq!(decode_manifest_path(&enc), orig);

        let manifest = format_manifest(&[("deadbeef".into(), orig.into())]);
        let parsed = parse_manifest(&manifest).unwrap();
        assert_eq!(parsed.get(orig).map(String::as_str), Some("deadbeef"));

        let gnu_style = "0123abcd *./data/sub/file.mov\n";
        let parsed2 = parse_manifest(gnu_style).unwrap();
        assert_eq!(
            parsed2.get("data/sub/file.mov").map(String::as_str),
            Some("0123abcd")
        );

        let info = "Source-Organization: Hellar Studios LLC\nExternal-Description: First line\n  second folded line\n\tthird line\nContact-Name: Alice\nContact-Name: Bob\n";
        let tags = parse_bag_info(info).unwrap();
        assert_eq!(tags.len(), 4);
        assert_eq!(tags[1].1, "First line second folded line third line");
        assert_eq!(tags[2], ("Contact-Name".into(), "Alice".into()));
        assert_eq!(tags[3], ("Contact-Name".into(), "Bob".into()));

        let fetch_str = "https://example.org/a%20b.mov 1048576 data/a b.mov\nhttps://example.org/c.mov - data/c.mov\n";
        let fe = parse_fetch_txt(fetch_str).unwrap();
        assert_eq!(fe.len(), 2);
        assert_eq!(fe[0].length, Some(1048576));
        assert_eq!(fe[0].path, "data/a b.mov");
        assert_eq!(fe[1].length, None);
    }

    #[test]
    fn test_ml_dsa_87_roundtrip_and_tamper() {
        let (kp, pubf) = keygen(PqcAlg::MlDsa87).unwrap();
        let msg = b"bagit-pq merkle manifest payload";
        let sig = sign_bytes(&kp, "pqc-merkle.json", msg).unwrap();
        assert!(verify_bytes(&sig, msg, Some(&pubf.public_key_b64)).unwrap());
        assert!(!verify_bytes(&sig, b"tampered payload", Some(&pubf.public_key_b64)).unwrap());
    }

    #[test]
    fn test_slh_dsa_shake_256s_roundtrip_and_tamper() {
        let (kp, pubf) = keygen(PqcAlg::SlhDsaShake256s).unwrap();
        let msg = b"bagit-pq long-horizon slh-dsa manifest";
        let sig = sign_bytes(&kp, "pqc-merkle.json", msg).unwrap();
        assert!(verify_bytes(&sig, msg, Some(&pubf.public_key_b64)).unwrap());
        assert!(!verify_bytes(&sig, b"tampered!", Some(&pubf.public_key_b64)).unwrap());
    }

    #[test]
    fn test_nist_vectors_and_mmap_parity() {
        // NIST FIPS 202 / 180-4 test vectors for "abc"
        let d = hash_bytes(b"abc");
        assert_eq!(d.md5, "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(d.sha1, "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            d.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            d.sha512,
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            d.sha3_512,
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );

        // Verify hash_file_selected (mmap path >= 2 MiB) matches hash_reader_selected bit-for-bit
        let tmp = std::env::temp_dir().join("bagit_pq_mmap_parity_test.bin");
        let payload: Vec<u8> = (0usize..(3 * 1024 * 1024)).map(|i| (i.wrapping_mul(31) & 0xff) as u8).collect();
        std::fs::write(&tmp, &payload).unwrap();
        let via_file = hash_file_selected(&tmp, HashSelection::all()).unwrap();
        let via_reader = hash_reader_selected(std::fs::File::open(&tmp).unwrap(), HashSelection::all()).unwrap();
        let via_b3_only = hash_file_selected(
            &tmp,
            HashSelection {
                blake3: true,
                ..Default::default()
            },
        )
        .unwrap();
        let _ = std::fs::remove_file(&tmp);

        assert_eq!(via_file.bytes, via_reader.bytes);
        assert_eq!(via_file.md5, via_reader.md5);
        assert_eq!(via_file.sha1, via_reader.sha1);
        assert_eq!(via_file.sha256, via_reader.sha256);
        assert_eq!(via_file.sha512, via_reader.sha512);
        assert_eq!(via_file.sha3_512, via_reader.sha3_512);
        assert_eq!(via_file.blake3, via_reader.blake3);
        assert_eq!(via_file.cidv1, via_reader.cidv1);
        assert_eq!(via_b3_only.blake3, via_reader.blake3);
    }

    #[test]
    fn test_custody_chain_premis_and_rfc3161_tsq() {
        let (artist_kp, artist_pub) = keygen(PqcAlg::MlDsa87).unwrap();
        let (museum_kp, museum_pub) = keygen(PqcAlg::MlDsa87).unwrap();
        let (_, stranger_pub) = keygen(PqcAlg::MlDsa87).unwrap();

        let d = hash_bytes(b"exhibition master payload");
        let entries = vec![PayloadEntry {
            path: "data/master.mov".into(),
            bytes: d.bytes,
            md5: d.md5,
            sha1: d.sha1,
            sha512: d.sha512,
            sha3_512: d.sha3_512,
            sha256: d.sha256,
            blake3: d.blake3,
            cidv1: d.cidv1,
        }];
        let merkle = build_merkle_manifest(entries.clone()).unwrap();
        let merkle_bytes = serde_json::to_vec_pretty(&merkle).unwrap();

        // Link 1: Artist Studio signs on delivery
        let chain1 = append_custody_attestation(
            None,
            &artist_kp,
            &merkle_bytes,
            &merkle.merkle_root_sha3_512,
            "Hellar Studios LLC",
            "Artist Studio",
            "2026-12-18T22:00:00Z",
            "Delivered exhibition master",
        )
        .unwrap();

        // Link 2: Museum Conservator co-signs on accession
        let chain2 = append_custody_attestation(
            Some(chain1),
            &museum_kp,
            &merkle_bytes,
            &merkle.merkle_root_sha3_512,
            "Example Museum Conservation",
            "Museum Conservator",
            "2026-12-19T10:15:00Z",
            "Accessioned & verified on ingest",
        )
        .unwrap();

        assert_eq!(chain2.attestations.len(), 2);
        assert!(chain2.attestations[0].prev_attestation_sha512.is_none());
        assert_eq!(
            chain2.attestations[1].prev_attestation_sha512.as_deref(),
            Some(chain2.attestations[0].attestation_sha512.as_str())
        );

        // Both required co-signers PASS
        let errs = verify_custody_chain(
            &chain2,
            &merkle_bytes,
            &merkle.merkle_root_sha3_512,
            &[artist_pub.clone(), museum_pub.clone()],
        )
        .unwrap();
        assert!(errs.is_empty(), "expected no errors, got: {errs:?}");

        // Requiring an unsigned third party FAILS closed
        let errs_missing = verify_custody_chain(
            &chain2,
            &merkle_bytes,
            &merkle.merkle_root_sha3_512,
            &[artist_pub, stranger_pub],
        )
        .unwrap();
        assert!(!errs_missing.is_empty());

        // Tampering a note breaks signature verification
        let mut tampered = chain2.clone();
        tampered.attestations[1].note = "Altered note".into();
        let errs_tamper = verify_custody_chain(
            &tampered,
            &merkle_bytes,
            &merkle.merkle_root_sha3_512,
            &[],
        )
        .unwrap();
        assert!(!errs_tamper.is_empty());

        // RFC 3161 SHA-512 TimeStampReq DER sanity check
        let digest: [u8; 64] = Sha512::digest(&merkle_bytes).into();
        let tsq = build_tsq_sha512(&digest, 0x123456789abcdef0);
        assert_eq!(tsq[0], 0x30); // ASN.1 SEQUENCE
        assert!(tsq.windows(64).any(|w| w == digest));

        // PREMIS 3.0 XML export sanity check
        let xml = build_premis_xml(&PremisExportInput {
            bag_name: "artwork_001",
            bag_version: "1.0",
            generated_utc: "2026-12-19T10:20:00Z",
            software_agent: "bagit-pq/0.4.0",
            payload_oxum: "25.1",
            merkle_root_sha3_512: Some(&merkle.merkle_root_sha3_512),
            bag_info: &[("External-Identifier".into(), "ACC-2026.042".into())],
            entries: &entries,
            primary_sig: None,
            custody: Some(&chain2),
            timestamps: None,
            live_verify_outcome: Some("pass"),
        });
        assert!(xml.contains("xmlns=\"http://www.loc.gov/premis/v3\""));
        assert!(xml.contains("event:custody-cosign-2"));
        assert!(xml.contains("Museum Conservator"));
        assert!(xml.contains("ACC-2026.042"));
    }
}
