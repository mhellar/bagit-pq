use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use data_encoding::BASE32_NOPAD;
use fips204::ml_dsa_87;
use fips204::traits::{SerDes as SerDes204, Signer as Signer204, Verifier as Verifier204};
use fips205::slh_dsa_shake_256s;
use fips205::traits::{SerDes as SerDes205, Signer as Signer205, Verifier as Verifier205};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use sha3::Sha3_512;
use std::collections::BTreeMap;
use std::io::Read;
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
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HashAlg {
    Sha512,
    Sha3_512,
    Sha256,
    Blake3,
}

impl HashAlg {
    pub fn as_bagit_name(&self) -> &'static str {
        match self {
            HashAlg::Sha512 => "sha512",
            HashAlg::Sha3_512 => "sha3-512",
            HashAlg::Sha256 => "sha256",
            HashAlg::Blake3 => "blake3",
        }
    }

    pub fn parse(s: &str) -> Result<Self, BagPqError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "sha512" | "sha-512" => Ok(HashAlg::Sha512),
            "sha3-512" | "sha3_512" | "sha3512" => Ok(HashAlg::Sha3_512),
            "sha256" | "sha-256" => Ok(HashAlg::Sha256),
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

/// All four cryptographic digests computed in a single pass over the bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiDigest {
    pub bytes: u64,
    pub sha512: String,
    pub sha3_512: String,
    pub sha256: String,
    pub blake3: String,
    pub cidv1: String,
}

impl MultiDigest {
    pub fn get(&self, alg: HashAlg) -> &str {
        match alg {
            HashAlg::Sha512 => &self.sha512,
            HashAlg::Sha3_512 => &self.sha3_512,
            HashAlg::Sha256 => &self.sha256,
            HashAlg::Blake3 => &self.blake3,
        }
    }
}

/// Compute CIDv1 (0x01) + raw codec (0x55) + multihash sha3-512 (0x14, len 0x40) + base32lower.
pub fn cidv1_from_sha3_512(digest: &[u8; 64]) -> String {
    let mut raw = Vec::with_capacity(68);
    raw.extend_from_slice(&[0x01, 0x55, 0x14, 0x40]);
    raw.extend_from_slice(digest);
    format!("b{}", BASE32_NOPAD.encode(&raw).to_ascii_lowercase())
}

/// Single-pass streaming multi-hasher over any `Read` source (ideal for multi-GB video masters).
pub fn hash_reader<R: Read>(mut reader: R) -> Result<MultiDigest, BagPqError> {
    let mut h512 = Sha512::new();
    let mut h3 = Sha3_512::new();
    let mut h256 = Sha256::new();
    let mut hb3 = blake3::Hasher::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let slice = &buf[..n];
        h512.update(slice);
        h3.update(slice);
        h256.update(slice);
        hb3.update(slice);
        total += n as u64;
    }

    let d512 = h512.finalize();
    let d3: [u8; 64] = h3.finalize().into();
    let d256 = h256.finalize();
    let db3 = hb3.finalize();

    Ok(MultiDigest {
        bytes: total,
        sha512: hex::encode(d512),
        sha3_512: hex::encode(d3),
        sha256: hex::encode(d256),
        blake3: db3.to_hex().to_string(),
        cidv1: cidv1_from_sha3_512(&d3),
    })
}

/// Single-pass multi-hash over an in-memory slice (used in WASM & tests).
pub fn hash_bytes(data: &[u8]) -> MultiDigest {
    let d512 = Sha512::digest(data);
    let d3: [u8; 64] = Sha3_512::digest(data).into();
    let d256 = Sha256::digest(data);
    let db3 = blake3::hash(data);
    MultiDigest {
        bytes: data.len() as u64,
        sha512: hex::encode(d512),
        sha3_512: hex::encode(d3),
        sha256: hex::encode(d256),
        blake3: db3.to_hex().to_string(),
        cidv1: cidv1_from_sha3_512(&d3),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayloadEntry {
    pub path: String,
    pub bytes: u64,
    pub sha512: String,
    pub sha3_512: String,
    pub sha256: String,
    pub blake3: String,
    pub cidv1: String,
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

/// Format RFC 8493 `bagit.txt`.
pub fn format_bagit_txt() -> String {
    format!("BagIt-Version: {BAGIT_VERSION}\nTag-File-Character-Encoding: UTF-8\n")
}

/// Format RFC 8493 `bag-info.txt`.
pub fn format_bag_info(
    bagging_date: &str,
    payload_bytes: u64,
    payload_files: usize,
    merkle_root: &str,
    extra_tags: &[(String, String)],
) -> String {
    let mut out = String::new();
    out.push_str(&format!("Bagging-Date: {bagging_date}\n"));
    out.push_str(&format!("Payload-Oxum: {payload_bytes}.{payload_files}\n"));
    out.push_str(&format!(
        "Bag-Size: {:.2} MB\n",
        (payload_bytes as f64) / (1024.0 * 1024.0)
    ));
    out.push_str(&format!("Merkle-Root-SHA3-512: {merkle_root}\n"));
    out.push_str("Bag-Software-Agent: bagit-pq/0.1.0 (Rust RFC 8493 + NIST PQC)\n");
    for (k, v) in extra_tags {
        out.push_str(&format!("{k}: {v}\n"));
    }
    out
}

/// Format RFC 8493 manifest (`manifest-<alg>.txt` or `tagmanifest-<alg>.txt`).
pub fn format_manifest(entries: &[(String, String)]) -> String {
    let mut out = String::new();
    for (digest, path) in entries {
        out.push_str(&format!("{digest}  {path}\n"));
    }
    out
}

/// Parse RFC 8493 manifest lines (`<hex><whitespace><path>`).
pub fn parse_manifest(text: &str) -> Result<BTreeMap<String, String>, BagPqError> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let digest = parts
            .next()
            .ok_or_else(|| BagPqError::ManifestFormat(trimmed.to_string()))?
            .to_ascii_lowercase();
        let path = parts
            .next()
            .ok_or_else(|| BagPqError::ManifestFormat(trimmed.to_string()))?
            .trim_start();
        if digest.is_empty() || path.is_empty() {
            return Err(BagPqError::ManifestFormat(trimmed.to_string()));
        }
        map.insert(path.to_string(), digest);
    }
    Ok(map)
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
        assert!(d1.cidv1.starts_with('b'));
        let entries = vec![
            PayloadEntry {
                path: "data/a.bin".into(),
                bytes: d1.bytes,
                sha512: d1.sha512,
                sha3_512: d1.sha3_512,
                sha256: d1.sha256,
                blake3: d1.blake3,
                cidv1: d1.cidv1,
            },
            PayloadEntry {
                path: "data/b.bin".into(),
                bytes: d2.bytes,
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
}
