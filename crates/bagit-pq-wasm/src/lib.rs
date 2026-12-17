use bagit_pq_core::{
    build_merkle_manifest, format_bag_info, format_bagit_txt, format_manifest, hash_bytes, keygen,
    parse_bag_info, parse_bagit_txt, parse_fetch_txt, parse_manifest, sign_bytes, verify_bytes,
    PayloadEntry, PqcAlg, PqcKeypairFile, PqcSignatureFile,
};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn version() -> String {
    format!("bagit-pq-wasm {}", env!("CARGO_PKG_VERSION"))
}

/// Compute MD5, SHA-1, SHA-256, SHA-512, SHA3-512, BLAKE3, and CIDv1 in a single WASM pass.
#[wasm_bindgen]
pub fn hash_bytes_json(data: &[u8]) -> Result<String, JsValue> {
    let md = hash_bytes(data);
    serde_json::to_string(&md).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Build a deterministic SHA3-512 Merkle manifest JSON from a JSON array of PayloadEntry objects.
#[wasm_bindgen]
pub fn build_merkle_json(entries_json: &str) -> Result<String, JsValue> {
    let entries: Vec<PayloadEntry> =
        serde_json::from_str(entries_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let merkle = build_merkle_manifest(entries).map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string_pretty(&merkle).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Generate a NIST FIPS 205 (slh-dsa-shake-256s) or FIPS 204 (ml-dsa-87) keypair in the browser.
#[wasm_bindgen]
pub fn keygen_pqc_json(alg: &str) -> Result<String, JsValue> {
    let a = PqcAlg::parse(alg).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let (kp, _) = keygen(a).map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string_pretty(&kp).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Sign arbitrary bytes (e.g. pqc-merkle.json) with a PQC keypair JSON in the browser.
#[wasm_bindgen]
pub fn sign_pqc_json(
    keypair_json: &str,
    signed_file: &str,
    message: &[u8],
) -> Result<String, JsValue> {
    let kp: PqcKeypairFile =
        serde_json::from_str(keypair_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let sig = sign_bytes(&kp, signed_file, message)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string_pretty(&sig).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Verify a PQC signature JSON against message bytes and optional pinned base64 public key.
#[wasm_bindgen]
pub fn verify_pqc(
    sig_json: &str,
    message: &[u8],
    expected_pubkey_b64: Option<String>,
) -> Result<bool, JsValue> {
    let sig: PqcSignatureFile =
        serde_json::from_str(sig_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
    verify_bytes(&sig, message, expected_pubkey_b64.as_deref())
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Generate RFC 8493 bagit.txt + bag-info.txt + manifest texts (incl. legacy MD5/SHA-1) from entries JSON.
#[wasm_bindgen]
pub fn build_bag_files_json(
    entries_json: &str,
    bagging_date: &str,
    source_org: &str,
) -> Result<String, JsValue> {
    let entries: Vec<PayloadEntry> =
        serde_json::from_str(entries_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let merkle = build_merkle_manifest(entries).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let mut extra = Vec::new();
    if !source_org.trim().is_empty() {
        extra.push(("Source-Organization".to_string(), source_org.trim().to_string()));
    }
    let m512: Vec<(String, String)> = merkle.entries.iter().map(|e| (e.sha512.clone(), e.path.clone())).collect();
    let m3: Vec<(String, String)> = merkle.entries.iter().map(|e| (e.sha3_512.clone(), e.path.clone())).collect();
    let m256: Vec<(String, String)> = merkle.entries.iter().map(|e| (e.sha256.clone(), e.path.clone())).collect();
    let mb3: Vec<(String, String)> = merkle.entries.iter().map(|e| (e.blake3.clone(), e.path.clone())).collect();
    let mmd5: Vec<(String, String)> = merkle.entries.iter().map(|e| (e.md5.clone(), e.path.clone())).collect();
    let msha1: Vec<(String, String)> = merkle.entries.iter().map(|e| (e.sha1.clone(), e.path.clone())).collect();

    let out = serde_json::json!({
        "bagit.txt": format_bagit_txt(),
        "bag-info.txt": format_bag_info(bagging_date, merkle.payload_bytes, merkle.payload_files, &merkle.merkle_root_sha3_512, &extra),
        "manifest-sha512.txt": format_manifest(&m512),
        "manifest-sha3-512.txt": format_manifest(&m3),
        "manifest-sha256.txt": format_manifest(&m256),
        "manifest-blake3.txt": format_manifest(&mb3),
        "manifest-md5.txt": format_manifest(&mmd5),
        "manifest-sha1.txt": format_manifest(&msha1),
        "pqc-merkle.json": serde_json::to_string_pretty(&merkle).unwrap_or_default() + "\n",
        "merkle_root_sha3_512": merkle.merkle_root_sha3_512,
        "payload_files": merkle.payload_files,
        "payload_bytes": merkle.payload_bytes,
    });
    serde_json::to_string(&out).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Parse an RFC 8493 manifest-*.txt string into a JSON map { path: hex_digest }.
#[wasm_bindgen]
pub fn parse_manifest_json(manifest_text: &str) -> Result<String, JsValue> {
    let map = parse_manifest(manifest_text).map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&map).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Parse RFC 8493 bagit.txt into JSON { version, encoding }.
#[wasm_bindgen]
pub fn parse_bagit_txt_json(text: &str) -> Result<String, JsValue> {
    let decl = parse_bagit_txt(text).map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&decl).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Parse RFC 8493 folded bag-info.txt into a JSON array of [key, value] pairs.
#[wasm_bindgen]
pub fn parse_bag_info_json(text: &str) -> Result<String, JsValue> {
    let pairs = parse_bag_info(text).map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&pairs).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Parse RFC 8493 fetch.txt into JSON array of { url, length, path }.
#[wasm_bindgen]
pub fn parse_fetch_txt_json(text: &str) -> Result<String, JsValue> {
    let entries = parse_fetch_txt(text).map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&entries).map_err(|e| JsValue::from_str(&e.to_string()))
}
