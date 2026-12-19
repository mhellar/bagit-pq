use crate::{
    sign_bytes, verify_bytes, BagPqError, PqcAlg, PqcKeypairFile, PqcPublicKeyFile,
    PqcSignatureFile,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

pub const CUSTODY_SCHEMA: &str = "bagit-pq.custody/v1";
pub const CUSTODY_CONTEXT: &str = "bagit-pq/custody/v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CustodySignPayload<'a> {
    context: &'a str,
    seq: usize,
    signed_file: &'a str,
    target_sha512: &'a str,
    prev_attestation_sha512: Option<&'a str>,
    signer: &'a str,
    role: &'a str,
    timestamp_utc: &'a str,
    note: &'a str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustodyAttestation {
    pub seq: usize,
    pub signed_file: String,
    pub target_sha512: String,
    pub prev_attestation_sha512: Option<String>,
    pub signer: String,
    pub role: String,
    pub timestamp_utc: String,
    pub note: String,
    pub algorithm: PqcAlg,
    pub standard: String,
    pub context: String,
    pub public_key_b64: String,
    pub public_key_sha512: String,
    pub signature_b64: String,
    pub signature_bytes: usize,
    pub attestation_sha512: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustodyChainFile {
    pub schema: String,
    pub merkle_root_sha3_512: String,
    pub target_file: String,
    pub target_sha512: String,
    pub attestations: Vec<CustodyAttestation>,
}

fn canonical_custody_bytes(
    seq: usize,
    signed_file: &str,
    target_sha512: &str,
    prev_attestation_sha512: Option<&str>,
    signer: &str,
    role: &str,
    timestamp_utc: &str,
    note: &str,
) -> Result<Vec<u8>, BagPqError> {
    let payload = CustodySignPayload {
        context: CUSTODY_CONTEXT,
        seq,
        signed_file,
        target_sha512,
        prev_attestation_sha512,
        signer,
        role,
        timestamp_utc,
        note,
    };
    Ok(serde_json::to_vec(&payload)?)
}

fn compute_attestation_sha512(canonical_msg: &[u8], sig_bytes: &[u8]) -> String {
    let mut h = Sha512::new();
    h.update(b"bagit-pq/custody-link/v1|");
    h.update(canonical_msg);
    h.update(b"|");
    h.update(sig_bytes);
    hex::encode(h.finalize())
}

/// Create or append a post-quantum chain-of-custody attestation to `pqc-custody.json`.
/// Each link cryptographically binds `pqc-merkle.json`, signer role/identity, UTC timestamp,
/// conservation note, and the SHA-512 hash of the previous attestation link.
pub fn append_custody_attestation(
    existing: Option<CustodyChainFile>,
    keypair: &PqcKeypairFile,
    merkle_bytes: &[u8],
    merkle_root_sha3_512: &str,
    signer: &str,
    role: &str,
    timestamp_utc: &str,
    note: &str,
) -> Result<CustodyChainFile, BagPqError> {
    let target_sha512 = hex::encode(Sha512::digest(merkle_bytes));

    let mut chain = match existing {
        Some(c) => {
            if c.schema != CUSTODY_SCHEMA {
                return Err(BagPqError::Decode(format!(
                    "unsupported custody schema: {}",
                    c.schema
                )));
            }
            if c.target_sha512 != target_sha512 || c.merkle_root_sha3_512 != merkle_root_sha3_512 {
                return Err(BagPqError::Crypto(
                    "existing pqc-custody.json does not match current pqc-merkle.json — refusing to append to mismatched bag".into(),
                ));
            }
            c
        }
        None => CustodyChainFile {
            schema: CUSTODY_SCHEMA.to_string(),
            merkle_root_sha3_512: merkle_root_sha3_512.to_string(),
            target_file: "pqc-merkle.json".to_string(),
            target_sha512: target_sha512.clone(),
            attestations: Vec::new(),
        },
    };

    let seq = chain.attestations.len() + 1;
    let prev = chain
        .attestations
        .last()
        .map(|a| a.attestation_sha512.as_str());

    let canonical = canonical_custody_bytes(
        seq,
        "pqc-merkle.json",
        &target_sha512,
        prev,
        signer.trim(),
        role.trim(),
        timestamp_utc.trim(),
        note.trim(),
    )?;

    let sig = sign_bytes(keypair, "pqc-custody-entry", &canonical)?;
    let sig_raw = B64
        .decode(&sig.signature_b64)
        .map_err(|e| BagPqError::Decode(e.to_string()))?;
    let att_sha512 = compute_attestation_sha512(&canonical, &sig_raw);

    chain.attestations.push(CustodyAttestation {
        seq,
        signed_file: "pqc-merkle.json".to_string(),
        target_sha512,
        prev_attestation_sha512: prev.map(str::to_string),
        signer: signer.trim().to_string(),
        role: role.trim().to_string(),
        timestamp_utc: timestamp_utc.trim().to_string(),
        note: note.trim().to_string(),
        algorithm: sig.algorithm,
        standard: sig.standard,
        context: CUSTODY_CONTEXT.to_string(),
        public_key_b64: sig.public_key_b64,
        public_key_sha512: sig.public_key_sha512,
        signature_b64: sig.signature_b64,
        signature_bytes: sig.signature_bytes,
        attestation_sha512: att_sha512,
    });

    Ok(chain)
}

/// Fail-closed verification of every link in `pqc-custody.json` against `pqc-merkle.json`
/// and optional required public keys (e.g. requiring both Artist Studio AND Museum Conservator).
pub fn verify_custody_chain(
    chain: &CustodyChainFile,
    merkle_bytes: &[u8],
    merkle_root_sha3_512: &str,
    required_pubkeys: &[PqcPublicKeyFile],
) -> Result<Vec<String>, BagPqError> {
    let mut errors = Vec::new();
    if chain.schema != CUSTODY_SCHEMA {
        errors.push(format!("CUSTODY SCHEMA UNSUPPORTED: {}", chain.schema));
        return Ok(errors);
    }
    if chain.attestations.is_empty() {
        errors.push("CUSTODY CHAIN EMPTY: pqc-custody.json contains 0 attestations".into());
        return Ok(errors);
    }
    let actual_target_sha512 = hex::encode(Sha512::digest(merkle_bytes));
    if chain.target_sha512 != actual_target_sha512 {
        errors.push(format!(
            "CUSTODY TARGET SHA-512 MISMATCH: recorded {}, actual {}",
            chain.target_sha512, actual_target_sha512
        ));
    }
    if chain.merkle_root_sha3_512 != merkle_root_sha3_512 {
        errors.push(format!(
            "CUSTODY MERKLE ROOT MISMATCH: recorded {}, recomputed {}",
            chain.merkle_root_sha3_512, merkle_root_sha3_512
        ));
    }

    let mut prev_sha512: Option<String> = None;
    let mut verified_keys: Vec<(PqcAlg, String, String)> = Vec::new();

    for (idx, att) in chain.attestations.iter().enumerate() {
        let expected_seq = idx + 1;
        if att.seq != expected_seq {
            errors.push(format!(
                "CUSTODY LINK #{expected_seq}: sequence number mismatch (got {})",
                att.seq
            ));
        }
        if att.target_sha512 != actual_target_sha512 {
            errors.push(format!(
                "CUSTODY LINK #{expected_seq} ({}): target_sha512 does not match pqc-merkle.json",
                att.signer
            ));
        }
        if att.prev_attestation_sha512 != prev_sha512 {
            errors.push(format!(
                "CUSTODY LINK #{expected_seq} ({}): broken prev_attestation_sha512 chain link",
                att.signer
            ));
        }

        let canonical = canonical_custody_bytes(
            att.seq,
            &att.signed_file,
            &att.target_sha512,
            att.prev_attestation_sha512.as_deref(),
            &att.signer,
            &att.role,
            &att.timestamp_utc,
            &att.note,
        )?;

        // Verify public key fingerprint matches public_key_b64
        let pk_raw = match B64.decode(&att.public_key_b64) {
            Ok(b) => b,
            Err(e) => {
                errors.push(format!(
                    "CUSTODY LINK #{expected_seq} ({}): invalid public_key_b64: {e}",
                    att.signer
                ));
                prev_sha512 = Some(att.attestation_sha512.clone());
                continue;
            }
        };
        let actual_pk_sha = hex::encode(Sha512::digest(&pk_raw));
        if actual_pk_sha != att.public_key_sha512 {
            errors.push(format!(
                "CUSTODY LINK #{expected_seq} ({}): public_key_sha512 mismatch",
                att.signer
            ));
        }

        let sig_wrapper = PqcSignatureFile {
            schema: "bagit-pq.signature/v1".to_string(),
            algorithm: att.algorithm,
            standard: att.standard.clone(),
            context: "bagit-pq/v1".to_string(),
            signed_file: "pqc-custody-entry".to_string(),
            signed_file_sha512: hex::encode(Sha512::digest(&canonical)),
            signed_file_sha3_512: String::new(),
            public_key_b64: att.public_key_b64.clone(),
            public_key_sha512: att.public_key_sha512.clone(),
            signature_b64: att.signature_b64.clone(),
            signature_bytes: att.signature_bytes,
        };

        let ok = verify_bytes(&sig_wrapper, &canonical, Some(&att.public_key_b64))?;
        if !ok {
            errors.push(format!(
                "CUSTODY LINK #{expected_seq} ({} / {}): PQC SIGNATURE INVALID ({})",
                att.signer, att.role, att.standard
            ));
        } else {
            verified_keys.push((
                att.algorithm,
                att.public_key_b64.clone(),
                att.public_key_sha512.clone(),
            ));
        }

        let sig_raw = B64
            .decode(&att.signature_b64)
            .map_err(|e| BagPqError::Decode(e.to_string()))?;
        let recomputed_att_sha = compute_attestation_sha512(&canonical, &sig_raw);
        if recomputed_att_sha != att.attestation_sha512 {
            errors.push(format!(
                "CUSTODY LINK #{expected_seq} ({}): attestation_sha512 tampered",
                att.signer
            ));
        }

        prev_sha512 = Some(att.attestation_sha512.clone());
    }

    // Fail-closed check: every required pubkey must have a verified attestation in the chain
    for req in required_pubkeys {
        let found = verified_keys
            .iter()
            .any(|(alg, pk_b64, _)| *alg == req.algorithm && pk_b64 == &req.public_key_b64);
        if !found {
            errors.push(format!(
                "REQUIRED CO-SIGNER MISSING: expected verified {:?} signature from pubkey sha512 {}…",
                req.algorithm,
                &req.public_key_sha512[..16.min(req.public_key_sha512.len())]
            ));
        }
    }

    Ok(errors)
}
