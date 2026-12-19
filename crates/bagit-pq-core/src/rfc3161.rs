use crate::BagPqError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

pub const TIMESTAMP_SCHEMA: &str = "bagit-pq.timestamp/v1";
pub const DEFAULT_TSA_URL: &str = "https://freetsa.org/tsr";

/// DER-encoded OID for SHA-512: 2.16.840.1.101.3.4.2.3
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
/// DER-encoded OID for id-ct-TSTInfo: 1.2.840.113549.1.9.16.1.4
const OID_TST_INFO: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x04];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimestampRecord {
    pub seq: usize,
    pub kind: String, // "initial" or "renewal"
    pub tsa_url: String,
    pub hash_algorithm: String, // "sha512"
    pub target_file: String,
    pub message_imprint_sha512: String,
    pub tsq_file: String,
    pub tsr_file: String,
    pub tsr_bytes: usize,
    pub tsr_sha512: String,
    pub serial_hex: String,
    pub gen_time_utc: String,
    pub recorded_at_utc: String,
    pub prev_tsr_sha512: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimestampManifestFile {
    pub schema: String,
    pub target_file: String,
    pub records: Vec<TimestampRecord>,
}

#[derive(Debug, Clone)]
pub struct ParsedTsrInfo {
    pub status: u64,
    pub serial_hex: String,
    pub gen_time_utc: String,
    pub imprint_sha512_hex: String,
}

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 5);
    out.push(tag);
    der_len(value.len(), &mut out);
    out.extend_from_slice(value);
    out
}

/// Build an RFC 3161 DER-encoded `TimeStampReq` using SHA-512 with `certReq = TRUE`.
pub fn build_tsq_sha512(digest_sha512: &[u8; 64], nonce: u64) -> Vec<u8> {
    // version INTEGER 1
    let version = der_tlv(0x02, &[0x01]);

    // AlgorithmIdentifier ::= SEQUENCE { algorithm OID_SHA512, parameters NULL }
    let mut alg_inner = der_tlv(0x06, OID_SHA512);
    alg_inner.extend_from_slice(&[0x05, 0x00]); // NULL
    let alg_id = der_tlv(0x30, &alg_inner);

    // MessageImprint ::= SEQUENCE { hashAlgorithm AlgorithmIdentifier, hashedMessage OCTET STRING }
    let mut mi_inner = alg_id;
    mi_inner.extend_from_slice(&der_tlv(0x04, digest_sha512));
    let message_imprint = der_tlv(0x30, &mi_inner);

    // nonce INTEGER (positive big-endian, prefix 0x00 if MSB set)
    let raw_nonce = nonce.to_be_bytes();
    let first_nz = raw_nonce.iter().position(|&b| b != 0).unwrap_or(7);
    let mut nonce_bytes = Vec::with_capacity(9);
    if raw_nonce[first_nz] & 0x80 != 0 {
        nonce_bytes.push(0x00);
    }
    nonce_bytes.extend_from_slice(&raw_nonce[first_nz..]);
    let nonce_tlv = der_tlv(0x02, &nonce_bytes);

    // certReq BOOLEAN TRUE
    let cert_req = vec![0x01, 0x01, 0xFF];

    let mut req_inner = Vec::with_capacity(128);
    req_inner.extend_from_slice(&version);
    req_inner.extend_from_slice(&message_imprint);
    req_inner.extend_from_slice(&nonce_tlv);
    req_inner.extend_from_slice(&cert_req);
    der_tlv(0x30, &req_inner)
}

/// Compute the RFC 4998-style renewal digest binding `pqc-merkle.json` + previous `.tsr` bytes.
pub fn compute_renewal_imprint_sha512(merkle_bytes: &[u8], prev_tsr_bytes: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(merkle_bytes);
    h.update(prev_tsr_bytes);
    h.finalize().into()
}

/// Parse one ASN.1 DER TLV returning `(tag, value_slice, rest_slice)`.
fn parse_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), BagPqError> {
    if input.len() < 2 {
        return Err(BagPqError::Decode("truncated DER TLV".into()));
    }
    let tag = input[0];
    let len_byte = input[1];
    let (val_len, header_len) = if len_byte < 0x80 {
        (len_byte as usize, 2usize)
    } else if len_byte == 0x80 {
        return Err(BagPqError::Decode(
            "indefinite-length BER not supported in DER".into(),
        ));
    } else {
        let num_bytes = (len_byte & 0x7F) as usize;
        if num_bytes > 4 || input.len() < 2 + num_bytes {
            return Err(BagPqError::Decode("invalid DER length".into()));
        }
        let mut l = 0usize;
        for &b in &input[2..2 + num_bytes] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + num_bytes)
    };
    if input.len() < header_len + val_len {
        return Err(BagPqError::Decode("DER value exceeds buffer".into()));
    }
    let val = &input[header_len..header_len + val_len];
    let rest = &input[header_len + val_len..];
    Ok((tag, val, rest))
}

fn format_generalized_time(raw: &str) -> String {
    // e.g. "20261218215810Z" or "20261218215810.123Z" -> "2026-12-18T21:58:10Z"
    let clean = raw.trim();
    if clean.len() >= 14 && clean.is_ascii() {
        let base = format!(
            "{}-{}-{}T{}:{}:{}",
            &clean[0..4],
            &clean[4..6],
            &clean[6..8],
            &clean[8..10],
            &clean[10..12],
            &clean[12..14]
        );
        let tail = &clean[14..];
        format!("{base}{tail}")
    } else {
        clean.to_string()
    }
}

/// Recursively locate `EncapsulatedContentInfo` with `id-ct-TSTInfo` OID inside CMS `SignedData`.
fn find_tst_info_octets(der: &[u8]) -> Option<&[u8]> {
    let mut cur = der;
    while !cur.is_empty() {
        let Ok((tag, val, rest)) = parse_tlv(cur) else {
            return None;
        };
        if tag == 0x30 {
            // Check if this SEQUENCE starts with OID_TST_INFO followed by [0] EXPLICIT OCTET STRING
            if let Ok((t1, oid_val, after_oid)) = parse_tlv(val) {
                if t1 == 0x06 && oid_val == OID_TST_INFO {
                    if let Ok((t2, ctx_val, _)) = parse_tlv(after_oid) {
                        if t2 == 0xA0 {
                            if let Ok((t3, octets, _)) = parse_tlv(ctx_val) {
                                if t3 == 0x04 {
                                    return Some(octets);
                                }
                            }
                        }
                    }
                }
            }
            if let Some(found) = find_tst_info_octets(val) {
                return Some(found);
            }
        } else if (tag & 0x20) != 0 {
            // Constructed tag ([0], SET, etc.)
            if let Some(found) = find_tst_info_octets(val) {
                return Some(found);
            }
        }
        cur = rest;
    }
    None
}

/// Parse and verify an RFC 3161 DER `TimeStampResp` offline:
/// checks `PKIStatus` == granted (`0` or `1`), extracts `TSTInfo`, verifies the embedded
/// `SHA-512` `messageImprint` matches `expected_sha512` byte-for-byte, and returns serial + `genTime`.
pub fn verify_tsr_imprint(
    tsr_der: &[u8],
    expected_sha512: &[u8; 64],
) -> Result<ParsedTsrInfo, BagPqError> {
    let (top_tag, top_val, _) = parse_tlv(tsr_der)?;
    if top_tag != 0x30 {
        return Err(BagPqError::Decode(
            "RFC 3161 response is not an ASN.1 SEQUENCE".into(),
        ));
    }

    // 1. PKIStatusInfo ::= SEQUENCE { status INTEGER, ... }
    let (st_seq_tag, st_seq_val, after_status) = parse_tlv(top_val)?;
    if st_seq_tag != 0x30 {
        return Err(BagPqError::Decode("missing PKIStatusInfo SEQUENCE".into()));
    }
    let (st_int_tag, st_int_val, _) = parse_tlv(st_seq_val)?;
    if st_int_tag != 0x02 || st_int_val.is_empty() || st_int_val.len() > 8 {
        return Err(BagPqError::Decode("invalid PKIStatus INTEGER".into()));
    }
    let mut status = 0u64;
    for &b in st_int_val {
        status = (status << 8) | (b as u64);
    }
    if status != 0 && status != 1 {
        return Err(BagPqError::Crypto(format!(
            "TSA rejected timestamp request (PKIStatus={status})"
        )));
    }

    // 2. Locate TSTInfo OCTET STRING inside TimeStampToken (CMS SignedData)
    let tst_octets = find_tst_info_octets(after_status)
        .ok_or_else(|| BagPqError::Decode("missing id-ct-TSTInfo inside TimeStampToken".into()))?;

    // 3. Parse TSTInfo ::= SEQUENCE { version, policy, messageImprint, serialNumber, genTime, ... }
    let (tst_tag, tst_val, _) = parse_tlv(tst_octets)?;
    if tst_tag != 0x30 {
        return Err(BagPqError::Decode("TSTInfo is not a SEQUENCE".into()));
    }
    let (v_tag, _, rest) = parse_tlv(tst_val)?;
    if v_tag != 0x02 {
        return Err(BagPqError::Decode("TSTInfo missing version INTEGER".into()));
    }
    let (pol_tag, _, rest) = parse_tlv(rest)?;
    if pol_tag != 0x06 {
        return Err(BagPqError::Decode("TSTInfo missing policy OID".into()));
    }
    let (mi_tag, mi_val, rest) = parse_tlv(rest)?;
    if mi_tag != 0x30 {
        return Err(BagPqError::Decode(
            "TSTInfo missing messageImprint SEQUENCE".into(),
        ));
    }

    // Parse messageImprint: AlgorithmIdentifier + OCTET STRING
    let (alg_tag, alg_val, after_alg) = parse_tlv(mi_val)?;
    if alg_tag != 0x30 {
        return Err(BagPqError::Decode(
            "messageImprint missing AlgorithmIdentifier".into(),
        ));
    }
    let (oid_tag, oid_val, _) = parse_tlv(alg_val)?;
    if oid_tag != 0x06 || oid_val != OID_SHA512 {
        return Err(BagPqError::Crypto(
            "RFC 3161 messageImprint algorithm is not SHA-512".into(),
        ));
    }
    let (hash_tag, hash_val, _) = parse_tlv(after_alg)?;
    if hash_tag != 0x04 || hash_val.len() != 64 {
        return Err(BagPqError::Crypto(
            "RFC 3161 messageImprint hashedMessage is not 64 bytes".into(),
        ));
    }
    if hash_val != expected_sha512 {
        return Err(BagPqError::Crypto(format!(
            "RFC 3161 SHA-512 imprint mismatch: token has {}, expected {}",
            hex::encode(hash_val),
            hex::encode(expected_sha512)
        )));
    }

    // serialNumber INTEGER
    let (ser_tag, ser_val, rest) = parse_tlv(rest)?;
    if ser_tag != 0x02 {
        return Err(BagPqError::Decode(
            "TSTInfo missing serialNumber INTEGER".into(),
        ));
    }
    let serial_hex = format!("0x{}", hex::encode_upper(ser_val));

    // genTime GeneralizedTime (tag 0x18)
    let (gt_tag, gt_val, _) = parse_tlv(rest)?;
    if gt_tag != 0x18 {
        return Err(BagPqError::Decode(
            "TSTInfo missing genTime GeneralizedTime".into(),
        ));
    }
    let gt_str = std::str::from_utf8(gt_val)
        .map_err(|e| BagPqError::Decode(format!("invalid genTime UTF-8: {e}")))?;

    Ok(ParsedTsrInfo {
        status,
        serial_hex,
        gen_time_utc: format_generalized_time(gt_str),
        imprint_sha512_hex: hex::encode(hash_val),
    })
}
