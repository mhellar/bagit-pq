use anyhow::{anyhow, bail, Context, Result};
use bagit_pq_core::{
    build_merkle_manifest, format_bag_info, format_bagit_txt, format_manifest, hash_reader,
    keygen, parse_manifest, sign_bytes, verify_bytes, HashAlg, MerkleManifest, PayloadEntry,
    PqcAlg, PqcKeypairFile, PqcPublicKeyFile, PqcSignatureFile,
};
use chrono::Utc;
use clap::{Parser, Subcommand};
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::Instant;
use walkdir::WalkDir;

#[derive(Parser)]
#[command(
    name = "bagit-pq",
    version,
    about = "Modern RFC 8493 BagIt in Rust with parallel 512-bit multi-hashing, SHA3-512 Merkle roots, CIDv1, and NIST FIPS 205/204 post-quantum signatures."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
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
    /// Package a directory into an RFC 8493 BagIt bag with multi-hash fixity & optional PQC signature
    Create {
        /// Target directory to bag in-place (moves files into data/ unless data/ already exists)
        dir: PathBuf,
        /// Comma-separated manifest hashes: sha512,sha3-512,sha256,blake3
        #[arg(long, default_value = "sha512,sha3-512,sha256")]
        hashes: String,
        /// Optional path to a PQC private keypair JSON (*.key.json) to sign pqc-merkle.json
        #[arg(long)]
        sign: Option<PathBuf>,
        /// Optional Source-Organization tag for bag-info.txt
        #[arg(long)]
        source_org: Option<String>,
        /// Optional Contact-Name tag for bag-info.txt
        #[arg(long)]
        contact_name: Option<String>,
        /// Optional Contact-Email tag for bag-info.txt
        #[arg(long)]
        contact_email: Option<String>,
        /// Optional External-Description tag for bag-info.txt
        #[arg(long)]
        description: Option<String>,
    },
    /// Verify RFC 8493 manifests, tagmanifests, Payload-Oxum, Merkle root, and PQC signature
    Verify {
        /// Path to BagIt directory
        dir: PathBuf,
        /// Optional out-of-band public key JSON (*.pub.json) to pin signer identity
        #[arg(long)]
        pubkey: Option<PathBuf>,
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

fn collect_files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in WalkDir::new(root).follow_links(false) {
        let entry = entry?;
        if entry.file_type().is_file() {
            files.push(entry.into_path());
        }
    }
    files.sort();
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
        // Skip existing BagIt tag files if re-bagging
        if name_str == "bagit.txt"
            || name_str == "bag-info.txt"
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
    hashes_str: &str,
    sign_key: Option<&Path>,
    source_org: Option<String>,
    contact_name: Option<String>,
    contact_email: Option<String>,
    description: Option<String>,
) -> Result<()> {
    if !dir.is_dir() {
        bail!("target is not a directory: {}", dir.display());
    }
    let algs: Vec<HashAlg> = hashes_str
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .map(HashAlg::parse)
        .collect::<Result<Vec<_>, _>>()?;
    if algs.is_empty() {
        bail!("at least one hash algorithm must be specified");
    }

    let t0 = Instant::now();
    let data_dir = move_into_data_if_needed(dir)?;
    let payload_paths = collect_files(&data_dir)?;

    // Parallel single-pass multi-hashing across all CPU cores
    let mut entries: Vec<PayloadEntry> = payload_paths
        .par_iter()
        .map(|full| -> Result<PayloadEntry> {
            let f = File::open(full).with_context(|| format!("opening {}", full.display()))?;
            let md = hash_reader(f)?;
            let rel = to_posix_rel(dir, full)?;
            Ok(PayloadEntry {
                path: rel,
                bytes: md.bytes,
                sha512: md.sha512,
                sha3_512: md.sha3_512,
                sha256: md.sha256,
                blake3: md.blake3,
                cidv1: md.cidv1,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let merkle = build_merkle_manifest(entries.clone())?;

    // Write RFC 8493 payload manifests
    let mut tag_files: Vec<String> = Vec::new();
    for alg in &algs {
        let lines: Vec<(String, String)> = entries
            .iter()
            .map(|e| {
                let h = match alg {
                    HashAlg::Sha512 => e.sha512.clone(),
                    HashAlg::Sha3_512 => e.sha3_512.clone(),
                    HashAlg::Sha256 => e.sha256.clone(),
                    HashAlg::Blake3 => e.blake3.clone(),
                };
                (h, e.path.clone())
            })
            .collect();
        let fname = format!("manifest-{}.txt", alg.as_bagit_name());
        fs::write(dir.join(&fname), format_manifest(&lines))?;
        tag_files.push(fname);
    }

    // Write pqc-merkle.json
    let merkle_json = serde_json::to_string_pretty(&merkle)? + "\n";
    fs::write(dir.join("pqc-merkle.json"), &merkle_json)?;
    tag_files.push("pqc-merkle.json".to_string());

    let mut extra_tags: Vec<(String, String)> = Vec::new();
    if let Some(v) = source_org {
        extra_tags.push(("Source-Organization".into(), v));
    }
    if let Some(v) = contact_name {
        extra_tags.push(("Contact-Name".into(), v));
    }
    if let Some(v) = contact_email {
        extra_tags.push(("Contact-Email".into(), v));
    }
    if let Some(v) = description {
        extra_tags.push(("External-Description".into(), v));
    }

    // Optional NIST FIPS 205 / FIPS 204 signing over pqc-merkle.json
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
        tag_files.push("pqc-signature.json".to_string());
        tag_files.push("pqc-pubkey.json".to_string());
        extra_tags.push(("Post-Quantum-Signature-Algorithm".into(), kp.standard));
        extra_tags.push(("Post-Quantum-PubKey-SHA512".into(), kp.public_key_sha512));
    }

    // Write bagit.txt and bag-info.txt
    let today = Utc::now().format("%Y-%m-%d").to_string();
    fs::write(dir.join("bagit.txt"), format_bagit_txt())?;
    tag_files.push("bagit.txt".to_string());

    let bag_info = format_bag_info(
        &today,
        merkle.payload_bytes,
        merkle.payload_files,
        &merkle.merkle_root_sha3_512,
        &extra_tags,
    );
    fs::write(dir.join("bag-info.txt"), bag_info)?;
    tag_files.push("bag-info.txt".to_string());
    tag_files.sort();

    // Compute tagmanifests covering all tag files
    let tag_hashes: Vec<(String, bagit_pq_core::MultiDigest)> = tag_files
        .iter()
        .map(|tf| -> Result<(String, bagit_pq_core::MultiDigest)> {
            let md = hash_reader(File::open(dir.join(tf))?)?;
            Ok((tf.clone(), md))
        })
        .collect::<Result<Vec<_>>>()?;

    for alg in &algs {
        let lines: Vec<(String, String)> = tag_hashes
            .iter()
            .map(|(tf, md)| (md.get(*alg).to_string(), tf.clone()))
            .collect();
        let fname = format!("tagmanifest-{}.txt", alg.as_bagit_name());
        fs::write(dir.join(&fname), format_manifest(&lines))?;
    }

    let elapsed = t0.elapsed();
    let mb = (merkle.payload_bytes as f64) / (1024.0 * 1024.0);
    println!(
        "Bag created in {:.2?} ({} files, {:.2} MB, {:.1} MB/s)",
        elapsed,
        merkle.payload_files,
        mb,
        if elapsed.as_secs_f64() > 0.0 {
            mb / elapsed.as_secs_f64()
        } else {
            0.0
        }
    );
    println!("  Payload-Oxum:        {}.{}", merkle.payload_bytes, merkle.payload_files);
    println!("  Merkle SHA3-512:     {}", merkle.merkle_root_sha3_512);
    if sign_key.is_some() {
        println!("  PQC Signature:       pqc-signature.json (verified ready)");
    }
    Ok(())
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
    found.sort_by_key(|(a, _)| a.as_bagit_name());
    Ok(found)
}

fn cmd_verify(dir: &Path, pubkey_override: Option<&Path>) -> Result<()> {
    let t0 = Instant::now();
    let bagit_txt = fs::read_to_string(dir.join("bagit.txt"))
        .context("missing bagit.txt — not a valid RFC 8493 BagIt directory")?;
    if !bagit_txt.contains("BagIt-Version:") {
        bail!("bagit.txt missing BagIt-Version");
    }

    let payload_manifests = find_manifests(dir, "manifest-")?;
    if payload_manifests.is_empty() {
        bail!("no manifest-*.txt files found");
    }

    let data_dir = dir.join("data");
    if !data_dir.is_dir() {
        bail!("missing data/ payload directory");
    }

    // Hash all files on disk once in parallel
    let disk_files = collect_files(&data_dir)?;
    let hashed: Vec<PayloadEntry> = disk_files
        .par_iter()
        .map(|full| -> Result<PayloadEntry> {
            let md = hash_reader(File::open(full)?)?;
            let rel = to_posix_rel(dir, full)?;
            Ok(PayloadEntry {
                path: rel,
                bytes: md.bytes,
                sha512: md.sha512,
                sha3_512: md.sha3_512,
                sha256: md.sha256,
                blake3: md.blake3,
                cidv1: md.cidv1,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    let by_path: BTreeMap<String, &PayloadEntry> =
        hashed.iter().map(|e| (e.path.clone(), e)).collect();

    let mut errors: Vec<String> = Vec::new();

    // 1. Check Payload-Oxum & declared PQC/Merkle metadata in bag-info.txt
    let mut info_merkle_root: Option<String> = None;
    let mut info_pqc_pubkey_sha512: Option<String> = None;
    if let Ok(info) = fs::read_to_string(dir.join("bag-info.txt")) {
        for line in info.lines() {
            if let Some(oxum) = line.strip_prefix("Payload-Oxum:") {
                let actual = format!(
                    "{}.{}",
                    hashed.iter().map(|e| e.bytes).sum::<u64>(),
                    hashed.len()
                );
                if oxum.trim() != actual {
                    errors.push(format!(
                        "Payload-Oxum mismatch: expected {}, got {}",
                        oxum.trim(),
                        actual
                    ));
                }
            } else if let Some(mr) = line.strip_prefix("Merkle-Root-SHA3-512:") {
                info_merkle_root = Some(mr.trim().to_ascii_lowercase());
            } else if let Some(pk) = line.strip_prefix("Post-Quantum-PubKey-SHA512:") {
                info_pqc_pubkey_sha512 = Some(pk.trim().to_ascii_lowercase());
            }
        }
    }

    // 2. Verify every payload manifest
    for (alg, mpath) in &payload_manifests {
        let map = parse_manifest(&fs::read_to_string(mpath)?)?;
        let manifest_keys: BTreeSet<&String> = map.keys().collect();
        let disk_keys: BTreeSet<&String> = by_path.keys().collect();
        for missing in manifest_keys.difference(&disk_keys) {
            errors.push(format!("MISSING ({}) {}", alg.as_bagit_name(), missing));
        }
        for extra in disk_keys.difference(&manifest_keys) {
            errors.push(format!("UNTRACKED ({}) {}", alg.as_bagit_name(), extra));
        }
        for (path, expected) in &map {
            if let Some(entry) = by_path.get(path) {
                let actual = match alg {
                    HashAlg::Sha512 => &entry.sha512,
                    HashAlg::Sha3_512 => &entry.sha3_512,
                    HashAlg::Sha256 => &entry.sha256,
                    HashAlg::Blake3 => &entry.blake3,
                };
                if actual != expected {
                    errors.push(format!("CORRUPT ({}) {}", alg.as_bagit_name(), path));
                }
            }
        }
    }

    // 3. Verify every tagmanifest
    let tag_manifests = find_manifests(dir, "tagmanifest-")?;
    for (alg, tmpath) in &tag_manifests {
        let map = parse_manifest(&fs::read_to_string(tmpath)?)?;
        for (rel, expected) in &map {
            let full = dir.join(rel);
            if !full.is_file() {
                errors.push(format!("MISSING TAG ({}) {}", alg.as_bagit_name(), rel));
                continue;
            }
            let md = hash_reader(File::open(&full)?)?;
            if md.get(*alg) != expected {
                errors.push(format!("TAMPERED TAG ({}) {}", alg.as_bagit_name(), rel));
            }
        }
    }

    // 4. Verify SHA3-512 Merkle root & NIST PQC signature (fail-closed against stripping)
    let recomputed = build_merkle_manifest(hashed.clone())?;
    let merkle_path = dir.join("pqc-merkle.json");
    let sig_path = dir.join("pqc-signature.json");
    let mut merkle_verified = false;
    let require_sig = pubkey_override.is_some() || info_pqc_pubkey_sha512.is_some();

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

        // 5. Verify NIST PQC signature (mandatory whenever --pubkey is pinned or bag-info declares a PQC key)
        if !sig_path.is_file() {
            if require_sig {
                errors.push(
                    "MISSING pqc-signature.json (signature stripped or absent while verification required)"
                        .to_string(),
                );
            }
        } else {
            let sig: PqcSignatureFile = serde_json::from_str(&fs::read_to_string(&sig_path)?)?;
            let mut alg_ok = true;
            let pinned_pk = if let Some(pk_path) = pubkey_override {
                let pf: PqcPublicKeyFile = serde_json::from_str(&fs::read_to_string(pk_path)?)?;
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

    if !errors.is_empty() {
        eprintln!("BAG VERIFICATION FAILED ({} issue(s)):", errors.len());
        for err in &errors {
            eprintln!("  ✗ {err}");
        }
        bail!("bag verification failed");
    }

    println!(
        "✓ BAG VALID in {:.2?} ({} payload files, {} payload manifest(s), {} tagmanifest(s){})",
        t0.elapsed(),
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

fn cmd_diff(dir: &Path) -> Result<()> {
    let payload_manifests = find_manifests(dir, "manifest-")?;
    let (alg, mpath) = payload_manifests
        .first()
        .ok_or_else(|| anyhow!("no manifest-*.txt found in {}", dir.display()))?;
    let expected = parse_manifest(&fs::read_to_string(mpath)?)?;
    let disk_files = collect_files(&dir.join("data"))?;

    let mut seen = BTreeSet::new();
    let mut modified = Vec::new();
    let mut untracked = Vec::new();

    for full in disk_files {
        let rel = to_posix_rel(dir, &full)?;
        seen.insert(rel.clone());
        match expected.get(&rel) {
            None => untracked.push(rel),
            Some(exp) => {
                let md = hash_reader(File::open(&full)?)?;
                if md.get(*alg) != exp {
                    modified.push(rel);
                }
            }
        }
    }
    let missing: Vec<&String> = expected.keys().filter(|k| !seen.contains(*k)).collect();

    if modified.is_empty() && missing.is_empty() && untracked.is_empty() {
        println!("CLEAN: 0 modified, 0 missing, 0 untracked ({})", alg.as_bagit_name());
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
    match cli.cmd {
        Commands::Keygen { alg, out } => cmd_keygen(&alg, &out),
        Commands::Create {
            dir,
            hashes,
            sign,
            source_org,
            contact_name,
            contact_email,
            description,
        } => cmd_create(
            &dir,
            &hashes,
            sign.as_deref(),
            source_org,
            contact_name,
            contact_email,
            description,
        ),
        Commands::Verify { dir, pubkey } => cmd_verify(&dir, pubkey.as_deref()),
        Commands::Diff { dir } => cmd_diff(&dir),
    }
}
