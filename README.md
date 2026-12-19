# bagit-pq

> **Status: In active development (`v0.4.0`)** — an open-source research tool and drop-in Rust + WebAssembly replacement for the Library of Congress's archived `bagit-python` client.

### Top Features
- **Full RFC 8493 + `bagit-python` parity:** Single zero-dependency binary (`~5–7 MB`, Windows / macOS ARM64 & Intel / Linux) supporting `--md5`, `--sha1`, `--sha256`, `--sha512`, `--sha3-512`, `--blake3`, `--processes`, all 11 standard `bag-info.txt` metadata flags + `--tag`, folded/repeated tags, percent-encoding, `validate --fast`, `validate --completeness-only`, `update`, `fetch`, `info [--json]`, parallel `diff`, and `--classic-only`.
- **Built-in NIST post-quantum keygen, fail-closed signing & multi-party chain of custody (`cosign`):** Pure-Rust **NIST FIPS 205 (`SLH-DSA-SHAKE-256s`)** & **NIST FIPS 204 (`ML-DSA-87`)** key generation (`keygen`), primary signing (`--sign`), hash-chained multi-party custody co-signatures (`cosign` → `pqc-custody.json`, e.g., Artist Studio + Museum Conservator + Registrar), and fail-closed verification (`--pubkey` & repeatable `--require-pubkey`) — zero OpenSSL/C runtime dependencies.
- **Built-in RFC 3161 trusted timestamps & RFC 4998 archival renewals (`timestamp`):** Pure-Rust ASN.1 DER SHA-512 timestamping (`--timestamp` / `timestamp --renew` via any TSA, defaulting to `https://freetsa.org/tsr`) with offline DER `TSTInfo` imprint & serial verification during `validate`.
- **Native Library of Congress PREMIS 3.0 XML export (`premis`):** Exports schema-aligned PREMIS 3.0 XML (`--verify` logs live fixity-check outcomes) covering multi-hash `<fixity>`, `CIDv1`, PQC signatures, custody co-signatures, RFC 3161 timestamps, and agents for Archivematica / Preservica / Fedora ingest.
- **High-throughput native hashing:** Zero-copy `mmap` (`memmap2` + `blake3::update_mmap_rayon`), recycled thread-local scratch buffers (`FILE_FLAG_SEQUENTIAL_SCAN`), barrier-free multi-algorithm parallelism, hardware assembly (`keccak-asm` + `sha2/asm`, including Apple Silicon `FEAT_SHA3` & ARMv8 Crypto), and largest-file-first (LPT) scheduling — reaching **`5.85–6.5 GB/s`** (`--blake3`), **`5.87 GB/s`** (medium-file `SHA-256`), **`1.04 GB/s`** (multi-file 3-hash + Merkle), and **`268–310 MB/s`** (single-file 4-hash + Merkle).
- **Zero-install WebAssembly studio & experimental `--gpu`:** Runs 100% locally in the browser with WASM SIMD128 ([live demo](https://hellarstudios.com/bagit-pq/)) plus an experimental cross-platform `wgpu` WGSL batched SHA-256 backend (Vulkan / DX12 / Metal) with NIST self-test and CPU fallback.

## Complete RFC 8493 + `bagit-python` Parity
- **All standard & legacy hashes in a single parallel disk read (`--processes N`):** `--md5`, `--sha1`, `--sha256`, `--sha512`, `--sha3-512`, `--blake3` (defaults to modern `sha512,sha3-512,sha256` on create; automatically verifies legacy `md5` / `sha1` bags from 2005–2020).
- **Full RFC 8493 BagIt 1.0 compliance:**
  - `bagit.txt` declaration validation (`BagIt-Version`, `Tag-File-Character-Encoding`)
  - `bag-info.txt` multi-line folded values, repeated tags, `Payload-Oxum`, `Bag-Size`, and all 11 standard `bagit-python` metadata flags (`--source-organization`, `--organization-address`, `--contact-name`, `--contact-phone`, `--contact-email`, `--external-description`, `--external-identifier`, `--bag-group-identifier`, `--bag-count`, `--internal-sender-identifier`, `--internal-sender-description`, plus repeatable `--tag "Key: Value"`)
  - RFC 8493 Section 2.1.3 percent-encoding/decoding (`%25`, `%0A`, `%0D`), UTF-8 BOM stripping, and GNU coreutils `*path` normalization
  - `tagmanifest-*.txt` generation & verification covering all tag files
  - **Holey bag (`fetch.txt`)** generation & validation (`bagit-pq fetch`)
  - **Fast (`--fast`)** `Payload-Oxum` validation & **Completeness (`--completeness-only`)** validation without re-hashing multi-GB masters
  - **In-place bag updates (`bagit-pq update`)** equivalent to `bagit.py --save`
  - **`--classic-only`** mode when you want a pure classic RFC 8493 bag with no `pqc-*` tag files
- **Pure-Rust NIST Post-Quantum Signatures (zero OpenSSL/C dependencies):**
  - **NIST FIPS 205 (`SLH-DSA-SHAKE-256s`)** — stateless hash-based signatures (Level 5 / 256-bit PQ security, chosen with long horizons in mind)
  - **NIST FIPS 204 (`ML-DSA-87`)** — module-lattice signatures (Level 5 / 256-bit PQ security, fast in native & browser)
  - **Fail-closed verification:** passing `--pubkey` (or declaring `Post-Quantum-PubKey-SHA512` in `bag-info.txt`) rejects stripped signatures, stripped Merkle manifests, wrong keys, and algorithm mismatches.
- **Cross-platform Experimental GPU Compute (`--gpu`):** Built-in `wgpu` WGSL compute shader (works across **Vulkan, DX12, and Metal** — zero CUDA required) for batched SHA-256 hashing of large multi-file collections, with a NIST FIPS 180-4 self-test on startup and automatic CPU `rayon` fallback. See the honest benchmark table below before using `--gpu`.
- **WebAssembly (`wasm32`) Browser Studio (`web/index.html`):** Run the exact same Rust core 100% locally in Chrome/Firefox/Safari — files never leave the user's machine.

## Honest Technical Positioning & Benchmarks
- **Why explore this now?** TLS/SSL is where post-quantum migration is most urgent for *confidentiality* ("harvest now, decrypt later"), whereas archives have a different problem with a much longer clock: museum accession packages and artist archives need fixity and authenticity proofs that remain verifiable for decades. Adding an extra `SHA-512` / `SHA3-512` manifest and an optional NIST FIPS 205 (`SLH-DSA`) / FIPS 204 (`ML-DSA`) signature layer costs almost nothing, stays 100% backward-compatible with classic RFC 8493 tooling, and lets the preservation field test post-quantum provenance and long-term key stewardship (out-of-band public key fingerprints, re-signing, RFC 3161 timestamps) early.
- **Hashes vs. Signatures:** Cryptographic hash functions (`SHA-256`, `SHA-512`, `SHA3-512`, `BLAKE3`) are **quantum-resistant**, not "post-quantum" in the asymmetric sense — `SHA-256` retains ~128-bit preimage security against Grover's algorithm and is not considered broken. Including `SHA-512` and `SHA3-512` adds ~256-bit quantum preimage margin and algorithmic diversity (SHA-2 + Keccak) in case any future cryptanalytic break affects one family. Standard RFC 8493 BagIt provides fixity only; the actual **post-quantum cryptography** in `bagit-pq` is its optional **digital signature layer** (**NIST FIPS 205 `SLH-DSA`** & **NIST FIPS 204 `ML-DSA`**), offering an alternative to external GPG/RSA/ECDSA detached signing that Shor's algorithm would break.

### Benchmarks (`v0.3.3`)
*Measured on Windows 11, Intel i7-11700K (16 threads, SHA-NI) + NVIDIA RTX 3070 (Vulkan), NVMe SSD with **warm OS page cache** to isolate hashing and syscall overhead. Cold HDD, LTO staging, or 10GbE NAS ingest will be storage-bound.*

| Workload | CPU (`rayon` + `mmap` + asm) | Experimental `--gpu` (Vulkan) |
| :--- | :--- | :--- |
| **1 × 512 MB** (`--blake3` classic) | **`85.4 ms` (`5.85 GB/s`)** create / **`76.7 ms` (`6.5 GB/s`)** validate | — |
| **1 × 512 MB** (`--sha256` / `--sha512`) | **`436.7 ms` (`1.14 GB/s`)** / **`975.1 ms` (`525 MB/s`)** | — |
| **1 × 512 MB** (4-hash: `sha512 + sha3-512 + sha256 + blake3` + Merkle) | **`1.91–2.22 s` (`231–268 MB/s`)** portable · **`1.65 s` (`310 MB/s`)** with `target-cpu=native` (AVX-512VL) | — |
| **500 × 512 KB** (`250 MB`, `SHA-256` / 3-hash + Merkle) | **`42.6 ms` (`5.87 GB/s`)** / **`239.6 ms` (`1.04 GB/s`)** | — |
| **200 × 2 MB DPX** (`400 MB`, `SHA-256`) | **`184.3 ms` (`2.12 GB/s`)** | `1.68 s` total (`546.5 ms` GPU dispatch) |
| **2,000 × 64 KB** (`125 MB`, `SHA-256` validate) | **`120.4 ms` (`1.04 GB/s`)** | `988 ms` total (`~78 ms` / `1.6 GB/s` PCIe-bound dispatch) |

**Bottom line:** On modern CPUs with hardware SHA extensions (Intel/AMD SHA-NI, Apple Silicon ARMv8 Crypto / `FEAT_SHA3`), default **CPU** beats `--gpu` across nearly all workloads because Vulkan GPU hashing is PCIe-upload-bound. Keep `--gpu` as an experimental cross-platform WGSL compute backend (primarily useful for research or older non-SHA-NI CPUs paired with a discrete GPU). On AVX-512 workstations, compiling locally with `RUSTFLAGS="-C target-cpu=native" cargo build --release -p bagit-pq-cli` unlocks AVX-512VL `SHA3-512` (~35% faster single-file multi-hash).

## CLI Quickstart
```bash
# 1. Generate a NIST FIPS 205 (SLH-DSA-SHAKE-256s) or FIPS 204 (ML-DSA-87) keypair
bagit-pq keygen --alg slh-dsa-shake-256s --out ./keys/studio

# 2. Bag a directory (classic bagit-python flags + modern PQC)
bagit-pq create ./artwork_master \
  --processes 8 \
  --sha512 --sha3-512 --sha256 \
  --sign ./keys/studio.key.json \
  --source-organization "Hellar Studios LLC" \
  --contact-name "Mark Hellar" \
  --external-description "Master exhibition files"

# 3. Validate (full cryptographic + fail-closed PQC check)
bagit-pq validate ./artwork_master --pubkey ./keys/studio.pub.json

# 4. Fast, completeness & GPU-accelerated validation modes
bagit-pq validate --fast ./artwork_master
bagit-pq validate --completeness-only ./artwork_master
bagit-pq --gpu create --classic-only --sha256 ./dpx_sequence   # WGSL GPU batch SHA-256
bagit-pq --gpu validate ./dpx_sequence                         # verify on DX12 / Vulkan / Metal GPU

# 5. Update metadata / re-bag in place (bagit.py --save)
bagit-pq update ./artwork_master --contact-email "mark@hellarstudios.com" --sign ./keys/studio.key.json

# 6. Multi-party chain-of-custody co-signing, RFC 3161 timestamps, and PREMIS 3.0 XML export
bagit-pq cosign ./artwork_master \
  --sign ./keys/museum.key.json \
  --signer "Example Museum TBM Conservation" \
  --role "Museum Conservator" \
  --note "Accessioned & verified on ingest" \
  --timestamp

bagit-pq validate ./artwork_master \
  --require-pubkey ./keys/studio.pub.json \
  --require-pubkey ./keys/museum.pub.json

bagit-pq timestamp ./artwork_master --renew     # RFC 4998-style archival renewal token
bagit-pq premis ./artwork_master --verify       # exports Library of Congress PREMIS 3.0 premis.xml

# 7. Holey bags (fetch.txt), bag inspection, and fixity diff
bagit-pq fetch ./artwork_master --generate https://archive.example.org/bags/001
bagit-pq info ./artwork_master --json
bagit-pq diff ./artwork_master
```

## Signing a Bag & Sharing Keys (Guide for Conservators & Archivists)

Standard BagIt (`manifest-*.txt`) proves **fixity** — that files haven't changed since the manifest was written. Adding a post-quantum signature adds **authenticity** — proving *who* sealed the package (e.g., an artist's studio at acquisition, or a museum conservation lab at ingest) and ensuring neither the files nor the manifests were silently replaced later.

### 1. Create a Studio or Institutional Keypair (One-Time Setup)
```bash
bagit-pq keygen --alg slh-dsa-shake-256s --out ./offline-keys/museum-tbm
```
This writes two files and prints a `Public Key SHA-512` fingerprint:
- **`museum-tbm.key.json` (PRIVATE KEY — keep offline):** Treat this like the vault key. Store it on an encrypted offline drive or institutional vault/password manager. **Never** copy it inside a bag, email it, or commit it to Git.
- **`museum-tbm.pub.json` (PUBLIC KEY — safe to share widely):** Anyone can use this file to verify bags you signed, and no one can use it to forge signatures.

**Choosing an algorithm:**
- **`slh-dsa-shake-256s` (NIST FIPS 205, default):** Hash-based, minimal cryptographic assumptions — the most conservative choice for long-horizon accession archives (`~2–3 s` to sign, `29.8 KB` signature).
- **`ml-dsa-87` (NIST FIPS 204):** Lattice-based, very fast (`~15 ms`, `4.6 KB` signature) — well suited to high-volume ingest or in-browser signing.

### 2. Sign a Bag at Ingest or Loan Transfer
```bash
bagit-pq create ./2026-042_artwork_master \
  --sign ./offline-keys/museum-tbm.key.json \
  --source-organization "Example Museum — Time-Based Media Conservation" \
  --contact-name "Conservation Lab" \
  --external-identifier "ACC-2026.042"
```
This creates standard RFC 8493 manifests (`manifest-sha512.txt`, `manifest-sha3-512.txt`, `manifest-sha256.txt`) alongside three tag files:
- `pqc-merkle.json` — deterministic `SHA3-512` Merkle tree covering every payload file and its digests.
- `pqc-signature.json` — the FIPS 205 or FIPS 204 signature over `pqc-merkle.json`.
- `pqc-pubkey.json` — a reference copy of the public key (and its fingerprint recorded in `bag-info.txt`).

Classic BagIt tools that don't know about `bagit-pq` can still read and validate the standard manifests without issue.

### 3. Share the Public Key Out-of-Band (Critical Step)
A signature verified *only* against the `pqc-pubkey.json` sitting inside the same bag proves internal consistency, **not** signer identity — because someone who alters the drive or storage server could swap both the files and the bundled public key.

To anchor identity, deliver or publish the **public key (`*.pub.json`)** or its **`Public Key SHA-512` fingerprint** on a channel separate from the bag itself:
- **Collection Management System & Dossier:** Record the signer's `Public Key SHA-512` fingerprint (and attach `*.pub.json`) inside TMS, EmbARK, ArchivesSpace, or the signed acquisition / loan agreement PDF.
- **Artist-to-Museum Transfers:** Ship the hard drive with the signed bag, and send `artist-studio.pub.json` (or its SHA-512 fingerprint) separately via email, conservation intake form, or the artist's official website.
- **Institutional Registry:** Publish your department's current and retired `*.pub.json` files on an official museum webpage or institutional GitHub repository so future conservators and borrowers can cross-check them decades later.

### 4. Verify a Received Bag & Co-Sign Chain of Custody (Fail-Closed)
Always pass `--pubkey` (for the primary signature) and/or repeatable `--require-pubkey` (for multi-party custody co-signatures) pointing to your **independently obtained** copies of the signers' public keys:
```bash
# Museum conservator co-signs upon accession & appends an RFC 3161 trusted timestamp
bagit-pq cosign ./2026-042_artwork_master \
  --sign ./offline-keys/museum-tbm.key.json \
  --signer "Example Museum TBM Conservation" \
  --role "Museum Conservator" \
  --note "Accessioned and verified on ingest" \
  --timestamp

# Fail-closed check requiring BOTH the artist studio AND museum conservator signatures + offline RFC 3161 check
bagit-pq validate ./2026-042_artwork_master \
  --require-pubkey ./trusted-keys/artist-studio.pub.json \
  --require-pubkey ./trusted-keys/museum-tbm.pub.json

# Export a Library of Congress PREMIS 3.0 XML record for Archivematica / Preservica / dossier
bagit-pq premis ./2026-042_artwork_master --verify --out ./2026-042_premis.xml
```
With `--pubkey` / `--require-pubkey` pinned, validation is **fail-closed** — it rejects modified payload files, tampered tag files, broken custody links, tampered RFC 3161 tokens, swapped keys, algorithm mismatches, or an attacker stripping `pqc-signature.json`, `pqc-custody.json`, or `pqc-merkle.json`.

### 5. Long-Term Stewardship Notes
- **Proving *when* a bag was signed (built-in RFC 3161 + renewals):** Pass `--timestamp` on `create` / `cosign` (or run `bagit-pq timestamp ./bag`) to record a signed **RFC 3161 `.tsr`** token alongside `pqc-timestamp.json`. Years later — before a TSA certificate expires — run `bagit-pq timestamp ./bag --renew` to chain a new RFC 3161 token over `pqc-merkle.json` + the previous `.tsr` (RFC 4998 archival renewal pattern).
- **Keep retired public keys forever:** When a lab rotates signing keys (e.g., staff turnover or new institutional policy), archive the old `*.pub.json` permanently in your CMS/registry. Future conservators only ever need the old **public** key — never the retired private key — to verify historical bags.

## License
Dual-licensed under **MIT OR Apache-2.0**.
