# bagit-pq

> **Status: In active development (`v0.3.2`)** — an open-source research tool and drop-in Rust + WebAssembly replacement for the Library of Congress's archived `bagit-python` client.

### Top Features
- **Full RFC 8493 + `bagit-python` parity:** Single zero-dependency binary (`~5 MB`, Windows / macOS ARM64 & Intel / Linux) supporting `--md5`, `--sha1`, `--sha256`, `--sha512`, `--sha3-512`, `--blake3`, `--processes`, all 11 standard `bag-info.txt` metadata flags + `--tag`, folded/repeated tags, percent-encoding, `validate --fast`, `validate --completeness-only`, `update`, `fetch`, `info [--json]`, parallel `diff`, and `--classic-only`.
- **Built-in NIST post-quantum keygen & fail-closed signing:** Pure-Rust **NIST FIPS 205 (`SLH-DSA-SHAKE-256s`)** & **NIST FIPS 204 (`ML-DSA-87`)** key generation (`keygen`), Merkle-manifest signing (`--sign`), and fail-closed verification (`--pubkey` rejects stripped signatures, stripped Merkle manifests, wrong keys, and algorithm mismatches) — zero OpenSSL/C runtime dependencies.
- **Quantum-resistant 512-bit fixity & content addressing:** Single-pass parallel multi-hashing (`SHA-512`, `SHA3-512`, `BLAKE3`, alongside standard `SHA-256` and legacy `MD5`/`SHA-1`), deterministic `SHA3-512` Merkle roots, and IPLD `CIDv1` identifiers.
- **High-throughput native hashing (`v0.3.2`):** Zero-copy `mmap` (`memmap2` + `blake3::update_mmap_rayon`), barrier-free multi-algorithm parallelism, hardware assembly (`keccak-asm` + `sha2/asm` for x86_64 SHA-NI/AVX2 & Apple Silicon ARMv8 Crypto), double-buffered fallback, and largest-file-first (LPT) scheduling — reaching **`5.85 GB/s`** (`--blake3`), **`2.12 GB/s`** (multi-file `SHA-256`), and **`268 MB/s`** (4 simultaneous hashes + Merkle on a single 512 MB master).
- **Zero-install WebAssembly studio:** Runs 100% locally in the browser ([live demo](https://hellarstudios.com/bagit-pq/)) — hash folders, generate RFC 8493 manifests, create FIPS 204/205 keys, sign, and verify without uploading files.
- **Experimental cross-platform `--gpu` compute:** Pipelined, bounded-RAM `wgpu` WGSL batched SHA-256 backend (Vulkan / DX12 / Metal, reusable VRAM buffers, parallel CPU word packing) reaching **`1.86–2.03 GB/s`** GPU dispatch with automatic NIST FIPS 180-4 self-test and CPU fallback.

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
- **Hashes vs. Signatures:** Symmetric hashes (`SHA-256`, `SHA-512`, `SHA3-512`, `BLAKE3`) are **quantum-resistant**, not "post-quantum" in the asymmetric sense — `SHA-256` retains ~128-bit preimage security against Grover's algorithm and is not considered broken. Including `SHA-512` and `SHA3-512` adds ~256-bit quantum preimage margin and algorithmic diversity (SHA-2 + Keccak). The actual **post-quantum cryptography** in `bagit-pq` is the **digital signature layer** (**NIST FIPS 205 `SLH-DSA`** & **NIST FIPS 204 `ML-DSA`**), replacing RSA/ECDSA signatures that Shor's algorithm would break.
- **CPU vs. `--gpu` (measured in `v0.3.2` on NVMe SSD, i7-11700K + NVIDIA RTX 3070, Vulkan):**
  - **1 × 512 MB single master (`--blake3` `mmap` + multi-core):** **`85.4 ms` (`5.85 GB/s`)** create / **`76.7 ms` (`6.5 GB/s`)** validate
  - **1 × 512 MB single master (`--sha256` / `--sha512`):** **`436.7 ms` (`1.14 GB/s`)** / **`975.1 ms` (`525 MB/s`)**
  - **1 × 512 MB single master (4 simultaneous hashes: `sha512 + sha3-512 + sha256 + blake3` + Merkle):** **`1.91 s` (`268 MB/s`)** (`keccak-asm` + zero-copy `mmap`; `SHA-512`, `SHA-256`, and `BLAKE3` finish completely behind `SHA3-512`)
  - **200 × 2 MB DPX sequence (`400 MB`, SHA-256):** **`184.3 ms` (`2.12 GB/s`)** on CPU vs. `1.30–1.61 s` total on GPU (`511–518 ms` / `771 MB/s` GPU dispatch)
  - **2,000 × 64 KB archive (`125 MB`, SHA-256 validate):** **`159.4 ms` (`784 MB/s`)** on CPU (`196 ms` for all 3 hashes + Merkle) vs. `851 ms` total on GPU (**`61.7–67.1 ms` / `1.86–2.03 GB/s`** GPU compute dispatch once Vulkan initializes)
  - **Bottom line:** Use default **CPU (`mmap` + `rayon` + native asm)** for everyday museum ingest (especially large video masters). Treat `--gpu` as an **experimental research backend** aimed at very high file-count collections (`10,000+` small files).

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

# 6. Holey bags (fetch.txt), bag inspection, and fixity diff
bagit-pq fetch ./artwork_master --generate https://archive.example.org/bags/001
bagit-pq info ./artwork_master --json
bagit-pq diff ./artwork_master
```

## License
Dual-licensed under **MIT OR Apache-2.0**.
