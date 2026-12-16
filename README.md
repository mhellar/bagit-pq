# bagit-pq

**Modern RFC 8493 BagIt rebuilt in Rust + WebAssembly with parallel 512-bit multi-hashing, SHA3-512 Merkle roots, IPLD CIDv1 content addressing, and NIST Post-Quantum Cryptography (FIPS 205 & FIPS 204).**

Built for museum time-based media conservators, digital archivists, and artists who need fast, zero-dependency, long-horizon archival packaging without blockchains, tokens, or Python environment headaches.

## Highlights
- **Strict RFC 8493 BagIt 1.0 compatibility:** Produces standard `bagit.txt`, `bag-info.txt` (`Payload-Oxum`), `data/`, `manifest-*.txt`, and `tagmanifest-*.txt` compatible with Archivematica, Preservica, Fedora, and DSpace.
- **Single-pass parallel multi-hashing (`rayon`):** Reads large video masters (ProRes / FFV1 / MP4) from disk once and computes **SHA-512**, **SHA3-512**, **SHA-256**, **BLAKE3**, and **CIDv1** simultaneously across all CPU cores.
- **Pure-Rust NIST Post-Quantum Signatures (zero OpenSSL/C dependencies):**
  - **NIST FIPS 205 (`SLH-DSA-SHAKE-256s`)** — stateless hash-based signatures (Level 5 / 256-bit post-quantum security, chosen with long archival horizons in mind).
  - **NIST FIPS 204 (`ML-DSA-87`)** — module-lattice signatures (Level 5 / 256-bit post-quantum security, ultra-fast keygen & signing).
- **WebAssembly (`wasm32`) Browser Studio (`web/index.html`):** Run the exact same Rust core 100% locally in Chrome/Firefox/Safari — files never leave the user's machine.

## Workspace Layout
- `crates/bagit-pq-core` — Pure-Rust RFC 8493 BagIt, multi-hasher, SHA3-512 Merkle tree, CIDv1, and FIPS 205 / FIPS 204 library
- `crates/bagit-pq-cli` — Multi-threaded native `bagit-pq` CLI (`keygen`, `create`, `verify`, `diff`)
- `crates/bagit-pq-wasm` — `wasm-bindgen` WebAssembly bindings (`web/pkg/`)
- `web/index.html` — Zero-install Browser BagIt + PQC Studio

## Download
Prebuilt `bagit-pq` binaries for Linux, macOS (Intel and Apple silicon) and Windows are on the [Releases page](https://github.com/mhellar/bagit-pq/releases), along with a `SHA256SUMS` file. They are not code-signed, so macOS and Windows may warn the first time you run one.

## CLI Quickstart
```bash
# 1. Generate a NIST FIPS 205 (SLH-DSA-SHAKE-256s) or FIPS 204 (ML-DSA-87) keypair
bagit-pq keygen --alg slh-dsa-shake-256s --out ./keys/studio
# (Keep studio.key.json offline; publish studio.pub.json & its SHA-512 fingerprint out-of-band)

# 2. Bag a directory in-place with parallel multi-hashing + PQC signature
bagit-pq create ./artwork_master \
  --hashes sha512,sha3-512,sha256,blake3 \
  --sign ./keys/studio.key.json \
  --source-org "Hellar Studios LLC"

# 3. Verify RFC 8493 payload manifests, tagmanifests, Payload-Oxum, Merkle root & PQC signature
bagit-pq verify ./artwork_master --pubkey ./keys/studio.pub.json

# 4. Fast fixity audit (modified / missing / untracked files)
bagit-pq diff ./artwork_master
```

## Build from Source
```bash
# Run unit tests
cargo test --workspace

# Build native CLI
cargo build --release -p bagit-pq-cli

# Build WebAssembly bundle for web/index.html
rustup target add wasm32-unknown-unknown
cargo build --release -p bagit-pq-wasm --target wasm32-unknown-unknown
wasm-bindgen --target web --out-dir web/pkg target/wasm32-unknown-unknown/release/bagit_pq_wasm.wasm
```

## License
Dual-licensed under **MIT OR Apache-2.0**. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
