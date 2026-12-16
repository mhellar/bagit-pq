#!/usr/bin/env bash
# End-to-end check of a built bagit-pq binary. Usage: smoke.sh <path-to-binary>
set -euo pipefail
BIN="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
cd "$(mktemp -d)"

must_fail() {
  local name="$1"; shift
  if "$BIN" verify "$@" >/dev/null 2>&1; then
    echo "FAIL: accepted: $name"; exit 1
  fi
  echo "ok: rejected: $name"
}

"$BIN" --version
"$BIN" keygen --alg ml-dsa-87 --out k
"$BIN" keygen --alg slh-dsa-shake-256s --out slh
mkdir -p art/sub plain
echo frame1 > art/a.bin
echo frame2 > art/sub/b.bin
echo frame1 > plain/a.bin
"$BIN" create art --hashes sha512,sha3-512,sha256,blake3 --sign k.key.json
"$BIN" create plain
"$BIN" verify art --pubkey k.pub.json
"$BIN" diff art

must_fail "unsigned bag with pinned key" plain --pubkey k.pub.json
must_fail "wrong algorithm pinned" art --pubkey slh.pub.json
cp -r art stripped
rm stripped/pqc-* stripped/tagmanifest-* stripped/bag-info.txt
must_fail "signature stripped" stripped --pubkey k.pub.json
cp -r art changed
echo x >> changed/data/a.bin
must_fail "payload changed" changed --pubkey k.pub.json
echo "smoke test passed"
