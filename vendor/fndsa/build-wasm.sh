#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
OUT_WASM="$DIR/fndsa512.wasm"
OUT_TS="$DIR/../../src/lib/crypto/fndsa512-wasm-bytes.ts"

CLANG="${CLANG:-clang-16}"
if ! command -v "$CLANG" >/dev/null 2>&1; then
  CLANG="clang"
fi

SRCS=(
  "$DIR/codec.c"
  "$DIR/kgen.c"
  "$DIR/kgen_fxp.c"
  "$DIR/kgen_gauss.c"
  "$DIR/kgen_mp31.c"
  "$DIR/kgen_ntru.c"
  "$DIR/kgen_poly.c"
  "$DIR/kgen_zint31.c"
  "$DIR/mq.c"
  "$DIR/sha3.c"
  "$DIR/sign.c"
  "$DIR/sign_core.c"
  "$DIR/sign_fpoly.c"
  "$DIR/sign_fpr.c"
  "$DIR/sign_sampler.c"
  "$DIR/util.c"
  "$DIR/vrfy.c"
  "$DIR/wasm_api.c"
)

"$CLANG" \
  --target=wasm32 \
  -O2 \
  -nostdlib \
  -fno-builtin \
  -DFNDSA_AVX2=0 \
  -DFNDSA_SSE2=0 \
  -I"$DIR/wasm_compat" \
  -I"$DIR" \
  -Wl,--no-entry \
  -Wl,--strip-all \
  -Wl,--initial-memory=262144 \
  -Wl,--max-memory=262144 \
  -Wl,-z,stack-size=16384 \
  "${SRCS[@]}" \
  -o "$OUT_WASM"

ls -lh "$OUT_WASM"

node -e '
const fs = require("fs");
const wasm = fs.readFileSync(process.argv[1]);
const b64 = wasm.toString("base64");
const ts = `/**
 * Auto-generated from audited Thomas Pornin FIPS 206 C99 fndsa sources (vendor/fndsa/build-wasm.sh).
 * Freestanding wasm32 binary (${wasm.length} bytes, zero libc, zero syscalls).
 */
export const FNDSA512_WASM_BASE64 = "${b64}";
`;
fs.writeFileSync(process.argv[2], ts);
console.log("Wrote", process.argv[2], "(" + wasm.length + " B raw WASM)");
' "$OUT_WASM" "$OUT_TS"
