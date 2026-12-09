# Vendored c-fn-dsa (FN-DSA / Falcon-512)

This directory contains a vendored copy of Thomas Pornin's portable C implementation of
FN-DSA (NIST draft FIPS 206 / Falcon), compiled to WebAssembly (`fndsa512.wasm`) via
`build-wasm.sh` and `wasm_api.c` for PQVault's client-side FN-DSA-512 key generation,
signing, and verification.

- Upstream: https://github.com/pornin/c-fn-dsa
- Pinned commit: `3aa50485d5f992adbca8ce32a307401d1ed37dc8`
- License: Unlicense (public domain) - see `LICENSE`

Only the portable C sources and headers are vendored. PQVault uses the degree-512
parameter set (`logn = 9`, FN-DSA-512): verifying key 897 bytes, signature 666 bytes
(fixed size), signing key 1,281 bytes. Verification (`vrfy.c` + `mq.c` + `sha3.c` +
`codec.c`) is integer-only with no RNG or floating-point dependency.

NOTE: upstream warns that backward compatibility (including key/signature formats derived
from a given seed) is not guaranteed until the final FIPS 206 FN-DSA standard is published
and upstream reaches version 1.0. Do not bump the pinned commit without checking
compatibility.
