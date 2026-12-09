# PQVault Post-Quantum Research Archive (`BCH_2026_05` / Upgrade 12)

This directory preserves all empirical Bitcoin Cash Script (`BCH_2026_05`) cryptographic audits, live `@bitauth/libauth` (`createVirtualMachineBch2026(true/false)`) benchmarks, and architectural blueprints behind **PQVault (`pqvault.cash`)**.

> Every benchmark in this archive was executed end-to-end against real cryptographic keys and signatures on the official May 2026 Bitcoin Cash VM (`@bitauth/libauth` `3.1.0-next.8`) and cross-checked against Bitcoin Cash Node (`src/script/{vm_limits.h,interpreter.cpp,sigschemes.h}`, `src/dsproof/dsproof.cpp`, and vendored `src/fndsa/`).

## Archive Index

1. **[PQ_FEASIBILITY_SURVEY.md](./PQ_FEASIBILITY_SURVEY.md)** - Complete survey of NIST PQC Standards (FIPS 204/205/206), NIST SP 800-208 (LMS/XMSS), NIST SP 800-230 IPD, and NIST Additional Signatures Round 3 candidates (MAYO, SNOVA, UOV, SQIsign, FAEST, SDitH, MQOM, HAWK) with live `BCH_2026_05` VM limits.
2. **[FNDSA_512_BCH_2026_AUDIT.md](./FNDSA_512_BCH_2026_AUDIT.md)** - Breakthrough proof & full engineering report demonstrating **exact NIST FIPS 206 `FN-DSA-512` (Falcon-512)** verification inside a **single standard `BCH_2026_05` P2SH32 input** (`9,388 B`, `6.57M opCost` = 81.84%, zero padding; plus 666 B Golomb-Rice wire-compatible variant and `FN-DSA-1024` impossibility proof).
3. **[HYBRID_AUDIT.md](./HYBRID_AUDIT.md)** - Historical adversarial VM audit of early CS+CDS `secp256k1 + SLH-DSA-SHA2-128s` (`OP_CHECKSIGVERIFY + OP_CHECKDATASIGVERIFY`), CHIP-2026-06 wire parity, P2SH self-pinning preamble, and BCHN DSProof (`0x41` vs `0x61`) behavior (superseded in production by the Universal Hybrid + Q-Day Escape `317 B` router).
4. **[MULTI_INPUT_COMPOSITION.md](./MULTI_INPUT_COMPOSITION.md)** - Architectural roadmap for multi-input atomic verification (auth-baton / covenant-split inputs) for schemes exceeding the `10,000 B` single-input limit (`FN-DSA-1024`, `SLH-DSA-SHA2-128f`, `2-of-2 SLH-DSA-128s`, and 3-way FIPS `secp256k1 + SLH-DSA-128s + FN-DSA-512`).
5. **[benchmarks/](./benchmarks/)** - Self-contained, reproducible Node.js benchmark & verification scripts runnable directly from the repository root (`node docs/research/benchmarks/<script>.mjs`).

## Reproducing the Live VM Benchmarks

From the repository root (with `npm install` completed):

```bash
# 1. Non-native primitive opCost ceilings (Keccak-f[1600], SHA-512, AES-128, NTT/Kronecker, SQIsign F_p2)
node docs/research/benchmarks/bench_primitives.mjs

# 2. Hash-based PQ & composite schemes (LMS M32/M24 W4/W8, XMSS, SLH-DSA-128s, N-of-N LMS, SHRINCS dual-path)
node docs/research/benchmarks/bench_hash_schemes.mjs

# 3. Full FIPS 206 FN-DSA-512 (Falcon-512) end-to-end P2SH32 verification (A1/A2/A3 zero-pad + B1/B2 Golomb-Rice)
node docs/research/benchmarks/e2e_fndsa512_final.mjs
```
