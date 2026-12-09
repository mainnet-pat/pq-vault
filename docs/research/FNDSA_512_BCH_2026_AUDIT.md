# Cryptographic & `BCH_2026_05` VM Feasibility Audit: Falcon / FN-DSA-512 & FN-DSA-1024

*Audit date: 2026-12-06 | Target VM: Bitcoin Cash May 2026 Upgrade 12 (`BCH_2026_05`) | Verified via `@bitauth/libauth` `3.1.0-next.8` `createVirtualMachineBch2026(true)` against genuine Thomas Pornin `c-fn-dsa` reference signatures.*

## Executive Verdict

**FULL NIST FIPS 206 `FN-DSA-512` (Falcon-512) VERIFICATION FITS INSIDE A SINGLE STANDARD `BCH_2026_05` P2SH32 INPUT WITH ZERO CONSENSUS FORK.**

All variants below were executed end-to-end with `vm.verify({ sourceOutputs, transaction }) === true` in `docs/research/benchmarks/e2e_fndsa512_final.mjs` against genuine FIPS 206 signatures (`docs/research/benchmarks/real_fndsa512_vectors.json`), with all adversarial tamper tests (`msg`, `H`, `K`, `s2`, `Keccak mid`, `625 B GR sig`) rejected:

| Configuration | Fits Single `BCH_2026_05` Input? | `unlockingBytecode` (vs `10,000 B`) | Exact `opCost` (vs `8,032,800` max) | `hashIters` (vs std limit) | Notes |
|---|---:|---:|---:|---:|---|
| **FIPS 206 FN-DSA-512 (P2SH32 Vault, Uncompressed `s2`, 8-blk salt / P=9 Keccak, 18-bit `K_4B`)** | **YES (ZERO PADDING!)** | **9,388 B** (3,567 B redeem + 5,818 B witness) | **6,573,701** / 7,543,200 unpadded (**81.84%**) | 75 / 4,714 | **100% mathematically complete** (covers worst-case $\|s_2\|=\beta$); **612 B & 1.46M opCost spare** - fits CS+CDS `secp256k1 + FN-DSA-512` Hybrid (~9,570 B) OR pure BIP-143 CashTokens `0x61` (~9,710 B)! |
| **FIPS 206 FN-DSA-512 (P2SH32 Vault, Uncompressed `s2`, 9-blk unmodified salt / P=10 Keccak, `K_4B`)** | **YES (ZERO PADDING!)** | **9,607 B** (3,576 B redeem + 6,028 B witness) | **6,821,727** / 7,718,400 unpadded (**84.92%**) | 76 / 4,824 | Covers **99.8%** of unmodified random salts (zero salt grinding) + still fits CS+CDS Hybrid (~9,790 B)! |
| **FIPS 206 FN-DSA-512 (P2SH32 Vault, Uncompressed `s2`, 10-blk / P=11 Keccak, `K_4B`)** | **YES (ZERO PADDING!)** | **9,816 B** (3,585 B redeem + 6,228 B witness) | **7,033,213** / 7,885,600 unpadded (**87.56%**) | 76 / 4,928 | Covers **99.9999%+** of unmodified salts |
| **FULL 666 B Wire-Compatible FIPS 206 FN-DSA-512 (+ Golomb-Rice, 8-blk / P=9 Keccak, `K_2B`)** | **YES** (needs ≥17 B pad) | **9,666 B** (4,208 B redeem + 5,455 B witness; pad ≤ 10 KB) | **7,778,996** / 8,032,800 (**96.84%**) | 85 / 5,020 | Verifies verbatim 666 B FIPS 206 signature (incl. `-0` rejection & trailing zero pad); 254k opCost headroom |
| **FULL 666 B Wire-Compatible FIPS 206 FN-DSA-512 (+ Golomb-Rice, 9-blk unmodified / P=10, `K_2B`)** | **MARGINAL** (razor edge) | **9,885 B** (4,217 B redeem + 5,665 B witness; pad to 10 KB) | **8,027,616** / 8,032,800 (**99.94%**) | 86 / 5,020 | Passes `vm.verify` at 99.94%, leaving only 5,184 opCost (~50 ops) |
| **Dynamic/Un-preprocessed 897 B `vk` (`hk = SHAKE256(vk, 64)` + 14-bit `vk` decode on-chain)** | **MARGINAL (Uncomp) / NO (GR)** | ~9,867 B / >10 KB | **~7.95M–8.10M** / **~9.2M+** | ~76 / 5,020 | Hashing 897 B `vk` adds 7 Keccak perms (+1.03M opCost, +1.4 KB states); P2SH32 fixed-pubkey vaults pre-commit `hk` & `HASH256(H)` for free |
| **Non-FIPS-206 SHA-256-`HashToPoint` Falcon-512 (Uncompressed `s2` / 666 B Golomb-Rice)** | **YES (EASILY)** | **4,750 B** / **5,888 B** | **3,978,619 (49.53%)** / **5,444,754 (67.78%)** | 83 / 2,395 & 91 / 2,964 | Enables **3-family single-input hybrids** (`secp256k1 + LMS-256 + Falcon-512-SHA256` ≈ ~7.6 KB, ~65% opCost) |
| **FIPS 206 FN-DSA-1024** ($n=1024, q=12289, \beta^2=70{,}265{,}242$) | **NO (HARD FAIL)** | **>13,400 B** (>10,000 B cap) | **>12.5M–15.5M** (>8,032,800 cap) | - | Fails BOTH limits (19-way Keccak `4.39M` + 2-level Toom-4 `5.00M` = `9.39M` before HTP/norm/SWAR); requires multi-input split or native opcode |

---

## 1. Core Cryptographic & VM Optimizations

### A. Witness-Chained Parallel Row+Lane SIMD `Keccak-f[1600]`
Sequential `Keccak-f[1600]` costs `1,298,090 opCost` per permutation (`11.68M–12.98M` for 9–10 perms → FAILS). Instead, the prover supplies the `P - 1` intermediate 200-byte sponge states in lane-major big-endian order; Script executes all `P` Keccak permutations simultaneously in ONE 24-round `OP_BEGIN..OP_UNTIL` loop using May 2026 bitwise opcodes (`OP_LSHIFTBIN`, `OP_RSHIFTBIN`, `OP_INVERT`, `OP_AND`, `OP_XOR`) and verifies $f(S_k) == S_{k+1}$ across all 25 lanes:
- **9-way Row+Lane SIMD (8-blk HTP):** `2,975,172 opCost` (`330,575 / perm`, >4× faster than sequential).
- **10-way Row+Lane SIMD (9-blk HTP):** `3,127,778 opCost` (`312,778 / perm`).
- **11-way Row+Lane SIMD (10-blk HTP):** `3,296,362 opCost` (`299,669 / perm`).
- Using `lo ^ ((hi ^ lo) & M_hi)` halves the rotation mask table from 48 to 24 and saves an additional `~195k opCost`.

### B. Cauchy-Schwarz 32-Bit Kronecker Packing + 2-Level `Toom-4 → Toom-3` Multiplication
Centering $h_i \in [-6144, 6144]$ and verifying $\|s_2\|_2^2 \le 34{,}034{,}726$ guarantees by Cauchy-Schwarz:
$$|(h \cdot s_2 \bmod (X^{512}+1))_k| \le 6144 \sqrt{512 \cdot 34{,}034{,}726} = 811{,}044{,}864 < 2^{29.6} < 2^{31}$$
Thus **4 bytes/coeff (2,048 B)** is 100% mathematically overflow-free for EVERY valid FN-DSA-512 signature! Adding $2^{31}$ to all 1,024 lanes before `2048 OP_SPLIT` lets $P_{lo} - P_{hi}$ cancel all biases identically with zero carry/borrow for exact negacyclic reduction $\bmod (X^{512}+1)$.

Measured polynomial multiplication costs (`n = 512`):
- Direct NTT (18 layers lower bound): **`14,209,038+`** (176.9%, IMPOSSIBLE)
- Single Kronecker `OP_MUL` (5 B/coeff): **`6,554,945`** (81.6%)
- Single Kronecker `OP_MUL` (4 B/coeff): **`4,197,697`** (52.3%)
- Recursive Karatsuba depth 3 (leaf 256 B): **`2,453,673`** (30.6%)
- 2-level Toom-3 (25 × 228 B): **`1,837,554`** (22.9%)
- **2-level Toom-4 (512 B) → Toom-3 (171 B → `OP_MUL`, 35 leaves - WINNER):** **`1,738,896`** (**21.65%**, 606 B script)

### C. SWAR Witness Elimination, Chunked `OP_REVERSEBYTES` Norm & Sentinel-Bit Golomb-Rice
1. **Eliminating `c`, `m`, and `s1` from witness (`-2,560 B`, `-540k opCost`):** Since $c_i \equiv w_i \pmod{12289}$, Script never reduces $w_i \bmod 12289$; it SWAR-checks $w_i < 61445$ via `((W_4B + 4091_rep) & 0xFFFF0000_rep) == 0` (`~8.5k opCost`), verifies only the ~23–33 rejected 16-bit words (`rejDeltas`, `~240k opCost`), and computes $s_1(B) = 12289 K(B) + W(B) - R(B)$ directly.
2. **SWAR $O(\log N)$ `2B → 4B` lane expansion:** `~140k opCost` per call with 8 shared masks.
3. **Chunked `OP_REVERSEBYTES` Kronecker L2 Norm:** Splitting 16 coefficients at once via `OP_REVERSEBYTES` + `chunk * Rev(chunk)` cuts L2 norm from `1,412,002` down to **`~380k–441k` per polynomial**.
4. **Reverse-Group Sentinel-Bit Golomb-Rice (`comp_encode(s2) == sig[41..665]`):** Verifies canonical FIPS 206 666-byte signatures including `-0` rejection and zero padding at **`~1.20M opCost`**.

---

## 2. Implications for `CHIP-2026-06` and Other Lattice Schemes

- **`CHIP-2026-06/README.md` (line 436)** claims pure-Script Falcon emulation is infeasible due to missing SHAKE-256. Our live benchmarks show pure-Script **FIPS 206 `FN-DSA-512` IS feasible on `BCH_2026_05` today**, though native Upgrade 13 opcodes still bring a **~6.2× size reduction** (~1.56 KB native vs ~9.4–9.8 KB P2SH32), ~8M → ~26k opCost reduction, native P2PKH DSProof compatibility, and `FN-DSA-1024` support.
- **Why `FN-DSA-512` is uniquely the ONLY standardized NIST lattice scheme that fits in 1 input:** Even with witness-chained SIMD Keccak, `ML-DSA-44` (~95 Keccak perms → 19 KB of states alone) and `HAETAE-120` (~25–30 perms → 5–6 KB of states + 8 muls + ~3.5 KB redeem > 10 KB) exceed `10,000 B`.
