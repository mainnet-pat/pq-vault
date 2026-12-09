# Post-Quantum Signature Feasibility Survey for Pure `BCH_2026_05` Script

*Survey date: 2026-12-06 | Target VM: Bitcoin Cash May 2026 Upgrade 12 (`BCH_2026_05`) | Verified via `@bitauth/libauth` `createVirtualMachineBch2026(true/false)` & BCHN `src/script/{vm_limits.h,interpreter.cpp,sigschemes.h}`.*

---

## Executive Summary & Core Cryptographic Law of `BCH_2026_05`

We empirically benchmarked both **non-native cryptographic primitives** (`Keccak-f[1600]`, `SHA-512`, `AES-128`, lattice NTT/Kronecker/Horner, isogeny $\mathbb{F}_{p^2}$) and **live end-to-end P2SH32 transactions** (full `v2-cashtokens` `SIGHASH_ALL|UTXOS|FORKID 0x61` + real `secp256k1` Schnorr hybrids) on the official `@bitauth/libauth` `createVirtualMachineBch2026(true)` VM.

**Fundamental Result - The SHA-256 Divide:**
`BCH_2026_05` provides native `OP_SHA256` (`192` opCost / 64-byte block) but **no** native SHA-3/SHAKE, SHA-512, BLAKE, or AES. Our live VM measurements establish hard ceilings at the maximum `scriptSig = 10,000 B` (`maxOpCost = 8,032,800`, `maxHashIters = 5,020`):

| Non-Native Primitive (Measured Live on `BCH_2026_05`) | Measured `opCost` / Unit | Max Units in 10 kB Input | Consequence |
|---|---:|---:|---|
| **1× `Keccak-f[1600]`** (naive single-lane 24 rounds, 40 B $\theta/\chi$, verified vs FIPS 202 `SHAKE-256("")`, `rdm = 774 B`, `stdOk=true`) | **1,149,794** | **6.99** (`<= 6`) | Eliminates naive SHAKE schemes (`ML-DSA-44` ~95-105 perms, `MAYO/SNOVA/FAEST/SDitH/MQOM` 50-20,000+ perms). *Note:* Parallel Row+Lane SIMD Keccak-f[1600] later cut 9-perm `FN-DSA-512` to ~2.98M opCost (see [FNDSA_512_BCH_2026_AUDIT.md](./FNDSA_512_BCH_2026_AUDIT.md)). |
| **1× `SHA-512` compression** (80 rounds strict lower bound, excl. $W[t]$ schedule, `stdOk=true`) | **1,515,391** | **5.3** | **Kills FIPS 205 / SP 800-230 `SLH-DSA-SHA2-192*` & `256*`** (which mandate SHA-512 for $H, T_\ell, H_{\text{msg}}$; even `192-24` at 7,752 B needs 249 SHA-512 calls = **47× over limit**). |
| **1× `AES-128` block** (strict lower bound: 160 S-box lookups ONLY, excl. MixColumns/KeySchedule, `stdOk=true`) | **485,689** | **16.5** | **Kills AES-CTR expansion** in MAYO-1 (~9,031 blocks = **546× over**), SNOVA (~2,040 blocks = **125× over**), FAEST/SDitH/MQOM. |
| **Falcon-512 naive polynomial math** (unoptimized baseline, live `stdOk=true`) | `6,574,892` (naive 1× Kronecker 2560 B `OP_MUL`) / `61,053,281` (6,912 NTT butterflies) / `10,019,732` (4× 512-coeff Horner) | **< 1 verify** *(naive)* | Naive arithmetic alone consumes 82%-760% of the cap; **subsequently solved** via Cauchy-Schwarz 4B Kronecker Toom-4->Toom-3 (`1.74M` opCost) + SIMD Keccak in [FNDSA_512_BCH_2026_AUDIT.md](./FNDSA_512_BCH_2026_AUDIT.md). |
| **SQIsign $\mathbb{F}_{p^2}$ mul** (`32 B` 256-bit / `41 B` 328-bit Round 3 prime, `stdOk=true`) | **15,032** (256b) / **21,189** (328b) | **379–534** $\mathbb{F}_{p^2}$ muls | SQIsign-I verification needs ~25,000–50,000+ $\mathbb{F}_{p^2}$ muls (~12.1M CPU cycles) → **50×–130× over limit**. |

**Zero** NIST Additional Signatures Round 2/3 schemes (nor ML-DSA / FN-DSA) specify a pure SHA-256-only parameter set. Consequently, **pure SHA-256 hash-based schemes are in a league of their own on `BCH_2026_05`**.

---

## Major Discoveries from Live `BCH_2026_05` Benchmarks

1. **RFC 8554 / NIST SP 800-208 `LMS` (`W4`) is a Superstar on `BCH_2026_05` - and 5×–6× More Efficient Than `XMSS`!**
   - RFC 8554 specifically sized the key identifier `I` to 16 bytes so every LM-OTS chain hash (`I(16) || q(4) || i(2) || j(1) || tmp(32)`) is **exactly 55 bytes = 1 SHA-256 block = `1 hashDigestIteration`** (and leaf hash = 54 B = `1` iter).
   - **`LMS_SHA256_M32_H10` + `LMOTS_SHA256_N32_W4`** (256-bit PQ, 1,024 spends, NIST SP 800-208 standard): **`scriptSig = 3,469 B`** (`opCost = 48%`, `hashIters = 612 / 1,755 = 35%`) - **2.7× smaller than `SLH-DSA-SHA2-128s`** with **256-bit security**!
   - **`secp256k1 + LMS_M32_H10 W4`** hybrid: **`3,570 B`** (`49% opCost`, `36% hashIters`, `std=PASS`). **`secp256k1 + LMS_M24_H10 W4`** (192-bit): **`2,750 B`** (`53% opCost`, `38% hashIters`, `std=PASS`) - **3.5× smaller than `SLH-DSA` hybrid**!
   - **Pure Post-Quantum N-of-N Multisig in ONE Single Input:** Live-verified **`2-of-2 LMS_M32_H10` (`6,045 B`)**, **`3-of-3 LMS_M32_H10` (`8,613 B`, 256-bit PQ!)**, **`3-of-3 LMS_M24_H10` (`5,761 B`)**, and **`5-of-5 LMS_M24_H10` (`8,865 B`, 192-bit PQ!)** - impossible with `SLH-DSA-128s` (`2 × 7,856 = 15,712 B > 10 kB`).
   - **Critical Parameter Trap (`W8` / `w=256`):** Both `WOTS+ N32 W8` (`1,653 B`) and `LMS_M32_H10 W8` (`2,071 B`) **FAIL `BCH_2026_05` standard & consensus** by blowing past the `opCost` density limit (`100%` exceeded mid-loop) and `hashIters`. **`W4` (`w=16`) is mandatory.**
   - **Why `XMSS` Fails Unpadded Standardness:** RFC 8391 `XMSS-SHA2_10_256` makes **3 SHA-256 calls per WOTS+ chain step** (`PRF_key`, `PRF_bm`, `F` = `6` hashIters/step) plus 4 per L-tree/Merkle node, consuming **`3,758` hashIters** vs `1,878` allowed (**`200%` - FAILS standardness!**) unless bloated with **+3.8 KB of junk padding** (`~7.5 KB`). Even NIST SP 800-208 `XMSS-SHA2_10_192` (`toByte(i, 4)`) hits **`2,440 / 1,319 = 185%` - FAILS standardness!** without **+2.4 KB of junk padding** (`~5.0 KB`). **LMS beats XMSS decisively on every BCH metric.**

2. **SHRINCS-Style Dual-Path Vault (`OP_IF secp256k1+LMS OP_ELSE secp256k1+SLH-DSA-128s`) Passes Live on BOTH Branches!**
   - By hoisting BIP-143 `0x61` sighash before `OP_IF` and using a compact inline loop in the LMS branch (`redeemScript = 1,765 B` for M32 / `1,777 B` for M24):
     - **FAST everyday path (`secp256k1 + LMS_M32_H10 W4`, 256-bit PQ):** `scriptSig = 4,346 B`, `opCost = 2.08M / 3.51M (59%)`, `hashIters = 638 / 2,193 (29%)` → **`std=PASS | cons=PASS`**.
     - **FALLBACK stateless seed-only recovery path (`secp256k1 + SLH-DSA-SHA2-128s`):** `scriptSig = 9,694 B`, `opCost = 7.29M / 7.79M (94%)`, `hashIters = 4,577 / 4,867 (94%)` → **`std=PASS | cons=PASS`**.
   - With `M24_H10 W4` (192-bit): FAST = **`3,350 B`** (`62% opCost`, `31% hashIters`), FALLBACK = **`9,706 B`** (`93% opCost`, `94% hashIters`) - BOTH `std=PASS | cons=PASS`!
   - Gives users **2.3×–3× smaller everyday spends** while **100% eliminating catastrophic state-loss fund lockup** on static 12-word seed restore!

3. **3-Way AND-Hybrid (`secp256k1 + SLH-DSA-SHA2-128s + WOTS+(N16,W4)`) Fits in ONE Single Input!**
   - By reusing `SLH-DSA`'s already-defined `FN_WOTS`, all three schemes verify simultaneously in **`scriptSig = 9,994 B <= 10,000 B`** (`opCost = 7.81M / 8.03M = 97%`, `hashIters = 4,876 / 5,017 = 97%`, **`std=PASS | cons=PASS`** on try #1!).
   - *Practical verdict:* Impressive proof of VM headroom, but only 6 bytes of spare room and introduces OTS reuse fragility - NOT recommended over 2-way `secp256k1 + SLH-DSA-128s` or the Dual-Path SHRINCS Vault.

4. **2026 NIST Update Critical Intelligence:**
   - **NISTIR 8610 (May 2026):** Narrowed Additional Signatures to 9 Round 3 candidates (`FAEST, HAWK, MAYO, MQOM, QR-UOV, SDitH, SNOVA, SQIsign, UOV`), dropping `CROSS, LESS, PERK, Mirath`.
   - **HAWK Withdrawn (July 29, 2026):** Formally withdrawn following an AI-assisted key-recovery attack (lattice automorphism weakness in MLIP). Permanently eliminated.
   - **NIST SP 800-230 IPD (April 2026):** Defines limited-signature ($2^{24}$) SLH-DSA sets: `SLH-DSA-SHA2-128-24` (`3,856 B` sig, pure SHA-256, `d=1, h=22, a=24, k=6, w=4`) verifies effortlessly on `BCH_2026_05` (`~5,212 B` scriptSig, `~641 / 2,626 = 24%` hashIters), **BUT** $h'=22$ and $a=24$ require **~1 billion SHA-256 calls to sign** (minutes in browser - offline HSM/firmware only!). `SLH-DSA-SHA2-192-24` (`7,752 B`) fails due to SHA-512.
   - **Blockstream ePrint 2025/2203 & SHRINCS (2025–2026):** Custom SHA-256 stateless SPHINCS+ ($q_s = 2^{20}$–$2^{40}$, `WOTS+C`/`FORS+C`) achieves **3,128–4,036 B** with fast signing, directly inspiring our pure-Script SHRINCS dual-path vault above (non-NIST standard).

5. **`CHIP-2026-06` Alignment (Bitcoin Cash Node `doc/sig-schemes.md`):**
   - BCHN's experimental Upgrade 13 registry (`src/script/sigschemes.h`) defines **`0x08 = SLH-DSA-SHA2-128s` (FIPS 205 Algorithm 24 pure mode, `ctx=""`, `M'=0x00||0x00||M`, 33 B pubkey = `0x08 || 32 B`, 7,856 B sig, sigcheck cost = `32`)**, valid at launch **only** as a canonical `secp256k1 + SLH-DSA-SHA2-128s` compound key (66 B pubkey, ~7,922 B sig, sigcheck cost = 33, native P2PKH + `dsproof-beta` DSP support!).
   - PQVault's `SLH-DSA-SHA2-128s` + `secp256k1` hybrid keys are **100% key-material compatible** with `CHIP-2026-06` (`0x08`), enabling zero-friction future migration from P2SH Script verification to native `OP_CHECKSIG`.

---

## Ranked Quantitative Feasibility Table (All Evaluated Schemes)

### Tier 1: Ready for Pure `BCH_2026_05` Single-Input TODAY (All Live-Verified `std=PASS | cons=PASS` with Full `v2-cashtokens` `0x61` Sighash)

| Scheme / Construction | Standard | Security (PQ) | Stateful? | PK / Sig (B) | Redeem (B) | `scriptSig` (B) | `opCost` (% max) | `hashIters` (% max) | Notes & Best Use Case |
|---|---|---:|---|---:|---:|---:|---:|---:|---|
| **`SLH-DSA-SHA2-128s` (Pure)** *(baseline)* | **NIST FIPS 205** | 128-bit | **Stateless** ($2^{64}$) | 32 / 7,856 | 1,412 | **9,274** | 7.23M / 7.45M (**97%**) | 4,535 / 4,657 (**97%**) | Live on BCH mainnet; zero state risk; `addrnd` retry handles tail variance. |
| **`secp256k1 + SLH-DSA-SHA2-128s` (Universal Hybrid + Escape)** | **FIPS 205 + CHIP-2026-06 (`0x08`)** | 128-bit PQ + 128-bit classical | **Stateless** ($2^{64}$) | 66 / 7,922 | 317 *(router)* | **9,765** *(hybrid)* / **9,785** *(escape)* | ~92% | ~89% | **Production default.** Unlimited spends + hidden 0-SigCheck Q-Day escape (`HYB-MIG\x02`), 100% key-aligned with Upgrade 13 `CHIP-2026-06`. |
| **`LMS_SHA256_M32_H10` + `LMOTS_N32_W4`** | **RFC 8554 / SP 800-208** | **256-bit** | Stateful ($1{,}024$ spends) | 56 / 2,508 | 955 | **3,469** | 1.36M / 2.81M (**48%**) | 612 / 1,755 (**35%**) | **2.7× smaller**, **256-bit PQ**, ~0.5s JS / 50ms WASM keygen; survives dusting & batch spends! (`H5`: 3,308 B / 32 spends; `H15`: 3,630 B / 32k spends). |
| **`secp256k1 + LMS_M32_H10 W4` (2-way Hybrid)** | **RFC 8554 / SP 800-208** | **256-bit PQ** + 128-bit classical | Stateful ($1{,}024$ spends) | 89 / 2,573 | 990 | **3,570** | 1.41M / 2.89M (**49%**) | 647 / 1,805 (**36%**) | Best compact single-device/HSM daily PQ vault; `secp256k1` shields classical theft even on error. |
| **`secp256k1 + LMS_M24_H10 W4` (2-way Hybrid)** | **SP 800-208 / RFC 9858** | **192-bit PQ** + 128-bit classical | Stateful ($1{,}024$ spends) | 81 / 1,565 | 1,178 | **2,750** | 1.18M / 2.23M (**53%**) | 537 / 1,395 (**38%**) | **3.5× smaller than SLH-DSA**; pure LMS M24 is `2,649 B`. |
| **SHRINCS-Vault: `OP_IF (secp+LMS_M32_H10)` `OP_ELSE (secp+SLH-DSA-128s)`** | **FIPS 205 + RFC 8554** | **256-bit fast / 128-bit fallback** | **Dual-path** (stateful + stateless fallback) | 121 / 2,574 or 7,921 | 1,765 | **4,346** (fast) / **9,694** (fallback) | **59%** (fast) / **94%** (fallback) | **29%** (fast) / **94%** (fallback) | **Game-changer:** 2.2× smaller everyday spends + 100% stateless static-seed recovery fallback! (`M24` variant: **3,350 B** fast / **9,706 B** fallback). |
| **Pure PQ Multisig: `2-of-2` / `3-of-3 LMS_M32_H10`** | **RFC 8554 / SP 800-208** | **256-bit** | Stateful ($1{,}024$/signer) | 2–3× 56 / 5,016–7,524 | 1,020–1,077 | **6,045–8,613** | **56%–58%** | **42%** | True single-input PQ multisig! (`3-of-3 M24`: `5,761 B`; **`5-of-5 M24`**: `8,865 B`, 72% opCost, 48% hashIters). |
| **`WOTS+ (LM-OTS)` `N16/N24/N32 W4`** (standalone & hybrid) | RFC 8554/8391 primitive | 128 / 192 / 256-bit | **STRICT 1-TIME** | 32–48 / 576–2,176 | 869–1,049 | **1,573–3,152** | **49%–56%** | **33%–41%** | **HIGH DANGER** (see OTS Security Analysis below); strictly dominated by `LMS_H5`/`H10` (+250–420 B buys 32–1,024 spends!). |

### Tier 2: Possible With Caveats, Non-Standard Parameters, Junk Padding, or Multi-Input

| Scheme | Standard Status | Sig / `scriptSig` (B) | Exact Bottleneck / Caveat |
|---|---|---|---|
| **3-Way AND-Hybrid: `secp256k1 + SLH-DSA-128s + WOTS+(N16,W4)`** | Hybrid FIPS 205 | 8,481 / **9,994** | **Live-verified `std=PASS`** (`97% opCost`, `97% hashIters`), but only **6 bytes** of headroom + adds OTS reuse fragility; pointless vs 2-way SLH-DSA or Dual-Path SHRINCS. |
| **`XMSS-SHA2_10_256` (RFC 8391) & `XMSS-SHA2_10_192` (SP 800-208)** | **RFC 8391 / SP 800-208** | 2,500 / **~7,520** (256b) or 1,492 / **~5,001** (192b) | **FAILS unpadded standardness** (`3,758 / 1,878 = 200%` for 256b; `2,440 / 1,319 = 185%` for 192b) due to 3 SHA-256 calls/step (`PRF_key, PRF_bm, F`). Requires **2.4–3.8 KB of wasted junk padding** to pass standard relay! Strictly inferior to LMS. |
| **`SLH-DSA-SHA2-128-24`** | **NIST SP 800-230 IPD** (Apr 2026) | 3,856 / **~5,212** | Pure SHA-256, stateless up to $2^{24}$ sigs, verifies at only `~24%` hashIters - **BUT** `d=1, h=22, a=24, k=6` makes keygen & signing require **~10⁹ SHA-256 calls** (minutes in JS/WASM; offline HSM/firmware signing only!). |
| **Custom Tuned `SPHINCS+-SHA2-128` (`q <= 2^20`, `WOTS+C`/`FORS+C`)** | **NON-STANDARD** (Blockstream ePrint 2025/2203) | ~3,128–3,440 / **~4,500–4,800** | Fast browser signing (<100 ms), stateless up to $2^{20}$ sigs, pure SHA-256, ~50% smaller than FIPS 205 `128s` - **Caveat:** non-NIST, incompatible with `CHIP-2026-06` (`0x08`) and standard tooling. |
| **Bare `FORS-SHA2` (`k=14, a=12`, few-time)** | Non-standard primitive | 2,928 / **~3,714** | Only `~22%` hashIters, **BUT** degrades from 128-bit (1 spend) → ~89-bit (2 spends) → ~45-bit (8 spends)! Larger AND less secure than `LMS_M32_H10` (3,469 B, 1,024 full 256-bit spends). |
| **`SLH-DSA-SHA2-128f` (2-input split) & `2-of-2 SLH-DSA-128s` (2-input)** | **FIPS 205** | 17,088 B across 2 inputs | Exceeds 10 kB single-input cap; requires multi-input covenant/helper-UTXO splitting (2 inputs) with complex pre-funded dust/baton UX. |

### Tier 3: Strictly Infeasible in Pure `BCH_2026_05` Script (Requires Consensus Upgrade / Native Opcodes)

| Family | Scheme | NIST Status (Late 2026) | PK / Sig (B) | Exact Reason Infeasible in `BCH_2026_05` |
|---|---|---|---|---|
| **Hash (Stateless)** | `SLH-DSA-SHA2-128f` (1-input) | **FIPS 205** | 32 / **17,088** | `sig > 10,000 B` single-input limit (1.7× over). |
| **Hash (Stateless)** | `SLH-DSA-SHA2-192s` / `256s` / `256-24` | **FIPS 205 / SP 800-230** | 48–64 / **14,944–29,792** | Both `sig > 10,000 B` **AND** require **SHA-512** (`>=1.52M opCost/block`, max 5.3 blocks). |
| **Hash (Stateless)** | `SLH-DSA-SHA2-192-24` | **SP 800-230 IPD** | 48 / 7,752 | Fits `< 10 kB`, **BUT** requires ~249 **SHA-512** calls (`>377M opCost` = **47× over limit**). |
| **Hash (Stateful)** | `LMS` / `WOTS+` with **`W8` (`w=256`)** | RFC 8554 | 56 / 1,120–1,452 | **Live-proved FAIL:** 34 chains × avg 128 steps exceeds BOTH `opCost` density limit (100% hit mid-loop) and `hashIters` (~4,335 vs ~1,056 allowed). |
| **Lattice** | **ML-DSA-44 / 65 / 87** (Dilithium) | **FIPS 204** | 1,312–2,592 / 2,420–4,627 | `ExpandA` + Fiat-Shamir needs **~95–105 `Keccak-f[1600]` perms** = **~109–121M opCost (14–15× over limit)** BEFORE $4 \times 4$ NTT mod `8,380,417`! |
| **Lattice** | **FN-DSA-512 / Falcon-512** | **FIPS 206** | 897 / 666 | **UPDATE - SOLVED IN SINGLE INPUT!** See [FNDSA_512_BCH_2026_AUDIT.md](./FNDSA_512_BCH_2026_AUDIT.md): witness-chained parallel Row+Lane SIMD Keccak-f[1600] (`2.98M–3.30M`) + Cauchy-Schwarz 4B Kronecker `Toom-4→Toom-3` (`1.74M`) + SWAR drops full FIPS 206 `FN-DSA-512` to **`9,388 B` / `6.57M opCost` (`81.84%`, ZERO padding!)** uncompressed `s2` and **`9,666 B` / `7.78M opCost` (`96.84%`)** with verbatim 666 B Golomb-Rice! (`FN-DSA-1024` remains infeasible in 1 input at `>13.4 KB` / `>12.5M`.) |
| **Lattice** | **HAWK-512** | **WITHDRAWN (July 29, 2026)** | 1,024 / 555 | **BROKEN** (AI-assisted MLIP lattice automorphism key-recovery attack) + SHAKE-256. Do not touch. |
| **Lattice** | **Raccoon-128 / 192 / 256** | Eliminated | **19,968+** / **11,524+** | Both PK and sig exceed 10 kB + SHAKE-256 + 49-bit CRT NTT. |
| **Multivariate** | **MAYO-1** | **NIST Round 3** | 1,420 (cpk) / 454 | Expanded `P1||P2` = **~145 KB** (14.5× > 10 kB), needing **~9,031 AES-128-CTR blocks** = **`>4.38B opCost` (546× over)** + SHAKE-256. |
| **Multivariate** | **SNOVA** (`24-5-4` / R3) | **NIST Round 3** | 1,016 (cpk) / 248 | Expanded matrices (`P11, P12, P21`, ~32.6 KB) need **~2,040 AES-128 blocks (`~1.0B opCost`, 125× over)** or ~240 Keccak blocks (`~276M opCost`, 34× over). |
| **Multivariate** | **UOV** / **QR-UOV** | **NIST Round 3** | **272 KB / 24.3 KB** / 96–200 | Public key alone vastly exceeds 10 kB stack/scriptSig limit + SHAKE/AES expansion. |
| **Isogeny** | **SQIsign (Level I, v2.0/R3)** | **NIST Round 3** | 64–83 / 177–200 | Live benchmark: **MAX 379–534 $\mathbb{F}_{p^2}$ muls** in 10 kB vs **~25,000–50,000+ required** (~12.1M CPU cycles) → **50×–130× over limit** (+ SHAKE-256). |
| **MPCitH / VOLEitH / Code** | **FAEST / FAEST-EM, SDitH, MQOM** | **NIST Round 3** | 32–64 / 2.8–6.0 KB | Require thousands of **AES-128/Rijndael** + **SHAKE** calls (e.g., FAEST-128s GGM tree = 22,528 PRG calls) → **100×–1,000×+ over limit**. |
| **Code / MPCitH** | **CROSS, LESS, PERK, Mirath** | **Eliminated (May 2026, NISTIR 8610)** | ~6–36 KB sig | Dropped by NIST; all use **SHAKE-128/256** (CROSS evaluated SHA-2 in spec but chose SHAKE) → **50×–500× over limit** (CROSS also >10 kB). |

---

## Brutally Honest Security Analysis: OTS (`WOTS+`) vs Stateful Merkle (`LMS`) vs Stateless (`SLH-DSA`) on BCH

1. **Why Bare One-Time Signatures (`WOTS+` / `LM-OTS`) Are Dangerous on BCH - Even in the UTXO Model:**
   - **Dusting / Multi-Deposit Trap:** On BCH, anyone who knows your address can send a second UTXO (600-sat dust or an accidental second deposit) to that address *before or after* you spend UTXO #1.
   - **BIP-143 Forces Distinct Sighashes Per Input:** Even if you consolidate UTXO #1 and UTXO #2 in the *same* transaction, `outpoint` (`txid||vout`) and `value` are inside each input's BIP-143 preimage, so **spending two UTXOs at a WOTS+ address mathematically forces two distinct WOTS+ signatures from the same key**!
   - **Catastrophic Forgery:** Per Bruinderink & Hülsing (2017), **2 signatures** on a single `w=16` WOTS+ key collapse security to **~$2^{40}$–$2^{50}$ hashes** for `N16` (minutes on a GPU!) and **<$2^{65}$** for `N32` - and **3 signatures** collapse it below **$2^{20}$** (milliseconds!). A front-running miner/attacker watching the mempool can grind `nLockTime`/outputs to forge a theft tx instantly.
   - **Verdict:** **NEVER ship standalone WOTS+ as a user-facing BCH deposit address.** For just **+250 to +420 bytes**, `LMS_H5` (32 spends) or `LMS_H10` (1,024 spends) eliminates the dusting & multi-deposit failure mode completely!

2. **LMS Stateful Risk & How BCH Mitigates (and Doesn't Fully Mitigate) It:**
   - **Advantage on BCH:** Every confirmed LMS spend publishes its 4-byte leaf index `q` on-chain in `scriptSig`, so wallets can verify `next_q = max(local_q, onchain_max_q + 1)` - immune to multiple deposits and batch consolidations (spending 10 UTXOs consumes leaves `q..q+9`).
   - **Residual Multi-Device / Unconfirmed-Tx / Eclipse Risk:** If Device A signs a tx with `q=5` that is still unconfirmed/evicted/offline while Device B (or a wallet tricked by a malicious Fulcrum server) sees `onchain_max_q = 4` and also signs with `q=5`, **leaf `q=5` is reused** → instant WOTS+ compromise of that leaf (though other leaves remain safe, an attacker can forge a DIFFERENT spend tx using leaf `q=5` to drain any *remaining* UTXO at that LMS address!).
   - **Keygen speed in browser:** `LMS_H5` (32 leaves) = ~15 ms JS; `LMS_H10` (1,024 leaves) = **~0.4–0.8 s JS / ~50 ms WASM** (ideal sweet spot!); `LMS_H15` (32k leaves) = ~20 s JS / ~1.5 s WASM; `LMS_H20` (1M leaves) = ~10 min JS (impractical in browser).
   - **Ultimate Fix - The Dual-Path SHRINCS Vault (`OP_IF secp+LMS OP_ELSE secp+SLH-DSA-128s`):**
     - Primary device tracks local monotonic `q` + on-chain sanity check → uses fast **`4.35 KB` (M32)** or **`3.35 KB` (M24)** LMS branch.
     - Any static-seed restore, second device, or uncertain state **strictly uses the stateless `OP_ELSE` `SLH-DSA-SHA2-128s` branch (`9.69 KB`)** to sweep funds to a fresh vault address - guaranteeing **zero leaf reuse on recovery**!

---

## Architectural Conclusions for PQVault

### Core Architecture on `BCH_2026_05`:
1. **Default Mainnet Vault - Universal Hybrid + Q-Day Escape (`(secp256k1 AND SLH-DSA-128s) OR SLH-DSA-128s`, `317 B` router, `~9.77 KB`):**
   - **100% stateless** ($2^{64}$ spends, safe across unlimited devices, static 12-word BIP-39 restores, address reuse, and dusting).
   - **Defense-in-depth** (classical `secp256k1` Schnorr AND NIST FIPS 205 hash-based PQ) plus a hidden **0-SigCheck Q-Day Escape** branch (`HYB-MIG\x02`).
   - **100% key-compatible** with future Upgrade 13 **`CHIP-2026-06` (`0x08`)** native `OP_CHECKSIG`.
2. **Additional Schemes (Chipnet at Launch, Mainnet Later):**
   - **Fast LMS + SPHINCS+ Escape (`(secp256k1 AND LMS-256) OR SLH-DSA-128s`):** ~3.3 KB everyday 256-bit LMS spends + unlimited stateless SLH-DSA Q-Day escape.
   - **Pure PQ (`SLH-DSA-128s`, `LMS-256`, `FN-DSA-512`):** Zero `secp256k1` options (note: `FN-DSA-512` was solved in a single input via SIMD Keccak + Toom-4 Kronecker - see [FNDSA_512_BCH_2026_AUDIT.md](./FNDSA_512_BCH_2026_AUDIT.md)).
   - **N-Way PQ Composition:** Single-input 2-of-2 / 3-of-3 `LMS-256`, 5-of-5 `LMS-192`, and custom multi-family hybrids.

### Wait for **Upgrade 13 (`CHIP-2026-06`+)** (Native Opcodes):
- **Native `0x08` (`secp256k1 + SLH-DSA-SHA2-128s`) P2PKH** (adds native `dsproof-beta` DSPs and removes `redeemScript` overhead).
- **ML-DSA-44/65/87, FN-DSA-1024, and Round 3 non-lattice schemes (`SQIsign`, `MAYO`, `SNOVA`)**: Strictly wait for native C++ registry type bytes in Upgrade 13/14+.
- **Explicitly excluded:** Standalone `WOTS+` (dusting/reuse footgun), `XMSS` (strictly worse than LMS on BCH `hashIters`), `LMS W8` (fails `opCost`), `HAWK` (broken & withdrawn July 2026), and `SP 800-230 SLH-DSA-128-24` (minutes-long signing).

---

*Reproducible live benchmark scripts saved in:*
- [benchmarks/bench_primitives.mjs](./benchmarks/bench_primitives.mjs)
- [benchmarks/bench_hash_schemes.mjs](./benchmarks/bench_hash_schemes.mjs)
- [benchmarks/e2e_fndsa512_final.mjs](./benchmarks/e2e_fndsa512_final.mjs)
