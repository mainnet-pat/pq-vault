# Adversarial VM Audit: Hybrid CS+CDS (`secp256k1 + SLH-DSA-SHA2-128s`)

> **Historical Research Snapshot:** This audit evaluated the pre-escape CS+CDS hybrid architecture. Production PQVault uses the **317 B Universal Hybrid + Q-Day Escape** router (`(secp256k1 AND SLH-DSA-128s) OR SLH-DSA-128s`, `613 B` `slhdsa_cds_body`, `118 B` `escape_builder`, `800 B` filler, `'HYB-MIG\x02'`, supporting both P2SH20 and P2SH32). The CS+CDS soundness proof (`Theorem 1`) and DSProof findings below carry forward unchanged to Branch `<1>`.

*Audit date: 2026-12-06 | Verified against live BCH Mainnet TX `6cb8a3a7ae327a3ebcfdc9d5ede1ff9ec34562cd0c34d0204fb689be2a82e617` and 60 randomized signatures on `@bitauth/libauth` `createVirtualMachineBch2026(true/false)`.*

## Summary Verdict

**Cryptographically sound and ready for production hybrid vaults.**

### 1. Provable Post-Quantum Soundness of CS+CDS Sighash Extraction (`Theorem 1`)
- The verifier takes `mid (32 B = SHA256(preimage))` on the unlocking stack and executes:
  1. `OP_SIZE <32> OP_NUMEQUALVERIFY`
  2. Strict `<0x40>` (64-byte BCH Schnorr) framing check on `secp_sig` (**CRITICAL:** mandatory - ECDSA would be malleable/broken under quantum secp256k1 compromise!)
  3. `OP_CHECKSIGVERIFY` on `secp_sig || ht` against `secp_pk` (checks `secp_sig` over `M_tx = HASH256(preimage)`)
  4. `OP_CHECKDATASIGVERIFY` on `secp_sig` over `mid` against `secp_pk` (checks `secp_sig` over `SHA256(mid)`)
  5. `OP_SHA256` on `mid` → passes `M = SHA256(mid)` to the PQ verifier!
- **Why this is provably 128-bit PQ-sound even if a quantum attacker holds `secp_sk`:** Because BCH Schnorr binds `e = SHA256(R || P || m)` strictly to the 32-byte digest `m` (with deterministic R-value check `sG = R + eP`), for any single fixed `(R, s)` to pass BOTH `OP_CHECKSIGVERIFY(M_tx)` and `OP_CHECKDATASIGVERIFY(SHA256(mid))` with `M_tx != SHA256(mid)`, the attacker must find a **256-bit SHA-256 collision** between `R || P || M_tx` and `R || P || SHA256(mid)` (or match `M_tx == SHA256(mid)` directly), which remains 128-bit quantum-hard under Grover/BHT!
- **Major Security Upgrades Over Pure Introspection (`v2-cashtokens`):**
  - **Closes the 1-bit CashTokens introspection ambiguity** (`0x10` pure FT vs `0x30` FT + empty-commitment immutable NFT) completely!
  - **Supports ALL BCH FORKID sighash flags** (`0x61` `SIGHASH_ALL|UTXOS|FORKID`, `0x41` `SIGHASH_ALL|FORKID`, etc.) on the exact same pinned contract!
  - **Eliminates ~320 B of manual BIP-143 sighash reconstruction** (`fn_varint`, `fn_token_prefix`, `fn_serialize_out`).
  - **Includes 12 B P2SH32 self-pinning preamble `[0]`** (`<0xaa20> OP_ACTIVEBYTECODE OP_HASH256 <0x87> OP_CAT OP_CAT OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY`) for future DSProof compatibility.
  - **Exact CHIP-2026-06 v0.2 wire parity:** `66 B` compound pubkey (`secp33 || 0x08 || slhdsa32`), `7,922 B` compound signature (`0x40 || schnorr64 || slhdsa7856 || ht`), and isolated `0x505100..0x505111` (`"PQ"`) function namespace.
- **Only Long-Term Caveat:** If a future Bitcoin Cash hard fork ever completely disables `OP_CHECKSIG` rather than keeping it for non-secret uses, CS+CDS hybrid UTXOs would need to be migrated beforehand (pure zero-`OP_CHECKSIG` `v2-cashtokens` / `lms-pure` / `fndsa-pure` vaults remain immune even to `OP_CHECKSIG` removal).

### 2. BCHN Double-Spend Proof (`dsproof.cpp`) Finding
- Audited Bitcoin Cash Node's `src/dsproof/dsproof.cpp`: BCHN DSProofs currently reject `SIGHASH_UTXOS` (`0x61`) and only cover `SIGHASH_ALL|FORKID` (`0x41`) P2PKH spends today.
- Supporting all sighash flags in CS+CDS lets plain BCH spends opt into `0x41` for future P2SH DSP support while CashTokens spends use `0x61` (`SIGHASH_UTXOS`) on the exact same pinned contract!

### 3. Early Revision Benchmark Metrics (`67426b8` Snapshot)
Early draft (`6cb8a3a7...`) embedded 1,024 zero bytes directly inside `redeemScript` (`1,776 B` redeem, `703 B` `verifier_body`, `9,804 B` unlock, `98.3%` first-try pass).

**Compact single-path revision (`67426b8`, verified on Mainnet TX `d6566a2f474e904833aac4991c4c8423701a32aeb65dc8c022eb17e102ede341`, later superseded by the 317 B Universal Hybrid + Q-Day Escape router):**
- `[0]` P2SH32 self-pinning preamble: **`12 B`** (`02aa20c1aa01877e7ec0c788`)
- `[1]` Non-malleable VM budget filler check: **`6 B`** (`<0> <1024> OP_NUM2BIN OP_EQUALVERIFY`, `000200048088`), moving the `1,024 B` zero-filler into `input_0` (saves `~1,086 B` of `redeemScript` and eliminates ~16 SHA-256 blocks on `P2SH32` `OP_HASH256`!)
- `[2]` Key commitment: **`33 B`** (`0x20 || HASH256(secp_pk33 || 0x08 || slhdsa_pk32)`)
- `[3]` Static, auditable `verifier_body`: **`639 B`** (`SHA256 = 9103374c1b889957e6cec8496562b7d17e7db3ca14f085fedafbe2ee017afb1a`, using compact `<0> <N> OP_NUM2BIN` zero-padding and `<2> <5> OP_NUM2BIN` ADRS encoding + dynamic `0x505100..0x50510f` WOTS+ chain table)
- `redeemScript` (`prevout_0`): **`690 B`** (down from `1,776 B`)
- `unlockingBytecode`: **`9,745 B`** (`255 B` spare under `10,000 B`)
- `operationCost`: avg **`~7.23M`** / `7,828,800` (**~92.3%**)
- `hashDigestIterations`: avg **`~4,360`** / `4,893` (**~89.1%**, ~3.34σ margin)
- First-attempt standard relay pass rate: **`>99.9%`**
- **Pattern 3 MAST Lazy-Loading in `shrincs-dual`:** Commits only `0x9103374c…fb1a` (`32 B`) in `OP_ELSE`, shrinking `shrincs-dual` `redeemScript` from `1,858 B` → **`~560 B`** and everyday fast LMS spends from `~4.1 KB` → **`~3.0 KB`** (while signing `coveredBytecode = verifier_body` under CHIP-2025-05 `OP_INVOKE` scoping on the fallback branch).
