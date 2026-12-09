# Multi-Input Atomic Composition & Split-Input Verification Roadmap (`BCH_2026_05`)

Single-input P2SH32 verification on `BCH_2026_05` is bounded by `MAX_SCRIPT_ELEMENT_SIZE = maximumStandardUnlockingBytecodeLength = 10,000 B` and `maximumOperationCost = 8,032,800`. However, Bitcoin Cash transactions allow up to **`100,000 B` standard transaction size** (up to 10× 10 KB inputs!), native introspection (`OP_INPUTINDEX`, `OP_UTXOBYTECODE`, `OP_OUTPOINTTXHASH`, `OP_UTXOTOKENCATEGORY`, `OP_UTXOTOKENCOMMITMENT`), and `SIGHASH_ALL | SIGHASH_UTXOS | SIGHASH_FORKID` (`0x61`) across ALL inputs atomically.

This document captures the exact **multi-input patterns** reserved for future PQVault releases when composing heavy PQ schemes whose combined witness exceeds `10,000 B`.

---

## Pattern 1: Sibling-Input Atomic Co-Spend ("Auth-Baton" Multi-Input Policy)

**Use cases:**
- **`2-of-2` / `2-of-3` / `3-of-3` `SLH-DSA-SHA2-128s`** (each `SLH-DSA-128s` input is `~9.3–9.8 KB`; impossible in 1 input, trivial across `N` sibling inputs!)
- **3-Way FIPS Standard Multi-Family Hybrid: `secp256k1 + SLH-DSA-SHA2-128s (FIPS 205) + FN-DSA-512 (FIPS 206)`** (`~9.8 KB` on Input 0 + `~9.6 KB` on Input 1 = **`19.4 KB` total**, combining Elliptic Curve + Stateless Hash-Based + Stateless Lattice with 100% NIST FIPS standards!)
- **Multi-party institutional vaults** where Party A holds an `SLH-DSA-128s` key and Party B holds an `FN-DSA-512` or `LMS-256` key.

**How it works (zero trusted parties, 100% consensus-enforced):**
1. **Vault UTXO (Input 0 - holds the BCH / CashTokens):**
   - Its P2SH32 redeemScript verifies **Leg 0** (e.g., `secp256k1 + SLH-DSA-128s`) **AND** enforces via native introspection that **Input 1** spends a specific companion auth-baton locking bytecode (or CashTokens auth NFT category `C_auth`):
     ```text
     // Require companion Input 1 to unlock the exact P2SH32 Auth-Baton contract:
     <1> OP_UTXOBYTECODE <expected_baton_p2sh32_locking_script> OP_EQUALVERIFY
     // (Or require Input 1 to carry a specific immutable auth-baton NFT category!)
     ```
2. **Auth-Baton UTXO (Input 1 - holds ~576–1,000 sats dust, optionally refreshed back to itself on Output `k`):**
   - Its P2SH32 redeemScript verifies **Leg 1** (e.g., `FIPS 206 FN-DSA-512` or a 2nd `SLH-DSA-128s`) over the **exact same transaction** under `SIGHASH_ALL | SIGHASH_UTXOS | SIGHASH_FORKID` (`0x61`), proving both Input 0 and Input 1 authorized the exact same outputs and inputs!
   - Optional self-perpetuating baton covenant: Input 1 can require `Output[last]` to return the baton UTXO back to `<baton_p2sh32_locking_script>` so a single pre-funded dust baton can co-authorize unlimited vault spends!

**UX Tradeoffs:**
- Requires either a pre-funded dust baton UTXO (1 extra UTXO created on setup, or self-renewing on every spend) OR pairing two funded vault UTXOs.
- Because `SIGHASH_ALL | UTXOS | FORKID` commits to EVERY input and output, neither leg can be stripped or replayed without invalidating both signatures.

---

## Pattern 2: Covenant-Split Multi-Input Verification (Single Signature Split Across 2 Inputs)

**Use cases:**
- **`FIPS 206 FN-DSA-1024`** (`n = 1024`, 256-bit lattice security: `19-way Keccak ≈ 4.39M` + `2-level Toom-4 ≈ 5.00M` + SWAR/norm ≈ `~13M opCost` and `~13.5 KB` total - exceeds 1 input by ~1.6×, fits comfortably in **2 inputs**!)
- **`FIPS 205 SLH-DSA-SHA2-128f`** (`17,088 B` signature: FORS + bottom hypertree layers `0..10` on Input 0, top hypertree layers `11..21` on Input 1!).
- **`HAETAE-120`** (KpqC compact lattice: Keccak expansion of matrix `A` split on Input 0, polynomial inner products on Input 1!).

**How it works (zero-trust state handoff via CashTokens commitment or OP_RETURN / sibling scriptSig inspection):**
1. **Input 0 (Stage 1 - e.g., FN-DSA-1024 `SHAKE-256 HashToPoint` + `s2` norm):**
   - Verifies `SHAKE-256(r || hk || 0x00 || 0x00 || M_tx)` across 19 parallel SIMD Keccak states (`4.39M opCost`) and checks `||s2||^2`, then computes `state_hash = HASH256(M_tx || W_4B || s2_4B || norm2)`.
   - Enforces via introspection that Input 1 spends the Stage-2 verifier contract committed to `state_hash` (or uses a 2-input covenant where Input 1 reads Input 0's `OP_UTXOTOKENCOMMITMENT` / exact `OP_OUTPUTBYTECODE` matching `OP_RETURN <state_hash>`!).
   - **Cleanest zero-token handoff:** Both Input 0 and Input 1 require `Output[last]` to be an `OP_RETURN <32B state_hash>` (0 sats, 34 bytes!). Input 0 proves `state_hash == HASH256(M_tx || intermediate_state)`; Input 1 reads `OP_OUTPUTBYTECODE` of the last output, verifies its `intermediate_state` hashes to `state_hash`, and completes Stage 2 (`Toom-4` polynomial multiply + `s1` norm check ≤ $\beta^2$)!
2. **Input 1 (Stage 2 - e.g., FN-DSA-1024 `Toom-4` poly mul + `s1` norm ≤ `70,265,242`):**
   - Verifies `OP_OUTPUTBYTECODE(last) == 0x6a20 || HASH256(M_tx || W_4B || s2_4B || norm2)` and executes the `5.00M opCost` Toom-4 multiply + `s1` norm check (`~7.1M opCost < 8.03M`!).

**Total cost for 2-input `FN-DSA-1024`:** ~15–17 KB total TX size (~17,000 sat fee at 1 sat/B), 100% pure `BCH_2026_05` consensus-enforced, zero soft/hard fork needed!

---

## Priority Queue for Future Multi-Input Implementation

1. **Multi-input Auth-Baton 3-Way FIPS Hybrid (`secp256k1 + SLH-DSA-128s + FN-DSA-512`)** - highest security value: combines three completely independent hardness assumptions using 100% standardized FIPS 205 + FIPS 206 algorithms.
2. **Multi-input `M-of-N` `SLH-DSA-128s` / `FN-DSA-512` Multisig** - stateless institutional multisig without LMS leaf tracking.
3. **2-Input Covenant-Split `FN-DSA-1024`** - 256-bit NIST Level 5 stateless lattice verification in pure BCH Script.
