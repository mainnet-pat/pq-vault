# PQVault BIP-32 Post-Quantum HD Derivation Specification (`m/20561'`)

This document specifies PQVault's deterministic key derivation architecture and records the cryptographic and engineering rationale behind every path component, scheme assignment, and cross-format invariant.

Canonical implementation: [`src/lib/vault/hd-pq.ts`](../src/lib/vault/hd-pq.ts) and [`src/lib/vault/derivation.ts`](../src/lib/vault/derivation.ts).

---

## 1. Path Hierarchy

Every PQVault vault key is derived via standard BIP-32 HMAC-SHA512 (`@bitauth/libauth` `deriveHdPrivateNodeFromSeed`, `deriveHdPath`, `deriveHdPathRelative`) using **strictly hardened (`'`) indices at every level**:

```text
m / 20561' / coin_type' / account' / scheme' / change' / index' / leg'
```

| Level | Component | Values | Rationale |
| --- | --- | --- | --- |
| 1 | `purpose'` | `20561'` (`0x5051` = ASCII `"PQ"`) | Globally disjoint from BIP-44 (`44'`), BIP-49 (`49'`), BIP-84 (`84'`), and BIP-86 (`86'`). |
| 2 | `coin_type'` | `145'` (BCH Mainnet), `1'` (BCH Chipnet) | Standard SLIP-0044 coin types ensuring strict Mainnet / Chipnet key isolation. |
| 3 | `account'` | `0'` (default) | Standard BIP-44 account slot for future multi-account separation. |
| 4 | `scheme'` | Banded registry (see Section 3) | Isolates keys by cryptographic policy so no two contract policies share a signing key. |
| 5 | `change'` | `0'` (receive / vault), `1'` (change) | Standard receive/change split; intentionally **shared** across P2SH20 and P2SH32 (see Section 5). |
| 6 | `index'` | `0', 1', 2', ...` (gap limit `5`, max `256`) | Deterministic sequential vault discovery. |
| 7 | `leg'` | `0', 1', 2', ...` | Isolates per-leg keys inside multi-key contracts (e.g., `secp256k1` vs primary PQ vs hidden escape PQ). |

---

## 2. Why Strictly Hardened-Only (`'`)?

Non-hardened BIP-32 child derivation (`CKDpub`) computes child public keys via elliptic-curve point addition on `secp256k1`. Against a cryptographically relevant quantum computer (or if any single child `secp256k1` private key leaks alongside an `xpub`), non-hardened derivation leaks the parent private key and compromises sibling branches.

By enforcing hardened-only derivation (`'` at all 7 levels, asserted at runtime by `assertHardenedOnlyPqPath`):

- Every hop mixes `0x00 || parentPrivateKey(32B) || ser32(index | 0x80000000)` through `HMAC-SHA512(key = parentChainCode)`.
- Security reduces solely to the symmetric PRF security of HMAC-SHA512 (256-bit quantum security against Grover).
- Exposing a `secp256k1` leg (`leg' = 0'`) - even under a full break of elliptic curves on Q-Day - leaks zero information about the parent node, sibling PQ leg (`leg' = 1'`), or hidden Q-Day escape key (`leg' = 2'`).

---

## 3. `scheme'` Band Registry

Pure PQ bands precede Hybrid bands (`0'..99'` Pure PQ, `100'..199'` Hybrids, `200'..299'` Dual-Path, `0x40000000..0x7fffffff` policy-hashed custom/escape schemes):

| `scheme'` | Profile ID | Policy | UI Placement |
| --- | --- | --- | --- |
| `0'` | `v2-cashtokens` | Pure `SLH-DSA-SHA2-128s` (0 `secp256k1`) | More setups (Advanced) |
| `1'` | `fndsa-pure` | Pure NIST FIPS 206 `FN-DSA-512` (0 `secp256k1`) | More setups (Advanced) |
| `2'` | `lms-pure` | Pure RFC 8554 `LMS_SHA256_M32_H5` (0 `secp256k1`) | More setups (Advanced) |
| `3'` | *(reserved)* | Pure SP 800-208 `LMS_SHA256_M24_H5` | Reserved |
| **`100'`** | **`hybrid`** | **Universal Hybrid + Q-Day Escape: `(secp256k1 AND SLH-DSA-128s) OR SLH-DSA-128s` (`317 B` router)** | **Recommended Default** |
| `101'` | `fndsa-hybrid` | Legacy `secp256k1 AND FN-DSA-512` (recovery only) | Legacy Recovery |
| `102'` | `lms-hybrid` | Legacy `secp256k1 AND LMS-256` (recovery only) | Legacy Recovery |
| `200'` | *(reserved)* | Pure PQ Dual-Path (`LMS-256 OR SLH-DSA-128s`) | Reserved |
| `201'` | `shrincs-dual` | Legacy SHRINCS Dual-Path (recovery only) | Legacy Recovery |
| `0x40000000 \| hash30` | `hybrid-escape` / `composite` | Policy-hashed custom escape `or(and(secp256k1,PQ_1),PQ_2)` or N-way `and(...)` | Advanced / More setups |

### Deterministic Policy-Hashed Band (`0x40000000..0x7fffffff`)

For generalized `(secp256k1 AND PQ_1) OR PQ_2` pairs (such as `Fast LMS + SPHINCS+ Escape` = `or(and(secp256k1,lms-m32-h5),slhdsa-128s)`) and N-way composites (`and(leg0,leg1,...)`), the `scheme'` index is computed deterministically as:

```text
scheme' = 0x40000000 | (uint32_be(SHA256("PQ-POLICY-v1|" || canonical_policy)) & 0x3fffffff)
```

Because `"or(...)"` and `"and(...)"` prefixes are strictly disjoint, escape policies and composite policies can never collide.

---

## 4. Launch Default (`scheme' = 100'`) & Address-Reuse Safety

For the recommended launch profile (`hybrid`, `m/20561'/145'/0'/100'/0'/index'`), every vault derives three hardened legs:

- `leg' = 0'`: `secp256k1` compressed 33-byte keypair (normal spend Schnorr CS+CDS leg).
- `leg' = 1'`: `SLH-DSA-SHA2-128s` 32-byte keypair (normal spend stateless PQ leg).
- `leg' = 2'`: `SLH-DSA-SHA2-128s` 32-byte hidden Q-Day escape keypair (`migrationDerivationPath = m/20561'/145'/0'/100'/0'/index'/2'`).

### Design Decisions

1. **No `(secp256k1 AND PQ)` without Escape:** Any vault whose main path invokes `OP_CHECKSIG` includes the hidden Q-Day escape branch (`<0>`, 0 SigChecks, `'HYB-MIG\x02'`) by default on `100'`. Users cannot accidentally lock funds into a hybrid contract that becomes unspendable if `secp256k1` is deprecated on Q-Day.
2. **Escape Key Privacy Invariant:** The raw escape public key (`leg' = 2'`) NEVER enters `redeemScript`, public specs, localStorage caches, watch-only keys (`98 B = 66 B compound_pk || 32 B HASH256(esc_pk)`), or Bitauth IDE templates. Only its 32-byte double-SHA-256 commitment `HASH256(esc_pk)` is committed in the 317-byte router.
3. **Safe with Address Reuse & Single-Address WalletConnect v2 Apps:** Because `SLH-DSA-128s` is stateless and normal branch `<1>` spends never reveal `esc_pk` (`leg' = 2'`), reusing a `scheme' = 100'` address across multiple deposits and spends does NOT weaken the hidden Q-Day escape branch. Even after repeated normal spends, `esc_pk` remains unrevealed behind `HASH256(esc_pk)` and can sweep all remaining UTXOs atomically on Q-Day. This also enables clean future interoperability with WalletConnect v2 single-address BCH wallet apps.

---

## 5. Why P2SH20 and P2SH32 Share the Same `change' = 0'` Derivation Path

Sole-owner **P2SH20** (`lockingType: "p2sh20"`, the convenience default producing both CashAddr `p...`/`r...` and Legacy Base58 `3...`/`2...` addresses for exchanges that do not support P2SH32 yet) and **P2SH32** (`lockingType: "p2sh32"`, the privacy-over-convenience option with a 256-bit script hash) intentionally derive from the **exact same `m/20561'/coin_type'/account'/scheme'/0'/index'` path and keys**.

### Proof That Cross-Format Collision & Replay Are Impossible

Even though P2SH32 and P2SH20 share the same underlying keypairs (`leg' = 0', 1', 2'`):

1. **Distinct `[0]` 12-Byte Self-Pinning Preamble & `redeemScript` (Hybrid, Dual-Path & Escape Profiles):**
   - P2SH32 preamble: `02aa20c1aa01877e7ec0c788` (`<0xaa20> OP_ACTIVEBYTECODE OP_HASH256 <0x87> OP_CAT OP_CAT OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY`)
   - P2SH20 preamble: `02a914c1a901877e7ec0c788` (`<0xaa20>` -> `<0xa914>`, `OP_HASH256` -> `OP_HASH160`)
   - Pure-PQ profiles (`v2-cashtokens`, `lms-pure`, `fndsa-pure`, and zero-`secp256k1` composites) do not prepend the 12-byte self-pinning preamble; instead, they rely on distinct `OP_UTXOBYTECODE` inside BIP-143 `hashUtxos` and distinct outpoints (items 2 and 3 below), so cross-format replay remains cryptographically impossible across all profiles.
2. **Distinct `lockingScript` (`OP_UTXOBYTECODE`) & Addresses:**
   - P2SH32 locks to `OP_HASH256 <32B> OP_EQUAL` (`35 B`)
   - P2SH20 locks to `OP_HASH160 <20B> OP_EQUAL` (`23 B`)
3. **Distinct Sighash Preimages Across Every Branch:**
   - **Branch `<1>` (Hybrid CS+CDS):** `OP_CHECKSIGVERIFY` signs `scriptCode = redeemScript` (which embeds the distinct 12-byte `[0]` preamble on hybrid/dual/escape profiles) AND `SIGHASH_UTXOS (0x61)` commits to `hashUtxos` (containing the distinct `lockingBytecode`).
   - **Branch `<0>` (Q-Day Escape `'HYB-MIG\x02'`):** `escape_builder` hashes `OP_UTXOBYTECODE` and every input outpoint + output into the rolling SHA-256 digest.
   - **Pure PQ (`0x61`):** Inline BIP-143 sighash hashes the unique `outpoint`, `activeBytecode`, and `hashUtxos` (committing to each input's distinct `OP_UTXOBYTECODE`), preventing any cross-format signature reuse.

Therefore, a signature created for a P2SH20 UTXO can **never** validate against a P2SH32 UTXO (or vice versa), and sharing `change' = 0'` keeps key management minimal and deterministic across both address formats.

> **Security Reminder for P2SH20:** P2SH20 is restricted strictly to **sole-owner vaults** (`compileUniversalVault` rejects P2SH20 whenever any external cosigner leg is present). While 160-bit `OP_HASH160` provides 80-bit Grover quantum preimage resistance, an untrusted party able to influence `redeemScript` could mount a classical `2^80` ASIC collision attack.

---

## 6. 48-Byte PQ Leaf Seed Extraction

NIST FIPS 205 `SLH-DSA-128s`, RFC 8554 `LMS`, and FIPS 206 `FN-DSA-512` key generation require 48 bytes (384 bits) of seed entropy (for SLH-DSA: `SK.seed (16B) || SK.prf (16B) || PK.seed (16B)`).

Each hardened BIP-32 leaf node (`HdPrivateNodeValid`) supplies 64 bytes of independent HMAC-SHA512 output: `privateKey` (32 bytes) and `chainCode` (32 bytes). PQVault extracts full 384-bit entropy without zero-padding:

```text
secp256k1 (leg 0') : privKey32 = legNode.privateKey                         (32 bytes)
PQ schemes         : seed48    = legNode.privateKey || legNode.chainCode[0..16]  (48 bytes)
```

---

## 7. Root Seed Modes (`rootSeed64`)

Both unlock modes produce a standard 64-byte `rootSeed64` fed into `@bitauth/libauth`'s `deriveHdPrivateNodeFromSeed(rootSeed64)` inside the RAM-only Web Worker:

1. **Mode A - Standalone PQ Seed (BIP-39):**
   ```text
   rootSeed64 = deriveSeedFromBip39Mnemonic(mnemonic, { passphrase })   // standard BIP-39 PBKDF2-HMAC-SHA512 (2,048 rounds)
   ```
   Zero elliptic-curve wallet dependency; accepts 12-word (128-bit) or 24-word (256-bit) English BIP-39 mnemonics plus optional BIP-39 passphrase.

2. **Mode B - Connected BCH Wallet + Quantum Passphrase (2-Factor):**
   ```text
   anchor32   = SHA256("BCH-SPHINCS-VAULT-ANCHOR-v1" || walletSigBytes)
   salt       = "BCH-PQVAULT-WALLET-HD-PBKDF2-v1" || anchor32
   rootSeed64 = PBKDF2-HMAC-SHA512(NFKD(quantumPassphrase), salt, iterations = 310_000, dkLen = 64)
   ```
   Requires deterministic `bch_signMessage` verification (double-sign consistency check) so a wallet returning randomized signatures is rejected before derivation. Requires conservative passphrase entropy `>= 100` bits for the Quantum-Safe indicator so even a compromised `secp256k1` wallet on Q-Day leaves the vault protected by the stretched Quantum Passphrase.
