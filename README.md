# PQVault (`pqvault.cash`) - Post-Quantum Bitcoin Cash Vaults

A non-custodial, zero-key-storage Next.js 16 dApp for creating, discovering, funding, and spending **formally verified post-quantum Bitcoin Cash P2SH20 & P2SH32 vaults** directly in native **BCH May 2026 (`BCH_2026_05`) Script** - live on **BCH Mainnet** today, with full **BCH + CashTokens (`SIGHASH_UTXOS`, `0x61`)** support.

- **Web App:** [`https://pqvault.cash`](https://pqvault.cash)
- **Project Overview / Lander (`about` branch):** [`https://about.pqvault.cash`](https://about.pqvault.cash)
- **Formal Verification Guide:** [`https://pqvault.cash/docs/formal-verification`](https://pqvault.cash/docs/formal-verification)
- **BIP-32 HD Derivation Spec:** [`docs/BIP32_DERIVATION.md`](./docs/BIP32_DERIVATION.md)

![PQVault Banner](./public/og-banner.jpg)

## Vault Architectures & Schemes

**Schnorr & SLH-DSA (with Q-Day Escape)** is live on **BCH Mainnet** today with a choice of **P2SH20** (default, exchange-friendly with CashAddr, TokenAddr, and Legacy B58 `3...` deposit addresses) or **P2SH32** (privacy over convenience with a 256-bit script hash). Additional formally verified setups live under **Advanced** on **Chipnet at launch** so they have time to settle and be battle-tested before Mainnet rollout:

| Scheme | Availability | Cryptography | ScriptSig | Notes |
| --- | --- | --- | --- | --- |
| **Schnorr & SLH-DSA + Q-Day Escape (`100'`)** | **Mainnet (Default)** | `(secp256k1 AND SLH-DSA-128s) OR SLH-DSA-128s` (317 B universal router) | `9,765 B` hybrid / `9,785 B` escape | Unlimited spends + hidden 0-SigCheck Q-Day escape (`HYB-MIG\x02`). Safe with address reuse (`pq_pk_2` is never revealed on normal spends) and ready for single-address WC2 apps. |
| **Fast LMS + SPHINCS+ Escape** | Chipnet at launch | `(secp256k1 AND LMS-256) OR SLH-DSA-128s` (311 B router) | `~3.3 KB` fast / `9,785 B` escape | 32 low-fee 256-bit LMS spends + unlimited stateless pure-PQ SLH-DSA escape. |
| **Pure SLH-DSA (`0'`)** | Chipnet at launch | Pure FIPS 205 `SLH-DSA-SHA2-128s` (0 `secp256k1`) | `9,274 B` | 1,412 B redeem, 0 SigChecks, CashTokens `0x61`. |
| **Pure LMS-256 (`2'`)** | Chipnet at launch | Pure RFC 8554 `LMS_SHA256_M32_H5` (0 `secp256k1`) | `~3.1 KB` | 256-bit PQ, 32 leaves/vault, on-chain `q` sync. |
| **Pure FN-DSA-512 (`1'`)** | Chipnet at launch | Pure NIST FIPS 206 `FN-DSA-512` (0 `secp256k1`) | `~9.8 KB` | Real SHAKE-256 + BigInt lattice verification mod `q=12,289`, 0 padding. |
| **SHRINCS Dual-Path & N-Way Composite** | Chipnet at launch | Pattern 3A MAST dual-path or arbitrary 2..8-leg AND / custom `(secp AND PQ_1) OR PQ_2` | `<= 10,000 B` | Policy-hashed deterministic BIP-32 `scheme'` recovery. |

> Sole-owner **P2SH20** (default, exchange-friendly with CashAddr, TokenAddr, and Legacy B58 `3...` / `2...` deposit addresses) and **P2SH32** (256-bit script hash, privacy over convenience) share the exact same hardened BIP-32 `m/20561'/coin_type'/0'/scheme'/0'/index'` derivation path - cross-format replay is cryptographically impossible across all profiles: hybrid, dual-path, and escape profiles use distinct 12 B `[0]` self-pinning preambles (`OP_HASH160` vs `OP_HASH256`), while pure-PQ profiles rely on distinct `OP_UTXOBYTECODE` inside BIP-143 `hashUtxos` and distinct outpoints. See [`docs/BIP32_DERIVATION.md`](./docs/BIP32_DERIVATION.md).

## Documentation & Research Archive

- **BIP-32 Derivation Decisions (`m/20561'`):** [`docs/BIP32_DERIVATION.md`](./docs/BIP32_DERIVATION.md)
- **Formal Verification Suite (Lean 4 + Z3 + BCHN C++20 Oracle):** [`formal/`](./formal/)
- **PQ Feasibility, Audits & Benchmarks:** [`docs/research/README.md`](./docs/research/README.md)

## Key Highlights

- **Formally Verified (`formal/`):**
  - **Lean 4.36.0** machine-checked CashVM kernel & proofs: **20/20 Lake jobs**, **143 theorems** (105 public + 38 private), 0 `sorry`, 0 custom axioms.
  - **Z3 5.5.0 SMT** symbolic CashVM engine validated against **38,347 / 38,347** official BCHN `bch_2026_*` VMB & BigInt test vectors, plus **56/56** contract proofs & mutation checks (**20/20** Universal Hybrid + Q-Day Escape + **36/36** Multi-PQ FN-DSA / LMS / SHRINCS / Hybrid Escape / Composite).
  - **Live BCHN C++20 differential oracle** (`VerifyScript` vs `@bitauth/libauth`): **9/9 suites, 212/212 vectors** across P2SH20 & P2SH32 with 100% consensus and standard validity parity.
- **Full BCH + CashTokens Asset Support:**
  - Aggregate same-category FT deposits with even withdrawal-fee satoshi distribution across multi-token outputs, BCMR metadata icons & decimal formatting, atomic multi-token sweeps, and offline-signed `>100 KB` rapid-burst multi-TX sweeps.
  - Automatic anti-malleability split for ambiguous `0x30` FT + empty-commitment immutable NFT outputs, plus CashTokens genesis-outpoint safety guards.
  - One-click withdrawal fee funding on deposit (connected wallet auto-fund + unconnected exact-amount BIP-21 Fee QR).
- **Zero-Key-Storage Non-Custodial Runtime:**
  - **Zero Key Storage:** PQVault never stores seeds, passphrases, or private keys in your browser or on any server - `rootSeed64` and per-leg secret `Uint8Array` buffers live strictly inside `src/workers/vault.worker.ts` RAM (zeroed via `.fill(0)` on Lock / auto-lock / Sign Out / tab close). Only non-secret public watch cache, activity, LMS counters, and UI preferences are stored locally until Sign Out.
  - **Nonce-Based CSP (`src/proxy.ts`):** Per-request cryptographic nonces (`script-src 'self' 'nonce-...' 'strict-dynamic' 'wasm-unsafe-eval'`), `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
  - **Encrypted Backup v3 & Multi-Vault Bundles:** Native Web Crypto `PBKDF2-SHA512` (310,000 iterations) + `AES-256-GCM` with AAD bound to `network`, `profile`, and `pubkey32`, and ciphertext-authenticated `spec`, `lockingType`, and stateful `lmsMinNextQByLeg` leaf counters.
  - **Fulcrum Cluster Quorum & Configurable Explorers:** `@rpckit/cluster` m-of-n quorum verification across independent Fulcrum servers (strict-majority `3-of-4` on Mainnet, `2-of-2` on Chipnet), plus selectable Mainnet & Chipnet explorers (`explorer.pat.mn` default, `bchexplorer.cash`, `explorer.selene.cash`, and more).

## Live BCH Mainnet Proofs

- **Universal Hybrid + Escape (Branch `<1>` Hybrid, 317 B router, 9,765 B):**
  `aebd17ed98e54d0175371052c1798bf49a47f300d8d4ae5be00a6949c5987732`
- **Universal Q-Day Escape (Branch `<0>` 0-SigCheck `'HYB-MIG\x02'`, 9,785 B):**
  `265b690d764ea3ce0a16fd1600335a160d45468b3359b1f982993cdf03e44535`
- **Pure SLH-DSA + CashTokens (`0x61`, Mutable NFT + 64-bit FT):**
  `6302dd40acf9af4ead81d75f8042e878c9670d0bc65c6b5930f5e78e3321cf86`

## Commands

```bash
npm install
npm test        # Vitest + NIST FIPS 205 ACVP + @noble/post-quantum + @bitauth/libauth + BCHN C++ oracle
npm run typecheck
npm run dev     # http://localhost:3000
npm run build   # 100% offline deterministic Next.js 16 build (self-hosted fonts)
```

## Deploying to Vercel (`pqvault.cash` & `about.pqvault.cash`)

1. **App (`pqvault.cash`):** Deploy the Next.js 16 app from this repo (`master`), configuring `NEXT_PUBLIC_WC_PROJECT_ID`, `NEXT_PUBLIC_WC_RELAY_URL=wss://relay.walletconnect.com`, and `NEXT_PUBLIC_DEFAULT_NETWORK=mainnet`.
2. **Lander (`about.pqvault.cash`):** Deploy the static `about` branch (`outputDirectory: "public"`).
