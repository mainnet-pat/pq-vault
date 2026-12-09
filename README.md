# PQVault Lander (`about.pqvault.cash`)

Zero-dependency static Vercel landing page for **PQVault (`about.pqvault.cash`)** on the `about` branch, styled in the **Sanctuary Light** palette to match [`https://pqvault.cash`](https://pqvault.cash).

## Highlights

- **Sanctuary Light Design:** Warm parchment canvas (`#F6F4EF`), elevated ivory chrome (`#FAF8F4`), translucent glass cards (`rgba(255, 255, 255, 0.88)`), Ocean primary CTAs (`#1D4E6B`), Sanctuary Emerald Mainnet/P2SH32 accents (`#1B6B4F`), Warm Amber P2SH20/CashTokens accents (`#8F4F0A`), and Deep Indigo PQ/formal chips (`#384364`).
- **Strict Security Headers & Self-Hosted Fonts:** Self-hosted `Space Grotesk`, `Inter`, and `JetBrains Mono` in `public/fonts/`, `'self'`-only CSP with zero inline scripts or inline `style=""` attributes, plus `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Resource-Policy: same-origin` (with `cross-origin` on `/og-banner.jpg` for social preview cards).
- **Mainnet Launch Alignment:**
  - **Schnorr & SLH-DSA (with Q-Day Escape)** (`(secp256k1 AND SLH-DSA-128s) OR SLH-DSA-128s`, 317 B router) highlighted as **Live on BCH Mainnet**.
  - **P2SH20 (Default)** exchange-friendly format including Legacy B58 (`3...`) addresses alongside **P2SH32 (Privacy Option)** using the same `m/20561'` keys with zero cross-format replay.
  - **Additional Advanced Schemes** (Fast LMS + SPHINCS+ Escape, Pure SLH-DSA, Pure LMS-256, Pure FN-DSA-512, and 2-8 key N-Way Composition) badged as **Chipnet at Launch** so formally verified setups settle safely before Mainnet UI activation.
  - **Zero-Key-Storage Self-Custody:** Highlights RAM-only Web Worker key isolation (no seeds, passphrases, or private keys ever stored; only non-secret public watch addresses and preferences cached locally until Sign Out), CashTokens aggregate deposits, per-coin withdrawal fee funding (connected wallet & BIP-21 Fee QR), configurable explorers (`explorer.pat.mn` default, `bchexplorer.cash`, etc.), formal verification, and 14 live Mainnet proof links on `explorer.pat.mn`.

## Local Preview

```bash
npx serve public -l 3001
```

## Deploy to Vercel

```bash
vercel --prod
```

Or connect the `about` branch directly in Vercel Dashboard (Framework Preset: `Other`, Output Directory: `public`, Build Command: empty - already configured in `vercel.json`).
