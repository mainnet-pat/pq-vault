/**
 * Universal Multi-PQ & N-Way Composable Bitcoin Cash Script (`BCH_2026_05`) Compiler.
 *
 * Compiles ALL PQVault vault profiles into canonical P2SH20 or P2SH32 contracts:
 *   1. `hybrid`         - Default Universal Hybrid + Q-Day Escape `(secp256k1 AND SLH-DSA-128s) OR SLH-DSA-128s` on scheme `100'` (317 B router, 56 B universal hybrid_prefix, 118 B rolling-hash escape_builder 'HYB-MIG\\x02', 613 B slhdsa_cds_body, 800 B filler, 9,765 B hybrid / 9,785 B 0-SigCheck escape)
 *   2. `hybrid-escape`  - Generalized Universal Q-Day Escape `(secp256k1 AND PQ_1) OR PQ_2` across all 4 PQ schemes (305-317 B router, e.g. Fast LMS-256 + SLH-DSA Escape at 311 B)
 *   3. `v2-cashtokens`  - Frozen Pure `SLH-DSA-SHA2-128s` (1,412 B redeem, 9,274 B scriptSig, zero secp256k1)
 *   4. `shrincs-dual`   - Dual-Path `OP_IF (secp256k1 + LMS-256 H5) OP_ELSE (Pattern 3A MAST lazy-loaded Universal Hybrid SLH-DSA-128s)` (590 B redeem, ~3.07 KB fast / ~9.75 KB fallback)
 *   5. `lms-pure`       - Pure 256-bit PQ `LMS_SHA256_M32_H5_W4` (zero secp256k1, ~3,080 B scriptSig)
 *   6. `lms-hybrid`     - Fast 256-bit Hybrid `secp256k1 + LMS_SHA256_M32_H5_W4` (~2,940 B scriptSig)
 *   7. `fndsa-pure`     - Pure NIST FIPS 206 `FN-DSA-512` (zero secp256k1, ~9,680 B scriptSig, 0 pad)
 *   8. `fndsa-hybrid`   - Lattice Hybrid `secp256k1 + FIPS 206 FN-DSA-512` (CS+CDS, ~9,530 B scriptSig, 0 pad)
 *   9. `composite`      - Arbitrary N-Way AND-Composition (2..8 legs of secp256k1, LMS-256, LMS-192, SLH-DSA-128s, FN-DSA-512)
 *
 * Security invariants enforced across EVERY compiled contract:
 *   - CS+CDS contracts include the 12 B P2SH32/P2SH20 self-pinning preamble `[0]` and enforce strict
 *     64-byte BCH Schnorr framing (`0x40` / `OP_SIZE 65` + `OP_SIZE 64`) for provable PQ soundness.
 *   - LMS verifiers enforce exact RFC 8554 / SP 800-208 `lmots_type`, `lms_type`, and `q < 2^H` bounds.
 *   - Pure-PQ zero-secp contracts use exact BIP-143 CashTokens `0x61` (`SIGHASH_ALL|UTXOS|FORKID`) introspection.
 *   - Every contract enforces `scriptSig <= 10,000 B` single-input standardness.
 */

import { type Output, type TransactionBch, hash256, sha256 } from "@bitauth/libauth";
import { bytesToHex, concatBytes, hexToBytes, reverseBytes } from "../crypto/bytes";
import {
  HYBRID_COMPOUND_SIG_SIZE,
  SECP256K1_PUBKEY_SIZE,
  buildHybridCompoundPubkey,
  isValidSecp256k1CompressedPubkey,
  parseHybridCompoundPubkey,
} from "../crypto/secp256k1-check";
import { SLHDSA_PUBKEY_SIZE, SLHDSA_SIG_SIZE } from "../crypto/slhdsa128s";
import {
  LMS_D_INTR,
  LMS_D_LEAF,
  LMS_D_MESG,
  LMS_D_PBLC,
  LMS_PARAMS,
  type LmsParamId,
  u32be,
} from "../crypto/lms";
import {
  FNDSA512_VK_SIZE,
  computeFndsa512KeyCommit,
} from "../crypto/fndsa512-check";
import {
  type CashAddrPrefix,
  buildP2sh20LockingScript,
  buildP2sh32LockingScript,
  encodeCashAddr,
  encodeLegacyP2sh20Address,
  hash160,
  lockingScriptToElectrumScripthash,
} from "../bch/cashaddr";
import {
  OP_0,
  OP_1,
  OP_1ADD,
  OP_1SUB,
  OP_2,
  OP_2DROP,
  OP_2DUP,
  OP_2SWAP,
  OP_4,
  OP_7,
  OP_8,
  OP_9,
  OP_ACTIVEBYTECODE,
  OP_ADD,
  OP_AND,
  OP_BEGIN,
  OP_BIN2NUM,
  OP_CAT,
  OP_CHECKDATASIGVERIFY,
  OP_CHECKSIGVERIFY,
  OP_DEFINE,
  OP_DEPTH,
  OP_DROP,
  OP_DUP,
  OP_ELSE,
  OP_ENDIF,
  OP_EQUAL,
  OP_EQUALVERIFY,
  OP_FROMALTSTACK,
  OP_GREATERTHAN,
  OP_HASH160,
  OP_HASH256,
  OP_IF,
  OP_IFDUP,
  OP_INPUTINDEX,
  OP_INPUTSEQUENCENUMBER,
  OP_INVOKE,
  OP_LESSTHAN,
  OP_LSHIFTNUM,
  OP_MOD,
  OP_MUL,
  OP_NEGATE,
  OP_NIP,
  OP_NOT,
  OP_NUM2BIN,
  OP_NUMEQUAL,
  OP_NUMEQUALVERIFY,
  OP_NUMNOTEQUAL,
  OP_OUTPOINTINDEX,
  OP_OUTPOINTTXHASH,
  OP_OUTPUTBYTECODE,
  OP_OUTPUTTOKENAMOUNT,
  OP_OUTPUTTOKENCATEGORY,
  OP_OUTPUTTOKENCOMMITMENT,
  OP_OUTPUTVALUE,
  OP_OVER,
  OP_PICK,
  OP_REVERSEBYTES,
  OP_ROLL,
  OP_ROT,
  OP_RSHIFTBIN,
  OP_RSHIFTNUM,
  OP_SHA256,
  OP_SIZE,
  OP_SPLIT,
  OP_SUB,
  OP_SWAP,
  OP_TOALTSTACK,
  OP_TUCK,
  OP_TXINPUTCOUNT,
  OP_TXLOCKTIME,
  OP_TXOUTPUTCOUNT,
  OP_TXVERSION,
  OP_UNTIL,
  OP_UTXOBYTECODE,
  OP_UTXOTOKENAMOUNT,
  OP_UTXOTOKENCATEGORY,
  OP_UTXOTOKENCOMMITMENT,
  OP_UTXOVALUE,
  OP_VERIFY,
  ScriptBuilder,
  encodeMinimalPush,
  minimalPushLen,
} from "./opcodes";
import { buildVaultRedeemScript as buildLegacyV2RedeemScript } from "./script";
import {
  FNDSA512_CDS_PUBKEY_SIZE,
  buildFndsa512VerifyBody,
  encodeFndsa512CdsPubkey,
  getCanonicalFndsa512CdsBodyBytes,
} from "./fndsa-script";

export const MAX_STANDARD_SCRIPTSIG_BYTES = 10_000;

export type PqLegKind = "slhdsa-128s" | "lms-m32-h5" | "lms-m24-h5" | "fndsa-512";

export type VaultLegKind = "secp256k1" | PqLegKind;

export type VaultLockingType = "p2sh32" | "p2sh20";

export const HYBRID_P2SH20_PREAMBLE_HEX = "02a914c1a901877e7ec0c788";

export const P2SH20_SECURITY_WARNING =
  "Exchange-friendly legacy format. P2SH32 is safer when supported.";

export type VaultProfileId =
  | "hybrid"
  | "v7-a"
  | "v7-b"
  | "v7-c"
  | "hybrid-escape"
  | "v2-cashtokens"
  | "shrincs-dual"
  | "lms-pure"
  | "lms-hybrid"
  | "fndsa-pure"
  | "fndsa-hybrid"
  | "composite";

export interface VaultLegPublic {
  kind: VaultLegKind;
  /** Hex-encoded public key: 33B secp, 32B SLH-DSA, 48B LMS-M32, 40B LMS-M24, 897B FN-DSA-512. */
  pubkeyHex: string;
  /** Optional short label for UI (e.g. "My Key" or "Cosigner B"). */
  label?: string;
  /** True when externally provided watch/cosigner key (not derived from local seed). */
  external?: boolean;
}

export interface VaultSpec {
  profile: VaultProfileId;
  /**
   * Ordered public keys for all legs in this vault:
   *  - `hybrid`:        [secp256k1, slhdsa-128s] + `escapePqKind: "slhdsa-128s"` + `escapePkHashHex` (32B HASH256(slhdsa_pk_2), 317 B Universal Hybrid + Q-Day Escape router on scheme `100'`)
   *  - `hybrid-escape`: [secp256k1, PQ_1] + `escapePqKind` (PQ_2) + `escapePkHashHex` (32B HASH256(esc_pk_wire), 305-317 B router)
   *  - `v2-cashtokens`: [slhdsa-128s]
   *  - `shrincs-dual`:  [secp256k1, lms-m32-h5, slhdsa-128s]
   *  - `lms-pure`:      [lms-m32-h5]
   *  - `lms-hybrid`:    [secp256k1, lms-m32-h5]
   *  - `fndsa-pure`:    [fndsa-512]
   *  - `fndsa-hybrid`:  [secp256k1, fndsa-512]
   *  - `composite`:     any 2..8 valid legs fitting within 10,000 B single-input scriptSig
   */
  legs: VaultLegPublic[];
  /**
   * For `hybrid-escape`: 32-byte `HASH256(esc_pk_wire)` P2PKH32 commitment embedded in the
   * 305-317 B `prevout_0` router. Keeps raw escape PQ public keys strictly private in worker
   * RAM / AES-256-GCM backups, never leaking them into public specs, localStorage caches,
   * watch-only keys, or shareable Bitauth IDE templates.
   */
  escapePkHashHex?: string;
  /**
   * For `hybrid-escape`: the hidden pure-PQ scheme (`PQ_2`) committed on the `<0>` Q-Day escape branch.
   */
  escapePqKind?: PqLegKind;
  /**
   * P2SH locking format: default `"p2sh32"` (128-bit classical & PQ security; required for multi-party vaults),
   * or optional `"p2sh20"` (sole-owner vaults only, for legacy wallets/exchanges lacking CashAddr/P2SH32 support).
   */
  lockingType?: VaultLockingType;
}

export interface VaultProfileMetadata {
  id: VaultProfileId;
  name: string;
  shortName: string;
  tagline: string;
  familyBadge: string;
  securityBits: string;
  stateful: boolean;
  hasDualPathFallback: boolean;
  usesSecp256k1: boolean;
  usesLattice?: boolean;
  recommended?: boolean;
  approxScriptSigBytes: string;
}

export const LATTICE_SAFETY_WARNING =
  "Lattice-based scheme (NTRU): relies on newer structured lattice assumptions and is not proven to be as safe as hash-based schemes (SPHINCS+ / LMS), whose security reduces solely to SHA-256.";

export const LATTICE_SAFETY_SHORT =
  "Lattice assumptions - not proven to be as safe as hash-based schemes (SPHINCS+ / LMS)";

export const VAULT_PROFILE_META: Record<VaultProfileId, VaultProfileMetadata> = {
  hybrid: {
    id: "hybrid",
    name: "SPHINCS+ & Schnorr (Hybrid + Q-Day Escape)",
    shortName: "SPHINCS+ & Schnorr",
    tagline:
      "317 B Universal Hybrid + Q-Day Escape: spend with Schnorr + SLH-DSA-128s, or sweep via hidden 0-SigCheck pure SLH-DSA escape.",
    familyBadge: "Hybrid + Escape",
    securityBits: "128-bit PQ + Classical",
    stateful: false,
    hasDualPathFallback: true,
    usesSecp256k1: true,
    recommended: true,
    approxScriptSigBytes: "9,765 B / 9,785 B",
  },
  "v7-a": {
    id: "v7-a",
    name: "Schnorr OR SPHINCS+ v7 (Profile A · Aggregating)",
    shortName: "v7 Profile A",
    tagline:
      "62 B shell + 105 B router_a (secp0 OR 0x08-tagged slh) with 271 B classical spends, 64 B followers (~949 in/TX), and 0-SigCheck PQV-SH escape.",
    familyBadge: "v7 Profile A",
    securityBits: "Classical + 128-bit PQ Escape",
    stateful: false,
    hasDualPathFallback: true,
    usesSecp256k1: true,
    approxScriptSigBytes: "271 B + 64 B/in",
  },
  "v7-b": {
    id: "v7-b",
    name: "SPHINCS+ & Schnorr v7 (Profile B · Aggregating)",
    shortName: "v7 Profile B",
    tagline:
      "62 B shell + 69 B branchless router_b ((secp0 AND slh1) OR slh2) with 64 B followers (~859 in/TX), reusable address, and 0-CS escape.",
    familyBadge: "v7 Profile B",
    securityBits: "128-bit PQ + Classical",
    stateful: false,
    hasDualPathFallback: true,
    usesSecp256k1: true,
    approxScriptSigBytes: "9,777 B + 64 B/in",
  },
  "v7-c": {
    id: "v7-c",
    name: "Pure SPHINCS+ v7 (Profile C · Aggregating)",
    shortName: "v7 Profile C",
    tagline:
      "62 B shell + 62 B router_c (zero secp256k1 keys at rest, 0x08-tagged slh) with 64 B followers (~860 in/TX via ephemeral cs_cds_sighash) and 0-CS mode.",
    familyBadge: "v7 Profile C",
    securityBits: "128-bit Pure Hash PQ",
    stateful: false,
    hasDualPathFallback: true,
    usesSecp256k1: false,
    approxScriptSigBytes: "9,759 B + 64 B/in",
  },
  "hybrid-escape": {
    id: "hybrid-escape",
    name: "secp256k1 Escape ((secp256k1 AND PQ_1) OR PQ_2)",
    shortName: "secp256k1 Escape",
    tagline:
      "305-317 B Q-Day router: spend normally with Schnorr + PQ_1, or sweep via hidden 0-SigCheck pure-PQ escape PQ_2.",
    familyBadge: "secp Escape",
    securityBits: "128-256-bit Dual-Branch",
    stateful: false,
    hasDualPathFallback: true,
    usesSecp256k1: true,
    approxScriptSigBytes: "2.4-9.8 KB",
  },
  "shrincs-dual": {
    id: "shrincs-dual",
    name: "Fast Dual-Path (SHRINCS: LMS + SLH-DSA)",
    shortName: "SHRINCS",
    tagline: "3.0 KB fast 256-bit LMS everyday + MAST lazy-loaded SLH-DSA recovery.",
    familyBadge: "EC + LMS / SLH",
    securityBits: "256-bit fast / 128-bit fallback",
    stateful: true,
    hasDualPathFallback: true,
    usesSecp256k1: true,
    approxScriptSigBytes: "3.0 KB / 9.7 KB",
  },
  "fndsa-hybrid": {
    id: "fndsa-hybrid",
    name: "Lattice Hybrid (secp256k1 + FN-DSA-512)",
    shortName: "FN-DSA Hybrid",
    tagline: "NIST FIPS 206 Falcon-512 lattice + Schnorr CS+CDS in one input.",
    familyBadge: "EC + Lattice",
    securityBits: "128-bit Lattice + Classical",
    stateful: false,
    hasDualPathFallback: false,
    usesSecp256k1: true,
    usesLattice: true,
    approxScriptSigBytes: "~9.5 KB",
  },
  "fndsa-pure": {
    id: "fndsa-pure",
    name: "Pure Lattice (FIPS 206 FN-DSA-512)",
    shortName: "Pure FN-DSA",
    tagline: "Zero secp256k1. Pure NIST FIPS 206 Falcon-512 with CashTokens 0x61.",
    familyBadge: "Pure Lattice",
    securityBits: "128-bit Lattice PQ",
    stateful: false,
    hasDualPathFallback: false,
    usesSecp256k1: false,
    usesLattice: true,
    approxScriptSigBytes: "~9.7 KB",
  },
  "lms-hybrid": {
    id: "lms-hybrid",
    name: "Compact 256-bit Hybrid (secp256k1 + LMS)",
    shortName: "LMS Hybrid",
    tagline: "3.3× smaller & cheaper spends with 256-bit RFC 8554 LMS + Schnorr.",
    familyBadge: "EC + LMS-256",
    securityBits: "256-bit PQ + Classical",
    stateful: true,
    hasDualPathFallback: false,
    usesSecp256k1: true,
    approxScriptSigBytes: "~2.9 KB",
  },
  "lms-pure": {
    id: "lms-pure",
    name: "Pure 256-bit Hash (RFC 8554 LMS-M32)",
    shortName: "Pure LMS-256",
    tagline: "Zero secp256k1. Compact 256-bit PQ (32 spends/vault, on-chain q sync).",
    familyBadge: "Pure LMS-256",
    securityBits: "256-bit Hash PQ",
    stateful: true,
    hasDualPathFallback: false,
    usesSecp256k1: false,
    approxScriptSigBytes: "~3.1 KB",
  },
  "v2-cashtokens": {
    id: "v2-cashtokens",
    name: "Pure Stateless Hash (SLH-DSA-128s)",
    shortName: "Pure SLH-DSA",
    tagline: "Zero secp256k1. Stateless 1,412 B SLH-DSA-128s contract matching live Mainnet proof.",
    familyBadge: "Pure Hash",
    securityBits: "128-bit Hash PQ",
    stateful: false,
    hasDualPathFallback: false,
    usesSecp256k1: false,
    approxScriptSigBytes: "9,274 B",
  },
  composite: {
    id: "composite",
    name: "Custom N-Way Composition (2, 3, N)",
    shortName: "Custom N-Way",
    tagline: "Compose any mix of secp256k1, LMS-256, LMS-192, SLH-DSA, or FN-DSA.",
    familyBadge: "N-Way Custom",
    securityBits: "Composable PQ",
    stateful: false,
    hasDualPathFallback: false,
    usesSecp256k1: false,
    approxScriptSigBytes: "≤ 10,000 B",
  },
};

export const LEG_DISPLAY_META: Record<
  VaultLegKind,
  {
    name: string;
    shortName: string;
    family: "classical" | "hash" | "lattice";
    stateful: boolean;
    securityBits: number;
    pubkeyBytes: number;
    witnessBytesApprox: number;
    redeemOverheadApprox: number;
  }
> = {
  secp256k1: {
    name: "secp256k1 Schnorr",
    shortName: "secp256k1",
    family: "classical",
    stateful: false,
    securityBits: 128,
    pubkeyBytes: SECP256K1_PUBKEY_SIZE,
    witnessBytesApprox: 66,
    redeemOverheadApprox: 48,
  },
  "lms-m32-h5": {
    name: "LMS-256 (RFC 8554 H5)",
    shortName: "LMS-256",
    family: "hash",
    stateful: true,
    securityBits: 256,
    pubkeyBytes: LMS_PARAMS["lms-m32-h5"].pubkeyBytes,
    witnessBytesApprox: 3 + LMS_PARAMS["lms-m32-h5"].sigBytes,
    redeemOverheadApprox: 60,
  },
  "lms-m24-h5": {
    name: "LMS-192 (SP 800-208 H5)",
    shortName: "LMS-192",
    family: "hash",
    stateful: true,
    securityBits: 192,
    pubkeyBytes: LMS_PARAMS["lms-m24-h5"].pubkeyBytes,
    witnessBytesApprox: 3 + LMS_PARAMS["lms-m24-h5"].sigBytes,
    redeemOverheadApprox: 52,
  },
  "slhdsa-128s": {
    name: "SLH-DSA-SHA2-128s (FIPS 205)",
    shortName: "SLH-DSA",
    family: "hash",
    stateful: false,
    securityBits: 128,
    pubkeyBytes: SLHDSA_PUBKEY_SIZE,
    witnessBytesApprox: 3 + SLHDSA_SIG_SIZE,
    redeemOverheadApprox: 655,
  },
  "fndsa-512": {
    name: "FN-DSA-512 (FIPS 206 Falcon)",
    shortName: "FN-DSA-512",
    family: "lattice",
    stateful: false,
    securityBits: 128,
    pubkeyBytes: FNDSA512_VK_SIZE,
    witnessBytesApprox: 5790,
    redeemOverheadApprox: 3560,
  },
};

export function legKindUsesLattice(kind: VaultLegKind): boolean {
  return LEG_DISPLAY_META[kind].family === "lattice";
}

export function profileUsesLattice(
  profile: VaultProfileId,
  legKinds?: readonly VaultLegKind[],
  escapePqKind?: PqLegKind
): boolean {
  if (profile === "composite") {
    return Boolean(legKinds?.some(legKindUsesLattice));
  }
  if (
    profile === "hybrid" ||
    profile === "v7-a" ||
    profile === "v7-b" ||
    profile === "hybrid-escape"
  ) {
    return Boolean(
      legKinds?.some(legKindUsesLattice) || (escapePqKind && legKindUsesLattice(escapePqKind))
    );
  }
  return Boolean(VAULT_PROFILE_META[profile].usesLattice);
}

export function specUsesLattice(spec: VaultSpec): boolean {
  return (
    spec.legs.some((leg) => legKindUsesLattice(leg.kind)) ||
    Boolean(spec.escapePqKind && legKindUsesLattice(spec.escapePqKind))
  );
}

export function isUniversalHybridEscapeProfile(profile: VaultProfileId): boolean {
  return (
    profile === "hybrid" ||
    profile === "v7-a" ||
    profile === "v7-b" ||
    profile === "hybrid-escape"
  );
}

// ─── Universal Hybrid + Escape Composable Modules (317 B prevout_0, 'HYB-MIG\x02') ──

export const HYBRID_MAINNET_TXID =
  "aebd17ed98e54d0175371052c1798bf49a47f300d8d4ae5be00a6949c5987732";
export const HYBRID_ESCAPE_MAINNET_TXID =
  "265b690d764ea3ce0a16fd1600335a160d45468b3359b1f982993cdf03e44535";
export const HYBRID_MAINNET_LOCK_HASH256 =
  "c1a354f0d3dfc1dd16d82042158a667799756fee2e1d059111f6a46f0ae02d83";
export const PQCASH_V2_MAINNET_TXID =
  "db797e723472476bbc642efdba088bb3d2039f4f84f9aba79d67e363f2474da9";

/** Canonical `[0]` 12 B P2SH32 self-pinning preamble (`02aa20c1aa01877e7ec0c788`). */
export const HYBRID_PREAMBLE_HEX = "02aa20c1aa01877e7ec0c788";
export const HYBRID_PREFIX_BYTES = 56;
export const HYBRID_PREFIX_SHA256 =
  "17ebc58c78af740a5226a809a2b882c8f021cfbd31e7dffd74283b5a4e0d002a";
export const HYBRID_SLHDSA_INIT_BYTES = 294;
export const HYBRID_SLHDSA_INIT_SHA256 =
  "76894a2a1b554bc360ed5c1a100cd988e52538217196af13b5775f6fbe6f0ee7";
export const HYBRID_SLHDSA_CDS_CORE_BYTES = 319;
export const HYBRID_SLHDSA_CDS_CORE_SHA256 =
  "d4236ef48ad5dd6694202fe5dbbc0b330607b11dbc5e8915a7aef8bb46071663";
export const HYBRID_SLHDSA_CDS_BODY_BYTES = 613;
export const HYBRID_SLHDSA_CDS_BODY_SHA256 =
  "8ecc835c00c712cdccd365813294507f90388f3a255c30a486b23dd2f44b5b37";
/** Universal standalone SLH-DSA `verifier_body` (670 B = 1 B <0x08> + 56 B hybrid_prefix + 613 B slhdsa_cds_body). */
export const HYBRID_VERIFIER_BODY_BYTES = 670;
export const HYBRID_VERIFIER_BODY_SHA256 =
  "2f90d80d4f4a6c42c112c73e73c9521b40cd0aacb52d8dbf10f813c998bf1b24";
/** Canonical 118 B `'HYB-MIG\x02'` full-TX rolling-hash commitment builder (`escape_builder`). */
export const HYBRID_ESCAPE_BUILDER_BYTES = 118;
export const HYBRID_ESCAPE_BUILDER_SHA256 =
  "6c7e005a07012b0720fe2e08c1a928c0f50fc493c1e20fdba286e17bb76931ba";
export const HYBRID_ESCAPE_BLANK_REDEEM_BYTES = 305;
export const HYBRID_ESCAPE_REDEEM_BYTES = 317;
export const HYBRID_ESCAPE_FILLER_BYTES = 800;
export const HYBRID_ESCAPE_HYBRID_SCRIPTSIG_BYTES = 9765;
export const HYBRID_ESCAPE_SCRIPTSIG_BYTES = 9785;

/** Domain tag for `escape_builder` rolling-hash full-TX digest: `'HYB-MIG\x02'`. */
export const HYBRID_ESCAPE_DOMAIN = Uint8Array.of(
  0x48, 0x59, 0x42, 0x2d, 0x4d, 0x49, 0x47, 0x02
);

// Backward-compatible constant aliases
export const PQCASH_V2_PREAMBLE_HEX = HYBRID_PREAMBLE_HEX;
export const PQCASH_V2_FILLER_BYTES = HYBRID_ESCAPE_FILLER_BYTES;
export const PQCASH_V2_HYBRID_PREFIX_BYTES = HYBRID_PREFIX_BYTES;
export const PQCASH_V2_HYBRID_PREFIX_SHA256 = HYBRID_PREFIX_SHA256;
export const PQCASH_V2_SLHDSA_CDS_BODY_BYTES = HYBRID_SLHDSA_CDS_BODY_BYTES;
export const PQCASH_V2_SLHDSA_CDS_BODY_SHA256 = HYBRID_SLHDSA_CDS_BODY_SHA256;
export const PQCASH_V2_VERIFIER_BODY_BYTES = HYBRID_VERIFIER_BODY_BYTES;
export const PQCASH_V2_VERIFIER_BODY_SHA256 = HYBRID_VERIFIER_BODY_SHA256;
export const PQCASH_V2_REDEEM_BYTES = HYBRID_ESCAPE_REDEEM_BYTES;
export const PQCASH_V2_SCRIPTSIG_BYTES = HYBRID_ESCAPE_HYBRID_SCRIPTSIG_BYTES;

const ZEROS_3 = new Uint8Array(3);

// Router lazy-loaded MAST Function IDs (7-byte ASCII tags, zero collision with PQ plug-ins):
export const FN_HYB_CDS = Uint8Array.of(0x48, 0x59, 0x42, 0x2d, 0x43, 0x44, 0x53); // 'HYB-CDS'
export const FN_ESC_BLD = Uint8Array.of(0x45, 0x53, 0x43, 0x2d, 0x42, 0x4c, 0x44); // 'ESC-BLD'
export const FN_ESC_CDS = Uint8Array.of(0x45, 0x53, 0x43, 0x2d, 0x43, 0x44, 0x53); // 'ESC-CDS'

// 'SLH' namespace (0x534c48):
//   - 3-byte 'SLH' (0x534c48): outer MAST Fn ID in Pattern 3A (`shrincs-dual`)
//   - 0x534c4800..0x534c480f: WOTS+ hash chains d = 0..15
//   - 0x534c4810: fn_merkle, 0x534c4811: fn_wots_pk
export const PQCASH_V2_SLH_FN_PREFIX = Uint8Array.of(0x53, 0x4c, 0x48);
const FN_SLH_MERKLE = Uint8Array.of(0x53, 0x4c, 0x48, 0x10);
const FN_SLH_WOTS = Uint8Array.of(0x53, 0x4c, 0x48, 0x11);

/**
 * 1-byte scheme dispatch tags and filler parameters for all PQ schemes pluggable into
 * the Universal Hybrid + Escape wrapper (`(secp256k1 AND PQ_1) OR PQ_2`).
 * `0x08` is the normative CHIP-2026-06 v0.2 tag for SLH-DSA-SHA2-128s; `0x09..0x0b` sit
 * in the CHIP-2026-06 unassigned 1-byte small-int range (`OP_9..OP_11`).
 */
export const UNIVERSAL_PQ_SCHEME_META: Record<
  PqLegKind,
  {
    tagByte: number;
    fillerBytes: number;
    wirePubkeyBytes: number;
    approxSigBytes: number;
  }
> = {
  "slhdsa-128s": {
    tagByte: 0x08,
    fillerBytes: HYBRID_ESCAPE_FILLER_BYTES,
    wirePubkeyBytes: SLHDSA_PUBKEY_SIZE,
    approxSigBytes: SLHDSA_SIG_SIZE,
  },
  "lms-m32-h5": {
    tagByte: 0x09,
    fillerBytes: 0,
    wirePubkeyBytes: LMS_PARAMS["lms-m32-h5"].pubkeyBytes,
    approxSigBytes: LMS_PARAMS["lms-m32-h5"].sigBytes,
  },
  "lms-m24-h5": {
    tagByte: 0x0a,
    fillerBytes: 0,
    wirePubkeyBytes: LMS_PARAMS["lms-m24-h5"].pubkeyBytes,
    approxSigBytes: LMS_PARAMS["lms-m24-h5"].sigBytes,
  },
  "fndsa-512": {
    tagByte: 0x0b,
    fillerBytes: 0,
    wirePubkeyBytes: FNDSA512_CDS_PUBKEY_SIZE,
    approxSigBytes: 4740,
  },
};

// PQVault auxiliary namespace (0x5051 = "PQ") for BIP-143 introspection & LMS helpers
const FN_PQ_U32LE = Uint8Array.of(0x50, 0x51, 0x20);
const FN_PQ_CSIZE = Uint8Array.of(0x50, 0x51, 0x21);
const FN_PQ_TOKPREFIX = Uint8Array.of(0x50, 0x51, 0x22);
const FN_PQ_SER_TXOUT = Uint8Array.of(0x50, 0x51, 0x23);
const FN_PQ_LMS_M32_H5 = Uint8Array.of(0x50, 0x51, 0x30);
const FN_PQ_LMS_M24_H5 = Uint8Array.of(0x50, 0x51, 0x31);
const LMS32_FN_PREFIX = Uint8Array.of(0x50, 0x52); // 0x505200..0x50520f (n=32 W4 chains)
const LMS24_FN_PREFIX = Uint8Array.of(0x50, 0x53); // 0x505300..0x50530f (n=24 W4 chains)

const LMS32_STEP_SUFFIX = new ScriptBuilder()
  .op(OP_CAT, OP_SWAP, OP_CAT, OP_SHA256)
  .toBytes();

const LMS24_STEP_SUFFIX = new ScriptBuilder()
  .op(OP_CAT, OP_SWAP, OP_CAT, OP_SHA256)
  .num(24)
  .op(OP_SPLIT, OP_DROP)
  .toBytes();

function emitDynamicLmsChainTable(s: ScriptBuilder, n: 24 | 32): void {
  const prefix = n === 32 ? LMS32_FN_PREFIX : LMS24_FN_PREFIX;
  const suffix = n === 32 ? LMS32_STEP_SUFFIX : LMS24_STEP_SUFFIX;
  s.comment(`=== Dynamic LMS W4 Chain Table (n=${n}, Fns 0x${bytesToHex(prefix)}00..0f) ===`);
  s.data(suffix, `LMS${n}_STEP_SUFFIX`);
  s.num(0).op(OP_DUP).data(concatBytes(prefix, Uint8Array.of(0x0f))).op(OP_DEFINE);
  s.num(14);
  s.op(OP_BEGIN);
  s.data(Uint8Array.of(OP_OVER));
  s.op(OP_OVER).num(80).op(OP_ADD);
  s.op(OP_CAT);
  s.num(3).op(OP_PICK, OP_CAT);
  s.op(OP_ROT, OP_CAT);
  s.op(OP_TUCK, OP_OVER);
  s.data(prefix).op(OP_SWAP, OP_CAT);
  s.op(OP_DEFINE);
  s.op(OP_1SUB, OP_DUP, OP_NOT);
  s.op(OP_UNTIL);
  s.op(OP_DROP, OP_SWAP);
  s.data(Uint8Array.of(OP_OVER, 0x01, 0x00));
  s.op(OP_SWAP, OP_CAT);
  s.op(OP_SWAP, OP_CAT);
  s.data(concatBytes(prefix, Uint8Array.of(0x00))).op(OP_DEFINE);
}

const WOTS_STEP_SUFFIX = new ScriptBuilder()
  .op(OP_CAT, OP_SWAP, OP_CAT, OP_SHA256)
  .num(16)
  .op(OP_SPLIT, OP_DROP)
  .toBytes();

/**
 * [0] 12-byte P2SH32 / P2SH20 self-pinning preamble binding redeemScript to UTXO locking bytecode
 * (DSProof support). Both variants are exact 12 B (`02aa20c1aa01877e7ec0c788` / `02a914c1a901877e7ec0c788`).
 */
export function emitP2shSelfPinPreamble(
  s: ScriptBuilder,
  lockingType: VaultLockingType = "p2sh32"
): void {
  if (lockingType === "p2sh20") {
    s.comment("=== [0] P2SH20 Self-Pinning Preamble (12 B, sole-owner vaults only) ===");
    s.data(Uint8Array.of(0xa9, 0x14))
      .op(OP_ACTIVEBYTECODE, OP_HASH160)
      .data(Uint8Array.of(0x87))
      .op(OP_CAT, OP_CAT, OP_INPUTINDEX, OP_UTXOBYTECODE, OP_EQUALVERIFY);
    return;
  }
  s.comment("=== [0] P2SH32 Self-Pinning Preamble (12 B) ===");
  s.data(Uint8Array.of(0xaa, 0x20))
    .op(OP_ACTIVEBYTECODE, OP_HASH256)
    .data(Uint8Array.of(0x87))
    .op(OP_CAT, OP_CAT, OP_INPUTINDEX, OP_UTXOBYTECODE, OP_EQUALVERIFY);
}

/** [0] 12-byte P2SH32 self-pinning preamble binding redeemScript to UTXO locking bytecode (DSProof support). */
export function emitP2sh32SelfPinPreamble(s: ScriptBuilder): void {
  emitP2shSelfPinPreamble(s, "p2sh32");
}

/**
 * [1] 6-byte non-malleable VM budget filler check (`<0> <F> OP_NUM2BIN OP_EQUALVERIFY`).
 * Verifies & pops `F` zero bytes pushed in `input_0` without bloating `redeemScript`.
 */
export function emitInputFillerCheck(s: ScriptBuilder, fillerBytes: number): void {
  if (fillerBytes <= 0) return;
  s.comment(`=== [1] Non-Malleable Input Filler Check (${fillerBytes} zero bytes) ===`);
  s.num(0).num(fillerBytes).op(OP_NUM2BIN, OP_EQUALVERIFY);
}

/**
 * Emit CS+CDS strict 64-byte BCH Schnorr verification on top of stack `[..., schnorrSig65, mid32]`.
 * Leaves `[..., mid32]` (verified that `SHA256(mid32) === M_tx` with provable 128-bit PQ soundness!).
 */
function emitCsCdsPrimarySchnorrKeepMid(s: ScriptBuilder, secpPk33: Uint8Array): void {
  if (!isValidSecp256k1CompressedPubkey(secpPk33)) {
    throw new Error("Invalid 33-byte compressed secp256k1 public key");
  }
  // Entry: [..., schnorrSig65, mid32]
  s.op(OP_SIZE).num(32).op(OP_NUMEQUALVERIFY);
  s.op(OP_SWAP).op(OP_SIZE).num(65).op(OP_NUMEQUALVERIFY);
  s.op(OP_DUP).data(secpPk33, "SECP_PK0").op(OP_CHECKSIGVERIFY);
  s.num(64).op(OP_SPLIT, OP_DROP); // strict 64B BCH Schnorr sig
  s.op(OP_OVER).data(secpPk33, "SECP_PK0").op(OP_CHECKDATASIGVERIFY);
  // Exit: [..., mid32]
}

/**
 * Emit additional secp256k1 Schnorr leg verification via `OP_CHECKDATASIGVERIFY` over the
 * ALREADY-BOUND `mid32` (same TX sighash `M = SHA256(mid32)`!).
 * Entry: `[..., sig64_k, mid32]` -> Exit: `[..., mid32]`.
 */
function emitAdditionalSchnorrOverMid(
  s: ScriptBuilder,
  secpPk33: Uint8Array,
  legIdx: number
): void {
  if (!isValidSecp256k1CompressedPubkey(secpPk33)) {
    throw new Error(`Invalid 33-byte compressed secp256k1 public key on leg #${legIdx}`);
  }
  s.op(OP_SWAP).op(OP_SIZE).num(64).op(OP_NUMEQUALVERIFY);
  s.op(OP_OVER).data(secpPk33, `SECP_PK_${legIdx}`).op(OP_CHECKDATASIGVERIFY);
}

// ─── PQ-Namespaced BIP-143 CashTokens 0x61 Introspection Sighash (for Pure PQ) ───

function definePqBip143SighashFns(s: ScriptBuilder): void {
  s.defineFn(
    FN_PQ_U32LE,
    new ScriptBuilder().num(5).op(OP_NUM2BIN).num(4).op(OP_SPLIT, OP_DROP),
    "PQ_U32LE"
  );

  const cs = new ScriptBuilder();
  cs.op(OP_DUP).num(253).op(OP_LESSTHAN, OP_IF);
  cs.num(2).op(OP_NUM2BIN).num(1).op(OP_SPLIT, OP_DROP);
  cs.op(OP_ELSE, OP_DUP).num(65536).op(OP_LESSTHAN, OP_IF);
  cs.num(3).op(OP_NUM2BIN).num(2).op(OP_SPLIT, OP_DROP).data(Uint8Array.of(0xfd)).op(OP_SWAP, OP_CAT);
  cs.op(OP_ELSE, OP_DUP).num(4294967296n).op(OP_LESSTHAN, OP_IF);
  cs.num(5).op(OP_NUM2BIN).num(4).op(OP_SPLIT, OP_DROP).data(Uint8Array.of(0xfe)).op(OP_SWAP, OP_CAT);
  cs.op(OP_ELSE).num(8).op(OP_NUM2BIN).data(Uint8Array.of(0xff)).op(OP_SWAP, OP_CAT);
  cs.op(OP_ENDIF, OP_ENDIF, OP_ENDIF);
  s.defineFn(FN_PQ_CSIZE, cs, "PQ_CSIZE");

  const tp = new ScriptBuilder();
  tp.num(2).op(OP_PICK, OP_SIZE, OP_NIP, OP_NOT, OP_IF, OP_2DROP, OP_ELSE);
  tp.op(OP_DUP, OP_IF).invoke(FN_PQ_CSIZE, "PQ_CSIZE").num(16).op(OP_ELSE).num(0).op(OP_ENDIF);
  tp.num(2).op(OP_ROLL, OP_SIZE, OP_DUP, OP_IF).invoke(FN_PQ_CSIZE, "PQ_CSIZE").op(OP_SWAP, OP_CAT);
  tp.num(2).op(OP_ROLL, OP_CAT, OP_SWAP).num(64).op(OP_ADD);
  tp.op(OP_ELSE, OP_2DROP, OP_ENDIF);
  tp.num(2).op(OP_ROLL).num(32).op(OP_SPLIT, OP_SWAP, OP_TOALTSTACK);
  tp.op(OP_DUP, OP_IF, OP_BIN2NUM).num(32).op(OP_ADD, OP_ADD);
  tp.op(OP_ELSE, OP_DROP, OP_DUP).num(16).op(OP_NUMNOTEQUAL, OP_IF).num(32).op(OP_ADD, OP_ENDIF, OP_ENDIF);
  tp.num(1).op(OP_NUM2BIN, OP_FROMALTSTACK, OP_SWAP, OP_CAT).data(Uint8Array.of(0xef)).op(OP_SWAP, OP_CAT, OP_SWAP, OP_CAT);
  tp.op(OP_ENDIF);
  s.defineFn(FN_PQ_TOKPREFIX, tp, "PQ_TOKPREFIX");

  const st = new ScriptBuilder();
  st.op(OP_CAT, OP_SIZE).invoke(FN_PQ_CSIZE, "PQ_CSIZE").op(OP_SWAP, OP_CAT, OP_SWAP).num(8).op(OP_NUM2BIN, OP_SWAP, OP_CAT);
  s.defineFn(FN_PQ_SER_TXOUT, st, "PQ_SER_TXOUT");
}

function emitPqBip143Sighash0x61(s: ScriptBuilder): void {
  s.comment("=== BIP-143 CashTokens SIGHASH_ALL|UTXOS|FORKID (0x61) ===");
  s.data(new Uint8Array(0)).data(new Uint8Array(0)).data(new Uint8Array(0)).num(0);
  s.op(OP_BEGIN);
  s.op(OP_DUP, OP_OUTPOINTTXHASH, OP_OVER, OP_OUTPOINTINDEX).invoke(FN_PQ_U32LE, "PQ_U32LE").op(OP_CAT);
  s.num(4).op(OP_ROLL, OP_SWAP, OP_CAT);
  s.op(OP_OVER, OP_UTXOVALUE);
  s.num(2).op(OP_PICK, OP_UTXOTOKENCATEGORY);
  s.num(3).op(OP_PICK, OP_UTXOTOKENCOMMITMENT);
  s.num(4).op(OP_PICK, OP_UTXOTOKENAMOUNT).invoke(FN_PQ_TOKPREFIX, "PQ_TOKPREFIX");
  s.num(3).op(OP_PICK, OP_UTXOBYTECODE).invoke(FN_PQ_SER_TXOUT, "PQ_SER_TXOUT");
  s.num(4).op(OP_ROLL, OP_SWAP, OP_CAT);
  s.num(2).op(OP_PICK, OP_INPUTSEQUENCENUMBER).invoke(FN_PQ_U32LE, "PQ_U32LE");
  s.num(4).op(OP_ROLL, OP_SWAP, OP_CAT);
  s.num(3).op(OP_ROLL, OP_1ADD, OP_DUP, OP_TXINPUTCOUNT, OP_NUMEQUAL, OP_UNTIL, OP_DROP);
  s.op(OP_HASH256, OP_ROT, OP_HASH256, OP_ROT, OP_HASH256, OP_ROT);

  s.data(new Uint8Array(0)).num(0);
  s.op(OP_BEGIN);
  s.op(OP_DUP, OP_OUTPUTVALUE, OP_OVER, OP_OUTPUTTOKENCATEGORY);
  s.num(2).op(OP_PICK, OP_OUTPUTTOKENCOMMITMENT);
  s.num(3).op(OP_PICK, OP_OUTPUTTOKENAMOUNT).invoke(FN_PQ_TOKPREFIX, "PQ_TOKPREFIX");
  s.num(2).op(OP_PICK, OP_OUTPUTBYTECODE).invoke(FN_PQ_SER_TXOUT, "PQ_SER_TXOUT");
  s.op(OP_ROT, OP_SWAP, OP_CAT, OP_SWAP, OP_1ADD, OP_DUP, OP_TXOUTPUTCOUNT, OP_NUMEQUAL, OP_UNTIL, OP_DROP, OP_HASH256);

  s.op(OP_TXVERSION).invoke(FN_PQ_U32LE, "PQ_U32LE");
  s.num(4).op(OP_ROLL, OP_CAT);
  s.num(3).op(OP_ROLL, OP_CAT);
  s.num(2).op(OP_ROLL, OP_CAT);
  s.op(OP_INPUTINDEX, OP_OUTPOINTTXHASH, OP_CAT);
  s.op(OP_INPUTINDEX, OP_OUTPOINTINDEX).invoke(FN_PQ_U32LE, "PQ_U32LE").op(OP_CAT);
  s.op(OP_INPUTINDEX, OP_UTXOTOKENCATEGORY, OP_INPUTINDEX, OP_UTXOTOKENCOMMITMENT, OP_INPUTINDEX, OP_UTXOTOKENAMOUNT)
    .invoke(FN_PQ_TOKPREFIX, "PQ_TOKPREFIX")
    .op(OP_CAT);
  s.op(OP_ACTIVEBYTECODE, OP_SIZE).invoke(FN_PQ_CSIZE, "PQ_CSIZE").op(OP_SWAP, OP_CAT, OP_CAT);
  s.op(OP_INPUTINDEX, OP_UTXOVALUE).num(8).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_INPUTINDEX, OP_INPUTSEQUENCENUMBER).invoke(FN_PQ_U32LE, "PQ_U32LE").op(OP_CAT);
  s.op(OP_SWAP, OP_CAT);
  s.op(OP_TXLOCKTIME).invoke(FN_PQ_U32LE, "PQ_U32LE").op(OP_CAT);
  s.data(Uint8Array.of(0x61, 0x00, 0x00, 0x00)).op(OP_CAT, OP_HASH256);
}

// ─── `pqcash v2` Modular SLH-DSA-SHA2-128s Verifier (`'SLH'` 0x534c48xx) ────

function buildPqcashV2FnMerkle(): ScriptBuilder {
  // Fn 0x534c4810 (66 B): adrs_prefix already ends in 0x000000 (hoisted)
  const s = new ScriptBuilder();
  s.num(3).op(OP_ROLL, OP_SWAP).num(3).op(OP_ROLL).num(3).op(OP_ROLL).num(3).op(OP_ROLL).num(1);
  s.op(OP_BEGIN);
  s.op(OP_SWAP).num(16).op(OP_SPLIT, OP_TOALTSTACK);
  s.num(3).op(OP_ROLL, OP_DUP, OP_1, OP_RSHIFTNUM, OP_TUCK, OP_1, OP_LSHIFTNUM, OP_SUB, OP_SWAP, OP_TOALTSTACK);
  s.num(3).op(OP_ROLL, OP_ROT, OP_ROT, OP_IF, OP_SWAP, OP_ENDIF, OP_CAT, OP_FROMALTSTACK);
  s.num(4).op(OP_PICK);
  s.num(3).op(OP_PICK, OP_1, OP_NUM2BIN, OP_CAT);
  s.op(OP_OVER, OP_4, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT, OP_ROT, OP_CAT, OP_SHA256).num(16).op(OP_SPLIT, OP_DROP);
  s.op(OP_FROMALTSTACK).num(3).op(OP_ROLL, OP_1ADD, OP_DUP).num(5).op(OP_PICK, OP_GREATERTHAN, OP_UNTIL);
  s.op(OP_2DROP, OP_NIP, OP_NIP, OP_NIP);
  return s;
}

function buildPqcashV2FnWots(): ScriptBuilder {
  // Fn 0x534c4811 (143 B): backward OP_RSHIFTBIN checksum, hoisted 0x000000, step-14 consumes prefix
  const s = new ScriptBuilder();
  s.op(OP_DUP).num(-480).op(OP_TOALTSTACK).num(16);
  s.op(OP_BEGIN);
  s.op(OP_1SUB, OP_TUCK, OP_SPLIT, OP_DUP).num(4).op(OP_RSHIFTBIN, OP_BIN2NUM);
  s.op(OP_SWAP).num(15).op(OP_AND, OP_BIN2NUM, OP_ADD);
  s.op(OP_FROMALTSTACK, OP_ADD, OP_TOALTSTACK, OP_SWAP, OP_IFDUP, OP_NOT, OP_UNTIL);
  s.op(OP_DROP, OP_FROMALTSTACK, OP_NEGATE);
  s.op(OP_4, OP_LSHIFTNUM, OP_2, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT);
  s.op(OP_REVERSEBYTES).data(Uint8Array.of(0x00)).op(OP_CAT, OP_BIN2NUM);
  s.num(3).op(OP_PICK).num(1).op(OP_CAT).num(3).op(OP_PICK, OP_CAT).num(0).op(OP_8, OP_NUM2BIN, OP_CAT, OP_TOALTSTACK);
  s.num(3).op(OP_ROLL).data(Uint8Array.of(0x00)).op(OP_CAT).num(3).op(OP_ROLL, OP_CAT).data(ZEROS_3).op(OP_CAT);
  s.data(new Uint8Array(0)).op(OP_2SWAP).num(0).num(140);
  s.op(OP_BEGIN);
  s.num(2).op(OP_PICK, OP_OVER, OP_RSHIFTNUM, OP_DUP, OP_2, OP_PICK, OP_LSHIFTNUM);
  s.num(4).op(OP_ROLL, OP_SWAP, OP_SUB, OP_ROT, OP_ROT);
  s.num(4).op(OP_ROLL).num(16).op(OP_SPLIT, OP_TOALTSTACK);
  s.num(6).op(OP_PICK).num(5).op(OP_PICK, OP_1, OP_NUM2BIN, OP_CAT).data(ZEROS_3).op(OP_CAT);
  s.op(OP_SWAP, OP_ROT);
  s.data(PQCASH_V2_SLH_FN_PREFIX).op(OP_SWAP, OP_1, OP_NUM2BIN, OP_CAT);
  s.op(OP_INVOKE);
  s.num(4).op(OP_ROLL, OP_SWAP, OP_CAT, OP_FROMALTSTACK).num(3).op(OP_ROLL);
  s.num(4).op(OP_ROLL, OP_1ADD).num(4).op(OP_ROLL, OP_4, OP_SUB);
  s.op(OP_OVER).num(35).op(OP_NUMEQUAL, OP_UNTIL);
  s.op(OP_2DROP, OP_2DROP, OP_NIP, OP_FROMALTSTACK, OP_SWAP, OP_CAT, OP_SHA256).num(16).op(OP_SPLIT, OP_DROP);
  return s;
}

/**
 * Universal CHIP-2026-06 Hybrid Schnorr + CDS Prefix (56 B, SHA256 = `17ebc58c...002a`).
 * Entry: `[compound_sig, mid, compound_pk, pq_tag (1B)]`
 * Exit:  `[pq_sig, M, pq_pk]` (or `['', mid, compound_pk]` if empty sig).
 */
export function buildHybridPrefix(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.comment("=== Universal CHIP-2026-06 Hybrid Schnorr + CDS Prefix (56 B) ===");
  s.op(OP_TOALTSTACK);
  s.op(OP_ROT, OP_SIZE, OP_IF);
  s.op(OP_SWAP).num(33).op(OP_SPLIT).num(1).op(OP_SPLIT);
  s.op(OP_SWAP, OP_FROMALTSTACK, OP_EQUALVERIFY, OP_TOALTSTACK);
  s.op(OP_SWAP).num(1).op(OP_SPLIT, OP_SWAP).data(Uint8Array.of(0x40)).op(OP_EQUALVERIFY);
  s.num(64).op(OP_SPLIT, OP_SIZE, OP_1SUB, OP_DUP, OP_VERIFY, OP_SPLIT);
  s.op(OP_SWAP, OP_TOALTSTACK);
  s.op(OP_OVER, OP_SWAP, OP_CAT).num(2).op(OP_PICK, OP_CHECKSIGVERIFY);
  s.num(2).op(OP_PICK, OP_SIZE).num(32).op(OP_NUMEQUALVERIFY);
  s.num(2).op(OP_ROLL, OP_CHECKDATASIGVERIFY);
  s.op(OP_SHA256, OP_FROMALTSTACK, OP_SWAP, OP_FROMALTSTACK);
  s.op(OP_ELSE);
  s.op(OP_FROMALTSTACK, OP_DROP, OP_ROT, OP_ROT);
  s.op(OP_ENDIF);
  return s;
}

/**
 * Stack-neutral `slhdsa_init` (294 B, SHA256 = `76894a2a...0ee7`):
 * registers 18 functions in `'SLH' || 0x00..0x11` (1,291 B total OP_DEFINE bodies).
 */
export function buildHybridSlhdsaInit(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.comment("=== FIPS 205 SLH-DSA-SHA2-128s Function Table Initializer (294 B) ===");
  s.data(Uint8Array.of(OP_NIP)).data(Uint8Array.of(0x53, 0x4c, 0x48, 0x0f)).op(OP_DEFINE);
  s.data(WOTS_STEP_SUFFIX, "WOTS_STEP_SUFFIX");
  s.data(Uint8Array.of(OP_SWAP, 0x5e)).op(OP_OVER, OP_CAT);
  s.op(OP_DUP).data(Uint8Array.of(0x53, 0x4c, 0x48, 0x0e)).op(OP_DEFINE);
  s.num(13);
  s.op(OP_BEGIN);
  s.data(Uint8Array.of(OP_OVER));
  s.op(OP_OVER).num(80).op(OP_ADD, OP_CAT);
  s.num(3).op(OP_PICK, OP_CAT);
  s.op(OP_ROT, OP_CAT);
  s.op(OP_TUCK, OP_OVER);
  s.data(PQCASH_V2_SLH_FN_PREFIX).op(OP_SWAP, OP_CAT, OP_DEFINE);
  s.op(OP_1SUB, OP_IFDUP, OP_NOT, OP_UNTIL);
  s.op(OP_SWAP);
  s.data(Uint8Array.of(OP_OVER, 0x01, 0x00));
  s.op(OP_SWAP, OP_CAT, OP_SWAP, OP_CAT);
  s.data(Uint8Array.of(0x53, 0x4c, 0x48, 0x00)).op(OP_DEFINE);
  s.defineFn(FN_SLH_MERKLE, buildPqcashV2FnMerkle(), "SLH_MERKLE");
  s.defineFn(FN_SLH_WOTS, buildPqcashV2FnWots(), "SLH_WOTS");
  return s;
}

/**
 * Reusable `slhdsa_cds_core` (319 B, SHA256 = `d4236ef4...1663`; prerequisite: `slhdsa_init`).
 * Entry: `[slhdsa_sig (7856B or ''), msg (<= 9950B), slhdsa_pk (32B)]`
 * Exit:  `[valid (0 or 1)]` (strict NULLFAIL).
 */
export function buildHybridSlhdsaCdsCore(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.comment("=== FIPS 205 Pure SLH-DSA-SHA2-128s CheckDataSig Core (319 B, strict NULLFAIL) ===");
  s.op(OP_ROT, OP_SIZE, OP_DUP, OP_IF);
  s.num(7856).op(OP_NUMEQUALVERIFY);
  s.op(OP_SWAP, OP_SIZE).num(32).op(OP_NUMEQUALVERIFY);
  s.num(16).op(OP_SPLIT, OP_DUP, OP_TOALTSTACK);
  s.num(2).op(OP_ROLL);
  s.num(16).op(OP_SPLIT).num(2912).op(OP_SPLIT, OP_TOALTSTACK, OP_TOALTSTACK);

  s.num(2).op(OP_PICK, OP_CAT, OP_DUP, OP_ROT, OP_CAT).data(Uint8Array.of(0x00, 0x00)).op(OP_CAT);
  s.num(3).op(OP_ROLL, OP_CAT, OP_SHA256, OP_CAT).num(0).op(OP_4, OP_NUM2BIN, OP_CAT, OP_SHA256).num(30).op(OP_SPLIT, OP_DROP);
  s.op(OP_SWAP).num(0).num(48).op(OP_NUM2BIN, OP_CAT, OP_SWAP);

  s.num(21).op(OP_SPLIT).num(7).op(OP_SPLIT);
  s.data(Uint8Array.of(0x01, 0xff)).op(OP_AND, OP_REVERSEBYTES).data(Uint8Array.of(0x00)).op(OP_CAT, OP_BIN2NUM);
  s.op(OP_SWAP).data(Uint8Array.of(0x3f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)).op(OP_AND, OP_REVERSEBYTES).data(Uint8Array.of(0x00)).op(OP_CAT, OP_BIN2NUM);
  s.op(OP_ROT, OP_REVERSEBYTES).data(Uint8Array.of(0x00)).op(OP_CAT, OP_BIN2NUM);

  // FORS Verification (k = 14 trees, height a = 12)
  s.num(3).op(OP_PICK).data(Uint8Array.of(0x00)).op(OP_CAT);
  s.num(2).op(OP_PICK, OP_8, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT);
  s.num(3).op(OP_PICK, OP_4, OP_NUM2BIN, OP_REVERSEBYTES);
  s.op(OP_2DUP).num(4).op(OP_SWAP, OP_CAT, OP_CAT).num(0).op(OP_8, OP_NUM2BIN, OP_CAT);
  s.op(OP_ROT).num(3).op(OP_CAT, OP_ROT, OP_CAT).data(ZEROS_3).op(OP_CAT, OP_FROMALTSTACK, OP_ROT, OP_TOALTSTACK);

  s.data(new Uint8Array(0)).op(OP_SWAP).num(0).num(4).op(OP_ROLL).num(156);
  s.op(OP_BEGIN);
  s.op(OP_2DUP, OP_RSHIFTNUM, OP_DUP, OP_2, OP_PICK, OP_LSHIFTNUM);
  s.num(3).op(OP_ROLL, OP_SWAP, OP_SUB, OP_ROT, OP_ROT);
  s.num(3).op(OP_PICK).num(12).op(OP_LSHIFTNUM, OP_ADD);
  s.num(4).op(OP_ROLL).num(208).op(OP_SPLIT, OP_TOALTSTACK).num(16).op(OP_SPLIT);
  s.num(7).op(OP_PICK).data(Uint8Array.of(0x00)).op(OP_CAT);
  s.num(3).op(OP_PICK, OP_4, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT);
  s.num(2).op(OP_ROLL, OP_CAT, OP_SHA256).num(16).op(OP_SPLIT, OP_DROP);
  s.num(7).op(OP_PICK).num(2).op(OP_ROLL).num(3).op(OP_ROLL).num(3).op(OP_ROLL).num(12).invoke(FN_SLH_MERKLE, "SLH_MERKLE");
  s.num(4).op(OP_ROLL, OP_SWAP, OP_CAT, OP_FROMALTSTACK).num(4).op(OP_ROLL, OP_1ADD);
  s.num(4).op(OP_ROLL).num(4).op(OP_ROLL).num(12).op(OP_SUB);
  s.num(2).op(OP_PICK).num(14).op(OP_NUMEQUAL, OP_UNTIL);

  s.op(OP_2DROP, OP_2DROP, OP_NIP, OP_FROMALTSTACK, OP_SWAP, OP_CAT, OP_SHA256).num(16).op(OP_SPLIT, OP_DROP);

  // XMSS Hypertree Verification (d = 7 layers, subtree height h' = 9)
  s.num(0);
  s.op(OP_BEGIN);
  s.op(OP_FROMALTSTACK).num(704).op(OP_SPLIT, OP_TOALTSTACK).num(560).op(OP_SPLIT, OP_TOALTSTACK);
  s.num(5).op(OP_PICK).num(2).op(OP_PICK, OP_1, OP_NUM2BIN, OP_CAT);
  s.num(4).op(OP_PICK, OP_8, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT, OP_DUP, OP_TOALTSTACK);
  s.num(5).op(OP_PICK, OP_4, OP_NUM2BIN, OP_REVERSEBYTES).num(2).op(OP_ROLL).num(4).op(OP_ROLL).invoke(FN_SLH_WOTS, "SLH_WOTS");
  s.op(OP_FROMALTSTACK).num(2).num(8).op(OP_NUM2BIN, OP_CAT, OP_FROMALTSTACK);
  s.num(5).op(OP_ROLL).num(3).op(OP_ROLL).num(9).invoke(FN_SLH_MERKLE, "SLH_MERKLE");
  s.op(OP_SWAP, OP_1ADD).num(2).op(OP_ROLL, OP_DUP, OP_9, OP_RSHIFTNUM, OP_TUCK, OP_9, OP_LSHIFTNUM, OP_SUB);
  s.op(OP_SWAP, OP_2SWAP, OP_DUP, OP_7, OP_NUMEQUAL, OP_UNTIL);

  // Final Cleanup & Strict NULLFAIL Root Check
  s.op(OP_DROP, OP_NIP, OP_NIP, OP_NIP, OP_FROMALTSTACK, OP_DROP, OP_FROMALTSTACK, OP_EQUALVERIFY, OP_1);
  s.op(OP_ELSE, OP_2DROP, OP_2DROP, OP_0, OP_ENDIF);
  return s;
}

/**
 * 1-shot `slhdsa_cds_body` (613 B = 294 B `slhdsa_init` || 319 B `slhdsa_cds_core`, SHA256 = `8ecc835c...5b37`).
 * Entry: `[slhdsa_sig (7856B or ''), msg (<= 9950B), slhdsa_pk (32B)]` -> Exit: `[valid (0 or 1)]`.
 */
export function buildHybridSlhdsaCdsBody(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.comment("=== FIPS 205 Pure SLH-DSA-SHA2-128s CheckDataSig Body (613 B) ===");
  s.raw(buildHybridSlhdsaInit());
  s.raw(buildHybridSlhdsaCdsCore());
  return s;
}

/**
 * Standalone Universal Hybrid Verifier Body for SLH-DSA-128s
 * (670 B = 1 B `<0x08>` + 56 B `hybrid_prefix` + 613 B `slhdsa_cds_body`, SHA256 = `2f90d80d...1b24`).
 * Entry: `[compound_sig (7922B or ''), mid (32B), compound_pk (66B)]` -> Exit: `[valid (0 or 1)]`.
 */
export function buildHybridVerifierBody(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.comment("=== Universal Hybrid Wrapper Standalone verifier_body (670 B) ===");
  s.op(OP_8); // pq_tag = <0x08> (SLH-DSA-SHA2-128s)
  s.raw(buildHybridPrefix());
  s.raw(buildHybridSlhdsaCdsBody());
  return s;
}

/**
 * Canonical 118 B `'HYB-MIG\x02'` full-transaction rolling-hash commitment builder
 * (`escape_builder`, `SHA256 = 6c7e005a...31ba`).
 *
 * Pure `(0 -> 1)` function with zero altstack usage:
 *   1. Input rolling hash (`i = inCnt - 1` down to `0`)
 *   2. Output rolling hash (`j = outCnt - 1` down to `0`)
 *   3. Final 131 B preimage including explicit `curr_txhash || LE5(curr_vout)` for O(1) PQ DSProofs.
 */
export function buildHybridEscapeBuilder(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.comment("=== Full-TX Commitment Builder (escape_builder, 118 B, 'HYB-MIG\\x02') ===");
  // Input rolling hash: init acc = '' (0B); i = inCnt - 1 down to 0
  s.num(0).op(OP_TXINPUTCOUNT, OP_BEGIN);
  s.op(OP_1SUB, OP_SWAP);
  s.op(OP_OVER, OP_OUTPOINTTXHASH, OP_CAT);
  s.op(OP_OVER, OP_OUTPOINTINDEX).num(5).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_OVER, OP_UTXOVALUE).num(8).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_OVER, OP_INPUTSEQUENCENUMBER).num(5).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_OVER, OP_UTXOTOKENAMOUNT).num(8).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_OVER, OP_UTXOBYTECODE, OP_SHA256, OP_CAT);
  s.op(OP_OVER, OP_UTXOTOKENCATEGORY, OP_SHA256, OP_CAT);
  s.op(OP_OVER, OP_UTXOTOKENCOMMITMENT, OP_SHA256, OP_CAT);
  s.op(OP_SHA256, OP_SWAP, OP_IFDUP, OP_NOT, OP_UNTIL);

  // Output rolling hash: init acc = '' (0B); j = outCnt - 1 down to 0
  s.num(0).op(OP_TXOUTPUTCOUNT, OP_BEGIN);
  s.op(OP_1SUB, OP_SWAP);
  s.op(OP_OVER, OP_OUTPUTVALUE).num(8).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_OVER, OP_OUTPUTTOKENAMOUNT).num(8).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_OVER, OP_OUTPUTBYTECODE, OP_SHA256, OP_CAT);
  s.op(OP_OVER, OP_OUTPUTTOKENCATEGORY, OP_SHA256, OP_CAT);
  s.op(OP_OVER, OP_OUTPUTTOKENCOMMITMENT, OP_SHA256, OP_CAT);
  s.op(OP_SHA256, OP_SWAP, OP_IFDUP, OP_NOT, OP_UNTIL);

  // Final 131 B preimage -> SHA256
  s.op(OP_CAT).data(HYBRID_ESCAPE_DOMAIN, "HYB_MIG_V2");
  s.op(OP_TXVERSION).num(5).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_TXLOCKTIME).num(5).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_INPUTINDEX).num(4).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_TXINPUTCOUNT).num(4).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_TXOUTPUTCOUNT).num(4).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_INPUTINDEX, OP_OUTPOINTTXHASH, OP_CAT);
  s.op(OP_INPUTINDEX, OP_OUTPOINTINDEX).num(5).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_SWAP, OP_CAT, OP_SHA256);
  return s;
}

let cachedCanonicalSlhdsaCdsBody: Uint8Array | null = null;
export function getCanonicalHybridSlhdsaCdsBodyBytes(): Uint8Array {
  if (!cachedCanonicalSlhdsaCdsBody) {
    cachedCanonicalSlhdsaCdsBody = buildHybridSlhdsaCdsBody().toBytes();
  }
  return cachedCanonicalSlhdsaCdsBody;
}

let cachedCanonicalEscapeBuilder: Uint8Array | null = null;
export function getCanonicalHybridEscapeBuilderBytes(): Uint8Array {
  if (!cachedCanonicalEscapeBuilder) {
    cachedCanonicalEscapeBuilder = buildHybridEscapeBuilder().toBytes();
  }
  return cachedCanonicalEscapeBuilder;
}

/** Encode raw PQ leg public key into the exact byte string passed to its `(3 -> 1)` CDS plug-in. */
export function encodePqLegWirePubkey(kind: PqLegKind, rawPubkey: Uint8Array): Uint8Array {
  if (kind === "fndsa-512") {
    return encodeFndsa512CdsPubkey(rawPubkey);
  }
  return rawPubkey;
}

/** Assemble a universal CHIP-2026-06 compound public key: `secp33 || tag(1B) || pq_wire_pk`. */
export function buildUniversalCompoundPubkey(
  secpPk33: Uint8Array,
  pqKind: PqLegKind,
  pqRawPubkey: Uint8Array
): Uint8Array {
  if (!isValidSecp256k1CompressedPubkey(secpPk33)) {
    throw new Error("Invalid 33-byte compressed secp256k1 public key");
  }
  const wirePk = encodePqLegWirePubkey(pqKind, pqRawPubkey);
  const meta = UNIVERSAL_PQ_SCHEME_META[pqKind];
  if (wirePk.length !== meta.wirePubkeyBytes) {
    throw new Error(
      `Expected ${meta.wirePubkeyBytes}-byte wire pubkey for ${pqKind}, got ${wirePk.length} B`
    );
  }
  return concatBytes(secpPk33, Uint8Array.of(meta.tagByte), wirePk);
}

/** Compute the 32-byte `param_esc_pk_hash = HASH256(esc_pk_wire)` commitment. */
export function computeUniversalEscapePkHash32(
  pqKind: PqLegKind,
  pqRawPubkey: Uint8Array
): Uint8Array {
  const wirePk = encodePqLegWirePubkey(pqKind, pqRawPubkey);
  const meta = UNIVERSAL_PQ_SCHEME_META[pqKind];
  if (wirePk.length !== meta.wirePubkeyBytes) {
    throw new Error(
      `Expected ${meta.wirePubkeyBytes}-byte escape wire pubkey for ${pqKind}, got ${wirePk.length} B`
    );
  }
  return hash256(wirePk);
}

/** Extract the committed 32-byte `param_esc_pk_hash` from any 305-317 B universal escape `prevout_0`. */
export function extractHybridEscapePkHashFromRedeem(redeemScript: Uint8Array): Uint8Array | null {
  const len = redeemScript.length;
  if (len < HYBRID_ESCAPE_BLANK_REDEEM_BYTES || len > 320) return null;
  // Tail is always: OP_DUP OP_HASH256 <0x20> <32B esc_pk_hash> OP_EQUALVERIFY <0x07 'ESC-CDS'> OP_INVOKE OP_ENDIF (46 B)
  if (
    redeemScript[len - 46] !== OP_DUP ||
    redeemScript[len - 45] !== OP_HASH256 ||
    redeemScript[len - 44] !== 0x20 ||
    redeemScript[len - 11] !== OP_EQUALVERIFY ||
    redeemScript[len - 10] !== 0x07 ||
    redeemScript[len - 2] !== OP_INVOKE ||
    redeemScript[len - 1] !== OP_ENDIF
  ) {
    return null;
  }
  for (let i = 0; i < FN_ESC_CDS.length; i++) {
    if (redeemScript[len - 9 + i] !== FN_ESC_CDS[i]) return null;
  }
  return redeemScript.subarray(len - 43, len - 11);
}

/** Encode a BCH signed-magnitude integer into exact `size`-byte `OP_NUM2BIN` output. */
export function encodeSignedNum2Bin(n: number | bigint, size: number): Uint8Array {
  const bn = typeof n === "bigint" ? n : BigInt(n);
  const neg = bn < 0n;
  let abs = neg ? -bn : bn;
  const out = new Uint8Array(size);
  for (let i = 0; i < size; i++) {
    out[i] = Number(abs & 0xffn);
    abs >>= 8n;
  }
  if (abs !== 0n || (out[size - 1] & 0x80) !== 0) {
    throw new Error(`OP_NUM2BIN overflow encoding ${bn} into ${size} bytes`);
  }
  if (neg) out[size - 1] |= 0x80;
  return out;
}

function introspectTokenCategoryBytes(tok?: Output["token"]): Uint8Array {
  if (!tok) return new Uint8Array(0);
  // libauth stores category in big-endian display order; CashVM introspection pushes wire (reversed) order
  const catWire = reverseBytes(tok.category);
  if (tok.nft?.capability === "mutable") return concatBytes(catWire, Uint8Array.of(0x01));
  if (tok.nft?.capability === "minting") return concatBytes(catWire, Uint8Array.of(0x02));
  return catWire;
}

/**
 * Compute the exact 32-byte `'HYB-MIG\x02'` full-transaction commitment digest matching
 * `escape_builder` (118 B, backward rolling hashes + explicit `curr_txhash || LE5(curr_vout)`).
 */
export function computeHybMigV2Digest(
  tx: TransactionBch,
  sourceOutputs: Output[],
  inputIndex: number
): Uint8Array {
  if (tx.inputs.length === 0 || tx.outputs.length === 0) {
    throw new Error("Migration Escape digest requires at least 1 input and 1 output");
  }
  if (sourceOutputs.length !== tx.inputs.length) {
    throw new Error(
      `sourceOutputs length (${sourceOutputs.length}) must match tx.inputs length (${tx.inputs.length})`
    );
  }
  if (!Number.isInteger(inputIndex) || inputIndex < 0 || inputIndex >= tx.inputs.length) {
    throw new Error(`Invalid inputIndex (${inputIndex}) for ${tx.inputs.length} inputs`);
  }

  let accIn: Uint8Array = new Uint8Array(0);
  for (let i = tx.inputs.length - 1; i >= 0; i--) {
    const inp = tx.inputs[i];
    const utxo = sourceOutputs[i];
    const tokCat = introspectTokenCategoryBytes(utxo.token);
    const tokComm = utxo.token?.nft?.commitment ?? new Uint8Array(0);
    const tokAmt = utxo.token?.amount ?? 0n;
    accIn = sha256.hash(
      concatBytes(
        accIn,
        reverseBytes(inp.outpointTransactionHash),
        encodeSignedNum2Bin(BigInt(inp.outpointIndex >>> 0), 5),
        encodeSignedNum2Bin(utxo.valueSatoshis, 8),
        encodeSignedNum2Bin(BigInt(inp.sequenceNumber >>> 0), 5),
        encodeSignedNum2Bin(tokAmt, 8),
        sha256.hash(utxo.lockingBytecode),
        sha256.hash(tokCat),
        sha256.hash(tokComm)
      )
    );
  }

  let accOut: Uint8Array = new Uint8Array(0);
  for (let j = tx.outputs.length - 1; j >= 0; j--) {
    const out = tx.outputs[j];
    const tokCat = introspectTokenCategoryBytes(out.token);
    const tokComm = out.token?.nft?.commitment ?? new Uint8Array(0);
    const tokAmt = out.token?.amount ?? 0n;
    accOut = sha256.hash(
      concatBytes(
        accOut,
        encodeSignedNum2Bin(out.valueSatoshis, 8),
        encodeSignedNum2Bin(tokAmt, 8),
        sha256.hash(out.lockingBytecode),
        sha256.hash(tokCat),
        sha256.hash(tokComm)
      )
    );
  }

  const currIn = tx.inputs[inputIndex];
  return sha256.hash(
    concatBytes(
      HYBRID_ESCAPE_DOMAIN,
      encodeSignedNum2Bin(BigInt(tx.version | 0), 5),
      encodeSignedNum2Bin(BigInt(tx.locktime >>> 0), 5),
      encodeSignedNum2Bin(BigInt(inputIndex), 4),
      encodeSignedNum2Bin(BigInt(tx.inputs.length), 4),
      encodeSignedNum2Bin(BigInt(tx.outputs.length), 4),
      reverseBytes(currIn.outpointTransactionHash),
      encodeSignedNum2Bin(BigInt(currIn.outpointIndex >>> 0), 5),
      accIn,
      accOut
    )
  );
}

/** Alias preserving existing caller name. */
export const computeHybridEscapeSighash = computeHybMigV2Digest;

// Backward-compatible aliases
export const buildPqcashV2HybridPrefix = buildHybridPrefix;
export const buildPqcashV2SlhdsaCdsBody = buildHybridSlhdsaCdsBody;

let cachedCanonicalVerifierBody: Uint8Array | null = null;
/** Returns the cached canonical 670-byte Universal Hybrid standalone `verifier_body` bytecode. */
export function getCanonicalHybridVerifierBodyBytes(): Uint8Array {
  if (!cachedCanonicalVerifierBody) {
    cachedCanonicalVerifierBody = buildHybridVerifierBody().toBytes();
  }
  return cachedCanonicalVerifierBody;
}

export function getCanonicalHybridVerifierBodySha256Hex(): string {
  return bytesToHex(sha256.hash(getCanonicalHybridVerifierBodyBytes()));
}

// ─── Universal Post-Quantum Vault v7.0 (Profiles A, B, C) ────────────────────

export const V7_SHELL_BYTES = 62;
export const V7_SHELL_PREFIX_HEX = "748c6376a820";
export const V7_SHELL_SUFFIX_HEX = "880089008a67c06576c76bcb01188e60975a9c666c6c8768";
export const V7_FOLLOWER_SCRIPTSIG_BYTES = 64;
export const V7_AGG_LEADER_SEQUENCE = 0xfaffffff;
export const V7_ROUTER_A_BYTES = 105;
export const V7_ROUTER_B_BYTES = 69;
export const V7_ROUTER_C_BYTES = 62;

export const V7_CS_CDS_SIGHASH_BYTES = 12;
export const V7_CS_CDS_SIGHASH_SHA256 =
  "64d013573f8e8b80992a4976d398f6e91119d128e22bad29d5b54b647b65d097";
export const V7_HYBRID_CDS_PREFIX_BYTES = 29;
export const V7_HYBRID_CDS_PREFIX_SHA256 =
  "e675fe641b4d57d1ea77a6b264784e8a7a735b317cf82d1afb42fbcaad9ecce9";
export const V7_SLHDSA_INIT_BYTES = 253;
export const V7_SLHDSA_INIT_SHA256 =
  "ef8bbab580a66adcab9895077ae96d2d56347ec4681f2d07e607307b47d959b8";
export const V7_SLHDSA_CDS_CORE_BYTES = 322;
export const V7_SLHDSA_CDS_CORE_SHA256 =
  "218e24e26fab0e1694671da24d78643eebc0b4d788d4f4145a6c2d21beb63ce2";
export const V7_SLHDSA_CDS_BYTES = 575;
export const V7_SLHDSA_CDS_SHA256 =
  "ea3ca149b65e56d90a817748c3429614ff8216a403401c1aebcbf5c8b8456d76";
export const V7_HYBRID_CDS_BYTES = 604;
export const V7_HYBRID_CDS_SHA256 =
  "9553cd18b8b4e15302b720078451de2391e48a4b119c23e141a8bdc6ea54e5e3";
export const V7_S16_FLUSH_BYTES = 11;
export const V7_S16_FLUSH_SHA256 =
  "10b4bfca83fc13da764f7784befb79d1d4259f16c79006a3464a49c6c1381b3c";
export const V7_TOK_IN_PREFIX_BYTES = 32;
export const V7_TOK_IN_PREFIX_SHA256 =
  "13d7c3c071f49869874958c06820c8e14e029c2d608fd879042405237d5c789f";
export const V7_TOK_OUT_PREFIX_BYTES = 30;
export const V7_TOK_OUT_PREFIX_SHA256 =
  "5de41566341a9a71139533fa2510cbf08e6a896e370b0628eaad1b80f3e1a99e";
export const V7_SIGHASH_BUILDER_BYTES = 270;
export const V7_SIGHASH_BUILDER_SHA256 =
  "248f0deb8fec9fbf8c8fac8fe5027d62eaf523ea844e74b832124c5fb653ac67";

export const V7_A_CLASSICAL_SCRIPTSIG_BYTES = 271;
export const V7_A_ESCAPE_FILLER_BYTES = 1042;
export const V7_A_ESCAPE_SCRIPTSIG_BYTES = 10000;
export const V7_B_HYBRID_FILLER_BYTES = 850;
export const V7_B_HYBRID_SCRIPTSIG_BYTES = 9777;
export const V7_B_ESCAPE_FILLER_BYTES = 1046;
export const V7_B_ESCAPE_SCRIPTSIG_BYTES = 10000;
export const V7_C_CS_CDS_FILLER_BYTES = 1000;
export const V7_C_CS_CDS_SCRIPTSIG_BYTES = 9759;
export const V7_C_ESCAPE_FILLER_BYTES = 1087;
export const V7_C_ESCAPE_SCRIPTSIG_BYTES = 10000;

/** Domain tag for Mode 2 `sighash_builder` (PQV-SH v5.0, unchanged in Vault v7.0): `'PQV-SH\x05\x00'`. */
export const V7_SIGHASH_DOMAIN = Uint8Array.of(
  0x50, 0x51, 0x56, 0x2d, 0x53, 0x48, 0x05, 0x00
);

/** Encode a 32-byte native SLH-DSA-SHA2-128s pubkey into a 33-byte CHIP-2026-06 atomic key (`0x08 || pk32`). */
export function tagV7SlhdsaPubkey33(pk32: Uint8Array): Uint8Array {
  if (pk32.length !== SLHDSA_PUBKEY_SIZE) {
    throw new Error(`Expected ${SLHDSA_PUBKEY_SIZE}-byte SLH-DSA-128s pubkey, got ${pk32.length} B`);
  }
  return concatBytes(Uint8Array.of(0x08), pk32);
}

/** Mini-Merkle branch hash `bh = SHA256(SHA256(cds_body) || SHA256(pk))`. */
export function computeV7BranchHash(cdsBody: Uint8Array, pk: Uint8Array): Uint8Array {
  return sha256.hash(concatBytes(sha256.hash(cdsBody), sha256.hash(pk)));
}

/** Mini-Merkle branch hash when only `pkSha256 = SHA256(pk)` is known (watch-only / privacy). */
export function computeV7BranchHashFromPkSha256(
  cdsBody: Uint8Array,
  pkSha256: Uint8Array
): Uint8Array {
  if (pkSha256.length !== 32) {
    throw new Error(`Expected 32-byte pkSha256, got ${pkSha256.length} B`);
  }
  return sha256.hash(concatBytes(sha256.hash(cdsBody), pkSha256));
}

/** Layer 1: Immutable 62 B P2SH32/P2SH20 outer shell (`prevout_a` / `prevout_b` / `prevout_c`). */
export function buildV7OuterShell(routerHash32: Uint8Array): ScriptBuilder {
  if (routerHash32.length !== 32) {
    throw new Error(`Expected 32-byte routerHash32, got ${routerHash32.length} B`);
  }
  const s = new ScriptBuilder();
  s.comment("=== Layer 1: v7 Immutable Outer Shell (62 B, nSequence 0xA aggregation) ===");
  s.op(OP_DEPTH, OP_1SUB, OP_IF);
  s.op(OP_DUP, OP_SHA256).data(routerHash32, "ROUTER_HASH").op(OP_EQUALVERIFY);
  s.num(0).op(OP_DEFINE).num(0).op(OP_INVOKE);
  s.op(OP_ELSE);
  s.op(OP_INPUTINDEX);
  s.op(OP_BEGIN);
  s.op(OP_DUP, OP_UTXOBYTECODE, OP_TOALTSTACK);
  s.op(OP_INPUTSEQUENCENUMBER).num(24).op(OP_RSHIFTNUM).num(16).op(OP_MOD).num(10).op(OP_NUMEQUAL);
  s.op(OP_UNTIL);
  s.op(OP_FROMALTSTACK, OP_FROMALTSTACK, OP_EQUAL);
  s.op(OP_ENDIF);
  return s;
}

/** Layer 2: Profile A Router — `secp0 OR scheme1` (105 B, Zero Altstack, Fn `<0>`). */
export function buildV7RouterA(params: {
  secpPkSha256: Uint8Array;
  escBranchHash32: Uint8Array;
}): ScriptBuilder {
  for (const [name, buf] of [
    ["secpPkSha256", params.secpPkSha256],
    ["escBranchHash32", params.escBranchHash32],
  ] as const) {
    if (buf.length !== 32) throw new Error(`Expected 32-byte ${name}, got ${buf.length} B`);
  }
  const s = new ScriptBuilder();
  s.comment("=== Layer 2: Profile A Router — secp0 OR scheme1 (105 B, Fn <0>) ===");
  s.op(OP_DUP, OP_SIZE, OP_EQUALVERIFY, OP_IF);
  s.op(OP_DUP, OP_SHA256).data(params.secpPkSha256, "SECP_PK_SHA256").op(OP_EQUALVERIFY);
  s.op(OP_CHECKSIGVERIFY);
  s.op(OP_ELSE);
  s.op(OP_DUP).num(1).op(OP_DEFINE, OP_SHA256);
  s.num(2).op(OP_PICK, OP_SHA256, OP_CAT, OP_SHA256);
  s.data(params.escBranchHash32, "ESC_BRANCH_HASH").op(OP_EQUALVERIFY);
  s.op(OP_DUP).num(2).op(OP_DEFINE, OP_SHA256);
  s.op(OP_INPUTINDEX, OP_OUTPOINTTXHASH, OP_CAT);
  s.op(OP_INPUTINDEX, OP_OUTPOINTINDEX).num(5).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_SWAP).num(1).op(OP_INVOKE, OP_VERIFY);
  s.num(2).op(OP_INVOKE);
  s.op(OP_ENDIF);
  s.num(1);
  return s;
}

/** Layer 2: Profile B Router — `scheme0 OR scheme1` (69 B, Branchless, Zero Altstack, Fn `<0>`). */
export function buildV7RouterB(bRoot32: Uint8Array): ScriptBuilder {
  if (bRoot32.length !== 32) {
    throw new Error(`Expected 32-byte bRoot32, got ${bRoot32.length} B`);
  }
  const s = new ScriptBuilder();
  s.comment("=== Layer 2: Profile B Router — scheme0 OR scheme1 (69 B, Branchless, Fn <0>) ===");
  s.op(OP_DUP).num(1).op(OP_DEFINE, OP_SHA256);
  s.num(4).op(OP_PICK, OP_SHA256, OP_CAT, OP_SHA256);
  s.op(OP_ROT, OP_DUP, OP_SIZE, OP_EQUALVERIFY, OP_ROLL);
  s.op(OP_CAT, OP_SHA256).data(bRoot32, "B_ROOT").op(OP_EQUALVERIFY);
  s.op(OP_DUP).num(2).op(OP_DEFINE, OP_SHA256);
  s.op(OP_INPUTINDEX, OP_OUTPOINTTXHASH, OP_CAT);
  s.op(OP_INPUTINDEX, OP_OUTPOINTINDEX).num(5).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_SWAP).num(1).op(OP_INVOKE, OP_VERIFY);
  s.num(2).op(OP_INVOKE);
  s.num(1);
  return s;
}

/** Layer 2: Profile C Router — Single-Leg `scheme0` (62 B, Fixed-Size, Zero Altstack, Fn `<0>`). */
export function buildV7RouterC(cBranchHash32: Uint8Array): ScriptBuilder {
  if (cBranchHash32.length !== 32) {
    throw new Error(`Expected 32-byte cBranchHash32, got ${cBranchHash32.length} B`);
  }
  const s = new ScriptBuilder();
  s.comment("=== Layer 2: Profile C Router — Single-Leg Pure PQ (62 B, Fn <0>) ===");
  s.op(OP_DUP).num(1).op(OP_DEFINE, OP_SHA256);
  s.num(2).op(OP_PICK, OP_SHA256, OP_CAT, OP_SHA256);
  s.data(cBranchHash32, "C_BRANCH_HASH").op(OP_EQUALVERIFY);
  s.op(OP_DUP).num(2).op(OP_DEFINE, OP_SHA256);
  s.op(OP_INPUTINDEX, OP_OUTPOINTTXHASH, OP_CAT);
  s.op(OP_INPUTINDEX, OP_OUTPOINTINDEX).num(5).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_SWAP).num(1).op(OP_INVOKE, OP_VERIFY);
  s.num(2).op(OP_INVOKE);
  s.num(1);
  return s;
}

/** Zero-OP_CHECKSIG scheme-agnostic Hybrid Schnorr CDS Prefix (29 B, pure 3 -> 3). */
export function buildV7HybridCdsPrefix(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.comment("=== v7 Universal Hybrid Schnorr CDS Prefix (29 B, Raw Msg) ===");
  s.op(OP_ROT, OP_SIZE, OP_IF);
  s.op(OP_SWAP).num(33).op(OP_SPLIT);
  s.op(OP_TOALTSTACK, OP_TOALTSTACK);
  s.num(1).op(OP_SPLIT, OP_SWAP);
  s.op(OP_DUP).data(Uint8Array.of(0x40)).op(OP_EQUALVERIFY, OP_SPLIT);
  s.op(OP_SIZE, OP_VERIFY);
  s.op(OP_ROT, OP_ROT, OP_OVER);
  s.op(OP_FROMALTSTACK, OP_CHECKDATASIGVERIFY, OP_FROMALTSTACK);
  s.op(OP_ELSE);
  s.op(OP_ROT, OP_ROT);
  s.op(OP_ENDIF);
  return s;
}

/** v7 Optimized Fn 0x534c4810 Merkle Auth Path (48 B). */
function buildV7FnMerkle(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.op(OP_ROT, OP_TOALTSTACK);
  s.num(0).op(OP_ROT, OP_ROT, OP_FROMALTSTACK);
  s.op(OP_BEGIN);
  s.num(16).op(OP_SPLIT, OP_TOALTSTACK);
  s.op(OP_ROT, OP_DUP, OP_1, OP_RSHIFTNUM, OP_TOALTSTACK).num(2).op(OP_MOD);
  s.op(OP_IF, OP_SWAP, OP_ENDIF, OP_CAT);
  s.op(OP_SWAP, OP_1ADD);
  s.num(2).op(OP_PICK, OP_OVER, OP_CAT);
  s.op(OP_FROMALTSTACK, OP_TUCK, OP_4, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT);
  s.num(3).op(OP_ROLL, OP_CAT, OP_SHA256).num(16).op(OP_SPLIT, OP_DROP);
  s.op(OP_FROMALTSTACK, OP_SIZE, OP_NOT);
  s.op(OP_UNTIL);
  s.op(OP_DROP, OP_NIP, OP_NIP, OP_NIP);
  return s;
}

/** v7 Optimized Fn 0x534c4811 wots_pkFromSig (121 B). */
function buildV7FnWots(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.op(OP_DUP).num(-480).op(OP_SWAP);
  s.op(OP_BEGIN);
  s.num(1).op(OP_SPLIT, OP_SWAP);
  s.op(OP_DUP, OP_4, OP_RSHIFTBIN, OP_BIN2NUM);
  s.op(OP_SWAP).num(15).op(OP_AND, OP_BIN2NUM, OP_ADD);
  s.op(OP_ROT, OP_ADD, OP_SWAP, OP_SIZE, OP_NOT);
  s.op(OP_UNTIL);
  s.op(OP_DROP, OP_NEGATE);
  s.op(OP_SWAP, OP_REVERSEBYTES).data(Uint8Array.of(0x00)).op(OP_CAT, OP_BIN2NUM);
  s.num(12).op(OP_LSHIFTNUM, OP_ADD);
  s.num(3).op(OP_PICK).num(1).op(OP_CAT).num(3).op(OP_PICK, OP_CAT).num(0).op(OP_8, OP_NUM2BIN, OP_CAT, OP_TOALTSTACK);
  s.num(3).op(OP_ROLL).data(Uint8Array.of(0x00)).op(OP_CAT).num(3).op(OP_ROLL, OP_CAT).data(ZEROS_3).op(OP_CAT);
  s.num(0).op(OP_ROT).num(35).num(4).op(OP_ROLL);
  s.op(OP_BEGIN);
  s.op(OP_SWAP, OP_1SUB, OP_TUCK, OP_4, OP_LSHIFTNUM, OP_SPLIT, OP_SWAP, OP_TOALTSTACK);
  s.num(4).op(OP_PICK).num(2).op(OP_PICK, OP_1, OP_NUM2BIN, OP_CAT).data(ZEROS_3).op(OP_CAT, OP_SWAP);
  s.num(3).op(OP_ROLL, OP_DUP, OP_4, OP_RSHIFTNUM, OP_TOALTSTACK);
  s.num(16).op(OP_MOD).data(PQCASH_V2_SLH_FN_PREFIX).op(OP_SWAP, OP_CAT, OP_INVOKE);
  s.op(OP_ROT, OP_CAT, OP_FROMALTSTACK, OP_ROT, OP_FROMALTSTACK, OP_OVER, OP_NOT);
  s.op(OP_UNTIL);
  s.op(OP_2DROP, OP_DROP, OP_NIP, OP_FROMALTSTACK, OP_SWAP, OP_CAT, OP_SHA256).num(16).op(OP_SPLIT, OP_DROP);
  return s;
}

/** v7 Stack-neutral `slhdsa_init` (253 B, registers 'SLH' & 'SLH'||0x01..0x11). */
export function buildV7SlhdsaInit(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.comment("=== v7 FIPS 205 SLH-DSA-SHA2-128s Function Table Initializer (253 B) ===");
  s.data(Uint8Array.of(OP_NIP)).data(Uint8Array.of(0x53, 0x4c, 0x48, 0x0f)).op(OP_DEFINE);
  s.data(WOTS_STEP_SUFFIX, "WOTS_STEP_SUFFIX");
  s.data(Uint8Array.of(OP_SWAP, 0x5e)).op(OP_OVER, OP_CAT);
  s.op(OP_DUP).data(Uint8Array.of(0x53, 0x4c, 0x48, 0x0e)).op(OP_DEFINE);
  s.num(13);
  s.op(OP_BEGIN);
  s.data(Uint8Array.of(OP_OVER));
  s.op(OP_OVER).num(80).op(OP_ADD, OP_CAT);
  s.num(3).op(OP_PICK, OP_CAT);
  s.op(OP_ROT, OP_CAT);
  s.op(OP_TUCK, OP_OVER);
  s.data(PQCASH_V2_SLH_FN_PREFIX).op(OP_SWAP, OP_CAT, OP_DEFINE);
  s.op(OP_1SUB, OP_IFDUP, OP_NOT, OP_UNTIL);
  s.op(OP_SWAP);
  s.data(Uint8Array.of(OP_OVER, 0x01, 0x00));
  s.op(OP_SWAP, OP_CAT, OP_SWAP, OP_CAT);
  s.data(PQCASH_V2_SLH_FN_PREFIX).op(OP_DEFINE);
  s.defineFn(FN_SLH_MERKLE, buildV7FnMerkle(), "SLH_MERKLE_V7");
  s.defineFn(FN_SLH_WOTS, buildV7FnWots(), "SLH_WOTS_V7");
  return s;
}

/** v7 Reusable `slhdsa_cds_core` (322 B, strict NULLFAIL, 33 B 0x08-tagged CHIP-2026-06 pubkey). */
export function buildV7SlhdsaCdsCore(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.comment("=== v7 FIPS 205 Pure SLH-DSA-SHA2-128s CheckDataSig Core (322 B, 0x08-tagged) ===");
  s.op(OP_ROT, OP_SIZE, OP_DUP, OP_IF);
  s.num(7856).op(OP_NUMEQUALVERIFY);
  s.op(OP_SWAP, OP_SIZE).num(33).op(OP_NUMEQUALVERIFY);
  s.num(1).op(OP_SPLIT, OP_SWAP, OP_8, OP_EQUALVERIFY);
  s.num(16).op(OP_SPLIT, OP_DUP, OP_TOALTSTACK);
  s.num(2).op(OP_ROLL);
  s.num(16).op(OP_SPLIT).num(2912).op(OP_SPLIT, OP_TOALTSTACK, OP_TOALTSTACK);

  s.num(2).op(OP_PICK, OP_CAT, OP_DUP, OP_ROT, OP_CAT).data(Uint8Array.of(0x00, 0x00)).op(OP_CAT);
  s.num(3).op(OP_ROLL, OP_CAT, OP_SHA256, OP_CAT).num(0).op(OP_4, OP_NUM2BIN, OP_CAT, OP_SHA256).num(30).op(OP_SPLIT, OP_DROP);
  s.op(OP_SWAP).num(0).num(48).op(OP_NUM2BIN, OP_CAT, OP_SWAP);

  s.num(21).op(OP_SPLIT).num(7).op(OP_SPLIT);
  s.data(Uint8Array.of(0x01, 0xff)).op(OP_AND, OP_REVERSEBYTES).data(Uint8Array.of(0x00)).op(OP_CAT, OP_BIN2NUM);
  s.op(OP_SWAP).data(Uint8Array.of(0x3f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)).op(OP_AND, OP_REVERSEBYTES).data(Uint8Array.of(0x00)).op(OP_CAT, OP_BIN2NUM);
  s.op(OP_ROT, OP_REVERSEBYTES).data(Uint8Array.of(0x00)).op(OP_CAT, OP_BIN2NUM);

  // FORS Verification (k = 14 trees, height a = 12)
  s.num(3).op(OP_PICK).data(Uint8Array.of(0x00)).op(OP_CAT);
  s.num(2).op(OP_PICK, OP_8, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT);
  s.num(3).op(OP_PICK, OP_4, OP_NUM2BIN, OP_REVERSEBYTES);
  s.op(OP_2DUP).num(4).op(OP_SWAP, OP_CAT, OP_CAT).num(0).op(OP_8, OP_NUM2BIN, OP_CAT);
  s.op(OP_ROT).num(3).op(OP_CAT, OP_ROT, OP_CAT).data(ZEROS_3).op(OP_CAT, OP_FROMALTSTACK, OP_ROT, OP_TOALTSTACK);

  s.data(new Uint8Array(0)).op(OP_SWAP).num(0).num(4).op(OP_ROLL).num(156);
  s.op(OP_BEGIN);
  s.op(OP_2DUP, OP_RSHIFTNUM, OP_DUP, OP_2, OP_PICK, OP_LSHIFTNUM);
  s.num(3).op(OP_ROLL, OP_SWAP, OP_SUB, OP_ROT, OP_ROT);
  s.num(3).op(OP_PICK).num(12).op(OP_LSHIFTNUM, OP_ADD);
  s.num(4).op(OP_ROLL).num(208).op(OP_SPLIT, OP_TOALTSTACK).num(16).op(OP_SPLIT);
  s.num(7).op(OP_PICK).data(Uint8Array.of(0x00)).op(OP_CAT);
  s.num(3).op(OP_PICK, OP_4, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT);
  s.num(2).op(OP_ROLL, OP_CAT, OP_SHA256).num(16).op(OP_SPLIT, OP_DROP);
  s.num(7).op(OP_PICK).num(2).op(OP_ROLL).num(3).op(OP_ROLL).num(3).op(OP_ROLL).invoke(FN_SLH_MERKLE, "SLH_MERKLE_V7");
  s.num(4).op(OP_ROLL, OP_SWAP, OP_CAT, OP_FROMALTSTACK).num(4).op(OP_ROLL, OP_1ADD);
  s.num(4).op(OP_ROLL).num(4).op(OP_ROLL).num(12).op(OP_SUB);
  s.num(2).op(OP_PICK).num(14).op(OP_NUMEQUAL, OP_UNTIL);

  s.op(OP_2DROP, OP_2DROP, OP_NIP, OP_FROMALTSTACK, OP_SWAP, OP_CAT, OP_SHA256).num(16).op(OP_SPLIT, OP_DROP);

  // XMSS Hypertree Verification (d = 7 layers, subtree height h' = 9)
  s.num(0);
  s.op(OP_BEGIN);
  s.op(OP_FROMALTSTACK).num(704).op(OP_SPLIT, OP_TOALTSTACK).num(560).op(OP_SPLIT, OP_TOALTSTACK);
  s.num(5).op(OP_PICK).num(2).op(OP_PICK, OP_1, OP_NUM2BIN, OP_CAT);
  s.num(4).op(OP_PICK, OP_8, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT, OP_DUP, OP_TOALTSTACK);
  s.num(5).op(OP_PICK, OP_4, OP_NUM2BIN, OP_REVERSEBYTES).num(2).op(OP_ROLL).num(4).op(OP_ROLL).invoke(FN_SLH_WOTS, "SLH_WOTS_V7");
  s.op(OP_FROMALTSTACK).num(2).num(8).op(OP_NUM2BIN, OP_CAT, OP_FROMALTSTACK);
  s.num(5).op(OP_ROLL).num(3).op(OP_ROLL).invoke(FN_SLH_MERKLE, "SLH_MERKLE_V7");
  s.op(OP_SWAP, OP_1ADD).num(2).op(OP_ROLL, OP_DUP, OP_9, OP_RSHIFTNUM, OP_TUCK, OP_9, OP_LSHIFTNUM, OP_SUB);
  s.op(OP_SWAP, OP_2SWAP, OP_DUP, OP_7, OP_NUMEQUAL, OP_UNTIL);

  s.op(OP_DROP, OP_NIP, OP_NIP, OP_NIP, OP_FROMALTSTACK, OP_DROP, OP_FROMALTSTACK, OP_EQUALVERIFY, OP_1);
  s.op(OP_ELSE, OP_2DROP, OP_2DROP, OP_0, OP_ENDIF);
  return s;
}

/** v7 1-Shot `slhdsa_cds` verifier (575 B = 253 B `slhdsa_init` || 322 B `slhdsa_cds_core`). */
export function buildV7SlhdsaCds(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.comment("=== v7 FIPS 205 Pure SLH-DSA-SHA2-128s CheckDataSig Verifier (575 B, 0x08-tagged) ===");
  s.raw(buildV7SlhdsaInit());
  s.raw(buildV7SlhdsaCdsCore());
  return s;
}

/** v7 1-Shot `hybrid_cds` verifier for SLH-DSA-128s (604 B = 29 B `hybrid_cds_prefix` || 575 B `slhdsa_cds`). */
export function buildV7HybridCds(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.comment("=== v7 Hybrid CDS Verifier (604 B, Raw Msg) ===");
  s.raw(buildV7HybridCdsPrefix());
  s.raw(buildV7SlhdsaCds());
  return s;
}

/** Layer 3 Mode 1: Constant 12 B `cs_cds_sighash` gadget (Fn `<3>`). */
export function buildV7CsCdsSighash(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.comment("=== Layer 3: cs_cds_sighash (12 B, Fn <3>) ===");
  s.num(3).op(OP_PICK, OP_SIZE).num(64).op(OP_NUMEQUALVERIFY);
  s.num(2).op(OP_ROLL, OP_CAT);
  s.op(OP_OVER, OP_CHECKSIGVERIFY);
  s.op(OP_CHECKDATASIGVERIFY);
  return s;
}

/** SHA256-S16 Fn `<3>`: 1,015 B block flush helper (11 B). */
export function buildV7S16Flush(): ScriptBuilder {
  return new ScriptBuilder()
    .num(1014)
    .op(OP_SPLIT, OP_SWAP)
    .data(Uint8Array.of(0x00))
    .op(OP_CAT, OP_SHA256, OP_SWAP, OP_CAT);
}

/** SHA256-S16 Fn `<4>`: 114 B token prevout prefix builder (32 B). */
export function buildV7TokInPrefix(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.data(Uint8Array.of(0x00)).op(OP_CAT).num(33).op(OP_SPLIT, OP_DROP);
  s.op(OP_OVER, OP_UTXOVALUE).num(8).op(OP_NUM2BIN).data(Uint8Array.of(0x01)).op(OP_CAT);
  s.num(2).op(OP_PICK, OP_UTXOTOKENAMOUNT).num(8).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_SWAP, OP_CAT);
  s.op(OP_OVER, OP_UTXOTOKENCOMMITMENT, OP_SHA256, OP_CAT);
  s.op(OP_FROMALTSTACK, OP_FROMALTSTACK).num(73).op(OP_ADD, OP_TOALTSTACK, OP_TOALTSTACK);
  return s;
}

/** SHA256-S16 Fn `<5>`: 114 B token output prefix builder (30 B). */
export function buildV7TokOutPrefix(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.data(Uint8Array.of(0x00)).op(OP_CAT).num(33).op(OP_SPLIT, OP_DROP);
  s.op(OP_OVER, OP_OUTPUTVALUE).num(8).op(OP_NUM2BIN).data(Uint8Array.of(0x01)).op(OP_CAT);
  s.num(2).op(OP_PICK, OP_OUTPUTTOKENAMOUNT).num(8).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_SWAP, OP_CAT);
  s.op(OP_OVER, OP_OUTPUTTOKENCOMMITMENT, OP_SHA256, OP_CAT);
  s.op(OP_FROMALTSTACK).num(73).op(OP_ADD, OP_TOALTSTACK);
  return s;
}

/** Layer 3 Mode 2: Zero-OP_CHECKSIG 3-Stream SHA256-S16 Full-TX Sighash Builder (270 B, `'PQV-SH\x05\x00'`). */
export function buildV7SighashBuilder(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.comment("=== Layer 3: Zero-OP_CHECKSIG Full-TX Sighash Builder (270 B, 'PQV-SH\\x05\\x00') ===");
  s.data(buildV7S16Flush().toBytes(), "S16_FLUSH").num(3).op(OP_DEFINE);
  s.data(buildV7TokInPrefix().toBytes(), "TOK_IN_PREFIX").num(4).op(OP_DEFINE);
  s.data(buildV7TokOutPrefix().toBytes(), "TOK_OUT_PREFIX").num(5).op(OP_DEFINE);

  // Streams 1 + 2: Input wire stream (IV = 1) & Prevout stream (IV = 2)
  s.op(OP_TXINPUTCOUNT).num(41).op(OP_MUL, OP_TOALTSTACK);
  s.num(1).num(32).op(OP_NUM2BIN, OP_TOALTSTACK);
  s.num(2).num(32).op(OP_NUM2BIN);
  s.op(OP_TXINPUTCOUNT, OP_BEGIN, OP_1SUB);

  // Stream 1 (42B wire input)
  s.op(OP_DUP, OP_OUTPOINTTXHASH);
  s.op(OP_OVER, OP_OUTPOINTINDEX).num(5).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_OVER, OP_INPUTSEQUENCENUMBER).num(5).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_FROMALTSTACK, OP_SWAP, OP_CAT);
  s.op(OP_SIZE).num(1014).op(OP_GREATERTHAN, OP_IF).num(3).op(OP_INVOKE, OP_ENDIF);
  s.op(OP_TOALTSTACK);

  // Stream 2 (41B plain / 114B token prevout)
  s.op(OP_DUP, OP_UTXOTOKENCATEGORY, OP_SIZE, OP_IF);
  s.num(4).op(OP_INVOKE);
  s.op(OP_ELSE);
  s.op(OP_DROP, OP_DUP, OP_UTXOVALUE).num(9).op(OP_NUM2BIN);
  s.op(OP_ENDIF);
  s.op(OP_OVER, OP_UTXOBYTECODE, OP_SHA256, OP_CAT);
  s.op(OP_ROT, OP_SWAP, OP_CAT);
  s.op(OP_SIZE).num(1014).op(OP_GREATERTHAN, OP_IF).num(3).op(OP_INVOKE, OP_ENDIF);
  s.op(OP_SWAP, OP_IFDUP, OP_NOT, OP_UNTIL);

  // Finalize Stream 1 (in_hash) and Stream 2 (prevout_hash)
  s.op(OP_FROMALTSTACK);
  s.op(OP_TXINPUTCOUNT).num(42).op(OP_MUL).num(8).op(OP_NUM2BIN, OP_CAT);
  s.data(Uint8Array.of(0x01)).op(OP_CAT, OP_SHA256);
  s.op(OP_SWAP, OP_FROMALTSTACK).num(8).op(OP_NUM2BIN, OP_CAT);
  s.data(Uint8Array.of(0x01)).op(OP_CAT, OP_SHA256, OP_CAT);

  // Stream 3: Output stream (IV = 3)
  s.op(OP_TXOUTPUTCOUNT).num(41).op(OP_MUL, OP_TOALTSTACK);
  s.num(3).num(32).op(OP_NUM2BIN);
  s.op(OP_TXOUTPUTCOUNT, OP_BEGIN, OP_1SUB);
  s.op(OP_DUP, OP_OUTPUTTOKENCATEGORY, OP_SIZE, OP_IF);
  s.num(5).op(OP_INVOKE);
  s.op(OP_ELSE);
  s.op(OP_DROP, OP_DUP, OP_OUTPUTVALUE).num(9).op(OP_NUM2BIN);
  s.op(OP_ENDIF);
  s.op(OP_OVER, OP_OUTPUTBYTECODE, OP_SHA256, OP_CAT);
  s.op(OP_ROT, OP_SWAP, OP_CAT);
  s.op(OP_SIZE).num(1014).op(OP_GREATERTHAN, OP_IF).num(3).op(OP_INVOKE, OP_ENDIF);
  s.op(OP_SWAP, OP_IFDUP, OP_NOT, OP_UNTIL);
  s.op(OP_FROMALTSTACK).num(8).op(OP_NUM2BIN, OP_CAT).data(Uint8Array.of(0x01)).op(OP_CAT, OP_SHA256);

  // Final 163 B preimage -> SHA256
  s.op(OP_CAT).data(V7_SIGHASH_DOMAIN, "PQV_SH_V5");
  s.op(OP_TXVERSION).num(5).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_TXLOCKTIME).num(5).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_INPUTINDEX).num(4).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_TXINPUTCOUNT).num(4).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_TXOUTPUTCOUNT).num(4).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_INPUTINDEX, OP_OUTPOINTTXHASH, OP_CAT);
  s.op(OP_INPUTINDEX, OP_OUTPOINTINDEX).num(5).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_SWAP, OP_CAT, OP_SHA256);
  return s;
}

let cachedV7SlhdsaCds: Uint8Array | null = null;
export function getCanonicalV7SlhdsaCdsBytes(): Uint8Array {
  if (!cachedV7SlhdsaCds) cachedV7SlhdsaCds = buildV7SlhdsaCds().toBytes();
  return cachedV7SlhdsaCds;
}

let cachedV7HybridCds: Uint8Array | null = null;
export function getCanonicalV7HybridCdsBytes(): Uint8Array {
  if (!cachedV7HybridCds) cachedV7HybridCds = buildV7HybridCds().toBytes();
  return cachedV7HybridCds;
}

let cachedV7CsCdsSighash: Uint8Array | null = null;
export function getCanonicalV7CsCdsSighashBytes(): Uint8Array {
  if (!cachedV7CsCdsSighash) cachedV7CsCdsSighash = buildV7CsCdsSighash().toBytes();
  return cachedV7CsCdsSighash;
}

let cachedV7SighashBuilder: Uint8Array | null = null;
export function getCanonicalV7SighashBuilderBytes(): Uint8Array {
  if (!cachedV7SighashBuilder) cachedV7SighashBuilder = buildV7SighashBuilder().toBytes();
  return cachedV7SighashBuilder;
}

/** Assemble a unified Layer 3 Mode 1 (`cs_cds_sighash`) spend_script (92 B w/ F = 850). */
export function buildV7SpendScriptCsCds(params: {
  mid32: Uint8Array;
  sighashType: number;
  secpPk33: Uint8Array;
  fillerBytes: number;
}): ScriptBuilder {
  if (params.mid32.length !== 32) throw new Error("Expected 32-byte mid32");
  if (!isValidSecp256k1CompressedPubkey(params.secpPk33)) {
    throw new Error("Invalid 33-byte secp256k1 pubkey");
  }
  const s = new ScriptBuilder();
  if (params.fillerBytes > 0) emitInputFillerCheck(s, params.fillerBytes);
  s.data(params.mid32, "MID32");
  s.data(Uint8Array.of(params.sighashType), "HT");
  s.data(params.secpPk33, "SECP_PK");
  s.data(getCanonicalV7CsCdsSighashBytes(), "CS_CDS_SIGHASH").num(3).op(OP_DEFINE).num(3).op(OP_INVOKE);
  return s;
}

/** Assemble a unified Layer 3 Mode 2 (`sighash_builder`, `'PQV-SH\x05\x00'`) spend_script (310 B). */
export function buildV7SpendScriptSighashBuilder(params: {
  sighashDigest32: Uint8Array;
  fillerBytes: number;
}): ScriptBuilder {
  if (params.sighashDigest32.length !== 32) throw new Error("Expected 32-byte sighashDigest32");
  const s = new ScriptBuilder();
  if (params.fillerBytes > 0) emitInputFillerCheck(s, params.fillerBytes);
  s.rawBytes(getCanonicalV7SighashBuilderBytes(), "SIGHASH_BUILDER");
  s.data(params.sighashDigest32, "SIGHASH_DIGEST").op(OP_EQUALVERIFY);
  return s;
}

/**
 * Compute exact 32-byte `'PQV-SH\x05\x00'` full-transaction commitment digest matching
 * v5 Mode 2 `sighash_builder` (270 B, 3-stream SHA256-S16).
 */
export function computePqvShV5Digest(
  tx: TransactionBch,
  sourceOutputs: Output[],
  inputIndex: number
): Uint8Array {
  if (tx.inputs.length === 0 || tx.outputs.length === 0) {
    throw new Error("PQV-SH v5 digest requires at least 1 input and 1 output");
  }
  if (sourceOutputs.length !== tx.inputs.length) {
    throw new Error(`sourceOutputs length (${sourceOutputs.length}) != tx.inputs length (${tx.inputs.length})`);
  }
  if (!Number.isInteger(inputIndex) || inputIndex < 0 || inputIndex >= tx.inputs.length) {
    throw new Error(`Invalid inputIndex (${inputIndex}) for ${tx.inputs.length} inputs`);
  }

  const pushS16 = (state: Uint8Array, rec: Uint8Array): Uint8Array => {
    const next = concatBytes(state, rec);
    if (next.length > 1014) {
      return concatBytes(
        sha256.hash(concatBytes(next.subarray(0, 1014), Uint8Array.of(0x00))),
        next.subarray(1014)
      );
    }
    return next;
  };

  const finalizeS16 = (state: Uint8Array, payloadLen: bigint): Uint8Array =>
    sha256.hash(concatBytes(state, encodeSignedNum2Bin(payloadLen, 8), Uint8Array.of(0x01)));

  const encodeUtxoOrOutRec = (o: Output): Uint8Array => {
    const tokCat = introspectTokenCategoryBytes(o.token);
    const bcHash = sha256.hash(o.lockingBytecode);
    if (tokCat.length === 0) {
      return concatBytes(encodeSignedNum2Bin(o.valueSatoshis, 9), bcHash);
    }
    const pad33Cat = concatBytes(tokCat, Uint8Array.of(0x00)).subarray(0, 33);
    const commHash = sha256.hash(o.token?.nft?.commitment ?? new Uint8Array(0));
    return concatBytes(
      encodeSignedNum2Bin(o.valueSatoshis, 8),
      Uint8Array.of(0x01),
      encodeSignedNum2Bin(o.token?.amount ?? 0n, 8),
      pad33Cat,
      commHash,
      bcHash
    );
  };

  let inState = encodeSignedNum2Bin(1n, 32);
  let prevState = encodeSignedNum2Bin(2n, 32);
  let prevPayloadLen = 0n;

  for (let i = tx.inputs.length - 1; i >= 0; i--) {
    const inp = tx.inputs[i];
    const inRec = concatBytes(
      reverseBytes(inp.outpointTransactionHash),
      encodeSignedNum2Bin(BigInt(inp.outpointIndex >>> 0), 5),
      encodeSignedNum2Bin(BigInt(inp.sequenceNumber >>> 0), 5)
    );
    inState = pushS16(inState, inRec);

    const prevRec = encodeUtxoOrOutRec(sourceOutputs[i]);
    prevPayloadLen += BigInt(prevRec.length);
    prevState = pushS16(prevState, prevRec);
  }

  const inHash = finalizeS16(inState, BigInt(tx.inputs.length) * 42n);
  const prevoutHash = finalizeS16(prevState, prevPayloadLen);

  let outState = encodeSignedNum2Bin(3n, 32);
  let outPayloadLen = 0n;
  for (let j = tx.outputs.length - 1; j >= 0; j--) {
    const outRec = encodeUtxoOrOutRec(tx.outputs[j]);
    outPayloadLen += BigInt(outRec.length);
    outState = pushS16(outState, outRec);
  }
  const outHash = finalizeS16(outState, outPayloadLen);

  const currIn = tx.inputs[inputIndex];
  return sha256.hash(
    concatBytes(
      V7_SIGHASH_DOMAIN,
      encodeSignedNum2Bin(BigInt(tx.version | 0), 5),
      encodeSignedNum2Bin(BigInt(tx.locktime >>> 0), 5),
      encodeSignedNum2Bin(BigInt(inputIndex), 4),
      encodeSignedNum2Bin(BigInt(tx.inputs.length), 4),
      encodeSignedNum2Bin(BigInt(tx.outputs.length), 4),
      reverseBytes(currIn.outpointTransactionHash),
      encodeSignedNum2Bin(BigInt(currIn.outpointIndex >>> 0), 5),
      inHash,
      prevoutHash,
      outHash
    )
  );
}

/** Deterministic reconstruction of Profile A's 105 B `router_a` from public key commitments. */
export function buildV7RouterAForSpec(spec: VaultSpec): Uint8Array {
  if (
    spec.profile !== "v7-a" ||
    spec.legs.length !== 1 ||
    spec.legs[0].kind !== "secp256k1" ||
    (spec.escapePqKind ?? "slhdsa-128s") !== "slhdsa-128s" ||
    !spec.escapePkHashHex
  ) {
    throw new Error("v7-a requires [secp256k1], escapePqKind=slhdsa-128s, and escapePkHashHex (SHA256(0x08 || esc_pk))");
  }
  const secpPk = validateLegPublic(spec.legs[0]);
  const escPkSha256 = hexToBytes(spec.escapePkHashHex.trim().replace(/^0x/i, "").toLowerCase());
  if (escPkSha256.length !== 32) {
    throw new Error(`v7-a requires 32-byte escapePkHashHex, got ${escPkSha256.length} B`);
  }
  return buildV7RouterA({
    secpPkSha256: sha256.hash(secpPk),
    escBranchHash32: computeV7BranchHashFromPkSha256(getCanonicalV7SlhdsaCdsBytes(), escPkSha256),
  }).toBytes();
}

/** Deterministic reconstruction of Profile B's 69 B branchless `router_b` from public key commitments. */
export function buildV7RouterBForSpec(spec: VaultSpec): Uint8Array {
  if (
    spec.profile !== "v7-b" ||
    spec.legs.length !== 2 ||
    spec.legs[0].kind !== "secp256k1" ||
    spec.legs[1].kind !== "slhdsa-128s" ||
    (spec.escapePqKind ?? "slhdsa-128s") !== "slhdsa-128s" ||
    !spec.escapePkHashHex
  ) {
    throw new Error("v7-b requires [secp256k1, slhdsa-128s], escapePqKind=slhdsa-128s, and escapePkHashHex (SHA256(0x08 || esc_pk))");
  }
  const secpPk = validateLegPublic(spec.legs[0]);
  const slh1Pk = validateLegPublic(spec.legs[1]);
  const escPkSha256 = hexToBytes(spec.escapePkHashHex.trim().replace(/^0x/i, "").toLowerCase());
  if (escPkSha256.length !== 32) {
    throw new Error(`v7-b requires 32-byte escapePkHashHex, got ${escPkSha256.length} B`);
  }
  const compoundPk66 = buildHybridCompoundPubkey(secpPk, slh1Pk);
  const mainBh = computeV7BranchHash(getCanonicalV7HybridCdsBytes(), compoundPk66);
  const escBh = computeV7BranchHashFromPkSha256(getCanonicalV7SlhdsaCdsBytes(), escPkSha256);
  return buildV7RouterB(sha256.hash(concatBytes(mainBh, escBh))).toBytes();
}

/** Deterministic reconstruction of Profile C's 62 B fixed-size `router_c` from its 32 B SLH-DSA pubkey. */
export function buildV7RouterCForSpec(spec: VaultSpec): Uint8Array {
  if (
    spec.profile !== "v7-c" ||
    spec.legs.length !== 1 ||
    spec.legs[0].kind !== "slhdsa-128s"
  ) {
    throw new Error("v7-c requires exactly 1 slhdsa-128s leg");
  }
  const cBranchHash32 = computeV7BranchHash(
    getCanonicalV7SlhdsaCdsBytes(),
    tagV7SlhdsaPubkey33(validateLegPublic(spec.legs[0]))
  );
  return buildV7RouterC(cBranchHash32).toBytes();
}

// ─── Strict RFC 8554 / SP 800-208 Compact-Loop LMS Verifier (~335 B) ─────────

/**
 * Compact loop-based RFC 8554 / NIST SP 800-208 LMS verifier with FULL non-malleability checks:
 *   - Exact signature length check
 *   - Strict 4-byte `lmots_type` EQUALVERIFY
 *   - Strict 4-byte `lms_type` EQUALVERIFY
 *   - Strict `q < 2^H` bounds check (prevents internal-node forging / tree wrap!)
 *
 * Entry stack: `[lms_sig, msg32, I(16B), root(nB)]`
 * Exit stack:  `[valid (bool)]`
 * Altstack: clean (restored to entry state).
 */
export function buildLmsVerifyBody(paramId: LmsParamId): ScriptBuilder {
  const spec = LMS_PARAMS[paramId];
  const { n, u, p, ls, h, maxLeaves, lmotsType, lmsType, sigBytes } = spec;
  const s = new ScriptBuilder();
  s.comment(`=== RFC 8554 / SP 800-208 ${paramId.toUpperCase()} VERIFY ===`);

  // Save root on altstack -> alt: [..., root]
  s.op(OP_TOALTSTACK);
  // Check exact sig length
  s.num(2).op(OP_ROLL, OP_SIZE).num(sigBytes).op(OP_NUMEQUALVERIFY);
  // Parse q(4) || lmots_type(4) || C(n) || y_all(p*n) || lms_type(4) || path(h*n)
  s.num(4).op(OP_SPLIT);
  s.num(4).op(OP_SPLIT, OP_SWAP).data(u32be(lmotsType), "LMOTS_TYPE").op(OP_EQUALVERIFY);
  s.num(n).op(OP_SPLIT);
  s.num(p * n).op(OP_SPLIT);
  s.num(4).op(OP_SPLIT, OP_SWAP).data(u32be(lmsType), "LMS_TYPE").op(OP_EQUALVERIFY);
  s.op(OP_TOALTSTACK, OP_TOALTSTACK); // alt: [..., root, path, y_all]

  // Build Iq = I(16) || q4(4); Q = H_n(Iq || D_MESG || C || msg32)
  s.num(2).op(OP_PICK, OP_ROT, OP_CAT).num(2).op(OP_ROLL, OP_DROP);
  s.op(OP_DUP).data(LMS_D_MESG).op(OP_CAT, OP_ROT, OP_CAT, OP_ROT, OP_CAT, OP_SHA256);
  if (n < 32) s.num(n).op(OP_SPLIT, OP_DROP);

  // Checksum over n bytes of Q (w = 4)
  s.op(OP_DUP).num(u * 15).num(n);
  s.op(OP_BEGIN);
  s.op(OP_ROT).num(1).op(OP_SPLIT, OP_SWAP).data(Uint8Array.of(0)).op(OP_CAT, OP_BIN2NUM);
  s.op(OP_DUP, OP_4, OP_RSHIFTNUM, OP_TUCK, OP_4, OP_LSHIFTNUM, OP_SUB, OP_ADD);
  s.num(3).op(OP_ROLL, OP_SWAP, OP_SUB, OP_ROT, OP_1SUB, OP_DUP, OP_NOT, OP_UNTIL);
  s.op(OP_DROP, OP_NIP);
  if (ls > 0) s.num(ls).op(OP_LSHIFTNUM);
  s.num(3).op(OP_NUM2BIN).num(2).op(OP_SPLIT, OP_DROP, OP_REVERSEBYTES, OP_CAT);
  s.op(OP_REVERSEBYTES).data(Uint8Array.of(0)).op(OP_CAT, OP_BIN2NUM);

  // Run p LM-OTS chains via dynamic unrolled dispatch table (0x5052xx / 0x5053xx)
  const lmsChainPrefix = n === 32 ? LMS32_FN_PREFIX : LMS24_FN_PREFIX;
  s.op(OP_OVER).data(LMS_D_PBLC).op(OP_CAT, OP_SWAP).num(0).num(8 * (n + 2) - 4);
  s.op(OP_BEGIN);
  s.num(2).op(OP_PICK, OP_OVER, OP_RSHIFTNUM, OP_DUP, OP_2, OP_PICK, OP_LSHIFTNUM);
  s.num(4).op(OP_ROLL, OP_SWAP, OP_SUB, OP_ROT, OP_ROT);
  s.op(OP_FROMALTSTACK).num(n).op(OP_SPLIT, OP_TOALTSTACK);
  s.num(6).op(OP_PICK).num(5).op(OP_PICK).num(3).op(OP_NUM2BIN).num(2).op(OP_SPLIT, OP_DROP, OP_REVERSEBYTES, OP_CAT);
  // Stack: [Iq, z_acc, i, Qint', shift, d, y_i, prefix22]
  s.op(OP_SWAP, OP_ROT); // [Iq, z_acc, i, Qint', shift, prefix22, y_i, d]
  s.data(lmsChainPrefix).op(OP_SWAP, OP_1, OP_NUM2BIN, OP_CAT);
  s.op(OP_INVOKE, OP_NIP); // invokes Fn 0x5052||d -> leaves z_i!
  s.num(4).op(OP_ROLL, OP_SWAP, OP_CAT, OP_ROT).num(3).op(OP_ROLL, OP_1ADD).num(3).op(OP_ROLL, OP_4, OP_SUB);
  s.op(OP_OVER).num(p).op(OP_NUMEQUAL, OP_UNTIL);

  // Kc = H_n(z_acc)
  s.op(OP_2DROP, OP_DROP, OP_FROMALTSTACK, OP_DROP, OP_SHA256);
  if (n < 32) s.num(n).op(OP_SPLIT, OP_DROP);

  // Split Iq -> I(16), q4(4); enforce strict 0 <= q < 2^H, then r = 2^H + q
  s.op(OP_SWAP).num(16).op(OP_SPLIT, OP_REVERSEBYTES).data(Uint8Array.of(0)).op(OP_CAT, OP_BIN2NUM);
  s.op(OP_DUP).num(maxLeaves).op(OP_LESSTHAN, OP_VERIFY);
  s.num(maxLeaves).op(OP_ADD);

  // Leaf hash: node = H_n(I || u32be(r) || D_LEAF || Kc)
  s.op(OP_OVER, OP_OVER).num(5).op(OP_NUM2BIN).num(4).op(OP_SPLIT, OP_DROP, OP_REVERSEBYTES, OP_CAT);
  s.data(LMS_D_LEAF).op(OP_CAT).num(3).op(OP_ROLL, OP_CAT, OP_SHA256);
  if (n < 32) s.num(n).op(OP_SPLIT, OP_DROP);

  // Merkle walk up H levels to root (r == 1)
  s.op(OP_BEGIN);
  s.op(OP_SWAP, OP_DUP, OP_1, OP_RSHIFTNUM, OP_TUCK, OP_1, OP_LSHIFTNUM, OP_SUB);
  s.op(OP_FROMALTSTACK).num(n).op(OP_SPLIT, OP_TOALTSTACK, OP_SWAP, OP_IF);
  s.num(2).op(OP_ROLL, OP_CAT, OP_ELSE).num(2).op(OP_ROLL, OP_SWAP, OP_CAT, OP_ENDIF);
  s.num(2).op(OP_PICK, OP_2, OP_PICK).num(5).op(OP_NUM2BIN).num(4).op(OP_SPLIT, OP_DROP, OP_REVERSEBYTES, OP_CAT);
  s.data(LMS_D_INTR).op(OP_CAT, OP_SWAP, OP_CAT, OP_SHA256);
  if (n < 32) s.num(n).op(OP_SPLIT, OP_DROP);
  s.op(OP_OVER, OP_1, OP_NUMEQUAL, OP_UNTIL);

  s.op(OP_NIP, OP_NIP, OP_FROMALTSTACK, OP_DROP, OP_FROMALTSTACK, OP_EQUAL);
  return s;
}

/**
 * Universal keyless `(3 -> 1)` strict-NULLFAIL RFC 8554 / SP 800-208 LMS CheckDataSig plug-in
 * for the Universal Hybrid + Escape wrapper (`prevout_0`).
 *
 * Stack on entry: `[lms_sig, msg32, lms_pk (I(16) || root(n))]`
 * Stack on exit:  `[valid (0 or 1)]` (empty sig -> 0 before pk length check; non-empty invalid -> abort)
 */
export function buildLmsCdsBody(paramId: LmsParamId): ScriptBuilder {
  const spec = LMS_PARAMS[paramId];
  const s = new ScriptBuilder();
  s.comment(`=== Universal (3 -> 1) Strict-NULLFAIL ${paramId.toUpperCase()} CheckDataSig Body ===`);
  s.op(OP_ROT, OP_SIZE, OP_DUP, OP_IF);
  s.num(spec.sigBytes).op(OP_NUMEQUALVERIFY);
  s.op(OP_SWAP, OP_SIZE).num(spec.pubkeyBytes).op(OP_NUMEQUALVERIFY);
  s.num(16).op(OP_SPLIT); // [msg32, lms_sig, I, root]
  s.op(OP_2SWAP, OP_SWAP, OP_2SWAP); // [lms_sig, msg32, I, root]
  emitDynamicLmsChainTable(s, spec.n);
  s.raw(buildLmsVerifyBody(paramId));
  s.op(OP_VERIFY, OP_1); // strict NULLFAIL
  s.op(OP_ELSE, OP_2DROP, OP_2DROP, OP_0, OP_ENDIF);
  return s;
}

const cachedLmsCdsBodies: Partial<Record<LmsParamId, Uint8Array>> = {};
export function getCanonicalLmsCdsBodyBytes(paramId: LmsParamId): Uint8Array {
  let cached = cachedLmsCdsBodies[paramId];
  if (!cached) {
    cached = buildLmsCdsBody(paramId).toBytes();
    cachedLmsCdsBodies[paramId] = cached;
  }
  return cached;
}

/** Return the canonical keyless `(3 -> 1)` strict-NULLFAIL CheckDataSig plug-in bytecode for any PQ scheme. */
export function getCanonicalPqCdsBodyBytes(kind: PqLegKind): Uint8Array {
  switch (kind) {
    case "slhdsa-128s":
      return getCanonicalHybridSlhdsaCdsBodyBytes();
    case "lms-m32-h5":
      return getCanonicalLmsCdsBodyBytes("lms-m32-h5");
    case "lms-m24-h5":
      return getCanonicalLmsCdsBodyBytes("lms-m24-h5");
    case "fndsa-512":
      return getCanonicalFndsa512CdsBodyBytes();
  }
}

/**
 * Build the Universal 305-317 B `P2SH32` / `P2SH20` Hybrid + Escape router (`prevout_0`):
 *   `(secp256k1 AND PQ_1) OR PQ_2`
 *
 * - Branch `<1>` (Hybrid): `[compound_sig, mid32, compound_pk, main_cds_body, (main_filler?), <1>]`
 * - Branch `<0>` (Escape): `[esc_sig, esc_msg_hash, esc_pk, esc_cds_body, escape_builder, (esc_filler?), <0>]`
 */
export function buildUniversalHybridEscapeRedeemScript(params: {
  pq1Kind: PqLegKind;
  pq2Kind: PqLegKind;
  compoundPkHash32: Uint8Array;
  escPkHash32: Uint8Array;
  mainFillerBytes?: number;
  escFillerBytes?: number;
  lockingType?: VaultLockingType;
}): ScriptBuilder {
  if (params.compoundPkHash32.length !== 32) {
    throw new Error(`Expected 32-byte compoundPkHash32, got ${params.compoundPkHash32.length} B`);
  }
  if (params.escPkHash32.length !== 32) {
    throw new Error(`Expected 32-byte escPkHash32, got ${params.escPkHash32.length} B`);
  }
  const lockingType: VaultLockingType = params.lockingType ?? "p2sh32";
  const mainMeta = UNIVERSAL_PQ_SCHEME_META[params.pq1Kind];
  const escMeta = UNIVERSAL_PQ_SCHEME_META[params.pq2Kind];
  const mainFiller = params.mainFillerBytes ?? mainMeta.fillerBytes;
  const escFiller = params.escFillerBytes ?? escMeta.fillerBytes;

  const mainCdsHash32 = sha256.hash(getCanonicalPqCdsBodyBytes(params.pq1Kind));
  const escCdsHash32 = sha256.hash(getCanonicalPqCdsBodyBytes(params.pq2Kind));
  const escBuilderHash32 = sha256.hash(getCanonicalHybridEscapeBuilderBytes());

  const s = new ScriptBuilder();
  s.comment(
    `=== Universal ${lockingType.toUpperCase()} Escape Router: (secp256k1 AND ${params.pq1Kind}) OR ${params.pq2Kind} ===`
  );
  emitP2shSelfPinPreamble(s, lockingType);
  s.op(OP_DUP, OP_SIZE, OP_EQUALVERIFY, OP_IF);
  // Branch <1>: Hybrid spend (secp256k1 AND PQ_1)
  if (mainFiller > 0) emitInputFillerCheck(s, mainFiller);
  s.op(OP_DUP, OP_SHA256).data(mainCdsHash32, "MAIN_CDS_HASH").op(OP_EQUALVERIFY);
  s.data(FN_HYB_CDS, "ID_HYB_CDS").op(OP_DEFINE);
  s.op(OP_DUP, OP_HASH256).data(params.compoundPkHash32, "COMPOUND_PK_HASH").op(OP_EQUALVERIFY);
  s.num(mainMeta.tagByte); // 1B small-int tag (0x08..0x0b -> OP_8..OP_11)
  s.raw(buildHybridPrefix());
  s.invoke(FN_HYB_CDS, "HYB_CDS");
  s.op(OP_ELSE);
  // Branch <0>: Hidden Pure-PQ Migration Escape (PQ_2, 'HYB-MIG\x02', 0 SigChecks!)
  if (escFiller > 0) emitInputFillerCheck(s, escFiller);
  s.op(OP_DUP, OP_SHA256).data(escBuilderHash32, "ESC_BUILDER_HASH").op(OP_EQUALVERIFY);
  s.data(FN_ESC_BLD, "ID_ESC_BLD").op(OP_TUCK, OP_DEFINE, OP_INVOKE);
  s.num(3).op(OP_PICK, OP_EQUALVERIFY);
  s.op(OP_DUP, OP_SHA256).data(escCdsHash32, "ESC_CDS_HASH").op(OP_EQUALVERIFY);
  s.data(FN_ESC_CDS, "ID_ESC_CDS").op(OP_DEFINE);
  s.op(OP_DUP, OP_HASH256).data(params.escPkHash32, "ESC_PK_HASH").op(OP_EQUALVERIFY);
  s.invoke(FN_ESC_CDS, "ESC_CDS");
  s.op(OP_ENDIF);
  return s;
}

export interface HybridEscapeEstimate {
  feasible: boolean;
  redeemBytes: number;
  hybridScriptSigBytes: number;
  escapeScriptSigBytes: number;
  mainFillerBytes: number;
  escFillerBytes: number;
  usesLattice: boolean;
  hybridStateful: boolean;
  escapeStateful: boolean;
}

/** Live byte-budget preview for any `(secp256k1 AND PQ_1) OR PQ_2` vault combination. */
export function estimateHybridEscape(pq1: PqLegKind, pq2: PqLegKind): HybridEscapeEstimate {
  const m1 = UNIVERSAL_PQ_SCHEME_META[pq1];
  const m2 = UNIVERSAL_PQ_SCHEME_META[pq2];
  const rdm =
    HYBRID_ESCAPE_BLANK_REDEEM_BYTES + (m1.fillerBytes > 0 ? 6 : 0) + (m2.fillerBytes > 0 ? 6 : 0);
  const cds1Len = getCanonicalPqCdsBodyBytes(pq1).length;
  const cds2Len = getCanonicalPqCdsBodyBytes(pq2).length;
  const compoundSigLen = 1 + 64 + m1.approxSigBytes + 1;
  const compoundPkLen = 33 + 1 + m1.wirePubkeyBytes;

  const hybridScriptSigBytes =
    minimalPushLen(compoundSigLen) +
    minimalPushLen(32) +
    minimalPushLen(compoundPkLen) +
    minimalPushLen(cds1Len) +
    (m1.fillerBytes > 0 ? minimalPushLen(m1.fillerBytes) : 0) +
    1 +
    minimalPushLen(rdm);

  const escapeScriptSigBytes =
    minimalPushLen(m2.approxSigBytes) +
    minimalPushLen(32) +
    minimalPushLen(m2.wirePubkeyBytes) +
    minimalPushLen(cds2Len) +
    minimalPushLen(HYBRID_ESCAPE_BUILDER_BYTES) +
    (m2.fillerBytes > 0 ? minimalPushLen(m2.fillerBytes) : 0) +
    1 +
    minimalPushLen(rdm);

  return {
    feasible:
      hybridScriptSigBytes <= MAX_STANDARD_SCRIPTSIG_BYTES &&
      escapeScriptSigBytes <= MAX_STANDARD_SCRIPTSIG_BYTES,
    redeemBytes: rdm,
    hybridScriptSigBytes,
    escapeScriptSigBytes,
    mainFillerBytes: m1.fillerBytes,
    escFillerBytes: m2.fillerBytes,
    usesLattice: legKindUsesLattice(pq1) || legKindUsesLattice(pq2),
    hybridStateful: LEG_DISPLAY_META[pq1].stateful,
    escapeStateful: LEG_DISPLAY_META[pq2].stateful,
  };
}

// ─── Public Key Validation ───────────────────────────────────────────────────

export function validateLegPublic(leg: VaultLegPublic): Uint8Array {
  const bytes = hexToBytes(leg.pubkeyHex.trim().replace(/^0x/i, ""));
  switch (leg.kind) {
    case "secp256k1":
      if (!isValidSecp256k1CompressedPubkey(bytes)) {
        throw new Error("Invalid 33-byte compressed secp256k1 public key");
      }
      return bytes;
    case "slhdsa-128s":
      if (bytes.length !== SLHDSA_PUBKEY_SIZE) {
        throw new Error(`Expected 32-byte SLH-DSA public key, got ${bytes.length} B`);
      }
      return bytes;
    case "lms-m32-h5":
      if (bytes.length !== LMS_PARAMS["lms-m32-h5"].pubkeyBytes) {
        throw new Error(`Expected 48-byte LMS-M32 public key (I||root), got ${bytes.length} B`);
      }
      return bytes;
    case "lms-m24-h5":
      if (bytes.length !== LMS_PARAMS["lms-m24-h5"].pubkeyBytes) {
        throw new Error(`Expected 40-byte LMS-M24 public key (I||root), got ${bytes.length} B`);
      }
      return bytes;
    case "fndsa-512":
      if (bytes.length !== FNDSA512_VK_SIZE) {
        throw new Error(`Expected 897-byte FN-DSA-512 verifying key, got ${bytes.length} B`);
      }
      computeFndsa512KeyCommit(bytes); // validates header + all 512 coeffs < 12289
      return bytes;
  }
}

// ─── Composite Feasibility Estimator (Live UI Meter) ─────────────────────────

export interface CompositionEstimate {
  feasible: boolean;
  reason?: string;
  estimatedScriptSigBytes: number;
  estimatedRedeemBytes: number;
  maxScriptSigBytes: number;
  usesSecp256k1: boolean;
  hasStatefulLeg: boolean;
  pqLegCount: number;
  classicalLegCount: number;
  maxPqBits: number;
  families: Array<"classical" | "hash" | "lattice">;
}

/**
 * Estimate exact single-input `BCH_2026_05` feasibility & byte budget for an arbitrary
 * N-way leg composition BEFORE generating keys.
 */
export function estimateComposition(legKinds: VaultLegKind[]): CompositionEstimate {
  const maxScriptSigBytes = MAX_STANDARD_SCRIPTSIG_BYTES;
  const classicalLegCount = legKinds.filter((k) => k === "secp256k1").length;
  const pqLegs = legKinds.filter((k) => k !== "secp256k1");
  const pqLegCount = pqLegs.length;
  const slhCount = legKinds.filter((k) => k === "slhdsa-128s").length;
  const fndsaCount = legKinds.filter((k) => k === "fndsa-512").length;
  const lms32Count = legKinds.filter((k) => k === "lms-m32-h5").length;
  const lms24Count = legKinds.filter((k) => k === "lms-m24-h5").length;

  const familiesSet = new Set<"classical" | "hash" | "lattice">();
  let maxPqBits = 0;
  let hasStatefulLeg = false;
  for (const k of legKinds) {
    const m = LEG_DISPLAY_META[k];
    familiesSet.add(m.family);
    if (m.family !== "classical" && m.securityBits > maxPqBits) maxPqBits = m.securityBits;
    if (m.stateful) hasStatefulLeg = true;
  }
  const families = Array.from(familiesSet);

  const usesSecp256k1 = classicalLegCount > 0;

  // Estimate redeemScript size accurately (with pqcash v2 slhdsa_cds_body & input_0 filler!)
  let rdm = usesSecp256k1 ? 12 + 56 + Math.max(0, classicalLegCount - 1) * 44 : 335;
  if (lms32Count > 0) rdm += 355 + lms32Count * 58;
  if (lms24Count > 0) rdm += 365 + lms24Count * 50;
  if (slhCount > 0) rdm += PQCASH_V2_SLHDSA_CDS_BODY_BYTES + slhCount * 35;
  if (fndsaCount > 0) rdm += 3565;

  // Estimate witness pushes
  let wit = usesSecp256k1 ? 33 + 66 + Math.max(0, classicalLegCount - 1) * 65 : 0;
  wit += lms32Count * (3 + LMS_PARAMS["lms-m32-h5"].sigBytes);
  wit += lms24Count * (3 + LMS_PARAMS["lms-m24-h5"].sigBytes);
  wit += slhCount * (3 + SLHDSA_SIG_SIZE);
  wit += fndsaCount * 5810;

  let total = wit + minimalPushLen(rdm);
  // SLH-DSA uses non-malleable input_0 zero-byte filler (<0> <F> OP_NUM2BIN OP_EQUALVERIFY, 6B in rdm)
  if (slhCount > 0 && total < 9700 && total <= maxScriptSigBytes) {
    const pad = Math.min(1024, Math.max(0, PQCASH_V2_SCRIPTSIG_BYTES - total - 9));
    rdm += 6;
    wit += minimalPushLen(pad);
    total = wit + minimalPushLen(rdm);
  }

  let feasible = true;
  let reason: string | undefined;
  if (legKinds.length < 2) {
    feasible = false;
    reason = "Custom composition requires at least 2 legs.";
  } else if (legKinds.length > 8) {
    feasible = false;
    reason = "Maximum 8 legs per custom composition.";
  } else if (pqLegCount === 0) {
    feasible = false;
    reason = "Add at least one post-quantum leg (SLH-DSA, LMS, or FN-DSA-512).";
  } else if (slhCount > 1) {
    feasible = false;
    reason = "Multiple SLH-DSA-128s legs exceed 10,000 B single-input cap - use LMS-256/192 for single-input multi-PQ (or future multi-input).";
  } else if (fndsaCount > 1) {
    feasible = false;
    reason = "Multiple FN-DSA-512 legs exceed 10,000 B / 8M opCost single-input cap.";
  } else if (slhCount > 0 && fndsaCount > 0) {
    feasible = false;
    reason = "SLH-DSA-128s + FN-DSA-512 (~15.5 KB) exceeds 10,000 B single-input cap - planned for multi-input auth-baton.";
  } else if (fndsaCount > 0 && (lms32Count > 0 || lms24Count > 0)) {
    feasible = false;
    reason = "FIPS 206 FN-DSA-512 + LMS exceeds 10,000 B single-input cap (combine FN-DSA-512 with 1–4× secp256k1 instead).";
  } else if (slhCount > 0 && (lms32Count > 0 || lms24Count > 0)) {
    feasible = false;
    reason = "SLH-DSA-128s + LMS AND-hybrid exceeds 10,000 B - use SHRINCS Dual-Path (OP_IF LMS OP_ELSE SLH-DSA) instead!";
  } else if (total > maxScriptSigBytes) {
    feasible = false;
    reason = `Estimated scriptSig (${total.toLocaleString()} B) exceeds 10,000 B BCH standard single-input cap.`;
  }

  return {
    feasible,
    reason,
    estimatedScriptSigBytes: total,
    estimatedRedeemBytes: rdm,
    maxScriptSigBytes,
    usesSecp256k1,
    hasStatefulLeg,
    pqLegCount,
    classicalLegCount,
    maxPqBits,
    families,
  };
}

// ─── Universal Contract Compiler ─────────────────────────────────────────────

export interface LmsLegPositionInfo {
  legIndex: number;
  paramId: LmsParamId;
  /** 0-based index of this LMS signature inside the P2SH32 unlockingBytecode push array. */
  pushPositionFromStart: number;
  /** Optional byte offset inside the push where the raw LMS signature begins (65 inside CHIP compound_sig). */
  sigByteOffset?: number;
  /** Optional branch selector guard when a dual-branch contract has an LMS leg on only one branch. */
  requiredBranchTruthy?: boolean;
}

export interface CompiledUniversalVault {
  spec: VaultSpec;
  profile: VaultProfileId;
  lockingType: VaultLockingType;
  /** Primary short identifier hex for vault IDs & filenames (32B SLH-DSA pk, or HASH256 of canonical key bundle). */
  primaryKeyHex: string;
  redeemScript: Uint8Array;
  redeemScriptHex: string;
  redeemScriptAsm: string;
  redeemHash32: Uint8Array;
  redeemHash32Hex: string;
  /** 20-byte HASH160(redeemScript), populated when `lockingType === "p2sh20"`. */
  redeemHash20?: Uint8Array;
  redeemHash20Hex?: string;
  lockingScript: Uint8Array;
  lockingScriptHex: string;
  cashAddr: string;
  tokenCashAddr: string;
  /** Legacy Base58Check P2SH address (`3...` mainnet / `2...` chipnet), populated ONLY when `lockingType === "p2sh20"`. */
  legacyAddr?: string;
  electrumScripthash: string;
  sighashType: number;
  usesCsCds: boolean;
  expectedScriptSigBytes: number;
  /** For SHRINCS dual-path, expected fallback branch scriptSig bytes. */
  fallbackScriptSigBytes?: number;
  /** Non-malleable zero-byte filler pushed at top of `input_0` (e.g. 800 B for `hybrid`). */
  inputFillerBytes?: number;
  /** For SHRINCS dual-path Pattern 3 MAST fallback, zero-byte filler pushed before `verifier_body`. */
  fallbackFillerBytes?: number;
  /** Exact LMS leg positions for on-chain `q` reconstruction from Fulcrum spending TXs. */
  lmsLegs: LmsLegPositionInfo[];
  /** For SHRINCS dual-path, index of the branch flag push in unlockingBytecode (negative indexes from end). */
  branchFlagPushIndex?: number;
}

function buildCompositeRedeemScript(
  legs: VaultLegPublic[],
  lockingType: VaultLockingType = "p2sh32"
): {
  builder: ScriptBuilder;
  usesCsCds: boolean;
  expectedScriptSigBytes: number;
  inputFillerBytes?: number;
  lmsLegs: LmsLegPositionInfo[];
} {
  const est = estimateComposition(legs.map((l) => l.kind));
  if (!est.feasible) {
    throw new Error(est.reason ?? "Infeasible composite vault configuration");
  }

  const secpLegs = legs
    .map((leg, idx) => ({ leg, idx, pk: validateLegPublic(leg) }))
    .filter((x) => x.leg.kind === "secp256k1");
  const pqLegs = legs
    .map((leg, idx) => ({ leg, idx, pk: validateLegPublic(leg) }))
    .filter((x) => x.leg.kind !== "secp256k1");

  const usesCsCds = secpLegs.length > 0;
  const hasLms32 = pqLegs.some((x) => x.leg.kind === "lms-m32-h5");
  const hasLms24 = pqLegs.some((x) => x.leg.kind === "lms-m24-h5");
  const hasSlh = pqLegs.some((x) => x.leg.kind === "slhdsa-128s");
  const hasFndsa = pqLegs.some((x) => x.leg.kind === "fndsa-512");

  // Unlocking stack layout (bottom -> top):
  //   [pqSig_0, ..., pqSig_{m-1}, (extraSecpSig64_{k-1}..extraSecpSig64_1), (secpSig65_0, mid32)]
  // Wait: put PQ legs on bottom in order 0..m-1, so last PQ leg is verified FIRST (top of PQ stack)!
  // Let's make unlocking push order match `pqLegs[0] ... pqLegs[m-1]` cleanly:
  //   Pushes from start (index 0..):
  //     - pqLegs[0] sig (1 push for SLH/LMS, or 10 pushes for FN-DSA-512!)
  //     - ...
  //     - pqLegs[m-1] sig
  //     - secpLegs[k-1] sig64 .. secpLegs[1] sig64 (each verified over mid32 via CHECKDATASIGVERIFY)
  //     - secpLegs[0] sig65, mid32 (verified via CS+CDS -> leaves mid32, then extra secp legs run, then OP_SHA256 -> M!)
  const lmsLegs: LmsLegPositionInfo[] = [];
  let pushIdx = 0;
  let witnessBytes = 0;
  for (const p of pqLegs) {
    if (p.leg.kind === "lms-m32-h5") {
      lmsLegs.push({ legIndex: p.idx, paramId: "lms-m32-h5", pushPositionFromStart: pushIdx });
      pushIdx += 1;
      witnessBytes += minimalPushLen(LMS_PARAMS["lms-m32-h5"].sigBytes);
    } else if (p.leg.kind === "lms-m24-h5") {
      lmsLegs.push({ legIndex: p.idx, paramId: "lms-m24-h5", pushPositionFromStart: pushIdx });
      pushIdx += 1;
      witnessBytes += minimalPushLen(LMS_PARAMS["lms-m24-h5"].sigBytes);
    } else if (p.leg.kind === "slhdsa-128s") {
      pushIdx += 1;
      witnessBytes += minimalPushLen(SLHDSA_SIG_SIZE);
    } else if (p.leg.kind === "fndsa-512") {
      pushIdx += 10;
      witnessBytes += 5810;
    }
  }
  if (usesCsCds) {
    witnessBytes += (secpLegs.length - 1) * minimalPushLen(64);
    witnessBytes += minimalPushLen(65) + minimalPushLen(32);
  }

  const buildWithPad = (padBytes: number): ScriptBuilder => {
    const s = new ScriptBuilder();
    s.comment(`=== PQVault Composite (${legs.map((l) => l.kind).join(" + ")}) ===`);

    if (usesCsCds) {
      emitP2shSelfPinPreamble(s, lockingType);
    }
    if (padBytes > 0) {
      emitInputFillerCheck(s, padBytes);
    }

    // Define shared subroutines ONCE
    if (!usesCsCds) {
      definePqBip143SighashFns(s);
    }
    if (hasLms32) {
      emitDynamicLmsChainTable(s, 32);
      if (pqLegs.filter((x) => x.leg.kind === "lms-m32-h5").length > 1) {
        s.defineFn(FN_PQ_LMS_M32_H5, buildLmsVerifyBody("lms-m32-h5"), "LMS_M32_H5");
      }
    }
    if (hasLms24) {
      emitDynamicLmsChainTable(s, 24);
      if (pqLegs.filter((x) => x.leg.kind === "lms-m24-h5").length > 1) {
        s.defineFn(FN_PQ_LMS_M24_H5, buildLmsVerifyBody("lms-m24-h5"), "LMS_M24_H5");
      }
    }

    // Step 1: Verify all secp256k1 legs (if any) & compute exact 32-byte TX sighash M on top of PQ sigs!
    if (usesCsCds) {
      emitCsCdsPrimarySchnorrKeepMid(s, secpLegs[0].pk);
      // Stack: [pqSigs..., extraSecpSig_{k-1}..extraSecpSig_1, mid32]
      for (let j = 1; j < secpLegs.length; j++) {
        emitAdditionalSchnorrOverMid(s, secpLegs[j].pk, secpLegs[j].idx);
      }
      s.op(OP_SHA256); // M = SHA256(mid32)
    } else {
      emitPqBip143Sighash0x61(s); // M = BIP-143 0x61 sighash
    }

    // Step 2: Verify PQ legs from top (m-1) down to bottom (0), sharing M!
    const multiLms32 = pqLegs.filter((x) => x.leg.kind === "lms-m32-h5").length > 1;
    const multiLms24 = pqLegs.filter((x) => x.leg.kind === "lms-m24-h5").length > 1;

    for (let k = pqLegs.length - 1; k >= 0; k--) {
      const item = pqLegs[k];
      const isLast = k === 0;
      if (!isLast) {
        s.op(OP_DUP, OP_TOALTSTACK); // preserve M for remaining PQ legs
      }
      if (item.leg.kind === "lms-m32-h5") {
        s.data(item.pk.subarray(0, 16), `LMS32_I_${item.idx}`);
        s.data(item.pk.subarray(16, 48), `LMS32_ROOT_${item.idx}`);
        if (multiLms32) s.invoke(FN_PQ_LMS_M32_H5, "LMS_M32_H5");
        else s.raw(buildLmsVerifyBody("lms-m32-h5"));
      } else if (item.leg.kind === "lms-m24-h5") {
        s.data(item.pk.subarray(0, 16), `LMS24_I_${item.idx}`);
        s.data(item.pk.subarray(16, 40), `LMS24_ROOT_${item.idx}`);
        if (multiLms24) s.invoke(FN_PQ_LMS_M24_H5, "LMS_M24_H5");
        else s.raw(buildLmsVerifyBody("lms-m24-h5"));
      } else if (item.leg.kind === "slhdsa-128s") {
        // Stack: [..., slhSig, M] -> Universal slhdsa_cds_body expects [slhSig, M, slhPk32]
        s.data(item.pk, `SLH_PK_${item.idx}`);
        s.raw(buildHybridSlhdsaCdsBody());
      } else if (item.leg.kind === "fndsa-512") {
        // Stack: [H_2B, K_4B, s2_2B, nonce40, rejDeltas, midR0..4, M]
        const commit = computeFndsa512KeyCommit(item.pk);
        s.raw(buildFndsa512VerifyBody(commit.hk64, commit.h2bHash32));
      }
      if (!isLast) {
        s.op(OP_VERIFY, OP_FROMALTSTACK);
      }
    }

    return s;
  };

  let builder = buildWithPad(0);
  let rdmLen = builder.toBytes().length;
  let totalScriptSig = witnessBytes + minimalPushLen(rdmLen);
  let inputFillerBytes: number | undefined;

  // If an SLH-DSA-128s leg is present, verify a non-malleable zero-byte filler in `input_0`
  // (`<0> <F> OP_NUM2BIN OP_EQUALVERIFY`, 6B in redeemScript) so total scriptSig hits ~9,750 B
  // without bloating redeemScript or adding extra P2SH32/CHECKSIG SHA-256 iterations!
  if (hasSlh && totalScriptSig < 9700) {
    const filler = Math.min(1024, Math.max(0, PQCASH_V2_SCRIPTSIG_BYTES - totalScriptSig - 9));
    if (filler > 0) {
      builder = buildWithPad(filler);
      rdmLen = builder.toBytes().length;
      inputFillerBytes = filler;
      totalScriptSig = witnessBytes + minimalPushLen(filler) + minimalPushLen(rdmLen);
    }
  }

  if (totalScriptSig > MAX_STANDARD_SCRIPTSIG_BYTES) {
    throw new Error(
      `Composite vault scriptSig (${totalScriptSig} B) exceeds 10,000 B BCH_2026_05 standard limit`
    );
  }

  return { builder, usesCsCds, expectedScriptSigBytes: totalScriptSig, inputFillerBytes, lmsLegs };
}

/**
 * Compile ANY PQVault `VaultSpec` into a P2SH32 contract (CashAddr, TokenAddr, scripthash,
 * redeemScript, exact LMS leg metadata, and expected scriptSig size).
 *
 * 100% zero-WASM main-thread safe!
 */
export function compileUniversalVault(
  spec: VaultSpec,
  prefix: CashAddrPrefix = "bitcoincash"
): CompiledUniversalVault {
  const lockingType: VaultLockingType = spec.lockingType ?? "p2sh32";
  if (lockingType === "p2sh20" && spec.legs.some((l) => l.external)) {
    throw new Error(
      "Legacy P2SH20 is restricted to sole-owner vaults (multi-party / external cosigner vaults require P2SH32 for 128-bit collision resistance)"
    );
  }
  let builder: ScriptBuilder;
  let usesCsCds = false;
  let expectedScriptSigBytes = 0;
  let fallbackScriptSigBytes: number | undefined;
  let inputFillerBytes: number | undefined;
  let fallbackFillerBytes: number | undefined;
  let lmsLegs: LmsLegPositionInfo[] = [];
  let branchFlagPushIndex: number | undefined;
  let primaryKeyHex = "";

  if (spec.profile === "v2-cashtokens") {
    if (spec.legs.length !== 1 || spec.legs[0].kind !== "slhdsa-128s") {
      throw new Error("v2-cashtokens requires exactly 1 slhdsa-128s leg");
    }
    const pk32 = validateLegPublic(spec.legs[0]);
    const legacyBuilder = buildLegacyV2RedeemScript(pk32, "v2-cashtokens");
    const legacyBytes = legacyBuilder.toBytes();
    builder = new ScriptBuilder();
    builder.rawBytes(legacyBytes, legacyBuilder.toAsm());
    const rdmLen = legacyBytes.length;
    expectedScriptSigBytes = minimalPushLen(SLHDSA_SIG_SIZE) + minimalPushLen(rdmLen);
    primaryKeyHex = bytesToHex(pk32);
  } else if (spec.profile === "v7-a") {
    const routerA = buildV7RouterAForSpec(spec);
    const routerAHash32 = sha256.hash(routerA);
    builder = buildV7OuterShell(routerAHash32);
    const secpPk = validateLegPublic(spec.legs[0]);
    const secpPkSha256 = sha256.hash(secpPk);
    const escPkSha256 = hexToBytes(spec.escapePkHashHex!.trim().replace(/^0x/i, "").toLowerCase());

    usesCsCds = true;
    fallbackFillerBytes = V7_A_ESCAPE_FILLER_BYTES;
    expectedScriptSigBytes = V7_A_CLASSICAL_SCRIPTSIG_BYTES;
    fallbackScriptSigBytes = V7_A_ESCAPE_SCRIPTSIG_BYTES;
    primaryKeyHex = bytesToHex(sha256.hash(concatBytes(secpPkSha256, escPkSha256)));
  } else if (spec.profile === "v7-b") {
    const routerB = buildV7RouterBForSpec(spec);
    const routerBHash32 = sha256.hash(routerB);
    builder = buildV7OuterShell(routerBHash32);
    const secpPk = validateLegPublic(spec.legs[0]);
    const slh1Pk = validateLegPublic(spec.legs[1]);
    const compoundPkSha256 = sha256.hash(buildHybridCompoundPubkey(secpPk, slh1Pk));
    const escPkSha256 = hexToBytes(spec.escapePkHashHex!.trim().replace(/^0x/i, "").toLowerCase());

    usesCsCds = true;
    inputFillerBytes = V7_B_HYBRID_FILLER_BYTES;
    fallbackFillerBytes = V7_B_ESCAPE_FILLER_BYTES;
    expectedScriptSigBytes = V7_B_HYBRID_SCRIPTSIG_BYTES;
    fallbackScriptSigBytes = V7_B_ESCAPE_SCRIPTSIG_BYTES;
    primaryKeyHex = bytesToHex(sha256.hash(concatBytes(compoundPkSha256, escPkSha256)));
  } else if (spec.profile === "v7-c") {
    const routerC = buildV7RouterCForSpec(spec);
    const routerCHash32 = sha256.hash(routerC);
    builder = buildV7OuterShell(routerCHash32);
    const slhPk32 = validateLegPublic(spec.legs[0]);

    usesCsCds = true;
    inputFillerBytes = V7_C_CS_CDS_FILLER_BYTES;
    fallbackFillerBytes = V7_C_ESCAPE_FILLER_BYTES;
    expectedScriptSigBytes = V7_C_CS_CDS_SCRIPTSIG_BYTES;
    fallbackScriptSigBytes = V7_C_ESCAPE_SCRIPTSIG_BYTES;
    primaryKeyHex = bytesToHex(slhPk32);
  } else if (spec.profile === "hybrid" || spec.profile === "hybrid-escape") {
    const pq1Kind = spec.legs[1]?.kind as PqLegKind;
    const pq2Kind: PqLegKind = spec.escapePqKind ?? "slhdsa-128s";

    if (spec.profile === "hybrid") {
      if (
        spec.legs.length !== 2 ||
        spec.legs[0].kind !== "secp256k1" ||
        pq1Kind !== "slhdsa-128s" ||
        pq2Kind !== "slhdsa-128s"
      ) {
        throw new Error(
          "hybrid requires 2 public legs [secp256k1, slhdsa-128s], escapePqKind = slhdsa-128s, and 32-byte escapePkHashHex"
        );
      }
    } else if (
      spec.legs.length !== 2 ||
      spec.legs[0].kind !== "secp256k1" ||
      !(pq1Kind in UNIVERSAL_PQ_SCHEME_META) ||
      !(pq2Kind in UNIVERSAL_PQ_SCHEME_META)
    ) {
      throw new Error(
        "hybrid-escape requires 2 public legs [secp256k1, PQ_1], escapePqKind (PQ_2), and 32-byte escapePkHashHex"
      );
    }
    const cleanEscHash = spec.escapePkHashHex?.trim().replace(/^0x/i, "").toLowerCase() ?? "";
    const escPkHash32 = hexToBytes(cleanEscHash);
    if (escPkHash32.length !== 32) {
      throw new Error(
        `${spec.profile} requires a 32-byte escapePkHashHex (HASH256(esc_pk)), got ${escPkHash32.length} B`
      );
    }

    const secpPk = validateLegPublic(spec.legs[0]);
    const pq1RawPk = validateLegPublic(spec.legs[1]);
    const compoundPk = buildUniversalCompoundPubkey(secpPk, pq1Kind, pq1RawPk);
    if (pq1Kind === "slhdsa-128s") {
      parseHybridCompoundPubkey(compoundPk);
    }
    const compoundPkHash32 = hash256(compoundPk);

    const m1 = UNIVERSAL_PQ_SCHEME_META[pq1Kind];
    const m2 = UNIVERSAL_PQ_SCHEME_META[pq2Kind];
    const cds1Bytes = getCanonicalPqCdsBodyBytes(pq1Kind);
    const cds2Bytes = getCanonicalPqCdsBodyBytes(pq2Kind);

    builder = buildUniversalHybridEscapeRedeemScript({
      pq1Kind,
      pq2Kind,
      compoundPkHash32,
      escPkHash32,
      mainFillerBytes: m1.fillerBytes,
      escFillerBytes: m2.fillerBytes,
      lockingType,
    });

    const rdmLen = builder.toBytes().length;
    usesCsCds = true;
    inputFillerBytes = m1.fillerBytes > 0 ? m1.fillerBytes : undefined;
    fallbackFillerBytes = m2.fillerBytes > 0 ? m2.fillerBytes : undefined;

    const compoundSigLen = 1 + 64 + m1.approxSigBytes + 1;
    expectedScriptSigBytes =
      minimalPushLen(compoundSigLen) +
      minimalPushLen(32) +
      minimalPushLen(compoundPk.length) +
      minimalPushLen(cds1Bytes.length) +
      (m1.fillerBytes > 0 ? minimalPushLen(m1.fillerBytes) : 0) +
      1 + // OP_1 branch_hybrid
      minimalPushLen(rdmLen);

    fallbackScriptSigBytes =
      minimalPushLen(m2.approxSigBytes) +
      minimalPushLen(32) +
      minimalPushLen(m2.wirePubkeyBytes) +
      minimalPushLen(cds2Bytes.length) +
      minimalPushLen(HYBRID_ESCAPE_BUILDER_BYTES) +
      (m2.fillerBytes > 0 ? minimalPushLen(m2.fillerBytes) : 0) +
      1 + // OP_0 branch_escape
      minimalPushLen(rdmLen);

    if (pq1Kind === "lms-m32-h5" || pq1Kind === "lms-m24-h5") {
      lmsLegs.push({
        legIndex: 1,
        paramId: pq1Kind,
        pushPositionFromStart: 0,
        sigByteOffset: 65, // 0x40 || secp_sig(64B) || lms_sig || ht(1B)
        requiredBranchTruthy: true,
      });
    }
    if (pq2Kind === "lms-m32-h5" || pq2Kind === "lms-m24-h5") {
      lmsLegs.push({
        legIndex: 2,
        paramId: pq2Kind,
        pushPositionFromStart: 0,
        sigByteOffset: 0,
        requiredBranchTruthy: false,
      });
    }
    if (lmsLegs.length > 0) {
      branchFlagPushIndex = -2; // branch selector is right before redeemScript on both branches
    }
    primaryKeyHex = bytesToHex(hash256(concatBytes(compoundPkHash32, escPkHash32)));
  } else if (spec.profile === "shrincs-dual") {
    if (
      spec.legs.length !== 3 ||
      spec.legs[0].kind !== "secp256k1" ||
      spec.legs[1].kind !== "lms-m32-h5" ||
      spec.legs[2].kind !== "slhdsa-128s"
    ) {
      throw new Error("shrincs-dual requires [secp256k1, lms-m32-h5, slhdsa-128s]");
    }
    const secpPk = validateLegPublic(spec.legs[0]);
    const lmsPk = validateLegPublic(spec.legs[1]);
    const slhPk = validateLegPublic(spec.legs[2]);
    const compoundPk66 = buildHybridCompoundPubkey(secpPk, slhPk);
    parseHybridCompoundPubkey(compoundPk66);
    const canonicalBody = getCanonicalHybridVerifierBodyBytes();
    const canonicalBodySha256 = sha256.hash(canonicalBody);

    // SHRINCS Dual-Path adopting Pattern 3A MAST lazy-loading:
    //   Fast Path (`OP_IF`, branch = 1):
    //     Unlocking pushes: [lmsSig (2348B), schnorr65 (65B), mid32 (32B), 1]  -> ~3.07 KB!
    //   Fallback Path (`OP_ELSE`, branch = 0):
    //     Unlocking pushes: [compound_sig (7922B), mid32 (32B),
    //                        filler (F zero bytes), verifier_body (670B), 0]   -> ~9.75 KB!
    const buildShrincs = (fallbackFiller: number): ScriptBuilder => {
      const s = new ScriptBuilder();
      s.comment("=== PQVault SHRINCS Dual-Path (OP_IF Fast LMS-256 / OP_ELSE Pattern 3A MAST Universal Hybrid) ===");
      emitP2shSelfPinPreamble(s, lockingType);
      // Enforce consensus-level canonical branch flag ([] or [0x01]) to eliminate third-party TXID malleability!
      s.op(OP_DUP, OP_IF);
      s.op(OP_1, OP_EQUALVERIFY);
      // FAST PATH: secp256k1 CS+CDS + RFC 8554 LMS_SHA256_M32_H5_W4 (256-bit PQ, zero SLH-DSA overhead!)
      emitDynamicLmsChainTable(s, 32);
      emitCsCdsPrimarySchnorrKeepMid(s, secpPk);
      s.op(OP_SHA256);
      s.data(lmsPk.subarray(0, 16), "LMS32_I").data(lmsPk.subarray(16, 48), "LMS32_ROOT");
      s.raw(buildLmsVerifyBody("lms-m32-h5"));
      s.op(OP_ELSE);
      s.op(OP_0, OP_EQUALVERIFY);
      // FALLBACK PATH: Pattern 3A MAST lazy-loaded canonical 670B Universal Hybrid verifier_body under 3B ID 'SLH'
      s.op(OP_DUP, OP_SHA256).data(canonicalBodySha256, "HYBRID_BODY_SHA256").op(OP_EQUALVERIFY);
      s.data(PQCASH_V2_SLH_FN_PREFIX, "ID_SLH_VERIFIER_BODY").op(OP_DEFINE);
      emitInputFillerCheck(s, fallbackFiller);
      s.data(compoundPk66, "HYBRID_COMPOUND_PK66");
      s.invoke(PQCASH_V2_SLH_FN_PREFIX, "HYBRID_VERIFIER_BODY");
      s.op(OP_ENDIF);
      return s;
    };

    // Size non-malleable fallback filler F so OP_ELSE unlocks at ~9,750 B (>99.9% first-try pass rate)
    const probeLen = buildShrincs(512).toBytes().length;
    const baseFallbackBytes =
      minimalPushLen(HYBRID_COMPOUND_SIG_SIZE) +
      minimalPushLen(32) +
      minimalPushLen(canonicalBody.length) +
      1 + // OP_0 branch flag
      minimalPushLen(probeLen);
    const computedFallbackFiller = Math.max(
      256,
      Math.min(1024, PQCASH_V2_SCRIPTSIG_BYTES - baseFallbackBytes - 3)
    );
    builder = buildShrincs(computedFallbackFiller);
    const rdmLen = builder.toBytes().length;

    usesCsCds = true;
    fallbackFillerBytes = computedFallbackFiller;
    expectedScriptSigBytes =
      minimalPushLen(LMS_PARAMS["lms-m32-h5"].sigBytes) +
      minimalPushLen(65) +
      minimalPushLen(32) +
      1 +
      minimalPushLen(rdmLen);
    fallbackScriptSigBytes =
      minimalPushLen(HYBRID_COMPOUND_SIG_SIZE) +
      minimalPushLen(32) +
      minimalPushLen(computedFallbackFiller) +
      minimalPushLen(canonicalBody.length) +
      1 +
      minimalPushLen(rdmLen);
    lmsLegs = [{ legIndex: 1, paramId: "lms-m32-h5", pushPositionFromStart: 0 }];
    // Branch flag is the final unlocking push right before redeemScript in BOTH branches (`pushes.length - 2`)
    branchFlagPushIndex = -2;
    primaryKeyHex = bytesToHex(hash256(concatBytes(secpPk, lmsPk, slhPk)));
  } else if (spec.profile === "lms-pure") {
    if (spec.legs.length !== 1 || spec.legs[0].kind !== "lms-m32-h5") {
      throw new Error("lms-pure requires exactly 1 lms-m32-h5 leg");
    }
    const lmsPk = validateLegPublic(spec.legs[0]);
    builder = new ScriptBuilder();
    builder.comment("=== PQVault Pure LMS-256 (RFC 8554 LMS_SHA256_M32_H5_W4, Zero secp256k1) ===");
    emitDynamicLmsChainTable(builder, 32);
    definePqBip143SighashFns(builder);
    emitPqBip143Sighash0x61(builder);
    builder.data(lmsPk.subarray(0, 16), "LMS32_I").data(lmsPk.subarray(16, 48), "LMS32_ROOT");
    builder.raw(buildLmsVerifyBody("lms-m32-h5"));
    const rdmLen = builder.toBytes().length;
    expectedScriptSigBytes =
      minimalPushLen(LMS_PARAMS["lms-m32-h5"].sigBytes) + minimalPushLen(rdmLen);
    lmsLegs = [{ legIndex: 0, paramId: "lms-m32-h5", pushPositionFromStart: 0 }];
    primaryKeyHex = bytesToHex(hash256(lmsPk));
  } else if (spec.profile === "lms-hybrid") {
    if (
      spec.legs.length !== 2 ||
      spec.legs[0].kind !== "secp256k1" ||
      spec.legs[1].kind !== "lms-m32-h5"
    ) {
      throw new Error("lms-hybrid requires [secp256k1, lms-m32-h5]");
    }
    const secpPk = validateLegPublic(spec.legs[0]);
    const lmsPk = validateLegPublic(spec.legs[1]);
    builder = new ScriptBuilder();
    builder.comment("=== PQVault Hybrid secp256k1 + LMS-256 (CS+CDS) ===");
    emitP2shSelfPinPreamble(builder, lockingType);
    emitDynamicLmsChainTable(builder, 32);
    emitCsCdsPrimarySchnorrKeepMid(builder, secpPk);
    builder.op(OP_SHA256);
    builder.data(lmsPk.subarray(0, 16), "LMS32_I").data(lmsPk.subarray(16, 48), "LMS32_ROOT");
    builder.raw(buildLmsVerifyBody("lms-m32-h5"));
    const rdmLen = builder.toBytes().length;
    usesCsCds = true;
    expectedScriptSigBytes =
      minimalPushLen(LMS_PARAMS["lms-m32-h5"].sigBytes) +
      minimalPushLen(65) +
      minimalPushLen(32) +
      minimalPushLen(rdmLen);
    lmsLegs = [{ legIndex: 1, paramId: "lms-m32-h5", pushPositionFromStart: 0 }];
    primaryKeyHex = bytesToHex(hash256(concatBytes(secpPk, lmsPk)));
  } else if (spec.profile === "fndsa-pure") {
    if (spec.legs.length !== 1 || spec.legs[0].kind !== "fndsa-512") {
      throw new Error("fndsa-pure requires exactly 1 fndsa-512 leg");
    }
    const vk = validateLegPublic(spec.legs[0]);
    const commit = computeFndsa512KeyCommit(vk);
    builder = new ScriptBuilder();
    builder.comment("=== PQVault Pure FIPS 206 FN-DSA-512 (Zero secp256k1, BIP-143 0x61) ===");
    definePqBip143SighashFns(builder);
    emitPqBip143Sighash0x61(builder);
    builder.raw(buildFndsa512VerifyBody(commit.hk64, commit.h2bHash32));
    const rdmLen = builder.toBytes().length;
    expectedScriptSigBytes = 5810 + minimalPushLen(rdmLen);
    primaryKeyHex = bytesToHex(hash256(commit.commit96));
  } else if (spec.profile === "fndsa-hybrid") {
    if (
      spec.legs.length !== 2 ||
      spec.legs[0].kind !== "secp256k1" ||
      spec.legs[1].kind !== "fndsa-512"
    ) {
      throw new Error("fndsa-hybrid requires [secp256k1, fndsa-512]");
    }
    const secpPk = validateLegPublic(spec.legs[0]);
    const vk = validateLegPublic(spec.legs[1]);
    const commit = computeFndsa512KeyCommit(vk);
    builder = new ScriptBuilder();
    builder.comment("=== PQVault Hybrid secp256k1 + FIPS 206 FN-DSA-512 (CS+CDS) ===");
    emitP2shSelfPinPreamble(builder, lockingType);
    emitCsCdsPrimarySchnorrKeepMid(builder, secpPk);
    builder.op(OP_SHA256);
    builder.raw(buildFndsa512VerifyBody(commit.hk64, commit.h2bHash32));
    const rdmLen = builder.toBytes().length;
    usesCsCds = true;
    expectedScriptSigBytes = 5810 + minimalPushLen(65) + minimalPushLen(32) + minimalPushLen(rdmLen);
    primaryKeyHex = bytesToHex(hash256(concatBytes(secpPk, commit.commit96)));
  } else if (spec.profile === "composite") {
    // Generalized N-Way Composite!
    const res = buildCompositeRedeemScript(spec.legs, lockingType);
    builder = res.builder;
    usesCsCds = res.usesCsCds;
    expectedScriptSigBytes = res.expectedScriptSigBytes;
    inputFillerBytes = res.inputFillerBytes;
    lmsLegs = res.lmsLegs;
    primaryKeyHex = bytesToHex(
      hash256(concatBytes(...spec.legs.map((l) => hexToBytes(l.pubkeyHex))))
    );
  } else {
    throw new Error(`Unsupported vault profile: ${String(spec.profile)}`);
  }

  const redeemScript = builder.toBytes();
  const redeemHash32 = hash256(redeemScript);
  let redeemHash20: Uint8Array | undefined;
  let lockingScript: Uint8Array;
  let cashAddr: string;
  let tokenCashAddr: string;
  let legacyAddr: string | undefined;

  if (lockingType === "p2sh20") {
    redeemHash20 = hash160(redeemScript);
    lockingScript = buildP2sh20LockingScript(redeemHash20);
    cashAddr = encodeCashAddr(prefix, "p2sh", redeemHash20, false);
    tokenCashAddr = encodeCashAddr(prefix, "p2sh", redeemHash20, true);
    legacyAddr = encodeLegacyP2sh20Address(prefix, redeemHash20);
  } else {
    lockingScript = buildP2sh32LockingScript(redeemHash32);
    cashAddr = encodeCashAddr(prefix, "p2sh", redeemHash32, false);
    tokenCashAddr = encodeCashAddr(prefix, "p2sh", redeemHash32, true);
  }
  const electrumScripthash = lockingScriptToElectrumScripthash(lockingScript);

  return {
    spec,
    profile: spec.profile,
    lockingType,
    primaryKeyHex,
    redeemScript,
    redeemScriptHex: bytesToHex(redeemScript),
    redeemScriptAsm: builder.toAsm(),
    redeemHash32,
    redeemHash32Hex: bytesToHex(redeemHash32),
    ...(redeemHash20 ? { redeemHash20, redeemHash20Hex: bytesToHex(redeemHash20) } : {}),
    lockingScript,
    lockingScriptHex: bytesToHex(lockingScript),
    cashAddr,
    tokenCashAddr,
    ...(legacyAddr ? { legacyAddr } : {}),
    electrumScripthash,
    sighashType: 0x61,
    usesCsCds,
    expectedScriptSigBytes,
    fallbackScriptSigBytes,
    inputFillerBytes,
    fallbackFillerBytes,
    lmsLegs,
    branchFlagPushIndex,
  };
}

/** Build minimal push-only P2SH32 unlockingBytecode from an ordered push array + redeemScript. */
export function buildP2sh32ScriptSig(pushes: Uint8Array[], redeemScript: Uint8Array): Uint8Array {
  return concatBytes(...pushes.map(encodeMinimalPush), encodeMinimalPush(redeemScript));
}
