/**
 * Main-thread public vault types, watch-only / cache helpers, and passphrase entropy estimator,
 * with BIP-39 wordlists and checksum validation backed by `@bitauth/libauth`.
 */

import { bip39WordListEnglish, decodeBip39Mnemonic } from "@bitauth/libauth";
import { bytesToHex, hexToBytes } from "../crypto/bytes";
import { SLHDSA_PUBKEY_SIZE, SLHDSA_TYPE_BYTE } from "../crypto/slhdsa128s";
import {
  HYBRID_PUBKEY_SIZE,
  buildHybridCompoundPubkey,
  parseHybridCompoundPubkey,
} from "../crypto/secp256k1-check";
import { LMS_PARAMS } from "../crypto/lms";
import {
  FNDSA512_VK_SIZE,
  isValidFndsa512VerifyingKey,
} from "../crypto/fndsa512-check";
import { BCH_NETWORKS, type BchNetworkId } from "../network/config";
import {
  type CompiledUniversalVault,
  HYBRID_P2SH20_PREAMBLE_HEX,
  type HybridEscapeEstimate,
  LATTICE_SAFETY_SHORT,
  LATTICE_SAFETY_WARNING,
  type LmsLegPositionInfo,
  P2SH20_SECURITY_WARNING,
  type PqLegKind,
  V4_B_CLASSICAL_SCRIPTSIG_BYTES,
  V4_FOLLOWER_SCRIPTSIG_BYTES,
  V4_ROUTER_A_BYTES,
  V4_ROUTER_B_BYTES,
  V4_ROUTER_C_BYTES,
  V4_SHELL_BYTES,
  VAULT_PROFILE_META,
  type VaultLegKind,
  type VaultLegPublic,
  type VaultLockingType,
  type VaultProfileId,
  type VaultSpec,
  compileUniversalVault,
  estimateHybridEscape,
  isUniversalHybridEscapeProfile,
  legKindUsesLattice,
  profileUsesLattice,
  specUsesLattice,
} from "./composite-script";

export type {
  CompiledUniversalVault,
  HybridEscapeEstimate,
  LmsLegPositionInfo,
  PqLegKind,
  VaultLegKind,
  VaultLegPublic,
  VaultLockingType,
  VaultProfileId,
  VaultSpec,
};
export {
  HYBRID_P2SH20_PREAMBLE_HEX,
  LATTICE_SAFETY_SHORT,
  LATTICE_SAFETY_WARNING,
  P2SH20_SECURITY_WARNING,
  V4_B_CLASSICAL_SCRIPTSIG_BYTES,
  V4_FOLLOWER_SCRIPTSIG_BYTES,
  V4_ROUTER_A_BYTES,
  V4_ROUTER_B_BYTES,
  V4_ROUTER_C_BYTES,
  V4_SHELL_BYTES,
  VAULT_PROFILE_META,
  estimateHybridEscape,
  isUniversalHybridEscapeProfile,
  legKindUsesLattice,
  profileUsesLattice,
  specUsesLattice,
};

export {
  PQ_HD_COMPOSITE_FLAG,
  PQ_HD_HYBRID_LEGS,
  PQ_HD_PURPOSE,
  PQ_HD_SCHEMES,
  assertHardenedOnlyPqPath,
  buildPqMigrationKeyPathIndices,
  buildPqVaultPathIndices,
  coinTypeForNetwork,
  computeCompositeSchemeId,
  computeHybridEscapeSchemeId,
  formatCanonicalCompositePolicy,
  formatCanonicalHybridEscapePolicy,
  formatPqHardenedPath,
  formatPqMigrationKeyPath,
  parseCanonicalCompositePolicy,
  parseCanonicalHybridEscapePolicy,
  schemeIdForVaultProfile,
} from "./hd-pq";

export {
  type DecodedRawTxOutputPreview,
  type DecodedRawTxPreview,
  type DecodedSignedBatchPreview,
  type OfflineExtraRecipient,
  type OfflineSpendUtxo,
  type OfflineTokenTransferSpec,
  type SignedVaultTxBatchPackageV1,
  type SignedVaultTxPackageV1,
  type UnsignedVaultSpendPackageV1,
  decodeRawTransactionPreview,
  decodeSignedBatchOrSinglePreview,
  parseUnsignedSpendPackage,
} from "./offline-spend";

export type VaultScriptVersion = VaultProfileId;
export type VaultSourceMode = "wallet-passphrase" | "pq-mnemonic" | "imported" | "watch-only";

export interface CustomLegInput {
  kind: VaultLegKind;
  externalPubkeyHex?: string;
  label?: string;
}

/**
 * Public-only VaultRecord safe to hold in React state and main thread.
 * Secret keys NEVER leave the dedicated Web Worker (`src/workers/vault.worker.ts`).
 */
export interface VaultRecord {
  id: string;
  label: string;
  index: number; // >= 0 for deterministic HD vaults, -1 for watch-only/imported
  sourceMode: VaultSourceMode;
  version: VaultProfileId;
  /** Canonical hardened BIP-32 HD path (`m/20561'/145'/0'/scheme'/0'/index'`) for deterministic vaults. */
  derivationPath?: string;
  /** Hardened BIP-32 path for `hybrid-escape` hidden migration escape key (`.../2'`). */
  migrationDerivationPath?: string;
  /** Canonical multi-leg specification (exact profile + ordered public keys). */
  spec: VaultSpec;
  network: BchNetworkId;
  quantumSafe: boolean;
  /** True when the dedicated Web Worker currently holds all required local signing keys in RAM. */
  hasSecret: boolean;
  /** True if any leg is an external cosigner pubkey (requires co-signing or watch-only). */
  hasExternalLeg?: boolean;
  /** Primary 32-byte key hex (SLH-DSA pubkey for v2-cashtokens, or canonical key hash for multi-leg vaults). */
  pubkey32Hex: string;
  redeemScriptHex: string;
  redeemScriptBytes: number;
  redeemHash32Hex: string;
  /** P2SH locking format (`"p2sh20"` default for legacy compatibility, or `"p2sh32"` for 256-bit script hash). */
  lockingType?: VaultLockingType;
  lockingScriptHex: string;
  cashAddr: string;
  /** Token-aware P2SH32 / P2SH20 CashAddr (`r...`) for BCH & CashTokens. */
  tokenCashAddr: string;
  /** Legacy Base58Check P2SH address (`3...` mainnet / `2...` chipnet), present ONLY for P2SH20 vaults. */
  legacyAddr?: string;
  electrumScripthash: string;
  sighashType: number;
  usesCsCds: boolean;
  expectedScriptSigBytes: number;
  fallbackScriptSigBytes?: number;
  inputFillerBytes?: number;
  fallbackFillerBytes?: number;
  lmsLegs: LmsLegPositionInfo[];
  branchFlagPushIndex?: number;
}

/** Non-secret public cache entry safe to persist in localStorage. */
export interface CachedPublicVault {
  id: string;
  label: string;
  index: number;
  sourceMode: VaultSourceMode;
  version: VaultProfileId;
  derivationPath?: string;
  migrationDerivationPath?: string;
  spec?: VaultSpec;
  network: BchNetworkId;
  quantumSafe: boolean;
  pubkey32Hex: string;
  lockingType?: VaultLockingType;
  cashAddr: string;
  tokenCashAddr?: string;
  legacyAddr?: string;
  electrumScripthash: string;
}

export interface BackupKdfParams {
  name: "PBKDF2";
  hash: "SHA-512";
  iterations: number;
  saltHex: string;
}

/**
 * PQVault Encrypted Vault Backup v3 - Web Crypto `PBKDF2-SHA512` + `AES-256-GCM` authenticated
 * backup embedding all per-leg secrets and optional stateful LMS leaf high-water marks inside
 * the ciphertext (with `pqvault-v3|...` AAD).
 */
export interface EncryptedVaultBackupV3 {
  format: "pqvault-encrypted-backup-v3";
  exportedAt: string;
  network: BchNetworkId;
  version: VaultProfileId;
  spec: VaultSpec;
  label: string;
  index: number;
  pubkey32Hex: string;
  cashAddr: string;
  tokenCashAddr?: string;
  /** True when the encrypted payload embeds stateful LMS leaf high-water marks. */
  hasLmsState?: boolean;
  kdf: BackupKdfParams;
  cipher: { name: "AES-256-GCM"; ivHex: string };
  ciphertextHex: string;
}

export interface EncryptedVaultBundleEntryMeta {
  version: VaultProfileId;
  spec: VaultSpec;
  label: string;
  index: number;
  pubkey32Hex: string;
  cashAddr: string;
  tokenCashAddr?: string;
  hasLmsState?: boolean;
}

/**
 * Multi-Vault Encrypted Backup Bundle v1 - AES-256-GCM authenticated bundle of multiple
 * PQVault addresses (plus per-vault stateful LMS leaf high-water marks) encrypted under one
 * Web Crypto PBKDF2-SHA512 passphrase with manifest-bound AAD.
 */
export interface EncryptedVaultBundleV1 {
  format: "pqvault-encrypted-bundle-v1";
  exportedAt: string;
  network: BchNetworkId;
  vaultCount: number;
  vaults: EncryptedVaultBundleEntryMeta[];
  kdf: BackupKdfParams;
  cipher: { name: "AES-256-GCM"; ivHex: string };
  ciphertextHex: string;
}

export type AnyEncryptedVaultBackup = EncryptedVaultBackupV3;

export type AnyEncryptedVaultFile = AnyEncryptedVaultBackup | EncryptedVaultBundleV1;

/** Domain-separation constant for wallet discovery anchor hashing. */
export const ANCHOR_DOMAIN_STR = "BCH-SPHINCS-VAULT-ANCHOR-v1";

/** Minimum conservative entropy bits required to display the "Quantum-Safe" badge. */
export const QUANTUM_SAFE_MIN_BITS = 100;

/**
 * Exact deterministic message signed by the connected BCH wallet (`bch_signMessage`)
 * to create a private, off-chain, unlinkable anchor for P2SH32 vault discovery.
 * Frozen string - preserved byte-for-byte so existing mainnet vaults remain recoverable!
 */
export function buildWalletAnchorMessage(network: BchNetworkId): string {
  return [
    "SPHINCS+ Post-Quantum Vault Discovery Anchor v1",
    `Network: ${network}`,
    "Purpose: Derive private, unlinkable P2SH32 SLH-DSA-SHA2-128s vault addresses.",
    "Security: Combine with your Quantum Passphrase for full post-quantum protection.",
    "This signature stays off-chain and does not spend funds.",
  ].join("\n");
}

const LEG_SHORT_NAMES: Record<VaultLegKind, string> = {
  secp256k1: "secp",
  "slhdsa-128s": "SLH",
  "lms-m32-h5": "LMS256",
  "lms-m24-h5": "LMS192",
  "fndsa-512": "FNDSA",
};

export function describeVaultSpecBadge(spec: VaultSpec): string {
  if (spec.profile === "hybrid-escape") {
    const pq1 = spec.legs[1]?.kind ?? "slhdsa-128s";
    const pq2 = spec.escapePqKind ?? "slhdsa-128s";
    if (pq1 === "lms-m32-h5" && pq2 === "slhdsa-128s") {
      return "Fast LMS + SPHINCS+";
    }
    if (pq1 === "fndsa-512" && pq2 === "slhdsa-128s") {
      return "Falcon + SPHINCS+";
    }
    if (pq1 === "lms-m32-h5" && pq2 === "lms-m32-h5") {
      return "Compact LMS-256";
    }
    return `(secp+${LEG_SHORT_NAMES[pq1]}) OR ${LEG_SHORT_NAMES[pq2]}`;
  }
  if (spec.profile !== "composite") {
    return VAULT_PROFILE_META[spec.profile].shortName;
  }
  const counts = new Map<VaultLegKind, number>();
  for (const leg of spec.legs) {
    counts.set(leg.kind, (counts.get(leg.kind) ?? 0) + 1);
  }
  return Array.from(counts.entries())
    .map(([k, n]) => (n > 1 ? `${n}×${LEG_SHORT_NAMES[k]}` : LEG_SHORT_NAMES[k]))
    .join(" + ");
}

export function universalCompiledToRecord(
  compiled: CompiledUniversalVault,
  meta: {
    id: string;
    label: string;
    index: number;
    sourceMode: VaultSourceMode;
    network: BchNetworkId;
    quantumSafe: boolean;
    hasSecret: boolean;
    derivationPath?: string;
    migrationDerivationPath?: string;
  }
): VaultRecord {
  const hasExternalLeg = compiled.spec.legs.some((l) => l.external);
  return {
    id: meta.id,
    label: meta.label,
    index: meta.index,
    sourceMode: meta.sourceMode,
    version: compiled.profile,
    ...(meta.derivationPath ? { derivationPath: meta.derivationPath } : {}),
    ...(meta.migrationDerivationPath
      ? { migrationDerivationPath: meta.migrationDerivationPath }
      : {}),
    spec: compiled.spec,
    network: meta.network,
    quantumSafe: meta.quantumSafe,
    hasSecret: meta.hasSecret && !hasExternalLeg,
    ...(hasExternalLeg ? { hasExternalLeg: true } : {}),
    pubkey32Hex: compiled.primaryKeyHex,
    redeemScriptHex: compiled.redeemScriptHex,
    redeemScriptBytes: compiled.redeemScript.length,
    redeemHash32Hex: compiled.redeemHash32Hex,
    lockingType: compiled.lockingType,
    lockingScriptHex: compiled.lockingScriptHex,
    cashAddr: compiled.cashAddr,
    tokenCashAddr: compiled.tokenCashAddr,
    ...(compiled.legacyAddr ? { legacyAddr: compiled.legacyAddr } : {}),
    electrumScripthash: compiled.electrumScripthash,
    sighashType: compiled.sighashType,
    usesCsCds: compiled.usesCsCds,
    expectedScriptSigBytes: compiled.expectedScriptSigBytes,
    ...(compiled.fallbackScriptSigBytes !== undefined
      ? { fallbackScriptSigBytes: compiled.fallbackScriptSigBytes }
      : {}),
    ...(compiled.inputFillerBytes !== undefined
      ? { inputFillerBytes: compiled.inputFillerBytes }
      : {}),
    ...(compiled.fallbackFillerBytes !== undefined
      ? { fallbackFillerBytes: compiled.fallbackFillerBytes }
      : {}),
    lmsLegs: compiled.lmsLegs,
    ...(compiled.branchFlagPushIndex !== undefined
      ? { branchFlagPushIndex: compiled.branchFlagPushIndex }
      : {}),
  };
}

/** Watch-only byte length for `(secp+SLH) OR SLH` escape vaults: 66 B compound_pk || 32 B esc_pk_hash. */
export const HYBRID_ESCAPE_WATCH_ONLY_BYTES = HYBRID_PUBKEY_SIZE + 32;

/**
 * Format a 98-byte (`196` hex char) watch-only hex for `(secp256k1 AND SLH-DSA) OR SLH-DSA`
 * (`hybrid` or `hybrid-escape`): `66 B compound_pk || 32 B esc_pk_hash` (never exposing raw `slhdsa_pk_2`).
 */
export function formatHybridWatchOnlyHex(spec: VaultSpec): string {
  if (
    isUniversalHybridEscapeProfile(spec.profile) &&
    spec.legs.length === 2 &&
    spec.legs[0].kind === "secp256k1" &&
    spec.legs[1].kind === "slhdsa-128s" &&
    (spec.escapePqKind ?? "slhdsa-128s") === "slhdsa-128s" &&
    spec.escapePkHashHex
  ) {
    const secpPk = hexToBytes(spec.legs[0].pubkeyHex);
    const slhPk = hexToBytes(spec.legs[1].pubkeyHex);
    const compound66 = buildHybridCompoundPubkey(secpPk, slhPk);
    const escapeHash32 = hexToBytes(spec.escapePkHashHex);
    if (escapeHash32.length !== 32) {
      throw new Error(`Invalid escapePkHashHex length (${escapeHash32.length} B, expected 32 B)`);
    }
    const out = new Uint8Array(HYBRID_ESCAPE_WATCH_ONLY_BYTES);
    out.set(compound66, 0);
    out.set(escapeHash32, HYBRID_PUBKEY_SIZE);
    return bytesToHex(out);
  }
  throw new Error(
    "formatHybridWatchOnlyHex requires a hybrid / hybrid-escape (secp+SLH) OR SLH VaultSpec with 32-byte escapePkHashHex"
  );
}

/**
 * Build a watch-only P2SH32 / P2SH20 vault from a raw public key hex (auto-detecting SLH-DSA 32B,
 * Universal Hybrid + Escape 98B = 66B compound_pk || 32B esc_pk_hash, LMS-256 48B, or FN-DSA-512 897B)
 * OR an explicit `VaultSpec`.
 */
export function createWatchOnlyVault(params: {
  pubkey32Hex?: string;
  spec?: VaultSpec;
  network: BchNetworkId;
  version?: VaultProfileId;
  lockingType?: VaultLockingType;
  label?: string;
}): VaultRecord {
  const prefix = BCH_NETWORKS[params.network].cashAddrPrefix;
  let spec: VaultSpec;

  if (params.spec) {
    spec =
      params.lockingType === "p2sh20" && params.spec.lockingType !== "p2sh20"
        ? { ...params.spec, lockingType: "p2sh20" }
        : params.spec;
  } else if (params.pubkey32Hex) {
    const clean = params.pubkey32Hex.trim().replace(/^0x/i, "");
    const raw = hexToBytes(clean);
    if (params.version === "hybrid-v4-b" && raw.length === 65) {
      const secp256k1Pubkey33 = raw.subarray(0, 33);
      const escapePkHashHex = bytesToHex(raw.subarray(33, 65));
      spec = {
        profile: "hybrid-v4-b",
        legs: [{ kind: "secp256k1", pubkeyHex: bytesToHex(secp256k1Pubkey33) }],
        escapePqKind: "slhdsa-128s",
        escapePkHashHex,
      };
    } else if (raw.length === HYBRID_ESCAPE_WATCH_ONLY_BYTES) {
      const { secp256k1Pubkey33, slhdsaPubkey32 } = parseHybridCompoundPubkey(
        raw.subarray(0, HYBRID_PUBKEY_SIZE)
      );
      const escapePkHashHex = bytesToHex(
        raw.subarray(HYBRID_PUBKEY_SIZE, HYBRID_ESCAPE_WATCH_ONLY_BYTES)
      );
      spec = {
        profile:
          params.version === "hybrid-escape"
            ? "hybrid-escape"
            : params.version === "hybrid-v4"
              ? "hybrid-v4"
              : "hybrid",
        legs: [
          { kind: "secp256k1", pubkeyHex: bytesToHex(secp256k1Pubkey33) },
          { kind: "slhdsa-128s", pubkeyHex: bytesToHex(slhdsaPubkey32) },
        ],
        escapePqKind: "slhdsa-128s",
        escapePkHashHex,
      };
    } else if (raw.length === FNDSA512_VK_SIZE && isValidFndsa512VerifyingKey(raw)) {
      spec = {
        profile: "fndsa-pure",
        legs: [{ kind: "fndsa-512", pubkeyHex: bytesToHex(raw) }],
      };
    } else if (raw.length === LMS_PARAMS["lms-m32-h5"].pubkeyBytes) {
      spec = {
        profile: "lms-pure",
        legs: [{ kind: "lms-m32-h5", pubkeyHex: bytesToHex(raw) }],
      };
    } else {
      let pkBytes = raw;
      if (pkBytes.length === 33 && pkBytes[0] === SLHDSA_TYPE_BYTE) {
        pkBytes = pkBytes.slice(1);
      }
      if (pkBytes.length !== SLHDSA_PUBKEY_SIZE) {
        throw new Error(
          `Expected 32B SLH-DSA, 98B Hybrid + Escape (66B compound_pk || 32B esc_pk_hash), 48B LMS-256, or 897B FN-DSA-512 public key, got ${raw.length} B`
        );
      }
      spec = {
        profile: params.version === "pure-v4-c" ? "pure-v4-c" : "v2-cashtokens",
        legs: [{ kind: "slhdsa-128s", pubkeyHex: bytesToHex(pkBytes) }],
      };
    }
  } else {
    throw new Error("Provide either a public key hex or VaultSpec");
  }

  if (!params.spec && params.lockingType === "p2sh20") {
    spec = { ...spec, lockingType: "p2sh20" };
  }

  const compiled = compileUniversalVault(spec, prefix);
  const lockSuffix = compiled.lockingType === "p2sh20" ? ":p2sh20" : "";
  return universalCompiledToRecord(compiled, {
    id: `${params.network}:${compiled.profile}${lockSuffix}:${compiled.primaryKeyHex.slice(0, 16)}`,
    label:
      params.label ??
      `Watch ${describeVaultSpecBadge(spec)}${compiled.lockingType === "p2sh20" ? " (P2SH20)" : ""} ${compiled.primaryKeyHex.slice(0, 6)}`,
    index: -1,
    sourceMode: "watch-only",
    network: params.network,
    quantumSafe: true,
    hasSecret: false,
  });
}

/** Rehydrate a locked watch-only VaultRecord from a public localStorage cache entry. */
export function rehydrateCachedPublicVault(cached: CachedPublicVault): VaultRecord {
  const prefix = BCH_NETWORKS[cached.network].cashAddrPrefix;
  const spec: VaultSpec = cached.spec ?? {
    profile: "v2-cashtokens",
    legs: [{ kind: "slhdsa-128s", pubkeyHex: cached.pubkey32Hex }],
    ...(cached.lockingType === "p2sh20" ? { lockingType: "p2sh20" as const } : {}),
  };
  const compiled = compileUniversalVault(spec, prefix);
  return universalCompiledToRecord(compiled, {
    id: cached.id,
    label: cached.label,
    index: cached.index,
    sourceMode: cached.sourceMode,
    network: cached.network,
    quantumSafe: cached.quantumSafe,
    hasSecret: false,
    ...(cached.derivationPath ? { derivationPath: cached.derivationPath } : {}),
    ...(cached.migrationDerivationPath
      ? { migrationDerivationPath: cached.migrationDerivationPath }
      : {}),
  });
}

export function toCachedPublicVault(v: VaultRecord): CachedPublicVault {
  return {
    id: v.id,
    label: v.label,
    index: v.index,
    sourceMode: v.sourceMode,
    version: v.version,
    ...(v.derivationPath ? { derivationPath: v.derivationPath } : {}),
    ...(v.migrationDerivationPath
      ? { migrationDerivationPath: v.migrationDerivationPath }
      : {}),
    spec: v.spec,
    network: v.network,
    quantumSafe: v.quantumSafe,
    pubkey32Hex: v.pubkey32Hex,
    ...(v.lockingType === "p2sh20" ? { lockingType: "p2sh20" as const } : {}),
    cashAddr: v.cashAddr,
    ...(v.tokenCashAddr ? { tokenCashAddr: v.tokenCashAddr } : {}),
    ...(v.legacyAddr ? { legacyAddr: v.legacyAddr } : {}),
    electrumScripthash: v.electrumScripthash,
  };
}

// ─── Conservative Passphrase Entropy Estimator ──────────────────────────────────

const BIP39_WORD_SET = new Set<string>(bip39WordListEnglish);
const VALID_BIP39_WORD_COUNTS = new Set([12, 15, 18, 21, 24]);

export interface SeedWordIssue {
  index: number; // 1-based word position
  word: string;
  suggestions: string[];
}

export interface Bip39WordInspection {
  words: string[];
  wordCount: number;
  looksLikeBip39: boolean;
  validWordCount: boolean;
  invalidWords: SeedWordIssue[];
  checksumValid: boolean | null;
  hasFormattingDrift: boolean;
  normalized: string;
}

function levenshteinBounded(a: string, b: string, maxDist: number): number {
  if (Math.abs(a.length - b.length) > maxDist) return maxDist + 1;
  const n = b.length;
  const prev = new Array<number>(n + 1);
  const curr = new Array<number>(n + 1);
  for (let j = 0; j <= n; j++) prev[j] = j;
  for (let i = 1; i <= a.length; i++) {
    curr[0] = i;
    let rowMin = i;
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      const v = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost);
      curr[j] = v;
      if (v < rowMin) rowMin = v;
    }
    if (rowMin > maxDist) return maxDist + 1;
    for (let j = 0; j <= n; j++) prev[j] = curr[j];
  }
  return prev[n];
}

function suggestBip39Words(rawWord: string, limit = 3): string[] {
  const target = rawWord.toLowerCase();
  if (!target || !/^[a-z]+$/.test(target)) return [];
  const scored: Array<{ word: string; score: number }> = [];
  for (const w of bip39WordListEnglish) {
    if (target.length >= 3 && w.startsWith(target)) {
      scored.push({ word: w, score: 0.5 + (w.length - target.length) * 0.05 });
      continue;
    }
    const maxDist = target.length <= 4 ? 1 : 2;
    const d = levenshteinBounded(target, w, maxDist);
    if (d <= maxDist) {
      scored.push({ word: w, score: d });
    }
  }
  scored.sort((x, y) => x.score - y.score || x.word.localeCompare(y.word));
  return scored.slice(0, limit).map((s) => s.word);
}

export function inspectBip39Words(input: string): Bip39WordInspection {
  const trimmed = input.trim();
  if (!trimmed) {
    return {
      words: [],
      wordCount: 0,
      looksLikeBip39: false,
      validWordCount: false,
      invalidWords: [],
      checksumValid: null,
      hasFormattingDrift: false,
      normalized: "",
    };
  }

  const rawWords = trimmed.split(/\s+/).filter((w) => w.length > 0);
  const wordsLower = rawWords.map((w) => w.toLowerCase());
  const normalized = wordsLower.join(" ");
  const hasFormattingDrift = input !== normalized;

  const invalidWords: SeedWordIssue[] = [];
  let validHits = 0;
  for (let i = 0; i < wordsLower.length; i++) {
    const w = wordsLower[i];
    if (BIP39_WORD_SET.has(w)) {
      validHits++;
    } else {
      invalidWords.push({
        index: i + 1,
        word: rawWords[i],
        suggestions: suggestBip39Words(w),
      });
    }
  }

  const wordCount = wordsLower.length;
  const validWordCount = VALID_BIP39_WORD_COUNTS.has(wordCount);
  const allAlpha = wordsLower.every((w) => /^[a-z]+$/.test(w));
  const looksLikeBip39 =
    wordCount >= 6 &&
    allAlpha &&
    (validHits >= Math.ceil(wordCount * 0.5) || validWordCount);

  const checksumValid =
    validWordCount && invalidWords.length === 0
      ? typeof decodeBip39Mnemonic(normalized) !== "string"
      : null;

  return {
    words: wordsLower,
    wordCount,
    looksLikeBip39,
    validWordCount,
    invalidWords,
    checksumValid,
    hasFormattingDrift,
    normalized,
  };
}

const COMMON_WEAK_PATTERNS = new Set([
  "password",
  "password1",
  "password123",
  "12345678",
  "123456789",
  "1234567890",
  "qwertyui",
  "qwertyuiop",
  "letmein1",
  "admin123",
  "bitcoincash",
  "sphincsplus",
  "pqvault",
  "quantum1",
  "changeme",
  "welcome1",
  "passphrase",
]);

export function estimatePassphraseBits(passphrase: string): {
  bits: number;
  tier: "none" | "weak" | "moderate" | "strong" | "quantum-safe";
  label: string;
} {
  const trimmed = passphrase.trim();
  if (!trimmed) {
    return { bits: 0, tier: "none", label: "No passphrase (secp256k1-only!)" };
  }

  const lower = trimmed.toLowerCase();
  if (COMMON_WEAK_PATTERNS.has(lower)) {
    return { bits: 8, tier: "weak", label: "Very weak - common password (~8 bits)" };
  }

  const uniqueChars = new Set(trimmed).size;
  let charset = 0;
  if (/[a-z]/.test(trimmed)) charset += 26;
  if (/[A-Z]/.test(trimmed)) charset += 26;
  if (/[0-9]/.test(trimmed)) charset += 10;
  if (/[^a-zA-Z0-9]/.test(trimmed)) charset += 32;

  const effectiveLen = Math.min(trimmed.length, uniqueChars * 2);
  const rawCharBits = effectiveLen * Math.log2(Math.max(charset, 2));

  const spaceWords = trimmed
    .toLowerCase()
    .split(/\s+/)
    .filter((w) => w.length > 0);
  if (
    VALID_BIP39_WORD_COUNTS.has(spaceWords.length) &&
    spaceWords.every((w) => BIP39_WORD_SET.has(w)) &&
    new Set(spaceWords).size >= Math.ceil(spaceWords.length * 0.75)
  ) {
    const bip39Bits = Math.round((spaceWords.length * 32) / 3);
    return {
      bits: bip39Bits,
      tier: "quantum-safe",
      label: `Quantum-safe (BIP-39 · ${bip39Bits} bits)`,
    };
  }

  const words = trimmed
    .split(/[\s\-_.,/]+/)
    .map((w) => w.toLowerCase())
    .filter((w) => w.length > 0);

  let bits: number;
  if (words.length >= 2) {
    const uniqueWords = new Set(words);
    let wordBits = 0;
    for (const w of uniqueWords) {
      if (BIP39_WORD_SET.has(w)) wordBits += 11;
      else if (w.length >= 4) wordBits += 10;
      else wordBits += 5;
    }
    bits = Math.round(Math.min(rawCharBits, wordBits));
  } else {
    if (/^[a-z]+$/i.test(trimmed) && trimmed.length < 16) {
      bits = Math.round(Math.min(rawCharBits * 0.45, trimmed.length * 2.5));
    } else {
      bits = Math.round(rawCharBits * 0.8);
    }
  }

  if (bits < 48) return { bits, tier: "weak", label: `Weak (~${bits} bits - NOT quantum-safe)` };
  if (bits < 75) return { bits, tier: "moderate", label: `Moderate (~${bits} bits - below PQ target)` };
  if (bits < QUANTUM_SAFE_MIN_BITS) {
    return { bits, tier: "strong", label: `Strong (~${bits} bits - aim for ≥${QUANTUM_SAFE_MIN_BITS})` };
  }
  return { bits, tier: "quantum-safe", label: `Quantum-safe (~${bits} bits)` };
}

export function isPassphraseQuantumSafe(passphrase: string): boolean {
  return estimatePassphraseBits(passphrase).bits >= QUANTUM_SAFE_MIN_BITS;
}
