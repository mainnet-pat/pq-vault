/**
 * Hardened-Only BIP-32 Post-Quantum HD Path Registry for Bitcoin Cash (`@bitauth/libauth`).
 *
 * Path hierarchy (EVERY hop is strictly hardened `'` - ZERO non-hardened `xpub` derivation):
 *
 *   m / 20561' / coin_type' / account' / scheme' / change' / index' / leg'
 *
 * - `purpose' = 20561'` (`0x5051` = ASCII `"PQ"` - distinct from all registered BIP-32 purposes)
 * - `coin_type'`: `145'` (BCH Mainnet) / `1'` (BCH Chipnet, per SLIP-0044)
 * - `account'`: `0'` (default account)
 * - `scheme'` bands (Pure PQ schemes precede Hybrids; zero separate `intent'` level):
 *     - `0'..99'`   - Pure PQ Single-Key (zero secp256k1):
 *         - `0'` Pure SLH-DSA-128s (`v2-cashtokens`)
 *         - `1'` Pure FN-DSA-512 (`fndsa-pure`)
 *         - `2'` Pure LMS-256 (`lms-pure`)
 *         - `3'` Pure LMS-192 (reserved)
 *     - `100'..199'` - Classical + PQ Hybrids (`(secp256k1 AND PQ) OR escape` default):
 *         - `100'` Universal Hybrid + Q-Day Escape (`hybrid`: `(secp256k1 AND SLH-DSA-128s) OR SLH-DSA-128s`, legs `0'` secp, `1'` SLH-1, `2'` SLH-2 escape)
 *         - `101'` Schnorr + FN-DSA-512 (`fndsa-hybrid`)
 *         - `102'` Schnorr + LMS-256 (`lms-hybrid`)
 *         - `103'` Schnorr + LMS-192 (reserved)
 *     - `200'..299'` - Dual-Path / MAST (`fast OR fallback`):
 *         - `200'` Pure PQ Dual-Path (`LMS-256 OR SLH-DSA-128s`, reserved)
 *         - `201'` SHRINCS Hybrid (`shrincs-dual`: `secp256k1 + (LMS-256 OR SLH-DSA-128s)`)
 *     - `0x40000000..0x7fffffff` (`1,073,741,824'..2,147,483,647'`) - Custom N-Way Composites:
 *         `0x40000000 | (uint32_be(SHA256("PQ-POLICY-v1|" || canonical_policy)) & 0x3fffffff)`
 * - `change'`: `0'` (receive/vault) or `1'` (change) - shared across P2SH32 and sole-owner Legacy
 *     P2SH20 because the 12 B `[0]` self-pinning preamble, `scriptCode = redeemScript`, and
 *     `OP_UTXOBYTECODE` / `hashUtxos` differ across formats, making cross-format collisions or
 *     signature replays cryptographically impossible.
 * - `index'`: `0', 1', ...`
 * - `leg'`: `0', 1', ..., (k-1)'` (ordered legs; isolates secp256k1 leaves from PQ sibling leaves)
 *
 * Key derivation itself executes in `derivation.ts` (Web Worker) via `@bitauth/libauth`'s
 * `deriveHdPrivateNodeFromSeed`, `deriveHdPath`, and `deriveHdPathRelative`.
 */

import { binToBigIntUintBE, sha256 } from "@bitauth/libauth";
import { concatBytes, utf8ToBytes } from "../crypto/bytes";
import type { BchNetworkId } from "../network/config";
import type { PqLegKind, VaultLegKind, VaultProfileId } from "./composite-script";

/** Unique BIP-32 purpose for Post-Quantum Bitcoin Cash (`0x5051` = ASCII `"PQ"`). */
export const PQ_HD_PURPOSE = 20561;
export const PQ_HD_HARDENED_BIT = 0x80000000;
export const PQ_HD_MAX_INDEX = 0x7fffffff;
export const PQ_HD_POLICY_DOMAIN_STR = "PQ-POLICY-v1|";
export const PQ_HD_COMPOSITE_FLAG = 0x40000000;
export const PQ_HD_COMPOSITE_MASK = 0x3fffffff;

/** Pre-assigned `scheme'` band indices (Pure PQ 0..99, Hybrids 100..199, Dual-Path 200..299). */
export const PQ_HD_SCHEMES = {
  // Band 0..99: Pure PQ Single-Key (zero secp256k1)
  PURE_SLHDSA_128S: 0,
  PURE_FNDSA_512: 1,
  PURE_LMS_256: 2,
  PURE_LMS_192: 3,
  PURE_V4_ROUTER_C: 4,

  // Band 100..199: Classical + PQ Hybrids (secp256k1 AND PQ)
  HYBRID_SLHDSA_128S: 100,
  HYBRID_FNDSA_512: 101,
  HYBRID_LMS_256: 102,
  HYBRID_LMS_192: 103,
  HYBRID_V4_ROUTER_A: 104,
  HYBRID_V4_ROUTER_B: 105,

  // Band 200..299: Dual-Path / MAST (fast OR fallback)
  DUAL_PURE_LMS256_SLHDSA: 200,
  DUAL_SHRINCS_HYBRID: 201,
} as const;

/** SLIP-0044 coin_type for Bitcoin Cash networks (`145'` mainnet, `1'` chipnet). */
export function coinTypeForNetwork(network: BchNetworkId): number {
  return network === "mainnet" ? 145 : 1;
}

/** Canonical policy descriptor string hashed into the `0x40000000..0x7fffffff` composite band. */
export function formatCanonicalCompositePolicy(legKinds: readonly VaultLegKind[]): string {
  if (legKinds.length < 2) {
    throw new Error("Composite policy requires at least 2 legs");
  }
  return `and(${legKinds.join(",")})`;
}

const VALID_COMPOSITE_LEG_KINDS = new Set<VaultLegKind>([
  "secp256k1",
  "slhdsa-128s",
  "lms-m32-h5",
  "lms-m24-h5",
  "fndsa-512",
]);

/**
 * Parse a canonical composite policy descriptor (`and(secp256k1,lms-m32-h5,...)`) back into
 * ordered `VaultLegKind[]` for deterministic seed recovery.
 */
export function parseCanonicalCompositePolicy(input: string): VaultLegKind[] {
  const trimmed = input.trim().toLowerCase();
  const match = /^and\(([^)]+)\)$/.exec(trimmed);
  if (!match) {
    throw new Error(
      'Invalid composite policy descriptor (expected format: "and(secp256k1,lms-m32-h5,...)")'
    );
  }
  const parts = match[1]
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (parts.length < 2 || parts.length > 8) {
    throw new Error(`Composite policy must specify 2 to 8 legs (got ${parts.length})`);
  }
  const legs: VaultLegKind[] = [];
  for (const p of parts) {
    if (!VALID_COMPOSITE_LEG_KINDS.has(p as VaultLegKind)) {
      throw new Error(
        `Unknown leg kind "${p}" in composite policy (supported: secp256k1, slhdsa-128s, lms-m32-h5, lms-m24-h5, fndsa-512)`
      );
    }
    legs.push(p as VaultLegKind);
  }
  return legs;
}

const VALID_PQ_LEG_KINDS = new Set<PqLegKind>([
  "slhdsa-128s",
  "lms-m32-h5",
  "lms-m24-h5",
  "fndsa-512",
]);

/** Canonical policy descriptor string for the 4th wallet-building variant `(secp256k1 AND PQ_1) OR PQ_2`. */
export function formatCanonicalHybridEscapePolicy(pq1: PqLegKind, pq2: PqLegKind): string {
  if (!VALID_PQ_LEG_KINDS.has(pq1) || !VALID_PQ_LEG_KINDS.has(pq2)) {
    throw new Error(`Unsupported PQ scheme in hybrid-escape policy (${String(pq1)}, ${String(pq2)})`);
  }
  return `or(and(secp256k1,${pq1}),${pq2})`;
}

/**
 * Parse a canonical hybrid-escape policy descriptor (`or(and(secp256k1,<pq1>),<pq2>)`) back into
 * `{ pq1, pq2 }` for deterministic seed recovery.
 */
export function parseCanonicalHybridEscapePolicy(input: string): {
  pq1: PqLegKind;
  pq2: PqLegKind;
} {
  const trimmed = input.trim().toLowerCase().replace(/\s+/g, "");
  const match = /^or\(and\(secp256k1,([^,)]+)\),([^)]+)\)$/.exec(trimmed);
  if (!match) {
    throw new Error(
      'Invalid hybrid-escape policy descriptor (expected format: "or(and(secp256k1,<pq1>),<pq2>)")'
    );
  }
  const pq1 = match[1] as PqLegKind;
  const pq2 = match[2] as PqLegKind;
  if (!VALID_PQ_LEG_KINDS.has(pq1)) {
    throw new Error(
      `Unknown primary PQ scheme "${match[1]}" (supported: slhdsa-128s, lms-m32-h5, lms-m24-h5, fndsa-512)`
    );
  }
  if (!VALID_PQ_LEG_KINDS.has(pq2)) {
    throw new Error(
      `Unknown escape PQ scheme "${match[2]}" (supported: slhdsa-128s, lms-m32-h5, lms-m24-h5, fndsa-512)`
    );
  }
  return { pq1, pq2 };
}

/**
 * Deterministic 30-bit policy-hashed `scheme'` index in `[0x40000000 .. 0x7fffffff]`:
 *   `0x40000000 | (uint32_be(SHA256("PQ-POLICY-v1|" || canonical_policy)) & 0x3fffffff)`
 */
export function computeCompositeSchemeId(legKinds: readonly VaultLegKind[]): number {
  const policy = formatCanonicalCompositePolicy(legKinds);
  const digest = sha256.hash(utf8ToBytes(`${PQ_HD_POLICY_DOMAIN_STR}${policy}`));
  const raw32 = Number(binToBigIntUintBE(digest.subarray(0, 4))) >>> 0;
  return (PQ_HD_COMPOSITE_FLAG | (raw32 & PQ_HD_COMPOSITE_MASK)) >>> 0;
}

/**
 * Deterministic 30-bit policy-hashed `scheme'` index for `(secp256k1 AND PQ_1) OR PQ_2`
 * in `[0x40000000 .. 0x7fffffff]`, strictly domain-disjoint from `and(...)` composite policies.
 */
export function computeHybridEscapeSchemeId(pq1: PqLegKind, pq2: PqLegKind): number {
  const policy = formatCanonicalHybridEscapePolicy(pq1, pq2);
  const digest = sha256.hash(utf8ToBytes(`${PQ_HD_POLICY_DOMAIN_STR}${policy}`));
  const raw32 = Number(binToBigIntUintBE(digest.subarray(0, 4))) >>> 0;
  return (PQ_HD_COMPOSITE_FLAG | (raw32 & PQ_HD_COMPOSITE_MASK)) >>> 0;
}

/** Resolve the hardened `scheme'` component for any BIP-32 PQVault profile. */
export function schemeIdForVaultProfile(
  profile: VaultProfileId,
  legKinds?: readonly VaultLegKind[]
): number {
  switch (profile) {
    case "fndsa-pure":
      return PQ_HD_SCHEMES.PURE_FNDSA_512;
    case "lms-pure":
      return PQ_HD_SCHEMES.PURE_LMS_256;
    case "hybrid":
      return PQ_HD_SCHEMES.HYBRID_SLHDSA_128S;
    case "hybrid-v4":
      return PQ_HD_SCHEMES.HYBRID_V4_ROUTER_A;
    case "hybrid-v4-b":
      return PQ_HD_SCHEMES.HYBRID_V4_ROUTER_B;
    case "pure-v4-c":
      return PQ_HD_SCHEMES.PURE_V4_ROUTER_C;
    case "hybrid-escape": {
      if (
        !legKinds ||
        legKinds.length !== 3 ||
        legKinds[0] !== "secp256k1" ||
        !VALID_PQ_LEG_KINDS.has(legKinds[1] as PqLegKind) ||
        !VALID_PQ_LEG_KINDS.has(legKinds[2] as PqLegKind)
      ) {
        throw new Error(
          "hybrid-escape profile requires legKinds = [secp256k1, pq1, pq2] for scheme'"
        );
      }
      return computeHybridEscapeSchemeId(legKinds[1] as PqLegKind, legKinds[2] as PqLegKind);
    }
    case "fndsa-hybrid":
      return PQ_HD_SCHEMES.HYBRID_FNDSA_512;
    case "lms-hybrid":
      return PQ_HD_SCHEMES.HYBRID_LMS_256;
    case "shrincs-dual":
      return PQ_HD_SCHEMES.DUAL_SHRINCS_HYBRID;
    case "composite": {
      if (!legKinds || legKinds.length < 2) {
        throw new Error("Custom composite profile requires explicit legKinds (>= 2) for scheme'");
      }
      return computeCompositeSchemeId(legKinds);
    }
    case "v2-cashtokens":
      return PQ_HD_SCHEMES.PURE_SLHDSA_128S;
  }
}

function assertValidHardenedIndex(name: string, index: number): void {
  if (!Number.isInteger(index) || index < 0 || index > PQ_HD_MAX_INDEX) {
    throw new Error(
      `Invalid hardened ${name} index (${index}); expected integer in 0..${PQ_HD_MAX_INDEX}`
    );
  }
}

/** Build the 6-level hardened vault base path indices: `[20561, coin_type, account, scheme, change, index]`. */
export function buildPqVaultPathIndices(params: {
  network: BchNetworkId;
  profile: VaultProfileId;
  legKinds?: readonly VaultLegKind[];
  account?: number;
  change?: 0 | 1;
  index: number;
}): number[] {
  const account = params.account ?? 0;
  const change = params.change ?? 0;
  const coinType = coinTypeForNetwork(params.network);
  const scheme = schemeIdForVaultProfile(params.profile, params.legKinds);
  assertValidHardenedIndex("account", account);
  assertValidHardenedIndex("change", change);
  assertValidHardenedIndex("index", params.index);
  return [PQ_HD_PURPOSE, coinType, account, scheme, change, params.index];
}

/** Build the 7-level hardened leg path indices: `[20561, coin_type, account, scheme, change, index, leg]`. */
export function buildPqLegPathIndices(params: {
  network: BchNetworkId;
  profile: VaultProfileId;
  legKinds?: readonly VaultLegKind[];
  account?: number;
  change?: 0 | 1;
  index: number;
  leg: number;
}): number[] {
  assertValidHardenedIndex("leg", params.leg);
  return [...buildPqVaultPathIndices(params), params.leg];
}

/** Format an array of unhardened indices as a canonical hardened-only path string (`m/20561'/145'/...`). */
export function formatPqHardenedPath(indices: readonly number[]): string {
  if (indices.length === 0) {
    throw new Error("Hardened PQ HD path requires at least one segment");
  }
  for (const idx of indices) {
    assertValidHardenedIndex("path", idx);
  }
  return `m/${indices.map((i) => `${i}'`).join("/")}`;
}

/** Strictly enforce that an absolute BIP-32 path contains ONLY private hardened (`'`) hops. */
export function assertHardenedOnlyPqPath(path: string): void {
  if (!/^m(?:\/(?:0|[1-9][0-9]*)')+$/u.test(path)) {
    throw new Error(
      `Non-hardened or malformed PQ HD path rejected ("${path}") - every level must be hardened (')`
    );
  }
  const segments = path.split("/").slice(1);
  for (const seg of segments) {
    const val = Number(seg.slice(0, -1));
    assertValidHardenedIndex("path segment", val);
  }
}

/**
 * Extract full 48-byte (384-bit) PQ keygen seed from a `@bitauth/libauth` `HdPrivateNodeValid`:
 *   `seed48 = privateKey(32B) || chainCode[0..16](16B)` (never zero-padded!).
 */
export function extractPqLeafSeed48(privateKey32: Uint8Array, chainCode32: Uint8Array): Uint8Array {
  if (privateKey32.length !== 32 || chainCode32.length !== 32) {
    throw new Error("Expected 32-byte privateKey and 32-byte chainCode from HD node");
  }
  return concatBytes(privateKey32, chainCode32.subarray(0, 16));
}

/** Named hardened leg indices for `hybrid` / `hybrid-escape` (leg `0'` secp, `1'` primary PQ, `2'` escape PQ). */
export const PQ_HD_HYBRID_LEGS = {
  SECP256K1: 0,
  SLHDSA_PRIMARY: 1,
  SLHDSA_MIGRATION: 2,
} as const;

/** Build hardened path indices for a per-address migration-escape key (`leg' = 2'`). */
export function buildPqMigrationKeyPathIndices(params: {
  network: BchNetworkId;
  account?: number;
  change?: 0 | 1;
  index: number;
}): number[] {
  return buildPqLegPathIndices({
    network: params.network,
    profile: "hybrid",
    account: params.account ?? 0,
    change: params.change ?? 0,
    index: params.index,
    leg: PQ_HD_HYBRID_LEGS.SLHDSA_MIGRATION,
  });
}

/** Format canonical hardened path for a scheme-100' migration-escape key (`m/20561'/145'/0'/100'/0'/index'/2'`). */
export function formatPqMigrationKeyPath(params: {
  network: BchNetworkId;
  account?: number;
  change?: 0 | 1;
  index: number;
}): string {
  return formatPqHardenedPath(buildPqMigrationKeyPathIndices(params));
}
