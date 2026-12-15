/**
 * Privacy-preserving, post-quantum-safe deterministic multi-scheme P2SH20/P2SH32 Vault derivation
 * for PQVault (`pqvault.cash`).
 *
 * Uses unified `@bitauth/libauth` hardened-only BIP-32 HD derivation (`m/20561'/...`) across
 * ALL PQVault profiles:
 *   - `hybrid`         (Universal (secp256k1 AND SLH-DSA-128s) OR SLH-DSA-128s Q-Day escape)
 *   - `v2-cashtokens`  (pure SLH-DSA-128s)
 *   - `shrincs-dual`   (OP_IF secp256k1+LMS-256 OP_ELSE secp256k1+SLH-DSA-128s)
 *   - `lms-pure`       (pure 256-bit LMS-M32-H5)
 *   - `lms-hybrid`     (secp256k1 + LMS-M32-H5)
 *   - `fndsa-pure`     (pure FIPS 206 FN-DSA-512)
 *   - `fndsa-hybrid`   (secp256k1 + FIPS 206 FN-DSA-512)
 *   - `composite`      (arbitrary 2..8-leg N-way composition with optional external cosigners)
 */

import {
  type HdPrivateNodeValid,
  base64ToBin,
  binToUtf8,
  bip39WordListEnglish,
  decodeBip39Mnemonic,
  deriveHdPath,
  deriveHdPathRelative,
  deriveHdPrivateNodeFromSeed,
  deriveSeedFromBip39Mnemonic,
  generateBip39Mnemonic,
  generateBip39MnemonicNonStandard,
  isBase64,
  pbkdf2HmacSha512,
  sha256 as libauthSha256,
} from "@bitauth/libauth";
import { bytesToHex, concatBytes, hexToBytes, randomBytes, utf8ToBytes } from "../crypto/bytes";
import {
  SLHDSA_SECKEY_SIZE,
  SLHDSA_SEED_SIZE,
  slhdsaKeygenSeeded,
  slhdsaValidateSeckey,
} from "../crypto/slhdsa128s";
import { secp256k1DerivePubkey33 } from "../crypto/schnorr";
import {
  LMS_PARAMS,
  type LmsKeypair,
  type LmsParamId,
  lmsKeygenSeeded,
} from "../crypto/lms";
import {
  fndsa512DerivePublicKey,
  fndsa512KeygenSeeded,
} from "../crypto/fndsa512";
import { FNDSA512_SK_SIZE } from "../crypto/fndsa512-check";
import { BCH_NETWORKS, type BchNetworkId } from "../network/config";
import {
  type PqLegKind,
  type VaultLegKind,
  type VaultLegPublic,
  type VaultLockingType,
  type VaultProfileId,
  type VaultSpec,
  compileUniversalVault,
  computeUniversalEscapePkHash32,
  isUniversalHybridEscapeProfile,
  tagV7SlhdsaPubkey33,
} from "./composite-script";
import {
  PQ_HD_HYBRID_LEGS,
  assertHardenedOnlyPqPath,
  buildPqVaultPathIndices,
  extractPqLeafSeed48,
  formatPqHardenedPath,
  formatPqMigrationKeyPath,
} from "./hd-pq";
import {
  ANCHOR_DOMAIN_STR,
  type AnyEncryptedVaultBackup,
  type BackupKdfParams,
  type CachedPublicVault,
  type CustomLegInput,
  type EncryptedVaultBackupV3,
  type EncryptedVaultBundleEntryMeta,
  type EncryptedVaultBundleV1,
  QUANTUM_SAFE_MIN_BITS,
  type VaultRecord,
  type VaultSourceMode,
  buildWalletAnchorMessage,
  createWatchOnlyVault,
  describeVaultSpecBadge,
  estimatePassphraseBits,
  isPassphraseQuantumSafe,
  rehydrateCachedPublicVault,
  toCachedPublicVault,
  universalCompiledToRecord,
} from "./public";

export {
  ANCHOR_DOMAIN_STR,
  QUANTUM_SAFE_MIN_BITS,
  buildWalletAnchorMessage,
  createWatchOnlyVault,
  estimatePassphraseBits,
  isPassphraseQuantumSafe,
  rehydrateCachedPublicVault,
  toCachedPublicVault,
  type AnyEncryptedVaultBackup,
  type BackupKdfParams,
  type CachedPublicVault,
  type CustomLegInput,
  type EncryptedVaultBackupV3,
  type EncryptedVaultBundleEntryMeta,
  type EncryptedVaultBundleV1,
  type VaultRecord,
  type VaultSourceMode,
};

/** Worker-internal per-leg secret material (strictly RAM-only; zero-wiped on Lock). */
export type WorkerLegSecret =
  | { kind: "secp256k1"; external?: false; privKey32: Uint8Array; pubkey33: Uint8Array }
  | {
      kind: "slhdsa-128s";
      external?: false;
      secretKey64: Uint8Array;
      pubkey32: Uint8Array;
      seed48?: Uint8Array;
    }
  | { kind: "lms-m32-h5"; external?: false; keypair: LmsKeypair }
  | { kind: "lms-m24-h5"; external?: false; keypair: LmsKeypair }
  | {
      kind: "fndsa-512";
      external?: false;
      secretKey1281: Uint8Array;
      pubkey897: Uint8Array;
      seed48?: Uint8Array;
    }
  | { kind: VaultLegKind; external: true; pubkeyHex: string };

/** Worker-internal bundle holding raw `Uint8Array` secret material (zero-wiped on Lock). */
export interface DerivedVaultWithSecret {
  record: VaultRecord;
  /** Ordered per-leg secrets matching `record.spec.legs`. */
  legSecrets: WorkerLegSecret[];
  /** Convenience aliases for single-leg SLH-DSA callers/tests. */
  secretKey: Uint8Array;
  seed48?: Uint8Array;
}

export function zeroizeLegSecrets(legs: WorkerLegSecret[]): void {
  for (const leg of legs) {
    if (leg.external) continue;
    if (leg.kind === "secp256k1") {
      leg.privKey32.fill(0);
    } else if (leg.kind === "slhdsa-128s") {
      leg.secretKey64.fill(0);
      leg.seed48?.fill(0);
    } else if (leg.kind === "lms-m32-h5" || leg.kind === "lms-m24-h5") {
      leg.keypair.seed48.fill(0);
      leg.keypair.treeNodes.fill(0);
    } else if (leg.kind === "fndsa-512") {
      leg.secretKey1281.fill(0);
      leg.seed48?.fill(0);
    }
  }
}

export function profileToDefaultLegKinds(profile: VaultProfileId): VaultLegKind[] {
  switch (profile) {
    case "hybrid":
    case "v7-b":
    case "hybrid-escape":
      return ["secp256k1", "slhdsa-128s", "slhdsa-128s"];
    case "v7-a":
      return ["secp256k1", "slhdsa-128s"];
    case "v2-cashtokens":
    case "v7-c":
      return ["slhdsa-128s"];
    case "shrincs-dual":
      return ["secp256k1", "lms-m32-h5", "slhdsa-128s"];
    case "lms-pure":
      return ["lms-m32-h5"];
    case "lms-hybrid":
      return ["secp256k1", "lms-m32-h5"];
    case "fndsa-pure":
      return ["fndsa-512"];
    case "fndsa-hybrid":
      return ["secp256k1", "fndsa-512"];
    case "composite":
      return ["secp256k1", "lms-m32-h5", "lms-m32-h5"];
  }
}

const BACKUP_KDF_DOMAIN_STR = "BCH-SPHINCS-VAULT-BACKUP-AESGCM-v1";
const WALLET_HD_KDF_DOMAIN_STR = "BCH-PQVAULT-WALLET-HD-PBKDF2-v1";
const ANCHOR_DOMAIN = utf8ToBytes(ANCHOR_DOMAIN_STR);
const BACKUP_KDF_DOMAIN = utf8ToBytes(BACKUP_KDF_DOMAIN_STR);
const WALLET_HD_KDF_DOMAIN = utf8ToBytes(WALLET_HD_KDF_DOMAIN_STR);

/** Default native Web Crypto PBKDF2-HMAC-SHA512 iterations (exceeds OWASP 210,000 minimum). */
export const PBKDF2_DEFAULT_ITERATIONS = 310_000;
export const PBKDF2_MIN_ITERATIONS = 100_000;
export const PBKDF2_MAX_ITERATIONS = 2_000_000;

/**
 * RFC 2898 PBKDF2-HMAC-SHA512 prioritizing native Web Crypto (`crypto.subtle`, hardware-accelerated
 * in browsers & Node 19+) with bit-for-bit identical `@bitauth/libauth` `pbkdf2HmacSha512` fallback.
 */
export async function derivePbkdf2Sha512(
  password: Uint8Array,
  salt: Uint8Array,
  iterations: number,
  derivedKeyLength: number
): Promise<Uint8Array> {
  if (!Number.isInteger(iterations) || iterations < 1) {
    throw new Error(`Invalid PBKDF2 iterations: ${iterations}`);
  }
  if (!Number.isInteger(derivedKeyLength) || derivedKeyLength < 1) {
    throw new Error(`Invalid PBKDF2 derivedKeyLength: ${derivedKeyLength}`);
  }
  const subtle = globalThis.crypto?.subtle;
  if (subtle) {
    const baseKey = await subtle.importKey(
      "raw",
      password as Uint8Array<ArrayBuffer>,
      "PBKDF2",
      false,
      ["deriveBits"]
    );
    const bits = await subtle.deriveBits(
      {
        name: "PBKDF2",
        hash: "SHA-512",
        salt: salt as Uint8Array<ArrayBuffer>,
        iterations,
      },
      baseKey,
      derivedKeyLength * 8
    );
    return new Uint8Array(bits);
  }
  const derived = pbkdf2HmacSha512({
    password,
    salt,
    iterations,
    derivedKeyLength,
  });
  if (typeof derived === "string") {
    throw new Error(`PBKDF2-SHA512 derivation failed: ${derived}`);
  }
  return derived;
}

function base64OrUtf8ToBytes(str: string): Uint8Array {
  const trimmed = str.trim();
  const compact = trimmed.replace(/\s+/g, "");
  if (compact.length > 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(compact)) {
    const rem = compact.length % 4;
    if (rem !== 1) {
      const padded = rem === 0 ? compact : compact + "=".repeat(4 - rem);
      if (isBase64(padded)) {
        const out = base64ToBin(padded);
        if (out.length >= 64) return out;
      }
    }
  }
  return utf8ToBytes(trimmed);
}

export function computeWalletAnchor(signatureBase64: string): Uint8Array {
  const sigBytes = base64OrUtf8ToBytes(signatureBase64);
  if (sigBytes.length < 32) {
    throw new Error(
      `Wallet anchor signature is empty or too short (${sigBytes.length} B < 32 B) - refusing zero-entropy derivation`
    );
  }
  try {
    return libauthSha256.hash(concatBytes(ANCHOR_DOMAIN, sigBytes));
  } finally {
    sigBytes.fill(0);
  }
}

/**
 * 64-byte BIP-32 `m/20561'` wallet HD root seed via native Web Crypto `PBKDF2-SHA512`
 * (`310,000` iterations, bit-for-bit identical to `@bitauth/libauth` `pbkdf2HmacSha512`).
 */
export async function deriveWalletHdRootSeed(
  walletAnchor32: Uint8Array,
  quantumPassphrase: string
): Promise<Uint8Array> {
  if (walletAnchor32.length !== 32) {
    throw new Error("walletAnchor must be 32 bytes");
  }
  const passBytes = utf8ToBytes(quantumPassphrase.normalize("NFKD"));
  const salt = concatBytes(WALLET_HD_KDF_DOMAIN, walletAnchor32);
  try {
    return await derivePbkdf2Sha512(
      passBytes.length > 0 ? passBytes : walletAnchor32,
      salt,
      PBKDF2_DEFAULT_ITERATIONS,
      64
    );
  } finally {
    passBytes.fill(0);
    salt.fill(0);
  }
}

export function generatePqVaultMnemonic(strength: 128 | 256 = 128): string {
  if (strength === 128) return generateBip39Mnemonic();
  const res = generateBip39MnemonicNonStandard(bip39WordListEnglish, 32);
  if (typeof res === "string") throw new Error(res);
  return res.phrase;
}

export function validatePqMnemonic(
  mnemonic: string
): { valid: true } | { valid: false; error: string } {
  const clean = mnemonic.trim().toLowerCase().replace(/\s+/g, " ");
  const decoded = decodeBip39Mnemonic(clean);
  if (typeof decoded === "string") return { valid: false, error: decoded };
  return { valid: true };
}

export function isValidPqMnemonic(mnemonic: string): boolean {
  return validatePqMnemonic(mnemonic).valid;
}

/**
 * Derive standard 64-byte BIP-39 PBKDF2-HMAC-SHA512 seed from a validated mnemonic + optional passphrase.
 * Fed directly into `@bitauth/libauth` `deriveHdPrivateNodeFromSeed` for hardened `m/20561'/...` PQ vaults.
 */
export function deriveBip39Seed64FromMnemonic(mnemonic: string, passphrase = ""): Uint8Array {
  const clean = mnemonic.trim().toLowerCase().replace(/\s+/g, " ");
  const decoded = decodeBip39Mnemonic(clean);
  if (typeof decoded === "string") {
    throw new Error(`Invalid BIP-39 recovery mnemonic (${decoded})`);
  }
  return deriveSeedFromBip39Mnemonic(clean, { passphrase });
}

export function generateQuantumPassphrase(wordCount: 12 | 24 = 12): string {
  return generatePqVaultMnemonic(wordCount === 24 ? 256 : 128);
}

function zeroizeHdNode(node: HdPrivateNodeValid): void {
  node.privateKey.fill(0);
  node.chainCode.fill(0);
}

function deriveLegKeypairFromVaultNode(
  vaultNode: HdPrivateNodeValid,
  legIndex: number,
  kind: VaultLegKind
): { pub: VaultLegPublic; secret: WorkerLegSecret } {
  if (!Number.isInteger(legIndex) || legIndex < 0 || legIndex > 0x7fffffff) {
    throw new Error(`Invalid hardened leg index: ${legIndex}`);
  }
  const legNode = deriveHdPathRelative(vaultNode, `${legIndex}'`);
  try {
    if (kind === "secp256k1") {
      const priv = legNode.privateKey.slice();
      const pubkey33 = secp256k1DerivePubkey33(priv);
      return {
        pub: { kind, pubkeyHex: bytesToHex(pubkey33) },
        secret: { kind, privKey32: priv, pubkey33 },
      };
    }

    const seed48 = extractPqLeafSeed48(legNode.privateKey, legNode.chainCode);
    if (kind === "slhdsa-128s") {
      const kp = slhdsaKeygenSeeded(seed48);
      return {
        pub: { kind, pubkeyHex: bytesToHex(kp.publicKey) },
        secret: { kind, secretKey64: kp.secretKey, pubkey32: kp.publicKey, seed48 },
      };
    }

    if (kind === "lms-m32-h5" || kind === "lms-m24-h5") {
      try {
        const keypair = lmsKeygenSeeded(seed48, kind as LmsParamId);
        return {
          pub: { kind, pubkeyHex: bytesToHex(keypair.publicKey) },
          secret:
            kind === "lms-m32-h5"
              ? { kind: "lms-m32-h5", keypair }
              : { kind: "lms-m24-h5", keypair },
        };
      } finally {
        seed48.fill(0);
      }
    }

    // fndsa-512
    const kp = fndsa512KeygenSeeded(seed48);
    return {
      pub: { kind, pubkeyHex: bytesToHex(kp.publicKey) },
      secret: { kind, secretKey1281: kp.secretKey, pubkey897: kp.publicKey, seed48 },
    };
  } finally {
    zeroizeHdNode(legNode);
  }
}

/**
 * Derive one deterministic P2SH20/P2SH32 vault (`#index`) of ANY PQVault profile (or custom N-way
 * composition) via `@bitauth/libauth` hardened-only BIP-32 (`deriveHdPrivateNodeFromSeed` +
 * `deriveHdPath`) at `m/20561'/coin_type'/account'/scheme'/change'/index'/leg'`.
 */
export function deriveDeterministicVault(params: {
  /** Standard 64-byte BIP-32 root seed (BIP-39 seed for mnemonic mode, Web Crypto PBKDF2-SHA512 seed for wallet mode). */
  rootSeed64: Uint8Array;
  index: number;
  account?: number;
  change?: 0 | 1;
  lockingType?: VaultLockingType;
  network: BchNetworkId;
  version: VaultProfileId;
  customLegs?: CustomLegInput[];
  sourceMode: "wallet-passphrase" | "pq-mnemonic";
  quantumSafe: boolean;
  label?: string;
}): DerivedVaultWithSecret {
  const prefix = BCH_NETWORKS[params.network].cashAddrPrefix;
  const lockingType: VaultLockingType = params.lockingType ?? "p2sh32";

  const isHybridEscape = isUniversalHybridEscapeProfile(params.version);
  const hybridEscapeLegInputs: CustomLegInput[] | null = isHybridEscape
    ? params.version === "hybrid-escape" && params.customLegs && params.customLegs.length === 3
      ? params.customLegs
      : profileToDefaultLegKinds(params.version).map((kind) => ({ kind }))
    : null;

  const legInputs: CustomLegInput[] = isHybridEscape
    ? hybridEscapeLegInputs!.slice(0, hybridEscapeLegInputs!.length - 1)
    : params.version === "composite" && params.customLegs && params.customLegs.length >= 2
      ? params.customLegs
      : profileToDefaultLegKinds(params.version).map((kind) => ({ kind }));

  if (
    lockingType === "p2sh20" &&
    legInputs.some((l) => Boolean(l.externalPubkeyHex && l.externalPubkeyHex.trim().length > 0))
  ) {
    throw new Error(
      "Legacy P2SH20 is restricted to sole-owner vaults (multi-party / external cosigner vaults require P2SH32)"
    );
  }

  const legKinds = isHybridEscape
    ? hybridEscapeLegInputs!.map((l) => l.kind)
    : legInputs.map((l) => l.kind);
  const vaultPathIndices = buildPqVaultPathIndices({
    network: params.network,
    profile: params.version,
    legKinds,
    account: params.account ?? 0,
    change: params.change ?? 0,
    index: params.index,
  });
  const derivationPath = formatPqHardenedPath(vaultPathIndices);
  assertHardenedOnlyPqPath(derivationPath);

  const legPubs: VaultLegPublic[] = [];
  const legSecrets: WorkerLegSecret[] = [];
  let escapePkHashHex: string | undefined;
  let escapePqKind: PqLegKind | undefined;
  let migrationDerivationPath: string | undefined;
  const masterNode = deriveHdPrivateNodeFromSeed(params.rootSeed64);
  let vaultNode: HdPrivateNodeValid | null = null;

  try {
    vaultNode = deriveHdPath(masterNode, derivationPath);
    for (let i = 0; i < legInputs.length; i++) {
      const item = legInputs[i];
      if (item.externalPubkeyHex && item.externalPubkeyHex.trim().length > 0) {
        const cleanHex = item.externalPubkeyHex.trim().replace(/^0x/i, "").toLowerCase();
        legPubs.push({
          kind: item.kind,
          pubkeyHex: cleanHex,
          label: item.label,
          external: true,
        });
        legSecrets.push({ kind: item.kind, external: true, pubkeyHex: cleanHex });
      } else {
        const derived = deriveLegKeypairFromVaultNode(vaultNode, i, item.kind);
        if (item.label) derived.pub.label = item.label;
        legPubs.push(derived.pub);
        legSecrets.push(derived.secret);
      }
    }

    // Universal secp256k1 Escape ((secp AND PQ_1) OR PQ_2, or v7 Profile A: secp OR PQ):
    // Derive hidden pure-PQ escape key at final leg (`1'` for v7-a, `2'` for 3-leg profiles).
    // Keep raw esc_pk strictly inside worker RAM and commit only `escapePkHashHex`
    // in the public VaultSpec.
    if (isHybridEscape) {
      const escLegIdx = hybridEscapeLegInputs!.length - 1;
      const pq2Kind = hybridEscapeLegInputs![escLegIdx].kind as PqLegKind;
      migrationDerivationPath = `${derivationPath}/${escLegIdx}'`;
      assertHardenedOnlyPqPath(migrationDerivationPath);
      const escapeDerived = deriveLegKeypairFromVaultNode(
        vaultNode,
        escLegIdx,
        pq2Kind
      );
      legSecrets.push(escapeDerived.secret);
      const rawEscPk = hexToBytes(escapeDerived.pub.pubkeyHex);
      escapePkHashHex = bytesToHex(
        params.version === "v7-a" || params.version === "v7-b"
          ? libauthSha256.hash(tagV7SlhdsaPubkey33(rawEscPk))
          : computeUniversalEscapePkHash32(pq2Kind, rawEscPk)
      );
      escapePqKind = pq2Kind;
    }
  } catch (err) {
    zeroizeLegSecrets(legSecrets);
    throw err;
  } finally {
    if (vaultNode) zeroizeHdNode(vaultNode);
    zeroizeHdNode(masterNode);
  }

  const spec: VaultSpec = {
    profile: params.version,
    legs: legPubs,
    ...(escapePqKind ? { escapePqKind } : {}),
    ...(escapePkHashHex ? { escapePkHashHex } : {}),
    ...(lockingType === "p2sh20" ? { lockingType } : {}),
  };
  const compiled = compileUniversalVault(spec, prefix);
  const badge = describeVaultSpecBadge(spec);
  const lockSuffix = lockingType === "p2sh20" ? ":p2sh20" : "";
  const record = universalCompiledToRecord(compiled, {
    id: `${params.network}:${compiled.profile}${lockSuffix}:${compiled.primaryKeyHex.slice(0, 16)}`,
    label:
      params.label ??
      `${badge}${lockingType === "p2sh20" ? " (P2SH20)" : ""} #${params.index}`,
    index: params.index,
    sourceMode: params.sourceMode,
    network: params.network,
    quantumSafe: params.quantumSafe,
    hasSecret: true,
    derivationPath,
    ...(migrationDerivationPath ? { migrationDerivationPath } : {}),
  });

  // Populate convenience secretKey if there's an SLH-DSA leg
  const slhLeg = legSecrets.find((l) => !("external" in l) && l.kind === "slhdsa-128s");
  const secretKey =
    slhLeg && !("external" in slhLeg) && slhLeg.kind === "slhdsa-128s"
      ? slhLeg.secretKey64
      : new Uint8Array(0);
  const seed48 =
    slhLeg && !("external" in slhLeg) && slhLeg.kind === "slhdsa-128s" ? slhLeg.seed48 : undefined;

  return { record, legSecrets, secretKey, seed48 };
}

/**
 * Import a spendable vault directly from a raw secret key hex:
 *   - 64 B (128 hex) or 48 B (96 hex) -> Pure SLH-DSA-128s (`v2-cashtokens`)
 *   - 1,281 B (2,562 hex) -> Pure FIPS 206 FN-DSA-512 (`fndsa-pure`)
 */
export function importSpendableVault(params: {
  seckeyOrSeedHex: string;
  network: BchNetworkId;
  version?: VaultProfileId;
  lockingType?: VaultLockingType;
  label?: string;
}): DerivedVaultWithSecret {
  const raw = hexToBytes(params.seckeyOrSeedHex.trim().replace(/^0x/i, ""));
  const prefix = BCH_NETWORKS[params.network].cashAddrPrefix;
  const lockingType: VaultLockingType = params.lockingType ?? "p2sh32";
  const lockSuffix = lockingType === "p2sh20" ? ":p2sh20" : "";

  try {
    if (raw.length === FNDSA512_SK_SIZE) {
      const publicKey = fndsa512DerivePublicKey(raw);
      const secretKey1281 = raw.slice();
      const spec: VaultSpec = {
        profile: "fndsa-pure",
        legs: [{ kind: "fndsa-512", pubkeyHex: bytesToHex(publicKey) }],
        ...(lockingType === "p2sh20" ? { lockingType } : {}),
      };
      const compiled = compileUniversalVault(spec, prefix);
      const record = universalCompiledToRecord(compiled, {
        id: `${params.network}:fndsa-pure${lockSuffix}:${compiled.primaryKeyHex.slice(0, 16)}`,
        label:
          params.label ??
          `Imported FN-DSA${lockingType === "p2sh20" ? " (P2SH20)" : ""} ${compiled.primaryKeyHex.slice(0, 6)}`,
        index: -1,
        sourceMode: "imported",
        network: params.network,
        quantumSafe: true,
        hasSecret: true,
      });
      return {
        record,
        legSecrets: [{ kind: "fndsa-512", secretKey1281, pubkey897: publicKey }],
        secretKey: new Uint8Array(0),
      };
    }

    let secretKey: Uint8Array;
    let publicKey: Uint8Array;
    let seed48: Uint8Array | undefined;

    if (raw.length === SLHDSA_SECKEY_SIZE) {
      publicKey = slhdsaValidateSeckey(raw);
      secretKey = raw.slice();
      seed48 = raw.slice(0, SLHDSA_SEED_SIZE);
    } else if (raw.length === SLHDSA_SEED_SIZE) {
      const kp = slhdsaKeygenSeeded(raw);
      secretKey = kp.secretKey;
      publicKey = kp.publicKey;
      seed48 = raw.slice();
    } else {
      throw new Error(
        `Expected 64B SLH-DSA key (128 hex), 48B SLH-DSA seed (96 hex), or 1,281B FN-DSA-512 key (2,562 hex), got ${raw.length} B`
      );
    }

    const spec: VaultSpec = {
      profile: "v2-cashtokens",
      legs: [{ kind: "slhdsa-128s", pubkeyHex: bytesToHex(publicKey) }],
      ...(lockingType === "p2sh20" ? { lockingType } : {}),
    };
    const compiled = compileUniversalVault(spec, prefix);
    const record = universalCompiledToRecord(compiled, {
      id: `${params.network}:v2-cashtokens${lockSuffix}:${compiled.primaryKeyHex.slice(0, 16)}`,
      label:
        params.label ??
        `Imported Vault${lockingType === "p2sh20" ? " (P2SH20)" : ""} ${compiled.primaryKeyHex.slice(0, 8)}`,
      index: -1,
      sourceMode: "imported",
      network: params.network,
      quantumSafe: true,
      hasSecret: true,
    });
    return {
      record,
      legSecrets: [{ kind: "slhdsa-128s", secretKey64: secretKey, pubkey32: publicKey, seed48 }],
      secretKey,
      seed48,
    };
  } finally {
    raw.fill(0);
  }
}

// ─── AES-256-GCM Encrypted Vault Backup (V3 with Web Crypto PBKDF2-SHA512 & LMS High-Water Marks) ───

interface SerializedLegSecretPayload {
  kind: VaultLegKind;
  external?: boolean;
  pubkeyHex?: string;
  privKeyHex?: string;
  seckeyHex?: string;
  seed48Hex?: string;
}

export interface DecryptedVaultBackupSecret {
  format: "v3";
  spec: VaultSpec;
  legSecrets: WorkerLegSecret[];
  /** Authenticated per-leg stateful LMS high-water mark (`nextQ`) embedded in v3 backups. */
  lmsMinNextQByLeg?: Record<number, number>;
  label: string;
  network: BchNetworkId;
  version: VaultProfileId;
  pubkey32Hex: string;
}

function sanitizeBackupLmsFloor(
  spec: VaultSpec,
  raw: unknown
): Record<number, number> | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Invalid lmsMinNextQByLeg structure in decrypted backup");
  }
  const out: Record<number, number> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (!/^\d+$/.test(k)) {
      throw new Error(`Invalid LMS leg index "${k}" in decrypted backup`);
    }
    const legIdx = Number(k);
    const legKind: VaultLegKind | undefined =
      legIdx < spec.legs.length
        ? spec.legs[legIdx]?.kind
        : legIdx === 2 && isUniversalHybridEscapeProfile(spec.profile)
          ? spec.escapePqKind
          : undefined;
    if (legKind !== "lms-m32-h5" && legKind !== "lms-m24-h5") {
      throw new Error(`Backup LMS counter references non-LMS leg #${legIdx}`);
    }
    const maxLeaves = LMS_PARAMS[legKind].maxLeaves;
    if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > maxLeaves) {
      throw new Error(
        `Invalid LMS counter value ${String(v)} for leg #${legIdx} (expected 0..${maxLeaves})`
      );
    }
    out[legIdx] = v;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function getSubtleCrypto(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error(
      "Web Crypto API (crypto.subtle) is unavailable in this environment (HTTPS or localhost required in browsers)"
    );
  }
  return subtle;
}

/**
 * Derive a non-extractable AES-256-GCM CryptoKey for encrypted backups/bundles via native
 * Web Crypto (`crypto.subtle`) `PBKDF2-SHA512`.
 */
async function deriveBackupAesKey(params: {
  subtle: SubtleCrypto;
  backupPassphrase: string;
  kdf: BackupKdfParams;
  usage: "encrypt" | "decrypt";
}): Promise<CryptoKey> {
  const { subtle, backupPassphrase, kdf, usage } = params;
  if (!kdf || kdf.name !== "PBKDF2") {
    throw new Error("Unsupported backup KDF (expected PBKDF2)");
  }
  if (kdf.hash !== "SHA-512") {
    throw new Error(`Unsupported backup PBKDF2 hash "${String(kdf.hash)}" (expected SHA-512)`);
  }
  if (
    !Number.isInteger(kdf.iterations) ||
    kdf.iterations < PBKDF2_MIN_ITERATIONS ||
    kdf.iterations > PBKDF2_MAX_ITERATIONS
  ) {
    throw new Error(
      `Unsupported or unsafe backup PBKDF2 iterations (${kdf.iterations}; expected ${PBKDF2_MIN_ITERATIONS}..${PBKDF2_MAX_ITERATIONS})`
    );
  }

  const salt = hexToBytes(kdf.saltHex);
  if (salt.length !== 16) {
    throw new Error(`Invalid backup KDF salt length (${salt.length} B, expected 16 B)`);
  }

  const passBytes = utf8ToBytes(backupPassphrase.normalize("NFKD"));
  const kdfSalt = concatBytes(BACKUP_KDF_DOMAIN, salt);

  try {
    const baseKey = await subtle.importKey(
      "raw",
      passBytes as Uint8Array<ArrayBuffer>,
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    return await subtle.deriveKey(
      {
        name: "PBKDF2",
        hash: "SHA-512",
        salt: kdfSalt as Uint8Array<ArrayBuffer>,
        iterations: kdf.iterations,
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      [usage]
    );
  } finally {
    passBytes.fill(0);
    kdfSalt.fill(0);
  }
}

function serializeLegSecrets(legs: WorkerLegSecret[]): SerializedLegSecretPayload[] {
  return legs.map((leg) => {
    if (leg.external) {
      return { kind: leg.kind, external: true, pubkeyHex: leg.pubkeyHex };
    }
    if (leg.kind === "secp256k1") {
      return { kind: leg.kind, privKeyHex: bytesToHex(leg.privKey32) };
    }
    if (leg.kind === "slhdsa-128s") {
      return {
        kind: leg.kind,
        seckeyHex: bytesToHex(leg.secretKey64),
        ...(leg.seed48 ? { seed48Hex: bytesToHex(leg.seed48) } : {}),
      };
    }
    if (leg.kind === "lms-m32-h5" || leg.kind === "lms-m24-h5") {
      return { kind: leg.kind, seed48Hex: bytesToHex(leg.keypair.seed48) };
    }
    return {
      kind: leg.kind,
      seckeyHex: bytesToHex(leg.secretKey1281),
      ...(leg.seed48 ? { seed48Hex: bytesToHex(leg.seed48) } : {}),
    };
  });
}

function deserializeAndValidateLegSecrets(
  spec: VaultSpec,
  payloads: SerializedLegSecretPayload[]
): WorkerLegSecret[] {
  const isUniversalEscape = Boolean(spec && isUniversalHybridEscapeProfile(spec.profile));
  const expectedPublicLegs = spec?.profile === "v7-a" ? 1 : 2;
  const expectedCount = isUniversalEscape ? expectedPublicLegs + 1 : spec?.legs?.length ?? -1;
  if (!spec || !Array.isArray(spec.legs) || payloads.length !== expectedCount) {
    throw new Error("Decrypted leg count mismatch against backup spec");
  }
  if (isUniversalEscape) {
    if (
      spec.legs.length !== expectedPublicLegs ||
      !spec.escapePkHashHex ||
      !/^[0-9a-f]{64}$/i.test(spec.escapePkHashHex)
    ) {
      throw new Error(
        `${spec.profile} backup spec must contain ${expectedPublicLegs} primary leg(s) and 32-byte escapePkHashHex`
      );
    }
  }
  const built: WorkerLegSecret[] = [];
  try {
    for (let idx = 0; idx < spec.legs.length; idx++) {
      const p = payloads[idx];
      const pubSpec = spec.legs[idx];
      if (p.kind !== pubSpec.kind) {
        throw new Error(`Decrypted leg #${idx} kind mismatch`);
      }
      if (Boolean(p.external) !== Boolean(pubSpec.external)) {
        throw new Error(`Decrypted leg #${idx} external-cosigner flag mismatch against backup spec`);
      }
      if (p.external) {
        built.push({ kind: p.kind, external: true, pubkeyHex: pubSpec.pubkeyHex });
        continue;
      }
      if (p.kind === "secp256k1") {
        const priv = hexToBytes(p.privKeyHex ?? "");
        const pub = secp256k1DerivePubkey33(priv);
        if (bytesToHex(pub) !== pubSpec.pubkeyHex) {
          priv.fill(0);
          throw new Error(`Decrypted secp256k1 leg #${idx} does not match public key`);
        }
        built.push({ kind: "secp256k1", privKey32: priv, pubkey33: pub });
      } else if (p.kind === "slhdsa-128s") {
        const sk = hexToBytes(p.seckeyHex ?? "");
        const pub = slhdsaValidateSeckey(sk);
        if (bytesToHex(pub) !== pubSpec.pubkeyHex) {
          sk.fill(0);
          throw new Error(`Decrypted SLH-DSA leg #${idx} does not match public key`);
        }
        const seed48 = p.seed48Hex ? hexToBytes(p.seed48Hex) : sk.slice(0, SLHDSA_SEED_SIZE);
        built.push({ kind: "slhdsa-128s", secretKey64: sk, pubkey32: pub, seed48 });
      } else if (p.kind === "lms-m32-h5" || p.kind === "lms-m24-h5") {
        const seed48 = hexToBytes(p.seed48Hex ?? "");
        const kp = lmsKeygenSeeded(seed48, p.kind);
        seed48.fill(0);
        if (bytesToHex(kp.publicKey) !== pubSpec.pubkeyHex) {
          kp.seed48.fill(0);
          kp.treeNodes.fill(0);
          throw new Error(`Decrypted LMS leg #${idx} does not match public key`);
        }
        built.push(
          p.kind === "lms-m32-h5"
            ? { kind: "lms-m32-h5", keypair: kp }
            : { kind: "lms-m24-h5", keypair: kp }
        );
      } else {
        // fndsa-512
        const sk = hexToBytes(p.seckeyHex ?? "");
        const pub = fndsa512DerivePublicKey(sk);
        if (bytesToHex(pub) !== pubSpec.pubkeyHex) {
          sk.fill(0);
          throw new Error(`Decrypted FN-DSA-512 leg #${idx} does not match public key`);
        }
        const seed48 = p.seed48Hex ? hexToBytes(p.seed48Hex) : undefined;
        built.push({ kind: "fndsa-512", secretKey1281: sk, pubkey897: pub, seed48 });
      }
    }

    if (isUniversalEscape) {
      const escKind: PqLegKind = spec.escapePqKind ?? "slhdsa-128s";
      const escIdx = spec.legs.length;
      const escPayload = payloads[escIdx];
      if (!escPayload || escPayload.kind !== escKind || escPayload.external) {
        throw new Error(`Decrypted ${spec.profile} escape leg #${escIdx} must be a local ${escKind} secret`);
      }
      const expectedHash = spec.escapePkHashHex!.toLowerCase();
      const isV7SingleSha = spec.profile === "v7-a" || spec.profile === "v7-b";
      if (escKind === "slhdsa-128s") {
        const sk = hexToBytes(escPayload.seckeyHex ?? "");
        const pub = slhdsaValidateSeckey(sk);
        const actualHash = bytesToHex(
          isV7SingleSha
            ? libauthSha256.hash(tagV7SlhdsaPubkey33(pub))
            : computeUniversalEscapePkHash32("slhdsa-128s", pub)
        );
        if (actualHash !== expectedHash) {
          sk.fill(0);
          throw new Error(`Decrypted ${spec.profile} escape SLH-DSA key does not match escapePkHashHex`);
        }
        const seed48 = escPayload.seed48Hex
          ? hexToBytes(escPayload.seed48Hex)
          : sk.slice(0, SLHDSA_SEED_SIZE);
        built.push({ kind: "slhdsa-128s", secretKey64: sk, pubkey32: pub, seed48 });
      } else if (escKind === "lms-m32-h5" || escKind === "lms-m24-h5") {
        const seed48 = hexToBytes(escPayload.seed48Hex ?? "");
        const kp = lmsKeygenSeeded(seed48, escKind);
        seed48.fill(0);
        if (bytesToHex(computeUniversalEscapePkHash32(escKind, kp.publicKey)) !== expectedHash) {
          kp.seed48.fill(0);
          kp.treeNodes.fill(0);
          throw new Error(`Decrypted ${spec.profile} escape LMS key does not match escapePkHashHex`);
        }
        built.push(
          escKind === "lms-m32-h5"
            ? { kind: "lms-m32-h5", keypair: kp }
            : { kind: "lms-m24-h5", keypair: kp }
        );
      } else {
        // fndsa-512
        const sk = hexToBytes(escPayload.seckeyHex ?? "");
        const pub = fndsa512DerivePublicKey(sk);
        if (bytesToHex(computeUniversalEscapePkHash32("fndsa-512", pub)) !== expectedHash) {
          sk.fill(0);
          throw new Error(`Decrypted ${spec.profile} escape FN-DSA-512 key does not match escapePkHashHex`);
        }
        const seed48 = escPayload.seed48Hex ? hexToBytes(escPayload.seed48Hex) : undefined;
        built.push({ kind: "fndsa-512", secretKey1281: sk, pubkey897: pub, seed48 });
      }
    }
    return built;
  } catch (err) {
    zeroizeLegSecrets(built);
    throw err;
  }
}

export async function encryptVaultBackup(params: {
  record: VaultRecord;
  secretKey?: Uint8Array;
  seed48?: Uint8Array;
  legSecrets?: WorkerLegSecret[];
  /** Optional stateful LMS high-water marks (`nextQ` per leg index) embedded inside Backup v3. */
  lmsMinNextQByLeg?: Record<number, number>;
  backupPassphrase: string;
}): Promise<AnyEncryptedVaultBackup> {
  if (params.backupPassphrase.trim().length < 12) {
    throw new Error("Backup encryption passphrase must be at least 12 characters");
  }
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const kdf: BackupKdfParams = {
    name: "PBKDF2",
    hash: "SHA-512",
    iterations: PBKDF2_DEFAULT_ITERATIONS,
    saltHex: bytesToHex(salt),
  };
  const subtle = getSubtleCrypto();
  const aesKey = await deriveBackupAesKey({
    subtle,
    backupPassphrase: params.backupPassphrase,
    kdf,
    usage: "encrypt",
  });

  const legSecrets =
    params.legSecrets && params.legSecrets.length > 0
      ? params.legSecrets
      : params.record.version === "v2-cashtokens" &&
          params.secretKey &&
          params.secretKey.length === SLHDSA_SECKEY_SIZE
        ? [
            {
              kind: "slhdsa-128s" as const,
              secretKey64: params.secretKey,
              pubkey32: hexToBytes(params.record.pubkey32Hex),
              ...(params.seed48 ? { seed48: params.seed48 } : {}),
            },
          ]
        : null;
  const expectedSecretCount = isUniversalHybridEscapeProfile(params.record.version)
    ? params.record.spec.legs.length + 1
    : params.record.spec.legs.length;
  if (!legSecrets || legSecrets.length !== expectedSecretCount) {
    throw new Error(
      `Missing multi-leg secrets for PQVault backup (expected ${expectedSecretCount}, got ${legSecrets?.length ?? 0})`
    );
  }
  const validatedLmsFloor = sanitizeBackupLmsFloor(params.record.spec, params.lmsMinNextQByLeg);
  const plaintext = utf8ToBytes(
    JSON.stringify({
      legs: serializeLegSecrets(legSecrets),
      pubkey32Hex: params.record.pubkey32Hex,
      ...(params.record.spec.lockingType === "p2sh20" ? { lockingType: "p2sh20" } : {}),
      ...(validatedLmsFloor ? { lmsMinNextQByLeg: validatedLmsFloor } : {}),
    })
  );
  const aad = utf8ToBytes(
    `pqvault-v3|${params.record.network}|${params.record.version}|${params.record.pubkey32Hex}`
  );
  let ctBuf: ArrayBuffer;
  try {
    ctBuf = await subtle.encrypt(
      {
        name: "AES-GCM",
        iv: iv as Uint8Array<ArrayBuffer>,
        additionalData: aad as Uint8Array<ArrayBuffer>,
      },
      aesKey,
      plaintext as Uint8Array<ArrayBuffer>
    );
  } finally {
    plaintext.fill(0);
  }

  return {
    format: "pqvault-encrypted-backup-v3",
    exportedAt: new Date().toISOString(),
    network: params.record.network,
    version: params.record.version,
    spec: params.record.spec,
    label: params.record.label,
    index: params.record.index,
    pubkey32Hex: params.record.pubkey32Hex,
    cashAddr: params.record.cashAddr,
    ...(params.record.tokenCashAddr ? { tokenCashAddr: params.record.tokenCashAddr } : {}),
    ...(validatedLmsFloor ? { hasLmsState: true } : {}),
    kdf,
    cipher: { name: "AES-256-GCM", ivHex: bytesToHex(iv) },
    ciphertextHex: bytesToHex(new Uint8Array(ctBuf)),
  };
}

export async function decryptVaultBackup(
  backup: AnyEncryptedVaultBackup,
  backupPassphrase: string
): Promise<DecryptedVaultBackupSecret> {
  if (backup.format !== "pqvault-encrypted-backup-v3") {
    throw new Error("Unsupported encrypted vault backup format");
  }
  if (!backup.cipher || backup.cipher.name !== "AES-256-GCM") {
    throw new Error("Unsupported backup cipher (expected AES-256-GCM)");
  }
  const iv = hexToBytes(backup.cipher.ivHex);
  const ciphertext = hexToBytes(backup.ciphertextHex);
  if (iv.length !== 12) {
    throw new Error(`Invalid backup AES-GCM IV length (${iv.length} B, expected 12 B)`);
  }
  if (ciphertext.length < 16) {
    throw new Error("Invalid backup ciphertext (too short for AES-GCM auth tag)");
  }

  const subtle = getSubtleCrypto();
  const aesKey = await deriveBackupAesKey({
    subtle,
    backupPassphrase,
    kdf: backup.kdf,
    usage: "decrypt",
  });

  const aad = utf8ToBytes(
    `pqvault-v3|${backup.network}|${backup.version}|${backup.pubkey32Hex}`
  );

  let ptBuf: ArrayBuffer;
  try {
    ptBuf = await subtle.decrypt(
      {
        name: "AES-GCM",
        iv: iv as Uint8Array<ArrayBuffer>,
        additionalData: aad as Uint8Array<ArrayBuffer>,
      },
      aesKey,
      ciphertext as Uint8Array<ArrayBuffer>
    );
  } catch {
    throw new Error("Wrong backup passphrase or tampered encrypted vault backup");
  }

  try {
    const parsed = JSON.parse(binToUtf8(new Uint8Array(ptBuf))) as {
      legs?: SerializedLegSecretPayload[];
      pubkey32Hex?: string;
      lockingType?: VaultLockingType;
      lmsMinNextQByLeg?: unknown;
    };
    if (!Array.isArray(parsed.legs)) throw new Error("Decrypted PQVault backup is missing legs");
    if (parsed.pubkey32Hex && parsed.pubkey32Hex !== backup.pubkey32Hex) {
      throw new Error("Backup public key metadata mismatch");
    }
    if (
      (parsed.lockingType ?? "p2sh32") !== (backup.spec.lockingType ?? "p2sh32")
    ) {
      throw new Error("Backup lockingType metadata mismatch (possible tampering)");
    }
    const lmsMinNextQByLeg = sanitizeBackupLmsFloor(backup.spec, parsed.lmsMinNextQByLeg);
    const legSecrets = deserializeAndValidateLegSecrets(backup.spec, parsed.legs);
    return {
      format: "v3",
      spec: backup.spec,
      legSecrets,
      ...(lmsMinNextQByLeg ? { lmsMinNextQByLeg } : {}),
      label: backup.label,
      network: backup.network,
      version: backup.version,
      pubkey32Hex: backup.pubkey32Hex,
    };
  } finally {
    new Uint8Array(ptBuf).fill(0);
  }
}

// ─── Multi-Vault Encrypted Bundle (v1) ───────────────────────────────────────

export interface VaultBundleEncryptInput {
  record: VaultRecord;
  secretKey?: Uint8Array;
  seed48?: Uint8Array;
  legSecrets?: WorkerLegSecret[];
  lmsMinNextQByLeg?: Record<number, number>;
}

export interface DecryptedVaultBundleEntry {
  spec: VaultSpec;
  legSecrets: WorkerLegSecret[];
  seckeyHex?: string;
  seed48Hex?: string;
  lmsMinNextQByLeg?: Record<number, number>;
  label: string;
  index: number;
  network: BchNetworkId;
  version: VaultProfileId;
  pubkey32Hex: string;
}

function buildBundleAad(
  network: BchNetworkId,
  manifest: EncryptedVaultBundleEntryMeta[]
): Uint8Array {
  const canonicalManifest = manifest
    .map((v) => `${v.version}:${v.pubkey32Hex}:${v.cashAddr}:${v.tokenCashAddr ?? ""}`)
    .join("|");
  const digest = bytesToHex(libauthSha256.hash(utf8ToBytes(canonicalManifest)));
  return utf8ToBytes(`pqvault-bundle-v1|${network}|${manifest.length}|${digest}`);
}

export async function encryptVaultBundle(params: {
  network: BchNetworkId;
  entries: VaultBundleEncryptInput[];
  backupPassphrase: string;
}): Promise<EncryptedVaultBundleV1> {
  if (params.entries.length === 0) {
    throw new Error("Select at least one unlocked vault to export in a bundle");
  }
  if (params.backupPassphrase.trim().length < 12) {
    throw new Error("Backup encryption passphrase must be at least 12 characters");
  }

  const manifest: EncryptedVaultBundleEntryMeta[] = [];
  const secretEntries: Array<{
    pubkey32Hex: string;
    version: VaultProfileId;
    label: string;
    index: number;
    spec: VaultSpec;
    legs: SerializedLegSecretPayload[];
    lmsMinNextQByLeg?: Record<number, number>;
  }> = [];

  for (const item of params.entries) {
    if (item.record.network !== params.network) {
      throw new Error(
        `Bundle network mismatch: vault "${item.record.label}" belongs to "${item.record.network}"`
      );
    }
    const legSecrets =
      item.legSecrets && item.legSecrets.length > 0
        ? item.legSecrets
        : item.record.version === "v2-cashtokens" &&
            item.secretKey &&
            item.secretKey.length === SLHDSA_SECKEY_SIZE
          ? [
              {
                kind: "slhdsa-128s" as const,
                secretKey64: item.secretKey,
                pubkey32: hexToBytes(item.record.pubkey32Hex),
                ...(item.seed48 ? { seed48: item.seed48 } : {}),
              },
            ]
          : null;
    const expectedSecretCount = isUniversalHybridEscapeProfile(item.record.version)
      ? item.record.spec.legs.length + 1
      : item.record.spec.legs.length;
    if (!legSecrets || legSecrets.length !== expectedSecretCount) {
      throw new Error(
        `Missing signing secrets for vault "${item.record.label}" (expected ${expectedSecretCount}, got ${legSecrets?.length ?? 0})`
      );
    }
    const validatedLmsFloor = sanitizeBackupLmsFloor(item.record.spec, item.lmsMinNextQByLeg);
    manifest.push({
      version: item.record.version,
      spec: item.record.spec,
      label: item.record.label,
      index: item.record.index,
      pubkey32Hex: item.record.pubkey32Hex,
      cashAddr: item.record.cashAddr,
      ...(item.record.tokenCashAddr ? { tokenCashAddr: item.record.tokenCashAddr } : {}),
      ...(validatedLmsFloor ? { hasLmsState: true } : {}),
    });
    secretEntries.push({
      pubkey32Hex: item.record.pubkey32Hex,
      version: item.record.version,
      label: item.record.label,
      index: item.record.index,
      spec: item.record.spec,
      legs: serializeLegSecrets(legSecrets),
      ...(validatedLmsFloor ? { lmsMinNextQByLeg: validatedLmsFloor } : {}),
    });
  }

  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const kdf: BackupKdfParams = {
    name: "PBKDF2",
    hash: "SHA-512",
    iterations: PBKDF2_DEFAULT_ITERATIONS,
    saltHex: bytesToHex(salt),
  };
  const subtle = getSubtleCrypto();
  const aesKey = await deriveBackupAesKey({
    subtle,
    backupPassphrase: params.backupPassphrase,
    kdf,
    usage: "encrypt",
  });

  const plaintext = utf8ToBytes(JSON.stringify({ vaults: secretEntries }));
  const aad = buildBundleAad(params.network, manifest);
  let ctBuf: ArrayBuffer;
  try {
    ctBuf = await subtle.encrypt(
      {
        name: "AES-GCM",
        iv: iv as Uint8Array<ArrayBuffer>,
        additionalData: aad as Uint8Array<ArrayBuffer>,
      },
      aesKey,
      plaintext as Uint8Array<ArrayBuffer>
    );
  } finally {
    plaintext.fill(0);
  }

  return {
    format: "pqvault-encrypted-bundle-v1",
    exportedAt: new Date().toISOString(),
    network: params.network,
    vaultCount: manifest.length,
    vaults: manifest,
    kdf,
    cipher: { name: "AES-256-GCM", ivHex: bytesToHex(iv) },
    ciphertextHex: bytesToHex(new Uint8Array(ctBuf)),
  };
}

function areVaultSpecsEqual(a: VaultSpec, b: VaultSpec): boolean {
  if (!a || !b || typeof a !== "object" || typeof b !== "object") return false;
  if (a.profile !== b.profile) return false;
  if ((a.lockingType ?? "p2sh32") !== (b.lockingType ?? "p2sh32")) return false;
  if ((a.escapePqKind ?? undefined) !== (b.escapePqKind ?? undefined)) return false;
  if ((a.escapePkHashHex ?? undefined) !== (b.escapePkHashHex ?? undefined)) return false;
  if (!Array.isArray(a.legs) || !Array.isArray(b.legs) || a.legs.length !== b.legs.length) {
    return false;
  }
  for (let i = 0; i < a.legs.length; i++) {
    const la = a.legs[i];
    const lb = b.legs[i];
    if (!la || !lb || typeof la !== "object" || typeof lb !== "object") return false;
    if (la.kind !== lb.kind) return false;
    if (la.pubkeyHex !== lb.pubkeyHex) return false;
    if (Boolean(la.external) !== Boolean(lb.external)) return false;
    if ((la.label ?? undefined) !== (lb.label ?? undefined)) return false;
  }
  return true;
}

export async function decryptVaultBundle(
  bundle: EncryptedVaultBundleV1,
  backupPassphrase: string
): Promise<DecryptedVaultBundleEntry[]> {
  if (bundle.format !== "pqvault-encrypted-bundle-v1") {
    throw new Error("Unsupported multi-vault backup bundle format");
  }
  if (!Array.isArray(bundle.vaults) || bundle.vaults.length === 0) {
    throw new Error("Multi-vault backup bundle contains no vault entries");
  }
  if (bundle.vaultCount !== bundle.vaults.length) {
    throw new Error("Multi-vault backup bundle vaultCount mismatch");
  }
  if (!bundle.cipher || bundle.cipher.name !== "AES-256-GCM") {
    throw new Error("Unsupported bundle cipher (expected AES-256-GCM)");
  }
  const iv = hexToBytes(bundle.cipher.ivHex);
  const ciphertext = hexToBytes(bundle.ciphertextHex);
  if (iv.length !== 12) throw new Error("Invalid bundle AES-GCM IV length");
  if (ciphertext.length < 16) throw new Error("Invalid bundle ciphertext");

  const subtle = getSubtleCrypto();
  const aesKey = await deriveBackupAesKey({
    subtle,
    backupPassphrase,
    kdf: bundle.kdf,
    usage: "decrypt",
  });

  const aad = buildBundleAad(bundle.network, bundle.vaults);
  let ptBuf: ArrayBuffer;
  try {
    ptBuf = await subtle.decrypt(
      {
        name: "AES-GCM",
        iv: iv as Uint8Array<ArrayBuffer>,
        additionalData: aad as Uint8Array<ArrayBuffer>,
      },
      aesKey,
      ciphertext as Uint8Array<ArrayBuffer>
    );
  } catch {
    throw new Error("Wrong backup passphrase or tampered encrypted vault bundle");
  }

  const results: DecryptedVaultBundleEntry[] = [];
  try {
    const parsed = JSON.parse(binToUtf8(new Uint8Array(ptBuf))) as {
      vaults?: Array<{
        pubkey32Hex?: string;
        version?: VaultProfileId;
        label?: string;
        index?: number;
        spec?: VaultSpec;
        legs?: SerializedLegSecretPayload[];
        lmsMinNextQByLeg?: unknown;
      }>;
    };
    if (!Array.isArray(parsed.vaults) || parsed.vaults.length !== bundle.vaults.length) {
      throw new Error("Decrypted bundle vault count mismatch");
    }

    for (let i = 0; i < bundle.vaults.length; i++) {
      const meta = bundle.vaults[i];
      const sec = parsed.vaults[i];
      if (
        !sec ||
        sec.pubkey32Hex !== meta.pubkey32Hex ||
        sec.version !== meta.version ||
        !sec.spec ||
        !Array.isArray(sec.legs)
      ) {
        throw new Error(`Decrypted bundle entry #${i + 1} metadata mismatch`);
      }
      if (!areVaultSpecsEqual(sec.spec, meta.spec)) {
        throw new Error(
          `Decrypted bundle entry #${i + 1} spec mismatch between authenticated payload and outer manifest (possible tampering)`
        );
      }
      const authSpec = sec.spec;
      const legSecrets = deserializeAndValidateLegSecrets(authSpec, sec.legs);
      const lmsMinNextQByLeg = sanitizeBackupLmsFloor(authSpec, sec.lmsMinNextQByLeg);
      const slhLeg =
        sec.version === "v2-cashtokens" &&
        legSecrets[0] &&
        !("external" in legSecrets[0]) &&
        legSecrets[0].kind === "slhdsa-128s"
          ? legSecrets[0]
          : undefined;
      const authIndex =
        typeof sec.index === "number" && Number.isInteger(sec.index)
          ? sec.index
          : typeof meta.index === "number" && Number.isInteger(meta.index)
            ? meta.index
            : -1;
      results.push({
        spec: authSpec,
        legSecrets,
        ...(slhLeg ? { seckeyHex: bytesToHex(slhLeg.secretKey64) } : {}),
        ...(slhLeg?.seed48 ? { seed48Hex: bytesToHex(slhLeg.seed48) } : {}),
        ...(lmsMinNextQByLeg ? { lmsMinNextQByLeg } : {}),
        label: sec.label || meta.label,
        index: authIndex,
        network: bundle.network,
        version: sec.version,
        pubkey32Hex: sec.pubkey32Hex,
      });
    }
    return results;
  } catch (err) {
    for (const r of results) {
      zeroizeLegSecrets(r.legSecrets);
    }
    throw err;
  } finally {
    new Uint8Array(ptBuf).fill(0);
  }
}
