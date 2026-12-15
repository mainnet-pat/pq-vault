/**
 * Pure-TypeScript Bitcoin Cash transaction builders for PQVault (`pqvault.cash`):
 *   1. `buildAndSignVaultSpend`: Universal multi-PQ & N-way hybrid BCH Script spend supporting:
 *        - `hybrid`         (Default 317B P2SH32 Universal Hybrid + Q-Day Escape `(secp256k1 AND SLH-DSA-128s) OR SLH-DSA-128s` on scheme `100'`)
 *        - `hybrid-escape`  (Universal 305-317B P2SH32 `(secp256k1 AND PQ_1) OR PQ_2` across all 4 PQ schemes)
 *        - `v2-cashtokens`  (frozen pure SLH-DSA-128s, zero secp256k1)
 *        - `shrincs-dual`   (OP_IF fast 256-bit LMS-M32-H5 / OP_ELSE stateless SLH-DSA-128s)
 *        - `lms-pure`       (pure 256-bit LMS-M32-H5)
 *        - `lms-hybrid`     (secp256k1 CS+CDS + 256-bit LMS-M32-H5)
 *        - `fndsa-pure`     (pure NIST FIPS 206 FN-DSA-512)
 *        - `fndsa-hybrid`   (secp256k1 CS+CDS + FIPS 206 FN-DSA-512)
 *        - `composite`      (arbitrary 2..8-leg N-way AND composition in 1 input)
 *      Supports plain BCH, minimal-satoshi CashTokens (with optional wallet fee sponsorship),
 *      and self-funding CashTokens. Every input is locally verified inside `@bitauth/libauth`'s
 *      official `createVirtualMachineBch2026(true)` May 2026 VM before returning!
 *   2. `buildDepositWcRequest`: Builds a WC2-BCH / Cashonize `bch_signTransaction` request.
 */

import {
  type Input,
  OpcodesBch,
  type Output,
  type TransactionBch,
  encodeDataPush,
  encodeTransactionBch,
  flattenBinArray,
  generateSigningSerializationBch,
  getDustThreshold,
  hash256,
  hashTransaction,
  isPayToPublicKeyHash,
  isPayToScriptHash20,
  isPayToScriptHash32,
  sha256 as libauthSha256,
  stringify,
} from "@bitauth/libauth";
import {
  bytesToHex,
  concatBytes,
  hexToBytes,
  randomBytes,
  reverseBytes,
  utf8ToBytes,
} from "../crypto/bytes";
import {
  SLHDSA_N,
  type SlhDsaProgressCallback,
  slhdsaSign,
  slhdsaSignMessage,
  slhdsaVerify,
  slhdsaVerifyMessage,
} from "../crypto/slhdsa128s";
import {
  bchSchnorrSign,
  bchSchnorrVerify,
  encodeHybridSchnorrCompoundSig,
  encodeUniversalHybridCompoundSig,
  encodeV7HybridCdsCompoundSig,
  secp256k1DerivePubkey33,
  secp256k1ValidatePrivkey,
} from "../crypto/schnorr";
import { LMS_PARAMS, lmsSign, lmsVerify } from "../crypto/lms";
import { fndsa512Sign, fndsa512Verify } from "../crypto/fndsa512";
import { type CashAddrPrefix, decodeAddress } from "../bch/cashaddr";
import type { FulcrumTokenData, FulcrumUtxo } from "../network/fulcrum";
import { buildVaultScriptSig } from "./script";
import {
  HYBRID_ESCAPE_HYBRID_SCRIPTSIG_BYTES,
  HYBRID_ESCAPE_SCRIPTSIG_BYTES,
  type PqLegKind,
  UNIVERSAL_PQ_SCHEME_META,
  V7_A_CLASSICAL_SCRIPTSIG_BYTES,
  V7_A_ESCAPE_FILLER_BYTES,
  V7_A_ESCAPE_SCRIPTSIG_BYTES,
  V7_AGG_LEADER_SEQUENCE,
  V7_B_ESCAPE_FILLER_BYTES,
  V7_B_ESCAPE_SCRIPTSIG_BYTES,
  V7_B_HYBRID_FILLER_BYTES,
  V7_B_HYBRID_SCRIPTSIG_BYTES,
  V7_C_CS_CDS_FILLER_BYTES,
  V7_C_CS_CDS_SCRIPTSIG_BYTES,
  V7_C_ESCAPE_FILLER_BYTES,
  V7_C_ESCAPE_SCRIPTSIG_BYTES,
  V7_FOLLOWER_SCRIPTSIG_BYTES,
  type VaultProfileId,
  type VaultSpec,
  buildP2sh32ScriptSig,
  buildUniversalCompoundPubkey,
  buildV7RouterAForSpec,
  buildV7RouterBForSpec,
  buildV7RouterCForSpec,
  buildV7SpendScriptCsCds,
  buildV7SpendScriptSighashBuilder,
  compileUniversalVault,
  computeHybMigV2Digest,
  computePqvShV5Digest,
  computeV7BranchHash,
  encodePqLegWirePubkey,
  encodeSignedNum2Bin,
  extractHybridEscapePkHashFromRedeem,
  getCanonicalHybridEscapeBuilderBytes,
  getCanonicalHybridVerifierBodyBytes,
  getCanonicalPqCdsBodyBytes,
  getCanonicalV7CsCdsSighashBytes,
  getCanonicalV7HybridCdsBytes,
  getCanonicalV7SlhdsaCdsBytes,
  isUniversalHybridEscapeProfile,
  tagV7SlhdsaPubkey33,
} from "./composite-script";
import { encodeScriptNum } from "./opcodes";
import { buildFndsa512WitnessPushes, encodeFndsa512CdsSig } from "./fndsa-script";
import type { WorkerLegSecret } from "./derivation";
import {
  type LibauthInputVmMetrics,
  type LibauthTxVerificationResult,
  evaluateInputWithLibauth,
  verifyTransactionWithLibauth,
} from "./vm";

export const DUST_LIMIT_PLAIN_SAT = 546n;
export const DEFAULT_MIN_TOKEN_SAT = 800n;
export const MAX_STANDARD_TX_SIZE = 100_000;
export const MAX_SAFE_FEE_RATE_SAT_PER_BYTE = 50;
export const DEFAULT_SEQUENCE = 0xffffffff;
export const MAX_ADDRND_ATTEMPTS = 12;
export const MAX_FNDSA_SALT_ATTEMPTS = 64;

function isStandardLockingScript(script: Uint8Array): boolean {
  return (
    isPayToPublicKeyHash(script) ||
    isPayToScriptHash20(script) ||
    isPayToScriptHash32(script)
  );
}

export type LibauthToken = NonNullable<Output["token"]>;

export function getOutputDustThreshold(output: Output): bigint {
  return getDustThreshold(output);
}

export function getMinTokenOutputSat(output: Output): bigint {
  const exact = getOutputDustThreshold(output);
  return exact > DEFAULT_MIN_TOKEN_SAT ? exact : DEFAULT_MIN_TOKEN_SAT;
}

export interface VaultSpendUtxo {
  vaultId?: string;
  txid: string;
  vout: number;
  valueSat: bigint;
  lockingScriptHex: string;
  redeemScriptHex: string;
  /** Legacy pure v2-cashtokens callers supply seckeyHex; universal callers supply legSecrets. */
  seckeyHex?: string;
  pubkey32Hex: string;
  version: VaultProfileId;
  spec?: VaultSpec;
  legSecrets?: WorkerLegSecret[];
  usesCsCds?: boolean;
  expectedScriptSigBytes?: number;
  fallbackScriptSigBytes?: number;
  inputFillerBytes?: number;
  fallbackFillerBytes?: number;
  /** For Universal secp256k1 Escape vaults: choose `"hybrid"` (CS+CDS) or `"migration-escape"` (pure PQ_2, 0 SigChecks). */
  hybridBranch?: "hybrid" | "migration-escape";
  /** For SHRINCS dual-path vaults: choose `"fast-lms"` or `"fallback-slhdsa"`. */
  shrincsBranch?: "fast-lms" | "fallback-slhdsa";
  /** For LMS / SHRINCS-fast inputs: starting monotonic `nextQ` per `legIndex`. */
  lmsStartQByLeg?: Record<number, number>;
  token?: FulcrumTokenData;
}

export interface TokenTransferSpec {
  category: string;
  ftAmount: bigint;
  sendNft: boolean;
  nftCapability?: "none" | "mutable" | "minting";
  nftCommitmentHex?: string;
}

export interface ExternalFeeSponsor {
  walletAddress: string;
  plainUtxos: FulcrumUtxo[];
}

export interface ExtraRecipientOutput {
  address: string;
  amountSat: bigint;
}

export interface VaultSpendRequest {
  utxos: VaultSpendUtxo[];
  recipientAddress: string;
  bchAmountSat: bigint;
  sendMaxBch: boolean;
  sendMinimalTokenSats?: boolean;
  /** Sweep 100% of every CashToken FT category and NFT across all inputs to `recipientAddress` (zero token change). */
  sweepAllTokens?: boolean;
  /** Internal: route exact satoshis to `changeLockingScriptHex` as a BCH-only fee-relay output for a chained multi-TX sweep. */
  feeRelayOutputSat?: bigint;
  extraRecipients?: ExtraRecipientOutput[];
  changeLockingScriptHex: string;
  feeRateSatPerByte: number;
  tokenTransfer?: TokenTransferSpec;
  opReturnText?: string;
  prefix: CashAddrPrefix;
  feeSponsor?: ExternalFeeSponsor;
}

export interface UsedLmsLeafRecord {
  vaultId: string;
  legIndex: number;
  usedQ: number;
}

export interface SignedVaultInputDetail {
  index: number;
  txid: string;
  vout: number;
  valueSat: string;
  profile: VaultProfileId;
  sighashHex: string;
  sighashType: number;
  addrndHex: string;
  attempts: number;
  signMs: number;
  slhdsaSelfVerified: boolean;
  hybridBranchUsed?: "hybrid" | "migration-escape";
  shrincsBranchUsed?: "fast-lms" | "fallback-slhdsa";
  usedLmsLeaves?: UsedLmsLeafRecord[];
  vmMetrics: LibauthInputVmMetrics;
}

export interface SignedVaultTransaction {
  txid: string;
  rawHex: string;
  sizeBytes: number;
  totalInputSat: string;
  recipientAddress: string;
  recipientSat: string;
  changeSat: string;
  feeSat: string;
  effectiveFeeRate: number;
  opReturnText?: string;
  requiresFeeSponsorSignature: boolean;
  feeSponsorWcRequest?: {
    transaction: string;
    sourceOutputs: Array<Input & Output>;
    broadcast: boolean;
    userPrompt: string;
  };
  usedLmsLeaves: UsedLmsLeafRecord[];
  inputs: SignedVaultInputDetail[];
  outputs: Array<{
    index: number;
    valueSat: string;
    lockingScriptHex: string;
    token?: FulcrumTokenData;
    isChange: boolean;
    isFeeRelay?: boolean;
    isOpReturn: boolean;
  }>;
  /** Output index (`vout`) of the BCH-only fee-relay output when `feeRelayOutputSat > 0n`. */
  feeRelayOutputIndex?: number;
  libauthVerification: LibauthTxVerificationResult;
}

export type SweepBatchMode = "single" | "disjoint-parallel" | "chained-sequential";

export interface VaultSweepBatchPlan {
  mode: SweepBatchMode;
  batches: VaultSpendUtxo[][];
  estimatedBatchBytes: number[];
  relaySatsOutByBatch: bigint[];
  totalInputsIncludingRelays: number;
}

export interface SignedVaultSweepBatch {
  mode: SweepBatchMode;
  transactions: SignedVaultTransaction[];
  totalInputCount: number;
  totalSizeBytes: number;
  totalFeeSat: string;
  totalRecipientSat: string;
  usedLmsLeaves: UsedLmsLeafRecord[];
}

export function fulcrumTokenToLibauth(td?: FulcrumTokenData): LibauthToken | undefined {
  if (!td) return undefined;
  const amount = BigInt(td.amount || "0");
  const category = hexToBytes(td.category);
  if (td.nft) {
    return {
      amount,
      category,
      nft: {
        capability: td.nft.capability,
        commitment: hexToBytes(td.nft.commitment || ""),
      },
    };
  }
  return { amount, category };
}

export function libauthTokenToFulcrum(tok?: LibauthToken): FulcrumTokenData | undefined {
  if (!tok) return undefined;
  return {
    amount: tok.amount.toString(),
    category: bytesToHex(tok.category),
    ...(tok.nft
      ? {
          nft: {
            capability: tok.nft.capability,
            commitment: bytesToHex(tok.nft.commitment),
          },
        }
      : {}),
  };
}

export function buildOpReturnScript(text: string): Uint8Array {
  const data = utf8ToBytes(text);
  if (data.length > 220) {
    throw new Error(`OP_RETURN message too long (${data.length} B > 220 B max)`);
  }
  return flattenBinArray([Uint8Array.of(OpcodesBch.OP_RETURN), encodeDataPush(data)]);
}

function estimateSingleInputScriptSigBytes(u: VaultSpendUtxo): number {
  if (isUniversalHybridEscapeProfile(u.version) && u.hybridBranch === "migration-escape") {
    if (u.fallbackScriptSigBytes && u.fallbackScriptSigBytes > 0) {
      return u.fallbackScriptSigBytes;
    }
    return HYBRID_ESCAPE_SCRIPTSIG_BYTES;
  }
  if (u.version === "shrincs-dual" && u.shrincsBranch === "fallback-slhdsa") {
    if (u.fallbackScriptSigBytes && u.fallbackScriptSigBytes > 0) {
      return u.fallbackScriptSigBytes;
    }
    return HYBRID_ESCAPE_HYBRID_SCRIPTSIG_BYTES;
  }
  if (u.expectedScriptSigBytes && u.expectedScriptSigBytes > 0) {
    return u.expectedScriptSigBytes;
  }
  const redeemLen = u.redeemScriptHex.length / 2;
  return 3 + 7856 + 3 + redeemLen;
}

function isV7AggregatingProfile(version: VaultProfileId): boolean {
  return version === "v7-a" || version === "v7-b" || version === "v7-c";
}

function estimateFollowerScriptSigBytes(leaderIdx: number): number {
  if (leaderIdx <= 16) return V7_FOLLOWER_SCRIPTSIG_BYTES; // 64 B
  if (leaderIdx <= 127) return V7_FOLLOWER_SCRIPTSIG_BYTES + 1; // 65 B
  return V7_FOLLOWER_SCRIPTSIG_BYTES + 2; // 66 B
}

function computeV7LeaderGroups(utxos: VaultSpendUtxo[]): {
  leaderByInput: Map<number, number>;
  followerCountByLeader: Map<number, number>;
} {
  const firstByLock = new Map<string, number>();
  const leaderByInput = new Map<number, number>();
  const followerCountByLeader = new Map<number, number>();
  for (let i = 0; i < utxos.length; i++) {
    const u = utxos[i];
    if (!isV7AggregatingProfile(u.version)) continue;
    const key = u.lockingScriptHex.trim().toLowerCase();
    const existing = firstByLock.get(key);
    if (existing === undefined) {
      firstByLock.set(key, i);
      leaderByInput.set(i, i);
      followerCountByLeader.set(i, 0);
    } else {
      leaderByInput.set(i, existing);
      followerCountByLeader.set(existing, (followerCountByLeader.get(existing) ?? 0) + 1);
    }
  }
  return { leaderByInput, followerCountByLeader };
}

function estimateInputScriptSigBytesInSet(utxos: VaultSpendUtxo[], index: number): number {
  const u = utxos[index];
  if (isV7AggregatingProfile(u.version)) {
    const { leaderByInput } = computeV7LeaderGroups(utxos);
    const leaderIdx = leaderByInput.get(index)!;
    if (leaderIdx !== index) {
      return estimateFollowerScriptSigBytes(leaderIdx);
    }
    if (u.version === "v7-a") {
      return u.hybridBranch === "migration-escape"
        ? V7_A_ESCAPE_SCRIPTSIG_BYTES
        : V7_A_CLASSICAL_SCRIPTSIG_BYTES;
    }
    if (u.version === "v7-b") {
      return u.hybridBranch === "migration-escape"
        ? V7_B_ESCAPE_SCRIPTSIG_BYTES
        : V7_B_HYBRID_SCRIPTSIG_BYTES;
    }
    // v7-c
    return u.hybridBranch === "migration-escape"
      ? V7_C_ESCAPE_SCRIPTSIG_BYTES
      : V7_C_CS_CDS_SCRIPTSIG_BYTES;
  }
  return estimateSingleInputScriptSigBytes(u);
}

export function estimateVaultSpendSize(
  utxos: VaultSpendUtxo[],
  outputCount: number,
  hasTokenOut: boolean,
  opReturnBytes = 0,
  externalP2pkhInputs = 0
): number {
  let size = 10;
  for (let i = 0; i < utxos.length; i++) {
    const ssigLen = estimateInputScriptSigBytesInSet(utxos, i);
    size += 32 + 4 + (ssigLen >= 253 ? 3 : 1) + ssigLen + 4;
  }
  size += externalP2pkhInputs * 189;
  size += outputCount * 45 + (hasTokenOut ? 110 : 0) + (opReturnBytes > 0 ? 12 + opReturnBytes : 0);
  return size;
}

function resolveLegSecretsForUtxo(u: VaultSpendUtxo): WorkerLegSecret[] {
  if (u.legSecrets && u.legSecrets.length > 0) return u.legSecrets;
  if (u.version === "v2-cashtokens" && u.seckeyHex) {
    return [
      {
        kind: "slhdsa-128s",
        secretKey64: hexToBytes(u.seckeyHex),
        pubkey32: hexToBytes(u.pubkey32Hex),
      },
    ];
  }
  throw new Error(`Missing signing secrets for vault input ${u.txid}:${u.vout}`);
}

function assertV7AggregationPolicy(
  tx: TransactionBch,
  sourceOutputs: Output[],
  inputIndex: number,
  sighashType: number | null = null
): void {
  const currSeq = tx.inputs[inputIndex].sequenceNumber;
  if (((currSeq >>> 24) & 0x0f) !== 0x0a) return;
  if (sighashType !== null && sighashType !== 0x61 && sighashType !== 0x41) {
    throw new Error(
      `v7 aggregating leader requires full-TX sighash (0x61 or 0x41), got 0x${sighashType.toString(16)}`
    );
  }
  const ownLockHex = bytesToHex(sourceOutputs[inputIndex].lockingBytecode);
  for (let i = 0; i < tx.inputs.length; i++) {
    if (i === inputIndex) continue;
    if (
      bytesToHex(sourceOutputs[i].lockingBytecode) === ownLockHex &&
      ((tx.inputs[i].sequenceNumber >>> 24) & 0x0f) === 0x0a
    ) {
      throw new Error(`Multiple nSequence-0xA leaders for same lockingBytecode at inputs ${inputIndex} and ${i}`);
    }
  }
}

/**
 * Enforce all CashTokens introspection safety obligations (`pqcash` `master` `readme.md`):
 *   1. No output may combine `FT > 0` with an empty-commitment immutable NFT (`capability === "none"` & `commitment === ""`).
 *   2. No transaction producing an FT-only output of category `C` may co-spend a minting NFT of category `C`.
 *   3. No transaction producing an FT-only output of category `C` may intentionally burn a mutable or
 *      empty-commitment immutable NFT of category `C`.
 *   4. No transaction producing an FT-only output of category `C` may spend a genesis outpoint (`vout === 0`, `txhash === C`).
 */
export function assertCashTokensIntrospectionSafety(
  sourceOutputs: Output[],
  outputs: Output[],
  inputs?: ReadonlyArray<{ outpointIndex: number; outpointTransactionHash: Uint8Array }>
): void {
  const ftOnlyCategories = new Set<string>();
  for (const [idx, o] of outputs.entries()) {
    if (!o.token) continue;
    if (
      o.token.amount > 0n &&
      o.token.nft &&
      o.token.nft.capability === "none" &&
      o.token.nft.commitment.length === 0
    ) {
      throw new Error(
        `Refusing to sign ambiguous output #${idx} (FT + empty-commitment immutable NFT); split into separate outputs.`
      );
    }
    if (o.token.amount > 0n && !o.token.nft) {
      ftOnlyCategories.add(bytesToHex(o.token.category));
    }
  }

  for (const catHex of ftOnlyCategories) {
    let inMinting = 0;
    let inMutable = 0;
    const inImmCounts = new Map<string, number>();
    const outImmCounts = new Map<string, number>();

    for (const src of sourceOutputs) {
      if (!src.token || !src.token.nft) continue;
      if (bytesToHex(src.token.category) !== catHex) continue;
      const { capability, commitment } = src.token.nft;
      if (capability === "minting") {
        inMinting += 1;
      } else if (capability === "mutable") {
        inMutable += 1;
      } else if (capability === "none") {
        const key = bytesToHex(commitment);
        inImmCounts.set(key, (inImmCounts.get(key) ?? 0) + 1);
      }
    }

    if (inMinting > 0) {
      throw new Error(
        `Refusing to sign introspection/escape spend: co-spending a minting NFT of category ${catHex} with an FT-only output of the same category permits CashTokens malleability. Spend the minting NFT in a separate transaction.`
      );
    }

    if (inputs) {
      for (const inp of inputs) {
        if (inp.outpointIndex === 0 && bytesToHex(inp.outpointTransactionHash) === catHex) {
          throw new Error(
            `Refusing to sign introspection/escape spend: spending genesis outpoint (vout 0, txid ${catHex}) alongside an FT-only output of category ${catHex} permits CashTokens malleability.`
          );
        }
      }
    }

    let outMutable = 0;

    for (const o of outputs) {
      if (!o.token || !o.token.nft) continue;
      if (bytesToHex(o.token.category) !== catHex) continue;
      const { capability, commitment } = o.token.nft;
      if (capability === "mutable") {
        outMutable += 1;
      } else if (capability === "none") {
        const key = bytesToHex(commitment);
        outImmCounts.set(key, (outImmCounts.get(key) ?? 0) + 1);
      }
    }

    if ((inImmCounts.get("") ?? 0) > (outImmCounts.get("") ?? 0)) {
      throw new Error(
        `Refusing to sign introspection/escape spend: burning a mutable or empty-commitment immutable NFT of category ${catHex} alongside an FT-only output of the same category permits CashTokens malleability. Preserve the NFT in an explicit output or burn it in a separate transaction.`
      );
    }

    const allComms = new Set([...inImmCounts.keys(), ...outImmCounts.keys()]);
    let newlyMintedImmutables = 0;
    for (const k of allComms) {
      newlyMintedImmutables += Math.max(0, (outImmCounts.get(k) ?? 0) - (inImmCounts.get(k) ?? 0));
    }
    if (inMutable - outMutable > newlyMintedImmutables) {
      throw new Error(
        `Refusing to sign introspection/escape spend: burning a mutable or empty-commitment immutable NFT of category ${catHex} alongside an FT-only output of the same category permits CashTokens malleability. Preserve the NFT in an explicit output or burn it in a separate transaction.`
      );
    }
  }
}

function getRawPubkeyFromPqSecret(
  sec: Extract<WorkerLegSecret, { kind: PqLegKind }>
): Uint8Array {
  switch (sec.kind) {
    case "slhdsa-128s":
      return sec.pubkey32;
    case "lms-m32-h5":
    case "lms-m24-h5":
      return sec.keypair.publicKey;
    case "fndsa-512":
      return sec.pubkey897;
  }
}

const NFT_CAP_PRIORITY: Record<"minting" | "mutable" | "none", number> = {
  minting: 0,
  mutable: 1,
  none: 2,
};

/**
 * Build introspection-safe consolidated recipient token outputs sweeping 100% of all FTs and NFTs
 * across `inputTokenUtxos` with zero token change.
 * Pairs category FT onto the highest-priority non-ambiguous NFT (`minting` -> `mutable` -> non-empty
 * `none`) so minting NFTs + FT never produce a same-category FT-only output, while keeping
 * empty-commitment immutable NFTs strictly separated from FT (`amount: 0n`).
 */
export function buildSweepRecipientTokenOutputs(
  inputTokenUtxos: Array<{ token?: FulcrumTokenData }>
): LibauthToken[] {
  const ftByCat = new Map<string, bigint>();
  const nftsByCat = new Map<
    string,
    Array<{ capability: "none" | "mutable" | "minting"; commitment: string }>
  >();
  const allCats = new Set<string>();

  for (const u of inputTokenUtxos) {
    const td = u.token;
    if (!td) continue;
    const cat = td.category.trim().toLowerCase();
    allCats.add(cat);
    const amt = BigInt(td.amount || "0");
    if (amt > 0n) ftByCat.set(cat, (ftByCat.get(cat) ?? 0n) + amt);
    if (td.nft) {
      const list = nftsByCat.get(cat) ?? [];
      list.push({
        capability: td.nft.capability,
        commitment: (td.nft.commitment || "").trim().toLowerCase(),
      });
      nftsByCat.set(cat, list);
    }
  }

  const out: LibauthToken[] = [];
  for (const cat of Array.from(allCats).sort()) {
    let ftAmt = ftByCat.get(cat) ?? 0n;
    const nfts = (nftsByCat.get(cat) ?? []).sort((a, b) => {
      const pa = NFT_CAP_PRIORITY[a.capability];
      const pb = NFT_CAP_PRIORITY[b.capability];
      if (pa !== pb) return pa - pb;
      const aEmpty = a.capability === "none" && a.commitment.length === 0 ? 1 : 0;
      const bEmpty = b.capability === "none" && b.commitment.length === 0 ? 1 : 0;
      if (aEmpty !== bEmpty) return aEmpty - bEmpty;
      return a.commitment.localeCompare(b.commitment);
    });

    for (let i = 0; i < nfts.length; i++) {
      const nft = nfts[i];
      const isEmptyImm = nft.capability === "none" && nft.commitment.length === 0;
      const pairedFt = i === 0 && ftAmt > 0n && !isEmptyImm ? ftAmt : 0n;
      if (pairedFt > 0n) ftAmt = 0n;
      out.push({
        amount: pairedFt,
        category: hexToBytes(cat),
        nft: {
          capability: nft.capability,
          commitment: hexToBytes(nft.commitment),
        },
      });
    }

    if (ftAmt > 0n) {
      out.push({
        amount: ftAmt,
        category: hexToBytes(cat),
      });
    }
  }
  return out;
}

export function buildAndSignVaultSpend(
  req: VaultSpendRequest,
  onProgress?: SlhDsaProgressCallback
): SignedVaultTransaction {
  if (req.utxos.length === 0) {
    throw new Error("Select at least one vault UTXO to spend");
  }

  // Reject duplicate UTXO outpoints to prevent double-counting input balances
  const seenOutpoints = new Set<string>();
  for (const u of req.utxos) {
    if (u.valueSat <= 0n) {
      throw new Error(`Invalid vault UTXO valueSat (${u.valueSat}) on ${u.txid}:${u.vout}`);
    }
    const key = `${u.txid.trim().toLowerCase()}:${u.vout}`;
    if (seenOutpoints.has(key)) {
      throw new Error(`Duplicate vault UTXO input detected: ${key}`);
    }
    seenOutpoints.add(key);
  }

  if (!Number.isFinite(req.feeRateSatPerByte) || req.feeRateSatPerByte <= 0) {
    throw new Error(`Invalid fee rate: ${req.feeRateSatPerByte}`);
  }
  if (req.feeRateSatPerByte > MAX_SAFE_FEE_RATE_SAT_PER_BYTE) {
    throw new Error(
      `Fee rate ${req.feeRateSatPerByte} sat/B exceeds safety cap (${MAX_SAFE_FEE_RATE_SAT_PER_BYTE} sat/B) to prevent accidental fee drain`
    );
  }

  const recipient = decodeAddress(req.recipientAddress, req.prefix);
  const decodedExtraRecipients = (req.extraRecipients ?? []).map((er, idx) => {
    const dec = decodeAddress(er.address, req.prefix);
    const dust = getOutputDustThreshold({
      lockingBytecode: dec.lockingScript,
      valueSatoshis: 0n,
    });
    if (er.amountSat < dust) {
      throw new Error(
        `Extra recipient #${idx + 2} amount (${er.amountSat} sats) is below dust limit (${dust} sats)`
      );
    }
    return { decoded: dec, amountSat: er.amountSat };
  });
  const extraRecipientsTotalSat = decodedExtraRecipients.reduce((s, r) => s + r.amountSat, 0n);

  const changeLockingScript = hexToBytes(req.changeLockingScriptHex);
  if (!isStandardLockingScript(changeLockingScript)) {
    throw new Error("Invalid change locking script (expected standard P2PKH, P2SH20, or P2SH32)");
  }
  const feeRate = Math.max(1.05, req.feeRateSatPerByte);

  // Guard against trapping change inside an exhausted stateful LMS vault (branch-aware!)
  const exhaustedLmsLockingHexes = new Set<string>();
  {
    const plannedLmsCursor = new Map<string, number>();
    for (const u of req.utxos) {
      const legs = resolveLegSecretsForUtxo(u);
      const activeIndices: number[] = [];
      let hasStatelessAlternateBranch = false;

      if (u.version === "shrincs-dual") {
        if ((u.shrincsBranch ?? "fast-lms") === "fast-lms") {
          activeIndices.push(1);
        }
        hasStatelessAlternateBranch = true;
      } else if (isUniversalHybridEscapeProfile(u.version)) {
        const branch = u.hybridBranch ?? "hybrid";
        const activeIdx = u.version === "v7-a" ? (branch === "hybrid" ? 0 : 1) : branch === "hybrid" ? 1 : 2;
        const altIdx = u.version === "v7-a" ? (branch === "hybrid" ? 1 : 0) : branch === "hybrid" ? 2 : 1;
        activeIndices.push(activeIdx);
        const altLeg = legs[altIdx];
        hasStatelessAlternateBranch = Boolean(
          altLeg &&
            !("external" in altLeg) &&
            altLeg.kind !== "lms-m32-h5" &&
            altLeg.kind !== "lms-m24-h5"
        );
      } else {
        for (let legIdx = 0; legIdx < legs.length; legIdx++) {
          activeIndices.push(legIdx);
        }
      }

      for (const legIdx of activeIndices) {
        const leg = legs[legIdx];
        if (leg && !("external" in leg) && (leg.kind === "lms-m32-h5" || leg.kind === "lms-m24-h5")) {
          const k = `${u.vaultId ?? u.pubkey32Hex}:${legIdx}`;
          const q = plannedLmsCursor.get(k) ?? (u.lmsStartQByLeg?.[legIdx] ?? 0);
          const maxLeaves = LMS_PARAMS[leg.kind].maxLeaves;
          if (q >= maxLeaves) {
            throw new Error(
              `Stateful ${leg.kind.toUpperCase()} vault leg #${legIdx} has no remaining leaves (q=${q}/${maxLeaves})`
            );
          }
          plannedLmsCursor.set(k, q + 1);
          if (!hasStatelessAlternateBranch && q + 1 >= maxLeaves) {
            exhaustedLmsLockingHexes.add(u.lockingScriptHex.trim().toLowerCase());
          }
        }
      }
    }
  }

  const inputTokenUtxos = req.utxos.filter((u) => u.token);

  // Ambiguous output defense-in-depth (required for introspection-based non-CS+CDS inputs)
  const anyPureIntrospection = req.utxos.some(
    (u) =>
      u.usesCsCds === false ||
      (isUniversalHybridEscapeProfile(u.version) && u.hybridBranch === "migration-escape") ||
      (u.version === "v7-c" && u.hybridBranch === "migration-escape") ||
      u.version === "v2-cashtokens" ||
      u.version === "lms-pure" ||
      u.version === "fndsa-pure" ||
      (u.version === "composite" && !u.spec?.legs.some((l) => l.kind === "secp256k1"))
  );

  const recipientTokenOutputs: LibauthToken[] = [];
  const remainingTokens: LibauthToken[] = [];

  if (req.sweepAllTokens) {
    const swept = buildSweepRecipientTokenOutputs(inputTokenUtxos);
    recipientTokenOutputs.push(...swept);
  } else {
    if (req.tokenTransfer) {
      const t = req.tokenTransfer;
      const catHex = t.category.trim().toLowerCase();
      const cat = hexToBytes(catHex);
      const comm = hexToBytes((t.nftCommitmentHex ?? "").trim());
      const cap = t.nftCapability ?? "none";
      const isAmbiguousOutputCombo =
        anyPureIntrospection &&
        t.sendNft &&
        t.ftAmount > 0n &&
        cap === "none" &&
        comm.length === 0;
      if (isAmbiguousOutputCombo) {
        recipientTokenOutputs.push({ amount: t.ftAmount, category: cat });
        recipientTokenOutputs.push({
          amount: 0n,
          category: cat,
          nft: { capability: "none", commitment: comm },
        });
      } else if (t.sendNft) {
        recipientTokenOutputs.push({
          amount: t.ftAmount,
          category: cat,
          nft: { capability: cap, commitment: comm },
        });
      } else if (t.ftAmount > 0n) {
        recipientTokenOutputs.push({ amount: t.ftAmount, category: cat });
      }
    }

    if (inputTokenUtxos.length > 0 || req.tokenTransfer) {
      const ftByCat = new Map<string, bigint>();
      const nftsByCat = new Map<
        string,
        Array<{ capability: "none" | "mutable" | "minting"; commitment: string }>
      >();
      for (const u of inputTokenUtxos) {
        const td = u.token!;
        const cat = td.category.trim().toLowerCase();
        const amt = BigInt(td.amount || "0");
        if (amt > 0n) ftByCat.set(cat, (ftByCat.get(cat) ?? 0n) + amt);
        if (td.nft) {
          const list = nftsByCat.get(cat) ?? [];
          list.push({
            capability: td.nft.capability,
            commitment: (td.nft.commitment || "").trim().toLowerCase(),
          });
          nftsByCat.set(cat, list);
        }
      }

      if (req.tokenTransfer) {
        const cat = req.tokenTransfer.category.trim().toLowerCase();
        const availFt = ftByCat.get(cat) ?? 0n;
        if (req.tokenTransfer.ftAmount < 0n) {
          throw new Error("Negative fungible token amount is not permitted");
        }
        if (req.tokenTransfer.ftAmount > availFt) {
          throw new Error(
            `Insufficient fungible token balance (${availFt} < ${req.tokenTransfer.ftAmount})`
          );
        }
        if (req.tokenTransfer.ftAmount > 0n) {
          const left = availFt - req.tokenTransfer.ftAmount;
          if (left > 0n) ftByCat.set(cat, left);
          else ftByCat.delete(cat);
        }
        if (req.tokenTransfer.sendNft) {
          const list = nftsByCat.get(cat) ?? [];
          const targetCap = req.tokenTransfer.nftCapability ?? "none";
          const targetComm = (req.tokenTransfer.nftCommitmentHex ?? "").trim().toLowerCase();
          let matchIdx = list.findIndex(
            (item) => item.capability === targetCap && item.commitment === targetComm
          );
          if (matchIdx === -1 && targetCap !== "none") {
            matchIdx = list.findIndex((item) => item.capability === targetCap);
          }
          if (matchIdx === -1) {
            throw new Error(
              `No matching NFT (capability=${targetCap}, commitment=${targetComm || "<empty>"}) of selected category present in selected vault UTXOs`
            );
          }
          list.splice(matchIdx, 1);
          if (list.length === 0) nftsByCat.delete(cat);
        }
      }

      for (const [cat, nfts] of nftsByCat.entries()) {
        for (let i = 0; i < nfts.length; i++) {
          const isAmbiguousImmutableEmptyNft =
            anyPureIntrospection &&
            nfts[i].capability === "none" &&
            nfts[i].commitment.length === 0;
          const ftAmt = !isAmbiguousImmutableEmptyNft ? (ftByCat.get(cat) ?? 0n) : 0n;
          if (ftAmt > 0n) ftByCat.delete(cat);
          remainingTokens.push({
            amount: ftAmt,
            category: hexToBytes(cat),
            nft: {
              capability: nfts[i].capability,
              commitment: hexToBytes(nfts[i].commitment),
            },
          });
        }
      }
      for (const [cat, amt] of ftByCat.entries()) {
        if (amt > 0n) remainingTokens.push({ amount: amt, category: hexToBytes(cat) });
      }
    }
  }

  const recipientToken: LibauthToken | undefined = recipientTokenOutputs[0];
  const extraRecipientTokens: LibauthToken[] = recipientTokenOutputs.slice(1);

  // Strictly block sending CashTokens to non-token-aware addresses (q.../p.../Base58) to prevent burning
  if (recipientTokenOutputs.length > 0 && !recipient.tokenAware) {
    throw new Error(
      "Refusing to send CashTokens to a non-token-aware address (q…/p…/Legacy). Use a CashTokens-aware address (z… or r…) so tokens are not burned."
    );
  }

  const opReturnScript =
    req.opReturnText && req.opReturnText.trim().length > 0
      ? buildOpReturnScript(req.opReturnText.trim())
      : undefined;

  const recipientTemplate: Output = {
    lockingBytecode: recipient.lockingScript,
    valueSatoshis: 0n,
    ...(recipientToken ? { token: recipientToken } : {}),
  };
  const recipientDust = getOutputDustThreshold(recipientTemplate);
  const recipientMinimalSat = recipientToken
    ? getMinTokenOutputSat(recipientTemplate)
    : recipientDust;
  const extraRecipientTokenDusts = extraRecipientTokens.map((tok) =>
    getMinTokenOutputSat({
      lockingBytecode: recipient.lockingScript,
      valueSatoshis: 0n,
      token: tok,
    })
  );
  const extraRecipientTokensMinTotal = extraRecipientTokenDusts.reduce((a, b) => a + b, 0n);
  const tokenChangeDusts = remainingTokens.map((tok) =>
    getMinTokenOutputSat({
      lockingBytecode: changeLockingScript,
      valueSatoshis: 0n,
      token: tok,
    })
  );
  const tokenChangeMinTotal = tokenChangeDusts.reduce((a, b) => a + b, 0n);
  const plainChangeDust = getOutputDustThreshold({
    lockingBytecode: changeLockingScript,
    valueSatoshis: 0n,
  });
  const feeRelaySat =
    req.feeRelayOutputSat && req.feeRelayOutputSat > 0n ? req.feeRelayOutputSat : 0n;
  if (feeRelaySat > 0n && feeRelaySat < plainChangeDust) {
    throw new Error(
      `Fee-relay output (${feeRelaySat} sats) is below dust limit (${plainChangeDust} sats)`
    );
  }

  const vaultInputSat = req.utxos.reduce((acc, u) => acc + u.valueSat, 0n);

  // Never allow a custom withdrawal amount larger than the vault's own BCH to silently pull principal from a fee-sponsor wallet
  if (extraRecipientsTotalSat > vaultInputSat) {
    throw new Error(
      `Extra recipient amounts (${extraRecipientsTotalSat} sats) exceed selected vault UTXOs (${vaultInputSat} sats)`
    );
  }
  if (!req.sendMaxBch && !req.sendMinimalTokenSats && req.bchAmountSat + extraRecipientsTotalSat > vaultInputSat) {
    throw new Error(
      `Requested BCH amount (${req.bchAmountSat + extraRecipientsTotalSat} sats) exceeds selected vault UTXOs (${vaultInputSat} sats)`
    );
  }

  const estOutCountBase =
    1 +
    extraRecipientTokens.length +
    decodedExtraRecipients.length +
    (feeRelaySat > 0n ? 1 : 0) +
    Math.max(remainingTokens.length, req.sendMaxBch ? 0 : 1) +
    (opReturnScript ? 1 : 0);
  const baseFeeEst = BigInt(
    Math.ceil(
      estimateVaultSpendSize(
        req.utxos,
        estOutCountBase,
        Boolean(recipientTokenOutputs.length > 0 || remainingTokens.length > 0),
        opReturnScript?.length ?? 0,
        0
      ) * feeRate
    )
  );

  const desiredRecipientFloor =
    (req.sendMinimalTokenSats
      ? recipientMinimalSat
      : req.sendMaxBch
        ? recipientDust
        : req.bchAmountSat > recipientDust
          ? req.bchAmountSat
          : recipientDust) +
    extraRecipientTokensMinTotal +
    extraRecipientsTotalSat +
    feeRelaySat;

  const sponsorUtxos: FulcrumUtxo[] = [];
  let sponsorLockingScript: Uint8Array | null = null;
  let sponsorChangeDust = DUST_LIMIT_PLAIN_SAT;

  if (req.feeSponsor && req.feeSponsor.plainUtxos.length > 0) {
    const sponsorDec = decodeAddress(req.feeSponsor.walletAddress, req.prefix);
    sponsorLockingScript = sponsorDec.lockingScript;
    sponsorChangeDust = getOutputDustThreshold({
      lockingBytecode: sponsorLockingScript,
      valueSatoshis: 0n,
    });
    const seenSponsor = new Set<string>();
    const candidates = req.feeSponsor.plainUtxos
      .filter((u) => {
        if (u.token_data || u.value <= 0) return false;
        const k = `${u.tx_hash.trim().toLowerCase()}:${u.tx_pos}`;
        if (seenSponsor.has(k) || seenOutpoints.has(k)) return false;
        seenSponsor.add(k);
        return true;
      })
      .sort((a, b) => b.value - a.value);

    // Sponsor covers miner fee (and any minimal dust shortfall on token UTXOs), NOT excess principal
    const vaultShortfall =
      desiredRecipientFloor + tokenChangeMinTotal > vaultInputSat
        ? desiredRecipientFloor + tokenChangeMinTotal - vaultInputSat
        : 0n;

    let sponsorSat = 0n;
    for (const u of candidates) {
      sponsorUtxos.push(u);
      sponsorSat += BigInt(u.value);
      const feeWithSponsor = BigInt(
        Math.ceil(
          estimateVaultSpendSize(
            req.utxos,
            estOutCountBase + 1,
            Boolean(recipientToken || remainingTokens.length > 0),
            opReturnScript?.length ?? 0,
            sponsorUtxos.length
          ) * feeRate
        )
      );
      if (sponsorSat >= vaultShortfall + feeWithSponsor + 500n) {
        break;
      }
    }
  }

  const sponsorTotalSat = sponsorUtxos.reduce((s, u) => s + BigInt(u.value), 0n);
  const totalInputSat = vaultInputSat + sponsorTotalSat;

  const buildOutputs = (
    feeSat: bigint
  ): {
    outputs: Output[];
    recipientSat: bigint;
    changeSat: bigint;
    feeRelayOutputIndex?: number;
  } => {
    let recipientSat: bigint;
    let vaultBchChangeSat = 0n;
    let sponsorBchChangeSat = 0n;

    const reservedNonPrimarySat =
      extraRecipientTokensMinTotal + tokenChangeMinTotal + extraRecipientsTotalSat + feeRelaySat;

    if (sponsorUtxos.length > 0 && sponsorLockingScript) {
      if (req.sendMinimalTokenSats) {
        recipientSat = recipientMinimalSat;
      } else if (req.sendMaxBch) {
        recipientSat =
          vaultInputSat > reservedNonPrimarySat + recipientDust
            ? vaultInputSat - reservedNonPrimarySat
            : recipientMinimalSat;
        if (recipientSat < recipientDust) recipientSat = recipientDust;
      } else {
        recipientSat = req.bchAmountSat;
        if (recipientSat < recipientDust) {
          throw new Error(
            `Recipient amount (${recipientSat} sats) is below exact dust limit (${recipientDust} sats)`
          );
        }
      }

      // Separate PQ vault excess from classical hot-wallet sponsor change so vault BCH is NEVER downgraded to hot wallet!
      const vaultOutNeeds = recipientSat + reservedNonPrimarySat;
      const vaultExcess = vaultInputSat > vaultOutNeeds ? vaultInputSat - vaultOutNeeds : 0n;
      const vaultShortfall = vaultOutNeeds > vaultInputSat ? vaultOutNeeds - vaultInputSat : 0n;

      if (remainingTokens.length > 0 && vaultExcess > 0n) {
        vaultBchChangeSat = vaultExcess;
      } else if (vaultExcess >= plainChangeDust) {
        vaultBchChangeSat = vaultExcess;
      } else {
        vaultBchChangeSat = 0n;
      }

      const sponsorContributionNeeded = vaultShortfall + feeSat - (vaultExcess - vaultBchChangeSat);
      const sponsorLeftover = sponsorTotalSat - sponsorContributionNeeded;
      if (sponsorLeftover < 0n) {
        throw new Error(
          `Insufficient BCH even with fee sponsor: need ${recipientSat + reservedNonPrimarySat + vaultBchChangeSat + feeSat} sats, have ${totalInputSat} sats`
        );
      }
      sponsorBchChangeSat = sponsorLeftover >= sponsorChangeDust ? sponsorLeftover : 0n;
    } else {
      if (req.sendMinimalTokenSats) {
        recipientSat = recipientMinimalSat;
        const leftover = totalInputSat - recipientSat - feeSat - reservedNonPrimarySat;
        if (leftover < 0n) {
          throw new Error(
            `Insufficient vault BCH (${totalInputSat} sats) for fee (${feeSat} sats) + outputs (${recipientSat + reservedNonPrimarySat} sats). Deposit BCH or enable wallet fee sponsorship.`
          );
        }
        vaultBchChangeSat =
          remainingTokens.length > 0
            ? leftover
            : leftover >= plainChangeDust
              ? leftover
              : 0n;
      } else if (req.sendMaxBch) {
        recipientSat = totalInputSat - feeSat - reservedNonPrimarySat;
        if (recipientSat < recipientDust) {
          throw new Error(
            `Insufficient vault BCH (${totalInputSat} sats) to cover fee (${feeSat} sats) and outputs (${recipientDust + reservedNonPrimarySat} sats). Deposit BCH or enable wallet fee sponsorship.`
          );
        }
        vaultBchChangeSat = 0n;
      } else {
        recipientSat = req.bchAmountSat;
        if (recipientSat < recipientDust) {
          throw new Error(
            `Recipient amount (${recipientSat} sats) is below exact BCH dust threshold (${recipientDust} sats)`
          );
        }
        const leftover = totalInputSat - recipientSat - feeSat - reservedNonPrimarySat;
        if (leftover < 0n) {
          throw new Error(
            `Insufficient vault BCH: need ${recipientSat + feeSat + reservedNonPrimarySat} sats, have ${totalInputSat} sats`
          );
        }
        vaultBchChangeSat =
          remainingTokens.length > 0
            ? leftover
            : leftover >= plainChangeDust
              ? leftover
              : 0n;
      }
    }

    // Never send BCH, CashTokens change, or a fee-relay output back into a non-SHRINCS stateful LMS vault whose final leaf is being consumed!
    const changeLockHexLower = req.changeLockingScriptHex.trim().toLowerCase();
    const hasVaultChange = remainingTokens.length > 0 || vaultBchChangeSat > 0n || feeRelaySat > 0n;
    if (hasVaultChange && exhaustedLmsLockingHexes.has(changeLockHexLower)) {
      throw new Error(
        "Refusing to route BCH or CashTokens change back into an exhausted stateful LMS vault (final leaf 31/32). Sweep 100% of BCH and tokens or route change to a fresh vault address."
      );
    }

    const outputs: Output[] = [
      {
        lockingBytecode: recipient.lockingScript,
        valueSatoshis: recipientSat,
        ...(recipientToken ? { token: recipientToken } : {}),
      },
    ];
    for (let i = 0; i < extraRecipientTokens.length; i++) {
      outputs.push({
        lockingBytecode: recipient.lockingScript,
        valueSatoshis: extraRecipientTokenDusts[i],
        token: extraRecipientTokens[i],
      });
    }
    for (const er of decodedExtraRecipients) {
      outputs.push({
        lockingBytecode: er.decoded.lockingScript,
        valueSatoshis: er.amountSat,
      });
    }
    for (let i = 0; i < remainingTokens.length; i++) {
      const extraBch = i === 0 ? vaultBchChangeSat : 0n;
      outputs.push({
        lockingBytecode: changeLockingScript,
        valueSatoshis: tokenChangeDusts[i] + extraBch,
        token: remainingTokens[i],
      });
    }
    if (remainingTokens.length === 0 && vaultBchChangeSat >= plainChangeDust) {
      outputs.push({
        lockingBytecode: changeLockingScript,
        valueSatoshis: vaultBchChangeSat,
      });
    }
    let feeRelayOutputIndex: number | undefined;
    if (feeRelaySat > 0n) {
      feeRelayOutputIndex = outputs.length;
      outputs.push({
        lockingBytecode: changeLockingScript,
        valueSatoshis: feeRelaySat,
      });
    }
    if (sponsorLockingScript && sponsorBchChangeSat >= sponsorChangeDust) {
      outputs.push({
        lockingBytecode: sponsorLockingScript,
        valueSatoshis: sponsorBchChangeSat,
      });
    }
    if (opReturnScript) {
      outputs.push({
        lockingBytecode: opReturnScript,
        valueSatoshis: 0n,
      });
    }

    return {
      outputs,
      recipientSat: recipientSat + extraRecipientTokensMinTotal + extraRecipientsTotalSat,
      changeSat: vaultBchChangeSat + sponsorBchChangeSat + tokenChangeMinTotal + feeRelaySat,
      feeRelayOutputIndex,
    };
  };

  const dummySponsorScriptSig = new Uint8Array(148);
  const dummyInputs: Input[] = [
    ...req.utxos.map((u, idx) => ({
      outpointIndex: u.vout,
      outpointTransactionHash: hexToBytes(u.txid),
      sequenceNumber: DEFAULT_SEQUENCE,
      unlockingBytecode: new Uint8Array(estimateInputScriptSigBytesInSet(req.utxos, idx)),
    })),
    ...sponsorUtxos.map((u) => ({
      outpointIndex: u.tx_pos,
      outpointTransactionHash: hexToBytes(u.tx_hash),
      sequenceNumber: DEFAULT_SEQUENCE,
      unlockingBytecode: dummySponsorScriptSig,
    })),
  ];

  const measureTxSize = (outputs: Output[]): number =>
    encodeTransactionBch({
      version: 2,
      inputs: dummyInputs,
      outputs,
      locktime: 0,
    }).length;

  let feeSat = BigInt(
    Math.ceil(
      estimateVaultSpendSize(
        req.utxos,
        estOutCountBase + (sponsorUtxos.length > 0 ? 1 : 0),
        Boolean(recipientTokenOutputs.length > 0 || remainingTokens.length > 0),
        opReturnScript?.length ?? 0,
        sponsorUtxos.length
      ) * feeRate
    )
  );

  let built = buildOutputs(feeSat);
  let exactSize = measureTxSize(built.outputs);
  const seenMeasuredFees = new Set<bigint>();
  let settled = false;

  for (let iter = 0; iter < 4; iter++) {
    exactSize = measureTxSize(built.outputs);
    if (exactSize > MAX_STANDARD_TX_SIZE) {
      throw new Error(`Transaction size (${exactSize} B) exceeds 100,000 B standard limit`);
    }
    const nextFee = BigInt(Math.ceil(exactSize * feeRate));
    if (nextFee === feeSat) {
      settled = true;
      break;
    }
    if (seenMeasuredFees.has(nextFee)) {
      const settledFee = nextFee > feeSat ? nextFee : feeSat;
      feeSat = settledFee;
      built = buildOutputs(feeSat);
      exactSize = measureTxSize(built.outputs);
      if (exactSize > MAX_STANDARD_TX_SIZE) {
        throw new Error(`Transaction size (${exactSize} B) exceeds 100,000 B standard limit`);
      }
      settled = true;
      break;
    }
    seenMeasuredFees.add(nextFee);
    feeSat = nextFee;
    built = buildOutputs(feeSat);
  }

  if (!settled) {
    exactSize = measureTxSize(built.outputs);
    if (exactSize > MAX_STANDARD_TX_SIZE) {
      throw new Error(`Transaction size (${exactSize} B) exceeds 100,000 B standard limit`);
    }
    const finalRequiredFee = BigInt(Math.ceil(exactSize * feeRate));
    const settledFee = finalRequiredFee > feeSat ? finalRequiredFee : feeSat;
    if (settledFee !== feeSat) {
      feeSat = settledFee;
      built = buildOutputs(feeSat);
      exactSize = measureTxSize(built.outputs);
      if (exactSize > MAX_STANDARD_TX_SIZE) {
        throw new Error(`Transaction size (${exactSize} B) exceeds 100,000 B standard limit`);
      }
    }
  }

  const sourceOutputs: Output[] = [
    ...req.utxos.map((u) => ({
      lockingBytecode: hexToBytes(u.lockingScriptHex),
      valueSatoshis: u.valueSat,
      ...(u.token ? { token: fulcrumTokenToLibauth(u.token) } : {}),
    })),
    ...sponsorUtxos.map((u) => ({
      lockingBytecode: sponsorLockingScript!,
      valueSatoshis: BigInt(u.value),
    })),
  ];

  const { leaderByInput: v7LeaderByInput, followerCountByLeader: v7FollowerCountByLeader } =
    computeV7LeaderGroups(req.utxos);

  const tx: TransactionBch = {
    version: 2,
    inputs: [
      ...req.utxos.map((u, idx) => {
        const isAggV7Leader =
          isV7AggregatingProfile(u.version) &&
          v7LeaderByInput.get(idx) === idx &&
          (v7FollowerCountByLeader.get(idx) ?? 0) > 0;
        return {
          outpointIndex: u.vout,
          outpointTransactionHash: hexToBytes(u.txid),
          sequenceNumber: isAggV7Leader ? V7_AGG_LEADER_SEQUENCE : DEFAULT_SEQUENCE,
          unlockingBytecode: new Uint8Array(0),
        };
      }),
      ...sponsorUtxos.map((u) => ({
        outpointIndex: u.tx_pos,
        outpointTransactionHash: hexToBytes(u.tx_hash),
        sequenceNumber: DEFAULT_SEQUENCE,
        unlockingBytecode: new Uint8Array(0),
      })),
    ],
    outputs: built.outputs,
    locktime: 0,
  };

  if (anyPureIntrospection) {
    assertCashTokensIntrospectionSafety(sourceOutputs, tx.outputs, tx.inputs);
  }

  const normalizeInputForIntrospection = (o: Output): Output => {
    if (
      o.token &&
      o.token.amount > 0n &&
      o.token.nft &&
      o.token.nft.capability === "none" &&
      o.token.nft.commitment.length === 0
    ) {
      return {
        lockingBytecode: o.lockingBytecode,
        valueSatoshis: o.valueSatoshis,
        token: { amount: o.token.amount, category: o.token.category },
      };
    }
    return o;
  };
  const normalizedSourceOutputs = sourceOutputs.map(normalizeInputForIntrospection);

  // Per-(vaultId, legIndex) monotonic LMS leaf allocator across multi-input spends!
  const lmsCursorMap = new Map<string, number>();
  const allocLmsLeafQ = (u: VaultSpendUtxo, legIndex: number): number => {
    const key = `${u.vaultId ?? u.pubkey32Hex}:${legIndex}`;
    const current = lmsCursorMap.get(key) ?? (u.lmsStartQByLeg?.[legIndex] ?? 0);
    lmsCursorMap.set(key, current + 1);
    return current;
  };

  const allUsedLmsLeaves: UsedLmsLeafRecord[] = [];
  const inputDetails: SignedVaultInputDetail[] = [];

  for (let i = 0; i < req.utxos.length; i++) {
    const u = req.utxos[i];
    if (!isV7AggregatingProfile(u.version)) continue;
    const leaderIdx = v7LeaderByInput.get(i)!;
    if (leaderIdx !== i) {
      tx.inputs[i].unlockingBytecode = buildP2sh32ScriptSig(
        [encodeScriptNum(leaderIdx)],
        hexToBytes(u.redeemScriptHex)
      );
    }
  }

  for (let i = 0; i < req.utxos.length; i++) {
    const u = req.utxos[i];
    const redeemScript = hexToBytes(u.redeemScriptHex);
    const legs = resolveLegSecretsForUtxo(u);
    const sighashType = 0x61;
    const hybridBranch = isUniversalHybridEscapeProfile(u.version)
      ? (u.hybridBranch ?? "hybrid")
      : undefined;

    const inputUsesCsCds =
      isUniversalHybridEscapeProfile(u.version) && hybridBranch === "migration-escape"
        ? false
        : (u.usesCsCds ??
          (u.version === "hybrid" ||
            isUniversalHybridEscapeProfile(u.version) ||
            u.version === "shrincs-dual" ||
            u.version === "lms-hybrid" ||
            u.version === "fndsa-hybrid" ||
            (u.version === "composite" && legs.some((l) => l.kind === "secp256k1"))));

    const preimage = generateSigningSerializationBch(
      {
        inputIndex: i,
        sourceOutputs: inputUsesCsCds ? sourceOutputs : normalizedSourceOutputs,
        transaction: tx,
      },
      {
        coveredBytecode: redeemScript,
        signingSerializationType: Uint8Array.of(sighashType),
      }
    );
    const mid32 = libauthSha256.hash(preimage);
    const sighash = libauthSha256.hash(mid32);
    let inputSighashHex = bytesToHex(sighash);
    let inputSighashType = sighashType;

    const baseFrac = i / req.utxos.length;
    const spanFrac = 1 / req.utxos.length;
    const tSignStart = performance.now();

    let attempts = 1;
    let addrndHex = "";
    let vmMetrics: LibauthInputVmMetrics | null = null;
    let selfVerified = true;
    const inputLmsLeaves: UsedLmsLeafRecord[] = [];
    let hybridBranchUsed: "hybrid" | "migration-escape" | undefined;
    let shrincsBranchUsed: "fast-lms" | "fallback-slhdsa" | undefined;

    const verifyAndAccept = (unlockingBytecode: Uint8Array): LibauthInputVmMetrics => {
      tx.inputs[i].unlockingBytecode = unlockingBytecode;
      onProgress?.(
        `Verifying input ${i + 1}/${req.utxos.length} in @bitauth/libauth BCH_2026_05 VM`,
        baseFrac + spanFrac * 0.9
      );
      return evaluateInputWithLibauth(tx, sourceOutputs, i);
    };

    const signSlhWithRetry = (
      slhSec: Extract<WorkerLegSecret, { kind: "slhdsa-128s" }>,
      msgHash: Uint8Array,
      buildUnlock: (slhSig: Uint8Array) => Uint8Array
    ) => {
      for (let attempt = 1; attempt <= MAX_ADDRND_ATTEMPTS; attempt++) {
        attempts = attempt;
        const addrnd = randomBytes(SLHDSA_N);
        onProgress?.(
          `Signing input ${i + 1}/${req.utxos.length} with SLH-DSA-128s${attempt > 1 ? ` (VM retry #${attempt})` : ""}`,
          baseFrac + spanFrac * 0.1
        );
        const sig = slhdsaSign(slhSec.secretKey64, msgHash, {
          addrnd,
          onProgress: (stage, frac) => {
            onProgress?.(
              `Input ${i + 1}/${req.utxos.length}: ${stage}${attempt > 1 ? ` [retry #${attempt}]` : ""}`,
              baseFrac + spanFrac * (0.1 + frac * 0.75)
            );
          },
        });
        const m = verifyAndAccept(buildUnlock(sig));
        if (m.standardValid) {
          addrndHex = bytesToHex(addrnd);
          selfVerified = selfVerified && slhdsaVerify(slhSec.pubkey32, sig, msgHash);
          vmMetrics = m;
          return;
        }
        if (!m.consensusValid) {
          throw new Error(
            `libauth BCH_2026_05 consensus verification failed on input #${i}: ${m.consensusError}`
          );
        }
      }
      throw new Error(
        `Could not find a standard-limit SLH-DSA signature after ${MAX_ADDRND_ATTEMPTS} attempts`
      );
    };

    const signSlhRawMsgWithRetry = (
      slhSec: Extract<WorkerLegSecret, { kind: "slhdsa-128s" }>,
      rawMsg: Uint8Array,
      buildUnlock: (slhSig: Uint8Array) => Uint8Array
    ) => {
      for (let attempt = 1; attempt <= MAX_ADDRND_ATTEMPTS; attempt++) {
        attempts = attempt;
        const addrnd = randomBytes(SLHDSA_N);
        onProgress?.(
          `Signing input ${i + 1}/${req.utxos.length} with SLH-DSA-128s${attempt > 1 ? ` (VM retry #${attempt})` : ""}`,
          baseFrac + spanFrac * 0.1
        );
        const sig = slhdsaSignMessage(slhSec.secretKey64, rawMsg, new Uint8Array(0), addrnd, (stage, frac) => {
          onProgress?.(
            `Input ${i + 1}/${req.utxos.length}: ${stage}${attempt > 1 ? ` [retry #${attempt}]` : ""}`,
            baseFrac + spanFrac * (0.1 + frac * 0.75)
          );
        });
        const m = verifyAndAccept(buildUnlock(sig));
        if (m.standardValid) {
          addrndHex = bytesToHex(addrnd);
          selfVerified = selfVerified && slhdsaVerifyMessage(slhSec.pubkey32, sig, rawMsg);
          vmMetrics = m;
          return;
        }
        if (!m.consensusValid) {
          throw new Error(
            `libauth BCH_2026_05 consensus verification failed on input #${i}: ${m.consensusError}`
          );
        }
      }
      throw new Error(
        `Could not find a standard-limit SLH-DSA signature after ${MAX_ADDRND_ATTEMPTS} attempts`
      );
    };

    const signFndsaLeg = (
      fndsaSec: Extract<WorkerLegSecret, { kind: "fndsa-512" }>,
      msgHash: Uint8Array = sighash
    ): Uint8Array[] => {
      onProgress?.(
        `Signing input ${i + 1}/${req.utxos.length} with FIPS 206 FN-DSA-512 (Falcon-512)...`,
        baseFrac + spanFrac * 0.35
      );
      for (let attempt = 1; attempt <= MAX_FNDSA_SALT_ATTEMPTS; attempt++) {
        attempts = attempt;
        const signSeed = randomBytes(48);
        const sig666 = fndsa512Sign(fndsaSec.secretKey1281, msgHash, signSeed);
        if (!fndsa512Verify(fndsaSec.pubkey897, sig666, msgHash)) {
          throw new Error(`Internal FN-DSA-512 verification failed on input #${i}`);
        }
        const wit = buildFndsa512WitnessPushes(fndsaSec.pubkey897, sig666, msgHash);
        if (wit) {
          addrndHex = bytesToHex(sig666.subarray(1, 17));
          return wit.pushes;
        }
      }
      throw new Error(
        `Could not find an 8-block FIPS 206 FN-DSA-512 salt within ${MAX_FNDSA_SALT_ATTEMPTS} tries`
      );
    };

    const signLmsLeg = (
      lmsSec: Extract<WorkerLegSecret, { kind: "lms-m32-h5" | "lms-m24-h5" }>,
      legIndex: number,
      msgHash: Uint8Array = sighash
    ): Uint8Array => {
      const q = allocLmsLeafQ(u, legIndex);
      onProgress?.(
        `Signing input ${i + 1}/${req.utxos.length} with ${lmsSec.kind.toUpperCase()} (leaf q=${q})...`,
        baseFrac + spanFrac * 0.4
      );
      const sig = lmsSign(lmsSec.keypair, q, msgHash);
      if (!lmsVerify(lmsSec.keypair.publicKey, sig, msgHash, lmsSec.keypair.paramId)) {
        throw new Error(`Internal LMS verification failed on input #${i} leg #${legIndex}`);
      }
      const rec: UsedLmsLeafRecord = {
        vaultId: u.vaultId ?? u.pubkey32Hex,
        legIndex,
        usedQ: q,
      };
      inputLmsLeaves.push(rec);
      allUsedLmsLeaves.push(rec);
      return sig;
    };

    if (u.version === "v2-cashtokens") {
      const slhSec = legs[0];
      if (!slhSec || "external" in slhSec || slhSec.kind !== "slhdsa-128s") {
        throw new Error("v2-cashtokens requires slhdsa-128s secret");
      }
      signSlhWithRetry(slhSec, sighash, (sig) => buildVaultScriptSig(sig, redeemScript));
    } else if (u.version === "v7-a") {
      const leaderIdx = v7LeaderByInput.get(i)!;
      const leaderUtxo = req.utxos[leaderIdx];
      const branch = leaderUtxo.hybridBranch ?? "hybrid";
      hybridBranchUsed = branch;

      if (leaderIdx !== i) {
        // 64B..66B aggregated follower: leader (leaderIdx < i) has nSequence nibble 6 == 0xA
        inputSighashHex = "";
        inputSighashType = 0;
        vmMetrics = verifyAndAccept(tx.inputs[i].unlockingBytecode);
      } else {
        const secp0 = legs[0];
        const slhEsc = legs[1];
        if (
          !secp0 ||
          "external" in secp0 ||
          secp0.kind !== "secp256k1" ||
          !slhEsc ||
          "external" in slhEsc ||
          slhEsc.kind !== "slhdsa-128s"
        ) {
          throw new Error("v7-a requires [secp0, slh_esc] secrets");
        }

        const taggedEscPk33 = tagV7SlhdsaPubkey33(slhEsc.pubkey32);
        const effectiveSpec: VaultSpec = u.spec ?? {
          profile: "v7-a",
          legs: [{ kind: "secp256k1", pubkeyHex: bytesToHex(secp0.pubkey33) }],
          escapePqKind: "slhdsa-128s",
          escapePkHashHex: bytesToHex(libauthSha256.hash(taggedEscPk33)),
        };
        const routerA = buildV7RouterAForSpec(effectiveSpec);
        if (bytesToHex(libauthSha256.hash(routerA)) !== bytesToHex(redeemScript.subarray(6, 38))) {
          throw new Error("Reconstructed router_a SHA256 does not match prevout_a outer shell");
        }

        if (branch === "migration-escape") {
          assertV7AggregationPolicy(tx, sourceOutputs, i);
          const sighashDigest32 = computePqvShV5Digest(tx, sourceOutputs, i);
          inputSighashHex = bytesToHex(sighashDigest32);
          inputSighashType = 0;

          const outpointPin37 = concatBytes(
            reverseBytes(tx.inputs[i].outpointTransactionHash),
            encodeSignedNum2Bin(BigInt(tx.inputs[i].outpointIndex >>> 0), 5)
          );
          const escFillerLen = u.fallbackFillerBytes ?? V7_A_ESCAPE_FILLER_BYTES;
          const spendScript = buildV7SpendScriptSighashBuilder({
            sighashDigest32,
            fillerBytes: escFillerLen,
          }).toBytes();
          const signedMsg69 = concatBytes(libauthSha256.hash(spendScript), outpointPin37);
          const escCdsBody = getCanonicalV7SlhdsaCdsBytes();
          const filler = new Uint8Array(escFillerLen);

          signSlhRawMsgWithRetry(slhEsc, signedMsg69, (slhSig) =>
            buildP2sh32ScriptSig(
              [
                filler,
                slhSig,
                taggedEscPk33,
                spendScript,
                escCdsBody,
                new Uint8Array(0),
                routerA,
              ],
              redeemScript
            )
          );
        } else {
          // Main branch (sel = <1>): Classical BCH Schnorr (scriptCode = router_a)
          assertV7AggregationPolicy(tx, sourceOutputs, i, sighashType);
          const v7aPreimage = generateSigningSerializationBch(
            { inputIndex: i, sourceOutputs, transaction: tx },
            { coveredBytecode: routerA, signingSerializationType: Uint8Array.of(sighashType) }
          );
          const v7aSighash = hash256(v7aPreimage);
          inputSighashHex = bytesToHex(v7aSighash);
          inputSighashType = sighashType;

          const secpSig64 = bchSchnorrSign(secp0.privKey32, v7aSighash);
          selfVerified = selfVerified && bchSchnorrVerify(secp0.pubkey33, secpSig64, v7aSighash);
          const secpSig65 = concatBytes(secpSig64, Uint8Array.of(sighashType));

          vmMetrics = verifyAndAccept(
            buildP2sh32ScriptSig(
              [
                secpSig65,
                secp0.pubkey33,
                Uint8Array.of(1),
                routerA,
              ],
              redeemScript
            )
          );
        }
      }
    } else if (u.version === "v7-b") {
      const leaderIdx = v7LeaderByInput.get(i)!;
      const leaderUtxo = req.utxos[leaderIdx];
      const branch = leaderUtxo.hybridBranch ?? "hybrid";
      hybridBranchUsed = branch;

      if (leaderIdx !== i) {
        // 64B..66B aggregated follower: leader (leaderIdx < i) has nSequence nibble 6 == 0xA
        inputSighashHex = "";
        inputSighashType = 0;
        vmMetrics = verifyAndAccept(tx.inputs[i].unlockingBytecode);
      } else {
        const secp0 = legs[0];
        const slh1 = legs[1];
        const slh2 = legs[2];
        if (
          !secp0 ||
          "external" in secp0 ||
          secp0.kind !== "secp256k1" ||
          !slh1 ||
          "external" in slh1 ||
          slh1.kind !== "slhdsa-128s" ||
          !slh2 ||
          "external" in slh2 ||
          slh2.kind !== "slhdsa-128s"
        ) {
          throw new Error("v7-b requires [secp0, slh1, slh2] secrets");
        }

        const taggedEscPk33 = tagV7SlhdsaPubkey33(slh2.pubkey32);
        const effectiveSpec: VaultSpec = u.spec ?? {
          profile: "v7-b",
          legs: [
            { kind: "secp256k1", pubkeyHex: bytesToHex(secp0.pubkey33) },
            { kind: "slhdsa-128s", pubkeyHex: bytesToHex(slh1.pubkey32) },
          ],
          escapePqKind: "slhdsa-128s",
          escapePkHashHex: bytesToHex(libauthSha256.hash(taggedEscPk33)),
        };
        const routerB = buildV7RouterBForSpec(effectiveSpec);
        if (bytesToHex(libauthSha256.hash(routerB)) !== bytesToHex(redeemScript.subarray(6, 38))) {
          throw new Error("Reconstructed router_b SHA256 does not match prevout_b outer shell");
        }

        const outpointPin37 = concatBytes(
          reverseBytes(tx.inputs[i].outpointTransactionHash),
          encodeSignedNum2Bin(BigInt(tx.inputs[i].outpointIndex >>> 0), 5)
        );
        const compoundPk66 = buildUniversalCompoundPubkey(
          secp0.pubkey33,
          "slhdsa-128s",
          slh1.pubkey32
        );
        const v7HybridCds = getCanonicalV7HybridCdsBytes();
        const v7SlhdsaCds = getCanonicalV7SlhdsaCdsBytes();
        const mainBh = computeV7BranchHash(v7HybridCds, compoundPk66);
        const escBh = computeV7BranchHash(v7SlhdsaCds, taggedEscPk33);

        if (branch === "migration-escape") {
          assertV7AggregationPolicy(tx, sourceOutputs, i);
          const sighashDigest32 = computePqvShV5Digest(tx, sourceOutputs, i);
          inputSighashHex = bytesToHex(sighashDigest32);
          inputSighashType = 0;

          const escFillerLen = u.fallbackFillerBytes ?? V7_B_ESCAPE_FILLER_BYTES;
          const spendScript = buildV7SpendScriptSighashBuilder({
            sighashDigest32,
            fillerBytes: escFillerLen,
          }).toBytes();
          const signedMsg69 = concatBytes(libauthSha256.hash(spendScript), outpointPin37);
          const filler = new Uint8Array(escFillerLen);

          signSlhRawMsgWithRetry(slh2, signedMsg69, (slh2Sig) =>
            buildP2sh32ScriptSig(
              [
                filler,
                slh2Sig,
                taggedEscPk33,
                spendScript,
                new Uint8Array(0),
                mainBh,
                v7SlhdsaCds,
                routerB,
              ],
              redeemScript
            )
          );
        } else {
          // Mode 1: Constant 12B cs_cds_sighash O(1) SIGHASH_UTXOS (0x61)
          assertV7AggregationPolicy(tx, sourceOutputs, i, sighashType);
          const csCdsSighash = getCanonicalV7CsCdsSighashBytes();
          const v7Preimage = generateSigningSerializationBch(
            { inputIndex: i, sourceOutputs, transaction: tx },
            { coveredBytecode: csCdsSighash, signingSerializationType: Uint8Array.of(sighashType) }
          );
          const v7Mid32 = libauthSha256.hash(v7Preimage);
          const v7TxSighash = libauthSha256.hash(v7Mid32);
          inputSighashHex = bytesToHex(v7TxSighash);
          inputSighashType = sighashType;

          const secpTxSig64 = bchSchnorrSign(secp0.privKey32, v7TxSighash);
          selfVerified = selfVerified && bchSchnorrVerify(secp0.pubkey33, secpTxSig64, v7TxSighash);

          const fillerLen = u.inputFillerBytes ?? V7_B_HYBRID_FILLER_BYTES;
          const spendScript = buildV7SpendScriptCsCds({
            mid32: v7Mid32,
            sighashType,
            secpPk33: secp0.pubkey33,
            fillerBytes: fillerLen,
          }).toBytes();
          const signedMsg69 = concatBytes(libauthSha256.hash(spendScript), outpointPin37);
          const secpCdsDigest = libauthSha256.hash(signedMsg69);
          const secpCdsSig64 = bchSchnorrSign(secp0.privKey32, secpCdsDigest);
          selfVerified = selfVerified && bchSchnorrVerify(secp0.pubkey33, secpCdsSig64, secpCdsDigest);
          const filler = new Uint8Array(fillerLen);

          signSlhRawMsgWithRetry(slh1, signedMsg69, (slh1Sig) =>
            buildP2sh32ScriptSig(
              [
                secpTxSig64,
                filler,
                encodeV7HybridCdsCompoundSig(secpCdsSig64, slh1Sig),
                compoundPk66,
                spendScript,
                Uint8Array.of(1),
                escBh,
                v7HybridCds,
                routerB,
              ],
              redeemScript
            )
          );
        }
      }
    } else if (u.version === "v7-c") {
      const leaderIdx = v7LeaderByInput.get(i)!;
      const leaderUtxo = req.utxos[leaderIdx];
      const branch = leaderUtxo.hybridBranch ?? "hybrid";
      hybridBranchUsed = branch;

      if (leaderIdx !== i) {
        // 64B..66B aggregated follower: leader (leaderIdx < i) has nSequence nibble 6 == 0xA
        inputSighashHex = "";
        inputSighashType = 0;
        vmMetrics = verifyAndAccept(tx.inputs[i].unlockingBytecode);
      } else {
        const slh0 = legs[0];
        if (!slh0 || "external" in slh0 || slh0.kind !== "slhdsa-128s") {
          throw new Error("v7-c requires a local slhdsa-128s secret");
        }

        const taggedPk33 = tagV7SlhdsaPubkey33(slh0.pubkey32);
        const effectiveSpec: VaultSpec = u.spec ?? {
          profile: "v7-c",
          legs: [{ kind: "slhdsa-128s", pubkeyHex: bytesToHex(slh0.pubkey32) }],
        };
        const routerC = buildV7RouterCForSpec(effectiveSpec);
        if (bytesToHex(libauthSha256.hash(routerC)) !== bytesToHex(redeemScript.subarray(6, 38))) {
          throw new Error("Reconstructed router_c SHA256 does not match prevout_c outer shell");
        }

        const outpointPin37 = concatBytes(
          reverseBytes(tx.inputs[i].outpointTransactionHash),
          encodeSignedNum2Bin(BigInt(tx.inputs[i].outpointIndex >>> 0), 5)
        );
        const pqCdsBody = getCanonicalV7SlhdsaCdsBytes();

        if (branch === "migration-escape") {
          // Mode 2: Zero-OP_CHECKSIG 3-Stream SHA256-S16 Sighash Builder ('PQV-SH\x05\x00')
          assertV7AggregationPolicy(tx, sourceOutputs, i);
          const sighashDigest32 = computePqvShV5Digest(tx, sourceOutputs, i);
          inputSighashHex = bytesToHex(sighashDigest32);
          inputSighashType = 0;

          const escFillerLen = u.fallbackFillerBytes ?? V7_C_ESCAPE_FILLER_BYTES;
          const spendScript = buildV7SpendScriptSighashBuilder({
            sighashDigest32,
            fillerBytes: escFillerLen,
          }).toBytes();
          const signedMsg69 = concatBytes(libauthSha256.hash(spendScript), outpointPin37);
          const filler = new Uint8Array(escFillerLen);

          signSlhRawMsgWithRetry(slh0, signedMsg69, (slhSig) =>
            buildP2sh32ScriptSig(
              [
                filler,
                slhSig,
                taggedPk33,
                spendScript,
                pqCdsBody,
                routerC,
              ],
              redeemScript
            )
          );
        } else {
          // Mode 1: Constant 12B cs_cds_sighash with fresh throwaway ephemeral secp256k1 keypair (q = 1 under Theorem 1)
          assertV7AggregationPolicy(tx, sourceOutputs, i, sighashType);
          let ephPriv32 = randomBytes(32);
          while (!secp256k1ValidatePrivkey(ephPriv32)) {
            ephPriv32 = randomBytes(32);
          }
          let ephPub33: Uint8Array;
          let secpTxSig64: Uint8Array;
          const csCdsSighash = getCanonicalV7CsCdsSighashBytes();
          const v7Preimage = generateSigningSerializationBch(
            { inputIndex: i, sourceOutputs, transaction: tx },
            { coveredBytecode: csCdsSighash, signingSerializationType: Uint8Array.of(sighashType) }
          );
          const v7Mid32 = libauthSha256.hash(v7Preimage);
          const v7TxSighash = libauthSha256.hash(v7Mid32);
          inputSighashHex = bytesToHex(v7TxSighash);
          inputSighashType = sighashType;
          try {
            ephPub33 = secp256k1DerivePubkey33(ephPriv32);
            secpTxSig64 = bchSchnorrSign(ephPriv32, v7TxSighash);
          } finally {
            ephPriv32.fill(0);
          }
          selfVerified = selfVerified && bchSchnorrVerify(ephPub33, secpTxSig64, v7TxSighash);

          const fillerLen = u.inputFillerBytes ?? V7_C_CS_CDS_FILLER_BYTES;
          const spendScript = buildV7SpendScriptCsCds({
            mid32: v7Mid32,
            sighashType,
            secpPk33: ephPub33,
            fillerBytes: fillerLen,
          }).toBytes();
          const signedMsg69 = concatBytes(libauthSha256.hash(spendScript), outpointPin37);
          const filler = new Uint8Array(fillerLen);

          signSlhRawMsgWithRetry(slh0, signedMsg69, (slhSig) =>
            buildP2sh32ScriptSig(
              [
                secpTxSig64,
                filler,
                slhSig,
                taggedPk33,
                spendScript,
                pqCdsBody,
                routerC,
              ],
              redeemScript
            )
          );
        }
      }
    } else if (isUniversalHybridEscapeProfile(u.version)) {
      const branch = hybridBranch ?? "hybrid";
      hybridBranchUsed = branch;

      if (branch === "migration-escape") {
        const escSec = legs[2];
        if (!escSec || "external" in escSec || escSec.kind === "secp256k1") {
          throw new Error(
            `${u.version} migration-escape requires hidden escape PQ leg #2 secret`
          );
        }
        const pq2Kind: PqLegKind = escSec.kind;
        const escPkWire = encodePqLegWirePubkey(pq2Kind, getRawPubkeyFromPqSecret(escSec));
        const expectedEscPkHash = extractHybridEscapePkHashFromRedeem(redeemScript);
        if (!expectedEscPkHash) {
          throw new Error(
            "Redeem script is not a canonical 305-317 B Universal Hybrid + Escape router"
          );
        }
        if (bytesToHex(hash256(escPkWire)) !== bytesToHex(expectedEscPkHash)) {
          throw new Error(
            "Escape PQ public key does not match param_esc_pk_hash committed in redeemScript"
          );
        }
        const escapeMsg32 = computeHybMigV2Digest(tx, sourceOutputs, i);
        inputSighashHex = bytesToHex(escapeMsg32);
        inputSighashType = 0;

        const escCdsBody = getCanonicalPqCdsBodyBytes(pq2Kind);
        const escapeBuilder = getCanonicalHybridEscapeBuilderBytes();
        const escFillerLen = u.fallbackFillerBytes ?? UNIVERSAL_PQ_SCHEME_META[pq2Kind].fillerBytes;
        const escFillerPushes = escFillerLen > 0 ? [new Uint8Array(escFillerLen)] : [];
        const buildEscapeUnlock = (escSig: Uint8Array) =>
          buildP2sh32ScriptSig(
            [
              escSig,
              escapeMsg32,
              escPkWire,
              escCdsBody,
              escapeBuilder,
              ...escFillerPushes,
              new Uint8Array(0),
            ],
            redeemScript
          );

        if (escSec.kind === "slhdsa-128s") {
          signSlhWithRetry(escSec, escapeMsg32, buildEscapeUnlock);
        } else if (escSec.kind === "lms-m32-h5" || escSec.kind === "lms-m24-h5") {
          const lmsSig = signLmsLeg(escSec, 2, escapeMsg32);
          vmMetrics = verifyAndAccept(buildEscapeUnlock(lmsSig));
        } else {
          const fndsaPushes = signFndsaLeg(escSec, escapeMsg32);
          vmMetrics = verifyAndAccept(buildEscapeUnlock(encodeFndsa512CdsSig(fndsaPushes)));
        }
      } else {
        const secpSec = legs[0];
        const pq1Sec = legs[1];
        if (
          !secpSec ||
          "external" in secpSec ||
          secpSec.kind !== "secp256k1" ||
          !pq1Sec ||
          "external" in pq1Sec ||
          pq1Sec.kind === "secp256k1"
        ) {
          throw new Error(`${u.version} hybrid branch requires [secp256k1, PQ_1] secrets`);
        }
        const pq1Kind: PqLegKind = pq1Sec.kind;
        const compoundPk = buildUniversalCompoundPubkey(
          secpSec.pubkey33,
          pq1Kind,
          getRawPubkeyFromPqSecret(pq1Sec)
        );
        const mainCdsBody = getCanonicalPqCdsBodyBytes(pq1Kind);
        const mainFillerLen = u.inputFillerBytes ?? UNIVERSAL_PQ_SCHEME_META[pq1Kind].fillerBytes;
        const mainFillerPushes = mainFillerLen > 0 ? [new Uint8Array(mainFillerLen)] : [];
        const schnorr64 = bchSchnorrSign(secpSec.privKey32, sighash);
        selfVerified = selfVerified && bchSchnorrVerify(secpSec.pubkey33, schnorr64, sighash);

        const buildHybridUnlock = (pqSig: Uint8Array) =>
          buildP2sh32ScriptSig(
            [
              encodeUniversalHybridCompoundSig(schnorr64, pqSig, sighashType),
              mid32,
              compoundPk,
              mainCdsBody,
              ...mainFillerPushes,
              Uint8Array.of(1),
            ],
            redeemScript
          );

        if (pq1Sec.kind === "slhdsa-128s") {
          signSlhWithRetry(pq1Sec, sighash, buildHybridUnlock);
        } else if (pq1Sec.kind === "lms-m32-h5" || pq1Sec.kind === "lms-m24-h5") {
          const lmsSig = signLmsLeg(pq1Sec, 1, sighash);
          vmMetrics = verifyAndAccept(buildHybridUnlock(lmsSig));
        } else {
          const fndsaPushes = signFndsaLeg(pq1Sec, sighash);
          vmMetrics = verifyAndAccept(buildHybridUnlock(encodeFndsa512CdsSig(fndsaPushes)));
        }
      }
    } else if (u.version === "shrincs-dual") {
      const secpSec = legs[0];
      const lmsSec = legs[1];
      const slhSec = legs[2];
      if (
        !secpSec ||
        "external" in secpSec ||
        secpSec.kind !== "secp256k1" ||
        !lmsSec ||
        "external" in lmsSec ||
        lmsSec.kind !== "lms-m32-h5" ||
        !slhSec ||
        "external" in slhSec ||
        slhSec.kind !== "slhdsa-128s"
      ) {
        throw new Error("shrincs-dual requires [secp256k1, lms-m32-h5, slhdsa-128s] secrets");
      }
      const branch = u.shrincsBranch ?? "fast-lms";
      shrincsBranchUsed = branch;

      if (branch === "fast-lms") {
        const schnorr64 = bchSchnorrSign(secpSec.privKey32, sighash);
        selfVerified = selfVerified && bchSchnorrVerify(secpSec.pubkey33, schnorr64, sighash);
        const schnorr65 = concatBytes(schnorr64, Uint8Array.of(sighashType));
        const lmsSig = signLmsLeg(lmsSec, 1);
        vmMetrics = verifyAndAccept(
          buildP2sh32ScriptSig([lmsSig, schnorr65, mid32, Uint8Array.of(1)], redeemScript)
        );
      } else {
        // Pattern 3A MAST lazy-loaded pqcash v2 verifier_body via <'SLH'> (0x534c48) OP_INVOKE:
        // Under CHIP-2025-05, OP_CHECKSIGVERIFY inside OP_INVOKE signs coveredBytecode = verifier_body!
        const canonicalBody = getCanonicalHybridVerifierBodyBytes();
        const fallbackPreimage = generateSigningSerializationBch(
          { inputIndex: i, sourceOutputs, transaction: tx },
          { coveredBytecode: canonicalBody, signingSerializationType: Uint8Array.of(sighashType) }
        );
        const fallbackMid32 = libauthSha256.hash(fallbackPreimage);
        const fallbackSighash = libauthSha256.hash(fallbackMid32);
        const schnorr64 = bchSchnorrSign(secpSec.privKey32, fallbackSighash);
        selfVerified = selfVerified && bchSchnorrVerify(secpSec.pubkey33, schnorr64, fallbackSighash);
        const fbFillerLen =
          u.fallbackFillerBytes ??
          (u.spec ? compileUniversalVault(u.spec, req.prefix).fallbackFillerBytes : undefined) ??
          490;
        const fbFiller = new Uint8Array(fbFillerLen);
        signSlhWithRetry(slhSec, fallbackSighash, (slhSig) =>
          buildP2sh32ScriptSig(
            [
              encodeHybridSchnorrCompoundSig(schnorr64, slhSig, sighashType),
              fallbackMid32,
              fbFiller,
              canonicalBody,
              new Uint8Array(0),
            ],
            redeemScript
          )
        );
      }
    } else if (u.version === "lms-pure") {
      const lmsSec = legs[0];
      if (!lmsSec || "external" in lmsSec || lmsSec.kind !== "lms-m32-h5") {
        throw new Error("lms-pure requires lms-m32-h5 secret");
      }
      const lmsSig = signLmsLeg(lmsSec, 0);
      vmMetrics = verifyAndAccept(buildP2sh32ScriptSig([lmsSig], redeemScript));
    } else if (u.version === "lms-hybrid") {
      const secpSec = legs[0];
      const lmsSec = legs[1];
      if (
        !secpSec ||
        "external" in secpSec ||
        secpSec.kind !== "secp256k1" ||
        !lmsSec ||
        "external" in lmsSec ||
        lmsSec.kind !== "lms-m32-h5"
      ) {
        throw new Error("lms-hybrid requires [secp256k1, lms-m32-h5] secrets");
      }
      const schnorr64 = bchSchnorrSign(secpSec.privKey32, sighash);
      selfVerified = selfVerified && bchSchnorrVerify(secpSec.pubkey33, schnorr64, sighash);
      const schnorr65 = concatBytes(schnorr64, Uint8Array.of(sighashType));
      const lmsSig = signLmsLeg(lmsSec, 1);
      vmMetrics = verifyAndAccept(
        buildP2sh32ScriptSig([lmsSig, schnorr65, mid32], redeemScript)
      );
    } else if (u.version === "fndsa-pure") {
      const fndsaSec = legs[0];
      if (!fndsaSec || "external" in fndsaSec || fndsaSec.kind !== "fndsa-512") {
        throw new Error("fndsa-pure requires fndsa-512 secret");
      }
      const pushes = signFndsaLeg(fndsaSec);
      vmMetrics = verifyAndAccept(buildP2sh32ScriptSig(pushes, redeemScript));
    } else if (u.version === "fndsa-hybrid") {
      const secpSec = legs[0];
      const fndsaSec = legs[1];
      if (
        !secpSec ||
        "external" in secpSec ||
        secpSec.kind !== "secp256k1" ||
        !fndsaSec ||
        "external" in fndsaSec ||
        fndsaSec.kind !== "fndsa-512"
      ) {
        throw new Error("fndsa-hybrid requires [secp256k1, fndsa-512] secrets");
      }
      const schnorr64 = bchSchnorrSign(secpSec.privKey32, sighash);
      selfVerified = selfVerified && bchSchnorrVerify(secpSec.pubkey33, schnorr64, sighash);
      const schnorr65 = concatBytes(schnorr64, Uint8Array.of(sighashType));
      const pushes = signFndsaLeg(fndsaSec);
      vmMetrics = verifyAndAccept(
        buildP2sh32ScriptSig([...pushes, schnorr65, mid32], redeemScript)
      );
    } else {
      // Generalized N-way composite!
      if (legs.some((l) => "external" in l && l.external)) {
        throw new Error(
          "This composite vault contains an external cosigner public key whose private key is not held locally."
        );
      }
      const secpSecrets = legs.filter(
        (l): l is Extract<WorkerLegSecret, { kind: "secp256k1" }> =>
          !("external" in l) && l.kind === "secp256k1"
      );
      const pqEntries = legs
        .map((leg, idx) => ({ leg, idx }))
        .filter((x) => x.leg.kind !== "secp256k1");

      // Build secp pushes (reversed extra sig64s + primary sig65 + mid32)
      const secpTrailingPushes: Uint8Array[] = [];
      if (secpSecrets.length > 0) {
        for (let j = secpSecrets.length - 1; j >= 1; j--) {
          const sig64 = bchSchnorrSign(secpSecrets[j].privKey32, sighash);
          selfVerified = selfVerified && bchSchnorrVerify(secpSecrets[j].pubkey33, sig64, sighash);
          secpTrailingPushes.push(sig64);
        }
        const sig0 = bchSchnorrSign(secpSecrets[0].privKey32, sighash);
        selfVerified = selfVerified && bchSchnorrVerify(secpSecrets[0].pubkey33, sig0, sighash);
        secpTrailingPushes.push(concatBytes(sig0, Uint8Array.of(sighashType)), mid32);
      }

      const slhEntry = pqEntries.find(
        (x) => !("external" in x.leg) && x.leg.kind === "slhdsa-128s"
      );

      if (slhEntry && !("external" in slhEntry.leg) && slhEntry.leg.kind === "slhdsa-128s") {
        // Pre-sign any non-SLH legs first, then retry SLH-DSA until VM standard pass
        const prePushes = new Map<number, Uint8Array[]>();
        for (const p of pqEntries) {
          if (p.idx === slhEntry.idx) continue;
          if (!("external" in p.leg) && (p.leg.kind === "lms-m32-h5" || p.leg.kind === "lms-m24-h5")) {
            prePushes.set(p.idx, [signLmsLeg(p.leg, p.idx)]);
          } else if (!("external" in p.leg) && p.leg.kind === "fndsa-512") {
            prePushes.set(p.idx, signFndsaLeg(p.leg));
          }
        }
        const compFillerLen =
          u.inputFillerBytes ??
          (u.spec ? compileUniversalVault(u.spec, req.prefix).inputFillerBytes : undefined) ??
          0;
        const compFillerPushes = compFillerLen > 0 ? [new Uint8Array(compFillerLen)] : [];
        signSlhWithRetry(slhEntry.leg, sighash, (slhSig) => {
          const allPqPushes: Uint8Array[] = [];
          for (const p of pqEntries) {
            if (p.idx === slhEntry.idx) allPqPushes.push(slhSig);
            else allPqPushes.push(...(prePushes.get(p.idx) ?? []));
          }
          return buildP2sh32ScriptSig(
            [...allPqPushes, ...secpTrailingPushes, ...compFillerPushes],
            redeemScript
          );
        });
      } else {
        const allPqPushes: Uint8Array[] = [];
        for (const p of pqEntries) {
          if (!("external" in p.leg) && (p.leg.kind === "lms-m32-h5" || p.leg.kind === "lms-m24-h5")) {
            allPqPushes.push(signLmsLeg(p.leg, p.idx));
          } else if (!("external" in p.leg) && p.leg.kind === "fndsa-512") {
            allPqPushes.push(...signFndsaLeg(p.leg));
          }
        }
        vmMetrics = verifyAndAccept(
          buildP2sh32ScriptSig([...allPqPushes, ...secpTrailingPushes], redeemScript)
        );
      }
    }

    if (!vmMetrics) {
      throw new Error(`VM evaluation did not complete for input #${i}`);
    }
    const finalMetrics: LibauthInputVmMetrics = vmMetrics;
    if (!finalMetrics.standardValid) {
      throw new Error(
        `libauth BCH_2026_05 standard verification failed on input #${i}: ${finalMetrics.standardError}`
      );
    }
    if (!selfVerified) {
      throw new Error(`Internal cryptographic self-verification failed on input #${i}`);
    }

    const signMs = Math.round(performance.now() - tSignStart);
    inputDetails.push({
      index: i,
      txid: u.txid,
      vout: u.vout,
      valueSat: u.valueSat.toString(),
      profile: u.version,
      sighashHex: inputSighashHex,
      sighashType: inputSighashType,
      addrndHex,
      attempts,
      signMs,
      slhdsaSelfVerified: selfVerified,
      ...(hybridBranchUsed ? { hybridBranchUsed } : {}),
      ...(shrincsBranchUsed ? { shrincsBranchUsed } : {}),
      ...(inputLmsLeaves.length > 0 ? { usedLmsLeaves: inputLmsLeaves } : {}),
      vmMetrics: finalMetrics,
    });
  }

  let libauthVerification: LibauthTxVerificationResult;
  if (sponsorUtxos.length === 0) {
    onProgress?.("Running full @bitauth/libauth transaction verification", 0.96);
    libauthVerification = verifyTransactionWithLibauth(tx, sourceOutputs);
    if (!libauthVerification.standardValid) {
      throw new Error(
        `libauth BCH_2026_05 full transaction verification failed: ${libauthVerification.standardError}`
      );
    }
  } else {
    libauthVerification = {
      standardValid: inputDetails.every((d) => d.vmMetrics.standardValid),
      consensusValid: inputDetails.every((d) => d.vmMetrics.consensusValid),
      inputs: inputDetails.map((d) => d.vmMetrics),
      totalDurationMs:
        Math.round(inputDetails.reduce((s, d) => s + d.vmMetrics.durationMs, 0) * 10) / 10,
    };
  }

  const rawBytes = encodeTransactionBch(tx);
  const rawHex = bytesToHex(rawBytes);
  const txid = hashTransaction(rawBytes);
  const totalOutSat = tx.outputs.reduce((acc, o) => acc + o.valueSatoshis, 0n);
  const actualFee = totalInputSat - totalOutSat;
  const finalSize =
    sponsorUtxos.length > 0
      ? encodeTransactionBch({
          ...tx,
          inputs: tx.inputs.map((inp, idx) =>
            idx >= req.utxos.length
              ? { ...inp, unlockingBytecode: dummySponsorScriptSig }
              : inp
          ),
        }).length
      : rawBytes.length;
  if (finalSize > MAX_STANDARD_TX_SIZE) {
    throw new Error(`Signed transaction size (${finalSize} B) exceeds 100,000 B standard limit`);
  }
  if (actualFee < BigInt(finalSize)) {
    throw new Error(
      `Computed miner fee (${actualFee} sats) is below 1.0 sat/B minimum relay fee (${finalSize} B)`
    );
  }

  const feeSponsorWcRequest =
    sponsorUtxos.length > 0
      ? {
          transaction: rawHex,
          sourceOutputs: tx.inputs.map((inp, idx) => ({
            ...inp,
            ...sourceOutputs[idx],
          })),
          broadcast: true,
          userPrompt: `Co-fund ${(Number(actualFee) / 1e8).toFixed(8)} BCH miner fee for PQVault CashTokens withdrawal`,
        }
      : undefined;

  onProgress?.("Post-quantum transaction signed & verified", 1.0);

  return {
    txid,
    rawHex,
    sizeBytes: finalSize,
    totalInputSat: totalInputSat.toString(),
    recipientAddress: recipient.cashAddr,
    recipientSat: built.recipientSat.toString(),
    changeSat: built.changeSat.toString(),
    feeSat: actualFee.toString(),
    effectiveFeeRate: Number(actualFee) / finalSize,
    opReturnText: req.opReturnText?.trim() || undefined,
    requiresFeeSponsorSignature: sponsorUtxos.length > 0,
    feeSponsorWcRequest,
    usedLmsLeaves: allUsedLmsLeaves,
    inputs: inputDetails,
    outputs: tx.outputs.map((o, idx) => ({
      index: idx,
      valueSat: o.valueSatoshis.toString(),
      lockingScriptHex: bytesToHex(o.lockingBytecode),
      token: libauthTokenToFulcrum(o.token),
      isChange:
        idx >= 1 + extraRecipientTokens.length + decodedExtraRecipients.length &&
        !(opReturnScript && idx === tx.outputs.length - 1),
      ...(built.feeRelayOutputIndex === idx ? { isFeeRelay: true } : {}),
      isOpReturn: Boolean(opReturnScript && idx === tx.outputs.length - 1),
    })),
    ...(built.feeRelayOutputIndex !== undefined
      ? { feeRelayOutputIndex: built.feeRelayOutputIndex }
      : {}),
    libauthVerification,
  };
}

// ─── Multi-TX Pre-Signed Rapid-Burst Sweep (> 100 KB Standard TX Limit) ───────

const SAFE_BATCH_TX_BYTES = 98_500;
const MAX_CHAINED_RELAY_BATCHES = 25;

function estimateVaultInputWireBytes(u: VaultSpendUtxo): number {
  const ssigLen = estimateSingleInputScriptSigBytes(u);
  return 32 + 4 + (ssigLen >= 253 ? 3 : 1) + ssigLen + 4;
}

function estimateTokenOutputWireBytes(tok: LibauthToken, lockingLen: number): number {
  const commLen = tok.nft ? tok.nft.commitment.length : 0;
  const tokenPrefixBytes = 1 + 32 + 1 + (tok.nft ? 1 + commLen : 0) + (tok.amount > 0n ? 9 : 0);
  return 8 + 3 + tokenPrefixBytes + lockingLen;
}

function estimateBatchWireAndDust(params: {
  batchUtxos: VaultSpendUtxo[];
  extraRelayInputBytes: number;
  hasOutgoingRelay: boolean;
  recipientLocking: Uint8Array;
  changeLocking: Uint8Array;
  feeRate: number;
  opReturnBytes: number;
}): {
  estBytes: number;
  requiredFeeSat: bigint;
  minOutSat: bigint;
  batchInSat: bigint;
  surplusSat: bigint;
} {
  const {
    batchUtxos,
    extraRelayInputBytes,
    hasOutgoingRelay,
    recipientLocking,
    changeLocking,
    feeRate,
    opReturnBytes,
  } = params;
  const sweptTokens = buildSweepRecipientTokenOutputs(batchUtxos);
  let bytes = 10 + extraRelayInputBytes;
  for (let i = 0; i < batchUtxos.length; i++) {
    const ssigLen = estimateInputScriptSigBytesInSet(batchUtxos, i);
    bytes += 32 + 4 + (ssigLen >= 253 ? 3 : 1) + ssigLen + 4;
  }
  let minOutSat = 0n;
  if (sweptTokens.length > 0) {
    for (const tok of sweptTokens) {
      bytes += estimateTokenOutputWireBytes(tok, recipientLocking.length);
      minOutSat += getMinTokenOutputSat({
        lockingBytecode: recipientLocking,
        valueSatoshis: 0n,
        token: tok,
      });
    }
  } else {
    bytes += 8 + 1 + recipientLocking.length;
    minOutSat = getOutputDustThreshold({
      lockingBytecode: recipientLocking,
      valueSatoshis: 0n,
    });
  }
  if (hasOutgoingRelay) {
    bytes += 8 + 1 + changeLocking.length;
  }
  if (opReturnBytes > 0) {
    bytes += 12 + opReturnBytes;
  }
  // Small headroom for signature-length variance (e.g., FN-DSA/Schnorr padding)
  const estBytes = bytes + 320;
  const requiredFeeSat = BigInt(Math.ceil(estBytes * feeRate)) + 150n;
  const batchInSat = batchUtxos.reduce((s, u) => s + u.valueSat, 0n);

  // For v7 Mode 2 (sighash_builder), cap batch opCost headroom (~8.1k/plain in, ~26k/token in <= 1.6M)
  const hasV7Escape = batchUtxos.some(
    (u) => isV7AggregatingProfile(u.version) && u.hybridBranch === "migration-escape"
  );
  if (hasV7Escape) {
    const plainCnt = batchUtxos.filter((u) => !u.token).length + (extraRelayInputBytes > 0 ? 1 : 0);
    const tokCnt = batchUtxos.filter((u) => Boolean(u.token)).length;
    const estSighashCost = 48_000 + plainCnt * 8_500 + tokCnt * 26_000 + sweptTokens.length * 22_000;
    if (estSighashCost > 1_600_000) {
      return {
        estBytes: SAFE_BATCH_TX_BYTES + 1,
        requiredFeeSat,
        minOutSat,
        batchInSat,
        surplusSat: batchInSat - requiredFeeSat - minOutSat,
      };
    }
  }

  return {
    estBytes,
    requiredFeeSat,
    minOutSat,
    batchInSat,
    surplusSat: batchInSat - requiredFeeSat - minOutSat,
  };
}

/**
 * Partition a full-sweep UTXO set into standard `< 100 KB` transactions:
 *   - `single`: fits in 1 consensus-atomic transaction (`<= 98,500 B`).
 *   - `disjoint-parallel`: >100 KB, partitioned into independent self-funded batches (0 shared inputs,
 *     0 extra fees, 0 extra LMS leaves) ready to broadcast simultaneously in parallel.
 *   - `chained-sequential`: >100 KB with concentrated BCH (e.g. 1 BCH UTXO + many dust token UTXOs),
 *     pre-signing an exact fee-relay output chain so the final TX leaves 0 satoshis at the vault and
 *     all TXs broadcast back-to-back in milliseconds with zero human/signing delay.
 */
export function planVaultSweepBatches(params: {
  utxos: VaultSpendUtxo[];
  recipientAddress: string;
  changeLockingScriptHex: string;
  feeRateSatPerByte: number;
  opReturnText?: string;
  prefix: CashAddrPrefix;
}): VaultSweepBatchPlan {
  if (params.utxos.length === 0) {
    throw new Error("Select at least one vault UTXO to sweep");
  }
  const recipient = decodeAddress(params.recipientAddress, params.prefix);
  const changeLocking = hexToBytes(params.changeLockingScriptHex);
  const feeRate = Math.max(1.05, params.feeRateSatPerByte);
  const opReturnBytes =
    params.opReturnText && params.opReturnText.trim().length > 0
      ? buildOpReturnScript(params.opReturnText.trim()).length
      : 0;

  // Tier 0: Fits in 1 standard transaction
  const singleEst = estimateBatchWireAndDust({
    batchUtxos: params.utxos,
    extraRelayInputBytes: 0,
    hasOutgoingRelay: false,
    recipientLocking: recipient.lockingScript,
    changeLocking,
    feeRate,
    opReturnBytes,
  });
  if (singleEst.estBytes <= SAFE_BATCH_TX_BYTES) {
    return {
      mode: "single",
      batches: [params.utxos],
      estimatedBatchBytes: [singleEst.estBytes],
      relaySatsOutByBatch: [0n],
      totalInputsIncludingRelays: params.utxos.length,
    };
  }

  const anyTokens = params.utxos.some((u) => Boolean(u.token));
  if (anyTokens && !recipient.tokenAware) {
    throw new Error(
      "Refusing to sweep CashTokens to a non-token-aware address (q…/p…/Legacy). Use a CashTokens-aware address (z… or r…) so tokens are not burned."
    );
  }

  // Helper: evaluate if a disjoint partition satisfies both <= 98.5 KB and independent BCH funding per bin
  const tryDisjointBins = (bins: VaultSpendUtxo[][]): VaultSweepBatchPlan | null => {
    const nonEmpty = bins.filter((b) => b.length > 0);
    if (nonEmpty.length === 0) return null;
    const estBytesArr: number[] = [];
    for (let i = 0; i < nonEmpty.length; i++) {
      const st = estimateBatchWireAndDust({
        batchUtxos: nonEmpty[i],
        extraRelayInputBytes: 0,
        hasOutgoingRelay: false,
        recipientLocking: recipient.lockingScript,
        changeLocking,
        feeRate,
        opReturnBytes: i === 0 ? opReturnBytes : 0,
      });
      if (st.estBytes > SAFE_BATCH_TX_BYTES || st.surplusSat < 0n) {
        return null;
      }
      estBytesArr.push(st.estBytes);
    }
    return {
      mode: "disjoint-parallel",
      batches: nonEmpty,
      estimatedBatchBytes: estBytesArr,
      relaySatsOutByBatch: nonEmpty.map(() => 0n),
      totalInputsIncludingRelays: params.utxos.length,
    };
  };

  // Helper: surplus-first greedy bin packer for disjoint mode
  const packDisjoint = (groupByCategory: boolean): VaultSweepBatchPlan | null => {
    const totalInputWire = params.utxos.reduce((s, _, idx) => {
      const ssigLen = estimateInputScriptSigBytesInSet(params.utxos, idx);
      return s + 32 + 4 + (ssigLen >= 253 ? 3 : 1) + ssigLen + 4;
    }, 0);
    const minBins = Math.max(2, Math.ceil((totalInputWire + 1000) / (SAFE_BATCH_TX_BYTES - 1200)));

    const bins: VaultSpendUtxo[][] = Array.from({ length: minBins }, () => []);
    const binEval = (idx: number, extra: VaultSpendUtxo[] = []) =>
      estimateBatchWireAndDust({
        batchUtxos: [...bins[idx], ...extra],
        extraRelayInputBytes: 0,
        hasOutgoingRelay: false,
        recipientLocking: recipient.lockingScript,
        changeLocking,
        feeRate,
        opReturnBytes: idx === 0 ? opReturnBytes : 0,
      });

    const units: VaultSpendUtxo[][] = [];
    if (groupByCategory) {
      const byCat = new Map<string, VaultSpendUtxo[]>();
      const plain: VaultSpendUtxo[] = [];
      for (const u of params.utxos) {
        if (u.token) {
          const cat = u.token.category.trim().toLowerCase();
          const list = byCat.get(cat) ?? [];
          list.push(u);
          byCat.set(cat, list);
        } else {
          plain.push(u);
        }
      }
      for (const list of byCat.values()) {
        const groupEst = estimateBatchWireAndDust({
          batchUtxos: list,
          extraRelayInputBytes: 0,
          hasOutgoingRelay: false,
          recipientLocking: recipient.lockingScript,
          changeLocking,
          feeRate,
          opReturnBytes: 0,
        });
        if (groupEst.estBytes <= SAFE_BATCH_TX_BYTES) {
          units.push(list);
        } else {
          for (const u of list) units.push([u]);
        }
      }
      for (const p of plain) units.push([p]);
    } else {
      for (const u of params.utxos) units.push([u]);
    }

    // Place highest-value units first onto whichever fitting bin has the lowest BCH surplus
    units.sort((a, b) => {
      const sa = a.reduce((s, u) => s + u.valueSat, 0n);
      const sb = b.reduce((s, u) => s + u.valueSat, 0n);
      return sb > sa ? 1 : sb < sa ? -1 : b.length - a.length;
    });

    for (const unit of units) {
      let bestIdx = -1;
      let bestSurplus = BigInt("9223372036854775807");
      for (let i = 0; i < bins.length; i++) {
        const withUnit = binEval(i, unit);
        if (withUnit.estBytes <= SAFE_BATCH_TX_BYTES) {
          const cur = bins[i].length === 0 ? -BigInt("9223372036854775800") : binEval(i).surplusSat;
          if (cur < bestSurplus) {
            bestSurplus = cur;
            bestIdx = i;
          }
        }
      }
      if (bestIdx === -1) {
        bins.push([...unit]);
      } else {
        bins[bestIdx].push(...unit);
      }
    }

    return tryDisjointBins(bins);
  };

  // Tier 1a (category-grouped disjoint) -> Tier 1b (UTXO-level surplus-balanced disjoint)
  const disjointGrouped = packDisjoint(true);
  if (disjointGrouped) return disjointGrouped;
  const disjointBalanced = packDisjoint(false);
  if (disjointBalanced) return disjointBalanced;

  // Tier 2: Chained fee-relay plan (Batch 0 gets highest-BCH UTXOs and relays exact fees downstream)
  const templateUtxo = params.utxos[0];
  const relayInputBytes = estimateVaultInputWireBytes(templateUtxo);
  const plainChangeDust = getOutputDustThreshold({
    lockingBytecode: changeLocking,
    valueSatoshis: 0n,
  });

  // Sort UTXOs so highest BCH value goes into Batch 0 first (maximizing upstream funding)
  const sorted = [...params.utxos].sort((a, b) => {
    const aPlain = a.token ? 0 : 1;
    const bPlain = b.token ? 0 : 1;
    if (b.valueSat !== a.valueSat) return b.valueSat > a.valueSat ? 1 : -1;
    return bPlain - aPlain;
  });

  const chainBatches: VaultSpendUtxo[][] = [];
  let cursor = 0;
  while (cursor < sorted.length) {
    const batchIdx = chainBatches.length;
    if (batchIdx >= MAX_CHAINED_RELAY_BATCHES) {
      throw new Error(
        `Chained multi-TX sweep exceeds safe ${MAX_CHAINED_RELAY_BATCHES}-transaction mempool chain limit`
      );
    }
    const batch: VaultSpendUtxo[] = [];
    const extraInBytes = batchIdx > 0 ? relayInputBytes : 0;
    const reserveOutgoingRelay = true;
    while (cursor < sorted.length) {
      const candidate = [...batch, sorted[cursor]];
      const st = estimateBatchWireAndDust({
        batchUtxos: candidate,
        extraRelayInputBytes: extraInBytes,
        hasOutgoingRelay: reserveOutgoingRelay,
        recipientLocking: recipient.lockingScript,
        changeLocking,
        feeRate,
        opReturnBytes: batchIdx === 0 ? opReturnBytes : 0,
      });
      if (st.estBytes > SAFE_BATCH_TX_BYTES) {
        if (batch.length === 0) {
          throw new Error(
            `Single vault input (${st.estBytes} B) with fee relay exceeds 100,000 B standard TX limit`
          );
        }
        break;
      }
      batch.push(sorted[cursor]);
      cursor++;
    }
    chainBatches.push(batch);
  }

  // Compute exact backwards fee-relay amounts from Batch K-1 down to Batch 1
  const K = chainBatches.length;
  const relaySatsOutByBatch: bigint[] = Array.from({ length: K }, () => 0n);
  const estBytesArr: number[] = Array.from({ length: K }, () => 0);

  let downstreamRelay = 0n;
  for (let j = K - 1; j >= 1; j--) {
    const hasOutRelay = j < K - 1;
    const st = estimateBatchWireAndDust({
      batchUtxos: chainBatches[j],
      extraRelayInputBytes: relayInputBytes,
      hasOutgoingRelay: hasOutRelay,
      recipientLocking: recipient.lockingScript,
      changeLocking,
      feeRate,
      opReturnBytes: 0,
    });
    estBytesArr[j] = st.estBytes;
    const neededFromPrev = st.requiredFeeSat + st.minOutSat + downstreamRelay - st.batchInSat + 500n;
    const relayAmount = neededFromPrev > plainChangeDust ? neededFromPrev : plainChangeDust;
    relaySatsOutByBatch[j - 1] = relayAmount;
    downstreamRelay = relayAmount;
  }

  const batch0St = estimateBatchWireAndDust({
    batchUtxos: chainBatches[0],
    extraRelayInputBytes: 0,
    hasOutgoingRelay: K > 1,
    recipientLocking: recipient.lockingScript,
    changeLocking,
    feeRate,
    opReturnBytes,
  });
  estBytesArr[0] = batch0St.estBytes;

  if (batch0St.batchInSat < batch0St.requiredFeeSat + batch0St.minOutSat + relaySatsOutByBatch[0]) {
    const totalVaultBch = params.utxos.reduce((s, u) => s + u.valueSat, 0n);
    const totalNeed =
      batch0St.requiredFeeSat +
      batch0St.minOutSat +
      relaySatsOutByBatch[0] -
      batch0St.batchInSat +
      totalVaultBch;
    throw new Error(
      `Insufficient vault BCH to self-fund this ${K}-TX rapid-burst sweep (~${totalNeed.toLocaleString()} sat needed including fees and token dust; vault holds ${totalVaultBch.toLocaleString()} sat). Deposit a small amount of BCH into this vault first.`
    );
  }

  return {
    mode: "chained-sequential",
    batches: chainBatches,
    estimatedBatchBytes: estBytesArr,
    relaySatsOutByBatch,
    totalInputsIncludingRelays: params.utxos.length + (K - 1),
  };
}

/**
 * Plan, pre-sign, and locally verify inside `@bitauth/libauth` `BCH_2026_05` VM a full vault sweep
 * (1 TX if `<= 100 KB`, or `K` pre-signed standard `< 100 KB` transactions if `> 100 KB`) ready for
 * immediate rapid-burst broadcast with zero change left at the vault address.
 */
export function buildAndSignVaultSweepBatch(
  req: Omit<
    VaultSpendRequest,
    "bchAmountSat" | "sendMaxBch" | "sendMinimalTokenSats" | "sweepAllTokens" | "feeRelayOutputSat" | "tokenTransfer" | "extraRecipients" | "feeSponsor"
  >,
  onProgress?: SlhDsaProgressCallback
): SignedVaultSweepBatch {
  const plan = planVaultSweepBatches({
    utxos: req.utxos,
    recipientAddress: req.recipientAddress,
    changeLockingScriptHex: req.changeLockingScriptHex,
    feeRateSatPerByte: req.feeRateSatPerByte,
    opReturnText: req.opReturnText,
    prefix: req.prefix,
  });

  // Pre-validate total stateful LMS leaf capacity across ALL batches (including fee-relay inputs!)
  // BEFORE signing Batch 0 so a multi-TX sweep never partially consumes leaves and then fails mid-batch.
  const lmsCursorByVaultLeg = new Map<string, number>();
  for (const u of req.utxos) {
    if (u.lmsStartQByLeg) {
      for (const [legKey, q] of Object.entries(u.lmsStartQByLeg)) {
        const k = `${u.vaultId ?? u.pubkey32Hex}:${legKey}`;
        const prev = lmsCursorByVaultLeg.get(k);
        if (prev === undefined || q > prev) lmsCursorByVaultLeg.set(k, q);
      }
    }
  }
  {
    const template = req.utxos[0];
    const templateLegs = resolveLegSecretsForUtxo(template);
    const activeIndices: number[] = [];
    if (template.version === "shrincs-dual") {
      if ((template.shrincsBranch ?? "fast-lms") === "fast-lms") activeIndices.push(1);
    } else if (isUniversalHybridEscapeProfile(template.version)) {
      activeIndices.push((template.hybridBranch ?? "hybrid") === "hybrid" ? 1 : 2);
    } else {
      for (let idx = 0; idx < templateLegs.length; idx++) activeIndices.push(idx);
    }
    for (const legIdx of activeIndices) {
      const leg = templateLegs[legIdx];
      if (leg && !("external" in leg) && (leg.kind === "lms-m32-h5" || leg.kind === "lms-m24-h5")) {
        const k = `${template.vaultId ?? template.pubkey32Hex}:${legIdx}`;
        const startQ = lmsCursorByVaultLeg.get(k) ?? 0;
        const maxLeaves = LMS_PARAMS[leg.kind].maxLeaves;
        if (startQ + plan.totalInputsIncludingRelays > maxLeaves) {
          throw new Error(
            `Not enough remaining one-time ${leg.kind.toUpperCase()} leaves for this ${plan.batches.length}-TX sweep (need ${plan.totalInputsIncludingRelays} leaves including fee relays, only ${Math.max(0, maxLeaves - startQ)} left)`
          );
        }
      }
    }
  }

  const templateUtxo = req.utxos[0];
  const signedTxs: SignedVaultTransaction[] = [];
  const allUsedLmsLeaves: UsedLmsLeafRecord[] = [];
  let prevRelay: { txid: string; vout: number; valueSat: bigint } | null = null;

  const totalBatches = plan.batches.length;
  for (let j = 0; j < totalBatches; j++) {
    const baseInputs = plan.batches[j];
    const batchInputs: VaultSpendUtxo[] = [];

    if (plan.mode === "chained-sequential" && j > 0) {
      if (!prevRelay) {
        throw new Error(`Internal error: missing fee-relay outpoint for batch #${j + 1}`);
      }
      batchInputs.push({
        ...templateUtxo,
        txid: prevRelay.txid,
        vout: prevRelay.vout,
        valueSat: prevRelay.valueSat,
        token: undefined,
      });
    }
    batchInputs.push(...baseInputs);

    // Stamp monotonic per-leg LMS starting cursors onto every input of this batch
    const stampedInputs: VaultSpendUtxo[] = batchInputs.map((u) => {
      const nextMap: Record<number, number> = { ...(u.lmsStartQByLeg ?? {}) };
      for (const [k, q] of lmsCursorByVaultLeg.entries()) {
        const prefixKey = `${u.vaultId ?? u.pubkey32Hex}:`;
        if (k.startsWith(prefixKey)) {
          const legIdx = Number(k.slice(prefixKey.length));
          nextMap[legIdx] = Math.max(nextMap[legIdx] ?? 0, q);
        }
      }
      return {
        ...u,
        ...(Object.keys(nextMap).length > 0 ? { lmsStartQByLeg: nextMap } : {}),
      };
    });

    const relayOutSat = plan.relaySatsOutByBatch[j] ?? 0n;
    const tx = buildAndSignVaultSpend(
      {
        utxos: stampedInputs,
        recipientAddress: req.recipientAddress,
        bchAmountSat: 0n,
        sendMaxBch: true,
        sweepAllTokens: true,
        ...(relayOutSat > 0n ? { feeRelayOutputSat: relayOutSat } : {}),
        changeLockingScriptHex: req.changeLockingScriptHex,
        feeRateSatPerByte: req.feeRateSatPerByte,
        opReturnText: j === 0 ? req.opReturnText : undefined,
        prefix: req.prefix,
      },
      (stage, frac) => {
        const label = totalBatches > 1 ? `[TX ${j + 1}/${totalBatches}] ${stage}` : stage;
        onProgress?.(label, (j + frac) / totalBatches);
      }
    );

    signedTxs.push(tx);
    for (const used of tx.usedLmsLeaves) {
      allUsedLmsLeaves.push(used);
      const k = `${used.vaultId}:${used.legIndex}`;
      lmsCursorByVaultLeg.set(k, Math.max(lmsCursorByVaultLeg.get(k) ?? 0, used.usedQ + 1));
    }

    if (relayOutSat > 0n) {
      if (tx.feeRelayOutputIndex === undefined) {
        throw new Error(`Internal error: batch #${j + 1} did not emit expected fee-relay output`);
      }
      prevRelay = {
        txid: tx.txid,
        vout: tx.feeRelayOutputIndex,
        valueSat: relayOutSat,
      };
    } else {
      prevRelay = null;
    }
  }

  const totalSizeBytes = signedTxs.reduce((s, t) => s + t.sizeBytes, 0);
  const totalFeeSat = signedTxs.reduce((s, t) => s + BigInt(t.feeSat), 0n);
  const totalRecipientSat = signedTxs.reduce((s, t) => s + BigInt(t.recipientSat), 0n);

  onProgress?.(
    totalBatches > 1
      ? `All ${totalBatches} transactions pre-signed & verified in @bitauth/libauth VM`
      : "Post-quantum transaction signed & verified",
    1.0
  );

  return {
    mode: plan.mode,
    transactions: signedTxs,
    totalInputCount: plan.totalInputsIncludingRelays,
    totalSizeBytes,
    totalFeeSat: totalFeeSat.toString(),
    totalRecipientSat: totalRecipientSat.toString(),
    usedLmsLeaves: allUsedLmsLeaves,
  };
}

// ─── Deposit Transaction Builder (Cashonize / WC2) ───────────────────────────

export interface DepositFungibleTokenRequest {
  category: string;
  amount: bigint;
}

export interface DepositParams {
  walletAddress: string;
  walletUtxos: FulcrumUtxo[];
  vaultLockingScriptHex: string;
  vaultLabel: string;
  bchDepositSat: bigint;
  /** Legacy full-UTXO selection (preserved for backward compatibility). */
  selectedTokenUtxoKeys?: string[];
  /** Aggregate fungible token amounts per category (consolidates into 1 vault UTXO per category). */
  selectedFungibleTokens?: DepositFungibleTokenRequest[];
  /** Specific NFT UTXO keys (`tx_hash:tx_pos`) to deposit into the vault. */
  selectedNftUtxoKeys?: string[];
  prefix: CashAddrPrefix;
  feeRateSatPerByte?: number;
}

export interface DepositWcPayload {
  wcRequest: {
    transaction: string;
    sourceOutputs: Array<Input & Output>;
    broadcast: boolean;
    userPrompt: string;
  };
  wireParams: unknown;
  estimatedFeeSat: bigint;
  totalDepositedBchSat: bigint;
  depositedTokens: FulcrumTokenData[];
}

const MAX_CASHTOKEN_FT_AMOUNT_TX = 9_223_372_036_854_775_807n;

/**
 * Estimate the BCH (in satoshis) required for a PQ vault to self-fund a full withdrawal
 * without needing an external fee-sponsor wallet.
 *
 * Uses the worst-case scriptSig size (max of primary branch and Q-Day escape / recovery fallback)
 * at `feeRateSatPerByte` (default 1.25 sat/B, providing safe headroom above the 1.15 sat/B default
 * withdrawal rate) and rounds up to the nearest 1,000 sat.
 */
export function estimateVaultWithdrawalFeeSat(params: {
  expectedScriptSigBytes: number;
  fallbackScriptSigBytes?: number;
  followerScriptSigBytes?: number;
  inputCount: number;
  tokenOutputCount?: number;
  feeRateSatPerByte?: number;
}): bigint {
  const inputs = Math.max(1, Math.floor(params.inputCount));
  const tokOuts = Math.max(0, Math.floor(params.tokenOutputCount ?? 0));
  const leaderScriptSig = Math.max(
    1,
    params.expectedScriptSigBytes,
    params.fallbackScriptSigBytes ?? 0
  );
  const followerScriptSig = params.followerScriptSigBytes ?? leaderScriptSig;
  const rate = params.feeRateSatPerByte ?? 1.25;
  const estBytes =
    (leaderScriptSig + 45) +
    Math.max(0, inputs - 1) * (followerScriptSig + 45) +
    tokOuts * 100 +
    220;
  const rawSat = Math.ceil(estBytes * rate);
  const rounded = Math.ceil(rawSat / 1000) * 1000;
  return BigInt(Math.max(2000, rounded));
}

export interface AggregateDepositPlan {
  chosenTokenUtxos: FulcrumUtxo[];
  vaultTokenOutputs: Output[];
  walletTokenChangeOutputs: Output[];
}

/**
 * Deterministically plan an aggregate CashTokens deposit:
 * - Consolidates each requested fungible token category into 1 FT-only vault output.
 * - Sends each selected NFT in its own NFT-only vault output (avoiding ambiguous FT+empty-immutable-NFT outputs).
 * - Prefers FT-only wallet UTXOs before touching FT+NFT UTXOs.
 * - Emits exact wallet change outputs for all leftover FT and unselected co-located NFTs,
 *   verified by a strict token conservation check so nothing is ever silently burned.
 */
export function planAggregateDepositTokens(params: {
  walletUtxos: FulcrumUtxo[];
  walletLocking: Uint8Array;
  vaultLocking: Uint8Array;
  selectedFungibleTokens?: DepositFungibleTokenRequest[];
  selectedNftUtxoKeys?: string[];
}): AggregateDepositPlan {
  const { walletUtxos, walletLocking, vaultLocking } = params;
  const vaultTokenOutputs: Output[] = [];
  const walletTokenChangeOutputs: Output[] = [];

  // 1. Validate & deduplicate requested fungible token amounts per category
  const requestedFtByCat = new Map<string, bigint>();
  for (const req of params.selectedFungibleTokens ?? []) {
    const cat = req.category.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(cat)) {
      throw new Error(`Invalid CashTokens category "${req.category}"`);
    }
    if (req.amount < 0n) {
      throw new Error("Token deposit amount cannot be negative");
    }
    if (req.amount === 0n) continue;
    const nextAmt = (requestedFtByCat.get(cat) ?? 0n) + req.amount;
    if (nextAmt > MAX_CASHTOKEN_FT_AMOUNT_TX) {
      throw new Error("Token deposit amount exceeds CashTokens maximum (2^63 - 1)");
    }
    requestedFtByCat.set(cat, nextAmt);
  }

  // 2. Select explicitly requested NFT UTXOs first
  const chosenByKey = new Map<string, FulcrumUtxo>();
  const selectedNftSet = new Set(params.selectedNftUtxoKeys ?? []);
  const selectedNftUtxos: FulcrumUtxo[] = [];
  for (const u of walletUtxos) {
    const key = `${u.tx_hash}:${u.tx_pos}`;
    if (u.token_data?.nft && selectedNftSet.has(key)) {
      chosenByKey.set(key, u);
      selectedNftUtxos.push(u);
    }
  }

  // 3. Select wallet UTXOs to cover each requested FT category (prefer FT-only UTXOs first!)
  for (const [cat, targetAmt] of requestedFtByCat.entries()) {
    let gathered = 0n;
    for (const u of chosenByKey.values()) {
      if (u.token_data?.category.trim().toLowerCase() === cat) {
        gathered += BigInt(u.token_data.amount || "0");
      }
    }
    if (gathered < targetAmt) {
      const candidates = walletUtxos
        .filter((u) => {
          const key = `${u.tx_hash}:${u.tx_pos}`;
          if (chosenByKey.has(key)) return false;
          return (
            u.token_data?.category.trim().toLowerCase() === cat &&
            BigInt(u.token_data.amount || "0") > 0n
          );
        })
        .sort((a, b) => {
          // Prefer FT-only UTXOs over FT+NFT UTXOs so unselected NFTs stay untouched when possible
          const aHasNft = a.token_data?.nft ? 1 : 0;
          const bHasNft = b.token_data?.nft ? 1 : 0;
          if (aHasNft !== bHasNft) return aHasNft - bHasNft;
          const aAmt = BigInt(a.token_data?.amount || "0");
          const bAmt = BigInt(b.token_data?.amount || "0");
          return bAmt > aAmt ? 1 : bAmt < aAmt ? -1 : 0;
        });
      for (const u of candidates) {
        if (gathered >= targetAmt) break;
        chosenByKey.set(`${u.tx_hash}:${u.tx_pos}`, u);
        gathered += BigInt(u.token_data?.amount || "0");
      }
    }
    if (gathered < targetAmt) {
      throw new Error(
        `Insufficient fungible token balance for category ${cat.slice(0, 12)}… (need ${targetAmt}, available ${gathered})`
      );
    }
  }

  const chosenTokenUtxos = Array.from(chosenByKey.values());

  // 4. Build consolidated vault outputs (1 FT output per requested category + 1 NFT output per selected NFT)
  const vaultFtByCat = new Map<string, bigint>();
  const vaultNftsByCat = new Map<
    string,
    Array<{ capability: "none" | "mutable" | "minting"; commitment: string }>
  >();

  for (const [cat, amount] of requestedFtByCat.entries()) {
    vaultFtByCat.set(cat, amount);
    const tok: LibauthToken = { category: hexToBytes(cat), amount };
    vaultTokenOutputs.push({
      lockingBytecode: vaultLocking,
      valueSatoshis: getMinTokenOutputSat({
        lockingBytecode: vaultLocking,
        valueSatoshis: 0n,
        token: tok,
      }),
      token: tok,
    });
  }

  for (const u of selectedNftUtxos) {
    const td = u.token_data!;
    const cat = td.category.trim().toLowerCase();
    const nft = td.nft!;
    const comm = (nft.commitment || "").trim().toLowerCase();
    const list = vaultNftsByCat.get(cat) ?? [];
    list.push({ capability: nft.capability, commitment: comm });
    vaultNftsByCat.set(cat, list);

    const tok: LibauthToken = {
      category: hexToBytes(cat),
      amount: 0n,
      nft: { capability: nft.capability, commitment: hexToBytes(comm) },
    };
    vaultTokenOutputs.push({
      lockingBytecode: vaultLocking,
      valueSatoshis: getMinTokenOutputSat({
        lockingBytecode: vaultLocking,
        valueSatoshis: 0n,
        token: tok,
      }),
      token: tok,
    });
  }

  // 5. Compute exact wallet token change so NO unselected FT or co-located NFT is ever burned!
  const inFtByCat = new Map<string, bigint>();
  const inNftsByCat = new Map<
    string,
    Array<{ capability: "none" | "mutable" | "minting"; commitment: string }>
  >();
  for (const u of chosenTokenUtxos) {
    const td = u.token_data!;
    const cat = td.category.trim().toLowerCase();
    const amt = BigInt(td.amount || "0");
    if (amt > 0n) inFtByCat.set(cat, (inFtByCat.get(cat) ?? 0n) + amt);
    if (td.nft) {
      const list = inNftsByCat.get(cat) ?? [];
      list.push({
        capability: td.nft.capability,
        commitment: (td.nft.commitment || "").trim().toLowerCase(),
      });
      inNftsByCat.set(cat, list);
    }
  }

  const remFtByCat = new Map<string, bigint>(inFtByCat);
  for (const [cat, sentAmt] of vaultFtByCat.entries()) {
    const left = (remFtByCat.get(cat) ?? 0n) - sentAmt;
    if (left < 0n) throw new Error(`Internal token conservation error for ${cat}`);
    if (left > 0n) remFtByCat.set(cat, left);
    else remFtByCat.delete(cat);
  }

  const remNftsByCat = new Map<
    string,
    Array<{ capability: "none" | "mutable" | "minting"; commitment: string }>
  >();
  for (const [cat, list] of inNftsByCat.entries()) {
    remNftsByCat.set(cat, [...list]);
  }
  for (const [cat, sentNfts] of vaultNftsByCat.entries()) {
    const rem = remNftsByCat.get(cat) ?? [];
    for (const sn of sentNfts) {
      const idx = rem.findIndex(
        (item) => item.capability === sn.capability && item.commitment === sn.commitment
      );
      if (idx === -1) throw new Error(`Internal NFT conservation error for ${cat}`);
      rem.splice(idx, 1);
    }
    if (rem.length === 0) remNftsByCat.delete(cat);
  }

  for (const [cat, nfts] of remNftsByCat.entries()) {
    for (const nft of nfts) {
      // Never pair FT with an empty-commitment immutable NFT (keeps outputs introspection-clean)
      const isEmptyImmutable = nft.capability === "none" && nft.commitment.length === 0;
      const pairedFt = isEmptyImmutable ? 0n : (remFtByCat.get(cat) ?? 0n);
      if (pairedFt > 0n) remFtByCat.delete(cat);
      const tok: LibauthToken = {
        category: hexToBytes(cat),
        amount: pairedFt,
        nft: { capability: nft.capability, commitment: hexToBytes(nft.commitment) },
      };
      walletTokenChangeOutputs.push({
        lockingBytecode: walletLocking,
        valueSatoshis: getMinTokenOutputSat({
          lockingBytecode: walletLocking,
          valueSatoshis: 0n,
          token: tok,
        }),
        token: tok,
      });
    }
  }
  for (const [cat, amt] of remFtByCat.entries()) {
    if (amt <= 0n) continue;
    const tok: LibauthToken = { category: hexToBytes(cat), amount: amt };
    walletTokenChangeOutputs.push({
      lockingBytecode: walletLocking,
      valueSatoshis: getMinTokenOutputSat({
        lockingBytecode: walletLocking,
        valueSatoshis: 0n,
        token: tok,
      }),
      token: tok,
    });
  }

  // Conservation invariant check across all inputs vs (vault + wallet change) outputs
  const outFtCheck = new Map<string, bigint>();
  const outNftCountCheck = new Map<string, number>();
  for (const o of [...vaultTokenOutputs, ...walletTokenChangeOutputs]) {
    if (!o.token) continue;
    const cat = bytesToHex(o.token.category).toLowerCase();
    if (o.token.amount > 0n) {
      outFtCheck.set(cat, (outFtCheck.get(cat) ?? 0n) + o.token.amount);
    }
    if (o.token.nft) {
      outNftCountCheck.set(cat, (outNftCountCheck.get(cat) ?? 0) + 1);
    }
  }
  for (const [cat, amt] of inFtByCat.entries()) {
    if ((outFtCheck.get(cat) ?? 0n) !== amt) {
      throw new Error(`Fungible token conservation check failed for ${cat}`);
    }
  }
  for (const [cat, list] of inNftsByCat.entries()) {
    if ((outNftCountCheck.get(cat) ?? 0) !== list.length) {
      throw new Error(`NFT conservation check failed for ${cat}`);
    }
  }

  return { chosenTokenUtxos, vaultTokenOutputs, walletTokenChangeOutputs };
}

export function buildDepositWcRequest(params: DepositParams): DepositWcPayload {
  const walletDecoded = decodeAddress(params.walletAddress, params.prefix);
  const walletLocking = walletDecoded.lockingScript;
  const vaultLocking = hexToBytes(params.vaultLockingScriptHex);
  const feeRate = params.feeRateSatPerByte ?? 1.2;

  const plainUtxos = params.walletUtxos
    .filter((u) => !u.token_data)
    .sort((a, b) => b.value - a.value);

  const useAggregateMode =
    params.selectedFungibleTokens !== undefined || params.selectedNftUtxoKeys !== undefined;

  let chosenTokenUtxos: FulcrumUtxo[] = [];
  let tokenOutputs: Output[] = [];
  let walletTokenChangeOutputs: Output[] = [];

  if (useAggregateMode) {
    const plan = planAggregateDepositTokens({
      walletUtxos: params.walletUtxos,
      walletLocking,
      vaultLocking,
      selectedFungibleTokens: params.selectedFungibleTokens,
      selectedNftUtxoKeys: params.selectedNftUtxoKeys,
    });
    chosenTokenUtxos = plan.chosenTokenUtxos;
    tokenOutputs = plan.vaultTokenOutputs;
    walletTokenChangeOutputs = plan.walletTokenChangeOutputs;
  } else {
    const selectedTokSet = new Set(params.selectedTokenUtxoKeys ?? []);
    chosenTokenUtxos = params.walletUtxos.filter(
      (u) => u.token_data && selectedTokSet.has(`${u.tx_hash}:${u.tx_pos}`)
    );
    // Consolidate same-category FT-only UTXOs into a single vault UTXO (fewer UTXOs & lower withdrawal fees)
    const consolidatedFtOnlyByCat = new Map<string, bigint>();
    const nftCarryingUtxos: FulcrumUtxo[] = [];
    for (const u of chosenTokenUtxos) {
      const td = u.token_data!;
      if (!td.nft && BigInt(td.amount || "0") > 0n) {
        const cat = td.category.trim().toLowerCase();
        const nextAmt = (consolidatedFtOnlyByCat.get(cat) ?? 0n) + BigInt(td.amount || "0");
        if (nextAmt > MAX_CASHTOKEN_FT_AMOUNT_TX) {
          throw new Error("Consolidated token deposit amount exceeds CashTokens maximum (2^63 - 1)");
        }
        consolidatedFtOnlyByCat.set(cat, nextAmt);
      } else {
        nftCarryingUtxos.push(u);
      }
    }
    tokenOutputs = [
      ...Array.from(consolidatedFtOnlyByCat.entries()).map(([cat, amount]) => {
        const tok: LibauthToken = { category: hexToBytes(cat), amount };
        const minSat = getMinTokenOutputSat({
          lockingBytecode: vaultLocking,
          valueSatoshis: 0n,
          token: tok,
        });
        return {
          lockingBytecode: vaultLocking,
          valueSatoshis: minSat,
          token: tok,
        };
      }),
      ...nftCarryingUtxos.map((u) => {
        const tok = fulcrumTokenToLibauth(u.token_data);
        const minSat = getMinTokenOutputSat({
          lockingBytecode: vaultLocking,
          valueSatoshis: 0n,
          token: tok,
        });
        return {
          lockingBytecode: vaultLocking,
          valueSatoshis: minSat,
          token: tok,
        };
      }),
    ];
  }

  const selected: FulcrumUtxo[] = [...chosenTokenUtxos];
  let totalInSat = selected.reduce((s, u) => s + BigInt(u.value), 0n);

  const plainVaultDust = getOutputDustThreshold({
    lockingBytecode: vaultLocking,
    valueSatoshis: 0n,
  });

  const extraPlainDeposit = params.bchDepositSat > 0n ? params.bchDepositSat : 0n;

  const vaultLockLabel = isPayToScriptHash20(vaultLocking) ? "P2SH20" : "P2SH32";
  if (tokenOutputs.length === 0 && extraPlainDeposit < plainVaultDust) {
    throw new Error(`Plain BCH deposit to ${vaultLockLabel} must be at least ${plainVaultDust} sats`);
  }

  const vaultOutputs: Output[] = [];
  if (tokenOutputs.length > 0) {
    if (extraPlainDeposit > 0n) {
      const count = BigInt(tokenOutputs.length);
      const perOutput = extraPlainDeposit / count;
      const remainder = extraPlainDeposit % count;
      for (let idx = 0; idx < tokenOutputs.length; idx++) {
        tokenOutputs[idx].valueSatoshis += perOutput + (BigInt(idx) < remainder ? 1n : 0n);
      }
    }
    vaultOutputs.push(...tokenOutputs);
  } else {
    vaultOutputs.push({
      lockingBytecode: vaultLocking,
      valueSatoshis: extraPlainDeposit,
    });
  }

  const walletTokenChangeSat = walletTokenChangeOutputs.reduce((s, o) => s + o.valueSatoshis, 0n);
  const targetOutSat =
    vaultOutputs.reduce((s, o) => s + o.valueSatoshis, 0n) + walletTokenChangeSat;

  const compactSizeBytes = (n: number): number => (n < 253 ? 1 : n <= 0xffff ? 3 : 5);
  const estimateOutputWireBytes = (o: Output): number => {
    let tokenPrefixBytes = 0;
    if (o.token) {
      tokenPrefixBytes = 1 + 32 + 1;
      if (o.token.nft) {
        const commLen = o.token.nft.commitment.length;
        if (commLen > 0) {
          tokenPrefixBytes += compactSizeBytes(commLen) + commLen;
        }
      }
      if (o.token.amount > 0n) {
        tokenPrefixBytes += 9;
      }
    }
    const payloadLen = tokenPrefixBytes + o.lockingBytecode.length;
    return 8 + compactSizeBytes(payloadLen) + payloadLen;
  };

  const knownOutputsBytes =
    vaultOutputs.reduce((s, o) => s + estimateOutputWireBytes(o), 0) +
    walletTokenChangeOutputs.reduce((s, o) => s + estimateOutputWireBytes(o), 0);
  const walletChangeOutBytes = 8 + compactSizeBytes(walletLocking.length) + walletLocking.length;
  const maxOutCount = vaultOutputs.length + walletTokenChangeOutputs.length + 1;

  const estimateFee = (inCount: number) =>
    BigInt(
      Math.ceil(
        (8 +
          compactSizeBytes(inCount) +
          compactSizeBytes(maxOutCount) +
          inCount * 148 +
          knownOutputsBytes +
          walletChangeOutBytes) *
          feeRate
      )
    );

  let feeSat = estimateFee(Math.max(selected.length, 1));
  for (const u of plainUtxos) {
    if (totalInSat >= targetOutSat + feeSat) break;
    selected.push(u);
    totalInSat += BigInt(u.value);
    feeSat = estimateFee(selected.length);
  }

  if (selected.length === 0 || totalInSat < targetOutSat + feeSat) {
    throw new Error(
      `Insufficient wallet BCH balance: need ${targetOutSat + feeSat} sats (including ~${feeSat} sat fee), available ${totalInSat} sats`
    );
  }

  const walletChangeDust = getOutputDustThreshold({
    lockingBytecode: walletLocking,
    valueSatoshis: 0n,
  });
  const changeSat = totalInSat - targetOutSat - feeSat;
  const outputs: Output[] = [...vaultOutputs, ...walletTokenChangeOutputs];
  if (changeSat >= walletChangeDust) {
    outputs.push({
      lockingBytecode: walletLocking,
      valueSatoshis: changeSat,
    });
  }

  const inputs: Input[] = selected.map((u) => ({
    outpointIndex: u.tx_pos,
    outpointTransactionHash: hexToBytes(u.tx_hash),
    sequenceNumber: DEFAULT_SEQUENCE,
    unlockingBytecode: new Uint8Array(0),
  }));

  const sourceOutputs: Array<Input & Output> = selected.map((u, i) => ({
    ...inputs[i],
    lockingBytecode: walletLocking,
    valueSatoshis: BigInt(u.value),
    ...(u.token_data ? { token: fulcrumTokenToLibauth(u.token_data) } : {}),
  }));

  const tx: TransactionBch = {
    version: 2,
    inputs,
    outputs,
    locktime: 0,
  };

  const txBytes = encodeTransactionBch(tx);
  if (txBytes.length + selected.length * 110 > MAX_STANDARD_TX_SIZE) {
    throw new Error("Deposit transaction exceeds 100,000 B BCH standard transaction size limit");
  }
  const txHex = bytesToHex(txBytes);
  const totalDepositedBchSat = vaultOutputs.reduce((s, o) => s + o.valueSatoshis, 0n);
  const depositedTokens: FulcrumTokenData[] = tokenOutputs
    .map((o) => libauthTokenToFulcrum(o.token))
    .filter((t): t is FulcrumTokenData => Boolean(t));
  const tokenSummary =
    depositedTokens.length > 0 ? ` + ${depositedTokens.length} CashToken UTXO(s)` : "";

  const wcRequest = {
    transaction: txHex,
    sourceOutputs,
    broadcast: true,
    userPrompt: `Deposit ${(Number(totalDepositedBchSat) / 1e8).toFixed(8)} BCH${tokenSummary} into ${params.vaultLabel} (PQVault ${vaultLockLabel})`,
  };

  const wireParams = JSON.parse(stringify(wcRequest));

  return {
    wcRequest,
    wireParams,
    estimatedFeeSat: totalInSat - outputs.reduce((s, o) => s + o.valueSatoshis, 0n),
    totalDepositedBchSat,
    depositedTokens,
  };
}
