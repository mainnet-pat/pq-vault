/**
 * Main-thread safe air-gapped spend package schema, validation, and raw BCH transaction preview
 * decoder powered by `@bitauth/libauth` (imports ZERO worker-only signing crypto).
 */

import {
  OpcodesBch,
  binToHex,
  binToUtf8,
  decodeTransactionBch,
  hashTransaction,
  isHex,
} from "@bitauth/libauth";
import { hexToBytes } from "../crypto/bytes";
import { type CashAddrPrefix, lockingScriptToAddress } from "../bch/cashaddr";
import type { BchNetworkId } from "../network/config";
import type { FulcrumTokenData } from "../network/fulcrum";
import type { VaultProfileId } from "./composite-script";

export interface OfflineExtraRecipient {
  address: string;
  amountSat: string;
}

export interface OfflineSpendUtxo {
  vaultId: string;
  txid: string;
  vout: number;
  valueSat: string;
  lockingScriptHex: string;
  redeemScriptHex: string;
  pubkey32Hex: string;
  version: VaultProfileId;
  hybridBranch?: "hybrid" | "migration-escape";
  shrincsBranch?: "fast-lms" | "fallback-slhdsa";
  lmsStartQByLeg?: Record<number, number>;
  token?: FulcrumTokenData;
}

export interface OfflineTokenTransferSpec {
  category: string;
  ftAmount: string;
  sendNft: boolean;
  nftCapability?: "none" | "mutable" | "minting";
  nftCommitmentHex?: string;
}

export interface UnsignedVaultSpendPackageV1 {
  format: "pqvault-unsigned-spend-v1";
  createdAt: string;
  network: BchNetworkId;
  vault: {
    id: string;
    label: string;
    version: VaultProfileId;
    pubkey32Hex: string;
    cashAddr: string;
    tokenCashAddr: string;
    lockingScriptHex: string;
    redeemScriptHex: string;
  };
  utxos: OfflineSpendUtxo[];
  recipientAddress: string;
  bchAmountSat: string;
  sendMaxBch: boolean;
  sendMinimalTokenSats?: boolean;
  /** Sweep 100% of every CashToken FT category and NFT to `recipientAddress` (zero token change). */
  sweepAllTokens?: boolean;
  extraRecipients?: OfflineExtraRecipient[];
  changeLockingScriptHex: string;
  feeRateSatPerByte: number;
  tokenTransfer?: OfflineTokenTransferSpec;
  opReturnText?: string;
}

export interface SignedVaultTxPackageV1 {
  format: "pqvault-signed-tx-v1";
  createdAt: string;
  network: BchNetworkId;
  txid: string;
  rawHex: string;
  sizeBytes: number;
  feeSat: string;
}

export interface SignedVaultTxBatchPackageV1 {
  format: "pqvault-signed-batch-v1";
  createdAt: string;
  network: BchNetworkId;
  mode: "disjoint-parallel" | "chained-sequential";
  transactions: SignedVaultTxPackageV1[];
}

export interface DecodedSignedBatchPreview {
  isBatch: boolean;
  mode: "single" | "disjoint-parallel" | "chained-sequential";
  packageNetwork?: BchNetworkId;
  items: Array<{
    rawHex: string;
    preview: DecodedRawTxPreview;
  }>;
}

export interface DecodedRawTxOutputPreview {
  index: number;
  valueSat: string;
  address: string | null;
  scriptType: string;
  opReturnText?: string;
  token?: FulcrumTokenData;
}

export interface DecodedRawTxPreview {
  txid: string;
  sizeBytes: number;
  version: number;
  locktime: number;
  inputCount: number;
  inputs: Array<{
    index: number;
    txid: string;
    vout: number;
    scriptSigBytes: number;
  }>;
  outputs: DecodedRawTxOutputPreview[];
  totalOutputSat: string;
  exceedsStandardSize: boolean;
}

const HEX_64_RE = /^[0-9a-f]{64}$/i;
const UINT_RE = /^\d{1,19}$/;
const VALID_NETWORKS = new Set<BchNetworkId>(["mainnet", "chipnet"]);
const VALID_PROFILES = new Set<VaultProfileId>([
  "hybrid",
  "hybrid-v4",
  "hybrid-v4-b",
  "pure-v4-c",
  "hybrid-escape",
  "v2-cashtokens",
  "shrincs-dual",
  "lms-pure",
  "lms-hybrid",
  "fndsa-pure",
  "fndsa-hybrid",
  "composite",
]);

function extractOpReturnText(lockingBytecode: Uint8Array): string | undefined {
  if (lockingBytecode.length < 2 || lockingBytecode[0] !== OpcodesBch.OP_RETURN) {
    return undefined;
  }
  const op = lockingBytecode[1];
  let start = 2;
  let len = 0;
  if (op >= 1 && op <= 75) {
    len = op;
  } else if (op === OpcodesBch.OP_PUSHDATA_1 && lockingBytecode.length >= 3) {
    len = lockingBytecode[2];
    start = 3;
  } else if (op === OpcodesBch.OP_PUSHDATA_2 && lockingBytecode.length >= 4) {
    len = lockingBytecode[2] | (lockingBytecode[3] << 8);
    start = 4;
  } else {
    return undefined;
  }
  if (start + len > lockingBytecode.length) return undefined;
  const payload = lockingBytecode.subarray(start, start + len);
  try {
    const decoded = binToUtf8(payload);
    if (/^[\x20-\x7e\u00a0-\uffff]+$/.test(decoded)) {
      return decoded;
    }
  } catch {
    // non-UTF-8 OP_RETURN payload
  }
  return `0x${binToHex(payload)}`;
}

/**
 * Decode a raw Bitcoin Cash transaction hex string (or a `SignedVaultTxPackageV1` JSON string)
 * into a human-auditable preview via `@bitauth/libauth` before broadcasting.
 */
export function decodeRawTransactionPreview(
  input: string,
  prefix: CashAddrPrefix
): { rawHex: string; packageNetwork?: BchNetworkId; preview: DecodedRawTxPreview } {
  const trimmed = input.trim();
  if (!trimmed) {
    throw new Error("Paste a signed transaction hex or PQVault signed transaction JSON");
  }

  let rawHex = trimmed;
  let packageNetwork: BchNetworkId | undefined;
  if (trimmed.startsWith("{")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new Error("Invalid JSON in signed transaction package");
    }
    if (!parsed || typeof parsed !== "object") {
      throw new Error("Invalid signed transaction JSON object");
    }
    const obj = parsed as Record<string, unknown>;
    if (typeof obj.rawHex !== "string" || !obj.rawHex.trim()) {
      throw new Error("Signed transaction JSON is missing rawHex");
    }
    rawHex = obj.rawHex.trim();
    if (typeof obj.network === "string" && VALID_NETWORKS.has(obj.network as BchNetworkId)) {
      packageNetwork = obj.network as BchNetworkId;
    }
  }

  rawHex = rawHex.replace(/^0x/i, "").replace(/\s+/g, "").toLowerCase();
  if (!rawHex || rawHex.length % 2 !== 0 || !isHex(rawHex)) {
    throw new Error("Invalid hexadecimal raw transaction");
  }

  const rawBytes = hexToBytes(rawHex);
  const decoded = decodeTransactionBch(rawBytes);
  if (typeof decoded === "string") {
    throw new Error(`Failed to decode BCH transaction: ${decoded}`);
  }
  if (decoded.inputs.length === 0 || decoded.outputs.length === 0) {
    throw new Error("Decoded transaction must have at least 1 input and 1 output");
  }

  const txid = hashTransaction(rawBytes);
  let totalOutputSat = 0n;

  const outputs: DecodedRawTxOutputPreview[] = decoded.outputs.map((out, index) => {
    totalOutputSat += out.valueSatoshis;
    const isOpReturn =
      out.lockingBytecode.length > 0 && out.lockingBytecode[0] === OpcodesBch.OP_RETURN;
    const addrInfo = isOpReturn
      ? null
      : lockingScriptToAddress(out.lockingBytecode, prefix, Boolean(out.token));
    const token: FulcrumTokenData | undefined = out.token
      ? {
          amount: out.token.amount.toString(),
          category: binToHex(out.token.category),
          ...(out.token.nft
            ? {
                nft: {
                  capability: out.token.nft.capability,
                  commitment: binToHex(out.token.nft.commitment),
                },
              }
            : {}),
        }
      : undefined;

    return {
      index,
      valueSat: out.valueSatoshis.toString(),
      address: addrInfo?.cashAddr ?? null,
      scriptType: isOpReturn ? "OP_RETURN" : (addrInfo?.type.toUpperCase() ?? "CUSTOM"),
      ...(isOpReturn ? { opReturnText: extractOpReturnText(out.lockingBytecode) } : {}),
      ...(token ? { token } : {}),
    };
  });

  const inputs = decoded.inputs.map((inp, index) => ({
    index,
    txid: binToHex(inp.outpointTransactionHash),
    vout: inp.outpointIndex,
    scriptSigBytes: inp.unlockingBytecode.length,
  }));

  return {
    rawHex,
    packageNetwork,
    preview: {
      txid,
      sizeBytes: rawBytes.length,
      version: decoded.version,
      locktime: decoded.locktime,
      inputCount: decoded.inputs.length,
      inputs,
      outputs,
      totalOutputSat: totalOutputSat.toString(),
      exceedsStandardSize: rawBytes.length > 100_000,
    },
  };
}

/**
 * Decode either a single raw hex / `SignedVaultTxPackageV1` OR a multi-TX
 * `SignedVaultTxBatchPackageV1` (`pqvault-signed-batch-v1`) JSON into human-auditable
 * `@bitauth/libauth` previews ready for single or rapid-burst broadcast.
 */
export function decodeSignedBatchOrSinglePreview(
  input: string,
  prefix: CashAddrPrefix
): DecodedSignedBatchPreview {
  const trimmed = input.trim();
  if (!trimmed) {
    throw new Error("Paste a signed transaction hex or PQVault signed transaction JSON");
  }

  if (trimmed.startsWith("{")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new Error("Invalid JSON in signed transaction package");
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Invalid signed transaction JSON object");
    }
    const obj = parsed as Record<string, unknown>;
    if (obj.format === "pqvault-signed-batch-v1") {
      const packageNetwork =
        typeof obj.network === "string" && VALID_NETWORKS.has(obj.network as BchNetworkId)
          ? (obj.network as BchNetworkId)
          : undefined;
      const mode =
        obj.mode === "disjoint-parallel" || obj.mode === "chained-sequential"
          ? obj.mode
          : undefined;
      if (!mode) {
        throw new Error('Signed batch JSON has invalid mode (expected "disjoint-parallel" or "chained-sequential")');
      }
      if (!Array.isArray(obj.transactions) || obj.transactions.length === 0) {
        throw new Error("Signed batch JSON must contain at least one transaction");
      }
      const items = obj.transactions.map((entry, idx) => {
        if (!entry || typeof entry !== "object") {
          throw new Error(`Malformed transaction #${idx + 1} in signed batch JSON`);
        }
        const rec = entry as Record<string, unknown>;
        if (typeof rec.rawHex !== "string" || !rec.rawHex.trim()) {
          throw new Error(`Transaction #${idx + 1} in signed batch JSON is missing rawHex`);
        }
        const decoded = decodeRawTransactionPreview(rec.rawHex, prefix);
        if (
          typeof rec.txid === "string" &&
          rec.txid.trim() &&
          rec.txid.trim().toLowerCase() !== decoded.preview.txid.toLowerCase()
        ) {
          throw new Error(
            `Transaction #${idx + 1} TXID mismatch in signed batch JSON (header ${rec.txid} vs decoded ${decoded.preview.txid})`
          );
        }
        return { rawHex: decoded.rawHex, preview: decoded.preview };
      });
      return {
        isBatch: items.length > 1,
        mode: items.length > 1 ? mode : "single",
        packageNetwork,
        items,
      };
    }
  }

  const single = decodeRawTransactionPreview(trimmed, prefix);
  return {
    isBatch: false,
    mode: "single",
    packageNetwork: single.packageNetwork,
    items: [{ rawHex: single.rawHex, preview: single.preview }],
  };
}

/**
 * Strictly validate an imported air-gapped `UnsignedVaultSpendPackageV1` JSON string.
 */
export function parseUnsignedSpendPackage(rawJson: string): UnsignedVaultSpendPackageV1 {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson.trim());
  } catch {
    throw new Error("Invalid JSON in unsigned spend package");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Unsigned spend package must be a JSON object");
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.format !== "pqvault-unsigned-spend-v1") {
    throw new Error(
      `Unsupported unsigned spend format "${String(obj.format)}" (expected pqvault-unsigned-spend-v1)`
    );
  }
  if (typeof obj.network !== "string" || !VALID_NETWORKS.has(obj.network as BchNetworkId)) {
    throw new Error(`Invalid network "${String(obj.network)}" in unsigned spend package`);
  }
  const vault = obj.vault as Record<string, unknown> | undefined;
  if (!vault || typeof vault !== "object") {
    throw new Error("Unsigned spend package is missing vault metadata");
  }
  if (
    typeof vault.id !== "string" ||
    typeof vault.label !== "string" ||
    typeof vault.version !== "string" ||
    !VALID_PROFILES.has(vault.version as VaultProfileId) ||
    typeof vault.pubkey32Hex !== "string" ||
    !HEX_64_RE.test(vault.pubkey32Hex) ||
    typeof vault.cashAddr !== "string" ||
    typeof vault.tokenCashAddr !== "string" ||
    typeof vault.lockingScriptHex !== "string" ||
    !isHex(vault.lockingScriptHex) ||
    typeof vault.redeemScriptHex !== "string" ||
    !isHex(vault.redeemScriptHex)
  ) {
    throw new Error("Malformed vault identity fields in unsigned spend package");
  }

  if (!Array.isArray(obj.utxos) || obj.utxos.length === 0) {
    throw new Error("Unsigned spend package must include at least one UTXO");
  }
  for (let i = 0; i < obj.utxos.length; i++) {
    const u = obj.utxos[i] as Record<string, unknown>;
    if (
      !u ||
      typeof u !== "object" ||
      typeof u.txid !== "string" ||
      !HEX_64_RE.test(u.txid) ||
      typeof u.vout !== "number" ||
      !Number.isInteger(u.vout) ||
      u.vout < 0 ||
      typeof u.valueSat !== "string" ||
      !UINT_RE.test(u.valueSat) ||
      BigInt(u.valueSat) <= 0n ||
      typeof u.lockingScriptHex !== "string" ||
      !isHex(u.lockingScriptHex) ||
      typeof u.redeemScriptHex !== "string" ||
      !isHex(u.redeemScriptHex) ||
      typeof u.pubkey32Hex !== "string" ||
      !HEX_64_RE.test(u.pubkey32Hex)
    ) {
      throw new Error(`Malformed UTXO #${i + 1} in unsigned spend package`);
    }
    if (
      u.hybridBranch !== undefined &&
      u.hybridBranch !== "hybrid" &&
      u.hybridBranch !== "migration-escape"
    ) {
      throw new Error(`Invalid hybridBranch "${String(u.hybridBranch)}" on UTXO #${i + 1}`);
    }
    if (
      u.shrincsBranch !== undefined &&
      u.shrincsBranch !== "fast-lms" &&
      u.shrincsBranch !== "fallback-slhdsa"
    ) {
      throw new Error(`Invalid shrincsBranch "${String(u.shrincsBranch)}" on UTXO #${i + 1}`);
    }
  }

  if (typeof obj.recipientAddress !== "string" || !obj.recipientAddress.trim()) {
    throw new Error("Unsigned spend package is missing recipientAddress");
  }
  if (typeof obj.bchAmountSat !== "string" || !UINT_RE.test(obj.bchAmountSat)) {
    throw new Error("Unsigned spend package has invalid bchAmountSat");
  }
  if (typeof obj.sendMaxBch !== "boolean") {
    throw new Error("Unsigned spend package is missing boolean sendMaxBch");
  }
  if (obj.sweepAllTokens !== undefined && typeof obj.sweepAllTokens !== "boolean") {
    throw new Error("Unsigned spend package sweepAllTokens must be a boolean");
  }
  if (
    typeof obj.changeLockingScriptHex !== "string" ||
    !isHex(obj.changeLockingScriptHex) ||
    obj.changeLockingScriptHex.length < 40
  ) {
    throw new Error("Unsigned spend package has invalid changeLockingScriptHex");
  }
  if (
    typeof obj.feeRateSatPerByte !== "number" ||
    !Number.isFinite(obj.feeRateSatPerByte) ||
    obj.feeRateSatPerByte <= 0 ||
    obj.feeRateSatPerByte > 50
  ) {
    throw new Error("Unsigned spend package has out-of-range feeRateSatPerByte");
  }
  if (obj.extraRecipients !== undefined) {
    if (!Array.isArray(obj.extraRecipients)) {
      throw new Error("Unsigned spend package extraRecipients must be an array");
    }
    for (let i = 0; i < obj.extraRecipients.length; i++) {
      const er = obj.extraRecipients[i] as Record<string, unknown>;
      if (
        !er ||
        typeof er !== "object" ||
        typeof er.address !== "string" ||
        !er.address.trim() ||
        typeof er.amountSat !== "string" ||
        !UINT_RE.test(er.amountSat) ||
        BigInt(er.amountSat) <= 0n
      ) {
        throw new Error(`Malformed extraRecipient #${i + 1} in unsigned spend package`);
      }
    }
  }

  return obj as unknown as UnsignedVaultSpendPackageV1;
}
