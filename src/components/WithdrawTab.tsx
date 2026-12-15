"use client";

import React, { useEffect, useMemo, useRef, useState } from "react";
import { toast } from "sonner";
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Cpu,
  Download,
  ExternalLink,
  FileUp,
  Lock,
  Plus,
  Radio,
  Send,
  ShieldCheck,
  Trash2,
  Unlock,
  Wallet,
  X,
  Zap,
} from "lucide-react";
import { type SignTransactionOptions, useWallet } from "@/contexts/WalletContext";
import { BCH_NETWORKS, explorerTxUrl } from "@/lib/network/config";
import { useActiveExplorerId } from "@/lib/network/use-explorer";
import {
  type FulcrumTransport,
  type FulcrumUtxo,
  verifyUtxosAgainstParentTxs,
} from "@/lib/network/fulcrum";
import { decodeBase58Address, decodeCashAddress } from "@bitauth/libauth";
import { type CashAddrPrefix, decodeAddress, encodeCashAddr, parseBchPaymentUri } from "@/lib/bch/cashaddr";
import { hexToBytes } from "@/lib/crypto/bytes";
import {
  type BcmrMetadataMap,
  formatTokenAmountForInput,
  formatTokenDisplay,
  parseTokenAmountToRaw,
} from "@/lib/bch/bcmr";
import { TokenIcon } from "./TokenIcon";
import {
  type PqLegKind,
  type SignedVaultTxBatchPackageV1,
  type SignedVaultTxPackageV1,
  type UnsignedVaultSpendPackageV1,
  type VaultRecord,
  describeVaultSpecBadge,
  isUniversalHybridEscapeProfile,
  parseUnsignedSpendPackage,
} from "@/lib/vault/public";
import {
  type LmsLegTrackerState,
  getLocalLmsNextQ,
  reserveLmsBatchAtomic,
  reserveLocalLmsLeaves,
  subscribeLmsStateStorage,
} from "@/lib/vault/lms-state";
import {
  MAX_SAFE_FEE_RATE_SAT_PER_BYTE,
  type SignedVaultSweepBatch,
  type SignedVaultTransaction,
  planVaultSweepBatches,
} from "@/lib/vault/transactions";
import { type VaultCryptoProgress, getVaultWorker } from "@/lib/vault/worker-client";
import {
  formatSatsToBch,
  hexToAsciiPreview,
  parseBchToSats,
  truncateMiddle,
  utf8ToHex,
} from "@/lib/format";

function MeterBar({
  label,
  value,
  max,
  unit = "",
  color = "emerald",
}: {
  label: string;
  value: number;
  max: number;
  unit?: string;
  color?: "emerald" | "violet" | "sky";
}) {
  const pct = Math.min(100, (value / Math.max(max, 1)) * 100);
  const barCls =
    pct > 95
      ? "bg-[#B86E14]"
      : color === "violet"
        ? "bg-[#434C6B]"
        : color === "sky"
          ? "bg-[#1D4E6B]"
          : "bg-[#1B6B4F]";
  return (
    <div>
      <div className="mb-1 flex items-center justify-between text-xs">
        <span className="text-[#52606D]">{label}</span>
        <span className="tabular-nums font-mono text-[#17202A]">
          {value.toLocaleString()} / {max.toLocaleString()}
          {unit} ({pct.toFixed(1)}%)
        </span>
      </div>
      <div className="h-1.5 overflow-hidden rounded-full bg-[#E5DFD5]">
        <div className={`h-full rounded-full ${barCls}`} style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

function isLegacyBase58Address(raw: string, expectedPrefix: CashAddrPrefix): boolean {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.includes(":")) return false;
  if (typeof decodeCashAddress(`${expectedPrefix}:${trimmed.toLowerCase()}`) !== "string") {
    return false;
  }
  return typeof decodeBase58Address(trimmed) !== "string";
}

function isSameDecodedAddress(
  a: string,
  b: string | null | undefined,
  expectedPrefix: CashAddrPrefix
): boolean {
  if (!a.trim() || !b?.trim()) return false;
  try {
    const da = decodeAddress(a.trim(), expectedPrefix, true);
    const db = decodeAddress(b.trim(), expectedPrefix, true);
    return (
      da.prefix === db.prefix &&
      da.type === db.type &&
      da.hash.length === db.hash.length &&
      da.hash.every((byte, idx) => byte === db.hash[idx])
    );
  } catch {
    return false;
  }
}

export function WithdrawTab({
  vault,
  vaultUtxos,
  walletUtxos,
  bcmrByCategory,
  lmsState,
  prefillSweep,
  wsStatus,
  getTransport,
  onLmsLeavesReserved,
  onBroadcast,
  onCoSignFeeSponsor,
  onWithdrawalBroadcast,
  onOpenConnectModal,
  onOpenBroadcastModal,
  onRequestUnlock,
}: {
  vault: VaultRecord;
  vaultUtxos: FulcrumUtxo[];
  walletUtxos: FulcrumUtxo[];
  bcmrByCategory: BcmrMetadataMap;
  lmsState?: LmsLegTrackerState[];
  prefillSweep?: { recipientAddress: string; label: string; nonce: number } | null;
  wsStatus?: "connecting" | "connected" | "error";
  getTransport: () => FulcrumTransport;
  onLmsLeavesReserved?: (vaultId: string) => void;
  onBroadcast: (rawHex: string, expectedTxid?: string) => Promise<string>;
  onCoSignFeeSponsor: (req: SignTransactionOptions) => Promise<string>;
  onWithdrawalBroadcast?: (info: {
    txid: string;
    recipientAddress: string;
    recipientSat: string;
    feeSat: string;
    feeSponsored: boolean;
  }) => void;
  onOpenConnectModal: () => void;
  onOpenBroadcastModal?: (initialRawInput?: string) => void;
  onRequestUnlock: () => void;
}) {
  const { connected, address: connectedAddress, network, walletNetworkMismatch } = useWallet();
  const netCfg = BCH_NETWORKS[network];
  const explorerId = useActiveExplorerId(network);

  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(new Set());
  const [recipient, setRecipient] = useState("");
  const [preferredRecipientFormat, setPreferredRecipientFormat] = useState<"cash" | "token">(
    "cash"
  );
  const [recipientUpgradedFromPlainCashAddr, setRecipientUpgradedFromPlainCashAddr] =
    useState(false);
  const [confirmedCashTokensSupport, setConfirmedCashTokensSupport] = useState(false);
  const [bip21Note, setBip21Note] = useState<string | null>(null);
  const [extraRecipients, setExtraRecipients] = useState<
    Array<{ id: string; address: string; amountBch: string }>
  >([]);
  const [bchAmount, setBchAmount] = useState("");
  const [bchMode, setBchMode] = useState<"minimal" | "custom" | "max">("max");
  const [useFeeSponsor, setUseFeeSponsor] = useState(false);
  const [feeRate, setFeeRate] = useState("1.15");
  const [opReturn, setOpReturn] = useState("");
  const [hybridBranch, setHybridBranch] = useState<"hybrid" | "migration-escape">("hybrid");
  const [shrincsBranch, setShrincsBranch] = useState<"fast-lms" | "fallback-slhdsa">("fast-lms");
  const isUniversalDual = isUniversalHybridEscapeProfile(vault.version);
  const supportsV7DualMode = isUniversalDual || vault.version === "v7-c";
  const isHybridEscape = supportsV7DualMode && hybridBranch === "migration-escape";

  const pq1ShortLabel = (() => {
    const k = vault.spec.legs[1]?.kind;
    if (k === "lms-m32-h5") return "LMS-256";
    if (k === "lms-m24-h5") return "LMS-192";
    if (k === "fndsa-512") return "FN-DSA";
    return "SLH";
  })();
  const pq2ShortLabel = (() => {
    const k: PqLegKind = vault.spec.escapePqKind ?? "slhdsa-128s";
    if (k === "lms-m32-h5") return "LMS-256";
    if (k === "lms-m24-h5") return "LMS-192";
    if (k === "fndsa-512") return "FN-DSA";
    return "SLH";
  })();

  // Air-gapped watch-only export & offline import state
  const [watchPrepareMode, setWatchPrepareMode] = useState(false);
  const [exportedUnsignedJson, setExportedUnsignedJson] = useState<string | null>(null);
  const [importedPackage, setImportedPackage] = useState<UnsignedVaultSpendPackageV1 | null>(null);
  const unsignedFileInputRef = useRef<HTMLInputElement>(null);

  // CashTokens transfer fields
  const [includeTokens, setIncludeTokens] = useState(true);
  const [sweepAllTokens, setSweepAllTokens] = useState(false);
  const [ftAmountStr, setFtAmountStr] = useState("");
  const [sendNft, setSendNft] = useState(true);
  const [nftCommitmentText, setNftCommitmentText] = useState("");
  const [commitmentIsHex, setCommitmentIsHex] = useState(false);

  // Signing & broadcast state (supports both single-TX and >100 KB multi-TX rapid-burst batches)
  const [isSigning, setIsSigning] = useState(false);
  const [signProgress, setSignProgress] = useState<VaultCryptoProgress | null>(null);
  const [signedTx, setSignedTx] = useState<SignedVaultTransaction | null>(null);
  const [signedBatch, setSignedBatch] = useState<SignedVaultSweepBatch | null>(null);
  const [batchBroadcastStates, setBatchBroadcastStates] = useState<
    Array<{ status: "pending" | "broadcasting" | "sent" | "error"; txid?: string; error?: string }>
  >([]);
  const [isBroadcasting, setIsBroadcasting] = useState(false);
  const [broadcastTxid, setBroadcastTxid] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const hasPartiallySentBatch = useMemo(() => {
    if (!signedBatch || signedBatch.transactions.length === 0) return false;
    const sentCount = batchBroadcastStates.filter((s) => s.status === "sent").length;
    return sentCount > 0 && sentCount < signedBatch.transactions.length;
  }, [signedBatch, batchBroadcastStates]);
  const isBatchLocked = hasPartiallySentBatch || (isBroadcasting && Boolean(signedBatch));
  const wsConnectionFailed = wsStatus === "error";

  const invalidateSignedOutputs = () => {
    if (hasPartiallySentBatch) return;
    setSignedTx(null);
    setSignedBatch(null);
    setBatchBroadcastStates([]);
    setExportedUnsignedJson(null);
  };

  useEffect(() => {
    if (!hasPartiallySentBatch) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = "";
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => window.removeEventListener("beforeunload", onBeforeUnload);
  }, [hasPartiallySentBatch]);

  const utxoFingerprint = useMemo(
    () =>
      vaultUtxos
        .map((u) => `${u.tx_hash}:${u.tx_pos}:${u.value}`)
        .sort()
        .join("|"),
    [vaultUtxos]
  );
  const prevVaultIdRef = useRef(vault.id);
  const prevUtxoFingerprintRef = useRef(utxoFingerprint);

  // Cross-tab LMS storage synchronization counter
  const [lmsStorageTick, setLmsStorageTick] = useState(0);
  useEffect(() => {
    if (vault.lmsLegs.length === 0) return;
    return subscribeLmsStateStorage(() => {
      setLmsStorageTick((t) => t + 1);
      onLmsLeavesReserved?.(vault.id);
    });
  }, [vault.id, vault.lmsLegs.length, onLmsLeavesReserved]);

  const prefilledRecipientRef = useRef(false);
  const userEditedTokenRef = useRef(false);

  // Full reset only when switching to a different vault
  useEffect(() => {
    if (prevVaultIdRef.current !== vault.id) {
      prevVaultIdRef.current = vault.id;
      prevUtxoFingerprintRef.current = utxoFingerprint;
      const defaultPick = vault.lmsLegs.length > 0 ? 1 : 10;
      setSelectedKeys(new Set(vaultUtxos.slice(0, defaultPick).map((u) => `${u.tx_hash}:${u.tx_pos}`)));
      setHybridBranch("hybrid");
      setShrincsBranch("fast-lms");
      setSweepAllTokens(false);
      setRecipientUpgradedFromPlainCashAddr(false);
      setConfirmedCashTokensSupport(false);
      setBip21Note(null);
      setSignedTx(null);
      setSignedBatch(null);
      setBatchBroadcastStates([]);
      setExportedUnsignedJson(null);
      setBroadcastTxid(null);
      setError(null);
      prefilledRecipientRef.current = false;
      userEditedTokenRef.current = false;
    }
  }, [vault.id, vault.lmsLegs.length, utxoFingerprint, vaultUtxos]);

  // Reconcile coin selection ONLY when the underlying UTXO set actually changes (never on periodic refresh)
  useEffect(() => {
    const validKeys = new Set(vaultUtxos.map((u) => `${u.tx_hash}:${u.tx_pos}`));
    const changed = prevUtxoFingerprintRef.current !== utxoFingerprint;
    prevUtxoFingerprintRef.current = utxoFingerprint;

    setSelectedKeys((prev) => {
      const kept = new Set<string>();
      for (const k of prev) {
        if (validKeys.has(k)) kept.add(k);
      }
      if (kept.size === 0 && vaultUtxos.length > 0) {
        const defaultPick = vault.lmsLegs.length > 0 ? 1 : 10;
        return new Set(vaultUtxos.slice(0, defaultPick).map((u) => `${u.tx_hash}:${u.tx_pos}`));
      }
      return kept;
    });

    // Invalidate an unbroadcast signed tx/batch only if the UTXO set actually changed on-chain
    const anyBatchSent = batchBroadcastStates.some((s) => s.status === "sent");
    if (changed && !broadcastTxid && !anyBatchSent) {
      setSignedTx(null);
      setSignedBatch(null);
      setBatchBroadcastStates([]);
    }
  }, [utxoFingerprint, vaultUtxos, vault.lmsLegs.length, broadcastTxid, batchBroadcastStates]);

  useEffect(() => {
    setRecipient("");
    setPreferredRecipientFormat("cash");
    setRecipientUpgradedFromPlainCashAddr(false);
    setConfirmedCashTokensSupport(false);
    setBip21Note(null);
    setUseFeeSponsor(false);
    setSweepAllTokens(false);
    setSignedTx(null);
    setSignedBatch(null);
    setBatchBroadcastStates([]);
    setExportedUnsignedJson(null);
    setBroadcastTxid(null);
    setError(null);
    prefilledRecipientRef.current = false;
    userEditedTokenRef.current = false;
  }, [network]);

  const selectedUtxos = useMemo(
    () => vaultUtxos.filter((u) => selectedKeys.has(`${u.tx_hash}:${u.tx_pos}`)),
    [vaultUtxos, selectedKeys]
  );

  const selectedBchSat = useMemo(
    () => selectedUtxos.reduce((acc, u) => acc + BigInt(u.value), 0n),
    [selectedUtxos]
  );

  const plainWalletUtxos = useMemo(
    () => walletUtxos.filter((u) => !u.token_data),
    [walletUtxos]
  );
  const plainWalletSat = useMemo(
    () => plainWalletUtxos.reduce((acc, u) => acc + BigInt(u.value), 0n),
    [plainWalletUtxos]
  );

  const lmsChainSynced = useMemo(
    () =>
      vault.lmsLegs.length === 0 ||
      Boolean(
        lmsState &&
          lmsState.length >= vault.lmsLegs.length &&
          lmsState.every((s) => s.chainScanned)
      ),
    [vault.lmsLegs.length, lmsState]
  );

  const lmsStartQByLeg = useMemo(() => {
    void lmsStorageTick;
    const out: Record<number, number> = {};
    for (const leg of vault.lmsLegs) {
      const tracked = lmsState?.find((s) => s.legIndex === leg.legIndex);
      const localQ = getLocalLmsNextQ(vault.id, leg.legIndex);
      out[leg.legIndex] = tracked ? Math.max(tracked.chainMaxQ + 1, localQ) : localQ;
    }
    return out;
  }, [vault.id, vault.lmsLegs, lmsState, lmsStorageTick]);

  const activeLmsLegs = useMemo(() => {
    if (vault.lmsLegs.length === 0) return [];
    if (vault.version === "shrincs-dual") {
      return shrincsBranch === "fast-lms" ? vault.lmsLegs : [];
    }
    if (isUniversalDual) {
      const branchTruthy = hybridBranch === "hybrid";
      return vault.lmsLegs.filter(
        (leg) => leg.requiredBranchTruthy === undefined || leg.requiredBranchTruthy === branchTruthy
      );
    }
    return vault.lmsLegs;
  }, [vault.lmsLegs, vault.version, shrincsBranch, isUniversalDual, hybridBranch]);

  const lmsExhausted = useMemo(
    () =>
      activeLmsLegs.some((leg) => {
        const tracked = lmsState?.find((s) => s.legIndex === leg.legIndex);
        const nextQ = lmsStartQByLeg[leg.legIndex] ?? 0;
        const maxLeaves = tracked?.maxLeaves ?? 32;
        return nextQ >= maxLeaves;
      }),
    [activeLmsLegs, lmsState, lmsStartQByLeg]
  );

  const perInputExpectedScriptSig = isHybridEscape
    ? (vault.fallbackScriptSigBytes ?? 9_785)
    : vault.version === "shrincs-dual" && shrincsBranch === "fallback-slhdsa"
      ? (vault.fallbackScriptSigBytes ?? 9_750)
      : vault.expectedScriptSigBytes;

  // Aggregate all CashToken categories & NFTs across the selected UTXOs
  const selectedTokensSummary = useMemo(() => {
    const byCat = new Map<
      string,
      {
        category: string;
        totalFt: bigint;
        nfts: Array<{ capability: "none" | "mutable" | "minting"; commitment: string }>;
      }
    >();
    let totalNftCount = 0;
    for (const u of selectedUtxos) {
      const td = u.token_data;
      if (!td) continue;
      const cat = td.category.trim().toLowerCase();
      let entry = byCat.get(cat);
      if (!entry) {
        entry = { category: cat, totalFt: 0n, nfts: [] };
        byCat.set(cat, entry);
      }
      const amt = BigInt(td.amount || "0");
      if (amt > 0n) entry.totalFt += amt;
      if (td.nft) {
        entry.nfts.push({
          capability: td.nft.capability,
          commitment: (td.nft.commitment || "").trim().toLowerCase(),
        });
        totalNftCount += 1;
      }
    }
    const categories = Array.from(byCat.values()).sort((a, b) =>
      a.category.localeCompare(b.category)
    );
    return {
      categories,
      totalNftCount,
      hasMultipleTokenOutputs: categories.length > 1 || totalNftCount > 1,
    };
  }, [selectedUtxos]);

  const hasAnySelectedTokens = selectedTokensSummary.categories.length > 0;
  const isWithdrawingTokens = hasAnySelectedTokens && includeTokens;
  const effectiveSweepAllTokens = Boolean(isWithdrawingTokens && sweepAllTokens);

  useEffect(() => {
    if (!prefilledRecipientRef.current && !recipient && connectedAddress && !walletNetworkMismatch) {
      prefilledRecipientRef.current = true;
      let nextAddr = connectedAddress;
      if (
        (isWithdrawingTokens || preferredRecipientFormat === "token") &&
        !isLegacyBase58Address(connectedAddress, netCfg.cashAddrPrefix)
      ) {
        try {
          const dec = decodeAddress(connectedAddress, netCfg.cashAddrPrefix, true);
          nextAddr = encodeCashAddr(
            dec.prefix,
            dec.type === "p2pkh" ? "p2pkh" : "p2sh",
            dec.hash,
            true
          );
        } catch {
          // Keep raw connectedAddress if decode fails
        }
      }
      setRecipient(nextAddr);
    }
  }, [
    connectedAddress,
    recipient,
    walletNetworkMismatch,
    isWithdrawingTokens,
    preferredRecipientFormat,
    netCfg.cashAddrPrefix,
  ]);

  // Only auto-format recipient to TokenAddr when it matches the user's connected BCH wallet address;
  // NEVER silently auto-convert manually typed or pasted non-token addresses.
  useEffect(() => {
    if (!isWithdrawingTokens) {
      setPreferredRecipientFormat("cash");
      return;
    }
    setPreferredRecipientFormat("token");
    if (!connectedAddress || walletNetworkMismatch) return;
    if (isLegacyBase58Address(connectedAddress, netCfg.cashAddrPrefix)) return;
    setRecipient((prev) => {
      const trimmed = prev.trim();
      if (!trimmed) return prev;
      if (!isSameDecodedAddress(trimmed, connectedAddress, netCfg.cashAddrPrefix)) {
        return prev;
      }
      try {
        const dec = decodeAddress(trimmed, netCfg.cashAddrPrefix, true);
        if (dec.tokenAware) return prev;
        return encodeCashAddr(
          dec.prefix,
          dec.type === "p2pkh" ? "p2pkh" : "p2sh",
          dec.hash,
          true
        );
      } catch {
        return prev;
      }
    });
  }, [isWithdrawingTokens, connectedAddress, walletNetworkMismatch, netCfg.cashAddrPrefix]);

  // Auto-enable multi-token atomic sweep whenever 2+ categories or 2+ NFTs are selected
  useEffect(() => {
    if (selectedTokensSummary.hasMultipleTokenOutputs) {
      setSweepAllTokens(true);
    }
  }, [selectedTokensSummary.hasMultipleTokenOutputs]);

  // Estimate exact CashTokens output byte length using each NFT's actual commitment length
  // (May 2026 supports up to 128-byte NFT commitments, ~218 B/output vs 110 B).
  const estimatedTokenOutputBytes = useMemo(() => {
    if (selectedTokensSummary.categories.length === 0) {
      return 45;
    }
    let total = 0;
    for (const cat of selectedTokensSummary.categories) {
      if (cat.nfts.length === 0) {
        total += 88;
      } else {
        for (let i = 0; i < cat.nfts.length; i++) {
          const commBytes = Math.ceil(cat.nfts[i].commitment.length / 2);
          const commFieldBytes = commBytes > 0 ? (commBytes < 253 ? 1 : 3) + commBytes : 0;
          const ftFieldBytes = i === 0 && cat.totalFt > 0n ? 9 : 0;
          total += 80 + commFieldBytes + ftFieldBytes;
        }
        if (
          cat.totalFt > 0n &&
          cat.nfts[0].capability === "none" &&
          cat.nfts[0].commitment.length === 0
        ) {
          total += 88;
        }
      }
    }
    return Math.max(88, total);
  }, [selectedTokensSummary]);

  // Estimate whether selected UTXOs exceed BCH's 100 KB single-TX limit and preview multi-TX batch plan
  const isV7Aggregating =
    vault.version === "v7-a" ||
    vault.version === "v7-b" ||
    vault.version === "v7-c";
  const estimatedSelectedTxBytes = useMemo(() => {
    if (selectedUtxos.length === 0) return 0;
    const inputsWireBytes = isV7Aggregating
      ? (perInputExpectedScriptSig + 45) + Math.max(0, selectedUtxos.length - 1) * 107
      : selectedUtxos.length * (perInputExpectedScriptSig + 45);
    return 10 + inputsWireBytes + estimatedTokenOutputBytes + (opReturn.trim() ? 240 : 0) + 320;
  }, [selectedUtxos.length, isV7Aggregating, perInputExpectedScriptSig, estimatedTokenOutputBytes, opReturn]);
  const isV7Mode2OverOpBudget = useMemo(() => {
    if (!isV7Aggregating || !isHybridEscape || selectedUtxos.length <= 1) return false;
    const plainCnt = selectedUtxos.filter((u) => !u.token_data).length;
    const tokCnt = selectedUtxos.filter((u) => Boolean(u.token_data)).length;
    const outTokCnt = selectedTokensSummary.categories.length + selectedTokensSummary.totalNftCount;
    return 48_000 + plainCnt * 8_500 + tokCnt * 26_000 + outTokCnt * 22_000 > 1_600_000;
  }, [isV7Aggregating, isHybridEscape, selectedUtxos, selectedTokensSummary]);
  const needsMultiTxBatch =
    selectedUtxos.length > 1 && (estimatedSelectedTxBytes > 98_500 || isV7Mode2OverOpBudget);
  const isFullSweepConfig =
    bchMode === "max" &&
    extraRecipients.length === 0 &&
    (!hasAnySelectedTokens || effectiveSweepAllTokens);

  const multiTxBatchPlan = useMemo(() => {
    if (!needsMultiTxBatch || !isFullSweepConfig || selectedUtxos.length === 0) {
      return { plan: null, error: null as string | null };
    }
    try {
      const rate = Math.max(1.05, parseFloat(feeRate) || 1.15);
      // Use user recipient if valid, otherwise fall back to vault.tokenCashAddr purely for byte/dust estimation
      let previewRecipient = vault.tokenCashAddr;
      if (recipient.trim()) {
        try {
          decodeAddress(recipient.trim(), netCfg.cashAddrPrefix, true);
          previewRecipient = recipient.trim();
        } catch {
          previewRecipient = vault.tokenCashAddr;
        }
      }
      const plan = planVaultSweepBatches({
        utxos: selectedUtxos.map((u) => ({
          vaultId: vault.id,
          txid: u.tx_hash,
          vout: u.tx_pos,
          valueSat: BigInt(u.value),
          lockingScriptHex: vault.lockingScriptHex,
          redeemScriptHex: vault.redeemScriptHex,
          pubkey32Hex: vault.pubkey32Hex,
          version: vault.version,
          expectedScriptSigBytes: vault.expectedScriptSigBytes,
          fallbackScriptSigBytes: vault.fallbackScriptSigBytes,
          hybridBranch: supportsV7DualMode ? hybridBranch : undefined,
          shrincsBranch: vault.version === "shrincs-dual" ? shrincsBranch : undefined,
          token: u.token_data,
        })),
        recipientAddress: previewRecipient,
        changeLockingScriptHex: vault.lockingScriptHex,
        feeRateSatPerByte: rate,
        opReturnText: opReturn.trim() || undefined,
        prefix: netCfg.cashAddrPrefix,
      });
      return { plan, error: null as string | null };
    } catch (e) {
      return {
        plan: null,
        error: e instanceof Error ? e.message : "Unable to plan multi-TX sweep batch",
      };
    }
  }, [
    needsMultiTxBatch,
    isFullSweepConfig,
    selectedUtxos,
    feeRate,
    recipient,
    netCfg.cashAddrPrefix,
    vault.id,
    vault.tokenCashAddr,
    vault.lockingScriptHex,
    vault.redeemScriptHex,
    vault.pubkey32Hex,
    vault.version,
    vault.expectedScriptSigBytes,
    vault.fallbackScriptSigBytes,
    isUniversalDual,
    supportsV7DualMode,
    hybridBranch,
    shrincsBranch,
    opReturn,
  ]);

  const lmsInputsRequired =
    needsMultiTxBatch && multiTxBatchPlan.plan
      ? multiTxBatchPlan.plan.totalInputsIncludingRelays
      : Math.max(1, selectedUtxos.length);

  const lmsInsufficientForBatch = useMemo(
    () =>
      activeLmsLegs.some((leg) => {
        const tracked = lmsState?.find((s) => s.legIndex === leg.legIndex);
        const nextQ = lmsStartQByLeg[leg.legIndex] ?? 0;
        const maxLeaves = tracked?.maxLeaves ?? 32;
        return nextQ + lmsInputsRequired > maxLeaves;
      }),
    [activeLmsLegs, lmsState, lmsStartQByLeg, lmsInputsRequired]
  );

  const hasStatelessAlternateBranch =
    vault.version === "shrincs-dual" ||
    (isUniversalDual &&
      ((hybridBranch === "hybrid" &&
        (vault.spec.escapePqKind === undefined ||
          vault.spec.escapePqKind === "slhdsa-128s" ||
          vault.spec.escapePqKind === "fndsa-512")) ||
        (hybridBranch === "migration-escape" &&
          (vault.spec.legs[1]?.kind === "slhdsa-128s" ||
            vault.spec.legs[1]?.kind === "fndsa-512"))));

  const isFinalNonShrincsLmsSpend = useMemo(
    () =>
      !hasStatelessAlternateBranch &&
      activeLmsLegs.some((leg) => {
        const tracked = lmsState?.find((s) => s.legIndex === leg.legIndex);
        const nextQ = lmsStartQByLeg[leg.legIndex] ?? 0;
        const maxLeaves = tracked?.maxLeaves ?? 32;
        return nextQ + lmsInputsRequired >= maxLeaves;
      }),
    [hasStatelessAlternateBranch, activeLmsLegs, lmsState, lmsStartQByLeg, lmsInputsRequired]
  );

  useEffect(() => {
    if (
      vault.version === "shrincs-dual" &&
      (!lmsChainSynced || lmsExhausted || lmsInsufficientForBatch)
    ) {
      setShrincsBranch("fallback-slhdsa");
    }
  }, [vault.version, lmsChainSynced, lmsExhausted, lmsInsufficientForBatch]);

  const usesLmsForThisSpend = activeLmsLegs.length > 0;

  const estimatedMinFeeSat = useMemo(() => {
    const n = Math.max(1, lmsInputsRequired);
    const rate = Math.max(1.05, parseFloat(feeRate) || 1.15);
    const inputBytes = isV7Aggregating
      ? (perInputExpectedScriptSig + 45) + Math.max(0, n - 1) * 107
      : n * (perInputExpectedScriptSig + 45);
    return BigInt(Math.ceil((inputBytes + 180) * rate));
  }, [lmsInputsRequired, isV7Aggregating, perInputExpectedScriptSig, feeRate]);
  const needsExternalFee =
    !needsMultiTxBatch && selectedUtxos.length > 0 && selectedBchSat < estimatedMinFeeSat + 800n;

  const primaryToken = useMemo(() => {
    const first = selectedUtxos.find((u) => u.token_data)?.token_data;
    if (!first) return null;
    const cat = first.category.toLowerCase();
    let totalFt = 0n;
    let nft: { capability: "none" | "mutable" | "minting"; commitment: string } | undefined;
    for (const u of selectedUtxos) {
      if (u.token_data?.category.toLowerCase() === cat) {
        totalFt += BigInt(u.token_data.amount || "0");
        if (!nft && u.token_data.nft) nft = u.token_data.nft;
      }
    }
    return { category: cat, totalFt, nft };
  }, [selectedUtxos]);

  useEffect(() => {
    if (needsExternalFee && connected && plainWalletSat >= estimatedMinFeeSat + 1_500n) {
      setUseFeeSponsor(true);
      if (primaryToken && includeTokens) {
        setBchMode("minimal");
      }
    }
  }, [needsExternalFee, connected, plainWalletSat, estimatedMinFeeSat, primaryToken, includeTokens]);

  useEffect(() => {
    if ((!primaryToken || !includeTokens) && bchMode === "minimal") {
      setBchMode("max");
    }
  }, [primaryToken, includeTokens, bchMode]);

  const primaryTokenMeta = primaryToken
    ? bcmrByCategory[primaryToken.category.toLowerCase()]
    : undefined;
  const primaryTokenDecimals =
    primaryTokenMeta?.status === "resolved" ? primaryTokenMeta.decimals : 0;

  // Key token-form initialization ONLY on primitive selection identity - NEVER on unstable object
  // references - so background block syncs or async BCMR loads NEVER overwrite user-entered partial amounts!
  const tokenSelectionIdentity = useMemo(
    () =>
      `${vault.id}|${Array.from(selectedKeys).sort().join(",")}|${primaryToken?.category ?? ""}|${primaryToken?.totalFt.toString() ?? ""}|${primaryToken?.nft?.commitment ?? ""}`,
    [vault.id, selectedKeys, primaryToken?.category, primaryToken?.totalFt, primaryToken?.nft?.commitment]
  );
  const lastTokenIdentityRef = useRef("");
  const lastTokenDecimalsRef = useRef(0);

  useEffect(() => {
    const selectionChanged = lastTokenIdentityRef.current !== tokenSelectionIdentity;
    const decimalsChanged = lastTokenDecimalsRef.current !== primaryTokenDecimals;
    lastTokenIdentityRef.current = tokenSelectionIdentity;
    lastTokenDecimalsRef.current = primaryTokenDecimals;

    if (selectionChanged) {
      userEditedTokenRef.current = false;
    }

    if (selectionChanged || (decimalsChanged && !userEditedTokenRef.current)) {
      if (primaryToken) {
        setFtAmountStr(formatTokenAmountForInput(primaryToken.totalFt, primaryTokenDecimals));
        if (selectionChanged) {
          setSendNft(Boolean(primaryToken.nft));
          if (primaryToken.nft) {
            const ascii = hexToAsciiPreview(primaryToken.nft.commitment);
            if (ascii !== null) {
              setCommitmentIsHex(false);
              setNftCommitmentText(ascii);
            } else {
              setCommitmentIsHex(true);
              setNftCommitmentText(primaryToken.nft.commitment);
            }
          }
        }
      } else {
        setFtAmountStr("");
        setNftCommitmentText("");
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tokenSelectionIdentity, primaryTokenDecimals]);

  const toggleUtxo = (key: string) => {
    if (isBatchLocked) return;
    setSelectedKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
    invalidateSignedOutputs();
  };

  const handleSelectSweepAll = () => {
    if (isBatchLocked) return;
    setSelectedKeys(new Set(vaultUtxos.map((u) => `${u.tx_hash}:${u.tx_pos}`)));
    setExtraRecipients([]);
    setBchMode("max");
    setIncludeTokens(true);
    setSweepAllTokens(true);
    setSendNft(true);
    setUseFeeSponsor(false);
    invalidateSignedOutputs();
    setBroadcastTxid(null);
    setError(null);
  };

  // Detect whether current settings perform a partial spend or leave BCH/token change at this vault
  const isSubsetSelection = selectedUtxos.length > 0 && selectedUtxos.length < vaultUtxos.length;
  const willLeaveTokenChange = useMemo(() => {
    if (!hasAnySelectedTokens) return false;
    if (!includeTokens) return true;
    if (sweepAllTokens) return false;
    if (selectedTokensSummary.hasMultipleTokenOutputs) return true;
    if (primaryToken) {
      if (primaryToken.nft && !sendNft) return true;
      if (primaryToken.totalFt > 0n) {
        try {
          const parsed = parseTokenAmountToRaw(ftAmountStr || "0", primaryTokenDecimals);
          if (parsed < primaryToken.totalFt) return true;
        } catch {
          return true;
        }
      }
    }
    return false;
  }, [
    hasAnySelectedTokens,
    includeTokens,
    sweepAllTokens,
    selectedTokensSummary.hasMultipleTokenOutputs,
    primaryToken,
    sendNft,
    ftAmountStr,
    primaryTokenDecimals,
  ]);
  const willLeaveBchChange = bchMode !== "max";
  const isFullAllUtxosSweep =
    vaultUtxos.length > 0 &&
    selectedUtxos.length === vaultUtxos.length &&
    bchMode === "max" &&
    extraRecipients.length === 0 &&
    (!hasAnySelectedTokens || effectiveSweepAllTokens);
  const isAddressReuseSafeSpend =
    (vault.version === "hybrid" || vault.version === "v7-b" || vault.version === "v7-c") &&
    !isHybridEscape;
  const showPartialSpendWarning =
    !isAddressReuseSafeSpend &&
    !isHybridEscape &&
    vaultUtxos.length > 0 &&
    (isSubsetSelection || ((willLeaveBchChange || willLeaveTokenChange) && vaultUtxos.length > 1) || willLeaveTokenChange);

  useEffect(() => {
    setWatchPrepareMode(false);
    setExportedUnsignedJson(null);
    setImportedPackage(null);
    setExtraRecipients([]);
  }, [vault.id]);

  useEffect(() => {
    if (!prefillSweep) return;
    setSelectedKeys(new Set(vaultUtxos.map((u) => `${u.tx_hash}:${u.tx_pos}`)));
    let targetAddr = prefillSweep.recipientAddress;
    if (vaultUtxos.some((u) => Boolean(u.token_data))) {
      try {
        const dec = decodeAddress(targetAddr, netCfg.cashAddrPrefix, true);
        if (!dec.tokenAware) {
          targetAddr = encodeCashAddr(
            dec.prefix,
            dec.type === "p2pkh" ? "p2pkh" : "p2sh",
            dec.hash,
            true
          );
        }
      } catch {
        // Keep prefill address as-is
      }
    }
    setRecipient(targetAddr);
    setRecipientUpgradedFromPlainCashAddr(false);
    setConfirmedCashTokensSupport(false);
    setBip21Note(null);
    setExtraRecipients([]);
    setBchMode("max");
    setIncludeTokens(true);
    setSweepAllTokens(true);
    setSendNft(true);
    setUseFeeSponsor(false);
    setSignedTx(null);
    setSignedBatch(null);
    setBatchBroadcastStates([]);
    setExportedUnsignedJson(null);
    setBroadcastTxid(null);
    setError(null);
  }, [prefillSweep, vaultUtxos, netCfg.cashAddrPrefix]);

  const recipientValidation = useMemo(() => {
    const trimmed = recipient.trim();
    if (!trimmed) return { decoded: null, error: null as string | null };
    try {
      return {
        decoded: decodeAddress(trimmed, netCfg.cashAddrPrefix, true),
        error: null as string | null,
      };
    } catch (e) {
      return {
        decoded: null,
        error: e instanceof Error ? e.message : "Invalid Bitcoin Cash address",
      };
    }
  }, [recipient, netCfg.cashAddrPrefix]);

  const decodedRecipient = recipientValidation.decoded;
  const recipientValidationError = recipientValidation.error;
  const recipientIsLegacyBase58 = useMemo(
    () => isLegacyBase58Address(recipient, netCfg.cashAddrPrefix),
    [recipient, netCfg.cashAddrPrefix]
  );
  const isRecipientConnectedWallet = useMemo(
    () =>
      Boolean(
        connectedAddress &&
          !walletNetworkMismatch &&
          isSameDecodedAddress(recipient, connectedAddress, netCfg.cashAddrPrefix)
      ),
    [recipient, connectedAddress, walletNetworkMismatch, netCfg.cashAddrPrefix]
  );

  const recipientIsTokenAddr = decodedRecipient
    ? decodedRecipient.tokenAware
    : preferredRecipientFormat === "token";
  const requiresTokenSupportConfirm =
    isWithdrawingTokens && recipientUpgradedFromPlainCashAddr && !confirmedCashTokensSupport;

  const isRecipientPrefillVault = useMemo(() => {
    if (!prefillSweep || !recipient.trim()) return false;
    if (recipient === prefillSweep.recipientAddress) return true;
    if (!decodedRecipient) return false;
    try {
      const prefillDec = decodeAddress(prefillSweep.recipientAddress, netCfg.cashAddrPrefix, true);
      return (
        prefillDec.type === decodedRecipient.type &&
        prefillDec.hash.length === decodedRecipient.hash.length &&
        prefillDec.hash.every((b, i) => b === decodedRecipient.hash[i])
      );
    } catch {
      return false;
    }
  }, [prefillSweep, recipient, decodedRecipient, netCfg.cashAddrPrefix]);

  const handleToggleRecipientAddrFormat = () => {
    if (isBatchLocked) return;
    const nextTokenAware = !recipientIsTokenAddr;
    if (nextTokenAware && recipientIsLegacyBase58) {
      toast.error(
        "Legacy Base58 addresses cannot be converted to Token format (exchanges/legacy wallets burn CashTokens)."
      );
      return;
    }
    setPreferredRecipientFormat(nextTokenAware ? "token" : "cash");
    if (!decodedRecipient) return;
    const converted = encodeCashAddr(
      decodedRecipient.prefix,
      decodedRecipient.type === "p2pkh" ? "p2pkh" : "p2sh",
      decodedRecipient.hash,
      nextTokenAware
    );
    if (nextTokenAware && !decodedRecipient.tokenAware) {
      setRecipientUpgradedFromPlainCashAddr(true);
      setConfirmedCashTokensSupport(false);
    } else {
      setRecipientUpgradedFromPlainCashAddr(false);
      setConfirmedCashTokensSupport(false);
    }
    setRecipient(converted);
    invalidateSignedOutputs();
    setError(null);
  };

  const handleRecipientChange = (rawVal: string) => {
    if (isBatchLocked) return;
    invalidateSignedOutputs();
    setRecipientUpgradedFromPlainCashAddr(false);
    setConfirmedCashTokensSupport(false);
    if (rawVal.includes("?")) {
      try {
        const parsed = parseBchPaymentUri(rawVal, netCfg.cashAddrPrefix);
        if (parsed) {
          setRecipient(parsed.address);
          if (parsed.amountBch) {
            setBchAmount(parsed.amountBch);
            setBchMode("custom");
          }
          setBip21Note(parsed.message ? parsed.message : null);
          toast.success(
            parsed.amountBch
              ? `Parsed BIP-21 URI (${parsed.amountBch} ${netCfg.ticker})`
              : "Parsed BIP-21 payment URI"
          );
          return;
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : "Invalid BIP-21 payment URI");
      }
    }
    setBip21Note(null);
    setRecipient(rawVal);
  };

  const handleExtraRecipientChange = (idx: number, rawVal: string) => {
    if (isBatchLocked) return;
    invalidateSignedOutputs();
    if (rawVal.includes("?")) {
      try {
        const parsed = parseBchPaymentUri(rawVal, netCfg.cashAddrPrefix);
        if (parsed) {
          setExtraRecipients((prev) =>
            prev.map((row, i) =>
              i === idx
                ? {
                    ...row,
                    address: parsed.address,
                    ...(parsed.amountBch ? { amountBch: parsed.amountBch } : {}),
                  }
                : row
            )
          );
          toast.success("Parsed BIP-21 URI for additional recipient");
          return;
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : "Invalid BIP-21 payment URI");
      }
    }
    setExtraRecipients((prev) =>
      prev.map((row, i) => (i === idx ? { ...row, address: rawVal } : row))
    );
  };

  const buildValidatedExtraRecipients = (): Array<{ address: string; amountSat: string }> => {
    const out: Array<{ address: string; amountSat: string }> = [];
    for (let i = 0; i < extraRecipients.length; i++) {
      const row = extraRecipients[i];
      const addr = row.address.trim();
      if (!addr) {
        throw new Error(`Additional recipient #${i + 2} address is empty`);
      }
      decodeAddress(addr, netCfg.cashAddrPrefix, true);
      const sats = parseBchToSats(row.amountBch || "0");
      if (sats <= 0n) {
        throw new Error(`Additional recipient #${i + 2} requires a positive BCH amount`);
      }
      out.push({ address: addr, amountSat: sats.toString() });
    }
    return out;
  };

  const handleExportUnsignedPackage = async () => {
    setError(null);
    setExportedUnsignedJson(null);
    if (wsConnectionFailed) {
      setError("Fulcrum connection / genesis check failed - fix node settings before broadcasting.");
      return;
    }
    if (selectedUtxos.length === 0) {
      setError("Select at least one UTXO.");
      return;
    }
    if (!recipient.trim()) {
      setError("Enter a recipient address.");
      return;
    }
    if (isWithdrawingTokens && recipientIsLegacyBase58) {
      setError(
        "Legacy Base58 addresses cannot receive CashTokens (tokens would be permanently burned). Paste a native Token Address (z... or r...)."
      );
      return;
    }
    if (requiresTokenSupportConfirm) {
      setError("Confirm that the recipient wallet supports CashTokens before continuing.");
      return;
    }
    const parsedFeeRate = Number(feeRate);
    if (
      !Number.isFinite(parsedFeeRate) ||
      parsedFeeRate < 1.05 ||
      parsedFeeRate > MAX_SAFE_FEE_RATE_SAT_PER_BYTE
    ) {
      setError(`Fee rate must be between 1.05 and ${MAX_SAFE_FEE_RATE_SAT_PER_BYTE} sat/B.`);
      return;
    }
    if (usesLmsForThisSpend && !lmsChainSynced) {
      setError(
        "On-chain LMS history sync has not completed - wait for sync before exporting an unsigned LMS spend."
      );
      return;
    }

    try {
      const recDec = decodeAddress(recipient.trim(), netCfg.cashAddrPrefix, true);
      const validatedExtra = buildValidatedExtraRecipients();
      const sendMaxBch = bchMode === "max";
      const sendMinimalTokenSats = bchMode === "minimal";
      const bchSat =
        sendMaxBch || sendMinimalTokenSats ? 0n : parseBchToSats(bchAmount || "0");

      let tokenTransfer = undefined;
      if (effectiveSweepAllTokens) {
        if (!recDec.tokenAware) {
          throw new Error("CashTokens must be sent to a token-aware address (z… or r…).");
        }
      } else if (primaryToken && includeTokens) {
        const ftAmt =
          primaryToken.totalFt > 0n
            ? parseTokenAmountToRaw(ftAmountStr || "0", primaryTokenDecimals)
            : 0n;
        const nftActive = Boolean(primaryToken.nft && sendNft);
        let commHex = primaryToken.nft?.commitment ?? "";
        if (nftActive && primaryToken.nft?.capability !== "none") {
          commHex = commitmentIsHex
            ? nftCommitmentText.trim().replace(/^0x/i, "")
            : utf8ToHex(nftCommitmentText);
        }
        if (ftAmt > 0n || nftActive) {
          if (!recDec.tokenAware) {
            throw new Error("CashTokens must be sent to a token-aware address (z… or r…).");
          }
          tokenTransfer = {
            category: primaryToken.category,
            ftAmount: ftAmt.toString(),
            sendNft: nftActive,
            nftCapability: primaryToken.nft?.capability,
            nftCommitmentHex: commHex,
          };
        }
      }

      const transport = getTransport();
      await verifyUtxosAgainstParentTxs(
        selectedUtxos,
        transport,
        hexToBytes(vault.lockingScriptHex)
      );

      let lmsStartQByLeg: Record<number, number> | undefined;
      if (usesLmsForThisSpend) {
        lmsStartQByLeg = {};
        for (const leg of activeLmsLegs) {
          const tracker = lmsState?.find((s) => s.legIndex === leg.legIndex);
          const localQ = getLocalLmsNextQ(vault.id, leg.legIndex);
          lmsStartQByLeg[leg.legIndex] = Math.max(tracker?.nextQ ?? 0, localQ);
        }
      }

      const pkg: UnsignedVaultSpendPackageV1 = {
        format: "pqvault-unsigned-spend-v1",
        createdAt: new Date().toISOString(),
        network,
        vault: {
          id: vault.id,
          label: vault.label,
          version: vault.version,
          pubkey32Hex: vault.pubkey32Hex,
          cashAddr: vault.cashAddr,
          tokenCashAddr: vault.tokenCashAddr,
          lockingScriptHex: vault.lockingScriptHex,
          redeemScriptHex: vault.redeemScriptHex,
        },
        utxos: selectedUtxos.map((u) => ({
          vaultId: vault.id,
          txid: u.tx_hash,
          vout: u.tx_pos,
          valueSat: BigInt(u.value).toString(),
          lockingScriptHex: vault.lockingScriptHex,
          redeemScriptHex: vault.redeemScriptHex,
          pubkey32Hex: vault.pubkey32Hex,
          version: vault.version,
          hybridBranch: supportsV7DualMode ? hybridBranch : undefined,
          shrincsBranch: vault.version === "shrincs-dual" ? shrincsBranch : undefined,
          lmsStartQByLeg,
          token: u.token_data,
        })),
        recipientAddress: recDec.cashAddr,
        bchAmountSat: bchSat.toString(),
        sendMaxBch,
        sendMinimalTokenSats,
        ...(effectiveSweepAllTokens ? { sweepAllTokens: true } : {}),
        ...(validatedExtra.length > 0 ? { extraRecipients: validatedExtra } : {}),
        changeLockingScriptHex: vault.lockingScriptHex,
        feeRateSatPerByte: parsedFeeRate,
        ...(tokenTransfer ? { tokenTransfer } : {}),
        ...(opReturn.trim() ? { opReturnText: opReturn.trim() } : {}),
      };

      const json = JSON.stringify(pkg, null, 2);
      setExportedUnsignedJson(json);

      const blob = new Blob([json], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `pqvault-unsigned-${network}-${vault.pubkey32Hex.slice(0, 8)}.json`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      toast.success("Downloaded unsigned spend package for offline signing");
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Failed to prepare unsigned spend package";
      setError(msg);
      toast.error(msg);
    }
  };

  const handleImportUnsignedFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setError(null);
    try {
      const text = await file.text();
      const pkg = parseUnsignedSpendPackage(text);
      if (pkg.network !== network) {
        throw new Error(
          `Unsigned spend package targets "${pkg.network}", but active network is "${network}".`
        );
      }
      if (
        pkg.vault.pubkey32Hex.toLowerCase() !== vault.pubkey32Hex.toLowerCase() ||
        pkg.vault.version !== vault.version ||
        pkg.vault.lockingScriptHex.toLowerCase() !== vault.lockingScriptHex.toLowerCase()
      ) {
        throw new Error(
          `Unsigned spend belongs to vault "${pkg.vault.label}" (${truncateMiddle(pkg.vault.cashAddr, 14, 8)}), not active vault "${vault.label}".`
        );
      }
      if (pkg.changeLockingScriptHex.toLowerCase() !== vault.lockingScriptHex.toLowerCase()) {
        throw new Error(
          "Security block: unsigned package changeLockingScriptHex does not match this vault - possible tampered package!"
        );
      }
      setImportedPackage(pkg);
      setSignedTx(null);
      setSignedBatch(null);
      setBatchBroadcastStates([]);
      setBroadcastTxid(null);
      toast.success(`Loaded offline spend package (${pkg.utxos.length} input(s))`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Invalid unsigned spend file";
      setError(msg);
      toast.error(msg);
    }
  };

  const handleSignImportedPackage = async () => {
    if (!importedPackage) return;
    setError(null);
    setSignedTx(null);
    setSignedBatch(null);
    setBatchBroadcastStates([]);
    setBroadcastTxid(null);
    if (
      importedPackage.changeLockingScriptHex.toLowerCase() !== vault.lockingScriptHex.toLowerCase()
    ) {
      const msg =
        "Security block: unsigned package changeLockingScriptHex does not match this vault - possible tampered package!";
      setError(msg);
      toast.error(msg);
      return;
    }
    setIsSigning(true);
    try {
      const pkgActiveLmsLegs = vault.lmsLegs.filter((leg) => {
        if (vault.version === "shrincs-dual") {
          return importedPackage.utxos.some((u) => (u.shrincsBranch ?? "fast-lms") === "fast-lms");
        }
        if (isUniversalDual && leg.requiredBranchTruthy !== undefined) {
          return importedPackage.utxos.some(
            (u) => ((u.hybridBranch ?? "hybrid") === "hybrid") === leg.requiredBranchTruthy
          );
        }
        return true;
      });
      const pkgUsesLms = pkgActiveLmsLegs.length > 0;
      const pkgHasTokens = importedPackage.utxos.some((u) => Boolean(u.token));
      const pkgIsFullSweep =
        importedPackage.sendMaxBch &&
        (!importedPackage.extraRecipients || importedPackage.extraRecipients.length === 0) &&
        (!pkgHasTokens || Boolean(importedPackage.sweepAllTokens));

      // Detect if imported air-gapped full-sweep package exceeds 100 KB and needs multi-TX batch signing
      let pkgBatchPlan: ReturnType<typeof planVaultSweepBatches> | null = null;
      if (pkgIsFullSweep && importedPackage.utxos.length > 1) {
        pkgBatchPlan = planVaultSweepBatches({
          utxos: importedPackage.utxos.map((u) => ({
            vaultId: vault.id,
            txid: u.txid,
            vout: u.vout,
            valueSat: BigInt(u.valueSat),
            lockingScriptHex: vault.lockingScriptHex,
            redeemScriptHex: vault.redeemScriptHex,
            pubkey32Hex: vault.pubkey32Hex,
            version: vault.version,
            expectedScriptSigBytes: vault.expectedScriptSigBytes,
            fallbackScriptSigBytes: vault.fallbackScriptSigBytes,
            hybridBranch: u.hybridBranch,
            shrincsBranch: u.shrincsBranch,
            token: u.token,
          })),
          recipientAddress: importedPackage.recipientAddress,
          changeLockingScriptHex: vault.lockingScriptHex,
          feeRateSatPerByte: importedPackage.feeRateSatPerByte,
          opReturnText: importedPackage.opReturnText,
          prefix: netCfg.cashAddrPrefix,
        });
      }
      const pkgNeedsBatch = Boolean(pkgBatchPlan && pkgBatchPlan.batches.length > 1);
      const lmsLeafCount = pkgNeedsBatch
        ? pkgBatchPlan!.totalInputsIncludingRelays
        : importedPackage.utxos.length;

      let reservedStartQByLeg: Record<number, number> | undefined;
      if (pkgUsesLms) {
        const chainMaxQByLeg: Record<number, number> = {};
        for (const leg of pkgActiveLmsLegs) {
          const pkgQ = Math.max(
            0,
            ...importedPackage.utxos.map((u) => u.lmsStartQByLeg?.[leg.legIndex] ?? 0)
          );
          const chainQ = lmsState?.find((s) => s.legIndex === leg.legIndex)?.chainMaxQ ?? -1;
          chainMaxQByLeg[leg.legIndex] = Math.max(chainQ, pkgQ - 1);
        }
        reservedStartQByLeg = await reserveLmsBatchAtomic({
          vaultId: vault.id,
          lmsLegs: pkgActiveLmsLegs,
          chainMaxQByLeg,
          count: lmsLeafCount,
        });
        onLmsLeavesReserved?.(vault.id);
      }

      const mappedUtxos = importedPackage.utxos.map((u) => ({
        ...u,
        vaultId: vault.id,
        lockingScriptHex: vault.lockingScriptHex,
        redeemScriptHex: vault.redeemScriptHex,
        pubkey32Hex: vault.pubkey32Hex,
        version: vault.version,
        lmsStartQByLeg: reservedStartQByLeg ?? u.lmsStartQByLeg,
      }));

      setSignProgress({ stage: "Signing air-gapped spend in Web Worker…", fraction: 0.1 });

      if (pkgNeedsBatch) {
        const batch = await getVaultWorker().signSweepBatch({
          utxos: mappedUtxos,
          recipientAddress: importedPackage.recipientAddress,
          changeLockingScriptHex: vault.lockingScriptHex,
          feeRateSatPerByte: importedPackage.feeRateSatPerByte,
          opReturnText: importedPackage.opReturnText,
          prefix: netCfg.cashAddrPrefix,
          onProgress: setSignProgress,
        });
        if (batch.usedLmsLeaves && batch.usedLmsLeaves.length > 0) {
          for (const used of batch.usedLmsLeaves) {
            reserveLocalLmsLeaves(used.vaultId, used.legIndex, used.usedQ);
          }
          onLmsLeavesReserved?.(vault.id);
        }
        setSignedBatch(batch);
        setBatchBroadcastStates(batch.transactions.map(() => ({ status: "pending" })));
        setImportedPackage(null);
        toast.success(
          `Air-gapped ${batch.transactions.length}-TX sweep pre-signed & verified in @bitauth/libauth VM`
        );
      } else {
        const tx = await getVaultWorker().signSpend({
          utxos: mappedUtxos,
          recipientAddress: importedPackage.recipientAddress,
          bchAmountSat: importedPackage.bchAmountSat,
          sendMaxBch: importedPackage.sendMaxBch,
          sendMinimalTokenSats: importedPackage.sendMinimalTokenSats,
          sweepAllTokens: importedPackage.sweepAllTokens,
          extraRecipients: importedPackage.extraRecipients,
          changeLockingScriptHex: vault.lockingScriptHex,
          feeRateSatPerByte: importedPackage.feeRateSatPerByte,
          tokenTransfer: importedPackage.tokenTransfer,
          opReturnText: importedPackage.opReturnText,
          prefix: netCfg.cashAddrPrefix,
          onProgress: setSignProgress,
        });

        if (tx.usedLmsLeaves && tx.usedLmsLeaves.length > 0) {
          for (const used of tx.usedLmsLeaves) {
            reserveLocalLmsLeaves(used.vaultId, used.legIndex, used.usedQ);
          }
          onLmsLeavesReserved?.(vault.id);
        }

        setSignedTx(tx);
        setImportedPackage(null);
        toast.success("Air-gapped transaction signed & verified in @bitauth/libauth VM");
      }
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Offline signing failed";
      setError(msg);
      toast.error(msg);
    } finally {
      setIsSigning(false);
    }
  };

  const handleDownloadSignedPackage = () => {
    if (!signedTx) return;
    const pkg: SignedVaultTxPackageV1 = {
      format: "pqvault-signed-tx-v1",
      createdAt: new Date().toISOString(),
      network,
      txid: signedTx.txid,
      rawHex: signedTx.rawHex,
      sizeBytes: signedTx.sizeBytes,
      feeSat: signedTx.feeSat,
    };
    const blob = new Blob([JSON.stringify(pkg, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `pqvault-signed-${network}-${signedTx.txid.slice(0, 12)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    toast.success("Downloaded signed transaction package");
  };

  const handleDownloadSignedBatchPackage = () => {
    if (!signedBatch || signedBatch.transactions.length === 0) return;
    const createdAt = new Date().toISOString();
    const pkg: SignedVaultTxBatchPackageV1 = {
      format: "pqvault-signed-batch-v1",
      createdAt,
      network,
      mode: signedBatch.mode === "chained-sequential" ? "chained-sequential" : "disjoint-parallel",
      transactions: signedBatch.transactions.map((t) => ({
        format: "pqvault-signed-tx-v1",
        createdAt,
        network,
        txid: t.txid,
        rawHex: t.rawHex,
        sizeBytes: t.sizeBytes,
        feeSat: t.feeSat,
      })),
    };
    const blob = new Blob([JSON.stringify(pkg, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `pqvault-signed-batch-${network}-${signedBatch.transactions.length}txs-${signedBatch.transactions[0].txid.slice(0, 8)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    toast.success(`Downloaded ${signedBatch.transactions.length}-TX rapid-burst bundle (.json)`);
  };

  const handleSign = async () => {
    if (isBatchLocked) return;
    setError(null);
    setBroadcastTxid(null);
    invalidateSignedOutputs();
    if (wsConnectionFailed) {
      setError("Fulcrum connection / genesis check failed - fix node settings before broadcasting.");
      return;
    }
    if (!vault.hasSecret) {
      setError("Unlock this vault first to sign withdrawals.");
      return;
    }
    if (selectedUtxos.length === 0) {
      setError("Select at least one UTXO to spend.");
      return;
    }
    if (!recipient.trim()) {
      setError("Enter a recipient address.");
      return;
    }
    if (isWithdrawingTokens && recipientIsLegacyBase58) {
      setError(
        "Legacy Base58 addresses cannot receive CashTokens (tokens would be permanently burned). Paste a native Token Address (z... or r...)."
      );
      return;
    }
    if (requiresTokenSupportConfirm) {
      setError("Confirm that the recipient wallet supports CashTokens before signing.");
      return;
    }
    if (needsMultiTxBatch && !isFullSweepConfig) {
      setError(
        "Selections over 100 KB require Full Sweep mode (Max BCH + Sweep All CashTokens) so all transactions can be pre-signed cleanly and broadcast in a rapid burst with zero change left behind."
      );
      return;
    }
    if (needsMultiTxBatch && multiTxBatchPlan.error) {
      setError(multiTxBatchPlan.error);
      return;
    }
    if (usesLmsForThisSpend && !lmsChainSynced) {
      setError(
        vault.version === "shrincs-dual"
          ? "On-chain LMS history is not synced yet - switch to Stateless MAST SLH-DSA Recovery or wait for sync to prevent leaf reuse."
          : "On-chain LMS history sync has not completed - refusing to sign stateful LMS spend to prevent catastrophic leaf reuse. Refresh and retry."
      );
      return;
    }
    if (usesLmsForThisSpend && lmsInsufficientForBatch) {
      setError(
        vault.version === "shrincs-dual"
          ? "Not enough remaining LMS leaves for this batch - switch to Stateless SLH-DSA Recovery."
          : "Not enough remaining one-time LMS leaves for these inputs - select fewer UTXOs or sweep to a fresh vault address."
      );
      return;
    }

    const parsedFeeRate = parseFloat(feeRate);
    if (
      !Number.isFinite(parsedFeeRate) ||
      parsedFeeRate < 1.05 ||
      parsedFeeRate > MAX_SAFE_FEE_RATE_SAT_PER_BYTE
    ) {
      setError(`Fee rate must be between 1.05 and ${MAX_SAFE_FEE_RATE_SAT_PER_BYTE} sat/B.`);
      return;
    }

    try {
      setIsSigning(true);
      setSignProgress({
        stage: "Verifying input UTXOs against parent transactions…",
        fraction: 0.03,
      });

      const transport = getTransport();
      await verifyUtxosAgainstParentTxs(
        selectedUtxos,
        transport,
        hexToBytes(vault.lockingScriptHex)
      );

      if (needsMultiTxBatch) {
        if (hasAnySelectedTokens) {
          const recDec = decodeAddress(recipient.trim(), netCfg.cashAddrPrefix, true);
          if (!recDec.tokenAware) {
            throw new Error(
              "CashTokens must be sent to a token-aware address (z… or r…) so they are not burned by legacy wallets/exchanges."
            );
          }
        }

        // Reserve total LMS leaves (including any chained fee-relay inputs!) atomically before signing
        let reservedStartQByLeg: Record<number, number> | undefined;
        if (usesLmsForThisSpend) {
          const chainMaxQByLeg: Record<number, number> = {};
          for (const leg of activeLmsLegs) {
            chainMaxQByLeg[leg.legIndex] =
              lmsState?.find((s) => s.legIndex === leg.legIndex)?.chainMaxQ ?? -1;
          }
          reservedStartQByLeg = await reserveLmsBatchAtomic({
            vaultId: vault.id,
            lmsLegs: activeLmsLegs,
            chainMaxQByLeg,
            count: lmsInputsRequired,
          });
          onLmsLeavesReserved?.(vault.id);
        }

        setSignProgress({
          stage: "Pre-signing multi-TX rapid-burst sweep in Web Worker…",
          fraction: 0.08,
        });

        const batch = await getVaultWorker().signSweepBatch({
          utxos: selectedUtxos.map((u) => ({
            vaultId: vault.id,
            txid: u.tx_hash,
            vout: u.tx_pos,
            valueSat: BigInt(u.value).toString(),
            lockingScriptHex: vault.lockingScriptHex,
            redeemScriptHex: vault.redeemScriptHex,
            pubkey32Hex: vault.pubkey32Hex,
            version: vault.version,
            hybridBranch: supportsV7DualMode ? hybridBranch : undefined,
            shrincsBranch: vault.version === "shrincs-dual" ? shrincsBranch : undefined,
            lmsStartQByLeg: reservedStartQByLeg,
            token: u.token_data,
          })),
          recipientAddress: recipient.trim(),
          changeLockingScriptHex: vault.lockingScriptHex,
          feeRateSatPerByte: parsedFeeRate,
          opReturnText: opReturn.trim() || undefined,
          prefix: netCfg.cashAddrPrefix,
          onProgress: setSignProgress,
        });

        if (batch.usedLmsLeaves && batch.usedLmsLeaves.length > 0) {
          for (const used of batch.usedLmsLeaves) {
            reserveLocalLmsLeaves(used.vaultId, used.legIndex, used.usedQ);
          }
          onLmsLeavesReserved?.(vault.id);
        }

        if (batch.transactions.length === 1) {
          setSignedTx(batch.transactions[0]);
          toast.success("Signed and verified in @bitauth/libauth VM");
        } else {
          setSignedBatch(batch);
          setBatchBroadcastStates(batch.transactions.map(() => ({ status: "pending" })));
          toast.success(
            `Pre-signed all ${batch.transactions.length} transactions & verified in @bitauth/libauth VM`
          );
        }
        return;
      }

      const sendMaxBch = bchMode === "max";
      const sendMinimalTokenSats = bchMode === "minimal";
      const bchSat =
        sendMaxBch || sendMinimalTokenSats ? 0n : parseBchToSats(bchAmount || "0");

      let tokenTransfer = undefined;
      if (effectiveSweepAllTokens) {
        const recDec = decodeAddress(recipient.trim(), netCfg.cashAddrPrefix, true);
        if (!recDec.tokenAware) {
          throw new Error(
            "CashTokens must be sent to a token-aware address (z… or r…) so they are not burned by legacy wallets/exchanges."
          );
        }
      } else if (primaryToken && includeTokens) {
        const ftAmt =
          primaryToken.totalFt > 0n
            ? parseTokenAmountToRaw(ftAmountStr || "0", primaryTokenDecimals)
            : 0n;
        const nftActive = Boolean(primaryToken.nft && sendNft);
        let commHex = primaryToken.nft?.commitment ?? "";
        if (nftActive && primaryToken.nft?.capability !== "none") {
          commHex = commitmentIsHex
            ? nftCommitmentText.trim().replace(/^0x/i, "")
            : utf8ToHex(nftCommitmentText);
        }
        if (ftAmt > 0n || nftActive) {
          tokenTransfer = {
            category: primaryToken.category,
            ftAmount: ftAmt.toString(),
            sendNft: nftActive,
            nftCapability: primaryToken.nft?.capability,
            nftCommitmentHex: commHex,
          };
        }
      }

      if (tokenTransfer) {
        const recDec = decodeAddress(recipient.trim(), netCfg.cashAddrPrefix, true);
        if (!recDec.tokenAware) {
          throw new Error(
            "CashTokens must be sent to a token-aware address (z… or r…) so they are not burned by legacy wallets/exchanges."
          );
        }
      }

      const feeSponsor =
        useFeeSponsor &&
        connected &&
        !walletNetworkMismatch &&
        connectedAddress &&
        plainWalletUtxos.length > 0
          ? {
              walletAddress: connectedAddress,
              plainUtxos: plainWalletUtxos,
            }
          : undefined;

      if (feeSponsor) {
        const sponsorDec = decodeAddress(feeSponsor.walletAddress, netCfg.cashAddrPrefix, true);
        await verifyUtxosAgainstParentTxs(
          feeSponsor.plainUtxos,
          transport,
          sponsorDec.lockingScript
        );
      }

      // TRUE WRITE-AHEAD ATOMIC RESERVATION across browser tabs BEFORE calling the signer!
      let reservedStartQByLeg: Record<number, number> | undefined;
      if (usesLmsForThisSpend) {
        const chainMaxQByLeg: Record<number, number> = {};
        for (const leg of activeLmsLegs) {
          chainMaxQByLeg[leg.legIndex] =
            lmsState?.find((s) => s.legIndex === leg.legIndex)?.chainMaxQ ?? -1;
        }
        reservedStartQByLeg = await reserveLmsBatchAtomic({
          vaultId: vault.id,
          lmsLegs: activeLmsLegs,
          chainMaxQByLeg,
          count: selectedUtxos.length,
        });
        onLmsLeavesReserved?.(vault.id);
      }

      setSignProgress({ stage: "Signing in Web Worker…", fraction: 0.08 });

      const validatedExtra = buildValidatedExtraRecipients();

      const tx = await getVaultWorker().signSpend({
        utxos: selectedUtxos.map((u) => ({
          vaultId: vault.id,
          txid: u.tx_hash,
          vout: u.tx_pos,
          valueSat: BigInt(u.value).toString(),
          lockingScriptHex: vault.lockingScriptHex,
          redeemScriptHex: vault.redeemScriptHex,
          pubkey32Hex: vault.pubkey32Hex,
          version: vault.version,
          hybridBranch: supportsV7DualMode ? hybridBranch : undefined,
          shrincsBranch: vault.version === "shrincs-dual" ? shrincsBranch : undefined,
          lmsStartQByLeg: reservedStartQByLeg,
          token: u.token_data,
        })),
        recipientAddress: recipient.trim(),
        bchAmountSat: bchSat.toString(),
        sendMaxBch,
        sendMinimalTokenSats,
        sweepAllTokens: effectiveSweepAllTokens,
        ...(validatedExtra.length > 0 ? { extraRecipients: validatedExtra } : {}),
        changeLockingScriptHex: vault.lockingScriptHex,
        feeRateSatPerByte: parsedFeeRate,
        tokenTransfer,
        opReturnText: opReturn.trim() || undefined,
        prefix: netCfg.cashAddrPrefix,
        feeSponsor,
        onProgress: setSignProgress,
      });

      if (tx.usedLmsLeaves && tx.usedLmsLeaves.length > 0) {
        for (const used of tx.usedLmsLeaves) {
          reserveLocalLmsLeaves(used.vaultId, used.legIndex, used.usedQ);
        }
        onLmsLeavesReserved?.(vault.id);
      }

      setSignedTx(tx);
      toast.success("Signed and verified in @bitauth/libauth VM");
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Signing failed";
      setError(msg);
      toast.error(msg);
    } finally {
      setIsSigning(false);
    }
  };

  const handleBroadcastBatchClick = async () => {
    if (!signedBatch || signedBatch.transactions.length === 0) return;
    if (wsConnectionFailed) {
      setError("Fulcrum connection / genesis check failed - fix node settings before broadcasting.");
      return;
    }
    setError(null);
    setIsBroadcasting(true);
    const txs = signedBatch.transactions;
    const states = batchBroadcastStates.map((s) => ({ ...s }));
    while (states.length < txs.length) states.push({ status: "pending" });

    const setIdxState = (
      idx: number,
      patch: { status: "pending" | "broadcasting" | "sent" | "error"; txid?: string; error?: string }
    ) => {
      states[idx] = patch;
      setBatchBroadcastStates(states.map((s) => ({ ...s })));
    };

    try {
      if (signedBatch.mode === "disjoint-parallel") {
        // Simultaneous parallel rapid burst: all independent TXs hit the mempool within milliseconds
        await Promise.allSettled(
          txs.map(async (t, idx) => {
            if (states[idx].status === "sent") return;
            setIdxState(idx, { status: "broadcasting" });
            try {
              const txid = await onBroadcast(t.rawHex, t.txid);
              setIdxState(idx, { status: "sent", txid });
              onWithdrawalBroadcast?.({
                txid,
                recipientAddress: t.recipientAddress,
                recipientSat: t.recipientSat,
                feeSat: t.feeSat,
                feeSponsored: false,
              });
            } catch (e) {
              const msg = e instanceof Error ? e.message : "Broadcast failed";
              setIdxState(idx, { status: "error", error: msg });
            }
          })
        );
      } else {
        // Immediate back-to-back sequential burst for chained fee-relay TXs (0 human/signing delay)
        for (let idx = 0; idx < txs.length; idx++) {
          if (states[idx].status === "sent") continue;
          const t = txs[idx];
          setIdxState(idx, { status: "broadcasting" });
          try {
            const txid = await onBroadcast(t.rawHex, t.txid);
            setIdxState(idx, { status: "sent", txid });
            onWithdrawalBroadcast?.({
              txid,
              recipientAddress: t.recipientAddress,
              recipientSat: t.recipientSat,
              feeSat: t.feeSat,
              feeSponsored: false,
            });
          } catch (e) {
            const msg = e instanceof Error ? e.message : "Broadcast failed";
            setIdxState(idx, { status: "error", error: msg });
            break;
          }
        }
      }

      const sentCount = states.filter((s) => s.status === "sent").length;
      const errEntry = states.find((s) => s.status === "error");
      if (sentCount === txs.length) {
        toast.success(`Rapid burst complete: all ${txs.length} transactions broadcasted`);
      } else if (errEntry) {
        const msg = `Broadcasted ${sentCount}/${txs.length} TXs - retry remaining: ${errEntry.error}`;
        setError(msg);
        toast.error(msg);
      }
    } finally {
      setIsBroadcasting(false);
    }
  };

  const handleBroadcastClick = async () => {
    if (!signedTx) return;
    if (wsConnectionFailed) {
      setError("Fulcrum connection / genesis check failed - fix node settings before broadcasting.");
      return;
    }
    setError(null);
    setIsBroadcasting(true);
    try {
      let txid: string;
      const feeSponsored = Boolean(
        signedTx.requiresFeeSponsorSignature && signedTx.feeSponsorWcRequest
      );
      if (feeSponsored && signedTx.feeSponsorWcRequest) {
        toast.info("Approve fee co-signature in your BCH wallet…");
        txid = await onCoSignFeeSponsor(signedTx.feeSponsorWcRequest);
        toast.success("Fee-sponsored spend broadcasted");
      } else {
        txid = await onBroadcast(signedTx.rawHex, signedTx.txid);
        toast.success("Transaction broadcasted");
      }
      setBroadcastTxid(txid);
      onWithdrawalBroadcast?.({
        txid,
        recipientAddress: signedTx.recipientAddress,
        recipientSat: signedTx.recipientSat,
        feeSat: signedTx.feeSat,
        feeSponsored,
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Broadcast failed";
      setError(msg);
      toast.error(msg);
    } finally {
      setIsBroadcasting(false);
    }
  };

  if (!vault.hasSecret && !watchPrepareMode) {
    return (
      <div className="glass-card rounded-2xl p-8 text-center">
        <Lock className="mx-auto mb-3 h-8 w-8 text-[#52606D]" />
        <h3 className="font-display text-lg font-semibold text-[#17202A]">
          {vault.hasExternalLeg ? "Multi-Party Co-Sign Vault" : "Vault Locked (Watch-Only)"}
        </h3>
        <p className="mx-auto mt-1.5 max-w-md text-sm text-[#52606D]">
          {vault.hasExternalLeg
            ? "This composite vault includes an external cosigner public key and requires multi-party signature assembly."
            : "PQVault never stores your seed, passphrase, or private keys - repaste it to reload signing keys into RAM, or prepare an unsigned spend package for an air-gapped signer."}
        </p>
        <div className="mt-5 flex flex-wrap items-center justify-center gap-2.5">
          {!vault.hasExternalLeg && (
            <button
              type="button"
              onClick={onRequestUnlock}
              className="inline-flex items-center gap-2 rounded-xl bg-[#1D4E6B] px-5 py-2.5 text-sm font-semibold text-white transition hover:bg-[#163C54]"
            >
              <Unlock className="h-4 w-4" />
              Unlock Vault
            </button>
          )}
          {!vault.hasExternalLeg && vaultUtxos.length > 0 && (
            <button
              type="button"
              onClick={() => setWatchPrepareMode(true)}
              className="inline-flex items-center gap-2 rounded-xl border border-[#C5D9E6] bg-[#EBF2F6] px-4 py-2.5 text-sm font-semibold text-[#1D4E6B] transition hover:bg-[#DCE9F1]"
            >
              <Download className="h-4 w-4" />
              Prepare Unsigned Spend
            </button>
          )}
          {onOpenBroadcastModal && (
            <button
              type="button"
              onClick={() => onOpenBroadcastModal()}
              className="inline-flex items-center gap-2 rounded-xl border border-[#D6CFC2] bg-white px-4 py-2.5 text-sm font-semibold text-[#334150] transition hover:border-[#1D4E6B] hover:text-[#1D4E6B]"
            >
              <Radio className="h-4 w-4" />
              Broadcast Signed Tx
            </button>
          )}
        </div>
      </div>
    );
  }

  if (vaultUtxos.length === 0 && !importedPackage && !signedTx && !signedBatch) {
    if (broadcastTxid) {
      return (
        <div className="glass-card space-y-4 rounded-2xl border-[#BCE0CF] p-6 text-center">
          <CheckCircle2 className="mx-auto h-9 w-9 text-[#1B6B4F]" />
          <div>
            <h3 className="font-display text-lg font-semibold text-[#17202A]">Withdrawal Sent</h3>
            <p className="mt-1 text-sm text-[#52606D]">
              All funds in {vault.label} have been spent and broadcast to {netCfg.name}.
            </p>
          </div>
          <div className="flex flex-wrap items-center justify-center gap-3">
            <a
              href={explorerTxUrl(network, broadcastTxid, explorerId)}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 rounded-xl border border-[#BCE0CF] bg-[#E7F4EE] px-4 py-2 font-mono text-xs font-semibold text-[#1B6B4F] transition hover:bg-[#D8ECE3]"
            >
              {truncateMiddle(broadcastTxid, 14, 10)}
              <ExternalLink className="h-3.5 w-3.5" />
            </a>
            <button
              type="button"
              onClick={() => {
                setBroadcastTxid(null);
                setSignedTx(null);
              }}
              className="rounded-xl border border-[#D6CFC2] bg-white px-4 py-2 text-xs font-medium text-[#334150] transition hover:border-[#B9B0A0] hover:text-[#17202A]"
            >
              Done
            </button>
          </div>
        </div>
      );
    }
    return (
      <div className="glass-card space-y-4 rounded-2xl p-8 text-center text-sm text-[#52606D]">
        <p>
          No online UTXOs found for this vault. Switch to{" "}
          <strong className="text-[#17202A]">Deposit</strong> to fund it, or import an unsigned
          package to sign offline.
        </p>
        <div className="flex flex-wrap items-center justify-center gap-2.5">
          <input
            ref={unsignedFileInputRef}
            type="file"
            accept=".json,application/json"
            onChange={(e) => void handleImportUnsignedFile(e)}
            className="hidden"
          />
          {vault.hasSecret && (
            <button
              type="button"
              onClick={() => unsignedFileInputRef.current?.click()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[#C5D9E6] bg-[#EBF2F6] px-4 py-2 text-xs font-semibold text-[#1D4E6B] transition hover:bg-[#DCE9F1]"
            >
              <FileUp className="h-4 w-4" />
              Sign Offline Package (.json)
            </button>
          )}
          {onOpenBroadcastModal && (
            <button
              type="button"
              onClick={() => onOpenBroadcastModal()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[#D6CFC2] bg-white px-4 py-2 text-xs font-semibold text-[#334150] transition hover:border-[#1D4E6B] hover:text-[#1D4E6B]"
            >
              <Radio className="h-4 w-4" />
              Broadcast Raw Tx
            </button>
          )}
        </div>
        {error && (
          <div className="mx-auto flex max-w-md items-start gap-2 rounded-xl border border-[#F2B8B5] bg-[#FDECEC] p-3 text-left text-xs text-[#9B2226]">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {/* Air-Gapped Toolbar (Unlocked Offline Import / Watch-Only Export Banner) */}
      <input
        ref={unsignedFileInputRef}
        type="file"
        accept=".json,application/json"
        onChange={(e) => void handleImportUnsignedFile(e)}
        className="hidden"
      />
      {watchPrepareMode && !vault.hasSecret && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#C5D9E6] bg-[#EBF2F6] px-4 py-3 text-xs text-[#1D4E6B]">
          <span>
            <strong>Air-Gapped Watch-Only Mode:</strong> build and export an unsigned spend package
            (.json) to sign on an offline device.
          </span>
          <button
            type="button"
            onClick={() => {
              setWatchPrepareMode(false);
              setExportedUnsignedJson(null);
            }}
            className="font-semibold hover:underline"
          >
            Exit
          </button>
        </div>
      )}

      {/* Imported Offline Unsigned Spend Review Card */}
      {importedPackage && vault.hasSecret && (
        <div className="glass-card space-y-4 rounded-2xl border-[#C5D9E6] p-6">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-[#1D4E6B]">
              <FileUp className="h-4 w-4" />
              Air-Gapped Spend Package Ready to Sign Offline
            </div>
            <button
              type="button"
              onClick={() => setImportedPackage(null)}
              aria-label="Clear imported package"
              className="rounded-lg p-1 text-[#52606D] hover:bg-[#EFECE4] hover:text-[#17202A]"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
          <div className="space-y-2 rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-3.5 text-xs">
            <div className="flex justify-between gap-2">
              <span className="text-[#52606D]">Inputs</span>
              <span className="font-mono font-semibold text-[#17202A]">
                {importedPackage.utxos.length} UTXO(s) ·{" "}
                {formatSatsToBch(
                  importedPackage.utxos.reduce((s, u) => s + BigInt(u.valueSat), 0n),
                  netCfg.ticker
                )}
              </span>
            </div>
            {importedPackage.utxos.some((u) => u.hybridBranch === "migration-escape") && (
              <div className="rounded-lg border border-[#F3D6A4] bg-[#FEF5E4] px-2.5 py-1.5 text-[11px] font-medium text-[#8F4F0A]">
                secp256k1 Escape Migration branch (pure {pq2ShortLabel} · 0 SigChecks · HYB-MIG v2)
              </div>
            )}
            <div>
              <div className="text-[#52606D]">Primary Recipient</div>
              <div className="break-all font-mono text-[11px] text-[#17202A]">
                {importedPackage.recipientAddress}
              </div>
              <div className="mt-0.5 font-mono text-[#1B6B4F]">
                {importedPackage.sendMaxBch
                  ? "Send Max BCH"
                  : importedPackage.sendMinimalTokenSats
                    ? "Minimal token dust"
                    : formatSatsToBch(BigInt(importedPackage.bchAmountSat), netCfg.ticker)}
              </div>
            </div>
            {importedPackage.extraRecipients && importedPackage.extraRecipients.length > 0 && (
              <div className="space-y-1 border-t border-[#E3DDD2] pt-2">
                <div className="text-[#52606D]">
                  Additional Recipients ({importedPackage.extraRecipients.length})
                </div>
                {importedPackage.extraRecipients.map((er, i) => (
                  <div key={i} className="flex justify-between gap-2 font-mono text-[11px]">
                    <span className="truncate text-[#17202A]">{er.address}</span>
                    <span className="shrink-0 font-semibold text-[#1B6B4F]">
                      {formatSatsToBch(BigInt(er.amountSat), netCfg.ticker)}
                    </span>
                  </div>
                ))}
              </div>
            )}
            <div className="flex justify-between gap-2 border-t border-[#E3DDD2] pt-2">
              <span className="text-[#52606D]">Verified Change Destination</span>
              <span className="font-mono font-semibold text-[#1B6B4F]">
                Self / This Vault ({truncateMiddle(vault.cashAddr, 12, 6)})
              </span>
            </div>
            <div className="flex justify-between gap-2 border-t border-[#E3DDD2] pt-2">
              <span className="text-[#52606D]">Sweep All Tokens</span>
              <span
                className={`font-mono font-semibold ${
                  importedPackage.sweepAllTokens ? "text-[#8A5A2B]" : "text-[#17202A]"
                }`}
              >
                {importedPackage.sweepAllTokens
                  ? "Yes (all input CashTokens sent to recipient)"
                  : "No"}
              </span>
            </div>
            {importedPackage.tokenTransfer && (() => {
              const tt = importedPackage.tokenTransfer;
              const ttMeta = bcmrByCategory[tt.category.toLowerCase()];
              const ttFt = BigInt(tt.ftAmount || "0");
              const ttDisp = ttFt > 0n ? formatTokenDisplay(ttFt, ttMeta) : null;
              const ttCommAscii = tt.nftCommitmentHex
                ? hexToAsciiPreview(tt.nftCommitmentHex)
                : null;
              return (
                <div className="space-y-1 rounded-lg border border-[#E7D3B3] bg-[#FBF3E7] px-2.5 py-2">
                  <div className="font-semibold text-[#8A5A2B]">
                    CashTokens Transfer ({ttMeta?.name || "Token"})
                  </div>
                  <div className="break-all font-mono text-[11px] text-[#334150]">
                    Category: {tt.category}
                  </div>
                  {ttDisp && (
                    <div className="font-mono text-[11px] text-[#17202A]">
                      FT Amount:{" "}
                      <span className="font-semibold text-[#1B6B4F]">
                        {ttDisp.formatted} {ttDisp.symbol}
                      </span>{" "}
                      <span className="text-[#52606D]">(raw: {tt.ftAmount})</span>
                    </div>
                  )}
                  {tt.sendNft && (
                    <div className="break-all font-mono text-[11px] text-[#17202A]">
                      NFT:{" "}
                      <span className="font-semibold text-[#8A5A2B]">
                        {tt.nftCapability === "none"
                          ? "Immutable"
                          : tt.nftCapability || "NFT"}
                      </span>
                      {tt.nftCommitmentHex
                        ? ` · commitment: 0x${tt.nftCommitmentHex}${
                            ttCommAscii ? ` ("${ttCommAscii}")` : ""
                          }`
                        : " · empty commitment"}
                    </div>
                  )}
                </div>
              );
            })()}
            {importedPackage.opReturnText && importedPackage.opReturnText.trim().length > 0 && (
              <div className="space-y-0.5 border-t border-[#E3DDD2] pt-2">
                <div className="text-[#52606D]">OP_RETURN Memo (public on-chain)</div>
                <div className="break-all font-mono text-[11px] font-medium text-[#17202A]">
                  {importedPackage.opReturnText}
                </div>
              </div>
            )}
            <div className="flex justify-between gap-2 border-t border-[#E3DDD2] pt-2">
              <span className="text-[#52606D]">Fee Rate</span>
              <span className="font-mono text-[#17202A]">
                {importedPackage.feeRateSatPerByte} sat/B
              </span>
            </div>
          </div>
          <button
            type="button"
            disabled={isSigning}
            onClick={() => void handleSignImportedPackage()}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#384364] px-5 py-3 text-sm font-semibold text-white transition hover:bg-[#2B344F] disabled:opacity-50"
          >
            <Cpu className="h-4 w-4" />
            {isSigning ? "Signing Offline…" : `Sign Imported ${describeVaultSpecBadge(vault.spec)} Spend`}
          </button>
        </div>
      )}

      {vaultUtxos.length > 0 && (
      <div className="glass-card space-y-4 rounded-2xl p-5 sm:p-6">
        {hasPartiallySentBatch && signedBatch && (
          <div className="flex items-start gap-2.5 rounded-xl border border-[#F3D6A4] bg-[#FEF5E4] px-3.5 py-3 text-xs leading-relaxed text-[#6D3B06]">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#B86E14]" />
            <span>
              <strong className="text-[#8F4F0A]">
                Multi-TX batch partially broadcast (
                {batchBroadcastStates.filter((s) => s.status === "sent").length}/
                {signedBatch.transactions.length} sent):
              </strong>{" "}
              editing is locked - do NOT leave this tab until all remaining batch transactions
              finish broadcasting below.
            </span>
          </div>
        )}

        <fieldset disabled={isBatchLocked} className="min-w-0 space-y-4 disabled:opacity-65">
        {/* Active Q-Day Migration Escape Banner (only shown when user switches to Escape inside Advanced) */}
        {isHybridEscape && (
          <div className="space-y-2 rounded-xl border border-[#F3D6A4] bg-[#FEF5E4] px-3.5 py-3 text-xs text-[#6D3B06]">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 font-semibold text-[#8F4F0A]">
                <Zap className="h-3.5 w-3.5 shrink-0" />
                Q-Day Escape Mode (Pure {pq2ShortLabel} · 0 SigChecks)
              </span>
              <button
                type="button"
                onClick={() => {
                  setHybridBranch("hybrid");
                  invalidateSignedOutputs();
                }}
                className="font-semibold text-[#1D4E6B] hover:underline"
              >
                Back to standard
              </button>
            </div>
            {(isSubsetSelection || willLeaveBchChange || willLeaveTokenChange) && (
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#F3D6A4] pt-2">
                <span>
                  Escape reveals your escape public key - sweep all {vaultUtxos.length} UTXO
                  {vaultUtxos.length === 1 ? "" : "s"} with zero change.
                </span>
                <button
                  type="button"
                  onClick={handleSelectSweepAll}
                  className="shrink-0 rounded-md bg-[#8F4F0A] px-2.5 py-1 text-[11px] font-semibold text-white transition hover:bg-[#733F08]"
                >
                  Sweep All ({vaultUtxos.length})
                </button>
              </div>
            )}
          </div>
        )}

        {/* Stateful LMS Leaf Counter (only shown on stateful LMS spends) */}
        {usesLmsForThisSpend && (() => {
          const lmsQuorumCount = lmsState?.[0]?.quorumCount ?? 1;
          const lmsQuorumTotal = lmsState?.[0]?.quorumTotal ?? 1;
          const lmsSingleServerWarning = lmsChainSynced && lmsQuorumCount < 2;
          return (
          <div
            className={`space-y-1 rounded-xl border px-3.5 py-2.5 text-xs ${
              !lmsChainSynced || lmsInsufficientForBatch
                ? "border-[#F2B8B5] bg-[#FDECEC] text-[#9B2226]"
                : isFinalNonShrincsLmsSpend || lmsSingleServerWarning
                  ? "border-[#F3D6A4] bg-[#FEF5E4] text-[#8F4F0A]"
                  : "border-[#C5D9E6] bg-[#EBF2F6] text-[#1D4E6B]"
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span>
                LMS leaf:{" "}
                <strong className="font-mono text-[#17202A]">
                  {vault.lmsLegs
                    .map(
                      (leg) =>
                        `q=${lmsStartQByLeg[leg.legIndex] ?? 0}${
                          selectedUtxos.length > 1
                            ? `..${(lmsStartQByLeg[leg.legIndex] ?? 0) + selectedUtxos.length - 1}`
                            : ""
                        }/32`
                    )
                    .join(" · ")}
                </strong>
              </span>
              <span
                className={`font-mono text-[11px] ${
                  lmsSingleServerWarning
                    ? "rounded-md border border-[#F3D6A4] bg-white px-2 py-0.5 font-semibold text-[#8F4F0A]"
                    : "opacity-90"
                }`}
              >
                {lmsChainSynced
                  ? lmsQuorumCount >= 2
                    ? `Quorum ${lmsQuorumCount}/${lmsQuorumTotal} synced`
                    : "Single Server (No Quorum)"
                  : "Sync required (locked)"}
              </span>
            </div>
            {isFinalNonShrincsLmsSpend && (
              <p className="text-[11px] font-medium text-[#8F4F0A]">
                Final one-time leaf: sweep 100% of BCH &amp; CashTokens (no change allowed).
              </p>
            )}
          </div>
          );
        })()}

        {/* Partial-Spend Warning (only for non-hybrid / escape / pure PQ vaults) */}
        {showPartialSpendWarning && (
          <div className="flex flex-wrap items-center justify-between gap-2.5 rounded-xl border border-[#F3D6A4] bg-[#FEF5E4] px-3.5 py-2.5 text-xs text-[#6D3B06]">
            <span className="flex min-w-0 flex-1 items-start gap-2">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#B86E14]" />
              <span>
                Partial spend reveals this vault&apos;s public key. Sweep all {vaultUtxos.length}{" "}
                UTXO{vaultUtxos.length === 1 ? "" : "s"} with zero change for strongest privacy.
              </span>
            </span>
            <button
              type="button"
              onClick={handleSelectSweepAll}
              className="shrink-0 rounded-lg bg-[#8F4F0A] px-2.5 py-1 text-xs font-semibold text-white transition hover:bg-[#733F08]"
            >
              Sweep All
            </button>
          </div>
        )}

        {/* >100 KB Multi-TX Rapid-Burst Sweep Notice (only when selection exceeds 100 KB) */}
        {needsMultiTxBatch && (
          <div
            className={`space-y-2 rounded-xl border px-3.5 py-3 text-xs leading-relaxed ${
              !isFullSweepConfig || multiTxBatchPlan.error
                ? "border-[#F3D6A4] bg-[#FEF5E4] text-[#6D3B06]"
                : "border-[#C5D9E6] bg-[#EBF2F6] text-[#1D4E6B]"
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 font-semibold">
                <Zap className="h-3.5 w-3.5 shrink-0" />
                {multiTxBatchPlan.plan
                  ? `Multi-TX Sweep (${multiTxBatchPlan.plan.batches.length} TXs pre-signed offline)`
                  : "Exceeds 100 KB Single-TX Limit"}
              </span>
              <span className="font-mono text-[11px] opacity-90">
                {selectedUtxos.length} UTXOs · ~{Math.round(estimatedSelectedTxBytes / 1000)} KB
              </span>
            </div>

            {!isFullSweepConfig ? (
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span>
                  Sweeps over 100 KB require Full Sweep (Max BCH + all tokens, single recipient).
                </span>
                <button
                  type="button"
                  onClick={handleSelectSweepAll}
                  className="shrink-0 rounded-lg bg-[#8F4F0A] px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-[#733F08]"
                >
                  Switch to Full Sweep
                </button>
              </div>
            ) : multiTxBatchPlan.error ? (
              <p className="font-medium text-[#9B2226]">{multiTxBatchPlan.error}</p>
            ) : multiTxBatchPlan.plan ? (
              <p>
                All <strong>{multiTxBatchPlan.plan.batches.length}</strong> transactions are
                pre-signed offline and broadcast in rapid succession with zero change left behind.
              </p>
            ) : null}
          </div>
        )}

        {/* Recipient */}
        <div>
          <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <label className="text-sm font-medium text-[#17202A]">To</label>
              <button
                type="button"
                onClick={handleToggleRecipientAddrFormat}
                disabled={
                  (recipient.trim().length > 0 && !decodedRecipient) ||
                  (recipientIsLegacyBase58 && !recipientIsTokenAddr)
                }
                title={
                  recipientIsLegacyBase58 && !recipientIsTokenAddr
                    ? "Legacy Base58 addresses cannot be converted to Token format (exchanges/legacy wallets burn CashTokens)"
                    : recipient.trim().length > 0 && !decodedRecipient
                      ? "Enter a valid address to switch between Cash and Token format"
                      : recipientIsTokenAddr
                        ? "Switch to Cash Address"
                        : "Switch to Token Address"
                }
                className={`rounded-lg border px-2 py-0.5 text-[11px] font-semibold transition disabled:cursor-not-allowed disabled:opacity-45 ${
                  recipientIsTokenAddr
                    ? "border-[#E7D3B3] bg-[#FBF3E7] text-[#8A5A2B] hover:border-[#C9A87C]"
                    : "border-[#D6CFC2] bg-white text-[#52606D] hover:border-[#B9B0A0] hover:text-[#17202A]"
                }`}
              >
                {recipientIsTokenAddr ? "Token" : "Cash"}
              </button>
            </div>
            <div className="flex items-center gap-3 text-xs">
              {connectedAddress && !walletNetworkMismatch && (
                <button
                  type="button"
                  onClick={() => {
                    let nextAddr = connectedAddress;
                    const wantToken =
                      (isWithdrawingTokens || preferredRecipientFormat === "token") &&
                      !isLegacyBase58Address(connectedAddress, netCfg.cashAddrPrefix);
                    if (wantToken) {
                      try {
                        const dec = decodeAddress(connectedAddress, netCfg.cashAddrPrefix, true);
                        nextAddr = encodeCashAddr(
                          dec.prefix,
                          dec.type === "p2pkh" ? "p2pkh" : "p2sh",
                          dec.hash,
                          true
                        );
                      } catch {
                        // Fall back to raw connected address if decode fails
                      }
                    }
                    setRecipient(nextAddr);
                    setRecipientUpgradedFromPlainCashAddr(false);
                    setConfirmedCashTokensSupport(false);
                    setBip21Note(null);
                    invalidateSignedOutputs();
                  }}
                  className="font-semibold text-[#1D4E6B] hover:underline"
                >
                  Use my wallet
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  setExtraRecipients((prev) => [
                    ...prev,
                    { id: `${Date.now()}-${prev.length}`, address: "", amountBch: "" },
                  ]);
                  invalidateSignedOutputs();
                }}
                className="inline-flex items-center gap-1 font-medium text-[#52606D] transition hover:text-[#1D4E6B]"
              >
                <Plus className="h-3.5 w-3.5" />
                Add recipient
              </button>
            </div>
          </div>
          <input
            type="text"
            value={recipient}
            onChange={(e) => handleRecipientChange(e.target.value)}
            placeholder={`${netCfg.cashAddrPrefix}:q…, ${netCfg.cashAddrPrefix}:z…, or BIP-21 URI`}
            className={`w-full rounded-xl border bg-[#FAF8F4] px-4 py-3 font-mono text-sm text-[#17202A] placeholder-[#73808C] focus:bg-white focus:outline-none focus:ring-2 ${
              recipientValidationError
                ? "border-[#F2B8B5] focus:border-[#9B2226] focus:ring-[#9B2226]/15"
                : "border-[#D6CFC2] focus:border-[#1D4E6B] focus:ring-[#1D4E6B]/15"
            }`}
          />
          {recipientValidationError && (
            <p className="mt-1.5 flex items-start gap-1.5 text-xs font-medium text-[#9B2226]">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>{recipientValidationError}</span>
            </p>
          )}
          {bip21Note && (
            <div className="mt-1.5 flex items-center justify-between gap-2 rounded-lg border border-[#C5D9E6] bg-[#EBF2F6] px-3 py-1.5 text-xs text-[#1D4E6B]">
              <span className="min-w-0 break-words">
                <strong>Payment URI note (local only, not written on-chain):</strong> {bip21Note}
              </span>
              <button
                type="button"
                onClick={() => setBip21Note(null)}
                aria-label="Dismiss payment URI note"
                className="shrink-0 rounded p-0.5 text-[#1D4E6B] hover:bg-[#DCE9F1]"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )}
          {!recipientValidationError && isWithdrawingTokens && recipientIsLegacyBase58 && (
            <div className="mt-1.5 flex items-start gap-2 rounded-xl border border-[#F2B8B5] bg-[#FDECEC] px-3 py-2 text-xs text-[#9B2226]">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>
                Legacy Base58 addresses cannot receive CashTokens (exchanges and legacy wallets
                permanently burn tokens). Paste a native Token Address (z... or r...) from a
                CashTokens-capable wallet.
              </span>
            </div>
          )}
          {!recipientValidationError &&
            isWithdrawingTokens &&
            decodedRecipient &&
            !decodedRecipient.tokenAware &&
            !recipientIsLegacyBase58 && (
              <div className="mt-1.5 flex items-start gap-2 rounded-xl border border-[#F3D6A4] bg-[#FEF5E4] px-3 py-2 text-xs text-[#8F4F0A]">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#B86E14]" />
                <span>
                  CashTokens require a Token Address (z... or r...). Paste a native Token Address
                  from the recipient wallet - never send CashTokens to an exchange or non-CashTokens
                  wallet.
                </span>
              </div>
            )}
          {!recipientValidationError &&
            isWithdrawingTokens &&
            isRecipientConnectedWallet &&
            recipientIsTokenAddr &&
            !recipientUpgradedFromPlainCashAddr && (
              <p className="mt-1.5 text-xs font-medium text-[#8F4F0A]">
                Connected wallet formatted as Token Address - confirm your connected wallet supports
                CashTokens.
              </p>
            )}
          {!recipientValidationError && recipientUpgradedFromPlainCashAddr && (
            <div className="mt-2 space-y-2 rounded-xl border border-[#F3D6A4] bg-[#FEF5E4] p-3 text-xs leading-relaxed text-[#6D3B06]">
              <div className="flex items-start gap-2">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#B86E14]" />
                <span>
                  <strong className="text-[#8F4F0A]">Converted from plain CashAddr</strong> - never
                  send CashTokens to an exchange or non-CashTokens wallet or tokens will be
                  permanently burned.
                </span>
              </div>
              {isWithdrawingTokens && (
                <label className="flex cursor-pointer items-center gap-2 border-t border-[#F3D6A4] pt-2 font-semibold text-[#17202A]">
                  <input
                    type="checkbox"
                    checked={confirmedCashTokensSupport}
                    onChange={(e) => {
                      setConfirmedCashTokensSupport(e.target.checked);
                      if (!e.target.checked) invalidateSignedOutputs();
                    }}
                    className="h-4 w-4 accent-[#8F4F0A]"
                  />
                  <span>I confirmed this recipient wallet supports CashTokens</span>
                </label>
              )}
            </div>
          )}
          {prefillSweep && isRecipientPrefillVault && (
            <p className="mt-1.5 text-xs font-medium text-[#1B6B4F]">
              Pre-filled to fresh vault: {prefillSweep.label}
            </p>
          )}
        </div>

        {/* Optional Additional Recipients (only rendered when user clicks + Add recipient) */}
        {extraRecipients.length > 0 && (
          <div className="space-y-2">
            {extraRecipients.map((row, idx) => (
              <div
                key={row.id}
                className="flex flex-col gap-2 rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-2.5 sm:flex-row sm:items-center"
              >
                <input
                  type="text"
                  value={row.address}
                  onChange={(e) => handleExtraRecipientChange(idx, e.target.value)}
                  placeholder={`Recipient #${idx + 2} (${netCfg.cashAddrPrefix}:q…)`}
                  className="min-w-0 flex-1 rounded-lg border border-[#D6CFC2] bg-white px-3 py-2 font-mono text-xs text-[#17202A] placeholder-[#73808C] focus:border-[#1D4E6B] focus:outline-none"
                />
                <div className="flex items-center gap-2">
                  <input
                    type="number"
                    step="any"
                    min="0"
                    value={row.amountBch}
                    onChange={(e) => {
                      const val = e.target.value;
                      setExtraRecipients((prev) =>
                        prev.map((item, i) => (i === idx ? { ...item, amountBch: val } : item))
                      );
                      invalidateSignedOutputs();
                    }}
                    placeholder={`Amount (${netCfg.ticker})`}
                    className="w-36 rounded-lg border border-[#D6CFC2] bg-white px-3 py-2 font-mono text-xs text-[#17202A] placeholder-[#73808C] focus:border-[#1D4E6B] focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => {
                      setExtraRecipients((prev) => prev.filter((_, i) => i !== idx));
                      invalidateSignedOutputs();
                    }}
                    aria-label={`Remove recipient ${idx + 2}`}
                    className="rounded-lg p-1.5 text-[#52606D] transition hover:bg-[#FDECEC] hover:text-[#9B2226]"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Amount */}
        <div>
          <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
            <label className="text-sm font-medium text-[#17202A]">Amount ({netCfg.ticker})</label>
            <div className="flex items-center gap-2">
              {vaultUtxos.length > 1 && !isFullAllUtxosSweep && (
                <button
                  type="button"
                  onClick={handleSelectSweepAll}
                  className="rounded-lg border border-[#C5D9E6] bg-[#EBF2F6] px-2.5 py-1 text-xs font-semibold text-[#1D4E6B] transition hover:bg-[#DCE9F1]"
                >
                  Sweep All ({vaultUtxos.length})
                </button>
              )}
              <div className="inline-flex rounded-xl border border-[#DFD8CB] bg-[#EFECE4] p-0.5 text-xs">
                {primaryToken && includeTokens && (
                  <button
                    type="button"
                    onClick={() => {
                      setBchMode("minimal");
                      invalidateSignedOutputs();
                    }}
                    className={`rounded-lg px-2.5 py-1 font-semibold transition ${
                      bchMode === "minimal"
                        ? "bg-white text-[#8A5A2B] shadow-2xs"
                        : "text-[#52606D] hover:text-[#17202A]"
                    }`}
                  >
                    Min Dust
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => {
                    setBchMode("custom");
                    invalidateSignedOutputs();
                  }}
                  className={`rounded-lg px-2.5 py-1 font-semibold transition ${
                    bchMode === "custom"
                      ? "bg-white text-[#1D4E6B] shadow-2xs"
                      : "text-[#52606D] hover:text-[#17202A]"
                  }`}
                >
                  Custom
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setBchMode("max");
                    invalidateSignedOutputs();
                  }}
                  className={`rounded-lg px-2.5 py-1 font-semibold transition ${
                    bchMode === "max"
                      ? "bg-white text-[#1D4E6B] shadow-2xs"
                      : "text-[#52606D] hover:text-[#17202A]"
                  }`}
                >
                  Max
                </button>
              </div>
            </div>
          </div>
          <input
            type="number"
            step="any"
            disabled={bchMode !== "custom"}
            value={bchMode === "custom" ? bchAmount : ""}
            onChange={(e) => {
              setBchAmount(e.target.value);
              invalidateSignedOutputs();
            }}
            placeholder={
              bchMode === "minimal"
                ? "Minimal token dust (extra BCH returns to vault)"
                : bchMode === "max"
                  ? `Max (${formatSatsToBch(selectedBchSat, netCfg.ticker)} minus fee)`
                  : "0.0001"
            }
            className="w-full rounded-xl border border-[#D6CFC2] bg-[#FAF8F4] px-4 py-3 font-mono text-base text-[#17202A] placeholder-[#73808C] focus:border-[#1D4E6B] focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#1D4E6B]/15 disabled:bg-[#F2EFE8] disabled:text-[#52606D]"
          />
        </div>

        {/* CashTokens Controls (only when tokens exist in selected inputs) */}
        {hasAnySelectedTokens && (
          <div className="space-y-3 rounded-xl border border-[#E7D3B3] bg-[#FBF3E7]/75 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-sm font-semibold text-[#17202A]">
                CashTokens ({selectedTokensSummary.categories.length}
                {selectedTokensSummary.totalNftCount > 0
                  ? ` · ${selectedTokensSummary.totalNftCount} NFT${selectedTokensSummary.totalNftCount === 1 ? "" : "s"}`
                  : ""}
                )
              </span>
              <div className="inline-flex rounded-lg border border-[#E7D3B3] bg-white/85 p-0.5 text-xs">
                <button
                  type="button"
                  onClick={() => {
                    setIncludeTokens(true);
                    setSweepAllTokens(true);
                    invalidateSignedOutputs();
                  }}
                  className={`rounded-md px-2.5 py-1 font-semibold transition ${
                    includeTokens && sweepAllTokens
                      ? "bg-[#8A5A2B] text-white"
                      : "text-[#52606D] hover:text-[#17202A]"
                  }`}
                >
                  All
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setIncludeTokens(true);
                    setSweepAllTokens(false);
                    invalidateSignedOutputs();
                  }}
                  className={`rounded-md px-2.5 py-1 font-semibold transition ${
                    includeTokens && !sweepAllTokens
                      ? "bg-[#1D4E6B] text-white"
                      : "text-[#52606D] hover:text-[#17202A]"
                  }`}
                >
                  Custom
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setIncludeTokens(false);
                    invalidateSignedOutputs();
                  }}
                  className={`rounded-md px-2.5 py-1 font-semibold transition ${
                    !includeTokens
                      ? "bg-[#52606D] text-white"
                      : "text-[#52606D] hover:text-[#17202A]"
                  }`}
                >
                  Keep
                </button>
              </div>
            </div>

            {!includeTokens ? (
              <p className="text-xs text-[#52606D]">
                CashTokens stay in this vault (only BCH is sent).
              </p>
            ) : sweepAllTokens ? (
              <div className="max-h-44 space-y-1.5 overflow-y-auto pr-1">
                {selectedTokensSummary.categories.map((entry) => {
                  const meta = bcmrByCategory[entry.category];
                  const disp =
                    entry.totalFt > 0n ? formatTokenDisplay(entry.totalFt, meta) : null;
                  const firstComm = entry.nfts[0]?.commitment;
                  return (
                    <div
                      key={entry.category}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#E7D3B3]/80 bg-white px-3 py-2 text-xs"
                    >
                      <div className="flex min-w-0 items-center gap-2">
                        <TokenIcon
                          meta={meta}
                          category={entry.category}
                          nftCommitment={firstComm}
                          size={20}
                        />
                        <span className="truncate font-semibold text-[#17202A]">
                          {meta?.name || truncateMiddle(entry.category, 8, 6)}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                        {disp && (
                          <span className="font-semibold text-[#1B6B4F]">
                            {disp.formatted} {disp.symbol}
                          </span>
                        )}
                        {entry.nfts.length > 0 && (
                          <span className="font-medium text-[#8A5A2B]">
                            {entry.nfts.length} NFT{entry.nfts.length === 1 ? "" : "s"}
                          </span>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            ) : primaryToken ? (
              (() => {
                const cat = primaryToken.category.toLowerCase();
                const meta = primaryTokenMeta;
                const maxDisp = formatTokenDisplay(primaryToken.totalFt, meta);
                const comm = (primaryToken.nft?.commitment || "").toLowerCase();
                const nftMeta = primaryToken.nft ? meta?.nfts[comm] : undefined;
                return (
                  <div className="space-y-3">
                    {selectedTokensSummary.hasMultipleTokenOutputs && (
                      <p className="text-[11px] text-[#8F4F0A]">
                        Edits only the token below; switch to <strong>All</strong> to send every
                        token.
                      </p>
                    )}
                    <div className="flex min-w-0 items-center gap-2">
                      <TokenIcon
                        meta={meta}
                        category={cat}
                        nftCommitment={primaryToken.nft ? comm : undefined}
                        size={22}
                      />
                      <span className="truncate text-xs font-semibold text-[#17202A]">
                        {meta?.name || truncateMiddle(cat, 8, 4)}
                      </span>
                    </div>
                    {primaryToken.totalFt > 0n && (
                      <div>
                        <div className="mb-1 flex items-center justify-between text-xs text-[#52606D]">
                          <span>
                            Amount (max {maxDisp.formatted} {maxDisp.symbol})
                          </span>
                          <button
                            type="button"
                            onClick={() => {
                              setFtAmountStr(
                                formatTokenAmountForInput(primaryToken.totalFt, primaryTokenDecimals)
                              );
                              invalidateSignedOutputs();
                            }}
                            className="font-mono font-semibold text-[#1D4E6B] hover:underline"
                          >
                            Max
                          </button>
                        </div>
                        <input
                          type="text"
                          inputMode={primaryTokenDecimals > 0 ? "decimal" : "numeric"}
                          value={ftAmountStr}
                          onChange={(e) => {
                            userEditedTokenRef.current = true;
                            const cleaned =
                              primaryTokenDecimals > 0
                                ? e.target.value.replace(/[^0-9.]/g, "")
                                : e.target.value.replace(/[^0-9]/g, "");
                            setFtAmountStr(cleaned);
                            invalidateSignedOutputs();
                          }}
                          className="w-full rounded-xl border border-[#DFC7A0] bg-white px-3.5 py-2.5 font-mono text-sm text-[#17202A] focus:border-[#8A5A2B] focus:outline-none focus:ring-2 focus:ring-[#8A5A2B]/15"
                        />
                      </div>
                    )}
                    {primaryToken.nft && (
                      <div className="space-y-2">
                        <label className="flex cursor-pointer items-center gap-2 text-sm text-[#17202A]">
                          <input
                            type="checkbox"
                            checked={sendNft}
                            onChange={(e) => {
                              userEditedTokenRef.current = true;
                              setSendNft(e.target.checked);
                              invalidateSignedOutputs();
                            }}
                            className="h-4 w-4 accent-[#8A5A2B]"
                          />
                          <span>
                            Transfer {primaryToken.nft.capability} NFT
                            {nftMeta?.name ? ` (${nftMeta.name})` : ""}
                          </span>
                        </label>
                        {sendNft && primaryToken.nft.capability !== "none" && (
                          <div>
                            <div className="mb-1 flex items-center justify-between text-xs text-[#52606D]">
                              <span>NFT Commitment</span>
                              <button
                                type="button"
                                onClick={() => {
                                  setCommitmentIsHex((v) => !v);
                                  invalidateSignedOutputs();
                                }}
                                className="font-semibold text-[#8A5A2B] hover:underline"
                              >
                                {commitmentIsHex ? "Text" : "Hex"}
                              </button>
                            </div>
                            <input
                              type="text"
                              value={nftCommitmentText}
                              onChange={(e) => {
                                userEditedTokenRef.current = true;
                                setNftCommitmentText(e.target.value);
                                invalidateSignedOutputs();
                              }}
                              className="w-full rounded-xl border border-[#DFC7A0] bg-white px-3.5 py-2.5 font-mono text-sm text-[#17202A] focus:border-[#8A5A2B] focus:outline-none focus:ring-2 focus:ring-[#8A5A2B]/15"
                            />
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })()
            ) : null}
          </div>
        )}

        {/* Fee Sponsorship Alert (only shown when vault lacks BCH for fee) */}
        {needsExternalFee && (
          <div className="rounded-xl border border-[#F3D6A4] bg-[#FEF5E4] p-3.5 text-sm">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="flex cursor-pointer items-center gap-2 font-medium text-[#6D3B06]">
                <input
                  type="checkbox"
                  checked={useFeeSponsor && !walletNetworkMismatch}
                  disabled={
                    !connected ||
                    walletNetworkMismatch ||
                    plainWalletSat < estimatedMinFeeSat + 1_500n
                  }
                  onChange={(e) => {
                    setUseFeeSponsor(e.target.checked);
                    invalidateSignedOutputs();
                  }}
                  className="h-4 w-4 accent-[#8F4F0A]"
                />
                <span>Pay miner fee from connected wallet</span>
              </label>
              {!connected && (
                <button
                  type="button"
                  onClick={onOpenConnectModal}
                  className="inline-flex items-center gap-1 rounded-lg bg-[#8F4F0A] px-2.5 py-1 text-xs font-semibold text-white hover:bg-[#733F08]"
                >
                  <Wallet className="h-3.5 w-3.5" /> Connect
                </button>
              )}
            </div>
            <p className="mt-1 text-xs text-[#8F4F0A]">
              Selected inputs have {selectedBchSat.toLocaleString()} sat (under ~
              {estimatedMinFeeSat.toLocaleString()} sat fee).
            </p>
          </div>
        )}

        {/* Collapsible Advanced Options (Spending Path / Escape, Coin Control, Fee, Memo, Offline Tools) */}
        <details className="rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] px-4 py-3 text-xs text-[#52606D]">
          <summary className="cursor-pointer select-none font-semibold text-[#334150] hover:text-[#17202A]">
            Advanced ({selectedUtxos.length}/{vaultUtxos.length} UTXOs · {feeRate} sat/B
            {isHybridEscape ? " · Q-Day Escape" : ""}
            {opReturn ? " · memo" : ""})
          </summary>

          <div className="mt-4 space-y-4">
            {/* Spending Path (Q-Day Escape / SHRINCS) */}
            {supportsV7DualMode && (
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-[#17202A]">Spending Path</span>
                  <span className="font-mono text-[11px] text-[#52606D]">
                    {isHybridEscape
                      ? `Pure ${pq2ShortLabel} · 0 SigChecks`
                      : vault.version === "v7-a"
                        ? "Classical Schnorr (271 B)"
                        : vault.version === "v7-c"
                          ? "Ephemeral cs_cds_sighash (~860 in/TX)"
                        : `Schnorr + ${pq1ShortLabel}`}
                  </span>
                </div>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <button
                    type="button"
                    onClick={() => {
                      setHybridBranch("hybrid");
                      invalidateSignedOutputs();
                    }}
                    className={`flex items-center justify-between rounded-xl border px-3 py-2 text-left text-xs transition ${
                      !isHybridEscape
                        ? "border-[#1B6B4F] bg-[#E7F4EE] text-[#17202A]"
                        : "border-[#DFD8CB] bg-white text-[#52606D] hover:text-[#17202A]"
                    }`}
                  >
                    <span className="inline-flex items-center gap-1.5 font-semibold">
                      <ShieldCheck className="h-3.5 w-3.5 text-[#1B6B4F]" />
                      {vault.version === "v7-a"
                        ? "Classical Schnorr"
                        : vault.version === "v7-c"
                          ? "Ephemeral cs_cds_sighash"
                          : "Standard Hybrid"}
                    </span>
                    <span className="font-mono text-[11px] text-[#1B6B4F]">Default</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setHybridBranch("migration-escape");
                      setSelectedKeys(new Set(vaultUtxos.map((u) => `${u.tx_hash}:${u.tx_pos}`)));
                      setBchMode("max");
                      setExtraRecipients([]);
                      setIncludeTokens(true);
                      setSweepAllTokens(true);
                      setSendNft(true);
                      invalidateSignedOutputs();
                    }}
                    className={`flex items-center justify-between rounded-xl border px-3 py-2 text-left text-xs transition ${
                      isHybridEscape
                        ? "border-[#8F4F0A] bg-[#FEF5E4] text-[#17202A]"
                        : "border-[#DFD8CB] bg-white text-[#52606D] hover:text-[#17202A]"
                    }`}
                  >
                    <span className="inline-flex items-center gap-1.5 font-semibold">
                      <Zap className="h-3.5 w-3.5 text-[#8F4F0A]" />
                      {vault.version === "v7-c" ? "Zero-OP_CHECKSIG" : "Q-Day Escape"}
                    </span>
                    <span className="font-mono text-[11px] text-[#8F4F0A]">Pure {pq2ShortLabel}</span>
                  </button>
                </div>
              </div>
            )}

            {vault.version === "shrincs-dual" && (
              <div className="space-y-2">
                <div className="font-semibold text-[#17202A]">SHRINCS Spending Path</div>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <button
                    type="button"
                    disabled={!lmsChainSynced || lmsExhausted || lmsInsufficientForBatch}
                    onClick={() => {
                      setShrincsBranch("fast-lms");
                      invalidateSignedOutputs();
                    }}
                    className={`flex items-center justify-between rounded-xl border px-3 py-2 text-left text-xs transition disabled:opacity-45 ${
                      shrincsBranch === "fast-lms"
                        ? "border-[#1B6B4F] bg-[#E7F4EE] text-[#17202A]"
                        : "border-[#DFD8CB] bg-white text-[#52606D] hover:text-[#17202A]"
                    }`}
                  >
                    <span className="inline-flex items-center gap-1.5 font-semibold">
                      <Zap className="h-3.5 w-3.5 text-[#1B6B4F]" />
                      Fast 256-bit LMS
                    </span>
                    <span className="font-mono text-[11px] text-[#1B6B4F]">
                      q={lmsStartQByLeg[1] ?? 0}/32
                    </span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setShrincsBranch("fallback-slhdsa");
                      invalidateSignedOutputs();
                    }}
                    className={`flex items-center justify-between rounded-xl border px-3 py-2 text-left text-xs transition ${
                      shrincsBranch === "fallback-slhdsa"
                        ? "border-[#434C6B] bg-[#EEF0F6] text-[#17202A]"
                        : "border-[#DFD8CB] bg-white text-[#52606D] hover:text-[#17202A]"
                    }`}
                  >
                    <span className="inline-flex items-center gap-1.5 font-semibold">
                      <ShieldCheck className="h-3.5 w-3.5 text-[#434C6B]" />
                      Stateless SLH-DSA
                    </span>
                    <span className="font-mono text-[11px] text-[#434C6B]">Recovery</span>
                  </button>
                </div>
              </div>
            )}

            {/* UTXO Coin Control */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-[#17202A]">Select UTXOs</span>
                {vaultUtxos.length > 1 && (
                  <button
                    type="button"
                    onClick={handleSelectSweepAll}
                    className="font-semibold text-[#1D4E6B] hover:underline"
                  >
                    Select all ({vaultUtxos.length})
                  </button>
                )}
              </div>
              <div className="max-h-40 space-y-1.5 overflow-y-auto pr-1">
                {vaultUtxos.map((u) => {
                  const key = `${u.tx_hash}:${u.tx_pos}`;
                  const checked = selectedKeys.has(key);
                  const td = u.token_data;
                  const meta = td ? bcmrByCategory[td.category.toLowerCase()] : undefined;
                  return (
                    <label
                      key={key}
                      className="flex cursor-pointer items-center justify-between gap-2 rounded-lg border border-[#E3DDD2] bg-white px-3 py-2 text-xs"
                    >
                      <span className="flex min-w-0 items-center gap-2">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleUtxo(key)}
                          className="h-3.5 w-3.5 accent-[#1D4E6B]"
                        />
                        <span className="truncate font-mono text-[#17202A]">
                          {meta?.name || `${truncateMiddle(u.tx_hash, 10, 6)}:${u.tx_pos}`}
                        </span>
                      </span>
                      <span className="tabular-nums shrink-0 font-mono font-medium text-[#1B6B4F]">
                        {u.value.toLocaleString()} sat
                      </span>
                    </label>
                  );
                })}
              </div>
            </div>

            {!needsExternalFee &&
              connected &&
              !walletNetworkMismatch &&
              plainWalletSat >= estimatedMinFeeSat + 1_500n && (
              <label className="flex cursor-pointer items-center gap-2 text-xs text-[#334150]">
                <input
                  type="checkbox"
                  checked={useFeeSponsor}
                  onChange={(e) => {
                    setUseFeeSponsor(e.target.checked);
                    invalidateSignedOutputs();
                  }}
                  className="h-3.5 w-3.5 accent-[#1D4E6B]"
                />
                Pay miner fee from connected wallet ({formatSatsToBch(plainWalletSat, netCfg.ticker)})
              </label>
            )}

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div>
                <label className="mb-1 block text-xs text-[#52606D]">Fee (sat/B)</label>
                <input
                  type="number"
                  step="0.05"
                  min="1.05"
                  max={MAX_SAFE_FEE_RATE_SAT_PER_BYTE}
                  value={feeRate}
                  onChange={(e) => {
                    setFeeRate(e.target.value);
                    invalidateSignedOutputs();
                  }}
                  className="w-full rounded-xl border border-[#D6CFC2] bg-white px-3 py-2 font-mono text-sm text-[#17202A] focus:border-[#1D4E6B] focus:outline-none focus:ring-2 focus:ring-[#1D4E6B]/15"
                />
              </div>
              <div className="sm:col-span-2">
                <label className="mb-1 block text-xs text-[#52606D]">OP_RETURN Memo</label>
                <input
                  type="text"
                  value={opReturn}
                  onChange={(e) => {
                    setOpReturn(e.target.value);
                    invalidateSignedOutputs();
                  }}
                  placeholder="Optional memo (<= 220 bytes)"
                  className="w-full rounded-xl border border-[#D6CFC2] bg-white px-3 py-2 font-mono text-sm text-[#17202A] placeholder-[#73808C] focus:border-[#1D4E6B] focus:outline-none focus:ring-2 focus:ring-[#1D4E6B]/15"
                />
              </div>
            </div>

            {/* Offline / Air-Gapped Tools */}
            {(vault.hasSecret || onOpenBroadcastModal) && (
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#E3DDD2] pt-3">
                <span className="font-semibold text-[#17202A]">Air-Gapped Tools</span>
                <div className="flex flex-wrap items-center gap-2">
                  {vault.hasSecret && (
                    <button
                      type="button"
                      onClick={() => unsignedFileInputRef.current?.click()}
                      className="inline-flex items-center gap-1 rounded-lg border border-[#C5D9E6] bg-white px-2.5 py-1.5 font-semibold text-[#1D4E6B] transition hover:bg-[#EBF2F6]"
                    >
                      <FileUp className="h-3.5 w-3.5" />
                      Import Unsigned (.json)
                    </button>
                  )}
                  {onOpenBroadcastModal && (
                    <button
                      type="button"
                      onClick={() => onOpenBroadcastModal()}
                      className="inline-flex items-center gap-1 rounded-lg border border-[#D6CFC2] bg-white px-2.5 py-1.5 font-semibold text-[#334150] transition hover:border-[#1D4E6B] hover:text-[#1D4E6B]"
                    >
                      <Radio className="h-3.5 w-3.5" />
                      Broadcast Raw Tx
                    </button>
                  )}
                </div>
              </div>
            )}
          </div>
        </details>

        {wsConnectionFailed && (
          <div className="flex items-start gap-2.5 rounded-xl border border-[#F2B8B5] bg-[#FDECEC] px-3.5 py-3 text-xs font-medium text-[#9B2226]">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>
              Fulcrum connection / genesis check failed - fix node settings before broadcasting.
            </span>
          </div>
        )}

        {watchPrepareMode && !vault.hasSecret ? (
          <div className="space-y-3">
            <button
              type="button"
              disabled={
                wsConnectionFailed ||
                selectedUtxos.length === 0 ||
                requiresTokenSupportConfirm ||
                (isWithdrawingTokens && recipientIsLegacyBase58) ||
                (usesLmsForThisSpend && !lmsChainSynced)
              }
              onClick={() => void handleExportUnsignedPackage()}
              className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#1D4E6B] px-5 py-3.5 text-base font-semibold text-white transition hover:bg-[#163C54] disabled:opacity-50"
            >
              <Download className="h-5 w-5" />
              Export Unsigned Spend (.json)
            </button>
            {exportedUnsignedJson && (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#BCE0CF] bg-[#E7F4EE] px-4 py-3 text-xs text-[#1B6B4F]">
                <span className="font-semibold">
                  Unsigned spend package ready - transfer to your offline signer.
                </span>
                <button
                  type="button"
                  onClick={async () => {
                    try {
                      await navigator.clipboard.writeText(exportedUnsignedJson);
                      toast.success("Unsigned spend JSON copied");
                    } catch {
                      toast.error("Clipboard copy blocked by browser");
                    }
                  }}
                  className="inline-flex items-center gap-1 rounded-lg border border-[#BCE0CF] bg-white px-2.5 py-1 font-semibold text-[#1D4E6B] hover:bg-[#EBF2F6]"
                >
                  <Copy className="h-3.5 w-3.5" />
                  Copy JSON
                </button>
              </div>
            )}
          </div>
        ) : (
          <button
            type="button"
            disabled={
              isSigning ||
              wsConnectionFailed ||
              selectedUtxos.length === 0 ||
              requiresTokenSupportConfirm ||
              (isWithdrawingTokens && recipientIsLegacyBase58) ||
              (usesLmsForThisSpend && (!lmsChainSynced || lmsInsufficientForBatch)) ||
              (needsMultiTxBatch && (!isFullSweepConfig || Boolean(multiTxBatchPlan.error)))
            }
            onClick={handleSign}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#384364] px-5 py-3.5 text-base font-semibold text-white transition hover:bg-[#2B344F] disabled:opacity-50"
          >
            <Cpu className="h-5 w-5" />
            {isSigning
              ? "Signing…"
              : needsMultiTxBatch && multiTxBatchPlan.plan
                ? `Pre-Sign ${multiTxBatchPlan.plan.batches.length} TXs Offline`
                : isHybridEscape
                  ? `Sign Q-Day Escape (Pure ${pq2ShortLabel})`
                  : isFullAllUtxosSweep && vaultUtxos.length > 1
                    ? `Sign Full Sweep (${vaultUtxos.length} UTXOs)`
                    : "Sign Withdrawal"}
          </button>
        )}
        </fieldset>

        {isSigning && signProgress && (
          <div className="rounded-xl border border-[#CDD3E4] bg-[#EEF0F6] p-3.5">
            <div className="mb-1.5 flex justify-between text-xs">
              <span className="font-medium text-[#17202A]">{signProgress.stage}</span>
              <span className="font-mono font-semibold text-[#434C6B]">
                {Math.round(signProgress.fraction * 100)}%
              </span>
            </div>
            <div className="h-1.5 overflow-hidden rounded-full bg-white">
              <div
                className="h-full rounded-full bg-gradient-to-r from-[#384364] to-[#1D4E6B] transition-all duration-150"
                style={{ width: `${Math.max(5, Math.round(signProgress.fraction * 100))}%` }}
              />
            </div>
          </div>
        )}

        {error && (
          <div className="flex items-start gap-2.5 rounded-xl border border-[#F2B8B5] bg-[#FDECEC] p-3.5 text-sm text-[#9B2226]">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#9B2226]" />
            <span>{error}</span>
          </div>
        )}
      </div>
      )}

      {/* Signed Transaction Review & Send */}
      {signedTx && (
        <div className="glass-card space-y-4 rounded-2xl border-[#BCE0CF] p-6">
          <div className="flex items-center gap-2 text-sm font-semibold text-[#1B6B4F]">
            <CheckCircle2 className="h-5 w-5" />
            Ready to send · Quantum signature verified
          </div>

          <div className="space-y-2 rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-3.5 text-xs">
            <div className="space-y-0.5">
              <div className="text-[#52606D]">Full Recipient Address (verify before sending)</div>
              <div className="break-all font-mono text-[11px] leading-relaxed text-[#17202A]">
                {signedTx.recipientAddress}
              </div>
            </div>
            <div className="flex items-center justify-between gap-2 border-t border-[#E3DDD2] pt-2">
              <span className="text-[#52606D]">Recipient BCH</span>
              <span className="tabular-nums font-mono font-semibold text-[#1B6B4F]">
                {formatSatsToBch(BigInt(signedTx.recipientSat), netCfg.ticker)}
              </span>
            </div>
            {signedTx.outputs
              .filter((o) => !o.isChange && !o.isOpReturn && o.token)
              .map((o) => {
                const td = o.token!;
                const meta = bcmrByCategory[td.category.toLowerCase()];
                const ftAmt = BigInt(td.amount || "0");
                const disp = ftAmt > 0n ? formatTokenDisplay(ftAmt, meta) : null;
                return (
                  <div
                    key={o.index}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#E7D3B3] bg-[#FBF3E7] px-2.5 py-1.5"
                  >
                    <span className="inline-flex items-center gap-1.5 font-medium text-[#8A5A2B]">
                      <TokenIcon
                        meta={meta}
                        category={td.category.toLowerCase()}
                        nftCommitment={td.nft ? (td.nft.commitment || "").toLowerCase() : undefined}
                        size={18}
                      />
                      {meta?.name || "Outgoing Token"}{" "}
                      <span className="font-mono text-[10px] opacity-80">
                        ({td.category.slice(0, 8)}…{td.category.slice(-4)})
                      </span>
                    </span>
                    <span className="font-mono font-medium text-[#17202A]">
                      {disp ? `${disp.formatted} ${disp.symbol}` : ""}
                      {disp && td.nft ? " + " : ""}
                      {td.nft
                        ? `${td.nft.capability === "none" ? "Immutable" : td.nft.capability} NFT${td.nft.commitment ? ` [${td.nft.commitment.slice(0, 16)}]` : ""}`
                        : ""}
                    </span>
                  </div>
                );
              })}
            {BigInt(signedTx.changeSat) > 0n && (
              <div className="flex items-center justify-between gap-2">
                <span className="text-[#52606D]">Change returned</span>
                <span className="tabular-nums font-mono text-[#17202A]">
                  {formatSatsToBch(BigInt(signedTx.changeSat), netCfg.ticker)}
                </span>
              </div>
            )}
            <div className="flex items-center justify-between gap-2">
              <span className="text-[#52606D]">Network fee</span>
              <span
                className={`tabular-nums font-mono ${
                  BigInt(signedTx.feeSat) > 100_000n ? "font-semibold text-[#8F4F0A]" : "text-[#17202A]"
                }`}
              >
                {BigInt(signedTx.feeSat).toLocaleString()} sat ({signedTx.sizeBytes.toLocaleString()} B ·{" "}
                {signedTx.effectiveFeeRate.toFixed(2)} sat/B)
              </span>
            </div>
            {BigInt(signedTx.feeSat) > 100_000n && (
              <div className="rounded-lg border border-[#F3D6A4] bg-[#FEF5E4] px-2.5 py-1.5 text-[11px] font-medium text-[#8F4F0A]">
                High network fee warning: verify fee rate before broadcasting.
              </div>
            )}
          </div>

          {!broadcastTxid ? (
            <div className="space-y-2.5">
              {wsConnectionFailed && (
                <div className="flex items-start gap-2 rounded-xl border border-[#F2B8B5] bg-[#FDECEC] px-3 py-2 text-xs font-medium text-[#9B2226]">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                  <span>
                    Fulcrum connection / genesis check failed - fix node settings before
                    broadcasting.
                  </span>
                </div>
              )}
              <div className="flex flex-col gap-2 sm:flex-row">
                <button
                  type="button"
                  disabled={isBroadcasting || wsConnectionFailed}
                  onClick={handleBroadcastClick}
                  className="flex flex-1 items-center justify-center gap-2 rounded-xl bg-[#1B6B4F] px-5 py-3.5 text-base font-semibold text-white transition hover:bg-[#15553E] disabled:opacity-60"
                >
                  <Send className="h-5 w-5" />
                  {isBroadcasting
                    ? "Sending…"
                    : signedTx.requiresFeeSponsorSignature
                      ? "Co-Sign Fee & Send"
                      : `Send Now (${netCfg.shortName})`}
                </button>
                {!signedTx.requiresFeeSponsorSignature && (
                  <button
                    type="button"
                    onClick={handleDownloadSignedPackage}
                    title="Download signed transaction JSON for air-gapped broadcasting on an online device"
                    className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-[#C5D9E6] bg-[#EBF2F6] px-4 py-3.5 text-sm font-semibold text-[#1D4E6B] transition hover:bg-[#DCE9F1]"
                  >
                    <Download className="h-4 w-4" />
                    Save .json
                  </button>
                )}
              </div>
            </div>
          ) : (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#BCE0CF] bg-[#E7F4EE] px-4 py-3 text-sm">
              <span className="font-semibold text-[#1B6B4F]">Withdrawal Sent</span>
              <div className="flex items-center gap-3">
                <a
                  href={explorerTxUrl(network, broadcastTxid, explorerId)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1.5 font-mono text-xs font-medium text-[#17202A] hover:underline"
                >
                  {truncateMiddle(broadcastTxid, 14, 10)}
                  <ExternalLink className="h-3.5 w-3.5" />
                </a>
                <button
                  type="button"
                  onClick={() => {
                    setBroadcastTxid(null);
                    setSignedTx(null);
                  }}
                  className="rounded-lg border border-[#C6DFD3] bg-white px-2.5 py-1 text-xs font-medium text-[#334150] transition hover:text-[#17202A]"
                >
                  New
                </button>
              </div>
            </div>
          )}

          {/* Collapsible Technical Details (VM Metrics & Raw Hex) */}
          <details className="rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] px-4 py-3 text-xs text-[#52606D]">
            <summary className="cursor-pointer select-none font-medium text-[#334150] hover:text-[#17202A]">
              Technical details (@bitauth/libauth VM ·{" "}
              {signedTx.inputs.reduce((s, i) => s + i.vmMetrics.signatureCheckCount, 0)} SigChecks ·{" "}
              {signedTx.libauthVerification.totalDurationMs} ms)
            </summary>
            <div className="mt-3 space-y-3">
              {signedTx.inputs.map((inp) => {
                const m = inp.vmMetrics;
                return (
                  <div
                    key={inp.index}
                    className="space-y-2 rounded-lg border border-[#E3DDD2] bg-white p-3"
                  >
                    <div className="flex justify-between text-[#17202A]">
                      <span className="font-semibold">
                        Input #{inp.index} ({inp.signMs} ms)
                        {inp.hybridBranchUsed === "migration-escape"
                          ? " · Migration Escape"
                          : inp.hybridBranchUsed === "hybrid"
                            ? " · Hybrid CS+CDS"
                            : ""}
                      </span>
                      <span className="font-mono text-[#52606D]">
                        {m.evaluatedInstructionCount.toLocaleString()} ops
                      </span>
                    </div>
                    <MeterBar label="scriptSig" value={m.scriptSigBytes} max={10000} unit=" B" color="sky" />
                    <MeterBar
                      label="Hash iterations"
                      value={m.hashDigestIterations}
                      max={m.standardMaxHashDigestIterations}
                      color="emerald"
                    />
                    <MeterBar
                      label="Op cost"
                      value={m.standardOperationCost}
                      max={m.maximumOperationCost}
                      color="violet"
                    />
                  </div>
                );
              })}

              <div className="flex items-center justify-between gap-2 rounded-lg border border-[#E3DDD2] bg-white p-3">
                <span className="truncate font-mono text-[#17202A]">
                  {signedTx.requiresFeeSponsorSignature
                    ? "Partially-signed (awaiting fee-sponsor wallet co-sign)"
                    : `TXID: ${signedTx.txid}`}
                </span>
                <div className="flex shrink-0 items-center gap-3">
                  <button
                    type="button"
                    onClick={handleDownloadSignedPackage}
                    className="inline-flex shrink-0 items-center gap-1 font-semibold text-[#1B6B4F] hover:underline"
                  >
                    <Download className="h-3.5 w-3.5" /> Save .json
                  </button>
                  <button
                    type="button"
                    onClick={async () => {
                      try {
                        await navigator.clipboard.writeText(signedTx.rawHex);
                        toast.success("Raw transaction hex copied");
                      } catch {
                        toast.error("Clipboard copy blocked by browser");
                      }
                    }}
                    className="inline-flex shrink-0 items-center gap-1 font-semibold text-[#1D4E6B] hover:underline"
                  >
                    <Copy className="h-3.5 w-3.5" /> Copy Hex
                  </button>
                </div>
              </div>
            </div>
          </details>
        </div>
      )}

      {/* Pre-Signed Multi-TX Rapid-Burst Sweep Review & Broadcast Card */}
      {signedBatch && signedBatch.transactions.length > 0 && (() => {
        const totalTxs = signedBatch.transactions.length;
        const sentCount = batchBroadcastStates.filter((s) => s.status === "sent").length;
        const allSent = sentCount === totalTxs;
        const anyError = batchBroadcastStates.some((s) => s.status === "error");
        return (
          <div className="glass-card space-y-4 rounded-2xl border-[#BCE0CF] p-6">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-[#1B6B4F]">
                <CheckCircle2 className="h-5 w-5" />
                {totalTxs} TXs pre-signed &amp; VM-verified · Ready for rapid burst
              </div>
              <span className="rounded-full border border-[#C5D9E6] bg-[#EBF2F6] px-2.5 py-0.5 font-mono text-[11px] font-semibold text-[#1D4E6B]">
                {signedBatch.mode === "disjoint-parallel"
                  ? "Disjoint Parallel Burst"
                  : "Chained Fee-Relay Burst"}
              </span>
            </div>

            <div className="space-y-2 rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-3.5 text-xs">
              <div className="space-y-0.5">
                <div className="text-[#52606D]">Full Recipient Address (verify before sending)</div>
                <div className="break-all font-mono text-[11px] leading-relaxed text-[#17202A]">
                  {signedBatch.transactions[0].recipientAddress}
                </div>
              </div>
              <div className="flex items-center justify-between gap-2 border-t border-[#E3DDD2] pt-2">
                <span className="text-[#52606D]">Total Recipient BCH (across {totalTxs} TXs)</span>
                <span className="tabular-nums font-mono font-semibold text-[#1B6B4F]">
                  {formatSatsToBch(BigInt(signedBatch.totalRecipientSat), netCfg.ticker)}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-[#52606D]">Total Network Fees</span>
                <span className="tabular-nums font-mono text-[#17202A]">
                  {BigInt(signedBatch.totalFeeSat).toLocaleString()} sat (
                  {signedBatch.totalSizeBytes.toLocaleString()} B total)
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-[#52606D]">Remaining at Vault After Burst</span>
                <span className="font-mono font-semibold text-[#1B6B4F]">0 sat · 0 tokens</span>
              </div>
            </div>

            <div className="space-y-2">
              {signedBatch.transactions.map((t, idx) => {
                const st = batchBroadcastStates[idx] ?? { status: "pending" as const };
                const outTokens = t.outputs.filter((o) => !o.isChange && !o.isOpReturn && o.token);
                return (
                  <div
                    key={t.txid}
                    className="space-y-1.5 rounded-xl border border-[#DFD8CB] bg-white p-3 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-[#17202A]">
                        TX #{idx + 1}/{totalTxs} · {t.inputs.length} input
                        {t.inputs.length === 1 ? "" : "s"} · {t.sizeBytes.toLocaleString()} B ·{" "}
                        {BigInt(t.feeSat).toLocaleString()} sat fee
                      </span>
                      {st.status === "sent" && st.txid ? (
                        <a
                          href={explorerTxUrl(network, st.txid, explorerId)}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 font-mono text-[11px] font-semibold text-[#1B6B4F] hover:underline"
                        >
                          Sent · {truncateMiddle(st.txid, 10, 6)}
                          <ExternalLink className="h-3 w-3" />
                        </a>
                      ) : st.status === "broadcasting" ? (
                        <span className="font-mono text-[11px] font-semibold text-[#1D4E6B]">
                          Broadcasting…
                        </span>
                      ) : st.status === "error" ? (
                        <span className="font-mono text-[11px] font-semibold text-[#9B2226]">
                          Error
                        </span>
                      ) : (
                        <span className="font-mono text-[11px] text-[#52606D]">
                          VM Verified · {truncateMiddle(t.txid, 10, 6)}
                        </span>
                      )}
                    </div>
                    {outTokens.length > 0 && (
                      <div className="flex flex-wrap gap-1.5">
                        {outTokens.map((o) => {
                          const td = o.token!;
                          const meta = bcmrByCategory[td.category.toLowerCase()];
                          const ftAmt = BigInt(td.amount || "0");
                          const disp = ftAmt > 0n ? formatTokenDisplay(ftAmt, meta) : null;
                          return (
                            <span
                              key={o.index}
                              className="inline-flex items-center gap-1 rounded-md border border-[#E7D3B3] bg-[#FBF3E7] px-2 py-0.5 font-mono text-[10px] text-[#8A5A2B]"
                            >
                              {meta?.symbol || meta?.name || truncateMiddle(td.category, 6, 4)}
                              {disp ? ` ${disp.formatted}` : ""}
                              {td.nft ? ` + ${td.nft.capability} NFT` : ""}
                            </span>
                          );
                        })}
                      </div>
                    )}
                    {st.status === "error" && st.error && (
                      <p className="text-[11px] text-[#9B2226]">{st.error}</p>
                    )}
                  </div>
                );
              })}
            </div>

            {!allSent ? (
              <div className="space-y-2.5">
                {sentCount > 0 && (
                  <div className="flex items-start gap-2 rounded-xl border border-[#F3D6A4] bg-[#FEF5E4] px-3 py-2 text-xs font-medium text-[#8F4F0A]">
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#B86E14]" />
                    <span>
                      Do NOT leave this tab until all {totalTxs} batch transactions finish
                      broadcasting ({sentCount}/{totalTxs} sent).
                    </span>
                  </div>
                )}
                {wsConnectionFailed && (
                  <div className="flex items-start gap-2 rounded-xl border border-[#F2B8B5] bg-[#FDECEC] px-3 py-2 text-xs font-medium text-[#9B2226]">
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                    <span>
                      Fulcrum connection / genesis check failed - fix node settings before
                      broadcasting.
                    </span>
                  </div>
                )}
                <div className="flex flex-col gap-2 sm:flex-row">
                  <button
                    type="button"
                    disabled={isBroadcasting || wsConnectionFailed}
                    onClick={() => void handleBroadcastBatchClick()}
                    className="flex flex-1 items-center justify-center gap-2 rounded-xl bg-[#1B6B4F] px-5 py-3.5 text-base font-semibold text-white transition hover:bg-[#15553E] disabled:opacity-60"
                  >
                    <Send className="h-5 w-5" />
                    {isBroadcasting
                      ? `Broadcasting Burst (${sentCount}/${totalTxs})…`
                      : anyError
                        ? `Retry Remaining TXs (${totalTxs - sentCount} left)`
                        : `Broadcast All ${totalTxs} TXs Now (Rapid Burst)`}
                  </button>
                  <button
                    type="button"
                    onClick={handleDownloadSignedBatchPackage}
                    title="Download all pre-signed transactions as a single pqvault-signed-batch-v1 JSON for air-gapped broadcasting"
                    className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-[#C5D9E6] bg-[#EBF2F6] px-4 py-3.5 text-sm font-semibold text-[#1D4E6B] transition hover:bg-[#DCE9F1]"
                  >
                    <Download className="h-4 w-4" />
                    Save All ({totalTxs}) .json
                  </button>
                </div>
              </div>
            ) : (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#BCE0CF] bg-[#E7F4EE] px-4 py-3 text-sm">
                <span className="font-semibold text-[#1B6B4F]">
                  All {totalTxs} Rapid-Burst Transactions Sent
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setSignedBatch(null);
                    setBatchBroadcastStates([]);
                  }}
                  className="rounded-lg border border-[#C6DFD3] bg-white px-2.5 py-1 text-xs font-medium text-[#334150] transition hover:text-[#17202A]"
                >
                  Done
                </button>
              </div>
            )}
          </div>
        );
      })()}
    </div>
  );
}
