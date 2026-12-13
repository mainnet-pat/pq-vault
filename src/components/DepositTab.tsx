"use client";

import React, { useEffect, useMemo, useRef, useState } from "react";
import QRCode from "qrcode";
import { toast } from "sonner";
import {
  AlertTriangle,
  ArrowDownToLine,
  Check,
  Coins,
  Copy,
  ExternalLink,
  Info,
  QrCode,
  RefreshCw,
  Wallet,
} from "lucide-react";
import { useWallet } from "@/contexts/WalletContext";
import { BCH_NETWORKS, explorerTxUrl } from "@/lib/network/config";
import { useActiveExplorerId } from "@/lib/network/use-explorer";
import { decodeAddress } from "@/lib/bch/cashaddr";
import {
  type FulcrumTransport,
  type FulcrumUtxo,
  verifyUtxosAgainstParentTxs,
} from "@/lib/network/fulcrum";
import { type VaultRecord, isUniversalHybridEscapeProfile } from "@/lib/vault/public";
import type { LmsLegTrackerState } from "@/lib/vault/lms-state";
import {
  type DepositFungibleTokenRequest,
  buildDepositWcRequest,
  estimateVaultWithdrawalFeeSat,
  getOutputDustThreshold,
  planAggregateDepositTokens,
} from "@/lib/vault/transactions";
import {
  type BcmrMetadataMap,
  formatTokenAmount,
  formatTokenAmountForInput,
  formatTokenDisplay,
  parseTokenAmountToRaw,
} from "@/lib/bch/bcmr";
import { TokenIcon } from "./TokenIcon";
import { hexToBytes } from "@/lib/crypto/bytes";
import {
  formatSatsToBch,
  hexToAsciiPreview,
  parseBchToSats,
  truncateMiddle,
} from "@/lib/format";

const TEST_DEPOSIT_BCH = "0.0002";

function formatSatsToInputBch(sats: bigint): string {
  if (sats <= 0n) return "0";
  const whole = sats / 100_000_000n;
  const frac = (sats % 100_000_000n).toString().padStart(8, "0").replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : whole.toString();
}

export function DepositTab({
  vault,
  vaultUtxos,
  vaultUtxoCount = 0,
  lmsState,
  walletUtxos,
  bcmrByCategory,
  isLoadingWalletUtxos,
  getTransport,
  onRefreshWallet,
  onOpenConnectModal,
  onDepositSuccess,
}: {
  vault: VaultRecord;
  vaultUtxos?: FulcrumUtxo[];
  vaultUtxoCount?: number;
  lmsState?: LmsLegTrackerState[];
  walletUtxos: FulcrumUtxo[];
  bcmrByCategory: BcmrMetadataMap;
  isLoadingWalletUtxos: boolean;
  getTransport: () => FulcrumTransport;
  onRefreshWallet: () => void;
  onOpenConnectModal: () => void;
  onDepositSuccess: (info: {
    txid: string;
    totalDepositedBchSat: bigint;
    tokenCount: number;
  }) => void;
}) {
  const { connected, address, walletName, network, walletNetworkMismatch, signTransaction } =
    useWallet();
  const netCfg = BCH_NETWORKS[network];
  const explorerId = useActiveExplorerId(network);
  const existingVaultUtxos = useMemo(() => vaultUtxos ?? [], [vaultUtxos]);
  const effectiveVaultUtxoCount = vaultUtxos ? vaultUtxos.length : vaultUtxoCount;

  const [mode, setMode] = useState<"wallet" | "qr">(() => (connected ? "wallet" : "qr"));
  const prevConnectedRef = useRef(connected);
  const prevVaultKeyRef = useRef(`${vault.id}:${vault.sourceMode}:${network}`);
  const [addrFormat, setAddrFormat] = useState<"cash" | "token" | "legacy">("cash");
  const [showFeeQr, setShowFeeQr] = useState(false);
  const [plannedTokenDeposits, setPlannedTokenDeposits] = useState(1);
  const [qrUrl, setQrUrl] = useState("");
  const [copiedAddr, setCopiedAddr] = useState(false);
  const [bchInput, setBchInput] = useState(TEST_DEPOSIT_BCH);
  const [autoFundTokenFee, setAutoFundTokenFee] = useState(true);
  // Selected fungible token categories -> editable decimal amount string
  const [selectedFtAmounts, setSelectedFtAmounts] = useState<Record<string, string>>({});
  const userEditedFtCatsRef = useRef<Set<string>>(new Set());
  // Selected individual NFT UTXO keys (`tx_hash:tx_pos`)
  const [selectedNftKeys, setSelectedNftKeys] = useState<Set<string>>(new Set());
  const [depositing, setDepositing] = useState(false);
  const [showUtxoDetails, setShowUtxoDetails] = useState(false);
  const [lastTxid, setLastTxid] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Stay synced with wallet connection state (including async Cashonize/WC2 session restore)
  // and cleanly reset form/receipt state whenever switching vaults or networks.
  useEffect(() => {
    const wasConnected = prevConnectedRef.current;
    const vaultKey = `${vault.id}:${vault.sourceMode}:${network}`;
    const vaultChanged = prevVaultKeyRef.current !== vaultKey;
    prevConnectedRef.current = connected;
    prevVaultKeyRef.current = vaultKey;

    if (vaultChanged) {
      setMode(connected ? "wallet" : "qr");
      setAddrFormat("cash");
      setShowFeeQr(false);
      setPlannedTokenDeposits(1);
      setBchInput(TEST_DEPOSIT_BCH);
      setAutoFundTokenFee(true);
      setSelectedFtAmounts({});
      userEditedFtCatsRef.current.clear();
      setSelectedNftKeys(new Set());
      setShowUtxoDetails(false);
      setLastTxid(null);
      setError(null);
      return;
    }
    if (!wasConnected && connected) {
      setMode("wallet");
      return;
    }
    if (wasConnected && !connected) {
      setMode("qr");
      setSelectedFtAmounts({});
      userEditedFtCatsRef.current.clear();
      setSelectedNftKeys(new Set());
      setError(null);
    }
  }, [connected, vault.id, vault.sourceMode, network]);

  const effectiveAddrFormat =
    addrFormat === "legacy" && !vault.legacyAddr ? "cash" : addrFormat;
  const displayAddr =
    effectiveAddrFormat === "legacy" && vault.legacyAddr
      ? vault.legacyAddr
      : effectiveAddrFormat === "token"
        ? vault.tokenCashAddr
        : vault.cashAddr;

  const plainWalletUtxos = useMemo(() => walletUtxos.filter((u) => !u.token_data), [walletUtxos]);
  const plainWalletSats = useMemo(
    () => plainWalletUtxos.reduce((acc, u) => acc + BigInt(u.value), 0n),
    [plainWalletUtxos]
  );
  const walletTokenUtxos = useMemo(() => walletUtxos.filter((u) => u.token_data), [walletUtxos]);

  // Aggregate fungible token amounts across all wallet UTXOs per category (stable sort by category)
  const aggregatedFtCategories = useMemo(() => {
    const map = new Map<string, { category: string; totalFt: bigint; utxoCount: number }>();
    for (const u of walletTokenUtxos) {
      const td = u.token_data;
      if (!td) continue;
      const amt = BigInt(td.amount || "0");
      if (amt <= 0n) continue;
      const cat = td.category.trim().toLowerCase();
      const prev = map.get(cat);
      if (prev) {
        prev.totalFt += amt;
        prev.utxoCount += 1;
      } else {
        map.set(cat, { category: cat, totalFt: amt, utxoCount: 1 });
      }
    }
    return Array.from(map.values()).sort((a, b) => a.category.localeCompare(b.category));
  }, [walletTokenUtxos]);

  const aggregatedFtByCat = useMemo(() => {
    const m = new Map<string, { category: string; totalFt: bigint; utxoCount: number }>();
    for (const item of aggregatedFtCategories) m.set(item.category, item);
    return m;
  }, [aggregatedFtCategories]);

  const walletNftUtxos = useMemo(
    () => walletTokenUtxos.filter((u) => Boolean(u.token_data?.nft)),
    [walletTokenUtxos]
  );

  // Keep selected FT amounts synced when wallet UTXOs refresh or BCMR decimals finish resolving
  // (never clobbering amounts the user manually edited).
  useEffect(() => {
    setSelectedFtAmounts((prev) => {
      const keys = Object.keys(prev);
      if (keys.length === 0) return prev;
      let changed = false;
      const next: Record<string, string> = {};
      for (const cat of keys) {
        const item = aggregatedFtByCat.get(cat);
        if (!item) {
          userEditedFtCatsRef.current.delete(cat);
          changed = true;
          continue;
        }
        if (!userEditedFtCatsRef.current.has(cat)) {
          const meta = bcmrByCategory[cat];
          const decimals = meta?.status === "resolved" ? meta.decimals : 0;
          const formattedMax = formatTokenAmountForInput(item.totalFt, decimals);
          if (prev[cat] !== formattedMax) {
            next[cat] = formattedMax;
            changed = true;
            continue;
          }
        }
        next[cat] = prev[cat];
      }
      return changed ? next : prev;
    });
  }, [aggregatedFtByCat, bcmrByCategory]);

  // Prune any selected NFT UTXOs that are no longer in the wallet after refresh
  useEffect(() => {
    setSelectedNftKeys((prev) => {
      if (prev.size === 0) return prev;
      const liveKeys = new Set(walletNftUtxos.map((u) => `${u.tx_hash}:${u.tx_pos}`));
      let changed = false;
      const next = new Set<string>();
      for (const k of prev) {
        if (liveKeys.has(k)) next.add(k);
        else changed = true;
      }
      return changed ? next : prev;
    });
  }, [walletNftUtxos]);

  // Parse and validate every selected fungible token category using exact BigInt decimal math
  const ftParseSummary = useMemo(() => {
    const byCat: Record<
      string,
      {
        rawAmount: bigint | null;
        error: string | null;
        isAtMax: boolean;
        remainingRaw: bigint;
      }
    > = {};
    const validRequests: DepositFungibleTokenRequest[] = [];
    let firstError: string | null = null;

    for (const [cat, inputVal] of Object.entries(selectedFtAmounts)) {
      const item = aggregatedFtByCat.get(cat);
      if (!item) continue;
      const meta = bcmrByCategory[cat];
      const decimals = meta?.status === "resolved" ? meta.decimals : 0;
      const disp = formatTokenDisplay(item.totalFt, meta);
      const trimmed = inputVal.trim();

      if (!trimmed) {
        const err = `Enter a ${disp.isResolved ? disp.symbol : "token"} amount to deposit.`;
        byCat[cat] = { rawAmount: null, error: err, isAtMax: false, remainingRaw: item.totalFt };
        if (!firstError) firstError = err;
        continue;
      }

      try {
        const raw = parseTokenAmountToRaw(trimmed, decimals);
        if (raw <= 0n) {
          const err = `Deposit amount for ${meta?.symbol || meta?.name || truncateMiddle(cat, 8, 6)} must be greater than 0.`;
          byCat[cat] = { rawAmount: null, error: err, isAtMax: false, remainingRaw: item.totalFt };
          if (!firstError) firstError = err;
          continue;
        }
        if (raw > item.totalFt) {
          const err = `Exceeds available ${disp.formatted} ${disp.symbol}.`;
          byCat[cat] = { rawAmount: null, error: err, isAtMax: false, remainingRaw: 0n };
          if (!firstError) firstError = err;
          continue;
        }
        byCat[cat] = {
          rawAmount: raw,
          error: null,
          isAtMax: raw === item.totalFt,
          remainingRaw: item.totalFt - raw,
        };
        validRequests.push({ category: cat, amount: raw });
      } catch (e) {
        const err = e instanceof Error ? e.message : "Invalid token amount.";
        byCat[cat] = { rawAmount: null, error: err, isAtMax: false, remainingRaw: item.totalFt };
        if (!firstError) firstError = err;
      }
    }

    return { byCat, validRequests, firstError };
  }, [selectedFtAmounts, aggregatedFtByCat, bcmrByCategory]);

  const selectedFtCount = Object.keys(selectedFtAmounts).length;
  const selectedTokenCount = selectedFtCount + selectedNftKeys.size;
  const hasSelectedTokens = selectedTokenCount > 0;

  const vaultLockBytes = useMemo(
    () => hexToBytes(vault.lockingScriptHex),
    [vault.lockingScriptHex]
  );
  const plainVaultDust = useMemo(
    () =>
      getOutputDustThreshold({
        lockingBytecode: vaultLockBytes,
        valueSatoshis: 0n,
      }),
    [vaultLockBytes]
  );
  const walletLockBytes = useMemo(() => {
    if (!address) return new Uint8Array(25);
    try {
      return decodeAddress(address, netCfg.cashAddrPrefix, true).lockingScript;
    } catch {
      return new Uint8Array(25);
    }
  }, [address, netCfg.cashAddrPrefix]);

  // Plan exact token inputs, consolidated vault outputs, and wallet token change outputs
  // using the exact same deterministic planner as buildDepositWcRequest.
  const tokenPlanState = useMemo(() => {
    if (
      ftParseSummary.firstError ||
      (ftParseSummary.validRequests.length === 0 && selectedNftKeys.size === 0)
    ) {
      return { plan: null, error: null as string | null };
    }
    try {
      const plan = planAggregateDepositTokens({
        walletUtxos,
        walletLocking: walletLockBytes,
        vaultLocking: vaultLockBytes,
        selectedFungibleTokens: ftParseSummary.validRequests,
        selectedNftUtxoKeys: Array.from(selectedNftKeys),
      });
      return { plan, error: null as string | null };
    } catch (e) {
      return {
        plan: null,
        error: e instanceof Error ? e.message : "Unable to plan token deposit.",
      };
    }
  }, [
    ftParseSummary.firstError,
    ftParseSummary.validRequests,
    selectedNftKeys,
    walletUtxos,
    walletLockBytes,
    vaultLockBytes,
  ]);

  const selectedTokensMinSatTotal = useMemo(
    () =>
      tokenPlanState.plan
        ? tokenPlanState.plan.vaultTokenOutputs.reduce((s, o) => s + o.valueSatoshis, 0n)
        : 0n,
    [tokenPlanState.plan]
  );
  const walletTokenChangeOutputsCount = tokenPlanState.plan?.walletTokenChangeOutputs.length ?? 0;

  // Exact maximum extra BCH matching buildDepositWcRequest's conservative fee & change math
  const maxDepositBchSat = (() => {
    if (hasSelectedTokens && !tokenPlanState.plan) return 0n;
    const chosenTokUtxos = tokenPlanState.plan?.chosenTokenUtxos ?? [];
    const vaultTokOuts = tokenPlanState.plan?.vaultTokenOutputs ?? [];
    const walletTokChangeOuts = tokenPlanState.plan?.walletTokenChangeOutputs ?? [];
    const chosenTokInSat = chosenTokUtxos.reduce((s, u) => s + BigInt(u.value), 0n);
    const walletTokChangeSat = walletTokChangeOuts.reduce((s, o) => s + o.valueSatoshis, 0n);
    const totalAvailableInSat = plainWalletSats + chosenTokInSat;
    const inCount = plainWalletUtxos.length + chosenTokUtxos.length;
    if (inCount === 0 || totalAvailableInSat <= 0n) return 0n;
    const vaultOutCount = Math.max(vaultTokOuts.length, 1);
    const baseOutCount = vaultOutCount + walletTokChangeOuts.length + 1;
    const totalTokenOutCount = vaultTokOuts.length + walletTokChangeOuts.length;
    const feeSat = BigInt(
      Math.ceil((10 + inCount * 148 + baseOutCount * 60 + totalTokenOutCount * 100) * 1.2)
    );
    const avail = totalAvailableInSat - selectedTokensMinSatTotal - walletTokChangeSat - feeSat;
    if (!hasSelectedTokens && avail < plainVaultDust) return 0n;
    return avail > 0n ? avail : 0n;
  })();
  const maxDepositBchStr = formatSatsToInputBch(maxDepositBchSat);

  const parsedBchInput = (() => {
    try {
      return { valid: true, sats: parseBchToSats(bchInput || "0") };
    } catch {
      return { valid: false, sats: 0n };
    }
  })();

  const hasStatelessAlternateBranch =
    vault.version === "shrincs-dual" ||
    (isUniversalHybridEscapeProfile(vault.version) &&
      (vault.spec.legs[1]?.kind === "slhdsa-128s" ||
        vault.spec.legs[1]?.kind === "fndsa-512" ||
        vault.spec.escapePqKind === "slhdsa-128s" ||
        vault.spec.escapePqKind === "fndsa-512"));
  const isNonShrincsStatefulLms = vault.lmsLegs.length > 0 && !hasStatelessAlternateBranch;
  const remainingLmsLeaves = isNonShrincsStatefulLms
    ? Math.min(
        ...vault.lmsLegs.map((leg) => {
          const tracked = lmsState?.find((s) => s.legIndex === leg.legIndex);
          const maxLeaves = tracked?.maxLeaves ?? 32;
          const nextQ = tracked?.nextQ ?? 0;
          return Math.max(0, maxLeaves - nextQ);
        })
      )
    : Infinity;
  const nonShrincsLmsExhausted = isNonShrincsStatefulLms && remainingLmsLeaves <= 0;
  const outgoingVaultOutputsCount = Math.max(selectedTokenCount, 1);
  const projectedVaultUtxoCount = effectiveVaultUtxoCount + outgoingVaultOutputsCount;

  // Scheme-aware withdrawal fee math (covers both standard Hybrid and Q-Day Escape / fallback branches)
  const existingTokenUtxoCount = useMemo(
    () => existingVaultUtxos.filter((u) => Boolean(u.token_data)).length,
    [existingVaultUtxos]
  );
  const existingVaultBchSat = useMemo(
    () => existingVaultUtxos.reduce((acc, u) => acc + BigInt(u.value), 0n),
    [existingVaultUtxos]
  );
  const existingDustReserveSat =
    existingTokenUtxoCount > 0 ? BigInt(existingTokenUtxoCount) * 1_000n : plainVaultDust;
  const vaultSurplusBchSat =
    existingVaultBchSat > existingDustReserveSat
      ? existingVaultBchSat - existingDustReserveSat
      : 0n;

  const singleInputWithdrawFeeSat = useMemo(
    () =>
      estimateVaultWithdrawalFeeSat({
        expectedScriptSigBytes: vault.expectedScriptSigBytes,
        fallbackScriptSigBytes: vault.fallbackScriptSigBytes,
        followerScriptSigBytes:
          vault.version === "hybrid-v4" ||
          vault.version === "hybrid-v4-b" ||
          vault.version === "pure-v4-c"
            ? 61
            : undefined,
        inputCount: 1,
        tokenOutputCount: 0,
      }),
    [vault.expectedScriptSigBytes, vault.fallbackScriptSigBytes, vault.version]
  );

  const currentVaultSweepFeeSat = useMemo(
    () =>
      effectiveVaultUtxoCount > 0
        ? estimateVaultWithdrawalFeeSat({
            expectedScriptSigBytes: vault.expectedScriptSigBytes,
            fallbackScriptSigBytes: vault.fallbackScriptSigBytes,
            followerScriptSigBytes:
              vault.version === "hybrid-v4" ||
              vault.version === "hybrid-v4-b" ||
              vault.version === "pure-v4-c"
                ? 61
                : undefined,
            inputCount: effectiveVaultUtxoCount,
            tokenOutputCount: existingTokenUtxoCount,
          })
        : 0n,
    [
      effectiveVaultUtxoCount,
      existingTokenUtxoCount,
      vault.expectedScriptSigBytes,
      vault.fallbackScriptSigBytes,
      vault.version,
    ]
  );
  const vaultNeedsFeeTopUp =
    existingVaultUtxos.length > 0 && vaultSurplusBchSat < currentVaultSweepFeeSat;

  const vaultFeeTopUpSat = useMemo(() => {
    if (!vaultNeedsFeeTopUp) return 0n;
    const neededWithTopUpInput = estimateVaultWithdrawalFeeSat({
      expectedScriptSigBytes: vault.expectedScriptSigBytes,
      fallbackScriptSigBytes: vault.fallbackScriptSigBytes,
      followerScriptSigBytes:
        vault.version === "hybrid-v4" ||
        vault.version === "hybrid-v4-b" ||
        vault.version === "pure-v4-c"
          ? 61
          : undefined,
      inputCount: effectiveVaultUtxoCount + 1,
      tokenOutputCount: existingTokenUtxoCount,
    });
    const shortfall =
      neededWithTopUpInput > vaultSurplusBchSat ? neededWithTopUpInput - vaultSurplusBchSat : 0n;
    if (shortfall <= 0n) return 0n;
    return shortfall < plainVaultDust ? plainVaultDust : shortfall;
  }, [
    vaultNeedsFeeTopUp,
    vault.expectedScriptSigBytes,
    vault.fallbackScriptSigBytes,
    vault.version,
    effectiveVaultUtxoCount,
    existingTokenUtxoCount,
    vaultSurplusBchSat,
    plainVaultDust,
  ]);
  const vaultFeeTopUpBchStr = formatSatsToInputBch(vaultFeeTopUpSat);

  // Connected wallet token deposits split extra BCH evenly across all deposited token outputs
  // (no extra BCH-only UTXO created), so each token UTXO can self-fund both an individual spend
  // and a full multi-UTXO sweep.
  const plannedNewTokenOutCount =
    tokenPlanState.plan?.vaultTokenOutputs.length ?? selectedTokenCount;
  const recommendedTokenFeeSat = useMemo(() => {
    if (!hasSelectedTokens) return 0n;
    const newCount = Math.max(1, plannedNewTokenOutCount);
    const totalInputs = effectiveVaultUtxoCount + newCount;
    const totalTokenOuts = existingTokenUtxoCount + newCount;
    const sweepNeeded = estimateVaultWithdrawalFeeSat({
      expectedScriptSigBytes: vault.expectedScriptSigBytes,
      fallbackScriptSigBytes: vault.fallbackScriptSigBytes,
      followerScriptSigBytes:
        vault.version === "hybrid-v4" ||
        vault.version === "hybrid-v4-b" ||
        vault.version === "pure-v4-c"
          ? 61
          : undefined,
      inputCount: totalInputs,
      tokenOutputCount: totalTokenOuts,
    });
    const perCoinNeeded =
      BigInt(newCount) *
      estimateVaultWithdrawalFeeSat({
        expectedScriptSigBytes: vault.expectedScriptSigBytes,
        fallbackScriptSigBytes: vault.fallbackScriptSigBytes,
        followerScriptSigBytes:
          vault.version === "hybrid-v4" ||
          vault.version === "hybrid-v4-b" ||
          vault.version === "pure-v4-c"
            ? 61
            : undefined,
        inputCount: 1,
        tokenOutputCount: 1,
      });
    const needed = perCoinNeeded > sweepNeeded ? perCoinNeeded : sweepNeeded;
    return needed > vaultSurplusBchSat ? needed - vaultSurplusBchSat : 0n;
  }, [
    hasSelectedTokens,
    effectiveVaultUtxoCount,
    plannedNewTokenOutCount,
    existingTokenUtxoCount,
    vault.expectedScriptSigBytes,
    vault.fallbackScriptSigBytes,
    vault.version,
    vaultSurplusBchSat,
  ]);
  const recommendedTokenFeeBchStr = formatSatsToInputBch(recommendedTokenFeeSat);

  // Unconnected wallet (QR) token deposits usually attach only dust (~1,000 sat), so funding the
  // withdrawal fee separately creates +1 BCH UTXO (inputCount = tokenUtxos + 1 fee UTXO).
  const minQrTokenTarget = Math.max(1, existingTokenUtxoCount);
  const qrTokenTargetCount = Math.max(minQrTokenTarget, plannedTokenDeposits);
  const qrFeeSat = useMemo(() => {
    const extraTokenUtxos = Math.max(0, qrTokenTargetCount - existingTokenUtxoCount);
    const totalInputs = effectiveVaultUtxoCount + extraTokenUtxos + 1;
    const totalTokenOuts = existingTokenUtxoCount + extraTokenUtxos;
    const needed = estimateVaultWithdrawalFeeSat({
      expectedScriptSigBytes: vault.expectedScriptSigBytes,
      fallbackScriptSigBytes: vault.fallbackScriptSigBytes,
      followerScriptSigBytes:
        vault.version === "hybrid-v4" ||
        vault.version === "hybrid-v4-b" ||
        vault.version === "pure-v4-c"
          ? 61
          : undefined,
      inputCount: totalInputs,
      tokenOutputCount: totalTokenOuts,
    });
    const shortfall = needed > vaultSurplusBchSat ? needed - vaultSurplusBchSat : 0n;
    if (shortfall <= 0n) return 0n;
    return shortfall < plainVaultDust ? plainVaultDust : shortfall;
  }, [
    qrTokenTargetCount,
    existingTokenUtxoCount,
    effectiveVaultUtxoCount,
    vault.expectedScriptSigBytes,
    vault.fallbackScriptSigBytes,
    vault.version,
    vaultSurplusBchSat,
    plainVaultDust,
  ]);
  const qrFeeBchStr = formatSatsToInputBch(qrFeeSat);
  const qrFeePaymentUri = `${vault.cashAddr}?amount=${qrFeeBchStr}`;
  const isFeeQrActive = showFeeQr && qrFeeSat > 0n;
  const isLegacyQrActive = effectiveAddrFormat === "legacy" && !isFeeQrActive;
  const activeQrContent = isFeeQrActive ? qrFeePaymentUri : displayAddr;
  const openWalletHref = isFeeQrActive
    ? qrFeePaymentUri
    : isLegacyQrActive
      ? undefined
      : displayAddr;

  const bchAmountSat = parsedBchInput.valid ? parsedBchInput.sats : 0n;
  const showSmallDepositFeeTip =
    bchAmountSat > 0n &&
    existingVaultBchSat + bchAmountSat < singleInputWithdrawFeeSat + plainVaultDust;

  useEffect(() => {
    QRCode.toDataURL(activeQrContent, {
      margin: 1,
      width: 210,
      color: { dark: "#17202A", light: "#ffffff" },
    })
      .then(setQrUrl)
      .catch(() => setQrUrl(""));
  }, [activeQrContent]);

  // Keep connected-wallet BCH input synced to exact withdrawal fee while CashTokens are selected
  const prevHasSelectedTokensRef = useRef(hasSelectedTokens);
  useEffect(() => {
    const hadTokens = prevHasSelectedTokensRef.current;
    prevHasSelectedTokensRef.current = hasSelectedTokens;
    if (hasSelectedTokens && autoFundTokenFee) {
      setBchInput(recommendedTokenFeeBchStr);
      return;
    }
    if (hadTokens && !hasSelectedTokens && autoFundTokenFee) {
      setBchInput(vaultNeedsFeeTopUp ? vaultFeeTopUpBchStr : TEST_DEPOSIT_BCH);
    }
  }, [
    hasSelectedTokens,
    autoFundTokenFee,
    recommendedTokenFeeBchStr,
    vaultNeedsFeeTopUp,
    vaultFeeTopUpBchStr,
  ]);

  const maxSingleTxSweepUtxos =
    vault.version === "hybrid-v4" ||
    vault.version === "hybrid-v4-b" ||
    vault.version === "pure-v4-c"
      ? 880
      : Math.max(
          1,
          Math.floor(
            95_000 /
              Math.max(
                1,
                Math.max(vault.expectedScriptSigBytes, vault.fallbackScriptSigBytes ?? 0) + 55
              )
          )
        )
  const recommendedSingleTxCap = Math.min(10, maxSingleTxSweepUtxos);
  const exceedsRemainingLmsLeaves =
    isNonShrincsStatefulLms && projectedVaultUtxoCount > remainingLmsLeaves;

  const depositValidationError = (() => {
    if (nonShrincsLmsExhausted) {
      return "This stateful LMS vault has 0 remaining one-time leaves. Do NOT deposit - derive a fresh vault.";
    }
    if (exceedsRemainingLmsLeaves) {
      return `Not enough remaining LMS leaves (${remainingLmsLeaves} left, ${effectiveVaultUtxoCount} existing UTXOs + ${outgoingVaultOutputsCount} new deposit output(s)).`;
    }
    if (!connected || walletNetworkMismatch) return null;
    if (ftParseSummary.firstError) return ftParseSummary.firstError;
    if (tokenPlanState.error) return tokenPlanState.error;
    if (!parsedBchInput.valid) return "Enter a valid BCH amount.";
    if (parsedBchInput.sats === 0n && !hasSelectedTokens) {
      return "Enter an amount or select at least one CashToken.";
    }
    if (!hasSelectedTokens && parsedBchInput.sats > 0n && parsedBchInput.sats < plainVaultDust) {
      return `Minimum plain BCH deposit is ${plainVaultDust} sats.`;
    }
    if (!isLoadingWalletUtxos && parsedBchInput.sats > maxDepositBchSat) {
      return maxDepositBchSat > 0n
        ? `Exceeds spendable max (${maxDepositBchStr} ${netCfg.ticker} after fee).`
        : `Insufficient wallet balance for this deposit and miner fee.`;
    }
    return null;
  })();

  const toggleFtCategory = (category: string, totalFt: bigint, decimals: number) => {
    setSelectedFtAmounts((prev) => {
      if (Object.prototype.hasOwnProperty.call(prev, category)) {
        const next = { ...prev };
        delete next[category];
        userEditedFtCatsRef.current.delete(category);
        return next;
      }
      userEditedFtCatsRef.current.delete(category);
      return {
        ...prev,
        [category]: formatTokenAmountForInput(totalFt, decimals),
      };
    });
  };

  const handleFtAmountChange = (category: string, value: string) => {
    userEditedFtCatsRef.current.add(category);
    setSelectedFtAmounts((prev) => ({
      ...prev,
      [category]: value,
    }));
  };

  const handleFtMax = (category: string, totalFt: bigint, decimals: number) => {
    userEditedFtCatsRef.current.delete(category);
    setSelectedFtAmounts((prev) => ({
      ...prev,
      [category]: formatTokenAmountForInput(totalFt, decimals),
    }));
  };

  const toggleNftKey = (key: string) => {
    setSelectedNftKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(activeQrContent);
      setCopiedAddr(true);
      toast.success(
        isFeeQrActive
          ? `Withdrawal fee payment URI copied (${qrFeeBchStr} ${netCfg.ticker})`
          : effectiveAddrFormat === "legacy"
            ? "Legacy B58 address copied (plain BCH only)"
            : effectiveAddrFormat === "token"
              ? "Token address copied"
              : "Vault address copied"
      );
      setTimeout(() => setCopiedAddr(false), 1600);
    } catch {
      toast.error("Clipboard copy blocked by browser");
    }
  };

  const handleWalletDeposit = async () => {
    setError(null);
    if (nonShrincsLmsExhausted || exceedsRemainingLmsLeaves) {
      setError(
        "Refusing deposit into an exhausted or low-leaf stateful LMS vault - derive a fresh vault address first."
      );
      return;
    }
    if (!connected || !address) {
      onOpenConnectModal();
      return;
    }

    try {
      setDepositing(true);
      const bchSat = parseBchToSats(bchInput || "0");

      const built = buildDepositWcRequest({
        walletAddress: address,
        walletUtxos,
        vaultLockingScriptHex: vault.lockingScriptHex,
        vaultLabel: vault.label,
        bchDepositSat: bchSat,
        selectedFungibleTokens: ftParseSummary.validRequests,
        selectedNftUtxoKeys: Array.from(selectedNftKeys),
        prefix: netCfg.cashAddrPrefix,
      });

      const usedInputKeys = new Set(
        built.wcRequest.sourceOutputs.map(
          (so) =>
            `${Array.from(so.outpointTransactionHash, (b) => b.toString(16).padStart(2, "0")).join("")}:${so.outpointIndex}`
        )
      );
      const usedWalletUtxos = walletUtxos.filter((u) =>
        usedInputKeys.has(`${u.tx_hash.toLowerCase()}:${u.tx_pos}`)
      );
      const walletLocking = decodeAddress(address, netCfg.cashAddrPrefix, true).lockingScript;
      await verifyUtxosAgainstParentTxs(usedWalletUtxos, getTransport(), walletLocking);

      toast.info("Approve the deposit in your BCH wallet…");
      const res = await signTransaction(built.wcRequest);
      setLastTxid(res.signedTransactionHash);
      setSelectedFtAmounts({});
      userEditedFtCatsRef.current.clear();
      setSelectedNftKeys(new Set());
      toast.success(`Deposited into ${vault.label}`);
      onDepositSuccess({
        txid: res.signedTransactionHash,
        totalDepositedBchSat: built.totalDepositedBchSat,
        tokenCount: built.depositedTokens.length,
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Deposit failed";
      setError(msg);
      toast.error(msg);
    } finally {
      setDepositing(false);
    }
  };

  return (
    <div className="glass-card rounded-2xl p-6">
      {network === "mainnet" &&
        vault.version !== "hybrid" &&
        vault.version !== "hybrid-v4" &&
        vault.version !== "hybrid-v4-b" &&
        vault.version !== "pure-v4-c" && (
        <div className="mb-5 flex items-start gap-2.5 rounded-xl border border-[#F3D6A4] bg-[#FEF5E4] px-4 py-3 text-xs leading-relaxed text-[#6D3B06]">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#B86E14]" />
          <span>
            <strong className="text-[#8F4F0A]">Recovery / Chipnet-at-Launch Vault:</strong> Only
            Schnorr &amp; SLH-DSA (with Q-Day Escape) is enabled for new Mainnet deposits at launch.
            Use Withdraw to sweep existing funds; avoid depositing new Mainnet funds here.
          </span>
        </div>
      )}

      {/* Clean Mode Toggle */}
      <div className="mb-6">
        <div className="inline-flex rounded-xl border border-[#DFD8CB] bg-[#EFECE4] p-1 text-sm">
          <button
            type="button"
            onClick={() => setMode("wallet")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 font-semibold transition ${
              mode === "wallet"
                ? "bg-white text-[#1D4E6B] shadow-2xs"
                : "text-[#52606D] hover:text-[#17202A]"
            }`}
          >
            <Wallet className="h-4 w-4" />
            From Wallet
          </button>
          <button
            type="button"
            onClick={() => setMode("qr")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 font-semibold transition ${
              mode === "qr"
                ? "bg-white text-[#1D4E6B] shadow-2xs"
                : "text-[#52606D] hover:text-[#17202A]"
            }`}
          >
            <QrCode className="h-4 w-4" />
            Receive Address
          </button>
        </div>
      </div>

      {nonShrincsLmsExhausted ? (
        <div className="space-y-2 rounded-xl border border-[#F2B8B5] bg-[#FDECEC] p-5 text-center">
          <AlertTriangle className="mx-auto h-8 w-8 text-[#9B2226]" />
          <div className="text-sm font-semibold text-[#9B2226]">
            Stateful LMS Vault Exhausted (0 / 32 leaves remaining)
          </div>
          <p className="text-xs leading-relaxed text-[#7A1C1F]">
            Deposits are blocked on this address because no one-time LMS leaves remain. Any funds
            sent here would be permanently unspendable. Derive a fresh vault from the header bar.
          </p>
        </div>
      ) : mode === "qr" ? (
        <div className="mx-auto max-w-md space-y-5 text-center">
          <div className="flex justify-center">
            <div
              role="group"
              aria-label="Address format"
              className="inline-flex flex-wrap justify-center rounded-xl border border-[#DFD8CB] bg-[#EFECE4] p-1 text-xs"
            >
              <button
                type="button"
                onClick={() => {
                  setAddrFormat("cash");
                  setShowFeeQr(false);
                }}
                className={`rounded-lg px-3 py-1.5 font-semibold transition ${
                  !isFeeQrActive && effectiveAddrFormat === "cash"
                    ? "bg-white text-[#1D4E6B] shadow-2xs"
                    : "text-[#52606D] hover:text-[#17202A]"
                }`}
              >
                Cash Address
              </button>
              <button
                type="button"
                onClick={() => {
                  setAddrFormat("token");
                  setShowFeeQr(false);
                }}
                className={`rounded-lg px-3 py-1.5 font-semibold transition ${
                  !isFeeQrActive && effectiveAddrFormat === "token"
                    ? "bg-white text-[#8A5A2B] shadow-2xs"
                    : "text-[#52606D] hover:text-[#17202A]"
                }`}
              >
                Token Address
              </button>
              {vault.legacyAddr && (
                <button
                  type="button"
                  onClick={() => {
                    setAddrFormat("legacy");
                    setShowFeeQr(false);
                  }}
                  className={`rounded-lg px-3 py-1.5 font-semibold transition ${
                    !isFeeQrActive && effectiveAddrFormat === "legacy"
                      ? "bg-white text-[#8F4F0A] shadow-2xs"
                      : "text-[#52606D] hover:text-[#17202A]"
                  }`}
                >
                  Legacy B58
                </button>
              )}
            </div>
          </div>

          {isFeeQrActive && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#C5D9E6] bg-[#EBF2F6] px-3.5 py-2 text-xs text-[#1D4E6B]">
              <span className="font-semibold">
                Withdrawal Fee QR · {qrFeeBchStr} {netCfg.ticker} ({qrFeeSat.toLocaleString()} sat)
              </span>
              <button
                type="button"
                onClick={() => setShowFeeQr(false)}
                className="font-semibold underline underline-offset-2 hover:text-[#163C54]"
              >
                Back to {effectiveAddrFormat === "token" ? "Token Address" : "Address"}
              </button>
            </div>
          )}

          <div className="flex justify-center">
            {isLegacyQrActive ? (
              <button
                type="button"
                onClick={handleCopy}
                title="Copy Legacy B58 address (plain BCH only)"
                className="cursor-pointer rounded-2xl border border-[#E3DDD2] bg-white p-3.5 shadow-[0_2px_12px_-4px_rgba(23,32,42,0.1)] transition hover:border-[#8F4F0A]"
              >
                {qrUrl ? (
                  <img src={qrUrl} alt="Legacy B58 Vault QR" className="h-48 w-48" />
                ) : (
                  <div className="h-48 w-48 rounded-lg bg-[#F7F5F0]" />
                )}
              </button>
            ) : (
              <a
                href={openWalletHref}
                title={`Open ${activeQrContent} in a Bitcoin Cash wallet app`}
                className="rounded-2xl border border-[#E3DDD2] bg-white p-3.5 shadow-[0_2px_12px_-4px_rgba(23,32,42,0.1)] transition hover:border-[#1D4E6B]"
              >
                {qrUrl ? (
                  <img
                    src={qrUrl}
                    alt={isFeeQrActive ? "Withdrawal Fee Payment QR" : "Vault QR"}
                    className="h-48 w-48"
                  />
                ) : (
                  <div className="h-48 w-48 rounded-lg bg-[#F7F5F0]" />
                )}
              </a>
            )}
          </div>

          <div className="rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-4 text-left">
            {isLegacyQrActive ? (
              <button
                type="button"
                onClick={handleCopy}
                title="Copy Legacy B58 address (plain BCH only)"
                className="block w-full cursor-pointer break-all text-left font-mono text-sm leading-relaxed text-[#17202A] transition hover:text-[#8F4F0A] hover:underline"
              >
                {activeQrContent}
              </button>
            ) : (
              <a
                href={openWalletHref}
                className="block break-all font-mono text-sm leading-relaxed text-[#17202A] transition hover:text-[#1D4E6B] hover:underline"
              >
                {activeQrContent}
              </a>
            )}
            <div className="mt-3 flex flex-col gap-2 sm:flex-row">
              <button
                type="button"
                onClick={handleCopy}
                className="flex flex-1 items-center justify-center gap-2 rounded-xl bg-[#1D4E6B] px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-[#163C54]"
              >
                {copiedAddr ? (
                  <>
                    <Check className="h-4 w-4" />{" "}
                    {isFeeQrActive
                      ? "Copied Payment URI"
                      : isLegacyQrActive
                        ? "Copied Legacy B58"
                        : "Copied Address"}
                  </>
                ) : (
                  <>
                    <Copy className="h-4 w-4" />{" "}
                    {isFeeQrActive
                      ? "Copy Payment URI"
                      : isLegacyQrActive
                        ? "Copy Legacy B58"
                        : "Copy Address"}
                  </>
                )}
              </button>
              {!isLegacyQrActive && openWalletHref && (
                <a
                  href={openWalletHref}
                  className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-[#C5D9E6] bg-white px-4 py-2.5 text-sm font-semibold text-[#1D4E6B] transition hover:border-[#1D4E6B] hover:bg-[#EBF2F6]"
                >
                  <Wallet className="h-4 w-4" />
                  {isFeeQrActive ? `Open (${qrFeeBchStr})` : "Open Wallet"}
                  <ExternalLink className="h-3.5 w-3.5 opacity-80" />
                </a>
              )}
            </div>
            {isFeeQrActive && (
              <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 border-t border-[#E3DDD2] pt-2 text-[11px] text-[#52606D]">
                <span>
                  Exact amount:{" "}
                  <strong className="font-mono text-[#17202A]">
                    {qrFeeBchStr} {netCfg.ticker}
                  </strong>{" "}
                  ({qrFeeSat.toLocaleString()} sat)
                </span>
                <button
                  type="button"
                  onClick={async () => {
                    try {
                      await navigator.clipboard.writeText(qrFeeBchStr);
                      toast.success(`Copied ${qrFeeBchStr} ${netCfg.ticker}`);
                    } catch {
                      toast.error("Clipboard copy blocked by browser");
                    }
                  }}
                  className="font-semibold text-[#1D4E6B] hover:underline"
                >
                  Copy amount
                </button>
              </div>
            )}
          </div>

          {(effectiveAddrFormat === "token" || vaultNeedsFeeTopUp || isFeeQrActive) &&
            qrFeeSat > 0n && (
              <div className="space-y-2.5 rounded-xl border border-[#E7D3B3] bg-[#FBF3E7]/85 p-3.5 text-left text-xs text-[#6D3B06]">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-[#8A5A2B]">
                    {vaultNeedsFeeTopUp
                      ? "Fund vault withdrawal fee"
                      : "Fund withdrawal fee for tokens"}
                  </span>
                  <div className="inline-flex items-center gap-1 rounded-lg border border-[#E7D3B3] bg-white px-1.5 py-0.5 text-[11px] text-[#17202A]">
                    <button
                      type="button"
                      disabled={qrTokenTargetCount <= minQrTokenTarget}
                      onClick={() =>
                        setPlannedTokenDeposits((n) => Math.max(minQrTokenTarget, n - 1))
                      }
                      aria-label="Fewer token UTXOs"
                      className="px-1 font-bold text-[#52606D] hover:text-[#17202A] disabled:opacity-35"
                    >
                      -
                    </button>
                    <span className="font-mono font-medium">
                      {qrTokenTargetCount} token UTXO{qrTokenTargetCount === 1 ? "" : "s"}
                    </span>
                    <button
                      type="button"
                      disabled={qrTokenTargetCount >= 10}
                      onClick={() =>
                        setPlannedTokenDeposits((n) => Math.min(10, Math.max(minQrTokenTarget, n) + 1))
                      }
                      aria-label="More token UTXOs"
                      className="px-1 font-bold text-[#52606D] hover:text-[#17202A] disabled:opacity-35"
                    >
                      +
                    </button>
                  </div>
                </div>
                <p className="leading-relaxed">
                  {vaultNeedsFeeTopUp ? (
                    <>
                      This vault holds <strong>{effectiveVaultUtxoCount}</strong> UTXO
                      {effectiveVaultUtxoCount === 1 ? "" : "s"} without enough BCH to withdraw on
                      its own. Send{" "}
                      <strong className="font-mono text-[#17202A]">
                        {qrFeeBchStr} {netCfg.ticker}
                      </strong>{" "}
                      ({qrFeeSat.toLocaleString()} sat) so it can self-fund withdrawal.
                    </>
                  ) : (
                    <>
                      External wallets usually send only dust (~1,000 sat) with CashTokens. Send{" "}
                      <strong className="font-mono text-[#17202A]">
                        {qrFeeBchStr} {netCfg.ticker}
                      </strong>{" "}
                      ({qrFeeSat.toLocaleString()} sat) separately so this vault can pay its own
                      withdrawal fee.
                    </>
                  )}
                </p>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setShowFeeQr((v) => !v)}
                    className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 font-semibold transition ${
                      isFeeQrActive
                        ? "border border-[#C9A87C] bg-white text-[#8A5A2B] hover:bg-[#FEF5E4]"
                        : "bg-[#8A5A2B] text-white hover:bg-[#714822]"
                    }`}
                  >
                    <QrCode className="h-3.5 w-3.5" />
                    {isFeeQrActive
                      ? `Back to ${effectiveAddrFormat === "token" ? "Token Address" : "Address"}`
                      : `Fund Fee QR (${qrFeeBchStr} ${netCfg.ticker})`}
                  </button>
                  {connected && !walletNetworkMismatch && (
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedFtAmounts({});
                        userEditedFtCatsRef.current.clear();
                        setSelectedNftKeys(new Set());
                        setAutoFundTokenFee(false);
                        setBchInput(qrFeeBchStr);
                        setShowFeeQr(false);
                        setMode("wallet");
                      }}
                      className="inline-flex items-center gap-1 rounded-lg border border-[#C5D9E6] bg-white px-3 py-1.5 font-semibold text-[#1D4E6B] transition hover:bg-[#EBF2F6]"
                    >
                      <Wallet className="h-3.5 w-3.5" />
                      Pay from Wallet
                    </button>
                  )}
                </div>
              </div>
            )}

          {effectiveAddrFormat === "legacy" && !isFeeQrActive && vault.legacyAddr && (
            <div className="flex items-start gap-2 rounded-xl border border-[#F3D6A4] bg-[#FEF5E4] px-3.5 py-2.5 text-left text-xs leading-relaxed text-[#6D3B06]">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#C47B1B]" />
              <span>
                <strong className="text-[#8F4F0A]">
                  Legacy B58 (plain BCH only):
                </strong>{" "}
                BTC-style Base58Check address for exchanges and wallets that do not support CashAddr
                or P2SH32.
              </span>
            </div>
          )}

          {effectiveAddrFormat !== "token" && !vaultNeedsFeeTopUp && !isFeeQrActive && (
            <p className="text-xs text-[#52606D]">
              Tip: deposit at least {formatSatsToInputBch(singleInputWithdrawFeeSat + plainVaultDust)}{" "}
              {netCfg.ticker} ({(singleInputWithdrawFeeSat + plainVaultDust).toLocaleString()} sat) so
              this vault can pay its own withdrawal fee.
            </p>
          )}

          {effectiveVaultUtxoCount > 0 && (
            <div className="flex items-start gap-2 rounded-xl border border-[#F3D6A4] bg-[#FEF5E4] px-3.5 py-2.5 text-left text-xs leading-relaxed text-[#6D3B06]">
              <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#8F4F0A]" />
              <span>
                This vault already holds <strong>{effectiveVaultUtxoCount}</strong> UTXO
                {effectiveVaultUtxoCount === 1 ? "" : "s"}. Each additional deposit or distinct token/NFT
                adds another UTXO at this address. Keep at most{" "}
                <strong>{recommendedSingleTxCap} UTXOs</strong> per SLH-DSA/FN-DSA vault so all
                funds fit in a single 100 KB atomic sweep TX, or use{" "}
                <strong>+ Add Vault</strong> for separate addresses and strict per-asset
                hash-hiding.
              </span>
            </div>
          )}

          {network === "chipnet" && netCfg.faucetUrl && (
            <div className="flex items-center justify-between gap-2 rounded-xl border border-[#F3D6A4] bg-[#FEF5E4] px-4 py-2.5 text-xs text-[#6D3B06]">
              <span>Need Chipnet tBCH?</span>
              <a
                href={netCfg.faucetUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 font-semibold text-[#8F4F0A] hover:underline"
              >
                tbch.googol.cash <ExternalLink className="h-3.5 w-3.5" />
              </a>
            </div>
          )}
        </div>
      ) : !connected ? (
        <div className="rounded-xl border border-dashed border-[#D6CFC2] bg-[#F7F5F0] p-8 text-center">
          <Wallet className="mx-auto mb-3 h-8 w-8 text-[#52606D]" />
          <p className="mx-auto mb-4 max-w-md text-sm leading-relaxed text-[#52606D]">
            Connect Cashonize or WalletConnect v2 to list your BCH coins and CashTokens and deposit
            them into this vault in one click.
          </p>
          <button
            type="button"
            onClick={onOpenConnectModal}
            className="rounded-xl bg-[#1D4E6B] px-5 py-2.5 text-sm font-semibold text-white transition hover:bg-[#163C54]"
          >
            Connect Wallet
          </button>
        </div>
      ) : (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] px-4 py-3 text-sm">
            <div className="flex items-center gap-2 text-[#52606D]">
              <span className="font-medium text-[#334150]">
                {walletName ? `${walletName} Balance` : "Wallet Balance"}
              </span>
              {address && (
                <span className="hidden font-mono text-xs text-[#52606D] sm:inline">
                  ({truncateMiddle(address, 8, 5)})
                </span>
              )}
            </div>
            <div className="flex items-center gap-2">
              <span className="tabular-nums font-mono font-semibold text-[#1B6B4F]">
                {formatSatsToBch(plainWalletSats, netCfg.ticker)}
              </span>
              <button
                type="button"
                onClick={onRefreshWallet}
                title="Refresh wallet balance"
                aria-label="Refresh wallet balance"
                className="rounded-lg p-1 text-[#52606D] transition hover:bg-[#EFECE4] hover:text-[#17202A]"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${isLoadingWalletUtxos ? "animate-spin" : ""}`} />
              </button>
            </div>
          </div>

          {!hasSelectedTokens && vaultNeedsFeeTopUp && vaultFeeTopUpSat > 0n && (
            <div className="flex flex-wrap items-center justify-between gap-2.5 rounded-xl border border-[#E7D3B3] bg-[#FBF3E7]/85 px-3.5 py-2.5 text-xs text-[#6D3B06]">
              <span>
                Vault holds <strong>{effectiveVaultUtxoCount}</strong> UTXO
                {effectiveVaultUtxoCount === 1 ? "" : "s"} without enough BCH to withdraw on its
                own (~
                <strong className="font-mono text-[#17202A]">
                  {vaultFeeTopUpBchStr} {netCfg.ticker}
                </strong>{" "}
                / {vaultFeeTopUpSat.toLocaleString()} sat needed).
              </span>
              <button
                type="button"
                onClick={() => {
                  setAutoFundTokenFee(false);
                  setBchInput(vaultFeeTopUpBchStr);
                }}
                className="shrink-0 rounded-lg bg-[#8A5A2B] px-2.5 py-1 text-xs font-semibold text-white transition hover:bg-[#714822]"
              >
                Fill {vaultFeeTopUpBchStr} {netCfg.ticker}
              </button>
            </div>
          )}

          <div>
            <div className="mb-2 flex items-center justify-between gap-2">
              <label className="text-sm font-medium text-[#17202A]">
                {hasSelectedTokens
                  ? plannedNewTokenOutCount > 1
                    ? `Extra ${netCfg.ticker} (split across ${plannedNewTokenOutCount} token UTXOs)`
                    : `Extra ${netCfg.ticker} on Token Output`
                  : `Amount (${netCfg.ticker})`}
              </label>
              {hasSelectedTokens && (
                <span className="font-mono text-xs font-medium text-[#8A5A2B]">
                  +{selectedTokensMinSatTotal.toLocaleString()} sat dust
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="number"
                step="any"
                min="0"
                value={bchInput}
                onChange={(e) => {
                  setAutoFundTokenFee(false);
                  setBchInput(e.target.value);
                }}
                className="min-w-[140px] flex-1 rounded-xl border border-[#D6CFC2] bg-[#FAF8F4] px-4 py-3 font-mono text-base text-[#17202A] focus:border-[#1D4E6B] focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#1D4E6B]/15"
              />
              {hasSelectedTokens && (
                <button
                  type="button"
                  onClick={() => {
                    setAutoFundTokenFee(false);
                    setBchInput("0");
                  }}
                  className={`rounded-xl border px-3 py-2.5 text-sm transition ${
                    bchInput === "0"
                      ? "border-[#E7D3B3] bg-[#FBF3E7] font-semibold text-[#8A5A2B]"
                      : "border-[#D6CFC2] bg-white text-[#52606D] hover:text-[#17202A]"
                  }`}
                >
                  Min
                </button>
              )}
              {hasSelectedTokens ? (
                <button
                  type="button"
                  title={`Exact withdrawal fee (${recommendedTokenFeeBchStr} ${netCfg.ticker} / ${recommendedTokenFeeSat.toLocaleString()} sat) for ${effectiveVaultUtxoCount + Math.max(1, plannedNewTokenOutCount)} vault UTXO(s)`}
                  onClick={() => {
                    setAutoFundTokenFee(true);
                    setBchInput(recommendedTokenFeeBchStr);
                  }}
                  className={`rounded-xl border px-3 py-2.5 text-sm transition ${
                    bchInput === recommendedTokenFeeBchStr && recommendedTokenFeeSat > 0n
                      ? "border-[#1D4E6B] bg-[#EBF2F6] font-semibold text-[#1D4E6B]"
                      : "border-[#D6CFC2] bg-white text-[#52606D] hover:text-[#17202A]"
                  }`}
                >
                  Withdraw Fee
                </button>
              ) : vaultNeedsFeeTopUp && vaultFeeTopUpSat > 0n ? (
                <button
                  type="button"
                  title={`Fund withdrawal fee (${vaultFeeTopUpBchStr} ${netCfg.ticker} / ${vaultFeeTopUpSat.toLocaleString()} sat)`}
                  onClick={() => {
                    setAutoFundTokenFee(false);
                    setBchInput(vaultFeeTopUpBchStr);
                  }}
                  className={`rounded-xl border px-3 py-2.5 text-sm transition ${
                    bchInput === vaultFeeTopUpBchStr
                      ? "border-[#8A5A2B] bg-[#FBF3E7] font-semibold text-[#8A5A2B]"
                      : "border-[#D6CFC2] bg-white text-[#52606D] hover:text-[#17202A]"
                  }`}
                >
                  Fund Fee
                </button>
              ) : (
                <button
                  type="button"
                  title={`0.0002 ${netCfg.ticker} (20,000 sat) - enough to test a full self-funded PQ withdrawal`}
                  onClick={() => {
                    setAutoFundTokenFee(false);
                    setBchInput(TEST_DEPOSIT_BCH);
                  }}
                  className={`rounded-xl border px-3 py-2.5 text-sm transition ${
                    bchInput === TEST_DEPOSIT_BCH
                      ? "border-[#1D4E6B] bg-[#EBF2F6] font-semibold text-[#1D4E6B]"
                      : "border-[#D6CFC2] bg-white text-[#52606D] hover:text-[#17202A]"
                  }`}
                >
                  Test
                </button>
              )}
              <button
                type="button"
                disabled={maxDepositBchSat <= 0n}
                title={
                  maxDepositBchSat > 0n
                    ? `Send max available (${maxDepositBchStr} ${netCfg.ticker} after miner fee)`
                    : "No spendable BCH balance available"
                }
                onClick={() => {
                  setAutoFundTokenFee(false);
                  setBchInput(maxDepositBchStr);
                }}
                className={`rounded-xl border px-3 py-2.5 text-sm transition disabled:opacity-45 ${
                  maxDepositBchSat > 0n && bchInput === maxDepositBchStr
                    ? "border-[#1D4E6B] bg-[#EBF2F6] font-semibold text-[#1D4E6B]"
                    : "border-[#D6CFC2] bg-white text-[#52606D] hover:text-[#17202A]"
                }`}
              >
                Max
              </button>
            </div>
            {hasSelectedTokens && recommendedTokenFeeSat > 0n && (
              <label className="mt-2.5 flex cursor-pointer items-center gap-2 text-xs text-[#334150]">
                <input
                  type="checkbox"
                  checked={autoFundTokenFee}
                  onChange={(e) => {
                    const checked = e.target.checked;
                    setAutoFundTokenFee(checked);
                    setBchInput(checked ? recommendedTokenFeeBchStr : "0");
                  }}
                  className="h-3.5 w-3.5 accent-[#1D4E6B]"
                />
                <span>
                  Fund withdrawal fee (
                  <strong className="font-mono text-[#17202A]">
                    +{recommendedTokenFeeBchStr} {netCfg.ticker}
                  </strong>{" "}
                  · {recommendedTokenFeeSat.toLocaleString()} sat for{" "}
                  {effectiveVaultUtxoCount + Math.max(1, plannedNewTokenOutCount)} UTXO
                  {effectiveVaultUtxoCount + Math.max(1, plannedNewTokenOutCount) === 1 ? "" : "s"})
                </span>
              </label>
            )}
            {showSmallDepositFeeTip && (
              <p className="mt-2 text-xs text-[#8F4F0A]">
                Tip: deposit at least{" "}
                {formatSatsToInputBch(singleInputWithdrawFeeSat + plainVaultDust)} {netCfg.ticker} (
                {(singleInputWithdrawFeeSat + plainVaultDust).toLocaleString()} sat) so this vault
                can pay its own withdrawal fee.
              </p>
            )}
          </div>

          {walletTokenUtxos.length > 0 && (
            <div>
              <div className="mb-2 flex items-center justify-between gap-2 text-sm font-medium text-[#17202A]">
                <span className="inline-flex items-center gap-2">
                  <Coins className="h-4 w-4 text-[#8A5A2B]" />
                  Include CashTokens
                </span>
                {hasSelectedTokens && (
                  <span className="rounded-full border border-[#E7D3B3] bg-[#FBF3E7] px-2 py-0.5 text-[11px] font-semibold text-[#8A5A2B]">
                    {selectedTokenCount} selected
                  </span>
                )}
              </div>

              <div className="max-h-80 space-y-2.5 overflow-y-auto pr-1">
                {aggregatedFtCategories.map((item) => {
                  const cat = item.category;
                  const meta = bcmrByCategory[cat];
                  const disp = formatTokenDisplay(item.totalFt, meta);
                  const decimals = disp.isResolved ? disp.decimals : 0;
                  const checked = Object.prototype.hasOwnProperty.call(selectedFtAmounts, cat);
                  const inputVal = checked ? selectedFtAmounts[cat] : "";
                  const parsed = checked ? ftParseSummary.byCat[cat] : undefined;
                  const displayName = meta?.name || truncateMiddle(cat, 10, 8);
                  const isPartial =
                    checked &&
                    parsed &&
                    !parsed.error &&
                    parsed.rawAmount !== null &&
                    parsed.remainingRaw > 0n;

                  return (
                    <div
                      key={`ft:${cat}`}
                      className={`rounded-xl border p-3 text-sm transition ${
                        checked
                          ? "border-[#C9A87C] bg-[#FBF3E7]/85"
                          : "border-[#E3DDD2] bg-[#F7F5F0] hover:border-[#C8C0B2]"
                      }`}
                    >
                      <label className="flex cursor-pointer items-center justify-between gap-3">
                        <div className="flex min-w-0 items-center gap-3">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleFtCategory(cat, item.totalFt, decimals)}
                            className="h-4 w-4 shrink-0 accent-[#8A5A2B]"
                          />
                          <TokenIcon meta={meta} category={cat} size={28} />
                          <div className="min-w-0">
                            <div className="flex items-center gap-1.5">
                              <span className="truncate font-semibold text-[#17202A]">
                                {displayName}
                              </span>
                              {meta?.symbol && meta.symbol !== displayName && (
                                <span className="shrink-0 rounded bg-[#EFECE4] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#52606D]">
                                  {meta.symbol}
                                </span>
                              )}
                            </div>
                            <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-[#52606D]">
                              <span className="tabular-nums font-mono font-medium text-[#1B6B4F]">
                                {disp.formatted} {disp.symbol}
                              </span>
                              {item.utxoCount > 1 && (
                                <span className="text-[11px] text-[#6B7280]">
                                  {checked
                                    ? `(${item.utxoCount} UTXOs consolidated into 1 vault UTXO)`
                                    : `(${item.utxoCount} UTXOs)`}
                                </span>
                              )}
                            </div>
                          </div>
                        </div>
                        <span className="shrink-0 text-[11px] font-medium text-[#6B7280]">
                          {checked ? "Selected" : "Available"}
                        </span>
                      </label>

                      {checked && (
                        <div className="mt-3 border-t border-[#E7D3B3]/70 pt-2.5">
                          <div className="flex items-center gap-2">
                            <div className="flex min-w-0 flex-1 items-center rounded-lg border border-[#D6CFC2] bg-white focus-within:border-[#8A5A2B] focus-within:ring-2 focus-within:ring-[#8A5A2B]/15">
                              <input
                                type="text"
                                inputMode={decimals > 0 ? "decimal" : "numeric"}
                                value={inputVal}
                                onChange={(e) => handleFtAmountChange(cat, e.target.value)}
                                placeholder={decimals > 0 ? "0.00" : "0"}
                                aria-label={`Deposit amount for ${displayName}`}
                                className="min-w-0 flex-1 bg-transparent px-3 py-2 font-mono text-sm text-[#17202A] focus:outline-none"
                              />
                              <span className="max-w-[7.5rem] shrink-0 truncate pr-2.5 font-mono text-xs font-medium text-[#6B7280]">
                                {disp.symbol}
                              </span>
                            </div>
                            <button
                              type="button"
                              onClick={() => handleFtMax(cat, item.totalFt, decimals)}
                              title={`Deposit full balance (${disp.formatted} ${disp.symbol})`}
                              className={`shrink-0 rounded-lg border px-3 py-2 text-xs font-semibold transition ${
                                parsed?.isAtMax
                                  ? "border-[#8A5A2B] bg-[#8A5A2B] text-white"
                                  : "border-[#D6CFC2] bg-white text-[#52606D] hover:border-[#8A5A2B] hover:text-[#17202A]"
                              }`}
                            >
                              Max
                            </button>
                          </div>

                          {parsed?.error ? (
                            <p className="mt-1.5 text-xs font-medium text-[#9B2226]">
                              {parsed.error}
                            </p>
                          ) : isPartial && parsed ? (
                            <p className="mt-1.5 text-[11px] text-[#52606D]">
                              Partial deposit - remaining{" "}
                              <span className="font-mono font-medium text-[#17202A]">
                                {formatTokenAmount(parsed.remainingRaw, decimals)} {disp.symbol}
                              </span>{" "}
                              returns to your wallet as change.
                            </p>
                          ) : null}
                        </div>
                      )}
                    </div>
                  );
                })}

                {walletNftUtxos.length > 0 && (
                  <div className="space-y-2 pt-1">
                    {aggregatedFtCategories.length > 0 && (
                      <div className="px-0.5 text-[11px] font-semibold uppercase tracking-wide text-[#6B7280]">
                        NFTs
                      </div>
                    )}
                    {walletNftUtxos.map((u) => {
                      const key = `${u.tx_hash}:${u.tx_pos}`;
                      const td = u.token_data!;
                      const cat = td.category.trim().toLowerCase();
                      const meta = bcmrByCategory[cat];
                      const comm = (td.nft?.commitment || "").toLowerCase();
                      const nftMeta = td.nft ? meta?.nfts[comm] : undefined;
                      const checked = selectedNftKeys.has(key);
                      const ascii = td.nft?.commitment ? hexToAsciiPreview(td.nft.commitment) : null;
                      const hasCoLocatedFt = BigInt(td.amount || "0") > 0n;
                      return (
                        <label
                          key={`nft:${key}`}
                          className={`flex cursor-pointer items-center justify-between gap-3 rounded-xl border p-3 text-sm transition ${
                            checked
                              ? "border-[#C9A87C] bg-[#FBF3E7]/85"
                              : "border-[#E3DDD2] bg-[#F7F5F0] hover:border-[#C8C0B2]"
                          }`}
                        >
                          <div className="flex min-w-0 items-center gap-3">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => toggleNftKey(key)}
                              className="h-4 w-4 shrink-0 accent-[#8A5A2B]"
                            />
                            <TokenIcon
                              meta={meta}
                              category={cat}
                              nftCommitment={comm}
                              size={26}
                            />
                            <div className="min-w-0">
                              <div className="truncate font-semibold text-[#17202A]">
                                {nftMeta?.name || meta?.name || truncateMiddle(td.category, 10, 8)}
                              </div>
                              <div className="mt-0.5 flex flex-wrap items-center gap-2 text-xs text-[#52606D]">
                                <span className="font-mono font-medium text-[#8A5A2B]">
                                  {td.nft!.capability} NFT{ascii ? ` "${ascii}"` : ""}
                                </span>
                                {hasCoLocatedFt && (
                                  <span className="text-[11px] text-[#6B7280]">
                                    (co-located FT managed above)
                                  </span>
                                )}
                              </div>
                            </div>
                          </div>
                          <span className="tabular-nums shrink-0 font-mono text-xs text-[#52606D]">
                            {u.value.toLocaleString()} sat
                          </span>
                        </label>
                      );
                    })}
                  </div>
                )}
              </div>

              {walletTokenChangeOutputsCount > 0 && (
                <p className="mt-2 text-[11px] text-[#52606D]">
                  Includes {walletTokenChangeOutputsCount} automatic token change output
                  {walletTokenChangeOutputsCount === 1 ? "" : "s"} returning unselected balances to
                  your wallet.
                </p>
              )}
            </div>
          )}

          {projectedVaultUtxoCount > 1 && (
            <div
              className={`flex items-start gap-2.5 rounded-xl border px-3.5 py-2.5 text-xs leading-relaxed ${
                projectedVaultUtxoCount > maxSingleTxSweepUtxos
                  ? "border-[#F3D6A4] bg-[#FEF5E4] text-[#6D3B06]"
                  : "border-[#DFD8CB] bg-[#F7F5F0] text-[#52606D]"
              }`}
            >
              {projectedVaultUtxoCount > maxSingleTxSweepUtxos ? (
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#B86E14]" />
              ) : (
                <Info className="mt-0.5 h-4 w-4 shrink-0 text-[#1D4E6B]" />
              )}
              <div className="min-w-0 flex-1 space-y-1.5">
                <button
                  type="button"
                  onClick={() => setShowUtxoDetails((v) => !v)}
                  aria-expanded={showUtxoDetails}
                  className="cursor-pointer text-left font-semibold text-[#17202A] underline decoration-[#52606D]/70 decoration-dashed underline-offset-4 transition hover:text-[#1D4E6B] hover:decoration-[#1D4E6B]"
                >
                  Vault will hold {projectedVaultUtxoCount} UTXOs at one address
                </button>
                {showUtxoDetails && (
                  <div className="space-y-1">
                    <p>
                      ({effectiveVaultUtxoCount > 0 ? `${effectiveVaultUtxoCount} existing + ` : ""}
                      {outgoingVaultOutputsCount} new). Each distinct CashToken category or NFT
                      creates a separate UTXO (same-category fungible tokens are consolidated into 1
                      UTXO).
                    </p>
                    <p>
                      For optimal single-transaction atomic sweeps, keep at most{" "}
                      <strong>{recommendedSingleTxCap} UTXOs</strong> per SLH-DSA/FN-DSA vault so
                      everything fits in one 100 KB transaction
                      {projectedVaultUtxoCount > maxSingleTxSweepUtxos
                        ? ` (above ${maxSingleTxSweepUtxos} UTXOs, Withdraw will split into a pre-signed multi-TX rapid-burst sweep)`
                        : ""}
                      .{" "}
                      {vault.version === "hybrid" || vault.version === "hybrid-v4"
                        ? "Reusing this address is safe: normal spends never reveal the hidden Q-Day escape key (pq_pk_2)."
                        : "Tip: use + Add Vault for separate vault addresses if you want strict per-asset P2SH hash-hiding."}
                    </p>
                  </div>
                )}
              </div>
            </div>
          )}

          {depositValidationError && (
            <p className="text-xs font-medium text-[#8F4F0A]">{depositValidationError}</p>
          )}

          <button
            type="button"
            disabled={depositing || walletNetworkMismatch || Boolean(depositValidationError)}
            onClick={handleWalletDeposit}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#1D4E6B] px-5 py-3.5 text-base font-semibold text-white transition hover:bg-[#163C54] disabled:opacity-55"
          >
            <ArrowDownToLine className="h-5 w-5" />
            {walletNetworkMismatch
              ? `Reconnect Wallet on ${netCfg.shortName}`
              : depositing
                ? "Approve in Wallet…"
                : "Deposit"}
          </button>

          {lastTxid && (
            <div className="flex items-center justify-between rounded-xl border border-[#BCE0CF] bg-[#E7F4EE] px-4 py-3 text-sm">
              <span className="font-semibold text-[#1B6B4F]">Deposit broadcasted</span>
              <a
                href={explorerTxUrl(network, lastTxid, explorerId)}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 font-mono text-xs font-medium text-[#17202A] hover:underline"
              >
                {truncateMiddle(lastTxid, 12, 8)}
                <ExternalLink className="h-3.5 w-3.5" />
              </a>
            </div>
          )}

          {error && (
            <div className="rounded-xl border border-[#F2B8B5] bg-[#FDECEC] p-3.5 text-sm text-[#9B2226]">
              {error}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
