"use client";

import React, { useCallback, useEffect, useMemo, useReducer, useRef, useState } from "react";
import Link from "next/link";
import { ShieldCheck } from "lucide-react";
import { toast } from "sonner";
import type { Unsubscribe } from "@rpckit/core";
import { AmbientVaultBackdrop } from "./BrandMark";
import { TopBar } from "./TopBar";
import { NodeSettingsDrawer } from "./NodeSettingsDrawer";
import { type TokenHoldingSummary, VaultHeaderCard } from "./VaultHeaderCard";
import { ActivityTab } from "./ActivityTab";
import { AddVaultModal, isSchemeCreationAllowed } from "./AddVaultModal";
import { BackupModal } from "./BackupModal";
import { BroadcastTxModal } from "./BroadcastTxModal";
import { DonateFooterLine } from "./DonateModal";
import { WalletConnectModal } from "./WalletConnectModal";
import { VaultUnlockPanel } from "./VaultUnlockPanel";
import { DepositTab } from "./DepositTab";
import { WithdrawTab } from "./WithdrawTab";
import {
  type SignTransactionOptions,
  purgeWalletConnectStorage,
  useWallet,
} from "@/contexts/WalletContext";
import {
  BCH_NETWORKS,
  type BchNetworkId,
  resolveExplorer,
  saveExplorerId,
} from "@/lib/network/config";
import { useActiveExplorerId } from "@/lib/network/use-explorer";
import {
  type DecodedVaultTxSummary,
  FULCRUM_CLUSTER_SENTINEL,
  type FulcrumHistoryItem,
  type FulcrumUtxo,
  broadcastRawTransaction,
  fetchBlockTip,
  fetchDecodedInputScriptSigs,
  fetchDecodedVaultHistory,
  fetchScripthashHistory,
  fetchScripthashUtxos,
  getFulcrumClusterInfo,
  getFulcrumTransportForConfig,
  parseFulcrumUrls,
  resolveFulcrumSelection,
  subscribeBlockHeaders,
  verifyServerGenesisHash,
} from "@/lib/network/fulcrum";
import { decodeAddress, lockingScriptToElectrumScripthash } from "@/lib/bch/cashaddr";
import { isSafePublicMediaHost, resolveBcmrForUtxos } from "@/lib/bch/bcmr";
import {
  type AnyEncryptedVaultBackup,
  type CachedPublicVault,
  type CustomLegInput,
  type EncryptedVaultBundleV1,
  type PqLegKind,
  VAULT_PROFILE_META,
  type VaultLockingType,
  type VaultProfileId,
  type VaultRecord,
  describeVaultSpecBadge,
  rehydrateCachedPublicVault,
  specUsesLattice,
  toCachedPublicVault,
} from "@/lib/vault/public";
import {
  type LmsLegTrackerState,
  applyLmsFloorAtomic,
  buildLmsTrackerStates,
  collectLmsHighWaterMark,
  scanLmsMaxQFromDecodedInputs,
} from "@/lib/vault/lms-state";
import {
  type VaultActivityEvent,
  clearAllActivityEvents,
  loadActivityEvents,
  saveActivityEvents,
} from "@/lib/vault/activity";
import {
  type ActiveSessionMeta,
  createInitialVaultSessionState,
  hasWalletAnchoredSession,
  mergeVaultLists,
  resolveEffectiveView,
  vaultSessionReducer,
} from "@/lib/vault/session-state";
import { getVaultWorker } from "@/lib/vault/worker-client";
import { formatSatsToBch, truncateMiddle } from "@/lib/format";

const PUBLIC_CACHE_KEY = "sphincs_vault_public_cache_v1";
const BCMR_PREFS_KEY = "sphincsvault_bcmr_prefs_v1";
const AUTO_LOCK_PREF_KEY = "pqvault_autolock_min_v1";
const DEFAULT_AUTO_LOCK_MIN = 15;
const DISCOVERY_GAP_LIMIT = 10;

export { isSchemeCreationAllowed };

function sortHistoryNewestFirst(items: FulcrumHistoryItem[]): FulcrumHistoryItem[] {
  return [...items].sort((a, b) => {
    if (a.height <= 0 && b.height > 0) return -1;
    if (b.height <= 0 && a.height > 0) return 1;
    return b.height - a.height;
  });
}

function loadAutoLockMinutes(): number {
  if (typeof window === "undefined") return DEFAULT_AUTO_LOCK_MIN;
  try {
    const raw = localStorage.getItem(AUTO_LOCK_PREF_KEY);
    if (raw === null) return DEFAULT_AUTO_LOCK_MIN;
    const n = Number(raw);
    return Number.isInteger(n) && n >= 0 && n <= 240 ? n : DEFAULT_AUTO_LOCK_MIN;
  } catch {
    return DEFAULT_AUTO_LOCK_MIN;
  }
}

function saveAutoLockMinutes(mins: number): void {
  if (typeof window === "undefined") return;
  try {
    localStorage.setItem(AUTO_LOCK_PREF_KEY, String(mins));
  } catch {
    // ignore storage errors
  }
}
const MAX_DISCOVERY_INDEX = 256;
const STANDARD_DISCOVERY_TARGETS: Array<{
  profile: VaultProfileId;
  customLegs?: CustomLegInput[];
}> = [
  { profile: "hybrid" },
  { profile: "hybrid-v4" },
  { profile: "hybrid-v4-b" },
  { profile: "pure-v4-c" },
  {
    profile: "hybrid-escape",
    customLegs: [{ kind: "secp256k1" }, { kind: "lms-m32-h5" }, { kind: "slhdsa-128s" }],
  },
  {
    profile: "hybrid-escape",
    customLegs: [{ kind: "secp256k1" }, { kind: "fndsa-512" }, { kind: "slhdsa-128s" }],
  },
  {
    profile: "hybrid-escape",
    customLegs: [{ kind: "secp256k1" }, { kind: "lms-m32-h5" }, { kind: "lms-m32-h5" }],
  },
  { profile: "v2-cashtokens" },
  { profile: "lms-pure" },
  { profile: "fndsa-pure" },
  // Legacy / backwards-compatible seed recovery profiles
  {
    profile: "hybrid-escape",
    customLegs: [{ kind: "secp256k1" }, { kind: "slhdsa-128s" }, { kind: "slhdsa-128s" }],
  },
  { profile: "shrincs-dual" },
  { profile: "lms-hybrid" },
  { profile: "fndsa-hybrid" },
];

interface BcmrPrefs {
  enabled: boolean;
  customUrls?: Partial<Record<BchNetworkId, string>>;
}

function loadBcmrPrefs(): BcmrPrefs {
  if (typeof window === "undefined") return { enabled: true };
  try {
    const raw = localStorage.getItem(BCMR_PREFS_KEY);
    if (!raw) return { enabled: true };
    const parsed = JSON.parse(raw) as Partial<BcmrPrefs>;
    return {
      enabled: typeof parsed.enabled === "boolean" ? parsed.enabled : true,
      customUrls:
        parsed.customUrls && typeof parsed.customUrls === "object"
          ? parsed.customUrls
          : undefined,
    };
  } catch {
    return { enabled: true };
  }
}

function saveBcmrPrefs(prefs: BcmrPrefs): void {
  if (typeof window === "undefined") return;
  try {
    localStorage.setItem(BCMR_PREFS_KEY, JSON.stringify(prefs));
  } catch {
    // ignore quota errors
  }
}

function isSupportedVaultProfile(v: unknown): v is VaultProfileId {
  return typeof v === "string" && Object.prototype.hasOwnProperty.call(VAULT_PROFILE_META, v);
}

function loadCachedPublicVaults(network: BchNetworkId): VaultRecord[] {
  if (typeof window === "undefined") return [];
  try {
    const raw = localStorage.getItem(PUBLIC_CACHE_KEY);
    if (!raw) return [];
    const all = JSON.parse(raw) as Array<CachedPublicVault & { version?: string }>;
    if (!Array.isArray(all)) return [];
    const out: VaultRecord[] = [];
    for (const c of all) {
      if (!c || c.network !== network || !isSupportedVaultProfile(c.version)) continue;
      try {
        out.push(rehydrateCachedPublicVault(c));
      } catch {
        // skip corrupted or incompatible legacy entry
      }
    }
    return out;
  } catch {
    return [];
  }
}

function saveCachedPublicVaults(nextVaults: VaultRecord[], network: BchNetworkId): void {
  if (typeof window === "undefined") return;
  try {
    const raw = localStorage.getItem(PUBLIC_CACHE_KEY);
    const existing: Array<CachedPublicVault & { version?: string }> = raw ? JSON.parse(raw) : [];
    const others = Array.isArray(existing)
      ? existing.filter((v) => v && v.network !== network && isSupportedVaultProfile(v.version))
      : [];
    localStorage.setItem(
      PUBLIC_CACHE_KEY,
      JSON.stringify([...others, ...nextVaults.map(toCachedPublicVault)])
    );
  } catch {
    // ignore quota errors
  }
}

function clearAllCachedPublicVaults(): void {
  if (typeof window === "undefined") return;
  try {
    localStorage.removeItem(PUBLIC_CACHE_KEY);
  } catch {
    // ignore storage errors
  }
}

export function SphincsVaultApp() {
  const {
    network,
    setNetwork,
    connected,
    address: walletAddress,
    walletNetworkMismatch,
    walletName,
    connectorKind,
    disconnect,
    signTransaction,
  } = useWallet();

  const netCfg = BCH_NETWORKS[network];
  const explorerId = useActiveExplorerId(network);
  const [state, dispatch] = useReducer(vaultSessionReducer, network, createInitialVaultSessionState);

  // Node & Modal UI state (defaults to @rpckit/cluster m-of-n quorum mode)
  const [fulcrumUrl, setFulcrumUrl] = useState(FULCRUM_CLUSTER_SENTINEL);
  const [bcmrPrefsNetwork, setBcmrPrefsNetwork] = useState<BchNetworkId | null>(null);
  const [bcmrEnabled, setBcmrEnabled] = useState(true);
  const [bcmrIndexerUrl, setBcmrIndexerUrl] = useState(netCfg.bcmrIndexerUrl);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [customServerInput, setCustomServerInput] = useState("");
  const [customBcmrInput, setCustomBcmrInput] = useState(netCfg.bcmrIndexerUrl);
  const [wsStatus, setWsStatus] = useState<"connecting" | "connected" | "error">("connecting");
  const [connectModalOpen, setConnectModalOpen] = useState(false);
  const [backupModalOpen, setBackupModalOpen] = useState(false);
  const [addVaultModalOpen, setAddVaultModalOpen] = useState(false);
  const [broadcastModalOpen, setBroadcastModalOpen] = useState(false);
  const [broadcastInitialRaw, setBroadcastInitialRaw] = useState<string | undefined>(undefined);
  const [autoLockMinutes, setAutoLockMinutes] = useState<number>(DEFAULT_AUTO_LOCK_MIN);
  const [prefillSweep, setPrefillSweep] = useState<{
    recipientAddress: string;
    label: string;
    nonce: number;
  } | null>(null);
  const [decodedHistoryByVaultId, setDecodedHistoryByVaultId] = useState<
    Record<string, Record<string, DecodedVaultTxSummary>>
  >({});
  const [isDecodingHistory, setIsDecodingHistory] = useState(false);
  const [exportingBackup, setExportingBackup] = useState(false);

  useEffect(() => {
    setAutoLockMinutes(loadAutoLockMinutes());
  }, []);

  // Refs synced synchronously for async handlers & stale-response guards
  const stateRef = useRef(state);
  stateRef.current = state;
  const sessionGenRef = useRef(state.sessionGen);
  sessionGenRef.current = state.sessionGen;
  const fulcrumUrlRef = useRef(fulcrumUrl);
  fulcrumUrlRef.current = fulcrumUrl;
  const networkRef = useRef<BchNetworkId>(network);
  networkRef.current = network;
  const wsStatusRef = useRef(wsStatus);
  wsStatusRef.current = wsStatus;
  const lastActivityAtRef = useRef<number>(Date.now());
  const initialSyncedIdsRef = useRef<Set<string>>(new Set());

  const prevConnectedRef = useRef(connected);
  const prevWalletAddressRef = useRef<string | null>(walletAddress);
  const ignoreNextExternalDisconnectRef = useRef(false);
  const refreshTimersRef = useRef<Array<ReturnType<typeof setTimeout>>>([]);
  const hydratedNetworkRef = useRef<BchNetworkId | null>(null);

  const clearRefreshTimers = useCallback(() => {
    for (const t of refreshTimersRef.current) clearTimeout(t);
    refreshTimersRef.current = [];
  }, []);

  useEffect(() => () => clearRefreshTimers(), [clearRefreshTimers]);

  // ─── Full Clean Sign Out (instant, deterministic, never leaves stale vaults or storage) ───
  const handleSignOut = useCallback(
    (opts?: { disconnectWallet?: boolean; reason?: string; silent?: boolean }) => {
      const shouldDisconnect = opts?.disconnectWallet ?? true;
      clearRefreshTimers();
      sessionGenRef.current += 1;
      initialSyncedIdsRef.current.clear();

      setSettingsOpen(false);
      setConnectModalOpen(false);
      setBackupModalOpen(false);
      setAddVaultModalOpen(false);
      setBroadcastModalOpen(false);
      setPrefillSweep(null);
      setDecodedHistoryByVaultId({});
      setExportingBackup(false);

      clearAllCachedPublicVaults();
      clearAllActivityEvents();
      purgeWalletConnectStorage();
      dispatch({ type: "SIGN_OUT" });

      void getVaultWorker().lockAll();

      if (shouldDisconnect && connected) {
        ignoreNextExternalDisconnectRef.current = true;
        void disconnect();
      }

      if (!opts?.silent) {
        toast.info(opts?.reason ?? "Signed out - keys wiped from RAM");
      }
    },
    [clearRefreshTimers, connected, disconnect]
  );

  // Soft lock: wipes all secrets from worker RAM while keeping vaults visible as watch-only
  const handleLockKeys = useCallback((reason?: string) => {
    setBackupModalOpen(false);
    setAddVaultModalOpen(false);
    setPrefillSweep(null);
    dispatch({ type: "LOCK_SECRETS" });
    void getVaultWorker().lockAll();
    toast.info(reason ?? "Vault keys locked (watch-only mode) - secrets wiped from RAM");
  }, []);

  // Wipe signing secrets from worker RAM on pagehide (unload/navigation/bfcache)
  // and ensure bfcache-restored pages (pageshow.persisted) reflect locked UI state.
  useEffect(() => {
    if (typeof window === "undefined") return;
    const handlePageHide = () => {
      void getVaultWorker().lockAll();
      if (
        stateRef.current.masterSession !== null ||
        stateRef.current.vaults.some((v) => v.hasSecret) ||
        stateRef.current.pendingSkewUnlock !== null
      ) {
        setBackupModalOpen(false);
        setAddVaultModalOpen(false);
        setPrefillSweep(null);
        dispatch({ type: "LOCK_SECRETS" });
      }
    };
    const handlePageShow = (ev: PageTransitionEvent) => {
      if (ev.persisted) {
        void getVaultWorker().lockAll();
        setBackupModalOpen(false);
        setAddVaultModalOpen(false);
        setPrefillSweep(null);
        dispatch({ type: "LOCK_SECRETS" });
      }
    };
    window.addEventListener("pagehide", handlePageHide);
    window.addEventListener("pageshow", handlePageShow);
    return () => {
      window.removeEventListener("pagehide", handlePageHide);
      window.removeEventListener("pageshow", handlePageShow);
    };
  }, []);

  // Sleep-resilient inactivity auto-lock timer when any vault or session holds unlocked signing secrets
  const hasAnyUnlockedVault =
    Boolean(state.masterSession) || state.vaults.some((v) => v.hasSecret);
  useEffect(() => {
    if (!hasAnyUnlockedVault || autoLockMinutes <= 0) return;
    const timeoutMs = autoLockMinutes * 60_000;
    lastActivityAtRef.current = Date.now();
    let locked = false;
    let timer: ReturnType<typeof setTimeout> | null = null;

    const triggerAutoLock = () => {
      if (locked) return;
      locked = true;
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      handleLockKeys(
        `Session auto-locked after ${autoLockMinutes} min idle - keys wiped from RAM`
      );
    };

    const scheduleRemaining = () => {
      if (locked) return;
      const elapsed = Date.now() - lastActivityAtRef.current;
      if (elapsed >= timeoutMs) {
        triggerAutoLock();
        return;
      }
      if (timer !== null) clearTimeout(timer);
      timer = setTimeout(() => {
        if (Date.now() - lastActivityAtRef.current >= timeoutMs) {
          triggerAutoLock();
        } else {
          scheduleRemaining();
        }
      }, Math.max(1000, timeoutMs - elapsed));
    };

    const onUserActivity = () => {
      if (locked) return;
      if (Date.now() - lastActivityAtRef.current >= timeoutMs) {
        triggerAutoLock();
        return;
      }
      lastActivityAtRef.current = Date.now();
      scheduleRemaining();
    };

    const checkExpired = () => {
      if (locked) return;
      if (Date.now() - lastActivityAtRef.current >= timeoutMs) {
        triggerAutoLock();
      }
    };

    const onVisibilityChange = () => {
      if (document.visibilityState === "visible") {
        checkExpired();
      }
    };

    scheduleRemaining();
    const heartbeat = setInterval(checkExpired, 15_000);
    const events: Array<keyof WindowEventMap> = ["pointerdown", "keydown", "touchstart"];
    for (const ev of events) window.addEventListener(ev, onUserActivity, { passive: true });
    window.addEventListener("focus", checkExpired);
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => {
      if (timer !== null) clearTimeout(timer);
      clearInterval(heartbeat);
      for (const ev of events) window.removeEventListener(ev, onUserActivity);
      window.removeEventListener("focus", checkExpired);
      document.removeEventListener("visibilitychange", onVisibilityChange);
    };
  }, [hasAnyUnlockedVault, autoLockMinutes, handleLockKeys]);

  const handleRenameVault = useCallback(
    (vaultId: string, nextLabel: string) => {
      const clean = nextLabel.trim().slice(0, 64);
      if (!clean) return;
      dispatch({ type: "RENAME_VAULT", vaultId, label: clean });
      const updated = stateRef.current.vaults.map((v) =>
        v.id === vaultId ? { ...v, label: clean } : v
      );
      saveCachedPublicVaults(updated, networkRef.current);
      toast.success(`Renamed vault to "${clean}"`);
    },
    []
  );

  const handleRemoveVault = useCallback((vaultId: string) => {
    const target = stateRef.current.vaults.find((v) => v.id === vaultId);
    if (!target) return;
    void getVaultWorker().lockVault(vaultId);
    dispatch({ type: "REMOVE_VAULT", vaultId });
    const remaining = stateRef.current.vaults.filter((v) => v.id !== vaultId);
    saveCachedPublicVaults(remaining, networkRef.current);
    setDecodedHistoryByVaultId((prev) => {
      const copy = { ...prev };
      delete copy[vaultId];
      return copy;
    });
    toast.info(`Removed "${target.label}" from workspace`);
  }, []);

  // Top-navbar exit when on onboarding screen: still wipes any pending skew/worker state unconditionally
  const handleDisconnectWalletOnly = useCallback(() => {
    handleSignOut({
      disconnectWallet: true,
      reason: "Wallet disconnected",
    });
  }, [handleSignOut]);

  // React to external wallet disconnect (from Cashonize extension or WalletConnect mobile)
  // AND wallet account switches without any ref timing race.
  useEffect(() => {
    const wasConnected = prevConnectedRef.current;
    const prevAddr = prevWalletAddressRef.current;
    prevConnectedRef.current = connected;
    prevWalletAddressRef.current = walletAddress;

    if (wasConnected && !connected) {
      if (ignoreNextExternalDisconnectRef.current) {
        ignoreNextExternalDisconnectRef.current = false;
        return;
      }
      if (hasWalletAnchoredSession(stateRef.current)) {
        handleSignOut({
          disconnectWallet: false,
          reason: "Wallet disconnected - signed out",
        });
      } else {
        dispatch({ type: "CLEAR_WALLET_UTXOS" });
      }
      return;
    }

    if (connected && prevAddr && walletAddress && prevAddr !== walletAddress) {
      if (hasWalletAnchoredSession(stateRef.current)) {
        handleSignOut({
          disconnectWallet: false,
          reason: "Wallet account changed - signed out of previous vault",
        });
      }
    }
  }, [connected, walletAddress, handleSignOut]);

  const syncVaultsChainData = useCallback(async (targetVaults?: VaultRecord[]) => {
    const list = targetVaults ?? stateRef.current.vaults;
    if (list.length === 0) return;
    const reqGen = sessionGenRef.current;
    const reqNet = networkRef.current;
    const reqFulcrum = fulcrumUrlRef.current;
    dispatch({ type: "SET_SYNCING_VAULTS", sessionGen: reqGen, syncing: true });
    try {
      const transport = getFulcrumTransportForConfig(reqNet, reqFulcrum);
      const clusterInfo = getFulcrumClusterInfo(transport);
      const settled = await Promise.allSettled(
        list.map(async (v) => {
          const [utxos, hist] = await Promise.all([
            fetchScripthashUtxos(v.electrumScripthash, transport),
            fetchScripthashHistory(v.electrumScripthash, transport),
          ]);
          let lmsTracker: LmsLegTrackerState[] | undefined;
          if (v.lmsLegs.length > 0) {
            let chainMaxQByLeg: Record<number, number> = {};
            let chainScanned = true;
            if (hist.length > 0) {
              try {
                const scriptSigs = await fetchDecodedInputScriptSigs(
                  hist.map((h) => h.tx_hash),
                  transport
                );
                chainMaxQByLeg = scanLmsMaxQFromDecodedInputs({
                  redeemScriptHex: v.redeemScriptHex,
                  lmsLegs: v.lmsLegs,
                  unlockingBytecodes: scriptSigs,
                  branchFlagPushIndex: v.branchFlagPushIndex,
                });
              } catch {
                chainScanned = false;
              }
            }
            lmsTracker = buildLmsTrackerStates({
              vaultId: v.id,
              lmsLegs: v.lmsLegs,
              chainMaxQByLeg,
              chainScanned,
              quorumCount: clusterInfo.quorum,
              quorumTotal: clusterInfo.totalPeers,
            });
          }
          return { id: v.id, utxos, hist, lmsTracker };
        })
      );
      if (
        sessionGenRef.current !== reqGen ||
        networkRef.current !== reqNet ||
        fulcrumUrlRef.current !== reqFulcrum
      ) {
        return;
      }
      const nextUtxos: Record<string, FulcrumUtxo[]> = {};
      const nextHist: Record<string, FulcrumHistoryItem[]> = {};
      const nextLms: Record<string, LmsLegTrackerState[]> = {};
      let succeededCount = 0;
      for (const item of settled) {
        if (item.status !== "fulfilled") continue;
        const r = item.value;
        succeededCount += 1;
        nextUtxos[r.id] = r.utxos;
        nextHist[r.id] = sortHistoryNewestFirst(r.hist);
        if (r.lmsTracker) nextLms[r.id] = r.lmsTracker;
        initialSyncedIdsRef.current.add(`${reqNet}:${reqFulcrum}:${r.id}`);
      }
      if (succeededCount === 0) {
        setWsStatus("error");
        return;
      }
      dispatch({
        type: "APPLY_VAULT_CHAIN_DATA",
        sessionGen: reqGen,
        utxos: nextUtxos,
        history: nextHist,
      });
      if (Object.keys(nextLms).length > 0) {
        dispatch({
          type: "APPLY_LMS_STATE",
          sessionGen: reqGen,
          updates: nextLms,
        });
      }
      setWsStatus("connected");
    } catch {
      if (
        sessionGenRef.current === reqGen &&
        networkRef.current === reqNet &&
        fulcrumUrlRef.current === reqFulcrum
      ) {
        setWsStatus("error");
      }
    } finally {
      if (
        sessionGenRef.current === reqGen &&
        networkRef.current === reqNet &&
        fulcrumUrlRef.current === reqFulcrum
      ) {
        dispatch({ type: "SET_SYNCING_VAULTS", sessionGen: reqGen, syncing: false });
      }
    }
  }, []);

  // Hydrate cache on initial mount, and reset cleanly whenever network switches
  useEffect(() => {
    const prefs = loadBcmrPrefs();
    const savedCustomUrl = prefs.customUrls?.[network];
    const effectiveBcmrUrl =
      typeof savedCustomUrl === "string" && savedCustomUrl.startsWith("https://")
        ? savedCustomUrl
        : BCH_NETWORKS[network].bcmrIndexerUrl;

    setFulcrumUrl(FULCRUM_CLUSTER_SENTINEL);
    fulcrumUrlRef.current = FULCRUM_CLUSTER_SENTINEL;
    setCustomServerInput("");
    setBcmrEnabled(prefs.enabled);
    setBcmrIndexerUrl(effectiveBcmrUrl);
    setCustomBcmrInput(effectiveBcmrUrl);
    setBcmrPrefsNetwork(network);

    const cachedVaults = loadCachedPublicVaults(network);
    const cachedActivity = loadActivityEvents(network);

    if (hydratedNetworkRef.current === null || hydratedNetworkRef.current === network) {
      hydratedNetworkRef.current = network;
      dispatch({
        type: "HYDRATE_NETWORK_CACHE",
        network,
        cachedVaults,
        cachedActivity,
      });
      if (cachedVaults.length > 0 && wsStatusRef.current === "connected") {
        void syncVaultsChainData(cachedVaults);
      }
      return;
    }

    hydratedNetworkRef.current = network;
    clearRefreshTimers();
    sessionGenRef.current += 1;
    initialSyncedIdsRef.current.clear();
    void getVaultWorker().lockAll();
    dispatch({
      type: "SWITCH_NETWORK",
      network,
      cachedVaults,
      cachedActivity,
      preservePendingWatch: Boolean(stateRef.current.pendingWatchVault?.network === network),
    });
  }, [network, clearRefreshTimers, syncVaultsChainData]);

  // Ensure hydrated/restored vaults always receive their initial Fulcrum sync once connected,
  // eliminating any mount ordering race where `stateRef.current.vaults` was still empty.
  useEffect(() => {
    if (wsStatus !== "connected" || state.vaults.length === 0) return;
    const unsynced = state.vaults.filter(
      (v) =>
        v.network === network &&
        !initialSyncedIdsRef.current.has(`${network}:${fulcrumUrl}:${v.id}`) &&
        !(v.id in state.vaultHistoryById)
    );
    if (unsynced.length === 0) return;
    for (const v of unsynced) {
      initialSyncedIdsRef.current.add(`${network}:${fulcrumUrl}:${v.id}`);
    }
    void syncVaultsChainData(unsynced);
  }, [wsStatus, state.vaults, state.vaultHistoryById, network, fulcrumUrl, syncVaultsChainData]);

  // Compute a stable primitive lookup key of unique (category, commitment) pairs across wallet,
  // vault UTXOs, AND decoded historical transactions so CashTokens in past Activity also resolve via BCMR.
  const allTokenUtxosRef = useRef<FulcrumUtxo[]>([]);
  const tokenLookupKey = useMemo(() => {
    const all: FulcrumUtxo[] = [];
    const keys = new Set<string>();
    for (const u of state.walletUtxos) {
      if (u.token_data?.category) {
        all.push(u);
        const cat = u.token_data.category.trim().toLowerCase();
        const comm = u.token_data.nft ? (u.token_data.nft.commitment ?? "").trim().toLowerCase() : "-";
        keys.add(`${cat}:${comm}`);
      }
    }
    for (const list of Object.values(state.vaultUtxosById)) {
      for (const u of list) {
        if (u.token_data?.category) {
          all.push(u);
          const cat = u.token_data.category.trim().toLowerCase();
          const comm = u.token_data.nft ? (u.token_data.nft.commitment ?? "").trim().toLowerCase() : "-";
          keys.add(`${cat}:${comm}`);
        }
      }
    }
    for (const byTxid of Object.values(decodedHistoryByVaultId)) {
      for (const summary of Object.values(byTxid)) {
        for (const tf of summary.tokenFlows) {
          const cat = tf.category.trim().toLowerCase();
          if (!cat) continue;
          const hasNft = tf.nftInCount > 0 || tf.nftOutCount > 0;
          const comm = hasNft ? (tf.firstCommitment ?? "").trim().toLowerCase() : "-";
          const k = `${cat}:${comm}`;
          if (!keys.has(k)) {
            keys.add(k);
            all.push({
              height: summary.height,
              tx_hash: summary.txid,
              tx_pos: 0,
              value: 0,
              token_data: {
                category: cat,
                amount: "0",
                ...(hasNft
                  ? { nft: { capability: "none", commitment: tf.firstCommitment ?? "" } }
                  : {}),
              },
            });
          }
        }
      }
    }
    allTokenUtxosRef.current = all;
    return Array.from(keys).sort().join("|");
  }, [state.vaultUtxosById, state.walletUtxos, decodedHistoryByVaultId]);

  // Resolve CashTokens BCMR metadata for all active token UTXOs (streaming each category as it arrives)
  useEffect(() => {
    if (bcmrPrefsNetwork !== network || !bcmrEnabled || !tokenLookupKey) return;
    const allTokenUtxos = allTokenUtxosRef.current;
    if (allTokenUtxos.length === 0) return;

    const reqGen = state.sessionGen;
    let cancelled = false;
    void resolveBcmrForUtxos(allTokenUtxos, network, stateRef.current.bcmrByCategory, {
      indexerUrl: bcmrIndexerUrl,
      onEntry: (cat, entry) => {
        if (!cancelled && sessionGenRef.current === reqGen) {
          dispatch({ type: "MERGE_BCMR", sessionGen: reqGen, updates: { [cat]: entry } });
        }
      },
    });
    return () => {
      cancelled = true;
    };
  }, [
    tokenLookupKey,
    state.sessionGen,
    network,
    bcmrPrefsNetwork,
    bcmrEnabled,
    bcmrIndexerUrl,
  ]);

  const appendActivityEvent = useCallback(
    (entry: Omit<VaultActivityEvent, "id" | "timestamp" | "network"> & { network?: BchNetworkId }) => {
      const targetNet = entry.network ?? networkRef.current;
      const ev: VaultActivityEvent = {
        ...entry,
        network: targetNet,
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        timestamp: Date.now(),
      };
      if (targetNet === networkRef.current) {
        const next = [ev, ...stateRef.current.activityEvents];
        saveActivityEvents(next, targetNet);
        dispatch({ type: "APPEND_ACTIVITY", event: ev });
      } else {
        const existing = loadActivityEvents(targetNet);
        saveActivityEvents([ev, ...existing], targetNet);
      }
    },
    []
  );

  const getTransport = useCallback(
    () => getFulcrumTransportForConfig(networkRef.current, fulcrumUrlRef.current),
    []
  );

  const syncWalletUtxos = useCallback(async () => {
    if (!walletAddress) {
      dispatch({ type: "CLEAR_WALLET_UTXOS" });
      return;
    }
    const reqGen = sessionGenRef.current;
    const reqNet = network;
    const reqFulcrum = fulcrumUrlRef.current;
    dispatch({ type: "SET_LOADING_WALLET_UTXOS", sessionGen: reqGen, loading: true });
    try {
      const decoded = decodeAddress(walletAddress, BCH_NETWORKS[reqNet].cashAddrPrefix, true);
      const sh = lockingScriptToElectrumScripthash(decoded.lockingScript);
      const utxos = await fetchScripthashUtxos(sh, getFulcrumTransportForConfig(reqNet, reqFulcrum));
      if (
        sessionGenRef.current !== reqGen ||
        networkRef.current !== reqNet ||
        fulcrumUrlRef.current !== reqFulcrum
      ) {
        return;
      }
      dispatch({ type: "SET_WALLET_UTXOS", sessionGen: reqGen, utxos });
    } catch {
      if (sessionGenRef.current === reqGen && networkRef.current === reqNet) {
        dispatch({ type: "SET_WALLET_UTXOS", sessionGen: reqGen, utxos: [] });
      }
    } finally {
      if (sessionGenRef.current === reqGen && networkRef.current === reqNet) {
        dispatch({ type: "SET_LOADING_WALLET_UTXOS", sessionGen: reqGen, loading: false });
      }
    }
  }, [walletAddress, network]);

  const schedulePostTxRefresh = useCallback(() => {
    clearRefreshTimers();
    const run = () => {
      void syncVaultsChainData();
      void syncWalletUtxos();
    };
    refreshTimersRef.current = [setTimeout(run, 1200), setTimeout(run, 4000)];
  }, [clearRefreshTimers, syncVaultsChainData, syncWalletUtxos]);

  // Subscribe to Fulcrum block headers for live balance updates
  useEffect(() => {
    let active = true;
    let unsub: Unsubscribe | null = null;
    setWsStatus("connecting");

    void (async () => {
      try {
        const transport = getFulcrumTransportForConfig(network, fulcrumUrl);
        await verifyServerGenesisHash(network, transport);
        await fetchBlockTip(transport);
        if (!active) return;
        setWsStatus("connected");
        void syncVaultsChainData();
        void syncWalletUtxos();
        const maybeUnsub = await subscribeBlockHeaders(() => {
          void syncVaultsChainData();
          void syncWalletUtxos();
        }, transport);
        if (!active) {
          void maybeUnsub().catch(() => undefined);
          return;
        }
        unsub = maybeUnsub;
      } catch (e) {
        if (active) {
          setWsStatus("error");
          if (e instanceof Error && e.message.includes("Wrong blockchain")) {
            toast.error(e.message);
          }
        }
      }
    })();

    return () => {
      active = false;
      void unsub?.().catch(() => undefined);
    };
  }, [network, fulcrumUrl, syncVaultsChainData, syncWalletUtxos]);

  // Complete a cross-network Watch-Only load (e.g. clicking "View Live Mainnet Proof" from Chipnet)
  useEffect(() => {
    const target = state.pendingWatchVault;
    if (!target || target.network !== network) return;
    if (
      fulcrumUrl !== FULCRUM_CLUSTER_SENTINEL &&
      !BCH_NETWORKS[network].fulcrumServers.some((s) => s.url === fulcrumUrl)
    ) {
      return;
    }

    const gen = sessionGenRef.current;
    dispatch({ type: "SET_PENDING_WATCH_VAULT", vault: null });
    const merged = mergeVaultLists(stateRef.current.vaults, [target], network);
    saveCachedPublicVaults(merged, network);
    dispatch({
      type: "MERGE_VAULTS",
      sessionGen: gen,
      incoming: [target],
      selectFirst: true,
      openWorkspace: true,
    });
    void syncVaultsChainData([target]);
    toast.success(`Loaded ${target.label} on ${BCH_NETWORKS[network].shortName}`);
  }, [state.pendingWatchVault, network, fulcrumUrl, syncVaultsChainData]);

  // ─── Deterministic Gap-Limit Discovery & Skew Guard ───
  const runGapLimitDiscovery = useCallback(
    async (
      session: ActiveSessionMeta,
      initialBatch: VaultRecord[],
      gen: number,
      profile: VaultProfileId,
      customLegs?: CustomLegInput[],
      lockingType?: VaultLockingType
    ) => {
      const transport = getTransport();
      const discovered: VaultRecord[] = [];
      let batch = initialBatch;
      let nextStart = initialBatch.length;
      let consecutiveUnused = 0;
      const utxoMap: Record<string, FulcrumUtxo[]> = {};
      const histMap: Record<string, FulcrumHistoryItem[]> = {};

      while (true) {
        if (sessionGenRef.current !== gen) {
          void getVaultWorker().lockAll();
          return null;
        }
        dispatch({
          type: "SET_DERIVE_PROGRESS",
          sessionGen: gen,
          progress: {
            stage: `Scanning vaults #${batch[0].index}–#${batch[batch.length - 1].index}…`,
            fraction: 0.85,
          },
        });

        const checks = await Promise.all(
          batch.map(async (v) => {
            const [utxos, hist] = await Promise.all([
              fetchScripthashUtxos(v.electrumScripthash, transport),
              fetchScripthashHistory(v.electrumScripthash, transport),
            ]);
            return { v, utxos, hist };
          })
        );

        if (sessionGenRef.current !== gen) {
          void getVaultWorker().lockAll();
          return null;
        }

        for (const { v, utxos, hist } of checks) {
          utxoMap[v.id] = utxos;
          histMap[v.id] = sortHistoryNewestFirst(hist);
          discovered.push(v);
          if (utxos.length > 0 || hist.length > 0) consecutiveUnused = 0;
          else consecutiveUnused++;
        }

        if (consecutiveUnused >= DISCOVERY_GAP_LIMIT || nextStart >= MAX_DISCOVERY_INDEX) break;

        batch = await getVaultWorker().deriveBatch({
          network: session.network,
          version: profile,
          lockingType,
          customLegs,
          startIndex: nextStart,
          count: DISCOVERY_GAP_LIMIT,
          onProgress: (p) => {
            dispatch({ type: "SET_DERIVE_PROGRESS", sessionGen: gen, progress: p });
          },
        });
        if (sessionGenRef.current !== gen) {
          void getVaultWorker().lockAll();
          return null;
        }
        nextStart += batch.length;
      }

      let lastUsedIdx = -1;
      for (let i = 0; i < discovered.length; i++) {
        const v = discovered[i];
        if ((utxoMap[v.id]?.length ?? 0) > 0 || (histMap[v.id]?.length ?? 0) > 0) {
          lastUsedIdx = i;
        }
      }
      const kept = discovered.slice(0, Math.max(1, lastUsedIdx + 2));

      if (sessionGenRef.current !== gen) {
        void getVaultWorker().lockAll();
        return null;
      }

      const totalBalanceSat = kept.reduce(
        (sum, v) => sum + (utxoMap[v.id] ?? []).reduce((s, u) => s + BigInt(u.value), 0n),
        0n
      );
      const totalTxCount = kept.reduce((sum, v) => sum + (histMap[v.id]?.length ?? 0), 0);

      return { kept, usedCount: lastUsedIdx + 1, utxoMap, histMap, totalBalanceSat, totalTxCount };
    },
    [getTransport]
  );

  // On general "Open Existing" seed recovery, also scan all other standard profiles (both P2SH32
  // and legacy P2SH20) so users NEVER miss funds stored under another scheme or format from the same seed!
  const expandMultiProfileDiscovery = useCallback(
    async (
      session: ActiveSessionMeta,
      primaryDisc: {
        kept: VaultRecord[];
        usedCount: number;
        utxoMap: Record<string, FulcrumUtxo[]>;
        histMap: Record<string, FulcrumHistoryItem[]>;
        totalBalanceSat: bigint;
        totalTxCount: number;
      },
      gen: number,
      primaryProfile: VaultProfileId,
      primaryLockingType: VaultLockingType,
      intent: "create" | "open"
    ) => {
      if (intent !== "open" || stateRef.current.unlockTargetVault) {
        return primaryDisc;
      }
      const extraFoundActive: VaultRecord[] = [];
      const extraUtxos = { ...primaryDisc.utxoMap };
      const extraHist = { ...primaryDisc.histMap };
      let extraBalance = primaryDisc.totalBalanceSat;
      let extraTxCount = primaryDisc.totalTxCount;
      let extraUsed = primaryDisc.usedCount;

      const scanTargets: Array<{
        profile: VaultProfileId;
        customLegs?: CustomLegInput[];
        lockingType: VaultLockingType;
      }> = [];
      for (const t of STANDARD_DISCOVERY_TARGETS) {
        if (!(t.profile === primaryProfile && !t.customLegs && primaryLockingType === "p2sh20")) {
          scanTargets.push({ ...t, lockingType: "p2sh20" });
        }
      }
      for (const t of STANDARD_DISCOVERY_TARGETS) {
        if (!(t.profile === primaryProfile && !t.customLegs && primaryLockingType === "p2sh32")) {
          scanTargets.push({ ...t, lockingType: "p2sh32" });
        }
      }

      for (const target of scanTargets) {
        if (sessionGenRef.current !== gen) return null;
        const otherInit = await getVaultWorker().deriveBatch({
          network: session.network,
          version: target.profile,
          lockingType: target.lockingType,
          customLegs: target.customLegs,
          startIndex: 0,
          count: DISCOVERY_GAP_LIMIT,
        });
        const otherDisc = await runGapLimitDiscovery(
          session,
          otherInit,
          gen,
          target.profile,
          target.customLegs,
          target.lockingType
        );
        if (!otherDisc) return null;
        for (const v of otherDisc.kept) {
          const hasActivity =
            (otherDisc.utxoMap[v.id]?.length ?? 0) > 0 ||
            (otherDisc.histMap[v.id]?.length ?? 0) > 0;
          if (
            hasActivity &&
            !primaryDisc.kept.some((x) => x.id === v.id) &&
            !extraFoundActive.some((x) => x.id === v.id)
          ) {
            extraFoundActive.push(v);
            extraUtxos[v.id] = otherDisc.utxoMap[v.id] ?? [];
            extraHist[v.id] = sortHistoryNewestFirst(otherDisc.histMap[v.id] ?? []);
          }
        }
        extraBalance += otherDisc.totalBalanceSat;
        extraTxCount += otherDisc.totalTxCount;
        extraUsed += otherDisc.usedCount;
      }
      // If the default primary slot is empty but another format/profile (e.g. existing P2SH32 vault)
      // has on-chain history/funds, put those active vaults first so the user lands right on their funds!
      const orderedKept =
        primaryDisc.usedCount === 0 && extraFoundActive.length > 0
          ? [...extraFoundActive, ...primaryDisc.kept]
          : [...primaryDisc.kept, ...extraFoundActive];
      return {
        kept: orderedKept,
        usedCount: extraUsed,
        utxoMap: extraUtxos,
        histMap: extraHist,
        totalBalanceSat: extraBalance,
        totalTxCount: extraTxCount,
      };
    },
    [runGapLimitDiscovery]
  );

  const commitDiscoveredUnlock = useCallback(
    (payload: {
      gen: number;
      session: ActiveSessionMeta;
      intent: "create" | "open";
      kept: VaultRecord[];
      utxoMap: Record<string, FulcrumUtxo[]>;
      histMap: Record<string, FulcrumHistoryItem[]>;
      selectVaultId?: string;
    }) => {
      const { gen, session, intent, kept, utxoMap, histMap, selectVaultId } = payload;
      if (sessionGenRef.current !== gen) return;

      const merged = mergeVaultLists(stateRef.current.vaults, kept, session.network);
      saveCachedPublicVaults(merged, session.network);

      const normalizedHistMap: Record<string, FulcrumHistoryItem[]> = {};
      for (const [id, list] of Object.entries(histMap)) {
        normalizedHistMap[id] = sortHistoryNewestFirst(list);
      }

      dispatch({
        type: "COMMIT_UNLOCK",
        sessionGen: gen,
        session,
        kept,
        utxoMap,
        histMap: normalizedHistMap,
        selectVaultId,
      });

      const primary = kept.find((v) => v.id === selectVaultId) ?? kept[0];
      if (primary) {
        const netName = BCH_NETWORKS[session.network].name;
        const isWalletMode = session.sourceMode === "wallet-passphrase";
        const wLabel = walletName ? `${walletName} wallet` : "connected BCH wallet";
        appendActivityEvent({
          network: session.network,
          vaultId: primary.id,
          kind: intent === "create" ? "vault_created" : "vault_unlocked",
          title: intent === "create" ? "Vault Created" : "Vault Unlocked",
          detail: isWalletMode
            ? intent === "create"
              ? `Created ${primary.label} with ${wLabel} + Quantum Passphrase on ${netName}.`
              : `Unlocked ${kept.length} vault(s) in RAM with ${wLabel} + Quantum Passphrase.`
            : intent === "create"
              ? `Created ${primary.label} from standalone 12-word PQ seed on ${netName}.`
              : `Unlocked ${kept.length} vault(s) in RAM from standalone PQ seed.`,
          badge: isWalletMode ? "Wallet + Passphrase" : "PQ Seed Only",
        });
      }

      toast.success(
        intent === "create"
          ? `Created ${primary?.label ?? "PQVault"}`
          : `Unlocked ${kept.length} vault(s)`
      );
      const vaultsNeedingSync = kept.filter(
        (v) => v.lmsLegs.length > 0 || !Array.isArray(normalizedHistMap[v.id])
      );
      if (vaultsNeedingSync.length > 0) {
        void syncVaultsChainData(vaultsNeedingSync);
      }
    },
    [walletName, appendActivityEvent, syncVaultsChainData]
  );

  const evaluateUnlockSkewAndCommit = useCallback(
    async (params: {
      gen: number;
      session: ActiveSessionMeta;
      intent: "create" | "open";
      disc: {
        kept: VaultRecord[];
        usedCount: number;
        utxoMap: Record<string, FulcrumUtxo[]>;
        histMap: Record<string, FulcrumHistoryItem[]>;
        totalBalanceSat: bigint;
        totalTxCount: number;
      };
    }): Promise<"committed" | "skew"> => {
      const { gen, session, intent, disc } = params;
      const derivedPrimary = disc.kept[0];
      const targetVault = stateRef.current.unlockTargetVault;

      // 1. Targeted unlock (from Withdraw tab or Watch-Only Unlock): hard-reject address mismatch
      if (targetVault) {
        const matchedTarget = disc.kept.find((v) => v.cashAddr === targetVault.cashAddr);
        if (matchedTarget) {
          commitDiscoveredUnlock({
            gen,
            session,
            intent: "open",
            kept: disc.kept,
            utxoMap: disc.utxoMap,
            histMap: disc.histMap,
            selectVaultId: matchedTarget.id,
          });
          return "committed";
        }

        await getVaultWorker().lockAll();
        const expectedSat = (stateRef.current.vaultUtxosById[targetVault.id] ?? []).reduce(
          (s, u) => s + BigInt(u.value),
          0n
        );
        const markers: string[] = ["Address Skew"];
        if (expectedSat > 0n && disc.totalBalanceSat === 0n) markers.push("Balance Skew");
        if (disc.totalTxCount === 0) markers.push("0 Balance · 0 Txs");

        dispatch({
          type: "SHOW_SKEW_WARNING",
          sessionGen: gen,
          clearMasterSession: true,
          pendingUnlock: null,
          warning: {
            hardReject: true,
            markers,
            title: `Secret does not match ${targetVault.label}`,
            explanation:
              "That secret derived a different vault address. Keys were not loaded and your vault list was unchanged.",
            derivedLabel: derivedPrimary?.label ?? "PQ Vault #0",
            derivedAddress: derivedPrimary?.cashAddr ?? "",
            derivedBalanceSat: disc.totalBalanceSat.toString(),
            derivedTxCount: disc.totalTxCount,
            expectedVault: {
              label: targetVault.label,
              address: targetVault.cashAddr,
              balanceSat: expectedSat.toString(),
            },
          },
        });
        toast.error(`Secret did not match ${targetVault.label}`);
        return "skew";
      }

      // 2. General "Open Existing": guard against Address Skew & Zero-Balance/History Skew
      if (intent === "open" && derivedPrimary) {
        const cachedOnNet = stateRef.current.vaults.filter((v) => v.network === session.network);
        const cachedMatch = cachedOnNet.some((c) =>
          disc.kept.some((d) => d.cashAddr === c.cashAddr)
        );
        const hasAddressSkew = cachedOnNet.length > 0 && !cachedMatch;
        const hasZeroHistory = disc.totalBalanceSat === 0n && disc.totalTxCount === 0;

        if (hasAddressSkew || hasZeroHistory) {
          let refVault: VaultRecord | undefined;
          let refSat = 0n;
          if (hasAddressSkew) {
            for (const c of cachedOnNet) {
              const s = (stateRef.current.vaultUtxosById[c.id] ?? []).reduce(
                (acc, u) => acc + BigInt(u.value),
                0n
              );
              if (
                !refVault ||
                s > refSat ||
                (s === refSat && c.id === stateRef.current.activeVaultId)
              ) {
                refVault = c;
                refSat = s;
              }
            }
          }

          const markers: string[] = [];
          if (hasAddressSkew) markers.push("Address Skew");
          if (hasAddressSkew && refSat > 0n && disc.totalBalanceSat === 0n) {
            markers.push("Balance Skew");
          }
          if (hasZeroHistory) markers.push("0 Balance · 0 Txs");

          dispatch({
            type: "SHOW_SKEW_WARNING",
            sessionGen: gen,
            pendingUnlock: {
              session,
              intent,
              kept: disc.kept,
              utxoMap: disc.utxoMap,
              histMap: disc.histMap,
              selectVaultId: derivedPrimary.id,
            },
            warning: {
              hardReject: false,
              markers,
              title: hasAddressSkew
                ? "Derived address does not match your known vault"
                : "No balance or history found for this vault",
              explanation: hasAddressSkew
                ? "A typo, wrong method, or different BCH wallet derives a brand-new address. Check before opening."
                : "This vault has 0 balance and 0 transactions. A single typo derives an empty vault - double-check your secret.",
              derivedLabel: derivedPrimary.label,
              derivedAddress: derivedPrimary.cashAddr,
              derivedBalanceSat: disc.totalBalanceSat.toString(),
              derivedTxCount: disc.totalTxCount,
              ...(refVault
                ? {
                    expectedVault: {
                      label: refVault.label,
                      address: refVault.cashAddr,
                      balanceSat: refSat.toString(),
                    },
                  }
                : {}),
            },
          });
          toast.warning("Possible typo detected - check derived address & balance.");
          return "skew";
        }
      }

      commitDiscoveredUnlock({
        gen,
        session,
        intent,
        kept: disc.kept,
        utxoMap: disc.utxoMap,
        histMap: disc.histMap,
        selectVaultId: derivedPrimary?.id,
      });
      return "committed";
    },
    [commitDiscoveredUnlock]
  );

  const handleDismissSkewWarning = useCallback(async () => {
    const hadPending = Boolean(stateRef.current.pendingSkewUnlock);
    dispatch({ type: "DISMISS_SKEW_WARNING" });
    if (hadPending) {
      await getVaultWorker().lockAll();
    }
  }, []);

  const handleConfirmSkewUnlock = useCallback(() => {
    const pending = stateRef.current.pendingSkewUnlock;
    if (!pending) return;
    commitDiscoveredUnlock({ gen: sessionGenRef.current, ...pending });
  }, [commitDiscoveredUnlock]);

  const handleUnlockWithWallet = async (
    signatureBase64: string,
    passphrase: string,
    intent: "create" | "open",
    opts?: {
      profile: VaultProfileId;
      lockingType?: VaultLockingType;
      customLegs?: CustomLegInput[];
    }
  ): Promise<"committed" | "skew"> => {
    const gen = sessionGenRef.current;
    const targetNet = network;
    const profile: VaultProfileId =
      opts?.profile ?? stateRef.current.unlockTargetVault?.version ?? "hybrid";
    if (intent === "create" && !isSchemeCreationAllowed(targetNet, profile)) {
      toast.error(
        "Only Schnorr & SLH-DSA (hybrid) vaults can be created on Mainnet at launch. Switch to Chipnet to test advanced schemes."
      );
      return "skew";
    }
    const lockingType: VaultLockingType =
      opts?.lockingType ??
      (stateRef.current.unlockTargetVault
        ? (stateRef.current.unlockTargetVault.spec.lockingType ?? "p2sh32")
        : "p2sh20");
    const customLegs = opts?.customLegs;
    dispatch({ type: "START_DERIVING" });
    try {
      const res = await getVaultWorker().unlockFromWallet({
        signatureBase64,
        quantumPassphrase: passphrase,
        network: targetNet,
        version: profile,
        lockingType,
        customLegs,
        startIndex: 0,
        count: DISCOVERY_GAP_LIMIT,
        onProgress: (p) => {
          dispatch({ type: "SET_DERIVE_PROGRESS", sessionGen: gen, progress: p });
        },
      });
      if (sessionGenRef.current !== gen) {
        void getVaultWorker().lockAll();
        return "skew";
      }
      const session: ActiveSessionMeta = {
        sourceMode: "wallet-passphrase",
        quantumSafe: res.quantumSafe,
        network: targetNet,
        defaultProfile: profile,
        defaultLockingType: lockingType,
      };
      const primaryDisc = await runGapLimitDiscovery(
        session,
        res.vaults,
        gen,
        profile,
        customLegs,
        lockingType
      );
      if (!primaryDisc || sessionGenRef.current !== gen) {
        void getVaultWorker().lockAll();
        return "skew";
      }
      const disc = await expandMultiProfileDiscovery(
        session,
        primaryDisc,
        gen,
        profile,
        lockingType,
        intent
      );
      if (!disc || sessionGenRef.current !== gen) {
        void getVaultWorker().lockAll();
        return "skew";
      }
      return await evaluateUnlockSkewAndCommit({ gen, session, intent, disc });
    } finally {
      dispatch({ type: "FINISH_DERIVING", sessionGen: gen });
    }
  };

  const handleUnlockWithMnemonic = async (
    mnemonic: string,
    passphrase: string,
    intent: "create" | "open",
    opts?: {
      profile: VaultProfileId;
      lockingType?: VaultLockingType;
      customLegs?: CustomLegInput[];
    }
  ): Promise<"committed" | "skew"> => {
    const gen = sessionGenRef.current;
    const targetNet = network;
    const profile: VaultProfileId =
      opts?.profile ?? stateRef.current.unlockTargetVault?.version ?? "hybrid";
    if (intent === "create" && !isSchemeCreationAllowed(targetNet, profile)) {
      toast.error(
        "Only Schnorr & SLH-DSA (hybrid) vaults can be created on Mainnet at launch. Switch to Chipnet to test advanced schemes."
      );
      return "skew";
    }
    const lockingType: VaultLockingType =
      opts?.lockingType ??
      (stateRef.current.unlockTargetVault
        ? (stateRef.current.unlockTargetVault.spec.lockingType ?? "p2sh32")
        : "p2sh20");
    const customLegs = opts?.customLegs;
    dispatch({ type: "START_DERIVING" });
    try {
      const res = await getVaultWorker().unlockFromMnemonic({
        mnemonic,
        passphrase,
        network: targetNet,
        version: profile,
        lockingType,
        customLegs,
        startIndex: 0,
        count: DISCOVERY_GAP_LIMIT,
        onProgress: (p) => {
          dispatch({ type: "SET_DERIVE_PROGRESS", sessionGen: gen, progress: p });
        },
      });
      if (sessionGenRef.current !== gen) {
        void getVaultWorker().lockAll();
        return "skew";
      }
      const session: ActiveSessionMeta = {
        sourceMode: "pq-mnemonic",
        quantumSafe: true,
        network: targetNet,
        defaultProfile: profile,
        defaultLockingType: lockingType,
      };
      const primaryDisc = await runGapLimitDiscovery(
        session,
        res.vaults,
        gen,
        profile,
        customLegs,
        lockingType
      );
      if (!primaryDisc || sessionGenRef.current !== gen) {
        void getVaultWorker().lockAll();
        return "skew";
      }
      const disc = await expandMultiProfileDiscovery(
        session,
        primaryDisc,
        gen,
        profile,
        lockingType,
        intent
      );
      if (!disc || sessionGenRef.current !== gen) {
        void getVaultWorker().lockAll();
        return "skew";
      }
      return await evaluateUnlockSkewAndCommit({ gen, session, intent, disc });
    } finally {
      dispatch({ type: "FINISH_DERIVING", sessionGen: gen });
    }
  };

  const handleDeriveSchemeVault = async (params: {
    profile: VaultProfileId;
    lockingType?: VaultLockingType;
    customLegs?: CustomLegInput[];
    label?: string;
  }) => {
    const ms = stateRef.current.masterSession;
    if (!ms || ms.network !== network) return;
    if (!isSchemeCreationAllowed(ms.network, params.profile)) {
      toast.error(
        "Only Schnorr & SLH-DSA (hybrid) vaults can be created on Mainnet at launch. Switch to Chipnet to test advanced schemes."
      );
      return;
    }
    const gen = sessionGenRef.current;
    const targetLockingType: VaultLockingType = params.lockingType ?? "p2sh20";
    dispatch({ type: "START_DERIVING" });
    try {
      const sameSchemeVaults = stateRef.current.vaults.filter((v) => {
        if (v.version !== params.profile || v.index < 0) return false;
        if ((v.spec.lockingType ?? "p2sh32") !== targetLockingType) return false;
        if (params.profile === "hybrid-escape") {
          const inPq1 = params.customLegs?.[1]?.kind ?? "slhdsa-128s";
          const inPq2 = params.customLegs?.[2]?.kind ?? "slhdsa-128s";
          const exPq1 = v.spec.legs[1]?.kind ?? "slhdsa-128s";
          const exPq2 = v.spec.escapePqKind ?? "slhdsa-128s";
          return inPq1 === exPq1 && inPq2 === exPq2;
        }
        if (params.profile !== "composite") return true;
        const incomingKinds = (params.customLegs ?? []).map((l) => l.kind).join("+");
        const existingKinds = v.spec.legs.map((l) => l.kind).join("+");
        return incomingKinds === existingKinds;
      });
      const nextIdx = sameSchemeVaults.reduce((m, v) => (v.index > m ? v.index : m), -1) + 1;
      const derived = await getVaultWorker().deriveBatch({
        network: ms.network,
        version: params.profile,
        lockingType: targetLockingType,
        customLegs: params.customLegs,
        startIndex: nextIdx,
        count: 1,
        label: params.label,
        onProgress: (p) => {
          dispatch({ type: "SET_DERIVE_PROGRESS", sessionGen: gen, progress: p });
        },
      });
      if (sessionGenRef.current !== gen) {
        void getVaultWorker().lockAll();
        return;
      }
      const merged = mergeVaultLists(stateRef.current.vaults, derived, ms.network);
      saveCachedPublicVaults(merged, ms.network);
      dispatch({
        type: "MERGE_VAULTS",
        sessionGen: gen,
        incoming: derived,
        selectFirst: true,
        openWorkspace: true,
      });
      setAddVaultModalOpen(false);
      if (derived[0]) {
        appendActivityEvent({
          network: ms.network,
          vaultId: derived[0].id,
          kind: "vault_derived",
          title: "New Vault Address Derived",
          detail: `Derived ${derived[0].label} (${describeVaultSpecBadge(derived[0].spec)} · index #${nextIdx}) from your active session.`,
          badge: describeVaultSpecBadge(derived[0].spec),
        });
      }
      await syncVaultsChainData(derived);
      if (sessionGenRef.current !== gen) return;
      toast.success(`Added ${derived[0]?.label ?? `Vault #${nextIdx}`}`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to derive vault");
    } finally {
      dispatch({ type: "FINISH_DERIVING", sessionGen: gen });
    }
  };

  const handleDeriveNextSameScheme = async () => {
    const active =
      stateRef.current.vaults.find((v) => v.id === stateRef.current.activeVaultId) ??
      stateRef.current.vaults[0];
    const rawProfile: VaultProfileId =
      active?.version ?? stateRef.current.masterSession?.defaultProfile ?? "hybrid";
    const profile: VaultProfileId = isSchemeCreationAllowed(network, rawProfile)
      ? rawProfile
      : "hybrid";
    const customLegs: CustomLegInput[] | undefined =
      profile === "composite" && active?.version === "composite"
        ? active.spec.legs.map((l) => ({
            kind: l.kind,
            ...(l.external ? { externalPubkeyHex: l.pubkeyHex } : {}),
            ...(l.label ? { label: l.label } : {}),
          }))
        : profile === "hybrid-escape" && active?.version === "hybrid-escape"
          ? [
              { kind: "secp256k1" },
              {
                kind:
                  active.spec.legs[1]?.kind && active.spec.legs[1].kind !== "secp256k1"
                    ? (active.spec.legs[1].kind as PqLegKind)
                    : "slhdsa-128s",
              },
              { kind: active.spec.escapePqKind ?? "slhdsa-128s" },
            ]
          : undefined;
    const lockingType: VaultLockingType =
      active?.spec.lockingType ?? stateRef.current.masterSession?.defaultLockingType ?? "p2sh20";
    await handleDeriveSchemeVault({ profile, lockingType, customLegs });
  };

  const handleAddWatchVault = (rec: VaultRecord) => {
    appendActivityEvent({
      network: rec.network,
      vaultId: rec.id,
      kind: "vault_watched",
      title: "Watch-Only Vault Added",
      detail: `Tracking ${rec.label} from its public key (read-only).`,
      badge: "Watch-Only",
    });
    if (rec.network !== network) {
      dispatch({ type: "SET_PENDING_WATCH_VAULT", vault: rec });
      setNetwork(rec.network);
      return;
    }
    const gen = sessionGenRef.current;
    const merged = mergeVaultLists(stateRef.current.vaults, [rec], network);
    saveCachedPublicVaults(merged, network);
    dispatch({
      type: "MERGE_VAULTS",
      sessionGen: gen,
      incoming: [rec],
      selectFirst: true,
      openWorkspace: true,
    });
    void syncVaultsChainData([rec]);
  };

  const handleImportSecret = async (params: {
    seckeyOrSeedHex: string;
    lockingType?: VaultLockingType;
    label?: string;
  }) => {
    const gen = sessionGenRef.current;
    const targetNet = network;
    dispatch({ type: "START_DERIVING" });
    try {
      const rec = await getVaultWorker().importSecret({
        seckeyOrSeedHex: params.seckeyOrSeedHex,
        network: targetNet,
        lockingType: params.lockingType,
        label: params.label,
        onProgress: (p) => {
          dispatch({ type: "SET_DERIVE_PROGRESS", sessionGen: gen, progress: p });
        },
      });
      if (sessionGenRef.current !== gen) {
        void getVaultWorker().lockAll();
        return;
      }
      const merged = mergeVaultLists(stateRef.current.vaults, [rec], targetNet);
      saveCachedPublicVaults(merged, targetNet);
      dispatch({
        type: "MERGE_VAULTS",
        sessionGen: gen,
        incoming: [rec],
        selectFirst: true,
        openWorkspace: true,
      });
      appendActivityEvent({
        network: targetNet,
        vaultId: rec.id,
        kind: "vault_imported",
        title: "Vault Imported",
        detail: `Loaded ${rec.label} signing key into RAM.`,
        badge: "Key Import",
      });
      void syncVaultsChainData([rec]);
    } finally {
      dispatch({ type: "FINISH_DERIVING", sessionGen: gen });
    }
  };

  const handleImportEncryptedBackup = async (params: {
    backup: AnyEncryptedVaultBackup;
    backupPassphrase: string;
    labelOverride?: string;
  }) => {
    const gen = sessionGenRef.current;
    const targetNet = network;
    dispatch({ type: "START_DERIVING" });
    try {
      const { vault: rec, lmsMinNextQByLeg } = await getVaultWorker().importEncryptedBackup({
        backup: params.backup,
        backupPassphrase: params.backupPassphrase,
        expectedNetwork: targetNet,
        labelOverride: params.labelOverride,
        onProgress: (p) => {
          dispatch({ type: "SET_DERIVE_PROGRESS", sessionGen: gen, progress: p });
        },
      });
      if (sessionGenRef.current !== gen) {
        void getVaultWorker().lockAll();
        return;
      }
      if (lmsMinNextQByLeg) {
        await applyLmsFloorAtomic(rec.id, lmsMinNextQByLeg);
      }
      const merged = mergeVaultLists(stateRef.current.vaults, [rec], targetNet);
      saveCachedPublicVaults(merged, targetNet);
      dispatch({
        type: "MERGE_VAULTS",
        sessionGen: gen,
        incoming: [rec],
        selectFirst: true,
        openWorkspace: true,
      });
      if (rec.lmsLegs.length > 0 && lmsMinNextQByLeg) {
        const restoredTracker = buildLmsTrackerStates({
          vaultId: rec.id,
          lmsLegs: rec.lmsLegs,
          chainMaxQByLeg: {},
          chainScanned: false,
        });
        dispatch({
          type: "APPLY_LMS_STATE",
          sessionGen: gen,
          updates: { [rec.id]: restoredTracker },
        });
      }
      appendActivityEvent({
        network: targetNet,
        vaultId: rec.id,
        kind: "vault_imported",
        title: "Encrypted Backup Restored",
        detail: lmsMinNextQByLeg
          ? `Decrypted AES-256-GCM Backup v3 for ${rec.label} in RAM (restored LMS high-water mark).`
          : `Decrypted AES-256-GCM backup for ${rec.label} in RAM.`,
        badge: lmsMinNextQByLeg ? "Backup v3" : "Backup",
      });
      void syncVaultsChainData([rec]);
    } finally {
      dispatch({ type: "FINISH_DERIVING", sessionGen: gen });
    }
  };

  const handleExportEncryptedBackup = async (backupPassphrase: string) => {
    const active =
      stateRef.current.vaults.find((v) => v.id === stateRef.current.activeVaultId) ??
      stateRef.current.vaults[0];
    if (!active) return;
    try {
      setExportingBackup(true);
      const lmsMinNextQByLeg =
        active.lmsLegs.length > 0
          ? collectLmsHighWaterMark(
              active.id,
              active.lmsLegs,
              stateRef.current.lmsStateByVaultId[active.id]
            )
          : undefined;
      const encrypted = await getVaultWorker().exportEncryptedBackup({
        vaultId: active.id,
        backupPassphrase,
        ...(lmsMinNextQByLeg ? { lmsMinNextQByLeg } : {}),
      });
      const blob = new Blob([JSON.stringify(encrypted, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      const fileProfile = active.version === "v2-cashtokens" ? "slhdsa-pure" : active.version;
      a.download = `pqvault-backup-${fileProfile}-${active.pubkey32Hex.slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      setBackupModalOpen(false);
      appendActivityEvent({
        vaultId: active.id,
        kind: "backup_exported",
        title: "Encrypted Backup Saved",
        detail: lmsMinNextQByLeg
          ? `Downloaded AES-256-GCM Backup v3 for ${active.label} (with encrypted LMS leaf counter).`
          : `Downloaded AES-256-GCM encrypted backup for ${active.label}.`,
        badge: lmsMinNextQByLeg ? "Backup v3" : "Backup",
      });
      toast.success(
        lmsMinNextQByLeg
          ? "Downloaded encrypted Backup v3 (with LMS counter)"
          : "Downloaded encrypted backup"
      );
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to encrypt backup");
    } finally {
      setExportingBackup(false);
    }
  };

  const handleExportEncryptedBundle = async (backupPassphrase: string) => {
    const unlocked = stateRef.current.vaults.filter(
      (v) => v.network === network && v.hasSecret
    );
    if (unlocked.length === 0) return;
    try {
      setExportingBackup(true);
      const lmsMinNextQByVaultId: Record<string, Record<number, number>> = {};
      for (const v of unlocked) {
        if (v.lmsLegs.length > 0) {
          lmsMinNextQByVaultId[v.id] = collectLmsHighWaterMark(
            v.id,
            v.lmsLegs,
            stateRef.current.lmsStateByVaultId[v.id]
          );
        }
      }
      const bundle = await getVaultWorker().exportEncryptedBundle({
        network,
        vaultIds: unlocked.map((v) => v.id),
        backupPassphrase,
        lmsMinNextQByVaultId,
      });
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `pqvault-bundle-${network}-${bundle.vaultCount}vaults.json`;
      a.click();
      URL.revokeObjectURL(url);
      setBackupModalOpen(false);
      toast.success(`Downloaded encrypted ${bundle.vaultCount}-vault bundle`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to encrypt multi-vault bundle");
    } finally {
      setExportingBackup(false);
    }
  };

  const handleImportEncryptedBundle = async (params: {
    bundle: EncryptedVaultBundleV1;
    backupPassphrase: string;
  }) => {
    const gen = sessionGenRef.current;
    const targetNet = network;
    dispatch({ type: "START_DERIVING" });
    try {
      const { vaults: restored, lmsMinNextQByVaultId } =
        await getVaultWorker().importEncryptedBundle({
          bundle: params.bundle,
          backupPassphrase: params.backupPassphrase,
          expectedNetwork: targetNet,
          onProgress: (p) => {
            dispatch({ type: "SET_DERIVE_PROGRESS", sessionGen: gen, progress: p });
          },
        });
      if (sessionGenRef.current !== gen) {
        void getVaultWorker().lockAll();
        return;
      }
      const lmsUpdates: Record<string, LmsLegTrackerState[]> = {};
      for (const rec of restored) {
        const floor = lmsMinNextQByVaultId[rec.id];
        if (floor) {
          await applyLmsFloorAtomic(rec.id, floor);
          if (rec.lmsLegs.length > 0) {
            lmsUpdates[rec.id] = buildLmsTrackerStates({
              vaultId: rec.id,
              lmsLegs: rec.lmsLegs,
              chainMaxQByLeg: {},
              chainScanned: false,
            });
          }
        }
      }
      const merged = mergeVaultLists(stateRef.current.vaults, restored, targetNet);
      saveCachedPublicVaults(merged, targetNet);
      dispatch({
        type: "MERGE_VAULTS",
        sessionGen: gen,
        incoming: restored,
        selectFirst: true,
        openWorkspace: true,
      });
      if (Object.keys(lmsUpdates).length > 0) {
        dispatch({ type: "APPLY_LMS_STATE", sessionGen: gen, updates: lmsUpdates });
      }
      if (restored[0]) {
        appendActivityEvent({
          network: targetNet,
          vaultId: restored[0].id,
          kind: "vault_imported",
          title: "Encrypted Bundle Restored",
          detail: `Decrypted ${restored.length} vault(s) from AES-256-GCM multi-vault bundle into RAM.`,
          badge: `Bundle (${restored.length})`,
        });
      }
      void syncVaultsChainData(restored);
    } finally {
      dispatch({ type: "FINISH_DERIVING", sessionGen: gen });
    }
  };

  const handleRotateToFreshVault = async () => {
    const current =
      stateRef.current.vaults.find((v) => v.id === stateRef.current.activeVaultId) ??
      stateRef.current.vaults[0];
    if (!current || !stateRef.current.masterSession) return;
    const gen = sessionGenRef.current;
    const targetNet = network;
    // On Mainnet, always rotate into launch-approved hash-based hybrid.
    // On Chipnet, rotate legacy v2 or lattice vaults into hybrid, and LMS/other to next index of same scheme.
    const targetProfile: VaultProfileId =
      targetNet === "mainnet" ||
      current.version === "v2-cashtokens" ||
      specUsesLattice(current.spec)
        ? "hybrid"
        : current.version;
    const customLegsForDerive: CustomLegInput[] | undefined =
      targetProfile === "composite"
        ? current.spec.legs.map((l) => ({
            kind: l.kind,
            ...(l.external ? { externalPubkeyHex: l.pubkeyHex } : {}),
          }))
        : targetProfile === "hybrid-escape"
          ? [
              { kind: "secp256k1" },
              {
                kind:
                  current.spec.legs[1]?.kind && current.spec.legs[1].kind !== "secp256k1"
                    ? (current.spec.legs[1].kind as PqLegKind)
                    : "slhdsa-128s",
              },
              { kind: current.spec.escapePqKind ?? "slhdsa-128s" },
            ]
          : undefined;
    const targetLockingType: VaultLockingType =
      targetProfile === "hybrid"
        ? (current.spec.lockingType ?? "p2sh20")
        : (current.spec.lockingType ?? "p2sh32");
    const existingSame = stateRef.current.vaults.filter((v) => {
      if (v.network !== targetNet || v.version !== targetProfile || v.index < 0) return false;
      if ((v.spec.lockingType ?? "p2sh32") !== targetLockingType) return false;
      if (targetProfile === "hybrid-escape") {
        const inPq1 = customLegsForDerive?.[1]?.kind ?? "slhdsa-128s";
        const inPq2 = customLegsForDerive?.[2]?.kind ?? "slhdsa-128s";
        return (
          (v.spec.legs[1]?.kind ?? "slhdsa-128s") === inPq1 &&
          (v.spec.escapePqKind ?? "slhdsa-128s") === inPq2
        );
      }
      return true;
    });
    const nextIdx =
      existingSame.length > 0 ? Math.max(...existingSame.map((v) => v.index)) + 1 : 0;

    dispatch({ type: "START_DERIVING" });
    try {
      const derived = await getVaultWorker().deriveBatch({
        network: targetNet,
        version: targetProfile,
        lockingType: targetLockingType,
        customLegs: customLegsForDerive,
        startIndex: nextIdx,
        count: 1,
        onProgress: (p) => {
          dispatch({ type: "SET_DERIVE_PROGRESS", sessionGen: gen, progress: p });
        },
      });
      if (sessionGenRef.current !== gen || derived.length === 0) return;
      const fresh = derived[0];
      const merged = mergeVaultLists(stateRef.current.vaults, [fresh], targetNet);
      saveCachedPublicVaults(merged, targetNet);
      dispatch({
        type: "MERGE_VAULTS",
        sessionGen: gen,
        incoming: [fresh],
        selectFirst: false,
      });
      const currentUtxos = stateRef.current.vaultUtxosById[current.id] ?? [];
      const hasTokens = currentUtxos.some((u) => Boolean(u.token_data));
      setPrefillSweep({
        recipientAddress: hasTokens ? fresh.tokenCashAddr : fresh.cashAddr,
        label: fresh.label,
        nonce: Date.now(),
      });
      dispatch({ type: "SET_ACTIVE_TAB", tab: "withdraw" });
      toast.success(`Derived ${fresh.label} and pre-filled full sweep`);
      void syncVaultsChainData([fresh]);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to derive rotation vault");
    } finally {
      dispatch({ type: "FINISH_DERIVING", sessionGen: gen });
    }
  };

  const handleBroadcastVaultSpend = async (
    rawHex: string,
    expectedTxid?: string
  ): Promise<string> => {
    const txid = await broadcastRawTransaction(rawHex, getTransport(), expectedTxid);
    schedulePostTxRefresh();
    return txid;
  };

  const handleCoSignFeeSponsor = async (req: SignTransactionOptions): Promise<string> => {
    const res = await signTransaction(req);
    schedulePostTxRefresh();
    return res.signedTransactionHash;
  };

  const handleApplyCustomServer = () => {
    const trimmed = customServerInput.trim();
    let nextFulcrumSelection = fulcrumUrl;
    if (trimmed.length > 0) {
      try {
        const parsedUrls = parseFulcrumUrls(trimmed);
        nextFulcrumSelection = parsedUrls.join(",");
      } catch (e) {
        toast.error(
          e instanceof Error
            ? e.message
            : "Enter valid encrypted wss:// Fulcrum URL(s) (ws:// only permitted on localhost)"
        );
        return;
      }
    }
    const trimmedBcmr = customBcmrInput.trim();
    if (bcmrEnabled && trimmedBcmr) {
      let validBcmr = false;
      try {
        const u = new URL(trimmedBcmr);
        validBcmr =
          u.protocol === "https:" &&
          !u.username &&
          !u.password &&
          (u.port === "" || u.port === "443") &&
          isSafePublicMediaHost(u.hostname);
      } catch {
        validBcmr = false;
      }
      if (!validBcmr) {
        toast.error("BCMR URL must be a valid public https:// hostname");
        return;
      }
    }
    setFulcrumUrl(nextFulcrumSelection);
    const nextBcmrUrl = trimmedBcmr || netCfg.bcmrIndexerUrl;
    if (nextBcmrUrl !== bcmrIndexerUrl) {
      setBcmrIndexerUrl(nextBcmrUrl);
      dispatch({ type: "CLEAR_BCMR" });
    }
    const existingPrefs = loadBcmrPrefs();
    const nextCustomUrls = { ...(existingPrefs.customUrls ?? {}) };
    if (nextBcmrUrl === netCfg.bcmrIndexerUrl) delete nextCustomUrls[network];
    else nextCustomUrls[network] = nextBcmrUrl;
    saveBcmrPrefs({
      enabled: bcmrEnabled,
      customUrls: Object.keys(nextCustomUrls).length > 0 ? nextCustomUrls : undefined,
    });
    setSettingsOpen(false);
    toast.success("Updated node settings");
  };

  // ─── Derived Active Vault Selectors ───
  const effectiveView = resolveEffectiveView(state);
  const activeVault = useMemo(
    () => state.vaults.find((v) => v.id === state.activeVaultId) ?? state.vaults[0] ?? null,
    [state.vaults, state.activeVaultId]
  );
  const activeUtxos = activeVault ? (state.vaultUtxosById[activeVault.id] ?? []) : [];
  const activeHistory = activeVault ? (state.vaultHistoryById[activeVault.id] ?? []) : [];
  const activeLmsState = activeVault ? state.lmsStateByVaultId[activeVault.id] : undefined;
  const activeBchSat = activeUtxos.reduce((s, u) => s + BigInt(u.value), 0n);

  const handleLmsLeavesReserved = useCallback((vaultId: string) => {
    const v = stateRef.current.vaults.find((item) => item.id === vaultId);
    if (!v || v.lmsLegs.length === 0) return;
    const prevList = stateRef.current.lmsStateByVaultId[vaultId];
    const chainMaxQByLeg: Record<number, number> = {};
    for (const leg of v.lmsLegs) {
      chainMaxQByLeg[leg.legIndex] =
        prevList?.find((s) => s.legIndex === leg.legIndex)?.chainMaxQ ?? -1;
    }
    const updated = buildLmsTrackerStates({
      vaultId,
      lmsLegs: v.lmsLegs,
      chainMaxQByLeg,
      chainScanned: prevList?.every((s) => s.chainScanned) ?? false,
      quorumCount: prevList?.[0]?.quorumCount,
      quorumTotal: prevList?.[0]?.quorumTotal,
    });
    dispatch({
      type: "APPLY_LMS_STATE",
      sessionGen: sessionGenRef.current,
      updates: { [vaultId]: updated },
    });
  }, []);

  const activeEvents = useMemo(
    () => (activeVault ? state.activityEvents.filter((e) => e.vaultId === activeVault.id) : []),
    [state.activityEvents, activeVault]
  );

  // Proactively query Fulcrum for activeVault's history + UTXOs when viewing Activity
  // or switching vaults while on Activity (so restored/imported/cached vaults always show history).
  useEffect(() => {
    if (state.activeTab !== "activity" || !activeVault?.id || wsStatusRef.current === "error") {
      return;
    }
    const target = stateRef.current.vaults.find((v) => v.id === activeVault.id);
    if (target && target.network === network) {
      void syncVaultsChainData([target]);
    }
  }, [state.activeTab, activeVault?.id, network, fulcrumUrl, syncVaultsChainData]);

  // Lazily decode unmatched on-chain transactions when viewing the Activity tab
  const activeHistoryFingerprint = useMemo(
    () => activeHistory.map((h) => `${h.tx_hash}:${h.height}`).join("|"),
    [activeHistory]
  );

  useEffect(() => {
    if (state.activeTab !== "activity" || !activeVault || activeHistory.length === 0) return;
    const existing = decodedHistoryByVaultId[activeVault.id] ?? {};
    const missing = activeHistory.filter((h) => !existing[h.tx_hash.trim().toLowerCase()]);
    if (missing.length === 0) return;

    let cancelled = false;
    const gen = sessionGenRef.current;
    setIsDecodingHistory(true);
    void (async () => {
      try {
        const decoded = await fetchDecodedVaultHistory({
          history: missing,
          vaultLockingScriptHex: activeVault.lockingScriptHex,
          vaultRedeemScriptHex: activeVault.redeemScriptHex,
          transport: getTransport(),
          maxItems: 20,
        });
        if (cancelled || sessionGenRef.current !== gen) return;
        if (Object.keys(decoded).length > 0) {
          setDecodedHistoryByVaultId((prev) => ({
            ...prev,
            [activeVault.id]: { ...(prev[activeVault.id] ?? {}), ...decoded },
          }));
        }
      } catch {
        // graceful fallback: ActivityTab still displays txid & block height
      } finally {
        if (!cancelled) setIsDecodingHistory(false);
      }
    })();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [state.activeTab, activeVault?.id, activeHistoryFingerprint, getTransport]);

  const activeTokenHoldings = useMemo<TokenHoldingSummary[]>(() => {
    const map = new Map<string, TokenHoldingSummary>();
    for (const u of activeUtxos) {
      const td = u.token_data;
      if (!td) continue;
      const cat = td.category.toLowerCase();
      const cur = map.get(cat) ?? { category: cat, totalFt: 0n, nftCount: 0 };
      cur.totalFt += BigInt(td.amount || "0");
      if (td.nft) {
        cur.nftCount += 1;
        if (cur.firstCommitment === undefined) {
          cur.firstCommitment = (td.nft.commitment || "").toLowerCase();
        }
      }
      map.set(cat, cur);
    }
    return Array.from(map.values());
  }, [activeUtxos]);

  const nodeStatusLabel = useMemo(() => {
    try {
      const sel = resolveFulcrumSelection(network, fulcrumUrl);
      if (sel.isCluster) {
        return `Cluster Quorum (${sel.quorum}-of-${sel.urls.length})`;
      }
      return `Single server (${new URL(sel.urls[0]).hostname})`;
    } catch {
      return "Node settings";
    }
  }, [network, fulcrumUrl]);

  return (
    <div className="relative flex min-h-screen flex-col bg-[#F6F4EF] text-[#17202A]">
      <AmbientVaultBackdrop />

      <header className="sticky top-0 z-30 border-b border-[#E3DDD2] bg-[#F6F4EF]/90 backdrop-blur-xl">
        <TopBar
          network={network}
          isDeriving={state.isDeriving}
          wsStatus={wsStatus}
          nodeStatusLabel={nodeStatusLabel}
          settingsOpen={settingsOpen}
          connected={connected}
          walletAddress={walletAddress}
          walletName={walletName}
          connectorKind={connectorKind}
          hasVaultSession={state.vaults.length > 0}
          onSelectNetwork={(net) => {
            dispatch({ type: "SET_PENDING_WATCH_VAULT", vault: null });
            setNetwork(net);
          }}
          onToggleSettings={() => {
            setCustomServerInput(fulcrumUrl === FULCRUM_CLUSTER_SENTINEL ? "" : fulcrumUrl);
            setCustomBcmrInput(bcmrIndexerUrl);
            setSettingsOpen((v) => !v);
          }}
          onOpenConnectModal={() => setConnectModalOpen(true)}
          onSignOut={() => handleSignOut({ disconnectWallet: true })}
          onDisconnectWalletOnly={handleDisconnectWalletOnly}
        />

        <NodeSettingsDrawer
          open={settingsOpen}
          network={network}
          fulcrumUrl={fulcrumUrl}
          customServerInput={customServerInput}
          bcmrEnabled={bcmrEnabled}
          customBcmrInput={customBcmrInput}
          explorerId={explorerId}
          autoLockMinutes={autoLockMinutes}
          onSelectPresetFulcrum={(url) => {
            setFulcrumUrl(url);
            setCustomServerInput(url === FULCRUM_CLUSTER_SENTINEL ? "" : url);
          }}
          onChangeCustomServer={setCustomServerInput}
          onToggleBcmr={(next) => {
            setBcmrEnabled(next);
            if (!next) dispatch({ type: "CLEAR_BCMR" });
            saveBcmrPrefs({ ...loadBcmrPrefs(), enabled: next });
          }}
          onChangeCustomBcmr={setCustomBcmrInput}
          onChangeExplorer={(nextId) => {
            saveExplorerId(network, nextId);
            toast.info(`Explorer set to ${resolveExplorer(network, nextId).label}`);
          }}
          onChangeAutoLockMinutes={(mins) => {
            setAutoLockMinutes(mins);
            saveAutoLockMinutes(mins);
            toast.info(
              mins === 0 ? "Inactivity auto-lock disabled" : `Auto-lock set to ${mins} min idle`
            );
          }}
          onOpenBroadcastModal={() => {
            setBroadcastInitialRaw(undefined);
            setBroadcastModalOpen(true);
          }}
          onApply={handleApplyCustomServer}
          onClose={() => setSettingsOpen(false)}
        />
      </header>

      <main className="relative z-10 mx-auto w-full max-w-3xl flex-1 space-y-5 px-4 py-7 sm:px-6">
        {connected && walletNetworkMismatch && (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[#F2B8B5] bg-[#FDECEC] px-4 py-3 text-sm text-[#9B2226]">
            <span>
              Connected wallet is on the wrong network (expected <strong>{netCfg.name}</strong>).
            </span>
            <button
              type="button"
              onClick={() => {
                ignoreNextExternalDisconnectRef.current = true;
                void disconnect();
                setConnectModalOpen(true);
              }}
              className="rounded-lg bg-[#9B2226] px-3 py-1 text-xs font-semibold text-white transition hover:bg-[#7D1A1E]"
            >
              Reconnect
            </button>
          </div>
        )}

        {effectiveView !== "workspace" ? (
          <div className="mx-auto max-w-xl py-2">
            <VaultUnlockPanel
              key={state.sessionGen}
              isBusy={state.isDeriving}
              progress={state.deriveProgress}
              canClose={effectiveView === "unlock-target" && state.vaults.length > 0}
              unlockOnlyTarget={
                effectiveView === "unlock-target" ? state.unlockTargetVault : null
              }
              skewWarning={state.skewWarning}
              onDismissSkewWarning={() => void handleDismissSkewWarning()}
              onConfirmSkewUnlock={handleConfirmSkewUnlock}
              onClose={() => {
                void handleDismissSkewWarning();
                dispatch({ type: "CLOSE_UNLOCK_VIEW" });
              }}
              onOpenConnectModal={() => setConnectModalOpen(true)}
              onUnlockWithWallet={handleUnlockWithWallet}
              onUnlockWithMnemonic={handleUnlockWithMnemonic}
              onAddWatchVault={handleAddWatchVault}
              onImportSecret={handleImportSecret}
              onImportEncryptedBackup={handleImportEncryptedBackup}
              onImportEncryptedBundle={handleImportEncryptedBundle}
              onOpenBroadcastModal={() => {
                setBroadcastInitialRaw(undefined);
                setBroadcastModalOpen(true);
              }}
            />
          </div>
        ) : (
          activeVault && (
            <>
              <VaultHeaderCard
                network={network}
                vaults={state.vaults}
                activeVault={activeVault}
                activeBchSat={activeBchSat}
                vaultUtxosById={state.vaultUtxosById}
                activeTokenHoldings={activeTokenHoldings}
                bcmrByCategory={state.bcmrByCategory}
                lmsState={activeLmsState}
                activeTab={state.activeTab}
                canDeriveMore={Boolean(state.masterSession && state.masterSession.network === network)}
                isDeriving={state.isDeriving}
                isSyncingVaults={state.isSyncingVaults}
                onSelectVault={(vaultId) => dispatch({ type: "SET_ACTIVE_VAULT", vaultId })}
                onSelectTab={(tab) => dispatch({ type: "SET_ACTIVE_TAB", tab })}
                onDeriveNextVault={() => setAddVaultModalOpen(true)}
                onOpenBackupModal={() => setBackupModalOpen(true)}
                onRequestUnlock={() =>
                  dispatch({ type: "REQUEST_UNLOCK_TARGET", vault: activeVault })
                }
                onLockKeys={() => handleLockKeys()}
                onRenameVault={handleRenameVault}
                onRemoveVault={handleRemoveVault}
                onRotateToFreshVault={() => void handleRotateToFreshVault()}
                onRefresh={() => void syncVaultsChainData()}
              />

              {state.activeTab === "deposit" && (
                <DepositTab
                  vault={activeVault}
                  vaultUtxos={activeUtxos}
                  vaultUtxoCount={activeUtxos.length}
                  lmsState={activeLmsState}
                  walletUtxos={state.walletUtxos}
                  bcmrByCategory={state.bcmrByCategory}
                  isLoadingWalletUtxos={state.isLoadingWalletUtxos}
                  getTransport={getTransport}
                  onRefreshWallet={() => void syncWalletUtxos()}
                  onOpenConnectModal={() => setConnectModalOpen(true)}
                  onDepositSuccess={({ txid, totalDepositedBchSat, tokenCount }) => {
                    appendActivityEvent({
                      vaultId: activeVault.id,
                      kind: "deposit_sent",
                      title: "Deposit Sent",
                      detail: `Deposited ${formatSatsToBch(totalDepositedBchSat, netCfg.ticker)}${
                        tokenCount > 0 ? ` + ${tokenCount} CashToken UTXO(s)` : ""
                      } from ${walletName || "connected wallet"}.`,
                      badge: "Deposit",
                      txid,
                    });
                    schedulePostTxRefresh();
                  }}
                />
              )}

              {state.activeTab === "withdraw" && (
                <WithdrawTab
                  vault={activeVault}
                  vaultUtxos={activeUtxos}
                  walletUtxos={state.walletUtxos}
                  bcmrByCategory={state.bcmrByCategory}
                  lmsState={activeLmsState}
                  wsStatus={wsStatus}
                  prefillSweep={prefillSweep}
                  getTransport={getTransport}
                  onLmsLeavesReserved={handleLmsLeavesReserved}
                  onBroadcast={handleBroadcastVaultSpend}
                  onCoSignFeeSponsor={handleCoSignFeeSponsor}
                  onWithdrawalBroadcast={({
                    txid,
                    recipientAddress,
                    recipientSat,
                    feeSat,
                    feeSponsored,
                  }) => {
                    setPrefillSweep(null);
                    appendActivityEvent({
                      vaultId: activeVault.id,
                      kind: "withdrawal_sent",
                      title: "Withdrawal Sent",
                      detail: `Sent ${formatSatsToBch(BigInt(recipientSat), netCfg.ticker)} to ${truncateMiddle(
                        recipientAddress,
                        14,
                        8
                      )} (fee ${Number(feeSat).toLocaleString()} sat).`,
                      badge: feeSponsored ? "Fee-Sponsored" : "Self-Funded",
                      txid,
                    });
                  }}
                  onOpenConnectModal={() => setConnectModalOpen(true)}
                  onOpenBroadcastModal={(initialRaw) => {
                    setBroadcastInitialRaw(initialRaw);
                    setBroadcastModalOpen(true);
                  }}
                  onRequestUnlock={() =>
                    dispatch({ type: "REQUEST_UNLOCK_TARGET", vault: activeVault })
                  }
                />
              )}

              {state.activeTab === "activity" && (
                <ActivityTab
                  network={network}
                  vault={activeVault}
                  subTab={state.activitySubTab}
                  events={activeEvents}
                  history={activeHistory}
                  decodedHistory={decodedHistoryByVaultId[activeVault.id]}
                  isDecodingHistory={isDecodingHistory}
                  isSyncingHistory={state.isSyncingVaults}
                  onRefreshHistory={() => {
                    if (activeVault) void syncVaultsChainData([activeVault]);
                  }}
                  utxos={activeUtxos}
                  bcmrByCategory={state.bcmrByCategory}
                  onChangeSubTab={(subTab) =>
                    dispatch({ type: "SET_ACTIVITY_SUB_TAB", subTab })
                  }
                />
              )}
            </>
          )
        )}
      </main>

      <footer className="relative z-10 mt-8 border-t border-[#E3DDD2] bg-[#F6F4EF]/85">
        <div className="mx-auto max-w-4xl space-y-2.5 px-4 py-4 text-xs text-[#52606D] sm:px-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>PQVault · Universal Post-Quantum Bitcoin Cash</span>
            <div className="flex flex-wrap items-center gap-3">
              <Link
                href="/docs/formal-verification"
                className="inline-flex items-center gap-1 font-semibold text-[#1B6B4F] transition hover:underline"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                Formally Verified
              </Link>
              <span className="text-[#C8C0B2]">·</span>
              <Link href="/docs" className="transition hover:text-[#1D4E6B]">
                Docs and VM Script
              </Link>
              <span className="text-[#C8C0B2]">·</span>
              <a
                href="https://about.pqvault.cash"
                target="_blank"
                rel="noopener noreferrer"
                className="transition hover:text-[#1D4E6B]"
              >
                About
              </a>
              <span className="text-[#C8C0B2]">·</span>
              <span className="font-mono text-[#334150]">pqvault.cash</span>
            </div>
          </div>
          <DonateFooterLine />
        </div>
      </footer>

      <AddVaultModal
        open={addVaultModalOpen}
        network={network}
        activeVault={activeVault}
        isDeriving={state.isDeriving}
        onAddNextSameScheme={handleDeriveNextSameScheme}
        onAddCustomScheme={handleDeriveSchemeVault}
        onClose={() => setAddVaultModalOpen(false)}
      />

      <BackupModal
        open={backupModalOpen}
        vault={activeVault}
        unlockedVaults={state.vaults.filter((v) => v.network === network && v.hasSecret)}
        lmsState={activeLmsState}
        lmsStateByVaultId={state.lmsStateByVaultId}
        exporting={exportingBackup}
        onExport={handleExportEncryptedBackup}
        onExportBundle={handleExportEncryptedBundle}
        onClose={() => setBackupModalOpen(false)}
      />

      <BroadcastTxModal
        open={broadcastModalOpen}
        network={network}
        initialRawInput={broadcastInitialRaw}
        onBroadcast={handleBroadcastVaultSpend}
        onClose={() => setBroadcastModalOpen(false)}
      />

      <WalletConnectModal open={connectModalOpen} onClose={() => setConnectModalOpen(false)} />
    </div>
  );
}

export const PQVaultApp = SphincsVaultApp;
