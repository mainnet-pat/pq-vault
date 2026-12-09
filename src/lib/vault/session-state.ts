import type { BcmrMetadataMap } from "@/lib/bch/bcmr";
import { mergeBcmrMaps } from "@/lib/bch/bcmr";
import type { BchNetworkId } from "@/lib/network/config";
import type { FulcrumHistoryItem, FulcrumUtxo } from "@/lib/network/fulcrum";
import type { VaultLockingType, VaultProfileId, VaultRecord } from "@/lib/vault/public";
import type { LmsLegTrackerState } from "@/lib/vault/lms-state";
import type { VaultCryptoProgress } from "@/lib/vault/worker-client";
import type { VaultActivityEvent } from "@/lib/vault/activity";
import { MAX_ACTIVITY_EVENTS } from "@/lib/vault/activity";

export type VaultWorkspaceTab = "deposit" | "withdraw" | "activity";
export type VaultViewMode = "onboarding" | "unlock-target" | "workspace";

/** Non-secret UI metadata only - masterSecret & seckeys stay strictly inside vault.worker.ts. */
export interface ActiveSessionMeta {
  sourceMode: "wallet-passphrase" | "pq-mnemonic";
  quantumSafe: boolean;
  network: BchNetworkId;
  defaultProfile?: VaultProfileId;
  defaultLockingType?: VaultLockingType;
}

export interface UnlockSkewWarning {
  /** True when unlocking a specific target vault and the derived address mismatched. */
  hardReject: boolean;
  /** Distinct human-readable skew markers, e.g. ["Address Skew", "Balance Skew", "0 Balance · 0 Txs"]. */
  markers: string[];
  title: string;
  explanation: string;
  derivedLabel: string;
  derivedAddress: string;
  derivedBalanceSat: string;
  derivedTxCount: number;
  expectedVault?: {
    label: string;
    address: string;
    balanceSat: string;
  };
}

export interface PendingSkewUnlock {
  session: ActiveSessionMeta;
  intent: "create" | "open";
  kept: VaultRecord[];
  utxoMap: Record<string, FulcrumUtxo[]>;
  histMap: Record<string, FulcrumHistoryItem[]>;
  selectVaultId: string;
}

export interface VaultSessionState {
  network: BchNetworkId;
  /** Monotonic generation incremented on every sign-out or network switch to reject stale async updates. */
  sessionGen: number;
  /**
   * Explicit top-level screen mode:
   * - "onboarding": Create New / Open Existing / Import welcome card (always active when vaults is empty)
   * - "unlock-target": Focused unlock prompt for a specific watch-only vault (hides Create / Import)
   * - "workspace": Active vault hero card + Deposit / Withdraw / Activity tabs
   */
  view: VaultViewMode;
  masterSession: ActiveSessionMeta | null;
  vaults: VaultRecord[];
  activeVaultId: string | null;
  activeTab: VaultWorkspaceTab;
  activitySubTab: "history" | "coins";
  activityEvents: VaultActivityEvent[];
  unlockTargetVault: VaultRecord | null;
  skewWarning: UnlockSkewWarning | null;
  pendingSkewUnlock: PendingSkewUnlock | null;
  pendingWatchVault: VaultRecord | null;
  isDeriving: boolean;
  deriveProgress: VaultCryptoProgress | null;
  vaultUtxosById: Record<string, FulcrumUtxo[]>;
  vaultHistoryById: Record<string, FulcrumHistoryItem[]>;
  lmsStateByVaultId: Record<string, LmsLegTrackerState[]>;
  walletUtxos: FulcrumUtxo[];
  bcmrByCategory: BcmrMetadataMap;
  isSyncingVaults: boolean;
  isLoadingWalletUtxos: boolean;
}

export type VaultSessionAction =
  | { type: "SIGN_OUT" }
  | { type: "LOCK_SECRETS" }
  | { type: "RENAME_VAULT"; vaultId: string; label: string }
  | { type: "REMOVE_VAULT"; vaultId: string }
  | {
      type: "SWITCH_NETWORK";
      network: BchNetworkId;
      cachedVaults: VaultRecord[];
      cachedActivity: VaultActivityEvent[];
      preservePendingWatch?: boolean;
    }
  | {
      type: "HYDRATE_NETWORK_CACHE";
      network: BchNetworkId;
      cachedVaults: VaultRecord[];
      cachedActivity: VaultActivityEvent[];
    }
  | { type: "SET_ACTIVE_VAULT"; vaultId: string }
  | { type: "SET_ACTIVE_TAB"; tab: VaultWorkspaceTab }
  | { type: "SET_ACTIVITY_SUB_TAB"; subTab: "history" | "coins" }
  | { type: "REQUEST_UNLOCK_TARGET"; vault: VaultRecord }
  | { type: "CLOSE_UNLOCK_VIEW" }
  | { type: "START_DERIVING"; progress?: VaultCryptoProgress | null }
  | { type: "SET_DERIVE_PROGRESS"; sessionGen: number; progress: VaultCryptoProgress | null }
  | { type: "FINISH_DERIVING"; sessionGen: number }
  | {
      type: "COMMIT_UNLOCK";
      sessionGen: number;
      session: ActiveSessionMeta;
      kept: VaultRecord[];
      utxoMap: Record<string, FulcrumUtxo[]>;
      histMap: Record<string, FulcrumHistoryItem[]>;
      selectVaultId?: string;
    }
  | {
      type: "SHOW_SKEW_WARNING";
      sessionGen: number;
      warning: UnlockSkewWarning;
      pendingUnlock: PendingSkewUnlock | null;
      clearMasterSession?: boolean;
    }
  | { type: "DISMISS_SKEW_WARNING" }
  | {
      type: "MERGE_VAULTS";
      sessionGen: number;
      incoming: VaultRecord[];
      selectFirst?: boolean;
      openWorkspace?: boolean;
    }
  | { type: "SET_PENDING_WATCH_VAULT"; vault: VaultRecord | null }
  | { type: "APPEND_ACTIVITY"; event: VaultActivityEvent }
  | { type: "SET_SYNCING_VAULTS"; sessionGen: number; syncing: boolean }
  | {
      type: "APPLY_VAULT_CHAIN_DATA";
      sessionGen: number;
      utxos: Record<string, FulcrumUtxo[]>;
      history: Record<string, FulcrumHistoryItem[]>;
    }
  | {
      type: "APPLY_LMS_STATE";
      sessionGen: number;
      updates: Record<string, LmsLegTrackerState[]>;
    }
  | { type: "SET_LOADING_WALLET_UTXOS"; sessionGen: number; loading: boolean }
  | { type: "SET_WALLET_UTXOS"; sessionGen: number; utxos: FulcrumUtxo[] }
  | { type: "CLEAR_WALLET_UTXOS" }
  | { type: "MERGE_BCMR"; sessionGen: number; updates: BcmrMetadataMap }
  | { type: "CLEAR_BCMR" };

export function createInitialVaultSessionState(network: BchNetworkId): VaultSessionState {
  return {
    network,
    sessionGen: 0,
    view: "onboarding",
    masterSession: null,
    vaults: [],
    activeVaultId: null,
    activeTab: "deposit",
    activitySubTab: "history",
    activityEvents: [],
    unlockTargetVault: null,
    skewWarning: null,
    pendingSkewUnlock: null,
    pendingWatchVault: null,
    isDeriving: false,
    deriveProgress: null,
    vaultUtxosById: {},
    vaultHistoryById: {},
    lmsStateByVaultId: {},
    walletUtxos: [],
    bcmrByCategory: {},
    isSyncingVaults: false,
    isLoadingWalletUtxos: false,
  };
}

export function mergeVaultLists(
  existing: VaultRecord[],
  incoming: VaultRecord[],
  network: BchNetworkId
): VaultRecord[] {
  const map = new Map<string, VaultRecord>();
  for (const v of existing) {
    if (v.network === network) map.set(v.id, v);
  }
  for (const v of incoming) {
    if (v.network !== network) continue;
    const prev = map.get(v.id);
    map.set(v.id, {
      ...v,
      label: prev?.label && (v.index < 0 || !v.label) ? prev.label : v.label,
    });
  }
  return Array.from(map.values()).sort((a, b) => {
    if (a.index >= 0 && b.index >= 0) {
      if (a.version !== b.version) return a.version.localeCompare(b.version);
      return a.index - b.index;
    }
    if (a.index >= 0) return -1;
    if (b.index >= 0) return 1;
    return a.label.localeCompare(b.label);
  });
}

/**
 * Returns true if any currently loaded vault or active master session is anchored to the connected BCH wallet.
 * Used when the wallet disconnects externally or switches accounts to ensure no wallet-derived PQ vault lingers.
 */
export function hasWalletAnchoredSession(state: Pick<VaultSessionState, "masterSession" | "vaults">): boolean {
  return (
    state.masterSession?.sourceMode === "wallet-passphrase" ||
    state.vaults.some((v) => v.sourceMode === "wallet-passphrase")
  );
}

/** Enforces the core UI invariant: workspace/unlock-target can NEVER render when vaults is empty. */
export function resolveEffectiveView(state: Pick<VaultSessionState, "view" | "vaults">): VaultViewMode {
  if (state.vaults.length === 0) return "onboarding";
  return state.view;
}

export function vaultSessionReducer(
  state: VaultSessionState,
  action: VaultSessionAction
): VaultSessionState {
  switch (action.type) {
    case "SIGN_OUT":
      return {
        ...createInitialVaultSessionState(state.network),
        sessionGen: state.sessionGen + 1,
      };

    case "LOCK_SECRETS":
      return {
        ...state,
        masterSession: null,
        vaults: state.vaults.map((v) => (v.hasSecret ? { ...v, hasSecret: false } : v)),
        unlockTargetVault: null,
        skewWarning: null,
        pendingSkewUnlock: null,
      };

    case "RENAME_VAULT": {
      const trimmed = action.label.trim();
      if (!trimmed) return state;
      if (!state.vaults.some((v) => v.id === action.vaultId)) return state;
      return {
        ...state,
        vaults: state.vaults.map((v) =>
          v.id === action.vaultId ? { ...v, label: trimmed.slice(0, 64) } : v
        ),
      };
    }

    case "REMOVE_VAULT": {
      if (!state.vaults.some((v) => v.id === action.vaultId)) return state;
      const remaining = state.vaults.filter((v) => v.id !== action.vaultId);
      const nextUtxos = { ...state.vaultUtxosById };
      delete nextUtxos[action.vaultId];
      const nextHistory = { ...state.vaultHistoryById };
      delete nextHistory[action.vaultId];
      const nextLms = { ...state.lmsStateByVaultId };
      delete nextLms[action.vaultId];
      const nextActiveId =
        state.activeVaultId === action.vaultId
          ? (remaining[0]?.id ?? null)
          : state.activeVaultId;
      return {
        ...state,
        vaults: remaining,
        activeVaultId: nextActiveId,
        view: remaining.length > 0 ? "workspace" : "onboarding",
        vaultUtxosById: nextUtxos,
        vaultHistoryById: nextHistory,
        lmsStateByVaultId: nextLms,
        unlockTargetVault:
          state.unlockTargetVault?.id === action.vaultId ? null : state.unlockTargetVault,
      };
    }

    case "SWITCH_NETWORK": {
      const nextVaults = action.cachedVaults.filter((v) => v.network === action.network);
      return {
        ...createInitialVaultSessionState(action.network),
        sessionGen: state.sessionGen + 1,
        vaults: nextVaults,
        activeVaultId: nextVaults[0]?.id ?? null,
        view: nextVaults.length > 0 ? "workspace" : "onboarding",
        activityEvents: action.cachedActivity,
        pendingWatchVault: action.preservePendingWatch ? state.pendingWatchVault : null,
      };
    }

    case "HYDRATE_NETWORK_CACHE": {
      if (action.network !== state.network) return state;
      const nextVaults = action.cachedVaults.filter((v) => v.network === state.network);
      const nextActiveId =
        state.activeVaultId && nextVaults.some((v) => v.id === state.activeVaultId)
          ? state.activeVaultId
          : (nextVaults[0]?.id ?? null);
      return {
        ...state,
        vaults: nextVaults,
        activeVaultId: nextActiveId,
        view: nextVaults.length > 0 ? "workspace" : "onboarding",
        activityEvents: action.cachedActivity,
      };
    }

    case "SET_ACTIVE_VAULT":
      if (!state.vaults.some((v) => v.id === action.vaultId)) return state;
      return { ...state, activeVaultId: action.vaultId };

    case "SET_ACTIVE_TAB":
      return { ...state, activeTab: action.tab };

    case "SET_ACTIVITY_SUB_TAB":
      return { ...state, activitySubTab: action.subTab };

    case "REQUEST_UNLOCK_TARGET":
      return {
        ...state,
        view: "unlock-target",
        unlockTargetVault: action.vault,
        skewWarning: null,
        pendingSkewUnlock: null,
      };

    case "CLOSE_UNLOCK_VIEW":
      return {
        ...state,
        view: state.vaults.length > 0 ? "workspace" : "onboarding",
        unlockTargetVault: null,
        skewWarning: null,
        pendingSkewUnlock: null,
      };

    case "START_DERIVING":
      return {
        ...state,
        isDeriving: true,
        deriveProgress: action.progress ?? null,
        skewWarning: null,
        pendingSkewUnlock: null,
      };

    case "SET_DERIVE_PROGRESS":
      if (action.sessionGen !== state.sessionGen) return state;
      return { ...state, deriveProgress: action.progress };

    case "FINISH_DERIVING":
      if (action.sessionGen !== state.sessionGen) return state;
      return { ...state, isDeriving: false, deriveProgress: null };

    case "COMMIT_UNLOCK": {
      if (action.sessionGen !== state.sessionGen) return state;
      if (action.session.network !== state.network) return state;
      const merged = mergeVaultLists(state.vaults, action.kept, state.network);
      const nextActive =
        (action.selectVaultId && merged.some((v) => v.id === action.selectVaultId)
          ? action.selectVaultId
          : action.kept[0]?.id) ??
        merged[0]?.id ??
        null;
      return {
        ...state,
        view: merged.length > 0 ? "workspace" : "onboarding",
        masterSession: action.session,
        vaults: merged,
        activeVaultId: nextActive,
        vaultUtxosById: { ...state.vaultUtxosById, ...action.utxoMap },
        vaultHistoryById: { ...state.vaultHistoryById, ...action.histMap },
        unlockTargetVault: null,
        skewWarning: null,
        pendingSkewUnlock: null,
        isDeriving: false,
        deriveProgress: null,
      };
    }

    case "SHOW_SKEW_WARNING": {
      if (action.sessionGen !== state.sessionGen) return state;
      return {
        ...state,
        skewWarning: action.warning,
        pendingSkewUnlock: action.pendingUnlock,
        masterSession: action.clearMasterSession ? null : state.masterSession,
        isDeriving: false,
        deriveProgress: null,
      };
    }

    case "DISMISS_SKEW_WARNING":
      return {
        ...state,
        skewWarning: null,
        pendingSkewUnlock: null,
        masterSession: state.pendingSkewUnlock ? null : state.masterSession,
      };

    case "MERGE_VAULTS": {
      if (action.sessionGen !== state.sessionGen) return state;
      const matching = action.incoming.filter((v) => v.network === state.network);
      if (matching.length === 0) return state;
      const merged = mergeVaultLists(state.vaults, matching, state.network);
      const nextActive = action.selectFirst
        ? matching[0].id
        : (state.activeVaultId ?? merged[0]?.id ?? null);
      return {
        ...state,
        vaults: merged,
        activeVaultId: nextActive,
        view: action.openWorkspace ? "workspace" : state.view,
        unlockTargetVault: action.openWorkspace ? null : state.unlockTargetVault,
        skewWarning: action.openWorkspace ? null : state.skewWarning,
        pendingSkewUnlock: action.openWorkspace ? null : state.pendingSkewUnlock,
      };
    }

    case "SET_PENDING_WATCH_VAULT":
      return { ...state, pendingWatchVault: action.vault };

    case "APPEND_ACTIVITY": {
      if (action.event.network !== state.network) return state;
      return {
        ...state,
        activityEvents: [action.event, ...state.activityEvents].slice(0, MAX_ACTIVITY_EVENTS),
      };
    }

    case "SET_SYNCING_VAULTS":
      if (action.sessionGen !== state.sessionGen) return state;
      return { ...state, isSyncingVaults: action.syncing };

    case "APPLY_VAULT_CHAIN_DATA":
      if (action.sessionGen !== state.sessionGen) return state;
      return {
        ...state,
        vaultUtxosById: { ...state.vaultUtxosById, ...action.utxos },
        vaultHistoryById: { ...state.vaultHistoryById, ...action.history },
      };

    case "APPLY_LMS_STATE":
      if (action.sessionGen !== state.sessionGen) return state;
      return {
        ...state,
        lmsStateByVaultId: { ...state.lmsStateByVaultId, ...action.updates },
      };

    case "SET_LOADING_WALLET_UTXOS":
      if (action.sessionGen !== state.sessionGen) return state;
      return { ...state, isLoadingWalletUtxos: action.loading };

    case "SET_WALLET_UTXOS":
      if (action.sessionGen !== state.sessionGen) return state;
      return { ...state, walletUtxos: action.utxos };

    case "CLEAR_WALLET_UTXOS":
      return { ...state, walletUtxos: [], isLoadingWalletUtxos: false };

    case "MERGE_BCMR":
      if (action.sessionGen !== state.sessionGen) return state;
      return {
        ...state,
        bcmrByCategory: mergeBcmrMaps(state.bcmrByCategory, action.updates),
      };

    case "CLEAR_BCMR":
      return { ...state, bcmrByCategory: {} };
  }
}
