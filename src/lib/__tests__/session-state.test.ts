import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import {
  createInitialVaultSessionState,
  hasWalletAnchoredSession,
  resolveEffectiveView,
  vaultSessionReducer,
} from "@/lib/vault/session-state";
import type { VaultRecord } from "@/lib/vault/public";
import type { FulcrumHistoryItem, FulcrumUtxo } from "@/lib/network/fulcrum";
import { TopBar } from "@/components/TopBar";
import { VaultHeaderCard } from "@/components/VaultHeaderCard";
import { VaultUnlockPanel } from "@/components/VaultUnlockPanel";
import { WalletProvider } from "@/contexts/WalletContext";

function makeVault(overrides: Partial<VaultRecord> = {}): VaultRecord {
  const pubkey32Hex = overrides.pubkey32Hex ?? "11".repeat(32);
  return {
    id: overrides.id ?? "mainnet:v2-cashtokens:0:abcd",
    label: overrides.label ?? "PQ Vault #0",
    index: overrides.index ?? 0,
    sourceMode: overrides.sourceMode ?? "wallet-passphrase",
    version: overrides.version ?? "v2-cashtokens",
    spec: overrides.spec ?? {
      profile: "v2-cashtokens",
      legs: [{ kind: "slhdsa-128s", pubkeyHex: pubkey32Hex }],
    },
    network: overrides.network ?? "mainnet",
    quantumSafe: true,
    hasSecret: overrides.hasSecret ?? true,
    pubkey32Hex,
    redeemScriptHex: "aa".repeat(1412),
    redeemScriptBytes: 1412,
    redeemHash32Hex: "22".repeat(32),
    lockingScriptHex: "aa20" + "22".repeat(32) + "87",
    cashAddr: "bitcoincash:pvqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq2s9x",
    tokenCashAddr: "bitcoincash:rvqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq2s9x",
    electrumScripthash: "33".repeat(32),
    sighashType: 0x61,
    usesCsCds: overrides.usesCsCds ?? false,
    expectedScriptSigBytes: 9274,
    lmsLegs: overrides.lmsLegs ?? [],
    ...overrides,
  };
}

const sampleUtxo: FulcrumUtxo = {
  tx_hash: "aa".repeat(32),
  tx_pos: 0,
  height: 890_000,
  value: 50_000,
};

const sampleHist: FulcrumHistoryItem = {
  tx_hash: "aa".repeat(32),
  height: 890_000,
};

describe("Vault Session State Machine - Clean Logout & Predictable Transitions", () => {
  it("boots cleanly into onboarding and enforces empty-vault invariant", () => {
    const initial = createInitialVaultSessionState("mainnet");
    expect(initial.view).toBe("onboarding");
    expect(initial.vaults).toHaveLength(0);
    expect(resolveEffectiveView({ view: "workspace", vaults: [] })).toBe("onboarding");
  });

  it("commits unlock into workspace and completely wipes all state on SIGN_OUT", () => {
    const v0 = makeVault();
    let s = createInitialVaultSessionState("mainnet");

    s = vaultSessionReducer(s, {
      type: "COMMIT_UNLOCK",
      sessionGen: s.sessionGen,
      session: { sourceMode: "wallet-passphrase", quantumSafe: true, network: "mainnet" },
      kept: [v0],
      utxoMap: { [v0.id]: [sampleUtxo] },
      histMap: { [v0.id]: [sampleHist] },
      selectVaultId: v0.id,
    });
    s = vaultSessionReducer(s, { type: "SET_ACTIVE_TAB", tab: "withdraw" });
    s = vaultSessionReducer(s, {
      type: "SET_WALLET_UTXOS",
      sessionGen: s.sessionGen,
      utxos: [sampleUtxo],
    });
    s = vaultSessionReducer(s, {
      type: "APPEND_ACTIVITY",
      event: {
        id: "ev1",
        network: "mainnet",
        vaultId: v0.id,
        kind: "vault_created",
        title: "Vault Created",
        detail: "Created PQ Vault #0",
        timestamp: Date.now(),
      },
    });

    expect(s.view).toBe("workspace");
    expect(s.vaults).toHaveLength(1);
    expect(s.activeTab).toBe("withdraw");
    expect(s.vaultUtxosById[v0.id]).toHaveLength(1);

    const prevGen = s.sessionGen;
    const signedOut = vaultSessionReducer(s, { type: "SIGN_OUT" });

    expect(signedOut.view).toBe("onboarding");
    expect(resolveEffectiveView(signedOut)).toBe("onboarding");
    expect(signedOut.sessionGen).toBe(prevGen + 1);
    expect(signedOut.vaults).toEqual([]);
    expect(signedOut.activeVaultId).toBeNull();
    expect(signedOut.masterSession).toBeNull();
    expect(signedOut.vaultUtxosById).toEqual({});
    expect(signedOut.vaultHistoryById).toEqual({});
    expect(signedOut.walletUtxos).toEqual([]);
    expect(signedOut.activityEvents).toEqual([]);
    expect(signedOut.bcmrByCategory).toEqual({});
    expect(signedOut.unlockTargetVault).toBeNull();
    expect(signedOut.skewWarning).toBeNull();
    expect(signedOut.pendingSkewUnlock).toBeNull();
    expect(signedOut.activeTab).toBe("deposit");
    expect(signedOut.activitySubTab).toBe("history");
  });

  it("drops all stale in-flight Fulcrum/worker responses after SIGN_OUT", () => {
    const v0 = makeVault();
    let s = createInitialVaultSessionState("mainnet");
    const staleGen = s.sessionGen;

    s = vaultSessionReducer(s, { type: "SIGN_OUT" });
    expect(s.sessionGen).toBe(staleGen + 1);

    // Simulate stale responses arriving AFTER sign-out
    s = vaultSessionReducer(s, {
      type: "APPLY_VAULT_CHAIN_DATA",
      sessionGen: staleGen,
      utxos: { [v0.id]: [sampleUtxo] },
      history: { [v0.id]: [sampleHist] },
    });
    s = vaultSessionReducer(s, {
      type: "SET_WALLET_UTXOS",
      sessionGen: staleGen,
      utxos: [sampleUtxo],
    });
    s = vaultSessionReducer(s, {
      type: "COMMIT_UNLOCK",
      sessionGen: staleGen,
      session: { sourceMode: "wallet-passphrase", quantumSafe: true, network: "mainnet" },
      kept: [v0],
      utxoMap: { [v0.id]: [sampleUtxo] },
      histMap: { [v0.id]: [sampleHist] },
    });
    s = vaultSessionReducer(s, {
      type: "MERGE_VAULTS",
      sessionGen: staleGen,
      incoming: [v0],
      openWorkspace: true,
    });

    expect(s.view).toBe("onboarding");
    expect(s.vaults).toEqual([]);
    expect(s.vaultUtxosById).toEqual({});
    expect(s.walletUtxos).toEqual([]);
  });

  it("detects wallet-anchored sessions even when mixed with watch-only or PQ-seed vaults", () => {
    const walletVault = makeVault({
      id: "v-wallet",
      sourceMode: "wallet-passphrase",
      hasSecret: false,
    });
    const watchProof = makeVault({
      id: "v-watch",
      index: -1,
      sourceMode: "watch-only",
      hasSecret: false,
    });
    const pqSeedVault = makeVault({
      id: "v-pq",
      sourceMode: "pq-mnemonic",
      hasSecret: true,
    });

    // Regression: previously `.every()` returned false when Mainnet Proof was also present
    expect(
      hasWalletAnchoredSession({ masterSession: null, vaults: [watchProof, walletVault] })
    ).toBe(true);
    expect(
      hasWalletAnchoredSession({
        masterSession: { sourceMode: "wallet-passphrase", quantumSafe: true, network: "mainnet" },
        vaults: [],
      })
    ).toBe(true);
    expect(
      hasWalletAnchoredSession({ masterSession: null, vaults: [watchProof, pqSeedVault] })
    ).toBe(false);
  });

  it("handles focused Withdraw unlock-target flow and returns cleanly on cancel or success", () => {
    const watchVault = makeVault({ hasSecret: false });
    const unlockedVault = makeVault({ hasSecret: true });
    let s = createInitialVaultSessionState("mainnet");

    s = vaultSessionReducer(s, {
      type: "HYDRATE_NETWORK_CACHE",
      network: "mainnet",
      cachedVaults: [watchVault],
      cachedActivity: [],
    });
    s = vaultSessionReducer(s, { type: "SET_ACTIVE_TAB", tab: "withdraw" });
    s = vaultSessionReducer(s, { type: "REQUEST_UNLOCK_TARGET", vault: watchVault });

    expect(s.view).toBe("unlock-target");
    expect(s.unlockTargetVault?.id).toBe(watchVault.id);

    // Cancel returns directly to withdraw tab
    const cancelled = vaultSessionReducer(s, { type: "CLOSE_UNLOCK_VIEW" });
    expect(cancelled.view).toBe("workspace");
    expect(cancelled.activeTab).toBe("withdraw");
    expect(cancelled.unlockTargetVault).toBeNull();

    // Matching unlock commits into workspace with secret loaded and preserves activeTab
    const unlocked = vaultSessionReducer(s, {
      type: "COMMIT_UNLOCK",
      sessionGen: s.sessionGen,
      session: { sourceMode: "wallet-passphrase", quantumSafe: true, network: "mainnet" },
      kept: [unlockedVault],
      utxoMap: {},
      histMap: {},
      selectVaultId: unlockedVault.id,
    });
    expect(unlocked.view).toBe("workspace");
    expect(unlocked.activeTab).toBe("withdraw");
    expect(unlocked.vaults[0]?.hasSecret).toBe(true);
    expect(unlocked.unlockTargetVault).toBeNull();
  });

  it("switches network cleanly, resetting volatile session state and incrementing sessionGen", () => {
    const vMain = makeVault({ network: "mainnet" });
    let s = createInitialVaultSessionState("mainnet");
    s = vaultSessionReducer(s, {
      type: "COMMIT_UNLOCK",
      sessionGen: s.sessionGen,
      session: { sourceMode: "pq-mnemonic", quantumSafe: true, network: "mainnet" },
      kept: [vMain],
      utxoMap: { [vMain.id]: [sampleUtxo] },
      histMap: {},
    });

    const switched = vaultSessionReducer(s, {
      type: "SWITCH_NETWORK",
      network: "chipnet",
      cachedVaults: [],
      cachedActivity: [],
    });

    expect(switched.network).toBe("chipnet");
    expect(switched.sessionGen).toBe(s.sessionGen + 1);
    expect(switched.view).toBe("onboarding");
    expect(switched.vaults).toEqual([]);
    expect(switched.masterSession).toBeNull();
    expect(switched.vaultUtxosById).toEqual({});
  });
});

describe("TopBar & VaultHeaderCard - Unified Sign Out UX (Zero Duplication)", () => {
  const noop = () => undefined;

  it("renders a single labeled Sign Out button in TopBar when connected with an active vault", () => {
    const html = renderToStaticMarkup(
      React.createElement(TopBar, {
        network: "mainnet",
        isDeriving: false,
        wsStatus: "connected",
        settingsOpen: false,
        connected: true,
        walletAddress: "bitcoincash:qp3wjpa3tjlj042z2wv7hahsldgwhwy0rq9sywjpyy",
        walletName: "Cashonize",
        connectorKind: "injected",
        hasVaultSession: true,
        onSelectNetwork: noop,
        onToggleSettings: noop,
        onOpenConnectModal: noop,
        onSignOut: noop,
        onDisconnectWalletOnly: noop,
      })
    );
    expect(html).toContain("PQVault");
    expect(html).toContain("Cashonize");
    expect(html).toContain("Sign Out");
    expect(html).toContain('aria-label="Sign out and disconnect wallet"');
  });

  it("renders Connect + Sign Out in TopBar for standalone PQ-seed vaults without a BCH wallet", () => {
    const html = renderToStaticMarkup(
      React.createElement(TopBar, {
        network: "mainnet",
        isDeriving: false,
        wsStatus: "connected",
        settingsOpen: false,
        connected: false,
        walletAddress: null,
        walletName: null,
        connectorKind: null,
        hasVaultSession: true,
        onSelectNetwork: noop,
        onToggleSettings: noop,
        onOpenConnectModal: noop,
        onSignOut: noop,
        onDisconnectWalletOnly: noop,
      })
    );
    expect(html).toContain("Connect");
    expect(html).toContain("Sign Out");
  });

  it("does NOT render a duplicate Sign Out button inside VaultHeaderCard", () => {
    const v0 = makeVault({ hasSecret: true });
    const html = renderToStaticMarkup(
      React.createElement(VaultHeaderCard, {
        network: "mainnet",
        vaults: [v0],
        activeVault: v0,
        activeBchSat: 50_000n,
        vaultUtxosById: { [v0.id]: [sampleUtxo] },
        activeTokenHoldings: [],
        bcmrByCategory: {},
        activeTab: "deposit",
        canDeriveMore: true,
        isDeriving: false,
        isSyncingVaults: false,
        onSelectVault: noop,
        onSelectTab: noop,
        onDeriveNextVault: noop,
        onOpenBackupModal: noop,
        onRequestUnlock: noop,
        onLockKeys: noop,
        onRenameVault: noop,
        onRemoveVault: noop,
        onRotateToFreshVault: noop,
        onRefresh: noop,
      })
    );
    expect(html).toContain("PQ Vault #0");
    expect(html).toContain("Unlocked");
    expect(html).toContain("Add Vault");
    expect(html).toContain("Backup");
    expect(html).not.toContain("Sign Out");
  });

  it("hides Create New and Import tabs in VaultUnlockPanel when unlocking a specific Withdraw target", () => {
    const v0 = makeVault({ hasSecret: false });
    const asyncNoop = async () => "committed" as const;
    const asyncVoid = async () => undefined;

    const unlockOnlyHtml = renderToStaticMarkup(
      React.createElement(WalletProvider, {
        network: "mainnet",
        setNetwork: noop,
        children: React.createElement(VaultUnlockPanel, {
          isBusy: false,
          progress: null,
          canClose: true,
          unlockOnlyTarget: v0,
          onOpenConnectModal: noop,
          onUnlockWithWallet: asyncNoop,
          onUnlockWithMnemonic: asyncNoop,
          onAddWatchVault: noop,
          onImportSecret: asyncVoid,
          onImportEncryptedBackup: asyncVoid,
        }),
      })
    );
    expect(unlockOnlyHtml).toContain("Unlock PQ Vault #0");
    expect(unlockOnlyHtml).not.toContain("Create New");
    expect(unlockOnlyHtml).not.toContain(">Import<");

    const onboardingHtml = renderToStaticMarkup(
      React.createElement(WalletProvider, {
        network: "mainnet",
        setNetwork: noop,
        children: React.createElement(VaultUnlockPanel, {
          isBusy: false,
          progress: null,
          canClose: false,
          unlockOnlyTarget: null,
          onOpenConnectModal: noop,
          onUnlockWithWallet: asyncNoop,
          onUnlockWithMnemonic: asyncNoop,
          onAddWatchVault: noop,
          onImportSecret: asyncVoid,
          onImportEncryptedBackup: asyncVoid,
        }),
      })
    );
    expect(onboardingHtml).toContain("Create New");
    expect(onboardingHtml).toContain("Open Existing");
    expect(onboardingHtml).toContain("Import");
  });
});
