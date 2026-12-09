"use client";

import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import Client from "@walletconnect/sign-client";
import type { SessionTypes } from "@walletconnect/types";
import { getSdkError } from "@walletconnect/utils";
import {
  type Input,
  type Output,
  decodeTransactionBch,
  hashTransaction,
  isHex,
  stringify,
} from "@bitauth/libauth";
import type {
  BchAnnouncedProviderDetail,
  BchInjectedProvider,
  BchInjectedProviderInfo,
} from "@/types/bch-providers";
import {
  BCH_NETWORKS,
  type BchNetworkId,
  WC_PROJECT_ID,
  WC_RELAY_URL,
} from "@/lib/network/config";
import { decodeAddress } from "@/lib/bch/cashaddr";
import { hexToBytes } from "@/lib/crypto/bytes";

export interface SignTransactionOptions {
  transaction: string;
  sourceOutputs: Array<Input & Output>;
  broadcast?: boolean;
  userPrompt?: string;
}

export interface SignTransactionResult {
  signedTransaction: string;
  signedTransactionHash: string;
}

export interface SignMessageOptions {
  message: string;
  userPrompt?: string;
}

export type ActiveConnectorKind = "injected" | "wc2" | null;

export interface DiscoveredInjectedWallet {
  id: string;
  info: BchInjectedProviderInfo;
  provider: BchInjectedProvider;
}

export interface WalletContextValue {
  network: BchNetworkId;
  setNetwork: (net: BchNetworkId) => void;
  connected: boolean;
  connecting: boolean;
  address: string | null;
  /** True when the connected wallet address/session belongs to a different network than `network`. */
  walletNetworkMismatch: boolean;
  connectorKind: ActiveConnectorKind;
  walletName: string | null;
  walletIcon: string | null;
  discoveredProviders: DiscoveredInjectedWallet[];
  connectInjected: (wallet: DiscoveredInjectedWallet) => Promise<string>;
  connectWalletConnect: (onUri: (uri: string) => void) => Promise<string>;
  disconnect: () => Promise<void>;
  signTransaction: (opts: SignTransactionOptions) => Promise<SignTransactionResult>;
  signMessage: (opts: SignMessageOptions) => Promise<string>;
}

const WalletContext = createContext<WalletContextValue | null>(null);

const DAPP_METADATA = {
  name: "PQVault",
  description:
    "Formally verified Post-Quantum & Hybrid Bitcoin Cash Vaults (P2SH20 & P2SH32 + CashTokens)",
  url: typeof window !== "undefined" ? window.location.origin : "https://pqvault.cash",
  icons: [
    typeof window !== "undefined"
      ? `${window.location.origin}/brand/pqvault-mark.svg`
      : "https://pqvault.cash/brand/pqvault-mark.svg",
  ],
};

const STORAGE_CONNECTOR_KEY = "sphincs_vault_connector_v1";
const HEX_64_RE = /^[0-9a-f]{64}$/;

/**
 * Remove all WalletConnect v2 (`wc@2:*`) persistence entries from `localStorage`
 * so disconnect / Sign Out leaves no WalletConnect session or address residue.
 */
export function purgeWalletConnectStorage(): void {
  if (typeof window === "undefined") return;
  try {
    const keysToRemove: string[] = [];
    for (let i = 0; i < localStorage.length; i++) {
      const key = localStorage.key(i);
      if (key && key.startsWith("wc@2:")) {
        keysToRemove.push(key);
      }
    }
    for (const key of keysToRemove) {
      localStorage.removeItem(key);
    }
  } catch {
    // ignore storage errors
  }
}

function validateSignedTransactionResult(
  raw: unknown,
  providerLabel: string
): SignTransactionResult {
  if (!raw || typeof raw !== "object") {
    throw new Error(`${providerLabel} transaction signing cancelled or rejected`);
  }
  const obj = raw as Partial<SignTransactionResult>;
  const signedTxRaw =
    typeof obj.signedTransaction === "string" ? obj.signedTransaction.trim().toLowerCase() : "";
  const providedHash =
    typeof obj.signedTransactionHash === "string"
      ? obj.signedTransactionHash.trim().toLowerCase()
      : "";
  const hasValidProvidedHash = HEX_64_RE.test(providedHash);

  if (signedTxRaw) {
    if (signedTxRaw.length % 2 !== 0 || !isHex(signedTxRaw)) {
      throw new Error(`${providerLabel} returned malformed signedTransaction hex`);
    }
    const txBytes = hexToBytes(signedTxRaw);
    const decoded = decodeTransactionBch(txBytes);
    if (typeof decoded === "string") {
      throw new Error(`${providerLabel} returned an invalid signed transaction: ${decoded}`);
    }
    const computedTxid = hashTransaction(txBytes).toLowerCase();
    if (!HEX_64_RE.test(computedTxid)) {
      throw new Error(`${providerLabel} signed transaction produced an invalid TXID`);
    }
    if (providedHash && (!hasValidProvidedHash || providedHash !== computedTxid)) {
      throw new Error(
        `${providerLabel} signedTransactionHash mismatch: expected ${computedTxid.slice(0, 16)}…, got ${providedHash.slice(0, 16)}…`
      );
    }
    return {
      signedTransaction: signedTxRaw,
      signedTransactionHash: computedTxid,
    };
  }

  if (hasValidProvidedHash) {
    return {
      signedTransaction: "",
      signedTransactionHash: providedHash,
    };
  }

  throw new Error(
    `${providerLabel} did not return a valid signed transaction or 64-character hex TXID`
  );
}

function normalizeAddress(addr: string | undefined | null): string | null {
  if (!addr || typeof addr !== "string") return null;
  const trimmed = addr.trim();
  if (!trimmed) return null;
  // Strip strict CAIP-10 prefix ("bch:bitcoincash:bitcoincash:q..." or "bch:bitcoincash:q...")
  if (trimmed.startsWith("bch:bitcoincash:bitcoincash:")) return trimmed.slice("bch:bitcoincash:".length);
  if (trimmed.startsWith("bch:bchtest:bchtest:")) return trimmed.slice("bch:bchtest:".length);
  if (trimmed.startsWith("bch:")) return trimmed.slice(4);
  return trimmed;
}

function extractWcSessionChains(session: SessionTypes.Struct | null): string[] {
  if (!session) return [];
  const explicit = session.namespaces?.bch?.chains ?? [];
  if (explicit.length > 0) return explicit;
  const fromAccounts = (session.namespaces?.bch?.accounts ?? [])
    .map((acc) => {
      const parts = acc.split(":");
      return parts.length >= 2 ? `${parts[0]}:${parts[1]}` : "";
    })
    .filter(Boolean);
  return Array.from(new Set(fromAccounts));
}

let wcClientPromise: Promise<Client> | null = null;
function getWcClient(): Promise<Client> {
  if (!WC_PROJECT_ID) {
    return Promise.reject(
      new Error("WalletConnect v2 requires NEXT_PUBLIC_WC_PROJECT_ID to be configured.")
    );
  }
  if (!wcClientPromise) {
    wcClientPromise = Client.init({
      projectId: WC_PROJECT_ID,
      relayUrl: WC_RELAY_URL,
      metadata: {
        name: DAPP_METADATA.name,
        description: DAPP_METADATA.description,
        url: typeof window !== "undefined" ? window.location.origin : "https://pqvault.cash",
        icons: ["https://pqvault.cash/brand/pqvault-mark.svg"],
      },
    }).catch((err) => {
      wcClientPromise = null;
      throw err;
    });
  }
  return wcClientPromise;
}

export function WalletProvider({
  children,
  network,
  setNetwork,
}: {
  children: React.ReactNode;
  network: BchNetworkId;
  setNetwork: (net: BchNetworkId) => void;
}) {
  const [discoveredProviders, setDiscoveredProviders] = useState<DiscoveredInjectedWallet[]>([]);
  const [connected, setConnected] = useState(false);
  const [connecting, setConnecting] = useState(false);
  const [address, setAddress] = useState<string | null>(null);
  const [connectorKind, setConnectorKind] = useState<ActiveConnectorKind>(null);
  const [walletName, setWalletName] = useState<string | null>(null);
  const [walletIcon, setWalletIcon] = useState<string | null>(null);
  const [wcSessionChains, setWcSessionChains] = useState<string[]>([]);

  const injectedRef = useRef<BchInjectedProvider | null>(null);
  const wcClientRef = useRef<Client | null>(null);
  const wcSessionRef = useRef<SessionTypes.Struct | null>(null);
  const cleanupListenersRef = useRef<(() => void) | null>(null);
  const connectionGenRef = useRef(0);
  const manuallyDisconnectedRef = useRef(false);
  const autoRestoreStartedRef = useRef(false);
  const networkRef = useRef<BchNetworkId>(network);
  networkRef.current = network;

  const chainId = BCH_NETWORKS[network].wcChainId;
  const expectedPrefix = BCH_NETWORKS[network].cashAddrPrefix;

  // Detect if the connected wallet address (CashAddr OR Legacy Base58) or active WC2 session
  // does not match the active network.
  const walletNetworkMismatch = useMemo(() => {
    if (!connected || !address) return false;
    try {
      decodeAddress(address, expectedPrefix, true);
    } catch {
      return true;
    }
    if (connectorKind === "wc2") {
      if (wcSessionChains.length > 0 && !wcSessionChains.includes(chainId)) {
        return true;
      }
    }
    return false;
  }, [connected, address, expectedPrefix, connectorKind, chainId, wcSessionChains]);

  // ─── Discover browser injected BCH providers (EIP-6963 + Cashonize + Paytaca) ───
  useEffect(() => {
    if (typeof window === "undefined") return;
    const seenByRdns = new Map<string, DiscoveredInjectedWallet>();

    const register = (detail: BchAnnouncedProviderDetail) => {
      if (!detail?.provider || !detail?.info?.rdns) return;
      // Reject duplicate RDNS registrations so a rogue extension cannot hijack an already-registered wallet
      if (seenByRdns.has(detail.info.rdns)) return;
      seenByRdns.set(detail.info.rdns, {
        id: detail.info.rdns,
        info: detail.info,
        provider: detail.provider,
      });
      setDiscoveredProviders(Array.from(seenByRdns.values()));
    };

    const onAnnounce = (ev: Event) => {
      const custom = ev as CustomEvent<BchAnnouncedProviderDetail>;
      if (custom.detail) register(custom.detail);
    };

    window.addEventListener("bitcoincash:announceProvider", onAnnounce);
    // Ask all installed BCH extensions (including Cashonize BEX) to announce themselves
    window.dispatchEvent(new Event("bitcoincash:requestProvider"));

    // Fallback check for direct globals (window.cashonize, window.bitcoincash, window.paytaca)
    const probeGlobals = () => {
      if (window.cashonize && !seenByRdns.has("com.cashonize.wallet")) {
        register({
          info: {
            uuid: "global-cashonize",
            name: "Cashonize",
            rdns: "com.cashonize.wallet",
          },
          provider: window.cashonize,
        });
      }
      if (
        window.bitcoincash &&
        window.bitcoincash !== window.cashonize &&
        !Array.from(seenByRdns.values()).some((d) => d.provider === window.bitcoincash)
      ) {
        register({
          info: {
            uuid: "global-bitcoincash",
            name: window.bitcoincash.isCashonize ? "Cashonize" : "Injected BCH Wallet",
            rdns: window.bitcoincash.isCashonize ? "com.cashonize.wallet" : "org.bitcoincash.injected",
          },
          provider: window.bitcoincash,
        });
      }
      if (
        window.paytaca &&
        !Array.from(seenByRdns.values()).some((d) => d.provider === window.paytaca)
      ) {
        register({
          info: {
            uuid: "global-paytaca",
            name: "Paytaca Extension",
            rdns: "com.paytaca.wallet",
          },
          provider: window.paytaca,
        });
      }
    };

    probeGlobals();
    const t = setTimeout(probeGlobals, 400);

    return () => {
      clearTimeout(t);
      window.removeEventListener("bitcoincash:announceProvider", onAnnounce);
    };
  }, []);

  const detachActiveListeners = useCallback(() => {
    try {
      cleanupListenersRef.current?.();
    } catch {
      // ignore provider listener teardown errors
    }
    cleanupListenersRef.current = null;
  }, []);

  const clearState = useCallback(() => {
    connectionGenRef.current += 1;
    detachActiveListeners();
    injectedRef.current = null;
    wcSessionRef.current = null;
    setConnected(false);
    setAddress(null);
    setConnectorKind(null);
    setWalletName(null);
    setWalletIcon(null);
    setWcSessionChains([]);
    try {
      localStorage.removeItem(STORAGE_CONNECTOR_KEY);
    } catch {
      // ignore
    }
  }, [detachActiveListeners]);

  useEffect(() => () => detachActiveListeners(), [detachActiveListeners]);

  // ─── Connect Cashonize / EIP-6963 / Paytaca injected provider ───
  const connectInjected = useCallback(
    async (wallet: DiscoveredInjectedWallet): Promise<string> => {
      manuallyDisconnectedRef.current = false;
      setConnecting(true);
      const myGen = connectionGenRef.current + 1;
      connectionGenRef.current = myGen;
      try {
        const provider = wallet.provider;
        const targetChainId = BCH_NETWORKS[networkRef.current].wcChainId;
        let addr: string | null = null;

        if (typeof provider.request === "function") {
          const accounts = await provider.request({
            method: "bch_requestAccounts",
            params: { chainId: targetChainId, dappMetadata: DAPP_METADATA },
          });
          if (Array.isArray(accounts) && typeof accounts[0] === "string") {
            addr = normalizeAddress(accounts[0]);
          }
        } else if (typeof provider.connect === "function") {
          await provider.connect({ chainId: targetChainId, dappMetadata: DAPP_METADATA });
        }

        if (!addr && typeof provider.address === "function") {
          addr = normalizeAddress(await provider.address());
        }
        if (!addr) {
          throw new Error(`${wallet.info.name} did not return a Bitcoin Cash address`);
        }

        if (connectionGenRef.current !== myGen || manuallyDisconnectedRef.current) {
          return addr;
        }

        detachActiveListeners();
        injectedRef.current = provider;
        wcSessionRef.current = null;
        setConnected(true);
        setAddress(addr);
        setConnectorKind("injected");
        setWalletName(wallet.info.name);
        setWalletIcon(wallet.info.icon ?? null);

        try {
          localStorage.setItem(
            STORAGE_CONNECTOR_KEY,
            JSON.stringify({ kind: "injected", rdns: wallet.info.rdns })
          );
        } catch {
          // ignore
        }

        // Subscribe to account/chain/disconnect updates with generation guard + teardown
        const onAccountsChanged = (next: unknown) => {
          if (connectionGenRef.current !== myGen) return;
          const list = Array.isArray(next) ? next : [];
          const first = normalizeAddress(typeof list[0] === "string" ? list[0] : null);
          if (first) setAddress(first);
          else clearState();
        };
        const onAddressChanged = (next: unknown) => {
          if (connectionGenRef.current !== myGen) return;
          const parsed = normalizeAddress(typeof next === "string" ? next : null);
          if (parsed) setAddress(parsed);
        };
        const onChainChanged = (nextChain: unknown) => {
          if (connectionGenRef.current !== myGen) return;
          if (nextChain === "bch:bchtest") setNetwork("chipnet");
          else if (nextChain === "bch:bitcoincash") setNetwork("mainnet");
        };
        const onDisconnect = () => {
          if (connectionGenRef.current !== myGen) return;
          clearState();
        };

        provider.on?.("accountsChanged", onAccountsChanged);
        provider.on?.("addressChanged", onAddressChanged);
        provider.on?.("chainChanged", onChainChanged);
        provider.on?.("disconnect", onDisconnect);

        cleanupListenersRef.current = () => {
          provider.removeListener?.("accountsChanged", onAccountsChanged);
          provider.removeListener?.("addressChanged", onAddressChanged);
          provider.removeListener?.("chainChanged", onChainChanged);
          provider.removeListener?.("disconnect", onDisconnect);
        };

        return addr;
      } finally {
        setConnecting(false);
      }
    },
    [clearState, detachActiveListeners, setNetwork]
  );

  // ─── Connect WalletConnect v2 ───
  const adoptWcSession = useCallback(
    async (client: Client, session: SessionTypes.Struct): Promise<string> => {
      const myGen = connectionGenRef.current + 1;
      connectionGenRef.current = myGen;

      let addr = normalizeAddress(session.namespaces?.bch?.accounts?.[0]);
      const sessionChain =
        session.namespaces?.bch?.chains?.[0] || BCH_NETWORKS[networkRef.current].wcChainId;

      if (!addr) {
        const res = await client.request<string[]>({
          chainId: sessionChain,
          topic: session.topic,
          request: { method: "bch_getAddresses", params: {} },
        });
        addr = normalizeAddress(res?.[0]);
      }
      if (!addr) throw new Error("WalletConnect session did not provide a BCH address");

      if (connectionGenRef.current !== myGen || manuallyDisconnectedRef.current) {
        return addr;
      }

      detachActiveListeners();
      wcClientRef.current = client;
      wcSessionRef.current = session;
      injectedRef.current = null;
      setConnected(true);
      setAddress(addr);
      setConnectorKind("wc2");
      setWalletName(session.peer?.metadata?.name || "WalletConnect v2");
      setWalletIcon(session.peer?.metadata?.icons?.[0] ?? null);
      setWcSessionChains(extractWcSessionChains(session));

      try {
        localStorage.setItem(STORAGE_CONNECTOR_KEY, JSON.stringify({ kind: "wc2" }));
      } catch {
        // ignore
      }

      const activeTopic = session.topic;
      const onSessionDelete = (ev: { topic?: string }) => {
        if (connectionGenRef.current !== myGen) return;
        if (ev?.topic && ev.topic !== activeTopic) return;
        clearState();
      };
      const onSessionUpdate = ({
        topic,
        params,
      }: {
        topic: string;
        params: { namespaces: SessionTypes.Namespaces };
      }) => {
        if (connectionGenRef.current !== myGen || topic !== activeTopic || !wcSessionRef.current) {
          return;
        }
        const updated = { ...wcSessionRef.current, namespaces: params.namespaces };
        wcSessionRef.current = updated;
        setWcSessionChains(extractWcSessionChains(updated));
        const nextAddr = normalizeAddress(updated.namespaces?.bch?.accounts?.[0]);
        if (nextAddr) setAddress(nextAddr);
      };
      const onSessionEvent = ({
        topic,
        params,
      }: {
        topic?: string;
        params: { event: { name: string; data: unknown } };
      }) => {
        if (connectionGenRef.current !== myGen) return;
        if (topic && topic !== activeTopic) return;
        if (params.event.name === "addressesChanged") {
          const data = params.event.data;
          const next = Array.isArray(data) ? data[0] : data;
          const parsed = normalizeAddress(typeof next === "string" ? next : null);
          if (parsed) setAddress(parsed);
        }
      };

      client.on("session_delete", onSessionDelete);
      client.on("session_update", onSessionUpdate);
      client.on("session_event", onSessionEvent);

      cleanupListenersRef.current = () => {
        client.off("session_delete", onSessionDelete);
        client.off("session_update", onSessionUpdate);
        client.off("session_event", onSessionEvent);
      };

      return addr;
    },
    [clearState, detachActiveListeners]
  );

  const connectWalletConnect = useCallback(
    async (onUri: (uri: string) => void): Promise<string> => {
      manuallyDisconnectedRef.current = false;
      setConnecting(true);
      try {
        const client = await getWcClient();
        const targetChain = BCH_NETWORKS[networkRef.current].wcChainId;

        // Reuse existing session if matching chainId
        if (client.session.length > 0) {
          const sessions = client.session.getAll();
          const match = sessions.find(
            (s) =>
              s.namespaces?.bch?.chains?.includes(targetChain) ||
              s.namespaces?.bch?.accounts?.some((a) => a.startsWith(`${targetChain}:`))
          );
          if (match) {
            return await adoptWcSession(client, match);
          }
        }

        const { uri, approval } = await client.connect({
          requiredNamespaces: {
            bch: {
              methods: ["bch_getAddresses", "bch_signTransaction", "bch_signMessage"],
              chains: [targetChain],
              events: ["addressesChanged"],
            },
          },
        });

        if (uri) onUri(uri);
        const session = await approval();
        return await adoptWcSession(client, session);
      } finally {
        setConnecting(false);
      }
    },
    [adoptWcSession]
  );

  // ─── Auto-restore persisted session once on page load (never after manual disconnect) ───
  useEffect(() => {
    if (typeof window === "undefined") return;
    if (manuallyDisconnectedRef.current || connected) return;

    let raw: string | null = null;
    try {
      raw = localStorage.getItem(STORAGE_CONNECTOR_KEY);
    } catch {
      return;
    }
    if (!raw) return;

    try {
      const saved = JSON.parse(raw) as { kind: "injected" | "wc2"; rdns?: string };
      const targetChain = BCH_NETWORKS[networkRef.current].wcChainId;
      if (saved.kind === "wc2") {
        if (autoRestoreStartedRef.current) return;
        autoRestoreStartedRef.current = true;
        void getWcClient()
          .then(async (client) => {
            if (manuallyDisconnectedRef.current) return;
            if (client.session.length > 0) {
              const sessions = client.session.getAll();
              const match = sessions.find(
                (s) =>
                  s.namespaces?.bch?.chains?.includes(targetChain) ||
                  s.namespaces?.bch?.accounts?.some((a) => a.startsWith(`${targetChain}:`))
              );
              if (match && !manuallyDisconnectedRef.current) {
                await adoptWcSession(client, match);
              }
            }
          })
          .catch(() => undefined);
      } else if (saved.kind === "injected" && saved.rdns && discoveredProviders.length > 0) {
        if (autoRestoreStartedRef.current) return;
        const match = discoveredProviders.find((d) => d.info.rdns === saved.rdns);
        if (match) {
          autoRestoreStartedRef.current = true;
          void (async () => {
            const existing = await match.provider.address?.().catch(() => undefined);
            if (existing && !manuallyDisconnectedRef.current) {
              await connectInjected(match).catch(() => undefined);
            }
          })();
        }
      }
    } catch {
      // ignore corrupted entry
    }
  }, [discoveredProviders, connected, adoptWcSession, connectInjected]);

  // ─── When switching Mainnet <-> Chipnet while connected via WC2, auto-adopt matching session if available ───
  useEffect(() => {
    if (!connected || connectorKind !== "wc2" || !wcClientRef.current) return;
    const targetChain = BCH_NETWORKS[network].wcChainId;
    const currentChains = wcSessionRef.current?.namespaces?.bch?.chains ?? [];
    if (currentChains.includes(targetChain)) return;

    const sessions = wcClientRef.current.session.getAll();
    const match = sessions.find(
      (s) =>
        s.namespaces?.bch?.chains?.includes(targetChain) ||
        s.namespaces?.bch?.accounts?.some((a) => a.startsWith(`${targetChain}:`))
    );
    if (match) {
      void adoptWcSession(wcClientRef.current, match).catch(() => undefined);
    }
  }, [network, connected, connectorKind, adoptWcSession]);

  // ─── Disconnect (instant UI teardown + bounded background session cleanup) ───
  const disconnect = useCallback(async () => {
    manuallyDisconnectedRef.current = true;
    const provider = injectedRef.current;
    const wcClient = wcClientRef.current;
    const wcSessions = wcClient ? wcClient.session.getAll() : [];

    // Immediately wipe local React state, listeners, cached WC client, and persisted keys so logout never hangs
    clearState();
    const disconnectGen = connectionGenRef.current;
    wcClientRef.current = null;
    wcClientPromise = null;
    purgeWalletConnectStorage();

    const teardowns: Promise<unknown>[] = [];
    if (provider?.disconnect) {
      teardowns.push(provider.disconnect().catch(() => undefined));
    }
    if (wcClient && wcSessions.length > 0) {
      for (const s of wcSessions) {
        teardowns.push(
          wcClient
            .disconnect({
              topic: s.topic,
              reason: getSdkError("USER_DISCONNECTED"),
            })
            .catch(() => undefined)
        );
      }
    }

    if (teardowns.length > 0) {
      await Promise.race([
        Promise.allSettled(teardowns),
        new Promise((resolve) => setTimeout(resolve, 1200)),
      ]);
      if (connectionGenRef.current === disconnectGen) {
        purgeWalletConnectStorage();
      }
    }
  }, [clearState]);

  // ─── Sign Transaction (BCH + CashTokens deposit / fee-sponsor via Cashonize BEX or WC2) ───
  const signTransaction = useCallback(
    async (opts: SignTransactionOptions): Promise<SignTransactionResult> => {
      if (!connected) throw new Error("Connect a Bitcoin Cash wallet first");
      if (walletNetworkMismatch) {
        throw new Error(
          `Connected wallet network does not match ${BCH_NETWORKS[network].name} (${chainId}). Switch your wallet to ${BCH_NETWORKS[network].name} or reconnect.`
        );
      }

      if (connectorKind === "injected" && injectedRef.current) {
        const prov = injectedRef.current;
        if (typeof prov.request === "function") {
          const res = await prov.request({
            method: "bch_signTransaction",
            params: opts,
          });
          return validateSignedTransactionResult(res, "Wallet");
        }
        if (typeof prov.signTransaction === "function") {
          const res = await prov.signTransaction(opts);
          return validateSignedTransactionResult(res, "Wallet");
        }
        throw new Error("Injected provider does not support bch_signTransaction");
      }

      if (connectorKind === "wc2" && wcClientRef.current && wcSessionRef.current) {
        const sessionChains = extractWcSessionChains(wcSessionRef.current);
        const sessionChain = sessionChains[0];
        if (!sessionChain || !sessionChains.includes(chainId)) {
          throw new Error(
            `WalletConnect session chain (${sessionChain || "unknown"}) does not match active network (${chainId}). Switch network or reconnect WalletConnect.`
          );
        }
        const res = await wcClientRef.current.request<SignTransactionResult>({
          chainId,
          topic: wcSessionRef.current.topic,
          request: {
            method: "bch_signTransaction",
            params: JSON.parse(stringify(opts)),
          },
        });
        return validateSignedTransactionResult(res, "WalletConnect");
      }

      throw new Error("No active wallet connector");
    },
    [connected, walletNetworkMismatch, network, connectorKind, chainId]
  );

  // ─── Sign Message (for private off-chain walletAnchor derivation) ───
  const signMessage = useCallback(
    async (opts: SignMessageOptions): Promise<string> => {
      if (!connected) throw new Error("Connect a Bitcoin Cash wallet first");
      if (walletNetworkMismatch) {
        throw new Error(
          `Connected wallet network does not match ${BCH_NETWORKS[network].name} (${chainId}). Switch your wallet to ${BCH_NETWORKS[network].name} or reconnect.`
        );
      }

      if (connectorKind === "injected" && injectedRef.current) {
        const prov = injectedRef.current;
        if (typeof prov.request === "function") {
          const sig = (await prov.request({
            method: "bch_signMessage",
            params: opts,
          })) as string | undefined;
          if (!sig || typeof sig !== "string" || sig.trim().length < 32) {
            throw new Error("Message signing cancelled, rejected, or returned empty signature");
          }
          return sig;
        }
        if (typeof prov.signMessage === "function") {
          const sig = await prov.signMessage(opts);
          if (!sig || typeof sig !== "string" || sig.trim().length < 32) {
            throw new Error("Message signing cancelled, rejected, or returned empty signature");
          }
          return sig;
        }
        throw new Error("Injected provider does not support bch_signMessage");
      }

      if (connectorKind === "wc2" && wcClientRef.current && wcSessionRef.current) {
        const sessionChains = extractWcSessionChains(wcSessionRef.current);
        const sessionChain = sessionChains[0];
        if (!sessionChain || !sessionChains.includes(chainId)) {
          throw new Error(
            `WalletConnect session chain (${sessionChain || "unknown"}) does not match active network (${chainId}). Switch network or reconnect WalletConnect.`
          );
        }
        const sig = await wcClientRef.current.request<string>({
          chainId,
          topic: wcSessionRef.current.topic,
          request: {
            method: "bch_signMessage",
            params: opts,
          },
        });
        if (!sig || typeof sig !== "string" || sig.trim().length < 32) {
          throw new Error("WalletConnect message signing rejected or returned empty signature");
        }
        return sig;
      }

      throw new Error("No active wallet connector");
    },
    [connected, walletNetworkMismatch, network, connectorKind, chainId]
  );

  const value = useMemo<WalletContextValue>(
    () => ({
      network,
      setNetwork,
      connected,
      connecting,
      address,
      walletNetworkMismatch,
      connectorKind,
      walletName,
      walletIcon,
      discoveredProviders,
      connectInjected,
      connectWalletConnect,
      disconnect,
      signTransaction,
      signMessage,
    }),
    [
      network,
      setNetwork,
      connected,
      connecting,
      address,
      walletNetworkMismatch,
      connectorKind,
      walletName,
      walletIcon,
      discoveredProviders,
      connectInjected,
      connectWalletConnect,
      disconnect,
      signTransaction,
      signMessage,
    ]
  );

  return <WalletContext.Provider value={value}>{children}</WalletContext.Provider>;
}

export function useWallet(): WalletContextValue {
  const ctx = useContext(WalletContext);
  if (!ctx) throw new Error("useWallet must be used inside <WalletProvider>");
  return ctx;
}
