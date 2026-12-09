/**
 * Bitcoin Cash network definitions (Mainnet & Chipnet), Fulcrum WSS endpoints,
 * WalletConnect v2 chain IDs, and verified live mainnet proof references.
 */

import type { CashAddrPrefix } from "../bch/cashaddr";

export type BchNetworkId = "mainnet" | "chipnet";

export interface FulcrumServerOption {
  label: string;
  url: string;
}

export interface BlockExplorerOption {
  id: string;
  label: string;
  txBase: string;
  txSuffix?: string;
  addressBase: string;
  addressSuffix?: string;
}

export interface BchNetworkConfig {
  id: BchNetworkId;
  name: string;
  shortName: string;
  isTestnet: boolean;
  ticker: string;
  cashAddrPrefix: CashAddrPrefix;
  wcChainId: string;
  explorerTxBase: string;
  explorerAddressBase: string;
  explorers: BlockExplorerOption[];
  bcmrIndexerUrl: string;
  ipfsGateway: string;
  faucetUrl?: string;
  fulcrumServers: FulcrumServerOption[];
  /** Independent Fulcrum operator URLs used by `@rpckit/cluster` quorum mode. */
  quorumServers: string[];
  /** Minimum agreeing servers (`m-of-n`) required for cluster consensus. */
  defaultQuorum: number;
}

export const BCH_NETWORKS: Record<BchNetworkId, BchNetworkConfig> = {
  mainnet: {
    id: "mainnet",
    name: "BCH Mainnet",
    shortName: "Mainnet",
    isTestnet: false,
    ticker: "BCH",
    cashAddrPrefix: "bitcoincash",
    wcChainId: "bch:bitcoincash",
    explorerTxBase: "https://explorer.pat.mn/tx/",
    explorerAddressBase: "https://explorer.pat.mn/address/",
    explorers: [
      {
        id: "pat",
        label: "explorer.pat.mn",
        txBase: "https://explorer.pat.mn/tx/",
        addressBase: "https://explorer.pat.mn/address/",
      },
      {
        id: "bchexplorer",
        label: "bchexplorer.cash",
        txBase: "https://bchexplorer.cash/tx/",
        addressBase: "https://bchexplorer.cash/address/",
      },
      {
        id: "selene",
        label: "explorer.selene.cash",
        txBase: "https://explorer.selene.cash/tx/",
        addressBase: "https://explorer.selene.cash/address/",
      },
      {
        id: "bchninja",
        label: "explorer.bch.ninja",
        txBase: "https://explorer.bch.ninja/tx/",
        addressBase: "https://explorer.bch.ninja/address/",
      },
      {
        id: "salemkode",
        label: "explorer.salemkode.com",
        txBase: "https://explorer.salemkode.com/tx/",
        addressBase: "https://explorer.salemkode.com/address/",
      },
      {
        id: "loping",
        label: "bch.loping.net",
        txBase: "https://bch.loping.net/tx/",
        addressBase: "https://bch.loping.net/address/",
      },
      {
        id: "blockchair",
        label: "blockchair.com",
        txBase: "https://blockchair.com/bitcoin-cash/transaction/",
        addressBase: "https://blockchair.com/bitcoin-cash/address/",
      },
      {
        id: "3xpl",
        label: "3xpl.com",
        txBase: "https://3xpl.com/bitcoin-cash/transaction/",
        addressBase: "https://3xpl.com/bitcoin-cash/address/",
      },
    ],
    bcmrIndexerUrl: "https://bcmr.paytaca.com/api",
    ipfsGateway: "https://dweb.link/ipfs/",
    fulcrumServers: [
      { label: "bch.imaginary.cash", url: "wss://bch.imaginary.cash:50004" },
      { label: "electrum.imaginary.cash", url: "wss://electrum.imaginary.cash:50004" },
      { label: "fulcrum.greyh.at", url: "wss://fulcrum.greyh.at:50004" },
      { label: "bch.loping.net", url: "wss://bch.loping.net:50004" },
      { label: "blackie.c3-soft.com", url: "wss://blackie.c3-soft.com:50004" },
      { label: "fulcrum.jettscythe.xyz", url: "wss://fulcrum.jettscythe.xyz:50004" },
    ],
    // 4 distinct independent Fulcrum operators (intentionally excluding duplicate imaginary.cash host)
    quorumServers: [
      "wss://bch.imaginary.cash:50004",
      "wss://fulcrum.greyh.at:50004",
      "wss://bch.loping.net:50004",
      "wss://blackie.c3-soft.com:50004",
    ],
    defaultQuorum: 3,
  },
  chipnet: {
    id: "chipnet",
    name: "BCH Chipnet",
    shortName: "Chipnet",
    isTestnet: true,
    ticker: "tBCH",
    cashAddrPrefix: "bchtest",
    wcChainId: "bch:bchtest",
    explorerTxBase: "https://chipnet.chaingraph.cash/tx/",
    explorerAddressBase: "https://chipnet.chaingraph.cash/address/",
    explorers: [
      {
        id: "chaingraph",
        label: "chipnet.chaingraph.cash",
        txBase: "https://chipnet.chaingraph.cash/tx/",
        addressBase: "https://chipnet.chaingraph.cash/address/",
      },
      {
        id: "selene-chipnet",
        label: "explorer.selene.cash (Chipnet)",
        txBase: "https://explorer.selene.cash/tx/",
        txSuffix: "?network=chipnet",
        addressBase: "https://explorer.selene.cash/address/",
        addressSuffix: "?network=chipnet",
      },
      {
        id: "imaginary",
        label: "chipnet.imaginary.cash",
        txBase: "https://chipnet.imaginary.cash/tx/",
        addressBase: "https://chipnet.imaginary.cash/address/",
      },
      {
        id: "loping-chipnet",
        label: "cbch.loping.net",
        txBase: "https://cbch.loping.net/tx/",
        addressBase: "https://cbch.loping.net/address/",
      },
    ],
    bcmrIndexerUrl: "https://bcmr-chipnet.paytaca.com/api",
    ipfsGateway: "https://dweb.link/ipfs/",
    faucetUrl: "https://tbch.googol.cash/",
    fulcrumServers: [
      { label: "chipnet.imaginary.cash", url: "wss://chipnet.imaginary.cash:50004" },
      { label: "chipnet.bch.ninja", url: "wss://chipnet.bch.ninja:50004" },
    ],
    quorumServers: [
      "wss://chipnet.imaginary.cash:50004",
      "wss://chipnet.bch.ninja:50004",
    ],
    defaultQuorum: 2,
  },
};

export const EXPLORER_PREFS_KEY = "pqvault_explorer_prefs_v1";
export const EXPLORER_CHANGED_EVENT = "pqvault:explorer-changed";

export function getDefaultExplorerId(network: BchNetworkId): string {
  return BCH_NETWORKS[network].explorers[0].id;
}

export function resolveExplorer(network: BchNetworkId, explorerId?: string): BlockExplorerOption {
  const list = BCH_NETWORKS[network].explorers;
  if (explorerId) {
    const found = list.find((e) => e.id === explorerId);
    if (found) return found;
  }
  return list[0];
}

export function loadExplorerId(network: BchNetworkId): string {
  const fallback = getDefaultExplorerId(network);
  if (typeof window === "undefined") return fallback;
  try {
    const raw = localStorage.getItem(EXPLORER_PREFS_KEY);
    if (!raw) return fallback;
    const parsed = JSON.parse(raw) as Partial<Record<BchNetworkId, string>>;
    const candidate = parsed?.[network];
    if (candidate && BCH_NETWORKS[network].explorers.some((e) => e.id === candidate)) {
      return candidate;
    }
    return fallback;
  } catch {
    return fallback;
  }
}

export function saveExplorerId(network: BchNetworkId, explorerId: string): void {
  if (typeof window === "undefined") return;
  if (!BCH_NETWORKS[network].explorers.some((e) => e.id === explorerId)) return;
  try {
    const raw = localStorage.getItem(EXPLORER_PREFS_KEY);
    const existing = raw ? (JSON.parse(raw) as Partial<Record<BchNetworkId, string>>) : {};
    localStorage.setItem(
      EXPLORER_PREFS_KEY,
      JSON.stringify({ ...existing, [network]: explorerId })
    );
    window.dispatchEvent(new CustomEvent(EXPLORER_CHANGED_EVENT, { detail: { network, explorerId } }));
  } catch {
    // ignore storage errors
  }
}

export const WC_PROJECT_ID = process.env.NEXT_PUBLIC_WC_PROJECT_ID || "";

export const WC_RELAY_URL =
  process.env.NEXT_PUBLIC_WC_RELAY_URL || "wss://relay.walletconnect.com";

export const DEFAULT_NETWORK: BchNetworkId =
  process.env.NEXT_PUBLIC_DEFAULT_NETWORK === "chipnet" ? "chipnet" : "mainnet";

export function explorerTxUrl(network: BchNetworkId, txid: string, explorerId?: string): string {
  const exp = resolveExplorer(network, explorerId);
  return `${exp.txBase}${txid}${exp.txSuffix ?? ""}`;
}

export function explorerAddressUrl(
  network: BchNetworkId,
  address: string,
  explorerId?: string
): string {
  const exp = resolveExplorer(network, explorerId);
  return `${exp.addressBase}${address}${exp.addressSuffix ?? ""}`;
}

/** Live BCH Mainnet pure-BCH-Script SPHINCS+ CashTokens proof. */
export const MAINNET_PROOFS = {
  v2CashTokens: {
    label: "Live Mainnet Proof",
    pubkey32Hex: "e76a8e57b1238d95213301c78c089c0e53558c9f0cbb937df0ccfdda6739ef4a",
    p2sh32TokenAddr: "bitcoincash:rdv2knkkr23unt3gp0eefr55rtwceeuyd0x0le0yuk987v0j94kwu2h85wsxs",
    fundingTxid: "b55a54690eb22a0d7190ea1fb56209175a56db37b6d9e266729b4093e59fa39b",
    spendTxid: "6302dd40acf9af4ead81d75f8042e878c9670d0bc65c6b5930f5e78e3321cf86",
    category: "a6991db9220eeb1c5aabd037c607d2e7973efe67a995298bd1d0b3783f023ce5",
    version: "v2-cashtokens" as const,
  },
} as const;
