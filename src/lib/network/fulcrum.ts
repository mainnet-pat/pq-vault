/**
 * Typed Electrum Cash (Fulcrum 1.5+) WebSocket & m-of-n Cluster Quorum client
 * via `@rpckit/websocket/electrum-cash` + `@rpckit/cluster`.
 *
 * Explicitly requests `"include_tokens"` on `listunspent` so CashTokens UTXOs are always included.
 * In Cluster Quorum mode (default), reads (`listunspent`, `get_history`, `headers`, `block.header`)
 * require `m-of-n` consensus across independent Fulcrum operators so no single malicious or
 * equivocating server can hide a prior stateful LMS spend or spoof balances.
 */

import { cluster } from "@rpckit/cluster";
import { webSocket } from "@rpckit/websocket/electrum-cash";
import type { ElectrumCashSchema } from "@rpckit/core/electrum-cash";
import type {
  ClusterTransport,
  Transport,
  TransportResponse,
  Unsubscribe,
  WebSocketTransport,
} from "@rpckit/core";
import {
  OpcodesBch,
  binToHex,
  binToUtf8,
  binsAreEqual,
  decodeTransactionBch,
  hash256,
  hashTransaction,
  isHex,
  swapEndianness,
} from "@bitauth/libauth";
import { hexToBytes } from "../crypto/bytes";
import { BCH_NETWORKS, type BchNetworkId } from "./config";

const HEX_64_RE = /^[0-9a-f]{64}$/;
const UINT_DEC_RE = /^\d{1,19}$/;
const MAX_INT64 = 9_223_372_036_854_775_807n;
const VALID_NFT_CAPS = new Set(["none", "mutable", "minting"]);

export const GENESIS_HASH_BY_NETWORK: Record<BchNetworkId, string> = {
  mainnet: "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
  chipnet: "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",
};

/** Validate a Fulcrum WebSocket URL (strict `wss://`; only allows `ws://localhost`/`127.0.0.1` in dev). */
export function isValidFulcrumUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol === "wss:") return Boolean(parsed.hostname);
    if (
      parsed.protocol === "ws:" &&
      (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1")
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

function sanitizeFulcrumTokenData(raw: unknown): FulcrumTokenData | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== "object") throw new Error("Malformed token_data from Fulcrum");
  const obj = raw as Record<string, unknown>;
  const category = typeof obj.category === "string" ? obj.category.trim().toLowerCase() : "";
  if (!HEX_64_RE.test(category)) {
    throw new Error("Invalid CashTokens category returned by Fulcrum");
  }
  const amountRaw =
    typeof obj.amount === "number" && Number.isSafeInteger(obj.amount) && obj.amount >= 0
      ? String(obj.amount)
      : typeof obj.amount === "string"
        ? obj.amount.trim()
        : "";
  if (!UINT_DEC_RE.test(amountRaw) || BigInt(amountRaw) > MAX_INT64) {
    throw new Error("Invalid CashTokens fungible amount returned by Fulcrum");
  }
  let nft: FulcrumTokenData["nft"];
  if (obj.nft !== undefined && obj.nft !== null) {
    if (typeof obj.nft !== "object") throw new Error("Malformed NFT object from Fulcrum");
    const nObj = obj.nft as Record<string, unknown>;
    const capability = typeof nObj.capability === "string" ? nObj.capability : "";
    if (!VALID_NFT_CAPS.has(capability)) {
      throw new Error(`Invalid NFT capability "${capability}" returned by Fulcrum`);
    }
    const commitment = typeof nObj.commitment === "string" ? nObj.commitment.trim().toLowerCase() : "";
    if (!isHex(commitment) || commitment.length > 256) {
      throw new Error("Invalid NFT commitment hex returned by Fulcrum");
    }
    nft = {
      capability: capability as "none" | "minting" | "mutable",
      commitment,
    };
  }
  return { amount: amountRaw, category, ...(nft ? { nft } : {}) };
}

function sanitizeFulcrumUtxo(raw: unknown): FulcrumUtxo {
  if (!raw || typeof raw !== "object") throw new Error("Malformed UTXO entry from Fulcrum");
  const obj = raw as Record<string, unknown>;
  const tx_hash = typeof obj.tx_hash === "string" ? obj.tx_hash.trim().toLowerCase() : "";
  if (!HEX_64_RE.test(tx_hash)) throw new Error("Invalid UTXO tx_hash returned by Fulcrum");
  if (typeof obj.tx_pos !== "number" || !Number.isInteger(obj.tx_pos) || obj.tx_pos < 0) {
    throw new Error("Invalid UTXO tx_pos returned by Fulcrum");
  }
  if (typeof obj.value !== "number" || !Number.isSafeInteger(obj.value) || obj.value < 0) {
    throw new Error("Invalid UTXO satoshi value returned by Fulcrum");
  }
  const height =
    typeof obj.height === "number" && Number.isInteger(obj.height) ? obj.height : 0;
  const token_data = sanitizeFulcrumTokenData(obj.token_data);
  return {
    height,
    tx_hash,
    tx_pos: obj.tx_pos,
    value: obj.value,
    ...(token_data ? { token_data } : {}),
  };
}

function sanitizeFulcrumHistoryItem(raw: unknown): FulcrumHistoryItem {
  if (!raw || typeof raw !== "object") throw new Error("Malformed history item from Fulcrum");
  const obj = raw as Record<string, unknown>;
  const tx_hash = typeof obj.tx_hash === "string" ? obj.tx_hash.trim().toLowerCase() : "";
  if (!HEX_64_RE.test(tx_hash)) throw new Error("Invalid history tx_hash returned by Fulcrum");
  const height =
    typeof obj.height === "number" && Number.isInteger(obj.height) ? obj.height : 0;
  return { height, tx_hash };
}

export interface FulcrumTokenData {
  amount: string; // decimal string (0 for NFT-only)
  category: string; // 64-char display-order hex
  nft?: {
    capability: "none" | "minting" | "mutable";
    commitment: string; // hex string
  };
}

export interface FulcrumUtxo {
  height: number;
  tx_hash: string;
  tx_pos: number;
  value: number;
  token_data?: FulcrumTokenData;
}

export interface FulcrumBalance {
  confirmed: number;
  unconfirmed: number;
}

export interface FulcrumHistoryItem {
  height: number;
  tx_hash: string;
}

export interface FulcrumHeaderTip {
  height: number;
  hex: string;
}

export type FulcrumTransport =
  | Transport<ElectrumCashSchema>
  | ClusterTransport<ElectrumCashSchema>;

/** Sentinel value representing default multi-server `@rpckit/cluster` quorum mode in UI state. */
export const FULCRUM_CLUSTER_SENTINEL = "__cluster__";

export interface FulcrumClusterInfo {
  isCluster: boolean;
  quorum: number;
  totalPeers: number;
  urls: string[];
}

const clusterInfoMap = new WeakMap<object, FulcrumClusterInfo>();

export function isClusterTransport(
  transport: FulcrumTransport
): transport is ClusterTransport<ElectrumCashSchema> {
  return (
    "transports" in transport &&
    Array.isArray((transport as ClusterTransport<ElectrumCashSchema>).transports)
  );
}

function computeStrictMajorityQuorum(peerCount: number): number {
  if (peerCount <= 1) return 1;
  return Math.min(peerCount, Math.floor(peerCount / 2) + 1);
}

export function getFulcrumClusterInfo(transport: FulcrumTransport): FulcrumClusterInfo {
  const cached = clusterInfoMap.get(transport);
  if (cached) return cached;
  if (isClusterTransport(transport)) {
    const urls = transport.transports.map((t) => t.url);
    return {
      isCluster: true,
      quorum: computeStrictMajorityQuorum(urls.length),
      totalPeers: urls.length,
      urls,
    };
  }
  return {
    isCluster: false,
    quorum: 1,
    totalPeers: 1,
    urls: transport.url ? [transport.url] : [],
  };
}

/**
 * Parse a single Fulcrum URL or comma-separated list of Fulcrum URLs,
 * rejecting any entry that fails `isValidFulcrumUrl`.
 */
export function parseFulcrumUrls(raw: string): string[] {
  const parts = raw
    .split(/[,\n]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const unique: string[] = [];
  const seen = new Set<string>();
  for (const url of parts) {
    if (!isValidFulcrumUrl(url)) {
      throw new Error(
        `Invalid Fulcrum URL "${url}" (expected encrypted wss://, or ws://localhost in dev)`
      );
    }
    if (!seen.has(url)) {
      seen.add(url);
      unique.push(url);
    }
  }
  if (unique.length === 0) {
    throw new Error("At least one valid wss:// Fulcrum server URL is required");
  }
  return unique;
}

let currentTransportKey = "";
let sharedTransport: FulcrumTransport | null = null;

export function createFulcrumTransport(url: string): WebSocketTransport<ElectrumCashSchema> {
  if (!isValidFulcrumUrl(url)) {
    throw new Error(`Invalid Fulcrum URL "${url}"`);
  }
  const t = webSocket<ElectrumCashSchema>(url, {
    clientName: "pqvault",
    protocolVersion: "1.5",
    keepAlive: 30_000,
    timeout: 20_000,
    connectTimeout: 10_000,
    reconnect: {
      delay: 1500,
      attempts: 10,
    },
  });
  clusterInfoMap.set(t, { isCluster: false, quorum: 1, totalPeers: 1, urls: [url] });
  return t;
}

/**
 * Create an `@rpckit/cluster` m-of-n quorum transport across independent Fulcrum endpoints.
 * Falls back to a single WebSocket transport if only 1 URL is supplied.
 */
export function createFulcrumClusterTransport(
  urls: string[],
  quorum = 2,
  timeout = 20_000
): FulcrumTransport {
  const unique = parseFulcrumUrls(urls.join(","));
  if (!Number.isInteger(quorum) || quorum < 1 || quorum > unique.length) {
    throw new Error(`Invalid Fulcrum cluster quorum ${quorum} for ${unique.length} server(s)`);
  }
  if (unique.length === 1) {
    return createFulcrumTransport(unique[0]);
  }
  const peers = unique.map((u) => createFulcrumTransport(u));
  const clustered = cluster(
    peers as [
      WebSocketTransport<ElectrumCashSchema>,
      WebSocketTransport<ElectrumCashSchema>,
      ...WebSocketTransport<ElectrumCashSchema>[],
    ],
    { quorum, timeout }
  ) as unknown as ClusterTransport<ElectrumCashSchema>;
  clusterInfoMap.set(clustered, {
    isCluster: true,
    quorum,
    totalPeers: unique.length,
    urls: unique,
  });
  return clustered;
}

/**
 * Wrap pre-built transports in an `@rpckit/cluster` quorum transport (also used by adversarial tests).
 */
export function wrapFulcrumClusterTransports(
  transports: Transport<ElectrumCashSchema>[],
  quorum: number,
  timeout = 20_000
): FulcrumTransport {
  if (transports.length === 0) {
    throw new Error("At least one transport is required for Fulcrum cluster");
  }
  if (!Number.isInteger(quorum) || quorum < 1 || quorum > transports.length) {
    throw new Error(`Invalid cluster quorum ${quorum} for ${transports.length} transport(s)`);
  }
  if (transports.length === 1) {
    clusterInfoMap.set(transports[0], {
      isCluster: false,
      quorum: 1,
      totalPeers: 1,
      urls: [transports[0].url],
    });
    return transports[0];
  }
  const clustered = cluster(
    transports as [
      Transport<ElectrumCashSchema>,
      Transport<ElectrumCashSchema>,
      ...Transport<ElectrumCashSchema>[],
    ],
    { quorum, timeout }
  ) as unknown as ClusterTransport<ElectrumCashSchema>;
  clusterInfoMap.set(clustered, {
    isCluster: true,
    quorum,
    totalPeers: transports.length,
    urls: transports.map((t) => t.url),
  });
  return clustered;
}

export function resolveFulcrumSelection(
  network: BchNetworkId,
  selection: string
): { urls: string[]; quorum: number; isCluster: boolean } {
  if (selection === FULCRUM_CLUSTER_SENTINEL) {
    const cfg = BCH_NETWORKS[network];
    return {
      urls: cfg.quorumServers,
      quorum: cfg.defaultQuorum,
      isCluster: cfg.quorumServers.length >= 2,
    };
  }
  const urls = parseFulcrumUrls(selection);
  if (urls.length >= 2) {
    const quorum = computeStrictMajorityQuorum(urls.length);
    return { urls, quorum, isCluster: true };
  }
  return { urls, quorum: 1, isCluster: false };
}

export function getFulcrumTransportForConfig(
  network: BchNetworkId,
  selection: string
): FulcrumTransport {
  const resolved = resolveFulcrumSelection(network, selection);
  const key = `${resolved.urls.join(",")}|q=${resolved.quorum}`;
  if (sharedTransport && currentTransportKey === key) {
    return sharedTransport;
  }
  if (sharedTransport) {
    const old = sharedTransport;
    sharedTransport = null;
    void old.close().catch(() => undefined);
  }
  currentTransportKey = key;
  sharedTransport =
    resolved.urls.length >= 2
      ? createFulcrumClusterTransport(resolved.urls, resolved.quorum)
      : createFulcrumTransport(resolved.urls[0]);
  return sharedTransport;
}

export function getFulcrumTransport(urlOrClusterList: string): FulcrumTransport {
  const urls = parseFulcrumUrls(urlOrClusterList);
  const quorum = urls.length >= 2 ? computeStrictMajorityQuorum(urls.length) : 1;
  const key = `${urls.join(",")}|q=${quorum}`;
  if (sharedTransport && currentTransportKey === key) {
    return sharedTransport;
  }
  if (sharedTransport) {
    const old = sharedTransport;
    sharedTransport = null;
    void old.close().catch(() => undefined);
  }
  currentTransportKey = key;
  sharedTransport =
    urls.length >= 2
      ? createFulcrumClusterTransport(urls, quorum)
      : createFulcrumTransport(urls[0]);
  return sharedTransport;
}

export async function closeFulcrumTransport(): Promise<void> {
  if (sharedTransport) {
    const t = sharedTransport;
    sharedTransport = null;
    currentTransportKey = "";
    await t.close().catch(() => undefined);
  }
}

export async function fetchBlockTip(transport: FulcrumTransport): Promise<FulcrumHeaderTip> {
  return transport.request("blockchain.headers.get_tip", []);
}

/**
 * Cryptographically verify via `blockchain.block.header(0)` that the connected Fulcrum server
 * (or every reachable peer in a cluster) serves the expected Bitcoin Cash chain (`mainnet` vs
 * `chipnet`), preventing wrong-chain queries and rogue peer contamination.
 */
export async function verifyServerGenesisHash(
  network: BchNetworkId,
  transport: FulcrumTransport
): Promise<void> {
  const expectedHash = GENESIS_HASH_BY_NETWORK[network];

  const checkGenesisHeader = (
    headerHex: unknown
  ): { ok: true } | { ok: false; reason: string; wrongChain: boolean } => {
    if (typeof headerHex !== "string") {
      return { ok: false, reason: "invalid genesis block header", wrongChain: false };
    }
    const clean = headerHex.trim().toLowerCase();
    if (clean.length !== 160 || !isHex(clean)) {
      return { ok: false, reason: "invalid genesis block header", wrongChain: false };
    }
    const actualHash = swapEndianness(binToHex(hash256(hexToBytes(clean))));
    if (actualHash !== expectedHash) {
      return {
        ok: false,
        reason: `Expected ${network} genesis ${expectedHash.slice(0, 16)}…, got ${actualHash.slice(0, 16)}…`,
        wrongChain: true,
      };
    }
    return { ok: true };
  };

  if (isClusterTransport(transport)) {
    const info = getFulcrumClusterInfo(transport);
    const results = await Promise.allSettled(
      transport.transports.map(async (peer) => {
        const headerHex = await (peer.request as (m: string, p: unknown[]) => Promise<unknown>)(
          "blockchain.block.header",
          [0]
        );
        return { peerUrl: peer.url, check: checkGenesisHeader(headerHex) };
      })
    );

    let okCount = 0;
    const mismatches: Array<{ peerUrl: string; reason: string }> = [];
    let firstOfflineErr: unknown = null;

    for (const r of results) {
      if (r.status === "fulfilled") {
        if (r.value.check.ok) {
          okCount += 1;
        } else {
          mismatches.push({
            peerUrl: r.value.peerUrl,
            reason: r.value.check.reason,
          });
        }
      } else if (firstOfflineErr === null) {
        firstOfflineErr = r.reason;
      }
    }

    if (mismatches.length > 0) {
      const details = mismatches
        .map((m) => `${m.peerUrl || "peer"} (${m.reason})`)
        .join("; ");
      throw new Error(`Wrong blockchain on Fulcrum cluster peer(s)! ${details}`);
    }

    if (okCount < info.quorum) {
      const suffix =
        firstOfflineErr instanceof Error
          ? `: ${firstOfflineErr.message}`
          : firstOfflineErr
            ? `: ${String(firstOfflineErr)}`
            : "";
      throw new Error(
        `Fulcrum cluster genesis verification failed: only ${okCount}/${info.totalPeers} peer(s) matched ${network} genesis (quorum ${info.quorum} required)${suffix}`
      );
    }
    return;
  }

  const headerHex = await (transport.request as (m: string, p: unknown[]) => Promise<unknown>)(
    "blockchain.block.header",
    [0]
  );
  const check = checkGenesisHeader(headerHex);
  if (!check.ok) {
    if (check.wrongChain) {
      throw new Error(`Wrong blockchain on Fulcrum server! ${check.reason}`);
    }
    throw new Error("Fulcrum server returned an invalid genesis block header");
  }
}

export async function fetchScripthashBalance(
  scripthash: string,
  transport: FulcrumTransport
): Promise<FulcrumBalance> {
  return transport.request("blockchain.scripthash.get_balance", [scripthash]);
}

function canonicalSortUtxos(items: FulcrumUtxo[]): FulcrumUtxo[] {
  return [...items].sort((a, b) => {
    if (a.tx_hash !== b.tx_hash) return a.tx_hash < b.tx_hash ? -1 : 1;
    if (a.tx_pos !== b.tx_pos) return a.tx_pos - b.tx_pos;
    if (a.height !== b.height) return a.height - b.height;
    return a.value - b.value;
  });
}

function canonicalSortHistory(items: FulcrumHistoryItem[]): FulcrumHistoryItem[] {
  return [...items].sort((a, b) => {
    if (a.height !== b.height) return a.height - b.height;
    return a.tx_hash < b.tx_hash ? -1 : a.tx_hash > b.tx_hash ? 1 : 0;
  });
}

/**
 * Execute an array-returning Electrum Cash RPC on either a single transport or an
 * `@rpckit/cluster` quorum transport. When running in cluster mode, if exact index-order
 * `deepEqual` fails only because honest peers returned identical sets in different array order,
 * falls back to canonical sorted-set quorum verification across captured peer responses -
 * failing closed if fewer than `quorum` distinct peers agree on the canonical set.
 */
async function requestListWithCanonicalQuorum<T>(params: {
  method: string;
  rpcParams: unknown[];
  scripthash: string;
  transport: FulcrumTransport;
  sanitizeItem: (raw: unknown) => T;
  canonicalSort: (items: T[]) => T[];
}): Promise<T[]> {
  const { method, rpcParams, scripthash, transport, sanitizeItem, canonicalSort } = params;
  if (!isClusterTransport(transport)) {
    const res = await (transport.request as (m: string, p: unknown[]) => Promise<unknown>)(
      method,
      rpcParams
    );
    if (!Array.isArray(res)) return [];
    return res.map(sanitizeItem);
  }

  const info = getFulcrumClusterInfo(transport);
  // Allocate a fresh params array per call: `@rpckit/cluster` passes this exact `params`
  // reference to `onResponse`, isolating concurrent calls (even for the same scripthash).
  const scopedParams = [...rpcParams];
  const peerResponses = new Map<object, T[]>();
  const off = transport.onResponse((ev: TransportResponse<ElectrumCashSchema>) => {
    if (ev.status !== "success") return;
    if (ev.method !== method) return;
    if (ev.params !== scopedParams) return;
    if (!Array.isArray(ev.params) || ev.params[0] !== scripthash) return;
    if (!Array.isArray(ev.response)) return;
    try {
      const sanitized = canonicalSort(ev.response.map(sanitizeItem));
      peerResponses.set(ev.transport, sanitized);
    } catch {
      // Malformed peer payload is excluded from canonical quorum tally
    }
  });

  try {
    const res = await (transport.request as (m: string, p: unknown[]) => Promise<unknown>)(
      method,
      scopedParams
    );
    if (!Array.isArray(res)) return [];
    return res.map(sanitizeItem);
  } catch (err) {
    // Check whether >= quorum distinct peers agreed on the exact canonical sorted set
    const counts = new Map<string, { count: number; value: T[] }>();
    for (const list of peerResponses.values()) {
      const key = JSON.stringify(list);
      const entry = counts.get(key);
      if (entry) {
        entry.count += 1;
        if (entry.count >= info.quorum) {
          return entry.value;
        }
      } else {
        counts.set(key, { count: 1, value: list });
        if (info.quorum <= 1) return list;
      }
    }
    throw err;
  } finally {
    off();
  }
}

/**
 * Fetch ALL unspent outputs (plain BCH + CashTokens) for an Electrum scripthash.
 * Passes `"include_tokens"` per Electrum Cash 1.5 CashTokens extension.
 * In `@rpckit/cluster` mode, requires `m-of-n` consensus across independent Fulcrum servers.
 */
export async function fetchScripthashUtxos(
  scripthash: string,
  transport: FulcrumTransport
): Promise<FulcrumUtxo[]> {
  return requestListWithCanonicalQuorum({
    method: "blockchain.scripthash.listunspent",
    rpcParams: [scripthash, "include_tokens"],
    scripthash,
    transport,
    sanitizeItem: sanitizeFulcrumUtxo,
    canonicalSort: canonicalSortUtxos,
  });
}

/**
 * Fetch transaction history for an Electrum scripthash.
 * In `@rpckit/cluster` mode, enforces `m-of-n` consensus so no single equivocating Fulcrum
 * server can omit a prior stateful LMS spend or fabricate unconfirmed history.
 */
export async function fetchScripthashHistory(
  scripthash: string,
  transport: FulcrumTransport
): Promise<FulcrumHistoryItem[]> {
  return requestListWithCanonicalQuorum({
    method: "blockchain.scripthash.get_history",
    rpcParams: [scripthash],
    scripthash,
    transport,
    sanitizeItem: sanitizeFulcrumHistoryItem,
    canonicalSort: canonicalSortHistory,
  });
}

export async function fetchRawTransaction(
  txid: string,
  transport: FulcrumTransport
): Promise<string> {
  const res = await transport.request("blockchain.transaction.get", [txid, false]);
  if (typeof res !== "string") {
    throw new Error("Unexpected non-hex transaction response");
  }
  return res;
}

/**
 * Fetch a raw transaction from Fulcrum and cryptographically verify
 * `reverse(HASH256(rawTx)) === expectedTxid` so a malicious or buggy server
 * cannot substitute a different transaction.
 *
 * In cluster mode, tries quorum first; if a peer lags on a brand-new unconfirmed tx,
 * falls back to querying individual cluster peers while still requiring an exact
 * SHA-256d content-hash match (`reverse(HASH256(rawTx)) === expectedTxid`).
 */
export async function fetchVerifiedRawTransaction(
  expectedTxid: string,
  transport: FulcrumTransport
): Promise<string> {
  const expected = expectedTxid.trim().toLowerCase();
  const verifyHex = (rawHex: string): string | null => {
    try {
      const computed = hashTransaction(hexToBytes(rawHex));
      return computed === expected ? rawHex : null;
    } catch {
      return null;
    }
  };

  try {
    const rawHex = await fetchRawTransaction(expected, transport);
    const verified = verifyHex(rawHex);
    if (verified) return verified;
    throw new Error(`Fulcrum returned mismatched raw transaction for txid ${expected}`);
  } catch (primaryErr) {
    if (!isClusterTransport(transport)) {
      throw primaryErr;
    }
    const attempts = await Promise.allSettled(
      transport.transports.map(async (peer) => {
        const rawHex = await fetchRawTransaction(expected, peer);
        const verified = verifyHex(rawHex);
        if (!verified) {
          throw new Error(`Peer ${peer.url} returned mismatched raw transaction for ${expected}`);
        }
        return verified;
      })
    );
    for (const r of attempts) {
      if (r.status === "fulfilled") return r.value;
    }
    throw primaryErr;
  }
}

/**
 * Fetch and decode historical transactions for a stateful LMS / SHRINCS vault,
 * returning all input `unlockingBytecode` buffers for on-chain leaf-index (`q`) scanning.
 */
export async function fetchDecodedInputScriptSigs(
  txids: string[],
  transport: FulcrumTransport
): Promise<Uint8Array[]> {
  const unique = Array.from(new Set(txids.map((t) => t.trim().toLowerCase()).filter(Boolean)));
  if (unique.length === 0) return [];
  const rawList: string[] = [];
  const BATCH_SIZE = 8;
  for (let i = 0; i < unique.length; i += BATCH_SIZE) {
    const slice = unique.slice(i, i + BATCH_SIZE);
    const batch = await Promise.all(
      slice.map((txid) => fetchVerifiedRawTransaction(txid, transport))
    );
    rawList.push(...batch);
  }
  const scriptSigs: Uint8Array[] = [];
  for (let idx = 0; idx < rawList.length; idx++) {
    const decoded = decodeTransactionBch(hexToBytes(rawList[idx]));
    if (typeof decoded === "string") {
      // Fail closed so a corrupt transaction decode NEVER causes LMS leaf reuse!
      throw new Error(
        `Failed to decode historical transaction ${unique[idx]} during LMS scan: ${decoded}`
      );
    }
    for (const inp of decoded.inputs) {
      if (inp.unlockingBytecode.length > 0) {
        scriptSigs.push(inp.unlockingBytecode);
      }
    }
  }
  return scriptSigs;
}

/**
 * Cryptographically verify ALL selected UTXOs (plain BCH + CashTokens) against their raw
 * parent transactions (`reverse(HASH256(rawTx)) === tx_hash`), asserting exact satoshi value,
 * lockingScript (when provided), and exact CashTokens category/amount/NFT match.
 * Protects against malicious/MITM or non-CashTokens-aware Electrum servers!
 */
export async function verifyUtxosAgainstParentTxs(
  utxos: FulcrumUtxo[],
  transport: FulcrumTransport,
  expectedLockingScript?: Uint8Array
): Promise<void> {
  if (utxos.length === 0) return;
  const uniqueTxids = Array.from(new Set(utxos.map((u) => u.tx_hash.trim().toLowerCase())));
  const rawByTxid = new Map<string, ReturnType<typeof decodeTransactionBch>>();
  const BATCH_SIZE = 8;
  for (let i = 0; i < uniqueTxids.length; i += BATCH_SIZE) {
    const slice = uniqueTxids.slice(i, i + BATCH_SIZE);
    await Promise.all(
      slice.map(async (txid) => {
        const rawHex = await fetchVerifiedRawTransaction(txid, transport);
        rawByTxid.set(txid, decodeTransactionBch(hexToBytes(rawHex)));
      })
    );
  }
  for (const u of utxos) {
    const txid = u.tx_hash.trim().toLowerCase();
    const decoded = rawByTxid.get(txid);
    if (!decoded || typeof decoded === "string") {
      throw new Error(`Failed to decode parent transaction ${txid} during UTXO verification`);
    }
    const out = decoded.outputs[u.tx_pos];
    if (!out) {
      throw new Error(`Parent transaction ${txid} missing output index ${u.tx_pos}`);
    }
    if (out.valueSatoshis !== BigInt(u.value)) {
      throw new Error(
        `Safety abort: Fulcrum reported ${u.value} sats for ${txid.slice(0, 12)}…:${u.tx_pos}, but verified parent tx has ${out.valueSatoshis} sats.`
      );
    }
    if (expectedLockingScript && !binsAreEqual(out.lockingBytecode, expectedLockingScript)) {
      throw new Error(
        `Safety abort: UTXO ${txid.slice(0, 12)}…:${u.tx_pos} locking bytecode does not match expected address.`
      );
    }
    if (!u.token_data) {
      if (out.token) {
        throw new Error(
          `Safety abort: UTXO ${txid.slice(0, 12)}…:${u.tx_pos} carries CashTokens on-chain, but Fulcrum omitted token_data. Switch to a CashTokens-capable Fulcrum 1.5+ server.`
        );
      }
    } else {
      if (!out.token) {
        throw new Error(
          `Safety abort: Fulcrum reported CashTokens on ${txid.slice(0, 12)}…:${u.tx_pos}, but parent tx has no tokens.`
        );
      }
      const actualCat = binToHex(out.token.category);
      const expectedCat = u.token_data.category.trim().toLowerCase();
      if (actualCat !== expectedCat || out.token.amount !== BigInt(u.token_data.amount || "0")) {
        throw new Error(
          `Safety abort: CashTokens mismatch between Fulcrum and verified parent tx on ${txid.slice(0, 12)}…:${u.tx_pos}.`
        );
      }
      const actualHasNft = Boolean(out.token.nft);
      const expectedHasNft = Boolean(u.token_data.nft);
      if (actualHasNft !== expectedHasNft) {
        throw new Error(
          `Safety abort: NFT presence mismatch between Fulcrum and verified parent tx on ${txid.slice(0, 12)}…:${u.tx_pos}.`
        );
      }
      if (out.token.nft && u.token_data.nft) {
        const actualComm = binToHex(out.token.nft.commitment);
        if (
          out.token.nft.capability !== u.token_data.nft.capability ||
          actualComm !== (u.token_data.nft.commitment || "").trim().toLowerCase()
        ) {
          throw new Error(
            `Safety abort: NFT capability/commitment mismatch between Fulcrum and verified parent tx on ${txid.slice(0, 12)}…:${u.tx_pos}.`
          );
        }
      }
    }
  }
}

/**
 * Independently verify from raw parent transactions that none of the plain-BCH
 * UTXOs selected for a deposit/sponsor secretly carry CashTokens or spoofed values.
 */
export async function verifyPlainUtxosHaveNoTokens(
  utxos: FulcrumUtxo[],
  transport: FulcrumTransport,
  expectedLockingScript?: Uint8Array
): Promise<void> {
  const plainOnly = utxos.filter((u) => !u.token_data);
  if (plainOnly.length === 0) return;
  await verifyUtxosAgainstParentTxs(plainOnly, transport, expectedLockingScript);
}

function validateBroadcastTxid(res: unknown, expectedTxid?: string): string {
  if (typeof res !== "string" || !HEX_64_RE.test(res.trim().toLowerCase())) {
    throw new Error(`Fulcrum broadcast returned invalid txid: ${String(res)}`);
  }
  const txid = res.trim().toLowerCase();
  if (expectedTxid && txid !== expectedTxid.trim().toLowerCase()) {
    throw new Error(
      `Broadcast returned unexpected txid ${txid} (expected ${expectedTxid.trim().toLowerCase()})`
    );
  }
  return txid;
}

const ALREADY_ACCEPTED_BROADCAST_RE =
  /txn-already-in-mempool|txn-already-known|already known|transaction already in block chain|already in block chain|already in mempool/i;
const MISSING_INPUTS_BROADCAST_RE =
  /missing-inputs|bad-txns-inputs-missingorspent|missing inputs/i;
const HARD_CONSENSUS_BROADCAST_RE =
  /mandatory-script-verify-flag-failed|non-mandatory-script-verify-flag|bad-txns-/i;
const BROADCAST_MISSING_INPUTS_RETRY_MS = 350;

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err ?? "");
}

function isAlreadyAcceptedBroadcastError(err: unknown): boolean {
  return ALREADY_ACCEPTED_BROADCAST_RE.test(errorMessage(err));
}

function isMissingInputsBroadcastError(err: unknown): boolean {
  return MISSING_INPUTS_BROADCAST_RE.test(errorMessage(err));
}

function isHardConsensusBroadcastError(err: unknown): boolean {
  const msg = errorMessage(err);
  if (MISSING_INPUTS_BROADCAST_RE.test(msg)) return false;
  return HARD_CONSENSUS_BROADCAST_RE.test(msg);
}

function deriveTxidFromRawHex(rawTxHex: string): string | undefined {
  try {
    const clean = rawTxHex.trim().toLowerCase();
    if (!clean || clean.length % 2 !== 0 || !isHex(clean)) return undefined;
    const bytes = hexToBytes(clean);
    const decoded = decodeTransactionBch(bytes);
    if (typeof decoded === "string") return undefined;
    const txid = hashTransaction(bytes).toLowerCase();
    return HEX_64_RE.test(txid) ? txid : undefined;
  } catch {
    return undefined;
  }
}

export async function broadcastRawTransaction(
  rawTxHex: string,
  transport: FulcrumTransport,
  expectedTxid?: string
): Promise<string> {
  const explicitExpected = expectedTxid ? expectedTxid.trim().toLowerCase() : undefined;
  const effectiveExpected = explicitExpected ?? deriveTxidFromRawHex(rawTxHex);

  const attemptBroadcast = async (attempt: number): Promise<string> => {
    if (isClusterTransport(transport)) {
      // Fan out broadcast to all cluster peers; treat already-in-mempool/already-known/already-in-chain
      // on sibling peers as accepted, retry once on missing-inputs (chained sweeps), and fail closed
      // if only 1 peer accepted while another peer reported a hard consensus violation.
      const results = await Promise.allSettled(
        transport.transports.map(async (peer) => {
          try {
            const res = await peer.request("blockchain.transaction.broadcast", [rawTxHex]);
            return { txid: validateBroadcastTxid(res, effectiveExpected), alreadyKnown: false };
          } catch (err) {
            if (isAlreadyAcceptedBroadcastError(err) && effectiveExpected && HEX_64_RE.test(effectiveExpected)) {
              return { txid: effectiveExpected, alreadyKnown: true };
            }
            throw err;
          }
        })
      );

      const acceptedTxids: string[] = [];
      const hardRejections: unknown[] = [];
      const missingInputErrors: unknown[] = [];
      const otherErrors: unknown[] = [];

      for (const r of results) {
        if (r.status === "fulfilled") {
          acceptedTxids.push(r.value.txid);
        } else if (isHardConsensusBroadcastError(r.reason)) {
          hardRejections.push(r.reason);
        } else if (isMissingInputsBroadcastError(r.reason)) {
          missingInputErrors.push(r.reason);
        } else {
          otherErrors.push(r.reason);
        }
      }

      if (acceptedTxids.length === 0) {
        if (missingInputErrors.length > 0 && attempt === 0) {
          await new Promise((resolve) => setTimeout(resolve, BROADCAST_MISSING_INPUTS_RETRY_MS));
          return attemptBroadcast(1);
        }
        const firstErr = hardRejections[0] ?? missingInputErrors[0] ?? otherErrors[0];
        throw firstErr instanceof Error
          ? firstErr
          : new Error(String(firstErr ?? "All Fulcrum cluster peers rejected broadcast"));
      }

      if (acceptedTxids.length === 1 && hardRejections.length > 0 && transport.transports.length >= 2) {
        throw new Error(
          `Broadcast rejected: peer consensus conflict - 1 peer accepted but another rejected with consensus error: ${errorMessage(hardRejections[0])}`
        );
      }

      if (hardRejections.length > 0) {
        console.warn(
          `[PQVault] Broadcast accepted by ${acceptedTxids.length}/${transport.transports.length} peers, with sibling rejection: ${errorMessage(hardRejections[0])}`
        );
      }

      return acceptedTxids[0];
    }

    try {
      const res = await transport.request("blockchain.transaction.broadcast", [rawTxHex]);
      return validateBroadcastTxid(res, explicitExpected);
    } catch (err) {
      if (
        isAlreadyAcceptedBroadcastError(err) &&
        effectiveExpected &&
        HEX_64_RE.test(effectiveExpected)
      ) {
        return effectiveExpected;
      }
      if (isMissingInputsBroadcastError(err) && attempt === 0) {
        await new Promise((resolve) => setTimeout(resolve, BROADCAST_MISSING_INPUTS_RETRY_MS));
        return attemptBroadcast(1);
      }
      throw err;
    }
  };

  return attemptBroadcast(0);
}

export interface DecodedVaultTxTokenFlow {
  category: string;
  netFt: string; // signed decimal bigint string
  nftInCount: number;
  nftOutCount: number;
  firstCommitment?: string;
}

export interface DecodedVaultTxSummary {
  txid: string;
  height: number;
  timestampMs?: number;
  direction: "in" | "out" | "self";
  receivedSat: string;
  spentSat: string;
  netSat: string; // signed decimal bigint string
  tokenFlows: DecodedVaultTxTokenFlow[];
  opReturnText?: string;
}

function bytesEndWith(haystack: Uint8Array, suffix: Uint8Array): boolean {
  if (suffix.length === 0 || haystack.length < suffix.length) return false;
  const offset = haystack.length - suffix.length;
  for (let i = 0; i < suffix.length; i++) {
    if (haystack[offset + i] !== suffix[i]) return false;
  }
  return true;
}

function extractSimpleOpReturnText(lockingBytecode: Uint8Array): string | undefined {
  if (lockingBytecode.length < 2 || lockingBytecode[0] !== OpcodesBch.OP_RETURN) return undefined;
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
  try {
    const text = binToUtf8(lockingBytecode.subarray(start, start + len));
    return /^[\x20-\x7e\u00a0-\uffff]+$/.test(text) ? text : undefined;
  } catch {
    return undefined;
  }
}

async function fetchBlockTimestampMs(
  height: number,
  transport: FulcrumTransport
): Promise<number | undefined> {
  if (!Number.isInteger(height) || height <= 0) return undefined;
  try {
    const headerHex = await transport.request("blockchain.block.header", [height]);
    if (typeof headerHex !== "string" || headerHex.length < 160) return undefined;
    const hdr = hexToBytes(headerHex.slice(0, 160));
    const tsSec =
      (hdr[68] | (hdr[69] << 8) | (hdr[70] << 16) | (hdr[71] << 24)) >>> 0;
    return tsSec > 1_231_006_505 ? tsSec * 1000 : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Cryptographically fetch and decode historical transactions for a vault (up to `maxItems`),
 * calculating exact BCH/CashTokens deltas, direction (`in`/`out`/`self`), OP_RETURN memos,
 * and on-chain block timestamps directly from verified raw transactions and 80-byte headers.
 */
export async function fetchDecodedVaultHistory(params: {
  history: FulcrumHistoryItem[];
  vaultLockingScriptHex: string;
  vaultRedeemScriptHex: string;
  transport: FulcrumTransport;
  maxItems?: number;
}): Promise<Record<string, DecodedVaultTxSummary>> {
  const { history, vaultLockingScriptHex, vaultRedeemScriptHex, transport, maxItems = 20 } = params;
  if (history.length === 0) return {};

  const vaultLocking = hexToBytes(vaultLockingScriptHex);
  const vaultRedeem = hexToBytes(vaultRedeemScriptHex);

  // Order most recent first: unconfirmed (height <= 0) first, then descending height
  const ordered = [...history]
    .sort((a, b) => {
      const ha = a.height <= 0 ? Number.MAX_SAFE_INTEGER : a.height;
      const hb = b.height <= 0 ? Number.MAX_SAFE_INTEGER : b.height;
      return hb - ha;
    })
    .slice(0, maxItems);

  const rawDecodedCache = new Map<string, ReturnType<typeof decodeTransactionBch>>();
  const getDecodedTx = async (txid: string) => {
    const clean = txid.trim().toLowerCase();
    if (rawDecodedCache.has(clean)) return rawDecodedCache.get(clean);
    const rawHex = await fetchVerifiedRawTransaction(clean, transport);
    const decoded = decodeTransactionBch(hexToBytes(rawHex));
    rawDecodedCache.set(clean, decoded);
    return decoded;
  };

  // Batch fetch target transactions and distinct confirmed block timestamps
  const BATCH_SIZE = 6;
  for (let i = 0; i < ordered.length; i += BATCH_SIZE) {
    const slice = ordered.slice(i, i + BATCH_SIZE);
    await Promise.allSettled(slice.map((item) => getDecodedTx(item.tx_hash)));
  }

  const uniqueHeights = Array.from(
    new Set(ordered.map((h) => h.height).filter((h) => h > 0))
  );
  const tsByHeight = new Map<number, number | undefined>();
  for (let i = 0; i < uniqueHeights.length; i += BATCH_SIZE) {
    const slice = uniqueHeights.slice(i, i + BATCH_SIZE);
    const results = await Promise.all(
      slice.map(async (h) => [h, await fetchBlockTimestampMs(h, transport)] as const)
    );
    for (const [h, ts] of results) tsByHeight.set(h, ts);
  }

  const out: Record<string, DecodedVaultTxSummary> = {};

  for (const item of ordered) {
    const txid = item.tx_hash.trim().toLowerCase();
    const decoded = rawDecodedCache.get(txid);
    if (!decoded || typeof decoded === "string") continue;

    let receivedSat = 0n;
    let spentSat = 0n;
    let opReturnText: string | undefined;

    const tokenNetFt = new Map<string, bigint>();
    const tokenNftIn = new Map<string, number>();
    const tokenNftOut = new Map<string, number>();
    const tokenComm = new Map<string, string>();

    for (const o of decoded.outputs) {
      if (!opReturnText && o.lockingBytecode[0] === OpcodesBch.OP_RETURN) {
        opReturnText = extractSimpleOpReturnText(o.lockingBytecode);
      }
      if (!binsAreEqual(o.lockingBytecode, vaultLocking)) continue;
      receivedSat += o.valueSatoshis;
      if (o.token) {
        const cat = binToHex(o.token.category);
        if (o.token.amount > 0n) {
          tokenNetFt.set(cat, (tokenNetFt.get(cat) ?? 0n) + o.token.amount);
        }
        if (o.token.nft) {
          tokenNftIn.set(cat, (tokenNftIn.get(cat) ?? 0) + 1);
          if (!tokenComm.has(cat)) tokenComm.set(cat, binToHex(o.token.nft.commitment));
        }
      }
    }

    // Identify inputs spending from this P2SH vault via trailing redeemScript match
    let matchedVaultInputs = 0;
    const parentFetches: Array<{ parentTxid: string; vout: number }> = [];
    for (const inp of decoded.inputs) {
      if (bytesEndWith(inp.unlockingBytecode, vaultRedeem)) {
        matchedVaultInputs += 1;
        const parentTxid = binToHex(inp.outpointTransactionHash);
        parentFetches.push({ parentTxid, vout: inp.outpointIndex });
      }
    }

    if (parentFetches.length > 0) {
      const uniqueParents = Array.from(new Set(parentFetches.map((p) => p.parentTxid)));
      await Promise.allSettled(uniqueParents.map((ptx) => getDecodedTx(ptx)));
      for (const pf of parentFetches) {
        const parentDecoded = rawDecodedCache.get(pf.parentTxid);
        if (!parentDecoded || typeof parentDecoded === "string") continue;
        const prevOut = parentDecoded.outputs[pf.vout];
        if (!prevOut || !binsAreEqual(prevOut.lockingBytecode, vaultLocking)) continue;
        spentSat += prevOut.valueSatoshis;
        if (prevOut.token) {
          const cat = binToHex(prevOut.token.category);
          if (prevOut.token.amount > 0n) {
            tokenNetFt.set(cat, (tokenNetFt.get(cat) ?? 0n) - prevOut.token.amount);
          }
          if (prevOut.token.nft) {
            tokenNftOut.set(cat, (tokenNftOut.get(cat) ?? 0) + 1);
            if (!tokenComm.has(cat)) tokenComm.set(cat, binToHex(prevOut.token.nft.commitment));
          }
        }
      }
    }

    const netSat = receivedSat - spentSat;
    const hasExternalOutput = decoded.outputs.some(
      (o) => o.lockingBytecode[0] !== OpcodesBch.OP_RETURN && !binsAreEqual(o.lockingBytecode, vaultLocking)
    );
    const direction: "in" | "out" | "self" =
      matchedVaultInputs === 0
        ? "in"
        : hasExternalOutput
          ? "out"
          : "self";

    const allCats = new Set([
      ...tokenNetFt.keys(),
      ...tokenNftIn.keys(),
      ...tokenNftOut.keys(),
    ]);
    const tokenFlows: DecodedVaultTxTokenFlow[] = Array.from(allCats).map((category) => ({
      category,
      netFt: (tokenNetFt.get(category) ?? 0n).toString(),
      nftInCount: tokenNftIn.get(category) ?? 0,
      nftOutCount: tokenNftOut.get(category) ?? 0,
      ...(tokenComm.has(category) ? { firstCommitment: tokenComm.get(category) } : {}),
    }));

    const timestampMs = item.height > 0 ? tsByHeight.get(item.height) : undefined;
    out[txid] = {
      txid,
      height: item.height,
      ...(timestampMs !== undefined ? { timestampMs } : {}),
      direction,
      receivedSat: receivedSat.toString(),
      spentSat: spentSat.toString(),
      netSat: netSat.toString(),
      tokenFlows,
      ...(opReturnText ? { opReturnText } : {}),
    };
  }

  return out;
}

export async function subscribeBlockHeaders(
  onTip: (tip: FulcrumHeaderTip) => void,
  transport: FulcrumTransport
): Promise<Unsubscribe> {
  return transport.subscribe("blockchain.headers.subscribe", [], (data) => {
    const first = Array.isArray(data) ? data[0] : data;
    if (first && typeof first === "object" && "height" in first && "hex" in first) {
      onTip(first as FulcrumHeaderTip);
    }
  });
}

export async function subscribeScripthash(
  scripthash: string,
  onStatusChange: (status: string | null) => void,
  transport: FulcrumTransport
): Promise<Unsubscribe> {
  return transport.subscribe("blockchain.scripthash.subscribe", [scripthash], (data) => {
    const status = Array.isArray(data) ? (data[1] ?? data[0]) : data;
    onStatusChange(typeof status === "string" ? status : null);
  });
}
