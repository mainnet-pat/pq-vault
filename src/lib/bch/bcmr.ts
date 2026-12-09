/**
 * BCMR (Bitcoin Cash Metadata Registry, CHIP-2022-02) token & NFT metadata resolver,
 * safe URI sanitizer (HTTPS + IPFS gateway, private/loopback/credential/port rejection),
 * bidi/control-char text sanitizer, and exact BigInt decimal formatter/parser.
 *
 * Queries the Paytaca BCMR Indexer API (`https://bcmr.paytaca.com/api` on Mainnet,
 * `https://bcmr-chipnet.paytaca.com/api` on Chipnet - or a user-configured custom/private
 * indexer, or disabled entirely for strict privacy).
 */

import { BCH_NETWORKS, type BchNetworkId } from "../network/config";
import type { FulcrumUtxo } from "../network/fulcrum";

export const MAX_CASHTOKEN_FT_AMOUNT = 9_223_372_036_854_775_807n; // 2^63 - 1
export const MAX_TOKEN_DECIMALS = 18;
export const PINNED_IPFS_GATEWAY_HOSTS: ReadonlySet<string> = new Set([
  "dweb.link",
  "w3s.link",
  "ipfs.io",
  "cloudflare-ipfs.com",
]);
export const DEFAULT_IPFS_GATEWAY = "https://dweb.link/ipfs/";
export const IPFS_GATEWAY_FALLBACKS: readonly string[] = [
  "https://dweb.link/ipfs/",
  "https://w3s.link/ipfs/",
  "https://ipfs.io/ipfs/",
  "https://cloudflare-ipfs.com/ipfs/",
];

const RESOLVED_TTL_MS = 30 * 60 * 1000; // 30 min
const UNREGISTERED_TTL_MS = 5 * 60 * 1000; // 5 min
const CLIENT_ERROR_TTL_MS = 15 * 60 * 1000; // 15 min backoff for permanent 4xx (400/401/403/etc.)
const FETCH_TIMEOUT_MS = 8_000;
const HEX_64_RE = /^[0-9a-f]{64}$/i;
/** Valid CashTokens NFT commitment: 0 to 128 bytes (May 2026 Upgrade 12 cap) as even-length hex. */
const NFT_COMMITMENT_HEX_RE = /^(?:[0-9a-f]{2}){0,128}$/i;
/** Strip ASCII C0/C1 controls, zero-width/BOM characters, and Unicode bidi override/isolate marks. */
const UNSAFE_TEXT_CHARS_RE =
  /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/g;
const UNSAFE_TEXT_CHARS_TEST_RE =
  /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/;

export interface ResolvedBcmrNft {
  name: string;
  description?: string;
  iconUrl?: string;
  imageUrl?: string;
}

export interface ResolvedBcmrToken {
  category: string; // normalized 64-char lowercase hex
  status: "resolved" | "unregistered" | "error";
  /** Permanent HTTP client error code (e.g. 400/401/403) when `status === "error"`. */
  httpStatus?: number;
  name?: string;
  symbol?: string;
  decimals: number; // integer 0..18 (0 if unregistered or omitted)
  /** True when the BCMR response explicitly provided a valid `token.decimals` integer. */
  hasExplicitDecimals?: boolean;
  description?: string;
  iconUrl?: string;
  nfts: Record<string, ResolvedBcmrNft>; // keyed by validated lowercase commitment hex ("" for empty)
  /** Timestamp map of commitments already queried (prevents re-fetching when indexer omits type_metadata). */
  checkedCommitments: Record<string, number>;
  fetchedAt: number;
}

export type BcmrMetadataMap = Record<string, ResolvedBcmrToken>;

const hasOwn = Object.prototype.hasOwnProperty;

/**
 * Validate whether a hostname is a safe public domain name (rejects localhost,
 * single-label hostnames, `.local`/`.internal`/`.localhost`, IPv4 literals, and IPv6 literals).
 */
export function isSafePublicMediaHost(hostname: string): boolean {
  const host = hostname.trim().toLowerCase().replace(/\.+$/, "");
  if (!host || !host.includes(".")) return false;
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".home.arpa")
  ) {
    return false;
  }
  // Reject IPv6 literals (URL.hostname preserves brackets e.g. "[::1]" or contains ":")
  if (host.startsWith("[") || host.includes(":")) return false;
  // Reject raw IPv4 / numeric IP literals (including 127.0.0.1, 10.x, 169.254.x, 192.168.x, etc.)
  if (/^\d+(?:\.\d+){0,3}$/.test(host) || /^0x[0-9a-f]+$/i.test(host)) return false;
  // Require valid DNS label characters
  if (!/^[a-z0-9.-]+$/.test(host) || host.includes("..")) return false;
  return true;
}

function normalizeHost(hostname: string): string {
  return hostname.trim().toLowerCase().replace(/\.+$/, "");
}

function isPinnedIpfsGatewayHost(hostname: string): boolean {
  return PINNED_IPFS_GATEWAY_HOSTS.has(normalizeHost(hostname));
}

function resolvePinnedIpfsGatewayBase(ipfsGateway: string): string {
  try {
    const parsed = new URL(ipfsGateway.trim());
    if (
      parsed.protocol === "https:" &&
      !parsed.username &&
      !parsed.password &&
      (parsed.port === "" || parsed.port === "443") &&
      isPinnedIpfsGatewayHost(parsed.hostname)
    ) {
      const normalized = `${parsed.origin}${parsed.pathname}`;
      return normalized.endsWith("/") ? normalized : `${normalized}/`;
    }
  } catch {
    // fall through to default pinned gateway
  }
  return DEFAULT_IPFS_GATEWAY;
}

function isValidIpfsCidPath(cidPath: string): boolean {
  if (!cidPath || cidPath.includes("..") || /[\s\\?#]/.test(cidPath)) {
    return false;
  }
  const firstSegment = cidPath.split("/")[0] ?? "";
  return /^[a-z0-9]+$/i.test(firstSegment);
}

/**
 * Sanitize an untrusted BCMR icon/image URI.
 * Blocks dust-airdrop IP-tracking by permitting ONLY:
 *  1) `ipfs://` CIDs rewritten to pinned public IPFS gateways,
 *  2) `https://` URLs carrying `/ipfs/<cid>` (or `<cid>.ipfs.*` subdomain) rewritten to pinned gateways,
 *  3) URLs already hosted on a pinned IPFS gateway (`dweb.link`, `w3s.link`, `ipfs.io`, `cloudflare-ipfs.com`).
 * Arbitrary third-party `https://` icon hosts are rejected completely.
 */
export function sanitizeBcmrMediaUri(
  rawUri: unknown,
  ipfsGateway = DEFAULT_IPFS_GATEWAY
): string | undefined {
  if (typeof rawUri !== "string") return undefined;
  const trimmed = rawUri.trim();
  if (
    !trimmed ||
    trimmed.length > 2048 ||
    UNSAFE_TEXT_CHARS_TEST_RE.test(trimmed) ||
    /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(trimmed)
  ) {
    return undefined;
  }

  const gatewayBase = resolvePinnedIpfsGatewayBase(ipfsGateway);

  if (/^ipfs:(?:\/\/)?/i.test(trimmed)) {
    let cidPath = trimmed.replace(/^ipfs:(?:\/\/)?/i, "").replace(/^\/+/, "");
    if (/^ipfs\//i.test(cidPath)) {
      cidPath = cidPath.slice(5);
    }
    if (!isValidIpfsCidPath(cidPath)) {
      return undefined;
    }
    try {
      const parsed = new URL(`${gatewayBase}${cidPath}`);
      if (parsed.protocol !== "https:" || !isPinnedIpfsGatewayHost(parsed.hostname)) {
        return undefined;
      }
      return parsed.href;
    } catch {
      return undefined;
    }
  }

  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:") return undefined;
    if (parsed.username || parsed.password) return undefined;
    if (parsed.port !== "" && parsed.port !== "443") return undefined;
    if (!isSafePublicMediaHost(parsed.hostname)) return undefined;

    const ipfsMatch = parsed.pathname.match(/\/ipfs\/(.+)$/i);
    const subMatch = parsed.hostname.match(/^([a-z0-9]{46,})\.ipfs\./i);
    let cidPath: string | null = null;
    if (ipfsMatch && ipfsMatch[1]) {
      cidPath = ipfsMatch[1].replace(/^\/+/, "");
    } else if (subMatch && subMatch[1] && !parsed.pathname.includes("..")) {
      const suffix = parsed.pathname === "/" ? "" : parsed.pathname;
      cidPath = `${subMatch[1]}${suffix}`;
    }

    if (cidPath !== null) {
      if (!isValidIpfsCidPath(cidPath)) return undefined;
      const targetBase = isPinnedIpfsGatewayHost(parsed.hostname)
        ? `https://${normalizeHost(parsed.hostname)}/ipfs/`
        : gatewayBase;
      const rewritten = new URL(`${targetBase}${cidPath}`);
      return rewritten.href;
    }

    if (isPinnedIpfsGatewayHost(parsed.hostname)) {
      return parsed.href;
    }

    return undefined;
  } catch {
    return undefined;
  }
}

/**
 * Build an ordered list of pinned IPFS gateway `https://` image URLs for `TokenIcon`.
 * Expands IPFS CIDs across pinned public IPFS gateways only (never falls back to arbitrary
 * third-party origins) so HTTP 429 / timeouts fail over safely without IP-tracking leaks.
 */
export function getBcmrIconCandidateUrls(rawUrl?: string): string[] {
  if (!rawUrl || typeof rawUrl !== "string") return [];
  const trimmed = rawUrl.trim();
  if (!trimmed) return [];
  if (trimmed.startsWith("/") && !trimmed.startsWith("//")) return [trimmed];

  const safe = sanitizeBcmrMediaUri(trimmed);
  if (!safe) return [];

  try {
    const parsed = new URL(safe);
    const ipfsMatch = parsed.pathname.match(/^\/ipfs\/(.+)$/i);
    if (ipfsMatch && ipfsMatch[1]) {
      const cidPath = ipfsMatch[1].replace(/^\/+/, "");
      if (!isValidIpfsCidPath(cidPath)) return [];
      const out: string[] = [];
      const seen = new Set<string>();
      const pushUrl = (u: string) => {
        if (!seen.has(u)) {
          seen.add(u);
          out.push(u);
        }
      };
      for (const gw of IPFS_GATEWAY_FALLBACKS) {
        const base = gw.endsWith("/") ? gw : `${gw}/`;
        pushUrl(`${base}${cidPath}`);
      }
      return out;
    }
    if (isPinnedIpfsGatewayHost(parsed.hostname)) {
      return [safe];
    }
  } catch {
    return [];
  }
  return [];
}

function parseExplicitDecimals(val: unknown): number | null {
  if (typeof val === "number" && Number.isInteger(val)) {
    return val >= 0 && val <= MAX_TOKEN_DECIMALS ? val : null;
  }
  if (typeof val === "string") {
    const trimmed = val.trim();
    if (/^\d{1,2}$/.test(trimmed)) {
      const n = Number(trimmed);
      if (Number.isInteger(n) && n >= 0 && n <= MAX_TOKEN_DECIMALS) {
        return n;
      }
    }
  }
  return null;
}

function clampDecimals(val: unknown): number {
  return parseExplicitDecimals(val) ?? 0;
}

/**
 * Strip ASCII control characters and Unicode bidirectional spoofing marks before trimming/truncating.
 */
export function cleanBcmrText(val: unknown, maxLen: number): string | undefined {
  if (typeof val !== "string") return undefined;
  const cleaned = val.replace(UNSAFE_TEXT_CHARS_RE, "").trim();
  if (!cleaned) return undefined;
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 1)}…` : cleaned;
}

/** Validate a CashTokens NFT commitment hex string (0..128 bytes = 0..256 even hex chars). */
export function normalizeNftCommitmentHex(raw: unknown): string | null {
  if (typeof raw !== "string") return "";
  const cleaned = raw.trim().toLowerCase();
  if (!NFT_COMMITMENT_HEX_RE.test(cleaned)) return null;
  return cleaned;
}

/**
 * Parse and strictly validate a raw Paytaca BCMR Indexer JSON payload.
 * Returns `null` on schema mismatch, error payload, or category mismatch.
 */
export function parseBcmrIndexerPayload(
  raw: unknown,
  expectedCategory: string,
  ipfsGateway = DEFAULT_IPFS_GATEWAY
): {
  category: string;
  name: string;
  symbol?: string;
  decimals: number;
  hasExplicitDecimals: boolean;
  description?: string;
  iconUrl?: string;
  nftMetadata?: ResolvedBcmrNft;
} | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  if ("error" in obj && obj.error) return null;

  const tok: Record<string, unknown> =
    obj.token && typeof obj.token === "object" && !Array.isArray(obj.token)
      ? (obj.token as Record<string, unknown>)
      : {};

  const rawCat =
    typeof tok.category === "string"
      ? tok.category
      : typeof obj.category === "string"
        ? obj.category
        : "";
  const category = rawCat.trim().toLowerCase();
  if (!HEX_64_RE.test(category) || category !== expectedCategory.toLowerCase()) {
    return null;
  }

  const symbol = cleanBcmrText(tok.symbol, 24);
  const name = cleanBcmrText(obj.name, 80) ?? symbol;
  if (!name) return null;

  const parsedDecimals = parseExplicitDecimals(tok.decimals);
  const hasExplicitDecimals = parsedDecimals !== null;
  const decimals = parsedDecimals ?? 0;
  const description = cleanBcmrText(obj.description, 280);

  const uris =
    obj.uris && typeof obj.uris === "object" && !Array.isArray(obj.uris)
      ? (obj.uris as Record<string, unknown>)
      : undefined;
  const iconUrl =
    sanitizeBcmrMediaUri(uris?.icon, ipfsGateway) ??
    sanitizeBcmrMediaUri(uris?.image, ipfsGateway);

  let nftMetadata: ResolvedBcmrNft | undefined;
  const tm = obj.type_metadata;
  if (tm && typeof tm === "object" && !Array.isArray(tm)) {
    const tmRec = tm as Record<string, unknown>;
    const nftName = cleanBcmrText(tmRec.name, 80);
    if (nftName) {
      const nftUris =
        tmRec.uris && typeof tmRec.uris === "object" && !Array.isArray(tmRec.uris)
          ? (tmRec.uris as Record<string, unknown>)
          : undefined;
      nftMetadata = {
        name: nftName,
        description: cleanBcmrText(tmRec.description, 280),
        iconUrl: sanitizeBcmrMediaUri(nftUris?.icon, ipfsGateway),
        imageUrl: sanitizeBcmrMediaUri(nftUris?.image, ipfsGateway),
      };
    }
  }

  return {
    category,
    name,
    symbol,
    decimals,
    hasExplicitDecimals,
    description,
    iconUrl,
    nftMetadata,
  };
}

/**
 * Deterministically merge two BCMR metadata entries for the same category.
 * Always prefers a `"resolved"` entry over `"unregistered"` (preventing a delayed 404
 * on one NFT commitment from clobbering resolved category name/symbol/decimals!).
 */
export function mergeBcmrEntries(
  existing: ResolvedBcmrToken | undefined,
  incoming: ResolvedBcmrToken
): ResolvedBcmrToken {
  if (!existing) return incoming;

  const mergedChecked: Record<string, number> = {
    ...existing.checkedCommitments,
    ...incoming.checkedCommitments,
  };
  const mergedNfts: Record<string, ResolvedBcmrNft> = {
    ...existing.nfts,
    ...incoming.nfts,
  };

  if (existing.status === "resolved" && incoming.status !== "resolved") {
    return {
      ...existing,
      nfts: mergedNfts,
      checkedCommitments: mergedChecked,
    };
  }

  if (existing.status !== "resolved" && incoming.status === "resolved") {
    return {
      ...incoming,
      nfts: mergedNfts,
      checkedCommitments: mergedChecked,
    };
  }

  if (existing.status === "resolved" && incoming.status === "resolved") {
    // Never downgrade a known explicit decimals value to 0 when a partial response omits `token.decimals`!
    const existingHasDecimals = existing.hasExplicitDecimals ?? existing.decimals > 0;
    const incomingHasDecimals = incoming.hasExplicitDecimals ?? incoming.decimals > 0;
    const useIncomingDecimals = incomingHasDecimals || !existingHasDecimals;
    const mergedDecimals = useIncomingDecimals ? incoming.decimals : existing.decimals;
    const mergedHasExplicit = existingHasDecimals || incomingHasDecimals;
    return {
      category: incoming.category,
      status: "resolved",
      name: incoming.name ?? existing.name,
      symbol: incoming.symbol ?? existing.symbol,
      decimals: mergedDecimals,
      hasExplicitDecimals: mergedHasExplicit,
      description: incoming.description ?? existing.description,
      iconUrl: incoming.iconUrl ?? existing.iconUrl,
      nfts: mergedNfts,
      checkedCommitments: mergedChecked,
      fetchedAt: Math.max(existing.fetchedAt, incoming.fetchedAt),
    };
  }

  const isError = existing.status === "error" && incoming.status === "error";
  return {
    category: incoming.category,
    status: isError ? "error" : "unregistered",
    ...(isError ? { httpStatus: incoming.httpStatus ?? existing.httpStatus } : {}),
    decimals: 0,
    nfts: {},
    checkedCommitments: mergedChecked,
    fetchedAt: Math.max(existing.fetchedAt, incoming.fetchedAt),
  };
}

export function mergeBcmrMaps(prev: BcmrMetadataMap, updates: BcmrMetadataMap): BcmrMetadataMap {
  const next: BcmrMetadataMap = { ...prev };
  for (const [cat, entry] of Object.entries(updates)) {
    if (!HEX_64_RE.test(cat)) continue;
    next[cat] = mergeBcmrEntries(hasOwn.call(prev, cat) ? prev[cat] : undefined, entry);
  }
  return next;
}

// ─── Exact BigInt Token Decimals Formatting & Parsing ─────────────────────────

function addCommas(intStr: string): string {
  return intStr.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

/**
 * Format a raw fungible token base-unit integer using exact BigInt arithmetic.
 * Adds thousand separators to the integer part and trims insignificant trailing decimal zeros.
 */
export function formatTokenAmount(rawAmount: bigint | string, decimals = 0): string {
  const n = typeof rawAmount === "bigint" ? rawAmount : BigInt(rawAmount || "0");
  const d = clampDecimals(decimals);
  const neg = n < 0n;
  const abs = neg ? -n : n;

  if (d === 0) {
    return `${neg ? "-" : ""}${addCommas(abs.toString())}`;
  }

  const scale = 10n ** BigInt(d);
  const whole = abs / scale;
  const fracRaw = (abs % scale).toString().padStart(d, "0").replace(/0+$/, "");
  const wholeFormatted = addCommas(whole.toString());
  return fracRaw
    ? `${neg ? "-" : ""}${wholeFormatted}.${fracRaw}`
    : `${neg ? "-" : ""}${wholeFormatted}`;
}

/**
 * Format a raw token base-unit integer into a plain editable decimal string (no commas).
 */
export function formatTokenAmountForInput(rawAmount: bigint | string, decimals = 0): string {
  const n = typeof rawAmount === "bigint" ? rawAmount : BigInt(rawAmount || "0");
  const d = clampDecimals(decimals);
  if (n < 0n) throw new Error("Token amount cannot be negative");
  if (d === 0) return n.toString();

  const scale = 10n ** BigInt(d);
  const whole = n / scale;
  const fracRaw = (n % scale).toString().padStart(d, "0").replace(/0+$/, "");
  return fracRaw ? `${whole}.${fracRaw}` : whole.toString();
}

/**
 * Exact decimal string -> raw fungible token base units (`bigint`) parser with zero float drift.
 */
export function parseTokenAmountToRaw(displayInput: string, decimals = 0): bigint {
  const d = clampDecimals(decimals);
  const trimmed = displayInput.trim().replace(/,/g, "");
  if (!trimmed) return 0n;

  if (d === 0) {
    if (!/^\d+$/.test(trimmed)) {
      throw new Error(
        `Invalid token amount "${displayInput}" (this token has 0 decimals - enter a whole number)`
      );
    }
    const raw = BigInt(trimmed);
    if (raw > MAX_CASHTOKEN_FT_AMOUNT) {
      throw new Error("Token amount exceeds CashTokens maximum (2^63 - 1)");
    }
    return raw;
  }

  const re = new RegExp(`^\\d+(\\.\\d{0,${d}})?$`);
  if (!re.test(trimmed)) {
    throw new Error(
      `Invalid token amount "${displayInput}" (enter a non-negative number with at most ${d} decimal place${d === 1 ? "" : "s"})`
    );
  }
  const [wholeStr, fracStr = ""] = trimmed.split(".");
  const whole = BigInt(wholeStr || "0");
  const frac = BigInt(fracStr.padEnd(d, "0"));
  const raw = whole * 10n ** BigInt(d) + frac;
  if (raw > MAX_CASHTOKEN_FT_AMOUNT) {
    throw new Error("Token amount exceeds CashTokens maximum (2^63 - 1)");
  }
  return raw;
}

/**
 * Format a fungible token amount together with its BCMR symbol (or clear raw-unit fallback).
 */
export function formatTokenDisplay(
  rawAmount: bigint | string,
  meta?: ResolvedBcmrToken
): {
  formatted: string;
  symbol: string;
  isResolved: boolean;
  decimals: number;
  rawFormatted: string;
} {
  const n = typeof rawAmount === "bigint" ? rawAmount : BigInt(rawAmount || "0");
  const rawFormatted = addCommas(n.toString());
  if (meta && meta.status === "resolved") {
    const formatted = formatTokenAmount(n, meta.decimals);
    const symbol = meta.symbol || meta.name || "TOKEN";
    return {
      formatted,
      symbol,
      isResolved: true,
      decimals: meta.decimals,
      rawFormatted,
    };
  }
  return {
    formatted: rawFormatted,
    symbol: "raw",
    isResolved: false,
    decimals: 0,
    rawFormatted,
  };
}

// ─── Network Fetcher with Deduplication, TTL Cache & Race-Safe Merging ─────────

const inFlightRequests = new Map<string, Promise<ResolvedBcmrToken | null>>();

function isFresh(entry: ResolvedBcmrToken | undefined, commitment?: string): boolean {
  if (!entry) return false;
  const now = Date.now();
  const ttl =
    entry.status === "resolved"
      ? RESOLVED_TTL_MS
      : entry.status === "error"
        ? CLIENT_ERROR_TTL_MS
        : UNREGISTERED_TTL_MS;
  if (now - entry.fetchedAt > ttl) return false;

  if (commitment !== undefined) {
    if (entry.status === "unregistered" || entry.status === "error") {
      return true;
    }
    const checkedAt = hasOwn.call(entry.checkedCommitments, commitment)
      ? entry.checkedCommitments[commitment]
      : undefined;
    if (typeof checkedAt !== "number" || now - checkedAt > RESOLVED_TTL_MS) {
      return false;
    }
  }
  return true;
}

/**
 * Fetch a single BCMR indexer endpoint.
 * Returns `null` on transient network errors, timeouts, or 5xx responses so they
 * do NOT poison the TTL cache or `checkedCommitments` map (allowing clean retry).
 */
async function fetchBcmrEndpoint(
  url: string,
  category: string,
  commitment: string | undefined,
  ipfsGateway: string,
  fetchImpl: typeof fetch = fetch
): Promise<ResolvedBcmrToken | null> {
  const existingPromise = inFlightRequests.get(url);
  if (existingPromise) {
    return existingPromise;
  }

  const promise = (async (): Promise<ResolvedBcmrToken | null> => {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
      const res = await fetchImpl(url, {
        headers: { Accept: "application/json" },
        signal: controller.signal,
      }).finally(() => clearTimeout(timer));

      const now = Date.now();
      const checkedCommitments: Record<string, number> =
        commitment !== undefined ? { [commitment]: now } : {};

      if (res.status === 404) {
        return {
          category,
          status: "unregistered",
          decimals: 0,
          hasExplicitDecimals: false,
          nfts: {},
          checkedCommitments,
          fetchedAt: now,
        };
      }

      // Transient server/timeout/rate-limit errors (408, 429, 5xx): do NOT cache so next sync retries!
      if (res.status === 408 || res.status === 429 || res.status >= 500) {
        return null;
      }

      // Permanent client/auth errors (400, 401, 403, etc.): cache with longer backoff so a
      // misconfigured custom indexer is not hammered on every block sync.
      if (!res.ok) {
        return {
          category,
          status: "error",
          httpStatus: res.status,
          decimals: 0,
          hasExplicitDecimals: false,
          nfts: {},
          checkedCommitments,
          fetchedAt: now,
        };
      }

      // Cap BCMR response body at 1 MB to prevent memory/decompression DoS while permitting large registries
      const contentLen = Number(res.headers.get("content-length") ?? "0");
      if (Number.isFinite(contentLen) && contentLen > 1_048_576) {
        return null;
      }
      const rawText = await res.text().catch(() => "");
      if (!rawText || rawText.length > 1_048_576) {
        return null;
      }
      let json: unknown = null;
      try {
        json = JSON.parse(rawText);
      } catch {
        json = null;
      }
      const parsed = parseBcmrIndexerPayload(json, category, ipfsGateway);
      if (!parsed) {
        // Explicit indexer JSON `{"error": ...}` or unrecognized schema on 200 OK
        return {
          category,
          status: "unregistered",
          decimals: 0,
          hasExplicitDecimals: false,
          nfts: {},
          checkedCommitments,
          fetchedAt: now,
        };
      }

      const nfts: Record<string, ResolvedBcmrNft> = {};
      if (commitment !== undefined && parsed.nftMetadata) {
        nfts[commitment] = parsed.nftMetadata;
      }

      return {
        category,
        status: "resolved",
        name: parsed.name,
        symbol: parsed.symbol,
        decimals: parsed.decimals,
        hasExplicitDecimals: parsed.hasExplicitDecimals,
        description: parsed.description,
        iconUrl: parsed.iconUrl,
        nfts,
        checkedCommitments,
        fetchedAt: now,
      };
    } catch {
      // Transient network error or timeout: return null so next sync retries cleanly
      return null;
    } finally {
      inFlightRequests.delete(url);
    }
  })();

  inFlightRequests.set(url, promise);
  return promise;
}

/**
 * Resolve BCMR token & NFT metadata for all CashTokens categories present across `utxos`.
 * Safely validates categories & commitments, caches commitment lookups even when `type_metadata`
 * is absent, and merges concurrent commitment results without clobbering resolved categories.
 */
export async function resolveBcmrForUtxos(
  utxos: FulcrumUtxo[],
  network: BchNetworkId,
  existingMap: BcmrMetadataMap,
  options?: {
    indexerUrl?: string;
    ipfsGateway?: string;
    fetchImpl?: typeof fetch;
    onEntry?: (category: string, entry: ResolvedBcmrToken) => void;
  }
): Promise<BcmrMetadataMap> {
  const netCfg = BCH_NETWORKS[network];
  const rawIndexer = options?.indexerUrl ?? netCfg.bcmrIndexerUrl;
  if (!rawIndexer || !rawIndexer.trim()) return {};
  const indexerBase = rawIndexer.trim().replace(/\/+$/, "");
  const ipfsGateway = options?.ipfsGateway ?? netCfg.ipfsGateway;
  const fetchImpl = options?.fetchImpl ?? fetch;

  const tasks: Array<{ category: string; commitment?: string; url: string }> = [];
  const seenUrls = new Set<string>();
  const queuedCategoryLevel = new Set<string>();

  for (const u of utxos) {
    const td = u.token_data;
    if (!td?.category) continue;
    const cat = td.category.trim().toLowerCase();
    if (!HEX_64_RE.test(cat)) continue;

    const existing = hasOwn.call(existingMap, cat) ? existingMap[cat] : undefined;
    if (td.nft) {
      const validComm = normalizeNftCommitmentHex(td.nft.commitment ?? "");
      if (validComm !== null) {
        if (!isFresh(existing, validComm)) {
          const seg = encodeURIComponent(validComm || "empty");
          const url = `${indexerBase}/tokens/${encodeURIComponent(cat)}/${seg}/`;
          if (!seenUrls.has(url)) {
            seenUrls.add(url);
            tasks.push({ category: cat, commitment: validComm, url });
          }
        }
      } else if (!isFresh(existing)) {
        // Malformed commitment from server: NEVER interpolate into URL - fall back to category-only!
        const url = `${indexerBase}/tokens/${encodeURIComponent(cat)}/`;
        if (!seenUrls.has(url)) {
          seenUrls.add(url);
          queuedCategoryLevel.add(cat);
          tasks.push({ category: cat, url });
        }
      }
    } else if (!isFresh(existing)) {
      const url = `${indexerBase}/tokens/${encodeURIComponent(cat)}/`;
      if (!seenUrls.has(url)) {
        seenUrls.add(url);
        queuedCategoryLevel.add(cat);
        tasks.push({ category: cat, url });
      }
    }
  }

  if (tasks.length === 0) return {};

  const updates: BcmrMetadataMap = {};
  const applyEntry = (cat: string, entry: ResolvedBcmrToken) => {
    const base = hasOwn.call(updates, cat)
      ? updates[cat]
      : hasOwn.call(existingMap, cat)
        ? existingMap[cat]
        : undefined;
    const merged = mergeBcmrEntries(base, entry);
    updates[cat] = merged;
    options?.onEntry?.(cat, merged);
  };

  await Promise.allSettled(
    tasks.map(async (t) => {
      const result = await fetchBcmrEndpoint(
        t.url,
        t.category,
        t.commitment,
        ipfsGateway,
        fetchImpl
      );
      if (!result) return; // transient error/timeout - leave cache untouched for retry
      applyEntry(t.category, result);

      // If an NFT commitment endpoint returned 404/unregistered and we don't yet have a resolved
      // category entry, fall back to the category-level endpoint so name/symbol/decimals/icon still resolve.
      if (
        t.commitment !== undefined &&
        result.status === "unregistered" &&
        !queuedCategoryLevel.has(t.category) &&
        updates[t.category]?.status !== "resolved"
      ) {
        queuedCategoryLevel.add(t.category);
        const catUrl = `${indexerBase}/tokens/${encodeURIComponent(t.category)}/`;
        const catResult = await fetchBcmrEndpoint(
          catUrl,
          t.category,
          undefined,
          ipfsGateway,
          fetchImpl
        );
        if (catResult) {
          applyEntry(t.category, catResult);
        }
      }
    })
  );

  return updates;
}
