/**
 * Thin Bitcoin Cash CashAddr & Legacy Base58Check address adapter fully backed by
 * `@bitauth/libauth` (`encodeCashAddress`, `decodeCashAddress`, `decodeBase58Address`,
 * `encodeLockingBytecode*`, `lockingBytecodeToAddressContents`, `lockingBytecodeToCashAddress`,
 * `sha256`, `hash256`) with strict active-network prefix enforcement.
 */

import {
  Base58AddressFormatVersion,
  CashAddressNetworkPrefix,
  CashAddressType,
  LockingBytecodeType,
  binToHex,
  decodeBase58Address,
  decodeCashAddress,
  encodeBase58Address,
  encodeCashAddress,
  encodeLockingBytecodeP2pkh,
  encodeLockingBytecodeP2sh20,
  encodeLockingBytecodeP2sh32,
  hash160 as libauthHash160,
  hash256 as libauthHash256,
  lockingBytecodeToAddressContents,
  lockingBytecodeToCashAddress,
  sha256 as libauthSha256,
  swapEndianness,
} from "@bitauth/libauth";

export type CashAddrPrefix =
  | CashAddressNetworkPrefix.mainnet
  | CashAddressNetworkPrefix.testnet
  | CashAddressNetworkPrefix.regtest
  | "bitcoincash"
  | "bchtest"
  | "bchreg";

export type AddressScriptType = "p2pkh" | "p2sh20" | "p2sh32";

export interface DecodedAddress {
  prefix: CashAddrPrefix;
  type: AddressScriptType;
  tokenAware: boolean;
  hash: Uint8Array; // 20 or 32 bytes
  lockingScript: Uint8Array;
  cashAddr: string;
  isTestnet: boolean;
}

export function hash256(data: Uint8Array): Uint8Array {
  return libauthHash256(data);
}

export function hash160(data: Uint8Array): Uint8Array {
  return libauthHash160(data);
}

/**
 * Encode a 20-byte P2SH20 script hash as a Legacy Base58Check address (`3...` on Mainnet,
 * `2...` on Chipnet/Testnet) for wallets and exchanges that do not support CashAddr or P2SH32.
 * Note: Legacy Base58 P2SH addresses carry plain BCH only (never send CashTokens to them).
 */
export function encodeLegacyP2sh20Address(prefix: CashAddrPrefix, hash20: Uint8Array): string {
  if (hash20.length !== 20) {
    throw new Error(`Legacy P2SH20 hash must be 20 bytes, got ${hash20.length}`);
  }
  const format = prefix === "bitcoincash" ? "p2sh20" : "p2sh20Testnet";
  return encodeBase58Address(format, hash20);
}

export function encodeCashAddr(
  prefix: CashAddrPrefix,
  type: "p2pkh" | "p2sh",
  hash: Uint8Array,
  tokenAware = false
): string {
  const cashType =
    type === "p2pkh"
      ? tokenAware
        ? CashAddressType.p2pkhWithTokens
        : CashAddressType.p2pkh
      : tokenAware
        ? CashAddressType.p2shWithTokens
        : CashAddressType.p2sh;

  const encoded = encodeCashAddress({
    prefix: prefix as CashAddressNetworkPrefix,
    type: cashType,
    payload: hash,
    throwErrors: false,
  });
  if (typeof encoded === "string") {
    throw new Error(`CashAddr encoding failed: ${encoded}`);
  }
  return encoded.address;
}

export function buildP2pkhLockingScript(hash20: Uint8Array): Uint8Array {
  if (hash20.length !== 20) throw new Error("P2PKH hash must be 20 bytes");
  return encodeLockingBytecodeP2pkh(hash20);
}

export function buildP2sh20LockingScript(hash20: Uint8Array): Uint8Array {
  if (hash20.length !== 20) throw new Error("P2SH20 hash must be 20 bytes");
  return encodeLockingBytecodeP2sh20(hash20);
}

export function buildP2sh32LockingScript(hash32: Uint8Array): Uint8Array {
  if (hash32.length !== 32) throw new Error("P2SH32 hash must be 32 bytes");
  return encodeLockingBytecodeP2sh32(hash32);
}

/**
 * Decode any CashAddr (with or without prefix) or Legacy Base58Check address using `@bitauth/libauth`.
 * When `strictPrefix` is true (default), rejects addresses whose network does not match `expectedPrefix`
 * (preventing cross-network Mainnet/Chipnet mistakes).
 */
export function decodeAddress(
  input: string,
  expectedPrefix: CashAddrPrefix = "bchtest",
  strictPrefix = true
): DecodedAddress {
  const trimmed = input.trim();
  if (!trimmed) throw new Error("Address is empty");

  const hasColon = trimmed.includes(":");
  const isAllLower = trimmed === trimmed.toLowerCase();
  const isAllUpper = trimmed === trimmed.toUpperCase();

  if (hasColon || isAllLower || isAllUpper) {
    const candidate = hasColon ? trimmed : `${expectedPrefix}:${trimmed.toLowerCase()}`;
    const decoded = decodeCashAddress(candidate);
    if (typeof decoded !== "string") {
      const cashPrefix = decoded.prefix as CashAddrPrefix;
      if (strictPrefix && cashPrefix !== expectedPrefix) {
        throw new Error(
          `Address network mismatch: received "${cashPrefix}:" address while active network requires "${expectedPrefix}:"`
        );
      }

      const tokenAware =
        decoded.type === CashAddressType.p2pkhWithTokens ||
        decoded.type === CashAddressType.p2shWithTokens;

      let type: AddressScriptType;
      let lockingScript: Uint8Array;
      if (
        (decoded.type === CashAddressType.p2pkh ||
          decoded.type === CashAddressType.p2pkhWithTokens) &&
        decoded.payload.length === 20
      ) {
        type = "p2pkh";
        lockingScript = buildP2pkhLockingScript(decoded.payload);
      } else if (
        (decoded.type === CashAddressType.p2sh ||
          decoded.type === CashAddressType.p2shWithTokens) &&
        decoded.payload.length === 20
      ) {
        type = "p2sh20";
        lockingScript = buildP2sh20LockingScript(decoded.payload);
      } else if (
        (decoded.type === CashAddressType.p2sh ||
          decoded.type === CashAddressType.p2shWithTokens) &&
        decoded.payload.length === 32
      ) {
        type = "p2sh32";
        lockingScript = buildP2sh32LockingScript(decoded.payload);
      } else {
        throw new Error(
          `Unsupported CashAddr type=${decoded.type} payloadLength=${decoded.payload.length}`
        );
      }

      return {
        prefix: cashPrefix,
        type,
        tokenAware,
        hash: decoded.payload,
        lockingScript,
        cashAddr: encodeCashAddr(
          cashPrefix,
          type === "p2pkh" ? "p2pkh" : "p2sh",
          decoded.payload,
          tokenAware
        ),
        isTestnet: cashPrefix !== "bitcoincash",
      };
    }

    if (hasColon) {
      throw new Error(`Invalid CashAddr: ${decoded}`);
    }
  }

  // Fallback: Legacy Base58Check via `@bitauth/libauth` `decodeBase58Address`
  const b58 = decodeBase58Address(trimmed);
  if (typeof b58 === "string") {
    throw new Error(`Invalid CashAddr or Legacy Base58 address (${b58})`);
  }

  const { version, payload } = b58;
  if (version === Base58AddressFormatVersion.p2pkhTestnet) {
    if (strictPrefix && expectedPrefix === "bitcoincash") {
      throw new Error("Legacy testnet address is not valid on Bitcoin Cash Mainnet");
    }
    return {
      prefix: "bchtest",
      type: "p2pkh",
      tokenAware: false,
      hash: payload,
      lockingScript: buildP2pkhLockingScript(payload),
      cashAddr: encodeCashAddr("bchtest", "p2pkh", payload),
      isTestnet: true,
    };
  }
  if (version === Base58AddressFormatVersion.p2sh20Testnet) {
    if (strictPrefix && expectedPrefix === "bitcoincash") {
      throw new Error("Legacy testnet P2SH address is not valid on Bitcoin Cash Mainnet");
    }
    return {
      prefix: "bchtest",
      type: "p2sh20",
      tokenAware: false,
      hash: payload,
      lockingScript: buildP2sh20LockingScript(payload),
      cashAddr: encodeCashAddr("bchtest", "p2sh", payload),
      isTestnet: true,
    };
  }
  if (version === Base58AddressFormatVersion.p2pkh) {
    if (strictPrefix && expectedPrefix !== "bitcoincash") {
      throw new Error(`Legacy mainnet address is not valid on "${expectedPrefix}" network`);
    }
    return {
      prefix: "bitcoincash",
      type: "p2pkh",
      tokenAware: false,
      hash: payload,
      lockingScript: buildP2pkhLockingScript(payload),
      cashAddr: encodeCashAddr("bitcoincash", "p2pkh", payload),
      isTestnet: false,
    };
  }
  if (version === Base58AddressFormatVersion.p2sh20) {
    if (strictPrefix && expectedPrefix !== "bitcoincash") {
      throw new Error(`Legacy mainnet P2SH address is not valid on "${expectedPrefix}" network`);
    }
    return {
      prefix: "bitcoincash",
      type: "p2sh20",
      tokenAware: false,
      hash: payload,
      lockingScript: buildP2sh20LockingScript(payload),
      cashAddr: encodeCashAddr("bitcoincash", "p2sh", payload),
      isTestnet: false,
    };
  }

  throw new Error(`Unsupported legacy Base58 address version: ${version}`);
}

/**
 * Electrum protocol scripthash: reversed byte order hex of SHA-256(lockingScript).
 */
export function lockingScriptToElectrumScripthash(lockingScript: Uint8Array): string {
  return swapEndianness(binToHex(libauthSha256.hash(lockingScript)));
}

/**
 * Decode a standard P2PKH / P2SH20 / P2SH32 locking script back into a CashAddr via `@bitauth/libauth`.
 */
export function lockingScriptToAddress(
  script: Uint8Array,
  prefix: CashAddrPrefix = "bchtest",
  tokenAware = false
): { type: AddressScriptType; cashAddr: string } | null {
  const contents = lockingBytecodeToAddressContents(script);
  let type: AddressScriptType;
  if (contents.type === LockingBytecodeType.p2pkh) {
    type = "p2pkh";
  } else if (contents.type === LockingBytecodeType.p2sh20) {
    type = "p2sh20";
  } else if (contents.type === LockingBytecodeType.p2sh32) {
    type = "p2sh32";
  } else {
    return null;
  }

  const encoded = lockingBytecodeToCashAddress({
    bytecode: script,
    prefix: prefix as CashAddressNetworkPrefix,
    tokenSupport: tokenAware,
  });
  if (typeof encoded === "string") return null;
  return { type, cashAddr: encoded.address };
}

export interface ParsedBchPaymentUri {
  address: string;
  amountBch?: string;
  message?: string;
  label?: string;
}

const BCH_URI_SCHEMES = new Set<string>(["bitcoincash", "bchtest", "bchreg"]);

function decodePaymentUriAddress(
  addrPart: string,
  expectedPrefix: CashAddrPrefix
): DecodedAddress {
  const colonIdx = addrPart.indexOf(":");
  if (colonIdx !== -1) {
    const scheme = addrPart.slice(0, colonIdx).toLowerCase();
    const payloadPart = addrPart.slice(colonIdx + 1).trim();
    try {
      return decodeAddress(addrPart, expectedPrefix, true);
    } catch (cashAddrErr) {
      if (BCH_URI_SCHEMES.has(scheme)) {
        if (scheme !== expectedPrefix) {
          throw new Error(
            `Address network mismatch: received "${scheme}:" URI while active network requires "${expectedPrefix}:"`
          );
        }
        if (payloadPart && !payloadPart.includes(":")) {
          const b58Check = decodeBase58Address(payloadPart);
          if (typeof b58Check !== "string") {
            return decodeAddress(payloadPart, expectedPrefix, true);
          }
        }
      }
      throw cashAddrErr;
    }
  }
  return decodeAddress(addrPart, expectedPrefix, true);
}

/**
 * Parse a BIP-21 Bitcoin Cash payment URI (`bitcoincash:<addr>?amount=0.05&message=Memo`),
 * including scheme-prefixed Legacy Base58 URIs (`bitcoincash:1...`, `bitcoincash:3...`, `bchtest:2...`).
 * Returns `null` if the input is a plain address without query parameters (callers can fall
 * back to `decodeAddress` for plain CashAddr / Legacy strings).
 */
export function parseBchPaymentUri(
  input: string,
  expectedPrefix: CashAddrPrefix
): ParsedBchPaymentUri | null {
  const trimmed = input.trim();
  const qIdx = trimmed.indexOf("?");
  if (qIdx === -1) {
    const colonIdx = trimmed.indexOf(":");
    if (colonIdx !== -1) {
      const scheme = trimmed.slice(0, colonIdx).toLowerCase();
      const payloadPart = trimmed.slice(colonIdx + 1).trim();
      if (
        BCH_URI_SCHEMES.has(scheme) &&
        payloadPart &&
        !payloadPart.includes(":") &&
        typeof decodeBase58Address(payloadPart) !== "string"
      ) {
        if (scheme !== expectedPrefix) {
          throw new Error(
            `Address network mismatch: received "${scheme}:" URI while active network requires "${expectedPrefix}:"`
          );
        }
        const decoded = decodeAddress(payloadPart, expectedPrefix, true);
        return { address: decoded.cashAddr };
      }
    }
    return null;
  }

  const addrPart = trimmed.slice(0, qIdx).trim();
  const queryPart = trimmed.slice(qIdx + 1).trim();
  if (!addrPart) return null;

  const decoded = decodePaymentUriAddress(addrPart, expectedPrefix);
  const params = new URLSearchParams(queryPart);

  let amountBch: string | undefined;
  const rawAmount = params.get("amount")?.trim();
  if (rawAmount && /^\d+(?:\.\d{1,8})?$/.test(rawAmount)) {
    amountBch = rawAmount;
  }

  const rawMessage = params.get("message")?.trim();
  const rawLabel = params.get("label")?.trim();

  return {
    address: decoded.cashAddr,
    ...(amountBch ? { amountBch } : {}),
    ...(rawMessage ? { message: rawMessage } : {}),
    ...(rawLabel ? { label: rawLabel } : {}),
  };
}
