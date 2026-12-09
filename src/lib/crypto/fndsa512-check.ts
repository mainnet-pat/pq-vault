/**
 * Zero-WASM main-thread-safe FIPS 206 FN-DSA-512 public key validation,
 * polynomial decoding, and P2SH vault key-commitment helpers.
 */

import { hash256 } from "@bitauth/libauth";
import { shake256 } from "@noble/hashes/sha3.js";
import { concatBytes } from "./bytes";

export const FNDSA512_N = 512;
export const FNDSA512_Q = 12289;
export const FNDSA512_BETA2 = 34034726;
export const FNDSA512_VK_SIZE = 897; // 0x09 || 512 * 14-bit BE coeffs
export const FNDSA512_SK_SIZE = 1281; // 0x59 || f || g || F
export const FNDSA512_SIG_SIZE = 666; // 0x39 || 40B salt || 625B Golomb-Rice s2
export const FNDSA512_COMMIT_SIZE = 96; // hk (64B = SHAKE256(vk, 64)) || HASH256(H_2B) (32B)

/**
 * Decode an 897-byte FIPS 206 FN-DSA-512 verifying key into 512 coefficients in [0, 12288].
 * Throws if header byte !== 0x09, length !== 897, or any coefficient >= 12289.
 */
export function decodeFndsa512VerifyingKey(vk897: Uint8Array): Int32Array {
  if (vk897.length !== FNDSA512_VK_SIZE) {
    throw new Error(`FN-DSA-512 verifying key must be ${FNDSA512_VK_SIZE} bytes, got ${vk897.length}`);
  }
  if (vk897[0] !== 0x09) {
    throw new Error(
      `Invalid FN-DSA-512 verifying key header 0x${vk897[0].toString(16).padStart(2, "0")} (expected 0x09)`
    );
  }
  const h = new Int32Array(FNDSA512_N);
  let acc = 0;
  let accLen = 0;
  let j = 1;
  for (let i = 0; i < FNDSA512_N; i++) {
    while (accLen < 14) {
      acc = (acc << 8) | vk897[j++];
      accLen += 8;
    }
    accLen -= 14;
    const val = (acc >>> accLen) & 0x3fff;
    if (val >= FNDSA512_Q) {
      throw new Error(`Invalid FN-DSA-512 verifying key coefficient ${val} >= ${FNDSA512_Q} at index ${i}`);
    }
    h[i] = val;
  }
  if ((acc & ((1 << accLen) - 1)) !== 0) {
    throw new Error("Non-zero trailing padding bits in FN-DSA-512 verifying key");
  }
  return h;
}

export function isValidFndsa512VerifyingKey(vk: Uint8Array): boolean {
  try {
    decodeFndsa512VerifyingKey(vk);
    return true;
  } catch {
    return false;
  }
}

/** Pack centered Int32Array coefficients with `bias` into little-endian `laneBytes`-byte lanes. */
export function packFndsaLanes(
  arr: Int32Array | number[],
  bias: number,
  laneBytes: 2 | 4
): Uint8Array {
  const buf = new Uint8Array(arr.length * laneBytes);
  const maxVal = laneBytes === 2 ? 0x10000 : 0x100000000;
  for (let i = 0; i < arr.length; i++) {
    const v = arr[i] + bias;
    if (v < 0 || v >= maxVal) {
      throw new Error(`FN-DSA lane ${i} value ${v} out of ${laneBytes}-byte range`);
    }
    const base = i * laneBytes;
    buf[base] = v & 0xff;
    buf[base + 1] = (v >>> 8) & 0xff;
    if (laneBytes === 4) {
      buf[base + 2] = (v >>> 16) & 0xff;
      buf[base + 3] = (v >>> 24) & 0xff;
    }
  }
  return buf;
}

export interface Fndsa512KeyCommit {
  /** 64-byte FIPS 206 key hash: SHAKE256(vk897, 64). */
  hk64: Uint8Array;
  /** 1,024-byte packed centered h coefficients: hCentered[i] + 6144 as 2B LE lanes. */
  h2b: Uint8Array;
  /** 32-byte HASH256(h2b) committed in P2SH redeemScript. */
  h2bHash32: Uint8Array;
  /** 96-byte canonical commitment: hk64 || h2bHash32. */
  commit96: Uint8Array;
  /** Centered coefficients in [-6144, 6144]. */
  hCentered: Int32Array;
}

/**
 * Compute the exact FIPS 206 `hk = SHAKE256(vk, 64)` and `H_2B` polynomial commitment
 * embedded in PQVault's single-input BCH_2026_05 FN-DSA-512 P2SH redeemScript.
 */
export function computeFndsa512KeyCommit(vk897: Uint8Array): Fndsa512KeyCommit {
  const h = decodeFndsa512VerifyingKey(vk897);
  const hCentered = new Int32Array(FNDSA512_N);
  for (let i = 0; i < FNDSA512_N; i++) {
    hCentered[i] = h[i] > 6144 ? h[i] - FNDSA512_Q : h[i];
  }
  const h2b = packFndsaLanes(hCentered, 6144, 2);
  const h2bHash32 = hash256(h2b);
  const hk64 = shake256(vk897, { dkLen: 64 });
  const commit96 = concatBytes(hk64, h2bHash32);
  return { hk64, h2b, h2bHash32, commit96, hCentered };
}

/**
 * Decode a 666-byte FIPS 206 FN-DSA-512 Golomb-Rice signature into 512 signed s2 coefficients
 * and 40-byte nonce salt. Enforces canonical encoding (no -0, trailing zero bits/bytes).
 */
export function decodeFndsa512Signature(sig666: Uint8Array): {
  nonce40: Uint8Array;
  s2: Int32Array;
} {
  if (sig666.length !== FNDSA512_SIG_SIZE) {
    throw new Error(`FN-DSA-512 signature must be ${FNDSA512_SIG_SIZE} bytes, got ${sig666.length}`);
  }
  if (sig666[0] !== 0x39) {
    throw new Error(
      `Invalid FN-DSA-512 signature header 0x${sig666[0].toString(16).padStart(2, "0")} (expected 0x39)`
    );
  }
  const nonce40 = sig666.slice(1, 41);
  const d = sig666.subarray(41);
  const s2 = new Int32Array(FNDSA512_N);
  let acc = 0;
  let accLen = 0;
  let j = 0;
  for (let i = 0; i < FNDSA512_N; i++) {
    if (j >= d.length) throw new Error("Truncated FN-DSA-512 Golomb-Rice stream");
    acc = (acc << 8) | d[j++];
    let m = (acc >>> accLen) & 0xff;
    const neg = (m >>> 7) & 1;
    m &= 0x7f;
    for (;;) {
      if (accLen === 0) {
        if (j >= d.length) throw new Error("Truncated FN-DSA-512 unary run");
        acc = (acc << 8) | d[j++];
        accLen = 8;
      }
      accLen--;
      if (((acc >>> accLen) & 1) !== 0) break;
      m += 0x80;
      if (m > 2047) throw new Error("FN-DSA-512 s2 coefficient exceeds 2047");
    }
    if (neg && m === 0) throw new Error("Non-canonical -0 in FN-DSA-512 signature");
    s2[i] = neg ? -m : m;
  }
  if ((acc & ((1 << accLen) - 1)) !== 0) {
    throw new Error("Non-zero trailing bits in FN-DSA-512 signature");
  }
  while (j < d.length) {
    if (d[j++] !== 0) throw new Error("Non-zero trailing padding bytes in FN-DSA-512 signature");
  }
  return { nonce40, s2 };
}
