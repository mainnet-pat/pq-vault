/**
 * RFC 8554 / NIST SP 800-208 Leighton-Micali Signatures (LMS) + LM-OTS (SHA-256, W=4),
 * backed by `@bitauth/libauth`'s `sha256` and `numberToBinUint32BE`.
 *
 * Standardized parameter sets supported for BCH_2026_05 single-input verification:
 *   - `lms-m32-h5`:  LMS_SHA256_M32_H5  (0x05) + LMOTS_SHA256_N32_W4 (0x03) - 256-bit PQ, 32 leaves, 2,348 B sig
 *   - `lms-m24-h5`:  LMS_SHA256_M24_H5  (0x0a) + LMOTS_SHA256_N24_W4 (0x07) - 192-bit PQ, 32 leaves, 1,380 B sig
 *   - `lms-m32-h10`: LMS_SHA256_M32_H10 (0x06) + LMOTS_SHA256_N32_W4 (0x03) - 256-bit PQ, 1,024 leaves, 2,508 B sig
 *   - `lms-m24-h10`: LMS_SHA256_M24_H10 (0x0b) + LMOTS_SHA256_N24_W4 (0x07) - 192-bit PQ, 1,024 leaves, 1,500 B sig
 *
 * Wire format of an LMS signature (RFC 8554 §5.4):
 *   q (4B BE) || lmots_type (4B BE) || C (nB) || y[0..p-1] (p*n B) || lms_type (4B BE) || path[0..h-1] (h*n B)
 *
 * Wire format of an LMS compact public key (PQVault internal & script embedding):
 *   I (16B) || root (nB)  -> 48 bytes for M32, 40 bytes for M24
 */

import { numberToBinUint32BE, sha256 } from "@bitauth/libauth";
import { concatBytes, equalBytes, randomBytes } from "./bytes";

export type LmsParamId = "lms-m32-h5" | "lms-m24-h5" | "lms-m32-h10" | "lms-m24-h10";

export interface LmsParamSpec {
  id: LmsParamId;
  label: string;
  securityBits: 192 | 256;
  n: 24 | 32;
  w: 4;
  h: 5 | 10;
  maxLeaves: number; // 2^h
  u: number; // ceil(8*n / w)
  v: number; // checksum digits
  p: number; // u + v
  ls: number; // checksum left shift
  lmotsType: number; // RFC 8554 / SP 800-208 4-byte typecode
  lmsType: number; // RFC 8554 / SP 800-208 4-byte typecode
  pubkeyBytes: number; // 16 + n (I || root)
  sigBytes: number; // 4 + 4 + n + p*n + 4 + h*n
}

export const LMS_PARAMS: Record<LmsParamId, LmsParamSpec> = {
  "lms-m32-h5": {
    id: "lms-m32-h5",
    label: "LMS-SHA256-M32-H5 (256-bit · 32 leaves)",
    securityBits: 256,
    n: 32,
    w: 4,
    h: 5,
    maxLeaves: 32,
    u: 64,
    v: 3,
    p: 67,
    ls: 4,
    lmotsType: 0x00000003, // LMOTS_SHA256_N32_W4
    lmsType: 0x00000005, // LMS_SHA256_M32_H5
    pubkeyBytes: 48,
    sigBytes: 4 + 4 + 32 + 67 * 32 + 4 + 5 * 32, // 2,348 B
  },
  "lms-m24-h5": {
    id: "lms-m24-h5",
    label: "LMS-SHA256-M24-H5 (192-bit · 32 leaves)",
    securityBits: 192,
    n: 24,
    w: 4,
    h: 5,
    maxLeaves: 32,
    u: 48,
    v: 3,
    p: 51,
    ls: 4,
    lmotsType: 0x00000007, // LMOTS_SHA256_N24_W4 (SP 800-208)
    lmsType: 0x0000000a, // LMS_SHA256_M24_H5 (SP 800-208)
    pubkeyBytes: 40,
    sigBytes: 4 + 4 + 24 + 51 * 24 + 4 + 5 * 24, // 1,380 B
  },
  "lms-m32-h10": {
    id: "lms-m32-h10",
    label: "LMS-SHA256-M32-H10 (256-bit · 1,024 leaves)",
    securityBits: 256,
    n: 32,
    w: 4,
    h: 10,
    maxLeaves: 1024,
    u: 64,
    v: 3,
    p: 67,
    ls: 4,
    lmotsType: 0x00000003, // LMOTS_SHA256_N32_W4
    lmsType: 0x00000006, // LMS_SHA256_M32_H10
    pubkeyBytes: 48,
    sigBytes: 4 + 4 + 32 + 67 * 32 + 4 + 10 * 32, // 2,508 B
  },
  "lms-m24-h10": {
    id: "lms-m24-h10",
    label: "LMS-SHA256-M24-H10 (192-bit · 1,024 leaves)",
    securityBits: 192,
    n: 24,
    w: 4,
    h: 10,
    maxLeaves: 1024,
    u: 48,
    v: 3,
    p: 51,
    ls: 4,
    lmotsType: 0x00000007, // LMOTS_SHA256_N24_W4 (SP 800-208)
    lmsType: 0x0000000b, // LMS_SHA256_M24_H10 (SP 800-208)
    pubkeyBytes: 40,
    sigBytes: 4 + 4 + 24 + 51 * 24 + 4 + 10 * 24, // 1,500 B
  },
};

export const LMS_D_PBLC = Uint8Array.of(0x80, 0x80);
export const LMS_D_MESG = Uint8Array.of(0x81, 0x81);
export const LMS_D_LEAF = Uint8Array.of(0x82, 0x82);
export const LMS_D_INTR = Uint8Array.of(0x83, 0x83);

export const LMS_SEED_SIZE = 48; // 32B secret seed || 16B tree identifier I

export const u32be: (v: number) => Uint8Array = numberToBinUint32BE;

function readU32be(b: Uint8Array, offset: number): number {
  return (
    ((b[offset] << 24) | (b[offset + 1] << 16) | (b[offset + 2] << 8) | b[offset + 3]) >>> 0
  );
}

function sha256n(data: Uint8Array, n: 24 | 32): Uint8Array {
  const h = sha256.hash(data);
  return n === 32 ? h : h.subarray(0, n);
}

function getNibble(bytes: Uint8Array, i: number): number {
  const b = bytes[i >> 1];
  return (i & 1) === 0 ? (b >> 4) & 0x0f : b & 0x0f;
}

function computeCksmW4(Q: Uint8Array, spec: LmsParamSpec): number {
  let sum = 0;
  for (let i = 0; i < spec.u; i++) {
    sum += 15 - getNibble(Q, i);
  }
  return (sum << spec.ls) & 0xffff;
}

/**
 * Derive LM-OTS private chain starting value `x[q][i]` per RFC 8554 Appendix A:
 *   x[q][i] = H_n(I || u32be(q) || u16be(i) || 0xff || SEED)
 */
function deriveLmotsPrivChain(
  seed32: Uint8Array,
  I16: Uint8Array,
  q: number,
  i: number,
  n: 24 | 32,
  scratch: Uint8Array,
  out: Uint8Array
): void {
  scratch.set(I16, 0);
  scratch[16] = (q >>> 24) & 0xff;
  scratch[17] = (q >>> 16) & 0xff;
  scratch[18] = (q >>> 8) & 0xff;
  scratch[19] = q & 0xff;
  scratch[20] = (i >>> 8) & 0xff;
  scratch[21] = i & 0xff;
  scratch[22] = 0xff;
  scratch.set(seed32, 23);
  const full = sha256.hash(scratch);
  try {
    out.set(n === 32 ? full : full.subarray(0, n));
  } finally {
    full.fill(0);
  }
}

/** Compute LM-OTS public key `K` for leaf `q` using a pre-allocated buffer (zero GC churn). */
function computeLmotsLeafPublicKey(
  seed32: Uint8Array,
  I16: Uint8Array,
  q: number,
  spec: LmsParamSpec
): Uint8Array {
  const { n, p } = spec;
  const privBuf = new Uint8Array(16 + 4 + 2 + 1 + 32);
  const stepBuf = new Uint8Array(16 + 4 + 2 + 1 + n);
  const privChain = new Uint8Array(n);
  stepBuf.set(I16, 0);
  stepBuf[16] = (q >>> 24) & 0xff;
  stepBuf[17] = (q >>> 16) & 0xff;
  stepBuf[18] = (q >>> 8) & 0xff;
  stepBuf[19] = q & 0xff;

  const pblcBuf = new Uint8Array(16 + 4 + 2 + p * n);
  pblcBuf.set(I16, 0);
  pblcBuf[16] = (q >>> 24) & 0xff;
  pblcBuf[17] = (q >>> 16) & 0xff;
  pblcBuf[18] = (q >>> 8) & 0xff;
  pblcBuf[19] = q & 0xff;
  pblcBuf[20] = 0x80;
  pblcBuf[21] = 0x80;

  try {
    for (let i = 0; i < p; i++) {
      deriveLmotsPrivChain(seed32, I16, q, i, n, privBuf, privChain);
      stepBuf[20] = (i >>> 8) & 0xff;
      stepBuf[21] = i & 0xff;
      for (let j = 0; j < 15; j++) {
        stepBuf[22] = j;
        stepBuf.set(privChain, 23);
        const nextFull = sha256.hash(stepBuf);
        try {
          privChain.set(n === 32 ? nextFull : nextFull.subarray(0, n));
        } finally {
          nextFull.fill(0);
        }
      }
      pblcBuf.set(privChain, 22 + i * n);
    }
    return sha256n(pblcBuf, n);
  } finally {
    privChain.fill(0);
    privBuf.fill(0);
    stepBuf.fill(0);
  }
}

export interface LmsKeypair {
  paramId: LmsParamId;
  /** 48-byte deterministic seed: seed32 (32B) || I (16B). Zero-wipe on lock! */
  seed48: Uint8Array;
  /** 16-byte tree identifier I. */
  I: Uint8Array;
  /** n-byte Merkle tree root T[1]. */
  root: Uint8Array;
  /** Compact public key bytes: I (16B) || root (nB) = 48B (M32) or 40B (M24). */
  publicKey: Uint8Array;
  /**
   * Full Merkle tree nodes indexed 1..(2^(h+1)-1) packed as a flat Uint8Array
   * (`2^(h+1) * n` bytes, index 0 unused). Allows O(1) instant auth-path lookup when signing!
   */
  treeNodes: Uint8Array;
}

/**
 * Deterministically generate an RFC 8554 / SP 800-208 LMS keypair + cached Merkle tree
 * from a 48-byte seed (`seed32 || I16`).
 *
 * Typical runtime: ~50–80 ms for `lms-m32-h5` / `lms-m24-h5`.
 */
export function lmsKeygenSeeded(seed48: Uint8Array, paramId: LmsParamId): LmsKeypair {
  if (seed48.length !== LMS_SEED_SIZE) {
    throw new Error(`LMS seed must be ${LMS_SEED_SIZE} bytes, got ${seed48.length}`);
  }
  const spec = LMS_PARAMS[paramId];
  const { n, h, maxLeaves } = spec;
  const seed32 = seed48.subarray(0, 32);
  const I = seed48.slice(32, 48);

  const totalNodes = 2 * maxLeaves;
  const treeNodes = new Uint8Array(totalNodes * n);

  const leafBuf = new Uint8Array(16 + 4 + 2 + n);
  leafBuf.set(I, 0);
  leafBuf[20] = 0x82;
  leafBuf[21] = 0x82;

  for (let q = 0; q < maxLeaves; q++) {
    const K = computeLmotsLeafPublicKey(seed32, I, q, spec);
    const r = maxLeaves + q;
    leafBuf[16] = (r >>> 24) & 0xff;
    leafBuf[17] = (r >>> 16) & 0xff;
    leafBuf[18] = (r >>> 8) & 0xff;
    leafBuf[19] = r & 0xff;
    leafBuf.set(K, 22);
    treeNodes.set(sha256n(leafBuf, n), r * n);
  }

  const intrBuf = new Uint8Array(16 + 4 + 2 + 2 * n);
  intrBuf.set(I, 0);
  intrBuf[20] = 0x83;
  intrBuf[21] = 0x83;

  for (let r = maxLeaves - 1; r >= 1; r--) {
    intrBuf[16] = (r >>> 24) & 0xff;
    intrBuf[17] = (r >>> 16) & 0xff;
    intrBuf[18] = (r >>> 8) & 0xff;
    intrBuf[19] = r & 0xff;
    intrBuf.set(treeNodes.subarray(2 * r * n, (2 * r + 1) * n), 22);
    intrBuf.set(treeNodes.subarray((2 * r + 1) * n, (2 * r + 2) * n), 22 + n);
    treeNodes.set(sha256n(intrBuf, n), r * n);
  }

  const root = treeNodes.slice(n, 2 * n);
  const publicKey = concatBytes(I, root);

  return {
    paramId,
    seed48: seed48.slice(),
    I,
    root,
    publicKey,
    treeNodes,
  };
}

/**
 * Sign a 32-byte message digest at leaf index `q` (`0 <= q < 2^h`) using RFC 8554 / SP 800-208 LMS.
 *
 * CRITICAL STATEFUL SECURITY RULE:
 *   NEVER reuse a leaf index `q` for two different messages under the same `(seed48, paramId)`!
 *   Caller MUST persist `q` write-ahead and verify against on-chain history before calling `lmsSign`.
 */
export function lmsSign(
  keypair: LmsKeypair,
  q: number,
  msg32: Uint8Array,
  opts?: { deterministicC?: Uint8Array }
): Uint8Array {
  const spec = LMS_PARAMS[keypair.paramId];
  const { n, p, h, maxLeaves } = spec;
  if (!Number.isInteger(q) || q < 0 || q >= maxLeaves) {
    throw new Error(
      `LMS leaf index q=${q} out of range [0, ${maxLeaves - 1}] for ${keypair.paramId} - rotate to a fresh vault!`
    );
  }
  if (msg32.length !== 32) {
    throw new Error(`LMS message must be 32 bytes, got ${msg32.length}`);
  }

  const seed32 = keypair.seed48.subarray(0, 32);
  const I = keypair.I;
  const q4 = u32be(q);

  // Randomized per-signature C (n bytes) combining CSPRNG + secret seed + q + msg32
  let C: Uint8Array;
  if (opts?.deterministicC && opts.deterministicC.length === n) {
    C = opts.deterministicC;
  } else {
    const rnd16 = randomBytes(16);
    const cInput = concatBytes(seed32, Uint8Array.of(0xcc), q4, msg32, rnd16);
    try {
      C = sha256n(cInput, n);
    } finally {
      cInput.fill(0);
      rnd16.fill(0);
    }
  }

  // Q = H_n(I || u32be(q) || D_MESG || C || msg32)
  const Q = sha256n(concatBytes(I, q4, LMS_D_MESG, C, msg32), n);
  const cksm = computeCksmW4(Q, spec);
  const Qfull = new Uint8Array(n + 2);
  Qfull.set(Q, 0);
  Qfull[n] = (cksm >>> 8) & 0xff;
  Qfull[n + 1] = cksm & 0xff;

  const privBuf = new Uint8Array(16 + 4 + 2 + 1 + 32);
  const stepBuf = new Uint8Array(16 + 4 + 2 + 1 + n);
  const privChain = new Uint8Array(n);
  stepBuf.set(I, 0);
  stepBuf.set(q4, 16);

  const sig = new Uint8Array(spec.sigBytes);
  let off = 0;
  sig.set(q4, off);
  off += 4;
  sig.set(u32be(spec.lmotsType), off);
  off += 4;
  sig.set(C, off);
  off += n;

  try {
    for (let i = 0; i < p; i++) {
      const a = getNibble(Qfull, i);
      deriveLmotsPrivChain(seed32, I, q, i, n, privBuf, privChain);
      stepBuf[20] = (i >>> 8) & 0xff;
      stepBuf[21] = i & 0xff;
      for (let j = 0; j < a; j++) {
        stepBuf[22] = j;
        stepBuf.set(privChain, 23);
        const nextFull = sha256.hash(stepBuf);
        try {
          privChain.set(n === 32 ? nextFull : nextFull.subarray(0, n));
        } finally {
          nextFull.fill(0);
        }
      }
      sig.set(privChain, off);
      off += n;
    }
  } finally {
    privChain.fill(0);
    privBuf.fill(0);
    stepBuf.fill(0);
  }

  sig.set(u32be(spec.lmsType), off);
  off += 4;

  // Merkle authentication path from leaf r = 2^h + q up to root
  let r = maxLeaves + q;
  for (let level = 0; level < h; level++) {
    const sibIdx = r ^ 1;
    sig.set(keypair.treeNodes.subarray(sibIdx * n, (sibIdx + 1) * n), off);
    off += n;
    r >>>= 1;
  }

  return sig;
}

/**
 * Verify an RFC 8554 / SP 800-208 LMS signature against compact public key `I(16) || root(n)`
 * and 32-byte message `msg32`.
 */
export function lmsVerify(
  publicKey: Uint8Array,
  sig: Uint8Array,
  msg32: Uint8Array,
  paramId: LmsParamId
): boolean {
  const spec = LMS_PARAMS[paramId];
  const { n, p, h, maxLeaves } = spec;
  if (publicKey.length !== spec.pubkeyBytes || sig.length !== spec.sigBytes || msg32.length !== 32) {
    return false;
  }
  const I = publicKey.subarray(0, 16);
  const expectedRoot = publicKey.subarray(16, 16 + n);

  const q = readU32be(sig, 0);
  if (q >= maxLeaves) return false;
  const lmotsType = readU32be(sig, 4);
  if (lmotsType !== spec.lmotsType) return false;

  const lmsTypeOffset = 8 + n + p * n;
  const lmsType = readU32be(sig, lmsTypeOffset);
  if (lmsType !== spec.lmsType) return false;

  const q4 = sig.subarray(0, 4);
  const C = sig.subarray(8, 8 + n);
  const Q = sha256n(concatBytes(I, q4, LMS_D_MESG, C, msg32), n);
  const cksm = computeCksmW4(Q, spec);
  const Qfull = new Uint8Array(n + 2);
  Qfull.set(Q, 0);
  Qfull[n] = (cksm >>> 8) & 0xff;
  Qfull[n + 1] = cksm & 0xff;

  const stepBuf = new Uint8Array(16 + 4 + 2 + 1 + n);
  stepBuf.set(I, 0);
  stepBuf.set(q4, 16);

  const pblcBuf = new Uint8Array(16 + 4 + 2 + p * n);
  pblcBuf.set(I, 0);
  pblcBuf.set(q4, 16);
  pblcBuf[20] = 0x80;
  pblcBuf[21] = 0x80;

  let yOff = 8 + n;
  for (let i = 0; i < p; i++) {
    const a = getNibble(Qfull, i);
    let tmp: Uint8Array = sig.subarray(yOff, yOff + n);
    yOff += n;
    stepBuf[20] = (i >>> 8) & 0xff;
    stepBuf[21] = i & 0xff;
    for (let j = a; j < 15; j++) {
      stepBuf[22] = j;
      stepBuf.set(tmp, 23);
      tmp = sha256n(stepBuf, n);
    }
    pblcBuf.set(tmp, 22 + i * n);
  }

  const Kc = sha256n(pblcBuf, n);

  let r = maxLeaves + q;
  let node = sha256n(concatBytes(I, u32be(r), LMS_D_LEAF, Kc), n);

  let pathOff = lmsTypeOffset + 4;
  for (let level = 0; level < h; level++) {
    const sib = sig.subarray(pathOff, pathOff + n);
    pathOff += n;
    const parent = r >>> 1;
    if ((r & 1) === 1) {
      node = sha256n(concatBytes(I, u32be(parent), LMS_D_INTR, sib, node), n);
    } else {
      node = sha256n(concatBytes(I, u32be(parent), LMS_D_INTR, node, sib), n);
    }
    r = parent;
  }

  return equalBytes(node, expectedRoot);
}

/**
 * Extract the 4-byte leaf index `q` from a valid-length RFC 8554 LMS signature.
 * Returns `null` if the byte length or RFC 8554 typecodes do not match `paramId`.
 */
export function extractLmsLeafIndexFromSig(sig: Uint8Array, paramId: LmsParamId): number | null {
  const spec = LMS_PARAMS[paramId];
  if (sig.length !== spec.sigBytes) return null;
  const q = readU32be(sig, 0);
  if (q >= spec.maxLeaves) return null;
  const lmotsType = readU32be(sig, 4);
  if (lmotsType !== spec.lmotsType) return null;
  const lmsTypeOffset = 8 + spec.n + spec.p * spec.n;
  const lmsType = readU32be(sig, lmsTypeOffset);
  if (lmsType !== spec.lmsType) return null;
  return q;
}
