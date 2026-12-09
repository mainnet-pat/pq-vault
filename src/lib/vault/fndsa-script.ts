/**
 * Pure Bitcoin Cash Script (`BCH_2026_05` / Upgrade 12) verifier & witness builder
 * for exact NIST FIPS 206 FN-DSA-512 (Falcon-512, n=512, q=12289, beta^2=34,034,726).
 *
 * Zero-WASM main-thread safe! Uses `@noble/hashes/sha3.js` only for Keccak reference
 * chaining during witness generation; script compilation uses zero WASM.
 *
 * Uses the breakthrough A1 construction verified in `docs/research/FNDSA_512_BCH_2026_AUDIT.md`:
 *   - Witness-chained parallel Row+Lane SIMD Keccak-f[1600] (P=9 perms = 8 squeeze blocks; ~2.5 avg salt tries)
 *   - Cauchy-Schwarz 4-byte Kronecker packing + 2-level Toom-4 -> Toom-3 (35 x 171 B OP_MULs)
 *   - SWAR HashToPoint (no mod q reduction needed!) + 18-bit K_4B (100% worst-case complete)
 *   - Chunked OP_REVERSEBYTES Kronecker L2 norm
 *   - Pure `(11 -> 1)` stack/altstack hygiene using isolated Fn IDs 0x20..0x29:
 *       Entry stack: [H_2B, K_4B, s2_2B, nonce40, rejDeltas, midR0, midR1, midR2, midR3, midR4, msg32]
 *       Exit stack:  [valid (bool)]
 *   - Fits inside ONE standard 10,000 B P2SH32 input with ZERO padding for BOTH:
 *       * Hybrid `secp256k1 + FN-DSA-512` (CS+CDS): ~9,530 B, ~6.63M opCost
 *       * Pure `FN-DSA-512` (BIP-143 CashTokens 0x61): ~9,670 B, ~6.66M opCost
 */

import {
  bigIntToBinUint64LE,
  binToBigIntUint64LE,
  binToBigIntUintLE,
} from "@bitauth/libauth";
import { concatBytes } from "../crypto/bytes";
import {
  FNDSA512_BETA2,
  FNDSA512_N,
  FNDSA512_Q,
  computeFndsa512KeyCommit,
  decodeFndsa512Signature,
  packFndsaLanes,
} from "../crypto/fndsa512-check";
import {
  OP_0,
  OP_1,
  OP_1ADD,
  OP_2DROP,
  OP_2DUP,
  OP_ADD,
  OP_AND,
  OP_BEGIN,
  OP_BIN2NUM,
  OP_CAT,
  OP_DEFINE,
  OP_DIV,
  OP_DROP,
  OP_DUP,
  OP_ELSE,
  OP_ENDIF,
  OP_EQUALVERIFY,
  OP_FROMALTSTACK,
  OP_GREATERTHANOREQUAL,
  OP_HASH256,
  OP_IF,
  OP_INVERT,
  OP_INVOKE,
  OP_LESSTHAN,
  OP_LESSTHANOREQUAL,
  OP_LSHIFTBIN,
  OP_LSHIFTNUM,
  OP_MUL,
  OP_NIP,
  OP_NOT,
  OP_NUM2BIN,
  OP_NUMEQUALVERIFY,
  OP_OR,
  OP_OVER,
  OP_PICK,
  OP_REVERSEBYTES,
  OP_ROLL,
  OP_ROT,
  OP_RSHIFTBIN,
  OP_RSHIFTNUM,
  OP_SIZE,
  OP_SPLIT,
  OP_SUB,
  OP_SWAP,
  OP_TOALTSTACK,
  OP_TUCK,
  OP_UNTIL,
  OP_VERIFY,
  OP_XOR,
  OP_0NOTEQUAL,
  ScriptBuilder,
  encodeScriptNum,
} from "./opcodes";

export const FNDSA512_NUM_SQUEEZE = 8; // 8 squeeze blocks -> P = 9 Keccak perms (~40% of salts, ~2.5 tries avg)
export const FNDSA512_KECCAK_P = FNDSA512_NUM_SQUEEZE + 1;

// Isolated 1-byte Fn IDs (0x20..0x29) - zero collision with v2 (0x00..0x15) or PQ namespace (0x5051xx)
const FN_FNDSA_REPP = Uint8Array.of(0x20);
const FN_FNDSA_REP512 = Uint8Array.of(0x21);
const FN_FNDSA_SWAR24 = Uint8Array.of(0x22);
const FN_FNDSA_NORMSUB = Uint8Array.of(0x23);
const FN_FNDSA_NORM16 = Uint8Array.of(0x24);
const FN_FNDSA_TOOM3 = Uint8Array.of(0x25);
const FN_FNDSA_ZIPROW = Uint8Array.of(0x26);
const FN_FNDSA_CHAINRATE = Uint8Array.of(0x27);
const FN_FNDSA_CHAINCAP = Uint8Array.of(0x28);
const FN_FNDSA_PEEL17 = Uint8Array.of(0x29);

const KECCAK_RC: readonly bigint[] = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];

const KECCAK_RHO: readonly number[] = [
   0,  1, 62, 28, 27,
  36, 44,  6, 55, 20,
   3, 10, 43, 25, 39,
  41, 45, 15, 21,  8,
  18,  2, 61, 56, 14,
];

function u64ToBE(val: bigint): Uint8Array {
  return bigIntToBinUint64LE(val).reverse();
}

function u64ToLE(val: bigint): Uint8Array {
  return bigIntToBinUint64LE(val);
}

function leToU64(b: Uint8Array, off = 0): bigint {
  return binToBigIntUint64LE(b.subarray(off, off + 8));
}

function rotl64(v: bigint, r: number): bigint {
  return r === 0 ? v : ((v << BigInt(r)) | (v >> BigInt(64 - r))) & 0xffffffffffffffffn;
}

function keccakF1600Ref(stateBytes: Uint8Array): Uint8Array {
  const A = new Array<bigint>(25);
  for (let i = 0; i < 25; i++) A[i] = leToU64(stateBytes, i * 8);
  for (let round = 0; round < 24; round++) {
    const C = new Array<bigint>(5);
    for (let x = 0; x < 5; x++) C[x] = A[x] ^ A[x + 5] ^ A[x + 10] ^ A[x + 15] ^ A[x + 20];
    const D = new Array<bigint>(5);
    for (let x = 0; x < 5; x++) D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
    const B = new Array<bigint>(25);
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        const idx = x + 5 * y;
        B[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(A[idx] ^ D[x], KECCAK_RHO[idx]);
      }
    }
    for (let y = 0; y < 5; y++) {
      for (let x = 0; x < 5; x++) {
        A[x + 5 * y] =
          B[x + 5 * y] ^
          ((~B[((x + 1) % 5) + 5 * y] & 0xffffffffffffffffn) & B[((x + 2) % 5) + 5 * y]);
      }
    }
    A[0] ^= KECCAK_RC[round];
  }
  const out = new Uint8Array(200);
  for (let i = 0; i < 25; i++) out.set(u64ToLE(A[i]), i * 8);
  return out;
}

function blobToUInt(buf: Uint8Array): bigint {
  return binToBigIntUintLE(buf);
}

function onesBigInt(count: number, laneBytes: number): bigint {
  const buf = new Uint8Array(count * laneBytes);
  for (let i = 0; i < count; i++) buf[i * laneBytes] = 1;
  return blobToUInt(buf);
}

// ─── ScriptBuilder Helpers ───────────────────────────────────────────────────

function emitToPosNum(s: ScriptBuilder): void {
  s.data(Uint8Array.of(0)).op(OP_CAT, OP_BIN2NUM);
}

function emitRepeatN(s: ScriptBuilder, count: number): void {
  if (count === 1) return;
  s.op(OP_DUP);
  const bits = count.toString(2);
  for (let i = 1; i < bits.length; i++) {
    s.op(OP_DUP, OP_CAT);
    if (bits[i] === "1") s.op(OP_OVER, OP_CAT);
  }
  s.op(OP_NIP);
}

function emitRepeat512(s: ScriptBuilder, fourBytes: Uint8Array): void {
  s.data(fourBytes).invoke(FN_FNDSA_REP512, "FNDSA_REP512");
}

function emitMaskQuarter2048(s: ScriptBuilder, blockLen: number): void {
  s.data(Uint8Array.of(0xff));
  for (let i = 0; i < Math.log2(blockLen); i++) s.op(OP_DUP, OP_CAT);
  s.num(0).num(3 * blockLen).op(OP_NUM2BIN, OP_CAT);
  for (let i = 0; i < Math.log2(2048 / (4 * blockLen)); i++) s.op(OP_DUP, OP_CAT);
}

function emitSplitBigInt(s: ScriptBuilder, bits: number): void {
  s.op(OP_DUP).num(bits).op(OP_RSHIFTNUM);
  s.op(OP_SWAP, OP_OVER).num(bits).op(OP_LSHIFTNUM, OP_SUB, OP_SWAP);
}

function buildToom3Step(chunkBits: number): ScriptBuilder {
  const s = new ScriptBuilder();
  emitSplitBigInt(s, chunkBits);
  emitSplitBigInt(s, chunkBits);
  s.op(OP_TOALTSTACK, OP_TOALTSTACK, OP_TOALTSTACK);
  emitSplitBigInt(s, chunkBits);
  emitSplitBigInt(s, chunkBits);
  s.op(OP_FROMALTSTACK, OP_FROMALTSTACK, OP_FROMALTSTACK);
  s.num(5).op(OP_PICK).num(3).op(OP_PICK, OP_MUL, OP_TOALTSTACK);
  s.num(3).op(OP_PICK).num(1).op(OP_PICK, OP_MUL, OP_TOALTSTACK);
  s.num(5).op(OP_PICK).num(4).op(OP_PICK, OP_ADD).num(5).op(OP_PICK, OP_ADD);
  s.num(3).op(OP_PICK).num(2).op(OP_PICK, OP_ADD).num(3).op(OP_PICK, OP_ADD);
  s.op(OP_MUL, OP_TOALTSTACK);
  s.num(5).op(OP_PICK).num(4).op(OP_PICK, OP_ADD).num(5).op(OP_PICK, OP_SUB);
  s.num(3).op(OP_PICK).num(2).op(OP_PICK, OP_ADD).num(3).op(OP_PICK, OP_SUB);
  s.op(OP_MUL, OP_TOALTSTACK);
  s.num(2).op(OP_LSHIFTNUM, OP_SWAP).num(1).op(OP_LSHIFTNUM, OP_SUB, OP_ADD, OP_TOALTSTACK);
  s.num(2).op(OP_LSHIFTNUM, OP_SWAP).num(1).op(OP_LSHIFTNUM, OP_SUB, OP_ADD, OP_FROMALTSTACK);
  s.op(OP_MUL);
  s.op(OP_FROMALTSTACK, OP_FROMALTSTACK, OP_FROMALTSTACK, OP_FROMALTSTACK);
  s.num(4).op(OP_ROLL).num(3).op(OP_PICK, OP_SUB).num(3).op(OP_DIV);
  s.num(3).op(OP_PICK).num(5).op(OP_PICK, OP_SUB).num(1).op(OP_RSHIFTNUM);
  s.num(5).op(OP_ROLL).num(3).op(OP_PICK, OP_SUB);
  s.op(OP_DUP).num(3).op(OP_ROLL, OP_SUB).num(1).op(OP_RSHIFTNUM);
  s.num(4).op(OP_PICK).num(1).op(OP_LSHIFTNUM, OP_ADD);
  s.op(OP_SWAP).num(2).op(OP_PICK, OP_ADD).num(4).op(OP_PICK, OP_SUB);
  s.num(2).op(OP_ROLL).num(2).op(OP_PICK, OP_SUB);
  s.num(chunkBits).op(OP_LSHIFTNUM).num(3).op(OP_ROLL, OP_ADD);
  s.op(OP_SWAP).num(chunkBits * 2).op(OP_LSHIFTNUM, OP_ADD);
  s.op(OP_SWAP).num(chunkBits * 3).op(OP_LSHIFTNUM, OP_ADD);
  s.op(OP_SWAP).num(chunkBits * 4).op(OP_LSHIFTNUM, OP_ADD);
  s.op(OP_NIP);
  return s;
}

function emitToom4Step(s: ScriptBuilder, chunkBits: number): void {
  const p = (baseDepth: number, extra: number) => {
    s.num(baseDepth + extra).op(OP_PICK);
  };
  const subMul = () => {
    s.invoke(FN_FNDSA_TOOM3, "FNDSA_TOOM3");
  };
  emitSplitBigInt(s, chunkBits);
  emitSplitBigInt(s, chunkBits);
  emitSplitBigInt(s, chunkBits);
  s.op(OP_TOALTSTACK, OP_TOALTSTACK, OP_TOALTSTACK, OP_TOALTSTACK);
  emitSplitBigInt(s, chunkBits);
  emitSplitBigInt(s, chunkBits);
  emitSplitBigInt(s, chunkBits);
  s.op(OP_FROMALTSTACK, OP_FROMALTSTACK, OP_FROMALTSTACK, OP_FROMALTSTACK);

  // r0 = a0 * b0
  p(7, 0); p(3, 1); subMul(); s.op(OP_TOALTSTACK);
  // r6 = a3 * b3
  p(4, 0); p(0, 1); subMul(); s.op(OP_TOALTSTACK);
  // r1
  p(7, 0); p(5, 1); s.op(OP_ADD); p(6, 1); p(4, 2); s.op(OP_ADD, OP_ADD);
  p(3, 1); p(1, 2); s.op(OP_ADD); p(2, 2); p(0, 3); s.op(OP_ADD, OP_ADD);
  subMul(); s.op(OP_TOALTSTACK);
  // rm1
  p(7, 0); p(5, 1); s.op(OP_ADD); p(6, 1); p(4, 2); s.op(OP_ADD, OP_SUB);
  p(3, 1); p(1, 2); s.op(OP_ADD); p(2, 2); p(0, 3); s.op(OP_ADD, OP_SUB);
  subMul(); s.op(OP_TOALTSTACK);
  // r2
  p(7, 0); p(5, 1); s.num(2).op(OP_LSHIFTNUM, OP_ADD);
  p(6, 1); p(4, 2); s.num(2).op(OP_LSHIFTNUM, OP_ADD).num(1).op(OP_LSHIFTNUM, OP_ADD);
  p(3, 1); p(1, 2); s.num(2).op(OP_LSHIFTNUM, OP_ADD);
  p(2, 2); p(0, 3); s.num(2).op(OP_LSHIFTNUM, OP_ADD).num(1).op(OP_LSHIFTNUM, OP_ADD);
  subMul(); s.op(OP_TOALTSTACK);
  // rm2
  p(7, 0); p(5, 1); s.num(2).op(OP_LSHIFTNUM, OP_ADD);
  p(6, 1); p(4, 2); s.num(2).op(OP_LSHIFTNUM, OP_ADD).num(1).op(OP_LSHIFTNUM, OP_SUB);
  p(3, 1); p(1, 2); s.num(2).op(OP_LSHIFTNUM, OP_ADD);
  p(2, 2); p(0, 3); s.num(2).op(OP_LSHIFTNUM, OP_ADD).num(1).op(OP_LSHIFTNUM, OP_SUB);
  subMul(); s.op(OP_TOALTSTACK);
  // rh
  s.op(OP_SWAP).num(1).op(OP_LSHIFTNUM, OP_ADD);
  s.op(OP_SWAP).num(2).op(OP_LSHIFTNUM, OP_ADD);
  s.op(OP_SWAP).num(3).op(OP_LSHIFTNUM, OP_ADD, OP_TOALTSTACK);
  s.op(OP_SWAP).num(1).op(OP_LSHIFTNUM, OP_ADD);
  s.op(OP_SWAP).num(2).op(OP_LSHIFTNUM, OP_ADD);
  s.op(OP_SWAP).num(3).op(OP_LSHIFTNUM, OP_ADD, OP_FROMALTSTACK);
  subMul();
  s.op(
    OP_FROMALTSTACK, OP_FROMALTSTACK, OP_FROMALTSTACK,
    OP_FROMALTSTACK, OP_FROMALTSTACK, OP_FROMALTSTACK
  );
  s.num(2).op(OP_PICK).num(4).op(OP_PICK, OP_ADD).num(1).op(OP_RSHIFTNUM);
  s.num(3).op(OP_ROLL).num(4).op(OP_ROLL, OP_SUB).num(1).op(OP_RSHIFTNUM);
  s.num(4).op(OP_PICK).num(6).op(OP_PICK, OP_ADD).num(1).op(OP_RSHIFTNUM);
  s.num(5).op(OP_ROLL).num(6).op(OP_ROLL, OP_SUB).num(2).op(OP_RSHIFTNUM);
  s.num(3).op(OP_ROLL).num(4).op(OP_PICK, OP_SUB).num(5).op(OP_PICK, OP_SUB);
  s.num(2).op(OP_ROLL).num(4).op(OP_PICK, OP_SUB).num(5).op(OP_PICK).num(6).op(OP_LSHIFTNUM, OP_SUB).num(2).op(OP_RSHIFTNUM);
  s.op(OP_OVER, OP_SUB).num(3).op(OP_DIV);
  s.op(OP_TUCK, OP_SUB);
  s.num(6).op(OP_ROLL);
  s.num(5).op(OP_PICK).num(6).op(OP_LSHIFTNUM, OP_SUB);
  s.num(1).op(OP_PICK).num(4).op(OP_LSHIFTNUM, OP_SUB);
  s.num(2).op(OP_PICK).num(2).op(OP_LSHIFTNUM, OP_SUB);
  s.num(6).op(OP_PICK, OP_SUB).num(1).op(OP_RSHIFTNUM);
  s.num(3).op(OP_ROLL).num(4).op(OP_PICK, OP_SUB).num(3).op(OP_DIV);
  s.num(4).op(OP_PICK).num(4).op(OP_LSHIFTNUM).num(2).op(OP_ROLL, OP_SUB).num(3).op(OP_DIV);
  s.op(OP_OVER, OP_SUB).num(3).op(OP_DIV);
  s.op(OP_TUCK, OP_SUB).num(5).op(OP_DIV);
  s.num(4).op(OP_ROLL).num(2).op(OP_PICK, OP_SUB, OP_OVER, OP_SUB);
  s.num(chunkBits).op(OP_LSHIFTNUM).num(5).op(OP_ROLL, OP_ADD);
  s.num(3).op(OP_ROLL).num(chunkBits * 2).op(OP_LSHIFTNUM, OP_ADD);
  s.num(2).op(OP_ROLL).num(chunkBits * 3).op(OP_LSHIFTNUM, OP_ADD);
  s.num(2).op(OP_ROLL).num(chunkBits * 4).op(OP_LSHIFTNUM, OP_ADD);
  s.op(OP_SWAP).num(chunkBits * 5).op(OP_LSHIFTNUM, OP_ADD);
  s.op(OP_SWAP).num(chunkBits * 6).op(OP_LSHIFTNUM, OP_ADD);
}

function emitUltraKeccak(s: ScriptBuilder, P: number): void {
  const L = 8 * P;
  const uniqueR: number[] = [];
  for (let i = 1; i < 25; i++) {
    if (!uniqueR.includes(KECCAK_RHO[i])) uniqueR.push(KECCAK_RHO[i]);
  }
  const maskIdxMap = new Map<number, number>();
  uniqueR.forEach((r, idx) => maskIdxMap.set(r, idx));
  const numLaneMasks = uniqueR.length; // 24
  const totalMasks = numLaneMasks + 1;

  for (let i = 0; i < 5; i++) s.op(OP_TOALTSTACK);

  const repP = new ScriptBuilder();
  emitRepeatN(repP, P);
  s.defineFn(FN_FNDSA_REPP, repP, "FNDSA_REPP");

  for (let idx = 0; idx < uniqueR.length; idx++) {
    const r = uniqueR[idx];
    const mhi = (0xffffffffffffffffn << BigInt(r)) & 0xffffffffffffffffn;
    s.data(u64ToBE(mhi)).invoke(FN_FNDSA_REPP, "FNDSA_REPP");
  }
  s.data(u64ToBE(0xfffffffffffffffen));
  emitRepeatN(s, 5 * P);

  const rcBlob = new Uint8Array(24 * 8);
  for (let r = 0; r < 24; r++) rcBlob.set(u64ToBE(KECCAK_RC[r]), r * 8);
  s.data(rcBlob, "KECCAK_RC");

  for (let i = 0; i < 5; i++) s.op(OP_FROMALTSTACK);

  const depthMhiRow1 = (aboveRC: number) => aboveRC + 1;
  const depthMhi = (r: number, aboveRC: number) =>
    aboveRC + 2 + (numLaneMasks - 1 - maskIdxMap.get(r)!);

  const emitRotl64Lane = (r: number, aboveRC: number) => {
    if (r === 0) return;
    s.op(OP_DUP).num(r).op(OP_LSHIFTBIN);
    s.op(OP_SWAP).num(64 - r).op(OP_RSHIFTBIN);
    s.op(OP_TUCK, OP_XOR);
    s.num(depthMhi(r, aboveRC + 1)).op(OP_PICK, OP_AND, OP_XOR);
  };

  s.op(OP_BEGIN);

  // Theta on R[0..4]
  s.op(OP_DUP);
  s.num(2).op(OP_PICK, OP_XOR);
  s.num(3).op(OP_PICK, OP_XOR);
  s.num(4).op(OP_PICK, OP_XOR);
  s.num(5).op(OP_PICK, OP_XOR);
  s.op(OP_DUP).num(4 * L).op(OP_SPLIT, OP_SWAP, OP_CAT);
  s.op(OP_SWAP).num(L).op(OP_SPLIT, OP_SWAP, OP_CAT);
  s.op(OP_DUP).num(1).op(OP_LSHIFTBIN);
  s.op(OP_SWAP).num(63).op(OP_RSHIFTBIN);
  s.op(OP_TUCK, OP_XOR);
  s.num(depthMhiRow1(8)).op(OP_PICK, OP_AND, OP_XOR, OP_XOR);

  for (let y = 4; y >= 0; y--) {
    if (y > 0) s.op(OP_TUCK, OP_XOR, OP_TOALTSTACK);
    else s.op(OP_XOR, OP_TOALTSTACK);
  }
  for (let y = 0; y < 5; y++) {
    s.op(OP_FROMALTSTACK).num(2 * L).op(OP_SPLIT, OP_SWAP).num(L).op(OP_SPLIT, OP_ROT);
    s.num(L).op(OP_SPLIT).num(L).op(OP_SPLIT);
  }

  for (let Y = 4; Y >= 0; Y--) {
    for (let X = 0; X < 5; X++) {
      const y = X;
      const x = (X + 3 * Y) % 5;
      const srcIdx = x + 5 * y;
      s.num(X + (24 - srcIdx)).op(OP_PICK);
      emitRotl64Lane(KECCAK_RHO[srcIdx], 25 + X + 1);
    }
    s.op(OP_CAT, OP_CAT, OP_CAT, OP_CAT);
    s.op(OP_DUP).num(L).op(OP_SPLIT, OP_SWAP, OP_CAT, OP_INVERT);
    s.op(OP_OVER).num(2 * L).op(OP_SPLIT, OP_SWAP, OP_CAT);
    s.op(OP_AND, OP_XOR, OP_TOALTSTACK);
  }

  for (let i = 0; i < 12; i++) s.op(OP_2DROP);
  s.op(OP_DROP);

  s.num(8).op(OP_SPLIT, OP_SWAP).invoke(FN_FNDSA_REPP, "FNDSA_REPP");
  s.op(OP_FROMALTSTACK).num(L).op(OP_SPLIT, OP_ROT, OP_ROT, OP_XOR, OP_SWAP, OP_CAT);
  s.op(OP_SWAP, OP_SIZE, OP_NOT, OP_ROT);
  for (let y = 1; y < 5; y++) s.op(OP_FROMALTSTACK);
  s.num(5).op(OP_ROLL, OP_UNTIL);

  for (let i = 0; i < 5; i++) s.op(OP_TOALTSTACK);
  s.op(OP_DROP);
  for (let i = 0; i < Math.floor(totalMasks / 2); i++) s.op(OP_2DROP);
  if (totalMasks % 2 === 1) s.op(OP_DROP);
  for (let i = 0; i < 5; i++) s.op(OP_FROMALTSTACK);
}

function buildNorm16Fns(bias: number): { subBody: ScriptBuilder; fnBody: ScriptBuilder } {
  const K = 16;
  const chunkBytes = 64;
  const maskByte0 = new Uint8Array(chunkBytes);
  for (let i = 0; i < K; i++) maskByte0[i * 4] = 0xff;
  const biasOnes = BigInt(bias) * onesBigInt(K, 4);
  const biasLoBuf = new Uint8Array((K - 1) * 4);
  for (let i = 0; i < K - 1; i++) biasLoBuf[i * 4 + 3] = 0x80;
  const biasLo = blobToUInt(biasLoBuf);

  const subBody = new ScriptBuilder();
  subBody.op(OP_BEGIN);
  subBody.num(64).op(OP_SPLIT, OP_TOALTSTACK);
  subBody.op(OP_DUP).num(5).op(OP_PICK, OP_AND, OP_REVERSEBYTES);
  emitToPosNum(subBody);
  subBody.op(OP_OVER).num(8).op(OP_LSHIFTBIN).num(6).op(OP_PICK, OP_AND, OP_REVERSEBYTES);
  emitToPosNum(subBody);
  subBody.num(8).op(OP_LSHIFTNUM, OP_ADD).num(24).op(OP_RSHIFTNUM);
  subBody.num(4).op(OP_PICK, OP_SUB);
  subBody.op(OP_SWAP);
  emitToPosNum(subBody);
  subBody.num(4).op(OP_PICK, OP_SUB, OP_MUL);
  subBody.num(2).op(OP_PICK, OP_ADD);
  subBody.num(32 * (K - 1)).op(OP_RSHIFTNUM);
  subBody.op(OP_DUP).num(32).op(OP_RSHIFTNUM).num(32).op(OP_LSHIFTNUM, OP_SUB, OP_ADD);
  subBody.op(OP_FROMALTSTACK, OP_SIZE, OP_NOT, OP_UNTIL, OP_DROP);

  const fnBody = new ScriptBuilder();
  fnBody.num(1024).op(OP_SPLIT).num(512).op(OP_SPLIT, OP_TOALTSTACK, OP_TOALTSTACK);
  fnBody.num(512).op(OP_SPLIT, OP_TOALTSTACK, OP_TOALTSTACK);
  fnBody.data(maskByte0).data(encodeScriptNum(biasOnes)).data(encodeScriptNum(biasLo)).num(0);
  for (let i = 0; i < 4; i++) {
    fnBody.op(OP_FROMALTSTACK).invoke(FN_FNDSA_NORMSUB, "FNDSA_NORMSUB");
  }
  fnBody.op(OP_TOALTSTACK, OP_2DROP, OP_DROP, OP_FROMALTSTACK);

  return { subBody, fnBody };
}

function buildSwar2to4Fn(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.num(512).op(OP_SPLIT).num(0).num(512).op(OP_NUM2BIN);
  s.op(OP_TUCK, OP_CAT, OP_CAT, OP_CAT);
  const bs = [256, 128, 64, 32, 16, 8, 4, 2];
  for (let i = 0; i < bs.length; i++) {
    const b = bs[i];
    const maskDepth = 8 - i;
    s.op(OP_DUP).num(maskDepth + 1).op(OP_PICK, OP_AND);
    s.op(OP_TUCK, OP_XOR).num(8 * b).op(OP_RSHIFTBIN, OP_OR);
  }
  return s;
}

export const FNDSA512_CDS_PUBKEY_SIZE = 64 + 1024; // 1,088 B = hk64 || H_2B

/**
 * Shared internal core for both `buildFndsa512VerifyBody` (hardcoded key) and
 * `buildFndsa512CdsBody` (universal `(3 -> 1)` strict-NULLFAIL CheckDataSig plug-in).
 */
function emitFndsa512VerifyCore(
  s: ScriptBuilder,
  opts:
    | { mode: "hardcoded"; hk64: Uint8Array; h2bHash32: Uint8Array }
    | { mode: "dynamic-alt-hk64" }
): void {
  const numSqueeze = FNDSA512_NUM_SQUEEZE;
  const P = FNDSA512_KECCAK_P;
  const L = 8 * P;
  const midLenPerLane = 8 * (P - 1);

  // Register helper functions (0x21..0x29; 0x20 defined inside emitUltraKeccak)
  const rep512 = new ScriptBuilder();
  for (let i = 0; i < 9; i++) rep512.op(OP_DUP, OP_CAT);
  s.defineFn(FN_FNDSA_REP512, rep512, "FNDSA_REP512");
  s.defineFn(FN_FNDSA_SWAR24, buildSwar2to4Fn(), "FNDSA_SWAR24");
  const normObj = buildNorm16Fns(8192);
  s.defineFn(FN_FNDSA_NORMSUB, normObj.subBody, "FNDSA_NORMSUB");
  s.defineFn(FN_FNDSA_NORM16, normObj.fnBody, "FNDSA_NORM16");
  s.defineFn(FN_FNDSA_TOOM3, buildToom3Step(171 * 8), "FNDSA_TOOM3");

  // Step 1 & Step 2: Validate H_2B / msg32 and build S0_200B = nonce(40) || hk(64) || 0x0000 || msg_lo30(30) || 0^64
  if (opts.mode === "hardcoded") {
    s.num(10).op(OP_PICK, OP_HASH256).data(opts.h2bHash32, "FNDSA_H2B_HASH").op(OP_EQUALVERIFY);
    s.op(OP_SIZE).num(32).op(OP_NUMEQUALVERIFY);
    s.num(30).op(OP_SPLIT, OP_TOALTSTACK); // alt: [..., msg_hi2]
    s.num(7).op(OP_PICK, OP_SIZE).num(40).op(OP_NUMEQUALVERIFY);
    s.data(opts.hk64, "FNDSA_HK64").op(OP_CAT);
    s.data(Uint8Array.of(0, 0)).op(OP_CAT);
    s.op(OP_SWAP, OP_CAT);
    s.num(0).num(64).op(OP_NUM2BIN, OP_CAT);
  } else {
    // Entry alt: [..., hk64]; H_2B and hk64 are jointly pinned by OP_HASH256(fndsa_pk) in prevout_0!
    s.op(OP_SIZE).num(32).op(OP_NUMEQUALVERIFY);
    s.num(30).op(OP_SPLIT); // [..., msg_lo30, msg_hi2]
    s.op(OP_FROMALTSTACK, OP_SWAP, OP_TOALTSTACK); // alt: [..., msg_hi2], stack: [..., msg_lo30, hk64]
    s.num(8).op(OP_PICK, OP_SIZE).num(40).op(OP_NUMEQUALVERIFY); // [..., msg_lo30, hk64, nonce40]
    s.op(OP_SWAP, OP_CAT); // [..., msg_lo30, nonce40 || hk64]
    s.data(Uint8Array.of(0, 0)).op(OP_CAT);
    s.op(OP_SWAP, OP_CAT);
    s.num(0).num(64).op(OP_NUM2BIN, OP_CAT);
  }

  // Zip S0_200B (5 x 40B) with midR0..4 (depth 5 each iteration)
  const fnZipRow = new ScriptBuilder();
  fnZipRow.op(OP_SIZE).num(5 * midLenPerLane).op(OP_NUMEQUALVERIFY);
  fnZipRow.data(new Uint8Array(0)).op(OP_TOALTSTACK);
  fnZipRow.op(OP_BEGIN);
  fnZipRow.num(midLenPerLane).op(OP_SPLIT);
  fnZipRow.op(OP_ROT).num(8).op(OP_SPLIT, OP_TOALTSTACK);
  fnZipRow.op(OP_REVERSEBYTES).num(2).op(OP_ROLL, OP_CAT);
  fnZipRow.op(OP_FROMALTSTACK, OP_FROMALTSTACK, OP_ROT, OP_CAT, OP_TOALTSTACK);
  fnZipRow.op(OP_SWAP, OP_SIZE, OP_NOT, OP_UNTIL, OP_2DROP, OP_FROMALTSTACK);
  s.defineFn(FN_FNDSA_ZIPROW, fnZipRow, "FNDSA_ZIPROW");

  for (let y = 0; y < 5; y++) {
    if (y < 4) s.num(40).op(OP_SPLIT, OP_TOALTSTACK);
    s.num(5).op(OP_PICK).invoke(FN_FNDSA_ZIPROW, "FNDSA_ZIPROW");
    if (y < 4) s.op(OP_FROMALTSTACK);
  }

  // Step 3: Parallel Row+Lane SIMD Keccak-f[1600] (P=9 permutations)
  emitUltraKeccak(s, P);

  // Pop msg_hi2 from altstack, stash OUT_R4..OUT_R0 on altstack (top=OUT_R0), leaving msg_hi2 on top of midR0..4!
  s.op(OP_FROMALTSTACK);
  for (let i = 0; i < 5; i++) s.op(OP_SWAP, OP_TOALTSTACK);
  s.data(new Uint8Array(0)); // rateBlob

  const fnChainRate = new ScriptBuilder();
  fnChainRate.op(OP_DUP).num(midLenPerLane).op(OP_SPLIT, OP_DROP);
  fnChainRate.num(2).op(OP_ROLL).num(midLenPerLane).op(OP_SPLIT, OP_TOALTSTACK, OP_EQUALVERIFY);
  fnChainRate.num(8).op(OP_SPLIT, OP_NIP, OP_CAT, OP_FROMALTSTACK);
  s.defineFn(FN_FNDSA_CHAINRATE, fnChainRate, "FNDSA_CHAINRATE");

  const fnChainCap = new ScriptBuilder();
  fnChainCap.num(midLenPerLane).op(OP_SPLIT, OP_DROP, OP_SWAP);
  fnChainCap.num(midLenPerLane).op(OP_SPLIT, OP_TOALTSTACK, OP_EQUALVERIFY, OP_FROMALTSTACK);
  s.defineFn(FN_FNDSA_CHAINCAP, fnChainCap, "FNDSA_CHAINCAP");

  for (let y = 0; y < 5; y++) {
    // At y=0, msg_hi2 sits between midR4 and rateBlob, so midR0 is at depth 6;
    // idx===0 consumes msg_hi2 permanently, so for y>=1 midR_y is at depth (5 - y).
    s.num(y === 0 ? 6 : 5 - y).op(OP_ROLL, OP_FROMALTSTACK);
    for (let x = 0; x < 5; x++) {
      const idx = y * 5 + x;
      if (x < 4) s.num(L).op(OP_SPLIT, OP_TOALTSTACK);
      if (idx === 0) {
        s.num(8).op(OP_SPLIT);
        s.op(OP_DUP).num(midLenPerLane - 8).op(OP_SPLIT, OP_DROP);
        s.num(3).op(OP_ROLL).num(midLenPerLane).op(OP_SPLIT, OP_TOALTSTACK);
        s.num(8).op(OP_SPLIT, OP_ROT, OP_EQUALVERIFY);
        s.op(OP_ROT, OP_XOR);
        // Consume msg_hi2 from depth 3!
        s.num(3).op(OP_ROLL, OP_REVERSEBYTES);
        s.data(Uint8Array.of(0, 0, 0, 0, 0, 0x1f)).op(OP_SWAP, OP_CAT, OP_EQUALVERIFY);
        s.op(OP_CAT, OP_FROMALTSTACK);
      } else if (idx === 16) {
        s.num(8).op(OP_SPLIT);
        s.op(OP_DUP).num(midLenPerLane - 8).op(OP_SPLIT, OP_DROP);
        s.num(3).op(OP_ROLL).num(midLenPerLane).op(OP_SPLIT, OP_TOALTSTACK);
        s.num(8).op(OP_SPLIT, OP_ROT, OP_EQUALVERIFY);
        s.op(OP_ROT, OP_XOR);
        s.data(Uint8Array.of(0x80, 0, 0, 0, 0, 0, 0, 0)).op(OP_EQUALVERIFY);
        s.op(OP_CAT, OP_FROMALTSTACK);
      } else if (idx < 17) {
        s.invoke(FN_FNDSA_CHAINRATE, "FNDSA_CHAINRATE");
      } else {
        s.invoke(FN_FNDSA_CHAINCAP, "FNDSA_CHAINCAP");
      }
      if (x < 4) s.op(OP_FROMALTSTACK);
    }
    s.op(OP_DROP);
  }

  // Step 4: Word-reverse rateBlob & transpose 17 x 8 -> wordsLE
  const totalRateLanes = 17 * numSqueeze;
  s.data(Uint8Array.of(0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0));
  emitRepeatN(s, totalRateLanes);
  s.op(OP_2DUP, OP_SWAP).num(32).op(OP_LSHIFTBIN, OP_AND);
  s.op(OP_ROT).num(32).op(OP_RSHIFTBIN, OP_ROT, OP_INVERT, OP_AND, OP_OR);

  s.data(Uint8Array.of(0xff, 0xff, 0, 0, 0xff, 0xff, 0, 0));
  emitRepeatN(s, totalRateLanes);
  s.op(OP_2DUP, OP_SWAP).num(16).op(OP_LSHIFTBIN, OP_AND);
  s.op(OP_ROT).num(16).op(OP_RSHIFTBIN, OP_ROT, OP_INVERT, OP_AND, OP_OR);

  for (let i = 0; i < 16; i++) s.num(midLenPerLane).op(OP_SPLIT);
  s.data(new Uint8Array(0)).op(OP_TOALTSTACK);

  const fnPeel17 = new ScriptBuilder();
  fnPeel17.data(new Uint8Array(0)).op(OP_TOALTSTACK);
  for (let i = 0; i < 17; i++) {
    fnPeel17.num(16).op(OP_ROLL).num(8).op(OP_SPLIT, OP_SWAP);
    fnPeel17.op(OP_FROMALTSTACK, OP_SWAP, OP_CAT, OP_TOALTSTACK);
  }
  fnPeel17.op(OP_FROMALTSTACK, OP_FROMALTSTACK, OP_SWAP, OP_CAT, OP_TOALTSTACK);
  s.defineFn(FN_FNDSA_PEEL17, fnPeel17, "FNDSA_PEEL17");

  for (let b = 0; b < numSqueeze - 1; b++) s.invoke(FN_FNDSA_PEEL17, "FNDSA_PEEL17");
  for (let i = 0; i < 16; i++) s.op(OP_CAT);
  s.op(OP_FROMALTSTACK, OP_SWAP, OP_CAT);

  // Step 5: SWAR HashToPoint -> W_acc_1024B
  s.op(OP_ROT, OP_DROP); // drop nonce40 -> [H_2B, K_4B, s2_2B, rejDeltas, wordsLE]
  s.data(new Uint8Array(0)).op(OP_ROT, OP_ROT, OP_SWAP);
  s.op(OP_DUP, OP_SIZE, OP_NIP, OP_0NOTEQUAL, OP_IF);
  s.op(OP_BEGIN);
  s.num(1).op(OP_SPLIT, OP_TOALTSTACK);
  emitToPosNum(s);
  s.num(1).op(OP_LSHIFTNUM, OP_SPLIT, OP_ROT, OP_ROT, OP_CAT);
  s.op(OP_SIZE).num(1024).op(OP_LESSTHAN, OP_VERIFY);
  s.op(OP_SWAP).num(2).op(OP_SPLIT, OP_SWAP);
  emitToPosNum(s);
  s.num(61445).op(OP_GREATERTHANOREQUAL, OP_VERIFY);
  s.op(OP_FROMALTSTACK, OP_SIZE, OP_NOT, OP_UNTIL);
  s.op(OP_ENDIF, OP_DROP);
  s.op(OP_OVER, OP_SIZE, OP_NIP).num(1024).op(OP_SWAP, OP_SUB);
  s.op(OP_SPLIT, OP_DROP, OP_CAT);

  // Batch SWAR 2B -> 4B expansions for W_acc, s2_2B, H_2B (K_4B is already 4B!)
  for (const b of [256, 128, 64, 32, 16, 8, 4, 2]) emitMaskQuarter2048(s, b);
  s.num(8).op(OP_ROLL).invoke(FN_FNDSA_SWAR24, "FNDSA_SWAR24").op(OP_TOALTSTACK); // W_4B
  s.num(8).op(OP_ROLL).invoke(FN_FNDSA_SWAR24, "FNDSA_SWAR24").op(OP_TOALTSTACK); // s2_4B
  s.num(9).op(OP_ROLL).invoke(FN_FNDSA_SWAR24, "FNDSA_SWAR24").op(OP_TOALTSTACK); // H_4B
  s.op(OP_2DROP, OP_2DROP, OP_2DROP, OP_2DROP);
  s.op(OP_FROMALTSTACK, OP_FROMALTSTACK, OP_FROMALTSTACK);
  // Stack: [K_4B, H_4B, s2_4B, W_4B]

  // Verify every lane of W_4B < 61445 and stash W_num on altstack
  s.op(OP_DUP);
  emitToPosNum(s);
  emitRepeat512(s, Uint8Array.of(0xfb, 0x0f, 0, 0));
  emitToPosNum(s);
  s.op(OP_ADD).num(2049).op(OP_NUM2BIN).num(2048).op(OP_SPLIT, OP_DROP);
  emitRepeat512(s, Uint8Array.of(0, 0, 0xff, 0xff));
  s.op(OP_AND).num(0).num(2048).op(OP_NUM2BIN, OP_EQUALVERIFY);
  emitToPosNum(s);
  s.op(OP_TOALTSTACK); // alt: [..., W_num]

  // Step 6: Verify s2_4B bounds (s2_i in [-2047, +2048]) & compute norm2
  s.op(OP_DUP);
  emitToPosNum(s);
  emitRepeat512(s, Uint8Array.of(0x01, 0x18, 0, 0));
  emitToPosNum(s);
  s.op(OP_SUB);
  s.op(OP_DUP).num(0).op(OP_GREATERTHANOREQUAL, OP_VERIFY);
  s.num(2049).op(OP_NUM2BIN).num(2048).op(OP_SPLIT);
  s.data(Uint8Array.of(0)).op(OP_EQUALVERIFY);
  s.op(OP_DUP);
  emitRepeat512(s, Uint8Array.of(0xff, 0x0f, 0, 0));
  s.op(OP_AND, OP_EQUALVERIFY);
  s.op(OP_DUP);
  emitToPosNum(s);
  emitRepeat512(s, Uint8Array.of(0x00, 0x20, 0, 0));
  emitToPosNum(s);
  s.op(OP_SUB, OP_SWAP).invoke(FN_FNDSA_NORM16, "FNDSA_NORM16").op(OP_TOALTSTACK);
  // Stack: [K_4B, H_4B, S2_signed]; alt: [..., W_num, norm2]

  // Step 7: Negacyclic ring check via Toom-4 -> Toom-3, derive S1, verify ||s1||^2 + ||s2||^2 <= BETA2!
  s.op(OP_SWAP);
  emitToPosNum(s);
  emitRepeat512(s, Uint8Array.of(0x00, 0x18, 0, 0));
  emitToPosNum(s);
  s.op(OP_SUB); // H_signed
  emitToom4Step(s, 512 * 8);
  emitRepeat512(s, Uint8Array.of(0, 0, 0, 0x80));
  s.op(OP_DUP, OP_CAT);
  emitToPosNum(s);
  s.op(OP_ADD).num(4097).op(OP_NUM2BIN).num(2048).op(OP_SPLIT);
  emitToPosNum(s);
  s.op(OP_SWAP);
  emitToPosNum(s);
  s.op(OP_SWAP, OP_SUB); // [K_4B, R]
  s.op(OP_SWAP);
  // Verify K_4B is exact 2,048 B and every lane in [0, 2^18 - 1]
  s.op(OP_DUP);
  emitRepeat512(s, Uint8Array.of(0xff, 0xff, 0x03, 0));
  s.op(OP_AND, OP_OVER, OP_EQUALVERIFY);
  emitToPosNum(s);
  s.num(FNDSA512_Q).op(OP_MUL);
  s.op(OP_FROMALTSTACK, OP_FROMALTSTACK, OP_SWAP, OP_TOALTSTACK); // [R, 12289*K_b, W_num]; alt: [..., norm2]
  s.op(OP_ADD, OP_SWAP, OP_SUB);
  // Subtract bias_adj = 12289*131072 - 8192 = 0x6001E000
  emitRepeat512(s, Uint8Array.of(0x00, 0xe0, 0x01, 0x60));
  emitToPosNum(s);
  s.op(OP_SUB);
  s.op(OP_DUP).num(0).op(OP_GREATERTHANOREQUAL, OP_VERIFY);
  s.num(2049).op(OP_NUM2BIN).num(2048).op(OP_SPLIT);
  s.data(Uint8Array.of(0)).op(OP_EQUALVERIFY);
  s.op(OP_DUP);
  emitRepeat512(s, Uint8Array.of(0xff, 0x3f, 0, 0));
  s.op(OP_AND, OP_OVER, OP_EQUALVERIFY);
  s.invoke(FN_FNDSA_NORM16, "FNDSA_NORM16");
  s.op(OP_FROMALTSTACK, OP_ADD);
  if (opts.mode === "dynamic-alt-hk64") {
    // Strict NULLFAIL: non-empty invalid signature aborts instead of soft-failing to 0
    s.num(FNDSA512_BETA2).op(OP_LESSTHANOREQUAL, OP_VERIFY, OP_1);
  } else {
    s.num(FNDSA512_BETA2).op(OP_LESSTHANOREQUAL);
  }
}

/**
 * Build the pure, self-contained FIPS 206 FN-DSA-512 verification body (~3,560 B)
 * with embedded key commitment (for standalone pure/hybrid/composite contracts).
 *
 * Stack on entry:
 *   [H_2B, K_4B, s2_2B, nonce40, rejDeltas, midR0, midR1, midR2, midR3, midR4, msg32]
 * Stack on exit:
 *   [valid (bool)]
 * Altstack: clean (restored to entry state).
 */
export function buildFndsa512VerifyBody(hk64: Uint8Array, h2bHash32: Uint8Array): ScriptBuilder {
  if (hk64.length !== 64) throw new Error(`hk64 must be 64 bytes, got ${hk64.length}`);
  if (h2bHash32.length !== 32) throw new Error(`h2bHash32 must be 32 bytes, got ${h2bHash32.length}`);
  const s = new ScriptBuilder();
  s.comment("=== FIPS 206 FN-DSA-512 VERIFY (A1: P=9 SIMD Keccak + Toom-4->Toom-3 + SWAR) ===");
  emitFndsa512VerifyCore(s, { mode: "hardcoded", hk64, h2bHash32 });
  return s;
}

/**
 * Universal keyless `(3 -> 1)` strict-NULLFAIL FIPS 206 FN-DSA-512 CheckDataSig plug-in
 * for the Universal Hybrid + Escape wrapper (`prevout_0`).
 *
 * Stack on entry: `[fndsa_sig_packed, msg32, fndsa_pk_1088B]`
 *   - `fndsa_pk_1088B = hk64 (64B) || H_2B (1024B)`
 *   - `fndsa_sig_packed = K_4B (2048B) || s2_2B (1024B) || nonce40 (40B) || midR0..4 (1600B) || rejDeltas`
 * Stack on exit:  `[valid (0 or 1)]` (empty sig -> 0 before pk len check; invalid non-empty -> abort)
 * Altstack: restored to exact entry state; uses Fn IDs 0x20..0x29 (disjoint from 'HYB-CDS'/'ESC-BLD'/'ESC-CDS').
 */
export function buildFndsa512CdsBody(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.comment("=== Universal (3 -> 1) Strict-NULLFAIL FIPS 206 FN-DSA-512 CheckDataSig Body ===");
  s.op(OP_ROT, OP_SIZE, OP_DUP, OP_IF);
  s.op(OP_DROP);
  // Stack: [msg32, fndsa_pk, fndsa_sig]
  s.op(OP_SWAP, OP_SIZE).num(FNDSA512_CDS_PUBKEY_SIZE).op(OP_NUMEQUALVERIFY);
  s.num(64).op(OP_SPLIT); // [msg32, fndsa_sig, hk64, H_2B]
  s.op(OP_SWAP, OP_TOALTSTACK); // alt: [..., hk64]
  s.op(OP_ROT, OP_TOALTSTACK); // alt: [..., hk64, msg32]; stack: [fndsa_sig, H_2B]
  s.op(OP_SWAP); // [H_2B, fndsa_sig]
  s.num(2048).op(OP_SPLIT); // [H_2B, K_4B, rest]
  s.num(1024).op(OP_SPLIT); // [H_2B, K_4B, s2_2B, rest]
  s.num(40).op(OP_SPLIT); // [H_2B, K_4B, s2_2B, nonce40, rest]
  s.num(1600).op(OP_SPLIT); // [H_2B, K_4B, s2_2B, nonce40, midAll_1600, rejDeltas]
  s.op(OP_SWAP); // [H_2B, K_4B, s2_2B, nonce40, rejDeltas, midAll_1600]
  s.num(320).op(OP_SPLIT);
  s.num(320).op(OP_SPLIT);
  s.num(320).op(OP_SPLIT);
  s.num(320).op(OP_SPLIT);
  // Stack: [H_2B, K_4B, s2_2B, nonce40, rejDeltas, midR0, midR1, midR2, midR3, midR4]
  s.op(OP_FROMALTSTACK); // pop msg32 (alt still holds [..., hk64])
  emitFndsa512VerifyCore(s, { mode: "dynamic-alt-hk64" });
  s.op(OP_ELSE, OP_2DROP, OP_2DROP, OP_0, OP_ENDIF);
  return s;
}

/** Encode an 897-byte FIPS 206 FN-DSA-512 verifying key into the 1,088-byte CDS plug-in pubkey (`hk64 || H_2B`). */
export function encodeFndsa512CdsPubkey(vk897: Uint8Array): Uint8Array {
  const { hk64, h2b } = computeFndsa512KeyCommit(vk897);
  return concatBytes(hk64, h2b);
}

/** Pack the 10-element witness array from `buildFndsa512WitnessPushes` into a single `fndsa_sig_packed` blob. */
export function encodeFndsa512CdsSig(pushes: Uint8Array[]): Uint8Array {
  if (pushes.length !== 10) {
    throw new Error(`Expected 10 FN-DSA-512 witness pushes, got ${pushes.length}`);
  }
  const [, K_4B, s2_2B, nonce40, rejDeltas, midR0, midR1, midR2, midR3, midR4] = pushes;
  return concatBytes(K_4B, s2_2B, nonce40, midR0, midR1, midR2, midR3, midR4, rejDeltas);
}

let cachedFndsa512CdsBody: Uint8Array | null = null;
/** Cached canonical bytecode for the keyless `(3 -> 1)` FN-DSA-512 CDS plug-in. */
export function getCanonicalFndsa512CdsBodyBytes(): Uint8Array {
  if (!cachedFndsa512CdsBody) {
    cachedFndsa512CdsBody = buildFndsa512CdsBody().toBytes();
  }
  return cachedFndsa512CdsBody;
}

/**
 * Build the 10 unlocking witness pushes required by `buildFndsa512VerifyBody` from a
 * genuine 666-byte FIPS 206 FN-DSA-512 signature, 897-byte verifying key, and 32-byte digest.
 *
 * Returns `null` if this signature's random 40-byte nonce needed > 8 SHAKE-256 squeeze blocks
 * (~60% chance; caller simply re-signs with fresh CSPRNG seed - mean 2.5 tries, ~2 ms in WASM!).
 */
export function buildFndsa512WitnessPushes(
  vk897: Uint8Array,
  sig666: Uint8Array,
  msg32: Uint8Array
): {
  pushes: Uint8Array[];
  norm1: number;
  norm2: number;
  rejCount: number;
} | null {
  if (msg32.length !== 32) {
    throw new Error(`FN-DSA-512 message must be 32 bytes, got ${msg32.length}`);
  }
  const { hk64, h2b, hCentered } = computeFndsa512KeyCommit(vk897);
  const { nonce40, s2 } = decodeFndsa512Signature(sig666);

  const numSqueeze = FNDSA512_NUM_SQUEEZE;
  const P = FNDSA512_KECCAK_P;
  const htpIn = concatBytes(nonce40, hk64, Uint8Array.of(0x00, 0x00), msg32); // 138 B

  const sIn: Uint8Array[] = [];
  const sOut: Uint8Array[] = [];
  {
    const st0 = new Uint8Array(200);
    st0.set(htpIn.subarray(0, 136), 0);
    sIn.push(st0);
    const out0 = keccakF1600Ref(st0);
    sOut.push(out0);
    const st1 = out0.slice();
    st1[0] ^= htpIn[136];
    st1[1] ^= htpIn[137];
    st1[2] ^= 0x1f;
    st1[135] ^= 0x80;
    let cur: Uint8Array = st1;
    for (let k = 1; k < P; k++) {
      sIn.push(cur.slice());
      const out = keccakF1600Ref(cur);
      sOut.push(out);
      cur = out;
    }
  }

  const shakeStream = concatBytes(...sOut.slice(1).map((st) => st.subarray(0, 136)));

  const wAcc = new Int32Array(FNDSA512_N);
  const rejDeltas: number[] = [];
  let prevRej = 0;
  let accIdx = 0;
  for (let j = 0; j < numSqueeze * 68 && accIdx < FNDSA512_N; j++) {
    const w = (shakeStream[2 * j] << 8) | shakeStream[2 * j + 1];
    if (w >= 61445) {
      const delta = j - prevRej;
      if (delta > 255) return null; // extremely rare (>255 consecutive accepts)
      rejDeltas.push(delta);
      prevRej = j + 1;
    } else {
      wAcc[accIdx++] = w;
    }
  }
  if (accIdx < FNDSA512_N) {
    // This salt needed >= 9 squeeze blocks (~60% probability); re-sign with fresh salt!
    return null;
  }

  const rejDeltasBytes = Uint8Array.from(rejDeltas);

  // Compute exact negacyclic product R = hCentered * s2 mod (X^512 + 1)
  const rExact = new Array<bigint>(FNDSA512_N).fill(0n);
  for (let i = 0; i < FNDSA512_N; i++) {
    const hi = BigInt(hCentered[i]);
    for (let j = 0; j < FNDSA512_N; j++) {
      const prod = hi * BigInt(s2[j]);
      if (i + j < FNDSA512_N) rExact[i + j] += prod;
      else rExact[i + j - FNDSA512_N] -= prod;
    }
  }

  const s1 = new Int32Array(FNDSA512_N);
  const K = new Int32Array(FNDSA512_N);
  const qBig = BigInt(FNDSA512_Q);
  for (let i = 0; i < FNDSA512_N; i++) {
    const diff = BigInt(wAcc[i]) - rExact[i];
    let mod = Number(((diff % qBig) + qBig) % qBig);
    if (mod > 6144) mod -= FNDSA512_Q;
    s1[i] = mod;
    K[i] = Number((BigInt(mod) + rExact[i] - BigInt(wAcc[i])) / qBig);
  }

  let norm1 = 0;
  let norm2 = 0;
  for (let i = 0; i < FNDSA512_N; i++) {
    norm1 += s1[i] * s1[i];
    norm2 += s2[i] * s2[i];
  }
  if (norm1 + norm2 > FNDSA512_BETA2) {
    throw new Error(`FN-DSA-512 signature norm ${norm1 + norm2} exceeds beta^2 ${FNDSA512_BETA2}`);
  }

  const midLenPerLane = 8 * (P - 1);
  const midRows: Uint8Array[] = [];
  for (let y = 0; y < 5; y++) {
    const rb = new Uint8Array(5 * midLenPerLane);
    for (let x = 0; x < 5; x++) {
      const idx = y * 5 + x;
      for (let k = 1; k < P; k++) {
        rb.set(u64ToBE(leToU64(sIn[k], idx * 8)), x * midLenPerLane + (k - 1) * 8);
      }
    }
    midRows.push(rb);
  }

  const K_4B = packFndsaLanes(K, 131072, 4);
  const s2_2B = packFndsaLanes(s2, 8192, 2);

  return {
    pushes: [h2b, K_4B, s2_2B, nonce40, rejDeltasBytes, ...midRows],
    norm1,
    norm2,
    rejCount: rejDeltas.length,
  };
}
