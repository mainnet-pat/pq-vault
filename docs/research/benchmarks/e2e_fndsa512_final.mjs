import crypto from 'node:crypto';
import fs from 'node:fs';
import {
  OP,
  pushBytes,
  pushInt,
  concat,
  evalP2SH32,
  bigIntToVmNumber,
  hash256,
} from './vm_helper.mjs';

const N = 512, Q = 12289, BETA2 = 34034726;
const vectors = JSON.parse(
  fs.readFileSync(
    new URL("./real_fndsa512_vectors.json", import.meta.url),
    'utf8'
  )
);

function mqpolyDecode512(vk) {
  const h = new Int32Array(N);
  let acc = 0, accLen = 0, j = 1;
  for (let i = 0; i < N; i++) {
    while (accLen < 14) { acc = (acc << 8) | vk[j++]; accLen += 8; }
    accLen -= 14;
    h[i] = (acc >>> accLen) & 0x3fff;
  }
  return h;
}
function compDecode512(sig) {
  const d = sig.subarray(41);
  const s = new Int32Array(N);
  let acc = 0, accLen = 0, j = 0;
  for (let i = 0; i < N; i++) {
    acc = (acc << 8) | d[j++];
    let m = acc >>> accLen;
    const t = (m >>> 7) & 1;
    m &= 0x7f;
    for (;;) {
      if (accLen === 0) { acc = (acc << 8) | d[j++]; accLen = 8; }
      accLen--;
      if (((acc >>> accLen) & 1) !== 0) break;
      m += 0x80;
    }
    s[i] = t ? -m : m;
  }
  return s;
}

const RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const RHO = [
   0,  1, 62, 28, 27,
  36, 44,  6, 55, 20,
   3, 10, 43, 25, 39,
  41, 45, 15, 21,  8,
  18,  2, 61, 56, 14,
];
function u64ToBE(val) {
  const b = new Uint8Array(8);
  let v = val;
  for (let i = 7; i >= 0; i--) { b[i] = Number(v & 0xffn); v >>= 8n; }
  return b;
}
function u64ToLE(val) {
  const b = new Uint8Array(8);
  let v = val;
  for (let i = 0; i < 8; i++) { b[i] = Number(v & 0xffn); v >>= 8n; }
  return b;
}
function leToU64(b, off = 0) {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(b[off + i]);
  return v;
}
function rotl64(v, r) {
  return r === 0 ? v : ((v << BigInt(r)) | (v >> BigInt(64 - r))) & 0xffffffffffffffffn;
}
function keccakF1600Ref(stateBytes) {
  const A = new Array(25);
  for (let i = 0; i < 25; i++) A[i] = leToU64(stateBytes, i * 8);
  for (let round = 0; round < 24; round++) {
    const C = new Array(5);
    for (let x = 0; x < 5; x++) C[x] = A[x] ^ A[x + 5] ^ A[x + 10] ^ A[x + 15] ^ A[x + 20];
    const D = new Array(5);
    for (let x = 0; x < 5; x++) D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
    const B = new Array(25);
    for (let x = 0; x < 5; x++)
      for (let y = 0; y < 5; y++) {
        const idx = x + 5 * y;
        B[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(A[idx] ^ D[x], RHO[idx]);
      }
    for (let y = 0; y < 5; y++)
      for (let x = 0; x < 5; x++)
        A[x + 5 * y] = B[x + 5 * y] ^ ((~B[((x + 1) % 5) + 5 * y] & 0xffffffffffffffffn) & B[((x + 2) % 5) + 5 * y]);
    A[0] ^= RC[round];
  }
  const out = new Uint8Array(200);
  for (let i = 0; i < 25; i++) out.set(u64ToLE(A[i]), i * 8);
  return out;
}

function packLanes(arr, bias = 0, laneBytes = 4) {
  const buf = new Uint8Array(arr.length * laneBytes);
  for (let i = 0; i < arr.length; i++) {
    let v = BigInt(arr[i]) + BigInt(bias);
    if (v < 0n || v >= (1n << BigInt(laneBytes * 8))) throw new Error(`Lane ${i} out of range: ${v}`);
    for (let b = 0; b < laneBytes; b++) buf[i * laneBytes + b] = Number((v >> BigInt(b * 8)) & 0xffn);
  }
  return buf;
}
function blobToUInt(buf) {
  let v = 0n;
  for (let i = buf.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(buf[i]);
  return v;
}
function onesBigInt(count, laneBytes = 4) {
  const buf = new Uint8Array(count * laneBytes);
  for (let i = 0; i < count; i++) buf[i * laneBytes] = 1;
  return blobToUInt(buf);
}

const toPosNum = [pushBytes(Uint8Array.of(0)), OP.OP_CAT, OP.OP_BIN2NUM];
function emitRepeatN(count) {
  if (count === 1) return [];
  const ops = [OP.OP_DUP];
  const bits = count.toString(2);
  for (let i = 1; i < bits.length; i++) {
    ops.push(OP.OP_DUP, OP.OP_CAT);
    if (bits[i] === '1') ops.push(OP.OP_OVER, OP.OP_CAT);
  }
  ops.push(OP.OP_NIP);
  return ops;
}
function emitRepeat512(fourBytes) {
  return concat(pushBytes(fourBytes), pushInt(9), OP.OP_INVOKE);
}
const fnRepeat512Body = concat(...Array(9).fill([OP.OP_DUP, OP.OP_CAT]).flat());
function emitMaskQuarter2048(blockLen) {
  const ops = [pushBytes(Uint8Array.of(0xff))];
  for (let i = 0; i < Math.log2(blockLen); i++) ops.push(OP.OP_DUP, OP.OP_CAT);
  ops.push(pushInt(0), pushInt(3 * blockLen), OP.OP_NUM2BIN, OP.OP_CAT);
  for (let i = 0; i < Math.log2(2048 / (4 * blockLen)); i++) ops.push(OP.OP_DUP, OP.OP_CAT);
  return concat(...ops);
}

// ===== ULTRA-OPTIMIZED Row+Lane SIMD Keccak-f[1600] using `lo ^ ((hi ^ lo) & M_hi)` (HALVES masks, saves ~195k!) =====
function buildUltraKeccak(P) {
  const L = 8 * P;
  const ops = [];
  const uniqueR = [];
  for (let i = 1; i < 25; i++) if (!uniqueR.includes(RHO[i])) uniqueR.push(RHO[i]);
  const maskIdxMap = new Map();
  uniqueR.forEach((r, idx) => maskIdxMap.set(r, idx));
  const numLaneMasks = uniqueR.length; // ONLY 24 masks (NOT 48!)
  const totalMasks = numLaneMasks + 1; // + 1 row mask M_hi_row(1)!

  for (let i = 0; i < 5; i++) ops.push(OP.OP_TOALTSTACK);

  ops.push(pushBytes(concat(...emitRepeatN(P))), pushInt(0), OP.OP_DEFINE);
  for (let idx = 0; idx < uniqueR.length; idx++) {
    const r = uniqueR[idx];
    const mhi = (0xffffffffffffffffn << BigInt(r)) & 0xffffffffffffffffn;
    ops.push(pushBytes(u64ToBE(mhi)), pushInt(0), OP.OP_INVOKE);
  }
  ops.push(pushBytes(u64ToBE(0xfffffffffffffffen)), ...emitRepeatN(5 * P)); // M_hi_row1

  const rcBlob = new Uint8Array(24 * 8);
  for (let r = 0; r < 24; r++) rcBlob.set(u64ToBE(RC[r]), r * 8);
  ops.push(pushBytes(rcBlob));

  for (let i = 0; i < 5; i++) ops.push(OP.OP_FROMALTSTACK);

  // Stack layout at loop start:
  //   M_hi(u0)..M_hi(u23) (24 items), M_hi_row1 (1 item), RC_rem (1 item), R[0..4] (5 items)
  const depthMhiRow1 = (aboveRC) => aboveRC + 1;
  const depthMhi = (r, aboveRC) => aboveRC + 2 + (numLaneMasks - 1 - maskIdxMap.get(r));

  function emitRotl64Lane(r, aboveRC) {
    if (r === 0) return;
    // lo ^ ((hi ^ lo) & M_hi) - ONLY 12 OPS & 1 OP_PICK!!
    ops.push(
      OP.OP_DUP, pushInt(r), OP.OP_LSHIFTBIN, // [x, hi] (aboveRC + 1)
      OP.OP_SWAP, pushInt(64 - r), OP.OP_RSHIFTBIN, // [hi, lo] (aboveRC + 1)
      OP.OP_TUCK, OP.OP_XOR, // [lo, hi^lo] (aboveRC + 1)
      pushInt(depthMhi(r, aboveRC + 1)), OP.OP_PICK, OP.OP_AND, // [lo, (hi^lo)&M_hi] (aboveRC + 1)
      OP.OP_XOR // [rot] (aboveRC)
    );
  }

  ops.push(OP.OP_BEGIN);

  // Theta on R[0..4] (aboveRC = 5)
  ops.push(
    OP.OP_DUP,
    pushInt(2), OP.OP_PICK, OP.OP_XOR,
    pushInt(3), OP.OP_PICK, OP.OP_XOR,
    pushInt(4), OP.OP_PICK, OP.OP_XOR,
    pushInt(5), OP.OP_PICK, OP.OP_XOR
  );
  ops.push(OP.OP_DUP, pushInt(4 * L), OP.OP_SPLIT, OP.OP_SWAP, OP.OP_CAT); // C_rotR1
  ops.push(OP.OP_SWAP, pushInt(L), OP.OP_SPLIT, OP.OP_SWAP, OP.OP_CAT); // C_rotL1 (aboveRC = 7)
  // ROTL64(C_rotL1, 1) via lo ^ ((hi ^ lo) & M_hi_row1)
  ops.push(
    OP.OP_DUP, pushInt(1), OP.OP_LSHIFTBIN, // [C_rotR1, C_rotL1, hi] (aboveRC = 8)
    OP.OP_SWAP, pushInt(63), OP.OP_RSHIFTBIN, // [C_rotR1, hi, lo] (aboveRC = 8)
    OP.OP_TUCK, OP.OP_XOR, // [C_rotR1, lo, hi^lo] (aboveRC = 8)
    pushInt(depthMhiRow1(8)), OP.OP_PICK, OP.OP_AND,
    OP.OP_XOR, // [C_rotR1, rotl1]
    OP.OP_XOR  // [R0..R4, D]
  );

  for (let y = 4; y >= 0; y--) {
    if (y > 0) ops.push(OP.OP_TUCK, OP.OP_XOR, OP.OP_TOALTSTACK);
    else ops.push(OP.OP_XOR, OP.OP_TOALTSTACK);
  }
  for (let y = 0; y < 5; y++) {
    ops.push(
      OP.OP_FROMALTSTACK,
      pushInt(2 * L), OP.OP_SPLIT,
      OP.OP_SWAP, pushInt(L), OP.OP_SPLIT,
      OP.OP_ROT,
      pushInt(L), OP.OP_SPLIT,
      pushInt(L), OP.OP_SPLIT
    );
  }

  for (let Y = 4; Y >= 0; Y--) {
    for (let X = 0; X < 5; X++) {
      const y = X, x = (X + 3 * Y) % 5, srcIdx = x + 5 * y;
      ops.push(pushInt(X + (24 - srcIdx)), OP.OP_PICK);
      emitRotl64Lane(RHO[srcIdx], 25 + X + 1);
    }
    ops.push(OP.OP_CAT, OP.OP_CAT, OP.OP_CAT, OP.OP_CAT);
    ops.push(
      OP.OP_DUP, pushInt(L), OP.OP_SPLIT, OP.OP_SWAP, OP.OP_CAT, OP.OP_INVERT,
      OP.OP_OVER, pushInt(2 * L), OP.OP_SPLIT, OP.OP_SWAP, OP.OP_CAT,
      OP.OP_AND, OP.OP_XOR, OP.OP_TOALTSTACK
    );
  }

  for (let i = 0; i < 12; i++) ops.push(OP.OP_2DROP);
  ops.push(OP.OP_DROP);

  ops.push(pushInt(8), OP.OP_SPLIT, OP.OP_SWAP, pushInt(0), OP.OP_INVOKE);
  ops.push(
    OP.OP_FROMALTSTACK, pushInt(L), OP.OP_SPLIT,
    OP.OP_ROT, OP.OP_ROT, OP.OP_XOR, OP.OP_SWAP, OP.OP_CAT
  );
  ops.push(OP.OP_SWAP, OP.OP_SIZE, OP.OP_NOT, OP.OP_ROT);
  for (let y = 1; y < 5; y++) ops.push(OP.OP_FROMALTSTACK);
  ops.push(pushInt(5), OP.OP_ROLL, OP.OP_UNTIL);

  for (let i = 0; i < 5; i++) ops.push(OP.OP_TOALTSTACK);
  ops.push(OP.OP_DROP); // RC_next
  for (let i = 0; i < Math.floor(totalMasks / 2); i++) ops.push(OP.OP_2DROP);
  if (totalMasks % 2 === 1) ops.push(OP.OP_DROP);
  for (let i = 0; i < 5; i++) ops.push(OP.OP_FROMALTSTACK);

  return concat(...ops);
}

// ===== Fixed Toom-4 (512 B) -> Toom-3 (171 B -> OP_MUL) (35 leaves!) =====
function emitSplitBigInt(bits) {
  return [
    OP.OP_DUP, pushInt(bits), OP.OP_RSHIFTNUM,
    OP.OP_SWAP, OP.OP_OVER, pushInt(bits), OP.OP_LSHIFTNUM, OP.OP_SUB,
    OP.OP_SWAP,
  ];
}
function buildToom3Step(chunkBits, subMulOps) {
  return [
    ...emitSplitBigInt(chunkBits), ...emitSplitBigInt(chunkBits),
    OP.OP_TOALTSTACK, OP.OP_TOALTSTACK, OP.OP_TOALTSTACK,
    ...emitSplitBigInt(chunkBits), ...emitSplitBigInt(chunkBits),
    OP.OP_FROMALTSTACK, OP.OP_FROMALTSTACK, OP.OP_FROMALTSTACK,
    pushInt(5), OP.OP_PICK, pushInt(3), OP.OP_PICK, ...subMulOps, OP.OP_TOALTSTACK,
    pushInt(3), OP.OP_PICK, pushInt(1), OP.OP_PICK, ...subMulOps, OP.OP_TOALTSTACK,
    pushInt(5), OP.OP_PICK, pushInt(4), OP.OP_PICK, OP.OP_ADD, pushInt(5), OP.OP_PICK, OP.OP_ADD,
    pushInt(3), OP.OP_PICK, pushInt(2), OP.OP_PICK, OP.OP_ADD, pushInt(3), OP.OP_PICK, OP.OP_ADD,
    ...subMulOps, OP.OP_TOALTSTACK,
    pushInt(5), OP.OP_PICK, pushInt(4), OP.OP_PICK, OP.OP_ADD, pushInt(5), OP.OP_PICK, OP.OP_SUB,
    pushInt(3), OP.OP_PICK, pushInt(2), OP.OP_PICK, OP.OP_ADD, pushInt(3), OP.OP_PICK, OP.OP_SUB,
    ...subMulOps, OP.OP_TOALTSTACK,
    pushInt(2), OP.OP_LSHIFTNUM, OP.OP_SWAP, pushInt(1), OP.OP_LSHIFTNUM, OP.OP_SUB, OP.OP_ADD, OP.OP_TOALTSTACK,
    pushInt(2), OP.OP_LSHIFTNUM, OP.OP_SWAP, pushInt(1), OP.OP_LSHIFTNUM, OP.OP_SUB, OP.OP_ADD, OP.OP_FROMALTSTACK,
    ...subMulOps,
    OP.OP_FROMALTSTACK, OP.OP_FROMALTSTACK, OP.OP_FROMALTSTACK, OP.OP_FROMALTSTACK,
    pushInt(4), OP.OP_ROLL, pushInt(3), OP.OP_PICK, OP.OP_SUB, pushInt(3), OP.OP_DIV,
    pushInt(3), OP.OP_PICK, pushInt(5), OP.OP_PICK, OP.OP_SUB, pushInt(1), OP.OP_RSHIFTNUM,
    pushInt(5), OP.OP_ROLL, pushInt(3), OP.OP_PICK, OP.OP_SUB,
    OP.OP_DUP, pushInt(3), OP.OP_ROLL, OP.OP_SUB, pushInt(1), OP.OP_RSHIFTNUM,
    pushInt(4), OP.OP_PICK, pushInt(1), OP.OP_LSHIFTNUM, OP.OP_ADD,
    OP.OP_SWAP, pushInt(2), OP.OP_PICK, OP.OP_ADD, pushInt(4), OP.OP_PICK, OP.OP_SUB,
    pushInt(2), OP.OP_ROLL, pushInt(2), OP.OP_PICK, OP.OP_SUB,
    pushInt(chunkBits), OP.OP_LSHIFTNUM, pushInt(3), OP.OP_ROLL, OP.OP_ADD,
    OP.OP_SWAP, pushInt(chunkBits * 2), OP.OP_LSHIFTNUM, OP.OP_ADD,
    OP.OP_SWAP, pushInt(chunkBits * 3), OP.OP_LSHIFTNUM, OP.OP_ADD,
    OP.OP_SWAP, pushInt(chunkBits * 4), OP.OP_LSHIFTNUM, OP.OP_ADD,
    OP.OP_NIP,
  ];
}
function buildToom4StepFixed(chunkBits, subMulOps) {
  // Stack after split: [a0(7), a1(6), a2(5), a3(4), b0(3), b1(2), b2(1), b3(0)]
  // Helper to pick from the base 8 items given `extra` items currently pushed above them:
  const p = (baseDepth, extra) => [pushInt(baseDepth + extra), OP.OP_PICK];
  return [
    ...emitSplitBigInt(chunkBits), ...emitSplitBigInt(chunkBits), ...emitSplitBigInt(chunkBits),
    OP.OP_TOALTSTACK, OP.OP_TOALTSTACK, OP.OP_TOALTSTACK, OP.OP_TOALTSTACK,
    ...emitSplitBigInt(chunkBits), ...emitSplitBigInt(chunkBits), ...emitSplitBigInt(chunkBits),
    OP.OP_FROMALTSTACK, OP.OP_FROMALTSTACK, OP.OP_FROMALTSTACK, OP.OP_FROMALTSTACK,
    // r0 = a0 * b0
    ...p(7, 0), ...p(3, 1), ...subMulOps, OP.OP_TOALTSTACK,
    // r6 = a3 * b3
    ...p(4, 0), ...p(0, 1), ...subMulOps, OP.OP_TOALTSTACK,
    // r1 = (a0+a2 + a1+a3) * (b0+b2 + b1+b3)
    ...p(7, 0), ...p(5, 1), OP.OP_ADD, ...p(6, 1), ...p(4, 2), OP.OP_ADD, OP.OP_ADD, // p1 (extra=1)
    ...p(3, 1), ...p(1, 2), OP.OP_ADD, ...p(2, 2), ...p(0, 3), OP.OP_ADD, OP.OP_ADD, // q1 (extra=2)
    ...subMulOps, OP.OP_TOALTSTACK,
    // rm1 = (a0+a2 - (a1+a3)) * (b0+b2 - (b1+b3))
    ...p(7, 0), ...p(5, 1), OP.OP_ADD, ...p(6, 1), ...p(4, 2), OP.OP_ADD, OP.OP_SUB,
    ...p(3, 1), ...p(1, 2), OP.OP_ADD, ...p(2, 2), ...p(0, 3), OP.OP_ADD, OP.OP_SUB,
    ...subMulOps, OP.OP_TOALTSTACK,
    // r2 = (a0+4a2 + 2(a1+4a3)) * (b0+4b2 + 2(b1+4b3))
    ...p(7, 0), ...p(5, 1), pushInt(2), OP.OP_LSHIFTNUM, OP.OP_ADD,
    ...p(6, 1), ...p(4, 2), pushInt(2), OP.OP_LSHIFTNUM, OP.OP_ADD, pushInt(1), OP.OP_LSHIFTNUM, OP.OP_ADD,
    ...p(3, 1), ...p(1, 2), pushInt(2), OP.OP_LSHIFTNUM, OP.OP_ADD,
    ...p(2, 2), ...p(0, 3), pushInt(2), OP.OP_LSHIFTNUM, OP.OP_ADD, pushInt(1), OP.OP_LSHIFTNUM, OP.OP_ADD,
    ...subMulOps, OP.OP_TOALTSTACK,
    // rm2 = (a0+4a2 - 2(a1+4a3)) * (b0+4b2 - 2(b1+4b3))
    ...p(7, 0), ...p(5, 1), pushInt(2), OP.OP_LSHIFTNUM, OP.OP_ADD,
    ...p(6, 1), ...p(4, 2), pushInt(2), OP.OP_LSHIFTNUM, OP.OP_ADD, pushInt(1), OP.OP_LSHIFTNUM, OP.OP_SUB,
    ...p(3, 1), ...p(1, 2), pushInt(2), OP.OP_LSHIFTNUM, OP.OP_ADD,
    ...p(2, 2), ...p(0, 3), pushInt(2), OP.OP_LSHIFTNUM, OP.OP_ADD, pushInt(1), OP.OP_LSHIFTNUM, OP.OP_SUB,
    ...subMulOps, OP.OP_TOALTSTACK,
    // rh = (8a0 + 4a1 + 2a2 + a3) * (8b0 + 4b1 + 2b2 + b3), consuming [a0..a3, b0..b3]
    OP.OP_SWAP, pushInt(1), OP.OP_LSHIFTNUM, OP.OP_ADD,
    OP.OP_SWAP, pushInt(2), OP.OP_LSHIFTNUM, OP.OP_ADD,
    OP.OP_SWAP, pushInt(3), OP.OP_LSHIFTNUM, OP.OP_ADD,
    OP.OP_TOALTSTACK,
    OP.OP_SWAP, pushInt(1), OP.OP_LSHIFTNUM, OP.OP_ADD,
    OP.OP_SWAP, pushInt(2), OP.OP_LSHIFTNUM, OP.OP_ADD,
    OP.OP_SWAP, pushInt(3), OP.OP_LSHIFTNUM, OP.OP_ADD,
    OP.OP_FROMALTSTACK, ...subMulOps,
    OP.OP_FROMALTSTACK, OP.OP_FROMALTSTACK, OP.OP_FROMALTSTACK,
    OP.OP_FROMALTSTACK, OP.OP_FROMALTSTACK, OP.OP_FROMALTSTACK,
    // [rh(6), rm2(5), r2(4), rm1(3), r1(2), c6(1), c0(0)]
    pushInt(2), OP.OP_PICK, pushInt(4), OP.OP_PICK, OP.OP_ADD, pushInt(1), OP.OP_RSHIFTNUM,
    pushInt(3), OP.OP_ROLL, pushInt(4), OP.OP_ROLL, OP.OP_SUB, pushInt(1), OP.OP_RSHIFTNUM,
    pushInt(4), OP.OP_PICK, pushInt(6), OP.OP_PICK, OP.OP_ADD, pushInt(1), OP.OP_RSHIFTNUM,
    pushInt(5), OP.OP_ROLL, pushInt(6), OP.OP_ROLL, OP.OP_SUB, pushInt(2), OP.OP_RSHIFTNUM,
    pushInt(3), OP.OP_ROLL, pushInt(4), OP.OP_PICK, OP.OP_SUB, pushInt(5), OP.OP_PICK, OP.OP_SUB,
    pushInt(2), OP.OP_ROLL, pushInt(4), OP.OP_PICK, OP.OP_SUB, pushInt(5), OP.OP_PICK, pushInt(6), OP.OP_LSHIFTNUM, OP.OP_SUB, pushInt(2), OP.OP_RSHIFTNUM,
    OP.OP_OVER, OP.OP_SUB, pushInt(3), OP.OP_DIV,
    OP.OP_TUCK, OP.OP_SUB,
    pushInt(6), OP.OP_ROLL,
    pushInt(5), OP.OP_PICK, pushInt(6), OP.OP_LSHIFTNUM, OP.OP_SUB,
    pushInt(1), OP.OP_PICK, pushInt(4), OP.OP_LSHIFTNUM, OP.OP_SUB,
    pushInt(2), OP.OP_PICK, pushInt(2), OP.OP_LSHIFTNUM, OP.OP_SUB,
    pushInt(6), OP.OP_PICK, OP.OP_SUB,
    pushInt(1), OP.OP_RSHIFTNUM,
    pushInt(3), OP.OP_ROLL, pushInt(4), OP.OP_PICK, OP.OP_SUB, pushInt(3), OP.OP_DIV,
    pushInt(4), OP.OP_PICK, pushInt(4), OP.OP_LSHIFTNUM, pushInt(2), OP.OP_ROLL, OP.OP_SUB, pushInt(3), OP.OP_DIV,
    OP.OP_OVER, OP.OP_SUB, pushInt(3), OP.OP_DIV,
    OP.OP_TUCK, OP.OP_SUB, pushInt(5), OP.OP_DIV,
    pushInt(4), OP.OP_ROLL, pushInt(2), OP.OP_PICK, OP.OP_SUB, OP.OP_OVER, OP.OP_SUB,
    pushInt(chunkBits), OP.OP_LSHIFTNUM, pushInt(5), OP.OP_ROLL, OP.OP_ADD,
    pushInt(3), OP.OP_ROLL, pushInt(chunkBits * 2), OP.OP_LSHIFTNUM, OP.OP_ADD,
    pushInt(2), OP.OP_ROLL, pushInt(chunkBits * 3), OP.OP_LSHIFTNUM, OP.OP_ADD,
    pushInt(2), OP.OP_ROLL, pushInt(chunkBits * 4), OP.OP_LSHIFTNUM, OP.OP_ADD,
    OP.OP_SWAP, pushInt(chunkBits * 5), OP.OP_LSHIFTNUM, OP.OP_ADD,
    OP.OP_SWAP, pushInt(chunkBits * 6), OP.OP_LSHIFTNUM, OP.OP_ADD,
  ];
}

// Verify fixed Toom-4 -> Toom-3 first!
{
  const aBuf = crypto.randomBytes(2046), bBuf = crypto.randomBytes(2046);
  let A = 0n, B = 0n;
  for (let i = 0; i < 2046; i++) { A = (A << 8n) | BigInt(aBuf[i]); B = (B << 8n) | BigInt(bBuf[i]); }
  A = -A;
  const t3_171 = concat(...buildToom3Step(171 * 8, [OP.OP_MUL]));
  const rV = evalP2SH32([bigIntToVmNumber(A), bigIntToVmNumber(B)], concat(pushBytes(t3_171), pushInt(2), OP.OP_DEFINE, ...buildToom4StepFixed(512 * 8, [pushInt(2), OP.OP_INVOKE]), pushBytes(bigIntToVmNumber(A * B)), OP.OP_NUMEQUAL), { standard: true, padTo: 10000 });
  const rP = evalP2SH32([bigIntToVmNumber(A), bigIntToVmNumber(B)], concat(pushBytes(t3_171), pushInt(2), OP.OP_DEFINE, ...buildToom4StepFixed(512 * 8, [pushInt(2), OP.OP_INVOKE]), OP.OP_DROP, OP.OP_1), { standard: true, padTo: 10000 });
  console.log(`[VERIFIED Toom-4 -> Toom-3 (35 x 171 B)] Verify=${rV.ok ? 'PASS!!!' : 'FAIL: ' + rV.error} | code=${rP.redeemBytes} B | opCost=${rP.opCostNet.toLocaleString()} (${(rP.opCostNet / 8032800 * 100).toFixed(2)}%)`);
  if (!rV.ok) process.exit(1);
}

// ===== Fast Binary-Split Chunked Kronecker L2 Norm (K=16, 2-level split 2048 -> 4x512 -> 32x64, biased OR unsigned!) =====
function buildFastNorm16Fn(bias) {
  const K = 16, chunkBytes = 64;
  const maskByte0 = new Uint8Array(chunkBytes);
  for (let i = 0; i < K; i++) maskByte0[i * 4] = 0xff;
  const biasOnes = BigInt(bias) * onesBigInt(K, 4);
  const biasLoBuf = new Uint8Array((K - 1) * 4);
  for (let i = 0; i < K - 1; i++) biasLoBuf[i * 4 + 3] = 0x80;
  const biasLo = blobToUInt(biasLoBuf);

  // Process a 512 B sub-blob (8 chunks of 64 B) with pre-pushed [mask0, (biasOnes, biasLo if bias>0), acc, sub512]
  // Actually: split 2048 -> 4 x 512 onto altstack, loop 4 times x 8 chunks (cuts OP_SPLIT pushed bytes by 4x: 24k saved per poly!)
  const chunkStep = bias > 0
    ? concat(
        OP.OP_DUP, pushInt(5), OP.OP_PICK, OP.OP_AND, OP.OP_REVERSEBYTES, ...toPosNum,
        OP.OP_OVER, pushInt(8), OP.OP_LSHIFTBIN, pushInt(6), OP.OP_PICK, OP.OP_AND, OP.OP_REVERSEBYTES, ...toPosNum,
        pushInt(8), OP.OP_LSHIFTNUM, OP.OP_ADD, pushInt(24), OP.OP_RSHIFTNUM,
        pushInt(4), OP.OP_PICK, OP.OP_SUB,
        OP.OP_SWAP, ...toPosNum, pushInt(4), OP.OP_PICK, OP.OP_SUB,
        OP.OP_MUL,
        pushInt(2), OP.OP_PICK, OP.OP_ADD,
        pushInt(32 * (K - 1)), OP.OP_RSHIFTNUM,
        OP.OP_DUP, pushInt(32), OP.OP_RSHIFTNUM, pushInt(32), OP.OP_LSHIFTNUM, OP.OP_SUB,
        OP.OP_ADD
      )
    : concat(
        // UNSIGNED mag_4B (all coeffs >= 0, max <= 2047): ZERO biasOnes, ZERO biasLo, ZERO negative borrows!!
        // Stack: [mask0(2), acc(1), chunk(0)]
        OP.OP_DUP, pushInt(3), OP.OP_PICK, OP.OP_AND, OP.OP_REVERSEBYTES, ...toPosNum,
        OP.OP_OVER, pushInt(8), OP.OP_LSHIFTBIN, pushInt(4), OP.OP_PICK, OP.OP_AND, OP.OP_REVERSEBYTES, ...toPosNum,
        pushInt(8), OP.OP_LSHIFTNUM, OP.OP_ADD, pushInt(24), OP.OP_RSHIFTNUM, // [mask0, acc, chunk, rev]
        OP.OP_SWAP, ...toPosNum, OP.OP_MUL, // [mask0, acc, P]
        pushInt(32 * (K - 1)), OP.OP_RSHIFTNUM, // [mask0, acc, X]
        OP.OP_DUP, pushInt(32), OP.OP_RSHIFTNUM, pushInt(32), OP.OP_LSHIFTNUM, OP.OP_SUB, // [mask0, acc, S]
        OP.OP_ADD
      );

  const subLoop = concat(
    OP.OP_BEGIN,
      pushInt(64), OP.OP_SPLIT, OP.OP_TOALTSTACK,
      chunkStep,
      OP.OP_FROMALTSTACK, OP.OP_SIZE, OP.OP_NOT,
    OP.OP_UNTIL,
    OP.OP_DROP
  );

  const subId = bias > 0 ? 21 : 22;
  const subDef = concat(pushBytes(subLoop), pushInt(subId), OP.OP_DEFINE);
  if (bias > 0) {
    return {
      subDef,
      fnBody: concat(
        pushInt(1024), OP.OP_SPLIT, pushInt(512), OP.OP_SPLIT, OP.OP_TOALTSTACK, OP.OP_TOALTSTACK,
        pushInt(512), OP.OP_SPLIT, OP.OP_TOALTSTACK, OP.OP_TOALTSTACK,
        pushBytes(maskByte0), pushBytes(bigIntToVmNumber(biasOnes)), pushBytes(bigIntToVmNumber(biasLo)), pushInt(0),
        OP.OP_FROMALTSTACK, pushInt(subId), OP.OP_INVOKE,
        OP.OP_FROMALTSTACK, pushInt(subId), OP.OP_INVOKE,
        OP.OP_FROMALTSTACK, pushInt(subId), OP.OP_INVOKE,
        OP.OP_FROMALTSTACK, pushInt(subId), OP.OP_INVOKE,
        OP.OP_TOALTSTACK, OP.OP_2DROP, OP.OP_DROP, OP.OP_FROMALTSTACK
      ),
    };
  } else {
    return {
      subDef,
      fnBody: concat(
        pushInt(1024), OP.OP_SPLIT, pushInt(512), OP.OP_SPLIT, OP.OP_TOALTSTACK, OP.OP_TOALTSTACK,
        pushInt(512), OP.OP_SPLIT, OP.OP_TOALTSTACK, OP.OP_TOALTSTACK,
        pushBytes(maskByte0), pushInt(0),
        OP.OP_FROMALTSTACK, pushInt(subId), OP.OP_INVOKE,
        OP.OP_FROMALTSTACK, pushInt(subId), OP.OP_INVOKE,
        OP.OP_FROMALTSTACK, pushInt(subId), OP.OP_INVOKE,
        OP.OP_FROMALTSTACK, pushInt(subId), OP.OP_INVOKE,
        OP.OP_NIP
      ),
    };
  }
}

// ===== ULTRA-FAST 11-OP/COEFF REVERSE-GROUP SENTINEL-BIT GOLOMB-RICE =====
// Process 8 coeffs (16 bytes) at a time with ZERO per-coeff TOALT/FROMALT and only 11 ops/coeff!
// Input: [acc, rem32_or_64] -> splits 16 B -> OP_REVERSEBYTES -> 15 x (1 OP_SPLIT) -> 16 OP_ROLL -> 8 x 11-op coeffs!
function emitGrCoeff11() {
  // Stack: [..., w, l, acc] -> [..., acc']
  return [
    pushInt(8), OP.OP_LSHIFTNUM,
    OP.OP_SWAP, pushBytes(Uint8Array.of(0)), OP.OP_CAT, OP.OP_BIN2NUM, OP.OP_ADD,
    OP.OP_SWAP, OP.OP_BIN2NUM, OP.OP_LSHIFTNUM, OP.OP_1ADD,
  ];
}
function buildSentinelGrChunk64FastFn() {
  // Input: [chunk64 (32 coeffs = 2 groups of 16 coeffs)] -> [accWithSentinel]
  // Note: unroll the 2nd group via a tiny helper fn 23 (grp32 -> processes 16 coeffs) so ZERO inner loop & small bytecode!
  const grp16 = concat(
    OP.OP_REVERSEBYTES,
    ...Array(31).fill([pushInt(1), OP.OP_SPLIT]).flat(),
    pushInt(32), OP.OP_ROLL,
    ...Array(16).fill(emitGrCoeff11()).flat()
  );
  return {
    grpDef: concat(pushBytes(grp16), pushInt(23), OP.OP_DEFINE),
    // Input: [chunk64 (32 coeffs = 2 x 32 B groups)] -> [accWithSentinel]
    fnBody: concat(
      pushInt(1), OP.OP_SWAP, // [acc=1, rem64]
      pushInt(32), OP.OP_SPLIT, OP.OP_TOALTSTACK, pushInt(23), OP.OP_INVOKE,
      OP.OP_FROMALTSTACK, pushInt(23), OP.OP_INVOKE
    ),
  };
}

// ===== Precomputed-Mask SWAR 2B->4B! =====
// Pre-push the 8 masks M_256..M_2 ONCE on stack (bottom -> top: M_256, M_128, M_64, M_32, M_16, M_8, M_4, M_2),
// then expand ALL needed 1024 B items in a batch right after pushing those 8 masks, then drop the 8 masks!
// Depth of M_b relative to top X (when X is directly on top of the 8 masks):
//   M_256 is depth 8, M_128 is depth 7, ..., M_2 is depth 1!
function emitPushSwarMasks() {
  const ops = [];
  for (const b of [256, 128, 64, 32, 16, 8, 4, 2]) ops.push(emitMaskQuarter2048(b));
  return concat(...ops);
}
function buildSwar2to4UsingMasksFn() {
  // Assumes stack is [..., M_256(8), M_128(7), M_64(6), M_32(5), M_16(4), M_8(3), M_4(2), M_2(1), X_1024(0)]
  // Wait: if we have `k` other items between the 8 masks and X, easier: stash X on top of masks right away!
  const ops = [
    pushInt(512), OP.OP_SPLIT,
    pushInt(0), pushInt(512), OP.OP_NUM2BIN,
    OP.OP_TUCK, OP.OP_CAT, OP.OP_CAT, OP.OP_CAT,
  ];
  const bs = [256, 128, 64, 32, 16, 8, 4, 2];
  for (let i = 0; i < bs.length; i++) {
    const b = bs[i];
    const maskDepth = 8 - i; // when X is at depth 0, after OP_DUP X is depth 1, mask is depth maskDepth+1!
    ops.push(
      OP.OP_DUP, pushInt(maskDepth + 1), OP.OP_PICK, OP.OP_AND,
      OP.OP_TUCK, OP.OP_XOR,
      pushInt(8 * b), OP.OP_RSHIFTBIN, OP.OP_OR
    );
  }
  return concat(...ops);
}

// ===== COMPLETE ULTRA-OPTIMIZED END-TO-END FIPS 206 FN-DSA-512 VERIFIER =====
function runFinalE2E(vec, opts = {}) {
  const { withGolombRice = false, useK4B = false, forceBlocks = null, label = '' } = opts;
  const vk = Buffer.from(vectors.pubkeyHex, 'hex');
  const hk = Buffer.from(vectors.hkHex, 'hex');
  const msg = Buffer.from(vectors.digestHex, 'hex');
  const sig = Buffer.from(vec.sigHex, 'hex');
  const nonce = sig.subarray(1, 41);
  const sigBody = sig.subarray(41);

  const h = mqpolyDecode512(vk);
  const s2 = compDecode512(sig);
  const hCentered = Int32Array.from(h, (v) => (v > 6144 ? v - Q : v));

  const numSqueeze = forceBlocks ?? vec.blocks; // 8, 9, or 10 squeeze blocks
  const P = numSqueeze + 1; // 9, 10, or 11 Keccak perms
  const htpIn = Buffer.concat([nonce, hk, Buffer.from([0x00, 0x00]), msg]);

  const sIn = [], sOut = [];
  {
    const st0 = new Uint8Array(200);
    st0.set(htpIn.subarray(0, 136), 0);
    sIn.push(st0);
    const out0 = keccakF1600Ref(st0);
    sOut.push(out0);
    const st1 = out0.slice();
    st1[0] ^= htpIn[136]; st1[1] ^= htpIn[137]; st1[2] ^= 0x1f; st1[135] ^= 0x80;
    let cur = st1;
    for (let k = 1; k < P; k++) {
      sIn.push(cur.slice());
      const out = keccakF1600Ref(cur);
      sOut.push(out);
      cur = out;
    }
  }
  const shakeStream = concat(...sOut.slice(1).map((st) => st.subarray(0, 136)));
  const opensslCheck = crypto.createHash('shake256', { outputLength: numSqueeze * 136 }).update(htpIn).digest();
  if (Buffer.compare(Buffer.from(shakeStream), opensslCheck) !== 0) throw new Error('SHAKE-256 mismatch!');

  const wAcc = new Int32Array(N);
  const rejDeltas = [];
  let prevRej = 0, accIdx = 0;
  for (let j = 0; j < numSqueeze * 68 && accIdx < N; j++) {
    const w = (shakeStream[2 * j] << 8) | shakeStream[2 * j + 1];
    if (w >= 61445) { rejDeltas.push(j - prevRej); prevRej = j + 1; }
    else wAcc[accIdx++] = w;
  }
  const rejDeltasBytes = Uint8Array.from(rejDeltas);

  const rExact = new Array(N).fill(0n);
  for (let i = 0; i < N; i++)
    for (let j = 0; j < N; j++) {
      const prod = BigInt(hCentered[i]) * BigInt(s2[j]);
      if (i + j < N) rExact[i + j] += prod;
      else rExact[i + j - N] -= prod;
    }
  const s1 = new Int32Array(N), K = new Int32Array(N);
  for (let i = 0; i < N; i++) {
    const diff = BigInt(wAcc[i]) - rExact[i];
    let mod = Number(((diff % BigInt(Q)) + BigInt(Q)) % BigInt(Q));
    if (mod > 6144) mod -= Q;
    s1[i] = mod;
    K[i] = Number((BigInt(mod) + rExact[i] - BigInt(wAcc[i])) / BigInt(Q));
  }
  let norm1 = 0, norm2 = 0;
  for (let i = 0; i < N; i++) { norm1 += s1[i] * s1[i]; norm2 += s2[i] * s2[i]; }

  // Split keccakMid into 5 ROW-CHUNKS (each 5 * midLenPerLane B) -> eliminates 50 splits on 1,600 B!
  const midLenPerLane = 8 * (P - 1);
  const midRows = [];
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

  const H_2B = packLanes(hCentered, 6144, 2);
  const H_hash = hash256(H_2B);
  // If useK4B=true, pack K as 18-bit biased 4-byte lanes (2,048 B, bias = 2^17 = 131,072 -> 100% worst-case complete!)
  const K_witness = useK4B ? packLanes(K, 131072, 4) : packLanes(K, 32768, 2);
  const s2_2B = packLanes(s2, 8192, 2);

  // For GR: 16 chunks of 32 coeffs (64 B chunks) -> 16 x 2B LE chunk bit lengths (`cBits32` = 32 B)!
  const s2_gr = new Uint8Array(1024);
  const cBitsArr16 = [];
  for (let ch = 0; ch < 16; ch++) {
    let cb = 0;
    for (let j = 0; j < 32; j++) {
      const i = ch * 32 + j, x = s2[i], sign = x < 0 ? 1 : 0, w = Math.abs(x), wh = (w >> 7) + 1;
      s2_gr[2 * i] = (sign << 7) | (w & 0x7f);
      s2_gr[2 * i + 1] = wh;
      cb += 8 + wh;
    }
    cBitsArr16.push(cb);
  }
  const cBitsEx32 = packLanes(cBitsArr16, 0, 2); // 32 bytes (16 x uint16 LE)

  const L = 8 * P;
  const s = [];
  // Define functions:
  // fn 10: swar2to4UsingMasks (expects 8 masks directly beneath X_1024!)
  // fn 11: norm16_biased (8192)
  // fn 12: t3_171 (for Toom-4 -> Toom-3!)
  // fn 13: sentinelGrChunk32 (if GR)
  // fn 18: norm16_unsigned (if GR - for mag_4B!)
  s.push(pushBytes(fnRepeat512Body), pushInt(9), OP.OP_DEFINE);
  s.push(pushBytes(buildSwar2to4UsingMasksFn()), pushInt(10), OP.OP_DEFINE);
  const normBiased = buildFastNorm16Fn(8192);
  s.push(normBiased.subDef, pushBytes(normBiased.fnBody), pushInt(11), OP.OP_DEFINE);
  s.push(pushBytes(concat(...buildToom3Step(171 * 8, [OP.OP_MUL]))), pushInt(12), OP.OP_DEFINE);
  if (withGolombRice) {
    const grObj = buildSentinelGrChunk64FastFn();
    s.push(grObj.grpDef, pushBytes(grObj.fnBody), pushInt(13), OP.OP_DEFINE);
    const normUnsigned = buildFastNorm16Fn(0);
    s.push(normUnsigned.subDef, pushBytes(normUnsigned.fnBody), pushInt(18), OP.OP_DEFINE);
  }

  // Witness stack (bottom -> top):
  //   Without GR: [msg, H_2B, K_witness, s2_2B, nonce, rejDeltas, midR0, midR1, midR2, midR3, midR4]
  //   With GR:    [msg, H_2B, K_witness, s2_gr, sigBody, cBitsEx32, nonce, rejDeltas, midR0, midR1, midR2, midR3, midR4]
  const depthH = withGolombRice ? 11 : 9;
  const depthMsg = withGolombRice ? 12 : 10;
  const depthNonce = 6; // below [midR0..4 (5), rejDeltas (1)]

  // Step 1: Verify H_2B commitment
  s.push(pushInt(depthH), OP.OP_PICK, OP.OP_HASH256, pushBytes(H_hash), OP.OP_EQUALVERIFY);

  // Step 2: Build S0_200B and zip with midR0..4 into 5 input rows R[0..4]
  s.push(
    pushInt(depthNonce), OP.OP_PICK, OP.OP_SIZE, pushInt(40), OP.OP_NUMEQUALVERIFY,
    pushBytes(hk), OP.OP_CAT,
    pushBytes(Uint8Array.of(0, 0)), OP.OP_CAT,
    pushInt(depthMsg + 1), OP.OP_PICK, OP.OP_SIZE, pushInt(32), OP.OP_NUMEQUALVERIFY,
    pushInt(30), OP.OP_SPLIT, OP.OP_DROP, OP.OP_CAT,
    pushInt(0), pushInt(64), OP.OP_NUM2BIN, OP.OP_CAT // S0_200B
  );

  // Zip 1 row (40B S0 chunk, 5*midLenPerLane midRow -> 5*L row):
  const fnZipRow = concat(
    // [s0_40, midRow] -> check midRow len == 5*midLenPerLane
    OP.OP_SIZE, pushInt(5 * midLenPerLane), OP.OP_NUMEQUALVERIFY,
    ...Array(5).fill([
      pushInt(midLenPerLane), OP.OP_SPLIT, OP.OP_TOALTSTACK,
      OP.OP_SWAP, pushInt(8), OP.OP_SPLIT, OP.OP_TOALTSTACK,
      OP.OP_REVERSEBYTES, OP.OP_SWAP, OP.OP_CAT, // lane_L
      OP.OP_FROMALTSTACK, OP.OP_FROMALTSTACK, OP.OP_ROT, OP.OP_TOALTSTACK, // stash lane_L on alt! Wait: keep s0Rest, midRest on main!
    ]).flat()
  );
  // Simpler fnZipRow:
  const fnZipRowClean = concat(
    // [s0_40, midRow] -> 5-iter loop (saves 80 B!)
    OP.OP_SIZE, pushInt(5 * midLenPerLane), OP.OP_NUMEQUALVERIFY,
    pushBytes(new Uint8Array(0)), OP.OP_TOALTSTACK,
    OP.OP_BEGIN,
      pushInt(midLenPerLane), OP.OP_SPLIT,
      OP.OP_ROT, pushInt(8), OP.OP_SPLIT, OP.OP_TOALTSTACK,
      OP.OP_REVERSEBYTES, pushInt(2), OP.OP_ROLL, OP.OP_CAT,
      OP.OP_FROMALTSTACK, OP.OP_FROMALTSTACK, OP.OP_ROT, OP.OP_CAT, OP.OP_TOALTSTACK,
      OP.OP_SWAP,
      OP.OP_SIZE, OP.OP_NOT,
    OP.OP_UNTIL,
    OP.OP_2DROP, OP.OP_FROMALTSTACK
  );
  s.push(pushBytes(fnZipRowClean), pushInt(14), OP.OP_DEFINE);

  // Stack: [..., midR0(5), midR1(4), midR2(3), midR3(2), midR4(1), S0_200B(0)]
  // Split S0_200B into 5 x 40B and zip with midR0..4 (keeping midR0..4 intact for chaining!)
  for (let y = 0; y < 5; y++) {
    if (y < 4) s.push(pushInt(40), OP.OP_SPLIT, OP.OP_TOALTSTACK); // alt: S0_rest
    // midR_y is at depth: (5 - y) + y (previous R_0..R_{y-1} pushed!) = 5!! ALWAYS DEPTH 5!!
    // Check y=0: [midR0(5)..midR4(1), s0_0(0)] -> depth 5!
    // Check y=1: [midR0(6)..midR4(2), R0(1), s0_1(0)] -> midR1 is depth 5!
    // ALWAYS DEPTH 5!!
    s.push(pushInt(5), OP.OP_PICK, pushInt(14), OP.OP_INVOKE);
    if (y < 4) s.push(OP.OP_FROMALTSTACK);
  }
  // Stack: [..., midR0..midR4, R0, R1, R2, R3, R4]

  // === ULTRA KECCAK-f[1600] ===
  s.push(buildUltraKeccak(P));
  // Stack: [..., midR0..midR4, OUT_R0..OUT_R4]
  // Move OUT_R4..OUT_R0 to altstack (top = OUT_R0), then move midR4..midR0 to altstack interleaved?
  // Better: roll midR0..midR4? Even easier: move OUT_R4..0 to alt, then pop OUT_R0..4 matched against midR0..4!
  // Actually: midR4 is right under OUT_R0! Process y = 4 DOWN TO 0? No, rateBlob wants lanes 0..16 in order!
  // Move OUT_R4..0 to alt (5 ops), move midR4..0 to main? No, just `OP_ROLL` midR0 (depth 4) for y=0..4 (only 5 rolls!).
  for (let i = 0; i < 5; i++) s.push(OP.OP_TOALTSTACK); // alt top->bot: OUT_R0..OUT_R4
  // Stack: [..., msg, ..., rejDeltas, midR0(4), midR1(3), midR2(2), midR3(1), midR4(0)]
  // Push rateBlob = "" under? No, push rateBlob on top!
  s.push(pushBytes(new Uint8Array(0))); // [..., midR0..midR4, rateBlob]

  // fn 15 (normal rate lane): [rateBlob, midRem, outLane] -> [rateBlob', midRem']
  const fnChainRate = concat(
    OP.OP_DUP, pushInt(midLenPerLane), OP.OP_SPLIT, OP.OP_DROP,
    pushInt(2), OP.OP_ROLL, pushInt(midLenPerLane), OP.OP_SPLIT, OP.OP_TOALTSTACK,
    OP.OP_EQUALVERIFY,
    pushInt(8), OP.OP_SPLIT, OP.OP_NIP, OP.OP_CAT,
    OP.OP_FROMALTSTACK
  );
  // fn 16 (cap lane): [midRem, outLane] -> [midRem']
  const fnChainCap = concat(
    pushInt(midLenPerLane), OP.OP_SPLIT, OP.OP_DROP,
    OP.OP_SWAP, pushInt(midLenPerLane), OP.OP_SPLIT, OP.OP_TOALTSTACK,
    OP.OP_EQUALVERIFY, OP.OP_FROMALTSTACK
  );
  s.push(pushBytes(fnChainRate), pushInt(15), OP.OP_DEFINE);
  s.push(pushBytes(fnChainCap), pushInt(16), OP.OP_DEFINE);

  for (let y = 0; y < 5; y++) {
    // Roll midR_y (currently at depth (5 - y)) to top!
    // Check y=0: [midR0(5), midR1(4), midR2(3), midR3(2), midR4(1), rateBlob(0)] -> roll 5!
    // Check y=1: [midR1(4), midR2(3), midR3(2), midR4(1), rateBlob(0)] -> roll 4!
    s.push(pushInt(5 - y), OP.OP_ROLL, OP.OP_FROMALTSTACK); // [..., rateBlob, midRy, OUT_Ry]
    for (let x = 0; x < 5; x++) {
      const idx = y * 5 + x;
      if (x < 4) s.push(pushInt(L), OP.OP_SPLIT, OP.OP_TOALTSTACK);
      if (idx === 0) {
        // Depth of msg right now:
        // Original depthMsg was with 5 midRs on stack; now 4 midRs remain + rateBlob + squeeze0 + xor = +2 net -> check!
        // Let's count exact items above msg after `OP_ROT OP_XOR`:
        // Original: [msg, H, K, s2(,sig,cb), nonce, rej, midR0..4] -> depthMsg = 12 (GR) or 10 (no GR)
        // Now:      [msg, H, K, s2(,sig,cb), nonce, rej, midR1..4 (4), rateBlob, squeeze0, xor8] -> 4 + 3 = 7 vs 5 -> depthMsg + 2!
        s.push(
          pushInt(8), OP.OP_SPLIT,
          OP.OP_DUP, pushInt(midLenPerLane - 8), OP.OP_SPLIT, OP.OP_DROP,
          pushInt(3), OP.OP_ROLL, pushInt(midLenPerLane), OP.OP_SPLIT, OP.OP_TOALTSTACK,
          pushInt(8), OP.OP_SPLIT, OP.OP_ROT, OP.OP_EQUALVERIFY,
          OP.OP_ROT, OP.OP_XOR,
          pushInt(depthMsg + 2), OP.OP_PICK, pushInt(30), OP.OP_SPLIT, OP.OP_NIP, OP.OP_REVERSEBYTES,
          pushBytes(Uint8Array.of(0, 0, 0, 0, 0, 0x1f)), OP.OP_SWAP, OP.OP_CAT,
          OP.OP_EQUALVERIFY, OP.OP_CAT, OP.OP_FROMALTSTACK
        );
      } else if (idx === 16) {
        s.push(
          pushInt(8), OP.OP_SPLIT,
          OP.OP_DUP, pushInt(midLenPerLane - 8), OP.OP_SPLIT, OP.OP_DROP,
          pushInt(3), OP.OP_ROLL, pushInt(midLenPerLane), OP.OP_SPLIT, OP.OP_TOALTSTACK,
          pushInt(8), OP.OP_SPLIT, OP.OP_ROT, OP.OP_EQUALVERIFY,
          OP.OP_ROT, OP.OP_XOR,
          pushBytes(Uint8Array.of(0x80, 0, 0, 0, 0, 0, 0, 0)),
          OP.OP_EQUALVERIFY, OP.OP_CAT, OP.OP_FROMALTSTACK
        );
      } else if (idx < 17) {
        s.push(pushInt(15), OP.OP_INVOKE);
      } else {
        s.push(pushInt(16), OP.OP_INVOKE);
      }
      if (x < 4) s.push(OP.OP_FROMALTSTACK);
    }
    s.push(OP.OP_DROP); // drop empty midRy
  }
  // Stack: [..., nonce, rejDeltas, rateBlob]

  // Step 4: Word-reverse rateBlob & transpose 17 x numSqueeze -> wordsLE
  const totalRateLanes = 17 * numSqueeze;
  s.push(
    pushBytes(Uint8Array.of(0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0)), ...emitRepeatN(totalRateLanes),
    OP.OP_2DUP, OP.OP_SWAP, pushInt(32), OP.OP_LSHIFTBIN, OP.OP_AND,
    OP.OP_ROT, pushInt(32), OP.OP_RSHIFTBIN, OP.OP_ROT, OP.OP_INVERT, OP.OP_AND, OP.OP_OR,
    pushBytes(Uint8Array.of(0xff, 0xff, 0, 0, 0xff, 0xff, 0, 0)), ...emitRepeatN(totalRateLanes),
    OP.OP_2DUP, OP.OP_SWAP, pushInt(16), OP.OP_LSHIFTBIN, OP.OP_AND,
    OP.OP_ROT, pushInt(16), OP.OP_RSHIFTBIN, OP.OP_ROT, OP.OP_INVERT, OP.OP_AND, OP.OP_OR
  );
  for (let i = 0; i < 16; i++) s.push(pushInt(midLenPerLane), OP.OP_SPLIT);
  s.push(pushBytes(new Uint8Array(0)), OP.OP_TOALTSTACK);
  const fnPeel17 = concat(
    pushBytes(new Uint8Array(0)), OP.OP_TOALTSTACK,
    ...Array(17).fill([
      pushInt(16), OP.OP_ROLL, pushInt(8), OP.OP_SPLIT, OP.OP_SWAP,
      OP.OP_FROMALTSTACK, OP.OP_SWAP, OP.OP_CAT, OP.OP_TOALTSTACK,
    ]).flat(),
    OP.OP_FROMALTSTACK, OP.OP_FROMALTSTACK, OP.OP_SWAP, OP.OP_CAT, OP.OP_TOALTSTACK
  );
  s.push(pushBytes(fnPeel17), pushInt(17), OP.OP_DEFINE);
  for (let b = 0; b < numSqueeze - 1; b++) s.push(pushInt(17), OP.OP_INVOKE);
  for (let i = 0; i < 16; i++) s.push(OP.OP_CAT);
  s.push(OP.OP_FROMALTSTACK, OP.OP_SWAP, OP.OP_CAT);

  // Step 5: SWAR HashToPoint -> produces W_acc_1024B!
  s.push(OP.OP_ROT, OP.OP_DROP); // drop nonce -> [..., rejDeltas, wordsLE]
  s.push(
    pushBytes(new Uint8Array(0)), OP.OP_ROT, OP.OP_ROT, OP.OP_SWAP,
    OP.OP_DUP, OP.OP_SIZE, OP.OP_NIP, OP.OP_0NOTEQUAL,
    OP.OP_IF,
      OP.OP_BEGIN,
        pushInt(1), OP.OP_SPLIT, OP.OP_TOALTSTACK,
        pushBytes(Uint8Array.of(0)), OP.OP_CAT, OP.OP_BIN2NUM, pushInt(1), OP.OP_LSHIFTNUM,
        OP.OP_SPLIT, OP.OP_ROT, OP.OP_ROT, OP.OP_CAT,
        OP.OP_SIZE, pushInt(1024), OP.OP_LESSTHAN, OP.OP_VERIFY,
        OP.OP_SWAP, pushInt(2), OP.OP_SPLIT,
        OP.OP_SWAP, pushBytes(Uint8Array.of(0)), OP.OP_CAT, OP.OP_BIN2NUM,
        pushInt(61445), OP.OP_GREATERTHANOREQUAL, OP.OP_VERIFY,
        OP.OP_FROMALTSTACK, OP.OP_SIZE, OP.OP_NOT,
      OP.OP_UNTIL,
    OP.OP_ENDIF,
    OP.OP_DROP,
    OP.OP_OVER, OP.OP_SIZE, OP.OP_NIP, pushInt(1024), OP.OP_SWAP, OP.OP_SUB,
    OP.OP_SPLIT, OP.OP_DROP, OP.OP_CAT // [..., W_acc_1024B]
  );

  // === BATCH ALL SWAR 2B->4B EXPANSIONS USING 8 PRECOMPUTED MASKS ONCE!! ===
  // Push the 8 masks ONCE (8 items on stack above current items)!
  s.push(emitPushSwarMasks());
  if (withGolombRice) {
    // Stack below 8 masks: [msg(6), H_2B(5), K_wit(4), s2_gr(3), sigBody(2), cBitsEx32(1), W_acc(0)]
    // With 8 masks on top: depths are +8 -> W_acc=8, cBits=9, sigBody=10, s2_gr=11, K_wit=12, H_2B=13
    s.push(
      pushInt(8), OP.OP_ROLL, pushInt(10), OP.OP_INVOKE, OP.OP_TOALTSTACK,  // W_4B -> alt (remaining: 8 masks + 6 items; s2_gr=10, K=11, H=12)
      pushInt(10), OP.OP_PICK, pushInt(10), OP.OP_INVOKE, OP.OP_TOALTSTACK, // g4B -> alt (s2_gr kept on stack!)
      pushInt(12), OP.OP_ROLL, pushInt(10), OP.OP_INVOKE, OP.OP_TOALTSTACK, // H_4B -> alt (K=11)
      ...(useK4B ? [] : [pushInt(11), OP.OP_ROLL, pushInt(10), OP.OP_INVOKE, OP.OP_TOALTSTACK]), // K_4B -> alt
      OP.OP_2DROP, OP.OP_2DROP, OP.OP_2DROP, OP.OP_2DROP, // drop 8 masks!
      ...(useK4B ? [] : [OP.OP_FROMALTSTACK]), // K_4B (or K_wit stays on stack)
      OP.OP_FROMALTSTACK, // H_4B
      OP.OP_FROMALTSTACK, // g4B
      OP.OP_FROMALTSTACK  // W_4B
      // Stack: if !useK4B: [msg, s2_gr, sigBody, cBitsEx32, K_4B, H_4B, g4B, W_4B]
    );
  } else {
    // Stack below 8 masks: [msg(4), H_2B(3), K_wit(2), s2_2B(1), W_acc(0)]
    // With 8 masks: W_acc=8, s2_2B=9, K_wit=10, H_2B=11
    s.push(
      pushInt(8), OP.OP_ROLL, pushInt(10), OP.OP_INVOKE, OP.OP_TOALTSTACK,  // W_4B -> alt (s2=8, K=9, H=10)
      pushInt(8), OP.OP_ROLL, pushInt(10), OP.OP_INVOKE, OP.OP_TOALTSTACK,  // s2_4B -> alt (K=8, H=9)
      pushInt(9), OP.OP_ROLL, pushInt(10), OP.OP_INVOKE, OP.OP_TOALTSTACK,  // H_4B -> alt (K=8)
      ...(useK4B ? [] : [pushInt(8), OP.OP_ROLL, pushInt(10), OP.OP_INVOKE, OP.OP_TOALTSTACK]), // K_4B -> alt
      OP.OP_2DROP, OP.OP_2DROP, OP.OP_2DROP, OP.OP_2DROP,
      ...(useK4B ? [] : [OP.OP_FROMALTSTACK]), // K_4B
      OP.OP_FROMALTSTACK, // H_4B
      OP.OP_FROMALTSTACK, // s2_4B
      OP.OP_FROMALTSTACK  // W_4B
      // Stack: [msg, (K_wit if useK4B), (K_4B if !useK4B), H_4B, s2_4B, W_4B]
      // Wait: if useK4B, K_4B is ALSO at the EXACT same position [msg, K_4B, H_4B, s2_4B, W_4B]!!
    );
  }

  // Verify W_4B < 61445 on every lane and stash W_num on altstack!
  s.push(
    OP.OP_DUP, ...toPosNum, emitRepeat512(Uint8Array.of(0xfb, 0x0f, 0, 0)), ...toPosNum, OP.OP_ADD,
    pushInt(2049), OP.OP_NUM2BIN, pushInt(2048), OP.OP_SPLIT, OP.OP_DROP,
    emitRepeat512(Uint8Array.of(0, 0, 0xff, 0xff)), OP.OP_AND,
    pushInt(0), pushInt(2048), OP.OP_NUM2BIN, OP.OP_EQUALVERIFY,
    ...toPosNum, OP.OP_TOALTSTACK // alt: W_num
  );

  // Step 6: Process s2 (+ Golomb-Rice if withGolombRice) & norm2!
  if (withGolombRice) {
    // Stack: [msg, s2_gr, sigBody, cBitsEx32, K_4B, H_4B, g4B] (note: if useK4B, K_4B is below s2_gr; we only test !useK4B for GR)
    // First derive S2_signed & unsigned mag_4B -> norm2 from g4B!
    s.push(
      OP.OP_DUP, emitRepeat512(Uint8Array.of(0xff, 0x1f, 0, 0)), OP.OP_AND, OP.OP_OVER, OP.OP_EQUALVERIFY,
      ...toPosNum, emitRepeat512(Uint8Array.of(0, 0x01, 0, 0)), ...toPosNum, OP.OP_SUB,
      pushInt(2049), OP.OP_NUM2BIN, pushInt(2048), OP.OP_SPLIT, OP.OP_DROP,
      OP.OP_DUP, emitRepeat512(Uint8Array.of(0xff, 0x0f, 0, 0)), OP.OP_AND, OP.OP_OVER, OP.OP_EQUALVERIFY,
      OP.OP_DUP, emitRepeat512(Uint8Array.of(0x7f, 0, 0, 0)), OP.OP_AND, ...toPosNum,
      OP.OP_OVER, pushInt(8), OP.OP_LSHIFTBIN, emitRepeat512(Uint8Array.of(0x0f, 0, 0, 0)), OP.OP_AND, ...toPosNum,
      pushInt(7), OP.OP_LSHIFTNUM, OP.OP_ADD,
      pushInt(2049), OP.OP_NUM2BIN, pushInt(2048), OP.OP_SPLIT, OP.OP_DROP, // [..., g4B_h, mag_4B]
      OP.OP_SWAP, emitRepeat512(Uint8Array.of(0x80, 0, 0, 0)), OP.OP_AND, ...toPosNum, pushInt(7), OP.OP_RSHIFTNUM,
      OP.OP_DUP, pushInt(2047), OP.OP_MUL, pushInt(2049), OP.OP_NUM2BIN, pushInt(2048), OP.OP_SPLIT, OP.OP_DROP,
      pushInt(2), OP.OP_PICK, OP.OP_AND, // [..., mag_4B, S_01, neg_4B]
      OP.OP_DUP, ...toPosNum, emitRepeat512(Uint8Array.of(0xff, 0x07, 0, 0)), ...toPosNum, OP.OP_ADD,
      pushInt(2049), OP.OP_NUM2BIN, pushInt(2048), OP.OP_SPLIT, OP.OP_DROP,
      emitRepeat512(Uint8Array.of(0x00, 0x08, 0, 0)), OP.OP_AND, ...toPosNum,
      pushInt(2), OP.OP_PICK, pushInt(11), OP.OP_LSHIFTNUM, OP.OP_NUMEQUALVERIFY,
      OP.OP_NIP, ...toPosNum, pushInt(1), OP.OP_LSHIFTNUM, // [..., mag_4B, 2*neg]
      OP.OP_OVER, ...toPosNum, OP.OP_SWAP, OP.OP_SUB, // [..., mag_4B, S2_signed]
      OP.OP_SWAP, pushInt(18), OP.OP_INVOKE, // UNSIGNED norm16(mag_4B)!! -> [msg, s2_gr, sigBody, cBitsEx32, K_4B, H_4B, S2_signed, norm2]
      OP.OP_TOALTSTACK, // alt: W_num, norm2
      // Now verify Sentinel-Bit Golomb-Rice with 32 x 32 B chunks (16 coeffs/chunk!)!
      // Roll s2_gr(5), sigBody(4), cBitsEx32(3) to top:
      // Stack: [msg(6), s2_gr(5), sigBody(4), cBitsEx32(3), K_4B(2), H_4B(1), S2_signed(0)]
      pushInt(4), OP.OP_ROLL, OP.OP_TOALTSTACK, // alt: W_num, norm2, sigBody
      pushInt(4), OP.OP_ROLL, // s2_gr
      pushInt(4), OP.OP_ROLL, // cBitsEx32 -> [msg, K_4B, H_4B, S2_signed, s2_gr, cBitsEx32]
      pushInt(0), pushInt(0), pushInt(3), OP.OP_ROLL, pushInt(3), OP.OP_ROLL, // [..., totAcc, totBits, rem1024, cBitsEx32]
      OP.OP_BEGIN,
        pushInt(2), OP.OP_SPLIT, OP.OP_TOALTSTACK, // alt: ..., cBitsNext
        pushBytes(Uint8Array.of(0)), OP.OP_CAT, OP.OP_BIN2NUM, OP.OP_TOALTSTACK, // alt: ..., cBitsNext, cb
        pushInt(64), OP.OP_SPLIT, OP.OP_TOALTSTACK, // [totAcc, totBits, chunk64], alt: ..., cBitsNext, cb, remNext
        pushInt(13), OP.OP_INVOKE, // [totAcc, totBits, cAccSent]
        OP.OP_FROMALTSTACK, OP.OP_FROMALTSTACK, OP.OP_SWAP, OP.OP_TOALTSTACK, // [totAcc, totBits, cAccSent, cb], alt: ..., cBitsNext, remNext
        OP.OP_2DUP, OP.OP_RSHIFTNUM, pushInt(1), OP.OP_NUMEQUALVERIFY,
        OP.OP_SWAP, pushInt(1), pushInt(2), OP.OP_PICK, OP.OP_LSHIFTNUM, OP.OP_SUB,
        pushInt(3), OP.OP_ROLL, pushInt(2), OP.OP_PICK, OP.OP_LSHIFTNUM, OP.OP_ADD,
        OP.OP_ROT, OP.OP_ROT, OP.OP_ADD,
        OP.OP_FROMALTSTACK, OP.OP_FROMALTSTACK, OP.OP_SIZE, OP.OP_NOT,
      OP.OP_UNTIL,
      OP.OP_2DROP, // [..., totAcc, totBits]
      pushInt(5000), OP.OP_SWAP, OP.OP_SUB,
      OP.OP_DUP, pushInt(0), OP.OP_GREATERTHANOREQUAL, OP.OP_VERIFY,
      OP.OP_LSHIFTNUM, pushInt(626), OP.OP_NUM2BIN, pushInt(625), OP.OP_SPLIT, OP.OP_DROP,
      OP.OP_REVERSEBYTES, OP.OP_FROMALTSTACK, OP.OP_EQUALVERIFY
      // Stack: [msg, K_4B, H_4B, S2_signed]; alt: [W_num, norm2]
    );
  } else {
    // Stack: [msg, K_4B, H_4B, s2_4B]; alt: [W_num]
    s.push(
      OP.OP_DUP, ...toPosNum, emitRepeat512(Uint8Array.of(0x01, 0x18, 0, 0)), ...toPosNum, OP.OP_SUB,
      pushInt(2049), OP.OP_NUM2BIN, pushInt(2048), OP.OP_SPLIT, OP.OP_DROP,
      OP.OP_DUP, emitRepeat512(Uint8Array.of(0xff, 0x0f, 0, 0)), OP.OP_AND, OP.OP_EQUALVERIFY,
      OP.OP_DUP, ...toPosNum, emitRepeat512(Uint8Array.of(0x00, 0x20, 0, 0)), ...toPosNum, OP.OP_SUB,
      OP.OP_SWAP, pushInt(11), OP.OP_INVOKE,
      OP.OP_TOALTSTACK // [msg, K_4B, H_4B, S2_signed]; alt: [W_num, norm2]
    );
  }

  // Step 7: Negacyclic Ring Verification via Toom-4 -> Toom-3 + Derive S1 + Check ||s1||^2 + ||s2||^2 <= BETA2!
  // Stack: [msg, K_4B, H_4B, S2_signed]; alt: [W_num, norm2]
  s.push(
    OP.OP_SWAP, ...toPosNum, emitRepeat512(Uint8Array.of(0x00, 0x18, 0, 0)), ...toPosNum, OP.OP_SUB, // H_signed
    ...buildToom4StepFixed(512 * 8, [pushInt(12), OP.OP_INVOKE]), // P = S2_signed * H_signed!
    emitRepeat512(Uint8Array.of(0, 0, 0, 0x80)), OP.OP_DUP, OP.OP_CAT, ...toPosNum, OP.OP_ADD,
    pushInt(4097), OP.OP_NUM2BIN, pushInt(2048), OP.OP_SPLIT,
    ...toPosNum, OP.OP_SWAP, ...toPosNum, OP.OP_SWAP, OP.OP_SUB, // [msg, K_4B, R]
    OP.OP_SWAP,
    ...(useK4B
      ? [
          // Verify K_4B is exact 2048 B and every lane in [0, 2^18 - 1] (100% worst-case complete!)
          OP.OP_DUP, emitRepeat512(Uint8Array.of(0xff, 0xff, 0x03, 0)), OP.OP_AND, OP.OP_OVER, OP.OP_EQUALVERIFY,
        ]
      : []),
    ...toPosNum, pushInt(Q), OP.OP_MUL, // [msg, R, 12289 * K_biased]
    OP.OP_FROMALTSTACK, OP.OP_FROMALTSTACK, OP.OP_SWAP, OP.OP_TOALTSTACK, // [msg, R, 12289*K_b, W_num], alt: norm2
    OP.OP_ADD, OP.OP_SWAP, OP.OP_SUB,
    // Subtract bias_adj: if useK4B (bias=131072): 12289*131072 - 8192 = 1,610,735,616 = 0x6001E000
    //                    else      (bias=32768):  12289*32768  - 8192 =   402,677,760 = 0x18006000
    emitRepeat512(useK4B ? Uint8Array.of(0x00, 0xe0, 0x01, 0x60) : Uint8Array.of(0x00, 0x60, 0x00, 0x18)),
    ...toPosNum, OP.OP_SUB,
    OP.OP_DUP, pushInt(0), OP.OP_GREATERTHANOREQUAL, OP.OP_VERIFY,
    pushInt(2049), OP.OP_NUM2BIN, pushInt(2048), OP.OP_SPLIT,
    pushBytes(Uint8Array.of(0)), OP.OP_EQUALVERIFY,
    OP.OP_DUP, emitRepeat512(Uint8Array.of(0xff, 0x3f, 0, 0)), OP.OP_AND, OP.OP_OVER, OP.OP_EQUALVERIFY,
    pushInt(11), OP.OP_INVOKE, // norm1
    OP.OP_FROMALTSTACK, OP.OP_ADD, // norm1 + norm2
    pushInt(BETA2), OP.OP_LESSTHANOREQUAL, OP.OP_NIP
  );

  const redeemScript = concat(...s);
  const witness = withGolombRice
    ? [msg, H_2B, K_witness, s2_gr, sigBody, cBitsEx32, nonce, rejDeltasBytes, ...midRows]
    : [msg, H_2B, K_witness, s2_2B, nonce, rejDeltasBytes, ...midRows];

  const resReal = evalP2SH32(witness, redeemScript, { standard: true, padTo: 0, uncapped: false });
  const resPad10k = evalP2SH32(witness, redeemScript, { standard: true, padTo: 10000, uncapped: false });
  const resUncapped = evalP2SH32(witness, redeemScript, { standard: true, padTo: 0, uncapped: true });

  console.log(`\n=====================================================================`);
  console.log(`[${label}]`);
  console.log(`  UnlockingBytecode: ${resReal.unlockingBytes.toLocaleString()} B / 10,000 B (Redeem: ${redeemScript.length.toLocaleString()} B, Witness: ${(resReal.unlockingBytes - redeemScript.length - 3).toLocaleString()} B)`);
  console.log(`  REAL BCH_2026_05 (ZERO PADDING!): ${resReal.ok ? 'PASS!!!' : 'FAIL: ' + resReal.error}`);
  console.log(`  REAL BCH_2026_05 (pad to 10KB):   ${resPad10k.ok ? 'PASS!!!' : 'FAIL: ' + resPad10k.error}`);
  console.log(`  Exact opCost:      ${resUncapped.opCostRaw.toLocaleString()} / ${resReal.maxOpCostActual.toLocaleString()} (unpadded) | / 8,032,800 (${((resUncapped.opCostRaw / 8032800) * 100).toFixed(2)}%)`);
  console.log(`  Breakdown:         ops=${resUncapped.metrics.evaluatedInstructionCount.toLocaleString()} | arith=${resUncapped.metrics.arithmeticCost.toLocaleString()} | pushed=${resUncapped.metrics.stackPushedBytes.toLocaleString()} | hashIters=${resUncapped.metrics.hashDigestIterations}`);

  const testPad = resReal.ok ? 0 : (resPad10k.ok ? 10000 : -1);
  if (testPad >= 0) {
    for (const [name, idx, bIdx] of [
      ['flip msg', 0, 15],
      ['flip H', 1, 100],
      ['flip K', 2, 50],
      ['flip s2', 3, 200],
      ['flip Keccak mid', witness.length - 1, 100],
      ...(withGolombRice ? [['flip 625B GR sig', 4, 300]] : []),
    ]) {
      const w2 = witness.map((x) => x.slice());
      w2[idx][bIdx] ^= 1;
      const r = evalP2SH32(w2, redeemScript, { standard: true, padTo: testPad });
      console.log(`  Tamper [${name.padEnd(16)}]: ${!r.ok ? 'REJECTED (PASS)' : 'BUG: ACCEPTED!'}`);
    }
  }
}

runFinalE2E(vectors.vec8, { withGolombRice: false, useK4B: true,  label: 'A1-ZERO-PAD: FIPS 206 FN-DSA-512 (8-blk, P=9, Uncompressed s2, K_4B 100%-complete)' });
runFinalE2E(vectors.vec9, { withGolombRice: false, useK4B: true,  label: 'A2-ZERO-PAD: FIPS 206 FN-DSA-512 (9-blk unmodified, P=10, Uncompressed s2, K_4B)' });
runFinalE2E(vectors.vec9, { withGolombRice: false, useK4B: true,  forceBlocks: 10, label: 'A3-ZERO-PAD: FIPS 206 FN-DSA-512 (10-blk 99.9999%+, P=11, Uncompressed s2, K_4B)' });
runFinalE2E(vectors.vec8, { withGolombRice: true,  useK4B: false, label: 'B1-OPT: FULL WIRE-COMPAT 666B FIPS 206 FN-DSA-512 (8-blk, P=9 + Golomb-Rice!)' });
runFinalE2E(vectors.vec9, { withGolombRice: true,  useK4B: false, label: 'B2-OPT: FULL WIRE-COMPAT 666B FIPS 206 FN-DSA-512 (9-blk unmodified, P=10 + GR!)' });
