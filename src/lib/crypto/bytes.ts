/**
 * Byte manipulation, Bitcoin CompactUint (VarInt), and minimal framing utilities
 * backed by pure-JS `@bitauth/libauth` format codecs (zero WASM on main thread).
 */

import {
  OpcodesBch,
  bigIntToBinUint64LE,
  bigIntToCompactUint,
  binToBigIntUint64LE,
  binToHex,
  binToNumberUint32LE,
  flattenBinArray,
  generateRandomBytesUnchecked,
  hexToBin,
  isHex,
  numberToBinUint16LE,
  numberToBinUint32LE,
  readCompactUintMinimal,
  utf8ToBin,
} from "@bitauth/libauth";

export const OP_PUSHDATA1 = OpcodesBch.OP_PUSHDATA_1;
export const OP_PUSHDATA2 = OpcodesBch.OP_PUSHDATA_2;

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, "");
  if (!isHex(clean)) {
    throw new Error(`Invalid hex string (length ${clean.length})`);
  }
  return hexToBin(clean);
}

export const bytesToHex: (bytes: Uint8Array) => string = binToHex;

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  return flattenBinArray(arrays);
}

export function reverseBytes(bytes: Uint8Array): Uint8Array {
  return bytes.slice().reverse();
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export const utf8ToBytes: (str: string) => Uint8Array = utf8ToBin;

export function writeUint32LE(value: number): Uint8Array {
  return numberToBinUint32LE(value >>> 0);
}

export function writeUint64LE(value: bigint): Uint8Array {
  if (value < 0n || value > 0xffffffffffffffffn) {
    throw new Error(`uint64 out of range: ${value}`);
  }
  return bigIntToBinUint64LE(value);
}

export function readUint32LE(bytes: Uint8Array, offset: number): number {
  return binToNumberUint32LE(bytes.subarray(offset, offset + 4));
}

export function readUint64LE(bytes: Uint8Array, offset: number): bigint {
  return binToBigIntUint64LE(bytes.subarray(offset, offset + 8));
}

export function varIntLength(n: number): number {
  return bigIntToCompactUint(BigInt(n)).length;
}

export function encodeVarInt(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0) {
    throw new Error(`Invalid varint: ${n}`);
  }
  return bigIntToCompactUint(BigInt(n));
}

export function decodeVarInt(bytes: Uint8Array, offset: number): { value: number; nextOffset: number } {
  const read = readCompactUintMinimal({ bin: bytes, index: offset });
  if (typeof read === "string") {
    throw new Error(read);
  }
  if (read.result > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error("Varint out of safe range");
  }
  return { value: Number(read.result), nextOffset: read.position.index };
}

/**
 * Wire length of a minimally framed component (minimal Bitcoin Script push for non-empty data).
 */
export function framedSize(length: number): number {
  if (!Number.isInteger(length) || length < 1 || length > 65535) {
    throw new Error(`Framed component length out of range (1..65535): ${length}`);
  }
  if (length <= 0x4b) return 1 + length;
  if (length <= 0xff) return 2 + length;
  return 3 + length;
}

/**
 * Minimal Bitcoin Script pushdata framing:
 * - 1..75 B:    <len:u8> || X
 * - 76..255 B:  0x4c <len:u8> || X
 * - 256..65535: 0x4d <len:le16> || X
 */
export function frameComponent(data: Uint8Array): Uint8Array {
  const len = data.length;
  if (len === 0 || len > 65535) {
    throw new Error(`Framed component length must be 1..65535, got ${len}`);
  }
  if (len <= 0x4b) {
    return flattenBinArray([Uint8Array.of(len), data]);
  }
  if (len <= 0xff) {
    return flattenBinArray([Uint8Array.of(OP_PUSHDATA1, len), data]);
  }
  return flattenBinArray([Uint8Array.of(OP_PUSHDATA2), numberToBinUint16LE(len), data]);
}

/**
 * Parse one strictly minimally-encoded framed component.
 */
export function readFramedComponent(
  buf: Uint8Array,
  offset = 0
): { data: Uint8Array; nextOffset: number } {
  if (offset >= buf.length) {
    throw new Error("Unexpected end of buffer reading framed component");
  }
  const op = buf[offset];
  let pc = offset + 1;
  let len: number;
  if (op >= 1 && op < OP_PUSHDATA1) {
    len = op;
  } else if (op === OP_PUSHDATA1) {
    if (pc >= buf.length) throw new Error("Truncated OP_PUSHDATA1 length");
    len = buf[pc++];
    if (len <= 0x4b) throw new Error("Non-minimal OP_PUSHDATA1 framing");
  } else if (op === OP_PUSHDATA2) {
    if (pc + 2 > buf.length) throw new Error("Truncated OP_PUSHDATA2 length");
    len = buf[pc] | (buf[pc + 1] << 8);
    pc += 2;
    if (len <= 0xff) throw new Error("Non-minimal OP_PUSHDATA2 framing");
  } else {
    throw new Error(`Invalid framing opcode 0x${op.toString(16).padStart(2, "0")}`);
  }
  if (pc + len > buf.length) {
    throw new Error("Truncated framed component payload");
  }
  return {
    data: buf.slice(pc, pc + len),
    nextOffset: pc + len,
  };
}

export function randomBytes(length: number): Uint8Array {
  return generateRandomBytesUnchecked(length, globalThis.crypto);
}
