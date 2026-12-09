/**
 * Worker / test module for NIST FIPS 206 FN-DSA-512 (Falcon-512) keygen, signing,
 * and verification backed by Thomas Pornin's audited constant-time C99 implementation
 * compiled to a freestanding 99 KB WebAssembly32 binary (`vendor/fndsa/build-wasm.sh`).
 *
 * Do NOT import from main-thread UI components - use `fndsa512-check.ts` on the main thread.
 */

import { base64ToBin } from "@bitauth/libauth";
import { FNDSA512_WASM_BASE64 } from "./fndsa512-wasm-bytes";
import {
  FNDSA512_SIG_SIZE,
  FNDSA512_SK_SIZE,
  FNDSA512_VK_SIZE,
} from "./fndsa512-check";
import { randomBytes } from "./bytes";

interface Fndsa512WasmExports {
  memory: WebAssembly.Memory;
  fndsa512_buf_seed(): number;
  fndsa512_buf_sk(): number;
  fndsa512_buf_vk(): number;
  fndsa512_buf_msg(): number;
  fndsa512_buf_sig(): number;
  fndsa512_keygen(seedLen: number): number;
  fndsa512_sign(msgLen: number, seedLen: number): number;
  fndsa512_verify(msgLen: number): number;
  fndsa512_derive_vk(): number;
  fndsa512_zeroize(): void;
}

let cachedExports: Fndsa512WasmExports | null = null;

function getWasm(): Fndsa512WasmExports {
  if (!cachedExports) {
    const bytes = base64ToBin(FNDSA512_WASM_BASE64);
    const mod = new WebAssembly.Module(bytes as Uint8Array<ArrayBuffer>);
    const inst = new WebAssembly.Instance(mod, {});
    cachedExports = inst.exports as unknown as Fndsa512WasmExports;
  }
  return cachedExports;
}

export interface Fndsa512Keypair {
  secretKey: Uint8Array; // 1,281 bytes
  publicKey: Uint8Array; // 897 bytes
}

/** Deterministically generate a FIPS 206 FN-DSA-512 keypair from a 32-64 byte seed. */
export function fndsa512KeygenSeeded(seed: Uint8Array): Fndsa512Keypair {
  if (seed.length < 32 || seed.length > 64) {
    throw new Error(`FN-DSA-512 keygen seed must be 32..64 bytes, got ${seed.length}`);
  }
  const wasm = getWasm();
  try {
    const mem = new Uint8Array(wasm.memory.buffer);
    const seedPtr = wasm.fndsa512_buf_seed();
    const skPtr = wasm.fndsa512_buf_sk();
    const vkPtr = wasm.fndsa512_buf_vk();

    mem.set(seed, seedPtr);
    const ok = wasm.fndsa512_keygen(seed.length);
    if (ok !== 1) {
      throw new Error("FN-DSA-512 keygen failed");
    }
    const secretKey = mem.slice(skPtr, skPtr + FNDSA512_SK_SIZE);
    const publicKey = mem.slice(vkPtr, vkPtr + FNDSA512_VK_SIZE);
    return { secretKey, publicKey };
  } finally {
    wasm.fndsa512_zeroize();
  }
}

/** Validate a 1,281-byte FN-DSA-512 signing key and derive its 897-byte verifying key. */
export function fndsa512DerivePublicKey(secretKey: Uint8Array): Uint8Array {
  if (secretKey.length !== FNDSA512_SK_SIZE) {
    throw new Error(`Expected ${FNDSA512_SK_SIZE}-byte FN-DSA-512 secret key, got ${secretKey.length}`);
  }
  const wasm = getWasm();
  try {
    const mem = new Uint8Array(wasm.memory.buffer);
    const skPtr = wasm.fndsa512_buf_sk();
    const vkPtr = wasm.fndsa512_buf_vk();
    mem.set(secretKey, skPtr);
    const ok = wasm.fndsa512_derive_vk();
    if (ok !== 1) {
      throw new Error("Invalid FN-DSA-512 signing key (could not decode or invert polynomial f)");
    }
    return mem.slice(vkPtr, vkPtr + FNDSA512_VK_SIZE);
  } finally {
    wasm.fndsa512_zeroize();
  }
}

/**
 * Sign a 32-byte message (FIPS 206 raw mode, `ctx = ""`) with FN-DSA-512.
 * Uses fresh 48-byte CSPRNG seed unless `signSeed` (40..64 bytes) is supplied explicitly.
 */
export function fndsa512Sign(
  secretKey: Uint8Array,
  msg32: Uint8Array,
  signSeed?: Uint8Array
): Uint8Array {
  if (secretKey.length !== FNDSA512_SK_SIZE) {
    throw new Error(`Expected ${FNDSA512_SK_SIZE}-byte FN-DSA-512 secret key, got ${secretKey.length}`);
  }
  if (msg32.length !== 32) {
    throw new Error(`FN-DSA-512 message must be 32 bytes, got ${msg32.length}`);
  }
  const generatedSeed = signSeed === undefined ? randomBytes(48) : null;
  const seed = generatedSeed ?? signSeed!;
  if (seed.length < 40 || seed.length > 64) {
    generatedSeed?.fill(0);
    throw new Error(`FN-DSA-512 signing seed must be 40..64 bytes, got ${seed.length}`);
  }
  const wasm = getWasm();
  try {
    const mem = new Uint8Array(wasm.memory.buffer);
    const skPtr = wasm.fndsa512_buf_sk();
    const msgPtr = wasm.fndsa512_buf_msg();
    const seedPtr = wasm.fndsa512_buf_seed();
    const sigPtr = wasm.fndsa512_buf_sig();

    mem.set(secretKey, skPtr);
    mem.set(msg32, msgPtr);
    mem.set(seed, seedPtr);
    const sigLen = wasm.fndsa512_sign(msg32.length, seed.length);
    if (sigLen !== FNDSA512_SIG_SIZE) {
      throw new Error(`FN-DSA-512 signing failed (returned ${sigLen})`);
    }
    return mem.slice(sigPtr, sigPtr + FNDSA512_SIG_SIZE);
  } finally {
    wasm.fndsa512_zeroize();
    generatedSeed?.fill(0);
  }
}

/** Verify a 666-byte FIPS 206 FN-DSA-512 signature over a 32-byte message (raw mode, `ctx = ""`). */
export function fndsa512Verify(
  publicKey: Uint8Array,
  sig666: Uint8Array,
  msg32: Uint8Array
): boolean {
  if (
    publicKey.length !== FNDSA512_VK_SIZE ||
    sig666.length !== FNDSA512_SIG_SIZE ||
    msg32.length !== 32
  ) {
    return false;
  }
  const wasm = getWasm();
  try {
    const mem = new Uint8Array(wasm.memory.buffer);
    const vkPtr = wasm.fndsa512_buf_vk();
    const sigPtr = wasm.fndsa512_buf_sig();
    const msgPtr = wasm.fndsa512_buf_msg();

    mem.set(publicKey, vkPtr);
    mem.set(sig666, sigPtr);
    mem.set(msg32, msgPtr);
    return wasm.fndsa512_verify(msg32.length) === 1;
  } finally {
    wasm.fndsa512_zeroize();
  }
}

/** Zero all internal WASM scratch & key buffers. */
export function fndsa512Zeroize(): void {
  if (cachedExports) {
    cachedExports.fndsa512_zeroize();
  }
}
