/**
 * Secp256k1 compressed public key & CHIP-2026-06 compound public key validator
 * backed by `@bitauth/libauth`'s `secp256k1` and `isValidCompressedPublicKeyEncoding`.
 */

import {
  isValidCompressedPublicKeyEncoding,
  secp256k1,
} from "@bitauth/libauth";
import { SLHDSA_PUBKEY_SIZE, SLHDSA_TYPE_BYTE } from "./slhdsa128s";

export const SECP256K1_PRIVKEY_SIZE = 32;
export const SECP256K1_PUBKEY_SIZE = 33;
export const SCHNORR_SIG_SIZE = 64;
export const HYBRID_PUBKEY_SIZE = 66; // 33B secp256k1 || 0x08 || 32B SLH-DSA-128s
export const HYBRID_COMPOUND_SIG_SIZE = 7922; // 0x40 || 64B Schnorr || 7856B SLH-DSA || ht(1B)

/**
 * Verify that `pk` is a valid 33-byte SEC1 compressed secp256k1 curve point
 * using `@bitauth/libauth`'s `isValidCompressedPublicKeyEncoding` and `secp256k1.validatePublicKey`.
 */
export function isValidSecp256k1CompressedPubkey(pk: Uint8Array): boolean {
  return isValidCompressedPublicKeyEncoding(pk) && secp256k1.validatePublicKey(pk);
}

/**
 * Assemble a 66-byte CHIP-2026-06 compound public key:
 *   compressed secp256k1 (33B) || dispatch byte 0x08 (1B) || SLH-DSA-SHA2-128s (32B)
 */
export function buildHybridCompoundPubkey(
  secp256k1Pubkey33: Uint8Array,
  slhdsaPubkey32: Uint8Array
): Uint8Array {
  if (!isValidSecp256k1CompressedPubkey(secp256k1Pubkey33)) {
    throw new Error("Invalid 33-byte compressed secp256k1 public key");
  }
  if (slhdsaPubkey32.length !== SLHDSA_PUBKEY_SIZE) {
    throw new Error(
      `Expected ${SLHDSA_PUBKEY_SIZE}-byte SLH-DSA-SHA2-128s public key, got ${slhdsaPubkey32.length} bytes`
    );
  }
  const out = new Uint8Array(HYBRID_PUBKEY_SIZE);
  out.set(secp256k1Pubkey33, 0);
  out[33] = SLHDSA_TYPE_BYTE;
  out.set(slhdsaPubkey32, 34);
  return out;
}

/**
 * Parse & validate a 66-byte CHIP-2026-06 compound public key.
 */
export function parseHybridCompoundPubkey(compoundPubkey66: Uint8Array): {
  secp256k1Pubkey33: Uint8Array;
  slhdsaPubkey32: Uint8Array;
} {
  if (compoundPubkey66.length !== HYBRID_PUBKEY_SIZE) {
    throw new Error(
      `Expected ${HYBRID_PUBKEY_SIZE}-byte CHIP-2026-06 compound public key, got ${compoundPubkey66.length} bytes`
    );
  }
  const secp256k1Pubkey33 = compoundPubkey66.slice(0, SECP256K1_PUBKEY_SIZE);
  if (!isValidSecp256k1CompressedPubkey(secp256k1Pubkey33)) {
    throw new Error("Compound public key contains an invalid compressed secp256k1 point");
  }
  if (compoundPubkey66[33] !== SLHDSA_TYPE_BYTE) {
    throw new Error(
      `Unsupported compound public key dispatch byte 0x${compoundPubkey66[33].toString(16).padStart(2, "0")} (expected 0x08 for SLH-DSA-SHA2-128s)`
    );
  }
  const slhdsaPubkey32 = compoundPubkey66.slice(34, HYBRID_PUBKEY_SIZE);
  return { secp256k1Pubkey33, slhdsaPubkey32 };
}
