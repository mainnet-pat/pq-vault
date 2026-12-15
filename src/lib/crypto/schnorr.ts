/**
 * Bitcoin Cash Schnorr (May 2019 specification) keygen, signing, verification, and
 * CHIP-2026-06 compound signature encoding backed by `@bitauth/libauth`'s `secp256k1`.
 *
 * Worker / test module ONLY - do not import from main-thread UI components so
 * `secp256k1.wasm` stays out of the `/` page bundle.
 */

import { secp256k1 } from "@bitauth/libauth";
import { SLHDSA_SIG_SIZE } from "./slhdsa128s";
import {
  HYBRID_COMPOUND_SIG_SIZE,
  SCHNORR_SIG_SIZE,
  SECP256K1_PRIVKEY_SIZE,
  SECP256K1_PUBKEY_SIZE,
} from "./secp256k1-check";

export function secp256k1ValidatePrivkey(privKey32: Uint8Array): boolean {
  return privKey32.length === SECP256K1_PRIVKEY_SIZE && secp256k1.validatePrivateKey(privKey32);
}

export function secp256k1DerivePubkey33(privKey32: Uint8Array): Uint8Array {
  if (!secp256k1ValidatePrivkey(privKey32)) {
    throw new Error("Invalid 32-byte secp256k1 private key");
  }
  const pub = secp256k1.derivePublicKeyCompressed(privKey32);
  if (typeof pub === "string") {
    throw new Error(`secp256k1 pubkey derivation failed: ${pub}`);
  }
  return pub;
}

/**
 * Produce a 64-byte deterministic BCH Schnorr signature (RFC 6979 with "Schnorr+SHA256  ")
 * over a 32-byte BCH sighash digest.
 */
export function bchSchnorrSign(privKey32: Uint8Array, digest32: Uint8Array): Uint8Array {
  if (!secp256k1ValidatePrivkey(privKey32)) {
    throw new Error("Invalid 32-byte secp256k1 private key");
  }
  if (digest32.length !== 32) {
    throw new Error(`digest32 must be 32 bytes, got ${digest32.length}`);
  }
  const sig = secp256k1.signMessageHashSchnorr(privKey32, digest32);
  if (typeof sig === "string" || sig.length !== SCHNORR_SIG_SIZE) {
    throw new Error(`BCH Schnorr signing failed: ${typeof sig === "string" ? sig : "invalid length"}`);
  }
  return sig;
}

export function bchSchnorrVerify(
  pubkey33: Uint8Array,
  sig64: Uint8Array,
  digest32: Uint8Array
): boolean {
  if (
    pubkey33.length !== SECP256K1_PUBKEY_SIZE ||
    sig64.length !== SCHNORR_SIG_SIZE ||
    digest32.length !== 32
  ) {
    return false;
  }
  return secp256k1.verifySignatureSchnorr(sig64, pubkey33, digest32);
}

/**
 * Encode a Schnorr-only CHIP-2026-06 compound signature (7,922 bytes):
 *   0x40 (minimal frame len = 64) || schnorrSig (64B) || slhdsaSig (7,856B) || sighashType (1B)
 *
 * Supports all standard BCH FORKID sighash flags (0x41 SIGHASH_ALL|FORKID, 0x61 SIGHASH_ALL|UTXOS|FORKID, etc.).
 */
export function encodeHybridSchnorrCompoundSig(
  schnorrSig64: Uint8Array,
  slhdsaSig7856: Uint8Array,
  sighashType = 0x61
): Uint8Array {
  if (schnorrSig64.length !== SCHNORR_SIG_SIZE) {
    throw new Error(`Expected ${SCHNORR_SIG_SIZE}-byte BCH Schnorr signature, got ${schnorrSig64.length}`);
  }
  if (slhdsaSig7856.length !== SLHDSA_SIG_SIZE) {
    throw new Error(`Expected ${SLHDSA_SIG_SIZE}-byte SLH-DSA signature, got ${slhdsaSig7856.length}`);
  }
  if ((sighashType & 0x40) === 0 || sighashType < 0 || sighashType > 0xff) {
    throw new Error(`Invalid BCH FORKID sighashType: 0x${sighashType.toString(16)}`);
  }
  const out = new Uint8Array(HYBRID_COMPOUND_SIG_SIZE);
  out[0] = SCHNORR_SIG_SIZE; // 0x40
  out.set(schnorrSig64, 1);
  out.set(slhdsaSig7856, 1 + SCHNORR_SIG_SIZE);
  out[HYBRID_COMPOUND_SIG_SIZE - 1] = sighashType;
  return out;
}

/**
 * Encode a scheme-agnostic CHIP-2026-06 hybrid compound signature for ANY PQ scheme:
 *   0x40 || schnorrSig (64B) || pqSig (>= 1B) || sighashType (1B)
 */
export function encodeUniversalHybridCompoundSig(
  schnorrSig64: Uint8Array,
  pqSig: Uint8Array,
  sighashType = 0x61
): Uint8Array {
  if (schnorrSig64.length !== SCHNORR_SIG_SIZE) {
    throw new Error(`Expected ${SCHNORR_SIG_SIZE}-byte BCH Schnorr signature, got ${schnorrSig64.length}`);
  }
  if (pqSig.length === 0) {
    throw new Error("PQ signature component inside hybrid compound signature must be non-empty");
  }
  if ((sighashType & 0x40) === 0 || sighashType < 0 || sighashType > 0xff) {
    throw new Error(`Invalid BCH FORKID sighashType: 0x${sighashType.toString(16)}`);
  }
  const out = new Uint8Array(1 + SCHNORR_SIG_SIZE + pqSig.length + 1);
  out[0] = SCHNORR_SIG_SIZE; // 0x40
  out.set(schnorrSig64, 1);
  out.set(pqSig, 1 + SCHNORR_SIG_SIZE);
  out[out.length - 1] = sighashType;
  return out;
}

/**
 * Encode a v7 zero-OP_CHECKSIG hybrid CheckDataSig compound signature (no trailing ht byte):
 *   0x40 || secpCdsSig (64B) || pqSig (>= 1B)  (7,921 B for SLH-DSA-128s)
 */
export function encodeV7HybridCdsCompoundSig(
  schnorrSig64: Uint8Array,
  pqSig: Uint8Array
): Uint8Array {
  if (schnorrSig64.length !== SCHNORR_SIG_SIZE) {
    throw new Error(`Expected ${SCHNORR_SIG_SIZE}-byte BCH Schnorr signature, got ${schnorrSig64.length}`);
  }
  if (pqSig.length === 0) {
    throw new Error("PQ signature component inside v7 hybrid CDS signature must be non-empty");
  }
  const out = new Uint8Array(1 + SCHNORR_SIG_SIZE + pqSig.length);
  out[0] = SCHNORR_SIG_SIZE; // 0x40
  out.set(schnorrSig64, 1);
  out.set(pqSig, 1 + SCHNORR_SIG_SIZE);
  return out;
}
