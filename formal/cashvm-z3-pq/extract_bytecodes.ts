/**
 * Extract real compiled CashVM bytecodes directly from PQVault's TypeScript compilers
 * (`fndsa-script.ts` and `composite-script.ts`) for Z3 formal verification.
 *
 * Read-only consumer of `src/lib/...`; outputs JSON to stdout or file.
 */

import { hash256 } from "@bitauth/libauth";
import { sha256 } from "@noble/hashes/sha2.js";
import { writeFileSync } from "node:fs";
import { bytesToHex, hexToBytes } from "../../src/lib/crypto/bytes";
import { computeFndsa512KeyCommit, FNDSA512_VK_SIZE } from "../../src/lib/crypto/fndsa512-check";
import { buildHybridCompoundPubkey } from "../../src/lib/crypto/secp256k1-check";
import {
  buildFndsa512VerifyBody,
  getCanonicalFndsa512CdsBodyBytes,
} from "../../src/lib/vault/fndsa-script";
import {
  buildHybridPrefix,
  buildHybridVerifierBody,
  buildLmsVerifyBody,
  compileUniversalVault,
  getCanonicalHybridEscapeBuilderBytes,
  getCanonicalHybridSlhdsaCdsBodyBytes,
  getCanonicalHybridVerifierBodyBytes,
  getCanonicalLmsCdsBodyBytes,
  HYBRID_ESCAPE_BUILDER_SHA256,
  HYBRID_PREFIX_SHA256,
  HYBRID_SLHDSA_CDS_BODY_SHA256,
  HYBRID_VERIFIER_BODY_SHA256,
  type VaultSpec,
} from "../../src/lib/vault/composite-script";

// Deterministic valid test public keys (never secret; for bytecode compilation only)
// secp256k1 generator G (compressed 33B) and 2*G (compressed 33B)
const SECP_PK_1 = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const SECP_PK_2 = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
// 32B SLH-DSA-128s pubkeys (main + Q-Day escape)
const SLH_PK_1 = "11".repeat(32);
const SLH_PK_2 = "22".repeat(32);
const ESC_SLH_PK_HASH = bytesToHex(hash256(hexToBytes(SLH_PK_2)));
// 48B LMS-M32-H5 pubkey (16B I || 32B root)
const LMS32_PK_1 = "aa".repeat(16) + "bb".repeat(32);
const LMS32_PK_2 = "cc".repeat(16) + "dd".repeat(32);
// 40B LMS-M24-H5 pubkey (16B I || 24B root)
const LMS24_PK_1 = "ee".repeat(16) + "ff".repeat(24);

// Valid 897-byte FIPS 206 FN-DSA-512 verifying key (header 0x09 + 512 * 14-bit coeffs < 12289)
function makeDeterministicValidFndsaVk(): Uint8Array {
  const vk = new Uint8Array(FNDSA512_VK_SIZE);
  vk[0] = 0x09;
  let acc = 0;
  let accLen = 0;
  let pos = 1;
  for (let i = 0; i < 512; i++) {
    // Deterministic values spanning [0, 12288]
    const coeff = (i * 47 + 1234) % 12289;
    acc = (acc << 14) | coeff;
    accLen += 14;
    while (accLen >= 8) {
      accLen -= 8;
      vk[pos++] = (acc >>> accLen) & 0xff;
    }
  }
  if (accLen > 0) {
    vk[pos++] = (acc << (8 - accLen)) & 0xff;
  }
  return vk;
}

const fndsaVk = makeDeterministicValidFndsaVk();
const fndsaVkHex = bytesToHex(fndsaVk);
const fndsaCommit = computeFndsa512KeyCommit(fndsaVk);
const shrincsCompoundPk66 = buildHybridCompoundPubkey(
  hexToBytes(SECP_PK_1),
  hexToBytes(SLH_PK_1)
);

const specs: Record<string, VaultSpec> = {
  "fndsa-pure": {
    profile: "fndsa-pure",
    legs: [{ kind: "fndsa-512", pubkeyHex: fndsaVkHex }],
  },
  "fndsa-hybrid": {
    profile: "fndsa-hybrid",
    legs: [
      { kind: "secp256k1", pubkeyHex: SECP_PK_1 },
      { kind: "fndsa-512", pubkeyHex: fndsaVkHex },
    ],
  },
  "lms-pure": {
    profile: "lms-pure",
    legs: [{ kind: "lms-m32-h5", pubkeyHex: LMS32_PK_1 }],
  },
  "lms-hybrid": {
    profile: "lms-hybrid",
    legs: [
      { kind: "secp256k1", pubkeyHex: SECP_PK_1 },
      { kind: "lms-m32-h5", pubkeyHex: LMS32_PK_1 },
    ],
  },
  "shrincs-dual": {
    profile: "shrincs-dual",
    legs: [
      { kind: "secp256k1", pubkeyHex: SECP_PK_1 },
      { kind: "lms-m32-h5", pubkeyHex: LMS32_PK_1 },
      { kind: "slhdsa-128s", pubkeyHex: SLH_PK_1 },
    ],
  },
  hybrid: {
    profile: "hybrid",
    legs: [
      { kind: "secp256k1", pubkeyHex: SECP_PK_1 },
      { kind: "slhdsa-128s", pubkeyHex: SLH_PK_1 },
    ],
    escapePqKind: "slhdsa-128s",
    escapePkHashHex: ESC_SLH_PK_HASH,
    lockingType: "p2sh32",
  },
  "hybrid-p2sh20": {
    profile: "hybrid",
    legs: [
      { kind: "secp256k1", pubkeyHex: SECP_PK_1 },
      { kind: "slhdsa-128s", pubkeyHex: SLH_PK_1 },
    ],
    escapePqKind: "slhdsa-128s",
    escapePkHashHex: ESC_SLH_PK_HASH,
    lockingType: "p2sh20",
  },
  "hybrid-escape-lms-slh": {
    profile: "hybrid-escape",
    legs: [
      { kind: "secp256k1", pubkeyHex: SECP_PK_1 },
      { kind: "lms-m32-h5", pubkeyHex: LMS32_PK_1 },
    ],
    escapePqKind: "slhdsa-128s",
    escapePkHashHex: ESC_SLH_PK_HASH,
    lockingType: "p2sh32",
  },
  "hybrid-escape-fndsa-slh": {
    profile: "hybrid-escape",
    legs: [
      { kind: "secp256k1", pubkeyHex: SECP_PK_1 },
      { kind: "fndsa-512", pubkeyHex: fndsaVkHex },
    ],
    escapePqKind: "slhdsa-128s",
    escapePkHashHex: ESC_SLH_PK_HASH,
    lockingType: "p2sh32",
  },
  "composite-2secp-fndsa": {
    profile: "composite",
    legs: [
      { kind: "secp256k1", pubkeyHex: SECP_PK_1 },
      { kind: "secp256k1", pubkeyHex: SECP_PK_2 },
      { kind: "fndsa-512", pubkeyHex: fndsaVkHex },
    ],
  },
  "composite-secp-lms32-lms24": {
    profile: "composite",
    legs: [
      { kind: "secp256k1", pubkeyHex: SECP_PK_1 },
      { kind: "lms-m32-h5", pubkeyHex: LMS32_PK_1 },
      { kind: "lms-m24-h5", pubkeyHex: LMS24_PK_1 },
    ],
  },
  "composite-2lms32-pure": {
    profile: "composite",
    legs: [
      { kind: "lms-m32-h5", pubkeyHex: LMS32_PK_1 },
      { kind: "lms-m32-h5", pubkeyHex: LMS32_PK_2 },
    ],
  },
  "composite-2secp-slh": {
    profile: "composite",
    legs: [
      { kind: "secp256k1", pubkeyHex: SECP_PK_1 },
      { kind: "secp256k1", pubkeyHex: SECP_PK_2 },
      { kind: "slhdsa-128s", pubkeyHex: SLH_PK_1 },
    ],
  },
};

const contracts: Record<string, unknown> = {};
for (const [name, spec] of Object.entries(specs)) {
  const compiled = compileUniversalVault(spec);
  contracts[name] = {
    profile: compiled.profile,
    lockingType: compiled.lockingType,
    redeemScriptHex: compiled.redeemScriptHex,
    redeemScriptBytes: compiled.redeemScript.length,
    redeemHash32Hex: compiled.redeemHash32Hex,
    redeemHash20Hex: compiled.redeemHash20Hex ?? null,
    lockingScriptHex: compiled.lockingScriptHex,
    usesCsCds: compiled.usesCsCds,
    expectedScriptSigBytes: compiled.expectedScriptSigBytes,
    fallbackScriptSigBytes: compiled.fallbackScriptSigBytes ?? null,
    inputFillerBytes: compiled.inputFillerBytes ?? null,
    fallbackFillerBytes: compiled.fallbackFillerBytes ?? null,
    lmsLegs: compiled.lmsLegs,
    branchFlagPushIndex: compiled.branchFlagPushIndex ?? null,
  };
}

const fndsaVerifyBody = buildFndsa512VerifyBody(fndsaCommit.hk64, fndsaCommit.h2bHash32).toBytes();
const lms32VerifyBody = buildLmsVerifyBody("lms-m32-h5").toBytes();
const lms24VerifyBody = buildLmsVerifyBody("lms-m24-h5").toBytes();
const hybridPrefix = buildHybridPrefix().toBytes();
const slhdsaCdsBody = getCanonicalHybridSlhdsaCdsBodyBytes();
const lms32CdsBody = getCanonicalLmsCdsBodyBytes("lms-m32-h5");
const lms24CdsBody = getCanonicalLmsCdsBodyBytes("lms-m24-h5");
const fndsaCdsBody = getCanonicalFndsa512CdsBodyBytes();
const escapeBuilder = getCanonicalHybridEscapeBuilderBytes();
const canonicalVerifierBody = getCanonicalHybridVerifierBodyBytes();
const canonicalVerifierBodySha256 = bytesToHex(sha256(canonicalVerifierBody));
const rebuiltVerifierBody = buildHybridVerifierBody().toBytes();

const out = {
  testKeys: {
    secpPk1: SECP_PK_1,
    secpPk2: SECP_PK_2,
    slhPk1: SLH_PK_1,
    slhPk2: SLH_PK_2,
    escSlhPkHash: ESC_SLH_PK_HASH,
    shrincsCompoundPk66: bytesToHex(shrincsCompoundPk66),
    lms32Pk1: LMS32_PK_1,
    lms32Pk2: LMS32_PK_2,
    lms24Pk1: LMS24_PK_1,
    fndsaHk64: bytesToHex(fndsaCommit.hk64),
    fndsaH2bHash32: bytesToHex(fndsaCommit.h2bHash32),
  },
  components: {
    fndsaVerifyBodyHex: bytesToHex(fndsaVerifyBody),
    fndsaVerifyBodyBytes: fndsaVerifyBody.length,
    lms32VerifyBodyHex: bytesToHex(lms32VerifyBody),
    lms32VerifyBodyBytes: lms32VerifyBody.length,
    lms24VerifyBodyHex: bytesToHex(lms24VerifyBody),
    lms24VerifyBodyBytes: lms24VerifyBody.length,
    hybridPrefixHex: bytesToHex(hybridPrefix),
    hybridPrefixBytes: hybridPrefix.length,
    hybridPrefixSha256: bytesToHex(sha256(hybridPrefix)),
    expectedHybridPrefixSha256: HYBRID_PREFIX_SHA256,
    slhdsaCdsBodyHex: bytesToHex(slhdsaCdsBody),
    slhdsaCdsBodyBytes: slhdsaCdsBody.length,
    slhdsaCdsBodySha256: bytesToHex(sha256(slhdsaCdsBody)),
    expectedSlhdsaCdsBodySha256: HYBRID_SLHDSA_CDS_BODY_SHA256,
    lms32CdsBodyHex: bytesToHex(lms32CdsBody),
    lms32CdsBodyBytes: lms32CdsBody.length,
    lms32CdsBodySha256: bytesToHex(sha256(lms32CdsBody)),
    lms24CdsBodyHex: bytesToHex(lms24CdsBody),
    lms24CdsBodyBytes: lms24CdsBody.length,
    lms24CdsBodySha256: bytesToHex(sha256(lms24CdsBody)),
    fndsaCdsBodyHex: bytesToHex(fndsaCdsBody),
    fndsaCdsBodyBytes: fndsaCdsBody.length,
    fndsaCdsBodySha256: bytesToHex(sha256(fndsaCdsBody)),
    escapeBuilderHex: bytesToHex(escapeBuilder),
    escapeBuilderBytes: escapeBuilder.length,
    escapeBuilderSha256: bytesToHex(sha256(escapeBuilder)),
    expectedEscapeBuilderSha256: HYBRID_ESCAPE_BUILDER_SHA256,
    canonicalVerifierBodyHex: bytesToHex(canonicalVerifierBody),
    canonicalVerifierBodyBytes: canonicalVerifierBody.length,
    canonicalVerifierBodySha256,
    expectedCanonicalVerifierBodySha256: HYBRID_VERIFIER_BODY_SHA256,
    rebuiltMatchesCanonical: bytesToHex(rebuiltVerifierBody) === bytesToHex(canonicalVerifierBody),
  },
  contracts,
};

const outPath = process.argv[2];
const json = JSON.stringify(out, null, 2);
if (outPath) {
  writeFileSync(outPath, json, "utf8");
  console.log(`Extracted ${Object.keys(contracts).length} contracts + 10 components -> ${outPath}`);
} else {
  process.stdout.write(json);
}
