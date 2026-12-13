import { existsSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  type Output,
  type TransactionBch,
  decodeTransactionBch,
  deriveHdPath,
  deriveHdPrivateNodeFromSeed,
  deriveHdPublicNode,
  generateSigningSerializationBch,
  sha256,
  utf8ToBin,
  walletTemplateToCompilerBch,
} from "@bitauth/libauth";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "../crypto/bytes";
import {
  buildBlankHybridEscapeBitauthTemplate,
  buildHybridBitauthTemplate,
  buildHybridEscapeBitauthTemplate,
  buildV4RouterABitauthTemplate,
  buildV4RouterBBitauthTemplate,
  buildV4RouterCBitauthTemplate,
  buildVaultBitauthTemplate,
} from "../vault/bitauth-template";
import { decodeAddress } from "../bch/cashaddr";
import { slhdsaKeygenSeeded, slhdsaSign } from "../crypto/slhdsa128s";
import {
  bchSchnorrSign,
  encodeHybridSchnorrCompoundSig,
  secp256k1DerivePubkey33,
} from "../crypto/schnorr";
import {
  LMS_PARAMS,
  extractLmsLeafIndexFromSig,
  lmsKeygenSeeded,
  lmsSign,
  lmsVerify,
} from "../crypto/lms";
import {
  fndsa512DerivePublicKey,
  fndsa512KeygenSeeded,
  fndsa512Sign,
  fndsa512Verify,
} from "../crypto/fndsa512";
import { buildFndsa512WitnessPushes } from "../vault/fndsa-script";
import {
  HYBRID_ESCAPE_BLANK_REDEEM_BYTES,
  HYBRID_ESCAPE_BUILDER_BYTES,
  HYBRID_ESCAPE_BUILDER_SHA256,
  HYBRID_ESCAPE_FILLER_BYTES,
  HYBRID_ESCAPE_HYBRID_SCRIPTSIG_BYTES,
  HYBRID_ESCAPE_REDEEM_BYTES,
  HYBRID_ESCAPE_SCRIPTSIG_BYTES,
  HYBRID_PREAMBLE_HEX,
  HYBRID_P2SH20_PREAMBLE_HEX,
  HYBRID_PREFIX_BYTES,
  HYBRID_PREFIX_SHA256,
  HYBRID_SLHDSA_CDS_BODY_BYTES,
  HYBRID_SLHDSA_CDS_BODY_SHA256,
  HYBRID_SLHDSA_CDS_CORE_BYTES,
  HYBRID_SLHDSA_CDS_CORE_SHA256,
  HYBRID_SLHDSA_INIT_BYTES,
  HYBRID_SLHDSA_INIT_SHA256,
  HYBRID_VERIFIER_BODY_BYTES,
  HYBRID_VERIFIER_BODY_SHA256,
  type PqLegKind,
  V4_A_ESCAPE_SCRIPTSIG_BYTES,
  V4_A_HYBRID_AGG_SCRIPTSIG_BYTES,
  V4_B_CLASSICAL_SCRIPTSIG_BYTES,
  V4_B_ESCAPE_SCRIPTSIG_BYTES,
  V4_C_CS_CDS_AGG_SCRIPTSIG_BYTES,
  V4_C_CS_CDS_SINGLE_SCRIPTSIG_BYTES,
  V4_C_ESCAPE_SCRIPTSIG_BYTES,
  V4_CS_CDS_TAIL_BYTES,
  V4_CS_CDS_TAIL_SHA256,
  V4_FOLLOWER_SCRIPTSIG_BYTES,
  V4_HYBRID_CDS_PREFIX_BYTES,
  V4_HYBRID_CDS_PREFIX_SHA256,
  V4_ROUTER_A_BYTES,
  V4_ROUTER_B_BYTES,
  V4_ROUTER_C_BYTES,
  V4_S16_FLUSH_BYTES,
  V4_S16_FLUSH_SHA256,
  V4_SHELL_BYTES,
  V4_SHELL_PREFIX_HEX,
  V4_SHELL_SUFFIX_HEX,
  V4_TOK_IN_PREFIX_BYTES,
  V4_TOK_IN_PREFIX_SHA256,
  V4_TOK_OUT_PREFIX_BYTES,
  V4_TOK_OUT_PREFIX_SHA256,
  V4_TX_BUILDER_BYTES,
  V4_TX_BUILDER_SHA256,
  V4_VERIFIER_BODY_BYTES,
  V4_VERIFIER_BODY_SHA256,
  type VaultSpec,
  buildHybridEscapeBuilder,
  buildHybridPrefix,
  buildHybridSlhdsaCdsBody,
  buildHybridSlhdsaCdsCore,
  buildHybridSlhdsaInit,
  buildHybridVerifierBody,
  buildP2sh32ScriptSig,
  buildUniversalCompoundPubkey,
  buildV4CsCdsTail,
  buildV4HybridCdsPrefix,
  buildV4RouterAForSpec,
  buildV4RouterBForSpec,
  buildV4RouterCForSpec,
  buildV4S16Flush,
  buildV4TokInPrefix,
  buildV4TokOutPrefix,
  buildV4TxBuilder,
  buildV4VerifierBody,
  compileUniversalVault,
  computeUniversalEscapePkHash32,
  estimateComposition,
  estimateHybridEscape,
  extractHybridEscapePkHashFromRedeem,
  getCanonicalHybridEscapeBuilderBytes,
  getCanonicalHybridSlhdsaCdsBodyBytes,
  getCanonicalHybridVerifierBodyBytes,
  getCanonicalPqCdsBodyBytes,
} from "../vault/composite-script";
import { encodeScriptNum } from "../vault/opcodes";
import {
  PQ_HD_COMPOSITE_FLAG,
  PQ_HD_HYBRID_LEGS,
  PQ_HD_PURPOSE,
  PQ_HD_SCHEMES,
  assertHardenedOnlyPqPath,
  computeCompositeSchemeId,
  computeHybridEscapeSchemeId,
  formatCanonicalHybridEscapePolicy,
  formatPqHardenedPath,
  formatPqMigrationKeyPath,
  parseCanonicalHybridEscapePolicy,
  schemeIdForVaultProfile,
} from "../vault/hd-pq";
import {
  createWatchOnlyVault,
  formatHybridWatchOnlyHex,
} from "../vault/public";
import { scanLmsMaxQFromDecodedInputs } from "../vault/lms-state";
import {
  decryptVaultBackup,
  deriveBip39Seed64FromMnemonic,
  deriveDeterministicVault,
  encryptVaultBackup,
} from "../vault/derivation";
import { buildAndSignVaultSpend } from "../vault/transactions";
import { evaluateInputWithLibauth } from "../vault/vm";

function detBytes(tag: string, len: number): Uint8Array {
  const out = new Uint8Array(len);
  let ctr = 0;
  let off = 0;
  while (off < len) {
    const h = sha256.hash(utf8ToBin(`${tag}:${ctr++}`));
    const take = Math.min(h.length, len - off);
    out.set(h.subarray(0, take), off);
    off += take;
  }
  return out;
}

function makeDummyTxForVault(
  lockingScript: Uint8Array,
  redeemScript: Uint8Array,
  sighashType = 0x61
): {
  tx: TransactionBch;
  sourceOutputs: Output[];
  mid32: Uint8Array;
  sighash32: Uint8Array;
} {
  const sourceOutputs: Output[] = [
    {
      valueSatoshis: 100_000n,
      lockingBytecode: lockingScript,
    },
  ];
  const tx: TransactionBch = {
    version: 2,
    locktime: 0,
    inputs: [
      {
        outpointTransactionHash: detBytes("prev-txid", 32),
        outpointIndex: 0,
        sequenceNumber: 0xffffffff,
        unlockingBytecode: new Uint8Array(0),
      },
    ],
    outputs: [
      {
        valueSatoshis: 85_000n,
        lockingBytecode: concatBytes(
          Uint8Array.of(0x76, 0xa9, 20),
          detBytes("dest-pkh", 20),
          Uint8Array.of(0x88, 0xac)
        ),
      },
    ],
  };
  const preimage = generateSigningSerializationBch(
    { inputIndex: 0, sourceOutputs, transaction: tx },
    { coveredBytecode: redeemScript, signingSerializationType: Uint8Array.of(sighashType) }
  );
  const mid32 = sha256.hash(preimage);
  const sighash32 = sha256.hash(mid32);
  return { tx, sourceOutputs, mid32, sighash32 };
}

function signFndsaFor8Blocks(sk: Uint8Array, vk: Uint8Array, msg32: Uint8Array) {
  for (let attempt = 1; attempt <= 64; attempt++) {
    const sig = fndsa512Sign(sk, msg32, detBytes(`fndsa-sign-${attempt}`, 48));
    expect(fndsa512Verify(vk, sig, msg32)).toBe(true);
    const wit = buildFndsa512WitnessPushes(vk, sig, msg32);
    if (wit) return { sig, wit, attempt };
  }
  throw new Error("Could not find 8-block FN-DSA-512 salt within 64 tries");
}

function signSlhUntilStdPass(
  sk: Uint8Array,
  msg32: Uint8Array,
  buildUnlock: (slhSig: Uint8Array) => Uint8Array,
  tx: TransactionBch,
  sourceOutputs: Output[]
) {
  for (let attempt = 1; attempt <= 12; attempt++) {
    const slhSig = slhdsaSign(sk, msg32, { addrnd: detBytes(`slh-rnd-${attempt}`, 16) });
    tx.inputs[0].unlockingBytecode = buildUnlock(slhSig);
    const metrics = evaluateInputWithLibauth(tx, sourceOutputs, 0);
    if (metrics.standardValid) return { slhSig, metrics, attempt };
    expect(metrics.consensusValid).toBe(true);
  }
  throw new Error("SLH-DSA did not pass standard limits within 12 attempts");
}

describe("PQVault Universal Multi-PQ & N-Way Composable BCH_2026_05 VM Suite", () => {
  const secpSk0 = detBytes("secp-sk-0", 32);
  const secpPk0 = secp256k1DerivePubkey33(secpSk0);
  const secpSk1 = detBytes("secp-sk-1", 32);
  const secpPk1 = secp256k1DerivePubkey33(secpSk1);

  const slhKp = slhdsaKeygenSeeded(detBytes("slh-seed-0", 48));
  const slhEscapeKp = slhdsaKeygenSeeded(detBytes("slh-escape-seed-0", 48));
  const lms32Kp0 = lmsKeygenSeeded(detBytes("lms32-seed-0", 48), "lms-m32-h5");
  const lms32Kp1 = lmsKeygenSeeded(detBytes("lms32-seed-1", 48), "lms-m32-h5");
  const lms32Kp2 = lmsKeygenSeeded(detBytes("lms32-seed-2", 48), "lms-m32-h5");
  const lms24Kps = Array.from({ length: 5 }, (_, i) =>
    lmsKeygenSeeded(detBytes(`lms24-seed-${i}`, 48), "lms-m24-h5")
  );
  const fndsaKp = fndsa512KeygenSeeded(detBytes("fndsa-seed-0", 48));

  it("validates freestanding FIPS 206 FN-DSA-512 WASM keygen, derive_vk, sign, verify, and tamper reject", () => {
    const derivedVk = fndsa512DerivePublicKey(fndsaKp.secretKey);
    expect(bytesToHex(derivedVk)).toBe(bytesToHex(fndsaKp.publicKey));
    const msg = detBytes("fndsa-unit-msg", 32);
    const sig = fndsa512Sign(fndsaKp.secretKey, msg, detBytes("fndsa-unit-seed", 48));
    expect(fndsa512Verify(fndsaKp.publicKey, sig, msg)).toBe(true);
    const badMsg = msg.slice();
    badMsg[0] ^= 1;
    expect(fndsa512Verify(fndsaKp.publicKey, sig, badMsg)).toBe(false);
  });

  it("validates RFC 8554 / SP 800-208 LMS-M32-H5 & LMS-M24-H5 sign, verify, and leaf-index extraction", () => {
    const msg = detBytes("lms-unit-msg", 32);
    const sig32 = lmsSign(lms32Kp0, 7, msg);
    expect(sig32.length).toBe(LMS_PARAMS["lms-m32-h5"].sigBytes);
    expect(lmsVerify(lms32Kp0.publicKey, sig32, msg, "lms-m32-h5")).toBe(true);
    expect(extractLmsLeafIndexFromSig(sig32, "lms-m32-h5")).toBe(7);

    const sig24 = lmsSign(lms24Kps[0], 19, msg);
    expect(sig24.length).toBe(LMS_PARAMS["lms-m24-h5"].sigBytes);
    expect(lmsVerify(lms24Kps[0].publicKey, sig24, msg, "lms-m24-h5")).toBe(true);
    expect(extractLmsLeafIndexFromSig(sig24, "lms-m24-h5")).toBe(19);
  });

  it("rejects non-escape hybrid and verifies Universal secp256k1 Escape (317 B router, 6 canonical SHA256 pins, live mainnet lock, strict NULLFAIL) on BCH_2026_05 VM", () => {
    // 1. Exact bit-for-bit parity across all 6 canonical modular bodies!
    const hybridPrefix = buildHybridPrefix().toBytes();
    expect(hybridPrefix.length).toBe(HYBRID_PREFIX_BYTES);
    expect(bytesToHex(sha256.hash(hybridPrefix))).toBe(HYBRID_PREFIX_SHA256);

    const slhInit = buildHybridSlhdsaInit().toBytes();
    expect(slhInit.length).toBe(HYBRID_SLHDSA_INIT_BYTES);
    expect(bytesToHex(sha256.hash(slhInit))).toBe(HYBRID_SLHDSA_INIT_SHA256);

    const slhCore = buildHybridSlhdsaCdsCore().toBytes();
    expect(slhCore.length).toBe(HYBRID_SLHDSA_CDS_CORE_BYTES);
    expect(bytesToHex(sha256.hash(slhCore))).toBe(HYBRID_SLHDSA_CDS_CORE_SHA256);

    const slhCdsBody = buildHybridSlhdsaCdsBody().toBytes();
    expect(slhCdsBody.length).toBe(HYBRID_SLHDSA_CDS_BODY_BYTES);
    expect(bytesToHex(sha256.hash(slhCdsBody))).toBe(HYBRID_SLHDSA_CDS_BODY_SHA256);

    const verifierBody = buildHybridVerifierBody().toBytes();
    expect(verifierBody.length).toBe(HYBRID_VERIFIER_BODY_BYTES);
    expect(bytesToHex(sha256.hash(verifierBody))).toBe(HYBRID_VERIFIER_BODY_SHA256);

    const escapeBuilder = buildHybridEscapeBuilder().toBytes();
    expect(escapeBuilder.length).toBe(HYBRID_ESCAPE_BUILDER_BYTES);
    expect(bytesToHex(sha256.hash(escapeBuilder))).toBe(HYBRID_ESCAPE_BUILDER_SHA256);

    const escapePkHashHex = bytesToHex(
      computeUniversalEscapePkHash32("slhdsa-128s", slhEscapeKp.publicKey)
    );

    // 1b. Default `hybrid` on scheme 100' compiles the exact 317 B Universal Hybrid + Q-Day Escape router!
    // No-escape hybrid is strictly rejected (escapePkHashHex required).
    expect(() =>
      compileUniversalVault(
        {
          profile: "hybrid",
          legs: [
            { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk0) },
            { kind: "slhdsa-128s", pubkeyHex: bytesToHex(slhKp.publicKey) },
          ],
        },
        "bitcoincash"
      )
    ).toThrow(/escapePkHashHex/i);

    const defaultHybridSpec: VaultSpec = {
      profile: "hybrid",
      legs: [
        { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk0) },
        { kind: "slhdsa-128s", pubkeyHex: bytesToHex(slhKp.publicKey) },
      ],
      escapePqKind: "slhdsa-128s",
      escapePkHashHex,
    };
    const defaultHybridCompiled = compileUniversalVault(defaultHybridSpec, "bitcoincash");
    expect(defaultHybridCompiled.redeemScript.length).toBe(HYBRID_ESCAPE_REDEEM_BYTES);
    expect(defaultHybridCompiled.expectedScriptSigBytes).toBe(HYBRID_ESCAPE_HYBRID_SCRIPTSIG_BYTES);
    expect(defaultHybridCompiled.fallbackScriptSigBytes).toBe(HYBRID_ESCAPE_SCRIPTSIG_BYTES);
    expect(defaultHybridCompiled.inputFillerBytes).toBe(HYBRID_ESCAPE_FILLER_BYTES);
    expect(defaultHybridCompiled.fallbackFillerBytes).toBe(HYBRID_ESCAPE_FILLER_BYTES);

    // Default Hybrid Bitauth IDE parity + 98 B watch-only round-trip!
    const defaultHybridTpl = buildHybridBitauthTemplate({
      secp256k1Pubkey33Hex: bytesToHex(secpPk0),
      slhdsaPubkey32Hex: bytesToHex(slhKp.publicKey),
      escapePkHashHex,
    });
    const defaultHybridTplLock = walletTemplateToCompilerBch(defaultHybridTpl).generateBytecode({
      scriptId: "prevout_0",
      data: {},
    });
    expect(defaultHybridTplLock.success).toBe(true);
    if (defaultHybridTplLock.success) {
      expect(bytesToHex(defaultHybridTplLock.bytecode)).toBe(defaultHybridCompiled.lockingScriptHex);
    }
    const hybridWatch98 = formatHybridWatchOnlyHex(defaultHybridSpec);
    expect(hybridWatch98.length).toBe(196);
    const hybridWatched = createWatchOnlyVault({ pubkey32Hex: hybridWatch98, network: "mainnet" });
    expect(hybridWatched.version).toBe("hybrid");
    expect(hybridWatched.cashAddr).toBe(defaultHybridCompiled.cashAddr);

    // 2. Compile 317 B Universal secp256k1 Escape router (`hybrid-escape`: (secp+SLH) OR SLH) using ONLY HASH256(esc_pk)
    const spec: VaultSpec = {
      profile: "hybrid-escape",
      legs: [
        { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk0) },
        { kind: "slhdsa-128s", pubkeyHex: bytesToHex(slhKp.publicKey) },
      ],
      escapePqKind: "slhdsa-128s",
      escapePkHashHex,
    };
    const compiled = compileUniversalVault(spec, "bitcoincash");
    expect(compiled.redeemScriptHex).toBe(defaultHybridCompiled.redeemScriptHex);
    expect(compiled.cashAddr).toBe(defaultHybridCompiled.cashAddr);
    expect(compiled.redeemScript.length).toBe(HYBRID_ESCAPE_REDEEM_BYTES);
    expect(bytesToHex(compiled.redeemScript.subarray(0, 12))).toBe(HYBRID_PREAMBLE_HEX);
    expect(compiled.expectedScriptSigBytes).toBe(HYBRID_ESCAPE_HYBRID_SCRIPTSIG_BYTES);
    expect(compiled.fallbackScriptSigBytes).toBe(HYBRID_ESCAPE_SCRIPTSIG_BYTES);
    expect(compiled.inputFillerBytes).toBe(HYBRID_ESCAPE_FILLER_BYTES);
    expect(compiled.fallbackFillerBytes).toBe(HYBRID_ESCAPE_FILLER_BYTES);
    expect(bytesToHex(extractHybridEscapePkHashFromRedeem(compiled.redeemScript)!)).toBe(
      escapePkHashHex
    );

    // 2b. Exact byte-for-byte parity against live BCH mainnet Universal v3 lock (TX aebd17ed...7732 & 265b690d...4535)
    const mainnetVec = compileUniversalVault(
      {
        profile: "hybrid-escape",
        legs: [
          {
            kind: "secp256k1",
            pubkeyHex: "03f61759218b6662ba0ff13993d049f2ade0c71e0946ccb894e6bc69e77f24fc30",
          },
          {
            kind: "slhdsa-128s",
            pubkeyHex: "ad42f2df825849ada1a3c861bb51c6e2c7bea69cd5be58773cc77a17bff7499b",
          },
        ],
        escapePqKind: "slhdsa-128s",
        escapePkHashHex: bytesToHex(
          computeUniversalEscapePkHash32(
            "slhdsa-128s",
            hexToBytes("ea5cb786dee4b7570892fafb18b2b4b742a029486137fc5f097ba33fa94d70ca")
          )
        ),
      },
      "bitcoincash"
    );
    expect(mainnetVec.redeemScript.length).toBe(317);
    expect(mainnetVec.redeemHash32Hex.startsWith("c1a354f0")).toBe(true);
    expect(mainnetVec.redeemHash32Hex.endsWith("2d83")).toBe(true);

    // 3. Bitauth IDE template parity + privacy (escapePkHashHex-only template never embeds raw slhdsa_pk_2!)
    const shareableTpl = buildHybridEscapeBitauthTemplate({
      secp256k1Pubkey33Hex: bytesToHex(secpPk0),
      slhdsaPubkey32Hex: bytesToHex(slhKp.publicKey),
      escapePkHashHex,
    });
    expect(JSON.stringify(shareableTpl)).not.toContain(bytesToHex(slhEscapeKp.publicKey));
    const shareableCompiler = walletTemplateToCompilerBch(shareableTpl);
    const shareableLock = shareableCompiler.generateBytecode({ scriptId: "prevout_0", data: {} });
    expect(shareableLock.success).toBe(true);
    if (shareableLock.success) {
      expect(bytesToHex(shareableLock.bytecode)).toBe(compiled.lockingScriptHex);
    }

    // 4. 98 B watch-only round-trip for `(secp+SLH) OR SLH` (`66 B compound_pk || 32 B HASH256(esc_pk)`)!
    const watchHex = formatHybridWatchOnlyHex(spec);
    expect(watchHex.length).toBe(196);
    const watched = createWatchOnlyVault({ pubkey32Hex: watchHex, network: "mainnet" });
    expect(watched.version).toBe("hybrid");
    expect(watched.cashAddr).toBe(compiled.cashAddr);
    expect(watched.redeemScriptHex).toBe(compiled.redeemScriptHex);

    // 5. Branch <1> Standard Hybrid spend (9,765 B exact!)
    const { tx, sourceOutputs, mid32, sighash32 } = makeDummyTxForVault(
      compiled.lockingScript,
      compiled.redeemScript,
      0x61
    );
    const schnorr64 = bchSchnorrSign(secpSk0, sighash32);
    const compoundPk66 = buildUniversalCompoundPubkey(secpPk0, "slhdsa-128s", slhKp.publicKey);
    const mainCdsBody = getCanonicalHybridSlhdsaCdsBodyBytes();
    const filler = new Uint8Array(HYBRID_ESCAPE_FILLER_BYTES);

    const { slhSig, metrics } = signSlhUntilStdPass(
      slhKp.secretKey,
      sighash32,
      (sig) =>
        buildP2sh32ScriptSig(
          [
            encodeHybridSchnorrCompoundSig(schnorr64, sig, 0x61),
            mid32,
            compoundPk66,
            mainCdsBody,
            filler,
            Uint8Array.of(1),
          ],
          compiled.redeemScript
        ),
      tx,
      sourceOutputs
    );
    expect(metrics.standardValid).toBe(true);
    expect(metrics.consensusValid).toBe(true);
    expect(metrics.scriptSigBytes).toBe(HYBRID_ESCAPE_HYBRID_SCRIPTSIG_BYTES);

    // Tamper check on mid32 must fail
    const badMid = mid32.slice();
    badMid[0] ^= 1;
    tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(
      [
        encodeHybridSchnorrCompoundSig(schnorr64, slhSig, 0x61),
        badMid,
        compoundPk66,
        mainCdsBody,
        filler,
        Uint8Array.of(1),
      ],
      compiled.redeemScript
    );
    expect(evaluateInputWithLibauth(tx, sourceOutputs, 0).consensusValid).toBe(false);

    // Non-malleability check on zero-byte filler must fail!
    const badFiller = filler.slice();
    badFiller[400] = 0x01;
    tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(
      [
        encodeHybridSchnorrCompoundSig(schnorr64, slhSig, 0x61),
        mid32,
        compoundPk66,
        mainCdsBody,
        badFiller,
        Uint8Array.of(1),
      ],
      compiled.redeemScript
    );
    expect(evaluateInputWithLibauth(tx, sourceOutputs, 0).consensusValid).toBe(false);

    // Tampered main_cds_body must fail SHA256 EQUALVERIFY!
    const badCds = mainCdsBody.slice();
    badCds[0] ^= 1;
    tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(
      [
        encodeHybridSchnorrCompoundSig(schnorr64, slhSig, 0x61),
        mid32,
        compoundPk66,
        badCds,
        filler,
        Uint8Array.of(1),
      ],
      compiled.redeemScript
    );
    expect(evaluateInputWithLibauth(tx, sourceOutputs, 0).consensusValid).toBe(false);

    // Non-canonical branch selectors (0x02, 0x80) must fail consensus!
    for (const badSel of [Uint8Array.of(0x02), Uint8Array.of(0x80)]) {
      tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(
        [
          encodeHybridSchnorrCompoundSig(schnorr64, slhSig, 0x61),
          mid32,
          compoundPk66,
          mainCdsBody,
          filler,
          badSel,
        ],
        compiled.redeemScript
      );
      expect(evaluateInputWithLibauth(tx, sourceOutputs, 0).consensusValid).toBe(false);
    }

    // Strict NULLFAIL checks: empty sig, falsy 0x00 / 0x80, AND 66B empty pq_sig bypass guard!
    const emptyPqSig66 = concatBytes(Uint8Array.of(0x40), schnorr64, Uint8Array.of(0x61));
    for (const badSig of [new Uint8Array(0), Uint8Array.of(0x00), Uint8Array.of(0x80), emptyPqSig66]) {
      tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(
        [badSig, mid32, compoundPk66, mainCdsBody, filler, Uint8Array.of(1)],
        compiled.redeemScript
      );
      expect(evaluateInputWithLibauth(tx, sourceOutputs, 0).consensusValid).toBe(false);
    }
  });

  it("matches the latest Universal Hybrid PQ Wrapper template (param_p2sh_self_pin, blank wrapper, uniform plugins, P2SH20, BCH_2026_05, zero em-dashes)", () => {
    const blankTpl = buildBlankHybridEscapeBitauthTemplate();
    expect(blankTpl.supported).toEqual(["BCH_2026_05"]);
    expect(JSON.stringify(blankTpl)).not.toContain("\u2014");

    const requiredScripts = [
      "input_0",
      "input_0_escape",
      "prevout_0",
      "param_p2sh_self_pin",
      "param_pq_scheme_tag_1b",
      "param_main_filler_size",
      "param_esc_filler_size",
      "param_compound_pk",
      "param_compound_pk_hash",
      "param_esc_pq_pk",
      "param_esc_pk_hash",
      "param_main_cds_hash",
      "param_esc_cds_hash",
      "param_esc_builder_hash",
      "plugin_main_pq_cds_body",
      "plugin_esc_pq_cds_body",
      "main_filler_check",
      "main_filler_push",
      "esc_filler_check",
      "esc_filler_push",
      "verifier_body",
      "hybrid_prefix",
      "escape_builder",
    ];
    for (const key of requiredScripts) {
      expect(blankTpl.scripts[key]).toBeDefined();
    }

    const blankCompiler = walletTemplateToCompilerBch({
      ...blankTpl,
      scripts: {
        ...blankTpl.scripts,
        _redeem: { name: "raw redeem", script: blankTpl.scripts.prevout_0.script },
      },
    });
    const compiledRedeem = blankCompiler.generateBytecode({ scriptId: "_redeem", data: {} });
    expect(compiledRedeem.success).toBe(true);
    if (compiledRedeem.success) {
      expect(compiledRedeem.bytecode.length).toBe(HYBRID_ESCAPE_BLANK_REDEEM_BYTES);
      expect(bytesToHex(compiledRedeem.bytecode.subarray(0, 12))).toBe(HYBRID_PREAMBLE_HEX);
    }

    const compiledPrefix = blankCompiler.generateBytecode({ scriptId: "hybrid_prefix", data: {} });
    expect(compiledPrefix.success).toBe(true);
    if (compiledPrefix.success) {
      expect(compiledPrefix.bytecode.length).toBe(HYBRID_PREFIX_BYTES);
      expect(bytesToHex(sha256.hash(compiledPrefix.bytecode))).toBe(HYBRID_PREFIX_SHA256);
    }

    const compiledEscBuilder = blankCompiler.generateBytecode({
      scriptId: "escape_builder",
      data: {},
    });
    expect(compiledEscBuilder.success).toBe(true);
    if (compiledEscBuilder.success) {
      expect(compiledEscBuilder.bytecode.length).toBe(HYBRID_ESCAPE_BUILDER_BYTES);
      expect(bytesToHex(sha256.hash(compiledEscBuilder.bytecode))).toBe(
        HYBRID_ESCAPE_BUILDER_SHA256
      );
    }

    // Blank P2SH20 sole-owner variant compiles to exact 12B P2SH20 preamble (02a914c1a901877e7ec0c788)
    const blankP2sh20 = buildBlankHybridEscapeBitauthTemplate("p2sh20");
    expect(blankP2sh20.scripts.prevout_0.lockingType).toBe("p2sh20");
    const blankP2sh20Pin = walletTemplateToCompilerBch(blankP2sh20).generateBytecode({
      scriptId: "param_p2sh_self_pin",
      data: {},
    });
    expect(blankP2sh20Pin.success).toBe(true);
    if (blankP2sh20Pin.success) {
      expect(bytesToHex(blankP2sh20Pin.bytecode)).toBe("02a914c1a901877e7ec0c788");
    }

    // Verify optional P2SH20 sole-owner self-pinning compiles to a 23-byte P2SH20 lock (a914<20B>87)
    const p2sh20Tpl = buildHybridEscapeBitauthTemplate({
      secp256k1Pubkey33Hex: bytesToHex(secpPk0),
      slhdsaPubkey32Hex: bytesToHex(slhKp.publicKey),
      escapePkHashHex: bytesToHex(
        computeUniversalEscapePkHash32("slhdsa-128s", slhEscapeKp.publicKey)
      ),
      lockingType: "p2sh20",
    });
    expect(p2sh20Tpl.supported).toEqual(["BCH_2026_05"]);
    expect(JSON.stringify(p2sh20Tpl)).not.toContain("\u2014");
    expect(p2sh20Tpl.scripts.prevout_0.lockingType).toBe("p2sh20");
    const p2sh20Compiler = walletTemplateToCompilerBch(p2sh20Tpl);
    const p2sh20Lock = p2sh20Compiler.generateBytecode({ scriptId: "prevout_0", data: {} });
    expect(p2sh20Lock.success).toBe(true);
    if (p2sh20Lock.success) {
      expect(p2sh20Lock.bytecode.length).toBe(23);
      expect(p2sh20Lock.bytecode[0]).toBe(0xa9);
      expect(p2sh20Lock.bytecode[1]).toBe(0x14);
      expect(p2sh20Lock.bytecode[22]).toBe(0x87);
    }

    // Uniform plug-in scripts across non-SLH schemes (e.g. LMS-256 + FN-DSA-512)
    const nonSlhTpl = buildHybridEscapeBitauthTemplate({
      secp256k1Pubkey33Hex: bytesToHex(secpPk0),
      pq1PubkeyHex: bytesToHex(lms32Kp0.publicKey),
      pq1Kind: "lms-m32-h5",
      pq2Kind: "fndsa-512",
      escapePkHashHex: bytesToHex(
        computeUniversalEscapePkHash32("fndsa-512", fndsaKp.publicKey)
      ),
    });
    expect(nonSlhTpl.supported).toEqual(["BCH_2026_05"]);
    expect(JSON.stringify(nonSlhTpl)).not.toContain("\u2014");
    for (const key of requiredScripts) {
      expect(nonSlhTpl.scripts[key]).toBeDefined();
    }
    const nonSlhCompiler = walletTemplateToCompilerBch(nonSlhTpl);
    const nonSlhVerifier = nonSlhCompiler.generateBytecode({ scriptId: "verifier_body", data: {} });
    expect(nonSlhVerifier.success).toBe(true);
    if (nonSlhVerifier.success) {
      expect(nonSlhVerifier.bytecode.length).toBeGreaterThan(HYBRID_PREFIX_BYTES + 1);
    }

    // Default Hybrid Bitauth template also extracts param_p2sh_self_pin and supports P2SH20
    const hybridP2sh20Tpl = buildHybridBitauthTemplate({
      secp256k1Pubkey33Hex: bytesToHex(secpPk0),
      slhdsaPubkey32Hex: bytesToHex(slhKp.publicKey),
      escapePkHashHex: bytesToHex(
        computeUniversalEscapePkHash32("slhdsa-128s", slhEscapeKp.publicKey)
      ),
      lockingType: "p2sh20",
    });
    expect(hybridP2sh20Tpl.supported).toEqual(["BCH_2026_05"]);
    expect(hybridP2sh20Tpl.scripts.param_p2sh_self_pin).toBeDefined();
    expect(JSON.stringify(hybridP2sh20Tpl)).not.toContain("\u2014");
    const hybridP2sh20Lock = walletTemplateToCompilerBch(hybridP2sh20Tpl).generateBytecode({
      scriptId: "prevout_0",
      data: {},
    });
    expect(hybridP2sh20Lock.success).toBe(true);
    if (hybridP2sh20Lock.success) {
      expect(hybridP2sh20Lock.bytecode.length).toBe(23);
      expect(hybridP2sh20Lock.bytecode[0]).toBe(0xa9);
      expect(hybridP2sh20Lock.bytecode[1]).toBe(0x14);
      expect(hybridP2sh20Lock.bytecode[22]).toBe(0x87);
    }
  });

  it("verifies Universal secp256k1 Escape atomic multi-UTXO Migration Escape (118 B escape_builder, 0 SigChecks, CashTokens 0x30 auto-split, tamper rejection)", () => {
    const rootSeed64 = deriveBip39Seed64FromMnemonic(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      "hybrid-escape-audit"
    );
    const derived = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "hybrid-escape",
      customLegs: [{ kind: "secp256k1" }, { kind: "slhdsa-128s" }, { kind: "slhdsa-128s" }],
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });

    // Privacy check: raw slhdsa_pk_2 MUST NOT appear in public VaultRecord or VaultSpec
    const slhEscScheme = computeHybridEscapeSchemeId("slhdsa-128s", "slhdsa-128s");
    expect(derived.record.derivationPath).toBe(`m/20561'/145'/0'/${slhEscScheme}'/0'/0'`);
    expect(derived.record.migrationDerivationPath).toBe(`m/20561'/145'/0'/${slhEscScheme}'/0'/0'/2'`);
    expect(derived.record.spec.legs).toHaveLength(2);
    expect(derived.legSecrets).toHaveLength(3);
    const escapeLeg = derived.legSecrets[PQ_HD_HYBRID_LEGS.SLHDSA_MIGRATION];
    expect(!("external" in escapeLeg) && escapeLeg.kind === "slhdsa-128s").toBe(true);
    if (!("external" in escapeLeg) && escapeLeg.kind === "slhdsa-128s") {
      expect(JSON.stringify(derived.record)).not.toContain(bytesToHex(escapeLeg.pubkey32));
      expect(derived.record.spec.escapePkHashHex).toBe(
        bytesToHex(computeUniversalEscapePkHash32("slhdsa-128s", escapeLeg.pubkey32))
      );
    }

    const catMint = "11".repeat(32);
    const catAmbig = "22".repeat(32);
    const tokenDest = "bitcoincash:zqqxuuuszlw7rfq9f4ewyyykkxp084lsfyuzxg4h3k";
    const extraDest = "bitcoincash:qqqxuuuszlw7rfq9f4ewyyykkxp084lsfymg4km3w9";

    // Atomic 3-input Migration Escape sweeping plain BCH + Minting NFT + ambiguous 0x30 FT+empty-immutable-NFT
    const signed = buildAndSignVaultSpend({
      utxos: [
        {
          vaultId: derived.record.id,
          txid: bytesToHex(detBytes("esc-in-0", 32)),
          vout: 0,
          valueSat: 120_000n,
          lockingScriptHex: derived.record.lockingScriptHex,
          redeemScriptHex: derived.record.redeemScriptHex,
          pubkey32Hex: derived.record.pubkey32Hex,
          version: "hybrid-escape",
          spec: derived.record.spec,
          legSecrets: derived.legSecrets,
          usesCsCds: derived.record.usesCsCds,
          expectedScriptSigBytes: derived.record.expectedScriptSigBytes,
          fallbackScriptSigBytes: derived.record.fallbackScriptSigBytes,
          inputFillerBytes: derived.record.inputFillerBytes,
          fallbackFillerBytes: derived.record.fallbackFillerBytes,
          hybridBranch: "migration-escape",
        },
        {
          vaultId: derived.record.id,
          txid: bytesToHex(detBytes("esc-in-1", 32)),
          vout: 1,
          valueSat: 1_200n,
          lockingScriptHex: derived.record.lockingScriptHex,
          redeemScriptHex: derived.record.redeemScriptHex,
          pubkey32Hex: derived.record.pubkey32Hex,
          version: "hybrid-escape",
          spec: derived.record.spec,
          legSecrets: derived.legSecrets,
          usesCsCds: derived.record.usesCsCds,
          expectedScriptSigBytes: derived.record.expectedScriptSigBytes,
          fallbackScriptSigBytes: derived.record.fallbackScriptSigBytes,
          inputFillerBytes: derived.record.inputFillerBytes,
          fallbackFillerBytes: derived.record.fallbackFillerBytes,
          hybridBranch: "migration-escape",
          token: {
            amount: "5000",
            category: catMint,
            nft: { capability: "minting", commitment: "deadbeef" },
          },
        },
        {
          vaultId: derived.record.id,
          txid: bytesToHex(detBytes("esc-in-2", 32)),
          vout: 2,
          valueSat: 1_200n,
          lockingScriptHex: derived.record.lockingScriptHex,
          redeemScriptHex: derived.record.redeemScriptHex,
          pubkey32Hex: derived.record.pubkey32Hex,
          version: "hybrid-escape",
          spec: derived.record.spec,
          legSecrets: derived.legSecrets,
          usesCsCds: derived.record.usesCsCds,
          expectedScriptSigBytes: derived.record.expectedScriptSigBytes,
          fallbackScriptSigBytes: derived.record.fallbackScriptSigBytes,
          inputFillerBytes: derived.record.inputFillerBytes,
          fallbackFillerBytes: derived.record.fallbackFillerBytes,
          hybridBranch: "migration-escape",
          token: {
            amount: "1000",
            category: catAmbig,
            nft: { capability: "none", commitment: "" },
          },
        },
      ],
      recipientAddress: tokenDest,
      bchAmountSat: 0n,
      sendMaxBch: true,
      extraRecipients: [{ address: extraDest, amountSat: 2_000n }],
      changeLockingScriptHex: derived.record.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      tokenTransfer: {
        category: catAmbig,
        ftAmount: 1000n,
        sendNft: true,
        nftCapability: "none",
        nftCommitmentHex: "",
      },
      opReturnText: "HYB-MIG v2 atomic 3-UTXO sweep",
      prefix: "bitcoincash",
    });

    expect(signed.libauthVerification.standardValid).toBe(true);
    expect(signed.libauthVerification.consensusValid).toBe(true);
    expect(signed.inputs).toHaveLength(3);
    for (const inp of signed.inputs) {
      expect(inp.hybridBranchUsed).toBe("migration-escape");
      expect(inp.sighashType).toBe(0);
      expect(inp.vmMetrics.signatureCheckCount).toBe(0);
      expect(inp.vmMetrics.scriptSigBytes).toBe(HYBRID_ESCAPE_SCRIPTSIG_BYTES);
    }
    // Verify 0x30 FT+empty-immutable-NFT output was automatically split into unambiguous FT + NFT outputs!
    for (const o of signed.outputs) {
      if (o.token && BigInt(o.token.amount || "0") > 0n && o.token.nft) {
        expect(o.token.nft.capability === "none" && o.token.nft.commitment === "").toBe(false);
      }
    }

    // Adversarial tamper checks on signed 3-UTXO HYB-MIG v2 escape tx!
    const decodedTx = decodeTransactionBch(hexToBytes(signed.rawHex));
    expect(typeof decodedTx).not.toBe("string");
    if (typeof decodedTx !== "string") {
      const srcOuts: Output[] = [
        { valueSatoshis: 120_000n, lockingBytecode: hexToBytes(derived.record.lockingScriptHex) },
        {
          valueSatoshis: 1_200n,
          lockingBytecode: hexToBytes(derived.record.lockingScriptHex),
          token: {
            amount: 5000n,
            category: hexToBytes(catMint),
            nft: { capability: "minting", commitment: hexToBytes("deadbeef") },
          },
        },
        {
          valueSatoshis: 1_200n,
          lockingBytecode: hexToBytes(derived.record.lockingScriptHex),
          token: {
            amount: 1000n,
            category: hexToBytes(catAmbig),
            nft: { capability: "none", commitment: new Uint8Array(0) },
          },
        },
      ];

      // 1. Mutating nLockTime must fail
      const badLock = { ...decodedTx, locktime: 1 };
      expect(evaluateInputWithLibauth(badLock, srcOuts, 0).consensusValid).toBe(false);

      // 2. Mutating nVersion must fail
      const badVer = { ...decodedTx, version: 3 };
      expect(evaluateInputWithLibauth(badVer, srcOuts, 0).consensusValid).toBe(false);

      // 3. Mutating sibling nSequence must fail
      const badSeq = {
        ...decodedTx,
        inputs: decodedTx.inputs.map((inp, idx) =>
          idx === 2 ? { ...inp, sequenceNumber: 0xfffffffe } : inp
        ),
      };
      expect(evaluateInputWithLibauth(badSeq, srcOuts, 0).consensusValid).toBe(false);

      // 4. Cross-input signature replay (copy input 0 scriptSig to input 1) must fail (OP_INPUTINDEX bound!)
      const badReplay = {
        ...decodedTx,
        inputs: decodedTx.inputs.map((inp, idx) =>
          idx === 1 ? { ...inp, unlockingBytecode: decodedTx.inputs[0].unlockingBytecode } : inp
        ),
      };
      expect(evaluateInputWithLibauth(badReplay, srcOuts, 1).consensusValid).toBe(false);
    }
  }, 20_000);

  it("verifies Pure LMS-256 (zero secp256k1) & Hybrid secp256k1 + LMS-256 with on-chain q reconstruction", () => {
    // 1. Pure LMS-256
    const pureSpec: VaultSpec = {
      profile: "lms-pure",
      legs: [{ kind: "lms-m32-h5", pubkeyHex: bytesToHex(lms32Kp0.publicKey) }],
    };
    const pureCompiled = compileUniversalVault(pureSpec, "bitcoincash");
    const pureTx = makeDummyTxForVault(pureCompiled.lockingScript, pureCompiled.redeemScript, 0x61);
    const pureSig = lmsSign(lms32Kp0, 3, pureTx.sighash32);
    pureTx.tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig([pureSig], pureCompiled.redeemScript);
    const pureMetrics = evaluateInputWithLibauth(pureTx.tx, pureTx.sourceOutputs, 0);
    expect(pureMetrics.standardValid).toBe(true);
    expect(pureMetrics.consensusValid).toBe(true);
    expect(pureMetrics.scriptSigBytes).toBeLessThan(3400);

    // Verify on-chain q reconstruction from scriptSig
    const maxQ = scanLmsMaxQFromDecodedInputs({
      redeemScriptHex: pureCompiled.redeemScriptHex,
      lmsLegs: pureCompiled.lmsLegs,
      unlockingBytecodes: [pureTx.tx.inputs[0].unlockingBytecode],
    });
    expect(maxQ[0]).toBe(3);

    // Tamper check on lmots_type (non-malleability) must fail!
    const malleatedSig = pureSig.slice();
    malleatedSig[7] ^= 1;
    pureTx.tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(
      [malleatedSig],
      pureCompiled.redeemScript
    );
    expect(evaluateInputWithLibauth(pureTx.tx, pureTx.sourceOutputs, 0).consensusValid).toBe(false);

    // 2. Hybrid secp256k1 + LMS-256 (CS+CDS)
    const hybSpec: VaultSpec = {
      profile: "lms-hybrid",
      legs: [
        { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk0) },
        { kind: "lms-m32-h5", pubkeyHex: bytesToHex(lms32Kp0.publicKey) },
      ],
    };
    const hybCompiled = compileUniversalVault(hybSpec, "bitcoincash");
    const hybTx = makeDummyTxForVault(hybCompiled.lockingScript, hybCompiled.redeemScript, 0x61);
    const hybLmsSig = lmsSign(lms32Kp0, 4, hybTx.sighash32);
    const hybSchnorr65 = concatBytes(bchSchnorrSign(secpSk0, hybTx.sighash32), Uint8Array.of(0x61));
    hybTx.tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(
      [hybLmsSig, hybSchnorr65, hybTx.mid32],
      hybCompiled.redeemScript
    );
    const hybMetrics = evaluateInputWithLibauth(hybTx.tx, hybTx.sourceOutputs, 0);
    expect(hybMetrics.standardValid).toBe(true);
    expect(hybMetrics.consensusValid).toBe(true);
    expect(hybMetrics.scriptSigBytes).toBeLessThan(3100);
  });

  it("verifies SHRINCS Dual-Path on BOTH ~3.1 KB Fast LMS-256 AND Pattern 3A MAST lazy-loaded pqcash v2 SLH-DSA fallback", () => {
    const spec: VaultSpec = {
      profile: "shrincs-dual",
      legs: [
        { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk0) },
        { kind: "lms-m32-h5", pubkeyHex: bytesToHex(lms32Kp0.publicKey) },
        { kind: "slhdsa-128s", pubkeyHex: bytesToHex(slhKp.publicKey) },
      ],
    };
    const compiled = compileUniversalVault(spec, "bitcoincash");
    expect(compiled.redeemScript.length).toBeLessThan(660);

    const { tx, sourceOutputs, mid32, sighash32 } = makeDummyTxForVault(
      compiled.lockingScript,
      compiled.redeemScript,
      0x61
    );
    const schnorr65 = concatBytes(bchSchnorrSign(secpSk0, sighash32), Uint8Array.of(0x61));

    // Branch 1 (FAST): secp256k1 + LMS-256 (zero dead SLH-DSA bytecode!)
    const lmsSig = lmsSign(lms32Kp0, 5, sighash32);
    const fastScriptSig = buildP2sh32ScriptSig(
      [lmsSig, schnorr65, mid32, Uint8Array.of(1)],
      compiled.redeemScript
    );
    tx.inputs[0].unlockingBytecode = fastScriptSig;
    const fastMetrics = evaluateInputWithLibauth(tx, sourceOutputs, 0);
    expect(fastMetrics.standardValid).toBe(true);
    expect(fastMetrics.consensusValid).toBe(true);
    expect(fastMetrics.scriptSigBytes).toBeLessThan(3150);

    // Branch 0 (FALLBACK): Pattern 3A MAST lazy-loaded canonical 670B hybrid verifier_body
    // Under CHIP-2025-05, OP_CHECKSIGVERIFY inside <'SLH'> (0x534c48) OP_INVOKE signs coveredBytecode = verifier_body!
    const canonicalBody = getCanonicalHybridVerifierBodyBytes();
    const fbPreimage = generateSigningSerializationBch(
      { inputIndex: 0, sourceOutputs, transaction: tx },
      { coveredBytecode: canonicalBody, signingSerializationType: Uint8Array.of(0x61) }
    );
    const fbMid32 = sha256.hash(fbPreimage);
    const fbSighash32 = sha256.hash(fbMid32);
    const fbSchnorr64 = bchSchnorrSign(secpSk0, fbSighash32);
    const fbFiller = new Uint8Array(compiled.fallbackFillerBytes ?? 490);

    const { metrics: fbMetrics } = signSlhUntilStdPass(
      slhKp.secretKey,
      fbSighash32,
      (slhSig) =>
        buildP2sh32ScriptSig(
          [
            encodeHybridSchnorrCompoundSig(fbSchnorr64, slhSig, 0x61),
            fbMid32,
            fbFiller,
            canonicalBody,
            new Uint8Array(0),
          ],
          compiled.redeemScript
        ),
      tx,
      sourceOutputs
    );
    expect(fbMetrics.standardValid).toBe(true);
    expect(fbMetrics.consensusValid).toBe(true);
    expect(fbMetrics.scriptSigBytes).toBeLessThanOrEqual(10000);

    // On-chain q scan extracts q=5 from fast branch and skips MAST fallback branch!
    const scanned = scanLmsMaxQFromDecodedInputs({
      redeemScriptHex: compiled.redeemScriptHex,
      lmsLegs: compiled.lmsLegs,
      branchFlagPushIndex: compiled.branchFlagPushIndex,
      unlockingBytecodes: [fastScriptSig, tx.inputs[0].unlockingBytecode],
    });
    expect(scanned[1]).toBe(5);
  });

  it("verifies BOTH Pure FIPS 206 FN-DSA-512 AND Hybrid secp256k1 + FN-DSA-512 on BCH_2026_05 VM", () => {
    // 1. Hybrid secp256k1 + FN-DSA-512 (CS+CDS)
    const hybSpec: VaultSpec = {
      profile: "fndsa-hybrid",
      legs: [
        { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk0) },
        { kind: "fndsa-512", pubkeyHex: bytesToHex(fndsaKp.publicKey) },
      ],
    };
    const hybCompiled = compileUniversalVault(hybSpec, "bitcoincash");
    const hybTx = makeDummyTxForVault(hybCompiled.lockingScript, hybCompiled.redeemScript, 0x61);
    const hybSchnorr65 = concatBytes(bchSchnorrSign(secpSk0, hybTx.sighash32), Uint8Array.of(0x61));
    const hybWit = signFndsaFor8Blocks(fndsaKp.secretKey, fndsaKp.publicKey, hybTx.sighash32);
    hybTx.tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(
      [...hybWit.wit.pushes, hybSchnorr65, hybTx.mid32],
      hybCompiled.redeemScript
    );
    const hybMetrics = evaluateInputWithLibauth(hybTx.tx, hybTx.sourceOutputs, 0);
    expect(hybMetrics.standardValid).toBe(true);
    expect(hybMetrics.consensusValid).toBe(true);
    expect(hybMetrics.scriptSigBytes).toBeLessThanOrEqual(10000);

    // 2. Pure FIPS 206 FN-DSA-512 (ZERO secp256k1!)
    const pureSpec: VaultSpec = {
      profile: "fndsa-pure",
      legs: [{ kind: "fndsa-512", pubkeyHex: bytesToHex(fndsaKp.publicKey) }],
    };
    const pureCompiled = compileUniversalVault(pureSpec, "bitcoincash");
    const pureTx = makeDummyTxForVault(pureCompiled.lockingScript, pureCompiled.redeemScript, 0x61);
    const pureWit = signFndsaFor8Blocks(fndsaKp.secretKey, fndsaKp.publicKey, pureTx.sighash32);
    pureTx.tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(
      pureWit.wit.pushes,
      pureCompiled.redeemScript
    );
    const pureMetrics = evaluateInputWithLibauth(pureTx.tx, pureTx.sourceOutputs, 0);
    expect(pureMetrics.standardValid).toBe(true);
    expect(pureMetrics.consensusValid).toBe(true);
    expect(pureMetrics.scriptSigBytes).toBeLessThanOrEqual(10000);

    // Tamper check on FN-DSA s2 witness must fail!
    const tamperedPushes = pureWit.wit.pushes.map((p) => p.slice());
    tamperedPushes[2][100] ^= 1;
    pureTx.tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(
      tamperedPushes,
      pureCompiled.redeemScript
    );
    expect(evaluateInputWithLibauth(pureTx.tx, pureTx.sourceOutputs, 0).consensusValid).toBe(false);
  });

  it("verifies N-Way Compositions: 3-of-3 LMS-256, 5-of-5 LMS-192, 2x secp + SLH-DSA, and 2x secp + FN-DSA-512", () => {
    // 1. 3-of-3 Pure PQ LMS-256 (zero secp256k1!)
    const lms3Spec: VaultSpec = {
      profile: "composite",
      legs: [
        { kind: "lms-m32-h5", pubkeyHex: bytesToHex(lms32Kp0.publicKey) },
        { kind: "lms-m32-h5", pubkeyHex: bytesToHex(lms32Kp1.publicKey) },
        { kind: "lms-m32-h5", pubkeyHex: bytesToHex(lms32Kp2.publicKey) },
      ],
    };
    const lms3Comp = compileUniversalVault(lms3Spec, "bitcoincash");
    const lms3Tx = makeDummyTxForVault(lms3Comp.lockingScript, lms3Comp.redeemScript, 0x61);
    lms3Tx.tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(
      [
        lmsSign(lms32Kp0, 0, lms3Tx.sighash32),
        lmsSign(lms32Kp1, 1, lms3Tx.sighash32),
        lmsSign(lms32Kp2, 2, lms3Tx.sighash32),
      ],
      lms3Comp.redeemScript
    );
    const lms3Metrics = evaluateInputWithLibauth(lms3Tx.tx, lms3Tx.sourceOutputs, 0);
    expect(lms3Metrics.standardValid).toBe(true);
    expect(lms3Metrics.scriptSigBytes).toBeLessThan(8500);

    // 2. 5-of-5 Pure PQ LMS-192 (zero secp256k1!)
    const lms5Spec: VaultSpec = {
      profile: "composite",
      legs: lms24Kps.map((kp) => ({ kind: "lms-m24-h5" as const, pubkeyHex: bytesToHex(kp.publicKey) })),
    };
    const lms5Comp = compileUniversalVault(lms5Spec, "bitcoincash");
    const lms5Tx = makeDummyTxForVault(lms5Comp.lockingScript, lms5Comp.redeemScript, 0x61);
    lms5Tx.tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(
      lms24Kps.map((kp, idx) => lmsSign(kp, idx, lms5Tx.sighash32)),
      lms5Comp.redeemScript
    );
    const lms5Metrics = evaluateInputWithLibauth(lms5Tx.tx, lms5Tx.sourceOutputs, 0);
    expect(lms5Metrics.standardError).toBeUndefined();
    expect(lms5Metrics.standardValid).toBe(true);
    expect(lms5Metrics.scriptSigBytes).toBeLessThan(8500);

    // 3. 3-Way Hybrid: 2x secp256k1 + SLH-DSA-128s (with pqcash v2 slhdsa_cds_body + input_0 filler!)
    const s3Spec: VaultSpec = {
      profile: "composite",
      legs: [
        { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk0) },
        { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk1) },
        { kind: "slhdsa-128s", pubkeyHex: bytesToHex(slhKp.publicKey) },
      ],
    };
    const s3Comp = compileUniversalVault(s3Spec, "bitcoincash");
    expect(s3Comp.redeemScript.length).toBeLessThan(820);
    const s3Tx = makeDummyTxForVault(s3Comp.lockingScript, s3Comp.redeemScript, 0x61);
    const s3Sig0 = concatBytes(bchSchnorrSign(secpSk0, s3Tx.sighash32), Uint8Array.of(0x61));
    const s3Sig1 = bchSchnorrSign(secpSk1, s3Tx.sighash32);
    const s3Filler = s3Comp.inputFillerBytes ? [new Uint8Array(s3Comp.inputFillerBytes)] : [];
    const { metrics: s3Metrics } = signSlhUntilStdPass(
      slhKp.secretKey,
      s3Tx.sighash32,
      (slhSig) =>
        buildP2sh32ScriptSig(
          [slhSig, s3Sig1, s3Sig0, s3Tx.mid32, ...s3Filler],
          s3Comp.redeemScript
        ),
      s3Tx.tx,
      s3Tx.sourceOutputs
    );
    expect(s3Metrics.standardValid).toBe(true);
    expect(s3Metrics.scriptSigBytes).toBeLessThanOrEqual(10000);

    // 4. 3-Way Lattice Hybrid: 2x secp256k1 + FIPS 206 FN-DSA-512
    const f3Spec: VaultSpec = {
      profile: "composite",
      legs: [
        { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk0) },
        { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk1) },
        { kind: "fndsa-512", pubkeyHex: bytesToHex(fndsaKp.publicKey) },
      ],
    };
    const f3Comp = compileUniversalVault(f3Spec, "bitcoincash");
    const f3Tx = makeDummyTxForVault(f3Comp.lockingScript, f3Comp.redeemScript, 0x61);
    const f3Sig0 = concatBytes(bchSchnorrSign(secpSk0, f3Tx.sighash32), Uint8Array.of(0x61));
    const f3Sig1 = bchSchnorrSign(secpSk1, f3Tx.sighash32);
    const f3Wit = signFndsaFor8Blocks(fndsaKp.secretKey, fndsaKp.publicKey, f3Tx.sighash32);
    f3Tx.tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(
      [...f3Wit.wit.pushes, f3Sig1, f3Sig0, f3Tx.mid32],
      f3Comp.redeemScript
    );
    const f3Metrics = evaluateInputWithLibauth(f3Tx.tx, f3Tx.sourceOutputs, 0);
    expect(f3Metrics.standardValid).toBe(true);
    expect(f3Metrics.scriptSigBytes).toBeLessThanOrEqual(10000);

    // Feasibility guard rejects >10KB combinations cleanly
    expect(estimateComposition(["slhdsa-128s", "slhdsa-128s"]).feasible).toBe(false);
    expect(estimateComposition(["slhdsa-128s", "fndsa-512"]).feasible).toBe(false);
    expect(estimateComposition(["secp256k1", "lms-m32-h5", "lms-m32-h5"]).feasible).toBe(true);
  });

  it("derives, signs via buildAndSignVaultSpend, verifies on libauth BCH_2026_05 VM, and encrypts/decrypts V3 backups across ALL profiles", async () => {
    const rootSeed64 = deriveBip39Seed64FromMnemonic(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      "pqvault-e2e-suite"
    );
    const destAddr = "bitcoincash:qqqxuuuszlw7rfq9f4ewyyykkxp084lsfymg4km3w9";

    const cases: Array<{
      profile: VaultSpec["profile"];
      expectedPathPrefix: string;
      customLegs?: Array<{ kind: VaultSpec["legs"][number]["kind"] }>;
      hybridBranch?: "hybrid" | "migration-escape";
      shrincsBranch?: "fast-lms" | "fallback-slhdsa";
    }> = [
      { profile: "v2-cashtokens", expectedPathPrefix: "m/20561'/145'/0'/0'/0'/0'" },
      { profile: "hybrid", expectedPathPrefix: "m/20561'/145'/0'/100'/0'/0'" },
      {
        profile: "hybrid-escape",
        expectedPathPrefix: `m/20561'/145'/0'/${computeHybridEscapeSchemeId("slhdsa-128s", "slhdsa-128s")}'/0'/0'`,
        customLegs: [{ kind: "secp256k1" }, { kind: "slhdsa-128s" }, { kind: "slhdsa-128s" }],
        hybridBranch: "hybrid",
      },
      {
        profile: "hybrid-escape",
        expectedPathPrefix: `m/20561'/145'/0'/${computeHybridEscapeSchemeId("slhdsa-128s", "slhdsa-128s")}'/0'/0'`,
        customLegs: [{ kind: "secp256k1" }, { kind: "slhdsa-128s" }, { kind: "slhdsa-128s" }],
        hybridBranch: "migration-escape",
      },
      { profile: "lms-pure", expectedPathPrefix: "m/20561'/145'/0'/2'/0'/0'" },
      { profile: "lms-hybrid", expectedPathPrefix: "m/20561'/145'/0'/102'/0'/0'" },
      { profile: "shrincs-dual", expectedPathPrefix: "m/20561'/145'/0'/201'/0'/0'", shrincsBranch: "fast-lms" },
      { profile: "shrincs-dual", expectedPathPrefix: "m/20561'/145'/0'/201'/0'/0'", shrincsBranch: "fallback-slhdsa" },
      { profile: "fndsa-pure", expectedPathPrefix: "m/20561'/145'/0'/1'/0'/0'" },
      { profile: "fndsa-hybrid", expectedPathPrefix: "m/20561'/145'/0'/101'/0'/0'" },
      {
        profile: "composite",
        expectedPathPrefix: `m/20561'/145'/0'/${computeCompositeSchemeId(["lms-m32-h5", "lms-m32-h5", "lms-m32-h5"])}'/0'/0'`,
        customLegs: [{ kind: "lms-m32-h5" }, { kind: "lms-m32-h5" }, { kind: "lms-m32-h5" }],
      },
      {
        profile: "composite",
        expectedPathPrefix: `m/20561'/145'/0'/${computeCompositeSchemeId(["secp256k1", "secp256k1", "fndsa-512"])}'/0'/0'`,
        customLegs: [{ kind: "secp256k1" }, { kind: "secp256k1" }, { kind: "fndsa-512" }],
      },
    ];

    for (const [idx, c] of cases.entries()) {
      const derived = deriveDeterministicVault({
        rootSeed64,
        index: 0,
        network: "mainnet",
        version: c.profile,
        customLegs: c.customLegs,
        sourceMode: "pq-mnemonic",
        quantumSafe: true,
      });
      expect(derived.record.derivationPath).toBe(c.expectedPathPrefix);

      const signed = await buildAndSignVaultSpend({
        utxos: [
          {
            vaultId: derived.record.id,
            txid: bytesToHex(detBytes(`e2e-txid-${idx}`, 32)),
            vout: 0,
            valueSat: 25_000n,
            lockingScriptHex: derived.record.lockingScriptHex,
            redeemScriptHex: derived.record.redeemScriptHex,
            pubkey32Hex: derived.record.pubkey32Hex,
            version: derived.record.version,
            spec: derived.record.spec,
            legSecrets: derived.legSecrets,
            usesCsCds: derived.record.usesCsCds,
            expectedScriptSigBytes: derived.record.expectedScriptSigBytes,
            fallbackScriptSigBytes: derived.record.fallbackScriptSigBytes,
            inputFillerBytes: derived.record.inputFillerBytes,
            fallbackFillerBytes: derived.record.fallbackFillerBytes,
            hybridBranch: c.hybridBranch,
            shrincsBranch: c.shrincsBranch,
            lmsStartQByLeg: { 0: 0, 1: 0, 2: 0 },
          },
        ],
        recipientAddress: destAddr,
        bchAmountSat: 0n,
        sendMaxBch: true,
        changeLockingScriptHex: derived.record.lockingScriptHex,
        feeRateSatPerByte: 1.15,
        opReturnText: `PQVault ${c.profile}${c.shrincsBranch ? `:${c.shrincsBranch}` : ""}`,
        prefix: "bitcoincash",
      });

      expect(signed.libauthVerification.standardValid).toBe(true);
      expect(signed.libauthVerification.consensusValid).toBe(true);
      expect(signed.inputs[0].vmMetrics.scriptSigBytes).toBeLessThanOrEqual(10_000);

      // Verify V3 AES-256-GCM backup round-trip (with embedded LMS high-water marks) on each profile
      if (c.shrincsBranch !== "fallback-slhdsa" && c.hybridBranch !== "migration-escape") {
        const lmsFloor =
          derived.record.lmsLegs.length > 0
            ? Object.fromEntries(derived.record.lmsLegs.map((l) => [l.legIndex, 1]))
            : undefined;
        const enc = await encryptVaultBackup({
          record: derived.record,
          legSecrets: derived.legSecrets,
          ...(lmsFloor ? { lmsMinNextQByLeg: lmsFloor } : {}),
          backupPassphrase: "test-backup-passphrase-123!",
        });
        expect(enc.format).toBe("pqvault-encrypted-backup-v3");
        if (c.profile === "hybrid-escape") {
          const escSec = derived.legSecrets[2];
          if (escSec && !("external" in escSec) && escSec.kind === "slhdsa-128s") {
            expect(JSON.stringify({ ...enc, ciphertextHex: "" })).not.toContain(
              bytesToHex(escSec.pubkey32)
            );
          }
        }
        const dec = await decryptVaultBackup(enc, "test-backup-passphrase-123!");
        expect(dec.format).toBe("v3");
        expect(dec.spec.profile).toBe(derived.record.version);
        expect(dec.legSecrets?.length).toBe(derived.legSecrets.length);
        if (lmsFloor) {
          expect(dec.lmsMinNextQByLeg).toEqual(lmsFloor);
        }
      }
    }
  }, 30_000);

  it("enforces Hardened-Only @bitauth/libauth BIP-32 m/20561'/... derivation, scheme bands (Pure < Hybrid < Dual < Composite), leg isolation, and unified v2-cashtokens on scheme 0'", () => {
    // 1. Purpose = 20561' (0x5051 = "PQ"), Pure PQ bands strictly precede Hybrids < Dual-Path < Composites
    expect(PQ_HD_PURPOSE).toBe(0x5051);
    expect(PQ_HD_SCHEMES.PURE_SLHDSA_128S).toBe(0);
    expect(PQ_HD_SCHEMES.PURE_FNDSA_512).toBe(1);
    expect(PQ_HD_SCHEMES.PURE_LMS_256).toBe(2);
    expect(PQ_HD_SCHEMES.PURE_LMS_192).toBe(3);
    expect(PQ_HD_SCHEMES.HYBRID_SLHDSA_128S).toBe(100);
    expect(PQ_HD_SCHEMES.HYBRID_FNDSA_512).toBe(101);
    expect(PQ_HD_SCHEMES.HYBRID_LMS_256).toBe(102);
    expect(PQ_HD_SCHEMES.HYBRID_LMS_192).toBe(103);
    expect(PQ_HD_SCHEMES.DUAL_PURE_LMS256_SLHDSA).toBe(200);
    expect(PQ_HD_SCHEMES.DUAL_SHRINCS_HYBRID).toBe(201);

    // Pure SLH-DSA-128s (`v2-cashtokens`) routes cleanly onto scheme' = 0'
    expect(schemeIdForVaultProfile("v2-cashtokens")).toBe(PQ_HD_SCHEMES.PURE_SLHDSA_128S);

    // Policy-hashed composite scheme lies strictly inside [0x40000000 .. 0x7fffffff]
    const compScheme = computeCompositeSchemeId(["secp256k1", "lms-m32-h5", "lms-m32-h5"]);
    expect(compScheme).toBeGreaterThanOrEqual(PQ_HD_COMPOSITE_FLAG);
    expect(compScheme).toBeLessThanOrEqual(0x7fffffff);
    const refDigest = sha256.hash(utf8ToBytes("PQ-POLICY-v1|and(secp256k1,lms-m32-h5,lms-m32-h5)"));
    const refScheme =
      (0x40000000 |
        (((refDigest[0] << 24) | (refDigest[1] << 16) | (refDigest[2] << 8) | refDigest[3]) &
          0x3fffffff)) >>>
      0;
    expect(compScheme).toBe(refScheme);

    // 2. Exact direct parity with @bitauth/libauth deriveHdPrivateNodeFromSeed + deriveHdPath + deriveHdPublicNode!
    const rootSeed64 = deriveBip39Seed64FromMnemonic(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      ""
    );
    const libauthMaster = deriveHdPrivateNodeFromSeed(rootSeed64);
    const libauthLeg0 = deriveHdPath(libauthMaster, "m/20561'/145'/0'/100'/0'/0'/0'");
    const libauthLeg1 = deriveHdPath(libauthMaster, "m/20561'/145'/0'/100'/0'/0'/1'");
    const libauthLeg2 = deriveHdPath(libauthMaster, "m/20561'/145'/0'/100'/0'/0'/2'");
    const libauthLeg0Pub = deriveHdPublicNode(libauthLeg0);

    const hybridMain0 = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "hybrid",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    expect(hybridMain0.record.derivationPath).toBe("m/20561'/145'/0'/100'/0'/0'");
    expect(hybridMain0.record.migrationDerivationPath).toBe("m/20561'/145'/0'/100'/0'/0'/2'");
    expect(hybridMain0.record.redeemScriptBytes).toBe(HYBRID_ESCAPE_REDEEM_BYTES);
    expect(hybridMain0.legSecrets).toHaveLength(3);

    const leg0 = hybridMain0.legSecrets[0];
    const leg1 = hybridMain0.legSecrets[1];
    const leg2 = hybridMain0.legSecrets[2];
    expect(!("external" in leg0) && leg0.kind === "secp256k1").toBe(true);
    expect(!("external" in leg1) && leg1.kind === "slhdsa-128s").toBe(true);
    expect(!("external" in leg2) && leg2.kind === "slhdsa-128s").toBe(true);
    if (!("external" in leg0) && leg0.kind === "secp256k1") {
      expect(bytesToHex(leg0.privKey32)).toBe(bytesToHex(libauthLeg0.privateKey));
      expect(bytesToHex(leg0.pubkey33)).toBe(bytesToHex(libauthLeg0Pub.publicKey));
    }
    if (!("external" in leg1) && leg1.kind === "slhdsa-128s") {
      expect(bytesToHex(leg1.seed48!)).toBe(
        bytesToHex(concatBytes(libauthLeg1.privateKey, libauthLeg1.chainCode.subarray(0, 16)))
      );
      expect(leg1.seed48!.length).toBe(48);
    }
    if (!("external" in leg2) && leg2.kind === "slhdsa-128s") {
      expect(bytesToHex(leg2.seed48!)).toBe(
        bytesToHex(concatBytes(libauthLeg2.privateKey, libauthLeg2.chainCode.subarray(0, 16)))
      );
      expect(leg2.seed48!.length).toBe(48);
    }

    // Verify 3-leg escape derivation on `hybrid-escape` matches libauth leg 2' directly!
    const escScheme = computeHybridEscapeSchemeId("slhdsa-128s", "slhdsa-128s");
    const libauthEscLeg2 = deriveHdPath(libauthMaster, `m/20561'/145'/0'/${escScheme}'/0'/0'/2'`);
    const hybridEsc0 = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "hybrid-escape",
      customLegs: [{ kind: "secp256k1" }, { kind: "slhdsa-128s" }, { kind: "slhdsa-128s" }],
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    expect(hybridEsc0.record.migrationDerivationPath).toBe(
      `m/20561'/145'/0'/${escScheme}'/0'/0'/2'`
    );
    expect(hybridEsc0.legSecrets).toHaveLength(3);
    const escLeg2 = hybridEsc0.legSecrets[2];
    expect(!("external" in escLeg2) && escLeg2.kind === "slhdsa-128s").toBe(true);
    if (!("external" in escLeg2) && escLeg2.kind === "slhdsa-128s") {
      expect(bytesToHex(escLeg2.seed48!)).toBe(
        bytesToHex(concatBytes(libauthEscLeg2.privateKey, libauthEscLeg2.chainCode.subarray(0, 16)))
      );
      expect(escLeg2.seed48!.length).toBe(48);
    }
    expect(formatPqMigrationKeyPath({ network: "mainnet", index: 0 })).toBe(
      "m/20561'/145'/0'/100'/0'/0'/2'"
    );
    expect(libauthLeg2.privateKey.length).toBe(32);

    // 3. Cross-network (145' vs 1'), account, change, and scheme isolation
    const hybridChip0 = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "chipnet",
      version: "hybrid",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    expect(hybridChip0.record.derivationPath).toBe("m/20561'/1'/0'/100'/0'/0'");
    expect(hybridChip0.record.pubkey32Hex).not.toBe(hybridMain0.record.pubkey32Hex);

    const hybridChange0 = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      change: 1,
      network: "mainnet",
      version: "hybrid",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    expect(hybridChange0.record.derivationPath).toBe("m/20561'/145'/0'/100'/1'/0'");
    expect(hybridChange0.record.pubkey32Hex).not.toBe(hybridMain0.record.pubkey32Hex);

    const lmsPure0 = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "lms-pure",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    const lmsHybrid0 = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "lms-hybrid",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    expect(lmsPure0.record.derivationPath).toBe("m/20561'/145'/0'/2'/0'/0'");
    expect(lmsHybrid0.record.derivationPath).toBe("m/20561'/145'/0'/102'/0'/0'");
    expect(lmsPure0.record.spec.legs[0].pubkeyHex).not.toBe(
      lmsHybrid0.record.spec.legs[1].pubkeyHex
    );

    // 4. Pure SLH-DSA-128s (`v2-cashtokens`) derives uniformly on scheme' = 0' via libauth BIP-32
    const pureSlh0 = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "v2-cashtokens",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    const libauthPureSlhLeg0 = deriveHdPath(libauthMaster, "m/20561'/145'/0'/0'/0'/0'/0'");
    expect(pureSlh0.record.derivationPath).toBe("m/20561'/145'/0'/0'/0'/0'");
    expect(pureSlh0.record.redeemScriptBytes).toBe(1412);
    expect(bytesToHex(pureSlh0.seed48!)).toBe(
      bytesToHex(concatBytes(libauthPureSlhLeg0.privateKey, libauthPureSlhLeg0.chainCode.subarray(0, 16)))
    );

    // 5. Reject non-hardened paths, M/ public paths, and out-of-range indices cleanly
    expect(() => assertHardenedOnlyPqPath("m/20561'/145'/0'/100'/0/0")).toThrow(/Non-hardened/);
    expect(() => assertHardenedOnlyPqPath("M/20561'/145'/0'/100'/0'/0'")).toThrow(/Non-hardened/);
    expect(() => formatPqHardenedPath([20561, -1])).toThrow(/Invalid hardened/);
    expect(() => formatPqHardenedPath([20561, 0x80000000])).toThrow(/Invalid hardened/);
    expect(formatPqHardenedPath([20561, 145, 0, 0, 0, 0, 0])).toBe(
      "m/20561'/145'/0'/0'/0'/0'/0'"
    );
  });

  it("verifies 4th variant hybrid-escape ((secp256k1 AND PQ_1) OR PQ_2) across all 4 PQ schemes, both branches, Bitauth parity, LMS scanning, and V3 backup round-trips", async () => {
    const allPqs: PqLegKind[] = ["slhdsa-128s", "lms-m32-h5", "lms-m24-h5", "fndsa-512"];
    // 1. All 16 combinations fit <= 10,000 B single-input standardness and parse canonical policy cleanly
    for (const pq1 of allPqs) {
      for (const pq2 of allPqs) {
        const est = estimateHybridEscape(pq1, pq2);
        expect(est.feasible).toBe(true);
        expect(est.redeemBytes).toBeGreaterThanOrEqual(HYBRID_ESCAPE_BLANK_REDEEM_BYTES);
        expect(est.redeemBytes).toBeLessThanOrEqual(HYBRID_ESCAPE_REDEEM_BYTES);
        expect(est.hybridScriptSigBytes).toBeLessThanOrEqual(10_000);
        expect(est.escapeScriptSigBytes).toBeLessThanOrEqual(10_000);

        const policyStr = formatCanonicalHybridEscapePolicy(pq1, pq2);
        expect(parseCanonicalHybridEscapePolicy(policyStr)).toEqual({ pq1, pq2 });
        const schemeId = computeHybridEscapeSchemeId(pq1, pq2);
        expect(schemeId).toBeGreaterThanOrEqual(PQ_HD_COMPOSITE_FLAG);
        expect(schemeId).toBeLessThanOrEqual(0x7fffffff);
      }
    }

    // 2. End-to-end derivation, Bitauth IDE parity, both-branch BCH_2026_05 VM execution,
    //    branch-aware LMS on-chain scanning, and V3 encrypted backup across diverse pairs!
    const rootSeed64 = deriveBip39Seed64FromMnemonic(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      "hybrid-escape-4th-variant"
    );
    const destAddr = "bitcoincash:qqqxuuuszlw7rfq9f4ewyyykkxp084lsfymg4km3w9";

    const pairs: Array<{ pq1: PqLegKind; pq2: PqLegKind; expectedRedeemBytes: number }> = [
      { pq1: "lms-m32-h5", pq2: "slhdsa-128s", expectedRedeemBytes: 311 },
      { pq1: "fndsa-512", pq2: "slhdsa-128s", expectedRedeemBytes: 311 },
      { pq1: "lms-m24-h5", pq2: "fndsa-512", expectedRedeemBytes: 305 },
      { pq1: "slhdsa-128s", pq2: "lms-m32-h5", expectedRedeemBytes: 311 },
      { pq1: "lms-m32-h5", pq2: "lms-m24-h5", expectedRedeemBytes: 305 },
    ];

    for (const [pIdx, pair] of pairs.entries()) {
      const derived = deriveDeterministicVault({
        rootSeed64,
        index: 0,
        network: "mainnet",
        version: "hybrid-escape",
        customLegs: [{ kind: "secp256k1" }, { kind: pair.pq1 }, { kind: pair.pq2 }],
        sourceMode: "pq-mnemonic",
        quantumSafe: true,
      });

      expect(derived.record.redeemScriptBytes).toBe(pair.expectedRedeemBytes);
      expect(derived.record.spec.profile).toBe("hybrid-escape");
      expect(derived.record.spec.escapePqKind).toBe(pair.pq2);
      expect(derived.record.spec.escapePkHashHex).toHaveLength(64);
      expect(derived.legSecrets).toHaveLength(3);

      // Privacy guarantee: raw escape PQ public key must NEVER appear in VaultRecord or shareable Bitauth template!
      const escSec = derived.legSecrets[2];
      const rawEscPkHex =
        !("external" in escSec) && escSec.kind === "slhdsa-128s"
          ? bytesToHex(escSec.pubkey32)
          : !("external" in escSec) && (escSec.kind === "lms-m32-h5" || escSec.kind === "lms-m24-h5")
            ? bytesToHex(escSec.keypair.publicKey)
            : !("external" in escSec) && escSec.kind === "fndsa-512"
              ? bytesToHex(escSec.pubkey897)
              : "";
      expect(rawEscPkHex.length).toBeGreaterThan(0);
      expect(JSON.stringify(derived.record)).not.toContain(rawEscPkHex);

      // Bitauth IDE template exact bytecode parity for every (PQ_1, PQ_2) pair!
      const tpl = buildHybridEscapeBitauthTemplate({
        secp256k1Pubkey33Hex: derived.record.spec.legs[0].pubkeyHex,
        pq1PubkeyHex: derived.record.spec.legs[1].pubkeyHex,
        pq1Kind: pair.pq1,
        pq2Kind: pair.pq2,
        escapePkHashHex: derived.record.spec.escapePkHashHex,
      });
      expect(JSON.stringify(tpl)).not.toContain(rawEscPkHex);
      const tplCompiler = walletTemplateToCompilerBch(tpl);
      const tplLock = tplCompiler.generateBytecode({ scriptId: "prevout_0", data: {} });
      expect(tplLock.success).toBe(true);
      if (tplLock.success) {
        expect(bytesToHex(tplLock.bytecode)).toBe(derived.record.lockingScriptHex);
      }

      // Sign & verify BOTH branches (<1> hybrid AND <0> migration-escape) on libauth BCH_2026_05 VM!
      const hybridTx = buildAndSignVaultSpend({
        utxos: [
          {
            vaultId: derived.record.id,
            txid: bytesToHex(detBytes(`he-hyb-${pIdx}`, 32)),
            vout: 0,
            valueSat: 30_000n,
            lockingScriptHex: derived.record.lockingScriptHex,
            redeemScriptHex: derived.record.redeemScriptHex,
            pubkey32Hex: derived.record.pubkey32Hex,
            version: "hybrid-escape",
            spec: derived.record.spec,
            legSecrets: derived.legSecrets,
            usesCsCds: derived.record.usesCsCds,
            expectedScriptSigBytes: derived.record.expectedScriptSigBytes,
            fallbackScriptSigBytes: derived.record.fallbackScriptSigBytes,
            inputFillerBytes: derived.record.inputFillerBytes,
            fallbackFillerBytes: derived.record.fallbackFillerBytes,
            hybridBranch: "hybrid",
            lmsStartQByLeg: { 1: 4, 2: 9 },
          },
        ],
        recipientAddress: destAddr,
        bchAmountSat: 0n,
        sendMaxBch: true,
        changeLockingScriptHex: derived.record.lockingScriptHex,
        feeRateSatPerByte: 1.15,
        prefix: "bitcoincash",
      });
      expect(hybridTx.libauthVerification.standardValid).toBe(true);
      expect(hybridTx.inputs[0].hybridBranchUsed).toBe("hybrid");
      expect(hybridTx.inputs[0].vmMetrics.scriptSigBytes).toBeLessThanOrEqual(10_000);

      const escapeTx = buildAndSignVaultSpend({
        utxos: [
          {
            vaultId: derived.record.id,
            txid: bytesToHex(detBytes(`he-esc-${pIdx}`, 32)),
            vout: 1,
            valueSat: 30_000n,
            lockingScriptHex: derived.record.lockingScriptHex,
            redeemScriptHex: derived.record.redeemScriptHex,
            pubkey32Hex: derived.record.pubkey32Hex,
            version: "hybrid-escape",
            spec: derived.record.spec,
            legSecrets: derived.legSecrets,
            usesCsCds: derived.record.usesCsCds,
            expectedScriptSigBytes: derived.record.expectedScriptSigBytes,
            fallbackScriptSigBytes: derived.record.fallbackScriptSigBytes,
            inputFillerBytes: derived.record.inputFillerBytes,
            fallbackFillerBytes: derived.record.fallbackFillerBytes,
            hybridBranch: "migration-escape",
            lmsStartQByLeg: { 1: 5, 2: 9 },
          },
        ],
        recipientAddress: destAddr,
        bchAmountSat: 0n,
        sendMaxBch: true,
        changeLockingScriptHex: derived.record.lockingScriptHex,
        feeRateSatPerByte: 1.15,
        prefix: "bitcoincash",
      });
      expect(escapeTx.libauthVerification.standardValid).toBe(true);
      expect(escapeTx.inputs[0].hybridBranchUsed).toBe("migration-escape");
      expect(escapeTx.inputs[0].vmMetrics.signatureCheckCount).toBe(0);
      expect(escapeTx.inputs[0].vmMetrics.scriptSigBytes).toBeLessThanOrEqual(10_000);

      // Verify branch-aware LMS on-chain scanning reconstructs exact q on BOTH leg 1 (offset 65) and leg 2 (offset 0)!
      if (derived.record.lmsLegs.length > 0) {
        const decHyb = decodeTransactionBch(hexToBytes(hybridTx.rawHex));
        const decEsc = decodeTransactionBch(hexToBytes(escapeTx.rawHex));
        expect(typeof decHyb).not.toBe("string");
        expect(typeof decEsc).not.toBe("string");
        if (typeof decHyb !== "string" && typeof decEsc !== "string") {
          const scanned = scanLmsMaxQFromDecodedInputs({
            redeemScriptHex: derived.record.redeemScriptHex,
            lmsLegs: derived.record.lmsLegs,
            branchFlagPushIndex: derived.record.branchFlagPushIndex,
            unlockingBytecodes: [
              decHyb.inputs[0].unlockingBytecode,
              decEsc.inputs[0].unlockingBytecode,
            ],
          });
          if (pair.pq1 === "lms-m32-h5" || pair.pq1 === "lms-m24-h5") {
            expect(scanned[1]).toBe(4);
          }
          if (pair.pq2 === "lms-m32-h5" || pair.pq2 === "lms-m24-h5") {
            expect(scanned[2]).toBe(9);
          }
        }
      }

      // Verify V3 AES-256-GCM backup round-trip preserves escape leg + LMS counters + privacy!
      const lmsFloor =
        derived.record.lmsLegs.length > 0
          ? Object.fromEntries(derived.record.lmsLegs.map((l) => [l.legIndex, l.legIndex === 1 ? 5 : 10]))
          : undefined;
      const enc = await encryptVaultBackup({
        record: derived.record,
        legSecrets: derived.legSecrets,
        ...(lmsFloor ? { lmsMinNextQByLeg: lmsFloor } : {}),
        backupPassphrase: "hybrid-escape-backup-pass-2026!",
      });
      expect(JSON.stringify({ ...enc, ciphertextHex: "" })).not.toContain(rawEscPkHex);
      const dec = await decryptVaultBackup(enc, "hybrid-escape-backup-pass-2026!");
      expect(dec.spec.profile).toBe("hybrid-escape");
      expect(dec.spec.escapePqKind).toBe(pair.pq2);
      expect(dec.legSecrets.length).toBe(3);
      if (lmsFloor) {
        expect(dec.lmsMinNextQByLeg).toEqual(lmsFloor);
      }
    }

    // 3. Strict NULLFAIL check on LMS & FN-DSA-512 CDS plug-ins inside hybrid-escape router!
    for (const kind of ["lms-m32-h5", "lms-m24-h5", "fndsa-512"] as const) {
      const pkRaw =
        kind === "lms-m32-h5"
          ? lms32Kp0.publicKey
          : kind === "lms-m24-h5"
            ? lms24Kps[0].publicKey
            : fndsaKp.publicKey;
      const escHashHex = bytesToHex(computeUniversalEscapePkHash32(kind, pkRaw));
      const comp = compileUniversalVault(
        {
          profile: "hybrid-escape",
          legs: [
            { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk0) },
            { kind, pubkeyHex: bytesToHex(pkRaw) },
          ],
          escapePqKind: kind,
          escapePkHashHex: escHashHex,
        },
        "bitcoincash"
      );
      const { tx, sourceOutputs, mid32, sighash32 } = makeDummyTxForVault(
        comp.lockingScript,
        comp.redeemScript
      );
      const schnorr64 = bchSchnorrSign(secpSk0, sighash32);
      const compoundPk = buildUniversalCompoundPubkey(secpPk0, kind, pkRaw);
      const cdsBody = getCanonicalPqCdsBodyBytes(kind);
      const escBuilder = getCanonicalHybridEscapeBuilderBytes();

      // Empty compound_sig -> strict NULLFAIL false (0) on hybrid branch
      tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(
        [new Uint8Array(0), mid32, compoundPk, cdsBody, Uint8Array.of(1)],
        comp.redeemScript
      );
      expect(evaluateInputWithLibauth(tx, sourceOutputs, 0).consensusValid).toBe(false);

      // 66B empty pq_sig bypass attempt -> abort on hybrid branch
      const emptyPq66 = concatBytes(Uint8Array.of(0x40), schnorr64, Uint8Array.of(0x61));
      tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(
        [emptyPq66, mid32, compoundPk, cdsBody, Uint8Array.of(1)],
        comp.redeemScript
      );
      expect(evaluateInputWithLibauth(tx, sourceOutputs, 0).consensusValid).toBe(false);

      // Empty esc_sig on escape branch -> false (0)
      tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(
        [
          new Uint8Array(0),
          detBytes("dummy-esc-msg", 32),
          pkRaw,
          cdsBody,
          escBuilder,
          new Uint8Array(0),
        ],
        comp.redeemScript
      );
      expect(evaluateInputWithLibauth(tx, sourceOutputs, 0).consensusValid).toBe(false);
    }

    // 4. Optional live BCHN C++ differential oracle verification across ALL 4 PQ schemes (both branches!)
    const bchnBin = fileURLToPath(
      new URL("../../../formal/bchn-diff/build/bchn_vm_eval", import.meta.url)
    );
    if (existsSync(bchnBin)) {
      const bchnCases: Array<{ pq1: PqLegKind; pq2: PqLegKind }> = [
        { pq1: "slhdsa-128s", pq2: "slhdsa-128s" },
        { pq1: "lms-m32-h5", pq2: "slhdsa-128s" },
        { pq1: "fndsa-512", pq2: "slhdsa-128s" },
        { pq1: "lms-m24-h5", pq2: "fndsa-512" },
        { pq1: "slhdsa-128s", pq2: "lms-m32-h5" },
      ];
      const requests: Array<{
        id: string;
        txHex: string;
        inputIndex: number;
        sourceOutputs: Array<{ valueSat: number; lockingScriptHex: string }>;
        libauthMetrics: ReturnType<typeof buildAndSignVaultSpend>["inputs"][0]["vmMetrics"];
      }> = [];

      for (const [idx, pair] of bchnCases.entries()) {
        const d = deriveDeterministicVault({
          rootSeed64,
          index: 10 + idx,
          network: "mainnet",
          version: "hybrid-escape",
          customLegs: [{ kind: "secp256k1" }, { kind: pair.pq1 }, { kind: pair.pq2 }],
          sourceMode: "pq-mnemonic",
          quantumSafe: true,
        });
        for (const branch of ["hybrid", "migration-escape"] as const) {
          const signed = buildAndSignVaultSpend({
            utxos: [
              {
                vaultId: d.record.id,
                txid: bytesToHex(detBytes(`bchn-${idx}-${branch}`, 32)),
                vout: 0,
                valueSat: 35_000n,
                lockingScriptHex: d.record.lockingScriptHex,
                redeemScriptHex: d.record.redeemScriptHex,
                pubkey32Hex: d.record.pubkey32Hex,
                version: "hybrid-escape",
                spec: d.record.spec,
                legSecrets: d.legSecrets,
                usesCsCds: d.record.usesCsCds,
                expectedScriptSigBytes: d.record.expectedScriptSigBytes,
                fallbackScriptSigBytes: d.record.fallbackScriptSigBytes,
                inputFillerBytes: d.record.inputFillerBytes,
                fallbackFillerBytes: d.record.fallbackFillerBytes,
                hybridBranch: branch,
                lmsStartQByLeg: { 1: 0, 2: 0 },
              },
            ],
            recipientAddress: destAddr,
            bchAmountSat: 0n,
            sendMaxBch: true,
            changeLockingScriptHex: d.record.lockingScriptHex,
            feeRateSatPerByte: 1.15,
            prefix: "bitcoincash",
          });
          requests.push({
            id: `${pair.pq1}|${pair.pq2}|${branch}`,
            txHex: signed.rawHex,
            inputIndex: 0,
            sourceOutputs: [{ valueSat: 35_000, lockingScriptHex: d.record.lockingScriptHex }],
            libauthMetrics: signed.inputs[0].vmMetrics,
          });
        }
      }

      const stdinPayload =
        requests
          .map((r) =>
            JSON.stringify({
              id: r.id,
              txHex: r.txHex,
              inputIndex: r.inputIndex,
              sourceOutputs: r.sourceOutputs,
            })
          )
          .join("\n") + "\n";

      const proc = spawnSync(bchnBin, [], {
        input: stdinPayload,
        encoding: "utf8",
        maxBuffer: 10 * 1024 * 1024,
      });
      expect(proc.status).toBe(0);
      const lines = proc.stdout.trim().split("\n").filter(Boolean);
      expect(lines.length).toBe(requests.length);
      for (let i = 0; i < requests.length; i++) {
        const res = JSON.parse(lines[i]) as {
          id: string;
          consensusValid: boolean;
          standardValid: boolean;
          opCost: number;
          hashIters: number;
          sigChecks: number;
        };
        const exp = requests[i];
        expect(res.id).toBe(exp.id);
        expect(res.consensusValid).toBe(true);
        expect(res.standardValid).toBe(true);
        expect(res.hashIters).toBe(exp.libauthMetrics.hashDigestIterations);
        expect(res.sigChecks).toBe(exp.libauthMetrics.signatureCheckCount);
        expect(res.opCost).toBeLessThanOrEqual(exp.libauthMetrics.maximumOperationCost);
        // BCHN C++ charges 1 opCost/byte for OP_DEFINE function storage (e.g. 613+1291=1904 for SLH-DSA),
        // slightly above libauth next.8's operationCost; verify tight bound on both engines.
        expect(res.opCost - exp.libauthMetrics.standardOperationCost).toBeGreaterThanOrEqual(0);
        expect(res.opCost - exp.libauthMetrics.standardOperationCost).toBeLessThan(10_000);
      }
    }
  }, 90_000);

  it("supports sole-owner Legacy P2SH20 end-to-end (12B HASH160 self-pin, 3.../2... Base58, unified change 0' HD derivation, libauth + BCHN VM, Backup v3 tamper guard, external cosigner rejection)", async () => {
    const rootSeed64 = deriveBip39Seed64FromMnemonic(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      "pqvault-p2sh20-suite"
    );
    const destAddr = "bitcoincash:qqqxuuuszlw7rfq9f4ewyyykkxp084lsfymg4km3w9";

    // 1. Sole-owner security guard MUST reject external cosigner legs with P2SH20
    expect(() =>
      compileUniversalVault(
        {
          profile: "composite",
          lockingType: "p2sh20",
          legs: [
            { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk0), external: true },
            { kind: "lms-m32-h5", pubkeyHex: bytesToHex(lms32Kp0.publicKey) },
          ],
        },
        "bitcoincash"
      )
    ).toThrow(/sole-owner/i);
    expect(() =>
      deriveDeterministicVault({
        rootSeed64,
        index: 0,
        network: "mainnet",
        version: "composite",
        lockingType: "p2sh20",
        customLegs: [
          { kind: "secp256k1", externalPubkeyHex: bytesToHex(secpPk0) },
          { kind: "lms-m32-h5" },
        ],
        sourceMode: "pq-mnemonic",
        quantumSafe: true,
      })
    ).toThrow(/sole-owner/i);

    // 2. Shared HD derivation path: P2SH20 shares the exact same m/20561'/.../0'/index' keys as P2SH32
    //    (cross-format collision/replay is cryptographically impossible due to distinct 12B [0] preamble,
    //    scriptCode = redeemScript, and OP_UTXOBYTECODE / hashUtxos locking script commitments!)
    const p32Hybrid = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "hybrid",
      lockingType: "p2sh32",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    const p20Hybrid = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "hybrid",
      lockingType: "p2sh20",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    expect(p32Hybrid.record.derivationPath).toBe("m/20561'/145'/0'/100'/0'/0'");
    expect(p20Hybrid.record.derivationPath).toBe("m/20561'/145'/0'/100'/0'/0'");
    expect(p20Hybrid.record.pubkey32Hex).toBe(p32Hybrid.record.pubkey32Hex);
    expect(p20Hybrid.record.redeemScriptHex).not.toBe(p32Hybrid.record.redeemScriptHex);
    expect(p20Hybrid.record.lockingScriptHex).not.toBe(p32Hybrid.record.lockingScriptHex);
    expect(p20Hybrid.record.cashAddr).not.toBe(p32Hybrid.record.cashAddr);
    expect(p20Hybrid.record.id).toContain(":p2sh20:");
    expect(p20Hybrid.record.id).not.toBe(p32Hybrid.record.id);
    expect(p20Hybrid.record.lockingType).toBe("p2sh20");
    expect(p20Hybrid.record.spec.lockingType).toBe("p2sh20");
    expect(p20Hybrid.record.redeemScriptHex.startsWith(HYBRID_P2SH20_PREAMBLE_HEX)).toBe(true);
    expect(p20Hybrid.record.lockingScriptHex.length).toBe(46); // 23 B: a914<20B>87
    expect(p20Hybrid.record.legacyAddr?.startsWith("3")).toBe(true);

    // Legacy Base58 P2SH address round-trips through decodeAddress back to exact 23B locking script
    const decodedLegacyMain = decodeAddress(p20Hybrid.record.legacyAddr!, "bitcoincash", true);
    expect(decodedLegacyMain.type).toBe("p2sh20");
    expect(bytesToHex(decodedLegacyMain.lockingScript)).toBe(p20Hybrid.record.lockingScriptHex);
    expect(decodedLegacyMain.cashAddr).toBe(p20Hybrid.record.cashAddr);

    // Chipnet legacy Base58 P2SH address starts with '2'
    const p20Chipnet = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "chipnet",
      version: "hybrid",
      lockingType: "p2sh20",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    expect(p20Chipnet.record.legacyAddr?.startsWith("2")).toBe(true);
    expect(bytesToHex(decodeAddress(p20Chipnet.record.legacyAddr!, "bchtest", true).lockingScript)).toBe(
      p20Chipnet.record.lockingScriptHex
    );

    // 3. Bitauth IDE template exact locking-script parity for P2SH20 across Default Hybrid (100'), Escape, & Pure SLH-DSA
    const hybridP20TplLock = walletTemplateToCompilerBch(
      buildHybridBitauthTemplate({
        secp256k1Pubkey33Hex: p20Hybrid.record.spec.legs[0].pubkeyHex,
        slhdsaPubkey32Hex: p20Hybrid.record.spec.legs[1].pubkeyHex,
        escapePkHashHex: p20Hybrid.record.spec.escapePkHashHex,
        lockingType: "p2sh20",
      })
    ).generateBytecode({ scriptId: "prevout_0", data: {} });
    expect(hybridP20TplLock.success).toBe(true);
    if (hybridP20TplLock.success) {
      expect(bytesToHex(hybridP20TplLock.bytecode)).toBe(p20Hybrid.record.lockingScriptHex);
    }

    const p20Esc = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "hybrid-escape",
      lockingType: "p2sh20",
      customLegs: [{ kind: "secp256k1" }, { kind: "slhdsa-128s" }, { kind: "slhdsa-128s" }],
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    const escP20TplLock = walletTemplateToCompilerBch(
      buildHybridEscapeBitauthTemplate({
        secp256k1Pubkey33Hex: p20Esc.record.spec.legs[0].pubkeyHex,
        slhdsaPubkey32Hex: p20Esc.record.spec.legs[1].pubkeyHex,
        escapePkHashHex: p20Esc.record.spec.escapePkHashHex,
        lockingType: "p2sh20",
      })
    ).generateBytecode({ scriptId: "prevout_0", data: {} });
    expect(escP20TplLock.success).toBe(true);
    if (escP20TplLock.success) {
      expect(bytesToHex(escP20TplLock.bytecode)).toBe(p20Esc.record.lockingScriptHex);
    }

    const p20PureSlh = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "v2-cashtokens",
      lockingType: "p2sh20",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    const pureP20TplLock = walletTemplateToCompilerBch(
      buildVaultBitauthTemplate({
        pubkey32Hex: p20PureSlh.record.spec.legs[0].pubkeyHex,
        lockingType: "p2sh20",
      })
    ).generateBytecode({ scriptId: "prevout_0", data: {} });
    expect(pureP20TplLock.success).toBe(true);
    if (pureP20TplLock.success) {
      expect(bytesToHex(pureP20TplLock.bytecode)).toBe(p20PureSlh.record.lockingScriptHex);
    }

    // 4. Watch-only & Backup v3 round-trip (plus lockingType tamper rejection!)
    const watchP20 = createWatchOnlyVault({
      spec: p20Hybrid.record.spec,
      network: "mainnet",
    });
    expect(watchP20.cashAddr).toBe(p20Hybrid.record.cashAddr);
    expect(watchP20.legacyAddr).toBe(p20Hybrid.record.legacyAddr);
    expect(watchP20.lockingType).toBe("p2sh20");

    const encP20 = await encryptVaultBackup({
      record: p20Hybrid.record,
      legSecrets: p20Hybrid.legSecrets,
      backupPassphrase: "p2sh20-backup-passphrase-2026!",
    });
    const decP20 = await decryptVaultBackup(encP20, "p2sh20-backup-passphrase-2026!");
    expect(decP20.spec.lockingType).toBe("p2sh20");

    // Flipping spec.lockingType in a P2SH20 backup file MUST be rejected!
    const tamperedBackup = {
      ...encP20,
      spec: { ...encP20.spec, lockingType: "p2sh32" as const },
    };
    await expect(
      decryptVaultBackup(tamperedBackup, "p2sh20-backup-passphrase-2026!")
    ).rejects.toThrow(/lockingType/i);

    // 5. End-to-end signing & BCH_2026_05 VM verification (libauth + optional BCHN C++ oracle)
    const p20Lms = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "lms-pure",
      lockingType: "p2sh20",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    const p20FndsaPure = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "fndsa-pure",
      lockingType: "p2sh20",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    const p20CompPure = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "composite",
      customLegs: [{ kind: "lms-m32-h5" }, { kind: "lms-m32-h5" }],
      lockingType: "p2sh20",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    const p20CompHybrid = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "composite",
      customLegs: [{ kind: "secp256k1" }, { kind: "lms-m32-h5" }, { kind: "lms-m32-h5" }],
      lockingType: "p2sh20",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });

    const spendCases: Array<{
      id: string;
      derived: ReturnType<typeof deriveDeterministicVault>;
      hybridBranch?: "hybrid" | "migration-escape";
    }> = [
      { id: "p2sh20-hybrid", derived: p20Hybrid, hybridBranch: "hybrid" },
      { id: "p2sh20-hybrid-esc", derived: p20Hybrid, hybridBranch: "migration-escape" },
      { id: "p2sh20-escape-hyb", derived: p20Esc, hybridBranch: "hybrid" },
      { id: "p2sh20-escape-mig", derived: p20Esc, hybridBranch: "migration-escape" },
      { id: "p2sh20-slh-pure", derived: p20PureSlh },
      { id: "p2sh20-lms-pure", derived: p20Lms },
      { id: "p2sh20-fndsa-pure", derived: p20FndsaPure },
      { id: "p2sh20-comp-pure", derived: p20CompPure },
      { id: "p2sh20-comp-hyb", derived: p20CompHybrid },
    ];

    const bchnReqs: Array<{
      id: string;
      txHex: string;
      inputIndex: number;
      sourceOutputs: Array<{ valueSat: number; lockingScriptHex: string }>;
    }> = [];

    for (const [idx, c] of spendCases.entries()) {
      const signed = buildAndSignVaultSpend({
        utxos: [
          {
            vaultId: c.derived.record.id,
            txid: bytesToHex(detBytes(`p20-spend-${idx}`, 32)),
            vout: 0,
            valueSat: 35_000n,
            lockingScriptHex: c.derived.record.lockingScriptHex,
            redeemScriptHex: c.derived.record.redeemScriptHex,
            pubkey32Hex: c.derived.record.pubkey32Hex,
            version: c.derived.record.version,
            spec: c.derived.record.spec,
            legSecrets: c.derived.legSecrets,
            usesCsCds: c.derived.record.usesCsCds,
            expectedScriptSigBytes: c.derived.record.expectedScriptSigBytes,
            fallbackScriptSigBytes: c.derived.record.fallbackScriptSigBytes,
            inputFillerBytes: c.derived.record.inputFillerBytes,
            fallbackFillerBytes: c.derived.record.fallbackFillerBytes,
            hybridBranch: c.hybridBranch,
            lmsStartQByLeg: { 0: 0, 1: 0, 2: 0 },
          },
        ],
        recipientAddress: destAddr,
        bchAmountSat: 0n,
        sendMaxBch: true,
        changeLockingScriptHex: c.derived.record.lockingScriptHex,
        feeRateSatPerByte: 1.15,
        prefix: "bitcoincash",
      });
      expect(signed.libauthVerification.standardValid).toBe(true);
      expect(signed.libauthVerification.consensusValid).toBe(true);
      expect(signed.inputs[0].vmMetrics.scriptSigBytes).toBeLessThanOrEqual(10_000);
      bchnReqs.push({
        id: c.id,
        txHex: signed.rawHex,
        inputIndex: 0,
        sourceOutputs: [{ valueSat: 35_000, lockingScriptHex: c.derived.record.lockingScriptHex }],
      });
    }

    const bchnBin = new URL("../../../formal/bchn-diff/bchn_script_oracle", import.meta.url).pathname;
    if (existsSync(bchnBin)) {
      const proc = spawnSync(bchnBin, [], {
        input: bchnReqs.map((r) => JSON.stringify(r)).join("\n") + "\n",
        encoding: "utf8",
        maxBuffer: 10 * 1024 * 1024,
      });
      expect(proc.status).toBe(0);
      const lines = proc.stdout.trim().split("\n").filter(Boolean);
      expect(lines.length).toBe(bchnReqs.length);
      for (let i = 0; i < bchnReqs.length; i++) {
        const res = JSON.parse(lines[i]) as {
          id: string;
          consensusValid: boolean;
          standardValid: boolean;
        };
        expect(res.id).toBe(bchnReqs[i].id);
        expect(res.consensusValid).toBe(true);
        expect(res.standardValid).toBe(true);
      }
    }
  }, 60_000);

  it("verifies v4.1 Profile A (router_a: (secp0 AND slh1) OR slh2) canonical SHA256 pins, Bitauth parity, Mode 1/2 aggregation, and tamper rejection on BCH_2026_05 VM", async () => {
    // 1. Canonical SHA-256 verification for all 7 v4 modules
    expect(buildV4CsCdsTail().toBytes().length).toBe(V4_CS_CDS_TAIL_BYTES);
    expect(bytesToHex(sha256.hash(buildV4CsCdsTail().toBytes()))).toBe(V4_CS_CDS_TAIL_SHA256);

    expect(buildV4HybridCdsPrefix().toBytes().length).toBe(V4_HYBRID_CDS_PREFIX_BYTES);
    expect(bytesToHex(sha256.hash(buildV4HybridCdsPrefix().toBytes()))).toBe(V4_HYBRID_CDS_PREFIX_SHA256);

    expect(buildV4VerifierBody().toBytes().length).toBe(V4_VERIFIER_BODY_BYTES);
    expect(bytesToHex(sha256.hash(buildV4VerifierBody().toBytes()))).toBe(V4_VERIFIER_BODY_SHA256);

    expect(buildV4S16Flush().toBytes().length).toBe(V4_S16_FLUSH_BYTES);
    expect(bytesToHex(sha256.hash(buildV4S16Flush().toBytes()))).toBe(V4_S16_FLUSH_SHA256);

    expect(buildV4TokInPrefix().toBytes().length).toBe(V4_TOK_IN_PREFIX_BYTES);
    expect(bytesToHex(sha256.hash(buildV4TokInPrefix().toBytes()))).toBe(V4_TOK_IN_PREFIX_SHA256);

    expect(buildV4TokOutPrefix().toBytes().length).toBe(V4_TOK_OUT_PREFIX_BYTES);
    expect(bytesToHex(sha256.hash(buildV4TokOutPrefix().toBytes()))).toBe(V4_TOK_OUT_PREFIX_SHA256);

    expect(buildV4TxBuilder().toBytes().length).toBe(V4_TX_BUILDER_BYTES);
    expect(bytesToHex(sha256.hash(buildV4TxBuilder().toBytes()))).toBe(V4_TX_BUILDER_SHA256);

    // 2. Hardened BIP-32 derivation on scheme 104' (secp0=0', slh1=1', slh2=2') + shell/router invariants
    const rootSeed64 = deriveBip39Seed64FromMnemonic(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      "v4-router-a-suite"
    );
    const derived = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "hybrid-v4",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    expect(derived.record.derivationPath).toBe("m/20561'/145'/0'/104'/0'/0'");
    expect(derived.record.migrationDerivationPath).toBe("m/20561'/145'/0'/104'/0'/0'/2'");
    expect(derived.record.redeemScriptBytes).toBe(V4_SHELL_BYTES);
    expect(derived.record.redeemScriptHex.startsWith(V4_SHELL_PREFIX_HEX)).toBe(true);
    expect(derived.record.redeemScriptHex.endsWith(V4_SHELL_SUFFIX_HEX)).toBe(true);
    expect(buildV4RouterAForSpec(derived.record.spec).length).toBe(V4_ROUTER_A_BYTES);

    // Privacy: slh2 raw pubkey never leaks into public record or shareable Bitauth template
    const slh2Leg = derived.legSecrets[2];
    expect(!("external" in slh2Leg) && slh2Leg.kind === "slhdsa-128s").toBe(true);
    if (!("external" in slh2Leg) && slh2Leg.kind === "slhdsa-128s") {
      expect(JSON.stringify(derived.record)).not.toContain(bytesToHex(slh2Leg.pubkey32));
    }

    // 3. Bitauth IDE exact locking-script parity for both P2SH32 and sole-owner P2SH20
    for (const lockingType of ["p2sh32", "p2sh20"] as const) {
      const v = deriveDeterministicVault({
        rootSeed64,
        index: 0,
        network: "mainnet",
        version: "hybrid-v4",
        lockingType,
        sourceMode: "pq-mnemonic",
        quantumSafe: true,
      });
      const tpl = buildV4RouterABitauthTemplate({
        secp256k1Pubkey33Hex: v.record.spec.legs[0].pubkeyHex,
        slhdsaPubkey32Hex: v.record.spec.legs[1].pubkeyHex,
        escapePkHashHex: v.record.spec.escapePkHashHex,
        lockingType,
      });
      expect(JSON.stringify(tpl)).not.toContain("\u2014");
      const lockRes = walletTemplateToCompilerBch(tpl).generateBytecode({
        scriptId: "prevout_a",
        data: {},
      });
      expect(lockRes.success).toBe(true);
      if (lockRes.success) {
        expect(bytesToHex(lockRes.bytecode)).toBe(v.record.lockingScriptHex);
      }
    }

    // 4. Aggregated 12-input Hybrid spend (Mode 1 cs_cds_tail: 1 leader 9,844 B + 11 followers @ 59 B)
    const tokenDest = "bitcoincash:zqqxuuuszlw7rfq9f4ewyyykkxp084lsfyuzxg4h3k";
    const cat = "33".repeat(32);
    const makeUtxos = (count: number, hybridBranch: "hybrid" | "migration-escape") =>
      Array.from({ length: count }, (_, idx) => ({
        vaultId: derived.record.id,
        txid: bytesToHex(detBytes(`v4-${hybridBranch}-${idx}`, 32)),
        vout: idx % 4,
        valueSat: idx === 0 ? 80_000n : 1_500n,
        lockingScriptHex: derived.record.lockingScriptHex,
        redeemScriptHex: derived.record.redeemScriptHex,
        pubkey32Hex: derived.record.pubkey32Hex,
        version: "hybrid-v4" as const,
        spec: derived.record.spec,
        legSecrets: derived.legSecrets,
        usesCsCds: true,
        expectedScriptSigBytes: derived.record.expectedScriptSigBytes,
        fallbackScriptSigBytes: derived.record.fallbackScriptSigBytes,
        inputFillerBytes: derived.record.inputFillerBytes,
        fallbackFillerBytes: derived.record.fallbackFillerBytes,
        hybridBranch,
        ...(idx === 1 ? { token: { amount: "5000", category: cat } } : {}),
      }));

    const hybridAgg = buildAndSignVaultSpend({
      utxos: makeUtxos(12, "hybrid"),
      recipientAddress: tokenDest,
      bchAmountSat: 0n,
      sendMaxBch: true,
      sweepAllTokens: true,
      changeLockingScriptHex: derived.record.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      prefix: "bitcoincash",
    });
    expect(hybridAgg.libauthVerification.standardValid).toBe(true);
    expect(hybridAgg.inputs[0].vmMetrics.scriptSigBytes).toBe(V4_A_HYBRID_AGG_SCRIPTSIG_BYTES);
    for (let k = 1; k < 12; k++) {
      expect(hybridAgg.inputs[k].vmMetrics.scriptSigBytes).toBe(V4_FOLLOWER_SCRIPTSIG_BYTES);
    }
    expect(hybridAgg.sizeBytes).toBeLessThan(12_000);

    // 5. Aggregated 12-input Q-Day Escape spend (Mode 2 tx_builder: 1 leader 10,000 B, 0 SigChecks + 11 followers @ 59 B)
    const escapeAgg = buildAndSignVaultSpend({
      utxos: makeUtxos(12, "migration-escape"),
      recipientAddress: tokenDest,
      bchAmountSat: 0n,
      sendMaxBch: true,
      sweepAllTokens: true,
      changeLockingScriptHex: derived.record.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      prefix: "bitcoincash",
    });
    expect(escapeAgg.libauthVerification.standardValid).toBe(true);
    expect(escapeAgg.inputs[0].vmMetrics.signatureCheckCount).toBe(0);
    expect(escapeAgg.inputs[0].vmMetrics.scriptSigBytes).toBe(V4_A_ESCAPE_SCRIPTSIG_BYTES);
    for (let k = 1; k < 12; k++) {
      expect(escapeAgg.inputs[k].vmMetrics.scriptSigBytes).toBe(V4_FOLLOWER_SCRIPTSIG_BYTES);
    }

    // 6. Adversarial tamper checks on Mode 2 escape TX
    const decEsc = decodeTransactionBch(hexToBytes(escapeAgg.rawHex));
    expect(typeof decEsc).not.toBe("string");
    if (typeof decEsc !== "string") {
      const srcOuts: Output[] = makeUtxos(12, "migration-escape").map((u) => ({
        valueSatoshis: u.valueSat,
        lockingBytecode: hexToBytes(u.lockingScriptHex),
        ...(u.token ? { token: { amount: BigInt(u.token.amount), category: hexToBytes(u.token.category) } } : {}),
      }));
      // Follower pointing to another follower (index 2 -> 1) MUST FAIL
      const badFollower = {
        ...decEsc,
        inputs: decEsc.inputs.map((inp, idx) =>
          idx === 2
            ? { ...inp, unlockingBytecode: buildP2sh32ScriptSig([encodeScriptNum(1)], hexToBytes(derived.record.redeemScriptHex)) }
            : inp
        ),
      };
      expect(evaluateInputWithLibauth(badFollower, srcOuts, 2).consensusValid).toBe(false);

      // Dual-leader under tx_builder (<64B guard) MUST FAIL
      const dualLeader = {
        ...decEsc,
        inputs: decEsc.inputs.map((inp, idx) =>
          idx === 1 ? { ...inp, unlockingBytecode: decEsc.inputs[0].unlockingBytecode } : inp
        ),
      };
      expect(evaluateInputWithLibauth(dualLeader, srcOuts, 0).consensusValid).toBe(false);

      // Replaying leader scriptSig onto outpoint #1 MUST FAIL (37B outpoint pin!)
      expect(evaluateInputWithLibauth(dualLeader, srcOuts, 1).consensusValid).toBe(false);
    }

    // 7. Backup v3 round-trip
    const enc = await encryptVaultBackup({
      record: derived.record,
      legSecrets: derived.legSecrets,
      backupPassphrase: "v4-router-a-backup-pass-2026!",
    });
    const dec = await decryptVaultBackup(enc, "v4-router-a-backup-pass-2026!");
    expect(dec.spec.profile).toBe("hybrid-v4");
    expect(dec.legSecrets).toHaveLength(3);
  }, 60_000);

  it("verifies v4.1 Profile B (router_b: Schnorr OR slh) derivation, Bitauth parity, 315 B classical & 0-CS escape aggregation, key privacy, and tamper rejection on BCH_2026_05 VM", async () => {
    // 1. Hardened BIP-32 derivation on scheme 105' (secp0=0', slh_esc=1') + 57 B shell / 153 B router_b
    const rootSeed64 = deriveBip39Seed64FromMnemonic(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      "v4-router-b-suite"
    );
    const derived = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "hybrid-v4-b",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    expect(derived.record.derivationPath).toBe("m/20561'/145'/0'/105'/0'/0'");
    expect(derived.record.migrationDerivationPath).toBe("m/20561'/145'/0'/105'/0'/0'/1'");
    expect(derived.record.redeemScriptBytes).toBe(V4_SHELL_BYTES);
    expect(derived.record.redeemScriptHex.startsWith(V4_SHELL_PREFIX_HEX)).toBe(true);
    expect(derived.record.redeemScriptHex.endsWith(V4_SHELL_SUFFIX_HEX)).toBe(true);
    const routerB = buildV4RouterBForSpec(derived.record.spec);
    expect(routerB.length).toBe(V4_ROUTER_B_BYTES);

    // Privacy: escape SLH pubkey never leaks into public record; raw secp_pk never leaks into router_b
    const secpPkHex = derived.record.spec.legs[0].pubkeyHex;
    expect(bytesToHex(routerB)).not.toContain(secpPkHex);
    const slhEscLeg = derived.legSecrets[1];
    expect(!("external" in slhEscLeg) && slhEscLeg.kind === "slhdsa-128s").toBe(true);
    if (!("external" in slhEscLeg) && slhEscLeg.kind === "slhdsa-128s") {
      expect(JSON.stringify(derived.record)).not.toContain(bytesToHex(slhEscLeg.pubkey32));
    }

    // 2. Bitauth IDE exact locking-script parity for both P2SH32 and sole-owner P2SH20
    for (const lockingType of ["p2sh32", "p2sh20"] as const) {
      const v = deriveDeterministicVault({
        rootSeed64,
        index: 0,
        network: "mainnet",
        version: "hybrid-v4-b",
        lockingType,
        sourceMode: "pq-mnemonic",
        quantumSafe: true,
      });
      const tpl = buildV4RouterBBitauthTemplate({
        secp256k1Pubkey33Hex: v.record.spec.legs[0].pubkeyHex,
        escapePkHashHex: v.record.spec.escapePkHashHex,
        lockingType,
      });
      expect(JSON.stringify(tpl)).not.toContain("\u2014");
      const lockRes = walletTemplateToCompilerBch(tpl).generateBytecode({
        scriptId: "prevout_b",
        data: {},
      });
      expect(lockRes.success).toBe(true);
      if (lockRes.success) {
        expect(bytesToHex(lockRes.bytecode)).toBe(v.record.lockingScriptHex);
      }
    }

    const tokenDest = "bitcoincash:zqqxuuuszlw7rfq9f4ewyyykkxp084lsfyuzxg4h3k";
    const cat = "44".repeat(32);
    const makeUtxos = (count: number, hybridBranch: "hybrid" | "migration-escape") =>
      Array.from({ length: count }, (_, idx) => ({
        vaultId: derived.record.id,
        txid: bytesToHex(detBytes(`v4b-${hybridBranch}-${idx}`, 32)),
        vout: idx % 4,
        valueSat: idx === 0 ? 80_000n : 1_500n,
        lockingScriptHex: derived.record.lockingScriptHex,
        redeemScriptHex: derived.record.redeemScriptHex,
        pubkey32Hex: derived.record.pubkey32Hex,
        version: "hybrid-v4-b" as const,
        spec: derived.record.spec,
        legSecrets: derived.legSecrets,
        usesCsCds: true,
        expectedScriptSigBytes: derived.record.expectedScriptSigBytes,
        fallbackScriptSigBytes: derived.record.fallbackScriptSigBytes,
        fallbackFillerBytes: derived.record.fallbackFillerBytes,
        hybridBranch,
        ...(idx === 1 ? { token: { amount: "5000", category: cat } } : {}),
      }));

    // 3. Aggregated 12-input Classical Schnorr spend (1 leader 315 B + 11 followers @ 59 B)
    const classicalAgg = buildAndSignVaultSpend({
      utxos: makeUtxos(12, "hybrid"),
      recipientAddress: tokenDest,
      bchAmountSat: 0n,
      sendMaxBch: true,
      sweepAllTokens: true,
      changeLockingScriptHex: derived.record.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      prefix: "bitcoincash",
    });
    expect(classicalAgg.libauthVerification.standardValid).toBe(true);
    expect(classicalAgg.inputs[0].vmMetrics.scriptSigBytes).toBe(V4_B_CLASSICAL_SCRIPTSIG_BYTES);
    for (let k = 1; k < 12; k++) {
      expect(classicalAgg.inputs[k].vmMetrics.scriptSigBytes).toBe(V4_FOLLOWER_SCRIPTSIG_BYTES);
    }
    expect(classicalAgg.sizeBytes).toBeLessThan(1_700);

    // 4. Single-input + Aggregated 12-input Q-Day Escape spend (10,000 B exact, 0 SigChecks, never reveals secp_pk!)
    const escapeSingle = buildAndSignVaultSpend({
      utxos: makeUtxos(1, "migration-escape"),
      recipientAddress: tokenDest,
      bchAmountSat: 0n,
      sendMaxBch: true,
      changeLockingScriptHex: derived.record.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      prefix: "bitcoincash",
    });
    expect(escapeSingle.libauthVerification.standardValid).toBe(true);
    expect(escapeSingle.inputs[0].vmMetrics.signatureCheckCount).toBe(0);
    expect(escapeSingle.inputs[0].vmMetrics.scriptSigBytes).toBe(V4_B_ESCAPE_SCRIPTSIG_BYTES);
    expect(escapeSingle.rawHex).not.toContain(secpPkHex);

    const escapeAgg = buildAndSignVaultSpend({
      utxos: makeUtxos(12, "migration-escape"),
      recipientAddress: tokenDest,
      bchAmountSat: 0n,
      sendMaxBch: true,
      sweepAllTokens: true,
      changeLockingScriptHex: derived.record.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      prefix: "bitcoincash",
    });
    expect(escapeAgg.libauthVerification.standardValid).toBe(true);
    expect(escapeAgg.inputs[0].vmMetrics.signatureCheckCount).toBe(0);
    expect(escapeAgg.inputs[0].vmMetrics.scriptSigBytes).toBe(V4_B_ESCAPE_SCRIPTSIG_BYTES);
    expect(escapeAgg.rawHex).not.toContain(secpPkHex);
    for (let k = 1; k < 12; k++) {
      expect(escapeAgg.inputs[k].vmMetrics.scriptSigBytes).toBe(V4_FOLLOWER_SCRIPTSIG_BYTES);
    }

    // 5. Adversarial tamper checks
    const decCls = decodeTransactionBch(hexToBytes(classicalAgg.rawHex));
    expect(typeof decCls).not.toBe("string");
    if (typeof decCls !== "string") {
      const srcOuts: Output[] = makeUtxos(12, "hybrid").map((u) => ({
        valueSatoshis: u.valueSat,
        lockingBytecode: hexToBytes(u.lockingScriptHex),
        ...(u.token ? { token: { amount: BigInt(u.token.amount), category: hexToBytes(u.token.category) } } : {}),
      }));
      // Stripping mandatory <-1> from a 0x61 classical leader MUST FAIL
      const strippedLeader = {
        ...decCls,
        inputs: decCls.inputs.map((inp, idx) =>
          idx === 0 ? { ...inp, unlockingBytecode: inp.unlockingBytecode.subarray(1) } : inp
        ),
      };
      expect(evaluateInputWithLibauth(strippedLeader, srcOuts, 0).consensusValid).toBe(false);
    }

    const decEsc = decodeTransactionBch(hexToBytes(escapeAgg.rawHex));
    expect(typeof decEsc).not.toBe("string");
    if (typeof decEsc !== "string") {
      const srcOuts: Output[] = makeUtxos(12, "migration-escape").map((u) => ({
        valueSatoshis: u.valueSat,
        lockingBytecode: hexToBytes(u.lockingScriptHex),
        ...(u.token ? { token: { amount: BigInt(u.token.amount), category: hexToBytes(u.token.category) } } : {}),
      }));
      // Dual-leader under tx_builder (<64B guard) & cross-outpoint replay MUST FAIL
      const dualLeader = {
        ...decEsc,
        inputs: decEsc.inputs.map((inp, idx) =>
          idx === 1 ? { ...inp, unlockingBytecode: decEsc.inputs[0].unlockingBytecode } : inp
        ),
      };
      expect(evaluateInputWithLibauth(dualLeader, srcOuts, 0).consensusValid).toBe(false);
      expect(evaluateInputWithLibauth(dualLeader, srcOuts, 1).consensusValid).toBe(false);
    }

    // 6. Backup v3 round-trip
    const enc = await encryptVaultBackup({
      record: derived.record,
      legSecrets: derived.legSecrets,
      backupPassphrase: "v4-router-b-backup-pass-2026!",
    });
    const dec = await decryptVaultBackup(enc, "v4-router-b-backup-pass-2026!");
    expect(dec.spec.profile).toBe("hybrid-v4-b");
    expect(dec.legSecrets).toHaveLength(2);
  }, 60_000);

  it("verifies v4.1 Profile C (router_c: Pure SLH-DSA-128s) derivation, Bitauth parity, ephemeral cs_cds_tail & 0-CS tx_builder aggregation, and tamper rejection on BCH_2026_05 VM", async () => {
    // 1. Hardened BIP-32 derivation on scheme 4' (Pure PQ band, zero secp256k1 keys at rest) + 57 B shell / 89 B router_c
    const rootSeed64 = deriveBip39Seed64FromMnemonic(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      "v4-router-c-suite"
    );
    const derived = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "pure-v4-c",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    expect(derived.record.derivationPath).toBe("m/20561'/145'/0'/4'/0'/0'");
    expect(derived.record.migrationDerivationPath).toBeUndefined();
    expect(derived.record.spec.legs).toHaveLength(1);
    expect(derived.legSecrets).toHaveLength(1);
    expect(derived.record.redeemScriptBytes).toBe(V4_SHELL_BYTES);
    expect(derived.record.redeemScriptHex.startsWith(V4_SHELL_PREFIX_HEX)).toBe(true);
    expect(derived.record.redeemScriptHex.endsWith(V4_SHELL_SUFFIX_HEX)).toBe(true);
    const routerC = buildV4RouterCForSpec(derived.record.spec);
    expect(routerC.length).toBe(V4_ROUTER_C_BYTES);

    // Watch-only round-trip with 32B SLH-DSA pubkey + version="pure-v4-c"
    const watched = createWatchOnlyVault({
      pubkey32Hex: derived.record.spec.legs[0].pubkeyHex,
      network: "mainnet",
      version: "pure-v4-c",
    });
    expect(watched.version).toBe("pure-v4-c");
    expect(watched.cashAddr).toBe(derived.record.cashAddr);

    // 2. Bitauth IDE exact locking-script parity for both P2SH32 and sole-owner P2SH20
    for (const lockingType of ["p2sh32", "p2sh20"] as const) {
      const v = deriveDeterministicVault({
        rootSeed64,
        index: 0,
        network: "mainnet",
        version: "pure-v4-c",
        lockingType,
        sourceMode: "pq-mnemonic",
        quantumSafe: true,
      });
      const tpl = buildV4RouterCBitauthTemplate({
        slhdsaPubkey32Hex: v.record.spec.legs[0].pubkeyHex,
        lockingType,
      });
      expect(JSON.stringify(tpl)).not.toContain("\u2014");
      const lockRes = walletTemplateToCompilerBch(tpl).generateBytecode({
        scriptId: "prevout_c",
        data: {},
      });
      expect(lockRes.success).toBe(true);
      if (lockRes.success) {
        expect(bytesToHex(lockRes.bytecode)).toBe(v.record.lockingScriptHex);
      }
    }

    const tokenDest = "bitcoincash:zqqxuuuszlw7rfq9f4ewyyykkxp084lsfyuzxg4h3k";
    const cat = "55".repeat(32);
    const makeUtxos = (count: number, hybridBranch: "hybrid" | "migration-escape") =>
      Array.from({ length: count }, (_, idx) => ({
        vaultId: derived.record.id,
        txid: bytesToHex(detBytes(`v4c-${hybridBranch}-${idx}`, 32)),
        vout: idx % 4,
        valueSat: idx === 0 ? 80_000n : 1_500n,
        lockingScriptHex: derived.record.lockingScriptHex,
        redeemScriptHex: derived.record.redeemScriptHex,
        pubkey32Hex: derived.record.pubkey32Hex,
        version: "pure-v4-c" as const,
        spec: derived.record.spec,
        legSecrets: derived.legSecrets,
        usesCsCds: true,
        expectedScriptSigBytes: derived.record.expectedScriptSigBytes,
        fallbackScriptSigBytes: derived.record.fallbackScriptSigBytes,
        inputFillerBytes: derived.record.inputFillerBytes,
        fallbackFillerBytes: derived.record.fallbackFillerBytes,
        hybridBranch,
        ...(idx === 1 ? { token: { amount: "5000", category: cat } } : {}),
      }));

    // 3. Mode 1 (ephemeral cs_cds_tail): single (9,586 B) + aggregated 12-input (9,589 B leader + 11 followers @ 59 B)
    const csCdsSingle = buildAndSignVaultSpend({
      utxos: makeUtxos(1, "hybrid"),
      recipientAddress: tokenDest,
      bchAmountSat: 0n,
      sendMaxBch: true,
      changeLockingScriptHex: derived.record.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      prefix: "bitcoincash",
    });
    expect(csCdsSingle.libauthVerification.standardValid).toBe(true);
    expect(csCdsSingle.inputs[0].vmMetrics.scriptSigBytes).toBe(V4_C_CS_CDS_SINGLE_SCRIPTSIG_BYTES);

    const csCdsAgg = buildAndSignVaultSpend({
      utxos: makeUtxos(12, "hybrid"),
      recipientAddress: tokenDest,
      bchAmountSat: 0n,
      sendMaxBch: true,
      sweepAllTokens: true,
      changeLockingScriptHex: derived.record.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      prefix: "bitcoincash",
    });
    expect(csCdsAgg.libauthVerification.standardValid).toBe(true);
    expect(csCdsAgg.inputs[0].vmMetrics.scriptSigBytes).toBe(V4_C_CS_CDS_AGG_SCRIPTSIG_BYTES);
    for (let k = 1; k < 12; k++) {
      expect(csCdsAgg.inputs[k].vmMetrics.scriptSigBytes).toBe(V4_FOLLOWER_SCRIPTSIG_BYTES);
    }
    expect(csCdsAgg.sizeBytes).toBeLessThan(12_000);

    // 4. Mode 2 (tx_builder, 0 OP_CHECKSIG): single (10,000 B) + aggregated 12-input (10,000 B leader + 11 followers @ 59 B)
    const txBldSingle = buildAndSignVaultSpend({
      utxos: makeUtxos(1, "migration-escape"),
      recipientAddress: tokenDest,
      bchAmountSat: 0n,
      sendMaxBch: true,
      changeLockingScriptHex: derived.record.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      prefix: "bitcoincash",
    });
    expect(txBldSingle.libauthVerification.standardValid).toBe(true);
    expect(txBldSingle.inputs[0].vmMetrics.signatureCheckCount).toBe(0);
    expect(txBldSingle.inputs[0].vmMetrics.scriptSigBytes).toBe(V4_C_ESCAPE_SCRIPTSIG_BYTES);

    const txBldAgg = buildAndSignVaultSpend({
      utxos: makeUtxos(12, "migration-escape"),
      recipientAddress: tokenDest,
      bchAmountSat: 0n,
      sendMaxBch: true,
      sweepAllTokens: true,
      changeLockingScriptHex: derived.record.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      prefix: "bitcoincash",
    });
    expect(txBldAgg.libauthVerification.standardValid).toBe(true);
    expect(txBldAgg.inputs[0].vmMetrics.signatureCheckCount).toBe(0);
    expect(txBldAgg.inputs[0].vmMetrics.scriptSigBytes).toBe(V4_C_ESCAPE_SCRIPTSIG_BYTES);
    for (let k = 1; k < 12; k++) {
      expect(txBldAgg.inputs[k].vmMetrics.scriptSigBytes).toBe(V4_FOLLOWER_SCRIPTSIG_BYTES);
    }

    // 5. Adversarial tamper checks on Mode 2 TX
    const decEsc = decodeTransactionBch(hexToBytes(txBldAgg.rawHex));
    expect(typeof decEsc).not.toBe("string");
    if (typeof decEsc !== "string") {
      const srcOuts: Output[] = makeUtxos(12, "migration-escape").map((u) => ({
        valueSatoshis: u.valueSat,
        lockingBytecode: hexToBytes(u.lockingScriptHex),
        ...(u.token ? { token: { amount: BigInt(u.token.amount), category: hexToBytes(u.token.category) } } : {}),
      }));
      const dualLeader = {
        ...decEsc,
        inputs: decEsc.inputs.map((inp, idx) =>
          idx === 1 ? { ...inp, unlockingBytecode: decEsc.inputs[0].unlockingBytecode } : inp
        ),
      };
      expect(evaluateInputWithLibauth(dualLeader, srcOuts, 0).consensusValid).toBe(false);
      expect(evaluateInputWithLibauth(dualLeader, srcOuts, 1).consensusValid).toBe(false);
    }

    // 6. Backup v3 round-trip
    const enc = await encryptVaultBackup({
      record: derived.record,
      legSecrets: derived.legSecrets,
      backupPassphrase: "v4-router-c-backup-pass-2026!",
    });
    const dec = await decryptVaultBackup(enc, "v4-router-c-backup-pass-2026!");
    expect(dec.spec.profile).toBe("pure-v4-c");
    expect(dec.legSecrets).toHaveLength(1);
  }, 60_000);
});
