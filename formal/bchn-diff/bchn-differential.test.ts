/**
 * Comprehensive Fresh BCHN Master C++ (`bchn_vm_eval`) vs `@bitauth/libauth` (`BCH_2026_05`)
 * Differential Verification, NIST ACVP FIPS 205 KAT, Boundary-Stress & Adversarial Mutation Suite.
 *
 * Run from repository root:
 *   npx vitest run --config formal/bchn-diff/vitest.config.mts formal/bchn-diff/bchn-differential.test.ts
 */

import { afterAll, describe, expect, it } from "vitest";
import {
  type Output,
  type TransactionBch,
  generateSigningSerializationBch,
  ripemd160,
} from "@bitauth/libauth";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import { bytesToHex, concatBytes, hexToBytes } from "../../src/lib/crypto/bytes";
import { hash256 } from "../../src/lib/bch/cashaddr";
import { slhdsaKeygenSeeded, slhdsaSign, slhdsaVerify } from "../../src/lib/crypto/slhdsa128s";
import {
  bchSchnorrSign,
  encodeHybridSchnorrCompoundSig,
  encodeUniversalHybridCompoundSig,
  secp256k1DerivePubkey33,
} from "../../src/lib/crypto/schnorr";
import { buildHybridCompoundPubkey } from "../../src/lib/crypto/secp256k1-check";
import { lmsKeygenSeeded, lmsSign } from "../../src/lib/crypto/lms";
import { fndsa512KeygenSeeded, fndsa512Sign, fndsa512Verify } from "../../src/lib/crypto/fndsa512";
import {
  FNDSA512_N,
  computeFndsa512KeyCommit,
  packFndsaLanes,
} from "../../src/lib/crypto/fndsa512-check";
import {
  buildFndsa512WitnessPushes,
  encodeFndsa512CdsSig,
} from "../../src/lib/vault/fndsa-script";
import {
  buildSlhDsaCheckDataSigScript,
  encodeMinimalPush,
} from "../../src/lib/vault/script";
import {
  OP_1,
  OP_2DUP,
  OP_DEFINE,
  OP_INVOKE,
  OP_VERIFY,
  ScriptBuilder,
} from "../../src/lib/vault/opcodes";
import {
  HYBRID_ESCAPE_BUILDER_BYTES,
  HYBRID_ESCAPE_BUILDER_SHA256,
  HYBRID_ESCAPE_FILLER_BYTES,
  HYBRID_ESCAPE_HYBRID_SCRIPTSIG_BYTES,
  HYBRID_ESCAPE_REDEEM_BYTES,
  HYBRID_ESCAPE_SCRIPTSIG_BYTES,
  HYBRID_P2SH20_PREAMBLE_HEX,
  HYBRID_PREAMBLE_HEX,
  HYBRID_PREFIX_BYTES,
  HYBRID_PREFIX_SHA256,
  HYBRID_SLHDSA_CDS_BODY_BYTES,
  HYBRID_SLHDSA_CDS_BODY_SHA256,
  HYBRID_VERIFIER_BODY_BYTES,
  HYBRID_VERIFIER_BODY_SHA256,
  buildHybridPrefix,
  buildHybridVerifierBody,
  buildP2sh32ScriptSig,
  buildUniversalCompoundPubkey,
  buildUniversalHybridEscapeRedeemScript,
  compileUniversalVault,
  computeHybMigV2Digest,
  computeUniversalEscapePkHash32,
  emitP2sh32SelfPinPreamble,
  extractHybridEscapePkHashFromRedeem,
  getCanonicalHybridEscapeBuilderBytes,
  getCanonicalHybridSlhdsaCdsBodyBytes,
  getCanonicalHybridVerifierBodyBytes,
  getCanonicalPqCdsBodyBytes,
} from "../../src/lib/vault/composite-script";
import { evaluateInputWithLibauth } from "../../src/lib/vault/vm";
import {
  type DiffComparison,
  type DiffVector,
  runDifferentialBatch,
} from "./bchn-oracle";

// ─── Deterministic Helpers ───────────────────────────────────────────────────

function detBytes(tag: string, len: number): Uint8Array {
  const out = new Uint8Array(len);
  let ctr = 0;
  let off = 0;
  while (off < len) {
    const h = sha256(new TextEncoder().encode(`${tag}:${ctr++}`));
    const take = Math.min(h.length, len - off);
    out.set(h.subarray(0, take), off);
    off += take;
  }
  return out;
}

const DEST_P2PKH = concatBytes(
  Uint8Array.of(0x76, 0xa9, 20),
  detBytes("diff-dest-pkh", 20),
  Uint8Array.of(0x88, 0xac)
);

const TEST_CATEGORY = hexToBytes(
  "a6991db9220eeb1c5aabd037c607d2e7973efe67a995298bd1d0b3783f023ce5"
);

const FN_SLH_TAG = Uint8Array.of(0x53, 0x4c, 0x48); // 'SLH'

function makeTxAndSighash(
  lockingScript: Uint8Array,
  coveredBytecode: Uint8Array,
  opts?: {
    sighashType?: number;
    valueSatoshis?: bigint;
    outputValueSatoshis?: bigint;
    sourceToken?: Output["token"];
    destToken?: Output["token"];
    locktime?: number;
    extraInputs?: Array<{
      lockingBytecode: Uint8Array;
      valueSatoshis: bigint;
      token?: Output["token"];
    }>;
    extraOutputs?: Output[];
    inputIndex?: number;
    txTag?: string;
  }
): {
  tx: TransactionBch;
  sourceOutputs: Output[];
  inputIndex: number;
  mid32: Uint8Array;
  sighash32: Uint8Array;
} {
  const sighashType = opts?.sighashType ?? 0x61;
  const inputIndex = opts?.inputIndex ?? 0;
  const tag = opts?.txTag ?? "diff-prev";

  const mainSource: Output = {
    valueSatoshis: opts?.valueSatoshis ?? 100_000n,
    lockingBytecode: lockingScript,
    ...(opts?.sourceToken ? { token: opts.sourceToken } : {}),
  };

  const sourceOutputs: Output[] = [];
  if (opts?.extraInputs && opts.extraInputs.length > 0) {
    const total = opts.extraInputs.length + 1;
    let extraIdx = 0;
    for (let i = 0; i < total; i++) {
      if (i === inputIndex) {
        sourceOutputs.push(mainSource);
      } else {
        const ex = opts.extraInputs[extraIdx++];
        sourceOutputs.push({
          valueSatoshis: ex.valueSatoshis,
          lockingBytecode: ex.lockingBytecode,
          ...(ex.token ? { token: ex.token } : {}),
        });
      }
    }
  } else {
    sourceOutputs.push(mainSource);
  }

  const inputs = sourceOutputs.map((_, i) => ({
    outpointTransactionHash: detBytes(`${tag}-in-${i}`, 32),
    outpointIndex: i,
    sequenceNumber: 0xffffffff,
    unlockingBytecode: i === inputIndex ? new Uint8Array(0) : Uint8Array.of(0x51),
  }));

  const outputs: Output[] = [
    {
      valueSatoshis: opts?.outputValueSatoshis ?? 85_000n,
      lockingBytecode: DEST_P2PKH,
      ...(opts?.destToken ? { token: opts.destToken } : {}),
    },
    ...(opts?.extraOutputs ?? []),
  ];

  const tx: TransactionBch = {
    version: 2,
    locktime: opts?.locktime ?? 0,
    inputs,
    outputs,
  };

  const preimage = generateSigningSerializationBch(
    { inputIndex, sourceOutputs, transaction: tx },
    { coveredBytecode, signingSerializationType: Uint8Array.of(sighashType) }
  );
  const mid32 = sha256(preimage);
  const sighash32 = sha256(mid32);
  return { tx, sourceOutputs, inputIndex, mid32, sighash32 };
}

function cloneTxWithUnlock(tx: TransactionBch, inputIndex: number, unlock: Uint8Array): TransactionBch {
  return {
    ...tx,
    inputs: tx.inputs.map((inp, idx) =>
      idx === inputIndex ? { ...inp, unlockingBytecode: unlock } : { ...inp }
    ),
  };
}

function signFndsaFor8Blocks(sk: Uint8Array, vk: Uint8Array, msg32: Uint8Array, tag = "fn") {
  for (let attempt = 1; attempt <= 64; attempt++) {
    const sig = fndsa512Sign(sk, msg32, detBytes(`${tag}-${attempt}`, 48));
    if (!fndsa512Verify(vk, sig, msg32)) {
      throw new Error("FN-DSA self-verify failed");
    }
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
  sourceOutputs: Output[],
  inputIndex = 0,
  tag = "slh"
) {
  for (let attempt = 1; attempt <= 20; attempt++) {
    const slhSig = slhdsaSign(sk, msg32, { addrnd: detBytes(`${tag}-${attempt}`, 16) });
    const candTx = cloneTxWithUnlock(tx, inputIndex, buildUnlock(slhSig));
    const m = evaluateInputWithLibauth(candTx, sourceOutputs, inputIndex);
    if (m.standardValid) return { slhSig, tx: candTx, attempt };
    if (!m.consensusValid) {
      throw new Error(`SLH-DSA failed consensus on attempt ${attempt}: ${m.consensusError}`);
    }
  }
  throw new Error("SLH-DSA did not pass standard limits within 20 attempts");
}

/** Compute FIPS 205 Section 11.2 H_msg(R, PK.seed, PK.root, M) (pure mode, empty ctx). */
function fips205HMsg(
  skPrf: Uint8Array,
  pkSeed: Uint8Array,
  pkRoot: Uint8Array,
  msg32: Uint8Array,
  addrnd16: Uint8Array
): { r: Uint8Array; digest30: Uint8Array; idxTree: bigint; idxLeaf: number } {
  const r = hmac(
    sha256,
    skPrf,
    concatBytes(addrnd16, Uint8Array.of(0, 0), msg32)
  ).subarray(0, 16);
  const inner = sha256(concatBytes(r, pkSeed, pkRoot, Uint8Array.of(0, 0), msg32));
  const digest30 = sha256(concatBytes(r, pkSeed, inner, new Uint8Array(4))).subarray(0, 30);
  let tree = 0n;
  for (let i = 0; i < 7; i++) tree = (tree << 8n) | BigInt(digest30[21 + i]);
  const idxTree = tree & ((1n << 54n) - 1n);
  const idxLeaf = ((digest30[28] << 8) | digest30[29]) & 0x1ff;
  return { r, digest30, idxTree, idxLeaf };
}

/** Find a deterministic 16B addrnd hitting a desired predicate on FIPS 205 digest30. */
function grindAddrndForDigest(
  sk: Uint8Array,
  msg32: Uint8Array,
  pred: (d: { digest30: Uint8Array; idxTree: bigint; idxLeaf: number }) => boolean,
  prefix: string,
  maxTries = 100_000
): { addrnd: Uint8Array; digest30: Uint8Array; idxTree: bigint; idxLeaf: number } {
  const skPrf = sk.subarray(16, 32);
  const pkSeed = sk.subarray(32, 48);
  const pkRoot = sk.subarray(48, 64);
  const addrnd = new Uint8Array(16);
  const tagBytes = sha256(new TextEncoder().encode(prefix));
  addrnd.set(tagBytes.subarray(0, 12), 0);
  for (let ctr = 0; ctr < maxTries; ctr++) {
    addrnd[12] = (ctr >>> 24) & 0xff;
    addrnd[13] = (ctr >>> 16) & 0xff;
    addrnd[14] = (ctr >>> 8) & 0xff;
    addrnd[15] = ctr & 0xff;
    const res = fips205HMsg(skPrf, pkSeed, pkRoot, msg32, addrnd);
    if (pred(res)) {
      return { addrnd: addrnd.slice(), ...res };
    }
  }
  throw new Error(`Predicate ${prefix} not satisfied within ${maxTries} tries`);
}

/** Extract all 35 base-16 WOTS+ digits (32 msg + 3 csum) for a 16-byte message. */
function wotsDigits16(msg16: Uint8Array): number[] {
  const out: number[] = [];
  let csum = 0;
  for (let i = 0; i < 16; i++) {
    const hi = msg16[i] >>> 4;
    const lo = msg16[i] & 0x0f;
    out.push(hi, lo);
    csum += 30 - hi - lo;
  }
  out.push((csum >>> 8) & 0x0f, (csum >>> 4) & 0x0f, csum & 0x0f);
  return out;
}

/** Build a non-minimal push (OP_PUSHDATA1 / OP_PUSHDATA2 / OP_PUSHDATA4) for negative tests. */
function encodeNonMinimalPush(data: Uint8Array, opcode: 0x4c | 0x4d | 0x4e): Uint8Array {
  const n = data.length;
  if (opcode === 0x4c) {
    return concatBytes(Uint8Array.of(0x4c, n & 0xff), data);
  }
  if (opcode === 0x4d) {
    return concatBytes(Uint8Array.of(0x4d, n & 0xff, (n >>> 8) & 0xff), data);
  }
  return concatBytes(
    Uint8Array.of(0x4e, n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff),
    data
  );
}

// Track global differential telemetry across all tests in this suite
let totalVectorsEvaluated = 0;
const profileParityRows: Array<{
  profile: string;
  scriptSigBytes: number;
  bchnStdOpCost: number;
  libauthStdOpCost: number;
  opDefineDelta: number;
  residualDelta: number;
  bchnHashIters: number;
  libauthHashIters: number;
  sigChecks: number;
}> = [];

function verifyBatch(vectors: DiffVector[]): DiffComparison[] {
  const res = runDifferentialBatch(vectors);
  totalVectorsEvaluated += res.length;
  return res;
}

// ─── Shared Deterministic Test Keys & Canonical Production Modules ───────────

const secpSk0 = detBytes("diff-secp-sk-0", 32);
const secpPk0 = secp256k1DerivePubkey33(secpSk0);
const secpSk1 = detBytes("diff-secp-sk-1", 32);
const secpPk1 = secp256k1DerivePubkey33(secpSk1);

const slhKp = slhdsaKeygenSeeded(detBytes("diff-slh-seed-0", 48));
const escSlhKp = slhdsaKeygenSeeded(detBytes("diff-esc-slh-seed-0", 48));
const escSlhPkHash = computeUniversalEscapePkHash32("slhdsa-128s", escSlhKp.publicKey);
const lms32Kp0 = lmsKeygenSeeded(detBytes("diff-lms32-seed-0", 48), "lms-m32-h5");
const lms32Kp1 = lmsKeygenSeeded(detBytes("diff-lms32-seed-1", 48), "lms-m32-h5");
const lms32Kp2 = lmsKeygenSeeded(detBytes("diff-lms32-seed-2", 48), "lms-m32-h5");
const lms24Kps = Array.from({ length: 5 }, (_, i) =>
  lmsKeygenSeeded(detBytes(`diff-lms24-seed-${i}`, 48), "lms-m24-h5")
);
const fndsaKp = fndsa512KeygenSeeded(detBytes("diff-fndsa-seed-0", 48));

const SLH_CDS_BODY = getCanonicalHybridSlhdsaCdsBodyBytes();
const ESC_BUILDER = getCanonicalHybridEscapeBuilderBytes();
const HYB_COMPOUND_PK66 = buildHybridCompoundPubkey(secpPk0, slhKp.publicKey);
const HYB_FILLER = new Uint8Array(HYBRID_ESCAPE_FILLER_BYTES);

// Reusable compiled canonical 317 B Universal Hybrid + Q-Day Escape contracts (P2SH32 & P2SH20)
const HYBRID_P2SH32 = compileUniversalVault(
  {
    profile: "hybrid",
    legs: [
      { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk0) },
      { kind: "slhdsa-128s", pubkeyHex: bytesToHex(slhKp.publicKey) },
    ],
    escapePqKind: "slhdsa-128s",
    escapePkHashHex: bytesToHex(escSlhPkHash),
    lockingType: "p2sh32",
  },
  "bitcoincash"
);

const HYBRID_P2SH20 = compileUniversalVault(
  {
    profile: "hybrid",
    legs: [
      { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk0) },
      { kind: "slhdsa-128s", pubkeyHex: bytesToHex(slhKp.publicKey) },
    ],
    escapePqKind: "slhdsa-128s",
    escapePkHashHex: bytesToHex(escSlhPkHash),
    lockingType: "p2sh20",
  },
  "bitcoincash"
);

function buildHybridBranch1Unlock(
  compoundSig: Uint8Array,
  mid32: Uint8Array,
  compoundPk: Uint8Array,
  redeemScript: Uint8Array,
  opts?: {
    cdsBody?: Uint8Array;
    filler?: Uint8Array | null;
    branchFlag?: Uint8Array;
  }
): Uint8Array {
  const cdsBody = opts?.cdsBody ?? SLH_CDS_BODY;
  const filler = opts?.filler === undefined ? HYB_FILLER : opts.filler;
  const branchFlag = opts?.branchFlag ?? Uint8Array.of(1);
  const pushes = [
    compoundSig,
    mid32,
    compoundPk,
    cdsBody,
    ...(filler !== null ? [filler] : []),
    branchFlag,
  ];
  return buildP2sh32ScriptSig(pushes, redeemScript);
}

function buildHybridBranch0Unlock(
  escSig: Uint8Array,
  escMsg32: Uint8Array,
  escPkWire: Uint8Array,
  redeemScript: Uint8Array,
  opts?: {
    cdsBody?: Uint8Array;
    builder?: Uint8Array;
    filler?: Uint8Array | null;
    branchFlag?: Uint8Array;
  }
): Uint8Array {
  const cdsBody = opts?.cdsBody ?? SLH_CDS_BODY;
  const builder = opts?.builder ?? ESC_BUILDER;
  const filler = opts?.filler === undefined ? HYB_FILLER : opts.filler;
  const branchFlag = opts?.branchFlag ?? new Uint8Array(0);
  const pushes = [
    escSig,
    escMsg32,
    escPkWire,
    cdsBody,
    builder,
    ...(filler !== null ? [filler] : []),
    branchFlag,
  ];
  return buildP2sh32ScriptSig(pushes, redeemScript);
}

describe("Fresh BCHN Master C++ vs @bitauth/libauth BCH_2026_05 Differential Oracle Suite", () => {
  afterAll(() => {
    console.log(`\n=== BCHN C++ vs Libauth Differential Summary ===`);
    console.log(`Total vectors cross-verified (BCHN C++ + Libauth): ${totalVectorsEvaluated}`);
    console.log(
      `| Profile | scriptSig B | BCHN opCost | Libauth opCost | OP_DEFINE Δ | Residual Δ | hashIters (B/L) | sigChecks |`
    );
    console.log(`|---|---:|---:|---:|---:|---:|---:|---:|`);
    for (const r of profileParityRows) {
      console.log(
        `| ${r.profile} | ${r.scriptSigBytes} | ${r.bchnStdOpCost} | ${r.libauthStdOpCost} | +${r.opDefineDelta} | ${r.residualDelta} | ${r.bchnHashIters}/${r.libauthHashIters} | ${r.sigChecks} |`
      );
    }
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // 1. ALL PQVAULT PROFILES PARITY MATRIX (VALID + 1-BIT TAMPER)
  // ═══════════════════════════════════════════════════════════════════════════
  it("1. achieves 100% BCHN C++ vs Libauth parity across ALL PQVault profiles (P2SH32/P2SH20 hybrid + Q-Day escape, hybrid-escape, SHRINCS, LMS, FN-DSA, composite)", () => {
    // Assert canonical module byte lengths & SHA-256 commitments
    expect(buildHybridPrefix().toBytes().length).toBe(HYBRID_PREFIX_BYTES);
    expect(bytesToHex(sha256(buildHybridPrefix().toBytes()))).toBe(HYBRID_PREFIX_SHA256);
    expect(SLH_CDS_BODY.length).toBe(HYBRID_SLHDSA_CDS_BODY_BYTES);
    expect(bytesToHex(sha256(SLH_CDS_BODY))).toBe(HYBRID_SLHDSA_CDS_BODY_SHA256);
    expect(ESC_BUILDER.length).toBe(HYBRID_ESCAPE_BUILDER_BYTES);
    expect(bytesToHex(sha256(ESC_BUILDER))).toBe(HYBRID_ESCAPE_BUILDER_SHA256);
    expect(getCanonicalHybridVerifierBodyBytes().length).toBe(HYBRID_VERIFIER_BODY_BYTES);
    expect(bytesToHex(sha256(getCanonicalHybridVerifierBodyBytes()))).toBe(HYBRID_VERIFIER_BODY_SHA256);

    const vectors: DiffVector[] = [];
    const validIds: string[] = [];
    const zeroSigCheckIds: string[] = [];

    // 1a. hybrid (317 B Universal Hybrid + Q-Day Escape) on BOTH p2sh32 AND p2sh20, BOTH Branch <1> & Branch <0>
    for (const [label, vault, expectedPreambleHex] of [
      ["hybrid:p2sh32", HYBRID_P2SH32, HYBRID_PREAMBLE_HEX],
      ["hybrid:p2sh20", HYBRID_P2SH20, HYBRID_P2SH20_PREAMBLE_HEX],
    ] as const) {
      expect(vault.redeemScript.length).toBe(HYBRID_ESCAPE_REDEEM_BYTES);
      expect(bytesToHex(vault.redeemScript.subarray(0, 12))).toBe(expectedPreambleHex);
      expect(vault.expectedScriptSigBytes).toBe(HYBRID_ESCAPE_HYBRID_SCRIPTSIG_BYTES);
      expect(vault.fallbackScriptSigBytes).toBe(HYBRID_ESCAPE_SCRIPTSIG_BYTES);

      // Branch <1>: Hybrid CS+CDS
      {
        const { tx, sourceOutputs, mid32, sighash32 } = makeTxAndSighash(
          vault.lockingScript,
          vault.redeemScript,
          { txTag: `${label}-b1` }
        );
        const schnorr64 = bchSchnorrSign(secpSk0, sighash32);
        const { slhSig, tx: validTx } = signSlhUntilStdPass(
          slhKp.secretKey,
          sighash32,
          (sig) =>
            buildHybridBranch1Unlock(
              encodeHybridSchnorrCompoundSig(schnorr64, sig, 0x61),
              mid32,
              HYB_COMPOUND_PK66,
              vault.redeemScript
            ),
          tx,
          sourceOutputs,
          0,
          `p-${label}-b1`
        );
        vectors.push({
          id: `profile:${label}:branch1-hybrid`,
          tx: validTx,
          sourceOutputs,
          inputIndex: 0,
          expectConsensus: true,
          expectStandard: true,
        });
        validIds.push(`profile:${label}:branch1-hybrid`);

        const badSig = encodeHybridSchnorrCompoundSig(schnorr64, slhSig, 0x61);
        badSig[100] ^= 0x01;
        vectors.push({
          id: `profile:${label}:branch1-hybrid:tamper`,
          tx: cloneTxWithUnlock(
            tx,
            0,
            buildHybridBranch1Unlock(badSig, mid32, HYB_COMPOUND_PK66, vault.redeemScript)
          ),
          sourceOutputs,
          inputIndex: 0,
          expectConsensus: false,
          expectStandard: false,
        });
      }

      // Branch <0>: 0-SigCheck 'HYB-MIG\x02' Q-Day Escape
      {
        const { tx, sourceOutputs } = makeTxAndSighash(
          vault.lockingScript,
          vault.redeemScript,
          { txTag: `${label}-b0` }
        );
        const escMsg32 = computeHybMigV2Digest(tx, sourceOutputs, 0);
        const { slhSig: escSig, tx: validTx } = signSlhUntilStdPass(
          escSlhKp.secretKey,
          escMsg32,
          (sig) => buildHybridBranch0Unlock(sig, escMsg32, escSlhKp.publicKey, vault.redeemScript),
          tx,
          sourceOutputs,
          0,
          `p-${label}-b0`
        );
        vectors.push({
          id: `profile:${label}:branch0-escape`,
          tx: validTx,
          sourceOutputs,
          inputIndex: 0,
          expectConsensus: true,
          expectStandard: true,
        });
        validIds.push(`profile:${label}:branch0-escape`);
        zeroSigCheckIds.push(`profile:${label}:branch0-escape`);

        const badEscSig = escSig.slice();
        badEscSig[250] ^= 0x01;
        vectors.push({
          id: `profile:${label}:branch0-escape:tamper`,
          tx: cloneTxWithUnlock(
            tx,
            0,
            buildHybridBranch0Unlock(badEscSig, escMsg32, escSlhKp.publicKey, vault.redeemScript)
          ),
          sourceOutputs,
          inputIndex: 0,
          expectConsensus: false,
          expectStandard: false,
        });
      }
    }

    // 1b. hybrid-escape: lms-m32-h5 + slhdsa-128s (311 B router)
    {
      const heLms = compileUniversalVault(
        {
          profile: "hybrid-escape",
          legs: [
            { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk0) },
            { kind: "lms-m32-h5", pubkeyHex: bytesToHex(lms32Kp0.publicKey) },
          ],
          escapePqKind: "slhdsa-128s",
          escapePkHashHex: bytesToHex(escSlhPkHash),
        },
        "bitcoincash"
      );
      expect(heLms.redeemScript.length).toBe(311);
      const lmsCompoundPk = buildUniversalCompoundPubkey(secpPk0, "lms-m32-h5", lms32Kp0.publicKey);
      const lmsCdsBody = getCanonicalPqCdsBodyBytes("lms-m32-h5");

      // Branch <1>: secp256k1 + LMS-256 (0 filler)
      const b1 = makeTxAndSighash(heLms.lockingScript, heLms.redeemScript, { txTag: "he-lms-b1" });
      const b1Schnorr = bchSchnorrSign(secpSk0, b1.sighash32);
      const b1LmsSig = lmsSign(lms32Kp0, 0, b1.sighash32);
      const b1CompoundSig = encodeUniversalHybridCompoundSig(b1Schnorr, b1LmsSig, 0x61);
      vectors.push({
        id: "profile:hybrid-escape:lms+slh:branch1",
        tx: cloneTxWithUnlock(
          b1.tx,
          0,
          buildHybridBranch1Unlock(b1CompoundSig, b1.mid32, lmsCompoundPk, heLms.redeemScript, {
            cdsBody: lmsCdsBody,
            filler: null,
          })
        ),
        sourceOutputs: b1.sourceOutputs,
        inputIndex: 0,
        expectConsensus: true,
        expectStandard: true,
      });
      validIds.push("profile:hybrid-escape:lms+slh:branch1");

      const badB1Sig = b1CompoundSig.slice();
      badB1Sig[120] ^= 0x01;
      vectors.push({
        id: "profile:hybrid-escape:lms+slh:branch1:tamper",
        tx: cloneTxWithUnlock(
          b1.tx,
          0,
          buildHybridBranch1Unlock(badB1Sig, b1.mid32, lmsCompoundPk, heLms.redeemScript, {
            cdsBody: lmsCdsBody,
            filler: null,
          })
        ),
        sourceOutputs: b1.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });

      // Branch <0>: 0-SigCheck SLH-DSA Escape
      const b0 = makeTxAndSighash(heLms.lockingScript, heLms.redeemScript, { txTag: "he-lms-b0" });
      const b0EscMsg = computeHybMigV2Digest(b0.tx, b0.sourceOutputs, 0);
      const { slhSig: b0Sig, tx: b0ValidTx } = signSlhUntilStdPass(
        escSlhKp.secretKey,
        b0EscMsg,
        (sig) => buildHybridBranch0Unlock(sig, b0EscMsg, escSlhKp.publicKey, heLms.redeemScript),
        b0.tx,
        b0.sourceOutputs,
        0,
        "p-he-lms-b0"
      );
      vectors.push({
        id: "profile:hybrid-escape:lms+slh:branch0-escape",
        tx: b0ValidTx,
        sourceOutputs: b0.sourceOutputs,
        inputIndex: 0,
        expectConsensus: true,
        expectStandard: true,
      });
      validIds.push("profile:hybrid-escape:lms+slh:branch0-escape");
      zeroSigCheckIds.push("profile:hybrid-escape:lms+slh:branch0-escape");

      const badB0Sig = b0Sig.slice();
      badB0Sig[512] ^= 0x01;
      vectors.push({
        id: "profile:hybrid-escape:lms+slh:branch0-escape:tamper",
        tx: cloneTxWithUnlock(
          b0.tx,
          0,
          buildHybridBranch0Unlock(badB0Sig, b0EscMsg, escSlhKp.publicKey, heLms.redeemScript)
        ),
        sourceOutputs: b0.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // 1c. hybrid-escape: fndsa-512 + slhdsa-128s (311 B router)
    {
      const heFn = compileUniversalVault(
        {
          profile: "hybrid-escape",
          legs: [
            { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk0) },
            { kind: "fndsa-512", pubkeyHex: bytesToHex(fndsaKp.publicKey) },
          ],
          escapePqKind: "slhdsa-128s",
          escapePkHashHex: bytesToHex(escSlhPkHash),
        },
        "bitcoincash"
      );
      expect(heFn.redeemScript.length).toBe(311);
      const fnCompoundPk = buildUniversalCompoundPubkey(secpPk0, "fndsa-512", fndsaKp.publicKey);
      const fnCdsBody = getCanonicalPqCdsBodyBytes("fndsa-512");

      // Branch <1>: secp256k1 + FN-DSA-512 (0 filler)
      const b1 = makeTxAndSighash(heFn.lockingScript, heFn.redeemScript, { txTag: "he-fn-b1" });
      const b1Schnorr = bchSchnorrSign(secpSk0, b1.sighash32);
      const { wit } = signFndsaFor8Blocks(fndsaKp.secretKey, fndsaKp.publicKey, b1.sighash32, "p-he-fn");
      const fnCdsSig = encodeFndsa512CdsSig(wit.pushes);
      const b1CompoundSig = encodeUniversalHybridCompoundSig(b1Schnorr, fnCdsSig, 0x61);
      vectors.push({
        id: "profile:hybrid-escape:fndsa+slh:branch1",
        tx: cloneTxWithUnlock(
          b1.tx,
          0,
          buildHybridBranch1Unlock(b1CompoundSig, b1.mid32, fnCompoundPk, heFn.redeemScript, {
            cdsBody: fnCdsBody,
            filler: null,
          })
        ),
        sourceOutputs: b1.sourceOutputs,
        inputIndex: 0,
        expectConsensus: true,
        expectStandard: true,
      });
      validIds.push("profile:hybrid-escape:fndsa+slh:branch1");

      const badB1Sig = b1CompoundSig.slice();
      badB1Sig[2100] ^= 0x01;
      vectors.push({
        id: "profile:hybrid-escape:fndsa+slh:branch1:tamper",
        tx: cloneTxWithUnlock(
          b1.tx,
          0,
          buildHybridBranch1Unlock(badB1Sig, b1.mid32, fnCompoundPk, heFn.redeemScript, {
            cdsBody: fnCdsBody,
            filler: null,
          })
        ),
        sourceOutputs: b1.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });

      // Branch <0>: 0-SigCheck SLH-DSA Escape
      const b0 = makeTxAndSighash(heFn.lockingScript, heFn.redeemScript, { txTag: "he-fn-b0" });
      const b0EscMsg = computeHybMigV2Digest(b0.tx, b0.sourceOutputs, 0);
      const { slhSig: b0Sig, tx: b0ValidTx } = signSlhUntilStdPass(
        escSlhKp.secretKey,
        b0EscMsg,
        (sig) => buildHybridBranch0Unlock(sig, b0EscMsg, escSlhKp.publicKey, heFn.redeemScript),
        b0.tx,
        b0.sourceOutputs,
        0,
        "p-he-fn-b0"
      );
      vectors.push({
        id: "profile:hybrid-escape:fndsa+slh:branch0-escape",
        tx: b0ValidTx,
        sourceOutputs: b0.sourceOutputs,
        inputIndex: 0,
        expectConsensus: true,
        expectStandard: true,
      });
      validIds.push("profile:hybrid-escape:fndsa+slh:branch0-escape");
      zeroSigCheckIds.push("profile:hybrid-escape:fndsa+slh:branch0-escape");

      const badB0Sig = b0Sig.slice();
      badB0Sig[700] ^= 0x01;
      vectors.push({
        id: "profile:hybrid-escape:fndsa+slh:branch0-escape:tamper",
        tx: cloneTxWithUnlock(
          b0.tx,
          0,
          buildHybridBranch0Unlock(badB0Sig, b0EscMsg, escSlhKp.publicKey, heFn.redeemScript)
        ),
        sourceOutputs: b0.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // 1d. v2-cashtokens (frozen pure SLH-DSA-128s, zero secp256k1)
    {
      const v2 = compileUniversalVault(
        { profile: "v2-cashtokens", legs: [{ kind: "slhdsa-128s", pubkeyHex: bytesToHex(slhKp.publicKey) }] },
        "bitcoincash"
      );
      const { tx, sourceOutputs, sighash32 } = makeTxAndSighash(v2.lockingScript, v2.redeemScript);
      const { slhSig, tx: validTx } = signSlhUntilStdPass(
        slhKp.secretKey,
        sighash32,
        (sig) => buildP2sh32ScriptSig([sig], v2.redeemScript),
        tx,
        sourceOutputs,
        0,
        "p-v2"
      );
      vectors.push({
        id: "profile:v2-cashtokens",
        tx: validTx,
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: true,
        expectStandard: true,
      });
      validIds.push("profile:v2-cashtokens");
      zeroSigCheckIds.push("profile:v2-cashtokens");

      const badSlh = slhSig.slice();
      badSlh[500] ^= 0x01;
      vectors.push({
        id: "profile:v2-cashtokens:tamper",
        tx: cloneTxWithUnlock(tx, 0, buildP2sh32ScriptSig([badSlh], v2.redeemScript)),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // 1e & 1f. shrincs-dual (live 590 B redeem: Fast LMS-256 AND Pattern 3A MAST 'SLH' 670 B fallback with embedded compoundPk66 & 537 B filler)
    {
      const shr = compileUniversalVault(
        {
          profile: "shrincs-dual",
          legs: [
            { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk0) },
            { kind: "lms-m32-h5", pubkeyHex: bytesToHex(lms32Kp0.publicKey) },
            { kind: "slhdsa-128s", pubkeyHex: bytesToHex(slhKp.publicKey) },
          ],
        },
        "bitcoincash"
      );
      expect(shr.redeemScript.length).toBe(590);
      expect(shr.fallbackFillerBytes).toBe(537);

      // Fast LMS branch (branch = 1)
      const fast = makeTxAndSighash(shr.lockingScript, shr.redeemScript);
      const fastLmsSig = lmsSign(lms32Kp0, 2, fast.sighash32);
      const fastSchnorr65 = concatBytes(bchSchnorrSign(secpSk0, fast.sighash32), Uint8Array.of(0x61));
      vectors.push({
        id: "profile:shrincs-dual:fast-lms",
        tx: cloneTxWithUnlock(
          fast.tx,
          0,
          buildP2sh32ScriptSig([fastLmsSig, fastSchnorr65, fast.mid32, Uint8Array.of(1)], shr.redeemScript)
        ),
        sourceOutputs: fast.sourceOutputs,
        inputIndex: 0,
        expectConsensus: true,
        expectStandard: true,
      });
      validIds.push("profile:shrincs-dual:fast-lms");

      const badFastLms = fastLmsSig.slice();
      badFastLms[100] ^= 0x01;
      vectors.push({
        id: "profile:shrincs-dual:fast-lms:tamper",
        tx: cloneTxWithUnlock(
          fast.tx,
          0,
          buildP2sh32ScriptSig([badFastLms, fastSchnorr65, fast.mid32, Uint8Array.of(1)], shr.redeemScript)
        ),
        sourceOutputs: fast.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });

      // Pattern 3A MAST SLH-DSA fallback branch (branch = 0, coveredBytecode = 670 B verifier_body, embedded compoundPk66!)
      const canonicalBody = getCanonicalHybridVerifierBodyBytes();
      const fb = makeTxAndSighash(shr.lockingScript, canonicalBody);
      const fbSchnorr64 = bchSchnorrSign(secpSk0, fb.sighash32);
      const fbFiller = new Uint8Array(shr.fallbackFillerBytes!);
      const { slhSig: fbSlhSig, tx: fbValidTx } = signSlhUntilStdPass(
        slhKp.secretKey,
        fb.sighash32,
        (sig) =>
          buildP2sh32ScriptSig(
            [
              encodeHybridSchnorrCompoundSig(fbSchnorr64, sig, 0x61),
              fb.mid32,
              fbFiller,
              canonicalBody,
              new Uint8Array(0),
            ],
            shr.redeemScript
          ),
        fb.tx,
        fb.sourceOutputs,
        0,
        "p-shr-fb"
      );
      vectors.push({
        id: "profile:shrincs-dual:mast-fallback",
        tx: fbValidTx,
        sourceOutputs: fb.sourceOutputs,
        inputIndex: 0,
        expectConsensus: true,
        expectStandard: true,
      });
      validIds.push("profile:shrincs-dual:mast-fallback");

      const badFbSig = encodeHybridSchnorrCompoundSig(fbSchnorr64, fbSlhSig, 0x61);
      badFbSig[3000] ^= 0x01;
      vectors.push({
        id: "profile:shrincs-dual:mast-fallback:tamper",
        tx: cloneTxWithUnlock(
          fb.tx,
          0,
          buildP2sh32ScriptSig(
            [badFbSig, fb.mid32, fbFiller, canonicalBody, new Uint8Array(0)],
            shr.redeemScript
          )
        ),
        sourceOutputs: fb.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // 1g. lms-pure
    {
      const comp = compileUniversalVault(
        { profile: "lms-pure", legs: [{ kind: "lms-m32-h5", pubkeyHex: bytesToHex(lms32Kp0.publicKey) }] },
        "bitcoincash"
      );
      const { tx, sourceOutputs, sighash32 } = makeTxAndSighash(comp.lockingScript, comp.redeemScript);
      const sig = lmsSign(lms32Kp0, 0, sighash32);
      vectors.push({
        id: "profile:lms-pure",
        tx: cloneTxWithUnlock(tx, 0, buildP2sh32ScriptSig([sig], comp.redeemScript)),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: true,
        expectStandard: true,
      });
      validIds.push("profile:lms-pure");
      zeroSigCheckIds.push("profile:lms-pure");

      const bad = sig.slice();
      bad[400] ^= 0x01;
      vectors.push({
        id: "profile:lms-pure:tamper",
        tx: cloneTxWithUnlock(tx, 0, buildP2sh32ScriptSig([bad], comp.redeemScript)),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // 1h. lms-hybrid
    {
      const comp = compileUniversalVault(
        {
          profile: "lms-hybrid",
          legs: [
            { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk0) },
            { kind: "lms-m32-h5", pubkeyHex: bytesToHex(lms32Kp0.publicKey) },
          ],
        },
        "bitcoincash"
      );
      const { tx, sourceOutputs, mid32, sighash32 } = makeTxAndSighash(comp.lockingScript, comp.redeemScript);
      const lmsSig = lmsSign(lms32Kp0, 1, sighash32);
      const schnorr65 = concatBytes(bchSchnorrSign(secpSk0, sighash32), Uint8Array.of(0x61));
      vectors.push({
        id: "profile:lms-hybrid",
        tx: cloneTxWithUnlock(tx, 0, buildP2sh32ScriptSig([lmsSig, schnorr65, mid32], comp.redeemScript)),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: true,
        expectStandard: true,
      });
      validIds.push("profile:lms-hybrid");

      const badSchnorr = schnorr65.slice();
      badSchnorr[10] ^= 0x01;
      vectors.push({
        id: "profile:lms-hybrid:tamper",
        tx: cloneTxWithUnlock(tx, 0, buildP2sh32ScriptSig([lmsSig, badSchnorr, mid32], comp.redeemScript)),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // 1i. fndsa-pure
    {
      const comp = compileUniversalVault(
        { profile: "fndsa-pure", legs: [{ kind: "fndsa-512", pubkeyHex: bytesToHex(fndsaKp.publicKey) }] },
        "bitcoincash"
      );
      const { tx, sourceOutputs, sighash32 } = makeTxAndSighash(comp.lockingScript, comp.redeemScript);
      const { wit } = signFndsaFor8Blocks(fndsaKp.secretKey, fndsaKp.publicKey, sighash32, "p-fn-pure");
      vectors.push({
        id: "profile:fndsa-pure",
        tx: cloneTxWithUnlock(tx, 0, buildP2sh32ScriptSig(wit.pushes, comp.redeemScript)),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: true,
        expectStandard: true,
      });
      validIds.push("profile:fndsa-pure");
      zeroSigCheckIds.push("profile:fndsa-pure");

      const badPushes = wit.pushes.map((p) => p.slice());
      badPushes[2][42] ^= 0x01;
      vectors.push({
        id: "profile:fndsa-pure:tamper",
        tx: cloneTxWithUnlock(tx, 0, buildP2sh32ScriptSig(badPushes, comp.redeemScript)),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // 1j. fndsa-hybrid
    {
      const comp = compileUniversalVault(
        {
          profile: "fndsa-hybrid",
          legs: [
            { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk0) },
            { kind: "fndsa-512", pubkeyHex: bytesToHex(fndsaKp.publicKey) },
          ],
        },
        "bitcoincash"
      );
      const { tx, sourceOutputs, mid32, sighash32 } = makeTxAndSighash(comp.lockingScript, comp.redeemScript);
      const { wit } = signFndsaFor8Blocks(fndsaKp.secretKey, fndsaKp.publicKey, sighash32, "p-fn-hyb");
      const schnorr65 = concatBytes(bchSchnorrSign(secpSk0, sighash32), Uint8Array.of(0x61));
      vectors.push({
        id: "profile:fndsa-hybrid",
        tx: cloneTxWithUnlock(tx, 0, buildP2sh32ScriptSig([...wit.pushes, schnorr65, mid32], comp.redeemScript)),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: true,
        expectStandard: true,
      });
      validIds.push("profile:fndsa-hybrid");

      const badPushes = wit.pushes.map((p) => p.slice());
      badPushes[1][0] ^= 0x01;
      vectors.push({
        id: "profile:fndsa-hybrid:tamper",
        tx: cloneTxWithUnlock(tx, 0, buildP2sh32ScriptSig([...badPushes, schnorr65, mid32], comp.redeemScript)),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // 1k. composite: 3-of-3 LMS-256
    {
      const comp = compileUniversalVault(
        {
          profile: "composite",
          legs: [
            { kind: "lms-m32-h5", pubkeyHex: bytesToHex(lms32Kp0.publicKey) },
            { kind: "lms-m32-h5", pubkeyHex: bytesToHex(lms32Kp1.publicKey) },
            { kind: "lms-m32-h5", pubkeyHex: bytesToHex(lms32Kp2.publicKey) },
          ],
        },
        "bitcoincash"
      );
      const { tx, sourceOutputs, sighash32 } = makeTxAndSighash(comp.lockingScript, comp.redeemScript);
      const s0 = lmsSign(lms32Kp0, 0, sighash32);
      const s1 = lmsSign(lms32Kp1, 1, sighash32);
      const s2 = lmsSign(lms32Kp2, 2, sighash32);
      vectors.push({
        id: "profile:composite:3x-lms256",
        tx: cloneTxWithUnlock(tx, 0, buildP2sh32ScriptSig([s0, s1, s2], comp.redeemScript)),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: true,
        expectStandard: true,
      });
      validIds.push("profile:composite:3x-lms256");

      const badS1 = s1.slice();
      badS1[60] ^= 0x01;
      vectors.push({
        id: "profile:composite:3x-lms256:tamper",
        tx: cloneTxWithUnlock(tx, 0, buildP2sh32ScriptSig([s0, badS1, s2], comp.redeemScript)),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // 1l. composite: 5-of-5 LMS-192
    {
      const comp = compileUniversalVault(
        {
          profile: "composite",
          legs: lms24Kps.map((kp) => ({ kind: "lms-m24-h5" as const, pubkeyHex: bytesToHex(kp.publicKey) })),
        },
        "bitcoincash"
      );
      const { tx, sourceOutputs, sighash32 } = makeTxAndSighash(comp.lockingScript, comp.redeemScript);
      const sigs = lms24Kps.map((kp, i) => lmsSign(kp, i, sighash32));
      vectors.push({
        id: "profile:composite:5x-lms192",
        tx: cloneTxWithUnlock(tx, 0, buildP2sh32ScriptSig(sigs, comp.redeemScript)),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: true,
        expectStandard: true,
      });
      validIds.push("profile:composite:5x-lms192");

      const badSigs = sigs.map((s) => s.slice());
      badSigs[4][20] ^= 0x01;
      vectors.push({
        id: "profile:composite:5x-lms192:tamper",
        tx: cloneTxWithUnlock(tx, 0, buildP2sh32ScriptSig(badSigs, comp.redeemScript)),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // 1m. composite: 2x secp256k1 + FN-DSA-512
    {
      const comp = compileUniversalVault(
        {
          profile: "composite",
          legs: [
            { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk0) },
            { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk1) },
            { kind: "fndsa-512", pubkeyHex: bytesToHex(fndsaKp.publicKey) },
          ],
        },
        "bitcoincash"
      );
      const { tx, sourceOutputs, mid32, sighash32 } = makeTxAndSighash(comp.lockingScript, comp.redeemScript);
      const sig0 = concatBytes(bchSchnorrSign(secpSk0, sighash32), Uint8Array.of(0x61));
      const sig1 = bchSchnorrSign(secpSk1, sighash32);
      const { wit } = signFndsaFor8Blocks(fndsaKp.secretKey, fndsaKp.publicKey, sighash32, "p-2s-fn");
      vectors.push({
        id: "profile:composite:2x-secp+fndsa512",
        tx: cloneTxWithUnlock(tx, 0, buildP2sh32ScriptSig([...wit.pushes, sig1, sig0, mid32], comp.redeemScript)),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: true,
        expectStandard: true,
      });
      validIds.push("profile:composite:2x-secp+fndsa512");

      const badSig1 = sig1.slice();
      badSig1[0] ^= 0x01;
      vectors.push({
        id: "profile:composite:2x-secp+fndsa512:tamper",
        tx: cloneTxWithUnlock(tx, 0, buildP2sh32ScriptSig([...wit.pushes, badSig1, sig0, mid32], comp.redeemScript)),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // 1n. composite: 2x secp256k1 + SLH-DSA-128s
    {
      const comp = compileUniversalVault(
        {
          profile: "composite",
          legs: [
            { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk0) },
            { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk1) },
            { kind: "slhdsa-128s", pubkeyHex: bytesToHex(slhKp.publicKey) },
          ],
        },
        "bitcoincash"
      );
      const { tx, sourceOutputs, mid32, sighash32 } = makeTxAndSighash(comp.lockingScript, comp.redeemScript);
      const sig0 = concatBytes(bchSchnorrSign(secpSk0, sighash32), Uint8Array.of(0x61));
      const sig1 = bchSchnorrSign(secpSk1, sighash32);
      const filler = comp.inputFillerBytes ? [new Uint8Array(comp.inputFillerBytes)] : [];
      const { slhSig, tx: validTx } = signSlhUntilStdPass(
        slhKp.secretKey,
        sighash32,
        (sig) => buildP2sh32ScriptSig([sig, sig1, sig0, mid32, ...filler], comp.redeemScript),
        tx,
        sourceOutputs,
        0,
        "p-2s-slh"
      );
      vectors.push({
        id: "profile:composite:2x-secp+slhdsa",
        tx: validTx,
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: true,
        expectStandard: true,
      });
      validIds.push("profile:composite:2x-secp+slhdsa");

      const badSlh = slhSig.slice();
      badSlh[10] ^= 0x01;
      vectors.push({
        id: "profile:composite:2x-secp+slhdsa:tamper",
        tx: cloneTxWithUnlock(tx, 0, buildP2sh32ScriptSig([badSlh, sig1, sig0, mid32, ...filler], comp.redeemScript)),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    const results = verifyBatch(vectors);
    expect(results.length).toBe(38);
    for (const r of results) {
      if (zeroSigCheckIds.includes(r.id)) {
        expect(r.bchn.sigChecks).toBe(0);
        expect(r.libauth.signatureCheckCount).toBe(0);
      }
      if (validIds.includes(r.id)) {
        expect(r.opCostDeltaAfterOpDefine).toBe(0);
        expect(r.bchn.hashIters).toBe(r.libauth.hashDigestIterations);
        expect(r.bchn.sigChecks).toBe(r.libauth.signatureCheckCount);
        profileParityRows.push({
          profile: r.id.replace("profile:", ""),
          scriptSigBytes: r.bchn.scriptSigBytes,
          bchnStdOpCost: r.bchn.standardOpCost,
          libauthStdOpCost: r.libauth.standardOperationCost,
          opDefineDelta: r.definedFnBodyBytes,
          residualDelta: r.opCostDeltaAfterOpDefine,
          bchnHashIters: r.bchn.hashIters,
          libauthHashIters: r.libauth.hashDigestIterations,
          sigChecks: r.bchn.sigChecks,
        });
      }
    }
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // 2. OFFICIAL NIST ACVP FIPS 205 SLH-DSA-SHA2-128s TEST VECTORS
  // ═══════════════════════════════════════════════════════════════════════════
  it("2. verifies official NIST ACVP FIPS 205 SLH-DSA-SHA2-128s tcId=1 + deterministic/hedged valid & invalid vectors on BCHN C++ & Libauth", () => {
    // Official NIST ACVP-Server SLH-DSA-keyGen-FIPS205 tcId=1 (SLH-DSA-SHA2-128s)
    const acvpSeed48 = hexToBytes(
      "173D04C938C1C36BF289C3C022D04B14" + // SK.seed
        "63AE23C41AA546DA589774AC20B745C4" + // SK.prf
        "0D794777914C99766827F0F09CA972BE" // PK.seed
    );
    const acvpExpectedPk = "0d794777914c99766827f0f09ca972be0162c10219d422adba1359e6aa65299c";
    const acvpKp = slhdsaKeygenSeeded(acvpSeed48);
    expect(bytesToHex(acvpKp.publicKey)).toBe(acvpExpectedPk);

    // Cross-check against @noble/post-quantum slh_dsa_sha2_128s
    const nobleKp = slh_dsa_sha2_128s.keygen(acvpSeed48);
    expect(bytesToHex(nobleKp.publicKey)).toBe(acvpExpectedPk);
    expect(bytesToHex(nobleKp.secretKey)).toBe(bytesToHex(acvpKp.secretKey));

    const vectors: DiffVector[] = [];

    // 2a. Exact NIST ACVP tcId=1 through pure BCH Script CHECKDATASIG (msg32 + addrnd KAT + edge msgs)
    const cdsRedeem = buildSlhDsaCheckDataSigScript().toBytes();
    const cdsLock = Uint8Array.from([0xaa, 0x20, ...hash256(cdsRedeem), 0x87]);
    const makeCdsTx = (sig: Uint8Array, pk: Uint8Array, msg: Uint8Array): DiffVector => {
      const unlock = concatBytes(
        encodeMinimalPush(sig),
        encodeMinimalPush(pk),
        encodeMinimalPush(msg),
        encodeMinimalPush(cdsRedeem)
      );
      const tx: TransactionBch = {
        version: 2,
        locktime: 0,
        inputs: [
          {
            outpointTransactionHash: detBytes("acvp-cds-prev", 32),
            outpointIndex: 0,
            sequenceNumber: 0xffffffff,
            unlockingBytecode: unlock,
          },
        ],
        outputs: [{ valueSatoshis: 1_000n, lockingBytecode: DEST_P2PKH }],
      };
      return {
        id: "",
        tx,
        sourceOutputs: [{ valueSatoshis: 2_000n, lockingBytecode: cdsLock }],
        inputIndex: 0,
      };
    };

    const katMsg = hexToBytes("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    const katAddrnd = hexToBytes("aabbccddeeff00112233445566778899");
    const katSig = slhdsaSign(acvpKp.secretKey, katMsg, { addrnd: katAddrnd });
    const nobleKatSig = slh_dsa_sha2_128s.sign(katMsg, nobleKp.secretKey, { extraEntropy: katAddrnd });
    expect(bytesToHex(katSig)).toBe(bytesToHex(nobleKatSig));
    expect(bytesToHex(sha256(katSig))).toBe(
      "e65c96de7b0be6b1a5ba5023c3673cc2dca5101e7e2c212bc37747564fd11b92"
    );
    vectors.push({ ...makeCdsTx(katSig, acvpKp.publicKey, katMsg), id: "acvp:tc1:cds:hedged-kat", expectConsensus: true, expectStandard: true });

    // Pure deterministic mode (addrnd = PK.seed -> matches @noble/post-quantum default deterministic sign)
    const detMessages: Array<{ name: string; msg: Uint8Array }> = [
      { name: "zeros32", msg: new Uint8Array(32).fill(0x00) },
      { name: "ones32", msg: new Uint8Array(32).fill(0xff) },
      { name: "msb80", msg: concatBytes(Uint8Array.of(0x80), new Uint8Array(31)) },
      { name: "lsb80", msg: concatBytes(new Uint8Array(31), Uint8Array.of(0x80)) },
    ];
    for (const dm of detMessages) {
      const sig = slhdsaSign(acvpKp.secretKey, dm.msg, { addrnd: acvpKp.publicKey.subarray(0, 16) });
      const nobleSig = slh_dsa_sha2_128s.sign(dm.msg, nobleKp.secretKey, { extraEntropy: false });
      expect(bytesToHex(sig)).toBe(bytesToHex(nobleSig));
      expect(slhdsaVerify(acvpKp.publicKey, sig, dm.msg)).toBe(true);
      vectors.push({ ...makeCdsTx(sig, acvpKp.publicKey, dm.msg), id: `acvp:tc1:cds:det-${dm.name}`, expectConsensus: true, expectStandard: true });
    }

    // 2b. Full 317 B hybrid (Branch <1> AND Branch <0>) using official NIST ACVP tcId=1 keypair
    const acvpHyb = compileUniversalVault(
      {
        profile: "hybrid",
        legs: [
          { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk0) },
          { kind: "slhdsa-128s", pubkeyHex: bytesToHex(acvpKp.publicKey) },
        ],
        escapePqKind: "slhdsa-128s",
        escapePkHashHex: bytesToHex(computeUniversalEscapePkHash32("slhdsa-128s", acvpKp.publicKey)),
      },
      "bitcoincash"
    );
    const acvpCompoundPk = buildHybridCompoundPubkey(secpPk0, acvpKp.publicKey);
    const acvpTx = makeTxAndSighash(acvpHyb.lockingScript, acvpHyb.redeemScript, { txTag: "acvp-hyb" });
    const acvpSchnorr = bchSchnorrSign(secpSk0, acvpTx.sighash32);

    // Pure deterministic FIPS 205 (opt_rand = PK.seed) cross-verified live against @noble/post-quantum
    const hybDetSig = slhdsaSign(acvpKp.secretKey, acvpTx.sighash32, { addrnd: acvpKp.publicKey.subarray(0, 16) });
    const nobleHybDetSig = slh_dsa_sha2_128s.sign(acvpTx.sighash32, nobleKp.secretKey, { extraEntropy: false });
    expect(bytesToHex(hybDetSig)).toBe(bytesToHex(nobleHybDetSig));
    expect(slh_dsa_sha2_128s.verify(hybDetSig, acvpTx.sighash32, nobleKp.publicKey)).toBe(true);
    vectors.push({
      id: "acvp:tc1:hybrid:deterministic",
      tx: cloneTxWithUnlock(
        acvpTx.tx,
        0,
        buildHybridBranch1Unlock(
          encodeHybridSchnorrCompoundSig(acvpSchnorr, hybDetSig, 0x61),
          acvpTx.mid32,
          acvpCompoundPk,
          acvpHyb.redeemScript
        )
      ),
      sourceOutputs: acvpTx.sourceOutputs,
      inputIndex: 0,
      expectConsensus: true,
      expectStandard: true,
    });

    // Branch <0> 0-SigCheck Q-Day Escape using official NIST ACVP tcId=1 keypair
    const acvpEscMsg = computeHybMigV2Digest(acvpTx.tx, acvpTx.sourceOutputs, 0);
    const acvpEscDetSig = slhdsaSign(acvpKp.secretKey, acvpEscMsg, { addrnd: acvpKp.publicKey.subarray(0, 16) });
    expect(bytesToHex(acvpEscDetSig)).toBe(
      bytesToHex(slh_dsa_sha2_128s.sign(acvpEscMsg, nobleKp.secretKey, { extraEntropy: false }))
    );
    vectors.push({
      id: "acvp:tc1:hybrid:branch0-escape-deterministic",
      tx: cloneTxWithUnlock(
        acvpTx.tx,
        0,
        buildHybridBranch0Unlock(acvpEscDetSig, acvpEscMsg, acvpKp.publicKey, acvpHyb.redeemScript)
      ),
      sourceOutputs: acvpTx.sourceOutputs,
      inputIndex: 0,
      expectConsensus: true,
      expectStandard: true,
    });

    // Additional deterministic hedged ACVP-style vectors (all-00, all-FF, sequential addrnd)
    for (const [label, rnd] of [
      ["addrnd-00", new Uint8Array(16).fill(0x00)],
      ["addrnd-ff", new Uint8Array(16).fill(0xff)],
      ["addrnd-seq", hexToBytes("00112233445566778899aabbccddeeff")],
    ] as const) {
      const sig = slhdsaSign(acvpKp.secretKey, acvpTx.sighash32, { addrnd: rnd });
      const nobleSig = slh_dsa_sha2_128s.sign(acvpTx.sighash32, nobleKp.secretKey, { extraEntropy: rnd });
      expect(bytesToHex(sig)).toBe(bytesToHex(nobleSig));
      vectors.push({
        id: `acvp:tc1:hybrid:${label}`,
        tx: cloneTxWithUnlock(
          acvpTx.tx,
          0,
          buildHybridBranch1Unlock(
            encodeHybridSchnorrCompoundSig(acvpSchnorr, sig, 0x61),
            acvpTx.mid32,
            acvpCompoundPk,
            acvpHyb.redeemScript
          )
        ),
        sourceOutputs: acvpTx.sourceOutputs,
        inputIndex: 0,
        expectConsensus: true,
        expectStandard: true,
      });
    }

    // 2c. Second distinct ACVP-style FIPS 205 keypair (tcId-2 synthetic deterministic KAT, cross-verified with @noble)
    const acvpSeed2 = hexToBytes(
      "000102030405060708090a0b0c0d0e0f" +
        "f0e0d0c0b0a090807060504030201000" +
        "deadbeefcafebabe0123456789abcdef"
    );
    const acvpKp2 = slhdsaKeygenSeeded(acvpSeed2);
    const nobleKp2 = slh_dsa_sha2_128s.keygen(acvpSeed2);
    expect(bytesToHex(acvpKp2.publicKey)).toBe(bytesToHex(nobleKp2.publicKey));
    const acvpHyb2 = compileUniversalVault(
      {
        profile: "hybrid",
        legs: [
          { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk1) },
          { kind: "slhdsa-128s", pubkeyHex: bytesToHex(acvpKp2.publicKey) },
        ],
        escapePqKind: "slhdsa-128s",
        escapePkHashHex: bytesToHex(escSlhPkHash),
      },
      "bitcoincash"
    );
    const acvpTx2 = makeTxAndSighash(acvpHyb2.lockingScript, acvpHyb2.redeemScript, { txTag: "acvp-hyb2" });
    const acvpSig2 = slhdsaSign(acvpKp2.secretKey, acvpTx2.sighash32, { addrnd: acvpKp2.publicKey.subarray(0, 16) });
    expect(bytesToHex(acvpSig2)).toBe(
      bytesToHex(slh_dsa_sha2_128s.sign(acvpTx2.sighash32, nobleKp2.secretKey, { extraEntropy: false }))
    );
    vectors.push({
      id: "acvp:tc2:hybrid:deterministic",
      tx: cloneTxWithUnlock(
        acvpTx2.tx,
        0,
        buildHybridBranch1Unlock(
          encodeHybridSchnorrCompoundSig(bchSchnorrSign(secpSk1, acvpTx2.sighash32), acvpSig2, 0x61),
          acvpTx2.mid32,
          buildHybridCompoundPubkey(secpPk1, acvpKp2.publicKey),
          acvpHyb2.redeemScript
        )
      ),
      sourceOutputs: acvpTx2.sourceOutputs,
      inputIndex: 0,
      expectConsensus: true,
      expectStandard: true,
    });

    // 2d. ACVP-style invalid vectors (wrong PK.seed, wrong PK.root, wrong msg, corrupted R, FORS, XMSS, wrong len)
    const wrongPkSeed = acvpKp.publicKey.slice();
    wrongPkSeed[0] ^= 0x01;
    vectors.push({ ...makeCdsTx(katSig, wrongPkSeed, katMsg), id: "acvp:invalid:wrong-pk-seed", expectConsensus: false, expectStandard: false });

    const wrongPkRoot = acvpKp.publicKey.slice();
    wrongPkRoot[31] ^= 0x80;
    vectors.push({ ...makeCdsTx(katSig, wrongPkRoot, katMsg), id: "acvp:invalid:wrong-pk-root", expectConsensus: false, expectStandard: false });

    const wrongMsg = katMsg.slice();
    wrongMsg[15] ^= 0x01;
    vectors.push({ ...makeCdsTx(katSig, acvpKp.publicKey, wrongMsg), id: "acvp:invalid:wrong-msg", expectConsensus: false, expectStandard: false });

    const badR = katSig.slice();
    badR[0] ^= 0x01;
    vectors.push({ ...makeCdsTx(badR, acvpKp.publicKey, katMsg), id: "acvp:invalid:bad-R", expectConsensus: false, expectStandard: false });

    const badFors = katSig.slice();
    badFors[16 + 208 * 7 + 5] ^= 0x40;
    vectors.push({ ...makeCdsTx(badFors, acvpKp.publicKey, katMsg), id: "acvp:invalid:bad-FORS", expectConsensus: false, expectStandard: false });

    const badXmss = katSig.slice();
    badXmss[16 + 2912 + 704 * 3 + 100] ^= 0x04;
    vectors.push({ ...makeCdsTx(badXmss, acvpKp.publicKey, katMsg), id: "acvp:invalid:bad-XMSS", expectConsensus: false, expectStandard: false });

    vectors.push({ ...makeCdsTx(katSig.subarray(0, 7855), acvpKp.publicKey, katMsg), id: "acvp:invalid:truncated-7855B", expectConsensus: false, expectStandard: false });
    vectors.push({ ...makeCdsTx(concatBytes(katSig, Uint8Array.of(0x00)), acvpKp.publicKey, katMsg), id: "acvp:invalid:oversized-7857B", expectConsensus: false, expectStandard: false });

    const res = verifyBatch(vectors);
    expect(res.length).toBe(19);
    expect(res.find((r) => r.id === "acvp:tc1:hybrid:branch0-escape-deterministic")!.bchn.sigChecks).toBe(0);
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // 3. BOUNDARY-VALUE STRESS VECTORS & HIGH-WEIGHT SLH-DSA VM CEILING GRIND
  // ═══════════════════════════════════════════════════════════════════════════
  it("3. verifies boundary-value md/idx_tree/idx_leaf/WOTS(d=0,d=15) digests & high-weight SLH-DSA VM opCost/hashIters ceilings on BCHN C++ & Libauth", () => {
    const { tx, sourceOutputs, mid32, sighash32 } = makeTxAndSighash(
      HYBRID_P2SH32.lockingScript,
      HYBRID_P2SH32.redeemScript,
      { txTag: "boundary-hyb" }
    );
    const schnorr64 = bchSchnorrSign(secpSk0, sighash32);

    // Grind exact FIPS 205 boundary values on digest30 = md(0..20) || idx_tree_raw(21..27) || idx_leaf_raw(28..29)
    const boundaries: Array<{
      id: string;
      pred: (d: { digest30: Uint8Array; idxTree: bigint; idxLeaf: number }) => boolean;
    }> = [
      { id: "boundary:md-msb-0x00", pred: ({ digest30 }) => digest30[0] === 0x00 },
      { id: "boundary:md-msb-0x80", pred: ({ digest30 }) => digest30[0] === 0x80 },
      { id: "boundary:md-msb-0xFF", pred: ({ digest30 }) => digest30[0] === 0xff },
      { id: "boundary:md-lsb-0x00", pred: ({ digest30 }) => digest30[20] === 0x00 },
      { id: "boundary:md-lsb-0x80", pred: ({ digest30 }) => digest30[20] === 0x80 },
      { id: "boundary:md-lsb-0xFF", pred: ({ digest30 }) => digest30[20] === 0xff },
      { id: "boundary:idx_tree-b0-0x00", pred: ({ digest30 }) => digest30[21] === 0x00 },
      { id: "boundary:idx_tree-b0-0x80-mask", pred: ({ digest30 }) => digest30[21] === 0x80 },
      { id: "boundary:idx_tree-b0-0xFF-mask", pred: ({ digest30 }) => digest30[21] === 0xff },
      { id: "boundary:idx_tree-lsb-0x00", pred: ({ digest30 }) => digest30[27] === 0x00 },
      { id: "boundary:idx_tree-lsb-0x80", pred: ({ digest30 }) => digest30[27] === 0x80 },
      { id: "boundary:idx_tree-lsb-0xFF", pred: ({ digest30 }) => digest30[27] === 0xff },
      { id: "boundary:idx_leaf-0x000", pred: ({ idxLeaf }) => idxLeaf === 0x000 },
      { id: "boundary:idx_leaf-0x080", pred: ({ idxLeaf }) => idxLeaf === 0x080 },
      { id: "boundary:idx_leaf-0x100", pred: ({ idxLeaf }) => idxLeaf === 0x100 },
      { id: "boundary:idx_leaf-0x180", pred: ({ idxLeaf }) => idxLeaf === 0x180 },
      { id: "boundary:idx_leaf-0x1ff", pred: ({ idxLeaf }) => idxLeaf === 0x1ff },
      { id: "boundary:idx_leaf-raw-hi80-leaf0x180", pred: ({ digest30, idxLeaf }) => digest30[28] >= 0x80 && idxLeaf === 0x180 },
      { id: "boundary:idx_leaf-raw-hi80-leaf0x000", pred: ({ digest30, idxLeaf }) => digest30[28] >= 0x80 && idxLeaf === 0x000 },
    ];

    const vectors: DiffVector[] = [];
    let sawDigit0 = false;
    let sawDigit15 = false;

    for (const b of boundaries) {
      const hit = grindAddrndForDigest(slhKp.secretKey, sighash32, b.pred, b.id);
      const slhSig = slhdsaSign(slhKp.secretKey, sighash32, { addrnd: hit.addrnd });
      expect(slhdsaVerify(slhKp.publicKey, slhSig, sighash32)).toBe(true);
      const digits = wotsDigits16(hit.digest30.subarray(0, 16));
      if (digits.includes(0)) sawDigit0 = true;
      if (digits.includes(15)) sawDigit15 = true;

      vectors.push({
        id: b.id,
        tx: cloneTxWithUnlock(
          tx,
          0,
          buildHybridBranch1Unlock(
            encodeHybridSchnorrCompoundSig(schnorr64, slhSig, 0x61),
            mid32,
            HYB_COMPOUND_PK66,
            HYBRID_P2SH32.redeemScript
          )
        ),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: true,
      });
    }

    expect(sawDigit0).toBe(true);
    expect(sawDigit15).toBe(true);

    // High-weight & low-weight SLH-DSA grind on hybrid (16 signatures -> pick min & max hashIters)
    let minIters = Infinity;
    let maxIters = 0;
    let minVec: DiffVector | null = null;
    let maxVec: DiffVector | null = null;
    for (let i = 0; i < 16; i++) {
      const slhSig = slhdsaSign(slhKp.secretKey, sighash32, { addrnd: detBytes(`grind-hyb-${i}`, 16) });
      const candTx = cloneTxWithUnlock(
        tx,
        0,
        buildHybridBranch1Unlock(
          encodeHybridSchnorrCompoundSig(schnorr64, slhSig, 0x61),
          mid32,
          HYB_COMPOUND_PK66,
          HYBRID_P2SH32.redeemScript
        )
      );
      const m = evaluateInputWithLibauth(candTx, sourceOutputs, 0);
      if (m.hashDigestIterations < minIters) {
        minIters = m.hashDigestIterations;
        minVec = { id: "stress:hybrid:min-weight", tx: candTx, sourceOutputs, inputIndex: 0, expectConsensus: true, expectStandard: true };
      }
      if (m.hashDigestIterations > maxIters) {
        maxIters = m.hashDigestIterations;
        maxVec = { id: "stress:hybrid:max-weight", tx: candTx, sourceOutputs, inputIndex: 0, expectConsensus: true };
      }
    }
    expect(minVec).not.toBeNull();
    expect(maxVec).not.toBeNull();
    expect(maxIters).toBeGreaterThan(minIters);
    vectors.push(minVec!, maxVec!);

    // Exact standard-vs-consensus ceiling breach test on canonical 670 B standalone verifier_body (zero filler):
    // scriptSig = 8,710 B -> standardHashItersLimit = 4,375, consensusLimit = 30,628
    {
      const noFillerBuilder = new ScriptBuilder();
      emitP2sh32SelfPinPreamble(noFillerBuilder);
      noFillerBuilder.data(HYB_COMPOUND_PK66, "HYBRID_COMPOUND_PK66");
      noFillerBuilder.raw(buildHybridVerifierBody());
      const nfRedeem = noFillerBuilder.toBytes();
      const nfLock = Uint8Array.from([0xaa, 0x20, ...hash256(nfRedeem), 0x87]);
      const nf = makeTxAndSighash(nfLock, nfRedeem, { txTag: "ceiling-nf" });
      const nfSchnorr = bchSchnorrSign(secpSk0, nf.sighash32);

      let underStdVec: DiffVector | null = null;
      let overStdVec: DiffVector | null = null;
      for (let i = 0; i < 64 && (!underStdVec || !overStdVec); i++) {
        const slhSig = slhdsaSign(slhKp.secretKey, nf.sighash32, { addrnd: detBytes(`nf-ceil-${i}`, 16) });
        const candTx = cloneTxWithUnlock(
          nf.tx,
          0,
          buildP2sh32ScriptSig(
            [encodeHybridSchnorrCompoundSig(nfSchnorr, slhSig, 0x61), nf.mid32],
            nfRedeem
          )
        );
        const m = evaluateInputWithLibauth(candTx, nf.sourceOutputs, 0);
        if (m.standardValid && !underStdVec) {
          underStdVec = {
            id: "stress:verifier-body:just-under-std-hashiters",
            tx: candTx,
            sourceOutputs: nf.sourceOutputs,
            inputIndex: 0,
            expectConsensus: true,
            expectStandard: true,
          };
        } else if (m.consensusValid && !m.standardValid && !overStdVec) {
          overStdVec = {
            id: "stress:verifier-body:over-std-pass-consensus-hashiters",
            tx: candTx,
            sourceOutputs: nf.sourceOutputs,
            inputIndex: 0,
            expectConsensus: true,
            expectStandard: false,
          };
        }
      }
      expect(underStdVec).not.toBeNull();
      expect(overStdVec).not.toBeNull();
      vectors.push(underStdVec!, overStdVec!);
    }

    const res = verifyBatch(vectors);
    expect(res.length).toBe(boundaries.length + 4);
    const overStd = res.find((r) => r.id === "stress:verifier-body:over-std-pass-consensus-hashiters")!;
    expect(overStd.bchn.consensusValid).toBe(true);
    expect(overStd.bchn.standardValid).toBe(false);
    expect(overStd.bchn.standardError).toMatch(/VM cost limit exceeded|Hash iterations?|TOO_MANY_HASH_ITERS|OP_COST/i);
    expect(overStd.opCostDeltaAfterOpDefine).toBe(0);
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // 4. SYSTEMATIC SINGLE-BIT FLIP MUTATIONS ACROSS EVERY FIELD OF HYBRID (BOTH BRANCHES)
  // ═══════════════════════════════════════════════════════════════════════════
  it("4. rejects single-bit flips across EVERY structural field of hybrid (Branch <1> CS+CDS & Branch <0> 0-SigCheck Escape) on BOTH BCHN C++ and Libauth", () => {
    const { tx, sourceOutputs, mid32, sighash32 } = makeTxAndSighash(
      HYBRID_P2SH32.lockingScript,
      HYBRID_P2SH32.redeemScript,
      { txTag: "bitflip-hyb" }
    );
    const schnorr64 = bchSchnorrSign(secpSk0, sighash32);
    const { slhSig } = signSlhUntilStdPass(
      slhKp.secretKey,
      sighash32,
      (sig) =>
        buildHybridBranch1Unlock(
          encodeHybridSchnorrCompoundSig(schnorr64, sig, 0x61),
          mid32,
          HYB_COMPOUND_PK66,
          HYBRID_P2SH32.redeemScript
        ),
      tx,
      sourceOutputs,
      0,
      "bf-base"
    );
    const baseCompoundSig = encodeHybridSchnorrCompoundSig(schnorr64, slhSig, 0x61);

    const vectors: DiffVector[] = [
      // Valid Branch <1> baseline
      {
        id: "bitflip:b1:baseline-valid",
        tx: cloneTxWithUnlock(
          tx,
          0,
          buildHybridBranch1Unlock(baseCompoundSig, mid32, HYB_COMPOUND_PK66, HYBRID_P2SH32.redeemScript)
        ),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: true,
        expectStandard: true,
      },
    ];

    const addSigFlip = (label: string, offset: number, mask = 0x01) => {
      const mut = baseCompoundSig.slice();
      mut[offset] ^= mask;
      vectors.push({
        id: `bitflip:b1:sig:${label}`,
        tx: cloneTxWithUnlock(
          tx,
          0,
          buildHybridBranch1Unlock(mut, mid32, HYB_COMPOUND_PK66, HYBRID_P2SH32.redeemScript)
        ),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    };

    // 1. 0x40 framing byte (offset 0)
    addSigFlip("frame-0x40-lsb", 0, 0x01);
    addSigFlip("frame-0x40-msb", 0, 0x80);
    // 2. secp_sig (offsets 1..64)
    addSigFlip("secp_sig-first", 1, 0x01);
    addSigFlip("secp_sig-mid", 33, 0x80);
    addSigFlip("secp_sig-last", 64, 0x01);
    // 3. R (offsets 65..80)
    addSigFlip("R-first", 65, 0x01);
    addSigFlip("R-last", 80, 0x80);
    // 4. FORS (offsets 81..2992: 14 trees * 208B)
    addSigFlip("FORS-tree0-sk", 81, 0x01);
    addSigFlip("FORS-tree0-auth", 81 + 16, 0x02);
    addSigFlip("FORS-tree7-sk", 81 + 7 * 208, 0x40);
    addSigFlip("FORS-tree13-auth-last", 2992, 0x80);
    // 5. XMSS (offsets 2993..7920: 7 layers * 704B)
    addSigFlip("XMSS-layer0-wots0", 2993, 0x01);
    addSigFlip("XMSS-layer0-auth", 2993 + 560, 0x04);
    addSigFlip("XMSS-layer3-wots17", 2993 + 3 * 704 + 17 * 16, 0x10);
    addSigFlip("XMSS-layer6-wots34", 2993 + 6 * 704 + 34 * 16, 0x20);
    addSigFlip("XMSS-layer6-auth-last", 7920, 0x80);
    // 6. ht sighash byte (offset 7921: 0x61)
    addSigFlip("ht-0x60-invalid-base", 7921, 0x01);
    addSigFlip("ht-0x41-wrong-utxos-bit", 7921, 0x20);
    addSigFlip("ht-0x21-no-forkid", 7921, 0x40);

    // 7. compound_pk (66B: secp33[0..32] || 0x08[33] || PK.seed[34..49] || PK.root[50..65])
    const addPkFlip = (label: string, offset: number, mask = 0x01) => {
      const mutPk = HYB_COMPOUND_PK66.slice();
      mutPk[offset] ^= mask;
      vectors.push({
        id: `bitflip:b1:pk:${label}`,
        tx: cloneTxWithUnlock(
          tx,
          0,
          buildHybridBranch1Unlock(baseCompoundSig, mid32, mutPk, HYBRID_P2SH32.redeemScript)
        ),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    };
    addPkFlip("secp33-parity", 0, 0x01);
    addPkFlip("secp33-xcoord", 16, 0x01);
    addPkFlip("dispatch-0x08-via-pkhash", 33, 0x01);
    addPkFlip("slh-pkseed", 34, 0x01);
    addPkFlip("slh-pkroot", 65, 0x80);

    // 8. Dispatch byte != 0x08 EVEN WHEN COMPOUND_PK_HASH matches (directly exercises 56 B hybrid_prefix pq_tag check!)
    {
      const badDispPk = HYB_COMPOUND_PK66.slice();
      badDispPk[33] = 0x09;
      const rdm = buildUniversalHybridEscapeRedeemScript({
        pq1Kind: "slhdsa-128s",
        pq2Kind: "slhdsa-128s",
        compoundPkHash32: hash256(badDispPk),
        escPkHash32: escSlhPkHash,
      }).toBytes();
      const lck = Uint8Array.from([0xaa, 0x20, ...hash256(rdm), 0x87]);
      const dtx = makeTxAndSighash(lck, rdm, { txTag: "bad-disp-0x09" });
      const dSig = encodeHybridSchnorrCompoundSig(
        bchSchnorrSign(secpSk0, dtx.sighash32),
        slhdsaSign(slhKp.secretKey, dtx.sighash32, { addrnd: detBytes("bad-disp", 16) }),
        0x61
      );
      vectors.push({
        id: "bitflip:b1:pk:dispatch-0x09-direct-pq_tag-check",
        tx: cloneTxWithUnlock(dtx.tx, 0, buildHybridBranch1Unlock(dSig, dtx.mid32, badDispPk, rdm)),
        sourceOutputs: dtx.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // 9. mid (32B)
    for (const [label, off] of [["first", 0], ["mid", 16], ["last", 31]] as const) {
      const mutMid = mid32.slice();
      mutMid[off] ^= 0x01;
      vectors.push({
        id: `bitflip:b1:mid:${label}`,
        tx: cloneTxWithUnlock(
          tx,
          0,
          buildHybridBranch1Unlock(baseCompoundSig, mutMid, HYB_COMPOUND_PK66, HYBRID_P2SH32.redeemScript)
        ),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // 10. filler (800B)
    for (const [label, off, mask] of [
      ["first-0x01", 0, 0x01],
      ["first-0x80", 0, 0x80],
      ["mid", 400, 0x01],
      ["last", 799, 0x01],
    ] as const) {
      const mutFiller = HYB_FILLER.slice();
      mutFiller[off] ^= mask;
      vectors.push({
        id: `bitflip:b1:filler:${label}`,
        tx: cloneTxWithUnlock(
          tx,
          0,
          buildHybridBranch1Unlock(baseCompoundSig, mid32, HYB_COMPOUND_PK66, HYBRID_P2SH32.redeemScript, {
            filler: mutFiller,
          })
        ),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // 11. main_cds_body bitflip (fails MAIN_CDS_HASH!)
    {
      const badCds = SLH_CDS_BODY.slice();
      badCds[100] ^= 0x01;
      vectors.push({
        id: "bitflip:b1:main_cds_body",
        tx: cloneTxWithUnlock(
          tx,
          0,
          buildHybridBranch1Unlock(baseCompoundSig, mid32, HYB_COMPOUND_PK66, HYBRID_P2SH32.redeemScript, {
            cdsBody: badCds,
          })
        ),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // 12. Embedded COMPOUND_PK_HASH (bytes 70..101 of 317 B redeemScript)
    {
      const expectedCompHashHex = bytesToHex(hash256(HYB_COMPOUND_PK66));
      expect(bytesToHex(HYBRID_P2SH32.redeemScript.subarray(70, 102))).toBe(expectedCompHashHex);

      const mutRdm = HYBRID_P2SH32.redeemScript.slice();
      mutRdm[70] ^= 0x01;
      const mutLock = Uint8Array.from([0xaa, 0x20, ...hash256(mutRdm), 0x87]);
      const ptx = makeTxAndSighash(mutLock, mutRdm, { txTag: "mut-pkhash-0" });
      const pSig = encodeHybridSchnorrCompoundSig(
        bchSchnorrSign(secpSk0, ptx.sighash32),
        slhdsaSign(slhKp.secretKey, ptx.sighash32, { addrnd: detBytes("mut-pkh", 16) }),
        0x61
      );
      vectors.push({
        id: "bitflip:b1:pk_hash:first",
        tx: cloneTxWithUnlock(ptx.tx, 0, buildHybridBranch1Unlock(pSig, ptx.mid32, HYB_COMPOUND_PK66, mutRdm)),
        sourceOutputs: ptx.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });

      const mutRdm2 = HYBRID_P2SH32.redeemScript.slice();
      mutRdm2[101] ^= 0x80;
      const mutLock2 = Uint8Array.from([0xaa, 0x20, ...hash256(mutRdm2), 0x87]);
      const ptx2 = makeTxAndSighash(mutLock2, mutRdm2, { txTag: "mut-pkhash-31" });
      vectors.push({
        id: "bitflip:b1:pk_hash:last",
        tx: cloneTxWithUnlock(ptx2.tx, 0, buildHybridBranch1Unlock(pSig, ptx2.mid32, HYB_COMPOUND_PK66, mutRdm2)),
        sourceOutputs: ptx2.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // 13. Branch <0> (0-SigCheck 'HYB-MIG\x02' Q-Day Escape) full field bitflips
    {
      const escMsg32 = computeHybMigV2Digest(tx, sourceOutputs, 0);
      const { slhSig: escSig, tx: escValidTx } = signSlhUntilStdPass(
        escSlhKp.secretKey,
        escMsg32,
        (sig) => buildHybridBranch0Unlock(sig, escMsg32, escSlhKp.publicKey, HYBRID_P2SH32.redeemScript),
        tx,
        sourceOutputs,
        0,
        "bf-esc-base"
      );
      vectors.push({
        id: "bitflip:b0:baseline-valid",
        tx: escValidTx,
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: true,
        expectStandard: true,
      });

      for (const [label, off] of [
        ["esc_sig:R", 0],
        ["esc_sig:FORS", 16 + 208 * 3],
        ["esc_sig:XMSS", 16 + 2912 + 704 * 5],
      ] as const) {
        const mutEscSig = escSig.slice();
        mutEscSig[off] ^= 0x01;
        vectors.push({
          id: `bitflip:b0:${label}`,
          tx: cloneTxWithUnlock(
            tx,
            0,
            buildHybridBranch0Unlock(mutEscSig, escMsg32, escSlhKp.publicKey, HYBRID_P2SH32.redeemScript)
          ),
          sourceOutputs,
          inputIndex: 0,
          expectConsensus: false,
          expectStandard: false,
        });
      }

      const mutEscMsg = escMsg32.slice();
      mutEscMsg[0] ^= 0x01;
      vectors.push({
        id: "bitflip:b0:esc_msg_hash",
        tx: cloneTxWithUnlock(
          tx,
          0,
          buildHybridBranch0Unlock(escSig, mutEscMsg, escSlhKp.publicKey, HYBRID_P2SH32.redeemScript)
        ),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });

      const mutEscPk = escSlhKp.publicKey.slice();
      mutEscPk[31] ^= 0x01;
      vectors.push({
        id: "bitflip:b0:esc_pk",
        tx: cloneTxWithUnlock(
          tx,
          0,
          buildHybridBranch0Unlock(escSig, escMsg32, mutEscPk, HYBRID_P2SH32.redeemScript)
        ),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });

      const mutEscCds = SLH_CDS_BODY.slice();
      mutEscCds[200] ^= 0x01;
      vectors.push({
        id: "bitflip:b0:esc_cds_body",
        tx: cloneTxWithUnlock(
          tx,
          0,
          buildHybridBranch0Unlock(escSig, escMsg32, escSlhKp.publicKey, HYBRID_P2SH32.redeemScript, {
            cdsBody: mutEscCds,
          })
        ),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });

      const mutBuilder = ESC_BUILDER.slice();
      mutBuilder[40] ^= 0x01;
      vectors.push({
        id: "bitflip:b0:escape_builder",
        tx: cloneTxWithUnlock(
          tx,
          0,
          buildHybridBranch0Unlock(escSig, escMsg32, escSlhKp.publicKey, HYBRID_P2SH32.redeemScript, {
            builder: mutBuilder,
          })
        ),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });

      const mutEscFiller = HYB_FILLER.slice();
      mutEscFiller[799] ^= 0x80;
      vectors.push({
        id: "bitflip:b0:esc_filler",
        tx: cloneTxWithUnlock(
          tx,
          0,
          buildHybridBranch0Unlock(escSig, escMsg32, escSlhKp.publicKey, HYBRID_P2SH32.redeemScript, {
            filler: mutEscFiller,
          })
        ),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });

      // Embedded ESC_PK_HASH bitflip (bytes 274..305 of 317 B redeemScript)
      const extractedEscHash = extractHybridEscapePkHashFromRedeem(HYBRID_P2SH32.redeemScript)!;
      expect(bytesToHex(extractedEscHash)).toBe(bytesToHex(escSlhPkHash));
      const mutEscRdm = HYBRID_P2SH32.redeemScript.slice();
      mutEscRdm[mutEscRdm.length - 43] ^= 0x01;
      const mutEscLock = Uint8Array.from([0xaa, 0x20, ...hash256(mutEscRdm), 0x87]);
      const etx = makeTxAndSighash(mutEscLock, mutEscRdm, { txTag: "mut-esc-pkhash" });
      const etxMsg = computeHybMigV2Digest(etx.tx, etx.sourceOutputs, 0);
      const etxSig = slhdsaSign(escSlhKp.secretKey, etxMsg, { addrnd: detBytes("mut-escpkh", 16) });
      vectors.push({
        id: "bitflip:b0:esc_pk_hash",
        tx: cloneTxWithUnlock(etx.tx, 0, buildHybridBranch0Unlock(etxSig, etxMsg, escSlhKp.publicKey, mutEscRdm)),
        sourceOutputs: etx.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    const res = verifyBatch(vectors);
    expect(res.length).toBe(46);
    expect(res.find((r) => r.id === "bitflip:b0:baseline-valid")!.bchn.sigChecks).toBe(0);
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // 5. MALFORMED ENCODINGS, NULLFAIL, ROUTER BRANCH GUARD & CROSS-FORMAT WRAPPING
  // ═══════════════════════════════════════════════════════════════════════════
  it("5. rejects malformed encodings, NULLFAIL empty pq_sig, non-canonical router flags & cross-format P2SH20/P2SH32/bare/CODESEPARATOR wrapping on BOTH engines", () => {
    const { tx, sourceOutputs, mid32, sighash32 } = makeTxAndSighash(
      HYBRID_P2SH32.lockingScript,
      HYBRID_P2SH32.redeemScript,
      { txTag: "malformed-hyb" }
    );
    const schnorr64 = bchSchnorrSign(secpSk0, sighash32);
    const { slhSig } = signSlhUntilStdPass(
      slhKp.secretKey,
      sighash32,
      (sig) =>
        buildHybridBranch1Unlock(
          encodeHybridSchnorrCompoundSig(schnorr64, sig, 0x61),
          mid32,
          HYB_COMPOUND_PK66,
          HYBRID_P2SH32.redeemScript
        ),
      tx,
      sourceOutputs,
      0,
      "mal-base"
    );
    const baseSig = encodeHybridSchnorrCompoundSig(schnorr64, slhSig, 0x61);

    const escMsg32 = computeHybMigV2Digest(tx, sourceOutputs, 0);
    const { slhSig: baseEscSig } = signSlhUntilStdPass(
      escSlhKp.secretKey,
      escMsg32,
      (sig) => buildHybridBranch0Unlock(sig, escMsg32, escSlhKp.publicKey, HYBRID_P2SH32.redeemScript),
      tx,
      sourceOutputs,
      0,
      "mal-esc-base"
    );

    const vectors: DiffVector[] = [];

    // 5a. DER ECDSA framing attacks
    {
      const fakeDer70 = concatBytes(
        Uint8Array.of(0x30, 0x44, 0x02, 0x20),
        schnorr64.subarray(0, 32),
        Uint8Array.of(0x02, 0x20),
        schnorr64.subarray(32, 64)
      );
      const derCompound = concatBytes(Uint8Array.of(0x46), fakeDer70, slhSig, Uint8Array.of(0x61));
      vectors.push({
        id: "malformed:der-ecdsa-70B-frame-0x46",
        tx: cloneTxWithUnlock(
          tx,
          0,
          buildHybridBranch1Unlock(derCompound, mid32, HYB_COMPOUND_PK66, HYBRID_P2SH32.redeemScript)
        ),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });

      const fakeDer64 = concatBytes(
        Uint8Array.of(0x30, 0x3e, 0x02, 0x1d),
        schnorr64.subarray(0, 29),
        Uint8Array.of(0x02, 0x1d),
        schnorr64.subarray(32, 61)
      );
      const derIn0x40 = concatBytes(Uint8Array.of(0x40), fakeDer64, slhSig, Uint8Array.of(0x61));
      vectors.push({
        id: "malformed:der-ecdsa-64B-under-0x40",
        tx: cloneTxWithUnlock(
          tx,
          0,
          buildHybridBranch1Unlock(derIn0x40, mid32, HYB_COMPOUND_PK66, HYBRID_P2SH32.redeemScript)
        ),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // 5b. NULLFAIL empty pq_sig smuggling & falsy non-empty sig rejection
    {
      // 66 B: 0x40 || schnorr64 || "" (empty pq_sig!) || 0x61 -> fails OP_SIZE OP_1SUB OP_DUP OP_VERIFY
      const emptyPqSig66 = concatBytes(Uint8Array.of(0x40), schnorr64, Uint8Array.of(0x61));
      vectors.push({
        id: "nullfail:branch1:empty-pq-sig-66B-smuggle",
        tx: cloneTxWithUnlock(
          tx,
          0,
          buildHybridBranch1Unlock(emptyPqSig66, mid32, HYB_COMPOUND_PK66, HYBRID_P2SH32.redeemScript)
        ),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });

      // 65 B: 0x40 || schnorr64 (empty pq_sig and missing ht) -> fails OP_SPLIT invalid split range
      const emptyPqAndHt65 = concatBytes(Uint8Array.of(0x40), schnorr64);
      vectors.push({
        id: "nullfail:branch1:empty-pq-and-ht-65B",
        tx: cloneTxWithUnlock(
          tx,
          0,
          buildHybridBranch1Unlock(emptyPqAndHt65, mid32, HYB_COMPOUND_PK66, HYBRID_P2SH32.redeemScript)
        ),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });

      // Empty compound_sig ("") -> passes hybrid_prefix passthrough -> slhdsa_cds_body returns <0> -> EVAL_FALSE
      vectors.push({
        id: "nullfail:branch1:empty-compound-sig-returns-false",
        tx: cloneTxWithUnlock(
          tx,
          0,
          buildHybridBranch1Unlock(new Uint8Array(0), mid32, HYB_COMPOUND_PK66, HYBRID_P2SH32.redeemScript)
        ),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });

      // Falsy non-empty sigs ([0x80], [0x00]) on Branch <0> -> strictly abort at 7856 OP_NUMEQUALVERIFY (NOT EVAL_FALSE!)
      for (const [label, badSig] of [
        ["negzero-0x80", Uint8Array.of(0x80)],
        ["zero-0x00", Uint8Array.of(0x00)],
      ] as const) {
        vectors.push({
          id: `nullfail:branch0:falsy-nonempty-${label}`,
          tx: cloneTxWithUnlock(
            tx,
            0,
            buildHybridBranch0Unlock(badSig, escMsg32, escSlhKp.publicKey, HYBRID_P2SH32.redeemScript)
          ),
          sourceOutputs,
          inputIndex: 0,
          expectConsensus: false,
          expectStandard: false,
        });
      }
    }

    // 5c. Non-minimal push encodings (MINIMALDATA violation in scriptSig) & SIG_PUSHONLY
    {
      const nonMinMid1 = concatBytes(
        encodeMinimalPush(baseSig),
        encodeNonMinimalPush(mid32, 0x4c),
        encodeMinimalPush(HYB_COMPOUND_PK66),
        encodeMinimalPush(SLH_CDS_BODY),
        encodeMinimalPush(HYB_FILLER),
        encodeMinimalPush(Uint8Array.of(1)),
        encodeMinimalPush(HYBRID_P2SH32.redeemScript)
      );
      vectors.push({
        id: "malformed:minimaldata-pushdata1-mid32",
        tx: cloneTxWithUnlock(tx, 0, nonMinMid1),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });

      const nonMinMid2 = concatBytes(
        encodeMinimalPush(baseSig),
        encodeNonMinimalPush(mid32, 0x4d),
        encodeMinimalPush(HYB_COMPOUND_PK66),
        encodeMinimalPush(SLH_CDS_BODY),
        encodeMinimalPush(HYB_FILLER),
        encodeMinimalPush(Uint8Array.of(1)),
        encodeMinimalPush(HYBRID_P2SH32.redeemScript)
      );
      vectors.push({
        id: "malformed:minimaldata-pushdata2-mid32",
        tx: cloneTxWithUnlock(tx, 0, nonMinMid2),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });

      const nonMinSig4 = concatBytes(
        encodeNonMinimalPush(baseSig, 0x4e),
        encodeMinimalPush(mid32),
        encodeMinimalPush(HYB_COMPOUND_PK66),
        encodeMinimalPush(SLH_CDS_BODY),
        encodeMinimalPush(HYB_FILLER),
        encodeMinimalPush(Uint8Array.of(1)),
        encodeMinimalPush(HYBRID_P2SH32.redeemScript)
      );
      vectors.push({
        id: "malformed:minimaldata-pushdata4-sig",
        tx: cloneTxWithUnlock(tx, 0, nonMinSig4),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });

      const nonPush = concatBytes(
        Uint8Array.of(0x61), // OP_NOP
        buildHybridBranch1Unlock(baseSig, mid32, HYB_COMPOUND_PK66, HYBRID_P2SH32.redeemScript)
      );
      vectors.push({
        id: "malformed:sig-pushonly-nop",
        tx: cloneTxWithUnlock(tx, 0, nonPush),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // 5d. Wrong filler lengths (800 B expected)
    for (const [label, fl] of [
      ["filler-len-0", new Uint8Array(0)],
      ["filler-len-799", new Uint8Array(799)],
      ["filler-len-801", new Uint8Array(801)],
    ] as const) {
      vectors.push({
        id: `malformed:${label}`,
        tx: cloneTxWithUnlock(
          tx,
          0,
          buildHybridBranch1Unlock(baseSig, mid32, HYB_COMPOUND_PK66, HYBRID_P2SH32.redeemScript, { filler: fl })
        ),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // 5e. Trailing bytes / extra stack items
    vectors.push({
      id: "malformed:extra-stack-item-cleanstack",
      tx: cloneTxWithUnlock(
        tx,
        0,
        buildP2sh32ScriptSig(
          [Uint8Array.of(0x01), baseSig, mid32, HYB_COMPOUND_PK66, SLH_CDS_BODY, HYB_FILLER, Uint8Array.of(1)],
          HYBRID_P2SH32.redeemScript
        )
      ),
      sourceOutputs,
      inputIndex: 0,
      expectConsensus: false,
      expectStandard: false,
    });
    vectors.push({
      id: "malformed:trailing-byte-on-compound-sig",
      tx: cloneTxWithUnlock(
        tx,
        0,
        buildHybridBranch1Unlock(concatBytes(baseSig, Uint8Array.of(0x00)), mid32, HYB_COMPOUND_PK66, HYBRID_P2SH32.redeemScript)
      ),
      sourceOutputs,
      inputIndex: 0,
      expectConsensus: false,
      expectStandard: false,
    });
    vectors.push({
      id: "malformed:trailing-byte-on-compound-pk",
      tx: cloneTxWithUnlock(
        tx,
        0,
        buildHybridBranch1Unlock(baseSig, mid32, concatBytes(HYB_COMPOUND_PK66, Uint8Array.of(0x00)), HYBRID_P2SH32.redeemScript)
      ),
      sourceOutputs,
      inputIndex: 0,
      expectConsensus: false,
      expectStandard: false,
    });
    vectors.push({
      id: "malformed:trailing-byte-on-mid32",
      tx: cloneTxWithUnlock(
        tx,
        0,
        buildHybridBranch1Unlock(baseSig, concatBytes(mid32, Uint8Array.of(0x00)), HYB_COMPOUND_PK66, HYBRID_P2SH32.redeemScript)
      ),
      sourceOutputs,
      inputIndex: 0,
      expectConsensus: false,
      expectStandard: false,
    });

    // 5f. Non-canonical Universal Router branch flags (OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF)
    for (const [label, flag] of [
      ["b1-OP_2", Uint8Array.of(0x02)],
      ["b1-OP_1NEGATE", Uint8Array.of(0x81)],
      ["b1-0x0100", Uint8Array.of(0x01, 0x00)],
    ] as const) {
      vectors.push({
        id: `router-branch-guard:${label}`,
        tx: cloneTxWithUnlock(
          tx,
          0,
          buildHybridBranch1Unlock(baseSig, mid32, HYB_COMPOUND_PK66, HYBRID_P2SH32.redeemScript, {
            branchFlag: flag,
          })
        ),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }
    for (const [label, flag] of [
      ["b0-0x00", Uint8Array.of(0x00)],
      ["b0-negzero-0x80", Uint8Array.of(0x80)],
      ["b0-doublezero-0x0000", Uint8Array.of(0x00, 0x00)],
      ["b0-negzero-0x0080", Uint8Array.of(0x00, 0x80)],
    ] as const) {
      vectors.push({
        id: `router-branch-guard:${label}`,
        tx: cloneTxWithUnlock(
          tx,
          0,
          buildHybridBranch0Unlock(baseEscSig, escMsg32, escSlhKp.publicKey, HYBRID_P2SH32.redeemScript, {
            branchFlag: flag,
          })
        ),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // 5g. Cross-format P2SH20/P2SH32 self-pin rejection & template wrapping attacks (ALL validly signed for the wrapped template!)
    // Attack 1: P2SH32 contract wrapped in P2SH20 (Branch <1> AND Branch <0>)
    {
      const p2sh20Lock = concatBytes(
        Uint8Array.of(0xa9, 0x14),
        ripemd160.hash(sha256(HYBRID_P2SH32.redeemScript)),
        Uint8Array.of(0x87)
      );
      const p20 = makeTxAndSighash(p2sh20Lock, HYBRID_P2SH32.redeemScript, { txTag: "wrap-p32-in-p20" });
      const p20Schnorr = bchSchnorrSign(secpSk0, p20.sighash32);
      const p20Slh = slhdsaSign(slhKp.secretKey, p20.sighash32, { addrnd: detBytes("wrap-p20", 16) });
      vectors.push({
        id: "wrap-attack:p2sh32-in-p2sh20:branch1",
        tx: cloneTxWithUnlock(
          p20.tx,
          0,
          buildHybridBranch1Unlock(
            encodeHybridSchnorrCompoundSig(p20Schnorr, p20Slh, 0x61),
            p20.mid32,
            HYB_COMPOUND_PK66,
            HYBRID_P2SH32.redeemScript
          )
        ),
        sourceOutputs: p20.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });

      const p20EscMsg = computeHybMigV2Digest(p20.tx, p20.sourceOutputs, 0);
      const p20EscSig = slhdsaSign(escSlhKp.secretKey, p20EscMsg, { addrnd: detBytes("wrap-p20-esc", 16) });
      vectors.push({
        id: "wrap-attack:p2sh32-in-p2sh20:branch0",
        tx: cloneTxWithUnlock(
          p20.tx,
          0,
          buildHybridBranch0Unlock(p20EscSig, p20EscMsg, escSlhKp.publicKey, HYBRID_P2SH32.redeemScript)
        ),
        sourceOutputs: p20.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // Attack 2: P2SH20 contract wrapped in P2SH32 (Branch <1> AND Branch <0>)
    {
      const p2sh32Lock = Uint8Array.from([0xaa, 0x20, ...hash256(HYBRID_P2SH20.redeemScript), 0x87]);
      const p32 = makeTxAndSighash(p2sh32Lock, HYBRID_P2SH20.redeemScript, { txTag: "wrap-p20-in-p32" });
      const p32Schnorr = bchSchnorrSign(secpSk0, p32.sighash32);
      const p32Slh = slhdsaSign(slhKp.secretKey, p32.sighash32, { addrnd: detBytes("wrap-p32", 16) });
      vectors.push({
        id: "wrap-attack:p2sh20-in-p2sh32:branch1",
        tx: cloneTxWithUnlock(
          p32.tx,
          0,
          buildHybridBranch1Unlock(
            encodeHybridSchnorrCompoundSig(p32Schnorr, p32Slh, 0x61),
            p32.mid32,
            HYB_COMPOUND_PK66,
            HYBRID_P2SH20.redeemScript
          )
        ),
        sourceOutputs: p32.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });

      const p32EscMsg = computeHybMigV2Digest(p32.tx, p32.sourceOutputs, 0);
      const p32EscSig = slhdsaSign(escSlhKp.secretKey, p32EscMsg, { addrnd: detBytes("wrap-p32-esc", 16) });
      vectors.push({
        id: "wrap-attack:p2sh20-in-p2sh32:branch0",
        tx: cloneTxWithUnlock(
          p32.tx,
          0,
          buildHybridBranch0Unlock(p32EscSig, p32EscMsg, escSlhKp.publicKey, HYBRID_P2SH20.redeemScript)
        ),
        sourceOutputs: p32.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // Attack 3: Bare script (P2S: lockingScript = redeemScript directly) on BOTH P2SH32 & P2SH20 contracts
    for (const [label, vault] of [
      ["p2sh32", HYBRID_P2SH32],
      ["p2sh20", HYBRID_P2SH20],
    ] as const) {
      const bare = makeTxAndSighash(vault.redeemScript, vault.redeemScript, { txTag: `wrap-bare-${label}` });
      const bareSchnorr = bchSchnorrSign(secpSk0, bare.sighash32);
      const bareSlh = slhdsaSign(slhKp.secretKey, bare.sighash32, { addrnd: detBytes(`wrap-bare-${label}`, 16) });
      const bareUnlock = concatBytes(
        encodeMinimalPush(encodeHybridSchnorrCompoundSig(bareSchnorr, bareSlh, 0x61)),
        encodeMinimalPush(bare.mid32),
        encodeMinimalPush(HYB_COMPOUND_PK66),
        encodeMinimalPush(SLH_CDS_BODY),
        encodeMinimalPush(HYB_FILLER),
        encodeMinimalPush(Uint8Array.of(1))
      );
      vectors.push({
        id: `wrap-attack:${label}:bare-script`,
        tx: cloneTxWithUnlock(bare.tx, 0, bareUnlock),
        sourceOutputs: bare.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // Attack 4: Prepended OP_CODESEPARATOR (0xab) inside P2SH32 redeemScript
    {
      const codeSepRedeem = concatBytes(Uint8Array.of(0xab), HYBRID_P2SH32.redeemScript);
      const codeSepLock = Uint8Array.from([0xaa, 0x20, ...hash256(codeSepRedeem), 0x87]);
      const cs = makeTxAndSighash(codeSepLock, HYBRID_P2SH32.redeemScript, { txTag: "wrap-codesep" });
      const csSchnorr = bchSchnorrSign(secpSk0, cs.sighash32);
      const csSlh = slhdsaSign(slhKp.secretKey, cs.sighash32, { addrnd: detBytes("wrap-cs", 16) });
      vectors.push({
        id: "wrap-attack:hybrid:prepended-OP_CODESEPARATOR",
        tx: cloneTxWithUnlock(
          cs.tx,
          0,
          buildHybridBranch1Unlock(
            encodeHybridSchnorrCompoundSig(csSchnorr, csSlh, 0x61),
            cs.mid32,
            HYB_COMPOUND_PK66,
            codeSepRedeem
          )
        ),
        sourceOutputs: cs.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    const res = verifyBatch(vectors);
    expect(res.length).toBe(32);

    // Double-check exact BCHN script error classes
    expect(res.find((r) => r.id === "nullfail:branch1:empty-pq-sig-66B-smuggle")!.bchn.consensusError).toMatch(/OP_VERIFY/i);
    expect(res.find((r) => r.id === "nullfail:branch1:empty-pq-and-ht-65B")!.bchn.consensusError).toMatch(/split|range/i);
    expect(res.find((r) => r.id === "nullfail:branch1:empty-compound-sig-returns-false")!.bchn.consensusError).toMatch(/false|EVAL_FALSE/i);
    expect(res.find((r) => r.id === "nullfail:branch0:falsy-nonempty-negzero-0x80")!.bchn.consensusError).toMatch(/OP_NUMEQUALVERIFY/i);
    expect(res.find((r) => r.id === "nullfail:branch0:falsy-nonempty-zero-0x00")!.bchn.consensusError).toMatch(/OP_NUMEQUALVERIFY/i);
    expect(res.find((r) => r.id === "malformed:minimaldata-pushdata1-mid32")!.bchn.consensusError).toMatch(/Data push larger than necessary|minimal/i);
    expect(res.find((r) => r.id === "malformed:sig-pushonly-nop")!.bchn.consensusError).toMatch(/push/i);
    expect(res.find((r) => r.id === "malformed:extra-stack-item-cleanstack")!.bchn.consensusError).toMatch(/clean|stack/i);

    for (const id of [
      "router-branch-guard:b1-OP_2",
      "router-branch-guard:b1-OP_1NEGATE",
      "router-branch-guard:b1-0x0100",
      "router-branch-guard:b0-0x00",
      "router-branch-guard:b0-negzero-0x80",
      "router-branch-guard:b0-doublezero-0x0000",
      "router-branch-guard:b0-negzero-0x0080",
      "wrap-attack:p2sh32-in-p2sh20:branch1",
      "wrap-attack:p2sh32-in-p2sh20:branch0",
      "wrap-attack:p2sh20-in-p2sh32:branch1",
      "wrap-attack:p2sh20-in-p2sh32:branch0",
      "wrap-attack:p2sh32:bare-script",
      "wrap-attack:p2sh20:bare-script",
      "wrap-attack:hybrid:prepended-OP_CODESEPARATOR",
    ]) {
      expect(res.find((r) => r.id === id)!.bchn.consensusError).toMatch(/OP_EQUALVERIFY/i);
    }
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // 6. SHRINCS-DUAL CONSENSUS NON-MALLEABILITY & PATTERN 3A MAST DOUBLE-INVOKE
  // ═══════════════════════════════════════════════════════════════════════════
  it("6. enforces shrincs-dual (590 B redeem, 'SLH' 0x534c48, embedded compoundPk66, 537 B filler) consensus non-malleability & Pattern 3A MAST double-invoke rejection on BOTH engines", () => {
    const shr = compileUniversalVault(
      {
        profile: "shrincs-dual",
        legs: [
          { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk0) },
          { kind: "lms-m32-h5", pubkeyHex: bytesToHex(lms32Kp0.publicKey) },
          { kind: "slhdsa-128s", pubkeyHex: bytesToHex(slhKp.publicKey) },
        ],
      },
      "bitcoincash"
    );
    expect(shr.redeemScript.length).toBe(590);
    expect(shr.fallbackFillerBytes).toBe(537);

    const fast = makeTxAndSighash(shr.lockingScript, shr.redeemScript, { txTag: "shr-nm-fast" });
    const fastLms = lmsSign(lms32Kp0, 3, fast.sighash32);
    const fastSchnorr65 = concatBytes(bchSchnorrSign(secpSk0, fast.sighash32), Uint8Array.of(0x61));

    const canonicalBody = getCanonicalHybridVerifierBodyBytes();
    const fb = makeTxAndSighash(shr.lockingScript, canonicalBody, { txTag: "shr-nm-fb" });
    const fbSchnorr64 = bchSchnorrSign(secpSk0, fb.sighash32);
    const fbFiller = new Uint8Array(shr.fallbackFillerBytes!);
    const { slhSig: fbSlh } = signSlhUntilStdPass(
      slhKp.secretKey,
      fb.sighash32,
      (sig) =>
        buildP2sh32ScriptSig(
          [
            encodeHybridSchnorrCompoundSig(fbSchnorr64, sig, 0x61),
            fb.mid32,
            fbFiller,
            canonicalBody,
            new Uint8Array(0),
          ],
          shr.redeemScript
        ),
      fb.tx,
      fb.sourceOutputs,
      0,
      "shr-nm"
    );
    const fbCompoundSig = encodeHybridSchnorrCompoundSig(fbSchnorr64, fbSlh, 0x61);

    const vectors: DiffVector[] = [
      // Non-canonical fast-path truthy flags (all must fail CONSENSUS)
      {
        id: "shrincs:nonmal:OP_2",
        tx: cloneTxWithUnlock(fast.tx, 0, buildP2sh32ScriptSig([fastLms, fastSchnorr65, fast.mid32, Uint8Array.of(0x02)], shr.redeemScript)),
        sourceOutputs: fast.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      },
      {
        id: "shrincs:nonmal:OP_1NEGATE-0x81",
        tx: cloneTxWithUnlock(fast.tx, 0, buildP2sh32ScriptSig([fastLms, fastSchnorr65, fast.mid32, Uint8Array.of(0x81)], shr.redeemScript)),
        sourceOutputs: fast.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      },
      {
        id: "shrincs:nonmal:0x0100",
        tx: cloneTxWithUnlock(fast.tx, 0, buildP2sh32ScriptSig([fastLms, fastSchnorr65, fast.mid32, Uint8Array.of(0x01, 0x00)], shr.redeemScript)),
        sourceOutputs: fast.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      },
      // Non-canonical fallback-path falsy flags (all must fail CONSENSUS)
      {
        id: "shrincs:nonmal:negzero-0x80",
        tx: cloneTxWithUnlock(fb.tx, 0, buildP2sh32ScriptSig([fbCompoundSig, fb.mid32, fbFiller, canonicalBody, Uint8Array.of(0x80)], shr.redeemScript)),
        sourceOutputs: fb.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      },
      {
        id: "shrincs:nonmal:doublezero-0x0000",
        tx: cloneTxWithUnlock(fb.tx, 0, buildP2sh32ScriptSig([fbCompoundSig, fb.mid32, fbFiller, canonicalBody, Uint8Array.of(0x00, 0x00)], shr.redeemScript)),
        sourceOutputs: fb.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      },
      {
        id: "shrincs:nonmal:negzero-0x0080",
        tx: cloneTxWithUnlock(fb.tx, 0, buildP2sh32ScriptSig([fbCompoundSig, fb.mid32, fbFiller, canonicalBody, Uint8Array.of(0x00, 0x80)], shr.redeemScript)),
        sourceOutputs: fb.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      },
    ];

    // Pattern 3A MAST ('SLH' = 0x534c48) double-define & double-invocation rejection
    // (a) Redefining function ID 0x534c48 twice -> FUNCTION_OVERWRITE_DISALLOWED
    {
      const doubleDef = new ScriptBuilder();
      doubleDef.data(Uint8Array.of(OP_1)).data(FN_SLH_TAG).op(OP_DEFINE);
      doubleDef.data(Uint8Array.of(OP_1)).data(FN_SLH_TAG).op(OP_DEFINE);
      doubleDef.op(OP_1);
      const rdm = doubleDef.toBytes();
      const lock = Uint8Array.from([0xaa, 0x20, ...hash256(rdm), 0x87]);
      const dtx = makeTxAndSighash(lock, rdm, { txTag: "mast-double-def" });
      vectors.push({
        id: "mast:double-define-SLH-0x534c48",
        tx: cloneTxWithUnlock(dtx.tx, 0, buildP2sh32ScriptSig([], rdm)),
        sourceOutputs: dtx.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    // (b) Invoking canonical 670 B Pattern 3A MAST verifier_body ('SLH' 0x534c48) TWICE:
    //     First invocation succeeds and defines internal WOTS/MERKLE functions 0x534c4800..0x534c4811;
    //     Second invocation attempts to OP_DEFINE 0x534c480f again -> FUNCTION_OVERWRITE_DISALLOWED!
    {
      const dupInv = new ScriptBuilder();
      // Unlock stack: [sig1, mid1, verifier_body]
      dupInv.data(FN_SLH_TAG).op(OP_DEFINE);
      dupInv.op(OP_2DUP); // [sig1, mid1, sig1, mid1]
      dupInv.data(HYB_COMPOUND_PK66).data(FN_SLH_TAG).op(OP_INVOKE, OP_VERIFY);
      dupInv.data(HYB_COMPOUND_PK66).data(FN_SLH_TAG).op(OP_INVOKE);
      const dupRdm = dupInv.toBytes();
      const dupLock = Uint8Array.from([0xaa, 0x20, ...hash256(dupRdm), 0x87]);
      const dtx = makeTxAndSighash(dupLock, canonicalBody, { txTag: "mast-double-invoke" });
      const dSchnorr = bchSchnorrSign(secpSk0, dtx.sighash32);
      const dSlh = slhdsaSign(slhKp.secretKey, dtx.sighash32, { addrnd: detBytes("mast-dinv", 16) });
      const dSig = encodeHybridSchnorrCompoundSig(dSchnorr, dSlh, 0x61);

      // Control vector: SINGLE invocation of the exact same setup PASSES consensus
      const singleInv = new ScriptBuilder();
      singleInv.data(FN_SLH_TAG).op(OP_DEFINE);
      singleInv.data(HYB_COMPOUND_PK66).data(FN_SLH_TAG).op(OP_INVOKE);
      const singleRdm = singleInv.toBytes();
      const singleLock = Uint8Array.from([0xaa, 0x20, ...hash256(singleRdm), 0x87]);
      const stx = makeTxAndSighash(singleLock, canonicalBody, { txTag: "mast-single-invoke" });
      const sSchnorr = bchSchnorrSign(secpSk0, stx.sighash32);
      const sSlh = slhdsaSign(slhKp.secretKey, stx.sighash32, { addrnd: detBytes("mast-sinv", 16) });
      const sSig = encodeHybridSchnorrCompoundSig(sSchnorr, sSlh, 0x61);

      vectors.push({
        id: "mast:single-invoke-SLH-control-valid",
        tx: cloneTxWithUnlock(stx.tx, 0, buildP2sh32ScriptSig([sSig, stx.mid32, canonicalBody], singleRdm)),
        sourceOutputs: stx.sourceOutputs,
        inputIndex: 0,
        expectConsensus: true,
      });
      vectors.push({
        id: "mast:double-invoke-SLH-verifier-body-rejected",
        tx: cloneTxWithUnlock(dtx.tx, 0, buildP2sh32ScriptSig([dSig, dtx.mid32, canonicalBody], dupRdm)),
        sourceOutputs: dtx.sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    }

    const res = verifyBatch(vectors);
    expect(res.length).toBe(9);
    const dblDef = res.find((r) => r.id === "mast:double-define-SLH-0x534c48")!;
    const dblInv = res.find((r) => r.id === "mast:double-invoke-SLH-verifier-body-rejected")!;
    expect(dblDef.bchn.consensusError).toMatch(/overwrite|function/i);
    expect(dblInv.bchn.consensusError).toMatch(/overwrite|function/i);
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // 7. FN-DSA-512 FORGERY MUTATIONS (s2 sign-drop, K overflow, Keccak, norm)
  // ═══════════════════════════════════════════════════════════════════════════
  it("7. rejects FN-DSA-512 forgery mutations (s2 sign-drop, K overflow, Keccak mismatch, exact norm overflow) on BOTH engines", () => {
    const comp = compileUniversalVault(
      { profile: "fndsa-pure", legs: [{ kind: "fndsa-512", pubkeyHex: bytesToHex(fndsaKp.publicKey) }] },
      "bitcoincash"
    );
    const { tx, sourceOutputs, sighash32 } = makeTxAndSighash(comp.lockingScript, comp.redeemScript, {
      txTag: "fndsa-forge",
    });
    const { wit } = signFndsaFor8Blocks(fndsaKp.secretKey, fndsaKp.publicKey, sighash32, "fn-forge");
    const basePushes = wit.pushes;

    const vectors: DiffVector[] = [
      {
        id: "fndsa:baseline-valid",
        tx: cloneTxWithUnlock(tx, 0, buildP2sh32ScriptSig(basePushes, comp.redeemScript)),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: true,
        expectStandard: true,
      },
    ];

    const addMut = (id: string, mutate: (pushes: Uint8Array[]) => void) => {
      const p = basePushes.map((b) => b.slice());
      mutate(p);
      vectors.push({
        id,
        tx: cloneTxWithUnlock(tx, 0, buildP2sh32ScriptSig(p, comp.redeemScript)),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: false,
        expectStandard: false,
      });
    };

    // 1. s2_2B negative sign-bit boundary bypass (s2[511] = -2048, s2[0..510] = -2047)
    addMut("fndsa:forge:s2-negative-sign-drop", (p) => {
      const badS2 = new Int32Array(512).fill(-2047);
      badS2[511] = -2048;
      p[2] = packFndsaLanes(badS2, 8192, 2);
    });

    // 2. s2 positive boundary overflow (s2[0] = +2048 > 2047)
    addMut("fndsa:forge:s2-positive-2048", (p) => {
      const badS2 = new Int32Array(512);
      badS2[0] = 2048;
      p[2] = packFndsaLanes(badS2, 8192, 2);
    });

    // 3. s2 = 0 forgery with manipulated K_4B
    addMut("fndsa:forge:s2-zero-bad-K", (p) => {
      p[2] = packFndsaLanes(new Int32Array(512), 8192, 2);
      p[1][0] ^= 0x01;
    });

    // 4. K_4B lane overflow (> 2^18 - 1) & wrong length
    addMut("fndsa:forge:K-lane-overflow-bit18", (p) => {
      p[1][2] |= 0x04;
    });
    addMut("fndsa:forge:K-lane-overflow-msb", (p) => {
      p[1][2047] |= 0x80;
    });
    addMut("fndsa:forge:K-wrong-len-2047", (p) => {
      p[1] = p[1].subarray(0, 2047);
    });

    // 5. Keccak midstate mismatches (midR0..midR4)
    addMut("fndsa:forge:keccak-midR0-flip", (p) => {
      p[5][0] ^= 0x80;
    });
    addMut("fndsa:forge:keccak-midR2-flip", (p) => {
      p[7][100] ^= 0x01;
    });
    addMut("fndsa:forge:keccak-midR4-flip", (p) => {
      p[9][p[9].length - 1] ^= 0x01;
    });

    // 6. H_2B / rejDeltas / nonce40 tampering
    addMut("fndsa:forge:H2B-tamper", (p) => {
      p[0][10] ^= 0x01;
    });
    addMut("fndsa:forge:rejDeltas-tamper", (p) => {
      p[4] = p[4].length > 0 ? p[4].subarray(0, p[4].length - 1) : Uint8Array.of(0);
    });
    addMut("fndsa:forge:nonce40-len39", (p) => {
      p[3] = p[3].subarray(0, 39);
    });

    // 7. Exact norm overflow (passes all range/ring/Keccak checks, fails ONLY ||s1||^2+||s2||^2 <= BETA2!)
    addMut("fndsa:forge:exact-norm-overflow-EVAL_FALSE", (p) => {
      computeFndsa512KeyCommit(fndsaKp.publicKey);
      const s2Base = new Int32Array(FNDSA512_N);
      for (let i = 0; i < FNDSA512_N; i++) {
        s2Base[i] = (basePushes[2][2 * i] | (basePushes[2][2 * i + 1] << 8)) - 8192;
      }
      const s2New = s2Base.slice();
      s2New[0] += 1;
      p[2] = packFndsaLanes(s2New, 8192, 2);
    });

    const res = verifyBatch(vectors);
    expect(res.length).toBe(14);
    const normRes = res.find((r) => r.id === "fndsa:forge:exact-norm-overflow-EVAL_FALSE")!;
    expect(normRes.bchn.consensusValid).toBe(false);
    expect(normRes.bchn.consensusError).toMatch(/Script evaluated without error but finished with a false|EVAL_FALSE/i);
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // 8. FEATURE INTERACTIONS: SIGHASH MATRIX + CASHTOKENS BLOCK BOUNDARIES
  // ═══════════════════════════════════════════════════════════════════════════
  it("8. verifies ALL BCH sighash flag combinations & CashTokens UTXO block-boundary sizes (34B, 39B, 71B, 128B May 2026 NFT) across hybrid Branch <1>, 0-SigCheck Branch <0> Escape & pure SLH-DSA", () => {
    const vectors: DiffVector[] = [];

    // 8a. ALL 9 valid BCH FORKID sighash combinations on hybrid Branch <1>
    const validSighashes = [
      { flag: 0x41, name: "ALL|FORKID" },
      { flag: 0x42, name: "NONE|FORKID" },
      { flag: 0x43, name: "SINGLE|FORKID" },
      { flag: 0x61, name: "ALL|UTXOS|FORKID" },
      { flag: 0x62, name: "NONE|UTXOS|FORKID" },
      { flag: 0x63, name: "SINGLE|UTXOS|FORKID" },
      { flag: 0xc1, name: "ALL|ANYONECANPAY|FORKID" },
      { flag: 0xc2, name: "NONE|ANYONECANPAY|FORKID" },
      { flag: 0xc3, name: "SINGLE|ANYONECANPAY|FORKID" },
    ];
    for (const sh of validSighashes) {
      const built = makeTxAndSighash(HYBRID_P2SH32.lockingScript, HYBRID_P2SH32.redeemScript, {
        sighashType: sh.flag,
        txTag: `sh-${sh.flag.toString(16)}`,
        extraInputs: [{ lockingBytecode: DEST_P2PKH, valueSatoshis: 25_000n }],
        extraOutputs: [{ lockingBytecode: HYBRID_P2SH32.lockingScript, valueSatoshis: 15_000n }],
      });
      const schnorr64 = bchSchnorrSign(secpSk0, built.sighash32);
      const { tx: validTx } = signSlhUntilStdPass(
        slhKp.secretKey,
        built.sighash32,
        (sig) =>
          buildHybridBranch1Unlock(
            encodeHybridSchnorrCompoundSig(schnorr64, sig, sh.flag),
            built.mid32,
            HYB_COMPOUND_PK66,
            HYBRID_P2SH32.redeemScript
          ),
        built.tx,
        built.sourceOutputs,
        0,
        `sh-${sh.flag.toString(16)}`
      );
      vectors.push({
        id: `sighash:valid:0x${sh.flag.toString(16)}-${sh.name}`,
        tx: validTx,
        sourceOutputs: built.sourceOutputs,
        inputIndex: 0,
        expectConsensus: true,
        expectStandard: true,
      });
    }

    // 8b. Disallowed sighash flag combinations
    {
      const built = makeTxAndSighash(HYBRID_P2SH32.lockingScript, HYBRID_P2SH32.redeemScript, {
        sighashType: 0x41,
        txTag: "sh-invalid",
      });
      const schnorr64 = bchSchnorrSign(secpSk0, built.sighash32);
      const slhSig = slhdsaSign(slhKp.secretKey, built.sighash32, { addrnd: detBytes("sh-inv", 16) });
      for (const [flag, name] of [
        [0xe1, "ALL|ANYONECANPAY|UTXOS|FORKID"],
        [0xe2, "NONE|ANYONECANPAY|UTXOS|FORKID"],
        [0xe3, "SINGLE|ANYONECANPAY|UTXOS|FORKID"],
        [0x01, "ALL-no-FORKID"],
        [0x40, "BASE0|FORKID"],
      ] as const) {
        const mutSig = encodeHybridSchnorrCompoundSig(schnorr64, slhSig, 0x41);
        mutSig[mutSig.length - 1] = flag;
        vectors.push({
          id: `sighash:invalid:0x${flag.toString(16).padStart(2, "0")}-${name}`,
          tx: cloneTxWithUnlock(
            built.tx,
            0,
            buildHybridBranch1Unlock(mutSig, built.mid32, HYB_COMPOUND_PK66, HYBRID_P2SH32.redeemScript)
          ),
          sourceOutputs: built.sourceOutputs,
          inputIndex: 0,
          expectConsensus: false,
          expectStandard: false,
        });
      }
    }

    // 8c. CashTokens UTXOs across block-boundary sizes (34B, 39B, 71B, 128B May 2026 NFT)
    //     tested on hybrid Branch <1>, hybrid Branch <0> (0-SigCheck 'HYB-MIG\x02'), AND v2-cashtokens
    const v2 = compileUniversalVault(
      { profile: "v2-cashtokens", legs: [{ kind: "slhdsa-128s", pubkeyHex: bytesToHex(slhKp.publicKey) }] },
      "bitcoincash"
    );

    const tokenCases: Array<{ id: string; token: NonNullable<Output["token"]> }> = [
      {
        id: "tok-34B-prefix-empty-nft",
        token: { category: TEST_CATEGORY, amount: 0n, nft: { capability: "none", commitment: new Uint8Array(0) } },
      },
      {
        id: "tok-39B-prefix-4B-nft",
        token: { category: TEST_CATEGORY, amount: 0n, nft: { capability: "mutable", commitment: hexToBytes("deadbeef") } },
      },
      {
        id: "tok-71B-prefix-36B-minting-nft",
        token: { category: TEST_CATEGORY, amount: 0n, nft: { capability: "minting", commitment: detBytes("comm-36B", 36) } },
      },
      {
        id: "tok-128B-may2026-nft-plus-max-ft",
        token: {
          category: TEST_CATEGORY,
          amount: 9_223_372_036_854_775_807n,
          nft: { capability: "mutable", commitment: detBytes("comm-128B", 128) },
        },
      },
    ];

    for (const tc of tokenCases) {
      // hybrid Branch <1> spending this CashTokens UTXO (multi-input hashUtxos)
      {
        const built = makeTxAndSighash(HYBRID_P2SH32.lockingScript, HYBRID_P2SH32.redeemScript, {
          sighashType: 0x61,
          txTag: `hyb-b1-${tc.id}`,
          sourceToken: tc.token,
          destToken: tc.token,
          extraInputs: [{ lockingBytecode: DEST_P2PKH, valueSatoshis: 30_000n }],
        });
        const schnorr64 = bchSchnorrSign(secpSk0, built.sighash32);
        const { tx: validTx } = signSlhUntilStdPass(
          slhKp.secretKey,
          built.sighash32,
          (sig) =>
            buildHybridBranch1Unlock(
              encodeHybridSchnorrCompoundSig(schnorr64, sig, 0x61),
              built.mid32,
              HYB_COMPOUND_PK66,
              HYBRID_P2SH32.redeemScript
            ),
          built.tx,
          built.sourceOutputs,
          0,
          `hyb-b1-${tc.id}`
        );
        vectors.push({
          id: `cashtokens:hybrid-b1:${tc.id}`,
          tx: validTx,
          sourceOutputs: built.sourceOutputs,
          inputIndex: 0,
          expectConsensus: true,
          expectStandard: true,
        });
      }

      // hybrid Branch <0> (0-SigCheck 'HYB-MIG\x02' Escape) spending the exact same CashTokens UTXO
      {
        const built = makeTxAndSighash(HYBRID_P2SH32.lockingScript, HYBRID_P2SH32.redeemScript, {
          sighashType: 0x61,
          txTag: `hyb-b0-${tc.id}`,
          sourceToken: tc.token,
          destToken: tc.token,
          extraInputs: [{ lockingBytecode: DEST_P2PKH, valueSatoshis: 30_000n }],
        });
        const escMsg32 = computeHybMigV2Digest(built.tx, built.sourceOutputs, 0);
        const { tx: validTx } = signSlhUntilStdPass(
          escSlhKp.secretKey,
          escMsg32,
          (sig) => buildHybridBranch0Unlock(sig, escMsg32, escSlhKp.publicKey, HYBRID_P2SH32.redeemScript),
          built.tx,
          built.sourceOutputs,
          0,
          `hyb-b0-${tc.id}`
        );
        vectors.push({
          id: `cashtokens:hybrid-b0-escape:${tc.id}`,
          tx: validTx,
          sourceOutputs: built.sourceOutputs,
          inputIndex: 0,
          expectConsensus: true,
          expectStandard: true,
        });
      }

      // v2-cashtokens pure on-chain BIP-143 CashTokens introspection
      {
        const built = makeTxAndSighash(v2.lockingScript, v2.redeemScript, {
          sighashType: 0x61,
          txTag: `v2-${tc.id}`,
          sourceToken: tc.token,
          destToken: tc.token,
        });
        const { tx: validTx } = signSlhUntilStdPass(
          slhKp.secretKey,
          built.sighash32,
          (sig) => buildP2sh32ScriptSig([sig], v2.redeemScript),
          built.tx,
          built.sourceOutputs,
          0,
          `v2-${tc.id}`
        );
        vectors.push({
          id: `cashtokens:v2-cashtokens:${tc.id}`,
          tx: validTx,
          sourceOutputs: built.sourceOutputs,
          inputIndex: 0,
          expectConsensus: true,
          expectStandard: true,
        });
      }
    }

    const res = verifyBatch(vectors);
    expect(res.length).toBe(26);
    for (const tc of tokenCases) {
      expect(res.find((r) => r.id === `cashtokens:hybrid-b0-escape:${tc.id}`)!.bchn.sigChecks).toBe(0);
    }
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // 9. EXACT DIAGNOSTIC ISOLATION OF LIBAUTH 3.1.0-next.8 OP_DEFINE COST DELTA
  // ═══════════════════════════════════════════════════════════════════════════
  it("9. proves exact 0-unit opCost parity without OP_DEFINE and isolates the exact +len(funcBody) OP_DEFINE delta between BCHN 68a624a97 and @bitauth/libauth@3.1.0-next.8", () => {
    const mkP2sh32 = (id: string, redeem: Uint8Array): DiffVector => {
      const lock = Uint8Array.from([0xaa, 0x20, ...hash256(redeem), 0x87]);
      const { tx, sourceOutputs } = makeTxAndSighash(lock, redeem, { txTag: id });
      return {
        id,
        tx: cloneTxWithUnlock(tx, 0, buildP2sh32ScriptSig([], redeem)),
        sourceOutputs,
        inputIndex: 0,
        expectConsensus: true,
        expectStandard: true,
      };
    };

    const vectors: DiffVector[] = [
      mkP2sh32("diag:no-define:plain-op1", Uint8Array.of(0x51)),
      mkP2sh32("diag:no-define:may2026-bitops-shifts", Uint8Array.of(0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0x53, 0x9a, 0x53, 0x9b, 0x83, 0x75, 0x51)),
      mkP2sh32("diag:no-define:may2026-loop", Uint8Array.of(0x53, 0x65, 0x8c, 0x76, 0x91, 0x66, 0x75, 0x51)),
      mkP2sh32("diag:op-define-10B", Uint8Array.of(10, 0x51, 0x75, 0x51, 0x75, 0x51, 0x75, 0x51, 0x75, 0x51, 0x75, 0x01, 0x42, 0x89, 0x01, 0x42, 0x8a, 0x51)),
      mkP2sh32("diag:op-define-25B", Uint8Array.of(25, ...new Uint8Array(25).fill(0x61), 0x01, 0x42, 0x89, 0x51)),
    ];

    const res = verifyBatch(vectors);
    expect(res.length).toBe(5);

    for (const r of res.slice(0, 3)) {
      expect(r.definedFnBodyBytes).toBe(0);
      expect(r.bchn.standardOpCost).toBe(r.libauth.standardOperationCost);
      expect(r.bchn.consensusOpCost).toBe(r.libauth.consensusOperationCost);
      expect(r.opCostDeltaAfterOpDefine).toBe(0);
    }

    expect(res[3].definedFnBodyBytes).toBe(10);
    expect(res[3].bchn.standardOpCost - res[3].libauth.standardOperationCost).toBe(10);
    expect(res[4].definedFnBodyBytes).toBe(25);
    expect(res[4].bchn.standardOpCost - res[4].libauth.standardOperationCost).toBe(25);
  });
});
