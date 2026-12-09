import { describe, expect, it } from "vitest";
import type { ElectrumCashSchema } from "@rpckit/core/electrum-cash";
import type { Transport } from "@rpckit/core";
import {
  type Output,
  type TransactionBch,
  encodeTransactionBch,
  generateSigningSerializationBch,
  hash256,
  pbkdf2HmacSha512,
  sha256,
  utf8ToBin,
} from "@bitauth/libauth";
import { bytesToHex, concatBytes, hexToBytes, reverseBytes, utf8ToBytes } from "../crypto/bytes";
import { slhdsaKeygenSeeded, slhdsaSign } from "../crypto/slhdsa128s";
import {
  bchSchnorrSign,
  encodeHybridSchnorrCompoundSig,
  secp256k1DerivePubkey33,
} from "../crypto/schnorr";
import { lmsKeygenSeeded, lmsSign } from "../crypto/lms";
import { fndsa512KeygenSeeded, fndsa512Sign } from "../crypto/fndsa512";
import { packFndsaLanes } from "../crypto/fndsa512-check";
import { buildFndsa512WitnessPushes } from "../vault/fndsa-script";
import {
  HYBRID_ESCAPE_FILLER_BYTES,
  type VaultSpec,
  buildP2sh32ScriptSig,
  buildUniversalCompoundPubkey,
  compileUniversalVault,
  computeUniversalEscapePkHash32,
  getCanonicalHybridSlhdsaCdsBodyBytes,
  getCanonicalHybridVerifierBodyBytes,
} from "../vault/composite-script";
import {
  type AnyEncryptedVaultBackup,
  PBKDF2_DEFAULT_ITERATIONS,
  computeWalletAnchor,
  decryptVaultBackup,
  decryptVaultBundle,
  deriveBip39Seed64FromMnemonic,
  deriveDeterministicVault,
  derivePbkdf2Sha512,
  deriveWalletHdRootSeed,
  encryptVaultBackup,
  encryptVaultBundle,
} from "../vault/derivation";
import {
  assertCashTokensIntrospectionSafety,
  buildAndSignVaultSpend,
} from "../vault/transactions";
import { evaluateInputWithLibauth } from "../vault/vm";
import {
  type FulcrumTransport,
  broadcastRawTransaction,
  fetchDecodedInputScriptSigs,
  fetchScripthashHistory,
  fetchScripthashUtxos,
  fetchVerifiedRawTransaction,
  getFulcrumClusterInfo,
  isValidFulcrumUrl,
  parseFulcrumUrls,
  verifyServerGenesisHash,
  verifyUtxosAgainstParentTxs,
  wrapFulcrumClusterTransports,
} from "../network/fulcrum";
import {
  applyLmsFloorAtomic,
  collectLmsHighWaterMark,
  getLocalLmsNextQ,
  reserveLmsBatchAtomic,
} from "../vault/lms-state";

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

const PLAIN_ADDR = "bitcoincash:qqqxuuuszlw7rfq9f4ewyyykkxp084lsfymg4km3w9";
const TOKEN_ADDR = "bitcoincash:zqqxuuuszlw7rfq9f4ewyyykkxp084lsfyuzxg4h3k";
const TEST_CAT = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

function makeDummyTx(lockingScript: Uint8Array, redeemScript: Uint8Array, sighashType = 0x61) {
  const sourceOutputs: Output[] = [{ valueSatoshis: 100_000n, lockingBytecode: lockingScript }];
  const tx: TransactionBch = {
    version: 2,
    locktime: 0,
    inputs: [
      {
        outpointTransactionHash: detBytes("sec-prev-tx", 32),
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
          detBytes("sec-dest", 20),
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

describe("Adversarial Security Audit Regression Suite (PQVault)", () => {
  const secpSk = detBytes("audit-secp-sk", 32);
  const secpPk = secp256k1DerivePubkey33(secpSk);
  const slhKp = slhdsaKeygenSeeded(detBytes("audit-slh-seed", 48));
  const slhEscKp = slhdsaKeygenSeeded(detBytes("audit-slh-esc-seed", 48));
  const lmsKp = lmsKeygenSeeded(detBytes("audit-lms-seed", 48), "lms-m32-h5");
  const fndsaKp = fndsa512KeygenSeeded(detBytes("audit-fndsa-seed", 48));

  it("blocks adversarial FN-DSA-512 script forgery vectors (s2 sign-drop, K overflow, Keccak midstate, rejDeltas, H_2B)", () => {
    const compiled = compileUniversalVault(
      { profile: "fndsa-pure", legs: [{ kind: "fndsa-512", pubkeyHex: bytesToHex(fndsaKp.publicKey) }] },
      "bitcoincash"
    );
    const { tx, sourceOutputs, sighash32 } = makeDummyTx(
      compiled.lockingScript,
      compiled.redeemScript
    );

    let wit: NonNullable<ReturnType<typeof buildFndsa512WitnessPushes>> | null = null;
    for (let i = 1; i <= 64 && !wit; i++) {
      const sig = fndsa512Sign(fndsaKp.secretKey, sighash32, detBytes(`audit-fn-${i}`, 48));
      wit = buildFndsa512WitnessPushes(fndsaKp.publicKey, sig, sighash32);
    }
    expect(wit).not.toBeNull();
    const basePushes = wit!.pushes;

    // Baseline valid signature passes standard + consensus
    tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(basePushes, compiled.redeemScript);
    expect(evaluateInputWithLibauth(tx, sourceOutputs, 0).standardValid).toBe(true);

    // Attack 1: s2_2B negative sign-bit boundary bypass (s2[511] = -2048, s2[0..510] = -2047)
    const badS2 = new Int32Array(512).fill(-2047);
    badS2[511] = -2048;
    const p1: Uint8Array[] = basePushes.map((b) => b.slice());
    p1[2] = packFndsaLanes(badS2, 8192, 2);
    tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(p1, compiled.redeemScript);
    expect(evaluateInputWithLibauth(tx, sourceOutputs, 0).consensusValid).toBe(false);

    // Attack 2: s2 = 0 forgery with manipulated K_4B
    const p2: Uint8Array[] = basePushes.map((b) => b.slice());
    p2[2] = packFndsaLanes(new Int32Array(512), 8192, 2);
    p2[1][0] ^= 0x01;
    tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(p2, compiled.redeemScript);
    expect(evaluateInputWithLibauth(tx, sourceOutputs, 0).consensusValid).toBe(false);

    // Attack 3: K_4B out-of-range lane (> 2^18 - 1)
    const p3 = basePushes.map((b) => b.slice());
    p3[1][2] |= 0x04;
    tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(p3, compiled.redeemScript);
    expect(evaluateInputWithLibauth(tx, sourceOutputs, 0).consensusValid).toBe(false);

    // Attack 4: Tamper 1 bit in Keccak midR0 witness chain
    const p4 = basePushes.map((b) => b.slice());
    p4[5][0] ^= 0x80;
    tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(p4, compiled.redeemScript);
    expect(evaluateInputWithLibauth(tx, sourceOutputs, 0).consensusValid).toBe(false);

    // Attack 5: Tamper H_2B public key polynomial
    const p5 = basePushes.map((b) => b.slice());
    p5[0][10] ^= 0x01;
    tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(p5, compiled.redeemScript);
    expect(evaluateInputWithLibauth(tx, sourceOutputs, 0).consensusValid).toBe(false);

    // Attack 6: Omitted or forged rejDeltas
    const p6 = basePushes.map((b) => b.slice());
    p6[4] = p6[4].length > 0 ? p6[4].subarray(0, p6[4].length - 1) : Uint8Array.of(0);
    tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(p6, compiled.redeemScript);
    expect(evaluateInputWithLibauth(tx, sourceOutputs, 0).consensusValid).toBe(false);

    // Attack 7: Wrong nonce40 length
    const p7 = basePushes.map((b) => b.slice());
    p7[3] = p7[3].subarray(0, 39);
    tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(p7, compiled.redeemScript);
    expect(evaluateInputWithLibauth(tx, sourceOutputs, 0).consensusValid).toBe(false);
  });

  it("blocks CS+CDS framing bypass, non-minimal SHRINCS MAST flags, and tampered MAST verifier_body", () => {
    // 1. hybrid-escape rejects non-0x40 ECDSA-style framing byte
    const hyb = compileUniversalVault(
      {
        profile: "hybrid-escape",
        legs: [
          { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk) },
          { kind: "slhdsa-128s", pubkeyHex: bytesToHex(slhKp.publicKey) },
        ],
        escapePqKind: "slhdsa-128s",
        escapePkHashHex: bytesToHex(
          computeUniversalEscapePkHash32("slhdsa-128s", slhEscKp.publicKey)
        ),
      },
      "bitcoincash"
    );
    const { tx, sourceOutputs, mid32, sighash32 } = makeDummyTx(hyb.lockingScript, hyb.redeemScript);
    const schnorr64 = bchSchnorrSign(secpSk, sighash32);
    const slhSig = slhdsaSign(slhKp.secretKey, sighash32, { addrnd: detBytes("audit-rnd", 16) });
    const compoundPk66 = buildUniversalCompoundPubkey(secpPk, "slhdsa-128s", slhKp.publicKey);
    const mainCdsBody = getCanonicalHybridSlhdsaCdsBodyBytes();
    const filler = new Uint8Array(HYBRID_ESCAPE_FILLER_BYTES);

    const badFrameSig = encodeHybridSchnorrCompoundSig(schnorr64, slhSig, 0x61);
    badFrameSig[0] = 0x46; // 70-byte DER ECDSA framing must be REJECTED
    tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(
      [badFrameSig, mid32, compoundPk66, mainCdsBody, filler, Uint8Array.of(1)],
      hyb.redeemScript
    );
    expect(evaluateInputWithLibauth(tx, sourceOutputs, 0).consensusValid).toBe(false);

    // 2. shrincs-dual Pattern 3A MAST rejects tampered verifier_body & non-minimal branch flag (0x02 / 0x80)
    const shr = compileUniversalVault(
      {
        profile: "shrincs-dual",
        legs: [
          { kind: "secp256k1", pubkeyHex: bytesToHex(secpPk) },
          { kind: "lms-m32-h5", pubkeyHex: bytesToHex(lmsKp.publicKey) },
          { kind: "slhdsa-128s", pubkeyHex: bytesToHex(slhKp.publicKey) },
        ],
      },
      "bitcoincash"
    );
    const shrTx = makeDummyTx(shr.lockingScript, shr.redeemScript);
    const body = getCanonicalHybridVerifierBodyBytes();
    const tamperedBody = body.slice();
    tamperedBody[tamperedBody.length - 1] ^= 0x01;
    const fbPreimage = generateSigningSerializationBch(
      { inputIndex: 0, sourceOutputs: shrTx.sourceOutputs, transaction: shrTx.tx },
      { coveredBytecode: body, signingSerializationType: Uint8Array.of(0x61) }
    );
    const fbMid32 = sha256.hash(fbPreimage);
    const fbSighash = sha256.hash(fbMid32);
    const fbSig = encodeHybridSchnorrCompoundSig(
      bchSchnorrSign(secpSk, fbSighash),
      slhdsaSign(slhKp.secretKey, fbSighash, { addrnd: detBytes("audit-shr", 16) }),
      0x61
    );
    const fbFiller = new Uint8Array(shr.fallbackFillerBytes ?? 490);

    // Tampered MAST body must fail SHA256 EQUALVERIFY
    shrTx.tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(
      [fbSig, fbMid32, fbFiller, tamperedBody, new Uint8Array(0)],
      shr.redeemScript
    );
    expect(evaluateInputWithLibauth(shrTx.tx, shrTx.sourceOutputs, 0).consensusValid).toBe(false);

    // Non-minimal branch flag 0x02 must fail CONSENSUS (OP_1 OP_EQUALVERIFY blocks third-party TXID malleability!)
    const fastLmsSig = lmsSign(lmsKp, 0, shrTx.sighash32);
    const fastSchnorr65 = concatBytes(bchSchnorrSign(secpSk, shrTx.sighash32), Uint8Array.of(0x61));
    shrTx.tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(
      [fastLmsSig, fastSchnorr65, shrTx.mid32, Uint8Array.of(2)],
      shr.redeemScript
    );
    expect(evaluateInputWithLibauth(shrTx.tx, shrTx.sourceOutputs, 0).consensusValid).toBe(false);

    // Negative zero branch flag 0x80 on fallback branch must ALSO fail CONSENSUS (OP_0 OP_EQUALVERIFY!)
    shrTx.tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig(
      [fbSig, fbMid32, fbFiller, body, Uint8Array.of(0x80)],
      shr.redeemScript
    );
    expect(evaluateInputWithLibauth(shrTx.tx, shrTx.sourceOutputs, 0).consensusValid).toBe(false);
  });

  it("blocks LMS out-of-range q>=32, trailing garbage bytes, and unknown vault profiles", () => {
    const lmsComp = compileUniversalVault(
      { profile: "lms-pure", legs: [{ kind: "lms-m32-h5", pubkeyHex: bytesToHex(lmsKp.publicKey) }] },
      "bitcoincash"
    );
    const { tx, sourceOutputs, sighash32 } = makeDummyTx(
      lmsComp.lockingScript,
      lmsComp.redeemScript
    );
    const validSig = lmsSign(lmsKp, 0, sighash32);

    // Forge q = 32 (out of bounds for H=5)
    const oobSig = validSig.slice();
    oobSig[3] = 32;
    tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig([oobSig], lmsComp.redeemScript);
    expect(evaluateInputWithLibauth(tx, sourceOutputs, 0).consensusValid).toBe(false);

    // Append trailing garbage byte
    const longSig = concatBytes(validSig, Uint8Array.of(0x00));
    tx.inputs[0].unlockingBytecode = buildP2sh32ScriptSig([longSig], lmsComp.redeemScript);
    expect(evaluateInputWithLibauth(tx, sourceOutputs, 0).consensusValid).toBe(false);

    // Unknown profile must throw explicitly instead of falling through to composite
    expect(() =>
      compileUniversalVault(
        {
          profile: "unknown-malicious-profile" as VaultSpec["profile"],
          legs: [{ kind: "lms-m32-h5", pubkeyHex: bytesToHex(lmsKp.publicKey) }],
        },
        "bitcoincash"
      )
    ).toThrow(/Unsupported vault profile/);
  });

  it("enforces transaction builder wealth protections (token-aware addr, fee-sponsor isolation, final LMS leaf, fee cap, dup UTXOs)", () => {
    const rootSeed64 = deriveBip39Seed64FromMnemonic(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      "audit-tx-guard"
    );
    const lmsVault = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "lms-pure",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    const baseUtxo = {
      vaultId: lmsVault.record.id,
      txid: bytesToHex(detBytes("tx-guard-utxo", 32)),
      vout: 0,
      valueSat: 50_000n,
      lockingScriptHex: lmsVault.record.lockingScriptHex,
      redeemScriptHex: lmsVault.record.redeemScriptHex,
      pubkey32Hex: lmsVault.record.pubkey32Hex,
      version: lmsVault.record.version,
      spec: lmsVault.record.spec,
      legSecrets: lmsVault.legSecrets,
      usesCsCds: lmsVault.record.usesCsCds,
      expectedScriptSigBytes: lmsVault.record.expectedScriptSigBytes,
      lmsStartQByLeg: { 0: 0 },
    };

    // 1. Refuse sending CashTokens to non-token-aware q... address (prevents token burning!)
    expect(() =>
      buildAndSignVaultSpend({
        utxos: [{ ...baseUtxo, token: { amount: "1000", category: TEST_CAT } }],
        recipientAddress: PLAIN_ADDR,
        bchAmountSat: 0n,
        sendMaxBch: true,
        changeLockingScriptHex: lmsVault.record.lockingScriptHex,
        feeRateSatPerByte: 1.15,
        tokenTransfer: { category: TEST_CAT, ftAmount: 500n, sendNft: false },
        prefix: "bitcoincash",
      })
    ).toThrow(/non-token-aware/);

    // 2. Refuse custom bchAmountSat > vaultInputSat even when feeSponsor is present (prevents hot-wallet drain!)
    expect(() =>
      buildAndSignVaultSpend({
        utxos: [{ ...baseUtxo, valueSat: 10_000n }],
        recipientAddress: PLAIN_ADDR,
        bchAmountSat: 100_000_000n,
        sendMaxBch: false,
        changeLockingScriptHex: lmsVault.record.lockingScriptHex,
        feeRateSatPerByte: 1.15,
        prefix: "bitcoincash",
        feeSponsor: {
          walletAddress: PLAIN_ADDR,
          plainUtxos: [
            { height: 900000, tx_hash: bytesToHex(detBytes("sponsor-rich", 32)), tx_pos: 0, value: 500_000_000 },
          ],
        },
      })
    ).toThrow(/exceeds selected vault UTXOs/);

    // 3. Fee-sponsored spend keeps excess PQ vault BCH inside PQ changeLockingScript (NOT classical sponsor wallet!)
    const sponsored = buildAndSignVaultSpend({
      utxos: [{ ...baseUtxo, valueSat: 50_000n }],
      recipientAddress: PLAIN_ADDR,
      bchAmountSat: 10_000n,
      sendMaxBch: false,
      changeLockingScriptHex: lmsVault.record.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      prefix: "bitcoincash",
      feeSponsor: {
        walletAddress: PLAIN_ADDR,
        plainUtxos: [
          { height: 900000, tx_hash: bytesToHex(detBytes("sponsor-fee", 32)), tx_pos: 0, value: 30_000 },
        ],
      },
    });
    const vaultChangeOut = sponsored.outputs.find(
      (o) => o.lockingScriptHex === lmsVault.record.lockingScriptHex
    );
    expect(vaultChangeOut).toBeDefined();
    expect(BigInt(vaultChangeOut!.valueSat)).toBe(40_000n);

    // 4. Final LMS leaf (q=31/32): REFUSE routing change back into the exhausted LMS vault!
    expect(() =>
      buildAndSignVaultSpend({
        utxos: [{ ...baseUtxo, lmsStartQByLeg: { 0: 31 } }],
        recipientAddress: PLAIN_ADDR,
        bchAmountSat: 10_000n,
        sendMaxBch: false,
        changeLockingScriptHex: lmsVault.record.lockingScriptHex,
        feeRateSatPerByte: 1.15,
        prefix: "bitcoincash",
      })
    ).toThrow(/exhausted stateful LMS vault/);

    // Final LMS leaf (q=31/32) ALLOWS 100% full sweep (no change back to vault!)
    const fullSweep = buildAndSignVaultSpend({
      utxos: [{ ...baseUtxo, lmsStartQByLeg: { 0: 31 } }],
      recipientAddress: PLAIN_ADDR,
      bchAmountSat: 0n,
      sendMaxBch: true,
      changeLockingScriptHex: lmsVault.record.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      prefix: "bitcoincash",
    });
    expect(fullSweep.libauthVerification.standardValid).toBe(true);
    expect(fullSweep.outputs.some((o) => o.lockingScriptHex === lmsVault.record.lockingScriptHex)).toBe(false);

    // 5. Reject insane fee rate (> 50 sat/B), NaN, invalid change script, and duplicate UTXOs
    expect(() =>
      buildAndSignVaultSpend({
        utxos: [baseUtxo],
        recipientAddress: PLAIN_ADDR,
        bchAmountSat: 0n,
        sendMaxBch: true,
        changeLockingScriptHex: lmsVault.record.lockingScriptHex,
        feeRateSatPerByte: 100,
        prefix: "bitcoincash",
      })
    ).toThrow(/exceeds safety cap/);

    expect(() =>
      buildAndSignVaultSpend({
        utxos: [baseUtxo],
        recipientAddress: PLAIN_ADDR,
        bchAmountSat: 0n,
        sendMaxBch: true,
        changeLockingScriptHex: "6a04deadbeef",
        feeRateSatPerByte: 1.15,
        prefix: "bitcoincash",
      })
    ).toThrow(/Invalid change locking script/);

    expect(() =>
      buildAndSignVaultSpend({
        utxos: [baseUtxo, { ...baseUtxo }],
        recipientAddress: PLAIN_ADDR,
        bchAmountSat: 0n,
        sendMaxBch: true,
        changeLockingScriptHex: lmsVault.record.lockingScriptHex,
        feeRateSatPerByte: 1.15,
        prefix: "bitcoincash",
      })
    ).toThrow(/Duplicate vault UTXO/);

    // Valid token-aware z... recipient succeeds
    const tokOk = buildAndSignVaultSpend({
      utxos: [{ ...baseUtxo, token: { amount: "1000", category: TEST_CAT.toUpperCase() } }],
      recipientAddress: TOKEN_ADDR,
      bchAmountSat: 0n,
      sendMaxBch: true,
      changeLockingScriptHex: lmsVault.record.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      tokenTransfer: { category: TEST_CAT, ftAmount: 1000n, sendNft: false },
      prefix: "bitcoincash",
    });
    expect(tokOk.libauthVerification.standardValid).toBe(true);
  });

  it("blocks backup KDF DoS/downgrade, external-flag tampering, short backup passphrases, and zero-entropy wallet anchors", async () => {
    // Reject empty/whitespace wallet anchor signatures
    expect(() => computeWalletAnchor("   ")).toThrow(/empty or too short/);
    expect(() => computeWalletAnchor("short")).toThrow(/empty or too short/);

    const rootSeed64 = deriveBip39Seed64FromMnemonic(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      "audit-backup"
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

    // Reject < 12-char backup passphrase
    await expect(
      encryptVaultBackup({
        record: derived.record,
        legSecrets: derived.legSecrets,
        backupPassphrase: "short8ch",
      })
    ).rejects.toThrow(/at least 12 characters/);

    const backup = await encryptVaultBackup({
      record: derived.record,
      legSecrets: derived.legSecrets,
      backupPassphrase: "strong-audit-passphrase-2026!",
    });

    // New backups use native Web Crypto PBKDF2-SHA512 by default
    expect(backup.kdf.name).toBe("PBKDF2");
    if (backup.kdf.name === "PBKDF2") {
      expect(backup.kdf.hash).toBe("SHA-512");
      expect(backup.kdf.iterations).toBe(PBKDF2_DEFAULT_ITERATIONS);

      // Reject DoS PBKDF2 iterations = 10_000_000
      await expect(
        decryptVaultBackup(
          { ...backup, kdf: { ...backup.kdf, iterations: 10_000_000 } },
          "strong-audit-passphrase-2026!"
        )
      ).rejects.toThrow(/Unsupported or unsafe backup PBKDF2/);

      // Reject downgraded PBKDF2 iterations = 100
      await expect(
        decryptVaultBackup(
          { ...backup, kdf: { ...backup.kdf, iterations: 100 } },
          "strong-audit-passphrase-2026!"
        )
      ).rejects.toThrow(/Unsupported or unsafe backup PBKDF2/);
    }

    // Unsupported KDFs (e.g. non-PBKDF2) MUST be rejected cleanly
    await expect(
      decryptVaultBackup(
        {
          ...backup,
          kdf: { name: "argon2", saltHex: backup.kdf.saltHex } as unknown as AnyEncryptedVaultBackup["kdf"],
        },
        "strong-audit-passphrase-2026!"
      )
    ).rejects.toThrow(/Unsupported backup KDF/);

    // Verify subtle PBKDF2-SHA512 matches @bitauth/libauth pbkdf2HmacSha512 bit-for-bit
    const subtleVec = await derivePbkdf2Sha512(
      utf8ToBytes("pqvault-subtle-parity"),
      utf8ToBytes("salt-16-bytes-01"),
      1000,
      32
    );
    const libauthVec = pbkdf2HmacSha512({
      password: utf8ToBytes("pqvault-subtle-parity"),
      salt: utf8ToBytes("salt-16-bytes-01"),
      iterations: 1000,
      derivedKeyLength: 32,
    });
    expect(typeof libauthVec).not.toBe("string");
    if (typeof libauthVec !== "string") {
      expect(bytesToHex(subtleVec)).toBe(bytesToHex(libauthVec));
    }

    // Verify modern wallet HD root seed derives deterministic 64B root via subtle PBKDF2-SHA512
    const anchor = computeWalletAnchor("IA==wallet-hd-subtle-test-vector-0001");
    const hdSeedA = await deriveWalletHdRootSeed(anchor, "quantum-passphrase-subtle-2026");
    const hdSeedB = await deriveWalletHdRootSeed(anchor, "quantum-passphrase-subtle-2026");
    expect(hdSeedA.length).toBe(64);
    expect(bytesToHex(hdSeedA)).toBe(bytesToHex(hdSeedB));

    // Reject flipped `external: true` on a non-external leg in backup.spec
    expect(backup.format).toBe("pqvault-encrypted-backup-v3");
    if (backup.format === "pqvault-encrypted-backup-v3") {
      const tamperedSpec = {
        ...backup.spec,
        legs: backup.spec.legs.map((l, idx) => (idx === 0 ? { ...l, external: true } : l)),
      };
      await expect(
        decryptVaultBackup(
          { ...backup, spec: tamperedSpec },
          "strong-audit-passphrase-2026!"
        )
      ).rejects.toThrow(/external-cosigner flag mismatch/);

      // Reject tampered hybrid-escape escapePkHashHex in backup.spec
      const tamperedEscSpec = {
        ...backup.spec,
        escapePkHashHex: "ff".repeat(32),
      };
      await expect(
        decryptVaultBackup(
          { ...backup, spec: tamperedEscSpec },
          "strong-audit-passphrase-2026!"
        )
      ).rejects.toThrow(/does not match escapePkHashHex/);
    }
  });

  it("enforces all three CashTokens introspection/escape safety obligations (0x30 split, minting NFT co-spend refusal, mutable/empty-immutable NFT burn refusal)", () => {
    const catBytes = hexToBytes(TEST_CAT);
    const dummyLock = concatBytes(
      Uint8Array.of(0x76, 0xa9, 20),
      detBytes("ct-guard-pkh", 20),
      Uint8Array.of(0x88, 0xac)
    );

    // 1. Refuse unsplit FT + empty-commitment immutable NFT output
    expect(() =>
      assertCashTokensIntrospectionSafety(
        [
          {
            valueSatoshis: 2000n,
            lockingBytecode: dummyLock,
            token: {
              amount: 100n,
              category: catBytes,
              nft: { capability: "none", commitment: new Uint8Array(0) },
            },
          },
        ],
        [
          {
            valueSatoshis: 1000n,
            lockingBytecode: dummyLock,
            token: {
              amount: 100n,
              category: catBytes,
              nft: { capability: "none", commitment: new Uint8Array(0) },
            },
          },
        ]
      )
    ).toThrow(/ambiguous output/);

    // 2. Refuse co-spending a minting NFT of category C with an FT-only output of category C
    expect(() =>
      assertCashTokensIntrospectionSafety(
        [
          {
            valueSatoshis: 2000n,
            lockingBytecode: dummyLock,
            token: {
              amount: 100n,
              category: catBytes,
              nft: { capability: "minting", commitment: hexToBytes("abcd") },
            },
          },
        ],
        [
          {
            valueSatoshis: 1000n,
            lockingBytecode: dummyLock,
            token: { amount: 100n, category: catBytes },
          },
          {
            valueSatoshis: 800n,
            lockingBytecode: dummyLock,
            token: {
              amount: 0n,
              category: catBytes,
              nft: { capability: "minting", commitment: hexToBytes("abcd") },
            },
          },
        ]
      )
    ).toThrow(/co-spending a minting NFT/);

    // 3a. Refuse burning a mutable NFT of category C alongside an FT-only output of category C
    expect(() =>
      assertCashTokensIntrospectionSafety(
        [
          {
            valueSatoshis: 2000n,
            lockingBytecode: dummyLock,
            token: {
              amount: 100n,
              category: catBytes,
              nft: { capability: "mutable", commitment: hexToBytes("0102") },
            },
          },
        ],
        [
          {
            valueSatoshis: 1000n,
            lockingBytecode: dummyLock,
            token: { amount: 100n, category: catBytes },
          },
        ]
      )
    ).toThrow(/burning a mutable or empty-commitment immutable NFT/);

    // 3b. Refuse burning an empty-commitment immutable NFT of category C alongside an FT-only output of category C
    expect(() =>
      assertCashTokensIntrospectionSafety(
        [
          {
            valueSatoshis: 2000n,
            lockingBytecode: dummyLock,
            token: {
              amount: 100n,
              category: catBytes,
              nft: { capability: "none", commitment: new Uint8Array(0) },
            },
          },
        ],
        [
          {
            valueSatoshis: 1000n,
            lockingBytecode: dummyLock,
            token: { amount: 100n, category: catBytes },
          },
        ]
      )
    ).toThrow(/burning a mutable or empty-commitment immutable NFT/);

    // 3c. Refuse spending a genesis outpoint (vout 0, txhash == C) alongside an FT-only output of category C
    expect(() =>
      assertCashTokensIntrospectionSafety(
        [{ valueSatoshis: 2000n, lockingBytecode: dummyLock }],
        [
          {
            valueSatoshis: 1000n,
            lockingBytecode: dummyLock,
            token: { amount: 100n, category: catBytes },
          },
        ],
        [{ outpointIndex: 0, outpointTransactionHash: catBytes }]
      )
    ).toThrow(/genesis outpoint/);

    // Non-genesis outpoint (vout 1) with matching txhash is NOT a CashTokens genesis and passes
    expect(() =>
      assertCashTokensIntrospectionSafety(
        [
          {
            valueSatoshis: 2000n,
            lockingBytecode: dummyLock,
            token: { amount: 100n, category: catBytes },
          },
        ],
        [
          {
            valueSatoshis: 1000n,
            lockingBytecode: dummyLock,
            token: { amount: 100n, category: catBytes },
          },
        ],
        [{ outpointIndex: 1, outpointTransactionHash: catBytes }]
      )
    ).not.toThrow();

    // 4. Safe cases MUST pass:
    //    (a) Split FT + preserved empty-commitment immutable NFT
    expect(() =>
      assertCashTokensIntrospectionSafety(
        [
          {
            valueSatoshis: 2000n,
            lockingBytecode: dummyLock,
            token: {
              amount: 100n,
              category: catBytes,
              nft: { capability: "none", commitment: new Uint8Array(0) },
            },
          },
        ],
        [
          {
            valueSatoshis: 1000n,
            lockingBytecode: dummyLock,
            token: { amount: 100n, category: catBytes },
          },
          {
            valueSatoshis: 800n,
            lockingBytecode: dummyLock,
            token: {
              amount: 0n,
              category: catBytes,
              nft: { capability: "none", commitment: new Uint8Array(0) },
            },
          },
        ]
      )
    ).not.toThrow();

    //    (b) Burning a NON-EMPTY immutable NFT alongside an FT-only output (cannot forge empty commitment!)
    expect(() =>
      assertCashTokensIntrospectionSafety(
        [
          {
            valueSatoshis: 2000n,
            lockingBytecode: dummyLock,
            token: {
              amount: 100n,
              category: catBytes,
              nft: { capability: "none", commitment: hexToBytes("deadbeef") },
            },
          },
        ],
        [
          {
            valueSatoshis: 1000n,
            lockingBytecode: dummyLock,
            token: { amount: 100n, category: catBytes },
          },
        ]
      )
    ).not.toThrow();

    //    (c) End-to-end buildAndSignVaultSpend refuses minting NFT + FT-only split on migration-escape!
    const rootSeed64 = deriveBip39Seed64FromMnemonic(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      "ct-escape-guard-e2e"
    );
    const derived = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "hybrid-escape",
      customLegs: [{ kind: "secp256k1" }, { kind: "lms-m32-h5" }, { kind: "lms-m32-h5" }],
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    expect(() =>
      buildAndSignVaultSpend({
        utxos: [
          {
            vaultId: derived.record.id,
            txid: bytesToHex(detBytes("ct-mint-esc", 32)),
            vout: 0,
            valueSat: 50_000n,
            lockingScriptHex: derived.record.lockingScriptHex,
            redeemScriptHex: derived.record.redeemScriptHex,
            pubkey32Hex: derived.record.pubkey32Hex,
            version: "hybrid-escape",
            spec: derived.record.spec,
            legSecrets: derived.legSecrets,
            usesCsCds: derived.record.usesCsCds,
            expectedScriptSigBytes: derived.record.expectedScriptSigBytes,
            fallbackScriptSigBytes: derived.record.fallbackScriptSigBytes,
            hybridBranch: "migration-escape",
            lmsStartQByLeg: { 1: 0, 2: 0 },
            token: {
              amount: "1000",
              category: TEST_CAT,
              nft: { capability: "minting", commitment: "abcd" },
            },
          },
        ],
        recipientAddress: TOKEN_ADDR,
        bchAmountSat: 0n,
        sendMaxBch: true,
        changeLockingScriptHex: derived.record.lockingScriptHex,
        feeRateSatPerByte: 1.15,
        tokenTransfer: {
          category: TEST_CAT,
          ftAmount: 500n,
          sendNft: false,
        },
        prefix: "bitcoincash",
      })
    ).toThrow(/co-spending a minting NFT/);
  });

  it("blocks malicious Fulcrum servers (wrong genesis, spoofed UTXO value/tokens, malformed RPC, ws://, corrupt tx, bad broadcast txid)", async () => {
    expect(isValidFulcrumUrl("wss://bch.imaginary.cash:50004")).toBe(true);
    expect(isValidFulcrumUrl("ws://localhost:50003")).toBe(true);
    expect(isValidFulcrumUrl("ws://evil.attacker.example:50003")).toBe(false);
    expect(isValidFulcrumUrl("javascript:alert(1)")).toBe(false);

    // Wrong genesis header must throw
    const fakeHeaderTransport = {
      request: async () => "00".repeat(80),
    } as unknown as FulcrumTransport;
    await expect(verifyServerGenesisHash("mainnet", fakeHeaderTransport)).rejects.toThrow(
      /Wrong blockchain/
    );

    // Malformed UTXO response must throw instead of crashing React render
    const badUtxoTransport = {
      request: async () => [{ tx_hash: "not-a-hex", tx_pos: 0, value: "NaN" }],
    } as unknown as FulcrumTransport;
    await expect(fetchScripthashUtxos("00".repeat(32), badUtxoTransport)).rejects.toThrow(
      /Invalid UTXO/
    );

    // Parent-TX cryptographic verification catches spoofed satoshi value AND hidden CashTokens!
    const lockScript = concatBytes(Uint8Array.of(0x76, 0xa9, 20), detBytes("pkh-u", 20), Uint8Array.of(0x88, 0xac));
    const parentRaw = encodeTransactionBch({
      version: 2,
      locktime: 0,
      inputs: [
        {
          outpointTransactionHash: detBytes("grandparent", 32),
          outpointIndex: 0,
          sequenceNumber: 0xffffffff,
          unlockingBytecode: Uint8Array.of(0x51),
        },
      ],
      outputs: [
        {
          valueSatoshis: 50_000n,
          lockingBytecode: lockScript,
          token: { amount: 777n, category: hexToBytes(TEST_CAT) },
        },
      ],
    });
    const parentTxid = bytesToHex(reverseBytes(hash256(parentRaw)));
    const parentRawHex = bytesToHex(parentRaw);
    const parentTransport = {
      request: async (method: string) => {
        if (method === "blockchain.transaction.get") return parentRawHex;
        if (method === "blockchain.transaction.broadcast") return "ff".repeat(32);
        return null;
      },
    } as unknown as FulcrumTransport;

    // Spoofed lower value (5000 instead of 50000) -> REJECTED!
    await expect(
      verifyUtxosAgainstParentTxs(
        [
          {
            height: 900000,
            tx_hash: parentTxid,
            tx_pos: 0,
            value: 5_000,
            token_data: { amount: "777", category: TEST_CAT },
          },
        ],
        parentTransport,
        lockScript
      )
    ).rejects.toThrow(/verified parent tx has 50000 sats/);

    // Omitted token_data (hidden CashTokens!) -> REJECTED!
    await expect(
      verifyUtxosAgainstParentTxs(
        [{ height: 900000, tx_hash: parentTxid, tx_pos: 0, value: 50_000 }],
        parentTransport,
        lockScript
      )
    ).rejects.toThrow(/carries CashTokens on-chain/);

    // Exact match passes!
    await expect(
      verifyUtxosAgainstParentTxs(
        [
          {
            height: 900000,
            tx_hash: parentTxid,
            tx_pos: 0,
            value: 50_000,
            token_data: { amount: "777", category: TEST_CAT },
          },
        ],
        parentTransport,
        lockScript
      )
    ).resolves.toBeUndefined();

    // Mismatched broadcast txid -> REJECTED!
    await expect(
      broadcastRawTransaction(parentRawHex, parentTransport, "00".repeat(32))
    ).rejects.toThrow(/unexpected txid/);

    // Corrupt raw tx in LMS history scan -> FAIL CLOSED (throws instead of skipping!)
    const corruptRaw = hexToBytes("01020304");
    const corruptTxid = bytesToHex(reverseBytes(hash256(corruptRaw)));
    const corruptTransport = {
      request: async () => "01020304",
    } as unknown as FulcrumTransport;
    await expect(fetchDecodedInputScriptSigs([corruptTxid], corruptTransport)).rejects.toThrow(
      /Failed to decode historical transaction/
    );

    // Atomic LMS leaf reservation refuses over-allocation past 32 leaves
    const startQ = await reserveLmsBatchAtomic({
      vaultId: "audit-vault-lms-atomic",
      lmsLegs: [{ legIndex: 0, paramId: "lms-m32-h5" }],
      chainMaxQByLeg: { 0: 29 },
      count: 2,
    });
    expect(startQ[0]).toBe(30);
    await expect(
      reserveLmsBatchAtomic({
        vaultId: "audit-vault-lms-atomic",
        lmsLegs: [{ legIndex: 0, paramId: "lms-m32-h5" }],
        chainMaxQByLeg: { 0: 31 },
        count: 1,
      })
    ).rejects.toThrow(/Not enough remaining one-time LMS leaves/);
  });

  it("enforces @rpckit/cluster m-of-n Fulcrum quorum against equivocating peers, order drift, split-brain, and broadcast races", async () => {
    const makeMockPeer = (
      url: string,
      handler: (method: string, params: unknown[]) => Promise<unknown>
    ): Transport<ElectrumCashSchema> => ({
      url,
      connect: async () => undefined,
      close: async () => undefined,
      subscribe: async () => async () => undefined,
      request: ((method: string, params: unknown[] = []) =>
        handler(method, params)) as Transport<ElectrumCashSchema>["request"],
    });

    // URL parsing & validation for custom comma-separated cluster inputs
    expect(
      parseFulcrumUrls(
        "wss://bch.imaginary.cash:50004, wss://fulcrum.greyh.at:50004, wss://bch.imaginary.cash:50004"
      )
    ).toEqual(["wss://bch.imaginary.cash:50004", "wss://fulcrum.greyh.at:50004"]);
    expect(() =>
      parseFulcrumUrls("wss://bch.imaginary.cash:50004, ws://evil.attacker.example:50003")
    ).toThrow(/Invalid Fulcrum URL/);

    const txA = "11".repeat(32);
    const txB = "22".repeat(32);
    const sh = "aa".repeat(32);

    // 1. Equivocating Peer 1 omits prior LMS spends ([]), while Honest Peers 2 & 3 agree on [txA, txB]
    const peerEquivocating = makeMockPeer("wss://evil.example:50004", async () => []);
    const peerHonestA = makeMockPeer("wss://honest-a.example:50004", async () => [
      { height: 890001, tx_hash: txA },
      { height: 890002, tx_hash: txB },
    ]);
    const peerHonestB = makeMockPeer("wss://honest-b.example:50004", async () => [
      { height: 890001, tx_hash: txA },
      { height: 890002, tx_hash: txB },
    ]);
    const quorumCluster = wrapFulcrumClusterTransports(
      [peerEquivocating, peerHonestA, peerHonestB],
      2,
      2_000
    );
    expect(getFulcrumClusterInfo(quorumCluster)).toMatchObject({
      isCluster: true,
      quorum: 2,
      totalPeers: 3,
    });
    const hist = await fetchScripthashHistory(sh, quorumCluster);
    expect(hist.map((h) => h.tx_hash)).toEqual([txA, txB]);

    // 2. Order-independent canonical quorum: Peer 2 & 3 return identical set in opposite order while Peer 1 lies
    const peerHonestReversed = makeMockPeer("wss://honest-rev.example:50004", async () => [
      { height: 890002, tx_hash: txB },
      { height: 890001, tx_hash: txA },
    ]);
    const reorderedCluster = wrapFulcrumClusterTransports(
      [peerEquivocating, peerHonestA, peerHonestReversed],
      2,
      2_000
    );
    const canonicalHist = await fetchScripthashHistory(sh, reorderedCluster);
    expect(canonicalHist.map((h) => h.tx_hash)).toEqual([txA, txB]);

    // Same order-independent canonical quorum for listunspent
    const peerUtxoA = makeMockPeer("wss://u1.example:50004", async () => [
      { height: 890001, tx_hash: txA, tx_pos: 0, value: 10000 },
      { height: 890002, tx_hash: txB, tx_pos: 1, value: 20000 },
    ]);
    const peerUtxoB = makeMockPeer("wss://u2.example:50004", async () => [
      { height: 890002, tx_hash: txB, tx_pos: 1, value: 20000 },
      { height: 890001, tx_hash: txA, tx_pos: 0, value: 10000 },
    ]);
    const peerUtxoLie = makeMockPeer("wss://u3.example:50004", async () => [
      { height: 890001, tx_hash: txA, tx_pos: 0, value: 99999999 },
    ]);
    const utxoCluster = wrapFulcrumClusterTransports([peerUtxoLie, peerUtxoA, peerUtxoB], 2, 2_000);
    const quorumUtxos = await fetchScripthashUtxos(sh, utxoCluster);
    expect(quorumUtxos.map((u) => u.value)).toEqual([10000, 20000]);

    // 3. Split-brain fails closed: 3 mutually incompatible histories MUST reject!
    const splitCluster = wrapFulcrumClusterTransports(
      [
        makeMockPeer("wss://s1.example:50004", async () => [{ height: 1, tx_hash: txA }]),
        makeMockPeer("wss://s2.example:50004", async () => [{ height: 1, tx_hash: txB }]),
        makeMockPeer("wss://s3.example:50004", async () => []),
      ],
      2,
      2_000
    );
    await expect(fetchScripthashHistory(sh, splitCluster)).rejects.toThrow(/quorum/i);

    // 4. Broadcast under cluster: succeeds even if peer 2 rejects with "txn-already-in-mempool"
    const goodRaw = encodeTransactionBch({
      version: 2,
      locktime: 0,
      inputs: [
        {
          outpointTransactionHash: detBytes("bcast-in", 32),
          outpointIndex: 0,
          sequenceNumber: 0xffffffff,
          unlockingBytecode: Uint8Array.of(0x51),
        },
      ],
      outputs: [{ valueSatoshis: 1000n, lockingBytecode: Uint8Array.of(0x51) }],
    });
    const goodTxid = bytesToHex(reverseBytes(hash256(goodRaw)));
    const goodRawHex = bytesToHex(goodRaw);

    const bcastCluster = wrapFulcrumClusterTransports(
      [
        makeMockPeer("wss://b1.example:50004", async () => goodTxid),
        makeMockPeer("wss://b2.example:50004", async () => {
          throw new Error("txn-already-in-mempool");
        }),
        makeMockPeer("wss://b3.example:50004", async () => "ff".repeat(32)), // malicious wrong txid
      ],
      2,
      2_000
    );
    expect(await broadcastRawTransaction(goodRawHex, bcastCluster, goodTxid)).toBe(goodTxid);

    // 5. Self-authenticating raw tx fallback: peer 1 offline, peer 2 spoofed bytes, peer 3 authentic
    const rawTxCluster = wrapFulcrumClusterTransports(
      [
        makeMockPeer("wss://r1.example:50004", async () => {
          throw new Error("not found yet");
        }),
        makeMockPeer("wss://r2.example:50004", async () => "01020304"), // wrong hash
        makeMockPeer("wss://r3.example:50004", async () => goodRawHex),
      ],
      2,
      2_000
    );
    expect(await fetchVerifiedRawTransaction(goodTxid, rawTxCluster)).toBe(goodRawHex);

    // 6. Wrong-chain genesis rejected under cluster quorum
    const wrongGenesisCluster = wrapFulcrumClusterTransports(
      [
        makeMockPeer("wss://g1.example:50004", async () => "00".repeat(80)),
        makeMockPeer("wss://g2.example:50004", async () => "00".repeat(80)),
      ],
      2,
      2_000
    );
    await expect(verifyServerGenesisHash("mainnet", wrongGenesisCluster)).rejects.toThrow(
      /Wrong blockchain/
    );
  });

  it("embeds AES-GCM-authenticated LMS high-water marks in Backup v3, blocks AAD tampering/unsupported formats/invalid counters, and enforces monotonic restore", async () => {
    const rootSeed64 = deriveBip39Seed64FromMnemonic(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    );
    const shrincs = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "shrincs-dual",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    const pass = "backup-v3-quantum-passphrase!";

    // 1. Round-trip Backup v3 with embedded LMS high-water mark (leg #1 = lms-m32-h5)
    const backupV3 = await encryptVaultBackup({
      record: shrincs.record,
      legSecrets: shrincs.legSecrets,
      lmsMinNextQByLeg: { 1: 7 },
      backupPassphrase: pass,
    });
    expect(backupV3.format).toBe("pqvault-encrypted-backup-v3");
    expect(backupV3.hasLmsState).toBe(true);
    const decryptedV3 = await decryptVaultBackup(backupV3, pass);
    expect(decryptedV3.format).toBe("v3");
    expect(decryptedV3.lmsMinNextQByLeg).toEqual({ 1: 7 });
    expect(decryptedV3.legSecrets.length).toBe(3);

    // 2. Unsupported backup format and AAD metadata tampering MUST FAIL!
    const badFormat = {
      ...backupV3,
      format: "pqvault-encrypted-backup-v99",
    } as unknown as AnyEncryptedVaultBackup;
    await expect(decryptVaultBackup(badFormat, pass)).rejects.toThrow(
      /Unsupported encrypted vault backup format/
    );
    await expect(
      decryptVaultBackup({ ...backupV3, network: "chipnet" }, pass)
    ).rejects.toThrow(/Wrong backup passphrase or tampered/);

    // 3. Reject non-LMS leg index and out-of-range LMS counters (> maxLeaves or negative)
    await expect(
      encryptVaultBackup({
        record: shrincs.record,
        legSecrets: shrincs.legSecrets,
        lmsMinNextQByLeg: { 0: 3 }, // leg 0 is secp256k1, NOT LMS!
        backupPassphrase: pass,
      })
    ).rejects.toThrow(/non-LMS leg #0/);
    await expect(
      encryptVaultBackup({
        record: shrincs.record,
        legSecrets: shrincs.legSecrets,
        lmsMinNextQByLeg: { 1: 33 }, // exceeds maxLeaves=32
        backupPassphrase: pass,
      })
    ).rejects.toThrow(/Invalid LMS counter value/);
    await expect(
      encryptVaultBackup({
        record: shrincs.record,
        legSecrets: shrincs.legSecrets,
        lmsMinNextQByLeg: { 1: -1 },
        backupPassphrase: pass,
      })
    ).rejects.toThrow(/Invalid LMS counter value/);

    // 4. Pure SLH-DSA (`v2-cashtokens`) also uses unified Backup v3 + PBKDF2-SHA512
    const pureSlh = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "v2-cashtokens",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    const backupSlh = await encryptVaultBackup({
      record: pureSlh.record,
      legSecrets: pureSlh.legSecrets,
      backupPassphrase: pass,
    });
    expect(backupSlh.format).toBe("pqvault-encrypted-backup-v3");
    expect(backupSlh.kdf.name).toBe("PBKDF2");
    const decryptedSlh = await decryptVaultBackup(backupSlh, pass);
    expect(decryptedSlh.format).toBe("v3");
    expect(decryptedSlh.pubkey32Hex).toBe(pureSlh.record.pubkey32Hex);

    // 5. Monotonic offline counter restoration (simulated localStorage) never rolls backwards!
    const memStore = new Map<string, string>();
    const prevWin = (globalThis as Record<string, unknown>).window;
    const prevLs = (globalThis as Record<string, unknown>).localStorage;
    try {
      (globalThis as Record<string, unknown>).window = globalThis;
      (globalThis as Record<string, unknown>).localStorage = {
        getItem: (k: string) => memStore.get(k) ?? null,
        setItem: (k: string, v: string) => {
          memStore.set(k, v);
        },
        removeItem: (k: string) => {
          memStore.delete(k);
        },
      };
      await applyLmsFloorAtomic(shrincs.record.id, { 1: 12 });
      expect(getLocalLmsNextQ(shrincs.record.id, 1)).toBe(12);
      // Importing an older stale backup with nextQ=4 MUST NOT roll back 12 -> 4!
      await applyLmsFloorAtomic(shrincs.record.id, { 1: 4 });
      expect(getLocalLmsNextQ(shrincs.record.id, 1)).toBe(12);
      const collected = collectLmsHighWaterMark(shrincs.record.id, shrincs.record.lmsLegs, [
        {
          legIndex: 1,
          paramId: "lms-m32-h5",
          maxLeaves: 32,
          chainMaxQ: 14,
          localNextQ: 12,
          nextQ: 15,
          exhausted: false,
          chainScanned: true,
        },
      ]);
      expect(collected).toEqual({ 1: 15 });
    } finally {
      if (prevWin === undefined) delete (globalThis as Record<string, unknown>).window;
      else (globalThis as Record<string, unknown>).window = prevWin;
      if (prevLs === undefined) delete (globalThis as Record<string, unknown>).localStorage;
      else (globalThis as Record<string, unknown>).localStorage = prevLs;
    }
  });

  it("converges fees across dust-boundary oscillation without under-paying [M-1] and blocks bundle meta.spec tampering [M-4]", async () => {
    const rootSeed64 = deriveBip39Seed64FromMnemonic(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      "audit-m1-m4"
    );
    const lmsVault = deriveDeterministicVault({
      rootSeed64,
      index: 3,
      network: "mainnet",
      version: "lms-pure",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });

    // [M-1] Probe exact dust-boundary oscillation region for 1-output vs 2-output P2SH32 change (576 sat dust)
    // Compute exact 1-output baseline size first using sendMaxBch
    const baseProbe = buildAndSignVaultSpend({
      utxos: [
        {
          vaultId: lmsVault.record.id,
          txid: bytesToHex(detBytes("osc-probe", 32)),
          vout: 0,
          valueSat: 50_000n,
          lockingScriptHex: lmsVault.record.lockingScriptHex,
          redeemScriptHex: lmsVault.record.redeemScriptHex,
          pubkey32Hex: lmsVault.record.pubkey32Hex,
          version: lmsVault.record.version,
          spec: lmsVault.record.spec,
          legSecrets: lmsVault.legSecrets,
          usesCsCds: lmsVault.record.usesCsCds,
          expectedScriptSigBytes: lmsVault.record.expectedScriptSigBytes,
          lmsStartQByLeg: { 0: 0 },
        },
      ],
      recipientAddress: PLAIN_ADDR,
      bchAmountSat: 0n,
      sendMaxBch: true,
      changeLockingScriptHex: lmsVault.record.lockingScriptHex,
      feeRateSatPerByte: 1.05,
      prefix: "bitcoincash",
    });
    const oneOutSize = baseProbe.sizeBytes;
    const oneOutFeeAt2 = BigInt(Math.ceil(oneOutSize * 2.0));
    const p2sh32ChangeDust = 576n;

    // Sweep values right across the oscillation window where leftover at 1-out fee >= 576
    // (creating a 44B P2SH32 change output) while leftover at 2-out fee < 576 (dropping change)
    for (const delta of [0n, 10n, 30n, 50n, 80n, 100n]) {
      const val = 10_000n + oneOutFeeAt2 + p2sh32ChangeDust + delta;
      const signed = buildAndSignVaultSpend({
        utxos: [
          {
            vaultId: lmsVault.record.id,
            txid: bytesToHex(detBytes(`osc-${delta}`, 32)),
            vout: 0,
            valueSat: val,
            lockingScriptHex: lmsVault.record.lockingScriptHex,
            redeemScriptHex: lmsVault.record.redeemScriptHex,
            pubkey32Hex: lmsVault.record.pubkey32Hex,
            version: lmsVault.record.version,
            spec: lmsVault.record.spec,
            legSecrets: lmsVault.legSecrets,
            usesCsCds: lmsVault.record.usesCsCds,
            expectedScriptSigBytes: lmsVault.record.expectedScriptSigBytes,
            lmsStartQByLeg: { 0: 0 },
          },
        ],
        recipientAddress: PLAIN_ADDR,
        bchAmountSat: 10_000n,
        sendMaxBch: false,
        changeLockingScriptHex: lmsVault.record.lockingScriptHex,
        feeRateSatPerByte: 2.0,
        prefix: "bitcoincash",
      });
      expect(signed.libauthVerification.standardValid).toBe(true);
      expect(BigInt(signed.feeSat)).toBeGreaterThanOrEqual(
        BigInt(Math.ceil(signed.sizeBytes * 2.0))
      );
    }

    // Fee-sponsored spend also converges without under-paying conservative 148B sponsor scriptSig sizing
    const sponsoredOsc = buildAndSignVaultSpend({
      utxos: [
        {
          vaultId: lmsVault.record.id,
          txid: bytesToHex(detBytes("osc-sponsor", 32)),
          vout: 0,
          valueSat: 10_000n,
          lockingScriptHex: lmsVault.record.lockingScriptHex,
          redeemScriptHex: lmsVault.record.redeemScriptHex,
          pubkey32Hex: lmsVault.record.pubkey32Hex,
          version: lmsVault.record.version,
          spec: lmsVault.record.spec,
          legSecrets: lmsVault.legSecrets,
          usesCsCds: lmsVault.record.usesCsCds,
          expectedScriptSigBytes: lmsVault.record.expectedScriptSigBytes,
          lmsStartQByLeg: { 0: 0 },
        },
      ],
      recipientAddress: PLAIN_ADDR,
      bchAmountSat: 10_000n,
      sendMaxBch: false,
      changeLockingScriptHex: lmsVault.record.lockingScriptHex,
      feeRateSatPerByte: 2.0,
      prefix: "bitcoincash",
      feeSponsor: {
        walletAddress: PLAIN_ADDR,
        plainUtxos: [
          {
            height: 900000,
            tx_hash: bytesToHex(detBytes("osc-sp-in", 32)),
            tx_pos: 0,
            value: Number(oneOutFeeAt2) + 950,
          },
        ],
      },
    });
    expect(sponsoredOsc.requiresFeeSponsorSignature).toBe(true);
    expect(BigInt(sponsoredOsc.feeSat)).toBeGreaterThanOrEqual(
      BigInt(Math.ceil(sponsoredOsc.sizeBytes * 2.0))
    );

    // [M-4] decryptVaultBundle rejects outer meta.spec tampering against authenticated sec.spec
    const pass = "bundle-tamper-audit-passphrase-2026!";
    const bundle = await encryptVaultBundle({
      network: "mainnet",
      entries: [{ record: lmsVault.record, legSecrets: lmsVault.legSecrets }],
      backupPassphrase: pass,
    });

    // Clean decrypt preserves authenticated spec and index
    const clean = await decryptVaultBundle(bundle, pass);
    expect(clean).toHaveLength(1);
    expect(clean[0].index).toBe(3);

    // Tamper outer meta.spec.lockingType (not covered by bundle AAD string, MUST be caught via sec.spec deep equality!)
    const tamperedLockType = structuredClone(bundle);
    tamperedLockType.vaults[0].spec.lockingType = "p2sh20";
    await expect(decryptVaultBundle(tamperedLockType, pass)).rejects.toThrow(/spec mismatch/i);

    // Tamper outer meta.spec.legs[0].external
    const tamperedExternal = structuredClone(bundle);
    tamperedExternal.vaults[0].spec.legs[0].external = true;
    await expect(decryptVaultBundle(tamperedExternal, pass)).rejects.toThrow(/spec mismatch/i);

    // Tamper outer meta.spec.legs[0].label
    const tamperedLabel = structuredClone(bundle);
    tamperedLabel.vaults[0].spec.legs[0].label = "Spoofed Cosigner";
    await expect(decryptVaultBundle(tamperedLabel, pass)).rejects.toThrow(/spec mismatch/i);

    // Tamper outer meta.index -> authenticated sec.index (3) MUST win over outer meta.index (999)
    const tamperedIndex = structuredClone(bundle);
    tamperedIndex.vaults[0].index = 999;
    const restoredWithAuthIdx = await decryptVaultBundle(tamperedIndex, pass);
    expect(restoredWithAuthIdx[0].index).toBe(3);
  });
});
