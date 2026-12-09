import { describe, expect, it } from "vitest";
import { inflateSync } from "node:zlib";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import {
  decodeTransactionBch,
  encodeTransactionBch,
  hash256,
  sha256,
  utf8ToBin,
  walletTemplateToCompilerBch,
} from "@bitauth/libauth";
import { bytesToHex, hexToBytes } from "../crypto/bytes";
import {
  slhdsaKeygenSeeded,
  slhdsaSign,
  slhdsaValidateSeckey,
  slhdsaVerify,
} from "../crypto/slhdsa128s";
import {
  decodeAddress,
  encodeCashAddr,
  encodeLegacyP2sh20Address,
  parseBchPaymentUri,
} from "../bch/cashaddr";
import {
  formatTokenAmount,
  formatTokenAmountForInput,
  formatTokenDisplay,
  getBcmrIconCandidateUrls,
  mergeBcmrEntries,
  parseBcmrIndexerPayload,
  parseTokenAmountToRaw,
  resolveBcmrForUtxos,
  sanitizeBcmrMediaUri,
} from "../bch/bcmr";
import { BCH_NETWORKS } from "../network/config";
import { parseBchToSats } from "../format";
import {
  buildVaultBitauthTemplate,
  encodeBitauthIdeImportUrl,
} from "../vault/bitauth-template";
import { buildSlhDsaCheckDataSigScript, compileVaultContract, encodeMinimalPush } from "../vault/script";
import { inspectBip39Words } from "../vault/public";
import {
  buildWalletAnchorMessage,
  computeWalletAnchor,
  createWatchOnlyVault,
  decryptVaultBackup,
  deriveBip39Seed64FromMnemonic,
  deriveDeterministicVault,
  deriveWalletHdRootSeed,
  encryptVaultBackup,
  estimatePassphraseBits,
  generatePqVaultMnemonic,
  generateQuantumPassphrase,
  importSpendableVault,
  isPassphraseQuantumSafe,
  isValidPqMnemonic,
} from "../vault/derivation";
import {
  buildAndSignVaultSpend,
  buildAndSignVaultSweepBatch,
  buildDepositWcRequest,
  fulcrumTokenToLibauth,
  getMinTokenOutputSat,
  getOutputDustThreshold,
  planVaultSweepBatches,
} from "../vault/transactions";
import { evaluateInputWithLibauth, verifyTransactionWithLibauth } from "../vault/vm";
import { decodeRawTransactionPreview } from "../vault/offline-spend";

const TEST_SEED_48 = hexToBytes(
  "00112233445566778899aabbccddeeff0123456789abcdef00112233445566778899aabbccddeeff0123456789abcdef"
);
const TEST_KP = slhdsaKeygenSeeded(TEST_SEED_48);
const TEST_CONTRACT_V2 = compileVaultContract(TEST_KP.publicKey, "bitcoincash", "v2-cashtokens");
const RECIPIENT_PLAIN = "bitcoincash:qqqxuuuszlw7rfq9f4ewyyykkxp084lsfymg4km3w9";
const RECIPIENT_TOKEN = "bitcoincash:zqqxuuuszlw7rfq9f4ewyyykkxp084lsfyuzxg4h3k";
const CHIPNET_PLAIN = encodeCashAddr(
  "bchtest",
  "p2pkh",
  decodeAddress(RECIPIENT_PLAIN, "bitcoincash").hash
);
const CHIPNET_TOKEN = encodeCashAddr(
  "bchtest",
  "p2pkh",
  decodeAddress(RECIPIENT_PLAIN, "bitcoincash").hash,
  true
);
const TEST_CATEGORY = "a6991db9220eeb1c5aabd037c607d2e7973efe67a995298bd1d0b3783f023ce5";

describe("Pure BCH Script FIPS 205 SLH-DSA-SHA2-128s Vault + @bitauth/libauth BCH_2026_05 VM", () => {
  // ═══════════════════════════════════════════════════════════════════════════
  // 1. OFFICIAL NIST FIPS 205 (Section 11.2 SHA2) ACVP KNOWN-ANSWER TESTS
  // ═══════════════════════════════════════════════════════════════════════════
  it("matches official NIST FIPS 205 ACVP SLH-DSA-SHA2-128s KeyGen tcId=1, deterministic SigGen (@noble/post-quantum exact match), and pure BCH Script CHECKDATASIG", () => {
    // Official NIST ACVP-Server `SLH-DSA-keyGen-FIPS205` tcId=1 (SLH-DSA-SHA2-128s, FIPS 205 Section 11.2 22-byte ADRS_c)
    const acvpSeed48 = hexToBytes(
      "173D04C938C1C36BF289C3C022D04B14" + // SK.seed
        "63AE23C41AA546DA589774AC20B745C4" + // SK.prf
        "0D794777914C99766827F0F09CA972BE" // PK.seed
    );
    const expectedPkHex = "0d794777914c99766827f0f09ca972be0162c10219d422adba1359e6aa65299c";
    const kp = slhdsaKeygenSeeded(acvpSeed48);
    expect(bytesToHex(kp.publicKey)).toBe(expectedPkHex);
    expect(bytesToHex(kp.secretKey)).toBe(
      "173d04c938c1c36bf289c3c022d04b1463ae23c41aa546da589774ac20b745c4" + expectedPkHex
    );

    // Live cross-implementation FIPS 205 check against `@noble/post-quantum` `slh_dsa_sha2_128s`!
    const nobleKp = slh_dsa_sha2_128s.keygen(acvpSeed48);
    expect(bytesToHex(nobleKp.publicKey)).toBe(expectedPkHex);
    expect(bytesToHex(nobleKp.secretKey)).toBe(bytesToHex(kp.secretKey));

    // Deterministic hedged signature cross-verified live byte-for-byte against `@noble/post-quantum`!
    const msg32 = hexToBytes("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    const addrnd = hexToBytes("aabbccddeeff00112233445566778899");
    const sig = slhdsaSign(kp.secretKey, msg32, { addrnd });
    const nobleSig = slh_dsa_sha2_128s.sign(msg32, nobleKp.secretKey, { extraEntropy: addrnd });
    expect(sig.length).toBe(7856);
    expect(bytesToHex(sig)).toBe(bytesToHex(nobleSig));
    expect(bytesToHex(sha256.hash(sig))).toBe(
      "e65c96de7b0be6b1a5ba5023c3673cc2dca5101e7e2c212bc37747564fd11b92"
    );
    expect(slhdsaVerify(kp.publicKey, nobleSig, msg32)).toBe(true);
    expect(slh_dsa_sha2_128s.verify(sig, msg32, nobleKp.publicKey)).toBe(true);

    // Verify that EXACT NIST FIPS 205 signature inside pure BCH Script CHECKDATASIG in `@bitauth/libauth`!
    const checkDataSigRedeem = buildSlhDsaCheckDataSigScript().toBytes();
    const locking = decodeAddress(RECIPIENT_PLAIN, "bitcoincash").lockingScript;
    const redeemHash = hash256(checkDataSigRedeem);
    const p2sh32Lock = Uint8Array.from([0xaa, 0x20, ...redeemHash, 0x87]);
    const unlocking = Uint8Array.from([
      ...encodeMinimalPush(sig),
      ...encodeMinimalPush(kp.publicKey),
      ...encodeMinimalPush(msg32),
      ...encodeMinimalPush(checkDataSigRedeem),
    ]);
    const tx = {
      version: 2,
      inputs: [
        {
          outpointIndex: 0,
          outpointTransactionHash: new Uint8Array(32).fill(1),
          sequenceNumber: 0xffffffff,
          unlockingBytecode: unlocking,
        },
      ],
      outputs: [{ lockingBytecode: locking, valueSatoshis: 1000n }],
      locktime: 0,
    };
    const vmRes = evaluateInputWithLibauth(
      tx,
      [{ lockingBytecode: p2sh32Lock, valueSatoshis: 2000n }],
      0
    );
    expect(vmRes.standardValid).toBe(true);
    expect(vmRes.consensusValid).toBe(true);
    expect(vmRes.signatureCheckCount).toBe(0);
  }, 60_000);

  // ═══════════════════════════════════════════════════════════════════════════
  // 2. LIVE BCH MAINNET PROOF BYTE-FOR-BYTE MATCH
  // ═══════════════════════════════════════════════════════════════════════════
  it("compiles byte-for-byte identical P2SH32 redeemScript, CashAddrs & Bitauth IDE template to live BCH Mainnet proof", async () => {
    // Live CashTokens + SIGHASH_UTXOS spend on Mainnet (tx 6302dd40...f86)
    const pkV2 = hexToBytes("e76a8e57b1238d95213301c78c089c0e53558c9f0cbb937df0ccfdda6739ef4a");
    const cV2 = compileVaultContract(pkV2, "bitcoincash", "v2-cashtokens");
    expect(cV2.redeemScript.length).toBe(1412);
    expect(cV2.redeemHash32Hex).toBe(
      "58ab4ed61aa3c9ae280bf3948e941add8ce7846bccffe5e4e58a7f31f22d6cee"
    );
    expect(cV2.cashAddr).toBe(
      "bitcoincash:pdv2knkkr23unt3gp0eefr55rtwceeuyd0x0le0yuk987v0j94kwucym4h3lm"
    );
    expect(cV2.tokenCashAddr).toBe(
      "bitcoincash:rdv2knkkr23unt3gp0eefr55rtwceeuyd0x0le0yuk987v0j94kwu2h85wsxs"
    );

    // Annotated Bitauth IDE template compiles via @bitauth/libauth to exact byte-for-byte
    // identical P2SH32 locking script & redeemScript for the live mainnet proof
    const tpl = buildVaultBitauthTemplate({
      pubkey32Hex: bytesToHex(pkV2),
      label: "Live Mainnet Proof",
    });
    const p2shCompiler = walletTemplateToCompilerBch(tpl);
    const p2shCompiled = p2shCompiler.generateBytecode({ data: {}, scriptId: "prevout_0" });
    expect(p2shCompiled.success).toBe(true);
    if (!p2shCompiled.success) throw new Error(JSON.stringify(p2shCompiled.errors));
    expect(bytesToHex(p2shCompiled.bytecode)).toBe(cV2.lockingScriptHex);

    const rawTpl = structuredClone(tpl);
    delete rawTpl.scripts.prevout_0.lockingType;
    const rawCompiler = walletTemplateToCompilerBch(rawTpl);
    const rawCompiled = rawCompiler.generateBytecode({ data: {}, scriptId: "prevout_0" });
    expect(rawCompiled.success).toBe(true);
    if (!rawCompiled.success) throw new Error(JSON.stringify(rawCompiled.errors));
    expect(rawCompiled.bytecode.length).toBe(cV2.redeemScript.length);
    expect(bytesToHex(rawCompiled.bytecode)).toBe(cV2.redeemScriptHex);

    // Verify Bitauth IDE import URL compresses with RFC 1950 zlib and round-trips cleanly
    const ideUrl = await encodeBitauthIdeImportUrl(tpl);
    expect(ideUrl.startsWith("https://ide.bitauth.com/import-template/")).toBe(true);
    const b64url = ideUrl.slice("https://ide.bitauth.com/import-template/".length);
    const inflated = JSON.parse(
      inflateSync(Buffer.from(b64url, "base64url")).toString("utf8")
    ) as { name: string };
    expect(inflated.name).toBe(tpl.name);
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // 3. DETERMINISTIC DERIVATION KAT VECTORS + SECURITY GUARDS
  // ═══════════════════════════════════════════════════════════════════════════
  it("derives deterministic vaults via Web Crypto PBKDF2-SHA512 + libauth BIP-32, rejects corrupted 64B keys, and enforces conservative passphrase entropy", async () => {
    // Wallet anchor message & hash KATs
    const anchorMsg = buildWalletAnchorMessage("mainnet");
    expect(bytesToHex(sha256.hash(utf8ToBin(anchorMsg)))).toBe(
      "6406af65c7eade09eb5681f86008f6177b456f7feac7f4ec5090b22259847b01"
    );
    const anchor = computeWalletAnchor("IA==frozen-kat-signature-vector-0001");
    expect(bytesToHex(anchor)).toBe(
      "ebb913f9b62b3c3ca31616aa376d448d1cc09164e5e2e42bd332569900cb73da"
    );
    const strongPass =
      "abandon-ability-able-about-above-absent-absorb-abstract-absurd-abuse-access-accident";
    const walletRoot = await deriveWalletHdRootSeed(anchor, strongPass);
    const walletRootRepeat = await deriveWalletHdRootSeed(anchor, strongPass);
    expect(walletRoot.length).toBe(64);
    expect(bytesToHex(walletRoot)).toBe(bytesToHex(walletRootRepeat));

    const v0 = deriveDeterministicVault({
      rootSeed64: walletRoot,
      index: 0,
      network: "mainnet",
      version: "v2-cashtokens",
      sourceMode: "wallet-passphrase",
      quantumSafe: true,
    });
    const v0Repeat = deriveDeterministicVault({
      rootSeed64: walletRoot,
      index: 0,
      network: "mainnet",
      version: "v2-cashtokens",
      sourceMode: "wallet-passphrase",
      quantumSafe: true,
    });
    expect(v0.record.derivationPath).toBe("m/20561'/145'/0'/0'/0'/0'");
    expect(v0.record.redeemScriptBytes).toBe(1412);
    expect(v0.record.pubkey32Hex).toBe(v0Repeat.record.pubkey32Hex);
    expect(v0.record.tokenCashAddr).toBe(v0Repeat.record.tokenCashAddr);
    expect(v0.record.tokenCashAddr.startsWith("bitcoincash:r")).toBe(true);
    expect(v0.secretKey.length).toBe(64);
    expect(v0.seed48?.length).toBe(48);

    const mnemonicRoot = deriveBip39Seed64FromMnemonic(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
      "pq-test"
    );
    expect(mnemonicRoot.length).toBe(64);
    expect(bytesToHex(mnemonicRoot)).not.toBe(bytesToHex(walletRoot));

    // Watch-only vaults expose token-aware P2SH32 CashAddr (r...)
    const watchRec = createWatchOnlyVault({
      pubkey32Hex: TEST_CONTRACT_V2.pubkey32Hex,
      network: "mainnet",
    });
    expect(watchRec.tokenCashAddr.startsWith("bitcoincash:r")).toBe(true);
    expect(watchRec.cashAddr.startsWith("bitcoincash:p")).toBe(true);

    // Corrupted 64-byte secret key import MUST be rejected (re-derives PK.root!)
    const corruptedSk = TEST_KP.secretKey.slice();
    corruptedSk[63] ^= 0x01; // flip 1 bit in embedded PK.root!
    expect(() => slhdsaValidateSeckey(corruptedSk)).toThrow(/PK\.root/);
    expect(() =>
      importSpendableVault({
        seckeyOrSeedHex: bytesToHex(corruptedSk),
        network: "mainnet",
        version: "v2-cashtokens",
      })
    ).toThrow(/PK\.root/);

    // Valid 64-byte secret key import succeeds
    const validImport = importSpendableVault({
      seckeyOrSeedHex: bytesToHex(TEST_KP.secretKey),
      network: "mainnet",
      version: "v2-cashtokens",
    });
    expect(validImport.record.pubkey32Hex).toBe(TEST_CONTRACT_V2.pubkey32Hex);

    // Conservative passphrase strength: "password" & 4-word phrases are NOT quantum-safe; 12 random words ARE!
    expect(isPassphraseQuantumSafe("password")).toBe(false);
    expect(isPassphraseQuantumSafe("correct-horse-battery-staple")).toBe(false);
    expect(estimatePassphraseBits("password").tier).toBe("weak");
    expect(isPassphraseQuantumSafe(strongPass)).toBe(true);
    const generatedPhrase = generateQuantumPassphrase(12);
    expect(generatedPhrase.includes("-")).toBe(false);
    expect(generatedPhrase.split(" ").length).toBe(12);
    expect(isValidPqMnemonic(generatedPhrase)).toBe(true);
    expect(isPassphraseQuantumSafe(generatedPhrase)).toBe(true);
    expect(estimatePassphraseBits(generatedPhrase).bits).toBe(128);
    expect(generatePqVaultMnemonic().split(" ").length).toBe(12);
    expect(isValidPqMnemonic(generatePqVaultMnemonic())).toBe(true);
    expect(generatePqVaultMnemonic(256).split(" ").length).toBe(24);
    expect(isValidPqMnemonic(generatePqVaultMnemonic(256))).toBe(true);
    // Reject bad BIP-39 checksum and non-wordlist words via @bitauth/libauth decodeBip39Mnemonic
    expect(
      isValidPqMnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"
      )
    ).toBe(false);
    expect(
      isValidPqMnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon notaword"
      )
    ).toBe(false);
    expect(
      isValidPqMnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
      )
    ).toBe(true);

    // AES-256-GCM Encrypted Backup v3 (Web Crypto PBKDF2-SHA512) round-trip & wrong-passphrase rejection
    const encrypted = await encryptVaultBackup({
      record: v0.record,
      legSecrets: v0.legSecrets,
      backupPassphrase: "backup-vault-passphrase-2026!",
    });
    expect(encrypted.format).toBe("pqvault-encrypted-backup-v3");
    expect(encrypted.kdf.name).toBe("PBKDF2");
    expect(JSON.stringify(encrypted)).not.toContain(bytesToHex(v0.secretKey));
    const decrypted = await decryptVaultBackup(encrypted, "backup-vault-passphrase-2026!");
    expect(decrypted.format).toBe("v3");
    const slhDec = decrypted.legSecrets[0];
    expect(!slhDec.external && slhDec.kind === "slhdsa-128s").toBe(true);
    if (!slhDec.external && slhDec.kind === "slhdsa-128s") {
      expect(bytesToHex(slhDec.secretKey64)).toBe(bytesToHex(v0.secretKey));
    }
    await expect(decryptVaultBackup(encrypted, "wrong-passphrase")).rejects.toThrow();

    // Cross-network address prefix validation & exact decimal parseBchToSats
    expect(() => decodeAddress(RECIPIENT_PLAIN, "bchtest", true)).toThrow(/network mismatch/i);
    expect(() => decodeAddress(CHIPNET_PLAIN, "bitcoincash", true)).toThrow(/network mismatch/i);
    expect(parseBchToSats("0")).toBe(0n);
    expect(parseBchToSats("0.00000546")).toBe(546n);
    expect(parseBchToSats("0.29")).toBe(29_000_000n); // classic float trap: 0.29 * 1e8 === 28999999.999999996!
    expect(parseBchToSats("21000000")).toBe(2_100_000_000_000_000n);
    expect(() => parseBchToSats("-1")).toThrow();
    expect(() => parseBchToSats("0.123456789")).toThrow();
  }, 30_000);

  // ═══════════════════════════════════════════════════════════════════════════
  // 4. DYNAMIC BCHN DUST THRESHOLD
  // ═══════════════════════════════════════════════════════════════════════════
  it("computes exact dynamic BCHN GetDustThreshold across plain BCH, pure FT, and 128-byte May 2026 NFT commitments", () => {
    const p2pkhLock = decodeAddress(RECIPIENT_PLAIN, "bitcoincash").lockingScript;
    const p2sh32Lock = TEST_CONTRACT_V2.lockingScript;
    const catBytes = hexToBytes(TEST_CATEGORY);

    expect(getOutputDustThreshold({ lockingBytecode: p2pkhLock, valueSatoshis: 0n })).toBe(546n);
    expect(getOutputDustThreshold({ lockingBytecode: p2sh32Lock, valueSatoshis: 0n })).toBe(576n);
    expect(
      getOutputDustThreshold({
        lockingBytecode: Uint8Array.of(0x6a, 0x02, 0x68, 0x69),
        valueSatoshis: 0n,
      })
    ).toBe(0n);

    const pureFtP2pkh = {
      lockingBytecode: p2pkhLock,
      valueSatoshis: 0n,
      token: { amount: 2_100_000_000_000_000n, category: catBytes },
    };
    expect(getOutputDustThreshold(pureFtP2pkh)).toBe(675n);
    expect(getMinTokenOutputSat(pureFtP2pkh)).toBe(800n);

    const maxNftP2pkh = {
      lockingBytecode: p2pkhLock,
      valueSatoshis: 0n,
      token: {
        amount: 2_100_000_000_000_000n,
        category: catBytes,
        nft: { capability: "mutable" as const, commitment: new Uint8Array(128).fill(0xab) },
      },
    };
    const maxNftP2sh32 = { ...maxNftP2pkh, lockingBytecode: p2sh32Lock };
    expect(getOutputDustThreshold(maxNftP2pkh)).toBe(1062n);
    expect(getMinTokenOutputSat(maxNftP2pkh)).toBe(1062n);
    expect(getOutputDustThreshold(maxNftP2sh32)).toBe(1092n);
    expect(getMinTokenOutputSat(maxNftP2sh32)).toBe(1092n);
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // 5. TRI-FOLD CASE 1: v2-cashtokens Plain BCH (no CashTokens at all)
  // ═══════════════════════════════════════════════════════════════════════════
  it("v2 Tri-Fold [1/3]: Plain BCH spend (exact 546 sat dust + vault change) passes @bitauth/libauth BCH_2026_05 standard VM", () => {
    const signed = buildAndSignVaultSpend({
      utxos: [
        {
          txid: "1111111111111111111111111111111111111111111111111111111111111111",
          vout: 0,
          valueSat: 30_000n,
          lockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
          redeemScriptHex: TEST_CONTRACT_V2.redeemScriptHex,
          seckeyHex: bytesToHex(TEST_KP.secretKey),
          pubkey32Hex: TEST_CONTRACT_V2.pubkey32Hex,
          version: "v2-cashtokens",
        },
      ],
      recipientAddress: RECIPIENT_PLAIN,
      bchAmountSat: 546n,
      sendMaxBch: false,
      changeLockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      prefix: "bitcoincash",
    });

    expect(signed.requiresFeeSponsorSignature).toBe(false);
    expect(signed.libauthVerification.standardValid).toBe(true);
    expect(signed.libauthVerification.consensusValid).toBe(true);
    expect(signed.inputs[0].sighashType).toBe(0x61);
    expect(signed.inputs[0].vmMetrics.signatureCheckCount).toBe(0);
    expect(signed.outputs.length).toBe(2);
    expect(BigInt(signed.outputs[0].valueSat)).toBe(546n);
    expect(signed.outputs[0].token).toBeUndefined();
    expect(BigInt(signed.outputs[1].valueSat)).toBeGreaterThan(15_000n);

    const decoded = decodeTransactionBch(hexToBytes(signed.rawHex));
    if (typeof decoded === "string") throw new Error(decoded);
    decoded.outputs[0].valueSatoshis -= 1n;
    const src = [{ lockingBytecode: TEST_CONTRACT_V2.lockingScript, valueSatoshis: 30_000n }];
    expect(verifyTransactionWithLibauth(decoded, src).consensusValid).toBe(false);
  }, 60_000);

  // ═══════════════════════════════════════════════════════════════════════════
  // 6. TRI-FOLD CASE 2: v2-cashtokens CashTokens with MINIMAL satoshi amounts
  // ═══════════════════════════════════════════════════════════════════════════
  it("v2 Tri-Fold [2a/3]: Minimal-satoshi CashTokens (800 sat FT + 30k plain BCH vault UTXO) pure multi-input SPHINCS+ spend passes @bitauth/libauth VM", () => {
    const pureFtToken = { amount: "500000", category: TEST_CATEGORY };

    const signed = buildAndSignVaultSpend({
      utxos: [
        {
          txid: "2222222222222222222222222222222222222222222222222222222222222222",
          vout: 0,
          valueSat: 800n,
          lockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
          redeemScriptHex: TEST_CONTRACT_V2.redeemScriptHex,
          seckeyHex: bytesToHex(TEST_KP.secretKey),
          pubkey32Hex: TEST_CONTRACT_V2.pubkey32Hex,
          version: "v2-cashtokens",
          token: pureFtToken,
        },
        {
          txid: "3333333333333333333333333333333333333333333333333333333333333333",
          vout: 1,
          valueSat: 30_000n,
          lockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
          redeemScriptHex: TEST_CONTRACT_V2.redeemScriptHex,
          seckeyHex: bytesToHex(TEST_KP.secretKey),
          pubkey32Hex: TEST_CONTRACT_V2.pubkey32Hex,
          version: "v2-cashtokens",
        },
      ],
      recipientAddress: RECIPIENT_TOKEN,
      bchAmountSat: 0n,
      sendMaxBch: false,
      sendMinimalTokenSats: true,
      changeLockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      tokenTransfer: {
        category: TEST_CATEGORY,
        ftAmount: 500_000n,
        sendNft: false,
      },
      prefix: "bitcoincash",
    });

    expect(signed.requiresFeeSponsorSignature).toBe(false);
    expect(signed.libauthVerification.standardValid).toBe(true);
    expect(signed.libauthVerification.consensusValid).toBe(true);
    expect(signed.inputs.length).toBe(2);
    expect(signed.inputs[0].vmMetrics.signatureCheckCount).toBe(0);
    expect(signed.inputs[1].vmMetrics.signatureCheckCount).toBe(0);
    expect(BigInt(signed.outputs[0].valueSat)).toBe(800n);
    expect(signed.outputs[0].token?.amount).toBe("500000");
    expect(signed.outputs.length).toBe(2);
    expect(BigInt(signed.outputs[1].valueSat)).toBeGreaterThan(5_000n);
  }, 90_000);

  it("v2 Tri-Fold [2b/3]: Standalone minimal-satoshi CashToken UTXO (1,092 sat 128B May 2026 NFT) with external wallet P2PKH fee sponsor passes @bitauth/libauth VM", () => {
    const maxCommitmentHex = bytesToHex(new Uint8Array(128).fill(0x42));
    const nftToken128 = {
      amount: "1000",
      category: TEST_CATEGORY,
      nft: {
        capability: "mutable" as const,
        commitment: maxCommitmentHex,
      },
    };

    const signed = buildAndSignVaultSpend({
      utxos: [
        {
          txid: "4444444444444444444444444444444444444444444444444444444444444444",
          vout: 0,
          valueSat: 1092n,
          lockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
          redeemScriptHex: TEST_CONTRACT_V2.redeemScriptHex,
          seckeyHex: bytesToHex(TEST_KP.secretKey),
          pubkey32Hex: TEST_CONTRACT_V2.pubkey32Hex,
          version: "v2-cashtokens",
          token: nftToken128,
        },
      ],
      recipientAddress: RECIPIENT_TOKEN,
      bchAmountSat: 0n,
      sendMaxBch: false,
      sendMinimalTokenSats: true,
      changeLockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      tokenTransfer: {
        category: TEST_CATEGORY,
        ftAmount: 1000n,
        sendNft: true,
        nftCapability: "mutable",
        nftCommitmentHex: maxCommitmentHex,
      },
      feeSponsor: {
        walletAddress: RECIPIENT_PLAIN,
        plainUtxos: [
          {
            height: 980260,
            tx_hash: "5555555555555555555555555555555555555555555555555555555555555555",
            tx_pos: 0,
            value: 25_000,
          },
        ],
      },
      prefix: "bitcoincash",
    });

    expect(signed.requiresFeeSponsorSignature).toBe(true);
    expect(signed.feeSponsorWcRequest).toBeDefined();
    expect(signed.feeSponsorWcRequest!.sourceOutputs.length).toBe(2);
    expect(signed.libauthVerification.standardValid).toBe(true);
    expect(signed.libauthVerification.consensusValid).toBe(true);
    expect(signed.inputs[0].vmMetrics.standardValid).toBe(true);
    expect(signed.inputs[0].vmMetrics.signatureCheckCount).toBe(0);
    expect(BigInt(signed.outputs[0].valueSat)).toBeGreaterThanOrEqual(1038n);
    expect(BigInt(signed.outputs[0].valueSat)).toBeLessThanOrEqual(1062n);
    expect(signed.outputs[0].token?.nft?.commitment).toBe(maxCommitmentHex);
    expect(signed.outputs.length).toBe(2);
    expect(BigInt(signed.outputs[1].valueSat)).toBeGreaterThan(10_000n);
  }, 60_000);

  // ═══════════════════════════════════════════════════════════════════════════
  // 7. TRI-FOLD CASE 3: v2-cashtokens CashTokens with ABOVE-MINIMAL satoshis
  //    + EMPTY-COMMITMENT IMMUTABLE NFT MALLEABILITY PREVENTION TEST
  // ═══════════════════════════════════════════════════════════════════════════
  it("v2 Tri-Fold [3a/3]: Above-minimal satoshi CashTokens (20k sats + 64-bit FT + mutable NFT sweep) passes @bitauth/libauth VM & rejects all tampering", () => {
    const inputToken = {
      amount: "2100000000000000",
      category: TEST_CATEGORY,
      nft: {
        capability: "mutable" as const,
        commitment: bytesToHex(new TextEncoder().encode("SPHINCS+ v1")),
      },
    };

    const signed = buildAndSignVaultSpend({
      utxos: [
        {
          txid: "b55a54690eb22a0d7190ea1fb56209175a56db37b6d9e266729b4093e59fa39b",
          vout: 0,
          valueSat: 20_000n,
          lockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
          redeemScriptHex: TEST_CONTRACT_V2.redeemScriptHex,
          seckeyHex: bytesToHex(TEST_KP.secretKey),
          pubkey32Hex: TEST_CONTRACT_V2.pubkey32Hex,
          version: "v2-cashtokens",
          token: inputToken,
        },
      ],
      recipientAddress: RECIPIENT_TOKEN,
      bchAmountSat: 8_500n,
      sendMaxBch: true,
      changeLockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      tokenTransfer: {
        category: TEST_CATEGORY,
        ftAmount: 2_100_000_000_000_000n,
        sendNft: true,
        nftCapability: "mutable",
        nftCommitmentHex: bytesToHex(new TextEncoder().encode("PQ-SPENT-SLH-DSA-128s")),
      },
      prefix: "bitcoincash",
    });

    expect(signed.requiresFeeSponsorSignature).toBe(false);
    expect(signed.libauthVerification.standardValid).toBe(true);
    expect(signed.libauthVerification.consensusValid).toBe(true);
    expect(signed.inputs[0].vmMetrics.signatureCheckCount).toBe(0);
    expect(signed.inputs[0].vmMetrics.scriptSigBytes).toBe(9274);

    const sourceOutputs = [
      {
        lockingBytecode: TEST_CONTRACT_V2.lockingScript,
        valueSatoshis: 20_000n,
        token: fulcrumTokenToLibauth(inputToken),
      },
    ];
    const decoded = decodeTransactionBch(hexToBytes(signed.rawHex));
    if (typeof decoded === "string") throw new Error(decoded);

    const txTamperFt = structuredClone(decoded);
    txTamperFt.outputs[0].token!.amount -= 1n;
    expect(verifyTransactionWithLibauth(txTamperFt, sourceOutputs).consensusValid).toBe(false);

    const txTamperComm = structuredClone(decoded);
    txTamperComm.outputs[0].token!.nft!.commitment = new TextEncoder().encode("TAMPERED");
    expect(verifyTransactionWithLibauth(txTamperComm, sourceOutputs).consensusValid).toBe(false);

    const txStripTok = structuredClone(decoded);
    delete txStripTok.outputs[0].token;
    expect(verifyTransactionWithLibauth(txStripTok, sourceOutputs).consensusValid).toBe(false);

    const txFlipSig = structuredClone(decoded);
    txFlipSig.inputs[0].unlockingBytecode[100] ^= 0x01;
    expect(verifyTransactionWithLibauth(txFlipSig, sourceOutputs).consensusValid).toBe(false);
  }, 60_000);

  it("v2 Tri-Fold [3b/3]: Auto-splits FT + empty-commitment immutable NFT into 2 unambiguous outputs so burning or moving the NFT FAILS @bitauth/libauth VM", () => {
    const inputToken = {
      amount: "1000000",
      category: TEST_CATEGORY,
      nft: {
        capability: "none" as const,
        commitment: "", // Externally deposited ambiguous UTXO (bitfield 0x30)
      },
    };

    const signed = buildAndSignVaultSpend({
      utxos: [
        {
          txid: "6666666666666666666666666666666666666666666666666666666666666666",
          vout: 0,
          valueSat: 50_000n,
          lockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
          redeemScriptHex: TEST_CONTRACT_V2.redeemScriptHex,
          seckeyHex: bytesToHex(TEST_KP.secretKey),
          pubkey32Hex: TEST_CONTRACT_V2.pubkey32Hex,
          version: "v2-cashtokens",
          token: inputToken,
        },
      ],
      recipientAddress: RECIPIENT_TOKEN,
      bchAmountSat: 15_000n,
      sendMaxBch: false,
      changeLockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      tokenTransfer: {
        category: TEST_CATEGORY,
        ftAmount: 400_000n,
        sendNft: true, // Send BOTH FT and empty-commitment immutable NFT -> MUST auto-split!
        nftCapability: "none",
        nftCommitmentHex: "",
      },
      prefix: "bitcoincash",
    });

    expect(signed.libauthVerification.standardValid).toBe(true);
    expect(signed.libauthVerification.consensusValid).toBe(true);
    // Output 0: recipient FT only (15k sats, bitfield 0x10)
    // Output 1: recipient immutable empty-commitment NFT only (800 sats, bitfield 0x20)
    // Output 2: vault FT + BCH change (600k FT)
    expect(signed.outputs.length).toBe(3);
    expect(BigInt(signed.outputs[0].valueSat)).toBe(15_000n);
    expect(signed.outputs[0].token?.amount).toBe("400000");
    expect(signed.outputs[0].token?.nft).toBeUndefined();
    expect(BigInt(signed.outputs[1].valueSat)).toBe(800n);
    expect(signed.outputs[1].token?.amount).toBe("0");
    expect(signed.outputs[1].token?.nft?.capability).toBe("none");
    expect(signed.outputs[2].token?.amount).toBe("600000");

    // Malleability negative tests: burning OR moving the empty-commitment immutable NFT MUST FAIL!
    const sourceOutputs = [
      {
        lockingBytecode: TEST_CONTRACT_V2.lockingScript,
        valueSatoshis: 50_000n,
        token: fulcrumTokenToLibauth(inputToken),
      },
    ];
    const decoded = decodeTransactionBch(hexToBytes(signed.rawHex));
    if (typeof decoded === "string") throw new Error(decoded);

    // 1. Third-party attempts to BURN the immutable NFT from Output 1 -> MUST FAIL!
    const txBurnNft = structuredClone(decoded);
    delete txBurnNft.outputs[1].token;
    expect(verifyTransactionWithLibauth(txBurnNft, sourceOutputs).consensusValid).toBe(false);

    // 2. Third-party attempts to MOVE the immutable NFT from Output 1 onto Output 0 -> MUST FAIL!
    const txMoveNft = structuredClone(decoded);
    txMoveNft.outputs[0].token!.nft = txMoveNft.outputs[1].token!.nft;
    delete txMoveNft.outputs[1].token;
    expect(verifyTransactionWithLibauth(txMoveNft, sourceOutputs).consensusValid).toBe(false);
  }, 60_000);

  it("v2 fn_varint 64-bit branch (<8> OP_NUM2BIN) handles exact CashTokens consensus max INT64_MAX (2^63 - 1 = 9,223,372,036,854,775,807)", () => {
    const MAX_TOKEN_AMOUNT = 9_223_372_036_854_775_807n; // INT64_MAX (BCHN token::SafeAmount max)
    const maxFtToken = { amount: MAX_TOKEN_AMOUNT.toString(), category: TEST_CATEGORY };

    const signed = buildAndSignVaultSpend({
      utxos: [
        {
          txid: "7777777777777777777777777777777777777777777777777777777777777777",
          vout: 0,
          valueSat: 20_000n,
          lockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
          redeemScriptHex: TEST_CONTRACT_V2.redeemScriptHex,
          seckeyHex: bytesToHex(TEST_KP.secretKey),
          pubkey32Hex: TEST_CONTRACT_V2.pubkey32Hex,
          version: "v2-cashtokens",
          token: maxFtToken,
        },
      ],
      recipientAddress: RECIPIENT_TOKEN,
      bchAmountSat: 8_500n,
      sendMaxBch: true,
      changeLockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      tokenTransfer: {
        category: TEST_CATEGORY,
        ftAmount: MAX_TOKEN_AMOUNT,
        sendNft: false,
      },
      prefix: "bitcoincash",
    });

    expect(signed.libauthVerification.standardValid).toBe(true);
    expect(signed.libauthVerification.consensusValid).toBe(true);
    expect(signed.outputs[0].token?.amount).toBe(MAX_TOKEN_AMOUNT.toString());
  }, 60_000);

  // ═══════════════════════════════════════════════════════════════════════════
  // 8. TRI-FOLD DEPOSIT BUILDER (WC2 / Cashonize)
  // ═══════════════════════════════════════════════════════════════════════════
  it("builds valid WC2/Cashonize deposit transactions for all 3 modes (plain BCH, minimal-sat tokens, above-minimal-sat tokens)", () => {
    const walletUtxos = [
      {
        height: 980254,
        tx_hash: "b55a54690eb22a0d7190ea1fb56209175a56db37b6d9e266729b4093e59fa39b",
        tx_pos: 1,
        value: 231267,
      },
      {
        height: 980260,
        tx_hash: "6302dd40acf9af4ead81d75f8042e878c9670d0bc65c6b5930f5e78e3321cf86",
        tx_pos: 0,
        value: 8500,
        token_data: {
          amount: "2100000000000000",
          category: TEST_CATEGORY,
          nft: { capability: "mutable" as const, commitment: "50512d5350454e54" },
        },
      },
    ];
    const tokKey = "6302dd40acf9af4ead81d75f8042e878c9670d0bc65c6b5930f5e78e3321cf86:0";

    const depPlain = buildDepositWcRequest({
      walletAddress: RECIPIENT_PLAIN,
      walletUtxos,
      vaultLockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
      vaultLabel: "PQ Vault #0",
      bchDepositSat: 25_000n,
      selectedTokenUtxoKeys: [],
      prefix: "bitcoincash",
    });
    const decPlain = decodeTransactionBch(hexToBytes(depPlain.wcRequest.transaction));
    if (typeof decPlain === "string") throw new Error(decPlain);
    expect(decPlain.inputs.length).toBe(1);
    expect(decPlain.outputs[0].valueSatoshis).toBe(25_000n);
    expect(decPlain.outputs[0].token).toBeUndefined();

    const depMinTok = buildDepositWcRequest({
      walletAddress: RECIPIENT_PLAIN,
      walletUtxos,
      vaultLockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
      vaultLabel: "PQ Vault #0",
      bchDepositSat: 0n,
      selectedTokenUtxoKeys: [tokKey],
      prefix: "bitcoincash",
    });
    const decMinTok = decodeTransactionBch(hexToBytes(depMinTok.wcRequest.transaction));
    if (typeof decMinTok === "string") throw new Error(decMinTok);
    expect(decMinTok.outputs[0].valueSatoshis).toBe(800n);
    expect(decMinTok.outputs[0].token?.amount).toBe(2_100_000_000_000_000n);
    expect(decMinTok.outputs.length).toBe(2);

    const depAboveMin = buildDepositWcRequest({
      walletAddress: RECIPIENT_PLAIN,
      walletUtxos,
      vaultLockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
      vaultLabel: "PQ Vault #0",
      bchDepositSat: 25_000n,
      selectedTokenUtxoKeys: [tokKey],
      prefix: "bitcoincash",
    });
    const decAboveMin = decodeTransactionBch(hexToBytes(depAboveMin.wcRequest.transaction));
    if (typeof decAboveMin === "string") throw new Error(decAboveMin);
    expect(decAboveMin.inputs.length).toBe(2);
    expect(decAboveMin.outputs.length).toBe(2);
    expect(decAboveMin.outputs[0].valueSatoshis).toBe(25_800n);
    expect(decAboveMin.outputs[0].token?.amount).toBe(2_100_000_000_000_000n);
    expect(bytesToHex(decAboveMin.outputs[0].lockingBytecode)).toBe(TEST_CONTRACT_V2.lockingScriptHex);
    expect(bytesToHex(encodeTransactionBch(decAboveMin))).toBe(depAboveMin.wcRequest.transaction);
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // 9. BCMR METADATA RESOLUTION, EXACT DECIMALS & URI SANITIZATION
  // ═══════════════════════════════════════════════════════════════════════════
  it("resolves BCMR token/NFT metadata, formats & parses exact BigInt decimals, and sanitizes untrusted URIs", async () => {
    // Exact BigInt token decimal formatting & input parsing (zero floating-point drift!)
    expect(formatTokenAmount(2_100_000_000_000_000n, 8)).toBe("21,000,000");
    expect(formatTokenAmount(123_450_000n, 6)).toBe("123.45");
    expect(formatTokenAmount(1n, 8)).toBe("0.00000001");
    expect(formatTokenAmount(500_000n, 0)).toBe("500,000");
    expect(formatTokenAmountForInput(123_450_000n, 6)).toBe("123.45");
    expect(parseTokenAmountToRaw("0.29", 8)).toBe(29_000_000n);
    expect(parseTokenAmountToRaw("21,000,000", 8)).toBe(2_100_000_000_000_000n);
    expect(parseTokenAmountToRaw("123.45", 6)).toBe(123_450_000n);
    expect(() => parseTokenAmountToRaw("1.234", 2)).toThrow(/decimal/i);
    expect(() => parseTokenAmountToRaw("1.5", 0)).toThrow(/0 decimals/i);
    expect(() => parseTokenAmountToRaw("-5", 2)).toThrow();

    // URI sanitization: allow pinned IPFS gateways and ipfs:// only (reject arbitrary third-party HTTPS to block IP tracking)
    expect(sanitizeBcmrMediaUri("https://example.cash/icon.png")).toBeUndefined();
    expect(
      sanitizeBcmrMediaUri(
        "https://dweb.link/ipfs/bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/icon.png"
      )
    ).toBe(
      "https://dweb.link/ipfs/bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/icon.png"
    );
    expect(sanitizeBcmrMediaUri("ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/icon.svg")).toBe(
      "https://dweb.link/ipfs/bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/icon.svg"
    );
    expect(sanitizeBcmrMediaUri("javascript:alert(1)")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("data:image/svg+xml,<svg/>")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("http://insecure.example/icon.png")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("ipfs://cid/../secret")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("https://localhost/icon.png")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("https://127.0.0.1/icon.png")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("https://10.0.0.1/icon.png")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("https://169.254.169.254/latest/meta-data")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("https://192.168.1.5/icon.png")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("https://[::1]/icon.png")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("https://intranet/icon.png")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("https://user:pass@example.cash/icon.png")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("https://example.cash:8443/icon.png")).toBeUndefined();

    // Schema validation, category binding & bidi/control character stripping
    const catB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    expect(
      parseBcmrIndexerPayload(
        { name: "Spoof", token: { category: catB, symbol: "SPOOF", decimals: 2 } },
        TEST_CATEGORY
      )
    ).toBeNull();
    expect(
      parseBcmrIndexerPayload({ category: TEST_CATEGORY, error: "not found" }, TEST_CATEGORY)
    ).toBeNull();
    const bidiParsed = parseBcmrIndexerPayload(
      {
        name: "BCH\u202eFake\u200b\u2060\ufeff\u0007Token",
        token: { category: TEST_CATEGORY, symbol: "\u202eUS\u200bD\u200d\u0000T\ufeff", decimals: 2 },
      },
      TEST_CATEGORY
    );
    expect(bidiParsed?.name).toBe("BCHFakeToken");
    expect(bidiParsed?.symbol).toBe("USDT");
    // Repeated zero-width URI rejection must be deterministic (no stateful /g lastIndex bug)
    expect(sanitizeBcmrMediaUri("https://example.cash/\u200bicon.png")).toBeUndefined();
    expect(sanitizeBcmrMediaUri("https://example.cash/\u200bicon.png")).toBeUndefined();

    // Merging two resolved BCMR entries must not downgrade known decimals (e.g. 6) to 0
    // when the incoming partial/NFT payload omits `token.decimals`.
    const existingWithDecimals = {
      category: TEST_CATEGORY,
      status: "resolved" as const,
      name: "Sphinx Proof Token",
      symbol: "SPX",
      decimals: 6,
      hasExplicitDecimals: true,
      nfts: {},
      checkedCommitments: { "5051": 1000 },
      fetchedAt: 1000,
    };
    const partialWithoutDecimalsPayload = parseBcmrIndexerPayload(
      {
        name: "Sphinx Proof Token",
        token: { category: TEST_CATEGORY, symbol: "SPX" }, // decimals omitted!
        type_metadata: { name: "NFT #2" },
      },
      TEST_CATEGORY
    );
    expect(partialWithoutDecimalsPayload?.hasExplicitDecimals).toBe(false);
    expect(partialWithoutDecimalsPayload?.decimals).toBe(0);
    const mergedPreserved = mergeBcmrEntries(existingWithDecimals, {
      category: TEST_CATEGORY,
      status: "resolved",
      name: partialWithoutDecimalsPayload!.name,
      symbol: partialWithoutDecimalsPayload!.symbol,
      decimals: partialWithoutDecimalsPayload!.decimals,
      hasExplicitDecimals: partialWithoutDecimalsPayload!.hasExplicitDecimals,
      nfts: { "6061": partialWithoutDecimalsPayload!.nftMetadata! },
      checkedCommitments: { "6061": 2000 },
      fetchedAt: 2000,
    });
    expect(mergedPreserved.decimals).toBe(6);
    expect(mergedPreserved.hasExplicitDecimals).toBe(true);
    expect(mergedPreserved.nfts["6061"]?.name).toBe("NFT #2");
    // Explicit `decimals: 0` update IS respected when explicitly present
    const mergedExplicitZero = mergeBcmrEntries(existingWithDecimals, {
      category: TEST_CATEGORY,
      status: "resolved",
      name: "Sphinx Proof Token",
      symbol: "SPX",
      decimals: 0,
      hasExplicitDecimals: true,
      nfts: {},
      checkedCommitments: {},
      fetchedAt: 3000,
    });
    expect(mergedExplicitZero.decimals).toBe(0);

    // Transient 5xx / network failures must not populate `checkedCommitments` or cache
    // `"unregistered"`, allowing a clean retry on the next sync!
    const catRetry = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let retryAttempt = 0;
    const retryFetch = (async () => {
      retryAttempt += 1;
      if (retryAttempt === 1) {
        return new Response("Service Unavailable", { status: 503 });
      }
      return new Response(
        JSON.stringify({
          name: "Retry Token",
          token: { category: catRetry, symbol: "RTRY", decimals: 5 },
          type_metadata: { name: "Retry NFT" },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }) as typeof fetch;
    const retryUtxo = {
      height: 980260,
      tx_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      tx_pos: 0,
      value: 1000,
      token_data: {
        amount: "0",
        category: catRetry,
        nft: { capability: "none" as const, commitment: "aabb" },
      },
    };
    const firstTry = await resolveBcmrForUtxos([retryUtxo], "mainnet", {}, { fetchImpl: retryFetch });
    expect(retryAttempt).toBe(1);
    expect(firstTry[catRetry]).toBeUndefined(); // 503 was NOT cached!
    const secondTry = await resolveBcmrForUtxos(
      [retryUtxo],
      "mainnet",
      firstTry,
      { fetchImpl: retryFetch }
    );
    expect(retryAttempt).toBe(2); // Retried immediately!
    expect(secondTry[catRetry]?.status).toBe("resolved");
    expect(secondTry[catRetry]?.symbol).toBe("RTRY");
    expect(secondTry[catRetry]?.decimals).toBe(5);
    expect(secondTry[catRetry]?.nfts["aabb"]?.name).toBe("Retry NFT");

    // Permanent 4xx client errors (401/403) must cache with backoff (1 fetch across
    // repeated syncs) so a misconfigured custom indexer is NOT hammered on every block, while
    // never clobbering an already-resolved entry.
    const catAuthErr = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    let authErrCount = 0;
    const authErrFetch = (async () => {
      authErrCount += 1;
      return new Response("Forbidden", { status: 403 });
    }) as typeof fetch;
    const authErrUtxo = {
      height: 980260,
      tx_hash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      tx_pos: 0,
      value: 1000,
      token_data: {
        amount: "100",
        category: catAuthErr,
        nft: { capability: "none" as const, commitment: "ccdd" },
      },
    };
    const authMap1 = await resolveBcmrForUtxos(
      [authErrUtxo],
      "mainnet",
      {},
      { fetchImpl: authErrFetch }
    );
    expect(authErrCount).toBe(1);
    expect(authMap1[catAuthErr]?.status).toBe("error");
    expect(authMap1[catAuthErr]?.httpStatus).toBe(403);
    const authMap2 = await resolveBcmrForUtxos(
      [authErrUtxo],
      "mainnet",
      authMap1,
      { fetchImpl: authErrFetch }
    );
    expect(authErrCount).toBe(1); // Backed off - zero extra requests on next block sync!
    expect(Object.keys(authMap2).length).toBe(0);
    // And a 403 error entry never clobbers an already-resolved entry
    const resolvedKept = mergeBcmrEntries(existingWithDecimals, authMap1[catAuthErr]!);
    expect(resolvedKept.status).toBe("resolved");
    expect(resolvedKept.decimals).toBe(6);

    // NFT response without `type_metadata` must cache-hit on 2nd call (1 fetch total)
    const catLift = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let liftFetchCount = 0;
    const liftFetch = (async () => {
      liftFetchCount += 1;
      return new Response(
        JSON.stringify({
          name: "LIFT Token",
          token: { category: catLift, symbol: "LIFT", decimals: 4 },
          is_nft: true,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }) as typeof fetch;
    const liftUtxo = {
      height: 980260,
      tx_hash: "3333333333333333333333333333333333333333333333333333333333333333",
      tx_pos: 0,
      value: 1000,
      token_data: {
        amount: "0",
        category: catLift,
        nft: { capability: "none" as const, commitment: "0102" },
      },
    };
    const liftMap1 = await resolveBcmrForUtxos([liftUtxo], "mainnet", {}, { fetchImpl: liftFetch });
    expect(liftFetchCount).toBe(1);
    expect(liftMap1[catLift]?.status).toBe("resolved");
    const liftMap2 = await resolveBcmrForUtxos(
      [liftUtxo],
      "mainnet",
      liftMap1,
      { fetchImpl: liftFetch }
    );
    expect(liftFetchCount).toBe(1); // Zero extra fetches - served from TTL cache!
    expect(Object.keys(liftMap2).length).toBe(0);

    // Concurrent commitment race (fast resolved 5051 + delayed 404 on 6061) must preserve resolved metadata
    const catRace = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    const requestedUrls: string[] = [];
    const raceFetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      requestedUrls.push(url);
      if (url.endsWith(`/tokens/${catRace}/5051/`)) {
        return new Response(
          JSON.stringify({
            name: "Race Token",
            token: { category: catRace, symbol: "RACE", decimals: 6 },
            type_metadata: { name: "Race NFT #1" },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.endsWith(`/tokens/${catRace}/6061/`)) {
        await new Promise((r) => setTimeout(r, 30));
        return new Response(JSON.stringify({ category: catRace, error: "not found" }), {
          status: 404,
        });
      }
      return new Response(JSON.stringify({ category: catRace, error: "not found" }), {
        status: 404,
      });
    }) as typeof fetch;

    // Malicious non-hex commitment ("../../admin?x=1") must never be interpolated into URL
    const raceUpdates = await resolveBcmrForUtxos(
      [
        {
          height: 980260,
          tx_hash: "4444444444444444444444444444444444444444444444444444444444444444",
          tx_pos: 0,
          value: 1000,
          token_data: {
            amount: "1000000",
            category: catRace,
            nft: { capability: "mutable", commitment: "5051" },
          },
        },
        {
          height: 980260,
          tx_hash: "5555555555555555555555555555555555555555555555555555555555555555",
          tx_pos: 0,
          value: 1000,
          token_data: {
            amount: "0",
            category: catRace,
            nft: { capability: "none", commitment: "6061" },
          },
        },
        {
          height: 980260,
          tx_hash: "6666666666666666666666666666666666666666666666666666666666666666",
          tx_pos: 0,
          value: 1000,
          token_data: {
            amount: "0",
            category: catRace,
            nft: { capability: "none", commitment: "../../admin?x=1#frag" },
          },
        },
      ],
      "mainnet",
      {},
      { fetchImpl: raceFetch }
    );
    expect(raceUpdates[catRace]?.status).toBe("resolved");
    expect(raceUpdates[catRace]?.symbol).toBe("RACE");
    expect(raceUpdates[catRace]?.decimals).toBe(6);
    expect(raceUpdates[catRace]?.nfts["5051"]?.name).toBe("Race NFT #1");
    expect(requestedUrls.some((u) => u.includes("admin") || u.includes(".."))).toBe(false);

    // End-to-end mocked Paytaca BCMR indexer resolution (registered FT+NFT + unregistered fallback)
    const mockFetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith(`/tokens/${TEST_CATEGORY}/5051/`)) {
        return new Response(
          JSON.stringify({
            name: "Sphinx Proof Token",
            description: "Post-quantum test token",
            token: { category: TEST_CATEGORY, symbol: "SPX", decimals: 6 },
            uris: { icon: "ipfs://bafybeihash/spx.png" },
            type_metadata: {
              name: "Sphinx Genesis NFT #1",
              uris: { image: "https://pqvault.cash/brand/pqvault-mark.svg" },
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response(JSON.stringify({ category: catB, error: "not found" }), { status: 404 });
    }) as typeof fetch;

    const updates = await resolveBcmrForUtxos(
      [
        {
          height: 980260,
          tx_hash: "1111111111111111111111111111111111111111111111111111111111111111",
          tx_pos: 0,
          value: 20_000,
          token_data: {
            amount: "1250500000",
            category: TEST_CATEGORY,
            nft: { capability: "mutable", commitment: "5051" },
          },
        },
        {
          height: 980260,
          tx_hash: "2222222222222222222222222222222222222222222222222222222222222222",
          tx_pos: 0,
          value: 800,
          token_data: { amount: "42", category: catB },
        },
      ],
      "mainnet",
      {},
      { fetchImpl: mockFetch }
    );

    const spx = updates[TEST_CATEGORY];
    expect(spx?.status).toBe("resolved");
    expect(spx?.name).toBe("Sphinx Proof Token");
    expect(spx?.symbol).toBe("SPX");
    expect(spx?.decimals).toBe(6);
    expect(spx?.iconUrl).toBe("https://dweb.link/ipfs/bafybeihash/spx.png");
    expect(spx?.nfts["5051"]?.name).toBe("Sphinx Genesis NFT #1");
    expect(formatTokenDisplay(1_250_500_000n, spx)).toMatchObject({
      formatted: "1,250.5",
      symbol: "SPX",
      isResolved: true,
      decimals: 6,
    });

    const unreg = updates[catB];
    expect(unreg?.status).toBe("unregistered");
    expect(formatTokenDisplay(42n, unreg)).toMatchObject({
      formatted: "42",
      symbol: "raw",
      isResolved: false,
      decimals: 0,
    });
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // 10. CHIPNET END-TO-END SUPPORT (DERIVATION, DEPOSIT, BCMR, LIBAUTH SPEND)
  // ═══════════════════════════════════════════════════════════════════════════
  it("supports BCH Chipnet end-to-end: isolated derivation, bchtest: deposit, Chipnet BCMR endpoint, and @bitauth/libauth BCH_2026_05 spend", async () => {
    // 0. Configured Chipnet Fulcrum endpoints exclude dead explorer-only hosts
    expect(
      BCH_NETWORKS.chipnet.fulcrumServers.some((s) => s.url.includes("chipnet.chaingraph.cash"))
    ).toBe(false);
    expect(BCH_NETWORKS.chipnet.fulcrumServers.length).toBeGreaterThanOrEqual(2);

    // 0b. Strict Legacy Base58 network enforcement (used by WalletContext.walletNetworkMismatch)
    const legacyMainnetP2pkh = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT";
    const legacyMainnetP2sh = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy";
    const legacyTestnetP2pkh = "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn";
    const legacyTestnetP2sh = "2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc";
    expect(decodeAddress(legacyMainnetP2pkh, "bitcoincash", true)).toMatchObject({
      prefix: "bitcoincash",
      type: "p2pkh",
    });
    expect(decodeAddress(legacyMainnetP2sh, "bitcoincash", true)).toMatchObject({
      prefix: "bitcoincash",
      type: "p2sh20",
    });
    expect(() => decodeAddress(legacyMainnetP2pkh, "bchtest", true)).toThrow();
    expect(() => decodeAddress(legacyMainnetP2sh, "bchtest", true)).toThrow();
    expect(decodeAddress(legacyTestnetP2pkh, "bchtest", true)).toMatchObject({
      prefix: "bchtest",
      type: "p2pkh",
    });
    expect(decodeAddress(legacyTestnetP2sh, "bchtest", true)).toMatchObject({
      prefix: "bchtest",
      type: "p2sh20",
    });
    expect(() => decodeAddress(legacyTestnetP2pkh, "bitcoincash", true)).toThrow();
    expect(() => decodeAddress(legacyTestnetP2sh, "bitcoincash", true)).toThrow();
    expect(() => decodeAddress("1BoatSLRHtKNngkdXEeobR76b53LETtpyU", "bitcoincash", true)).toThrow(
      /checksum/i
    );

    // 1. Chipnet vault derivation is cryptographically domain-separated from Mainnet!
    const rootSeed64 = deriveBip39Seed64FromMnemonic(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
      "chipnet-test"
    );
    const vMain = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "v2-cashtokens",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    const vChip = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "chipnet",
      version: "v2-cashtokens",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    expect(vMain.record.derivationPath).toBe("m/20561'/145'/0'/0'/0'/0'");
    expect(vChip.record.derivationPath).toBe("m/20561'/1'/0'/0'/0'/0'");
    expect(vChip.record.cashAddr.startsWith("bchtest:p")).toBe(true);
    expect(vChip.record.tokenCashAddr?.startsWith("bchtest:r")).toBe(true);
    expect(vChip.record.pubkey32Hex).not.toBe(vMain.record.pubkey32Hex);
    expect(vChip.record.redeemScriptBytes).toBe(1412);

    // 2. Chipnet deposit builder accepts bchtest: wallet address and rejects mainnet bitcoincash: address
    const depChip = buildDepositWcRequest({
      walletAddress: CHIPNET_PLAIN,
      walletUtxos: [
        {
          height: 250000,
          tx_hash: "7777777777777777777777777777777777777777777777777777777777777777",
          tx_pos: 0,
          value: 50_000,
        },
      ],
      vaultLockingScriptHex: vChip.record.lockingScriptHex,
      vaultLabel: "Chipnet PQ Vault #0",
      bchDepositSat: 25_000n,
      prefix: "bchtest",
    });
    expect(decodeTransactionBch(hexToBytes(depChip.wcRequest.transaction))).not.toBeTypeOf("string");
    expect(() =>
      buildDepositWcRequest({
        walletAddress: RECIPIENT_PLAIN, // mainnet address on chipnet!
        walletUtxos: [],
        vaultLockingScriptHex: vChip.record.lockingScriptHex,
        vaultLabel: "Chipnet PQ Vault #0",
        bchDepositSat: 25_000n,
        prefix: "bchtest",
      })
    ).toThrow(/network mismatch/i);

    // 3. Chipnet BCMR resolver queries bcmr-chipnet.paytaca.com
    let chipBcmrUrl = "";
    const chipFetch = (async (input: RequestInfo | URL) => {
      chipBcmrUrl = String(input);
      return new Response(
        JSON.stringify({
          name: "Chipnet Test Token",
          token: { category: TEST_CATEGORY, symbol: "tSPX", decimals: 4 },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }) as typeof fetch;
    const chipMeta = await resolveBcmrForUtxos(
      [
        {
          height: 250000,
          tx_hash: "8888888888888888888888888888888888888888888888888888888888888888",
          tx_pos: 0,
          value: 20_000,
          token_data: { amount: "12345", category: TEST_CATEGORY },
        },
      ],
      "chipnet",
      {},
      { fetchImpl: chipFetch }
    );
    expect(chipBcmrUrl).toContain("https://bcmr-chipnet.paytaca.com/api/tokens/");
    expect(chipMeta[TEST_CATEGORY]?.symbol).toBe("tSPX");

    // 4. Full pure BCH Script Chipnet spend (bchtest:) verified inside @bitauth/libauth BCH_2026_05 VM!
    const chipSigned = buildAndSignVaultSpend({
      utxos: [
        {
          txid: "9999999999999999999999999999999999999999999999999999999999999999",
          vout: 0,
          valueSat: 25_000n,
          lockingScriptHex: vChip.record.lockingScriptHex,
          redeemScriptHex: vChip.record.redeemScriptHex,
          seckeyHex: bytesToHex(vChip.secretKey),
          pubkey32Hex: vChip.record.pubkey32Hex,
          version: "v2-cashtokens",
          token: { amount: "12345", category: TEST_CATEGORY },
        },
      ],
      recipientAddress: CHIPNET_TOKEN,
      bchAmountSat: 0n,
      sendMaxBch: true,
      changeLockingScriptHex: vChip.record.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      tokenTransfer: {
        category: TEST_CATEGORY,
        ftAmount: 12_345n,
        sendNft: false,
      },
      prefix: "bchtest",
    });
    expect(chipSigned.recipientAddress.startsWith("bchtest:")).toBe(true);
    expect(chipSigned.libauthVerification.standardValid).toBe(true);
    expect(chipSigned.libauthVerification.consensusValid).toBe(true);
    expect(chipSigned.inputs[0].vmMetrics.signatureCheckCount).toBe(0);
  }, 60_000);

  it("inspectBip39Words validates 12/24-word BIP-39 wordlists, checksums, spelling suggestions, and formatting drift", () => {
    // 1. Generated 12-word & 24-word mnemonics pass wordlist & SHA-256 checksum
    const m12 = generatePqVaultMnemonic(128);
    const c12 = inspectBip39Words(m12);
    expect(c12.looksLikeBip39).toBe(true);
    expect(c12.validWordCount).toBe(true);
    expect(c12.invalidWords).toEqual([]);
    expect(c12.checksumValid).toBe(true);
    expect(c12.hasFormattingDrift).toBe(false);

    const m24 = generatePqVaultMnemonic(256);
    const c24 = inspectBip39Words(m24);
    expect(c24.looksLikeBip39).toBe(true);
    expect(c24.validWordCount).toBe(true);
    expect(c24.invalidWords).toEqual([]);
    expect(c24.checksumValid).toBe(true);

    // 2. Typo into non-wordlist word flags exact 1-based position and suggests the right word
    const typoPhrase =
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon tornad about";
    const cTypo = inspectBip39Words(typoPhrase);
    expect(cTypo.looksLikeBip39).toBe(true);
    expect(cTypo.invalidWords.length).toBe(1);
    expect(cTypo.invalidWords[0].index).toBe(11);
    expect(cTypo.invalidWords[0].word).toBe("tornad");
    expect(cTypo.invalidWords[0].suggestions).toContain("tornado");
    expect(cTypo.checksumValid).toBe(null);

    // 3. Valid English BIP-39 words with wrong checksum (standard vector with last word altered)
    const validVec =
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    expect(inspectBip39Words(validVec).checksumValid).toBe(true);
    const badChecksumVec =
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon above";
    const cBadCs = inspectBip39Words(badChecksumVec);
    expect(cBadCs.invalidWords).toEqual([]);
    expect(cBadCs.validWordCount).toBe(true);
    expect(cBadCs.checksumValid).toBe(false);

    // 4. Dropped word (11 words) flagged cleanly
    const c11 = inspectBip39Words(validVec.split(" ").slice(0, 11).join(" "));
    expect(c11.looksLikeBip39).toBe(true);
    expect(c11.validWordCount).toBe(false);
    expect(c11.wordCount).toBe(11);

    // 5. Formatting drift (uppercase / double spaces) detected and normalized
    const drifted = "Abandon  abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const cDrift = inspectBip39Words(drifted);
    expect(cDrift.hasFormattingDrift).toBe(true);
    expect(cDrift.normalized).toBe(validVec);
    expect(cDrift.checksumValid).toBe(true);

    // 6. Custom non-BIP-39 passphrase does NOT trigger false BIP-39 typo warnings
    const custom = inspectBip39Words("My!Custom-Quantum_Pass#2026");
    expect(custom.looksLikeBip39).toBe(false);
  });

  it("handles real-world BCMR payloads: string decimals, direct HTTPS + multi-gateway IPFS icons, NFT commitment fallback, and streaming onEntry", async () => {
    const catStrDec = "1111111111111111111111111111111111111111111111111111111111111111";
    const catNftFallback = "2222222222222222222222222222222222222222222222222222222222222222";

    // 1. Paytaca string decimals ("2") parsed accurately; arbitrary third-party HTTPS icon blocked while IPFS icon preserved
    const parsedStr = parseBcmrIndexerPayload(
      {
        name: "Limones Digital Coin",
        token: { category: catStrDec, symbol: "LDC", decimals: "2" },
        uris: { icon: "https://meta.moria.money/m1.png" },
      },
      catStrDec
    );
    expect(parsedStr?.decimals).toBe(2);
    expect(parsedStr?.hasExplicitDecimals).toBe(true);
    expect(parsedStr?.iconUrl).toBeUndefined();

    // 2. Candidate icon URLs: arbitrary third-party HTTPS rejected; IPFS path & subdomain URLs expanded across pinned gateways
    expect(getBcmrIconCandidateUrls("https://meta.moria.money/m1.png")).toEqual([]);
    const ipfsCandidates = getBcmrIconCandidateUrls(
      "https://dweb.link/ipfs/bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/logo.png"
    );
    expect(ipfsCandidates[0]).toBe(
      "https://dweb.link/ipfs/bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/logo.png"
    );
    expect(ipfsCandidates).toContain(
      "https://w3s.link/ipfs/bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/logo.png"
    );
    expect(ipfsCandidates).toContain(
      "https://ipfs.io/ipfs/bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/logo.png"
    );
    const subCandidates = getBcmrIconCandidateUrls(
      "https://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi.ipfs.dweb.link/icon.png"
    );
    expect(subCandidates[0]).toBe(
      "https://dweb.link/ipfs/bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/icon.png"
    );
    expect(getBcmrIconCandidateUrls("http://insecure.example/x.png")).toEqual([]);
    expect(getBcmrIconCandidateUrls("https://127.0.0.1/x.png")).toEqual([]);

    // 3. NFT commitment 404 automatically falls back to category-level endpoint and streams via onEntry
    const requestedUrls: string[] = [];
    const streamedCategories: string[] = [];
    const mockFetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      requestedUrls.push(url);
      if (url.endsWith(`/tokens/${catNftFallback}/deadbeef/`)) {
        return new Response(JSON.stringify({ error: "commitment not found" }), { status: 404 });
      }
      if (url.endsWith(`/tokens/${catNftFallback}/`)) {
        return new Response(
          JSON.stringify({
            name: "Moria USD",
            token: { category: catNftFallback, symbol: "MUSD", decimals: "2" },
            uris: {
              icon: "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/m1.png",
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response("not found", { status: 404 });
    }) as typeof fetch;

    const updates = await resolveBcmrForUtxos(
      [
        {
          height: 980260,
          tx_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          tx_pos: 0,
          value: 1000,
          token_data: {
            amount: "12345",
            category: catNftFallback,
            nft: { capability: "none", commitment: "deadbeef" },
          },
        },
      ],
      "mainnet",
      {},
      {
        fetchImpl: mockFetch,
        onEntry: (cat) => streamedCategories.push(cat),
      }
    );

    expect(requestedUrls.some((u) => u.endsWith(`/tokens/${catNftFallback}/deadbeef/`))).toBe(true);
    expect(requestedUrls.some((u) => u.endsWith(`/tokens/${catNftFallback}/`))).toBe(true);
    expect(streamedCategories).toContain(catNftFallback);
    expect(updates[catNftFallback]?.status).toBe("resolved");
    expect(updates[catNftFallback]?.decimals).toBe(2);
    expect(updates[catNftFallback]?.iconUrl).toBe(
      "https://dweb.link/ipfs/bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/m1.png"
    );
    expect(formatTokenDisplay(12345n, updates[catNftFallback])).toMatchObject({
      formatted: "123.45",
      symbol: "MUSD",
      isResolved: true,
      decimals: 2,
    });
  });

  it("buildDepositWcRequest aggregates FT UTXOs per category, supports partial FT deposits with exact change, and preserves co-located NFTs/FTs", () => {
    const catA = TEST_CATEGORY;
    const catB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const walletLockHex = bytesToHex(decodeAddress(RECIPIENT_PLAIN, "bitcoincash").lockingScript);
    const vaultLockHex = TEST_CONTRACT_V2.lockingScriptHex;

    const walletUtxos = [
      {
        height: 980260,
        tx_hash: "1000000000000000000000000000000000000000000000000000000000000001",
        tx_pos: 0,
        value: 50_000,
      },
      // Two FT-only UTXOs of catA (600 + 400 = 1000)
      {
        height: 980260,
        tx_hash: "2000000000000000000000000000000000000000000000000000000000000002",
        tx_pos: 0,
        value: 1_000,
        token_data: { category: catA, amount: "600" },
      },
      {
        height: 980260,
        tx_hash: "2000000000000000000000000000000000000000000000000000000000000003",
        tx_pos: 1,
        value: 1_000,
        token_data: { category: catA, amount: "400" },
      },
      // One FT+NFT UTXO of catA (500 FT + empty-commitment immutable NFT) -> aggregate catA total = 1500
      {
        height: 980260,
        tx_hash: "2000000000000000000000000000000000000000000000000000000000000004",
        tx_pos: 0,
        value: 1_000,
        token_data: {
          category: catA,
          amount: "500",
          nft: { capability: "none" as const, commitment: "" },
        },
      },
      // One FT+NFT UTXO of catB (250 FT + mutable NFT)
      {
        height: 980260,
        tx_hash: "3000000000000000000000000000000000000000000000000000000000000005",
        tx_pos: 0,
        value: 1_000,
        token_data: {
          category: catB,
          amount: "250",
          nft: { capability: "mutable" as const, commitment: "cafe" },
        },
      },
    ];

    // Case 1: Partial FT deposit (750 of 1500 catA) prefers FT-only UTXOs (600 + 400 = 1000),
    // leaves the FT+NFT UTXO completely untouched, sends 750 consolidated to vault, and 250 change to wallet!
    const partial = buildDepositWcRequest({
      walletAddress: RECIPIENT_PLAIN,
      walletUtxos,
      vaultLockingScriptHex: vaultLockHex,
      vaultLabel: "Vault #1",
      bchDepositSat: 0n,
      selectedFungibleTokens: [{ category: catA, amount: 750n }],
      selectedNftUtxoKeys: [],
      prefix: "bitcoincash",
    });
    const txPartial = decodeTransactionBch(hexToBytes(partial.wcRequest.transaction));
    if (typeof txPartial === "string") throw new Error(txPartial);
    const partialVaultOuts = txPartial.outputs.filter(
      (o) => bytesToHex(o.lockingBytecode) === vaultLockHex
    );
    const partialWalletTokOuts = txPartial.outputs.filter(
      (o) => bytesToHex(o.lockingBytecode) === walletLockHex && o.token
    );
    expect(partialVaultOuts.length).toBe(1);
    expect(partialVaultOuts[0].token?.amount).toBe(750n);
    expect(partialVaultOuts[0].token?.nft).toBeUndefined();
    expect(partialWalletTokOuts.length).toBe(1);
    expect(partialWalletTokOuts[0].token?.amount).toBe(250n);
    expect(partialWalletTokOuts[0].token?.nft).toBeUndefined();

    // Case 2: Larger FT deposit (1200 of 1500 catA) MUST touch the FT+NFT UTXO (empty immutable NFT)
    // -> sends 1200 FT to vault, and returns BOTH the unselected empty immutable NFT (separate output!)
    // AND 300 FT change safely to wallet (no ambiguous FT+empty-immutable-NFT output)!
    const withTouchNft = buildDepositWcRequest({
      walletAddress: RECIPIENT_PLAIN,
      walletUtxos,
      vaultLockingScriptHex: vaultLockHex,
      vaultLabel: "Vault #1",
      bchDepositSat: 0n,
      selectedFungibleTokens: [{ category: catA, amount: 1200n }],
      selectedNftUtxoKeys: [],
      prefix: "bitcoincash",
    });
    const txTouch = decodeTransactionBch(hexToBytes(withTouchNft.wcRequest.transaction));
    if (typeof txTouch === "string") throw new Error(txTouch);
    const touchVaultOuts = txTouch.outputs.filter(
      (o) => bytesToHex(o.lockingBytecode) === vaultLockHex
    );
    const touchWalletTokOuts = txTouch.outputs.filter(
      (o) => bytesToHex(o.lockingBytecode) === walletLockHex && o.token
    );
    expect(touchVaultOuts.length).toBe(1);
    expect(touchVaultOuts[0].token?.amount).toBe(1200n);
    // Unselected empty-immutable NFT and remaining 300 FT return in separate clean wallet change outputs
    expect(touchWalletTokOuts.length).toBe(2);
    expect(
      touchWalletTokOuts.some(
        (o) => o.token?.nft?.capability === "none" && o.token.nft.commitment.length === 0 && o.token.amount === 0n
      )
    ).toBe(true);
    expect(touchWalletTokOuts.some((o) => !o.token?.nft && o.token?.amount === 300n)).toBe(true);

    // Case 3: Depositing only the catB NFT (without selecting catB FT) sends NFT-only to vault
    // and returns all 250 catB FT safely to wallet!
    const nftOnly = buildDepositWcRequest({
      walletAddress: RECIPIENT_PLAIN,
      walletUtxos,
      vaultLockingScriptHex: vaultLockHex,
      vaultLabel: "Vault #1",
      bchDepositSat: 0n,
      selectedFungibleTokens: [],
      selectedNftUtxoKeys: [
        "3000000000000000000000000000000000000000000000000000000000000005:0",
      ],
      prefix: "bitcoincash",
    });
    const txNft = decodeTransactionBch(hexToBytes(nftOnly.wcRequest.transaction));
    if (typeof txNft === "string") throw new Error(txNft);
    const nftVaultOuts = txNft.outputs.filter(
      (o) => bytesToHex(o.lockingBytecode) === vaultLockHex
    );
    const nftWalletTokOuts = txNft.outputs.filter(
      (o) => bytesToHex(o.lockingBytecode) === walletLockHex && o.token
    );
    expect(nftVaultOuts.length).toBe(1);
    expect(nftVaultOuts[0].token?.amount).toBe(0n);
    expect(nftVaultOuts[0].token?.nft?.capability).toBe("mutable");
    expect(bytesToHex(nftVaultOuts[0].token!.nft!.commitment)).toBe("cafe");
    expect(nftWalletTokOuts.length).toBe(1);
    expect(nftWalletTokOuts[0].token?.amount).toBe(250n);
    expect(nftWalletTokOuts[0].token?.nft).toBeUndefined();

    // Case 4: Requesting more FT than aggregate balance throws cleanly
    expect(() =>
      buildDepositWcRequest({
        walletAddress: RECIPIENT_PLAIN,
        walletUtxos,
        vaultLockingScriptHex: vaultLockHex,
        vaultLabel: "Vault #1",
        bchDepositSat: 0n,
        selectedFungibleTokens: [{ category: catA, amount: 1501n }],
        selectedNftUtxoKeys: [],
        prefix: "bitcoincash",
      })
    ).toThrow(/Insufficient fungible token balance/i);

    // Case 5: Legacy selectedTokenUtxoKeys ALSO consolidates same-category FT-only UTXOs into 1 vault output
    const legacyConsol = buildDepositWcRequest({
      walletAddress: RECIPIENT_PLAIN,
      walletUtxos,
      vaultLockingScriptHex: vaultLockHex,
      vaultLabel: "Vault #1",
      bchDepositSat: 0n,
      selectedTokenUtxoKeys: [
        "2000000000000000000000000000000000000000000000000000000000000002:0",
        "2000000000000000000000000000000000000000000000000000000000000003:1",
      ],
      prefix: "bitcoincash",
    });
    const txLegacy = decodeTransactionBch(hexToBytes(legacyConsol.wcRequest.transaction));
    if (typeof txLegacy === "string") throw new Error(txLegacy);
    const legacyVaultOuts = txLegacy.outputs.filter(
      (o) => bytesToHex(o.lockingBytecode) === vaultLockHex
    );
    expect(legacyVaultOuts.length).toBe(1);
    expect(legacyVaultOuts[0].token?.amount).toBe(1000n);

    // Case 6: Multi-token deposit with extra BCH splits sats evenly across ALL vault token outputs
    // (so every token UTXO is self-funded, never dumping all sats onto coin #0)
    const multiFunded = buildDepositWcRequest({
      walletAddress: RECIPIENT_PLAIN,
      walletUtxos,
      vaultLockingScriptHex: vaultLockHex,
      vaultLabel: "Vault #1",
      bchDepositSat: 39_001n,
      selectedFungibleTokens: [
        { category: catA, amount: 500n },
        { category: catB, amount: 100n },
      ],
      selectedNftUtxoKeys: [
        "3000000000000000000000000000000000000000000000000000000000000005:0",
      ],
      prefix: "bitcoincash",
    });
    const txMultiFunded = decodeTransactionBch(hexToBytes(multiFunded.wcRequest.transaction));
    if (typeof txMultiFunded === "string") throw new Error(txMultiFunded);
    const multiVaultOuts = txMultiFunded.outputs.filter(
      (o) => bytesToHex(o.lockingBytecode) === vaultLockHex
    );
    expect(multiVaultOuts.length).toBe(3);
    // Every output must receive its own ~13,000 sat share (+ its token dust), not 0 on coins #1 and #2
    for (const o of multiVaultOuts) {
      expect(o.valueSatoshis).toBeGreaterThanOrEqual(13_800n);
      expect(o.valueSatoshis).toBeLessThan(15_000n);
    }
    const minDustBaseline = buildDepositWcRequest({
      walletAddress: RECIPIENT_PLAIN,
      walletUtxos,
      vaultLockingScriptHex: vaultLockHex,
      vaultLabel: "Vault #1",
      bchDepositSat: 0n,
      selectedFungibleTokens: [
        { category: catA, amount: 500n },
        { category: catB, amount: 100n },
      ],
      selectedNftUtxoKeys: [
        "3000000000000000000000000000000000000000000000000000000000000005:0",
      ],
      prefix: "bitcoincash",
    });
    const txBaseline = decodeTransactionBch(hexToBytes(minDustBaseline.wcRequest.transaction));
    if (typeof txBaseline === "string") throw new Error(txBaseline);
    const baselineVaultOuts = txBaseline.outputs.filter(
      (o) => bytesToHex(o.lockingBytecode) === vaultLockHex
    );
    expect(multiVaultOuts[0].valueSatoshis - baselineVaultOuts[0].valueSatoshis).toBe(13_001n);
    expect(multiVaultOuts[1].valueSatoshis - baselineVaultOuts[1].valueSatoshis).toBe(13_000n);
    expect(multiVaultOuts[2].valueSatoshis - baselineVaultOuts[2].valueSatoshis).toBe(13_000n);
  });

  it("sweeps multiple CashToken categories & NFTs atomically with zero change (including minting & empty-immutable introspection safety) and verifies on @bitauth/libauth BCH_2026_05 VM", () => {
    const rootSeed64 = deriveBip39Seed64FromMnemonic(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
      "multi-token-sweep"
    );
    const vault = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "hybrid-escape",
      customLegs: [{ kind: "secp256k1" }, { kind: "lms-m32-h5" }, { kind: "lms-m32-h5" }],
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    const catA = TEST_CATEGORY;
    const catB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const catC = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    const mkUtxo = (
      txid: string,
      vout: number,
      valueSat: bigint,
      token?: {
        category: string;
        amount: string;
        nft?: { capability: "none" | "mutable" | "minting"; commitment: string };
      }
    ) => ({
      vaultId: vault.record.id,
      txid,
      vout,
      valueSat,
      lockingScriptHex: vault.record.lockingScriptHex,
      redeemScriptHex: vault.record.redeemScriptHex,
      pubkey32Hex: vault.record.pubkey32Hex,
      version: vault.record.version,
      spec: vault.record.spec,
      legSecrets: vault.legSecrets,
      usesCsCds: vault.record.usesCsCds,
      expectedScriptSigBytes: vault.record.expectedScriptSigBytes,
      fallbackScriptSigBytes: vault.record.fallbackScriptSigBytes,
      hybridBranch: "migration-escape" as const,
      lmsStartQByLeg: { 2: 0 },
      token,
    });

    // Sweep 6 UTXOs across 3 categories (catA 2x FT consolidated, catB minting NFT + FT, catC empty-immutable NFT + FT)
    // using Migration Escape (pure LMS PQ_2, 0 SigChecks, strict CashTokens introspection checks!)
    const signed = buildAndSignVaultSpend({
      utxos: [
        mkUtxo("1111111111111111111111111111111111111111111111111111111111111101", 0, 100_000n),
        mkUtxo("1111111111111111111111111111111111111111111111111111111111111102", 0, 1_000n, {
          category: catA,
          amount: "600",
        }),
        mkUtxo("1111111111111111111111111111111111111111111111111111111111111103", 0, 1_000n, {
          category: catA,
          amount: "400",
        }),
        mkUtxo("1111111111111111111111111111111111111111111111111111111111111104", 0, 1_000n, {
          category: catB,
          amount: "0",
          nft: { capability: "minting", commitment: "" },
        }),
        mkUtxo("1111111111111111111111111111111111111111111111111111111111111105", 0, 1_000n, {
          category: catB,
          amount: "2500",
        }),
        mkUtxo("1111111111111111111111111111111111111111111111111111111111111106", 0, 1_000n, {
          category: catC,
          amount: "900",
          nft: { capability: "none", commitment: "" },
        }),
      ],
      recipientAddress: RECIPIENT_TOKEN,
      bchAmountSat: 0n,
      sendMaxBch: true,
      sweepAllTokens: true,
      changeLockingScriptHex: vault.record.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      prefix: "bitcoincash",
    });

    expect(signed.libauthVerification.standardValid).toBe(true);
    expect(signed.libauthVerification.consensusValid).toBe(true);
    expect(signed.changeSat).toBe("0");
    expect(signed.outputs.every((o) => !o.isChange)).toBe(true);
    // 4 clean outputs to recipient:
    //  1) catA FT=1000 (consolidated from 600+400)
    //  2) catB minting NFT + FT=2500 (paired so 0 FT-only output for minting category!)
    //  3) catC empty-immutable NFT (amount=0, split cleanly from FT)
    //  4) catC FT=900
    expect(signed.outputs.length).toBe(4);
    expect(
      signed.outputs.some((o) => o.token?.category === catA && o.token.amount === "1000" && !o.token.nft)
    ).toBe(true);
    expect(
      signed.outputs.some(
        (o) =>
          o.token?.category === catB &&
          o.token.amount === "2500" &&
          o.token.nft?.capability === "minting"
      )
    ).toBe(true);
    expect(
      signed.outputs.some(
        (o) =>
          o.token?.category === catC &&
          o.token.amount === "0" &&
          o.token.nft?.capability === "none" &&
          o.token.nft.commitment === ""
      )
    ).toBe(true);
    expect(
      signed.outputs.some((o) => o.token?.category === catC && o.token.amount === "900" && !o.token.nft)
    ).toBe(true);
  }, 60_000);

  it("plans, pre-signs, and VM-verifies >100 KB multi-TX rapid-burst sweeps (disjoint parallel, chained fee-relay, and stateful LMS monotonic leaves)", () => {
    const rootSeed64 = deriveBip39Seed64FromMnemonic(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
      "rapid-burst-100kb"
    );

    // 1. Disjoint parallel rapid burst (>100 KB across 12 FN-DSA-512 UTXOs with distributed BCH + tokens)
    const fndsaVault = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "fndsa-pure",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    const catA = TEST_CATEGORY;
    const catB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    const mkFndsaUtxo = (idx: number, valueSat: bigint, token?: { category: string; amount: string }) => ({
      vaultId: fndsaVault.record.id,
      txid: `${(idx + 1).toString(16).padStart(2, "0")}${"ab".repeat(31)}`,
      vout: idx % 3,
      valueSat,
      lockingScriptHex: fndsaVault.record.lockingScriptHex,
      redeemScriptHex: fndsaVault.record.redeemScriptHex,
      pubkey32Hex: fndsaVault.record.pubkey32Hex,
      version: fndsaVault.record.version,
      spec: fndsaVault.record.spec,
      legSecrets: fndsaVault.legSecrets,
      usesCsCds: fndsaVault.record.usesCsCds,
      expectedScriptSigBytes: fndsaVault.record.expectedScriptSigBytes,
      token,
    });

    const disjointUtxos = Array.from({ length: 12 }, (_, i) =>
      mkFndsaUtxo(i, 30_000n, i < 6 ? { category: catA, amount: "100" } : { category: catB, amount: "50" })
    );
    const disjointBatch = buildAndSignVaultSweepBatch({
      utxos: disjointUtxos,
      recipientAddress: RECIPIENT_TOKEN,
      changeLockingScriptHex: fndsaVault.record.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      opReturnText: "rapid-burst-disjoint",
      prefix: "bitcoincash",
    });

    expect(disjointBatch.mode).toBe("disjoint-parallel");
    expect(disjointBatch.transactions.length).toBe(2);
    expect(disjointBatch.totalInputCount).toBe(12);
    let disjointCatATotal = 0n;
    let disjointCatBTotal = 0n;
    for (const tx of disjointBatch.transactions) {
      expect(tx.sizeBytes).toBeLessThanOrEqual(100_000);
      expect(tx.libauthVerification.standardValid).toBe(true);
      expect(tx.libauthVerification.consensusValid).toBe(true);
      expect(tx.changeSat).toBe("0");
      for (const o of tx.outputs) {
        if (o.token?.category === catA) disjointCatATotal += BigInt(o.token.amount);
        if (o.token?.category === catB) disjointCatBTotal += BigInt(o.token.amount);
      }
    }
    expect(disjointCatATotal).toBe(600n);
    expect(disjointCatBTotal).toBe(300n);
    expect(BigInt(disjointBatch.totalRecipientSat) + BigInt(disjointBatch.totalFeeSat)).toBe(
      12n * 30_000n
    );

    // 2. Chained fee-relay rapid burst (>100 KB: 1 big BCH UTXO + 11 dust 1,000 sat token UTXOs)
    const chainedUtxos = [
      mkFndsaUtxo(0, 500_000n),
      ...Array.from({ length: 11 }, (_, i) =>
        mkFndsaUtxo(i + 1, 1_000n, {
          category: i % 2 === 0 ? catA : catB,
          amount: "200",
        })
      ),
    ];
    const chainedBatch = buildAndSignVaultSweepBatch({
      utxos: chainedUtxos,
      recipientAddress: RECIPIENT_TOKEN,
      changeLockingScriptHex: fndsaVault.record.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      prefix: "bitcoincash",
    });

    expect(chainedBatch.mode).toBe("chained-sequential");
    expect(chainedBatch.transactions.length).toBe(2);
    expect(chainedBatch.totalInputCount).toBe(13); // 12 vault UTXOs + 1 pre-signed fee-relay input
    const [tx1, tx2] = chainedBatch.transactions;
    expect(tx1.sizeBytes).toBeLessThanOrEqual(100_000);
    expect(tx2.sizeBytes).toBeLessThanOrEqual(100_000);
    expect(tx1.libauthVerification.standardValid).toBe(true);
    expect(tx1.libauthVerification.consensusValid).toBe(true);
    expect(tx2.libauthVerification.standardValid).toBe(true);
    expect(tx2.libauthVerification.consensusValid).toBe(true);
    // TX #2 input #0 spends TX #1's exact fee-relay outpoint, and TX #2 leaves 0 change at vault!
    expect(tx1.feeRelayOutputIndex).toBeDefined();
    expect(tx2.inputs[0].txid).toBe(tx1.txid);
    expect(tx2.inputs[0].vout).toBe(tx1.feeRelayOutputIndex);
    expect(tx2.changeSat).toBe("0");
    // Exact satoshi conservation across the entire chain: sum(original inputs) === totalRecipientSat + totalFeeSat
    expect(BigInt(chainedBatch.totalRecipientSat) + BigInt(chainedBatch.totalFeeSat)).toBe(
      500_000n + 11_000n
    );

    // 3. Stateful LMS monotonic leaf allocation across >100 KB multi-TX batch (composite 3x LMS-256, 14 inputs > 100 KB)
    const lms3Vault = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "composite",
      customLegs: [{ kind: "lms-m32-h5" }, { kind: "lms-m32-h5" }, { kind: "lms-m32-h5" }],
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    const lmsBatchUtxos = Array.from({ length: 14 }, (_, i) => ({
      vaultId: lms3Vault.record.id,
      txid: `${(i + 1).toString(16).padStart(2, "0")}${"cd".repeat(31)}`,
      vout: 0,
      valueSat: 40_000n,
      lockingScriptHex: lms3Vault.record.lockingScriptHex,
      redeemScriptHex: lms3Vault.record.redeemScriptHex,
      pubkey32Hex: lms3Vault.record.pubkey32Hex,
      version: lms3Vault.record.version,
      spec: lms3Vault.record.spec,
      legSecrets: lms3Vault.legSecrets,
      usesCsCds: lms3Vault.record.usesCsCds,
      expectedScriptSigBytes: lms3Vault.record.expectedScriptSigBytes,
      lmsStartQByLeg: { 0: 2, 1: 2, 2: 2 },
    }));
    const lmsBatch = buildAndSignVaultSweepBatch({
      utxos: lmsBatchUtxos,
      recipientAddress: RECIPIENT_PLAIN,
      changeLockingScriptHex: lms3Vault.record.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      prefix: "bitcoincash",
    });
    expect(lmsBatch.transactions.length).toBe(2);
    for (const tx of lmsBatch.transactions) {
      expect(tx.sizeBytes).toBeLessThanOrEqual(100_000);
      expect(tx.libauthVerification.standardValid).toBe(true);
    }
    // Every LMS leg used strictly unique, contiguous leaf indices q=2..15 across both batches (zero reuse!)
    for (const legIdx of [0, 1, 2]) {
      const qs = lmsBatch.usedLmsLeaves
        .filter((l) => l.legIndex === legIdx)
        .map((l) => l.usedQ)
        .sort((a, b) => a - b);
      expect(qs).toEqual([2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
    }

    // 4. Hybrid SLH-DSA planner splits 12 UTXOs cleanly into 2 standard <100 KB batches
    const slhHybrid = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "hybrid",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    const slhPlan = planVaultSweepBatches({
      utxos: Array.from({ length: 12 }, (_, i) => ({
        vaultId: slhHybrid.record.id,
        txid: `${(i + 1).toString(16).padStart(2, "0")}${"ef".repeat(31)}`,
        vout: 0,
        valueSat: 25_000n,
        lockingScriptHex: slhHybrid.record.lockingScriptHex,
        redeemScriptHex: slhHybrid.record.redeemScriptHex,
        pubkey32Hex: slhHybrid.record.pubkey32Hex,
        version: slhHybrid.record.version,
        expectedScriptSigBytes: slhHybrid.record.expectedScriptSigBytes,
      })),
      recipientAddress: RECIPIENT_PLAIN,
      changeLockingScriptHex: slhHybrid.record.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      prefix: "bitcoincash",
    });
    expect(slhPlan.mode).toBe("disjoint-parallel");
    expect(slhPlan.batches.length).toBe(2);
    expect(slhPlan.estimatedBatchBytes.every((b) => b <= 98_500)).toBe(true);
  }, 60_000);

  it("decodes exact non-reversed input TXIDs in decodeRawTransactionPreview, preserves minting baton in multi-NFT withdrawals, sizes 128B NFT deposits accurately, and parses Legacy Base58 payment URIs", () => {
    const rootSeed64 = deriveBip39Seed64FromMnemonic(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      "regression-h2-h3-l2-l3"
    );
    const lmsVault = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "lms-pure",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });

    // [H-2] Asymmetric input TXID MUST NOT be byte-reversed by decodeRawTransactionPreview
    const realInputTxid0 = "0123456789abcdef00112233445566778899aabbccddeeff1020304050607080";
    const realInputTxid1 = "fedcba9876543210ffeeddccbbaa998877665544332211008070605040302010";

    // [H-3] Custom multi-NFT withdrawal: NFT #1 is minting baton ("aa"), NFT #2 is immutable ("bb").
    // Selecting NFT #2 ("bb") must send "bb" to recipient and keep the minting baton intact in vault change!
    const multiNftSigned = buildAndSignVaultSpend({
      utxos: [
        {
          vaultId: lmsVault.record.id,
          txid: realInputTxid0,
          vout: 0,
          valueSat: 20_000n,
          lockingScriptHex: lmsVault.record.lockingScriptHex,
          redeemScriptHex: lmsVault.record.redeemScriptHex,
          pubkey32Hex: lmsVault.record.pubkey32Hex,
          version: lmsVault.record.version,
          spec: lmsVault.record.spec,
          legSecrets: lmsVault.legSecrets,
          usesCsCds: lmsVault.record.usesCsCds,
          expectedScriptSigBytes: lmsVault.record.expectedScriptSigBytes,
          lmsStartQByLeg: { 0: 0 },
          token: {
            category: TEST_CATEGORY,
            amount: "0",
            nft: { capability: "minting", commitment: "aa" },
          },
        },
        {
          vaultId: lmsVault.record.id,
          txid: realInputTxid1,
          vout: 2,
          valueSat: 20_000n,
          lockingScriptHex: lmsVault.record.lockingScriptHex,
          redeemScriptHex: lmsVault.record.redeemScriptHex,
          pubkey32Hex: lmsVault.record.pubkey32Hex,
          version: lmsVault.record.version,
          spec: lmsVault.record.spec,
          legSecrets: lmsVault.legSecrets,
          usesCsCds: lmsVault.record.usesCsCds,
          expectedScriptSigBytes: lmsVault.record.expectedScriptSigBytes,
          lmsStartQByLeg: { 0: 0 },
          token: {
            category: TEST_CATEGORY,
            amount: "0",
            nft: { capability: "none", commitment: "bb" },
          },
        },
      ],
      recipientAddress: RECIPIENT_TOKEN,
      bchAmountSat: 0n,
      sendMaxBch: false,
      sendMinimalTokenSats: true,
      changeLockingScriptHex: lmsVault.record.lockingScriptHex,
      feeRateSatPerByte: 1.15,
      tokenTransfer: {
        category: TEST_CATEGORY,
        ftAmount: 0n,
        sendNft: true,
        nftCapability: "none",
        nftCommitmentHex: "BB",
      },
      prefix: "bitcoincash",
    });

    expect(multiNftSigned.libauthVerification.standardValid).toBe(true);
    expect(multiNftSigned.libauthVerification.consensusValid).toBe(true);
    expect(multiNftSigned.outputs.length).toBe(2);
    expect(multiNftSigned.outputs[0].isChange).toBe(false);
    expect(multiNftSigned.outputs[0].token?.nft).toEqual({
      capability: "none",
      commitment: "bb",
    });
    expect(multiNftSigned.outputs[1].isChange).toBe(true);
    expect(multiNftSigned.outputs[1].token?.nft).toEqual({
      capability: "minting",
      commitment: "aa",
    });

    // Requesting a non-existent immutable NFT commitment MUST throw instead of shifting another NFT
    expect(() =>
      buildAndSignVaultSpend({
        utxos: [
          {
            vaultId: lmsVault.record.id,
            txid: realInputTxid0,
            vout: 0,
            valueSat: 20_000n,
            lockingScriptHex: lmsVault.record.lockingScriptHex,
            redeemScriptHex: lmsVault.record.redeemScriptHex,
            pubkey32Hex: lmsVault.record.pubkey32Hex,
            version: lmsVault.record.version,
            spec: lmsVault.record.spec,
            legSecrets: lmsVault.legSecrets,
            usesCsCds: lmsVault.record.usesCsCds,
            expectedScriptSigBytes: lmsVault.record.expectedScriptSigBytes,
            lmsStartQByLeg: { 0: 0 },
            token: {
              category: TEST_CATEGORY,
              amount: "0",
              nft: { capability: "minting", commitment: "aa" },
            },
          },
        ],
        recipientAddress: RECIPIENT_TOKEN,
        bchAmountSat: 0n,
        sendMaxBch: false,
        sendMinimalTokenSats: true,
        changeLockingScriptHex: lmsVault.record.lockingScriptHex,
        feeRateSatPerByte: 1.15,
        tokenTransfer: {
          category: TEST_CATEGORY,
          ftAmount: 0n,
          sendNft: true,
          nftCapability: "none",
          nftCommitmentHex: "cc",
        },
        prefix: "bitcoincash",
      })
    ).toThrow(/No matching NFT/);

    // Verify [H-2] exact non-reversed input TXIDs via decodeRawTransactionPreview
    const decodedPreview = decodeRawTransactionPreview(multiNftSigned.rawHex, "bitcoincash");
    expect(decodedPreview.preview.txid).toBe(multiNftSigned.txid);
    expect(decodedPreview.preview.inputs).toHaveLength(2);
    expect(decodedPreview.preview.inputs[0].txid).toBe(realInputTxid0);
    expect(decodedPreview.preview.inputs[0].vout).toBe(0);
    expect(decodedPreview.preview.inputs[1].txid).toBe(realInputTxid1);
    expect(decodedPreview.preview.inputs[1].vout).toBe(2);

    // [L-2] Exact 128B May 2026 CashTokens NFT output byte sizing in buildDepositWcRequest
    const comm128Hex = "ab".repeat(128);
    const nftWalletUtxos = [
      {
        height: 980260,
        tx_hash: "aa".repeat(32),
        tx_pos: 0,
        value: 50_000,
      },
      ...Array.from({ length: 4 }, (_, idx) => ({
        height: 980260,
        tx_hash: `${(idx + 1).toString(16).padStart(2, "0")}${"cd".repeat(31)}`,
        tx_pos: idx,
        value: 1_200,
        token_data: {
          amount: "500000",
          category: TEST_CATEGORY,
          nft: { capability: "mutable" as const, commitment: comm128Hex },
        },
      })),
    ];
    const dep128 = buildDepositWcRequest({
      walletAddress: RECIPIENT_PLAIN,
      walletUtxos: nftWalletUtxos,
      vaultLockingScriptHex: TEST_CONTRACT_V2.lockingScriptHex,
      vaultLabel: "PQ Vault 128B",
      bchDepositSat: 0n,
      selectedTokenUtxoKeys: nftWalletUtxos.slice(1).map((u) => `${u.tx_hash}:${u.tx_pos}`),
      feeRateSatPerByte: 1.0,
      prefix: "bitcoincash",
    });
    const dep128Decoded = decodeTransactionBch(hexToBytes(dep128.wcRequest.transaction));
    if (typeof dep128Decoded === "string") throw new Error(dep128Decoded);
    const dep128SignedWireEst =
      hexToBytes(dep128.wcRequest.transaction).length + dep128Decoded.inputs.length * 107;
    const dep128TotalIn = dep128.wcRequest.sourceOutputs.reduce((s, o) => s + o.valueSatoshis, 0n);
    const dep128TotalOut = dep128Decoded.outputs.reduce((s, o) => s + o.valueSatoshis, 0n);
    const dep128Fee = dep128TotalIn - dep128TotalOut;
    expect(dep128Fee).toBeGreaterThanOrEqual(BigInt(dep128SignedWireEst));

    // [L-3] parseBchPaymentUri parses legacy Base58 URIs (bitcoincash:3..., bitcoincash:1..., bchtest:2...)
    const hash20 = hexToBytes("11223344556677889900aabbccddeeff00112233");
    const legacyMainnetP2sh = encodeLegacyP2sh20Address("bitcoincash", hash20);
    const expectedMainnetCashAddr = encodeCashAddr("bitcoincash", "p2sh", hash20);
    expect(legacyMainnetP2sh.startsWith("3")).toBe(true);

    const parsedLegacy3 = parseBchPaymentUri(
      `bitcoincash:${legacyMainnetP2sh}?amount=0.05&message=Legacy%20P2SH`,
      "bitcoincash"
    );
    expect(parsedLegacy3).toEqual({
      address: expectedMainnetCashAddr,
      amountBch: "0.05",
      message: "Legacy P2SH",
    });

    // Also works without query params and for testnet 2... P2SH URI
    expect(parseBchPaymentUri(`bitcoincash:${legacyMainnetP2sh}`, "bitcoincash")).toEqual({
      address: expectedMainnetCashAddr,
    });
    const legacyChipnetP2sh = encodeLegacyP2sh20Address("bchtest", hash20);
    expect(legacyChipnetP2sh.startsWith("2")).toBe(true);
    expect(
      parseBchPaymentUri(`bchtest:${legacyChipnetP2sh}?amount=0.01`, "bchtest")
    ).toEqual({
      address: encodeCashAddr("bchtest", "p2sh", hash20),
      amountBch: "0.01",
    });

    // Cross-network legacy URI MUST be rejected
    expect(() =>
      parseBchPaymentUri(`bitcoincash:${legacyMainnetP2sh}?amount=0.05`, "bchtest")
    ).toThrow(/mismatch/i);
    expect(() =>
      parseBchPaymentUri(`bchtest:${legacyMainnetP2sh}?amount=0.05`, "bchtest")
    ).toThrow(/not valid/i);
  });
});
