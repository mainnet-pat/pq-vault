import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { parseBchPaymentUri } from "../bch/cashaddr";
import {
  BCH_NETWORKS,
  explorerAddressUrl,
  explorerTxUrl,
} from "../network/config";
import {
  LATTICE_SAFETY_WARNING,
  type SignedVaultTxBatchPackageV1,
  type SignedVaultTxPackageV1,
  type UnsignedVaultSpendPackageV1,
  VAULT_PROFILE_META,
  decodeRawTransactionPreview,
  decodeSignedBatchOrSinglePreview,
  formatCanonicalCompositePolicy,
  legKindUsesLattice,
  parseCanonicalCompositePolicy,
  parseUnsignedSpendPackage,
  profileUsesLattice,
  specUsesLattice,
} from "../vault/public";
import {
  decryptVaultBundle,
  deriveBip39Seed64FromMnemonic,
  deriveDeterministicVault,
  encryptVaultBundle,
} from "../vault/derivation";
import { buildAndSignVaultSpend, estimateVaultWithdrawalFeeSat } from "../vault/transactions";
import {
  createInitialVaultSessionState,
  vaultSessionReducer,
} from "../vault/session-state";
import { DonateFooterLine } from "@/components/DonateModal";
import { VaultHeaderCard } from "@/components/VaultHeaderCard";
import { VaultSchemePicker } from "@/components/VaultSchemePicker";
import { ActivityTab } from "@/components/ActivityTab";
import { DepositTab } from "@/components/DepositTab";
import { WithdrawTab } from "@/components/WithdrawTab";
import { VaultUnlockPanel } from "@/components/VaultUnlockPanel";
import { DocsPageClient } from "@/components/DocsPageClient";
import FormalVerificationPage from "@/app/docs/formal-verification/page";
import { WalletProvider } from "@/contexts/WalletContext";
import NotFound from "@/app/not-found";

const TEST_MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

describe("Wallet UX, Air-Gapped Signing, Multi-Vault Bundle & UI SSR Suite", () => {
  it("parses valid BIP-21 payment URIs and rejects cross-network prefixes", () => {
    const mainnetUri =
      "bitcoincash:qqpy9ymk7hlhzna5m4guzpt0tcq5z8kn5cuuasaka0?amount=0.125&message=PQVault%20Donation&label=PQVault";
    const parsed = parseBchPaymentUri(mainnetUri, "bitcoincash");
    expect(parsed).toEqual({
      address: "bitcoincash:qqpy9ymk7hlhzna5m4guzpt0tcq5z8kn5cuuasaka0",
      amountBch: "0.125",
      message: "PQVault Donation",
      label: "PQVault",
    });

    // Plain address without query string returns null so caller uses normal decodeAddress
    expect(
      parseBchPaymentUri("bitcoincash:qqpy9ymk7hlhzna5m4guzpt0tcq5z8kn5cuuasaka0", "bitcoincash")
    ).toBeNull();

    // Cross-network URI must throw
    expect(() => parseBchPaymentUri(mainnetUri, "bchtest")).toThrow(/mismatch/i);
  });

  it("round-trips canonical composite policy descriptors and rejects malformed specs", () => {
    const legs = ["secp256k1", "lms-m32-h5", "fndsa-512"] as const;
    const desc = formatCanonicalCompositePolicy(legs);
    expect(desc).toBe("and(secp256k1,lms-m32-h5,fndsa-512)");
    expect(parseCanonicalCompositePolicy(`  ${desc.toUpperCase()}  `)).toEqual([...legs]);

    expect(() => parseCanonicalCompositePolicy("or(secp256k1,lms-m32-h5)")).toThrow(/Invalid/);
    expect(() => parseCanonicalCompositePolicy("and(secp256k1)")).toThrow(/2 to 8/);
    expect(() => parseCanonicalCompositePolicy("and(secp256k1,dilithium)")).toThrow(/Unknown leg/);
  });

  it("signs multi-recipient spend on BCH_2026_05 VM and round-trips air-gapped spend & raw tx preview", () => {
    const rootSeed64 = deriveBip39Seed64FromMnemonic(TEST_MNEMONIC, "");
    const vault = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "chipnet",
      version: "lms-hybrid",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    const dest1 = deriveDeterministicVault({
      rootSeed64,
      index: 1,
      network: "chipnet",
      version: "lms-hybrid",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    const dest2 = deriveDeterministicVault({
      rootSeed64,
      index: 2,
      network: "chipnet",
      version: "lms-hybrid",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });

    const unsignedPkg: UnsignedVaultSpendPackageV1 = {
      format: "pqvault-unsigned-spend-v1",
      createdAt: new Date().toISOString(),
      network: "chipnet",
      vault: {
        id: vault.record.id,
        label: vault.record.label,
        version: vault.record.version,
        pubkey32Hex: vault.record.pubkey32Hex,
        cashAddr: vault.record.cashAddr,
        tokenCashAddr: vault.record.tokenCashAddr,
        lockingScriptHex: vault.record.lockingScriptHex,
        redeemScriptHex: vault.record.redeemScriptHex,
      },
      utxos: [
        {
          vaultId: vault.record.id,
          txid: "11".repeat(32),
          vout: 0,
          valueSat: "250000",
          lockingScriptHex: vault.record.lockingScriptHex,
          redeemScriptHex: vault.record.redeemScriptHex,
          pubkey32Hex: vault.record.pubkey32Hex,
          version: vault.record.version,
          lmsStartQByLeg: { 1: 0 },
        },
      ],
      recipientAddress: dest1.record.cashAddr,
      bchAmountSat: "60000",
      sendMaxBch: false,
      extraRecipients: [{ address: dest2.record.cashAddr, amountSat: "40000" }],
      changeLockingScriptHex: vault.record.lockingScriptHex,
      feeRateSatPerByte: 1.2,
      opReturnText: "PQVault air-gapped multi-recipient",
    };

    const validatedPkg = parseUnsignedSpendPackage(JSON.stringify(unsignedPkg));
    expect(validatedPkg.extraRecipients?.length).toBe(1);

    // Tampered fee rate exceeding 50 sat/B safety cap must be rejected
    expect(() =>
      parseUnsignedSpendPackage(JSON.stringify({ ...unsignedPkg, feeRateSatPerByte: 99 }))
    ).toThrow(/feeRateSatPerByte/);

    // Valid and invalid hybridBranch values on offline spend UTXOs
    const escPkg = parseUnsignedSpendPackage(
      JSON.stringify({
        ...unsignedPkg,
        utxos: [{ ...unsignedPkg.utxos[0], hybridBranch: "migration-escape" }],
      })
    );
    expect(escPkg.utxos[0].hybridBranch).toBe("migration-escape");
    expect(() =>
      parseUnsignedSpendPackage(
        JSON.stringify({
          ...unsignedPkg,
          utxos: [{ ...unsignedPkg.utxos[0], hybridBranch: "invalid-branch" }],
        })
      )
    ).toThrow(/Invalid hybridBranch/);

    // Sign the validated multi-recipient spend and verify inside libauth BCH_2026_05 VM
    const signed = buildAndSignVaultSpend({
      utxos: validatedPkg.utxos.map((u) => ({
        vaultId: u.vaultId,
        txid: u.txid,
        vout: u.vout,
        valueSat: BigInt(u.valueSat),
        lockingScriptHex: u.lockingScriptHex,
        redeemScriptHex: u.redeemScriptHex,
        pubkey32Hex: u.pubkey32Hex,
        version: u.version,
        spec: vault.record.spec,
        legSecrets: vault.legSecrets,
        usesCsCds: vault.record.usesCsCds,
        expectedScriptSigBytes: vault.record.expectedScriptSigBytes,
        lmsStartQByLeg: u.lmsStartQByLeg,
      })),
      recipientAddress: validatedPkg.recipientAddress,
      bchAmountSat: BigInt(validatedPkg.bchAmountSat),
      sendMaxBch: validatedPkg.sendMaxBch,
      extraRecipients: validatedPkg.extraRecipients?.map((er) => ({
        address: er.address,
        amountSat: BigInt(er.amountSat),
      })),
      changeLockingScriptHex: validatedPkg.changeLockingScriptHex,
      feeRateSatPerByte: validatedPkg.feeRateSatPerByte,
      opReturnText: validatedPkg.opReturnText,
      prefix: "bchtest",
    });

    expect(signed.libauthVerification.standardValid).toBe(true);
    expect(signed.recipientSat).toBe("100000"); // 60k + 40k
    expect(signed.outputs.filter((o) => !o.isChange && !o.isOpReturn)).toHaveLength(2);
    expect(signed.outputs.filter((o) => o.isChange)).toHaveLength(1);
    expect(signed.outputs.filter((o) => o.isOpReturn)).toHaveLength(1);

    // Decode signed JSON package via offline preview decoder
    const signedPkg: SignedVaultTxPackageV1 = {
      format: "pqvault-signed-tx-v1",
      createdAt: new Date().toISOString(),
      network: "chipnet",
      txid: signed.txid,
      rawHex: signed.rawHex,
      sizeBytes: signed.sizeBytes,
      feeSat: signed.feeSat,
    };
    const decoded = decodeRawTransactionPreview(JSON.stringify(signedPkg), "bchtest");
    expect(decoded.packageNetwork).toBe("chipnet");
    expect(decoded.preview.txid).toBe(signed.txid);
    expect(decoded.preview.outputs).toHaveLength(4);
    expect(decoded.preview.outputs[0].address).toBe(dest1.record.cashAddr);
    expect(decoded.preview.outputs[0].valueSat).toBe("60000");
    expect(decoded.preview.outputs[1].address).toBe(dest2.record.cashAddr);
    expect(decoded.preview.outputs[1].valueSat).toBe("40000");
    expect(decoded.preview.outputs[3].opReturnText).toBe("PQVault air-gapped multi-recipient");

    // Validate sweepAllTokens on UnsignedVaultSpendPackageV1 and pqvault-signed-batch-v1 decoding
    const sweepUnsigned = parseUnsignedSpendPackage(
      JSON.stringify({ ...unsignedPkg, sendMaxBch: true, sweepAllTokens: true })
    );
    expect(sweepUnsigned.sweepAllTokens).toBe(true);

    const batchPkg: SignedVaultTxBatchPackageV1 = {
      format: "pqvault-signed-batch-v1",
      createdAt: new Date().toISOString(),
      network: "chipnet",
      mode: "disjoint-parallel",
      transactions: [signedPkg, signedPkg],
    };
    const decodedBatch = decodeSignedBatchOrSinglePreview(JSON.stringify(batchPkg), "bchtest");
    expect(decodedBatch.isBatch).toBe(true);
    expect(decodedBatch.mode).toBe("disjoint-parallel");
    expect(decodedBatch.packageNetwork).toBe("chipnet");
    expect(decodedBatch.items).toHaveLength(2);
    expect(decodedBatch.items[0].preview.txid).toBe(signed.txid);

    // Tampered TXID in batch JSON must be rejected
    const tamperedBatch: SignedVaultTxBatchPackageV1 = {
      ...batchPkg,
      transactions: [{ ...signedPkg, txid: "00".repeat(32) }],
    };
    expect(() =>
      decodeSignedBatchOrSinglePreview(JSON.stringify(tamperedBatch), "bchtest")
    ).toThrow(/TXID mismatch/i);
  });

  it("encrypts, decrypts, and tamper-checks multi-vault AES-256-GCM bundles with LMS floors", async () => {
    const rootSeed64 = deriveBip39Seed64FromMnemonic(TEST_MNEMONIC, "");
    const vHybrid = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "chipnet",
      version: "hybrid",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    const vShrincs = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "chipnet",
      version: "shrincs-dual",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });
    const vLattice = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "chipnet",
      version: "fndsa-hybrid",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });

    const vHybridEsc = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "chipnet",
      version: "hybrid-escape",
      customLegs: [{ kind: "secp256k1" }, { kind: "slhdsa-128s" }, { kind: "slhdsa-128s" }],
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    });

    const bundle = await encryptVaultBundle({
      network: "chipnet",
      entries: [
        { record: vHybrid.record, legSecrets: vHybrid.legSecrets },
        {
          record: vShrincs.record,
          legSecrets: vShrincs.legSecrets,
          lmsMinNextQByLeg: { 1: 7 },
        },
        { record: vLattice.record, legSecrets: vLattice.legSecrets },
        { record: vHybridEsc.record, legSecrets: vHybridEsc.legSecrets },
      ],
      backupPassphrase: "quantum-safe-bundle-passphrase-2026",
    });

    expect(bundle.format).toBe("pqvault-encrypted-bundle-v1");
    expect(bundle.kdf.name).toBe("PBKDF2");
    expect(bundle.vaultCount).toBe(4);
    expect(bundle.vaults[1].hasLmsState).toBe(true);

    const restored = await decryptVaultBundle(bundle, "quantum-safe-bundle-passphrase-2026");
    expect(restored).toHaveLength(4);
    expect(restored[0].pubkey32Hex).toBe(vHybrid.record.pubkey32Hex);
    expect(restored[0].legSecrets).toHaveLength(3);
    expect(restored[1].lmsMinNextQByLeg).toEqual({ 1: 7 });
    expect(restored[2].version).toBe("fndsa-hybrid");
    expect(restored[3].version).toBe("hybrid-escape");
    expect(restored[3].legSecrets).toHaveLength(3);

    // Wrong passphrase fails
    await expect(decryptVaultBundle(bundle, "wrong-passphrase-1234")).rejects.toThrow(
      /Wrong backup passphrase/
    );

    // Tampered manifest CashAddr fails AAD authentication
    const tampered = structuredClone(bundle);
    tampered.vaults[0].cashAddr = vLattice.record.cashAddr;
    await expect(
      decryptVaultBundle(tampered, "quantum-safe-bundle-passphrase-2026")
    ).rejects.toThrow(/tampered/i);
  });

  it("handles LOCK_SECRETS, RENAME_VAULT, and REMOVE_VAULT transitions cleanly", () => {
    const rootSeed64 = deriveBip39Seed64FromMnemonic(TEST_MNEMONIC, "");
    const v0 = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "hybrid",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    }).record;
    const v1 = deriveDeterministicVault({
      rootSeed64,
      index: 1,
      network: "mainnet",
      version: "fndsa-hybrid",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    }).record;

    let st = createInitialVaultSessionState("mainnet");
    st = vaultSessionReducer(st, {
      type: "COMMIT_UNLOCK",
      sessionGen: 0,
      session: { sourceMode: "pq-mnemonic", quantumSafe: true, network: "mainnet" },
      kept: [v0, v1],
      utxoMap: { [v0.id]: [], [v1.id]: [] },
      histMap: { [v0.id]: [], [v1.id]: [] },
      selectVaultId: v0.id,
    });
    expect(st.vaults.every((v) => v.hasSecret)).toBe(true);
    expect(specUsesLattice(v1.spec)).toBe(true);
    expect(specUsesLattice(v0.spec)).toBe(false);
    expect(legKindUsesLattice("fndsa-512")).toBe(true);
    expect(profileUsesLattice("composite", ["secp256k1", "fndsa-512"])).toBe(true);
    expect(VAULT_PROFILE_META["fndsa-pure"].usesLattice).toBe(true);

    // Rename active vault
    st = vaultSessionReducer(st, { type: "RENAME_VAULT", vaultId: v0.id, label: "  Cold Reserve  " });
    expect(st.vaults.find((v) => v.id === v0.id)?.label).toBe("Cold Reserve");

    // Soft lock keeps vaults visible as watch-only while wiping masterSession and hasSecret
    st = vaultSessionReducer(st, { type: "LOCK_SECRETS" });
    expect(st.masterSession).toBeNull();
    expect(st.view).toBe("workspace");
    expect(st.vaults).toHaveLength(2);
    expect(st.vaults.every((v) => !v.hasSecret)).toBe(true);

    // Removing active vault switches to remaining vault; removing last returns to onboarding
    st = vaultSessionReducer(st, { type: "REMOVE_VAULT", vaultId: v0.id });
    expect(st.vaults).toHaveLength(1);
    expect(st.activeVaultId).toBe(v1.id);
    st = vaultSessionReducer(st, { type: "REMOVE_VAULT", vaultId: v1.id });
    expect(st.vaults).toHaveLength(0);
    expect(st.activeVaultId).toBeNull();
    expect(st.view).toBe("onboarding");
  });

  it("SSR-renders new UI components (DonateFooterLine, VaultHeaderCard, VaultSchemePicker, ActivityTab, NotFound) cleanly", () => {
    const rootSeed64 = deriveBip39Seed64FromMnemonic(TEST_MNEMONIC, "");
    const vHybridEsc = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "hybrid-escape",
      customLegs: [{ kind: "secp256k1" }, { kind: "slhdsa-128s" }, { kind: "slhdsa-128s" }],
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    }).record;
    const vLattice = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "fndsa-hybrid",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    }).record;
    const vComposite = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "composite",
      customLegs: [{ kind: "secp256k1" }, { kind: "lms-m32-h5" }],
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    }).record;

    const donateHtml = renderToStaticMarkup(React.createElement(DonateFooterLine));
    expect(donateHtml).toContain("Donate BCH");

    const headerHtml = renderToStaticMarkup(
      React.createElement(VaultHeaderCard, {
        network: "mainnet",
        vaults: [vLattice, vComposite],
        activeVault: vLattice,
        activeBchSat: 50_000n,
        vaultUtxosById: {
          [vLattice.id]: [{ height: 900000, tx_hash: "aa".repeat(32), tx_pos: 0, value: 50_000 }],
          [vComposite.id]: [{ height: 900001, tx_hash: "bb".repeat(32), tx_pos: 0, value: 25_000 }],
        },
        activeTokenHoldings: [],
        bcmrByCategory: {},
        activeTab: "deposit",
        canDeriveMore: true,
        isDeriving: false,
        isSyncingVaults: false,
        onSelectVault: () => {},
        onSelectTab: () => {},
        onDeriveNextVault: () => {},
        onOpenBackupModal: () => {},
        onRequestUnlock: () => {},
        onLockKeys: () => {},
        onRenameVault: () => {},
        onRemoveVault: () => {},
        onRotateToFreshVault: () => {},
        onRefresh: () => {},
      })
    );
    expect(headerHtml).toContain("Portfolio");
    expect(headerHtml).toContain("Sweep to Fresh Vault");
    expect(headerHtml).toContain(LATTICE_SAFETY_WARNING.slice(0, 32));

    const hybridHeaderHtml = renderToStaticMarkup(
      React.createElement(VaultHeaderCard, {
        network: "mainnet",
        vaults: [vHybridEsc],
        activeVault: vHybridEsc,
        activeBchSat: 50_000n,
        vaultUtxosById: { [vHybridEsc.id]: [] },
        activeTokenHoldings: [],
        bcmrByCategory: {},
        activeTab: "withdraw",
        canDeriveMore: true,
        isDeriving: false,
        isSyncingVaults: false,
        onSelectVault: () => {},
        onSelectTab: () => {},
        onDeriveNextVault: () => {},
        onOpenBackupModal: () => {},
        onRequestUnlock: () => {},
        onLockKeys: () => {},
        onRenameVault: () => {},
        onRemoveVault: () => {},
        onRotateToFreshVault: () => {},
        onRefresh: () => {},
      })
    );
    expect(hybridHeaderHtml).not.toContain("m/20561&#x27;");
    expect(hybridHeaderHtml).not.toContain("escape m/20561");

    const pickerHtml = renderToStaticMarkup(
      React.createElement(VaultSchemePicker, {
        profile: "fndsa-pure",
        customLegs: [{ kind: "fndsa-512" }],
        onChangeProfile: () => {},
        onChangeCustomLegs: () => {},
        defaultExpanded: true,
      })
    );
    expect(pickerHtml).toContain("Lattice Caution");
    expect(pickerHtml).toContain("Pure FN-DSA");

    const defaultPickerHtml = renderToStaticMarkup(
      React.createElement(VaultSchemePicker, {
        profile: "hybrid",
        customLegs: [{ kind: "lms-m32-h5" }, { kind: "lms-m32-h5" }],
        onChangeProfile: () => {},
        onChangeCustomLegs: () => {},
        onChangeLockingType: () => {},
        defaultExpanded: true,
      })
    );
    const idxRec = defaultPickerHtml.indexOf("Recommended");
    const idxFmt = defaultPickerHtml.indexOf("Address Format");
    const idxAdv = defaultPickerHtml.indexOf("Advanced");
    expect(idxRec).toBeGreaterThan(-1);
    expect(idxFmt).toBeGreaterThan(idxRec);
    expect(idxAdv).toBeGreaterThan(idxFmt);
    expect(defaultPickerHtml).toContain("Schnorr &amp; SLH-DSA (with Q-Day Escape)");
    expect(defaultPickerHtml).toContain("Safe with address reuse");
    expect(defaultPickerHtml).not.toContain("317 B");
    expect(defaultPickerHtml).not.toContain("Vetted &amp; Supported");
    expect(defaultPickerHtml).not.toContain("Recommended launch scheme");
    expect(defaultPickerHtml).not.toContain("Not Yet Vetted");
    expect(defaultPickerHtml).not.toContain("SHRINCS");
    // P2SH20 is first & default (yellow), P2SH32 second (green, privacy over convenience)
    expect(defaultPickerHtml).toContain("P2SH locking format");
    expect(defaultPickerHtml.indexOf("<span>P2SH20</span>")).toBeGreaterThan(-1);
    expect(defaultPickerHtml.indexOf("<span>P2SH20</span>")).toBeLessThan(
      defaultPickerHtml.indexOf("<span>P2SH32</span>")
    );
    expect(defaultPickerHtml).toContain("Exchange friendly");
    expect(defaultPickerHtml).toContain("P2SH32 is safer when supported.");
    expect(defaultPickerHtml).toContain("Privacy over convenience");
    expect(defaultPickerHtml).toContain("Uses the exact same keys as P2SH32.");
    expect(defaultPickerHtml).not.toContain("m/20561");
    expect(defaultPickerHtml).not.toContain("Always use Token Address");
    // More setups stays tucked inside collapsed Advanced
    expect(defaultPickerHtml).not.toContain("More setups");

    const chipnetAdvHtml = renderToStaticMarkup(
      React.createElement(VaultSchemePicker, {
        network: "chipnet",
        profile: "hybrid-escape",
        customLegs: [{ kind: "secp256k1" }, { kind: "lms-m32-h5" }, { kind: "slhdsa-128s" }],
        lockingType: "p2sh20",
        onChangeProfile: () => {},
        onChangeCustomLegs: () => {},
        onChangeLockingType: () => {},
        defaultExpanded: true,
      })
    );
    expect(chipnetAdvHtml).toContain("Fast LMS + SPHINCS+ Escape");
    expect(chipnetAdvHtml).toContain("Falcon Lattice + SPHINCS+ Escape");
    expect(chipnetAdvHtml).toContain("Compact LMS-256 + LMS Escape");
    expect(chipnetAdvHtml).toContain("More setups");
    expect(chipnetAdvHtml).toContain("uses selected P2SH20 format");

    const compositeP20Html = renderToStaticMarkup(
      React.createElement(VaultSchemePicker, {
        network: "chipnet",
        profile: "composite",
        customLegs: [{ kind: "secp256k1" }, { kind: "fndsa-512" }],
        lockingType: "p2sh20",
        onChangeProfile: () => {},
        onChangeCustomLegs: () => {},
        onChangeLockingType: () => {},
        defaultExpanded: true,
      })
    );
    expect(compositeP20Html).toContain("Advanced · P2SH20");
    expect(compositeP20Html).toContain("and(secp256k1,fndsa-512)");
    expect(compositeP20Html).toContain("Lattice Caution");

    const purePqPickerHtml = renderToStaticMarkup(
      React.createElement(VaultSchemePicker, {
        network: "chipnet",
        profile: "v2-cashtokens",
        customLegs: [{ kind: "lms-m32-h5" }, { kind: "lms-m32-h5" }],
        onChangeProfile: () => {},
        onChangeCustomLegs: () => {},
        defaultExpanded: true,
      })
    );
    const idxPureSlh = purePqPickerHtml.indexOf("Pure SLH-DSA");
    const idxPureLms = purePqPickerHtml.indexOf("Pure LMS-256");
    const idxPureFndsa = purePqPickerHtml.indexOf("Pure FN-DSA");
    expect(idxPureSlh).toBeGreaterThan(-1);
    expect(idxPureLms).toBeGreaterThan(idxPureSlh);
    expect(idxPureFndsa).toBeGreaterThan(idxPureLms);

    // Mainnet keeps P2SH20/P2SH32 selectable, greys out Advanced with Chipnet-launch hint
    const mainnetPickerHtml = renderToStaticMarkup(
      React.createElement(VaultSchemePicker, {
        network: "mainnet",
        profile: "hybrid",
        customLegs: [{ kind: "lms-m32-h5" }, { kind: "lms-m32-h5" }],
        lockingType: "p2sh20",
        onChangeProfile: () => {},
        onChangeCustomLegs: () => {},
        onChangeLockingType: () => {},
        defaultExpanded: true,
      })
    );
    expect(mainnetPickerHtml).toContain("P2SH locking format");
    expect(mainnetPickerHtml).toContain("Chipnet only at launch");
    expect(mainnetPickerHtml).toContain(
      "Even though all schemes are formally verified sound, they need time to settle and be battle-tested"
    );
    expect(mainnetPickerHtml).not.toContain("Fast LMS + SPHINCS+ Escape");

    const activityHtml = renderToStaticMarkup(
      React.createElement(ActivityTab, {
        network: "mainnet",
        vault: vLattice,
        subTab: "history",
        events: [],
        history: [{ height: 900100, tx_hash: "cc".repeat(32) }],
        decodedHistory: {
          ["cc".repeat(32)]: {
            txid: "cc".repeat(32),
            height: 900100,
            timestampMs: 1_760_000_000_000,
            direction: "out",
            receivedSat: "10000",
            spentSat: "50000",
            netSat: "-40000",
            tokenFlows: [],
            opReturnText: "Cold rotation",
          },
        },
        utxos: [],
        bcmrByCategory: {},
        onChangeSubTab: () => {},
      })
    );
    expect(activityHtml).toContain("Withdrawal Sent");
    expect(activityHtml).toContain("Cold rotation");

    const notFoundHtml = renderToStaticMarkup(React.createElement(NotFound));
    expect(notFoundHtml).toContain("404 - Page Not Found");
  });

  it("estimates scheme-aware self-funded withdrawal fees for connected & unconnected token deposits", () => {
    const rootSeed64 = deriveBip39Seed64FromMnemonic(TEST_MNEMONIC, "");
    const hybridVault = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "hybrid",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    }).record;
    const lmsVault = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "lms-pure",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    }).record;

    // Connected wallet: fee attaches directly onto tokenOutputs[0] (1 input total)
    const hybridConnected1 = estimateVaultWithdrawalFeeSat({
      expectedScriptSigBytes: hybridVault.expectedScriptSigBytes,
      fallbackScriptSigBytes: hybridVault.fallbackScriptSigBytes,
      inputCount: 1,
      tokenOutputCount: 1,
    });
    // Unconnected wallet: separate BCH fee UTXO adds +1 input (2 inputs total)
    const hybridUnconnected1 = estimateVaultWithdrawalFeeSat({
      expectedScriptSigBytes: hybridVault.expectedScriptSigBytes,
      fallbackScriptSigBytes: hybridVault.fallbackScriptSigBytes,
      inputCount: 2,
      tokenOutputCount: 1,
    });
    const lmsConnected1 = estimateVaultWithdrawalFeeSat({
      expectedScriptSigBytes: lmsVault.expectedScriptSigBytes,
      fallbackScriptSigBytes: lmsVault.fallbackScriptSigBytes,
      inputCount: 1,
      tokenOutputCount: 1,
    });

    // Must exceed worst-case Q-Day escape withdrawal fee at 1.15 sat/B
    const hybridWorstInput = Math.max(
      hybridVault.expectedScriptSigBytes,
      hybridVault.fallbackScriptSigBytes ?? 0
    );
    expect(hybridConnected1).toBeGreaterThan(
      BigInt(Math.ceil((1 * (hybridWorstInput + 45) + 180) * 1.15))
    );
    expect(hybridUnconnected1).toBeGreaterThan(
      BigInt(Math.ceil((2 * (hybridWorstInput + 45) + 180) * 1.15))
    );
    expect(hybridUnconnected1).toBeGreaterThan(hybridConnected1);
    expect(lmsConnected1).toBeLessThan(hybridConnected1);

    // Generated BIP-21 fee payment URI must round-trip cleanly through parseBchPaymentUri
    const feeBch = `${hybridUnconnected1 / 100_000_000n}.${(hybridUnconnected1 % 100_000_000n).toString().padStart(8, "0").replace(/0+$/, "")}`;
    const parsed = parseBchPaymentUri(`${hybridVault.cashAddr}?amount=${feeBch}`, "bitcoincash");
    expect(parsed).toEqual({
      address: hybridVault.cashAddr,
      amountBch: feeBch,
    });
  });

  it("defaults Mainnet explorer to explorer.pat.mn with bchexplorer.cash #2 and supports Chipnet explorers", () => {
    const mainnetExplorers = BCH_NETWORKS.mainnet.explorers;
    expect(mainnetExplorers[0].id).toBe("pat");
    expect(mainnetExplorers[0].label).toBe("explorer.pat.mn");
    expect(mainnetExplorers[1].id).toBe("bchexplorer");
    expect(mainnetExplorers[1].label).toBe("bchexplorer.cash");

    const sampleTx = "6302dd40acf9af4ead81d75f8042e878c9670d0bc65c6b5930f5e78e3321cf86";
    const sampleAddr = "bitcoincash:pwfcf3vvr9cpjrnvkuh3chljzmjrex9q09wyfdv43qc7u0u8v2wm267ugelmm";
    expect(explorerTxUrl("mainnet", sampleTx)).toBe(`https://explorer.pat.mn/tx/${sampleTx}`);
    expect(explorerAddressUrl("mainnet", sampleAddr)).toBe(
      `https://explorer.pat.mn/address/${sampleAddr}`
    );
    expect(explorerTxUrl("mainnet", sampleTx, "bchexplorer")).toBe(
      `https://bchexplorer.cash/tx/${sampleTx}`
    );
    expect(explorerAddressUrl("mainnet", sampleAddr, "bchexplorer")).toBe(
      `https://bchexplorer.cash/address/${sampleAddr}`
    );

    const chipnetExplorers = BCH_NETWORKS.chipnet.explorers;
    expect(chipnetExplorers.length).toBeGreaterThanOrEqual(3);
    expect(explorerTxUrl("chipnet", sampleTx)).toBe(
      `https://chipnet.chaingraph.cash/tx/${sampleTx}`
    );
    expect(explorerTxUrl("chipnet", sampleTx, "selene-chipnet")).toBe(
      `https://explorer.selene.cash/tx/${sampleTx}?network=chipnet`
    );
    expect(explorerAddressUrl("chipnet", "bchtest:qp123", "selene-chipnet")).toBe(
      "https://explorer.selene.cash/address/bchtest:qp123?network=chipnet"
    );
  });

  it("SSR-renders safety disclosures (Zero Key Storage, Mainnet Deposit guard, LMS single-server warning, Fulcrum error gate, and TCB docs)", () => {
    const rootSeed64 = deriveBip39Seed64FromMnemonic(TEST_MNEMONIC, "");
    const vLmsMainnet = deriveDeterministicVault({
      rootSeed64,
      index: 0,
      network: "mainnet",
      version: "lms-pure",
      sourceMode: "pq-mnemonic",
      quantumSafe: true,
    }).record;

    const unlockHtml = renderToStaticMarkup(
      React.createElement(WalletProvider, {
        network: "mainnet",
        setNetwork: () => {},
        children: React.createElement(VaultUnlockPanel, {
          isBusy: false,
          progress: null,
          onOpenConnectModal: () => {},
          onUnlockWithWallet: async () => "committed" as const,
          onUnlockWithMnemonic: async () => "committed" as const,
          onAddWatchVault: () => {},
          onImportSecret: async () => {},
          onImportEncryptedBackup: async () => {},
        }),
      })
    );
    expect(unlockHtml).toContain("PQVault never stores seeds, passphrases, or private keys");
    expect(unlockHtml).not.toContain("stores nothing");

    const depositHtml = renderToStaticMarkup(
      React.createElement(WalletProvider, {
        network: "mainnet",
        setNetwork: () => {},
        children: React.createElement(DepositTab, {
          vault: vLmsMainnet,
          vaultUtxos: [],
          walletUtxos: [],
          bcmrByCategory: {},
          isLoadingWalletUtxos: false,
          getTransport: () => {
            throw new Error("unused in SSR");
          },
          onRefreshWallet: () => {},
          onOpenConnectModal: () => {},
          onDepositSuccess: () => {},
        }),
      })
    );
    expect(depositHtml).toContain("Recovery / Chipnet-at-Launch Vault");

    const withdrawHtml = renderToStaticMarkup(
      React.createElement(WalletProvider, {
        network: "mainnet",
        setNetwork: () => {},
        children: React.createElement(WithdrawTab, {
          vault: vLmsMainnet,
          vaultUtxos: [
            { height: 900000, tx_hash: "aa".repeat(32), tx_pos: 0, value: 50_000 },
          ],
          walletUtxos: [],
          bcmrByCategory: {},
          lmsState: [
            {
              legIndex: 0,
              paramId: "lms-m32-h5",
              maxLeaves: 32,
              chainMaxQ: 0,
              localNextQ: 1,
              nextQ: 1,
              exhausted: false,
              chainScanned: true,
              quorumCount: 1,
              quorumTotal: 1,
            },
          ],
          wsStatus: "error",
          getTransport: () => {
            throw new Error("unused in SSR");
          },
          onBroadcast: async () => "txid",
          onCoSignFeeSponsor: async () => "txid",
          onOpenConnectModal: () => {},
          onRequestUnlock: () => {},
        }),
      })
    );
    expect(withdrawHtml).toContain("Single Server (No Quorum)");
    expect(withdrawHtml).toContain("Fulcrum connection / genesis check failed");

    const lockedWithdrawHtml = renderToStaticMarkup(
      React.createElement(WalletProvider, {
        network: "mainnet",
        setNetwork: () => {},
        children: React.createElement(WithdrawTab, {
          vault: { ...vLmsMainnet, hasSecret: false },
          vaultUtxos: [],
          walletUtxos: [],
          bcmrByCategory: {},
          getTransport: () => {
            throw new Error("unused in SSR");
          },
          onBroadcast: async () => "txid",
          onCoSignFeeSponsor: async () => "txid",
          onOpenConnectModal: () => {},
          onRequestUnlock: () => {},
        }),
      })
    );
    expect(lockedWithdrawHtml).toContain("PQVault never stores your seed, passphrase, or private keys");
    expect(lockedWithdrawHtml).not.toContain("stores nothing");

    const fvHtml = renderToStaticMarkup(React.createElement(FormalVerificationPage));
    expect(fvHtml).toContain("Validates our CashVM semantics model");
    expect(fvHtml).not.toContain("Closes the Trusted Computing Base gap");
    expect(fvHtml).toContain("https://github.com/A60AB5450353F40E/pqcash");
    expect(fvHtml).toContain("Outside Formal Verification (Trusted Computing Base)");

    const docsHtml = renderToStaticMarkup(React.createElement(DocsPageClient));
    expect(docsHtml).toContain("P2SH20 &amp; P2SH32 post-quantum vaults");
    expect(docsHtml).toContain("Zero Key Storage");
  });
});
