/**
 * Dedicated Web Worker for isolated PQVault post-quantum key custody,
 * multi-scheme signing (SLH-DSA-128s, RFC 8554 LMS-256/192, FIPS 206 FN-DSA-512,
 * BCH Schnorr CS+CDS, SHRINCS dual-path, and N-way compositions),
 * AES-256-GCM backup encryption, and official `@bitauth/libauth` BCH_2026_05 VM verification.
 *
 * Security isolation:
 *   - `rootSeed64` and all per-leg secret `Uint8Array` buffers live strictly inside
 *     this worker and NEVER cross back to the main thread / React state.
 *   - `lock_all` explicitly zeroes every secret buffer AND zeroes FN-DSA-512 WASM linear memory.
 */

import { hexToBytes } from "../lib/crypto/bytes";
import { fndsa512Zeroize } from "../lib/crypto/fndsa512";
import type { CashAddrPrefix } from "../lib/bch/cashaddr";
import { BCH_NETWORKS, type BchNetworkId } from "../lib/network/config";
import type { FulcrumTokenData, FulcrumUtxo } from "../lib/network/fulcrum";
import {
  type AnyEncryptedVaultBackup,
  type CustomLegInput,
  type EncryptedVaultBundleV1,
  type VaultRecord,
  type WorkerLegSecret,
  computeWalletAnchor,
  decryptVaultBackup,
  decryptVaultBundle,
  deriveBip39Seed64FromMnemonic,
  deriveDeterministicVault,
  deriveWalletHdRootSeed,
  encryptVaultBackup,
  encryptVaultBundle,
  generatePqVaultMnemonic,
  importSpendableVault,
  isPassphraseQuantumSafe,
  validatePqMnemonic,
  zeroizeLegSecrets,
} from "../lib/vault/derivation";
import {
  type VaultLockingType,
  type VaultProfileId,
  compileUniversalVault,
  isUniversalHybridEscapeProfile,
} from "../lib/vault/composite-script";
import { universalCompiledToRecord } from "../lib/vault/public";
import {
  type SignedVaultSweepBatch,
  type SignedVaultTransaction,
  type TokenTransferSpec,
  type VaultSpendUtxo,
  buildAndSignVaultSpend,
  buildAndSignVaultSweepBatch,
  fulcrumTokenToLibauth,
} from "../lib/vault/transactions";
import {
  type LibauthTxVerificationResult,
  verifyTransactionWithLibauth,
} from "../lib/vault/vm";

export interface SerializableVaultSpendUtxo {
  vaultId: string;
  txid: string;
  vout: number;
  valueSat: string;
  lockingScriptHex: string;
  redeemScriptHex: string;
  pubkey32Hex: string;
  version: VaultProfileId;
  hybridBranch?: "hybrid" | "migration-escape";
  shrincsBranch?: "fast-lms" | "fallback-slhdsa";
  lmsStartQByLeg?: Record<number, number>;
  token?: FulcrumTokenData;
}

export interface SerializableExtraRecipient {
  address: string;
  amountSat: string;
}

export interface SerializableTokenTransferSpec {
  category: string;
  ftAmount: string;
  sendNft: boolean;
  nftCapability?: "none" | "mutable" | "minting";
  nftCommitmentHex?: string;
}

export type VaultWorkerRequest =
  | {
      id: number;
      type: "unlock_wallet";
      signatureBase64: string;
      quantumPassphrase: string;
      network: BchNetworkId;
      version: VaultProfileId;
      lockingType?: VaultLockingType;
      customLegs?: CustomLegInput[];
      startIndex: number;
      count: number;
    }
  | {
      id: number;
      type: "unlock_mnemonic";
      mnemonic: string;
      passphrase: string;
      network: BchNetworkId;
      version: VaultProfileId;
      lockingType?: VaultLockingType;
      customLegs?: CustomLegInput[];
      startIndex: number;
      count: number;
    }
  | {
      id: number;
      type: "derive_batch";
      network: BchNetworkId;
      version: VaultProfileId;
      lockingType?: VaultLockingType;
      customLegs?: CustomLegInput[];
      startIndex: number;
      count: number;
      label?: string;
    }
  | {
      id: number;
      type: "import_secret";
      seckeyOrSeedHex: string;
      network: BchNetworkId;
      version?: VaultProfileId;
      lockingType?: VaultLockingType;
      label?: string;
    }
  | {
      id: number;
      type: "import_encrypted_backup";
      backup: AnyEncryptedVaultBackup;
      backupPassphrase: string;
      expectedNetwork: BchNetworkId;
      labelOverride?: string;
    }
  | {
      id: number;
      type: "export_encrypted_backup";
      vaultId: string;
      backupPassphrase: string;
      lmsMinNextQByLeg?: Record<number, number>;
    }
  | {
      id: number;
      type: "export_encrypted_bundle";
      network: BchNetworkId;
      vaultIds: string[];
      backupPassphrase: string;
      lmsMinNextQByVaultId?: Record<string, Record<number, number>>;
    }
  | {
      id: number;
      type: "import_encrypted_bundle";
      bundle: EncryptedVaultBundleV1;
      backupPassphrase: string;
      expectedNetwork: BchNetworkId;
    }
  | {
      id: number;
      type: "lock_vault";
      vaultId: string;
    }
  | {
      id: number;
      type: "lock_all";
    }
  | {
      id: number;
      type: "sign_spend";
      utxos: SerializableVaultSpendUtxo[];
      recipientAddress: string;
      bchAmountSat: string;
      sendMaxBch: boolean;
      sendMinimalTokenSats?: boolean;
      sweepAllTokens?: boolean;
      extraRecipients?: SerializableExtraRecipient[];
      changeLockingScriptHex: string;
      feeRateSatPerByte: number;
      tokenTransfer?: SerializableTokenTransferSpec;
      opReturnText?: string;
      prefix: CashAddrPrefix;
      feeSponsor?: {
        walletAddress: string;
        plainUtxos: FulcrumUtxo[];
      };
    }
  | {
      id: number;
      type: "sign_sweep_batch";
      utxos: SerializableVaultSpendUtxo[];
      recipientAddress: string;
      changeLockingScriptHex: string;
      feeRateSatPerByte: number;
      opReturnText?: string;
      prefix: CashAddrPrefix;
    }
  | {
      id: number;
      type: "generate_mnemonic";
      wordCount: 12 | 24;
    }
  | {
      id: number;
      type: "validate_mnemonic";
      mnemonic: string;
    }
  | {
      id: number;
      type: "verify_raw_tx";
      rawTxHex: string;
      sourceOutputs: Array<{
        lockingScriptHex: string;
        valueSat: string;
        token?: FulcrumTokenData;
      }>;
    };

export type VaultWorkerResponse =
  | { id: 0; type: "ready" }
  | { id: number; type: "progress"; stage: string; fraction: number }
  | { id: number; type: "unlock_result"; quantumSafe: boolean; vaults: VaultRecord[] }
  | { id: number; type: "derive_batch_result"; vaults: VaultRecord[] }
  | {
      id: number;
      type: "import_secret_result";
      vault: VaultRecord;
      lmsMinNextQByLeg?: Record<number, number>;
    }
  | { id: number; type: "export_backup_result"; backup: AnyEncryptedVaultBackup }
  | { id: number; type: "export_bundle_result"; bundle: EncryptedVaultBundleV1 }
  | {
      id: number;
      type: "import_bundle_result";
      vaults: VaultRecord[];
      lmsMinNextQByVaultId: Record<string, Record<number, number>>;
    }
  | { id: number; type: "lock_result" }
  | { id: number; type: "sign_spend_result"; tx: SignedVaultTransaction }
  | { id: number; type: "sign_sweep_batch_result"; batch: SignedVaultSweepBatch }
  | { id: number; type: "generate_mnemonic_result"; mnemonic: string }
  | { id: number; type: "validate_mnemonic_result"; valid: boolean; error?: string }
  | { id: number; type: "verify_raw_tx_result"; verification: LibauthTxVerificationResult }
  | { id: number; type: "error"; message: string };

// ─── Worker-Isolated In-Memory Secret Store (NEVER sent to main thread) ────────

interface WorkerMasterSession {
  /** Standard 64-byte BIP-32 HD root seed (`bip39Seed64` for mnemonic, Web Crypto `PBKDF2-SHA512` root for wallet). */
  rootSeed64: Uint8Array;
  sourceMode: "wallet-passphrase" | "pq-mnemonic";
  quantumSafe: boolean;
  network: BchNetworkId;
}

interface WorkerVaultSecret {
  record: VaultRecord;
  legSecrets: WorkerLegSecret[];
  secretKey: Uint8Array;
  seed48?: Uint8Array;
}

let activeSession: WorkerMasterSession | null = null;
const vaultSecrets = new Map<string, WorkerVaultSecret>();
/** Worker-RAM monotonic LMS leaf floor per `(vaultId:legIndex)` preventing replay even if UI glitches. */
const workerLmsMinNextQ = new Map<string, number>();

function clearMasterSession(): void {
  if (activeSession) {
    activeSession.rootSeed64.fill(0);
    activeSession = null;
  }
}

function zeroVaultEntry(entry: WorkerVaultSecret): void {
  zeroizeLegSecrets(entry.legSecrets);
  entry.secretKey.fill(0);
  entry.seed48?.fill(0);
}

function zeroAndClearAllSecrets(): void {
  clearMasterSession();
  for (const entry of vaultSecrets.values()) {
    zeroVaultEntry(entry);
  }
  vaultSecrets.clear();
  fndsa512Zeroize();
}

function post(msg: VaultWorkerResponse): void {
  self.postMessage(msg);
}

function deriveAndStoreBatch(
  id: number,
  session: WorkerMasterSession,
  version: VaultProfileId,
  startIndex: number,
  count: number,
  customLegs?: CustomLegInput[],
  label?: string,
  lockingType?: VaultLockingType
): VaultRecord[] {
  const vaults: VaultRecord[] = [];
  for (let i = 0; i < count; i++) {
    const idx = startIndex + i;
    post({
      id,
      type: "progress",
      stage: `Deriving ${version}${lockingType === "p2sh20" ? " (P2SH20)" : ""} Vault #${idx} (${i + 1}/${count})`,
      fraction: 0.25 + (i / Math.max(count, 1)) * 0.72,
    });
    const derived = deriveDeterministicVault({
      rootSeed64: session.rootSeed64,
      index: idx,
      network: session.network,
      version,
      lockingType,
      customLegs,
      sourceMode: session.sourceMode,
      quantumSafe: session.quantumSafe,
      label: count === 1 ? label : undefined,
    });
    const existing = vaultSecrets.get(derived.record.id);
    if (existing) zeroVaultEntry(existing);
    vaultSecrets.set(derived.record.id, derived);
    vaults.push(derived.record);
  }
  post({ id, type: "progress", stage: "Vault derivation complete", fraction: 1.0 });
  return vaults;
}

function hydrateWorkerSpendUtxos(
  rawUtxos: SerializableVaultSpendUtxo[],
  prefix: CashAddrPrefix
): VaultSpendUtxo[] {
  return rawUtxos.map((u) => {
    const entry = vaultSecrets.get(u.vaultId);
    if (!entry) {
      throw new Error(
        `Vault ${u.vaultId} is locked - unlock your session in memory to sign spends.`
      );
    }
    const expectedPrefix = BCH_NETWORKS[entry.record.network].cashAddrPrefix;
    if (prefix !== expectedPrefix) {
      throw new Error(
        `Cross-network signing mismatch: vault belongs to "${entry.record.network}" (${expectedPrefix}:) but spend requested "${prefix}:"`
      );
    }
    if (
      entry.record.pubkey32Hex !== u.pubkey32Hex ||
      entry.record.version !== u.version ||
      entry.record.lockingScriptHex !== u.lockingScriptHex ||
      entry.record.redeemScriptHex !== u.redeemScriptHex
    ) {
      throw new Error("Vault identity or script mismatch between UI request and worker key store");
    }

    // Enforce worker-RAM monotonic LMS leaf floor so UI bugs can NEVER replay a previously signed leaf q
    const safeLmsStartQ: Record<number, number> = { ...(u.lmsStartQByLeg ?? {}) };
    for (const leg of entry.record.lmsLegs) {
      const floorKey = `${u.vaultId}:${leg.legIndex}`;
      const workerFloor = workerLmsMinNextQ.get(floorKey) ?? 0;
      const isLegActive =
        leg.requiredBranchTruthy === undefined
          ? true
          : isUniversalHybridEscapeProfile(entry.record.version)
            ? ((u.hybridBranch ?? "hybrid") === "hybrid") === leg.requiredBranchTruthy
            : entry.record.version === "shrincs-dual"
              ? ((u.shrincsBranch ?? "fast-lms") === "fast-lms") === leg.requiredBranchTruthy
              : true;
      const explicitQ = u.lmsStartQByLeg?.[leg.legIndex];
      const requestedQ = explicitQ ?? (isLegActive ? 0 : workerFloor);
      if ((isLegActive || explicitQ !== undefined) && requestedQ < workerFloor) {
        throw new Error(
          `Worker LMS leaf-reuse guard blocked q=${requestedQ} (minimum safe nextQ=${workerFloor})`
        );
      }
      safeLmsStartQ[leg.legIndex] = Math.max(requestedQ, workerFloor);
    }

    return {
      vaultId: u.vaultId,
      txid: u.txid,
      vout: u.vout,
      valueSat: BigInt(u.valueSat),
      lockingScriptHex: entry.record.lockingScriptHex,
      redeemScriptHex: entry.record.redeemScriptHex,
      pubkey32Hex: entry.record.pubkey32Hex,
      version: entry.record.version,
      spec: entry.record.spec,
      legSecrets: entry.legSecrets,
      usesCsCds: entry.record.usesCsCds,
      expectedScriptSigBytes: entry.record.expectedScriptSigBytes,
      fallbackScriptSigBytes: entry.record.fallbackScriptSigBytes,
      inputFillerBytes: entry.record.inputFillerBytes,
      fallbackFillerBytes: entry.record.fallbackFillerBytes,
      hybridBranch: u.hybridBranch,
      shrincsBranch: u.shrincsBranch,
      lmsStartQByLeg: safeLmsStartQ,
      token: u.token,
    };
  });
}

self.onmessage = async (event: MessageEvent<VaultWorkerRequest>) => {
  const req = event.data;
  try {
    if (req.type === "lock_all") {
      zeroAndClearAllSecrets();
      post({ id: req.id, type: "lock_result" });
      return;
    }

    if (req.type === "lock_vault") {
      const existing = vaultSecrets.get(req.vaultId);
      if (existing) {
        zeroVaultEntry(existing);
        vaultSecrets.delete(req.vaultId);
      }
      post({ id: req.id, type: "lock_result" });
      return;
    }

    if (req.type === "unlock_wallet") {
      post({
        id: req.id,
        type: "progress",
        stage: "Stretching wallet anchor + Quantum Passphrase (Web Crypto PBKDF2-SHA512)…",
        fraction: 0.08,
      });
      zeroAndClearAllSecrets();
      const anchor = computeWalletAnchor(req.signatureBase64);
      let rootSeed64: Uint8Array;
      try {
        rootSeed64 = await deriveWalletHdRootSeed(anchor, req.quantumPassphrase);
      } finally {
        anchor.fill(0);
      }
      const quantumSafe = isPassphraseQuantumSafe(req.quantumPassphrase);
      activeSession = {
        rootSeed64,
        sourceMode: "wallet-passphrase",
        quantumSafe,
        network: req.network,
      };
      const vaults = deriveAndStoreBatch(
        req.id,
        activeSession,
        req.version,
        req.startIndex,
        req.count,
        req.customLegs,
        undefined,
        req.lockingType
      );
      post({ id: req.id, type: "unlock_result", quantumSafe, vaults });
      return;
    }

    if (req.type === "unlock_mnemonic") {
      post({
        id: req.id,
        type: "progress",
        stage: "Deriving post-quantum master seed (libauth BIP-39 PBKDF2-SHA512)…",
        fraction: 0.08,
      });
      zeroAndClearAllSecrets();
      const rootSeed64 = deriveBip39Seed64FromMnemonic(req.mnemonic, req.passphrase);
      activeSession = {
        rootSeed64,
        sourceMode: "pq-mnemonic",
        quantumSafe: true,
        network: req.network,
      };
      const vaults = deriveAndStoreBatch(
        req.id,
        activeSession,
        req.version,
        req.startIndex,
        req.count,
        req.customLegs,
        undefined,
        req.lockingType
      );
      post({ id: req.id, type: "unlock_result", quantumSafe: true, vaults });
      return;
    }

    if (req.type === "derive_batch") {
      if (!activeSession) {
        throw new Error("Vault session is locked - unlock again to derive additional vaults.");
      }
      if (activeSession.network !== req.network) {
        throw new Error(
          `Session network mismatch (${activeSession.network} vs ${req.network}). Re-unlock for the active network.`
        );
      }
      const vaults = deriveAndStoreBatch(
        req.id,
        activeSession,
        req.version,
        req.startIndex,
        req.count,
        req.customLegs,
        req.label,
        req.lockingType
      );
      post({ id: req.id, type: "derive_batch_result", vaults });
      return;
    }

    if (req.type === "import_secret") {
      post({
        id: req.id,
        type: "progress",
        stage: "Validating post-quantum secret key…",
        fraction: 0.35,
      });
      const imported = importSpendableVault({
        seckeyOrSeedHex: req.seckeyOrSeedHex,
        network: req.network,
        version: req.version,
        lockingType: req.lockingType,
        label: req.label,
      });
      const existing = vaultSecrets.get(imported.record.id);
      if (existing) zeroVaultEntry(existing);
      vaultSecrets.set(imported.record.id, imported);
      post({ id: req.id, type: "progress", stage: "Secret key isolated in worker RAM", fraction: 1.0 });
      post({ id: req.id, type: "import_secret_result", vault: imported.record });
      return;
    }

    if (req.type === "import_encrypted_backup") {
      post({
        id: req.id,
        type: "progress",
        stage: "Decrypting AES-256-GCM vault backup (Web Crypto)…",
        fraction: 0.25,
      });
      if (req.backup.network !== req.expectedNetwork) {
        throw new Error(
          `Backup belongs to "${req.backup.network}", but active network is "${req.expectedNetwork}". Switch networks first.`
        );
      }
      const decrypted = await decryptVaultBackup(req.backup, req.backupPassphrase);
      post({
        id: req.id,
        type: "progress",
        stage: "Validating decrypted post-quantum keys…",
        fraction: 0.65,
      });

      if (decrypted.network !== req.expectedNetwork) {
        zeroizeLegSecrets(decrypted.legSecrets);
        throw new Error(
          `Backup belongs to "${decrypted.network}", but active network is "${req.expectedNetwork}". Switch network first.`
        );
      }
      const prefix = BCH_NETWORKS[decrypted.network].cashAddrPrefix;
      const compiled = compileUniversalVault(decrypted.spec, prefix);
      if (
        compiled.primaryKeyHex !== decrypted.pubkey32Hex ||
        (req.backup.cashAddr && compiled.cashAddr !== req.backup.cashAddr) ||
        (req.backup.tokenCashAddr && compiled.tokenCashAddr !== req.backup.tokenCashAddr)
      ) {
        zeroizeLegSecrets(decrypted.legSecrets);
        throw new Error("Decrypted PQVault keys do not match backup identity or CashAddr");
      }
      const lockSuffix = compiled.lockingType === "p2sh20" ? ":p2sh20" : "";
      const record = universalCompiledToRecord(compiled, {
        id: `${decrypted.network}:${compiled.profile}${lockSuffix}:${compiled.primaryKeyHex.slice(0, 16)}`,
        label: req.labelOverride || decrypted.label,
        index: -1,
        sourceMode: "imported",
        network: decrypted.network,
        quantumSafe: true,
        hasSecret: true,
      });
      const slhLeg = decrypted.legSecrets.find(
        (l) => !("external" in l) && l.kind === "slhdsa-128s"
      );
      const entry: WorkerVaultSecret = {
        record,
        legSecrets: decrypted.legSecrets,
        secretKey:
          slhLeg && !("external" in slhLeg) && slhLeg.kind === "slhdsa-128s"
            ? slhLeg.secretKey64
            : new Uint8Array(0),
        ...(slhLeg && !("external" in slhLeg) && slhLeg.kind === "slhdsa-128s" && slhLeg.seed48
          ? { seed48: slhLeg.seed48 }
          : {}),
      };

      const existing = vaultSecrets.get(entry.record.id);
      if (existing) zeroVaultEntry(existing);
      vaultSecrets.set(entry.record.id, entry);

      // Immediately enforce authenticated Backup v3 LMS high-water marks in worker RAM
      const restoredLmsFloor = decrypted.lmsMinNextQByLeg;
      if (restoredLmsFloor) {
        for (const [k, minNextQ] of Object.entries(restoredLmsFloor)) {
          const legIdx = Number(k);
          const floorKey = `${entry.record.id}:${legIdx}`;
          const prev = workerLmsMinNextQ.get(floorKey) ?? 0;
          workerLmsMinNextQ.set(floorKey, Math.max(prev, minNextQ));
        }
      }

      post({
        id: req.id,
        type: "import_secret_result",
        vault: entry.record,
        ...(restoredLmsFloor ? { lmsMinNextQByLeg: restoredLmsFloor } : {}),
      });
      return;
    }

    if (req.type === "export_encrypted_backup") {
      const entry = vaultSecrets.get(req.vaultId);
      if (!entry) {
        throw new Error("Vault secret is not unlocked in worker memory");
      }
      post({
        id: req.id,
        type: "progress",
        stage: "Encrypting vault secret with Web Crypto PBKDF2-SHA512 + AES-256-GCM…",
        fraction: 0.5,
      });

      // Merge caller-supplied LMS high-water mark with worker's own monotonic RAM floor
      let mergedLmsFloor: Record<number, number> | undefined;
      if (entry.record.lmsLegs.length > 0) {
        mergedLmsFloor = {};
        for (const leg of entry.record.lmsLegs) {
          const floorKey = `${entry.record.id}:${leg.legIndex}`;
          const workerFloor = workerLmsMinNextQ.get(floorKey) ?? 0;
          const callerFloor = req.lmsMinNextQByLeg?.[leg.legIndex] ?? 0;
          mergedLmsFloor[leg.legIndex] = Math.max(workerFloor, callerFloor);
        }
      }

      const backup = await encryptVaultBackup({
        record: entry.record,
        secretKey: entry.secretKey,
        seed48: entry.seed48,
        legSecrets: entry.legSecrets,
        ...(mergedLmsFloor ? { lmsMinNextQByLeg: mergedLmsFloor } : {}),
        backupPassphrase: req.backupPassphrase,
      });
      post({ id: req.id, type: "export_backup_result", backup });
      return;
    }

    if (req.type === "export_encrypted_bundle") {
      const entries = [];
      for (const vid of req.vaultIds) {
        const entry = vaultSecrets.get(vid);
        if (!entry) continue;
        if (entry.record.network !== req.network) continue;
        let mergedLmsFloor: Record<number, number> | undefined;
        if (entry.record.lmsLegs.length > 0) {
          mergedLmsFloor = {};
          for (const leg of entry.record.lmsLegs) {
            const floorKey = `${entry.record.id}:${leg.legIndex}`;
            const workerFloor = workerLmsMinNextQ.get(floorKey) ?? 0;
            const callerFloor = req.lmsMinNextQByVaultId?.[vid]?.[leg.legIndex] ?? 0;
            mergedLmsFloor[leg.legIndex] = Math.max(workerFloor, callerFloor);
          }
        }
        entries.push({
          record: entry.record,
          secretKey: entry.secretKey,
          seed48: entry.seed48,
          legSecrets: entry.legSecrets,
          ...(mergedLmsFloor ? { lmsMinNextQByLeg: mergedLmsFloor } : {}),
        });
      }
      if (entries.length === 0) {
        throw new Error("No unlocked vaults found in worker memory for this network");
      }
      post({
        id: req.id,
        type: "progress",
        stage: `Encrypting ${entries.length}-vault bundle with Web Crypto PBKDF2-SHA512 + AES-256-GCM…`,
        fraction: 0.5,
      });
      const bundle = await encryptVaultBundle({
        network: req.network,
        entries,
        backupPassphrase: req.backupPassphrase,
      });
      post({ id: req.id, type: "export_bundle_result", bundle });
      return;
    }

    if (req.type === "import_encrypted_bundle") {
      post({
        id: req.id,
        type: "progress",
        stage: "Decrypting multi-vault AES-256-GCM bundle (Web Crypto)…",
        fraction: 0.25,
      });
      if (req.bundle.network !== req.expectedNetwork) {
        throw new Error(
          `Bundle belongs to "${req.bundle.network}", but active network is "${req.expectedNetwork}". Switch network first.`
        );
      }
      const decryptedEntries = await decryptVaultBundle(req.bundle, req.backupPassphrase);
      post({
        id: req.id,
        type: "progress",
        stage: `Validating ${decryptedEntries.length} post-quantum vault(s)…`,
        fraction: 0.65,
      });

      const prefix = BCH_NETWORKS[req.expectedNetwork].cashAddrPrefix;
      const preparedEntries: Array<{
        entry: WorkerVaultSecret;
        lmsMinNextQByLeg?: Record<number, number>;
      }> = [];

      try {
        for (let i = 0; i < decryptedEntries.length; i++) {
          const d = decryptedEntries[i];
          const meta = req.bundle.vaults[i];
          const compiled = compileUniversalVault(d.spec, prefix);
          if (
            compiled.primaryKeyHex !== d.pubkey32Hex ||
            (meta?.cashAddr && compiled.cashAddr !== meta.cashAddr) ||
            (meta?.tokenCashAddr && compiled.tokenCashAddr !== meta.tokenCashAddr)
          ) {
            throw new Error(`Decrypted bundle entry #${i + 1} does not match manifest identity or CashAddr`);
          }
          const lockSuffix = compiled.lockingType === "p2sh20" ? ":p2sh20" : "";
          const restoredIndex = Number.isInteger(d.index) && d.index >= 0 ? d.index : -1;
          const record = universalCompiledToRecord(compiled, {
            id: `${d.network}:${compiled.profile}${lockSuffix}:${compiled.primaryKeyHex.slice(0, 16)}`,
            label: d.label,
            index: restoredIndex,
            sourceMode: "imported",
            network: d.network,
            quantumSafe: true,
            hasSecret: true,
          });
          const slhSecretKey =
            d.version === "v2-cashtokens" && d.seckeyHex
              ? hexToBytes(d.seckeyHex)
              : new Uint8Array(0);
          const seed48 = d.seed48Hex ? hexToBytes(d.seed48Hex) : undefined;
          preparedEntries.push({
            entry: {
              record,
              legSecrets: d.legSecrets,
              secretKey: slhSecretKey,
              ...(seed48 ? { seed48 } : {}),
            },
            ...(d.lmsMinNextQByLeg ? { lmsMinNextQByLeg: d.lmsMinNextQByLeg } : {}),
          });
        }
      } catch (err) {
        for (const p of preparedEntries) {
          zeroVaultEntry(p.entry);
        }
        for (const d of decryptedEntries) {
          zeroizeLegSecrets(d.legSecrets);
        }
        throw err;
      }

      const restoredVaults: VaultRecord[] = [];
      const lmsMinNextQByVaultId: Record<string, Record<number, number>> = {};

      for (const { entry, lmsMinNextQByLeg } of preparedEntries) {
        const existing = vaultSecrets.get(entry.record.id);
        if (existing) zeroVaultEntry(existing);
        vaultSecrets.set(entry.record.id, entry);
        restoredVaults.push(entry.record);

        if (lmsMinNextQByLeg) {
          lmsMinNextQByVaultId[entry.record.id] = lmsMinNextQByLeg;
          for (const [k, minNextQ] of Object.entries(lmsMinNextQByLeg)) {
            const floorKey = `${entry.record.id}:${Number(k)}`;
            const prev = workerLmsMinNextQ.get(floorKey) ?? 0;
            workerLmsMinNextQ.set(floorKey, Math.max(prev, minNextQ));
          }
        }
      }

      post({ id: req.id, type: "import_bundle_result", vaults: restoredVaults, lmsMinNextQByVaultId });
      return;
    }

    if (req.type === "sign_spend") {
      const utxos = hydrateWorkerSpendUtxos(req.utxos, req.prefix);

      const tokenTransfer: TokenTransferSpec | undefined = req.tokenTransfer
        ? {
            ...req.tokenTransfer,
            ftAmount: BigInt(req.tokenTransfer.ftAmount),
          }
        : undefined;

      const tx = buildAndSignVaultSpend(
        {
          utxos,
          recipientAddress: req.recipientAddress,
          bchAmountSat: BigInt(req.bchAmountSat),
          sendMaxBch: req.sendMaxBch,
          sendMinimalTokenSats: req.sendMinimalTokenSats,
          sweepAllTokens: req.sweepAllTokens,
          extraRecipients: req.extraRecipients?.map((er) => ({
            address: er.address,
            amountSat: BigInt(er.amountSat),
          })),
          changeLockingScriptHex: req.changeLockingScriptHex,
          feeRateSatPerByte: req.feeRateSatPerByte,
          tokenTransfer,
          opReturnText: req.opReturnText,
          prefix: req.prefix,
          feeSponsor: req.feeSponsor,
        },
        (stage, fraction) => {
          post({ id: req.id, type: "progress", stage, fraction });
        }
      );

      for (const used of tx.usedLmsLeaves) {
        const floorKey = `${used.vaultId}:${used.legIndex}`;
        const prev = workerLmsMinNextQ.get(floorKey) ?? 0;
        workerLmsMinNextQ.set(floorKey, Math.max(prev, used.usedQ + 1));
      }

      post({ id: req.id, type: "sign_spend_result", tx });
      return;
    }

    if (req.type === "sign_sweep_batch") {
      const utxos = hydrateWorkerSpendUtxos(req.utxos, req.prefix);
      const batch = buildAndSignVaultSweepBatch(
        {
          utxos,
          recipientAddress: req.recipientAddress,
          changeLockingScriptHex: req.changeLockingScriptHex,
          feeRateSatPerByte: req.feeRateSatPerByte,
          opReturnText: req.opReturnText,
          prefix: req.prefix,
        },
        (stage, fraction) => {
          post({ id: req.id, type: "progress", stage, fraction });
        }
      );

      for (const used of batch.usedLmsLeaves) {
        const floorKey = `${used.vaultId}:${used.legIndex}`;
        const prev = workerLmsMinNextQ.get(floorKey) ?? 0;
        workerLmsMinNextQ.set(floorKey, Math.max(prev, used.usedQ + 1));
      }

      post({ id: req.id, type: "sign_sweep_batch_result", batch });
      return;
    }

    if (req.type === "generate_mnemonic") {
      const mnemonic = generatePqVaultMnemonic(req.wordCount === 24 ? 256 : 128);
      post({ id: req.id, type: "generate_mnemonic_result", mnemonic });
      return;
    }

    if (req.type === "validate_mnemonic") {
      const res = validatePqMnemonic(req.mnemonic);
      post({
        id: req.id,
        type: "validate_mnemonic_result",
        valid: res.valid,
        ...(res.valid ? {} : { error: res.error }),
      });
      return;
    }

    if (req.type === "verify_raw_tx") {
      const sourceOutputs = req.sourceOutputs.map((o) => ({
        lockingBytecode: hexToBytes(o.lockingScriptHex),
        valueSatoshis: BigInt(o.valueSat),
        ...(o.token ? { token: fulcrumTokenToLibauth(o.token) } : {}),
      }));
      const verification = verifyTransactionWithLibauth(req.rawTxHex, sourceOutputs);
      post({ id: req.id, type: "verify_raw_tx_result", verification });
      return;
    }
  } catch (err) {
    post({
      id: req.id,
      type: "error",
      message: err instanceof Error ? err.message : String(err),
    });
  }
};

post({ id: 0, type: "ready" });
