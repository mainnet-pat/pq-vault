"use client";

import type {
  SerializableExtraRecipient,
  SerializableTokenTransferSpec,
  SerializableVaultSpendUtxo,
  VaultWorkerRequest,
  VaultWorkerResponse,
} from "@/workers/vault.worker";
import type { CashAddrPrefix } from "../bch/cashaddr";
import type { BchNetworkId } from "../network/config";
import type { FulcrumTokenData, FulcrumUtxo } from "../network/fulcrum";
import type {
  AnyEncryptedVaultBackup,
  EncryptedVaultBundleV1,
  VaultLockingType,
  VaultProfileId,
  VaultRecord,
} from "./public";
import type { CustomLegInput } from "./derivation";
import type { SignedVaultSweepBatch, SignedVaultTransaction } from "./transactions";
import type { LibauthTxVerificationResult } from "./vm";

type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;

export interface VaultCryptoProgress {
  stage: string;
  fraction: number;
}

interface PendingJob {
  resolve: (res: VaultWorkerResponse) => void;
  reject: (err: Error) => void;
  onProgress?: (p: VaultCryptoProgress) => void;
}

class VaultWorkerClient {
  private worker: Worker | null = null;
  private readyPromise: Promise<Worker> | null = null;
  private nextId = 1;
  private pending = new Map<number, PendingJob>();

  private getReadyWorker(): Promise<Worker> {
    if (this.readyPromise) {
      return this.readyPromise;
    }

    const worker = new Worker(new URL("../../workers/vault.worker.ts", import.meta.url));
    this.worker = worker;

    let isReady = false;
    let settleReady: ((w: Worker) => void) | null = null;
    let rejectReady: ((err: Error) => void) | null = null;

    const failWorker = (error: Error) => {
      if (startupTimer !== null) {
        clearTimeout(startupTimer);
        startupTimer = null;
      }
      if (!isReady && rejectReady) {
        const rejectFn = rejectReady;
        rejectReady = null;
        settleReady = null;
        rejectFn(error);
      }
      for (const [, job] of this.pending) job.reject(error);
      this.pending.clear();
      if (this.worker === worker) {
        this.worker = null;
        this.readyPromise = null;
      }
      worker.terminate();
    };

    let startupTimer: ReturnType<typeof setTimeout> | null = setTimeout(() => {
      failWorker(new Error("PQVault Web Worker timed out during initialization"));
    }, 20_000);

    const readyPromise = new Promise<Worker>((resolve, reject) => {
      settleReady = resolve;
      rejectReady = reject;
    });

    worker.onmessage = (event: MessageEvent<VaultWorkerResponse>) => {
      const msg = event.data;
      if (msg.type === "ready") {
        if (startupTimer !== null) {
          clearTimeout(startupTimer);
          startupTimer = null;
        }
        if (!isReady) {
          isReady = true;
          const resolveFn = settleReady;
          settleReady = null;
          rejectReady = null;
          resolveFn?.(worker);
        }
        return;
      }

      const job = this.pending.get(msg.id);
      if (!job) return;
      if (msg.type === "progress") {
        job.onProgress?.({ stage: msg.stage, fraction: msg.fraction });
        return;
      }
      this.pending.delete(msg.id);
      if (msg.type === "error") {
        job.reject(new Error(msg.message));
      } else {
        job.resolve(msg);
      }
    };

    worker.onerror = (err) => {
      failWorker(new Error(err.message || "PQVault Web Worker crashed"));
    };

    worker.onmessageerror = () => {
      failWorker(new Error("PQVault Web Worker message deserialization failed"));
    };

    this.readyPromise = readyPromise;
    return readyPromise;
  }

  warmup(): Promise<void> {
    try {
      return this.getReadyWorker().then(() => undefined);
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
  }

  private async run(
    req: DistributiveOmit<VaultWorkerRequest, "id">,
    onProgress?: (p: VaultCryptoProgress) => void
  ): Promise<VaultWorkerResponse> {
    const worker = await this.getReadyWorker();
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject, onProgress });
      try {
        worker.postMessage({ ...req, id });
      } catch (err) {
        this.pending.delete(id);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  async unlockFromWallet(params: {
    signatureBase64: string;
    quantumPassphrase: string;
    network: BchNetworkId;
    version: VaultProfileId;
    lockingType?: VaultLockingType;
    customLegs?: CustomLegInput[];
    startIndex: number;
    count: number;
    onProgress?: (p: VaultCryptoProgress) => void;
  }): Promise<{ quantumSafe: boolean; vaults: VaultRecord[] }> {
    const { onProgress, ...rest } = params;
    const res = await this.run({ type: "unlock_wallet", ...rest }, onProgress);
    if (res.type !== "unlock_result") throw new Error(`Unexpected response: ${res.type}`);
    return { quantumSafe: res.quantumSafe, vaults: res.vaults };
  }

  async unlockFromMnemonic(params: {
    mnemonic: string;
    passphrase: string;
    network: BchNetworkId;
    version: VaultProfileId;
    lockingType?: VaultLockingType;
    customLegs?: CustomLegInput[];
    startIndex: number;
    count: number;
    onProgress?: (p: VaultCryptoProgress) => void;
  }): Promise<{ quantumSafe: boolean; vaults: VaultRecord[] }> {
    const { onProgress, ...rest } = params;
    const res = await this.run({ type: "unlock_mnemonic", ...rest }, onProgress);
    if (res.type !== "unlock_result") throw new Error(`Unexpected response: ${res.type}`);
    return { quantumSafe: res.quantumSafe, vaults: res.vaults };
  }

  async deriveBatch(params: {
    network: BchNetworkId;
    version: VaultProfileId;
    lockingType?: VaultLockingType;
    customLegs?: CustomLegInput[];
    startIndex: number;
    count: number;
    label?: string;
    onProgress?: (p: VaultCryptoProgress) => void;
  }): Promise<VaultRecord[]> {
    const { onProgress, ...rest } = params;
    const res = await this.run({ type: "derive_batch", ...rest }, onProgress);
    if (res.type !== "derive_batch_result") throw new Error(`Unexpected response: ${res.type}`);
    return res.vaults;
  }

  async importSecret(params: {
    seckeyOrSeedHex: string;
    network: BchNetworkId;
    version?: VaultProfileId;
    lockingType?: VaultLockingType;
    label?: string;
    onProgress?: (p: VaultCryptoProgress) => void;
  }): Promise<VaultRecord> {
    const { onProgress, ...rest } = params;
    const res = await this.run({ type: "import_secret", ...rest }, onProgress);
    if (res.type !== "import_secret_result") throw new Error(`Unexpected response: ${res.type}`);
    return res.vault;
  }

  async importEncryptedBackup(params: {
    backup: AnyEncryptedVaultBackup;
    backupPassphrase: string;
    expectedNetwork: BchNetworkId;
    labelOverride?: string;
    onProgress?: (p: VaultCryptoProgress) => void;
  }): Promise<{ vault: VaultRecord; lmsMinNextQByLeg?: Record<number, number> }> {
    const { onProgress, ...rest } = params;
    const res = await this.run({ type: "import_encrypted_backup", ...rest }, onProgress);
    if (res.type !== "import_secret_result") throw new Error(`Unexpected response: ${res.type}`);
    return {
      vault: res.vault,
      ...(res.lmsMinNextQByLeg ? { lmsMinNextQByLeg: res.lmsMinNextQByLeg } : {}),
    };
  }

  async exportEncryptedBackup(params: {
    vaultId: string;
    backupPassphrase: string;
    lmsMinNextQByLeg?: Record<number, number>;
    onProgress?: (p: VaultCryptoProgress) => void;
  }): Promise<AnyEncryptedVaultBackup> {
    const { onProgress, ...rest } = params;
    const res = await this.run({ type: "export_encrypted_backup", ...rest }, onProgress);
    if (res.type !== "export_backup_result") throw new Error(`Unexpected response: ${res.type}`);
    return res.backup;
  }

  async exportEncryptedBundle(params: {
    network: BchNetworkId;
    vaultIds: string[];
    backupPassphrase: string;
    lmsMinNextQByVaultId?: Record<string, Record<number, number>>;
    onProgress?: (p: VaultCryptoProgress) => void;
  }): Promise<EncryptedVaultBundleV1> {
    const { onProgress, ...rest } = params;
    const res = await this.run({ type: "export_encrypted_bundle", ...rest }, onProgress);
    if (res.type !== "export_bundle_result") throw new Error(`Unexpected response: ${res.type}`);
    return res.bundle;
  }

  async importEncryptedBundle(params: {
    bundle: EncryptedVaultBundleV1;
    backupPassphrase: string;
    expectedNetwork: BchNetworkId;
    onProgress?: (p: VaultCryptoProgress) => void;
  }): Promise<{
    vaults: VaultRecord[];
    lmsMinNextQByVaultId: Record<string, Record<number, number>>;
  }> {
    const { onProgress, ...rest } = params;
    const res = await this.run({ type: "import_encrypted_bundle", ...rest }, onProgress);
    if (res.type !== "import_bundle_result") throw new Error(`Unexpected response: ${res.type}`);
    return {
      vaults: res.vaults,
      lmsMinNextQByVaultId: res.lmsMinNextQByVaultId,
    };
  }

  async lockVault(vaultId: string): Promise<void> {
    if (!this.worker) return;
    try {
      await this.run({ type: "lock_vault", vaultId });
    } catch {
      // ignore if worker already terminated
    }
  }

  async lockAll(): Promise<void> {
    const activeWorker = this.worker;
    if (!activeWorker) return;

    const forceTerminate = () => {
      const err = new Error("Vault session locked");
      for (const [, job] of this.pending) job.reject(err);
      this.pending.clear();
      if (this.worker === activeWorker) {
        this.worker = null;
        this.readyPromise = null;
      }
      try {
        activeWorker.terminate();
      } catch {
        // ignore termination errors
      }
    };

    if (this.pending.size > 0) {
      forceTerminate();
      return;
    }

    let timer: ReturnType<typeof setTimeout> | null = null;
    try {
      await Promise.race([
        this.run({ type: "lock_all" }),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new Error("lock_all timeout")), 300);
        }),
      ]);
    } catch {
      // fall through to terminate worker
    } finally {
      if (timer !== null) clearTimeout(timer);
      // Always terminate worker on Lock so immutable JS secret strings are reclaimed from heap
      forceTerminate();
    }
  }

  async signSpend(params: {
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
    onProgress?: (p: VaultCryptoProgress) => void;
  }): Promise<SignedVaultTransaction> {
    const { onProgress, ...rest } = params;
    const res = await this.run({ type: "sign_spend", ...rest }, onProgress);
    if (res.type !== "sign_spend_result") throw new Error(`Unexpected response: ${res.type}`);
    return res.tx;
  }

  async signSweepBatch(params: {
    utxos: SerializableVaultSpendUtxo[];
    recipientAddress: string;
    changeLockingScriptHex: string;
    feeRateSatPerByte: number;
    opReturnText?: string;
    prefix: CashAddrPrefix;
    onProgress?: (p: VaultCryptoProgress) => void;
  }): Promise<SignedVaultSweepBatch> {
    const { onProgress, ...rest } = params;
    const res = await this.run({ type: "sign_sweep_batch", ...rest }, onProgress);
    if (res.type !== "sign_sweep_batch_result") throw new Error(`Unexpected response: ${res.type}`);
    return res.batch;
  }

  async generateMnemonic(wordCount: 12 | 24 = 12): Promise<string> {
    const res = await this.run({ type: "generate_mnemonic", wordCount });
    if (res.type !== "generate_mnemonic_result") {
      throw new Error(`Unexpected response: ${res.type}`);
    }
    return res.mnemonic;
  }

  async validateMnemonic(mnemonic: string): Promise<{ valid: boolean; error?: string }> {
    const res = await this.run({ type: "validate_mnemonic", mnemonic });
    if (res.type !== "validate_mnemonic_result") {
      throw new Error(`Unexpected response: ${res.type}`);
    }
    return { valid: res.valid, error: res.error };
  }

  async verifyRawTx(params: {
    rawTxHex: string;
    sourceOutputs: Array<{
      lockingScriptHex: string;
      valueSat: string;
      token?: FulcrumTokenData;
    }>;
  }): Promise<LibauthTxVerificationResult> {
    const res = await this.run({ type: "verify_raw_tx", ...params });
    if (res.type !== "verify_raw_tx_result") throw new Error(`Unexpected response: ${res.type}`);
    return res.verification;
  }
}

let singleton: VaultWorkerClient | null = null;

export function getVaultWorker(): VaultWorkerClient {
  if (!singleton) singleton = new VaultWorkerClient();
  return singleton;
}
