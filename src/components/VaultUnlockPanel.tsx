"use client";

import React, { useEffect, useMemo, useRef, useState } from "react";
import { toast } from "sonner";
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  CheckCircle2,
  Copy,
  Eye,
  EyeOff,
  FileUp,
  KeyRound,
  Lock,
  PlusCircle,
  Radio,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Upload,
  Wallet,
  X,
} from "lucide-react";
import { useWallet } from "@/contexts/WalletContext";
import {
  type AnyEncryptedVaultBackup,
  type CustomLegInput,
  type EncryptedVaultBundleV1,
  LATTICE_SAFETY_WARNING,
  QUANTUM_SAFE_MIN_BITS,
  type PqLegKind,
  type VaultLockingType,
  type VaultProfileId,
  type VaultRecord,
  buildWalletAnchorMessage,
  createWatchOnlyVault,
  describeVaultSpecBadge,
  estimatePassphraseBits,
  inspectBip39Words,
  specUsesLattice,
} from "@/lib/vault/public";
import type { UnlockSkewWarning } from "@/lib/vault/session-state";
import { getVaultWorker } from "@/lib/vault/worker-client";
import { BCH_NETWORKS, MAINNET_PROOFS } from "@/lib/network/config";
import { formatSatsToBch, truncateMiddle } from "@/lib/format";
import {
  DEFAULT_CUSTOM_LEGS,
  VaultSchemePicker,
  validateCustomLegsForUi,
} from "./VaultSchemePicker";

export type { UnlockSkewWarning };

function replaceWordAtPosition(text: string, oneBasedIdx: number, replacement: string): string {
  const words = text
    .trim()
    .split(/\s+/)
    .filter((w) => w.length > 0);
  if (oneBasedIdx < 1 || oneBasedIdx > words.length) return text;
  words[oneBasedIdx - 1] = replacement;
  return words.join(" ");
}

const NO_PW_MGR_PROPS = {
  autoComplete: "off",
  autoCorrect: "off",
  autoCapitalize: "off",
  spellCheck: false,
  "data-1p-ignore": "true",
  "data-lpignore": "true",
  "data-bwignore": "true",
  "data-form-type": "other",
} as const;

type PrimaryIntent = "create" | "open" | "import";
type DerivationMethod = "wallet-passphrase" | "pq-mnemonic";
type SigningStep = null | "sig1" | "sig2" | "validating";

export function VaultUnlockPanel({
  isBusy,
  progress,
  canClose = false,
  unlockOnlyTarget = null,
  skewWarning = null,
  onDismissSkewWarning,
  onConfirmSkewUnlock,
  onClose,
  onOpenConnectModal,
  onUnlockWithWallet,
  onUnlockWithMnemonic,
  onAddWatchVault,
  onImportSecret,
  onImportEncryptedBackup,
  onImportEncryptedBundle,
  onOpenBroadcastModal,
}: {
  isBusy: boolean;
  progress: { stage: string; fraction: number } | null;
  canClose?: boolean;
  unlockOnlyTarget?: VaultRecord | null;
  skewWarning?: UnlockSkewWarning | null;
  onDismissSkewWarning?: () => void;
  onConfirmSkewUnlock?: () => void;
  onClose?: () => void;
  onOpenConnectModal: () => void;
  onUnlockWithWallet: (
    signatureBase64: string,
    passphrase: string,
    intent: "create" | "open",
    opts?: {
      profile: VaultProfileId;
      lockingType?: VaultLockingType;
      customLegs?: CustomLegInput[];
    }
  ) => Promise<"committed" | "skew">;
  onUnlockWithMnemonic: (
    mnemonic: string,
    passphrase: string,
    intent: "create" | "open",
    opts?: {
      profile: VaultProfileId;
      lockingType?: VaultLockingType;
      customLegs?: CustomLegInput[];
    }
  ) => Promise<"committed" | "skew">;
  onAddWatchVault: (vault: VaultRecord) => void;
  onImportSecret: (params: {
    seckeyOrSeedHex: string;
    lockingType?: VaultLockingType;
    label?: string;
  }) => Promise<void>;
  onImportEncryptedBackup: (params: {
    backup: AnyEncryptedVaultBackup;
    backupPassphrase: string;
    labelOverride?: string;
  }) => Promise<void>;
  onImportEncryptedBundle?: (params: {
    bundle: EncryptedVaultBundleV1;
    backupPassphrase: string;
  }) => Promise<void>;
  onOpenBroadcastModal?: () => void;
}) {
  const { connected, address, walletName, network, signMessage } = useWallet();
  const netCfg = BCH_NETWORKS[network];
  const isUnlockOnly = Boolean(unlockOnlyTarget);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const panelRef = useRef<HTMLDivElement | null>(null);

  const [intent, setIntent] = useState<PrimaryIntent>(
    isUnlockOnly || canClose ? "open" : "create"
  );
  const [method, setMethod] = useState<DerivationMethod>(
    unlockOnlyTarget?.sourceMode === "wallet-passphrase" ? "wallet-passphrase" : "pq-mnemonic"
  );
  const [selectedProfile, setSelectedProfile] = useState<VaultProfileId>(
    unlockOnlyTarget?.version ?? "hybrid"
  );
  const [selectedLockingType, setSelectedLockingType] = useState<VaultLockingType>(
    unlockOnlyTarget ? (unlockOnlyTarget.spec.lockingType ?? "p2sh32") : "p2sh20"
  );
  const [customLegs, setCustomLegs] = useState<CustomLegInput[]>(DEFAULT_CUSTOM_LEGS);

  // Wallet + Passphrase (mask by default when opening an existing vault!)
  const [quantumPass, setQuantumPass] = useState("");
  const [showPass, setShowPass] = useState(!(isUnlockOnly || canClose));
  const [allowWeakPass, setAllowWeakPass] = useState(false);
  const [allowCustomNonBip39, setAllowCustomNonBip39] = useState(false);
  const [confirmedSavedPass, setConfirmedSavedPass] = useState(false);

  // PQ Seed Only
  const [mnemonic, setMnemonic] = useState("");
  const [mnemonicPass, setMnemonicPass] = useState("");
  const [showMnemonicPass, setShowMnemonicPass] = useState(false);
  const [copiedMnemonic, setCopiedMnemonic] = useState(false);
  const [isGeneratingMnemonic, setIsGeneratingMnemonic] = useState(false);
  const [confirmedSavedSeed, setConfirmedSavedSeed] = useState(false);

  // Import / Watch - explicit mode prevents 48B LMS pubkey vs 48B SLH-DSA secret seed ambiguity!
  const [importMode, setImportMode] = useState<"backup" | "watch" | "secret">("backup");
  const [importLockingType, setImportLockingType] = useState<VaultLockingType>("p2sh20");
  const [showImportFormat, setShowImportFormat] = useState(false);
  const [importInput, setImportInput] = useState("");
  const [showImportSecret, setShowImportSecret] = useState(false);
  const [importLabel, setImportLabel] = useState("");
  const [backupDecryptPass, setBackupDecryptPass] = useState("");
  const [loadedFileName, setLoadedFileName] = useState<string | null>(null);

  // Local async signing feedback & error
  const [signingStep, setSigningStep] = useState<SigningStep>(null);
  const [error, setError] = useState<string | null>(null);

  const busy = isBusy || signingStep !== null;

  useEffect(() => {
    void getVaultWorker().warmup().catch(() => undefined);
  }, []);

  useEffect(() => {
    if (unlockOnlyTarget) {
      setIntent("open");
      setSelectedProfile(unlockOnlyTarget.version);
      setSelectedLockingType(unlockOnlyTarget.spec.lockingType ?? "p2sh32");
      if (unlockOnlyTarget.version === "composite") {
        setCustomLegs(
          unlockOnlyTarget.spec.legs.map((l) => ({
            kind: l.kind,
            ...(l.external ? { externalPubkeyHex: l.pubkeyHex } : {}),
            ...(l.label ? { label: l.label } : {}),
          }))
        );
      } else if (unlockOnlyTarget.version === "hybrid-escape") {
        const pq1: PqLegKind =
          unlockOnlyTarget.spec.legs[1]?.kind &&
          unlockOnlyTarget.spec.legs[1].kind !== "secp256k1"
            ? (unlockOnlyTarget.spec.legs[1].kind as PqLegKind)
            : "slhdsa-128s";
        const pq2: PqLegKind = unlockOnlyTarget.spec.escapePqKind ?? "slhdsa-128s";
        setCustomLegs([{ kind: "secp256k1" }, { kind: pq1 }, { kind: pq2 }]);
      }
      if (unlockOnlyTarget.sourceMode === "pq-mnemonic") setMethod("pq-mnemonic");
      else if (unlockOnlyTarget.sourceMode === "wallet-passphrase") setMethod("wallet-passphrase");
      setShowPass(false);
      setError(null);
    }
  }, [unlockOnlyTarget]);

  useEffect(() => {
    const panelEl = panelRef.current;
    return () => {
      setQuantumPass("");
      setMnemonic("");
      setMnemonicPass("");
      setImportInput("");
      setBackupDecryptPass("");
      if (panelEl) {
        panelEl.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>("input, textarea").forEach((el) => {
          if (el.type !== "checkbox" && el.type !== "radio" && el.type !== "file") {
            el.value = "";
          }
        });
      }
    };
  }, []);

  useEffect(() => {
    if (!unlockOnlyTarget && network === "mainnet") {
      setSelectedProfile("hybrid");
    }
  }, [network, unlockOnlyTarget]);

  // Allow Escape to close when unlock panel is an overlay on top of an active workspace
  useEffect(() => {
    if (!canClose || !onClose || busy) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setQuantumPass("");
        setMnemonic("");
        setMnemonicPass("");
        setImportInput("");
        setBackupDecryptPass("");
        onClose();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [canClose, onClose, busy]);

  const effectiveIntent: PrimaryIntent = isUnlockOnly ? "open" : intent;
  const isCreating = effectiveIntent === "create";
  const hasTypedPass = quantumPass.trim().length > 0;
  const hasTypedMnemonic = mnemonic.trim().length > 0;
  const passStrength = estimatePassphraseBits(quantumPass);
  const isPassBelowPq = passStrength.bits < QUANTUM_SAFE_MIN_BITS;

  const passWordCheck = useMemo(() => inspectBip39Words(quantumPass), [quantumPass]);
  const mnemonicWordCheck = useMemo(() => inspectBip39Words(mnemonic), [mnemonic]);

  const passHasBip39Typo =
    passWordCheck.looksLikeBip39 &&
    (passWordCheck.invalidWords.length > 0 ||
      !passWordCheck.validWordCount ||
      passWordCheck.checksumValid === false);

  const mnemonicHasTypo =
    hasTypedMnemonic &&
    (mnemonicWordCheck.invalidWords.length > 0 ||
      !mnemonicWordCheck.validWordCount ||
      mnemonicWordCheck.checksumValid === false);

  const detectedBackupInfo = useMemo(() => {
    const t = importInput.trim();
    if (!t.startsWith("{")) return null;
    try {
      const parsed = JSON.parse(t) as { format?: string; vaultCount?: number };
      if (parsed.format === "pqvault-encrypted-bundle-v1") {
        return {
          isBundle: true,
          vaultCount: typeof parsed.vaultCount === "number" ? parsed.vaultCount : 1,
        };
      }
      if (parsed.format === "pqvault-encrypted-backup-v3") {
        return { isBundle: false, vaultCount: 1 };
      }
      return null;
    } catch {
      return null;
    }
  }, [importInput]);
  const isEncryptedBackupJson = Boolean(detectedBackupInfo);

  const effectiveProfile: VaultProfileId = unlockOnlyTarget?.version ?? selectedProfile;
  const effectiveLockingType: VaultLockingType =
    unlockOnlyTarget?.spec.lockingType ?? selectedLockingType;
  const schemeValidation = useMemo(
    () => validateCustomLegsForUi(effectiveProfile, customLegs),
    [effectiveProfile, customLegs]
  );

  const clearSensitiveInputs = (targetIntent?: PrimaryIntent) => {
    setQuantumPass("");
    setMnemonic("");
    setMnemonicPass("");
    setShowMnemonicPass(false);
    setImportInput("");
    setShowImportSecret(false);
    setImportLabel("");
    setBackupDecryptPass("");
    setLoadedFileName(null);
    setShowPass((targetIntent ?? effectiveIntent) === "create");
    setAllowWeakPass(false);
    setAllowCustomNonBip39(false);
    setConfirmedSavedPass(false);
    setConfirmedSavedSeed(false);
    setError(null);
  };

  const switchIntent = (next: PrimaryIntent) => {
    if (next === intent || busy) return;
    setIntent(next);
    clearSensitiveInputs(next);
    if (next === "open") {
      setSelectedProfile("hybrid");
      setSelectedLockingType("p2sh20");
      setShowPass(false);
    }
  };

  const switchMethod = (next: DerivationMethod) => {
    if (next === method || busy) return;
    setMethod(next);
    clearSensitiveInputs(effectiveIntent);
  };

  const handleWalletUnlock = async () => {
    if (busy) return;
    setError(null);
    if (!connected) {
      onOpenConnectModal();
      return;
    }
    const trimmedPass = quantumPass.trim();
    if (!trimmedPass) {
      setError(
        isCreating ? "Generate or enter a Quantum Passphrase." : "Enter your saved Quantum Passphrase."
      );
      return;
    }
    if (passHasBip39Typo && !allowCustomNonBip39) {
      setError("Fix the highlighted word or checksum issue (or confirm a custom passphrase).");
      return;
    }
    if (isPassBelowPq && !allowWeakPass) {
      setError(`Passphrase is ~${passStrength.bits} bits (below ${QUANTUM_SAFE_MIN_BITS}-bit PQ target).`);
      return;
    }
    if (!schemeValidation.ok) {
      setError(schemeValidation.error ?? "Fix custom vault composition before continuing.");
      return;
    }
    if (isCreating && !confirmedSavedPass) {
      setError("Confirm you saved this passphrase offline before creating your vault.");
      return;
    }

    try {
      const msg = buildWalletAnchorMessage(network);
      setSigningStep("sig1");
      const sig1 = await signMessage({
        message: msg,
        userPrompt: "Sign private off-chain anchor (1/2) for PQVault",
      });
      setSigningStep("sig2");
      const sig2 = await signMessage({
        message: msg,
        userPrompt: "Confirm off-chain anchor (2/2) for PQVault",
      });
      if (sig1.trim() !== sig2.trim()) {
        throw new Error(
          "Your wallet returned non-deterministic signatures. Switch to PQ Seed Only instead."
        );
      }
      setSigningStep(null);

      const outcome = await onUnlockWithWallet(sig1, trimmedPass, isCreating ? "create" : "open", {
        profile: effectiveProfile,
        lockingType: effectiveLockingType,
        customLegs:
          effectiveProfile === "composite" || effectiveProfile === "hybrid-escape"
            ? customLegs
            : undefined,
      });
      if (outcome === "committed") clearSensitiveInputs();
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Failed to unlock vault";
      setError(msg);
      toast.error(msg);
    } finally {
      setSigningStep(null);
    }
  };

  const handleMnemonicUnlock = async () => {
    if (busy) return;
    setError(null);
    const trimmed = mnemonic.trim().replace(/\s+/g, " ").toLowerCase();
    if (!trimmed) {
      setError(isCreating ? "Generate a 12-word PQ seed first." : "Enter your saved 12-word PQ seed.");
      return;
    }
    if (mnemonicHasTypo) {
      setError("Fix the highlighted seed word or checksum issue before continuing.");
      return;
    }
    if (!schemeValidation.ok) {
      setError(schemeValidation.error ?? "Fix custom vault composition before continuing.");
      return;
    }
    if (isCreating && !confirmedSavedSeed) {
      setError("Confirm you saved this 12-word PQ seed offline before creating your vault.");
      return;
    }
    try {
      setSigningStep("validating");
      const validation = await getVaultWorker().validateMnemonic(trimmed);
      setSigningStep(null);
      if (!validation.valid) {
        setError(validation.error || "Enter a valid 12-word (or 24-word) BIP-39 PQ seed.");
        return;
      }
      const outcome = await onUnlockWithMnemonic(
        trimmed,
        mnemonicPass,
        isCreating ? "create" : "open",
        {
          profile: effectiveProfile,
          lockingType: effectiveLockingType,
          customLegs:
            effectiveProfile === "composite" || effectiveProfile === "hybrid-escape"
              ? customLegs
              : undefined,
        }
      );
      if (outcome === "committed") clearSensitiveInputs();
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Failed to unlock vault";
      setError(msg);
      toast.error(msg);
    } finally {
      setSigningStep(null);
    }
  };

  const handleBackupFileSelected = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    try {
      const text = await file.text();
      setImportInput(text.trim());
      setLoadedFileName(file.name);
      setError(null);
    } catch {
      setError("Could not read selected file.");
    }
  };

  const handleImport = async () => {
    if (busy) return;
    setError(null);
    const trimmed = importInput.trim();
    if (!trimmed) {
      setError("Upload a backup file or paste a backup JSON, secret key, or 32-byte public key.");
      return;
    }
    try {
      if (trimmed.startsWith("{")) {
        const parsed = JSON.parse(trimmed) as Omit<Partial<AnyEncryptedVaultBackup>, "format"> & {
          format?: string;
          slhdsa?: { seckey_hex?: string; seed_hex?: string; pubkey32_hex?: string };
          seckeyHex?: string;
          seed48Hex?: string;
          pubkey32Hex?: string;
          label?: string;
          version?: string;
        };
        if (parsed.format === "pqvault-encrypted-bundle-v1") {
          if (!backupDecryptPass) {
            setError("Enter the backup passphrase to decrypt this multi-vault bundle.");
            return;
          }
          if (!onImportEncryptedBundle) {
            throw new Error("Multi-vault bundle import handler is unavailable.");
          }
          await onImportEncryptedBundle({
            bundle: parsed as unknown as EncryptedVaultBundleV1,
            backupPassphrase: backupDecryptPass,
          });
          clearSensitiveInputs();
          toast.success("Decrypted and restored encrypted vault bundle");
          return;
        }
        if (parsed.format === "pqvault-encrypted-backup-v3") {
          if (!backupDecryptPass) {
            setError("Enter the backup passphrase to decrypt this file.");
            return;
          }
          await onImportEncryptedBackup({
            backup: parsed as AnyEncryptedVaultBackup,
            backupPassphrase: backupDecryptPass,
            labelOverride: importLabel.trim() || undefined,
          });
          clearSensitiveInputs();
          toast.success("Decrypted and opened vault");
          return;
        }
        const secret =
          parsed.seckeyHex ||
          parsed.seed48Hex ||
          parsed.slhdsa?.seckey_hex ||
          parsed.slhdsa?.seed_hex;
        const pub = parsed.pubkey32Hex || parsed.slhdsa?.pubkey32_hex;
        if (secret) {
          await onImportSecret({
            seckeyOrSeedHex: secret,
            lockingType: importLockingType,
            label: importLabel.trim() || parsed.label || "Imported Vault",
          });
          clearSensitiveInputs();
          toast.success("Imported vault into RAM");
          return;
        }
        if (pub) {
          const rec = createWatchOnlyVault({
            pubkey32Hex: pub,
            network,
            lockingType: importLockingType,
            label: importLabel.trim() || parsed.label || "Watch Vault",
          });
          onAddWatchVault(rec);
          clearSensitiveInputs();
          toast.success(`Watching ${rec.label}`);
          return;
        }
        throw new Error("JSON does not contain a valid backup, key, or public key.");
      }

      const hexClean = trimmed.replace(/^0x/i, "").toLowerCase();
      if (importMode === "backup") {
        throw new Error(
          "Expected an encrypted PQVault backup JSON file. Switch mode to Watch-Only Public Key or Raw Secret Key for hex imports."
        );
      }
      if (importMode === "watch") {
        if (hexClean.length === 80) {
          // 40B LMS-192 public key
          const rec = createWatchOnlyVault({
            spec: { profile: "composite", legs: [{ kind: "lms-m24-h5", pubkeyHex: hexClean }] },
            network,
            lockingType: importLockingType,
            label: importLabel.trim() || undefined,
          });
          onAddWatchVault(rec);
        } else if (
          hexClean.length === 64 ||
          hexClean.length === 66 ||
          hexClean.length === 96 ||
          hexClean.length === 196 ||
          hexClean.length === 1794
        ) {
          const rec = createWatchOnlyVault({
            pubkey32Hex: hexClean,
            network,
            lockingType: importLockingType,
            label: importLabel.trim() || undefined,
          });
          onAddWatchVault(rec);
        } else {
          throw new Error(
            "Expected a public key hex: 32B SLH-DSA (64 hex), 48B LMS-256 (96 hex), 98B Hybrid + Escape (196 hex: 66B compound_pk || 32B H_escape), or 897B FN-DSA-512 (1,794 hex)."
          );
        }
        clearSensitiveInputs();
        toast.success("Added watch-only vault");
      } else {
        if (hexClean.length === 96 || hexClean.length === 128 || hexClean.length === 2562) {
          await onImportSecret({
            seckeyOrSeedHex: hexClean,
            lockingType: importLockingType,
            label: importLabel.trim() || undefined,
          });
          clearSensitiveInputs();
          toast.success("Imported vault into RAM");
        } else {
          throw new Error(
            "Expected a raw secret key hex: 48B SLH-DSA seed (96 hex), 64B SLH-DSA key (128 hex), or 1,281B FN-DSA-512 key (2,562 hex)."
          );
        }
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Invalid import input");
    }
  };

  const loadMainnetProof = () => {
    const proof = MAINNET_PROOFS.v2CashTokens;
    onAddWatchVault(
      createWatchOnlyVault({
        pubkey32Hex: proof.pubkey32Hex,
        network: "mainnet",
        label: proof.label,
      })
    );
    if (network === "mainnet") toast.success("Loaded live BCH Mainnet proof");
  };

  const renderWordIssues = (
    check: ReturnType<typeof inspectBip39Words>,
    onPickSuggestion: (idx: number, sug: string) => void,
    footer?: React.ReactNode
  ) => (
    <div className="space-y-2 rounded-xl border border-[#F2B8B5] bg-[#FDECEC] p-3 text-xs text-[#7A1C1F]">
      {check.invalidWords.length > 0 ? (
        <div className="space-y-1.5">
          <div className="font-semibold text-[#9B2226]">
            Not in BIP-39 word list ({check.invalidWords.length}):
          </div>
          {check.invalidWords.slice(0, 4).map((issue) => (
            <div
              key={`${issue.index}:${issue.word}`}
              className="flex flex-wrap items-center gap-1.5"
            >
              <span className="font-mono font-semibold text-[#17202A]">
                #{issue.index} &ldquo;{issue.word}&rdquo;
              </span>
              {issue.suggestions.length > 0 && (
                <>
                  <span className="text-[#9B2226]/75">→</span>
                  {issue.suggestions.map((sug) => (
                    <button
                      key={sug}
                      type="button"
                      onClick={() => onPickSuggestion(issue.index, sug)}
                      className="rounded-md border border-[#E8A3A0] bg-white px-1.5 py-0.5 font-mono text-[11px] font-semibold text-[#9B2226] transition hover:bg-[#FADADA]"
                    >
                      {sug}
                    </button>
                  ))}
                </>
              )}
            </div>
          ))}
        </div>
      ) : !check.validWordCount ? (
        <div>
          <strong className="text-[#9B2226]">{check.wordCount} words entered</strong> - expected 12 (or
          24) words.
        </div>
      ) : (
        <div>
          <strong className="text-[#9B2226]">Checksum mismatch:</strong> words are valid English
          BIP-39 words, but at least one word is wrong or swapped.
        </div>
      )}
      {footer}
    </div>
  );

  const walletCtaLabel =
    signingStep === "sig1"
      ? "Approve signature 1 of 2 in wallet…"
      : signingStep === "sig2"
        ? "Confirm signature 2 of 2 in wallet…"
        : isBusy
          ? "Deriving vault…"
          : isCreating
            ? "Create Vault"
            : "Open Vault";

  const mnemonicCtaLabel =
    signingStep === "validating"
      ? "Validating seed…"
      : isBusy
        ? "Deriving vault…"
        : isCreating
          ? "Create Vault"
          : "Open Vault";

  return (
    <div ref={panelRef} className="glass-card rounded-2xl p-6 sm:p-7">
      {/* Header */}
      <div className="mb-5 flex items-start justify-between gap-3">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-[#17202A]">
            {unlockOnlyTarget ? `Unlock ${unlockOnlyTarget.label}` : "PQVault · Post-Quantum BCH"}
          </h1>
          <p className="mt-1 text-sm text-[#52606D]">
            {unlockOnlyTarget
              ? `PQVault never stores your seed, passphrase, or private keys - repaste it to reload ${describeVaultSpecBadge(unlockOnlyTarget.spec)} signing keys into RAM.`
              : "Quantum-resistant Bitcoin Cash vaults. PQVault never stores seeds, passphrases, or private keys in your browser or on any server - signing keys stay in Worker RAM only. Non-secret public vault addresses and settings are cached locally until Sign Out."}
          </p>
          {unlockOnlyTarget && specUsesLattice(unlockOnlyTarget.spec) && (
            <div className="mt-2 inline-flex items-start gap-1.5 rounded-lg border border-[#F3D6A4] bg-[#FEF5E4] px-2.5 py-1.5 text-xs text-[#8F4F0A]">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#C47B1B]" />
              <span>{LATTICE_SAFETY_WARNING}</span>
            </div>
          )}
        </div>
        {canClose && onClose && (
          <button
            type="button"
            disabled={busy}
            onClick={() => {
              clearSensitiveInputs(effectiveIntent);
              onClose();
            }}
            aria-label="Close"
            className="rounded-lg p-1.5 text-[#52606D] transition hover:bg-[#EFECE4] hover:text-[#17202A] disabled:opacity-40"
          >
            <X className="h-5 w-5" />
          </button>
        )}
      </div>

      {/* Skew Guard Interstitial */}
      {skewWarning ? (
        <div className="space-y-4">
          <div
            className={`rounded-xl border p-4 ${
              skewWarning.hardReject
                ? "border-[#F2B8B5] bg-[#FDECEC]"
                : "border-[#F3D6A4] bg-[#FEF5E4]"
            }`}
          >
            <div className="flex items-center gap-2">
              <ShieldAlert
                className={`h-5 w-5 shrink-0 ${
                  skewWarning.hardReject ? "text-[#9B2226]" : "text-[#8F4F0A]"
                }`}
              />
              <h2 className="text-base font-semibold text-[#17202A]">{skewWarning.title}</h2>
            </div>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {skewWarning.markers.map((m) => (
                <span
                  key={m}
                  className={`rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold ${
                    skewWarning.hardReject
                      ? "border-[#F2B8B5] bg-white text-[#9B2226]"
                      : "border-[#F3D6A4] bg-white text-[#8F4F0A]"
                  }`}
                >
                  {m}
                </span>
              ))}
            </div>
            <p className="mt-2 text-xs leading-relaxed text-[#334150]">
              {skewWarning.explanation}
            </p>
          </div>

          <div className="space-y-2 rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-3.5 text-xs">
            {skewWarning.expectedVault && (
              <div className="rounded-lg border border-[#BCE0CF] bg-[#E7F4EE]/75 p-2.5">
                <div className="flex justify-between gap-2">
                  <span className="font-semibold text-[#1B6B4F]">
                    Expected ({skewWarning.expectedVault.label})
                  </span>
                  <span className="tabular-nums font-mono font-semibold text-[#17202A]">
                    {formatSatsToBch(BigInt(skewWarning.expectedVault.balanceSat), netCfg.ticker)}
                  </span>
                </div>
                <div className="mt-1 break-all font-mono text-[11px] text-[#334150]">
                  {skewWarning.expectedVault.address}
                </div>
              </div>
            )}
            <div className="rounded-lg border border-[#E3DDD2] bg-white p-2.5">
              <div className="flex justify-between gap-2">
                <span className="font-semibold text-[#8F4F0A]">Derived from entered secret</span>
                <span className="tabular-nums font-mono text-[#52606D]">
                  {formatSatsToBch(BigInt(skewWarning.derivedBalanceSat), netCfg.ticker)} ·{" "}
                  {skewWarning.derivedTxCount} tx{skewWarning.derivedTxCount === 1 ? "" : "s"}
                </span>
              </div>
              <div className="mt-1 break-all font-mono text-[11px] text-[#52606D]">
                {skewWarning.derivedAddress}
              </div>
            </div>
          </div>

          <div className="flex flex-col gap-2.5 sm:flex-row">
            <button
              type="button"
              onClick={() => {
                clearSensitiveInputs(effectiveIntent);
                onDismissSkewWarning?.();
              }}
              className="flex flex-1 items-center justify-center gap-2 rounded-xl bg-[#1D4E6B] px-4 py-3 text-sm font-semibold text-white transition hover:bg-[#163C54]"
            >
              <ArrowLeft className="h-4 w-4" />
              Go Back &amp; Fix Secret
            </button>
            {!skewWarning.hardReject && onConfirmSkewUnlock && (
              <button
                type="button"
                onClick={() => {
                  onConfirmSkewUnlock();
                  clearSensitiveInputs();
                }}
                className="rounded-xl border border-[#D6CFC2] bg-white px-4 py-3 text-sm font-medium text-[#334150] transition hover:border-[#B9B0A0] hover:text-[#17202A]"
              >
                Open Anyway
              </button>
            )}
          </div>
        </div>
      ) : (
        <>
          {/* Primary Intent Switcher (hidden when unlocking a specific vault) */}
          {!isUnlockOnly && (
            <div className="mb-5 grid grid-cols-3 gap-1.5 rounded-xl border border-[#DFD8CB] bg-[#EFECE4] p-1">
              {(
                [
                  {
                    id: "create",
                    label: "Create New",
                    icon: PlusCircle,
                    active: "bg-white text-[#1B6B4F] shadow-2xs",
                  },
                  {
                    id: "open",
                    label: "Open Existing",
                    icon: KeyRound,
                    active: "bg-white text-[#1D4E6B] shadow-2xs",
                  },
                  {
                    id: "import",
                    label: "Import",
                    icon: Upload,
                    active: "bg-white text-[#434C6B] shadow-2xs",
                  },
                ] as const
              ).map((t) => {
                const Icon = t.icon;
                return (
                  <button
                    key={t.id}
                    type="button"
                    disabled={busy}
                    onClick={() => switchIntent(t.id)}
                    className={`flex items-center justify-center gap-1.5 rounded-lg px-2.5 py-2.5 text-sm font-semibold transition disabled:opacity-50 ${
                      effectiveIntent === t.id ? t.active : "text-[#52606D] hover:text-[#17202A]"
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span className="truncate">{t.label}</span>
                  </button>
                );
              })}
            </div>
          )}

          {/* Create New / Open Existing */}
          {(effectiveIntent === "create" || effectiveIntent === "open") && (
            <div className="space-y-4">
              {/* Vault Scheme Selector (Create New only - Open Existing auto-discovers all schemes) */}
              {!isUnlockOnly && isCreating && (
                <VaultSchemePicker
                  network={network}
                  profile={selectedProfile}
                  customLegs={customLegs}
                  lockingType={selectedLockingType}
                  onChangeProfile={(next) => {
                    setSelectedProfile(next);
                    setError(null);
                  }}
                  onChangeCustomLegs={(next) => {
                    setCustomLegs(next);
                    setError(null);
                  }}
                  onChangeLockingType={(next) => {
                    setSelectedLockingType(next);
                    setError(null);
                  }}
                  disabled={busy}
                />
              )}

              {/* Method Switcher */}
              <div className="grid grid-cols-2 gap-1.5 rounded-xl border border-[#DFD8CB] bg-[#EFECE4] p-1">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => switchMethod("pq-mnemonic")}
                  className={`flex flex-col items-center rounded-lg px-3.5 py-2.5 text-center transition disabled:opacity-50 ${
                    method === "pq-mnemonic"
                      ? "bg-white text-[#17202A] shadow-2xs"
                      : "text-[#52606D] hover:text-[#17202A]"
                  }`}
                >
                  <span className="inline-flex items-center gap-1.5 text-sm font-semibold">
                    <ShieldCheck className="h-4 w-4 text-[#434C6B]" />
                    PQ Seed Only
                  </span>
                  <span className="mt-0.5 text-xs text-[#52606D]">Wallet-free · 12 words</span>
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => switchMethod("wallet-passphrase")}
                  className={`flex flex-col items-center rounded-lg px-3.5 py-2.5 text-center transition disabled:opacity-50 ${
                    method === "wallet-passphrase"
                      ? "bg-white text-[#17202A] shadow-2xs"
                      : "text-[#52606D] hover:text-[#17202A]"
                  }`}
                >
                  <span className="inline-flex items-center gap-1.5 text-sm font-semibold">
                    <Wallet className="h-4 w-4 text-[#1D4E6B]" />
                    Wallet + Passphrase
                  </span>
                  <span className="mt-0.5 text-xs text-[#52606D]">2-factor · BCH sig + phrase</span>
                </button>
              </div>

              {/* Method 1: BCH Wallet + Quantum Passphrase */}
              {method === "wallet-passphrase" && (
                <div className="space-y-3.5">
                  {/* Step 1: BCH Wallet */}
                  {connected && address ? (
                    <div className="flex items-center justify-between gap-2 rounded-xl border border-[#BCE0CF] bg-[#E7F4EE] px-3.5 py-2.5 text-xs">
                      <span className="inline-flex items-center gap-2 font-semibold text-[#1B6B4F]">
                        <CheckCircle2 className="h-4 w-4 shrink-0" />
                        {walletName || "BCH Wallet"} connected
                      </span>
                      <span className="font-mono text-[#17202A]">
                        {truncateMiddle(address, 9, 5)}
                      </span>
                    </div>
                  ) : (
                    <div className="rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-4 sm:p-5">
                      <div className="flex items-center gap-2.5">
                        <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-[#1D4E6B] font-mono text-xs font-bold text-white">
                          1
                        </span>
                        <span className="text-[15px] font-semibold text-[#17202A]">
                          {isCreating ? "Connect your BCH wallet" : "Connect the same BCH wallet"}
                        </span>
                      </div>

                      {isCreating ? (
                        <ul className="mt-3 space-y-2 pl-8 text-sm text-[#52606D]">
                          <li className="flex items-start gap-2">
                            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#1B6B4F]" />
                            <span>
                              <strong className="font-semibold text-[#17202A]">Lists your BCH &amp; CashTokens</strong>{" "}
                              for 1-click deposits straight into your vault.
                            </span>
                          </li>
                          <li className="flex items-start gap-2">
                            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#1B6B4F]" />
                            <span>
                              <strong className="font-semibold text-[#17202A]">Faster withdrawals &amp; fee cover</strong>{" "}
                              - auto-fills your receive address and can sponsor miner fees for token-only UTXOs.
                            </span>
                          </li>
                          <li className="flex items-start gap-2">
                            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#1B6B4F]" />
                            <span>
                              <strong className="font-semibold text-[#17202A]">2-factor protection</strong>{" "}
                              - signs a safe off-chain message; your BCH seed never leaves your wallet.
                            </span>
                          </li>
                        </ul>
                      ) : (
                        <p className="mt-2.5 pl-8 text-sm leading-relaxed text-[#52606D]">
                          Connect the BCH wallet originally paired with this vault to unlock it, list
                          your BCH &amp; CashTokens, and enable 1-click deposits and withdrawals. Your
                          seed never leaves your wallet.
                        </p>
                      )}

                      <div className="mt-4 pl-8">
                        <button
                          type="button"
                          onClick={onOpenConnectModal}
                          className="inline-flex items-center gap-2 rounded-xl bg-[#1D4E6B] px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-[#163C54]"
                        >
                          <Wallet className="h-4 w-4" />
                          Connect BCH Wallet
                        </button>
                      </div>
                    </div>
                  )}

                  {/* Step 2: Quantum Passphrase */}
                  <div
                    className={`rounded-xl border p-4 sm:p-5 transition ${
                      connected
                        ? "border-[#E3DDD2] bg-[#F7F5F0]"
                        : "border-[#E3DDD2]/80 bg-[#F7F5F0]/75"
                    }`}
                  >
                    {network === "mainnet" && (importMode === "watch" || importMode === "secret") && (
                <div className="flex items-start gap-2 rounded-xl border border-[#F3D6A4] bg-[#FEF5E4] px-3.5 py-2.5 text-xs leading-relaxed text-[#6D3B06]">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#B86E14]" />
                  <span>
                    <strong className="text-[#8F4F0A]">Mainnet Recovery / Watch-Only Import:</strong>{" "}
                    Mainnet import is for recovering or watching existing vaults. For new Mainnet
                    deposits at launch, use the Mainnet launch scheme (
                    <strong className="text-[#17202A]">
                      Schnorr &amp; SLH-DSA with Q-Day Escape
                    </strong>
                    ).
                  </span>
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5">
                        <span
                          className={`flex h-6 w-6 shrink-0 items-center justify-center rounded-full font-mono text-xs font-bold ${
                            connected
                              ? "bg-[#1D4E6B] text-white"
                              : "bg-[#DFD8CB] text-[#52606D]"
                          }`}
                        >
                          2
                        </span>
                        <label
                          htmlFor="quantum-passphrase-input"
                          className={`text-[15px] font-semibold ${
                            connected ? "text-[#17202A]" : "text-[#334150]"
                          }`}
                        >
                          {isCreating ? "Set a Quantum Passphrase" : "Enter your Quantum Passphrase"}
                        </label>
                      </div>
                      {!connected ? (
                        <span className="rounded-md border border-[#DFD8CB] bg-[#EFECE4] px-2 py-0.5 text-[11px] font-medium text-[#52606D]">
                          After Step 1
                        </span>
                      ) : (
                        isCreating && (
                          <button
                            type="button"
                            disabled={busy || isGeneratingMnemonic}
                            onClick={async () => {
                              setIsGeneratingMnemonic(true);
                              try {
                                const gen = await getVaultWorker().generateMnemonic(12);
                                setQuantumPass(gen);
                                setShowPass(true);
                                setAllowCustomNonBip39(false);
                                setConfirmedSavedPass(false);
                                setError(null);
                              } catch (e) {
                                toast.error(e instanceof Error ? e.message : "Generation failed");
                              } finally {
                                setIsGeneratingMnemonic(false);
                              }
                            }}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-[#C5D9E6] bg-[#EBF2F6] px-2.5 py-1 text-xs font-semibold text-[#1D4E6B] transition hover:bg-[#DCE9F1] disabled:opacity-50"
                          >
                            <Sparkles className="h-3.5 w-3.5" />
                            {isGeneratingMnemonic ? "Generating…" : "Generate 12 words"}
                          </button>
                        )
                      )}
                    </div>

                    {isCreating ? (
                      <div className="mt-2.5 space-y-1.5 pl-8 text-xs leading-relaxed text-[#52606D]">
                        <p>
                          A separate 12-word (or high-entropy) secret combined with your BCH wallet
                          signature to derive your post-quantum vault keys. Because BCH wallets use
                          classical cryptography (secp256k1), this second factor keeps your vault
                          quantum-safe even if your wallet is ever compromised.
                        </p>
                        <p className="text-[#334150]">
                          <strong className="font-semibold text-[#17202A]">
                            Not your BCH wallet seed:
                          </strong>{" "}
                          {connected
                            ? "generate a new phrase below and save it offline - PQVault never stores seeds, passphrases, or private keys, and you will need both this wallet and passphrase to reopen your vault."
                            : "once your wallet is connected, you will generate a new phrase here and save it offline. PQVault never stores seeds, passphrases, or private keys, so you will need both your wallet and this passphrase to reopen your vault."}
                        </p>
                      </div>
                    ) : (
                      <p className="mt-2.5 pl-8 text-xs leading-relaxed text-[#52606D]">
                        {connected
                          ? "PQVault never stores your seed, passphrase, or private keys - re-enter the separate Quantum Passphrase you saved when creating this vault (not your BCH wallet seed) to reload signing keys into RAM."
                          : "Connect your BCH wallet in Step 1 first, then enter the separate Quantum Passphrase you saved when creating this vault (not your BCH wallet seed). PQVault never stores passphrases or private keys - both factors combine in Worker RAM to reload your keys."}
                      </p>
                    )}

                    {connected && (
                      <div className="mt-3 space-y-3">
                        <div className="relative">
                          <textarea
                            id="quantum-passphrase-input"
                            rows={2}
                            disabled={busy}
                            value={quantumPass}
                            onChange={(e) => {
                              setQuantumPass(e.target.value.replace(/[\r\n]+/g, " "));
                              setAllowCustomNonBip39(false);
                              setConfirmedSavedPass(false);
                              setError(null);
                            }}
                            onKeyDown={(e) => {
                              if (e.key === "Enter") e.preventDefault();
                            }}
                            {...NO_PW_MGR_PROPS}
                            placeholder={
                              isCreating
                                ? "Click “Generate 12 words” or type a strong passphrase…"
                                : "Enter your saved Quantum Passphrase…"
                            }
                            className={`w-full resize-none rounded-xl border border-[#D6CFC2] bg-white py-3 pl-3.5 pr-20 font-mono text-sm leading-relaxed text-[#17202A] placeholder-[#73808C] focus:border-[#1D4E6B] focus:outline-none focus:ring-2 focus:ring-[#1D4E6B]/15 disabled:opacity-60 ${
                              showPass ? "" : "secret-masked"
                            }`}
                          />
                          <div className="absolute right-2 top-2 flex items-center gap-1">
                            {quantumPass && (
                              <button
                                type="button"
                                onClick={() => {
                                  void navigator.clipboard.writeText(quantumPass);
                                  toast.success("Copied - clear clipboard after saving offline");
                                }}
                                className="rounded-lg p-1.5 text-[#52606D] hover:bg-[#EFECE4] hover:text-[#17202A]"
                                title="Copy"
                                aria-label="Copy passphrase"
                              >
                                <Copy className="h-4 w-4" />
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => setShowPass((v) => !v)}
                              className="rounded-lg p-1.5 text-[#52606D] hover:bg-[#EFECE4] hover:text-[#17202A]"
                              title={showPass ? "Hide" : "Show"}
                              aria-label={showPass ? "Hide passphrase" : "Show passphrase"}
                            >
                              {showPass ? (
                                <EyeOff className="h-4 w-4" />
                              ) : (
                                <Eye className="h-4 w-4" />
                              )}
                            </button>
                          </div>
                        </div>

                        {hasTypedPass && (
                          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                            <span
                              className={
                                passStrength.tier === "quantum-safe"
                                  ? "font-semibold text-[#1B6B4F]"
                                  : passStrength.tier === "strong"
                                    ? "font-medium text-[#287A5A]"
                                    : passStrength.tier === "moderate"
                                      ? "font-medium text-[#8F4F0A]"
                                      : "font-medium text-[#9B2226]"
                              }
                            >
                              {passStrength.label}
                            </span>
                            {passWordCheck.looksLikeBip39 &&
                              passWordCheck.invalidWords.length === 0 &&
                              passWordCheck.checksumValid === true &&
                              !passWordCheck.hasFormattingDrift && (
                                <span className="inline-flex items-center gap-1 font-medium text-[#1B6B4F]">
                                  <CheckCircle2 className="h-3.5 w-3.5" />
                                  Wordlist &amp; checksum valid
                                </span>
                              )}
                          </div>
                        )}

                        {hasTypedPass &&
                          passWordCheck.looksLikeBip39 &&
                          passWordCheck.hasFormattingDrift && (
                            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#F3D6A4] bg-[#FEF5E4] px-3 py-2 text-xs text-[#6D3B06]">
                              <span>Extra spaces or capitals change the derived vault.</span>
                              <button
                                type="button"
                                onClick={() => setQuantumPass(passWordCheck.normalized)}
                                className="rounded-lg bg-[#8F4F0A] px-2.5 py-1 font-semibold text-white hover:bg-[#733F08]"
                              >
                                Fix spacing &amp; case
                              </button>
                            </div>
                          )}

                        {hasTypedPass &&
                          passHasBip39Typo &&
                          renderWordIssues(
                            passWordCheck,
                            (idx, sug) => {
                              setQuantumPass(replaceWordAtPosition(quantumPass, idx, sug));
                              setAllowCustomNonBip39(false);
                            },
                            <label className="flex cursor-pointer items-center gap-2 border-t border-[#F2B8B5] pt-2 text-[#7A1C1F]">
                              <input
                                type="checkbox"
                                checked={allowCustomNonBip39}
                                onChange={(e) => setAllowCustomNonBip39(e.target.checked)}
                                className="h-3.5 w-3.5 accent-[#9B2226]"
                              />
                              <span>Use as custom non-BIP-39 passphrase</span>
                            </label>
                          )}

                        {hasTypedPass && isPassBelowPq && (
                          network === "mainnet" && isCreating ? (
                            <div className="rounded-xl border border-[#F2B8B5] bg-[#FDECEC] px-3 py-2.5 text-xs text-[#7A1C1F]">
                              Mainnet vaults require at least{" "}
                              <strong className="text-[#17202A]">{QUANTUM_SAFE_MIN_BITS}-bit</strong>{" "}
                              passphrase entropy (click <strong>Generate 12 words</strong>{" "}
                              above for instant 128-bit security).
                            </div>
                          ) : (
                            <label className="flex cursor-pointer items-center gap-2 rounded-xl border border-[#F3D6A4] bg-[#FEF5E4] px-3 py-2.5 text-xs text-[#6D3B06]">
                              <input
                                type="checkbox"
                                checked={allowWeakPass}
                                onChange={(e) => setAllowWeakPass(e.target.checked)}
                                className="h-3.5 w-3.5 accent-[#8F4F0A]"
                              />
                              <span>
                                Below {QUANTUM_SAFE_MIN_BITS}-bit PQ target (
                                {isCreating ? "allow on Chipnet testnet" : "allow to open legacy vault"}
                                )
                              </span>
                            </label>
                          )
                        )}

                        {isCreating && hasTypedPass && (
                          <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-[#F3D6A4] bg-[#FEF5E4] p-3 text-xs leading-relaxed text-[#6D3B06]">
                            <input
                              type="checkbox"
                              checked={confirmedSavedPass}
                              onChange={(e) => setConfirmedSavedPass(e.target.checked)}
                              className="mt-0.5 h-4 w-4 shrink-0 accent-[#8F4F0A]"
                            />
                            <span>
                              I saved this passphrase offline - PQVault never stores passphrases or
                              private keys and{" "}
                              <strong className="text-[#17202A]">no recovery is possible</strong> if
                              lost.
                            </span>
                          </label>
                        )}

                        <button
                          type="button"
                          disabled={
                            busy ||
                            !schemeValidation.ok ||
                            !hasTypedPass ||
                            (passHasBip39Typo && !allowCustomNonBip39) ||
                            (isPassBelowPq && (network === "mainnet" && isCreating ? true : !allowWeakPass)) ||
                            (isCreating && !confirmedSavedPass)
                          }
                          onClick={handleWalletUnlock}
                          className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#1D4E6B] px-5 py-3 text-sm font-semibold text-white transition hover:bg-[#163C54] disabled:opacity-50"
                        >
                          <Lock className="h-4 w-4" />
                          {walletCtaLabel}
                        </button>
                      </div>
                    )}
                  </div>
                </div>
              )}

              {/* Method 2: Standalone PQ Seed Only */}
              {method === "pq-mnemonic" && (
                <div className="space-y-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <label className="text-sm font-semibold text-[#17202A]">12-Word PQ Seed</label>
                    <div className="flex items-center gap-3">
                      {mnemonic && (
                        <button
                          type="button"
                          onClick={() => {
                            void navigator.clipboard.writeText(mnemonic);
                            setCopiedMnemonic(true);
                            toast.success("Copied - clear clipboard after saving offline");
                            setTimeout(() => setCopiedMnemonic(false), 1500);
                          }}
                          className="inline-flex items-center gap-1 text-xs font-medium text-[#52606D] hover:text-[#17202A]"
                        >
                          {copiedMnemonic ? (
                            <Check className="h-3.5 w-3.5 text-[#1B6B4F]" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                          Copy
                        </button>
                      )}
                      {isCreating && (
                        <button
                          type="button"
                          disabled={busy || isGeneratingMnemonic}
                          onClick={async () => {
                            setIsGeneratingMnemonic(true);
                            try {
                              const gen = await getVaultWorker().generateMnemonic(12);
                              setMnemonic(gen);
                              setConfirmedSavedSeed(false);
                              setError(null);
                            } catch (e) {
                              toast.error(e instanceof Error ? e.message : "Generation failed");
                            } finally {
                              setIsGeneratingMnemonic(false);
                            }
                          }}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-[#CDD3E4] bg-[#EEF0F6] px-2.5 py-1 text-xs font-semibold text-[#434C6B] transition hover:bg-[#E1E5F0] disabled:opacity-50"
                        >
                          <Sparkles className="h-3.5 w-3.5" />
                          {isGeneratingMnemonic ? "Generating…" : "Generate 12 words"}
                        </button>
                      )}
                    </div>
                  </div>

                  <p className="text-xs text-[#52606D]">
                    {isCreating
                      ? "Standalone PQVault seed (no BCH wallet used - do not paste your BCH wallet seed)."
                      : "PQVault never stores your seed or passphrase - repaste your saved 12-word PQVault seed to reload signing keys into Worker RAM for this session."}
                  </p>

                  <textarea
                    rows={3}
                    disabled={busy}
                    value={mnemonic}
                    onChange={(e) => {
                      setMnemonic(e.target.value.replace(/[\r\n]+/g, " "));
                      setConfirmedSavedSeed(false);
                      setError(null);
                    }}
                    {...NO_PW_MGR_PROPS}
                    placeholder={
                      isCreating
                        ? "Click “Generate 12 words” to create your PQ seed…"
                        : "Paste your saved 12-word PQ seed…"
                    }
                    className={`w-full rounded-xl border bg-[#FAF8F4] p-3.5 font-mono text-sm leading-relaxed text-[#17202A] placeholder-[#73808C] focus:bg-white focus:outline-none focus:ring-2 disabled:opacity-60 ${
                      mnemonicHasTypo
                        ? "border-[#F2B8B5] focus:border-[#9B2226] focus:ring-[#9B2226]/15"
                        : hasTypedMnemonic && mnemonicWordCheck.checksumValid === true
                          ? "border-[#BCE0CF] focus:border-[#1B6B4F] focus:ring-[#1B6B4F]/15"
                          : "border-[#D6CFC2] focus:border-[#1D4E6B] focus:ring-[#1D4E6B]/15"
                    }`}
                  />

                  {hasTypedMnemonic && mnemonicWordCheck.hasFormattingDrift && !mnemonicHasTypo && (
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#F3D6A4] bg-[#FEF5E4] px-3 py-2 text-xs text-[#6D3B06]">
                      <span>Extra spaces or uppercase letters detected.</span>
                      <button
                        type="button"
                        onClick={() => setMnemonic(mnemonicWordCheck.normalized)}
                        className="rounded-lg bg-[#8F4F0A] px-2.5 py-1 font-semibold text-white hover:bg-[#733F08]"
                      >
                        Fix spacing &amp; case
                      </button>
                    </div>
                  )}

                  {hasTypedMnemonic &&
                    (mnemonicHasTypo ? (
                      renderWordIssues(mnemonicWordCheck, (idx, sug) =>
                        setMnemonic(replaceWordAtPosition(mnemonic, idx, sug))
                      )
                    ) : (
                      <div className="inline-flex items-center gap-1.5 text-xs font-medium text-[#1B6B4F]">
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        Valid {mnemonicWordCheck.wordCount}-word BIP-39 seed
                      </div>
                    ))}

                  {isCreating && hasTypedMnemonic && (
                    <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-[#F2B8B5] bg-[#FDECEC] p-3 text-xs leading-relaxed text-[#7A1C1F]">
                      <input
                        type="checkbox"
                        checked={confirmedSavedSeed}
                        onChange={(e) => setConfirmedSavedSeed(e.target.checked)}
                        className="mt-0.5 h-4 w-4 shrink-0 accent-[#9B2226]"
                      />
                      <span>
                        I saved this 12-word PQ seed offline - PQVault never stores seeds or private
                        keys and{" "}
                        <strong className="text-[#17202A]">no recovery is possible</strong> if lost.
                      </span>
                    </label>
                  )}

                  {!showMnemonicPass ? (
                    <button
                      type="button"
                      onClick={() => setShowMnemonicPass(true)}
                      className="text-xs font-medium text-[#52606D] hover:text-[#17202A]"
                    >
                      + Optional BIP-39 passphrase
                    </button>
                  ) : (
                    <input
                      type="text"
                      disabled={busy}
                      value={mnemonicPass}
                      onChange={(e) => setMnemonicPass(e.target.value)}
                      {...NO_PW_MGR_PROPS}
                      placeholder="Optional BIP-39 passphrase"
                      className="secret-masked w-full rounded-xl border border-[#D6CFC2] bg-[#FAF8F4] px-4 py-3 font-mono text-sm text-[#17202A] placeholder-[#73808C] focus:border-[#1D4E6B] focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#1D4E6B]/15 disabled:opacity-60"
                    />
                  )}

                  <button
                    type="button"
                    disabled={
                      busy ||
                      !schemeValidation.ok ||
                      !hasTypedMnemonic ||
                      mnemonicHasTypo ||
                      (isCreating && !confirmedSavedSeed)
                    }
                    onClick={handleMnemonicUnlock}
                    className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#384364] px-5 py-3 text-sm font-semibold text-white transition hover:bg-[#2B344F] disabled:opacity-50"
                  >
                    <ShieldCheck className="h-4 w-4" />
                    {mnemonicCtaLabel}
                  </button>
                </div>
              )}
            </div>
          )}

          {/* Import / Watch */}
          {effectiveIntent === "import" && (
            <div className="space-y-3.5">
              {/* Explicit Import Sub-Mode (eliminates 48B LMS pubkey vs 48B SLH-DSA secret seed collision!) */}
              <div className="grid grid-cols-3 gap-1 rounded-xl border border-[#DFD8CB] bg-[#EFECE4] p-1 text-xs">
                {(
                  [
                    { id: "backup", label: "Backup .json" },
                    { id: "watch", label: "Watch Pubkey" },
                    { id: "secret", label: "Secret Key" },
                  ] as const
                ).map((m) => (
                  <button
                    key={m.id}
                    type="button"
                    disabled={busy}
                    onClick={() => {
                      setImportMode(m.id);
                      setImportInput("");
                      setBackupDecryptPass("");
                      setLoadedFileName(null);
                      setShowImportSecret(false);
                      setError(null);
                    }}
                    className={`rounded-lg py-1.5 font-semibold transition ${
                      importMode === m.id
                        ? m.id === "secret"
                          ? "bg-white text-[#8F4F0A] shadow-2xs"
                          : "bg-white text-[#1D4E6B] shadow-2xs"
                        : "text-[#52606D] hover:text-[#17202A]"
                    }`}
                  >
                    {m.label}
                  </button>
                ))}
              </div>

              {network === "mainnet" && (importMode === "watch" || importMode === "secret") && (
                <div className="flex items-start gap-2 rounded-xl border border-[#F3D6A4] bg-[#FEF5E4] px-3.5 py-2.5 text-xs leading-relaxed text-[#6D3B06]">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#B86E14]" />
                  <span>
                    <strong className="text-[#8F4F0A]">Mainnet Recovery / Watch-Only Import:</strong>{" "}
                    Mainnet import is for recovering or watching existing vaults. For new Mainnet
                    deposits at launch, use the Mainnet launch scheme (
                    <strong className="text-[#17202A]">
                      Schnorr &amp; SLH-DSA with Q-Day Escape
                    </strong>
                    ).
                  </span>
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs text-[#52606D]">
                  {importMode === "backup"
                    ? "Upload or paste an AES-256-GCM encrypted PQVault backup JSON."
                    : importMode === "watch"
                      ? "Watch-only public key (32B SLH-DSA, 48B LMS-256, 98B Hybrid + Escape, 897B FN-DSA)."
                      : "Raw secret key stays in worker RAM only - never cached to browser storage."}
                </span>
                {importMode === "backup" && (
                  <>
                    <input
                      ref={fileInputRef}
                      type="file"
                      accept=".json,application/json"
                      onChange={(e) => void handleBackupFileSelected(e)}
                      className="hidden"
                    />
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => fileInputRef.current?.click()}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-[#C5D9E6] bg-[#EBF2F6] px-2.5 py-1 text-xs font-semibold text-[#1D4E6B] transition hover:bg-[#DCE9F1] disabled:opacity-50"
                    >
                      <FileUp className="h-3.5 w-3.5" />
                      {loadedFileName ? loadedFileName : "Choose .json backup"}
                    </button>
                  </>
                )}
                {importMode === "secret" && (
                  <button
                    type="button"
                    onClick={() => setShowImportSecret((v) => !v)}
                    className="text-xs font-semibold text-[#8F4F0A] hover:underline"
                  >
                    {showImportSecret ? "Mask secret" : "Reveal"}
                  </button>
                )}
              </div>

              <textarea
                rows={3}
                disabled={busy}
                value={importInput}
                onChange={(e) => {
                  setImportInput(e.target.value);
                  setLoadedFileName(null);
                  setError(null);
                }}
                {...NO_PW_MGR_PROPS}
                placeholder={
                  importMode === "backup"
                    ? "Paste encrypted backup JSON (v3 or multi-vault bundle)…"
                    : importMode === "watch"
                      ? "Paste public key hex (SLH-DSA 64, LMS-256 96, Hybrid + Escape 196, FN-DSA 1794 chars)…"
                      : "Paste raw secret key hex (48B/64B SLH-DSA or 1,281B FN-DSA-512)…"
                }
                className={`w-full rounded-xl border border-[#D6CFC2] bg-[#FAF8F4] p-3.5 font-mono text-sm leading-relaxed text-[#17202A] placeholder-[#73808C] focus:border-[#1D4E6B] focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#1D4E6B]/15 disabled:opacity-60 ${
                  importMode === "secret" && !showImportSecret ? "secret-masked" : ""
                }`}
              />

              {detectedBackupInfo?.isBundle && (
                <div className="rounded-xl border border-[#BCE0CF] bg-[#E7F4EE] px-3.5 py-2 text-xs font-medium text-[#1B6B4F]">
                  Multi-Vault Encrypted Bundle detected ({detectedBackupInfo.vaultCount} vault
                  {detectedBackupInfo.vaultCount === 1 ? "" : "s"}).
                </div>
              )}

              {isEncryptedBackupJson && (
                <input
                  type="text"
                  disabled={busy}
                  value={backupDecryptPass}
                  onChange={(e) => setBackupDecryptPass(e.target.value)}
                  {...NO_PW_MGR_PROPS}
                  placeholder="Backup decryption passphrase"
                  className="secret-masked w-full rounded-xl border border-[#BCE0CF] bg-[#FAF8F4] px-4 py-3 font-mono text-sm text-[#17202A] placeholder-[#73808C] focus:border-[#1B6B4F] focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#1B6B4F]/15 disabled:opacity-60"
                />
              )}

              {(importMode === "watch" || importMode === "secret") && (
                <div>
                  {!showImportFormat && importLockingType === "p2sh20" ? (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => setShowImportFormat(true)}
                      className="text-xs font-medium text-[#52606D] hover:text-[#17202A]"
                    >
                      + Switch to P2SH32 format
                    </button>
                  ) : (
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#DFD8CB] bg-[#F7F5F0] px-3 py-2 text-xs">
                      <span className="font-medium text-[#334150]">Address Format</span>
                      <div
                        role="group"
                        aria-label="Import address format"
                        className="inline-flex rounded-lg border border-[#DFD8CB] bg-[#EFECE4] p-0.5"
                      >
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => setImportLockingType("p2sh20")}
                          className={`rounded-md px-2.5 py-1 font-semibold transition ${
                            importLockingType === "p2sh20"
                              ? "bg-white text-[#8F4F0A] shadow-2xs"
                              : "text-[#52606D] hover:text-[#17202A]"
                          }`}
                        >
                          P2SH20
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => setImportLockingType("p2sh32")}
                          className={`rounded-md px-2.5 py-1 font-semibold transition ${
                            importLockingType === "p2sh32"
                              ? "bg-white text-[#1B6B4F] shadow-2xs"
                              : "text-[#52606D] hover:text-[#17202A]"
                          }`}
                        >
                          P2SH32
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              )}

              <div className="flex flex-col gap-2.5 sm:flex-row">
                <input
                  type="text"
                  disabled={busy}
                  value={importLabel}
                  onChange={(e) => setImportLabel(e.target.value)}
                  placeholder="Label (optional)"
                  className="flex-1 rounded-xl border border-[#D6CFC2] bg-[#FAF8F4] px-4 py-2.5 text-sm text-[#17202A] placeholder-[#73808C] focus:border-[#1D4E6B] focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#1D4E6B]/15 disabled:opacity-60"
                />
                <button
                  type="button"
                  disabled={busy || !importInput.trim()}
                  onClick={() => void handleImport()}
                  className="rounded-xl bg-[#1D4E6B] px-5 py-2.5 text-sm font-semibold text-white transition hover:bg-[#163C54] disabled:opacity-50"
                >
                  {isEncryptedBackupJson ? "Decrypt & Open" : "Open"}
                </button>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#E3DDD2] pt-3 text-xs">
                <span className="text-[#52606D]">Offline &amp; explorer tools</span>
                <div className="flex flex-wrap items-center gap-3">
                  {onOpenBroadcastModal && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={onOpenBroadcastModal}
                      className="inline-flex items-center gap-1 font-semibold text-[#1B6B4F] hover:underline disabled:opacity-50"
                    >
                      <Radio className="h-3.5 w-3.5" />
                      Broadcast Raw Tx
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={busy}
                    onClick={loadMainnetProof}
                    className="font-semibold text-[#1D4E6B] hover:underline disabled:opacity-50"
                  >
                    View Live Mainnet Proof
                  </button>
                </div>
              </div>
            </div>
          )}
        </>
      )}

      {/* Progress */}
      {isBusy && progress && (
        <div className="mt-5 rounded-xl border border-[#C5D9E6] bg-[#EBF2F6] p-3.5">
          <div className="mb-1.5 flex justify-between text-xs text-[#17202A]">
            <span className="font-medium">{progress.stage}</span>
            <span className="font-mono font-semibold text-[#1D4E6B]">
              {Math.round(progress.fraction * 100)}%
            </span>
          </div>
          <div className="h-1.5 overflow-hidden rounded-full bg-white">
            <div
              className="h-full rounded-full bg-gradient-to-r from-[#1D4E6B] to-[#1B6B4F] transition-all duration-150"
              style={{ width: `${Math.max(5, Math.round(progress.fraction * 100))}%` }}
            />
          </div>
        </div>
      )}

      {error && (
        <div className="mt-4 flex items-start gap-2.5 rounded-xl border border-[#F2B8B5] bg-[#FDECEC] px-4 py-3 text-sm text-[#9B2226]">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#9B2226]" />
          <span>{error}</span>
        </div>
      )}
    </div>
  );
}
