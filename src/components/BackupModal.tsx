"use client";

import React, { useEffect, useState } from "react";
import { Download, Eye, EyeOff, Layers, Lock, ShieldCheck, X } from "lucide-react";
import type { VaultRecord } from "@/lib/vault/public";
import type { LmsLegTrackerState } from "@/lib/vault/lms-state";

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

export function BackupModal({
  open,
  vault,
  unlockedVaults = [],
  lmsState,
  lmsStateByVaultId,
  exporting,
  onExport,
  onExportBundle,
  onClose,
}: {
  open: boolean;
  vault: VaultRecord | null;
  unlockedVaults?: VaultRecord[];
  lmsState?: LmsLegTrackerState[];
  lmsStateByVaultId?: Record<string, LmsLegTrackerState[]>;
  exporting: boolean;
  onExport: (passphrase: string) => Promise<void>;
  onExportBundle?: (passphrase: string) => Promise<void>;
  onClose: () => void;
}) {
  const [mode, setMode] = useState<"single" | "bundle">("single");
  const [pass, setPass] = useState("");
  const [confirmPass, setConfirmPass] = useState("");
  const [showPass, setShowPass] = useState(false);

  const canExportBundle = Boolean(onExportBundle && unlockedVaults.length > 1);

  useEffect(() => {
    if (!open) {
      setMode("single");
      setPass("");
      setConfirmPass("");
      setShowPass(false);
      return;
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !exporting) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, exporting, onClose]);

  if (!open || !vault) return null;

  const isBundleMode = mode === "bundle" && canExportBundle;
  const tooShort = pass.length > 0 && pass.trim().length < 12;
  const mismatch = confirmPass.length > 0 && pass !== confirmPass;
  const canSubmit = !exporting && pass.trim().length >= 12 && pass === confirmPass;

  const bundleLmsVaults = unlockedVaults.filter((v) => v.lmsLegs.length > 0);
  const bundleAnyUnscannedLms = bundleLmsVaults.some((v) => {
    const st = lmsStateByVaultId?.[v.id];
    return !(st && st.length > 0 && st.every((s) => s.chainScanned));
  });

  const submit = async () => {
    if (!canSubmit) return;
    if (isBundleMode && onExportBundle) {
      await onExportBundle(pass);
    } else {
      await onExport(pass);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#17202A]/35 p-4 backdrop-blur-sm"
      onClick={() => !exporting && onClose()}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="backup-modal-title"
        className="w-full max-w-md rounded-2xl border border-[#DFD8CB] bg-white p-6 shadow-[0_24px_64px_-16px_rgba(23,32,42,0.22)]"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="mb-3 flex items-center justify-between">
          <h3
            id="backup-modal-title"
            className="font-display flex items-center gap-2 text-lg font-semibold text-[#17202A]"
          >
            <Lock className="h-5 w-5 text-[#1D4E6B]" />
            Encrypted Backup
          </h3>
          <button
            type="button"
            disabled={exporting}
            onClick={onClose}
            aria-label="Close"
            className="rounded-lg p-1.5 text-[#52606D] transition hover:bg-[#EFECE4] hover:text-[#17202A] disabled:opacity-50"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {canExportBundle && (
          <div
            role="group"
            aria-label="Backup scope"
            className="mb-4 grid grid-cols-2 gap-1 rounded-xl border border-[#DFD8CB] bg-[#EFECE4] p-1 text-xs"
          >
            <button
              type="button"
              disabled={exporting}
              onClick={() => setMode("single")}
              className={`rounded-lg px-2.5 py-2 font-semibold transition ${
                !isBundleMode
                  ? "bg-white text-[#1D4E6B] shadow-2xs"
                  : "text-[#52606D] hover:text-[#17202A]"
              }`}
            >
              Active Vault Only
            </button>
            <button
              type="button"
              disabled={exporting}
              onClick={() => setMode("bundle")}
              className={`inline-flex items-center justify-center gap-1 rounded-lg px-2.5 py-2 font-semibold transition ${
                isBundleMode
                  ? "bg-white text-[#1D4E6B] shadow-2xs"
                  : "text-[#52606D] hover:text-[#17202A]"
              }`}
            >
              <Layers className="h-3.5 w-3.5" />
              All {unlockedVaults.length} Vaults Bundle
            </button>
          </div>
        )}

        <p className="mb-4 text-sm text-[#52606D]">
          {isBundleMode ? (
            <>
              Encrypt all{" "}
              <strong className="text-[#17202A]">{unlockedVaults.length} unlocked vaults</strong>{" "}
              (with authenticated LMS counters) into a single AES-256-GCM{" "}
              <span className="font-mono text-xs text-[#17202A]">.json</span> bundle.
            </>
          ) : (
            <>
              Encrypt <strong className="text-[#17202A]">{vault.label}</strong> with AES-256-GCM
              before downloading a <span className="font-mono text-xs text-[#17202A]">.json</span>{" "}
              backup file.
            </>
          )}
        </p>

        {isBundleMode ? (
          <div className="mb-4 space-y-2 rounded-xl border border-[#C5D9E6] bg-[#EBF2F6] px-3.5 py-2.5 text-xs text-[#334150]">
            <div className="font-semibold text-[#17202A]">
              Included vaults ({unlockedVaults.length}):
            </div>
            <div className="max-h-24 space-y-1 overflow-y-auto font-mono text-[11px]">
              {unlockedVaults.map((v) => (
                <div key={v.id} className="flex items-center justify-between gap-2">
                  <span className="truncate text-[#17202A]">{v.label}</span>
                  <span className="shrink-0 text-[#52606D]">
                    {v.version === "v2-cashtokens" ? "slhdsa-pure" : v.version}
                  </span>
                </div>
              ))}
            </div>
            {bundleAnyUnscannedLms && (
              <p className="text-[11px] font-medium text-[#8F4F0A]">
                One or more stateful LMS vaults have not finished on-chain sync yet - wait for sync
                if spent on another device.
              </p>
            )}
          </div>
        ) : (
          vault.lmsLegs.length > 0 && (
            <div className="mb-4 rounded-xl border border-[#C5D9E6] bg-[#EBF2F6] px-3.5 py-2.5 text-xs text-[#334150]">
              <div className="flex items-start gap-2">
                <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-[#1B6B4F]" />
                <div>
                  <p className="font-medium text-[#17202A]">
                    Backup v3 embeds encrypted LMS leaf high-water marks (
                    {lmsState && lmsState.length > 0
                      ? lmsState.map((s) => `nextQ=${s.nextQ}/${s.maxLeaves}`).join(" · ")
                      : "local counter"}
                    )
                  </p>
                  {!(lmsState && lmsState.every((s) => s.chainScanned)) && (
                    <p className="mt-1 text-[11px] font-medium text-[#8F4F0A]">
                      Chain history scan has not finished yet - wait for sync before exporting if
                      this vault was previously spent on another device.
                    </p>
                  )}
                </div>
              </div>
            </div>
          )
        )}

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void submit();
          }}
          className="space-y-3"
        >
          <div className="relative">
            <input
              type="text"
              value={pass}
              onChange={(e) => setPass(e.target.value)}
              {...NO_PW_MGR_PROPS}
              placeholder="Backup passphrase (min 12 chars)"
              className={`w-full rounded-xl border border-[#D6CFC2] bg-[#FAF8F4] py-3 pl-4 pr-11 font-mono text-sm text-[#17202A] placeholder-[#73808C] focus:border-[#1D4E6B] focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#1D4E6B]/15 ${
                showPass ? "" : "secret-masked"
              }`}
            />
            <button
              type="button"
              onClick={() => setShowPass((v) => !v)}
              aria-label={showPass ? "Hide passphrase" : "Show passphrase"}
              className="absolute right-2.5 top-2.5 rounded-lg p-1.5 text-[#52606D] hover:text-[#17202A]"
            >
              {showPass ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
            </button>
          </div>

          <input
            type="text"
            value={confirmPass}
            onChange={(e) => setConfirmPass(e.target.value)}
            {...NO_PW_MGR_PROPS}
            placeholder="Confirm passphrase"
            className={`w-full rounded-xl border bg-[#FAF8F4] px-4 py-3 font-mono text-sm text-[#17202A] placeholder-[#73808C] focus:bg-white focus:outline-none focus:ring-2 ${
              mismatch
                ? "border-[#F2B8B5] focus:border-[#9B2226] focus:ring-[#9B2226]/15"
                : "border-[#D6CFC2] focus:border-[#1D4E6B] focus:ring-[#1D4E6B]/15"
            } ${showPass ? "" : "secret-masked"}`}
          />

          {tooShort && (
            <p className="text-xs font-medium text-[#8F4F0A]">Use at least 12 characters.</p>
          )}
          {mismatch && (
            <p className="text-xs font-medium text-[#9B2226]">Passphrases do not match.</p>
          )}

          <button
            type="submit"
            disabled={!canSubmit}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#1D4E6B] px-4 py-3 text-sm font-semibold text-white transition hover:bg-[#163C54] disabled:opacity-50"
          >
            <Download className="h-4 w-4" />
            {exporting
              ? "Encrypting…"
              : isBundleMode
                ? `Download ${unlockedVaults.length}-Vault Encrypted Bundle`
                : "Download Encrypted Backup"}
          </button>
        </form>
      </div>
    </div>
  );
}
