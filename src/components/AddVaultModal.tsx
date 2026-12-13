"use client";

import React, { useEffect, useState } from "react";
import { AlertTriangle, Plus, ShieldCheck, X } from "lucide-react";
import type { BchNetworkId } from "@/lib/network/config";
import {
  LATTICE_SAFETY_WARNING,
  type CustomLegInput,
  type VaultLockingType,
  type VaultProfileId,
  type VaultRecord,
  describeVaultSpecBadge,
  specUsesLattice,
} from "@/lib/vault/public";
import {
  DEFAULT_CUSTOM_LEGS,
  VaultSchemePicker,
  validateCustomLegsForUi,
} from "./VaultSchemePicker";

export function isSchemeCreationAllowed(
  network: BchNetworkId,
  profile: VaultProfileId
): boolean {
  return (
    network !== "mainnet" ||
    profile === "hybrid" ||
    profile === "hybrid-v4" ||
    profile === "hybrid-v4-b" ||
    profile === "pure-v4-c"
  );
}

export function AddVaultModal({
  open,
  network,
  activeVault,
  isDeriving,
  onAddNextSameScheme,
  onAddCustomScheme,
  onClose,
}: {
  open: boolean;
  network: BchNetworkId;
  activeVault: VaultRecord | null;
  isDeriving: boolean;
  onAddNextSameScheme: () => Promise<void>;
  onAddCustomScheme: (params: {
    profile: VaultProfileId;
    lockingType?: VaultLockingType;
    customLegs?: CustomLegInput[];
    label?: string;
  }) => Promise<void>;
  onClose: () => void;
}) {
  const [profile, setProfile] = useState<VaultProfileId>("hybrid");
  const [lockingType, setLockingType] = useState<VaultLockingType>("p2sh20");
  const [customLegs, setCustomLegs] = useState<CustomLegInput[]>(DEFAULT_CUSTOM_LEGS);
  const [label, setLabel] = useState("");

  useEffect(() => {
    if (network === "mainnet") {
      setProfile("hybrid");
    }
  }, [network]);

  useEffect(() => {
    if (!open) {
      setLabel("");
      setLockingType("p2sh20");
      return;
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !isDeriving) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, isDeriving, onClose]);

  if (!open) return null;

  const validation = validateCustomLegsForUi(profile, customLegs);
  const canCreateSelectedScheme = isSchemeCreationAllowed(network, profile);
  const fastActionUsesMainnetDefault = Boolean(
    activeVault && !isSchemeCreationAllowed(network, activeVault.version)
  );

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#17202A]/35 p-4 backdrop-blur-sm"
      onClick={() => !isDeriving && onClose()}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="add-vault-modal-title"
        className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-2xl border border-[#DFD8CB] bg-white p-6 shadow-[0_24px_64px_-16px_rgba(23,32,42,0.22)]"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="mb-4 flex items-center justify-between gap-3">
          <h3
            id="add-vault-modal-title"
            className="font-display flex items-center gap-2 text-lg font-semibold text-[#17202A]"
          >
            <ShieldCheck className="h-5 w-5 text-[#1D4E6B]" />
            Add PQVault Address
          </h3>
          <button
            type="button"
            disabled={isDeriving}
            onClick={onClose}
            aria-label="Close"
            className="rounded-lg p-1.5 text-[#52606D] transition hover:bg-[#EFECE4] hover:text-[#17202A] disabled:opacity-50"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Fast Action: Next Index of Current Vault (or Mainnet Default when active vault is Chipnet-only) */}
        {activeVault && activeVault.index >= 0 && (
          <div className="mb-5 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#BCE0CF] bg-[#E7F4EE]/70 p-4">
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 text-sm font-semibold text-[#17202A]">
                <span>
                  {fastActionUsesMainnetDefault
                    ? "Next Mainnet Default (Schnorr & SLH-DSA) Address"
                    : `Next ${describeVaultSpecBadge(activeVault.spec)} Address`}
                </span>
                {activeVault.spec.lockingType === "p2sh20" ? (
                  <span className="rounded-full border border-[#F3D6A4] bg-[#FEF5E4] px-2 py-0.5 font-mono text-[11px] font-semibold text-[#8F4F0A]">
                    P2SH20
                  </span>
                ) : (
                  <span className="rounded-full border border-[#BCE0CF] bg-[#E7F4EE] px-2 py-0.5 font-mono text-[11px] font-semibold text-[#1B6B4F]">
                    P2SH32
                  </span>
                )}
                {!fastActionUsesMainnetDefault && specUsesLattice(activeVault.spec) && (
                  <span
                    title={LATTICE_SAFETY_WARNING}
                    aria-label={LATTICE_SAFETY_WARNING}
                    className="inline-flex items-center text-[#C47B1B]"
                  >
                    <AlertTriangle className="h-4 w-4 shrink-0" />
                  </span>
                )}
              </div>
              <p className="mt-1 text-sm text-[#52606D]">
                {fastActionUsesMainnetDefault
                  ? "This vault uses an advanced scheme that is Chipnet-only at launch - derive a fresh Mainnet Default (Schnorr & SLH-DSA) address instead."
                  : "Derive a fresh address using your current vault type."}
              </p>
            </div>
            <button
              type="button"
              disabled={isDeriving}
              onClick={() => void onAddNextSameScheme()}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-xl bg-[#1D4E6B] px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-[#163C54] disabled:opacity-50"
            >
              <Plus className="h-4 w-4" />
              {isDeriving
                ? "Deriving…"
                : fastActionUsesMainnetDefault
                  ? "Derive Mainnet Default"
                  : "Derive Next"}
            </button>
          </div>
        )}

        {/* Derive Any Other Scheme or Custom N-Way Composition */}
        <div className="space-y-3.5">
          <div className="text-sm font-semibold text-[#334150]">
            Or create a different vault type
          </div>

          <VaultSchemePicker
            network={network}
            profile={profile}
            customLegs={customLegs}
            lockingType={lockingType}
            onChangeProfile={setProfile}
            onChangeCustomLegs={setCustomLegs}
            onChangeLockingType={setLockingType}
            defaultExpanded
            disabled={isDeriving}
          />

          <div className="flex flex-col gap-2.5 sm:flex-row">
            <input
              type="text"
              disabled={isDeriving}
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder="Optional custom label (e.g. Cold Savings)"
              className="flex-1 rounded-xl border border-[#D6CFC2] bg-[#FAF8F4] px-3.5 py-2.5 text-sm text-[#17202A] placeholder-[#73808C] focus:border-[#1D4E6B] focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#1D4E6B]/15"
            />
            <button
              type="button"
              disabled={isDeriving || !validation.ok || !canCreateSelectedScheme}
              onClick={() =>
                void onAddCustomScheme({
                  profile,
                  lockingType,
                  customLegs:
                    profile === "composite" || profile === "hybrid-escape" ? customLegs : undefined,
                  label: label.trim() || undefined,
                })
              }
              className="inline-flex items-center justify-center gap-1.5 rounded-xl bg-[#384364] px-5 py-2.5 text-sm font-semibold text-white transition hover:bg-[#2B344F] disabled:opacity-50"
            >
              <Plus className="h-4 w-4" />
              {isDeriving ? "Deriving…" : "Create Vault"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
