"use client";

import React, { useState } from "react";
import { toast } from "sonner";
import {
  AlertTriangle,
  ArrowDownToLine,
  ArrowRightLeft,
  ArrowUpFromLine,
  Check,
  Copy,
  Download,
  ExternalLink,
  History,
  Lock,
  Pencil,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
  Unlock,
  X,
} from "lucide-react";
import { TokenIcon } from "./TokenIcon";
import { BCH_NETWORKS, type BchNetworkId, explorerAddressUrl } from "@/lib/network/config";
import { useActiveExplorerId } from "@/lib/network/use-explorer";
import type { FulcrumUtxo } from "@/lib/network/fulcrum";
import type { BcmrMetadataMap } from "@/lib/bch/bcmr";
import { formatTokenDisplay } from "@/lib/bch/bcmr";
import {
  LATTICE_SAFETY_WARNING,
  P2SH20_SECURITY_WARNING,
  type PqLegKind,
  type VaultRecord,
  describeVaultSpecBadge,
  formatCanonicalCompositePolicy,
  formatCanonicalHybridEscapePolicy,
  specUsesLattice,
} from "@/lib/vault/public";
import type { LmsLegTrackerState } from "@/lib/vault/lms-state";
import type { VaultWorkspaceTab } from "@/lib/vault/session-state";
import { formatSatsToBch, truncateMiddle } from "@/lib/format";

export interface TokenHoldingSummary {
  category: string;
  totalFt: bigint;
  nftCount: number;
  firstCommitment?: string;
}

export function VaultHeaderCard({
  network,
  vaults,
  activeVault,
  activeBchSat,
  vaultUtxosById,
  activeTokenHoldings,
  bcmrByCategory,
  lmsState,
  activeTab,
  canDeriveMore,
  isDeriving,
  isSyncingVaults,
  onSelectVault,
  onSelectTab,
  onDeriveNextVault,
  onOpenBackupModal,
  onRequestUnlock,
  onLockKeys,
  onRenameVault,
  onRemoveVault,
  onRotateToFreshVault,
  onRefresh,
}: {
  network: BchNetworkId;
  vaults: VaultRecord[];
  activeVault: VaultRecord;
  activeBchSat: bigint;
  vaultUtxosById: Record<string, FulcrumUtxo[]>;
  activeTokenHoldings: TokenHoldingSummary[];
  bcmrByCategory: BcmrMetadataMap;
  lmsState?: LmsLegTrackerState[];
  activeTab: VaultWorkspaceTab;
  canDeriveMore: boolean;
  isDeriving: boolean;
  isSyncingVaults: boolean;
  onSelectVault: (id: string) => void;
  onSelectTab: (tab: VaultWorkspaceTab) => void;
  onDeriveNextVault: () => void;
  onOpenBackupModal: () => void;
  onRequestUnlock: () => void;
  onLockKeys: () => void;
  onRenameVault: (vaultId: string, nextLabel: string) => void;
  onRemoveVault: (vaultId: string) => void;
  onRotateToFreshVault: () => void;
  onRefresh: () => void;
}) {
  const netCfg = BCH_NETWORKS[network];
  const explorerId = useActiveExplorerId(network);
  const [copiedAddr, setCopiedAddr] = useState(false);
  const [copiedPolicy, setCopiedPolicy] = useState(false);
  const [addrMode, setAddrMode] = useState<"cash" | "token" | "legacy">("cash");
  const [editingLabel, setEditingLabel] = useState(false);
  const [labelDraft, setLabelDraft] = useState("");
  const [confirmRemove, setConfirmRemove] = useState(false);

  const isP2sh20 = activeVault.spec.lockingType === "p2sh20" || Boolean(activeVault.legacyAddr);
  const effectiveAddrMode = addrMode === "legacy" && !activeVault.legacyAddr ? "cash" : addrMode;
  const displayedAddr =
    effectiveAddrMode === "legacy" && activeVault.legacyAddr
      ? activeVault.legacyAddr
      : effectiveAddrMode === "token"
        ? activeVault.tokenCashAddr
        : activeVault.cashAddr;
  const usesLattice = specUsesLattice(activeVault.spec);
  const anyUnlocked = vaults.some((v) => v.hasSecret);
  const unlockedCount = vaults.filter((v) => v.hasSecret).length;

  const portfolioSummary = (() => {
    if (vaults.length <= 1) return null;
    let totalSat = 0n;
    const tokenCats = new Set<string>();
    for (const v of vaults) {
      for (const u of vaultUtxosById[v.id] ?? []) {
        totalSat += BigInt(u.value);
        if (u.token_data?.category) tokenCats.add(u.token_data.category.toLowerCase());
      }
    }
    return { totalSat, tokenCategoryCount: tokenCats.size };
  })();

  const compositePolicyDescriptor =
    activeVault.spec.profile === "composite" && activeVault.spec.legs.length >= 2
      ? formatCanonicalCompositePolicy(activeVault.spec.legs.map((l) => l.kind))
      : activeVault.spec.profile === "hybrid-escape" &&
          activeVault.spec.legs.length === 2 &&
          activeVault.spec.legs[1].kind !== "secp256k1"
        ? formatCanonicalHybridEscapePolicy(
            activeVault.spec.legs[1].kind as PqLegKind,
            activeVault.spec.escapePqKind ?? "slhdsa-128s"
          )
        : null;

  const worstLms =
    activeVault.lmsLegs.length > 0
      ? lmsState?.reduce<LmsLegTrackerState | null>(
          (acc, item) => (!acc || item.nextQ > acc.nextQ ? item : acc),
          null
        )
      : null;
  const lmsNextQ = worstLms?.nextQ ?? 0;
  const lmsMaxLeaves = worstLms?.maxLeaves ?? 32;
  const lmsExhausted = Boolean(worstLms?.exhausted);
  const lmsLowLeaves = activeVault.lmsLegs.length > 0 && lmsNextQ >= lmsMaxLeaves - 4;
  const hasFundsToSweep = activeBchSat > 0n || activeTokenHoldings.length > 0;
  const showRotatePrompt =
    activeVault.hasSecret &&
    hasFundsToSweep &&
    canDeriveMore &&
    (lmsLowLeaves || activeVault.version === "v2-cashtokens" || usesLattice);

  const handleCopyAddress = async () => {
    try {
      await navigator.clipboard.writeText(displayedAddr);
      setCopiedAddr(true);
      toast.success(
        effectiveAddrMode === "legacy"
          ? "Legacy B58 address copied (plain BCH only)"
          : effectiveAddrMode === "token"
            ? "Token address copied"
            : "Cash address copied"
      );
      setTimeout(() => setCopiedAddr(false), 1500);
    } catch {
      toast.error("Clipboard copy blocked by browser");
    }
  };

  const handleCopyPolicy = async () => {
    if (!compositePolicyDescriptor) return;
    try {
      await navigator.clipboard.writeText(compositePolicyDescriptor);
      setCopiedPolicy(true);
      toast.success("Composite policy descriptor copied");
      setTimeout(() => setCopiedPolicy(false), 1500);
    } catch {
      toast.error("Clipboard copy blocked by browser");
    }
  };

  const startRename = () => {
    setLabelDraft(activeVault.label);
    setEditingLabel(true);
    setConfirmRemove(false);
  };

  const commitRename = () => {
    const clean = labelDraft.trim();
    if (clean && clean !== activeVault.label) {
      onRenameVault(activeVault.id, clean);
    }
    setEditingLabel(false);
  };

  return (
    <div className="glass-card rounded-2xl p-5 sm:p-6">
      {/* Multi-Vault Portfolio Overview Strip */}
      {portfolioSummary && (
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] px-3.5 py-2 text-xs">
          <span className="font-medium text-[#52606D]">
            Portfolio · <strong className="text-[#17202A]">{vaults.length} vaults</strong>
            {unlockedCount > 0 ? ` (${unlockedCount} unlocked)` : " (watch-only)"}
          </span>
          <span className="tabular-nums font-mono font-semibold text-[#17202A]">
            {formatSatsToBch(portfolioSummary.totalSat, netCfg.ticker)}
            {portfolioSummary.tokenCategoryCount > 0
              ? ` · ${portfolioSummary.tokenCategoryCount} token${portfolioSummary.tokenCategoryCount === 1 ? "" : "s"}`
              : ""}
          </span>
        </div>
      )}

      {/* Row 1: Vault Switcher / Name + Rename/Remove + Status + Vault Actions */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          {editingLabel ? (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                commitRename();
              }}
              className="flex items-center gap-1.5"
            >
              <input
                type="text"
                autoFocus
                maxLength={64}
                value={labelDraft}
                onChange={(e) => setLabelDraft(e.target.value)}
                aria-label="Vault label"
                className="w-44 rounded-lg border border-[#1D4E6B] bg-white px-2.5 py-1 text-sm font-semibold text-[#17202A] focus:outline-none focus:ring-2 focus:ring-[#1D4E6B]/15"
              />
              <button
                type="submit"
                aria-label="Save label"
                className="rounded-lg bg-[#1D4E6B] p-1.5 text-white transition hover:bg-[#163C54]"
              >
                <Check className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={() => setEditingLabel(false)}
                aria-label="Cancel rename"
                className="rounded-lg border border-[#D6CFC2] bg-white p-1.5 text-[#52606D] transition hover:text-[#17202A]"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </form>
          ) : (
            <>
              {vaults.length > 1 ? (
                <select
                  value={activeVault.id}
                  onChange={(e) => {
                    setConfirmRemove(false);
                    onSelectVault(e.target.value);
                  }}
                  aria-label="Select vault"
                  className="max-w-full rounded-xl border border-[#D6CFC2] bg-[#F7F5F0] px-3 py-1.5 text-sm font-semibold text-[#17202A] focus:border-[#1D4E6B] focus:outline-none focus:ring-2 focus:ring-[#1D4E6B]/15"
                >
                  {vaults.map((v) => {
                    const sats = (vaultUtxosById[v.id] ?? []).reduce(
                      (acc, u) => acc + BigInt(u.value),
                      0n
                    );
                    return (
                      <option key={v.id} value={v.id} className="bg-white text-[#17202A]">
                        {v.label} · {formatSatsToBch(sats, netCfg.ticker)}
                      </option>
                    );
                  })}
                </select>
              ) : (
                <h1 className="font-display truncate text-lg font-bold text-[#17202A]">
                  {activeVault.label}
                </h1>
              )}
              <button
                type="button"
                onClick={startRename}
                title="Rename vault"
                aria-label="Rename vault"
                className="rounded-lg p-1 text-[#73808C] transition hover:bg-[#EFECE4] hover:text-[#17202A]"
              >
                <Pencil className="h-3.5 w-3.5" />
              </button>
              {!confirmRemove ? (
                <button
                  type="button"
                  onClick={() => setConfirmRemove(true)}
                  title="Remove vault from list"
                  aria-label="Remove vault from list"
                  className="rounded-lg p-1 text-[#73808C] transition hover:bg-[#FDECEC] hover:text-[#9B2226]"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              ) : (
                <span className="inline-flex items-center gap-1 rounded-lg border border-[#F2B8B5] bg-[#FDECEC] px-2 py-0.5 text-[11px] font-semibold text-[#9B2226]">
                  Remove?
                  <button
                    type="button"
                    onClick={() => {
                      setConfirmRemove(false);
                      onRemoveVault(activeVault.id);
                    }}
                    className="rounded bg-[#9B2226] px-1.5 py-0.5 text-[10px] text-white hover:bg-[#7A1C1F]"
                  >
                    Yes
                  </button>
                  <button
                    type="button"
                    onClick={() => setConfirmRemove(false)}
                    className="rounded border border-[#F2B8B5] bg-white px-1.5 py-0.5 text-[10px] text-[#334150]"
                  >
                    No
                  </button>
                </span>
              )}
            </>
          )}

          <span
            title={usesLattice ? LATTICE_SAFETY_WARNING : undefined}
            aria-label={
              usesLattice
                ? `${describeVaultSpecBadge(activeVault.spec)} - ${LATTICE_SAFETY_WARNING}`
                : undefined
            }
            className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold ${
              usesLattice
                ? "border-[#F3D6A4] bg-[#FEF5E4] text-[#8F4F0A]"
                : "border-[#CDD3E4] bg-[#EEF0F6] text-[#434C6B]"
            }`}
          >
            {usesLattice && <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-[#C47B1B]" />}
            {describeVaultSpecBadge(activeVault.spec)}
          </span>

          {isP2sh20 && (
            <span
              title={P2SH20_SECURITY_WARNING}
              className="inline-flex shrink-0 items-center rounded-full border border-[#F3D6A4] bg-[#FEF5E4] px-2 py-0.5 font-mono text-[11px] font-semibold text-[#8F4F0A]"
            >
              P2SH20
            </span>
          )}

          <span
            className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-medium ${
              activeVault.hasSecret
                ? "border-[#BCE0CF] bg-[#E7F4EE] text-[#1B6B4F]"
                : "border-[#DFD8CB] bg-[#F2EFE8] text-[#52606D]"
            }`}
          >
            {activeVault.hasSecret ? (
              <ShieldCheck className="h-3.5 w-3.5" />
            ) : (
              <Lock className="h-3.5 w-3.5" />
            )}
            {activeVault.hasSecret ? "Unlocked" : activeVault.hasExternalLeg ? "Co-Sign" : "Watch-Only"}
          </span>

          {activeVault.lmsLegs.length > 0 && (() => {
            const worst = lmsState?.reduce<LmsLegTrackerState | null>(
              (acc, item) => (!acc || item.nextQ > acc.nextQ ? item : acc),
              null
            );
            const nextQ = worst?.nextQ ?? 0;
            const maxLeaves = worst?.maxLeaves ?? 32;
            const exhausted = Boolean(worst?.exhausted);
            return (
              <span
                title={
                  exhausted
                    ? "All one-time LMS leaves used - use SLH-DSA fallback or derive a new vault index"
                    : `Stateful LMS leaf index: next spend uses q=${nextQ} of ${maxLeaves}`
                }
                className={`inline-flex shrink-0 items-center rounded-full border px-2 py-0.5 font-mono text-[11px] font-medium ${
                  exhausted
                    ? "border-[#F2B8B5] bg-[#FDECEC] text-[#9B2226]"
                    : nextQ >= maxLeaves - 4
                      ? "border-[#F3D6A4] bg-[#FEF5E4] text-[#8F4F0A]"
                      : "border-[#C5D9E6] bg-[#EBF2F6] text-[#1D4E6B]"
                }`}
              >
                {exhausted ? "LMS Exhausted" : `LMS q=${nextQ}/${maxLeaves}`}
              </span>
            );
          })()}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {canDeriveMore && (
            <button
              type="button"
              disabled={isDeriving}
              onClick={onDeriveNextVault}
              className="inline-flex items-center gap-1 rounded-xl border border-[#C5D9E6] bg-[#EBF2F6] px-2.5 py-1.5 text-xs font-semibold text-[#1D4E6B] transition hover:bg-[#DCE9F1] disabled:opacity-50"
            >
              <Plus className="h-3.5 w-3.5" />
              {isDeriving ? "Adding…" : "Add Vault"}
            </button>
          )}

          {activeVault.hasSecret ? (
            <>
              <button
                type="button"
                onClick={onOpenBackupModal}
                className="inline-flex items-center gap-1.5 rounded-xl border border-[#D6CFC2] bg-white px-2.5 py-1.5 text-xs font-medium text-[#334150] transition hover:border-[#B9B0A0] hover:text-[#17202A]"
              >
                <Download className="h-3.5 w-3.5" />
                Backup
              </button>
              <button
                type="button"
                onClick={onLockKeys}
                title="Wipe private keys from RAM while keeping vaults visible as watch-only"
                className="inline-flex items-center gap-1.5 rounded-xl border border-[#D6CFC2] bg-white px-2.5 py-1.5 text-xs font-medium text-[#334150] transition hover:border-[#8F4F0A] hover:text-[#8F4F0A]"
              >
                <Lock className="h-3.5 w-3.5" />
                Lock
              </button>
            </>
          ) : (
            <>
              {anyUnlocked && (
                <button
                  type="button"
                  onClick={onLockKeys}
                  title="Wipe unlocked private keys from RAM (stay watch-only)"
                  className="inline-flex items-center gap-1.5 rounded-xl border border-[#D6CFC2] bg-white px-2.5 py-1.5 text-xs font-medium text-[#334150] transition hover:border-[#8F4F0A] hover:text-[#8F4F0A]"
                >
                  <Lock className="h-3.5 w-3.5" />
                  Lock
                </button>
              )}
              <button
                type="button"
                onClick={onRequestUnlock}
                className="inline-flex items-center gap-1.5 rounded-xl bg-[#1D4E6B] px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-[#163C54]"
              >
                <Unlock className="h-3.5 w-3.5" />
                Unlock
              </button>
            </>
          )}
        </div>
      </div>

      {/* Row 2: Balance & Copyable Address */}
      <div className="mt-5">
        <div className="flex items-center gap-2.5">
          <div className="tabular-nums font-mono text-3xl font-bold tracking-tight text-[#17202A] sm:text-4xl">
            {formatSatsToBch(activeBchSat, netCfg.ticker)}
          </div>
          <button
            type="button"
            onClick={onRefresh}
            title="Refresh balance"
            aria-label="Refresh balance"
            className="rounded-lg p-1.5 text-[#52606D] transition hover:bg-[#EFECE4] hover:text-[#17202A]"
          >
            <RefreshCw className={`h-4 w-4 ${isSyncingVaults ? "animate-spin" : ""}`} />
          </button>
        </div>

        <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-[#52606D]">
          <button
            type="button"
            onClick={() => void handleCopyAddress()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#E3DDD2] bg-[#F7F5F0] px-2.5 py-1 font-mono text-[#17202A] transition hover:border-[#C5D9E6]"
          >
            {truncateMiddle(displayedAddr, 18, 10)}
            {copiedAddr ? (
              <Check className="h-3.5 w-3.5 text-[#1B6B4F]" />
            ) : (
              <Copy className="h-3.5 w-3.5 text-[#52606D]" />
            )}
          </button>
          <button
            type="button"
            onClick={() =>
              setAddrMode((prev) =>
                prev === "cash"
                  ? "token"
                  : prev === "token" && activeVault.legacyAddr
                    ? "legacy"
                    : "cash"
              )
            }
            title={
              effectiveAddrMode === "cash"
                ? "Switch to Token Address"
                : effectiveAddrMode === "token" && activeVault.legacyAddr
                  ? "Switch to Legacy B58 Address (plain BCH only)"
                  : "Switch to Cash Address"
            }
            className={`rounded-lg border px-2 py-1 text-[11px] font-semibold transition ${
              effectiveAddrMode === "legacy"
                ? "border-[#F3D6A4] bg-[#FEF5E4] text-[#8F4F0A] hover:border-[#C9A87C]"
                : effectiveAddrMode === "token"
                  ? "border-[#E7D3B3] bg-[#FBF3E7] text-[#8A5A2B] hover:border-[#C9A87C]"
                  : "border-[#D6CFC2] bg-white text-[#52606D] hover:border-[#B9B0A0] hover:text-[#17202A]"
            }`}
          >
            {effectiveAddrMode === "legacy"
              ? "Legacy B58"
              : effectiveAddrMode === "token"
                ? "Token"
                : "Cash"}
          </button>
          {effectiveAddrMode === "legacy" && (
            <span className="inline-flex items-center rounded-md border border-[#F3D6A4] bg-[#FEF5E4] px-2 py-0.5 text-[11px] font-semibold text-[#8F4F0A]">
              Plain BCH only
            </span>
          )}
          <a
            href={explorerAddressUrl(network, activeVault.cashAddr, explorerId)}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 font-medium text-[#1D4E6B] transition hover:underline"
          >
            Explorer <ExternalLink className="h-3 w-3" />
          </a>
          {compositePolicyDescriptor && (
            <button
              type="button"
              onClick={() => void handleCopyPolicy()}
              title="Copy canonical composite policy descriptor for seed-only recovery"
              className="inline-flex items-center gap-1 rounded-md border border-[#CDD3E4] bg-[#EEF0F6] px-2 py-0.5 font-mono text-[11px] font-medium text-[#434C6B] transition hover:border-[#434C6B]"
            >
              <span>{compositePolicyDescriptor}</span>
              {copiedPolicy ? (
                <Check className="h-3 w-3 text-[#1B6B4F]" />
              ) : (
                <Copy className="h-3 w-3 opacity-75" />
              )}
            </button>
          )}
        </div>
      </div>

      {/* Guided Vault Rotation / Sweep Prompt */}
      {showRotatePrompt && (
        <div
          className={`mt-4 flex flex-wrap items-center justify-between gap-2.5 rounded-xl border px-3.5 py-2.5 text-xs ${
            lmsExhausted || lmsLowLeaves
              ? "border-[#F3D6A4] bg-[#FEF5E4] text-[#8F4F0A]"
              : "border-[#C5D9E6] bg-[#EBF2F6]/70 text-[#1D4E6B]"
          }`}
        >
          <span className="inline-flex items-center gap-1.5 font-medium">
            {lmsExhausted || lmsLowLeaves ? (
              <AlertTriangle className="h-4 w-4 shrink-0 text-[#C47B1B]" />
            ) : (
              <ArrowRightLeft className="h-4 w-4 shrink-0" />
            )}
            {lmsExhausted
              ? "LMS leaves exhausted - sweep funds to a fresh vault address."
              : lmsLowLeaves
                ? `Only ${Math.max(0, lmsMaxLeaves - lmsNextQ)} LMS leaves left - rotate to a fresh vault.`
                : usesLattice
                  ? "Want to migrate from lattice assumptions to hash-based SPHINCS+ & Schnorr?"
                  : "Pure SLH-DSA vault - you can sweep funds into a Hybrid + Q-Day Escape address."}
          </span>
          <button
            type="button"
            disabled={isDeriving}
            onClick={onRotateToFreshVault}
            className={`inline-flex shrink-0 items-center gap-1.5 rounded-lg px-2.5 py-1 font-semibold transition disabled:opacity-50 ${
              lmsExhausted || lmsLowLeaves
                ? "bg-[#8F4F0A] text-white hover:bg-[#733F08]"
                : "bg-[#1D4E6B] text-white hover:bg-[#163C54]"
            }`}
          >
            <ArrowRightLeft className="h-3.5 w-3.5" />
            {isDeriving ? "Deriving…" : "Sweep to Fresh Vault"}
          </button>
        </div>
      )}

      {/* CashToken Holdings */}
      {activeTokenHoldings.length > 0 && (
        <div className="mt-4 flex flex-wrap gap-2">
          {activeTokenHoldings.map((h) => {
            const meta = bcmrByCategory[h.category];
            const disp = formatTokenDisplay(h.totalFt, meta);
            return (
              <div
                key={h.category}
                className="inline-flex items-center gap-2 rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] px-3 py-1.5 text-xs"
              >
                <TokenIcon
                  meta={meta}
                  category={h.category}
                  nftCommitment={h.firstCommitment}
                  size={20}
                />
                <span className="font-semibold text-[#17202A]">
                  {meta?.symbol || meta?.name || truncateMiddle(h.category, 6, 4)}
                </span>
                {h.totalFt > 0n && (
                  <span className="tabular-nums font-mono font-medium text-[#1B6B4F]">
                    {disp.formatted}
                  </span>
                )}
                {h.nftCount > 0 && (
                  <span className="font-mono font-medium text-[#8A5A2B]">
                    {h.nftCount} NFT{h.nftCount === 1 ? "" : "s"}
                  </span>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* Row 3: 3 Primary Tabs */}
      <div className="mt-6 grid grid-cols-3 gap-1.5 rounded-xl border border-[#DFD8CB] bg-[#EFECE4] p-1">
        {(
          [
            { id: "deposit", label: "Deposit", icon: ArrowDownToLine },
            { id: "withdraw", label: "Withdraw", icon: ArrowUpFromLine },
            { id: "activity", label: "Activity", icon: History },
          ] as const
        ).map((t) => {
          const Icon = t.icon;
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => onSelectTab(t.id)}
              className={`inline-flex items-center justify-center gap-1.5 rounded-lg px-2 py-2.5 text-sm font-semibold transition ${
                activeTab === t.id
                  ? "bg-white text-[#1D4E6B] shadow-2xs"
                  : "text-[#52606D] hover:text-[#17202A]"
              }`}
            >
              <Icon className="h-4 w-4 shrink-0" />
              <span className="truncate">{t.label}</span>
            </button>
          );
        })}
      </div>
    </div>
  );
}
