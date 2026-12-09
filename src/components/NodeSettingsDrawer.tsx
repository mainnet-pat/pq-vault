"use client";

import React, { useEffect } from "react";
import { AlertTriangle, Compass, Radio, ShieldCheck, Timer } from "lucide-react";
import { BCH_NETWORKS, type BchNetworkId } from "@/lib/network/config";
import { FULCRUM_CLUSTER_SENTINEL, resolveFulcrumSelection } from "@/lib/network/fulcrum";

export const AUTO_LOCK_OPTIONS_MIN = [0, 5, 15, 30, 60] as const;

export function NodeSettingsDrawer({
  open,
  network,
  fulcrumUrl,
  customServerInput,
  bcmrEnabled,
  customBcmrInput,
  explorerId,
  autoLockMinutes,
  onSelectPresetFulcrum,
  onChangeCustomServer,
  onToggleBcmr,
  onChangeCustomBcmr,
  onChangeExplorer,
  onChangeAutoLockMinutes,
  onOpenBroadcastModal,
  onApply,
  onClose,
}: {
  open: boolean;
  network: BchNetworkId;
  fulcrumUrl: string;
  customServerInput: string;
  bcmrEnabled: boolean;
  customBcmrInput: string;
  explorerId: string;
  autoLockMinutes: number;
  onSelectPresetFulcrum: (url: string) => void;
  onChangeCustomServer: (val: string) => void;
  onToggleBcmr: (enabled: boolean) => void;
  onChangeCustomBcmr: (val: string) => void;
  onChangeExplorer: (explorerId: string) => void;
  onChangeAutoLockMinutes: (mins: number) => void;
  onOpenBroadcastModal: () => void;
  onApply: () => void;
  onClose: () => void;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  const netCfg = BCH_NETWORKS[network];
  const isClusterMode = fulcrumUrl === FULCRUM_CLUSTER_SENTINEL;
  const isPresetSingle = netCfg.fulcrumServers.some((s) => s.url === fulcrumUrl);
  const selectValue = isClusterMode
    ? FULCRUM_CLUSTER_SENTINEL
    : isPresetSingle
      ? fulcrumUrl
      : "__custom__";
  const resolvedFulcrum = (() => {
    try {
      return resolveFulcrumSelection(network, fulcrumUrl);
    } catch {
      return { urls: [], quorum: 1, isCluster: false };
    }
  })();
  const isSingleServerMode = resolvedFulcrum.quorum < 2;
  const defaultBcmrHost = (() => {
    try {
      return new URL(netCfg.bcmrIndexerUrl).hostname;
    } catch {
      return "bcmr.paytaca.com";
    }
  })();

  return (
    <div className="border-t border-[#E3DDD2] bg-[#F7F5F0] px-4 py-4 sm:px-6">
      <div className="mx-auto max-w-4xl space-y-3 text-sm">
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="w-20 shrink-0 text-xs font-medium text-[#52606D]">Fulcrum</span>
          <select
            value={selectValue}
            onChange={(e) => {
              if (e.target.value !== "__custom__") {
                onSelectPresetFulcrum(e.target.value);
              }
            }}
            aria-label="Fulcrum server"
            className="rounded-xl border border-[#D6CFC2] bg-white px-3 py-2 font-mono text-xs text-[#17202A] focus:border-[#1D4E6B] focus:outline-none focus:ring-2 focus:ring-[#1D4E6B]/15"
          >
            <option value={FULCRUM_CLUSTER_SENTINEL} className="bg-white text-[#17202A]">
              Cluster Quorum ({netCfg.defaultQuorum}-of-{netCfg.quorumServers.length}) · Recommended
            </option>
            {netCfg.fulcrumServers.map((s) => (
              <option key={s.url} value={s.url} className="bg-white text-[#17202A]">
                Single: {s.label}
              </option>
            ))}
            {selectValue === "__custom__" && (
              <option value="__custom__" className="bg-white text-[#17202A]">
                Custom
              </option>
            )}
          </select>
          <input
            type="text"
            value={customServerInput}
            onChange={(e) => onChangeCustomServer(e.target.value)}
            placeholder="wss://server1:50004, wss://server2:50004 (comma-separated for custom quorum)"
            className="min-w-[220px] flex-1 rounded-xl border border-[#D6CFC2] bg-white px-3 py-2 font-mono text-xs text-[#17202A] placeholder-[#73808C] focus:border-[#1D4E6B] focus:outline-none focus:ring-2 focus:ring-[#1D4E6B]/15"
          />
        </div>
        {!isSingleServerMode ? (
          <div className="flex items-center gap-2 text-[11px] font-medium text-[#1B6B4F] sm:pl-[90px]">
            <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
            <span>
              @rpckit/cluster {resolvedFulcrum.quorum}-of-{resolvedFulcrum.urls.length} consensus
              across {resolvedFulcrum.urls.map((u) => new URL(u).hostname).join(", ")}
            </span>
          </div>
        ) : (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-xl border border-[#F3D6A4] bg-[#FEF5E4] px-3 py-2 text-xs leading-relaxed text-[#8F4F0A] sm:ml-[90px]"
          >
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#C47B1B]" />
            <span>
              Single-server mode has no multi-node consensus - prefer Cluster Quorum for security,
              especially for stateful LMS vaults.
            </span>
          </div>
        )}
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2.5">
            <label className="flex w-20 shrink-0 cursor-pointer items-center gap-2 text-xs font-medium text-[#52606D]">
              <input
                type="checkbox"
                checked={bcmrEnabled}
                onChange={(e) => onToggleBcmr(e.target.checked)}
                className="h-3.5 w-3.5 accent-[#1D4E6B]"
              />
              BCMR
            </label>
            <input
              type="text"
              disabled={!bcmrEnabled}
              value={customBcmrInput}
              onChange={(e) => onChangeCustomBcmr(e.target.value)}
              placeholder="https://bcmr.paytaca.com/api"
              className="min-w-[220px] flex-1 rounded-xl border border-[#D6CFC2] bg-white px-3 py-2 font-mono text-xs text-[#17202A] placeholder-[#73808C] focus:border-[#1D4E6B] focus:outline-none focus:ring-2 focus:ring-[#1D4E6B]/15 disabled:opacity-45"
            />
            <button
              type="button"
              onClick={onApply}
              className="rounded-xl bg-[#1D4E6B] px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-[#163C54]"
            >
              Apply
            </button>
            <button
              type="button"
              onClick={onClose}
              className="rounded-xl border border-[#D6CFC2] bg-white px-3 py-2 text-xs font-medium text-[#52606D] transition hover:border-[#B9B0A0] hover:text-[#17202A]"
            >
              Close
            </button>
          </div>
          <p className="text-[11px] leading-relaxed text-[#52606D] sm:pl-[90px]">
            {bcmrEnabled ? (
              <>
                Privacy note: When BCMR is enabled, queried CashTokens categories are sent to the
                configured BCMR indexer (default{" "}
                <code className="font-mono text-[#334150]">{defaultBcmrHost}</code>), and token
                icons only load from pinned IPFS gateways (never arbitrary third-party websites).
              </>
            ) : (
              <>
                BCMR metadata lookups are disabled - no token categories are sent to external
                indexers.
              </>
            )}
          </p>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2.5 border-t border-[#E3DDD2]/80 pt-3">
          <div className="flex flex-wrap items-center gap-4">
            <div className="flex items-center gap-2.5">
              <span className="inline-flex w-20 shrink-0 items-center gap-1 text-xs font-medium text-[#52606D]">
                <Compass className="h-3.5 w-3.5" />
                Explorer
              </span>
              <select
                value={explorerId}
                onChange={(e) => onChangeExplorer(e.target.value)}
                aria-label="Block explorer"
                className="rounded-xl border border-[#D6CFC2] bg-white px-3 py-1.5 font-mono text-xs font-medium text-[#17202A] focus:border-[#1D4E6B] focus:outline-none focus:ring-2 focus:ring-[#1D4E6B]/15"
              >
                {netCfg.explorers.map((exp, idx) => (
                  <option key={exp.id} value={exp.id} className="bg-white text-[#17202A]">
                    {exp.label}
                    {idx === 0 ? " (Default)" : ""}
                  </option>
                ))}
              </select>
            </div>
            <div className="flex items-center gap-2.5">
              <span className="inline-flex items-center gap-1 text-xs font-medium text-[#52606D]">
                <Timer className="h-3.5 w-3.5" />
                Auto-Lock
              </span>
              <select
                value={autoLockMinutes}
                onChange={(e) => onChangeAutoLockMinutes(Number(e.target.value))}
                aria-label="Inactivity auto-lock timeout"
                className="rounded-xl border border-[#D6CFC2] bg-white px-3 py-1.5 text-xs font-medium text-[#17202A] focus:border-[#1D4E6B] focus:outline-none focus:ring-2 focus:ring-[#1D4E6B]/15"
              >
                {AUTO_LOCK_OPTIONS_MIN.map((m) => (
                  <option key={m} value={m} className="bg-white text-[#17202A]">
                    {m === 0 ? "Off (manual lock only)" : `Lock keys after ${m} min idle`}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <button
            type="button"
            onClick={() => {
              onClose();
              onOpenBroadcastModal();
            }}
            className="inline-flex items-center gap-1.5 rounded-xl border border-[#C5D9E6] bg-[#EBF2F6] px-3 py-1.5 text-xs font-semibold text-[#1D4E6B] transition hover:bg-[#DCE9F1]"
          >
            <Radio className="h-3.5 w-3.5" />
            Broadcast Raw Tx
          </button>
        </div>
      </div>
    </div>
  );
}
