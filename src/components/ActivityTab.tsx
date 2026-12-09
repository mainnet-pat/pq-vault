"use client";

import React, { useMemo } from "react";
import {
  ArrowDownToLine,
  ArrowRightLeft,
  ArrowUpFromLine,
  Download,
  ExternalLink,
  Eye,
  History,
  KeyRound,
  PlusCircle,
  RefreshCw,
  Sparkles,
  Upload,
} from "lucide-react";
import { TokenIcon } from "./TokenIcon";
import { BCH_NETWORKS, type BchNetworkId, explorerTxUrl } from "@/lib/network/config";
import { useActiveExplorerId } from "@/lib/network/use-explorer";
import type {
  DecodedVaultTxSummary,
  FulcrumHistoryItem,
  FulcrumUtxo,
} from "@/lib/network/fulcrum";
import type { BcmrMetadataMap } from "@/lib/bch/bcmr";
import { formatTokenDisplay } from "@/lib/bch/bcmr";
import type { VaultRecord } from "@/lib/vault/public";
import {
  type VaultActivityEvent,
  type VaultActivityKind,
  formatActivityTime,
} from "@/lib/vault/activity";
import { formatSatsToBch, hexToAsciiPreview, truncateMiddle } from "@/lib/format";

function activityIcon(kind: VaultActivityKind) {
  switch (kind) {
    case "vault_created":
      return { Icon: PlusCircle, cls: "bg-[#E7F4EE] text-[#1B6B4F]" };
    case "vault_unlocked":
      return { Icon: KeyRound, cls: "bg-[#EEF0F6] text-[#434C6B]" };
    case "vault_derived":
      return { Icon: Sparkles, cls: "bg-[#E7F4EE] text-[#1B6B4F]" };
    case "vault_imported":
      return { Icon: Upload, cls: "bg-[#EBF2F6] text-[#1D4E6B]" };
    case "vault_watched":
      return { Icon: Eye, cls: "bg-[#EBF2F6] text-[#1D4E6B]" };
    case "backup_exported":
      return { Icon: Download, cls: "bg-[#EBF2F6] text-[#1D4E6B]" };
    case "deposit_sent":
      return { Icon: ArrowDownToLine, cls: "bg-[#E7F4EE] text-[#1B6B4F]" };
    case "withdrawal_sent":
      return { Icon: ArrowUpFromLine, cls: "bg-[#EEF0F6] text-[#434C6B]" };
  }
}

export function ActivityTab({
  network,
  vault,
  subTab,
  events,
  history,
  decodedHistory,
  isDecodingHistory,
  isSyncingHistory,
  onRefreshHistory,
  utxos,
  bcmrByCategory,
  onChangeSubTab,
}: {
  network: BchNetworkId;
  vault: VaultRecord;
  subTab: "history" | "coins";
  events: VaultActivityEvent[];
  history: FulcrumHistoryItem[];
  decodedHistory?: Record<string, DecodedVaultTxSummary>;
  isDecodingHistory?: boolean;
  isSyncingHistory?: boolean;
  onRefreshHistory?: () => void;
  utxos: FulcrumUtxo[];
  bcmrByCategory: BcmrMetadataMap;
  onChangeSubTab: (sub: "history" | "coins") => void;
}) {
  const netCfg = BCH_NETWORKS[network];
  const explorerId = useActiveExplorerId(network);

  const historyByTxid = useMemo(() => {
    const map = new Map<string, FulcrumHistoryItem>();
    for (const h of history) map.set(h.tx_hash, h);
    return map;
  }, [history]);

  const utxosByTxid = useMemo(() => {
    const map = new Map<string, FulcrumUtxo[]>();
    for (const u of utxos) {
      const list = map.get(u.tx_hash) ?? [];
      list.push(u);
      map.set(u.tx_hash, list);
    }
    return map;
  }, [utxos]);

  const unmatchedOnChainHistory = useMemo(() => {
    const knownTxids = new Set(events.map((e) => e.txid?.trim().toLowerCase()).filter(Boolean));
    return [...history]
      .filter((h) => !knownTxids.has(h.tx_hash.trim().toLowerCase()))
      .sort((a, b) => {
        if (a.height <= 0 && b.height > 0) return -1;
        if (b.height <= 0 && a.height > 0) return 1;
        return b.height - a.height;
      });
  }, [events, history]);

  const totalHistoryCount = events.length + unmatchedOnChainHistory.length;

  return (
    <div className="glass-card rounded-2xl p-5 sm:p-6">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div className="inline-flex rounded-xl border border-[#DFD8CB] bg-[#EFECE4] p-1 text-xs">
          <button
            type="button"
            onClick={() => onChangeSubTab("history")}
            className={`rounded-lg px-3 py-1.5 font-semibold transition ${
              subTab === "history"
                ? "bg-white text-[#1D4E6B] shadow-2xs"
                : "text-[#52606D] hover:text-[#17202A]"
            }`}
          >
            History ({totalHistoryCount})
          </button>
          <button
            type="button"
            onClick={() => onChangeSubTab("coins")}
            className={`rounded-lg px-3 py-1.5 font-semibold transition ${
              subTab === "coins"
                ? "bg-white text-[#1D4E6B] shadow-2xs"
                : "text-[#52606D] hover:text-[#17202A]"
            }`}
          >
            Coins ({utxos.length})
          </button>
        </div>
        {onRefreshHistory && (
          <button
            type="button"
            disabled={isSyncingHistory || isDecodingHistory}
            onClick={onRefreshHistory}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#D6CFC2] bg-white px-2.5 py-1.5 text-xs font-medium text-[#334150] transition hover:border-[#1D4E6B] hover:text-[#1D4E6B] disabled:opacity-55"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${isSyncingHistory || isDecodingHistory ? "animate-spin" : ""}`}
            />
            {isSyncingHistory
              ? "Syncing Fulcrum…"
              : isDecodingHistory
                ? "Decoding…"
                : "Refresh History"}
          </button>
        )}
      </div>

      {subTab === "history" ? (
        totalHistoryCount === 0 ? (
          isSyncingHistory ? (
            <p className="text-sm text-[#52606D]">
              Querying Fulcrum for on-chain transaction history of {vault.label}…
            </p>
          ) : (
            <p className="text-sm text-[#52606D]">
              No activity yet for {vault.label}. Deposits, withdrawals, and vault actions will
              appear here.
            </p>
          )
        ) : (
          <div className="space-y-2.5">
            {unmatchedOnChainHistory.map((h) => {
              const utxosForTx = utxosByTxid.get(h.tx_hash) ?? [];
              const totalSat = utxosForTx.reduce((s, u) => s + BigInt(u.value), 0n);
              const hasTokens = utxosForTx.some((u) => Boolean(u.token_data));
              const dec = decodedHistory?.[h.tx_hash.trim().toLowerCase()];
              const isDeposit = dec ? dec.direction === "in" : utxosForTx.length > 0;
              const isSelf = dec?.direction === "self";
              const isOutgoing = dec?.direction === "out";
              const netSat = dec ? BigInt(dec.netSat) : isDeposit ? totalSat : null;
              const absNetSat = netSat !== null ? (netSat < 0n ? -netSat : netSat) : 0n;
              return (
                <div
                  key={`${h.tx_hash}:${h.height}`}
                  className="flex items-start gap-3 rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-4"
                >
                  <div
                    className={`mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg ${
                      isDeposit
                        ? "bg-[#E7F4EE] text-[#1B6B4F]"
                        : isOutgoing
                          ? "bg-[#EEF0F6] text-[#434C6B]"
                          : isSelf
                            ? "bg-[#EBF2F6] text-[#1D4E6B]"
                            : "bg-[#EFECE4] text-[#52606D]"
                    }`}
                  >
                    {isDeposit ? (
                      <ArrowDownToLine className="h-4 w-4" />
                    ) : isOutgoing ? (
                      <ArrowUpFromLine className="h-4 w-4" />
                    ) : isSelf ? (
                      <ArrowRightLeft className="h-4 w-4" />
                    ) : (
                      <History className="h-4 w-4" />
                    )}
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-semibold text-[#17202A]">
                          {isDeposit
                            ? "Deposit Received"
                            : isOutgoing
                              ? "Withdrawal Sent"
                              : isSelf
                                ? "Self-Transfer"
                                : isDecodingHistory
                                  ? "Decoding Transaction…"
                                  : "On-Chain Transaction"}
                        </span>
                        <span
                          className={`rounded-md px-2 py-0.5 font-mono text-[11px] font-medium ${
                            h.height > 0
                              ? "bg-[#E7F4EE] text-[#1B6B4F]"
                              : "bg-[#FEF5E4] text-[#8F4F0A]"
                          }`}
                        >
                          {h.height > 0 ? `Block #${h.height.toLocaleString()}` : "Pending"}
                        </span>
                      </div>
                      <div className="flex items-center gap-2">
                        {netSat !== null && (
                          <span
                            className={`tabular-nums font-mono text-xs font-semibold ${
                              netSat > 0n
                                ? "text-[#1B6B4F]"
                                : netSat < 0n
                                  ? "text-[#434C6B]"
                                  : "text-[#52606D]"
                            }`}
                          >
                            {netSat > 0n ? "+" : netSat < 0n ? "-" : ""}
                            {formatSatsToBch(absNetSat, netCfg.ticker)}
                          </span>
                        )}
                        {dec?.timestampMs && (
                          <span className="text-[11px] text-[#73808C]">
                            {formatActivityTime(dec.timestampMs)}
                          </span>
                        )}
                      </div>
                    </div>
                    <p className="mt-1 text-xs text-[#52606D]">
                      {dec
                        ? dec.direction === "in"
                          ? `Received ${BigInt(dec.receivedSat).toLocaleString()} sat on ${netCfg.name}.`
                          : dec.direction === "out"
                            ? `Spent ${BigInt(dec.spentSat).toLocaleString()} sat${
                                BigInt(dec.receivedSat) > 0n
                                  ? ` (${BigInt(dec.receivedSat).toLocaleString()} sat returned as change)`
                                  : ""
                              } on ${netCfg.name}.`
                            : `Consolidated ${BigInt(dec.spentSat).toLocaleString()} sat inside this vault.`
                        : isDeposit
                          ? `${totalSat.toLocaleString()} sat available${hasTokens ? " · includes CashTokens" : ""}.`
                          : h.height > 0
                            ? `Confirmed on ${netCfg.name}.`
                            : `Waiting for confirmation on ${netCfg.name}.`}
                    </p>
                    {dec?.opReturnText && (
                      <div className="mt-1.5 rounded-md border border-[#DFD8CB] bg-white px-2.5 py-1 font-mono text-[11px] text-[#434C6B]">
                        Memo: {dec.opReturnText}
                      </div>
                    )}
                    {dec && dec.tokenFlows.length > 0 && (
                      <div className="mt-1.5 flex flex-wrap gap-1.5">
                        {dec.tokenFlows.map((tf) => {
                          const meta = bcmrByCategory[tf.category.toLowerCase()];
                          const netFt = BigInt(tf.netFt);
                          const absFt = netFt < 0n ? -netFt : netFt;
                          const disp = absFt > 0n ? formatTokenDisplay(absFt, meta) : null;
                          const nftDelta = tf.nftInCount - tf.nftOutCount;
                          return (
                            <span
                              key={tf.category}
                              className="inline-flex items-center gap-1 rounded-md border border-[#E7D3B3] bg-[#FBF3E7] px-2 py-0.5 font-mono text-[11px] text-[#8A5A2B]"
                            >
                              <span>{meta?.symbol || meta?.name || truncateMiddle(tf.category, 6, 4)}</span>
                              {disp && (
                                <span className="font-semibold text-[#17202A]">
                                  {netFt >= 0n ? "+" : "-"}
                                  {disp.formatted}
                                </span>
                              )}
                              {nftDelta !== 0 && (
                                <span className="font-semibold text-[#17202A]">
                                  {nftDelta > 0 ? `+${nftDelta}` : nftDelta} NFT
                                </span>
                              )}
                            </span>
                          );
                        })}
                      </div>
                    )}
                    <a
                      href={explorerTxUrl(network, h.tx_hash, explorerId)}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="mt-1.5 inline-flex items-center gap-1 font-mono text-xs font-medium text-[#1D4E6B] hover:underline"
                    >
                      {truncateMiddle(h.tx_hash, 14, 10)}
                      <ExternalLink className="h-3 w-3" />
                    </a>
                  </div>
                </div>
              );
            })}

            {events.map((ev) => {
              const onChain = ev.txid ? historyByTxid.get(ev.txid) : undefined;
              const { Icon: EvIcon, cls } = activityIcon(ev.kind);
              return (
                <div
                  key={ev.id}
                  className="flex items-start gap-3 rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-4"
                >
                  <div
                    className={`mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg ${cls}`}
                  >
                    <EvIcon className="h-4 w-4" />
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-semibold text-[#17202A]">{ev.title}</span>
                        {ev.badge && (
                          <span className="rounded-md border border-[#DFD8CB] bg-white px-2 py-0.5 text-[11px] font-medium text-[#334150]">
                            {ev.badge}
                          </span>
                        )}
                        {onChain && (
                          <span
                            className={`rounded-md px-2 py-0.5 font-mono text-[11px] font-medium ${
                              onChain.height > 0
                                ? "bg-[#E7F4EE] text-[#1B6B4F]"
                                : "bg-[#FEF5E4] text-[#8F4F0A]"
                            }`}
                          >
                            {onChain.height > 0
                              ? `Confirmed #${onChain.height.toLocaleString()}`
                              : "Pending"}
                          </span>
                        )}
                      </div>
                      <span className="text-xs text-[#52606D]">
                        {formatActivityTime(ev.timestamp)}
                      </span>
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-[#52606D]">{ev.detail}</p>
                    {ev.txid && (
                      <a
                        href={explorerTxUrl(network, ev.txid, explorerId)}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="mt-1.5 inline-flex items-center gap-1 font-mono text-xs font-medium text-[#1D4E6B] hover:underline"
                      >
                        {truncateMiddle(ev.txid, 14, 10)}
                        <ExternalLink className="h-3 w-3" />
                      </a>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )
      ) : utxos.length === 0 ? (
        <p className="text-sm text-[#52606D]">No funds in this vault yet.</p>
      ) : (
        <div className="space-y-2.5">
          {utxos.map((u) => {
            const td = u.token_data;
            const ascii = td?.nft?.commitment ? hexToAsciiPreview(td.nft.commitment) : null;
            const cat = td?.category.toLowerCase();
            const meta = cat ? bcmrByCategory[cat] : undefined;
            const disp = td ? formatTokenDisplay(td.amount || "0", meta) : null;
            const comm = (td?.nft?.commitment || "").toLowerCase();
            return (
              <div
                key={`${u.tx_hash}:${u.tx_pos}`}
                className="rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-4 text-sm"
              >
                <div className="flex items-center justify-between gap-2">
                  <a
                    href={explorerTxUrl(network, u.tx_hash, explorerId)}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1.5 font-mono text-xs font-medium text-[#1D4E6B] hover:underline"
                  >
                    {truncateMiddle(u.tx_hash, 12, 8)}:{u.tx_pos}
                    <ExternalLink className="h-3.5 w-3.5" />
                  </a>
                  <div className="text-right">
                    <div className="tabular-nums font-mono font-semibold text-[#17202A]">
                      {formatSatsToBch(BigInt(u.value), netCfg.ticker)}
                    </div>
                    <div className="tabular-nums font-mono text-xs text-[#52606D]">
                      {u.value.toLocaleString()} sat
                    </div>
                  </div>
                </div>
                {td && cat && disp && (
                  <div className="mt-2.5 flex items-center gap-2.5 border-t border-[#E3DDD2] pt-2.5 text-xs">
                    <TokenIcon
                      meta={meta}
                      category={cat}
                      nftCommitment={td.nft ? comm : undefined}
                      size={22}
                    />
                    <span className="font-semibold text-[#17202A]">
                      {meta?.name || truncateMiddle(td.category, 8, 6)}
                    </span>
                    {BigInt(td.amount || "0") > 0n && (
                      <span className="tabular-nums font-mono font-medium text-[#1B6B4F]">
                        {disp.formatted} {disp.symbol}
                      </span>
                    )}
                    {td.nft && (
                      <span className="font-mono font-medium text-[#8A5A2B]">
                        {td.nft.capability} NFT{ascii ? ` "${ascii}"` : ""}
                      </span>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
