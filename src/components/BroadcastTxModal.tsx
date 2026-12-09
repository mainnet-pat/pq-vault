"use client";

import React, { useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { toast } from "sonner";
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  FileUp,
  Radio,
  Send,
  X,
} from "lucide-react";
import { BCH_NETWORKS, type BchNetworkId, explorerTxUrl } from "@/lib/network/config";
import { useActiveExplorerId } from "@/lib/network/use-explorer";
import { decodeSignedBatchOrSinglePreview } from "@/lib/vault/public";
import { formatSatsToBch, truncateMiddle } from "@/lib/format";

export function BroadcastTxModal({
  open,
  network,
  initialRawInput,
  onBroadcast,
  onClose,
}: {
  open: boolean;
  network: BchNetworkId;
  initialRawInput?: string;
  onBroadcast: (rawHex: string, expectedTxid?: string) => Promise<string>;
  onClose: () => void;
}) {
  const netCfg = BCH_NETWORKS[network];
  const explorerId = useActiveExplorerId(network);
  const [rawInput, setRawInput] = useState(initialRawInput ?? "");
  const [isBroadcasting, setIsBroadcasting] = useState(false);
  const [broadcastResults, setBroadcastResults] = useState<
    Array<{ status: "pending" | "broadcasting" | "sent" | "error"; txid?: string; error?: string }>
  >([]);
  const [broadcastError, setBroadcastError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      if (initialRawInput) setRawInput(initialRawInput);
      setBroadcastResults([]);
      setBroadcastError(null);
    } else {
      setBroadcastResults([]);
      setBroadcastError(null);
    }
  }, [open, initialRawInput]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !isBroadcasting) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, isBroadcasting, onClose]);

  const decoded = useMemo(() => {
    if (!rawInput.trim()) return null;
    try {
      return {
        ok: true as const,
        ...decodeSignedBatchOrSinglePreview(rawInput, netCfg.cashAddrPrefix),
      };
    } catch (err) {
      return {
        ok: false as const,
        error: err instanceof Error ? err.message : "Failed to decode transaction",
      };
    }
  }, [rawInput, netCfg.cashAddrPrefix]);

  if (!open || typeof document === "undefined") return null;

  const networkMismatch = Boolean(
    decoded?.ok && decoded.packageNetwork && decoded.packageNetwork !== network
  );
  const items = decoded?.ok ? decoded.items : [];
  const anyOversized = items.some((it) => it.preview.exceedsStandardSize);
  const sentCount = broadcastResults.filter((r) => r.status === "sent").length;
  const allSent = items.length > 0 && sentCount === items.length;
  const anyError = broadcastResults.some((r) => r.status === "error");

  const handleFileLoad = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    try {
      const text = await file.text();
      setRawInput(text.trim());
      setBroadcastResults([]);
      setBroadcastError(null);
      toast.success(`Loaded ${file.name}`);
    } catch {
      toast.error("Failed to read signed transaction file");
    }
  };

  const handleBroadcast = async () => {
    if (!decoded || !decoded.ok || networkMismatch || items.length === 0) return;
    setIsBroadcasting(true);
    setBroadcastError(null);

    const states = broadcastResults.map((s) => ({ ...s }));
    while (states.length < items.length) states.push({ status: "pending" });
    const setIdx = (
      idx: number,
      patch: { status: "pending" | "broadcasting" | "sent" | "error"; txid?: string; error?: string }
    ) => {
      states[idx] = patch;
      setBroadcastResults(states.map((s) => ({ ...s })));
    };

    try {
      if (decoded.isBatch && decoded.mode === "disjoint-parallel") {
        await Promise.allSettled(
          items.map(async (it, idx) => {
            if (states[idx].status === "sent") return;
            setIdx(idx, { status: "broadcasting" });
            try {
              const txid = await onBroadcast(it.rawHex, it.preview.txid);
              setIdx(idx, { status: "sent", txid });
            } catch (err) {
              setIdx(idx, {
                status: "error",
                error: err instanceof Error ? err.message : "Broadcast failed",
              });
            }
          })
        );
      } else {
        for (let idx = 0; idx < items.length; idx++) {
          if (states[idx].status === "sent") continue;
          const it = items[idx];
          setIdx(idx, { status: "broadcasting" });
          try {
            const txid = await onBroadcast(it.rawHex, it.preview.txid);
            setIdx(idx, { status: "sent", txid });
          } catch (err) {
            setIdx(idx, {
              status: "error",
              error: err instanceof Error ? err.message : "Broadcast failed",
            });
            break;
          }
        }
      }

      const okCount = states.filter((s) => s.status === "sent").length;
      const firstErr = states.find((s) => s.status === "error");
      if (okCount === items.length) {
        toast.success(
          items.length > 1
            ? `Rapid burst complete: broadcasted all ${items.length} transactions`
            : "Signed transaction broadcasted"
        );
      } else if (firstErr?.error) {
        const msg =
          items.length > 1
            ? `Broadcasted ${okCount}/${items.length} TXs - retry remaining: ${firstErr.error}`
            : firstErr.error;
        setBroadcastError(msg);
        toast.error(msg);
      }
    } finally {
      setIsBroadcasting(false);
    }
  };

  return createPortal(
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#17202A]/35 p-4 backdrop-blur-sm"
      onClick={() => !isBroadcasting && onClose()}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="broadcast-modal-title"
        className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-2xl border border-[#DFD8CB] bg-white p-6 shadow-[0_24px_64px_-16px_rgba(23,32,42,0.22)]"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="mb-4 flex items-center justify-between gap-3">
          <h3
            id="broadcast-modal-title"
            className="font-display flex items-center gap-2 text-lg font-semibold text-[#17202A]"
          >
            <Radio className="h-5 w-5 text-[#1D4E6B]" />
            Broadcast Raw Transaction ({netCfg.shortName})
          </h3>
          <button
            type="button"
            disabled={isBroadcasting}
            onClick={onClose}
            aria-label="Close"
            className="rounded-lg p-1.5 text-[#52606D] transition hover:bg-[#EFECE4] hover:text-[#17202A] disabled:opacity-50"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <p className="text-sm leading-relaxed text-[#52606D]">
          Paste a signed raw BCH transaction hex or load an air-gapped{" "}
          <span className="font-mono text-xs text-[#17202A]">pqvault-signed-tx-v1.json</span> or{" "}
          <span className="font-mono text-xs text-[#17202A]">pqvault-signed-batch-v1.json</span>{" "}
          rapid-burst file. Outputs are decoded locally via{" "}
          <span className="font-mono text-xs">@bitauth/libauth</span> for review before
          broadcasting.
        </p>

        <div className="mt-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <label htmlFor="raw-tx-input" className="text-xs font-semibold text-[#334150]">
              Signed Transaction Hex or JSON
            </label>
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,.txt,.hex,application/json,text/plain"
              onChange={(e) => void handleFileLoad(e)}
              className="hidden"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#D6CFC2] bg-[#F7F5F0] px-2.5 py-1 text-xs font-semibold text-[#334150] transition hover:border-[#1D4E6B] hover:text-[#1D4E6B]"
            >
              <FileUp className="h-3.5 w-3.5" />
              Load File
            </button>
          </div>

          <textarea
            id="raw-tx-input"
            rows={4}
            value={rawInput}
            onChange={(e) => {
              setRawInput(e.target.value);
              setBroadcastResults([]);
              setBroadcastError(null);
            }}
            placeholder="0200000001... or paste pqvault-signed-tx-v1 / pqvault-signed-batch-v1 JSON"
            className="w-full rounded-xl border border-[#D6CFC2] bg-[#FAF8F4] p-3 font-mono text-xs leading-relaxed text-[#17202A] placeholder-[#73808C] focus:border-[#1D4E6B] focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#1D4E6B]/15"
          />

          {decoded && !decoded.ok && (
            <div className="flex items-start gap-2 rounded-xl border border-[#F2B8B5] bg-[#FDECEC] p-3 text-xs text-[#9B2226]">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{decoded.error}</span>
            </div>
          )}

          {decoded?.ok && (
            <div className="space-y-3 rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-[#17202A]">
                  {decoded.isBatch
                    ? `Decoded Rapid-Burst Batch (${items.length} TXs · ${
                        decoded.mode === "disjoint-parallel"
                          ? "Disjoint Parallel"
                          : "Chained Fee-Relay"
                      })`
                    : "Decoded Transaction Preview"}
                </span>
                <span className="font-mono text-[#52606D]">
                  {items.reduce((s, it) => s + it.preview.inputCount, 0)} in ·{" "}
                  {items.reduce((s, it) => s + it.preview.outputs.length, 0)} out ·{" "}
                  {items.reduce((s, it) => s + it.preview.sizeBytes, 0).toLocaleString()} B
                </span>
              </div>

              {networkMismatch && (
                <div className="flex items-start gap-2 rounded-lg border border-[#F2B8B5] bg-[#FDECEC] px-3 py-2 text-[#9B2226]">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                  <span>
                    Package targets <strong>{decoded.packageNetwork}</strong>, but the active network
                    is <strong>{network}</strong>. Switch networks before broadcasting.
                  </span>
                </div>
              )}

              {anyOversized && (
                <div className="flex items-start gap-2 rounded-lg border border-[#F3D6A4] bg-[#FEF5E4] px-3 py-2 text-[#8F4F0A]">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#C47B1B]" />
                  <span>
                    One or more transactions exceed the 100,000 B standard relay limit.
                  </span>
                </div>
              )}

              <div className="space-y-3">
                {items.map((item, txIdx) => {
                  const res = broadcastResults[txIdx];
                  return (
                    <div
                      key={`${item.preview.txid}-${txIdx}`}
                      className="space-y-2 rounded-xl border border-[#DFD8CB] bg-white p-3"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-[#17202A]">
                          {items.length > 1 ? `TX #${txIdx + 1}/${items.length}` : "Transaction"} ·{" "}
                          <span className="font-mono font-normal text-[#52606D]">
                            {item.preview.inputCount} in · {item.preview.outputs.length} out ·{" "}
                            {item.preview.sizeBytes.toLocaleString()} B
                          </span>
                        </span>
                        {res?.status === "sent" && res.txid ? (
                          <a
                            href={explorerTxUrl(network, res.txid, explorerId)}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 font-mono text-[11px] font-semibold text-[#1B6B4F] hover:underline"
                          >
                            Sent · {truncateMiddle(res.txid, 10, 6)}
                            <ExternalLink className="h-3 w-3" />
                          </a>
                        ) : res?.status === "broadcasting" ? (
                          <span className="font-mono text-[11px] font-semibold text-[#1D4E6B]">
                            Broadcasting…
                          </span>
                        ) : res?.status === "error" ? (
                          <span className="font-mono text-[11px] font-semibold text-[#9B2226]">
                            Failed
                          </span>
                        ) : null}
                      </div>

                      <div className="rounded-lg border border-[#EFECE4] bg-[#FAF8F4] px-2.5 py-1.5 font-mono text-[11px] text-[#334150]">
                        <span className="text-[#73808C]">TXID: </span>
                        <span className="break-all text-[#17202A]">{item.preview.txid}</span>
                      </div>

                      <div className="space-y-1.5">
                        {item.preview.outputs.map((o) => (
                          <div
                            key={o.index}
                            className="rounded-lg border border-[#EFECE4] bg-[#FAF8F4]/60 px-2.5 py-1.5"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="font-mono text-[11px] text-[#17202A]">
                                #{o.index} · {o.scriptType}
                              </span>
                              <span className="tabular-nums font-mono font-semibold text-[#1B6B4F]">
                                {formatSatsToBch(BigInt(o.valueSat), netCfg.ticker)}
                              </span>
                            </div>
                            {o.address && (
                              <div className="mt-0.5 break-all font-mono text-[11px] text-[#52606D]">
                                {o.address}
                              </div>
                            )}
                            {o.opReturnText && (
                              <div className="mt-0.5 font-mono text-[11px] text-[#434C6B]">
                                OP_RETURN: {o.opReturnText}
                              </div>
                            )}
                            {o.token && (
                              <div className="mt-1 inline-flex flex-wrap items-center gap-1.5 rounded-md border border-[#E7D3B3] bg-[#FBF3E7] px-2 py-0.5 font-mono text-[10px] text-[#8A5A2B]">
                                <span>Token {truncateMiddle(o.token.category, 8, 6)}</span>
                                {BigInt(o.token.amount || "0") > 0n && (
                                  <span>· FT {o.token.amount}</span>
                                )}
                                {o.token.nft && <span>· {o.token.nft.capability} NFT</span>}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {broadcastError && (
            <div className="flex items-start gap-2 rounded-xl border border-[#F2B8B5] bg-[#FDECEC] p-3 text-xs text-[#9B2226]">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{broadcastError}</span>
            </div>
          )}

          {allSent ? (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#BCE0CF] bg-[#E7F4EE] px-4 py-3 text-sm">
              <span className="inline-flex items-center gap-1.5 font-semibold text-[#1B6B4F]">
                <CheckCircle2 className="h-4 w-4" />
                {items.length > 1
                  ? `All ${items.length} TXs broadcasted to ${netCfg.shortName}`
                  : `Broadcasted to ${netCfg.shortName}`}
              </span>
              {items.length === 1 && broadcastResults[0]?.txid && (
                <a
                  href={explorerTxUrl(network, broadcastResults[0].txid, explorerId)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 font-mono text-xs font-semibold text-[#1D4E6B] hover:underline"
                >
                  {truncateMiddle(broadcastResults[0].txid, 14, 10)}
                  <ExternalLink className="h-3.5 w-3.5" />
                </a>
              )}
            </div>
          ) : (
            <button
              type="button"
              disabled={!decoded?.ok || networkMismatch || isBroadcasting}
              onClick={() => void handleBroadcast()}
              className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#1B6B4F] px-5 py-3 text-sm font-semibold text-white transition hover:bg-[#15553E] disabled:opacity-50"
            >
              <Send className="h-4 w-4" />
              {isBroadcasting
                ? items.length > 1
                  ? `Broadcasting Rapid Burst (${sentCount}/${items.length})…`
                  : "Broadcasting…"
                : items.length > 1
                  ? anyError
                    ? `Retry Remaining TXs (${items.length - sentCount} left)`
                    : `Broadcast All ${items.length} TXs (Rapid Burst)`
                  : `Broadcast to ${netCfg.name}`}
            </button>
          )}
        </div>
      </div>
    </div>,
    document.body
  );
}
