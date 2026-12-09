"use client";

import React, { useEffect, useRef, useState } from "react";
import QRCode from "qrcode";
import { toast } from "sonner";
import {
  Check,
  Copy,
  ExternalLink,
  Shield,
  Smartphone,
  Wallet,
  X,
} from "lucide-react";
import { type DiscoveredInjectedWallet, useWallet } from "@/contexts/WalletContext";
import { BCH_NETWORKS } from "@/lib/network/config";

type WcTargetKey = "cashonize" | "paytaca" | "other";

const WC_TARGETS: Array<{
  key: WcTargetKey;
  label: string;
  subtitle: string;
  deepLinkBase?: string;
  deepLinkLabel?: string;
  helperHint?: string;
  infoUrl?: string;
  infoLabel?: string;
}> = [
  {
    key: "cashonize",
    label: "Cashonize Web / Mobile",
    subtitle: "WalletConnect v2",
    deepLinkBase: "https://cashonize.com/",
    deepLinkLabel: "Open in Cashonize Webwallet",
  },
  {
    key: "paytaca",
    label: "Paytaca Wallet",
    subtitle: "WalletConnect v2",
    helperHint:
      "Scan the QR code in Paytaca Mobile, or click Copy Pairing URI below and paste it inside Paytaca Extension -> Apps -> WalletConnect.",
    infoUrl: "https://paytaca.com",
    infoLabel: "paytaca.com",
  },
  {
    key: "other",
    label: "Other WC2 BCH Wallet",
    subtitle: "Selene, Zapit, etc.",
  },
];

function sanitizeWalletIconUri(raw?: string | null): string | null {
  if (!raw || typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 131_072 || /[\u0000-\u001f\u007f]/.test(trimmed)) {
    return null;
  }
  if (
    /^data:image\/(?:png|jpeg|webp|svg\+xml)(?:;charset=utf-8)?;base64,[A-Za-z0-9+/=\s]+$/i.test(
      trimmed
    )
  ) {
    return trimmed;
  }
  if (/^data:image\/svg\+xml(?:;charset=utf-8)?,.+$/i.test(trimmed)) {
    return trimmed;
  }
  return null;
}

function buildDeepLink(base: string, wcUri: string): string {
  const sep = base.includes("?") ? "&" : "?";
  return `${base}${sep}uri=${encodeURIComponent(wcUri)}`;
}

export function WalletConnectModal({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  const {
    network,
    discoveredProviders,
    connectInjected,
    connectWalletConnect,
    connecting,
  } = useWallet();

  const [mode, setMode] = useState<"choose" | "wc2">("choose");
  const [wcTarget, setWcTarget] = useState<WcTargetKey>("cashonize");
  const [wcUri, setWcUri] = useState("");
  const [qrDataUrl, setQrDataUrl] = useState("");
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const wcStartedRef = useRef(false);

  useEffect(() => {
    if (!open) {
      setMode("choose");
      setWcUri("");
      setQrDataUrl("");
      setError(null);
      wcStartedRef.current = false;
      return;
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  useEffect(() => {
    if (!open || mode !== "wc2" || wcStartedRef.current) return;
    wcStartedRef.current = true;
    setError(null);
    void (async () => {
      try {
        const addr = await connectWalletConnect((uri) => setWcUri(uri));
        toast.success(`Connected via WalletConnect v2 (${addr.slice(0, 22)}…)`);
        onClose();
      } catch (e) {
        const msg = e instanceof Error ? e.message : "WalletConnect handshake failed";
        setError(msg);
        wcStartedRef.current = false;
      }
    })();
  }, [open, mode, network, connectWalletConnect, onClose]);

  useEffect(() => {
    if (!wcUri) {
      setQrDataUrl("");
      return;
    }
    QRCode.toDataURL(wcUri, {
      margin: 1,
      width: 280,
      color: { dark: "#17202A", light: "#ffffff" },
    })
      .then(setQrDataUrl)
      .catch(() => setQrDataUrl(""));
  }, [wcUri]);

  if (!open) return null;

  const handleInjected = async (wallet: DiscoveredInjectedWallet) => {
    setError(null);
    try {
      const addr = await connectInjected(wallet);
      toast.success(`Connected ${wallet.info.name} (${addr.slice(0, 22)}…)`);
      onClose();
    } catch (e) {
      setError(e instanceof Error ? e.message : `Failed to connect ${wallet.info.name}`);
    }
  };

  const handleCopyUri = async () => {
    if (!wcUri) return;
    try {
      await navigator.clipboard.writeText(wcUri);
      setCopied(true);
      toast.success("WalletConnect URI copied");
      setTimeout(() => setCopied(false), 1800);
    } catch {
      toast.error("Copy failed");
    }
  };

  const selectedTarget = WC_TARGETS.find((t) => t.key === wcTarget)!;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#17202A]/35 p-4 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Connect Wallet"
        className="w-full max-w-xl rounded-2xl border border-[#DFD8CB] bg-white p-6 shadow-[0_24px_64px_-16px_rgba(23,32,42,0.22)]"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="mb-5 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-[#C5D9E6] bg-[#EBF2F6] text-[#1D4E6B]">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <h2 className="font-display text-lg font-semibold text-[#17202A]">Connect Wallet</h2>
              <p className="text-sm text-[#52606D]">{BCH_NETWORKS[network].name}</p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <span
              className={`rounded-full border px-2.5 py-1 text-xs font-semibold ${
                network === "mainnet"
                  ? "border-[#BCE0CF] bg-[#E7F4EE] text-[#1B6B4F]"
                  : "border-[#F3D6A4] bg-[#FEF5E4] text-[#8F4F0A]"
              }`}
            >
              {BCH_NETWORKS[network].shortName}
            </span>
            <button
              type="button"
              onClick={onClose}
              className="flex h-9 w-9 items-center justify-center rounded-xl text-[#52606D] transition hover:bg-[#EFECE4] hover:text-[#17202A]"
              aria-label="Close"
            >
              <X className="h-5 w-5" />
            </button>
          </div>
        </div>

        <p className="mb-5 rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] px-3.5 py-2.5 text-xs leading-relaxed text-[#52606D]">
          Lists your BCH &amp; CashTokens for 1-click deposits, auto-fills withdrawal addresses, and
          can cover miner fees. Your wallet seed never leaves your device.
        </p>

        {/* Browser Injected Providers */}
        <div className="mb-5">
          <div className="mb-2.5 flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-[#52606D]">
              Browser Extensions
            </span>
            {discoveredProviders.length > 0 && (
              <span className="rounded-full border border-[#BCE0CF] bg-[#E7F4EE] px-2.5 py-0.5 text-xs font-medium text-[#1B6B4F]">
                {discoveredProviders.length} detected
              </span>
            )}
          </div>

          {discoveredProviders.length > 0 ? (
            <div className="space-y-2">
              {discoveredProviders.map((w) => {
                const safeIcon = sanitizeWalletIconUri(w.info.icon);
                return (
                  <button
                    key={w.id}
                    type="button"
                    disabled={connecting}
                    onClick={() => handleInjected(w)}
                    className="flex w-full items-center justify-between rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] px-4 py-3 text-left transition hover:border-[#1D4E6B]/55 hover:bg-[#EBF2F6]/40 disabled:opacity-60"
                  >
                    <div className="flex items-center gap-3">
                      {safeIcon ? (
                        <img
                          src={safeIcon}
                          alt={w.info.name}
                          referrerPolicy="no-referrer"
                          className="h-9 w-9 rounded-full border border-[#DFD8CB] bg-white object-contain"
                        />
                      ) : (
                        <div className="flex h-9 w-9 items-center justify-center rounded-full border border-[#C5D9E6] bg-[#EBF2F6] text-[#1D4E6B]">
                          <Wallet className="h-4 w-4" />
                        </div>
                      )}
                      <div className="text-base font-medium text-[#17202A]">{w.info.name}</div>
                    </div>
                    <span className="rounded-xl bg-[#1D4E6B] px-3 py-1.5 text-sm font-semibold text-white">
                      Connect
                    </span>
                  </button>
                );
              })}
            </div>
          ) : (
            <div className="rounded-xl border border-dashed border-[#D6CFC2] bg-[#F7F5F0] px-4 py-3.5 text-sm text-[#52606D]">
              No browser extension detected. Use WalletConnect v2 below.
            </div>
          )}
        </div>

        {/* WalletConnect v2 Section */}
        <div className="border-t border-[#E3DDD2] pt-5">
          <div className="mb-3">
            <span className="text-xs font-semibold uppercase tracking-wider text-[#52606D]">
              WalletConnect v2
            </span>
          </div>

          {mode === "choose" ? (
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
              {WC_TARGETS.map((t) => (
                <button
                  key={t.key}
                  type="button"
                  onClick={() => {
                    setWcTarget(t.key);
                    setMode("wc2");
                  }}
                  className="flex flex-col items-start rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-3.5 text-left transition hover:border-[#1D4E6B]/55 hover:bg-[#EBF2F6]/40"
                >
                  <div className="mb-1 flex items-center gap-2 text-sm font-semibold text-[#17202A]">
                    <Smartphone className="h-4 w-4 text-[#1D4E6B]" />
                    {t.label}
                  </div>
                  <div className="text-xs text-[#52606D]">{t.subtitle}</div>
                </button>
              ))}
            </div>
          ) : (
            <div className="flex flex-col gap-4 sm:flex-row">
              <div className="flex flex-col gap-2 sm:w-48">
                {WC_TARGETS.map((t) => (
                  <button
                    key={t.key}
                    type="button"
                    onClick={() => setWcTarget(t.key)}
                    className={`rounded-xl px-3.5 py-2.5 text-left text-sm font-medium transition ${
                      wcTarget === t.key
                        ? "border border-[#1D4E6B]/55 bg-[#EBF2F6] text-[#17202A]"
                        : "border border-[#E3DDD2] bg-[#F7F5F0] text-[#52606D] hover:text-[#17202A]"
                    }`}
                  >
                    <div>{t.label}</div>
                    <div className="text-xs opacity-75">{t.subtitle}</div>
                  </button>
                ))}
              </div>

              <div className="flex flex-1 flex-col items-center justify-center rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-4">
                {selectedTarget.deepLinkBase?.startsWith("https://") && wcUri && (
                  <a
                    href={buildDeepLink(selectedTarget.deepLinkBase, wcUri)}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="mb-3 inline-flex items-center gap-1.5 rounded-xl bg-[#1D4E6B] px-3.5 py-2 text-sm font-semibold text-white transition hover:bg-[#163C54]"
                  >
                    <ExternalLink className="h-4 w-4" />
                    {selectedTarget.deepLinkLabel}
                  </a>
                )}

                {selectedTarget.helperHint && (
                  <p className="mb-3 max-w-xs text-center text-xs leading-relaxed text-[#52606D]">
                    {selectedTarget.helperHint}
                    {selectedTarget.infoUrl && (
                      <>
                        {" "}
                        <a
                          href={selectedTarget.infoUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-0.5 font-medium text-[#1D4E6B] hover:underline"
                        >
                          {selectedTarget.infoLabel ?? selectedTarget.infoUrl}
                          <ExternalLink className="h-3 w-3" />
                        </a>
                      </>
                    )}
                  </p>
                )}

                <button
                  type="button"
                  onClick={handleCopyUri}
                  title="Click to copy WalletConnect URI"
                  className="rounded-xl border border-[#E3DDD2] bg-white p-3 shadow-[0_2px_12px_-4px_rgba(23,32,42,0.1)] transition hover:opacity-95"
                >
                  {qrDataUrl ? (
                    <img src={qrDataUrl} alt="WalletConnect QR" className="h-52 w-52" />
                  ) : (
                    <div className="flex h-52 w-52 items-center justify-center text-sm text-[#52606D]">
                      Generating QR…
                    </div>
                  )}
                </button>

                <button
                  type="button"
                  disabled={!wcUri}
                  onClick={handleCopyUri}
                  className="mt-3 inline-flex items-center gap-1.5 rounded-xl border border-[#D6CFC2] bg-white px-4 py-2 text-sm font-medium text-[#17202A] transition hover:border-[#1D4E6B]/50 disabled:opacity-50"
                >
                  {copied ? (
                    <>
                      <Check className="h-4 w-4 text-[#1B6B4F]" /> Copied URI
                    </>
                  ) : (
                    <>
                      <Copy className="h-4 w-4 text-[#52606D]" /> Copy Pairing URI
                    </>
                  )}
                </button>
              </div>
            </div>
          )}
        </div>

        {error && (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#F2B8B5] bg-[#FDECEC] px-4 py-3 text-sm text-[#9B2226]">
            <span>{error}</span>
            {mode === "wc2" && (
              <button
                type="button"
                onClick={() => {
                  setError(null);
                  setWcUri("");
                  setMode("choose");
                }}
                className="rounded-lg bg-[#9B2226] px-2.5 py-1 text-xs font-semibold text-white hover:bg-[#7D1A1E]"
              >
                Try Again
              </button>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
