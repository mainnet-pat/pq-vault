"use client";

import React, { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import QRCode from "qrcode";
import { toast } from "sonner";
import { Check, Copy, ExternalLink, Heart, QrCode, Wallet, X } from "lucide-react";

export const DONATION_CASHADDR = "bitcoincash:qqpy9ymk7hlhzna5m4guzpt0tcq5z8kn5cuuasaka0";

export function DonateModal({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  const [qrUrl, setQrUrl] = useState("");
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    QRCode.toDataURL(DONATION_CASHADDR, {
      margin: 1,
      width: 224,
      color: { dark: "#17202A", light: "#ffffff" },
    })
      .then((url) => {
        if (!cancelled) setQrUrl(url);
      })
      .catch(() => {
        if (!cancelled) setQrUrl("");
      });
    return () => {
      cancelled = true;
    };
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open || typeof document === "undefined") return null;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(DONATION_CASHADDR);
      setCopied(true);
      toast.success("Donation address copied");
      setTimeout(() => setCopied(false), 1800);
    } catch {
      toast.error("Clipboard copy blocked by browser");
    }
  };

  return createPortal(
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#17202A]/35 p-4 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="donate-modal-title"
        className="w-full max-w-md rounded-2xl border border-[#DFD8CB] bg-white p-6 shadow-[0_24px_64px_-16px_rgba(23,32,42,0.22)]"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="mb-4 flex items-center justify-between gap-3">
          <h3
            id="donate-modal-title"
            className="font-display flex items-center gap-2 text-lg font-semibold text-[#17202A]"
          >
            <Heart className="h-5 w-5 text-[#1B6B4F]" />
            Support PQVault
          </h3>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="rounded-lg p-1.5 text-[#52606D] transition hover:bg-[#EFECE4] hover:text-[#17202A]"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <p className="text-sm leading-relaxed text-[#52606D]">
          Support open-source post-quantum Bitcoin Cash research, formal audits, and tooling with a
          BCH donation.
        </p>

        {/* Scannable & Clickable QR Code */}
        <div className="mt-5 flex justify-center">
          <a
            href={DONATION_CASHADDR}
            title="Open in a Bitcoin Cash wallet app"
            className="group relative flex h-[240px] w-[240px] items-center justify-center rounded-2xl border border-[#DFD8CB] bg-white p-3 shadow-2xs transition hover:border-[#1D4E6B]"
          >
            {qrUrl ? (
              <img
                src={qrUrl}
                alt={`Donation QR code for ${DONATION_CASHADDR}`}
                width={216}
                height={216}
                className="h-[216px] w-[216px] rounded-lg"
              />
            ) : (
              <QrCode className="h-12 w-12 text-[#C8C0B2]" />
            )}
          </a>
        </div>

        {/* Clickable bitcoincash: URI + Copy */}
        <div className="mt-4 rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-3">
          <div className="mb-1.5 flex items-center justify-between gap-2 text-[11px] font-semibold uppercase tracking-wider text-[#52606D]">
            <span>Bitcoin Cash (BCH) Address</span>
            <button
              type="button"
              onClick={() => void handleCopy()}
              className="inline-flex items-center gap-1 rounded-md border border-[#D6CFC2] bg-white px-2 py-0.5 font-sans text-[11px] font-semibold normal-case tracking-normal text-[#334150] transition hover:border-[#1D4E6B] hover:text-[#1D4E6B]"
            >
              {copied ? (
                <>
                  <Check className="h-3 w-3 text-[#1B6B4F]" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3" />
                  Copy
                </>
              )}
            </button>
          </div>
          <a
            href={DONATION_CASHADDR}
            className="block break-all font-mono text-xs text-[#1D4E6B] underline decoration-[#C5D9E6] underline-offset-2 transition hover:text-[#163C54] hover:decoration-[#163C54]"
          >
            {DONATION_CASHADDR}
          </a>
        </div>

        {/* Primary bitcoincash: URL Scheme Handler Action */}
        <div className="mt-4 flex flex-col gap-2 sm:flex-row">
          <a
            href={DONATION_CASHADDR}
            className="inline-flex flex-1 items-center justify-center gap-2 rounded-xl bg-[#1D4E6B] px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-[#163C54]"
          >
            <Wallet className="h-4 w-4" />
            Open in BCH Wallet
            <ExternalLink className="h-3.5 w-3.5 opacity-80" />
          </a>
          <button
            type="button"
            onClick={() => void handleCopy()}
            className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-[#D6CFC2] bg-white px-4 py-2.5 text-sm font-semibold text-[#334150] transition hover:border-[#B9B0A0] hover:text-[#17202A]"
          >
            {copied ? <Check className="h-4 w-4 text-[#1B6B4F]" /> : <Copy className="h-4 w-4" />}
            {copied ? "Copied" : "Copy"}
          </button>
        </div>

        <p className="mt-3 text-center text-xs text-[#73808C]">
          Scan the QR code or click to launch any wallet supporting the{" "}
          <code className="rounded bg-[#F2EFE8] px-1 py-0.5 font-mono text-[#334150]">
            bitcoincash:
          </code>{" "}
          URI scheme.
        </p>
      </div>
    </div>,
    document.body
  );
}

export function DonateFooterLine() {
  const [open, setOpen] = useState(false);

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#E3DDD2]/75 pt-2.5 text-xs text-[#52606D]">
        <button
          type="button"
          onClick={() => setOpen(true)}
          className="inline-flex cursor-pointer items-center gap-1.5 text-left transition hover:text-[#1B6B4F] hover:underline underline-offset-2"
        >
          <Heart className="h-3.5 w-3.5 shrink-0 text-[#1B6B4F]" />
          <span>Donations: support open-source post-quantum Bitcoin Cash development</span>
        </button>
        <button
          type="button"
          onClick={() => setOpen(true)}
          className="inline-flex items-center gap-1.5 rounded-lg border border-[#BCE0CF] bg-[#E7F4EE]/80 px-2.5 py-1 font-semibold text-[#1B6B4F] transition hover:border-[#1B6B4F] hover:bg-[#E7F4EE]"
        >
          <QrCode className="h-3.5 w-3.5 shrink-0" />
          Donate BCH
        </button>
      </div>
      <DonateModal open={open} onClose={() => setOpen(false)} />
    </>
  );
}
