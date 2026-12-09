"use client";

import React, { useEffect } from "react";
import Link from "next/link";
import { AlertTriangle, Home, RotateCcw } from "lucide-react";

export default function AppError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    console.error("PQVault route error:", error);
  }, [error]);

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#F6F4EF] px-4 py-12 text-[#17202A]">
      <div className="glass-card w-full max-w-md space-y-5 rounded-2xl p-7 text-center">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border border-[#F3D6A4] bg-[#FEF5E4] text-[#C47B1B]">
          <AlertTriangle className="h-6 w-6" />
        </div>
        <div className="space-y-1.5">
          <h1 className="font-display text-xl font-bold text-[#17202A]">Something went wrong</h1>
          <p className="text-sm leading-relaxed text-[#52606D]">
            PQVault hit an unexpected client error. Your keys never leave your browser and no
            transaction was sent.
          </p>
          {error.message && (
            <p className="mt-2 rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] px-3 py-2 font-mono text-xs text-[#9B2226]">
              {error.message}
            </p>
          )}
        </div>
        <div className="flex flex-wrap items-center justify-center gap-2.5">
          <button
            type="button"
            onClick={reset}
            className="inline-flex items-center gap-1.5 rounded-xl bg-[#1D4E6B] px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-[#163C54]"
          >
            <RotateCcw className="h-4 w-4" />
            Try Again
          </button>
          <Link
            href="/"
            className="inline-flex items-center gap-1.5 rounded-xl border border-[#D6CFC2] bg-white px-4 py-2.5 text-sm font-semibold text-[#334150] transition hover:border-[#B9B0A0] hover:text-[#17202A]"
          >
            <Home className="h-4 w-4" />
            Back to Vault
          </Link>
        </div>
      </div>
    </div>
  );
}
