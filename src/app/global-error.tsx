"use client";

import React from "react";

export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <html lang="en">
      <body className="flex min-h-screen items-center justify-center bg-[#F6F4EF] px-4 py-12 font-sans text-[#17202A]">
        <div className="w-full max-w-md space-y-4 rounded-2xl border border-[#DFD8CB] bg-white p-7 text-center shadow-sm">
          <h1 className="text-xl font-bold text-[#17202A]">PQVault encountered an error</h1>
          <p className="text-sm text-[#52606D]">
            {error.message || "An unexpected application error occurred."}
          </p>
          <button
            type="button"
            onClick={reset}
            className="rounded-xl bg-[#1D4E6B] px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-[#163C54]"
          >
            Reload App
          </button>
        </div>
      </body>
    </html>
  );
}
