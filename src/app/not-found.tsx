import Link from "next/link";
import { BookOpen, Home, Shield } from "lucide-react";

export default function NotFound() {
  return (
    <div className="flex min-h-screen items-center justify-center bg-[#F6F4EF] px-4 py-12 text-[#17202A]">
      <div className="glass-card w-full max-w-md space-y-5 rounded-2xl p-7 text-center">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border border-[#C5D9E6] bg-[#EBF2F6] text-[#1D4E6B]">
          <Shield className="h-6 w-6" />
        </div>
        <div className="space-y-1.5">
          <div className="font-mono text-xs font-semibold uppercase tracking-wider text-[#52606D]">
            404 - Page Not Found
          </div>
          <h1 className="font-display text-2xl font-bold text-[#17202A]">Vault route not found</h1>
          <p className="text-sm leading-relaxed text-[#52606D]">
            The page you requested does not exist on PQVault. Return to the vault workspace or open
            the protocol documentation.
          </p>
        </div>
        <div className="flex flex-wrap items-center justify-center gap-2.5">
          <Link
            href="/"
            className="inline-flex items-center gap-1.5 rounded-xl bg-[#1D4E6B] px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-[#163C54]"
          >
            <Home className="h-4 w-4" />
            Open PQVault
          </Link>
          <Link
            href="/docs"
            className="inline-flex items-center gap-1.5 rounded-xl border border-[#D6CFC2] bg-white px-4 py-2.5 text-sm font-semibold text-[#334150] transition hover:border-[#B9B0A0] hover:text-[#17202A]"
          >
            <BookOpen className="h-4 w-4" />
            Docs &amp; VM Script
          </Link>
        </div>
      </div>
    </div>
  );
}
