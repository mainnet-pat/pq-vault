import type { Metadata } from "next";
import { DocsPageClient } from "@/components/DocsPageClient";

export const metadata: Metadata = {
  title: "Docs & Script Reference - PQVault",
  description:
    "Complete BCH_2026_05 opcode reference, multi-PQ cryptographic architecture (SLH-DSA-128s, FIPS 206 FN-DSA-512, RFC 8554 LMS-256/192, SHRINCS Dual-Path, CHIP-2026-06 CS+CDS, and N-way compositions), and research benchmarks for PQVault.",
};

export default function DocsPage() {
  return <DocsPageClient />;
}
