"use client";

import React, { useEffect, useMemo, useState } from "react";
import { type ResolvedBcmrToken, getBcmrIconCandidateUrls } from "@/lib/bch/bcmr";

const hasOwn = Object.prototype.hasOwnProperty;

/**
 * Renders a sanitized BCMR token/NFT icon (`https://` public host or IPFS-gateway URL)
 * with automatic multi-gateway IPFS fallback on error and deterministic monogram fallback.
 */
export function TokenIcon({
  meta,
  category,
  nftCommitment,
  size = 24,
  className = "",
}: {
  meta?: ResolvedBcmrToken;
  category: string;
  nftCommitment?: string;
  size?: number;
  className?: string;
}) {
  const commKey = nftCommitment !== undefined ? nftCommitment.toLowerCase() : undefined;
  const nftMeta =
    commKey !== undefined && meta?.nfts && hasOwn.call(meta.nfts, commKey)
      ? meta.nfts[commKey]
      : undefined;
  const candidateUrls = useMemo(() => {
    const out: string[] = [];
    const seen = new Set<string>();
    for (const raw of [nftMeta?.iconUrl, nftMeta?.imageUrl, meta?.iconUrl]) {
      for (const u of getBcmrIconCandidateUrls(raw)) {
        if (!seen.has(u)) {
          seen.add(u);
          out.push(u);
        }
      }
    }
    return out;
  }, [nftMeta?.iconUrl, nftMeta?.imageUrl, meta?.iconUrl]);

  const candidateKey = candidateUrls.join("|");
  const [candidateIdx, setCandidateIdx] = useState(0);

  // Reset fallback index whenever metadata updates and provides a new URL list
  useEffect(() => {
    setCandidateIdx(0);
  }, [candidateKey]);

  const src = candidateIdx < candidateUrls.length ? candidateUrls[candidateIdx] : undefined;

  if (src) {
    return (
      <img
        src={src}
        alt={nftMeta?.name || meta?.symbol || meta?.name || category.slice(0, 6)}
        width={size}
        height={size}
        loading="lazy"
        decoding="async"
        referrerPolicy="no-referrer"
        onError={() => setCandidateIdx((prev) => prev + 1)}
        className={`shrink-0 rounded-full border border-[#DFD8CB] bg-[#F7F5F0] object-cover ${className}`}
        style={{ width: size, height: size }}
      />
    );
  }

  const label = (meta?.symbol || meta?.name || category).slice(0, 2).toUpperCase();
  const isResolved = meta?.status === "resolved";
  return (
    <span
      className={`inline-flex shrink-0 items-center justify-center rounded-full border font-mono font-bold ${
        isResolved
          ? "border-[#BCE0CF] bg-[#E7F4EE] text-[#1B6B4F]"
          : "border-[#E7D3B3] bg-[#FBF3E7] text-[#8A5A2B]"
      } ${className}`}
      style={{ width: size, height: size, fontSize: Math.max(9, Math.round(size * 0.38)) }}
      aria-hidden="true"
    >
      {label}
    </span>
  );
}
