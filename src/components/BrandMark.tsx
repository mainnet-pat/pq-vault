"use client";

import React, { useId } from "react";

/**
 * PQVault Brand Mark:
 * Architectural Alpine-slate hexagon vault shield framing a 3-tier Merkle / Lattice
 * step-pyramid crest in warm alabaster ivory, encircled by subtle brushed-brass
 * horological orbital rings.
 */
export function BrandMark({
  size = 44,
  variant = "full",
  animated = false,
  className = "",
}: {
  size?: number;
  variant?: "full" | "compact";
  animated?: boolean;
  className?: string;
}) {
  const uid = useId().replace(/:/g, "");
  const gradIvory = `sv-ivory-${uid}`;
  const gradBrass = `sv-brass-${uid}`;
  const gradAlpine = `sv-alpine-${uid}`;

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={gradIvory} x1="16" y1="48" x2="48" y2="14" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#E6DCCB" />
          <stop offset="55%" stopColor="#F7F4EC" />
          <stop offset="100%" stopColor="#FFFFFF" />
        </linearGradient>
        <linearGradient id={gradBrass} x1="6" y1="12" x2="58" y2="52" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#B89362" />
          <stop offset="50%" stopColor="#8A5A2B" />
          <stop offset="100%" stopColor="#1D4E6B" />
        </linearGradient>
        <linearGradient id={gradAlpine} x1="12" y1="8" x2="52" y2="56" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#235C7D" />
          <stop offset="100%" stopColor="#133449" />
        </linearGradient>
      </defs>

      {/* Delicate brushed-brass & alpine precision orbital rings (full variant) */}
      {variant === "full" && (
        <g className={animated ? "sphinx-orbital-group" : undefined} opacity="0.85">
          <ellipse
            cx="32"
            cy="32"
            rx="28.5"
            ry="13.5"
            transform="rotate(-28 32 32)"
            stroke={`url(#${gradBrass})`}
            strokeWidth="1.15"
            strokeOpacity="0.62"
          />
          <ellipse
            cx="32"
            cy="32"
            rx="28.5"
            ry="13.5"
            transform="rotate(28 32 32)"
            stroke={`url(#${gradBrass})`}
            strokeWidth="1.15"
            strokeOpacity="0.48"
          />
          <ellipse
            cx="32"
            cy="32"
            rx="26"
            ry="26"
            stroke="#1D4E6B"
            strokeWidth="0.7"
            strokeOpacity="0.18"
            strokeDasharray="2 4"
          />
        </g>
      )}

      {/* Alpine Vault Hexagon Shield */}
      <polygon
        points="32,8 52,19.5 52,44.5 32,56 12,44.5 12,19.5"
        fill={`url(#${gradAlpine})`}
        stroke={`url(#${gradBrass})`}
        strokeOpacity="0.8"
        strokeWidth="1.4"
      />

      {/* Subtle inner architectural facet */}
      <polygon
        points="32,12 48.5,21.5 48.5,42.5 32,52 15.5,42.5 15.5,21.5"
        fill="none"
        stroke="#FFFFFF"
        strokeOpacity="0.18"
        strokeWidth="0.8"
      />

      {/* 3-Tier Architectural Merkle Step-Pyramid Crest */}
      <path
        d="M19.5 44.5 L23 39.2 H41 L44.5 44.5 H34.5 V41.2 H29.5 V44.5 Z"
        fill={`url(#${gradIvory})`}
        fillOpacity="0.86"
      />
      <path
        d="M23.5 37 L26.4 31.8 H37.6 L40.5 37 H34.2 V34.3 H29.8 V37 Z"
        fill={`url(#${gradIvory})`}
        fillOpacity="0.94"
      />
      <polygon points="32,18 37.5,28.8 26.5,28.8" fill={`url(#${gradIvory})`} />

      {/* Vault Keyhole Core inside Capstone */}
      <circle cx="32" cy="25.2" r="1.45" fill="#133449" />
      <rect x="31.35" y="25.8" width="1.3" height="2.8" rx="0.5" fill="#133449" />
    </svg>
  );
}

/**
 * Calm daylight sanctuary architectural backdrop:
 * Ultra-subtle sunlit zenith wash with whisper-soft engraved Merkle & polyhedral geometry
 * reminiscent of Swiss archival paper and stone masonry.
 */
export function AmbientVaultBackdrop() {
  return (
    <div
      className="pointer-events-none fixed inset-0 z-0 overflow-hidden select-none"
      aria-hidden="true"
    >
      {/* Sunlit alabaster zenith wash */}
      <div
        className="absolute inset-x-0 top-0 h-[440px]"
        style={{
          background:
            "radial-gradient(ellipse 85% 65% at 50% -12%, rgba(255, 253, 248, 0.95) 0%, rgba(235, 242, 246, 0.34) 52%, transparent 100%)",
        }}
      />
      {/* Whisper-soft warm limestone lower glow */}
      <div
        className="absolute -bottom-32 left-1/2 h-[360px] w-[760px] -translate-x-1/2 rounded-full opacity-50 blur-[100px]"
        style={{
          background: "radial-gradient(circle, rgba(235, 226, 210, 0.65) 0%, transparent 72%)",
        }}
      />

      {/* Right-hand whisper-soft architectural Merkle tree & isometric polyhedra */}
      <svg
        className="absolute right-0 top-14 h-[520px] w-[520px] opacity-[0.055]"
        viewBox="0 0 540 540"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
      >
        {/* Fine architectural Merkle tree */}
        <g stroke="#1D4E6B" strokeWidth="1" strokeOpacity="0.85">
          <line x1="215" y1="88" x2="178" y2="148" />
          <line x1="215" y1="88" x2="255" y2="148" />
          <line x1="295" y1="88" x2="255" y2="148" />
          <line x1="295" y1="88" x2="335" y2="148" />
          <line x1="255" y1="168" x2="225" y2="232" />
          <line x1="255" y1="168" x2="288" y2="232" />
        </g>
        <g fill="#1D4E6B" fontFamily="monospace" fontSize="13" opacity="0.8">
          <text x="210" y="76">h</text>
          <text x="290" y="76">h</text>
          <text x="155" y="160">hh ··· h</text>
          <text x="330" y="160">h</text>
          <text x="248" y="163">hf</text>
          <text x="212" y="250">hb</text>
          <text x="278" y="250">hb ···</text>
        </g>

        {/* Top-right isometric wireframe polyhedron */}
        <g stroke="#1D4E6B" strokeWidth="1" strokeOpacity="0.7">
          <polygon points="455,20 520,58 520,132 455,170 390,132 390,58" />
          <line x1="455" y1="20" x2="455" y2="170" strokeDasharray="3 4" />
          <line x1="390" y1="58" x2="520" y2="132" strokeDasharray="3 4" />
          <line x1="520" y1="58" x2="390" y2="132" />
        </g>

        {/* Mid-right brushed-bronze isometric polyhedron */}
        <g stroke="#8A5A2B" strokeWidth="1.05" strokeOpacity="0.7">
          <polygon points="465,240 532,278 532,356 465,394 398,356 398,278" />
          <line x1="465" y1="240" x2="465" y2="394" />
          <line x1="398" y1="278" x2="532" y2="356" strokeDasharray="3 4" />
          <line x1="532" y1="278" x2="398" y2="356" strokeDasharray="3 4" />
          <polygon points="465,274 502,296 502,338 465,360 428,338 428,296" strokeOpacity="0.45" />
        </g>
      </svg>
    </div>
  );
}
