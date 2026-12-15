"use client";

import React, { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Cpu,
  Layers,
  Plus,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Zap,
} from "lucide-react";
import { toast } from "sonner";
import type { BchNetworkId } from "@/lib/network/config";
import {
  LATTICE_SAFETY_SHORT,
  LATTICE_SAFETY_WARNING,
  MAX_STANDARD_SCRIPTSIG_BYTES,
  P2SH20_SECURITY_WARNING,
  type PqLegKind,
  UNIVERSAL_PQ_SCHEME_META,
  VAULT_PROFILE_META,
  type VaultLegKind,
  type VaultLockingType,
  type VaultProfileId,
  estimateComposition,
  estimateHybridEscape,
  legKindUsesLattice,
  profileUsesLattice,
} from "@/lib/vault/composite-script";
import {
  type CustomLegInput,
  formatCanonicalCompositePolicy,
  formatCanonicalHybridEscapePolicy,
  parseCanonicalCompositePolicy,
  parseCanonicalHybridEscapePolicy,
} from "@/lib/vault/public";

const PURE_PQ_PRESETS: VaultProfileId[] = ["v2-cashtokens", "lms-pure", "fndsa-pure"];

const LEG_OPTIONS: Array<{
  kind: VaultLegKind;
  label: string;
  pubkeyHexLen: number;
  hint: string;
}> = [
  { kind: "secp256k1", label: "secp256k1 Schnorr", pubkeyHexLen: 66, hint: "33 B compressed" },
  { kind: "lms-m32-h5", label: "LMS-256 (H5 · 32 leaves)", pubkeyHexLen: 96, hint: "48 B pubkey" },
  { kind: "lms-m24-h5", label: "LMS-192 (H5 · 32 leaves)", pubkeyHexLen: 80, hint: "40 B pubkey" },
  { kind: "slhdsa-128s", label: "SLH-DSA-128s (SPHINCS+)", pubkeyHexLen: 64, hint: "32 B pubkey" },
  { kind: "fndsa-512", label: "FN-DSA-512 (Falcon)", pubkeyHexLen: 1794, hint: "897 B VK" },
];

const COMPOSITE_TEMPLATES: Array<{
  label: string;
  legs: VaultLegKind[];
}> = [
  { label: "3x LMS-256 (Pure PQ)", legs: ["lms-m32-h5", "lms-m32-h5", "lms-m32-h5"] },
  { label: "5x LMS-192 (5-of-5 PQ)", legs: ["lms-m24-h5", "lms-m24-h5", "lms-m24-h5", "lms-m24-h5", "lms-m24-h5"] },
  { label: "2x secp + SLH-DSA", legs: ["secp256k1", "secp256k1", "slhdsa-128s"] },
  { label: "2x secp + FN-DSA-512", legs: ["secp256k1", "secp256k1", "fndsa-512"] },
  { label: "secp + 2x LMS-256", legs: ["secp256k1", "lms-m32-h5", "lms-m32-h5"] },
];

const PQ_LEG_OPTIONS: Array<{
  kind: PqLegKind;
  label: string;
  shortLabel: string;
  note: string;
}> = [
  {
    kind: "slhdsa-128s",
    label: "SLH-DSA-128s (SPHINCS+ · Stateless Hash)",
    shortLabel: "SLH-DSA",
    note: "Stateless · 128-bit PQ",
  },
  {
    kind: "lms-m32-h5",
    label: "LMS-256 (H5 · 32 Leaves · 256-bit Hash)",
    shortLabel: "LMS-256",
    note: "Stateful (32) · 256-bit PQ · ~3.3 KB",
  },
  {
    kind: "lms-m24-h5",
    label: "LMS-192 (H5 · 32 Leaves · 192-bit Hash)",
    shortLabel: "LMS-192",
    note: "Stateful (32) · 192-bit PQ · ~2.4 KB",
  },
  {
    kind: "fndsa-512",
    label: "FN-DSA-512 (Falcon · Stateless Lattice)",
    shortLabel: "FN-DSA-512",
    note: "Stateless · Lattice PQ · ~9.8 KB",
  },
];

const HYBRID_ESCAPE_TEMPLATES: Array<{
  label: string;
  pq1: PqLegKind;
  pq2: PqLegKind;
}> = [
  { label: "(secp + LMS-256) OR SLH-DSA", pq1: "lms-m32-h5", pq2: "slhdsa-128s" },
  { label: "(secp + FN-DSA-512) OR SLH-DSA", pq1: "fndsa-512", pq2: "slhdsa-128s" },
  { label: "(secp + LMS-192) OR SLH-DSA", pq1: "lms-m24-h5", pq2: "slhdsa-128s" },
  { label: "(secp + LMS-256) OR LMS-256", pq1: "lms-m32-h5", pq2: "lms-m32-h5" },
  { label: "(secp + FN-DSA-512) OR FN-DSA-512", pq1: "fndsa-512", pq2: "fndsa-512" },
];

export const DEFAULT_CUSTOM_LEGS: CustomLegInput[] = [
  { kind: "lms-m32-h5" },
  { kind: "lms-m32-h5" },
  { kind: "lms-m32-h5" },
];

export const DEFAULT_HYBRID_ESCAPE_LEGS: CustomLegInput[] = [
  { kind: "secp256k1" },
  { kind: "slhdsa-128s" },
  { kind: "slhdsa-128s" },
];

export const FAST_LMS_ESCAPE_LEGS: CustomLegInput[] = [
  { kind: "secp256k1" },
  { kind: "lms-m32-h5" },
  { kind: "slhdsa-128s" },
];

export const FALCON_SLH_ESCAPE_LEGS: CustomLegInput[] = [
  { kind: "secp256k1" },
  { kind: "fndsa-512" },
  { kind: "slhdsa-128s" },
];

export const COMPACT_LMS_ESCAPE_LEGS: CustomLegInput[] = [
  { kind: "secp256k1" },
  { kind: "lms-m32-h5" },
  { kind: "lms-m32-h5" },
];

interface AdvancedEscapePreset {
  id: string;
  title: string;
  badge: string;
  badgeClass: string;
  pq1: PqLegKind;
  pq2: PqLegKind;
  legs: CustomLegInput[];
  summary: string;
  description: string;
  highlights: string[];
  usesLattice?: boolean;
}

const ADVANCED_ESCAPE_PRESETS: AdvancedEscapePreset[] = [
  {
    id: "fast-lms-slh",
    title: "Fast LMS + SPHINCS+ Escape",
    badge: "Lower Fees",
    badgeClass: "border-[#E7D3B3] bg-[#FBF3E7] text-[#8A5A2B]",
    pq1: "lms-m32-h5",
    pq2: "slhdsa-128s",
    legs: FAST_LMS_ESCAPE_LEGS,
    summary: "~3x smaller fees (32 LMS leaves) + stateless SLH-DSA escape",
    description:
      "Stateful 256-bit LMS + BCH Schnorr for up to 32 low-fee spends (~3.3 KB), backed by an unlimited stateless pure-PQ SLH-DSA Q-Day escape branch.",
    highlights: ["32 fast spends (~3.3 KB)", "Unlimited SLH-DSA escape"],
  },
  {
    id: "falcon-slh",
    title: "Falcon Lattice + SPHINCS+ Escape",
    badge: "Lattice + Hash",
    badgeClass: "border-[#F3D6A4] bg-[#FEF5E4] text-[#8F4F0A]",
    pq1: "fndsa-512",
    pq2: "slhdsa-128s",
    legs: FALCON_SLH_ESCAPE_LEGS,
    summary: "NIST Falcon-512 lattice + Schnorr with hash-based SLH-DSA escape",
    description:
      "Pairs BCH Schnorr with stateless NIST FIPS 206 Falcon-512 lattice signatures for everyday cryptographic diversity, backed by a hash-based pure-PQ SLH-DSA Q-Day escape.",
    highlights: ["Unlimited spends", "Hash-based SLH-DSA escape"],
    usesLattice: true,
  },
  {
    id: "compact-lms-lms",
    title: "Compact LMS-256 + LMS Escape",
    badge: "256-bit PQ",
    badgeClass: "border-[#C5D9E6] bg-[#EBF2F6] text-[#1D4E6B]",
    pq1: "lms-m32-h5",
    pq2: "lms-m32-h5",
    legs: COMPACT_LMS_ESCAPE_LEGS,
    summary: "Compact ~3.3 KB spends on both hybrid and Q-Day escape branches",
    description:
      "Ultra-compact 256-bit RFC 8554 hash-based vault with ~3.3 KB spends on both the hybrid branch and the 0-SigCheck pure-PQ escape branch (32 one-time spends per branch).",
    highlights: ["256-bit hash PQ", "~3.3 KB both branches", "32 leaves/branch"],
  },
];

function isPqLegKind(kind: VaultLegKind | undefined): kind is PqLegKind {
  return Boolean(kind && kind in UNIVERSAL_PQ_SCHEME_META);
}

function shortPqBadge(kind: PqLegKind): string {
  return PQ_LEG_OPTIONS.find((o) => o.kind === kind)?.shortLabel ?? kind;
}

export function extractHybridEscapePair(legs: CustomLegInput[]): {
  pq1: PqLegKind;
  pq2: PqLegKind;
} {
  if (
    legs.length === 3 &&
    legs[0]?.kind === "secp256k1" &&
    isPqLegKind(legs[1]?.kind) &&
    isPqLegKind(legs[2]?.kind)
  ) {
    return { pq1: legs[1].kind, pq2: legs[2].kind };
  }
  return { pq1: "lms-m32-h5", pq2: "slhdsa-128s" };
}

export function validateCustomLegsForUi(
  profile: VaultProfileId,
  customLegs: CustomLegInput[]
): { ok: boolean; error?: string } {
  if (profile === "hybrid-escape") {
    if (
      customLegs.length !== 3 ||
      customLegs[0]?.kind !== "secp256k1" ||
      !isPqLegKind(customLegs[1]?.kind) ||
      !isPqLegKind(customLegs[2]?.kind)
    ) {
      return {
        ok: false,
        error: "secp256k1 Escape requires [secp256k1, PQ_1, PQ_2].",
      };
    }
    const est = estimateHybridEscape(customLegs[1].kind, customLegs[2].kind);
    if (!est.feasible) {
      return {
        ok: false,
        error: "Selected (PQ_1, PQ_2) pair exceeds the 10,000 B single-input standard limit.",
      };
    }
    return { ok: true };
  }
  if (profile !== "composite") return { ok: true };
  const est = estimateComposition(customLegs.map((l) => l.kind));
  if (!est.feasible) return { ok: false, error: est.reason ?? "Invalid composition" };
  for (let i = 0; i < customLegs.length; i++) {
    const leg = customLegs[i];
    if (leg.externalPubkeyHex !== undefined) {
      const clean = leg.externalPubkeyHex.trim().replace(/^0x/i, "");
      if (!clean) {
        return {
          ok: false,
          error: `Leg #${i + 1}: enter an external public key hex or switch to Derived.`,
        };
      }
      const opt = LEG_OPTIONS.find((o) => o.kind === leg.kind)!;
      if (!/^[0-9a-fA-F]+$/.test(clean) || clean.length !== opt.pubkeyHexLen) {
        return {
          ok: false,
          error: `Leg #${i + 1} (${opt.label}): expected ${opt.pubkeyHexLen} hex chars (${opt.hint}), got ${clean.length}.`,
        };
      }
    }
  }
  return { ok: true };
}

function ProfileIcon({
  profile,
  className = "h-5 w-5",
}: {
  profile: VaultProfileId;
  className?: string;
}) {
  if (profile === "composite") return <Layers className={className} />;
  if (profile === "hybrid-escape") return <Zap className={className} />;
  if (profile === "fndsa-pure" || profile === "fndsa-hybrid") return <Cpu className={className} />;
  return <ShieldCheck className={className} />;
}

export function VaultSchemePicker({
  network,
  profile,
  customLegs,
  lockingType = "p2sh20",
  onChangeProfile,
  onChangeCustomLegs,
  onChangeLockingType,
  defaultExpanded = false,
  disabled = false,
}: {
  network?: BchNetworkId;
  profile: VaultProfileId;
  customLegs: CustomLegInput[];
  lockingType?: VaultLockingType;
  onChangeProfile: (next: VaultProfileId) => void;
  onChangeCustomLegs: (next: CustomLegInput[]) => void;
  onChangeLockingType?: (next: VaultLockingType) => void;
  defaultExpanded?: boolean;
  disabled?: boolean;
}) {
  const isAdvancedLockedOnMainnet = network === "mainnet";
  const hybridEscapePair = useMemo(() => extractHybridEscapePair(customLegs), [customLegs]);
  const matchedAdvancedPreset =
    profile === "hybrid-escape"
      ? (ADVANCED_ESCAPE_PRESETS.find(
          (p) => p.pq1 === hybridEscapePair.pq1 && p.pq2 === hybridEscapePair.pq2
        ) ?? null)
      : null;
  const isCustomEscapeSelected = profile === "hybrid-escape" && !matchedAdvancedPreset;
  const isPurePqSelected = PURE_PQ_PRESETS.includes(profile);
  const isCompositeSelected = profile === "composite";
  const isMoreSetupsSelected = isPurePqSelected || isCustomEscapeSelected || isCompositeSelected;
  const hasAdvancedActive = Boolean(matchedAdvancedPreset) || isMoreSetupsSelected;

  const [expanded, setExpanded] = useState(defaultExpanded);
  const [advancedOpen, setAdvancedOpen] = useState(() =>
    isAdvancedLockedOnMainnet ? false : hasAdvancedActive
  );
  const [moreSetupsOpen, setMoreSetupsOpen] = useState(() => isMoreSetupsSelected);
  const [purePqOpen, setPurePqOpen] = useState(() => isPurePqSelected);
  const [customEscapeOpen, setCustomEscapeOpen] = useState(() => isCustomEscapeSelected);
  const [compositeOpen, setCompositeOpen] = useState(() => isCompositeSelected);

  useEffect(() => {
    if (isAdvancedLockedOnMainnet && advancedOpen) {
      setAdvancedOpen(false);
    }
  }, [isAdvancedLockedOnMainnet, advancedOpen]);

  const [policyInput, setPolicyInput] = useState("");
  const [policyError, setPolicyError] = useState<string | null>(null);
  const [copiedPolicy, setCopiedPolicy] = useState(false);
  const [escapePolicyInput, setEscapePolicyInput] = useState("");
  const [escapePolicyError, setEscapePolicyError] = useState<string | null>(null);
  const [copiedEscapePolicy, setCopiedEscapePolicy] = useState(false);

  const meta = VAULT_PROFILE_META[profile];
  const compositeEst = useMemo(
    () => estimateComposition(customLegs.map((l) => l.kind)),
    [customLegs]
  );
  const hybridEscapeEst = useMemo(
    () => estimateHybridEscape(hybridEscapePair.pq1, hybridEscapePair.pq2),
    [hybridEscapePair]
  );
  const customValidation = useMemo(
    () => validateCustomLegsForUi(profile, customLegs),
    [profile, customLegs]
  );

  const selectedUsesLattice = profileUsesLattice(
    profile,
    profile === "hybrid-escape"
      ? ["secp256k1", hybridEscapePair.pq1, hybridEscapePair.pq2]
      : customLegs.map((l) => l.kind)
  );
  const compositeUsesLattice = customLegs.some((l) => legKindUsesLattice(l.kind));
  const hasExternalCosigner =
    profile === "composite" &&
    customLegs.some((l) => Boolean(l.externalPubkeyHex && l.externalPubkeyHex.trim().length > 0));

  useEffect(() => {
    if (hasExternalCosigner && lockingType === "p2sh20" && onChangeLockingType) {
      onChangeLockingType("p2sh32");
    }
  }, [hasExternalCosigner, lockingType, onChangeLockingType]);

  const selectAdvancedPreset = (preset: AdvancedEscapePreset) => {
    onChangeCustomLegs(preset.legs);
    onChangeProfile("hybrid-escape");
  };

  const activateHybridEscape = (nextPair?: { pq1: PqLegKind; pq2: PqLegKind }) => {
    if (nextPair) {
      onChangeCustomLegs([
        { kind: "secp256k1" },
        { kind: nextPair.pq1 },
        { kind: nextPair.pq2 },
      ]);
    } else if (
      customLegs.length !== 3 ||
      customLegs[0]?.kind !== "secp256k1" ||
      !isPqLegKind(customLegs[1]?.kind) ||
      !isPqLegKind(customLegs[2]?.kind)
    ) {
      onChangeCustomLegs(FAST_LMS_ESCAPE_LEGS);
    }
    if (profile !== "hybrid-escape") {
      onChangeProfile("hybrid-escape");
    }
  };

  const activateComposite = (nextLegs?: CustomLegInput[]) => {
    if (nextLegs) {
      onChangeCustomLegs(nextLegs);
    } else if (!estimateComposition(customLegs.map((l) => l.kind)).feasible) {
      onChangeCustomLegs(DEFAULT_CUSTOM_LEGS);
    }
    if (profile !== "composite") {
      onChangeProfile("composite");
    }
  };

  const headerTitle =
    profile === "hybrid"
      ? "Schnorr & SLH-DSA (with Escape)"
      : matchedAdvancedPreset
        ? matchedAdvancedPreset.title
        : profile === "hybrid-escape"
          ? `(secp + ${shortPqBadge(hybridEscapePair.pq1)}) OR ${shortPqBadge(hybridEscapePair.pq2)}`
          : profile === "composite"
            ? `Custom ${customLegs.length}-Key Vault`
            : meta.shortName;

  const lockingLabel = lockingType === "p2sh20" ? "P2SH20" : "P2SH32";
  const headerSummary =
    profile === "hybrid"
      ? `Recommended · ${lockingLabel} (${lockingType === "p2sh20" ? "Exchange friendly" : "Privacy over convenience"}) · Safe with address reuse`
      : matchedAdvancedPreset
        ? `Advanced · ${lockingLabel} · ${matchedAdvancedPreset.summary}`
        : profile === "hybrid-escape"
          ? `Advanced · ${lockingLabel} · Hybrid ${hybridEscapeEst.hybridScriptSigBytes.toLocaleString()} B / Escape ${hybridEscapeEst.escapeScriptSigBytes.toLocaleString()} B`
          : profile === "composite"
            ? `Advanced · ${lockingLabel} · ${compositeEst.estimatedScriptSigBytes.toLocaleString()} / 10,000 B · ${compositeEst.families.join(" + ") || "Select keys"}`
            : `Advanced · ${lockingLabel} · ${meta.securityBits} · ${meta.approxScriptSigBytes}`;

  return (
    <div className="rounded-2xl border border-[#E3DDD2] bg-[#F7F5F0]">
      {/* Compact Collapsed Header */}
      <button
        type="button"
        disabled={disabled}
        onClick={() => setExpanded((v) => !v)}
        className="flex w-full items-center justify-between gap-3 rounded-2xl px-4 py-3.5 text-left transition hover:bg-[#F2EFE8]/80 disabled:opacity-60"
      >
        <div className="flex min-w-0 items-center gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[#C5D9E6] bg-[#EBF2F6] text-[#1D4E6B]">
            <ProfileIcon profile={profile} className="h-5 w-5" />
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-semibold text-[#17202A] sm:text-[15px]">
                {headerTitle}
              </span>
              {profile === "hybrid" ? (
                <span className="rounded-full border border-[#BCE0CF] bg-[#E7F4EE] px-2 py-0.5 text-xs font-semibold text-[#1B6B4F]">
                  Recommended
                </span>
              ) : (
                <span className="rounded-full border border-[#CDD3E4] bg-[#EEF0F6] px-2 py-0.5 text-xs font-semibold text-[#434C6B]">
                  Advanced
                </span>
              )}
              {selectedUsesLattice && (
                <span
                  title={LATTICE_SAFETY_WARNING}
                  aria-label={LATTICE_SAFETY_WARNING}
                  className="inline-flex items-center gap-1 rounded-full border border-[#F3D6A4] bg-[#FEF5E4] px-2 py-0.5 text-xs font-semibold text-[#8F4F0A]"
                >
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-[#C47B1B]" />
                  Lattice Caution
                </span>
              )}
              {lockingType === "p2sh20" ? (
                <span
                  title={P2SH20_SECURITY_WARNING}
                  className="inline-flex items-center rounded-full border border-[#F3D6A4] bg-[#FEF5E4] px-2 py-0.5 font-mono text-xs font-semibold text-[#8F4F0A]"
                >
                  P2SH20
                </span>
              ) : (
                <span
                  title="P2SH32: safer 256-bit format (privacy over convenience)"
                  className="inline-flex items-center rounded-full border border-[#BCE0CF] bg-[#E7F4EE] px-2 py-0.5 font-mono text-xs font-semibold text-[#1B6B4F]"
                >
                  P2SH32
                </span>
              )}
            </div>
            <div className="mt-0.5 text-xs text-[#52606D] sm:text-sm">{headerSummary}</div>
          </div>
        </div>
        <span className="inline-flex shrink-0 items-center gap-1.5 rounded-xl border border-[#D6CFC2] bg-white px-3 py-1.5 text-xs font-semibold text-[#17202A] shadow-2xs">
          {expanded ? "Done" : "Change"}
          {expanded ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
        </span>
      </button>

      {expanded && (
        <div className="space-y-3 border-t border-[#E3DDD2] p-4 sm:p-5">
          {/* 1. Recommended */}
          <div className="space-y-2">
            <div className="text-xs font-bold uppercase tracking-wider text-[#17202A]">
              Recommended
            </div>

            <button
              type="button"
              disabled={disabled}
              onClick={() => onChangeProfile("hybrid")}
              aria-pressed={profile === "hybrid"}
              className={`flex w-full items-start gap-3 rounded-xl border p-3.5 text-left transition disabled:opacity-50 ${
                profile === "hybrid"
                  ? "border-[#1D4E6B] bg-[#EBF2F6]/65 ring-1 ring-[#1D4E6B]/15"
                  : "border-[#E3DDD2] bg-white hover:border-[#C5D9E6] hover:bg-[#FDFCF9]"
              }`}
            >
              <span
                className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border transition ${
                  profile === "hybrid"
                    ? "border-[#1D4E6B] bg-[#1D4E6B] text-white"
                    : "border-[#C8C0B2] bg-white text-transparent"
                }`}
              >
                <Check className="h-3.5 w-3.5 stroke-[3]" />
              </span>
              <div className="min-w-0 flex-1 space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-[#17202A]">
                    Schnorr &amp; SLH-DSA (with Q-Day Escape)
                  </span>
                  <span className="shrink-0 rounded-full border border-[#BCE0CF] bg-[#E7F4EE] px-2.5 py-0.5 text-xs font-semibold text-[#1B6B4F]">
                    Recommended
                  </span>
                </div>
                <p className="text-xs leading-relaxed text-[#52606D]">
                  Dual-locks funds with BCH Schnorr + stateless FIPS 205 SLH-DSA-128s, plus a
                  hidden 0-SigCheck pure-PQ escape key committed behind{" "}
                  <code className="font-mono">HASH256(pq_pk_2)</code>. Safe with address reuse -
                  normal spends never reveal the escape key, keeping Q-Day escape migration intact
                  and ready for single-address WC2 apps.
                </p>
                <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                  <span className="rounded-md border border-[#E3DDD2] bg-[#F7F5F0] px-2 py-0.5 text-[11px] font-medium text-[#334150]">
                    Safe with address reuse
                  </span>
                  <span className="rounded-md border border-[#E3DDD2] bg-[#F7F5F0] px-2 py-0.5 text-[11px] font-medium text-[#334150]">
                    Hidden Q-Day escape
                  </span>
                  <span className="rounded-md border border-[#E3DDD2] bg-[#F7F5F0] px-2 py-0.5 text-[11px] font-medium text-[#334150]">
                    Unlimited spends
                  </span>
                </div>
              </div>
            </button>

            <button
              type="button"
              disabled={disabled}
              onClick={() => onChangeProfile("v7-a")}
              aria-pressed={profile === "v7-a"}
              className={`flex w-full items-start gap-3 rounded-xl border p-3 text-left transition disabled:opacity-50 ${
                profile === "v7-a"
                  ? "border-[#1D4E6B] bg-[#EBF2F6]/65 ring-1 ring-[#1D4E6B]/15"
                  : "border-[#E3DDD2] bg-white hover:border-[#C5D9E6] hover:bg-[#FDFCF9]"
              }`}
            >
              <span
                className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border transition ${
                  profile === "v7-a"
                    ? "border-[#1D4E6B] bg-[#1D4E6B] text-white"
                    : "border-[#C8C0B2] bg-white text-transparent"
                }`}
              >
                <Check className="h-3.5 w-3.5 stroke-[3]" />
              </span>
              <div className="min-w-0 flex-1 space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-[#17202A]">
                    v7 Profile A — Classical + PQ Escape (secp0 OR slh)
                  </span>
                  <span className="shrink-0 rounded-full border border-[#E7D3B3] bg-[#FBF3E7] px-2.5 py-0.5 text-xs font-semibold text-[#8A5A2B]">
                    271 B Classical
                  </span>
                </div>
                <p className="text-xs leading-relaxed text-[#52606D]">
                  62 B shell + 105 B router_a with 271 B daily Schnorr spends, 64 B followers
                  (~949 UTXOs/TX), and a hidden 0-SigCheck PQV-SH 0x08-tagged SLH-DSA Q-Day escape (never reveals secp_pk).
                </p>
                <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                  <span className="rounded-md border border-[#E3DDD2] bg-[#F7F5F0] px-2 py-0.5 text-[11px] font-medium text-[#334150]">
                    271 B leader + 64 B followers
                  </span>
                  <span className="rounded-md border border-[#E3DDD2] bg-[#F7F5F0] px-2 py-0.5 text-[11px] font-medium text-[#334150]">
                    Mempool-safe PQ escape
                  </span>
                </div>
              </div>
            </button>

            <button
              type="button"
              disabled={disabled}
              onClick={() => onChangeProfile("v7-b")}
              aria-pressed={profile === "v7-b"}
              className={`flex w-full items-start gap-3 rounded-xl border p-3 text-left transition disabled:opacity-50 ${
                profile === "v7-b"
                  ? "border-[#1D4E6B] bg-[#EBF2F6]/65 ring-1 ring-[#1D4E6B]/15"
                  : "border-[#E3DDD2] bg-white hover:border-[#C5D9E6] hover:bg-[#FDFCF9]"
              }`}
            >
              <span
                className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border transition ${
                  profile === "v7-b"
                    ? "border-[#1D4E6B] bg-[#1D4E6B] text-white"
                    : "border-[#C8C0B2] bg-white text-transparent"
                }`}
              >
                <Check className="h-3.5 w-3.5 stroke-[3]" />
              </span>
              <div className="min-w-0 flex-1 space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-[#17202A]">
                    v7 Profile B — Hybrid + Cold Backup ((secp0 AND slh1) OR slh2)
                  </span>
                  <span className="shrink-0 rounded-full border border-[#C5D9E6] bg-[#EBF2F6] px-2.5 py-0.5 text-xs font-semibold text-[#1D4E6B]">
                    Aggregating
                  </span>
                </div>
                <p className="text-xs leading-relaxed text-[#52606D]">
                  62 B shell + 69 B branchless router_b with 64 B followers (~859 UTXOs/TX),
                  safe address reuse, 12 B cs_cds_sighash hybrid spends (9,777 B), and 0-SigCheck PQV-SH escape.
                </p>
                <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                  <span className="rounded-md border border-[#E3DDD2] bg-[#F7F5F0] px-2 py-0.5 text-[11px] font-medium text-[#334150]">
                    64 B followers (~859 in/TX)
                  </span>
                  <span className="rounded-md border border-[#E3DDD2] bg-[#F7F5F0] px-2 py-0.5 text-[11px] font-medium text-[#334150]">
                    Safe with address reuse
                  </span>
                </div>
              </div>
            </button>

            <button
              type="button"
              disabled={disabled}
              onClick={() => onChangeProfile("v7-c")}
              aria-pressed={profile === "v7-c"}
              className={`flex w-full items-start gap-3 rounded-xl border p-3 text-left transition disabled:opacity-50 ${
                profile === "v7-c"
                  ? "border-[#1D4E6B] bg-[#EBF2F6]/65 ring-1 ring-[#1D4E6B]/15"
                  : "border-[#E3DDD2] bg-white hover:border-[#C5D9E6] hover:bg-[#FDFCF9]"
              }`}
            >
              <span
                className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border transition ${
                  profile === "v7-c"
                    ? "border-[#1D4E6B] bg-[#1D4E6B] text-white"
                    : "border-[#C8C0B2] bg-white text-transparent"
                }`}
              >
                <Check className="h-3.5 w-3.5 stroke-[3]" />
              </span>
              <div className="min-w-0 flex-1 space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-[#17202A]">
                    v7 Profile C — Pure PQ Endgame (0x08-Tagged SLH-DSA Only)
                  </span>
                  <span className="shrink-0 rounded-full border border-[#BCE0CF] bg-[#E7F4EE] px-2.5 py-0.5 text-xs font-semibold text-[#1B6B4F]">
                    Zero secp256k1
                  </span>
                </div>
                <p className="text-xs leading-relaxed text-[#52606D]">
                  62 B shell + 62 B fixed-size router_c with zero secp256k1 keys at rest, 64 B followers
                  (~860 UTXOs/TX via ephemeral cs_cds_sighash), and 0-SigCheck PQV-SH mode (~150-247 in/TX).
                </p>
                <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                  <span className="rounded-md border border-[#E3DDD2] bg-[#F7F5F0] px-2 py-0.5 text-[11px] font-medium text-[#334150]">
                    62 B router + 64 B followers
                  </span>
                  <span className="rounded-md border border-[#E3DDD2] bg-[#F7F5F0] px-2 py-0.5 text-[11px] font-medium text-[#334150]">
                    0-CS PQV-SH mode
                  </span>
                </div>
              </div>
            </button>
          </div>

          {/* Address Format Selector (P2SH20 default in yellow, P2SH32 in green for privacy over convenience) */}
          {onChangeLockingType && (
            <div className="space-y-2.5 rounded-xl border border-[#E3DDD2] bg-white p-3.5">
              <div>
                <div className="text-xs font-bold uppercase tracking-wider text-[#17202A]">
                  Address Format
                </div>
                <p className="mt-0.5 text-xs text-[#52606D]">
                  P2SH20 is default for exchanges that do not support P2SH32 yet (includes Legacy{" "}
                  <code className="font-mono">3...</code> addresses). Choose P2SH32 for privacy over
                  convenience.
                </p>
              </div>
              <div
                role="group"
                aria-label="P2SH locking format"
                className="grid grid-cols-1 gap-2 sm:grid-cols-2"
              >
                <button
                  type="button"
                  disabled={disabled || hasExternalCosigner}
                  aria-pressed={lockingType === "p2sh20"}
                  title={
                    hasExternalCosigner
                      ? "P2SH20 is disabled when external cosigners are configured"
                      : P2SH20_SECURITY_WARNING
                  }
                  onClick={() => onChangeLockingType("p2sh20")}
                  className={`flex items-start gap-2.5 rounded-xl border px-3 py-2.5 text-left transition disabled:opacity-45 ${
                    lockingType === "p2sh20"
                      ? "border-[#D99B38] bg-[#FEF5E4] text-[#8F4F0A] ring-1 ring-[#D99B38]/25"
                      : "border-[#F3D6A4] bg-[#FFFBF2] text-[#8F4F0A]/85 hover:bg-[#FEF5E4]"
                  }`}
                >
                  <span
                    className={`mt-1 h-2.5 w-2.5 shrink-0 rounded-full ${
                      lockingType === "p2sh20" ? "bg-[#D99B38]" : "bg-[#E7C27B]"
                    }`}
                  />
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5 text-xs font-semibold">
                      <span>P2SH20</span>
                      <span className="rounded-full border border-[#F3D6A4] bg-white/80 px-1.5 py-0.5 text-[10px] font-semibold text-[#8F4F0A]">
                        Default
                      </span>
                    </div>
                    <div className="mt-0.5 text-[11px] text-[#6D3B06]">
                      Exchange friendly · Legacy <code className="font-mono">3...</code>
                    </div>
                  </div>
                </button>
                <button
                  type="button"
                  disabled={disabled}
                  aria-pressed={lockingType === "p2sh32"}
                  onClick={() => onChangeLockingType("p2sh32")}
                  className={`flex items-start gap-2.5 rounded-xl border px-3 py-2.5 text-left transition disabled:opacity-50 ${
                    lockingType === "p2sh32"
                      ? "border-[#1B6B4F] bg-[#E7F4EE] text-[#1B6B4F] ring-1 ring-[#1B6B4F]/20"
                      : "border-[#BCE0CF] bg-[#F3FAF6] text-[#1B6B4F]/85 hover:bg-[#E7F4EE]"
                  }`}
                >
                  <span
                    className={`mt-1 h-2.5 w-2.5 shrink-0 rounded-full ${
                      lockingType === "p2sh32" ? "bg-[#1B6B4F]" : "bg-[#8FC9AE]"
                    }`}
                  />
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5 text-xs font-semibold">
                      <span>P2SH32</span>
                      <span className="rounded-full border border-[#BCE0CF] bg-white/80 px-1.5 py-0.5 text-[10px] font-semibold text-[#1B6B4F]">
                        Privacy
                      </span>
                    </div>
                    <div className="mt-0.5 text-[11px] text-[#1B6B4F]/90">
                      Privacy over convenience · 256-bit hash
                    </div>
                  </div>
                </button>
              </div>
              {lockingType === "p2sh20" ? (
                <div className="flex items-start gap-2 rounded-lg border border-[#F3D6A4] bg-[#FEF5E4] px-3 py-2 text-[11px] leading-snug text-[#6D3B06]">
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#C47B1B]" />
                  <span>
                    <strong className="text-[#8F4F0A]">Sole-owner vaults only:</strong> Uses the
                    exact same keys as P2SH32. Safe vs quantum preimage search, but never use if an
                    untrusted party influences <code className="font-mono">redeemScript</code>.
                  </span>
                </div>
              ) : (
                <div className="flex items-start gap-2 rounded-lg border border-[#BCE0CF] bg-[#E7F4EE] px-3 py-2 text-[11px] leading-snug text-[#1B6B4F]">
                  <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#1B6B4F]" />
                  <span>
                    <strong>Privacy over convenience:</strong> 256-bit script hash with stronger
                    collision resistance. Some exchanges do not recognize P2SH32 addresses yet -
                    withdraw to your own BCH wallet first if needed.
                  </span>
                </div>
              )}
            </div>
          )}

          {/* 2. Advanced (Fast LMS Escape, Falcon Escape, and More setups) */}
          <div
            className={`overflow-hidden rounded-xl border transition ${
              isAdvancedLockedOnMainnet
                ? "border-[#E3DDD2] bg-[#F2EFE8]/85 opacity-65"
                : hasAdvancedActive
                  ? "border-[#1D4E6B]/60 bg-white"
                  : "border-[#E3DDD2] bg-white"
            }`}
          >
            <button
              type="button"
              disabled={disabled || isAdvancedLockedOnMainnet}
              onClick={() => {
                if (!isAdvancedLockedOnMainnet) setAdvancedOpen((v) => !v);
              }}
              aria-expanded={!isAdvancedLockedOnMainnet && advancedOpen}
              className={`flex w-full items-center justify-between gap-3 px-4 py-3 text-left transition ${
                isAdvancedLockedOnMainnet
                  ? "cursor-not-allowed"
                  : "hover:bg-[#FAF8F4] disabled:opacity-50"
              }`}
            >
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`text-xs font-bold uppercase tracking-wider ${
                      isAdvancedLockedOnMainnet ? "text-[#6B7280]" : "text-[#17202A]"
                    }`}
                  >
                    Advanced
                  </span>
                  {isAdvancedLockedOnMainnet && (
                    <span className="rounded-full border border-[#D6CFC2] bg-white/80 px-2 py-0.5 text-[11px] font-medium text-[#52606D]">
                      Chipnet only at launch
                    </span>
                  )}
                  {!isAdvancedLockedOnMainnet &&
                    hasAdvancedActive &&
                    !advancedOpen && (
                      <span className="inline-flex items-center gap-1 rounded-full border border-[#C5D9E6] bg-[#EBF2F6] px-2 py-0.5 text-[11px] font-semibold text-[#1D4E6B]">
                        <Check className="h-3 w-3 stroke-[3]" />
                        {headerTitle}
                      </span>
                    )}
                </div>
                <p className="mt-0.5 text-xs leading-relaxed text-[#52606D]">
                  {isAdvancedLockedOnMainnet
                    ? "Available on Chipnet at launch and will be enabled on Mainnet later. Even though all schemes are formally verified sound, they need time to settle and be battle-tested - we care about user safety and chose not to rush them all onto Mainnet right away."
                    : "Alternative Hybrid + Escape setups (LMS, Falcon) and more setups."}
                </p>
              </div>
              <span className="inline-flex shrink-0 items-center justify-center rounded-lg border border-[#DFD8CB] bg-[#F7F5F0] p-1 text-[#52606D]">
                {!isAdvancedLockedOnMainnet && advancedOpen ? (
                  <ChevronUp className="h-4 w-4" />
                ) : (
                  <ChevronDown className="h-4 w-4" />
                )}
              </span>
            </button>

            {!isAdvancedLockedOnMainnet && advancedOpen && (
              <div className="space-y-2.5 border-t border-[#E3DDD2] bg-[#FAF8F4]/70 p-3.5">
                <div className="flex items-start gap-2 rounded-xl border border-[#F3D6A4] bg-[#FEF5E4]/80 px-3 py-2 text-xs leading-relaxed text-[#6D3B06]">
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#B86E14]" />
                  <span>
                    All options below are formally verified and supported, but intended for
                    advanced users - use at your own risk (most users should stick with{" "}
                    <strong>Schnorr &amp; SLH-DSA</strong>).
                  </span>
                </div>

                {/* Pre-Made Alternative Hybrid + Escape Candidates */}
                <div className="space-y-2">
                  {ADVANCED_ESCAPE_PRESETS.map((preset) => {
                    const active = matchedAdvancedPreset?.id === preset.id;
                    return (
                      <button
                        key={preset.id}
                        type="button"
                        disabled={disabled}
                        onClick={() => selectAdvancedPreset(preset)}
                        aria-pressed={active}
                        className={`flex w-full items-start gap-3 rounded-xl border p-3 text-left transition disabled:opacity-50 ${
                          active
                            ? "border-[#1D4E6B] bg-[#EBF2F6]/65 ring-1 ring-[#1D4E6B]/15"
                            : "border-[#E3DDD2] bg-white hover:border-[#C5D9E6] hover:bg-[#FDFCF9]"
                        }`}
                      >
                        <span
                          className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border transition ${
                            active
                              ? "border-[#1D4E6B] bg-[#1D4E6B] text-white"
                              : "border-[#C8C0B2] bg-white text-transparent"
                          }`}
                        >
                          <Check className="h-3.5 w-3.5 stroke-[3]" />
                        </span>
                        <div className="min-w-0 flex-1 space-y-1.5">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="inline-flex items-center gap-1.5 text-sm font-semibold text-[#17202A]">
                              {preset.title}
                              {preset.usesLattice && (
                                <span
                                  title={LATTICE_SAFETY_WARNING}
                                  aria-label={LATTICE_SAFETY_WARNING}
                                  className="inline-flex items-center text-[#C47B1B]"
                                >
                                  <AlertTriangle className="h-4 w-4 shrink-0" />
                                </span>
                              )}
                            </span>
                            <span
                              className={`shrink-0 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${preset.badgeClass}`}
                            >
                              {preset.badge}
                            </span>
                          </div>
                          <p className="text-xs leading-relaxed text-[#52606D]">
                            {preset.description}
                          </p>
                          {preset.usesLattice && (
                            <div
                              title={LATTICE_SAFETY_WARNING}
                              className="flex items-start gap-1.5 rounded-lg border border-[#F3D6A4] bg-[#FEF5E4] px-2.5 py-1.5 text-[11px] leading-snug text-[#8F4F0A]"
                            >
                              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#C47B1B]" />
                              <span>{LATTICE_SAFETY_SHORT}.</span>
                            </div>
                          )}
                          <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                            {preset.highlights.map((item) => (
                              <span
                                key={item}
                                className="rounded-md border border-[#E3DDD2] bg-[#F7F5F0] px-2 py-0.5 text-[11px] font-medium text-[#334150]"
                              >
                                {item}
                              </span>
                            ))}
                          </div>
                        </div>
                      </button>
                    );
                  })}
                </div>

                {/* Nested: More setups (Pure PQ, Custom secp256k1 Escape, Custom N-Way Composition) */}
                <div
                  className={`overflow-hidden rounded-xl border transition ${
                    isMoreSetupsSelected ? "border-[#1D4E6B]/60 bg-white" : "border-[#E3DDD2] bg-white"
                  }`}
                >
                  <button
                    type="button"
                    disabled={disabled}
                    onClick={() => setMoreSetupsOpen((v) => !v)}
                    aria-expanded={moreSetupsOpen}
                    className="flex w-full items-center justify-between gap-3 px-3.5 py-2.5 text-left transition hover:bg-[#FAF8F4] disabled:opacity-50"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-bold uppercase tracking-wider text-[#17202A]">
                          More setups
                        </span>
                        {isMoreSetupsSelected && !moreSetupsOpen && (
                          <span className="inline-flex items-center gap-1 rounded-full border border-[#C5D9E6] bg-[#EBF2F6] px-2 py-0.5 text-[11px] font-semibold text-[#1D4E6B]">
                            <Check className="h-3 w-3 stroke-[3]" />
                            {headerTitle}
                          </span>
                        )}
                      </div>
                      <p className="mt-0.5 text-[11px] text-[#52606D]">
                        Pure Post-Quantum (zero secp256k1), Custom secp256k1 Escape pairs, and N-Way
                        Composition (uses selected {lockingLabel} format).
                      </p>
                    </div>
                    <span className="inline-flex shrink-0 items-center justify-center rounded-lg border border-[#DFD8CB] bg-[#F7F5F0] p-1 text-[#52606D]">
                      {moreSetupsOpen ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                    </span>
                  </button>

            {moreSetupsOpen && (
              <div className="space-y-2.5 border-t border-[#E3DDD2] bg-[#FAF8F4]/70 p-3.5">
                {/* 3a. Pure Post-Quantum (Zero secp256k1) */}
                <div className="overflow-hidden rounded-xl border border-[#E3DDD2] bg-white">
                  <button
                    type="button"
                    disabled={disabled}
                    onClick={() => setPurePqOpen((v) => !v)}
                    aria-expanded={purePqOpen}
                    className="flex w-full items-center justify-between gap-2 px-3.5 py-2.5 text-left transition hover:bg-[#FAF8F4] disabled:opacity-50"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-semibold text-[#17202A]">
                          Pure Post-Quantum (Zero secp256k1)
                        </span>
                        {isPurePqSelected && !purePqOpen && (
                          <span className="rounded-full border border-[#BCE0CF] bg-[#E7F4EE] px-2 py-0.5 text-[11px] font-semibold text-[#1B6B4F]">
                            {meta.shortName}
                          </span>
                        )}
                      </div>
                      <p className="text-[11px] text-[#52606D]">
                        Pure SLH-DSA, Pure LMS-256, or Pure FN-DSA-512 with zero elliptic-curve
                        opcodes.
                      </p>
                    </div>
                    {purePqOpen ? (
                      <ChevronUp className="h-4 w-4 shrink-0 text-[#52606D]" />
                    ) : (
                      <ChevronDown className="h-4 w-4 shrink-0 text-[#52606D]" />
                    )}
                  </button>

                  {purePqOpen && (
                    <div className="space-y-2 border-t border-[#E3DDD2] bg-[#FAF8F4]/60 p-3">
                      {PURE_PQ_PRESETS.map((id) => {
                        const m = VAULT_PROFILE_META[id];
                        const active = profile === id;
                        const isLattice = Boolean(m.usesLattice);
                        return (
                          <button
                            key={id}
                            type="button"
                            disabled={disabled}
                            onClick={() => onChangeProfile(id)}
                            aria-pressed={active}
                            className={`flex w-full items-start gap-3 rounded-xl border p-3 text-left transition disabled:opacity-50 ${
                              active
                                ? "border-[#1D4E6B] bg-[#EBF2F6]/65 ring-1 ring-[#1D4E6B]/15"
                                : "border-[#E3DDD2] bg-white hover:border-[#C5D9E6] hover:bg-[#FDFCF9]"
                            }`}
                          >
                            <span
                              className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border transition ${
                                active
                                  ? "border-[#1D4E6B] bg-[#1D4E6B] text-white"
                                  : "border-[#C8C0B2] bg-white text-transparent"
                              }`}
                            >
                              <Check className="h-3.5 w-3.5 stroke-[3]" />
                            </span>
                            <div className="min-w-0 flex-1 space-y-1">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="inline-flex items-center gap-1.5 text-sm font-semibold text-[#17202A]">
                                  {m.shortName}
                                  {isLattice && (
                                    <AlertTriangle className="h-4 w-4 shrink-0 text-[#C47B1B]" />
                                  )}
                                </span>
                                <span className="font-mono text-xs text-[#52606D]">
                                  {m.approxScriptSigBytes} · {m.stateful ? "32 spends" : "Stateless"}
                                </span>
                              </div>
                              <p className="text-xs leading-relaxed text-[#52606D]">{m.tagline}</p>
                              {isLattice && (
                                <div className="flex items-start gap-1.5 rounded-lg border border-[#F3D6A4] bg-[#FEF5E4] px-2.5 py-1.5 text-[11px] leading-snug text-[#8F4F0A]">
                                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#C47B1B]" />
                                  <span>{LATTICE_SAFETY_SHORT}.</span>
                                </div>
                              )}
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>

                {/* 3b. Custom secp256k1 Escape ((secp AND PQ_1) OR PQ_2) */}
                <div className="overflow-hidden rounded-xl border border-[#E3DDD2] bg-white">
                  <button
                    type="button"
                    disabled={disabled}
                    onClick={() => setCustomEscapeOpen((v) => !v)}
                    aria-expanded={customEscapeOpen}
                    className="flex w-full items-center justify-between gap-2 px-3.5 py-2.5 text-left transition hover:bg-[#FAF8F4] disabled:opacity-50"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-semibold text-[#17202A]">
                          Custom secp256k1 Escape ((secp AND PQ_1) OR PQ_2)
                        </span>
                        {isCustomEscapeSelected && !customEscapeOpen && (
                          <span className="rounded-full border border-[#BCE0CF] bg-[#E7F4EE] px-2 py-0.5 text-[11px] font-semibold text-[#1B6B4F]">
                            {headerTitle}
                          </span>
                        )}
                      </div>
                      <p className="text-[11px] text-[#52606D]">
                        Mix any supported PQ_1 and hidden escape PQ_2 (SLH-DSA, LMS-256, LMS-192,
                        FN-DSA-512).
                      </p>
                    </div>
                    {customEscapeOpen ? (
                      <ChevronUp className="h-4 w-4 shrink-0 text-[#52606D]" />
                    ) : (
                      <ChevronDown className="h-4 w-4 shrink-0 text-[#52606D]" />
                    )}
                  </button>

                  {customEscapeOpen && (
                    <div className="space-y-3 border-t border-[#E3DDD2] bg-[#FAF8F4]/60 p-3">
                      <button
                        type="button"
                        disabled={disabled}
                        onClick={() => activateHybridEscape()}
                        aria-pressed={profile === "hybrid-escape"}
                        className={`flex w-full items-center justify-between gap-3 rounded-xl border px-3 py-2 text-left transition disabled:opacity-50 ${
                          profile === "hybrid-escape"
                            ? "border-[#1D4E6B] bg-[#EBF2F6] ring-1 ring-[#1D4E6B]/15"
                            : "border-[#D6CFC2] bg-white hover:border-[#1D4E6B]"
                        }`}
                      >
                        <span className="flex items-center gap-2">
                          <span
                            className={`flex h-4 w-4 shrink-0 items-center justify-center rounded-full border transition ${
                              profile === "hybrid-escape"
                                ? "border-[#1D4E6B] bg-[#1D4E6B] text-white"
                                : "border-[#C8C0B2] bg-white text-transparent"
                            }`}
                          >
                            <Check className="h-3 w-3 stroke-[3]" />
                          </span>
                          <span className="text-xs font-semibold text-[#17202A]">
                            Use (secp256k1 AND {shortPqBadge(hybridEscapePair.pq1)}) OR{" "}
                            {shortPqBadge(hybridEscapePair.pq2)}
                          </span>
                        </span>
                        <ShieldAlert className="h-4 w-4 shrink-0 text-[#1D4E6B]" />
                      </button>

                      <div className="flex flex-wrap gap-1.5">
                        {HYBRID_ESCAPE_TEMPLATES.map((tpl) => {
                          const tplUsesLattice =
                            legKindUsesLattice(tpl.pq1) || legKindUsesLattice(tpl.pq2);
                          const isActivePreset =
                            profile === "hybrid-escape" &&
                            hybridEscapePair.pq1 === tpl.pq1 &&
                            hybridEscapePair.pq2 === tpl.pq2;
                          return (
                            <button
                              key={tpl.label}
                              type="button"
                              disabled={disabled}
                              title={tplUsesLattice ? LATTICE_SAFETY_WARNING : undefined}
                              onClick={() => activateHybridEscape({ pq1: tpl.pq1, pq2: tpl.pq2 })}
                              className={`inline-flex items-center gap-1 rounded-lg border px-2 py-1 text-[11px] font-medium transition ${
                                isActivePreset
                                  ? "border-[#1D4E6B] bg-[#EBF2F6] text-[#1D4E6B]"
                                  : tplUsesLattice
                                    ? "border-[#F3D6A4] bg-[#FEF5E4]/65 text-[#8F4F0A] hover:border-[#C47B1B]"
                                    : "border-[#D6CFC2] bg-white text-[#334150] hover:border-[#1D4E6B]"
                              }`}
                            >
                              {tplUsesLattice && (
                                <AlertTriangle className="h-3 w-3 shrink-0 text-[#C47B1B]" />
                              )}
                              {tpl.label}
                            </button>
                          );
                        })}
                      </div>

                      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                        <div className="space-y-1.5 rounded-xl border border-[#DFD8CB] bg-white p-2.5">
                          <div className="flex items-center justify-between gap-2 text-[11px]">
                            <span className="font-semibold text-[#17202A]">Primary PQ_1</span>
                            <span className="font-mono text-[#1B6B4F]">secp AND PQ_1</span>
                          </div>
                          <select
                            disabled={disabled}
                            aria-label="Primary PQ_1 scheme"
                            value={hybridEscapePair.pq1}
                            onChange={(e) =>
                              activateHybridEscape({
                                pq1: e.target.value as PqLegKind,
                                pq2: hybridEscapePair.pq2,
                              })
                            }
                            className="w-full rounded-lg border border-[#D6CFC2] bg-[#FAF8F4] px-2.5 py-1.5 text-xs text-[#17202A] focus:border-[#1D4E6B] focus:bg-white focus:outline-none"
                          >
                            {PQ_LEG_OPTIONS.map((o) => (
                              <option key={o.kind} value={o.kind}>
                                {o.label}
                              </option>
                            ))}
                          </select>
                        </div>

                        <div className="space-y-1.5 rounded-xl border border-[#DFD8CB] bg-white p-2.5">
                          <div className="flex items-center justify-between gap-2 text-[11px]">
                            <span className="font-semibold text-[#17202A]">Escape PQ_2</span>
                            <span className="font-mono text-[#8F4F0A]">Pure PQ_2 · 0 SC</span>
                          </div>
                          <select
                            disabled={disabled}
                            aria-label="Hidden Escape PQ_2 scheme"
                            value={hybridEscapePair.pq2}
                            onChange={(e) =>
                              activateHybridEscape({
                                pq1: hybridEscapePair.pq1,
                                pq2: e.target.value as PqLegKind,
                              })
                            }
                            className="w-full rounded-lg border border-[#D6CFC2] bg-[#FAF8F4] px-2.5 py-1.5 text-xs text-[#17202A] focus:border-[#1D4E6B] focus:bg-white focus:outline-none"
                          >
                            {PQ_LEG_OPTIONS.map((o) => (
                              <option key={o.kind} value={o.kind}>
                                {o.label}
                              </option>
                            ))}
                          </select>
                        </div>
                      </div>

                      <div className="space-y-2 rounded-xl border border-[#DFD8CB] bg-white p-2.5">
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <span className="font-medium text-[#52606D]">Policy descriptor</span>
                          <button
                            type="button"
                            onClick={async () => {
                              const desc = formatCanonicalHybridEscapePolicy(
                                hybridEscapePair.pq1,
                                hybridEscapePair.pq2
                              );
                              try {
                                await navigator.clipboard.writeText(desc);
                                setCopiedEscapePolicy(true);
                                toast.success("Policy descriptor copied");
                                setTimeout(() => setCopiedEscapePolicy(false), 1500);
                              } catch {
                                toast.error("Clipboard copy blocked by browser");
                              }
                            }}
                            className="inline-flex items-center gap-1 font-mono text-[11px] font-semibold text-[#1D4E6B] hover:underline"
                          >
                            <span>
                              {formatCanonicalHybridEscapePolicy(
                                hybridEscapePair.pq1,
                                hybridEscapePair.pq2
                              )}
                            </span>
                            {copiedEscapePolicy ? (
                              <Check className="h-3 w-3 text-[#1B6B4F]" />
                            ) : (
                              <Copy className="h-3 w-3" />
                            )}
                          </button>
                        </div>
                        <div className="flex gap-2">
                          <input
                            type="text"
                            disabled={disabled}
                            value={escapePolicyInput}
                            onChange={(e) => {
                              setEscapePolicyInput(e.target.value);
                              setEscapePolicyError(null);
                            }}
                            placeholder="Paste descriptor, e.g. or(and(secp256k1,lms-m32-h5),slhdsa-128s)"
                            className="min-w-0 flex-1 rounded-lg border border-[#D6CFC2] bg-[#FAF8F4] px-2.5 py-1.5 font-mono text-xs text-[#17202A] placeholder-[#73808C] focus:border-[#1D4E6B] focus:bg-white focus:outline-none"
                          />
                          <button
                            type="button"
                            disabled={disabled || !escapePolicyInput.trim()}
                            onClick={() => {
                              try {
                                const parsed = parseCanonicalHybridEscapePolicy(escapePolicyInput);
                                activateHybridEscape(parsed);
                                setEscapePolicyInput("");
                                setEscapePolicyError(null);
                                toast.success("Loaded escape policy");
                              } catch (err) {
                                setEscapePolicyError(
                                  err instanceof Error ? err.message : "Invalid policy descriptor"
                                );
                              }
                            }}
                            className="shrink-0 rounded-lg border border-[#1D4E6B] bg-white px-2.5 py-1.5 text-xs font-semibold text-[#1D4E6B] transition hover:bg-[#EBF2F6] disabled:opacity-45"
                          >
                            Apply
                          </button>
                        </div>
                        {escapePolicyError && (
                          <p className="text-[11px] font-medium text-[#9B2226]">
                            {escapePolicyError}
                          </p>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#DFD8CB] bg-white px-3 py-2 font-mono text-[11px]">
                        <span className="text-[#334150]">
                          Hybrid: {hybridEscapeEst.hybridScriptSigBytes.toLocaleString()} B ·
                          Escape: {hybridEscapeEst.escapeScriptSigBytes.toLocaleString()} B
                        </span>
                        <span
                          className={
                            hybridEscapeEst.feasible
                              ? "font-semibold text-[#1B6B4F]"
                              : "font-semibold text-[#9B2226]"
                          }
                        >
                          {hybridEscapeEst.feasible ? "Fits <= 10,000 B" : "Exceeds 10,000 B"}
                        </span>
                      </div>
                    </div>
                  )}
                </div>

                {/* 3c. Custom N-Way Composition (2..8 legs) */}
                <div className="overflow-hidden rounded-xl border border-[#E3DDD2] bg-white">
                  <button
                    type="button"
                    disabled={disabled}
                    onClick={() => setCompositeOpen((v) => !v)}
                    aria-expanded={compositeOpen}
                    className="flex w-full items-center justify-between gap-2 px-3.5 py-2.5 text-left transition hover:bg-[#FAF8F4] disabled:opacity-50"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-semibold text-[#17202A]">
                          N-Way Composition (2..8 Keys)
                        </span>
                        {isCompositeSelected && !compositeOpen && (
                          <span className="rounded-full border border-[#BCE0CF] bg-[#E7F4EE] px-2 py-0.5 text-[11px] font-semibold text-[#1B6B4F]">
                            {headerTitle}
                          </span>
                        )}
                      </div>
                      <p className="text-[11px] text-[#52606D]">
                        Compose 2 to 8 keys across LMS-256, LMS-192, SLH-DSA, FN-DSA-512, and
                        secp256k1.
                      </p>
                    </div>
                    {compositeOpen ? (
                      <ChevronUp className="h-4 w-4 shrink-0 text-[#52606D]" />
                    ) : (
                      <ChevronDown className="h-4 w-4 shrink-0 text-[#52606D]" />
                    )}
                  </button>

                  {compositeOpen && (
                    <div className="space-y-3 border-t border-[#E3DDD2] bg-[#FAF8F4]/60 p-3">
                      <button
                        type="button"
                        disabled={disabled}
                        onClick={() => activateComposite()}
                        aria-pressed={profile === "composite"}
                        className={`flex w-full items-center justify-between gap-3 rounded-xl border px-3 py-2 text-left transition disabled:opacity-50 ${
                          profile === "composite"
                            ? "border-[#1D4E6B] bg-[#EBF2F6] ring-1 ring-[#1D4E6B]/15"
                            : "border-[#D6CFC2] bg-white hover:border-[#1D4E6B]"
                        }`}
                      >
                        <span className="flex items-center gap-2">
                          <span
                            className={`flex h-4 w-4 shrink-0 items-center justify-center rounded-full border transition ${
                              profile === "composite"
                                ? "border-[#1D4E6B] bg-[#1D4E6B] text-white"
                                : "border-[#C8C0B2] bg-white text-transparent"
                            }`}
                          >
                            <Check className="h-3 w-3 stroke-[3]" />
                          </span>
                          <span className="text-xs font-semibold text-[#17202A]">
                            Use Custom {customLegs.length}-Key N-Way Vault
                          </span>
                        </span>
                        <Layers className="h-4 w-4 shrink-0 text-[#434C6B]" />
                      </button>

                      <div className="flex flex-wrap gap-1.5">
                        {COMPOSITE_TEMPLATES.map((tpl) => {
                          const tplUsesLattice = tpl.legs.some(legKindUsesLattice);
                          return (
                            <button
                              key={tpl.label}
                              type="button"
                              disabled={disabled}
                              title={tplUsesLattice ? LATTICE_SAFETY_WARNING : undefined}
                              onClick={() =>
                                activateComposite(tpl.legs.map((kind) => ({ kind })))
                              }
                              className={`inline-flex items-center gap-1 rounded-lg border px-2 py-1 text-[11px] font-medium transition ${
                                tplUsesLattice
                                  ? "border-[#F3D6A4] bg-[#FEF5E4]/65 text-[#8F4F0A] hover:border-[#C47B1B]"
                                  : "border-[#D6CFC2] bg-white text-[#334150] hover:border-[#434C6B]"
                              }`}
                            >
                              {tplUsesLattice && (
                                <AlertTriangle className="h-3 w-3 shrink-0 text-[#C47B1B]" />
                              )}
                              {tpl.label}
                            </button>
                          );
                        })}
                      </div>

                      <div className="space-y-2 rounded-xl border border-[#DFD8CB] bg-white p-2.5">
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <span className="font-medium text-[#52606D]">Policy descriptor</span>
                          {customLegs.length >= 2 && (
                            <button
                              type="button"
                              onClick={async () => {
                                const desc = formatCanonicalCompositePolicy(
                                  customLegs.map((l) => l.kind)
                                );
                                try {
                                  await navigator.clipboard.writeText(desc);
                                  setCopiedPolicy(true);
                                  toast.success("Policy descriptor copied");
                                  setTimeout(() => setCopiedPolicy(false), 1500);
                                } catch {
                                  toast.error("Clipboard copy blocked by browser");
                                }
                              }}
                              className="inline-flex items-center gap-1 font-mono text-[11px] font-semibold text-[#434C6B] hover:underline"
                            >
                              <span>
                                {formatCanonicalCompositePolicy(customLegs.map((l) => l.kind))}
                              </span>
                              {copiedPolicy ? (
                                <Check className="h-3 w-3 text-[#1B6B4F]" />
                              ) : (
                                <Copy className="h-3 w-3" />
                              )}
                            </button>
                          )}
                        </div>
                        <div className="flex gap-2">
                          <input
                            type="text"
                            disabled={disabled}
                            value={policyInput}
                            onChange={(e) => {
                              setPolicyInput(e.target.value);
                              setPolicyError(null);
                            }}
                            placeholder="Paste descriptor, e.g. and(lms-m32-h5,lms-m32-h5,lms-m32-h5)"
                            className="min-w-0 flex-1 rounded-lg border border-[#D6CFC2] bg-[#FAF8F4] px-2.5 py-1.5 font-mono text-xs text-[#17202A] placeholder-[#73808C] focus:border-[#434C6B] focus:bg-white focus:outline-none"
                          />
                          <button
                            type="button"
                            disabled={disabled || !policyInput.trim()}
                            onClick={() => {
                              try {
                                const parsedLegs = parseCanonicalCompositePolicy(policyInput);
                                activateComposite(parsedLegs.map((kind) => ({ kind })));
                                setPolicyInput("");
                                setPolicyError(null);
                                toast.success(`Loaded ${parsedLegs.length}-leg composite policy`);
                              } catch (err) {
                                setPolicyError(
                                  err instanceof Error ? err.message : "Invalid policy descriptor"
                                );
                              }
                            }}
                            className="shrink-0 rounded-lg border border-[#434C6B] bg-white px-2.5 py-1.5 text-xs font-semibold text-[#434C6B] transition hover:bg-[#EEF0F6] disabled:opacity-45"
                          >
                            Apply
                          </button>
                        </div>
                        {policyError && (
                          <p className="text-[11px] font-medium text-[#9B2226]">{policyError}</p>
                        )}
                      </div>

                      <div className="space-y-2">
                        {customLegs.map((leg, idx) => (
                          <div
                            key={idx}
                            className="flex flex-wrap items-center gap-2 rounded-xl border border-[#DFD8CB] bg-white p-2.5"
                          >
                            <span className="font-mono text-xs font-semibold text-[#52606D]">
                              #{idx + 1}
                            </span>
                            <select
                              disabled={disabled}
                              value={leg.kind}
                              onChange={(e) => {
                                const nextKind = e.target.value as VaultLegKind;
                                const next = customLegs.map((item, i) =>
                                  i === idx ? { kind: nextKind } : item
                                );
                                activateComposite(next);
                              }}
                              className="min-w-0 flex-1 rounded-lg border border-[#D6CFC2] bg-[#FAF8F4] px-2.5 py-1.5 text-xs text-[#17202A] focus:border-[#1D4E6B] focus:bg-white focus:outline-none"
                            >
                              {LEG_OPTIONS.map((o) => (
                                <option key={o.kind} value={o.kind}>
                                  {o.label}
                                </option>
                              ))}
                            </select>
                            {legKindUsesLattice(leg.kind) && (
                              <span
                                title={LATTICE_SAFETY_WARNING}
                                className="inline-flex shrink-0 items-center rounded-lg border border-[#F3D6A4] bg-[#FEF5E4] p-1 text-[#C47B1B]"
                              >
                                <AlertTriangle className="h-3.5 w-3.5" />
                              </span>
                            )}
                            {customLegs.length > 2 && (
                              <button
                                type="button"
                                disabled={disabled}
                                onClick={() =>
                                  activateComposite(customLegs.filter((_, i) => i !== idx))
                                }
                                aria-label={`Remove leg ${idx + 1}`}
                                className="rounded-lg p-1 text-[#52606D] transition hover:bg-[#FDECEC] hover:text-[#9B2226]"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            )}
                          </div>
                        ))}
                      </div>

                      {customLegs.length < 8 && (
                        <button
                          type="button"
                          disabled={disabled}
                          onClick={() => activateComposite([...customLegs, { kind: "lms-m32-h5" }])}
                          className="inline-flex items-center gap-1.5 rounded-xl border border-dashed border-[#C8C0B2] bg-white px-3 py-1.5 text-xs font-semibold text-[#334150] transition hover:border-[#434C6B] hover:text-[#17202A]"
                        >
                          <Plus className="h-3.5 w-3.5" /> Add Signature Leg
                        </button>
                      )}

                      <div className="space-y-1.5 rounded-xl border border-[#DFD8CB] bg-white p-3 text-xs">
                        <div className="flex items-center justify-between gap-2">
                          <span className="inline-flex items-center gap-1.5 font-medium text-[#334150]">
                            <Shield className="h-3.5 w-3.5 text-[#434C6B]" />
                            Estimated scriptSig
                          </span>
                          <span
                            className={`tabular-nums font-mono font-semibold ${
                              compositeEst.feasible ? "text-[#1B6B4F]" : "text-[#9B2226]"
                            }`}
                          >
                            {compositeEst.estimatedScriptSigBytes.toLocaleString()} /{" "}
                            {MAX_STANDARD_SCRIPTSIG_BYTES.toLocaleString()} B
                          </span>
                        </div>
                        <div className="h-1.5 overflow-hidden rounded-full bg-[#EFECE4]">
                          <div
                            className={`h-full rounded-full transition-all ${
                              compositeEst.feasible ? "bg-[#1B6B4F]" : "bg-[#9B2226]"
                            }`}
                            style={{
                              width: `${Math.min(
                                100,
                                (compositeEst.estimatedScriptSigBytes /
                                  MAX_STANDARD_SCRIPTSIG_BYTES) *
                                  100
                              )}%`,
                            }}
                          />
                        </div>
                        {customValidation.ok ? (
                          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#1B6B4F]">
                            <span className="inline-flex items-center gap-1 font-medium">
                              <CheckCircle2 className="h-3.5 w-3.5" />
                              Fits single BCH_2026_05 standard input
                            </span>
                            <span className="font-mono text-[#52606D]">
                              {compositeEst.maxPqBits}-bit PQ · {compositeEst.families.join(" + ")}
                            </span>
                          </div>
                        ) : (
                          <div className="flex items-start gap-1.5 text-[11px] text-[#9B2226]">
                            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                            <span>{customValidation.error}</span>
                          </div>
                        )}
                        {compositeUsesLattice && (
                          <div className="flex items-start gap-1.5 rounded-lg border border-[#F3D6A4] bg-[#FEF5E4] px-2.5 py-1.5 text-[11px] leading-snug text-[#8F4F0A]">
                            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#C47B1B]" />
                            <span>{LATTICE_SAFETY_WARNING}</span>
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
