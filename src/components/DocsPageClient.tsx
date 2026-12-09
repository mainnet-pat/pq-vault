"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import { toast } from "sonner";
import {
  AlertTriangle,
  ArrowLeft,
  BookOpen,
  CheckCircle2,
  Code2,
  Cpu,
  ExternalLink,
  GitBranch,
  Layers,
  Lock,
  Search,
  ShieldCheck,
  Zap,
} from "lucide-react";
import { AmbientVaultBackdrop, BrandMark } from "./BrandMark";
import { DonateFooterLine } from "./DonateModal";
import { MAINNET_PROOFS, explorerTxUrl } from "@/lib/network/config";
import { useActiveExplorerId } from "@/lib/network/use-explorer";
import {
  buildHybridEscapeBitauthTemplate,
  buildVaultBitauthTemplate,
  encodeBitauthIdeImportUrl,
} from "@/lib/vault/bitauth-template";
import { bytesToHex, hexToBytes } from "@/lib/crypto/bytes";
import {
  HYBRID_ESCAPE_BUILDER_BYTES,
  HYBRID_ESCAPE_BUILDER_SHA256,
  HYBRID_ESCAPE_FILLER_BYTES,
  HYBRID_ESCAPE_HYBRID_SCRIPTSIG_BYTES,
  HYBRID_ESCAPE_MAINNET_TXID,
  HYBRID_ESCAPE_REDEEM_BYTES,
  HYBRID_ESCAPE_SCRIPTSIG_BYTES,
  HYBRID_MAINNET_TXID,
  HYBRID_PREFIX_BYTES,
  HYBRID_SLHDSA_CDS_BODY_BYTES,
  HYBRID_VERIFIER_BODY_BYTES,
  HYBRID_VERIFIER_BODY_SHA256,
  computeUniversalEscapePkHash32,
} from "@/lib/vault/composite-script";
import {
  LATTICE_SAFETY_SHORT,
  LATTICE_SAFETY_WARNING,
  PQ_HD_PURPOSE,
} from "@/lib/vault/public";

type DocsTab = "schemes" | "hybrids" | "architecture" | "opcodes";
type ScriptDocMode = "hybrid" | "v2-cashtokens";

const HYBRID_BRANCH_MAINNET_TXID = HYBRID_MAINNET_TXID;
const DEMO_SECP256K1_PK33 =
  "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const DEMO_ESCAPE_SLHDSA_PK32 =
  "2222222222222222222222222222222222222222222222222222222222222222";

interface SchemeRow {
  id: string;
  name: string;
  badge: string;
  badgeStyle: string;
  family: string;
  security: string;
  redeemBytes: string;
  unlockBytes: string;
  spends: string;
  sighash: string;
  bestFor: string;
  usesLattice?: boolean;
}

const ALL_SCHEMES: SchemeRow[] = [
  {
    id: "hybrid",
    name: "Schnorr & SLH-DSA (with Q-Day Escape)",
    badge: "Recommended",
    badgeStyle: "bg-[#E7F4EE] text-[#1B6B4F] border border-[#BCE0CF]",
    family: "(secp256k1 AND SLH-DSA-128s) OR SLH-DSA-128s",
    security: "128-bit Hash PQ + Classical",
    redeemBytes: `${HYBRID_ESCAPE_REDEEM_BYTES} B`,
    unlockBytes: `${HYBRID_ESCAPE_HYBRID_SCRIPTSIG_BYTES.toLocaleString()} B / ${HYBRID_ESCAPE_SCRIPTSIG_BYTES.toLocaleString()} B`,
    spends: "Unlimited + Hidden 0-SC Escape",
    sighash: "Universal CS+CDS + HYB-MIG\\x02",
    bestFor: "Recommended default on scheme 100' (safe with address reuse & single-address WC2 apps)",
  },
  {
    id: "hybrid-escape",
    name: "Fast LMS + SPHINCS+ Escape",
    badge: "Advanced",
    badgeStyle: "bg-[#FEF5E4] text-[#8F4F0A] border border-[#F3D6A4]",
    family: "(secp256k1 AND LMS-256) OR SLH-DSA-128s",
    security: "256-bit fast / 128-bit escape PQ",
    redeemBytes: "311 B",
    unlockBytes: "~3.3 KB / 9,785 B",
    spends: "32 fast + Unlimited 0-SC Escape",
    sighash: "Universal CS+CDS + HYB-MIG\\x02",
    bestFor: "Formally verified lower-fee alternative for advanced users (32 fast LMS spends + SLH-DSA escape)",
  },
  {
    id: "shrincs-dual",
    name: "Fast Dual-Path (SHRINCS)",
    badge: "Lower Fees",
    badgeStyle: "bg-[#FBF3E7] text-[#8A5A2B] border border-[#E7D3B3]",
    family: "secp256k1 + LMS-256 / MAST SLH-DSA",
    security: "256-bit fast / 128-bit fallback",
    redeemBytes: "~615 B",
    unlockBytes: "~3.1 KB / ~9.75 KB",
    spends: "32 fast + unlimited fallback",
    sighash: "CS+CDS + Pattern 3A MAST",
    bestFor: "Active vaults wanting ~3× lower fees with zero lock-in",
  },
  {
    id: "fndsa-hybrid",
    name: "Falcon Lattice & Schnorr",
    badge: "Lattice PQ",
    badgeStyle: "bg-[#FEF5E4] text-[#8F4F0A] border border-[#F3D6A4]",
    family: "secp256k1 + FN-DSA-512",
    security: "128-bit Lattice PQ + Classical",
    redeemBytes: "~3.6 KB",
    unlockBytes: "~9.5 KB (0 pad)",
    spends: "Unlimited (stateless)",
    sighash: "CS+CDS",
    bestFor: "Cryptographic diversity using NIST FIPS 206 NTRU lattices",
    usesLattice: true,
  },
  {
    id: "lms-hybrid",
    name: "Compact LMS-256 Hybrid",
    badge: "256-bit PQ",
    badgeStyle: "bg-[#FEF5E4] text-[#8F4F0A] border border-[#F3D6A4]",
    family: "secp256k1 + LMS_SHA256_M32_H5",
    security: "256-bit Hash PQ + Classical",
    redeemBytes: "~490 B",
    unlockBytes: "~2.9 KB",
    spends: "32 one-time leaves",
    sighash: "CS+CDS",
    bestFor: "Smallest, cheapest 256-bit post-quantum hybrid spends",
  },
  {
    id: "slhdsa-pure",
    name: "Pure SLH-DSA",
    badge: "Mainnet Proof",
    badgeStyle: "bg-[#F2EFE8] text-[#334150] border border-[#DFD8CB]",
    family: "SLH-DSA-128s (zero secp256k1)",
    security: "128-bit Hash PQ",
    redeemBytes: "1,412 B (frozen)",
    unlockBytes: "9,274 B",
    spends: "Unlimited (stateless)",
    sighash: "Inline BIP-143 (0x61)",
    bestFor: "Zero-secp256k1 vaults matching the live BCH Mainnet proof",
  },
  {
    id: "lms-pure",
    name: "Pure LMS-256",
    badge: "Pure 256-bit",
    badgeStyle: "bg-[#FEF5E4] text-[#8F4F0A] border border-[#F3D6A4]",
    family: "LMS_SHA256_M32_H5 (zero secp256k1)",
    security: "256-bit Hash PQ",
    redeemBytes: "~710 B",
    unlockBytes: "~3.1 KB",
    spends: "32 one-time leaves",
    sighash: "Inline BIP-143 (0x61)",
    bestFor: "Compact zero-secp256k1 vaults with 256-bit hash strength",
  },
  {
    id: "fndsa-pure",
    name: "Pure Falcon Lattice",
    badge: "Pure Lattice",
    badgeStyle: "bg-[#FEF5E4] text-[#8F4F0A] border border-[#F3D6A4]",
    family: "FN-DSA-512 (zero secp256k1)",
    security: "128-bit Lattice PQ",
    redeemBytes: "~3.8 KB",
    unlockBytes: "~9.7 KB (0 pad)",
    spends: "Unlimited (stateless)",
    sighash: "Inline BIP-143 (0x61)",
    bestFor: "Zero elliptic-curve dependency with stateless lattice sigs",
    usesLattice: true,
  },
  {
    id: "composite",
    name: "Custom N-Way Composition",
    badge: "2–8 Keys",
    badgeStyle: "bg-[#EEF0F6] text-[#434C6B] border border-[#CDD3E4]",
    family: "Any mix of 2..8 legs (AND-policy)",
    security: "Composable (up to 256-bit PQ)",
    redeemBytes: "Dynamic",
    unlockBytes: "≤ 10,000 B",
    spends: "Stateless or 32 leaves",
    sighash: "Auto CS+CDS or BIP-143",
    bestFor: "Multi-key treasury policies & cross-family PQ AND-vaults",
  },
];

interface CompositeRecipe {
  label: string;
  legs: string;
  policy: string;
  approxUnlock: string;
  sighash: string;
  useCase: string;
  usesLattice?: boolean;
}

const COMPOSITE_RECIPES: CompositeRecipe[] = [
  {
    label: "3× LMS-256 (Pure PQ 3-of-3)",
    legs: "LMS-256 + LMS-256 + LMS-256",
    policy: "Zero secp256k1 · 256-bit Hash PQ",
    approxUnlock: "~7.8 KB",
    sighash: "Inline BIP-143 (0x61)",
    useCase: "3-key pure post-quantum vault with zero elliptic curves.",
  },
  {
    label: "5× LMS-192 (Pure PQ 5-of-5)",
    legs: "5 × LMS_SHA256_M24_H5",
    policy: "Zero secp256k1 · 192-bit Hash PQ",
    approxUnlock: "~7.6 KB",
    sighash: "Inline BIP-143 (0x61)",
    useCase: "Up to 5 independent 192-bit PQ hash keys in a single BCH input.",
  },
  {
    label: "2× secp256k1 + SLH-DSA-128s",
    legs: "Schnorr + Schnorr + SPHINCS+",
    policy: "Dual Classical + Stateless PQ",
    approxUnlock: "~9.8 KB",
    sighash: "CS+CDS",
    useCase: "Two classical signers co-anchored with one stateless FIPS 205 key.",
  },
  {
    label: "2× secp256k1 + FN-DSA-512",
    legs: "Schnorr + Schnorr + Falcon-512",
    policy: "Dual Classical + Lattice PQ",
    approxUnlock: "~9.6 KB",
    sighash: "CS+CDS",
    useCase: "Two classical signers paired with a stateless FIPS 206 lattice key.",
    usesLattice: true,
  },
  {
    label: "secp256k1 + 2× LMS-256",
    legs: "Schnorr + LMS-256 + LMS-256",
    policy: "Classical + Dual 256-bit Hash PQ",
    approxUnlock: "~5.3 KB",
    sighash: "CS+CDS",
    useCase: "Compact 3-key hybrid combining classical Schnorr with two 256-bit PQ keys.",
  },
];

interface OpcodeEntry {
  name: string;
  hex: string;
  count: number;
  purpose: string;
}

interface OpcodeGroup {
  id: string;
  title: string;
  era: string;
  accent: string;
  description: string;
  opcodes: OpcodeEntry[];
}

const OPCODE_GROUPS_V2: OpcodeGroup[] = [
  {
    id: "upgrade12",
    title: "May 2026 Upgrade 12 - Functions, Loops & Bit Shifts",
    era: "BCH_2026_05",
    accent: "text-[#1B6B4F] border-[#BCE0CF] bg-[#E7F4EE]",
    description:
      "The core May 2026 VM primitives that make pure-script NIST FIPS 205 SLH-DSA-SHA2-128s, FN-DSA-512, and LMS fit inside standard relay limits without code duplication.",
    opcodes: [
      {
        name: "OP_DEFINE",
        hex: "0x89",
        count: 22,
        purpose:
          "Registers 22 reusable subroutines at script start: IDs 0..15 (WOTS+ hash-chain jump table C_0..C_15) and IDs 16..21 (Merkle climber, WOTS+ PK recovery, LE4, 64-bit CompactSize, CashTokens prefix, CTxOut serializer).",
      },
      {
        name: "OP_INVOKE",
        hex: "0x8a",
        count: 29,
        purpose:
          "Calls registered subroutines statically (e.g. <16> OP_INVOKE for Merkle) and dynamically (digit OP_INVOKE inside WOTS+ to jump straight to remaining chain steps d..14).",
      },
      {
        name: "OP_BEGIN",
        hex: "0x65",
        count: 7,
        purpose:
          "Starts the 7 bounded loops: input sighash accumulation, output sighash accumulation, FORS 14 trees, XMSS 7 hypertree layers, Merkle path climbing, WOTS+ nibble checksum, and WOTS+ 35 chains.",
      },
      {
        name: "OP_UNTIL",
        hex: "0x66",
        count: 7,
        purpose:
          "Closes each OP_BEGIN loop, repeating until the top-of-stack termination condition evaluates true.",
      },
      {
        name: "OP_LSHIFTNUM",
        hex: "0x8d",
        count: 7,
        purpose:
          "Left-shifts BigInt values to mask bitfield remainders (x - ((x >> k) << k)), pack the WOTS+ checksum (csum << 4), and compute global FORS leaf indices ((i << 12) + idx_i).",
      },
      {
        name: "OP_RSHIFTNUM",
        hex: "0x8e",
        count: 5,
        purpose:
          "Right-shifts BigInt values to extract 4-bit WOTS+ nibbles, 12-bit FORS leaf indices, 9-bit XMSS leaf indices, and 1-bit Merkle sibling parity.",
      },
    ],
  },
  {
    id: "introspection",
    title: "Native Introspection & CashTokens",
    era: "BCH_2022_05 / 2023_05",
    accent: "text-[#434C6B] border-[#CDD3E4] bg-[#EEF0F6]",
    description:
      "Reads every field of the spending transaction directly inside Script to reconstruct the exact BIP-143 CashTokens SIGHASH_ALL | SIGHASH_UTXOS | SIGHASH_FORKID (0x61) digest without OP_CHECKSIG.",
    opcodes: [
      { name: "OP_INPUTINDEX", hex: "0xc0", count: 7, purpose: "Pushes the currently evaluating input index to fetch its outpoint, UTXO value, token fields, and sequence number." },
      { name: "OP_ACTIVEBYTECODE", hex: "0xc1", count: 1, purpose: "Pushes the exact 1,412-byte redeemScript as BIP-143 scriptCode. Must stay inlined at top level (not inside OP_INVOKE)." },
      { name: "OP_TXVERSION", hex: "0xc2", count: 1, purpose: "Reads transaction nVersion for the BIP-143 preimage header." },
      { name: "OP_TXINPUTCOUNT", hex: "0xc3", count: 1, purpose: "Bounds the input loop computing hashPrevouts, hashUtxos, and hashSequence." },
      { name: "OP_TXOUTPUTCOUNT", hex: "0xc4", count: 1, purpose: "Bounds the output loop computing hashOutputs." },
      { name: "OP_TXLOCKTIME", hex: "0xc5", count: 1, purpose: "Reads transaction nLockTime for the BIP-143 preimage footer." },
      { name: "OP_UTXOVALUE", hex: "0xc6", count: 2, purpose: "Reads spent UTXO satoshi amounts for hashUtxos and the current input preimage." },
      { name: "OP_UTXOBYTECODE", hex: "0xc7", count: 1, purpose: "Reads each spent UTXO's locking bytecode for hashUtxos." },
      { name: "OP_OUTPOINTTXHASH", hex: "0xc8", count: 2, purpose: "Reads 32-byte previous txids for hashPrevouts and the current input outpoint." },
      { name: "OP_OUTPOINTINDEX", hex: "0xc9", count: 2, purpose: "Reads previous vout indices for hashPrevouts and the current input outpoint." },
      { name: "OP_INPUTSEQUENCENUMBER", hex: "0xcb", count: 2, purpose: "Reads nSequence values for hashSequence and the current input preimage." },
      { name: "OP_OUTPUTVALUE", hex: "0xcc", count: 1, purpose: "Reads each output's satoshi value for hashOutputs." },
      { name: "OP_OUTPUTBYTECODE", hex: "0xcd", count: 1, purpose: "Reads each output's locking bytecode for hashOutputs." },
      { name: "OP_UTXOTOKENCATEGORY", hex: "0xce", count: 2, purpose: "Reads spent UTXO 32-byte token category (+ optional NFT capability byte) for hashUtxos and current input prefix." },
      { name: "OP_UTXOTOKENCOMMITMENT", hex: "0xcf", count: 2, purpose: "Reads spent UTXO NFT commitment bytes (0..128 B)." },
      { name: "OP_UTXOTOKENAMOUNT", hex: "0xd0", count: 2, purpose: "Reads spent UTXO fungible token amount (up to INT64_MAX)." },
      { name: "OP_OUTPUTTOKENCATEGORY", hex: "0xd1", count: 1, purpose: "Reads each output's token category (+ optional NFT capability byte) for hashOutputs." },
      { name: "OP_OUTPUTTOKENCOMMITMENT", hex: "0xd2", count: 1, purpose: "Reads each output's NFT commitment bytes for hashOutputs." },
      { name: "OP_OUTPUTTOKENAMOUNT", hex: "0xd3", count: 1, purpose: "Reads each output's fungible token amount for hashOutputs." },
    ],
  },
  {
    id: "crypto_bytes",
    title: "Hashing, Byte Slicing & Endianness",
    era: "Core BCH Script",
    accent: "text-[#1D4E6B] border-[#C5D9E6] bg-[#EBF2F6]",
    description:
      "Cryptographic hashing and byte-level assembly powering FIPS 205 SHA-256 trees, 22-byte compressed ADRS_c prefixes, and BIP-143 serialization.",
    opcodes: [
      { name: "OP_SHA256", hex: "0xa8", count: 51, purpose: "Core hash primitive for FIPS 205 SLH-DSA-SHA2-128s: H_msg, MGF1, FORS leaves & roots, Merkle parents, WOTS+ chain steps, and WOTS+ PK compression." },
      { name: "OP_HASH256", hex: "0xaa", count: 5, purpose: "Double-SHA256 for BIP-143 hashPrevouts, hashUtxos, hashSequence, hashOutputs, and the final 32-byte sighash message M." },
      { name: "OP_CAT", hex: "0x7e", count: 162, purpose: "Concatenates preimages (PK.seed_pad || ADRS_c || input), accumulates FORS/WOTS+ endpoints, and assembles BIP-143 serialization." },
      { name: "OP_SPLIT", hex: "0x7f", count: 67, purpose: "Truncates SHA-256 outputs to 16 bytes (n=16), slices the 7,856-byte signature hierarchically, and trims LE integer widths." },
      { name: "OP_NUM2BIN", hex: "0x80", count: 18, purpose: "Encodes ScriptNums into exact fixed-width little-endian byte arrays (1, 2, 4, 5, or 8 bytes) for ADRS_c fields, CompactSize, and LE8 values." },
      { name: "OP_BIN2NUM", hex: "0x81", count: 6, purpose: "Converts big-endian unsigned byte slices into positive BigInts (always paired with OP_REVERSEBYTES <0x00> OP_CAT)." },
      { name: "OP_SIZE", hex: "0x82", count: 6, purpose: "Enforces 32 B pubkey and 7,856 B signature sizes, detects empty token categories/commitments, and measures CompactSize lengths." },
      { name: "OP_AND", hex: "0x84", count: 2, purpose: "Bit-masks the H_msg digest slices to exact FIPS 205 bit widths: 9-bit idx_leaf (0x01ff) and 54-bit idx_tree (0x3fffffffffffff)." },
      { name: "OP_REVERSEBYTES", hex: "0xbc", count: 11, purpose: "Converts little-endian ScriptNums to big-endian FIPS 205 ADRS_c integers (BE4/BE8) and decodes big-endian digest slices." },
      { name: "OP_EQUAL", hex: "0x87", count: 1, purpose: "Final cryptographic assertion: verifies that the reconstructed top-layer XMSS root equals the vault's hardcoded 16-byte PK.root." },
    ],
  },
  {
    id: "bigint",
    title: "May 2025 BigInt Arithmetic & Comparisons",
    era: "BCH_2025_05",
    accent: "text-[#8F4F0A] border-[#F3D6A4] bg-[#FEF5E4]",
    description:
      "Arbitrary-precision signed ScriptNum math used to unpack 168-bit FORS digests, 144-bit WOTS+ messages, and 64-bit token amounts without overflow.",
    opcodes: [
      { name: "OP_1ADD", hex: "0x8b", count: 6, purpose: "Increments loop counters (input, output, FORS, XMSS, Merkle height, WOTS+ chain)." },
      { name: "OP_1SUB", hex: "0x8c", count: 1, purpose: "Decrements the 16-byte countdown in WOTS+ checksum calculation." },
      { name: "OP_NOT", hex: "0x91", count: 2, purpose: "Checks countdown == 0 and empty token category (size == 0)." },
      { name: "OP_ADD", hex: "0x93", count: 6, purpose: "Sums WOTS+ nibbles, builds global FORS leaf indices, and ORs CashTokens bitfield flags (0x10/0x20/0x40)." },
      { name: "OP_SUB", hex: "0x94", count: 8, purpose: "Computes csum = 480 - sum, extracts low bits via x - ((x >> k) << k), and decrements bit-shift offsets." },
      { name: "OP_NUMEQUAL", hex: "0x9c", count: 5, purpose: "Tests loop completion (i == inputCount, outputCount, 14, 35, 7)." },
      { name: "OP_NUMEQUALVERIFY", hex: "0x9d", count: 2, purpose: "Aborts immediately if pubkey != 32 B or signature != 7,856 B." },
      { name: "OP_NUMNOTEQUAL", hex: "0x9e", count: 1, purpose: "Detects immutable empty-commitment NFTs (bitfield != 0x10) in Fn 20." },
      { name: "OP_LESSTHAN", hex: "0x9f", count: 3, purpose: "Selects 1-, 2-, 4-, or 8-byte CompactSize width in Fn 19 (< 253, < 65536, < 2^32)." },
      { name: "OP_GREATERTHAN", hex: "0xa0", count: 1, purpose: "Terminates the Merkle path loop once height h exceeds tree_height." },
    ],
  },
  {
    id: "control_stack",
    title: "Control Flow, Altstack & Stack Routing",
    era: "Core BCH Script",
    accent: "text-[#334150] border-[#DFD8CB] bg-[#F2EFE8]",
    description:
      "Branching, altstack temporary registers (PK.root, SIG_HT, SIG_FORS, auth remainders), and stack plumbing keeping max stack depth at ~44 items (limit 1,000).",
    opcodes: [
      { name: "OP_IF / OP_ELSE / OP_ENDIF", hex: "0x63 / 0x67 / 0x68", count: 25, purpose: "Conditional branches for Merkle left/right ordering, CompactSize tiers, and CashTokens bitfield flags." },
      { name: "OP_TOALTSTACK / OP_FROMALTSTACK", hex: "0x6b / 0x6c", count: 26, purpose: "Stashes PK.root, SIG_HT, SIG_FORS, FORS_ROOTS/WOTS_PK ADRS prefixes, and remaining auth paths off the main stack." },
      { name: "OP_DUP / OP_2DUP / OP_OVER / OP_TUCK", hex: "0x76 / 0x6e / 0x78 / 0x7d", count: 79, purpose: "Duplicates working values (ADRS prefixes, indices, bit-shift operands) without deep picks." },
      { name: "OP_SWAP / OP_2SWAP / OP_ROT", hex: "0x7c / 0x72 / 0x7b", count: 106, purpose: "Reorders top 2–4 stack items before OP_CAT, OP_SPLIT, and arithmetic." },
      { name: "OP_PICK / OP_ROLL", hex: "0x79 / 0x7a", count: 76, purpose: "Reads or moves loop state variables (accumulators, ADRS prefixes, packed digests) across depth 2..7." },
      { name: "OP_DROP / OP_2DROP / OP_NIP", hex: "0x75 / 0x6d / 0x77", count: 78, purpose: "Discards SHA-256 upper 16 bytes (n=16 truncation) and cleans loop counters so only a single truthy result remains (CLEANSTACK)." },
    ],
  },
];

const OPCODE_GROUPS_HYBRID: OpcodeGroup[] = [
  {
    id: "hybrid_binding",
    title: "P2SH20/P2SH32 Self-Pinning, Universal Hybrid Router & Escape Builder",
    era: "CHIP-2026-06 / Universal Hybrid",
    accent: "text-[#1B6B4F] border-[#BCE0CF] bg-[#E7F4EE]",
    description:
      `Scheme-agnostic ${HYBRID_PREFIX_BYTES} B hybrid_prefix binds classical Schnorr + any CHIP-2026-06 PQ verifier with strict NULLFAIL, paired with an OP_IF/OP_ELSE router committing H_escape = HASH256(esc_pk) for a ${HYBRID_ESCAPE_BUILDER_BYTES} B multi-UTXO pure-PQ migration escape (0 SigChecks, HYB-MIG\\x02).`,
    opcodes: [
      {
        name: "OP_ACTIVEBYTECODE / OP_UTXOBYTECODE",
        hex: "0xc1 / 0xc7",
        count: 2,
        purpose:
          "12-byte self-pinning preamble [0]: pins activeBytecode to utxoBytecode[inputIndex] (via OP_HASH160 on P2SH20 or OP_HASH256 on P2SH32), preventing cross-format wrapping, bare script, or OP_CODESEPARATOR tricks and preserving DSProof compatibility.",
      },
      {
        name: "OP_CHECKSIGVERIFY",
        hex: "0xad",
        count: 1,
        purpose:
          "Branch <1> only: verifies the 64-byte Schnorr signature (+ 1-byte sighash flag) over the real BCH transaction sighash against secp_pk. Never executed on Migration Escape (<0>).",
      },
      {
        name: "OP_CHECKDATASIGVERIFY",
        hex: "0xbb",
        count: 1,
        purpose:
          "Branch <1> only: verifies the exact same 64-byte Schnorr signature over mid32 against secp_pk, binding M = SHA256(mid32) to the real sighash under SHA-256 collision resistance.",
      },
      {
        name: "OP_DEFINE / OP_INVOKE ('HYB-CDS' / 'ESC-BLD' / 'ESC-CDS')",
        hex: "0x89 / 0x8a",
        count: 3,
        purpose:
          `Branch <1> verifies SHA256(hybrid_prefix || pq_cds_body) and invokes 'HYB-CDS'; Branch <0> verifies SHA256(escape_builder) (${HYBRID_ESCAPE_BUILDER_BYTES} B HYB-MIG\\x02 rolling-hash commitment) and SHA256(esc_cds_body), invoking 'ESC-BLD' and 'ESC-CDS' with 0 SigChecks.`,
      },
    ],
  },
  {
    id: "hybrid_upgrade12",
    title: "May 2026 Upgrade 12 - Runtime WOTS+ Synthesis & Loops",
    era: "BCH_2026_05",
    accent: "text-[#434C6B] border-[#CDD3E4] bg-[#EEF0F6]",
    description:
      `Inside the modular ${HYBRID_SLHDSA_CDS_BODY_BYTES} B slhdsa_cds_body (294 B slhdsa_init + 319 B slhdsa_cds_core), the init preamble synthesizes all 16 WOTS+ chain functions ('SLH' || 0x00..0x0f) plus fn_merkle (0x534c4810) and fn_wots_pk (0x534c4811) dynamically on both branches.`,
    opcodes: [
      {
        name: "OP_DEFINE",
        hex: "0x89",
        count: 9,
        purpose:
          "6 static sites in slhdsa_init (Fn ...0f..00, fn_merkle 0x534c4810, fn_wots_pk 0x534c4811 - 18 runtime functions totaling 1,291 B) plus 'HYB-CDS' on Branch <1> and 'ESC-BLD' / 'ESC-CDS' on Branch <0>.",
      },
      {
        name: "OP_INVOKE",
        hex: "0x8a",
        count: 4,
        purpose:
          "Static calls to fn_merkle (FORS & XMSS) and fn_wots_pk, plus dynamic dispatch ('SLH' || byte(d)) OP_INVOKE inside WOTS+.",
      },
      {
        name: "OP_BEGIN / OP_UNTIL",
        hex: "0x65 / 0x66",
        count: 12,
        purpose:
          "6 fixed-bound loops: WOTS+ table synthesis (13), Merkle path (12 or 9), backward OP_RSHIFTBIN WOTS+ checksum (16), WOTS+ chains (35), FORS trees (14), and XMSS hypertree layers (7).",
      },
      {
        name: "OP_LSHIFTNUM / OP_RSHIFTNUM / OP_RSHIFTBIN",
        hex: "0x8d / 0x8e / 0x99",
        count: 9,
        purpose:
          "BigInt bit-shifts for nibble extraction, checksum shifting (csum << 4), FORS global index packing, Merkle parity checks, and byte-level nibble extraction in fn_wots_pk.",
      },
    ],
  },
  {
    id: "hybrid_crypto",
    title: "FIPS 205 SHA-256, Byte Slicing & Non-Malleable Padding",
    era: "Core + BCH_2025_05",
    accent: "text-[#1D4E6B] border-[#C5D9E6] bg-[#EBF2F6]",
    description:
      "Complete pure-mode FIPS 205 SLH-DSA-SHA2-128s verification paired with a deterministic 800-byte zero filler for >99.95% standard relay pass rate.",
    opcodes: [
      {
        name: "OP_NUM2BIN",
        hex: "0x80",
        count: 10,
        purpose:
          "Verifies the exact 800-byte zero filler (<0> <800> OP_NUM2BIN OP_EQUALVERIFY) and formats big-endian ADRS_c fields & dynamic function IDs.",
      },
      {
        name: "OP_SHA256",
        hex: "0xa8",
        count: 6,
        purpose:
          "Computes M = SHA256(mid32), H_msg / MGF1, FORS leaves & root compression, Merkle parents, WOTS+ step body, and WOTS+ PK compression.",
      },
      {
        name: "OP_CAT / OP_SPLIT / OP_REVERSEBYTES",
        hex: "0x7e / 0x7f / 0xbc",
        count: 64,
        purpose:
          "Assembles PK.seed_pad || ADRS_c || node preimages, parses compound_sig and compound_pk, and handles BE/LE conversions.",
      },
      {
        name: "OP_AND / OP_BIN2NUM / OP_EQUAL",
        hex: "0x84 / 0x81 / 0x87",
        count: 8,
        purpose:
          "Masks 9-bit idx_leaf and 54-bit idx_tree, unpacks unsigned big-endian BigInts, and finishes with OP_EQUAL on PK.root.",
      },
    ],
  },
];

interface ScriptSectionDoc {
  title: string;
  bytes: string;
  summary: string;
  code: string;
}

const SCRIPT_SECTIONS_HYBRID: ScriptSectionDoc[] = [
  {
    title: "[0] P2SH Self-Pinning Preamble (param_p2sh_self_pin)",
    bytes: "12 B",
    summary:
      "Pins the executing redeemScript to the exact P2SH32 locking bytecode of this input (default 128-bit PQ/classical security; optional P2SH20 variant for sole-owner vaults), blocking bare-script and OP_CODESEPARATOR wrapping attacks while preserving DSProof compatibility.",
    code: `// Default P2SH32 (param_p2sh_self_pin):
<0xaa20> OP_ACTIVEBYTECODE OP_HASH256 <0x87> OP_CAT OP_CAT
OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY`,
  },
  {
    title: "[1] Strict {0,1} Router & Per-Branch Filler Check",
    bytes: "305 B (blank) / 317 B (SLH-DSA)",
    summary:
      `Enforces strict {0,1} branch selection via OP_DUP OP_SIZE OP_EQUALVERIFY. Both branches authenticate keys via P2PKH32 (OP_HASH256) and lazy-load their PQ CheckDataSig plug-ins via MAST ('HYB-CDS', 'ESC-BLD', 'ESC-CDS'), keeping raw keys and verifier code completely hidden at rest. SLH-DSA branches include a 6 B non-malleable ${HYBRID_ESCAPE_FILLER_BYTES}-byte zero filler (${HYBRID_ESCAPE_HYBRID_SCRIPTSIG_BYTES.toLocaleString()} B hybrid / ${HYBRID_ESCAPE_SCRIPTSIG_BYTES.toLocaleString()} B escape); LMS and FN-DSA-512 omit the filler (F = 0).`,
    code: `OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF                 // Branch <1>: (secp256k1 AND PQ_1)
  <0> <${HYBRID_ESCAPE_FILLER_BYTES}> OP_NUM2BIN OP_EQUALVERIFY                // omitted when F_main = 0 (LMS / FN-DSA)
  OP_DUP OP_SHA256 <SHA256(main_cds_body)> OP_EQUALVERIFY
  <'HYB-CDS'> OP_DEFINE
  OP_DUP OP_HASH256 <HASH256(compound_pk)> OP_EQUALVERIFY
  <pq_tag_1b>                                       // 0x08=SLH, 0x09=LMS256, 0x0a=LMS192, 0x0b=FN-DSA
  // hybrid_prefix (${HYBRID_PREFIX_BYTES} B): strict NULLFAIL + CS+CDS -> [pq_sig, M, pq_pk]
  <'HYB-CDS'> OP_INVOKE
OP_ELSE                                             // Branch <0>: Pure PQ_2 Escape (0 SigChecks!)
  <0> <${HYBRID_ESCAPE_FILLER_BYTES}> OP_NUM2BIN OP_EQUALVERIFY                // omitted when F_esc = 0 (LMS / FN-DSA)
  OP_DUP OP_SHA256 <SHA256(escape_builder)> OP_EQUALVERIFY
  <'ESC-BLD'> OP_TUCK OP_DEFINE OP_INVOKE           // 118 B 'HYB-MIG\\x02' full-TX digest
  <3> OP_PICK OP_EQUALVERIFY                        // enforce computed_digest == esc_msg_hash
  OP_DUP OP_SHA256 <SHA256(esc_cds_body)> OP_EQUALVERIFY
  <'ESC-CDS'> OP_DEFINE
  OP_DUP OP_HASH256 <HASH256(esc_pk)> OP_EQUALVERIFY // keeps esc_pk private at rest & hybrid spends!
  <'ESC-CDS'> OP_INVOKE
OP_ENDIF`,
  },
  {
    title: `[2] Lazy-Loaded escape_builder (${HYBRID_ESCAPE_BUILDER_BYTES} B, 'HYB-MIG\\x02')`,
    bytes: `${HYBRID_ESCAPE_BUILDER_BYTES} B`,
    summary:
      `Pure (0 -> 1) rolling-hash full-transaction commitment (SHA256 = ${HYBRID_ESCAPE_BUILDER_SHA256.slice(0, 12)}...${HYBRID_ESCAPE_BUILDER_SHA256.slice(-6)}) committing every input outpoint, sequence, value, locking script, and CashTokens field plus every output, with explicit curr_txhash || LE5(curr_vout) for O(1) post-quantum escape DSProofs.`,
    code: `// Input rolling hash (i = inCnt - 1 down to 0)
// Output rolling hash (j = outCnt - 1 down to 0)
// Final 131 B preimage:
//   SHA256('HYB-MIG\\x02' || LE5(ver) || LE5(locktime) || LE4(inIdx) ||
//          LE4(inCnt) || LE4(outCnt) || curr_txhash || LE5(curr_vout) || in_hash || out_hash)`,
  },
  {
    title: `[3] Lazy-Loaded PQ CDS Plug-In (${HYBRID_SLHDSA_CDS_BODY_BYTES} B SLH-DSA / LMS / FN-DSA-512)`,
    bytes: `${HYBRID_SLHDSA_CDS_BODY_BYTES} B (SLH-DSA)`,
    summary:
      `Any keyless (3 -> 1) strict-NULLFAIL PQ CheckDataSig plug-in slots into 'HYB-CDS' or 'ESC-CDS' with zero router changes: SLH-DSA-128s (${HYBRID_SLHDSA_CDS_BODY_BYTES} B = 294 B init + 319 B core), LMS-256/192 (~375 B), or FN-DSA-512 (~3.5 KB). Standalone verifier_body (${HYBRID_VERIFIER_BODY_BYTES} B, SHA256 = ${HYBRID_VERIFIER_BODY_SHA256.slice(0, 12)}...${HYBRID_VERIFIER_BODY_SHA256.slice(-6)}) is also reused inside SHRINCS Dual-Path.`,
    code: `// Plug-in contract: [pq_sig, msg_32B, pq_pk] -> [valid (0 or 1)]
//   1. Check len(pq_sig) == 0 BEFORE validating pq_pk length (strict NULLFAIL: "" -> 0, bad -> abort)
//   2. Restore altstack to exact pre-call state
//   3. Avoid reserved wrapper IDs 'HYB-CDS', 'ESC-BLD', 'ESC-CDS'`,
  },
];

const SCRIPT_SECTIONS_V2: ScriptSectionDoc[] = [
  {
    title: "1. WOTS+ 5-Step Chunked Jump Table (Fn 0..15)",
    bytes: "474 B",
    summary:
      "Defines functions C_0..C_15 so invoking digit d executes hash steps d..14 in at most 2 hops (C_0..4 -> C_5 -> C_10), cutting WOTS+ op cost by ~20% while keeping high May 2026 density headroom.",
    code: `<0> <15> OP_DEFINE                                  // Fn 15: no-op (0 steps)
<OP_OVER <14> OP_CAT OP_SWAP OP_CAT OP_SHA256 <16> OP_SPLIT OP_DROP> <14> OP_DEFINE
// ... C_13..C_10 unroll directly to step 14
// ... C_9..C_5   unroll to step 9, then tail-call <10> OP_INVOKE
// ... C_4..C_0   unroll to step 4, then tail-call <5> OP_INVOKE`,
  },
  {
    title: "2. Core Subroutines (Fn 16..21)",
    bytes: "389 B",
    summary:
      "Registers 6 reusable functions shared across sighash reconstruction, FORS, WOTS+, and XMSS: Merkle climber (74 B), WOTS+ PK recovery (151 B), LE4 encoder (9 B), 64-bit CompactSize (61 B), CashTokens prefix serializer (78 B), and CTxOut serializer (16 B).",
    code: `<fn_merkle>        <16> OP_DEFINE   // 74 B  - shared FORS (a=12) & XMSS (h'=9) tree climber
<fn_wots_pk>       <17> OP_DEFINE   // 151 B - checksum + 35 chains via dynamic <d> OP_INVOKE
<fn_le4>           <18> OP_DEFINE   // 9 B   - <5> OP_NUM2BIN <4> OP_SPLIT OP_DROP
<fn_varint>        <19> OP_DEFINE   // 61 B  - CompactSize 1/2/4/8B (<8> OP_NUM2BIN for INT64_MAX)
<fn_token_prefix>  <20> OP_DEFINE   // 78 B  - CashTokens 0xef || category || bitfield || comm || amt
<fn_serialize_out> <21> OP_DEFINE   // 16 B  - LE8(value) || varint || token_prefix || bytecode`,
  },
  {
    title: "3. Public Key & Inline BIP-143 CashTokens Sighash (0x61)",
    bytes: "227 B",
    summary:
      "Pushes the vault's 32-byte SLH-DSA public key (PK.seed || PK.root), hashes all inputs (hashPrevouts, hashUtxos, hashSequence) and outputs (hashOutputs) with CashTokens prefixes, injects OP_ACTIVEBYTECODE at top level, and computes M = HASH256(preimage) with sighash type 0x61.",
    code: `<PK.seed (16B) || PK.root (16B)>
// Loop 0..OP_TXINPUTCOUNT-1 -> hashPrevouts, hashUtxos, hashSequence
// Loop 0..OP_TXOUTPUTCOUNT-1 -> hashOutputs
OP_TXVERSION <18> OP_INVOKE
// ... assemble outpoint, token prefix, CompactSize(OP_ACTIVEBYTECODE), value, sequence, hashOutputs, locktime
<0x61000000> OP_CAT OP_HASH256      // 32-byte sighash M`,
  },
  {
    title: "4. Signature Parsing, FIPS 205 H_msg & Digest Slicing",
    bytes: "128 B",
    summary:
      "Verifies len(pk)==32 and len(sig)==7,856, hierarchically splits R (16 B), SIG_FORS (2,912 B), and SIG_HT (4,928 B), computes pure-mode H_msg (ctx='', domain 0x0000, MGF1 counter 0), pads PK.seed to 64 B, and slices the 30-byte digest into md (168 b), idx_tree (54 b), and idx_leaf (9 b).",
    code: `OP_SIZE <32> OP_NUMEQUALVERIFY <16> OP_SPLIT OP_DUP OP_TOALTSTACK
<3> OP_ROLL OP_SIZE <7856> OP_NUMEQUALVERIFY
<16> OP_SPLIT <2912> OP_SPLIT OP_TOALTSTACK OP_TOALTSTACK
// inner  = SHA256(R || PK.seed || PK.root || 0x0000 || M)
// digest = SHA256(R || PK.seed || inner || 0x00000000)[0..30]`,
  },
  {
    title: "5. FORS (14 × 12) + XMSS Hypertree (7 × 9) + Root Check",
    bytes: "194 B",
    summary:
      "Extracts 14 twelve-bit FORS leaf indices from md, climbs 14 Merkle trees of height 12 via Fn 16, compresses all 14 roots into fors_pk, climbs all 7 XMSS hypertree layers (Fn 17 WOTS+ recovery + Fn 16 height-9 Merkle path), and finishes with OP_EQUAL against PK.root.",
    code: `// FORS loop (i = 0..13): slice 208B = 16B leaf || 192B auth -> <12> <16> OP_INVOKE
// Compress 14 roots under FORS_ROOTS (type=4) -> 16-byte fors_pk
// XMSS loop (layer = 0..6): slice 704B = 560B WOTS+ || 144B auth -> <17> OP_INVOKE -> <9> <16> OP_INVOKE
OP_DROP OP_NIP OP_NIP OP_NIP
OP_FROMALTSTACK OP_DROP   // verify SIG_HT exhausted & clean stack
OP_FROMALTSTACK OP_EQUAL  // true iff reconstructed root === PK.root`,
  },
];

export function DocsPageClient() {
  const mainnetExplorerId = useActiveExplorerId("mainnet");
  const [activeTab, setActiveTab] = useState<DocsTab>("schemes");
  const [scriptMode, setScriptMode] = useState<ScriptDocMode>("hybrid");
  const [opcodeQuery, setOpcodeQuery] = useState("");

  const activeOpcodeGroups = scriptMode === "hybrid" ? OPCODE_GROUPS_HYBRID : OPCODE_GROUPS_V2;
  const activeScriptSections =
    scriptMode === "hybrid" ? SCRIPT_SECTIONS_HYBRID : SCRIPT_SECTIONS_V2;

  const filteredGroups = useMemo(() => {
    const q = opcodeQuery.trim().toLowerCase();
    if (!q) return activeOpcodeGroups;
    return activeOpcodeGroups
      .map((g) => ({
        ...g,
        opcodes: g.opcodes.filter(
          (o) =>
            o.name.toLowerCase().includes(q) ||
            o.hex.toLowerCase().includes(q) ||
            o.purpose.toLowerCase().includes(q)
        ),
      }))
      .filter((g) => g.opcodes.length > 0);
  }, [opcodeQuery, activeOpcodeGroups]);

  const handleOpenBitauthIde = async (kind: "hybrid" | "v2-cashtokens") => {
    try {
      const tpl =
        kind === "hybrid"
          ? buildHybridEscapeBitauthTemplate({
              secp256k1Pubkey33Hex: DEMO_SECP256K1_PK33,
              slhdsaPubkey32Hex: MAINNET_PROOFS.v2CashTokens.pubkey32Hex,
              escapePkHashHex: bytesToHex(
                computeUniversalEscapePkHash32("slhdsa-128s", hexToBytes(DEMO_ESCAPE_SLHDSA_PK32))
              ),
              label: "SPHINCS+ & Schnorr (Universal Hybrid + Escape)",
            })
          : buildVaultBitauthTemplate({
              pubkey32Hex: MAINNET_PROOFS.v2CashTokens.pubkey32Hex,
              label: MAINNET_PROOFS.v2CashTokens.label,
            });
      const url = await encodeBitauthIdeImportUrl(tpl);
      const win = window.open(url, "_blank", "noopener,noreferrer");
      if (!win) {
        await navigator.clipboard.writeText(url);
        toast.info("Popup blocked - copied Bitauth IDE URL");
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to open Bitauth IDE");
    }
  };

  return (
    <div className="relative flex min-h-screen flex-col bg-[#F6F4EF] text-[#17202A]">
      <AmbientVaultBackdrop />

      {/* Top Navigation */}
      <header className="sticky top-0 z-30 border-b border-[#E3DDD2] bg-[#F6F4EF]/90 backdrop-blur-xl">
        <div className="mx-auto flex max-w-5xl items-center justify-between gap-3 px-4 py-3 sm:px-6">
          <Link href="/" className="flex items-center gap-2.5 hover:opacity-90">
            <BrandMark size={36} variant="full" animated className="shrink-0" />
            <span className="font-display text-lg font-bold tracking-tight text-[#17202A]">
              PQVault
            </span>
          </Link>

          <div className="flex items-center gap-2">
            <a
              href="https://about.pqvault.cash"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 rounded-xl border border-[#D6CFC2] bg-white px-3 py-2 text-xs font-semibold text-[#52606D] transition hover:border-[#1D4E6B]/55 hover:text-[#1D4E6B]"
            >
              About
              <ExternalLink className="h-3 w-3 opacity-70" />
            </a>
            <Link
              href="/"
              className="inline-flex items-center gap-1.5 rounded-xl border border-[#D6CFC2] bg-white px-3.5 py-2 text-xs font-semibold text-[#17202A] shadow-2xs transition hover:border-[#1D4E6B]/55 hover:text-[#1D4E6B]"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              Open Vault App
            </Link>
          </div>
        </div>
      </header>

      <main className="relative z-10 mx-auto w-full max-w-5xl flex-1 space-y-6 px-4 py-8 sm:px-6">
        {/* Page Header + 4-Tab Switcher */}
        <div className="glass-card rounded-2xl p-6 sm:p-7">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <h1 className="font-display text-2xl font-bold tracking-tight text-[#17202A] sm:text-3xl">
                PQVault Documentation
              </h1>
              <p className="mt-2 max-w-2xl text-sm leading-relaxed text-[#52606D]">
                Native Bitcoin Cash (
                <code className="rounded bg-[#F2EFE8] px-1.5 py-0.5 text-[#17202A]">BCH_2026_05</code>
                ) P2SH20 &amp; P2SH32 post-quantum vaults supporting{" "}
                <strong className="text-[#17202A]">SPHINCS+ (SLH-DSA-128s)</strong>,{" "}
                <strong className="text-[#17202A]">Falcon (FN-DSA-512)</strong>,{" "}
                <strong className="text-[#17202A]">LMS-256 / LMS-192</strong>,{" "}
                <strong className="text-[#17202A]">SHRINCS Dual-Path</strong>,{" "}
                <strong className="text-[#1B6B4F]">Classical + PQ Hybrids</strong>, and{" "}
                <strong className="text-[#434C6B]">Custom N-Way Compositions</strong> - all verified
                in a single standard BCH input with full CashTokens support.
              </p>
            </div>

            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => void handleOpenBitauthIde("hybrid")}
                className="inline-flex items-center gap-1.5 rounded-xl border border-[#C5D9E6] bg-[#EBF2F6] px-3.5 py-2 text-xs font-semibold text-[#1D4E6B] transition hover:bg-[#DCE9F1]"
              >
                <ExternalLink className="h-3.5 w-3.5" />
                Bitauth IDE · Hybrid
              </button>
              <button
                type="button"
                onClick={() => void handleOpenBitauthIde("v2-cashtokens")}
                className="inline-flex items-center gap-1.5 rounded-xl border border-[#D6CFC2] bg-white px-3.5 py-2 text-xs font-semibold text-[#334150] transition hover:border-[#B9B0A0] hover:text-[#17202A]"
              >
                <ExternalLink className="h-3.5 w-3.5" />
                Bitauth IDE · Pure SLH-DSA
              </button>
            </div>
          </div>

          <div
            role="tablist"
            aria-label="Documentation sections"
            className="mt-6 grid grid-cols-1 gap-1.5 rounded-xl border border-[#DFD8CB] bg-[#EFECE4] p-1 sm:grid-cols-2 lg:grid-cols-4"
          >
            {(
              [
                { id: "schemes", label: "1. Schemes & Overview", icon: BookOpen },
                { id: "hybrids", label: "2. Hybrids & N-Way", icon: GitBranch },
                { id: "architecture", label: "3. Architecture & Audits", icon: Cpu },
                { id: "opcodes", label: "4. Script & Opcodes", icon: Code2 },
              ] as const
            ).map((t) => {
              const Icon = t.icon;
              const selected = activeTab === t.id;
              return (
                <button
                  key={t.id}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  onClick={() => setActiveTab(t.id)}
                  className={`inline-flex items-center justify-center gap-2 rounded-lg px-3.5 py-2.5 text-sm font-semibold transition ${
                    selected
                      ? "bg-white text-[#1D4E6B] shadow-2xs"
                      : "text-[#52606D] hover:text-[#17202A]"
                  }`}
                >
                  <Icon className="h-4 w-4 shrink-0" />
                  <span>{t.label}</span>
                </button>
              );
            })}
          </div>
        </div>

        {/* ═══════════════════════════════════════════════════════════════════ */}
        {/* TAB 1: SUPPORTED SCHEMES & HIGH-LEVEL OVERVIEW                      */}
        {/* ═══════════════════════════════════════════════════════════════════ */}
        {activeTab === "schemes" && (
          <div className="space-y-6">
            {/* Why Post-Quantum + Two Layers */}
            <section className="glass-card space-y-4 rounded-2xl p-6">
              <h2 className="font-display flex items-center gap-2 text-xl font-bold text-[#17202A]">
                <ShieldCheck className="h-5 w-5 text-[#1B6B4F]" />
                Two Layers of Post-Quantum Protection on Bitcoin Cash
              </h2>
              <p className="text-sm leading-relaxed text-[#334150]">
                Standard Bitcoin Cash addresses rely exclusively on{" "}
                <code className="rounded bg-[#F2EFE8] px-1.5 py-0.5 text-[#17202A]">secp256k1</code>{" "}
                elliptic-curve signatures, which a cryptographically relevant quantum computer
                running Shor&apos;s algorithm could forge once a public key is exposed.{" "}
                <strong className="text-[#17202A]">PQVault</strong> compiles native{" "}
                <code className="rounded bg-[#F2EFE8] px-1.5 py-0.5 text-[#17202A]">BCH_2026_05</code>{" "}
                P2SH20 and P2SH32 contracts covering{" "}
                <strong className="text-[#17202A]">3 independent post-quantum families</strong>{" "}
                (stateless hashes, stateful hashes, and NTRU lattices) - all fitting inside one
                standard 10,000-byte BCH input with zero protocol fork required.
              </p>
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div className="rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-4">
                  <div className="text-sm font-semibold text-[#1B6B4F]">
                    1. At Rest - P2SH20 (Default) &amp; P2SH32 Commitment
                  </div>
                  <p className="mt-1.5 text-sm leading-relaxed text-[#52606D]">
                    Before you spend, funds sit behind a hash of the vault script (
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">
                      OP_HASH160 &lt;20B&gt; OP_EQUAL
                    </code>{" "}
                    for P2SH20 exchange compatibility, or{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">
                      OP_HASH256 &lt;32B&gt; OP_EQUAL
                    </code>{" "}
                    for P2SH32 privacy over convenience). No public key is visible on-chain until
                    you withdraw.
                  </p>
                </div>
                <div className="rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-4">
                  <div className="text-sm font-semibold text-[#1D4E6B]">
                    2. At Spend Time - Native PQ Verification
                  </div>
                  <p className="mt-1.5 text-sm leading-relaxed text-[#52606D]">
                    Every BCH full node directly verifies your SLH-DSA, FN-DSA-512, or LMS
                    signature in Bitcoin Cash Script - protecting funds even while sitting
                    unconfirmed in the mempool against a live quantum adversary.
                  </p>
                </div>
              </div>
            </section>

            {/* Full 9-Profile Comparison Matrix */}
            <section className="glass-card space-y-4 rounded-2xl p-6">
              <div>
                <h2 className="font-display text-xl font-bold text-[#17202A]">
                  All 9 Supported Vault Profiles
                </h2>
                <p className="mt-1 text-sm text-[#52606D]">
                  Every profile secures plain BCH, Fungible CashTokens (up to{" "}
                  <code className="rounded bg-[#F2EFE8] px-1.5 py-0.5 text-[#17202A]">INT64_MAX</code>
                  ), and Immutable / Mutable / Minting NFTs (up to 128-byte commitments) inside one
                  standard P2SH20 or P2SH32 input. At Mainnet launch, Schnorr &amp; SLH-DSA (with
                  Q-Day Escape) is enabled on Mainnet while additional profiles are available on
                  Chipnet first for extended real-world testing.
                </p>
              </div>

              <div className="overflow-x-auto rounded-xl border border-[#E3DDD2] bg-white">
                <table className="w-full min-w-[720px] text-left text-sm">
                  <thead className="border-b border-[#E3DDD2] bg-[#F7F5F0] text-xs font-semibold uppercase tracking-wider text-[#52606D]">
                    <tr>
                      <th className="px-4 py-3">Vault Type</th>
                      <th className="px-4 py-3">Primitives &amp; Security</th>
                      <th className="px-4 py-3">Unlock Size</th>
                      <th className="px-4 py-3">Spends</th>
                      <th className="px-4 py-3">Best For</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#ECE7DD]">
                    {ALL_SCHEMES.map((s) => (
                      <tr key={s.id} className="transition hover:bg-[#FAF8F4]">
                        <td className="px-4 py-3.5 align-top">
                          <div className="inline-flex items-center gap-1.5 font-semibold text-[#17202A]">
                            {s.name}
                            {s.usesLattice && (
                              <span
                                title={LATTICE_SAFETY_WARNING}
                                aria-label={LATTICE_SAFETY_WARNING}
                                className="inline-flex items-center text-[#C47B1B]"
                              >
                                <AlertTriangle className="h-4 w-4 shrink-0" />
                              </span>
                            )}
                          </div>
                          <div className="mt-1 flex flex-wrap items-center gap-1.5">
                            <span
                              title={s.usesLattice ? LATTICE_SAFETY_WARNING : undefined}
                              className={`rounded-full px-2 py-0.5 text-xs font-semibold ${s.badgeStyle}`}
                            >
                              {s.badge}
                            </span>
                            <code className="font-mono text-xs text-[#52606D]">{s.id}</code>
                          </div>
                        </td>
                        <td className="px-4 py-3.5 align-top">
                          <div className="font-medium text-[#17202A]">{s.family}</div>
                          <div className="mt-0.5 text-xs text-[#52606D]">
                            {s.security} · {s.sighash}
                          </div>
                        </td>
                        <td className="px-4 py-3.5 align-top font-mono text-xs">
                          <div className="font-semibold text-[#17202A]">{s.unlockBytes}</div>
                          <div className="mt-0.5 text-[#52606D]">redeem {s.redeemBytes}</div>
                        </td>
                        <td className="px-4 py-3.5 align-top text-xs text-[#334150]">{s.spends}</td>
                        <td className="px-4 py-3.5 align-top text-xs leading-relaxed text-[#52606D]">
                          <div>{s.bestFor}</div>
                          {s.usesLattice && (
                            <div className="mt-1 inline-flex items-start gap-1 text-[11px] font-medium text-[#8F4F0A]">
                              <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0 text-[#C47B1B]" />
                              <span>{LATTICE_SAFETY_SHORT}.</span>
                            </div>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            {/* Cryptographic Families Deep-Dive */}
            <section className="space-y-4">
              <h2 className="font-display text-xl font-bold text-[#17202A]">
                Supported Post-Quantum Signature Families
              </h2>

              <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
                {/* Family 1: SLH-DSA */}
                <div className="glass-card flex flex-col space-y-3 rounded-2xl p-5">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="font-display text-base font-bold text-[#17202A]">
                      SLH-DSA-128s (SPHINCS+)
                    </h3>
                    <span className="rounded-full border border-[#BCE0CF] bg-[#E7F4EE] px-2.5 py-0.5 font-mono text-xs font-semibold text-[#1B6B4F]">
                      FIPS 205
                    </span>
                  </div>
                  <p className="text-sm leading-relaxed text-[#52606D]">
                    Conservative, <strong className="text-[#17202A]">stateless</strong> hash-based
                    signatures whose security reduces solely to SHA-256. Never requires tracking
                    used signature counts - safe across unlimited spends and backups.
                  </p>
                  <div className="mt-auto space-y-1.5 rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-3 font-mono text-xs text-[#334150]">
                    <div>Params: n=16, h=63, d=7, k=14, a=12, w=16</div>
                    <div>Key / Sig: 32 B pubkey · 7,856 B signature</div>
                    <div>
                      Used in: <span className="font-semibold text-[#1B6B4F]">hybrid</span>,{" "}
                      <span className="font-semibold text-[#8A5A2B]">shrincs-dual</span>,{" "}
                      <span className="font-semibold text-[#17202A]">slhdsa-pure</span>, composite
                    </div>
                  </div>
                </div>

                {/* Family 2: FN-DSA-512 */}
                <div className="glass-card flex flex-col space-y-3 rounded-2xl p-5">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="font-display inline-flex items-center gap-1.5 text-base font-bold text-[#17202A]">
                      <span>FN-DSA-512 (Falcon-512)</span>
                      <span
                        title={LATTICE_SAFETY_WARNING}
                        aria-label={LATTICE_SAFETY_WARNING}
                        className="inline-flex items-center text-[#C47B1B]"
                      >
                        <AlertTriangle className="h-4 w-4 shrink-0" />
                      </span>
                    </h3>
                    <span
                      title={LATTICE_SAFETY_WARNING}
                      className="rounded-full border border-[#F3D6A4] bg-[#FEF5E4] px-2.5 py-0.5 font-mono text-xs font-semibold text-[#8F4F0A]"
                    >
                      FIPS 206
                    </span>
                  </div>
                  <p className="text-sm leading-relaxed text-[#52606D]">
                    <strong className="text-[#17202A]">Stateless</strong> NTRU lattice signatures
                    verified natively in CashVM using 8-block parallel SIMD Keccak-f[1600]
                    (SHAKE-256), Toom-4/Toom-3 polynomial verification mod{" "}
                    <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">12,289</code>,
                    and exact L2 norm checking.
                  </p>
                  <div className="flex items-start gap-2 rounded-xl border border-[#F3D6A4] bg-[#FEF5E4] p-3 text-xs leading-relaxed text-[#8F4F0A]">
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#C47B1B]" />
                    <span>{LATTICE_SAFETY_WARNING}</span>
                  </div>
                  <div className="mt-auto space-y-1.5 rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-3 font-mono text-xs text-[#334150]">
                    <div>Params: n=512, q=12,289, β²=34,034,726</div>
                    <div>Key / Unlock: 897 B VK · ~9.5–9.7 KB (0 pad)</div>
                    <div>
                      Used in: <span className="font-semibold text-[#1D4E6B]">fndsa-hybrid</span>,{" "}
                      <span className="font-semibold text-[#1D4E6B]">fndsa-pure</span>, composite
                    </div>
                  </div>
                </div>

                {/* Family 3: LMS */}
                <div className="glass-card flex flex-col space-y-3 rounded-2xl p-5">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="font-display text-base font-bold text-[#17202A]">
                      LMS-256 &amp; LMS-192
                    </h3>
                    <span className="rounded-full border border-[#F3D6A4] bg-[#FEF5E4] px-2.5 py-0.5 font-mono text-xs font-semibold text-[#8F4F0A]">
                      RFC 8554
                    </span>
                  </div>
                  <p className="text-sm leading-relaxed text-[#52606D]">
                    Ultra-compact <strong className="text-[#17202A]">stateful</strong> hash-based
                    signatures (up to <strong className="text-[#17202A]">256-bit PQ</strong>) delivering
                    ~3× smaller spends and fees. Each address holds 32 one-time leaves (
                    <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">H=5</code>);
                    leaf index{" "}
                    <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">q</code> is
                    reconstructed automatically from on-chain history + Backup v3.
                  </p>
                  <div className="mt-auto space-y-1.5 rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-3 font-mono text-xs text-[#334150]">
                    <div>LMS-256: 48 B PK · 2,348 B sig (256-bit)</div>
                    <div>LMS-192: 40 B PK · 1,380 B sig (192-bit)</div>
                    <div>
                      Used in: <span className="font-semibold text-[#8A5A2B]">shrincs-dual</span>,{" "}
                      <span className="font-semibold text-[#8F4F0A]">lms-hybrid/pure</span>, composite
                    </div>
                  </div>
                </div>
              </div>
            </section>

            {/* BCH + CashTokens + Key Custody */}
            <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
              <section className="glass-card space-y-3 rounded-2xl p-6">
                <h2 className="font-display flex items-center gap-2 text-lg font-bold text-[#17202A]">
                  <Layers className="h-5 w-5 text-[#8A5A2B]" />
                  Full BCH &amp; CashTokens Support
                </h2>
                <ul className="space-y-2.5 text-sm leading-relaxed text-[#334150]">
                  <li>
                    <strong className="text-[#17202A]">Plain BCH &amp; Low Fees:</strong> Withdraw down
                    to dust (546 sat P2PKH / 576 sat P2SH32). At ~1.1 sat/B, a ~3 KB SHRINCS/LMS
                    spend costs ~3,300 sat (~$0.015), and a ~9.7 KB SPHINCS+ or Falcon spend costs
                    ~11,500 sat (~$0.05).
                  </li>
                  <li>
                    <strong className="text-[#17202A]">Fungible Tokens &amp; NFTs:</strong> Secures FTs
                    up to{" "}
                    <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">INT64_MAX</code>{" "}
                    and Immutable, Mutable, or Minting NFTs (up to 128-byte commitments) with
                    automatic BCMR metadata lookup.
                  </li>
                  <li>
                    <strong className="text-[#17202A]">Fee Sponsorship:</strong> Spend minimal-satoshi
                    token UTXOs (800–1,092 sat) by pairing them with a plain BCH UTXO or letting
                    your connected BCH wallet cover just the miner fee input.
                  </li>
                </ul>
              </section>

              <section className="glass-card space-y-3 rounded-2xl p-6">
                <h2 className="font-display flex items-center gap-2 text-lg font-bold text-[#17202A]">
                  <Lock className="h-5 w-5 text-[#1D4E6B]" />
                  Non-Custodial, RAM-Only Custody
                </h2>
                <ul className="space-y-2.5 text-sm leading-relaxed text-[#334150]">
                  <li>
                    <strong className="text-[#17202A]">Wallet + Passphrase (2-Factor):</strong> Connect
                    Cashonize or WalletConnect v2 to sign an off-chain anchor message (your wallet
                    seed never leaves your device) stretched with your Quantum Passphrase via{" "}
                    <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">
                      crypto.subtle PBKDF2-SHA512 (310k)
                    </code>
                    . Also lists your BCH &amp; CashTokens for 1-click deposits and fee cover.
                  </li>
                  <li>
                    <strong className="text-[#17202A]">Standalone PQ Seed:</strong> Generate an
                    independent 12-word BIP-39 seed via{" "}
                    <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">
                      @bitauth/libauth
                    </code>{" "}
                    with zero elliptic-curve wallet dependency.
                  </li>
                  <li>
                    <strong className="text-[#17202A]">Zero Key Storage:</strong> Seeds, passphrases,
                    and private keys are never stored in browser storage or on any server - signing
                    keys stay inside an isolated Web Worker in volatile RAM and zero-wipe on lock,
                    auto-lock, sign-out, network switch, or tab close. Only non-secret public watch
                    addresses, activity, LMS counters, and UI preferences are cached locally until
                    Sign Out.
                  </li>
                </ul>
              </section>
            </div>

            {/* Live Mainnet Proofs */}
            <section className="glass-card space-y-4 rounded-2xl border-[#BCE0CF] p-6">
              <div className="text-xs font-semibold uppercase tracking-wider text-[#1B6B4F]">
                Verified on Bitcoin Cash Mainnet
              </div>
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <div className="flex flex-col justify-between gap-3 rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-4">
                  <div>
                    <div className="text-sm font-semibold text-[#17202A]">
                      Schnorr &amp; SLH-DSA (<code className="text-[#1B6B4F]">hybrid</code> ·{" "}
                      <code className="text-[#17202A]">Universal Hybrid + Q-Day Escape</code>)
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-[#52606D]">
                      Canonical Universal Hybrid + Escape spends (
                      {HYBRID_ESCAPE_REDEEM_BYTES} B router, {HYBRID_PREFIX_BYTES} B universal
                      hybrid_prefix, {HYBRID_ESCAPE_HYBRID_SCRIPTSIG_BYTES.toLocaleString()} B hybrid /{" "}
                      {HYBRID_ESCAPE_SCRIPTSIG_BYTES.toLocaleString()} B multi-UTXO escape,{" "}
                      {HYBRID_ESCAPE_BUILDER_BYTES} B{" "}
                      <code className="text-[#17202A]">escape_builder</code>).
                    </p>
                    <div className="mt-2 space-y-1 break-all font-mono text-xs text-[#52606D]">
                      <div>Hybrid: {HYBRID_BRANCH_MAINNET_TXID}</div>
                      <div>Escape: {HYBRID_ESCAPE_MAINNET_TXID}</div>
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <a
                      href={explorerTxUrl("mainnet", HYBRID_BRANCH_MAINNET_TXID, mainnetExplorerId)}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex w-fit items-center gap-1.5 rounded-lg border border-[#BCE0CF] bg-[#E7F4EE] px-3 py-1.5 text-xs font-semibold text-[#1B6B4F] transition hover:bg-[#D8ECE3]"
                    >
                      Hybrid TX <ExternalLink className="h-3.5 w-3.5" />
                    </a>
                    <a
                      href={explorerTxUrl("mainnet", HYBRID_ESCAPE_MAINNET_TXID, mainnetExplorerId)}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex w-fit items-center gap-1.5 rounded-lg border border-[#F3D6A4] bg-[#FEF5E4] px-3 py-1.5 text-xs font-semibold text-[#8F4F0A] transition hover:bg-[#FDEBC7]"
                    >
                      Escape TX <ExternalLink className="h-3.5 w-3.5" />
                    </a>
                    <a
                      href="https://github.com/A60AB5450353F40E/pqcash"
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex w-fit items-center gap-1.5 rounded-lg border border-[#D6CFC2] bg-white px-3 py-1.5 text-xs font-semibold text-[#17202A] transition hover:border-[#1D4E6B]/55 hover:text-[#1D4E6B]"
                    >
                      pqcash Spec <ExternalLink className="h-3.5 w-3.5" />
                    </a>
                    <a
                      href="https://bitcoincashresearch.org/t/universal-hybrid-post-quantum-wrapper-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745/2"
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex w-fit items-center gap-1.5 rounded-lg border border-[#D6CFC2] bg-white px-3 py-1.5 text-xs font-semibold text-[#17202A] transition hover:border-[#1D4E6B]/55 hover:text-[#1D4E6B]"
                    >
                      BCH Research <ExternalLink className="h-3.5 w-3.5" />
                    </a>
                  </div>
                </div>

                <div className="flex flex-col justify-between gap-3 rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-4">
                  <div>
                    <div className="text-sm font-semibold text-[#17202A]">
                      Pure SLH-DSA (<code className="text-[#434C6B]">slhdsa-pure</code>)
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-[#52606D]">
                      Confirmed pure-script SLH-DSA-128s CashTokens spend (Mutable NFT mutation +
                      64-bit FT transfer, 1,412 B redeem, 0 SigChecks).
                    </p>
                    <div className="mt-2 break-all font-mono text-xs text-[#52606D]">
                      {MAINNET_PROOFS.v2CashTokens.spendTxid}
                    </div>
                  </div>
                  <a
                    href={explorerTxUrl("mainnet", MAINNET_PROOFS.v2CashTokens.spendTxid, mainnetExplorerId)}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex w-fit items-center gap-1.5 rounded-lg border border-[#D6CFC2] bg-white px-3 py-1.5 text-xs font-semibold text-[#17202A] transition hover:border-[#1D4E6B]/50 hover:text-[#1D4E6B]"
                  >
                    View TX <ExternalLink className="h-3.5 w-3.5" />
                  </a>
                </div>
              </div>
            </section>
          </div>
        )}

        {/* ═══════════════════════════════════════════════════════════════════ */}
        {/* TAB 2: HYBRIDS, DUAL-PATH (SHRINCS) & N-WAY COMPOSITION             */}
        {/* ═══════════════════════════════════════════════════════════════════ */}
        {activeTab === "hybrids" && (
          <div className="space-y-6">
            {/* Why Hybrids */}
            <section className="glass-card space-y-4 rounded-2xl p-6">
              <h2 className="font-display flex items-center gap-2 text-xl font-bold text-[#17202A]">
                <ShieldCheck className="h-5 w-5 text-[#1B6B4F]" />
                Why Hybrids? Classical + Post-Quantum Defense-in-Depth
              </h2>
              <p className="text-sm leading-relaxed text-[#334150]">
                A <strong className="text-[#17202A]">hybrid vault</strong> enforces an on-chain{" "}
                <strong className="text-[#17202A]">logical AND</strong> between a battle-tested
                Bitcoin Cash{" "}
                <code className="rounded bg-[#F2EFE8] px-1.5 py-0.5 text-[#17202A]">secp256k1</code>{" "}
                Schnorr signature and a post-quantum signature (SLH-DSA, FN-DSA-512, or LMS). An
                attacker must break <em>both</em> primitives simultaneously:
              </p>
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div className="rounded-xl border border-[#BCE0CF] bg-[#E7F4EE]/75 p-4">
                  <div className="text-sm font-semibold text-[#1B6B4F]">
                    If a quantum computer breaks secp256k1…
                  </div>
                  <p className="mt-1.5 text-sm leading-relaxed text-[#334150]">
                    The attacker can forge the Schnorr leg, but cannot spend without also forging
                    the post-quantum signature over the exact same transaction sighash.
                  </p>
                </div>
                <div className="rounded-xl border border-[#CDD3E4] bg-[#EEF0F6]/80 p-4">
                  <div className="text-sm font-semibold text-[#434C6B]">
                    If a novel cryptanalytic flaw ever weakens a PQ scheme…
                  </div>
                  <p className="mt-1.5 text-sm leading-relaxed text-[#334150]">
                    Standard Bitcoin Cash Schnorr (
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">OP_CHECKSIG</code>)
                    still protects your funds with the same battle-hardened security as every
                    standard BCH wallet.
                  </p>
                </div>
              </div>
            </section>

            {/* How CS+CDS Hybrid Binding Works */}
            <section className="glass-card space-y-4 rounded-2xl p-6">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="font-display text-xl font-bold text-[#17202A]">
                  Provably PQ-Sound CS+CDS Binding &amp; Multi-UTXO Escape (Universal Hybrid)
                </h2>
                <span className="rounded-full border border-[#BCE0CF] bg-[#E7F4EE] px-3 py-0.5 font-mono text-xs font-semibold text-[#1B6B4F]">
                  CHIP-2026-06
                </span>
              </div>
              <p className="text-sm leading-relaxed text-[#334150]">
                Pure PQ contracts must serialize every input and output inside Script (~230 B of
                introspection loops) to reconstruct the BIP-143 sighash. Hybrid vaults replace that
                entire loop with a 2-opcode cryptographic bridge -{" "}
                <code className="rounded bg-[#F2EFE8] px-1.5 py-0.5 text-[#17202A]">
                  OP_CHECKSIGVERIFY
                </code>{" "}
                +{" "}
                <code className="rounded bg-[#F2EFE8] px-1.5 py-0.5 text-[#17202A]">
                  OP_CHECKDATASIGVERIFY
                </code>{" "}
                - using the exact same 64-byte Schnorr signature:
              </p>

              <pre className="overflow-x-auto rounded-xl border border-[#2C3A4E] bg-[#1E293B] p-4 font-mono text-xs leading-relaxed text-[#E2E8F0]">
{`// Branch <1> Hybrid stack: [compound_sig, mid32, compound_pk, main_cds_body, (filler?), <1>]  (${HYBRID_ESCAPE_HYBRID_SCRIPTSIG_BYTES.toLocaleString()} B SLH-DSA)
// Branch <0> Escape stack: [esc_sig, esc_msg_hash, esc_pk, esc_cds_body, escape_builder(118B), (filler?), <0>]  (${HYBRID_ESCAPE_SCRIPTSIG_BYTES.toLocaleString()} B, 0 SigChecks)
[0] <0xaa20> OP_ACTIVEBYTECODE OP_HASH256 <0x87> OP_CAT OP_CAT
    OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY        // 12 B: pin P2SH32 locking bytecode (DSProofs)
[1] OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF                 // 305-317 B: strict {0,1} Universal Router
      (<0> <${HYBRID_ESCAPE_FILLER_BYTES}> OP_NUM2BIN OP_EQUALVERIFY)        //   6 B filler check (SLH-DSA only; omitted for LMS/FN-DSA)
      OP_DUP OP_SHA256 <main_cds_hash> OP_EQUALVERIFY <'HYB-CDS'> OP_DEFINE
      OP_DUP OP_HASH256 <compound_pk_hash> OP_EQUALVERIFY
      <pq_tag_1b>                                       //   0x08=SLH, 0x09=LMS256, 0x0a=LMS192, 0x0b=FN-DSA
      // hybrid_prefix (${HYBRID_PREFIX_BYTES} B): scheme-agnostic CS+CDS + strict NULLFAIL
      <'HYB-CDS'> OP_INVOKE
    OP_ELSE
      (<0> <${HYBRID_ESCAPE_FILLER_BYTES}> OP_NUM2BIN OP_EQUALVERIFY)        //   6 B filler check (SLH-DSA only)
      OP_DUP OP_SHA256 <esc_builder_hash> OP_EQUALVERIFY
      <'ESC-BLD'> OP_TUCK OP_DEFINE OP_INVOKE           //   escape_builder (${HYBRID_ESCAPE_BUILDER_BYTES} B, HYB-MIG\\x02) -> hyb_mig_digest
      <3> OP_PICK OP_EQUALVERIFY                        //   enforce computed_digest == esc_msg_hash
      OP_DUP OP_SHA256 <esc_cds_hash> OP_EQUALVERIFY <'ESC-CDS'> OP_DEFINE
      OP_DUP OP_HASH256 <esc_pk_hash> OP_EQUALVERIFY    //   hides esc_pk at rest & all normal spends!
      <'ESC-CDS'> OP_INVOKE
    OP_ENDIF
// escape_builder SHA256 = ${HYBRID_ESCAPE_BUILDER_SHA256.slice(0, 16)}...${HYBRID_ESCAPE_BUILDER_SHA256.slice(-8)}`}
              </pre>

              <div className="rounded-xl border border-[#BCE0CF] bg-[#F7F5F0] p-4 text-sm leading-relaxed text-[#334150]">
                <strong className="text-[#1B6B4F]">Why a quantum adversary cannot bypass it:</strong>{" "}
                BCH Schnorr signs{" "}
                <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">H(R || P || msg)</code>
                . Even if a quantum attacker extracts{" "}
                <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">secp_sk</code> via
                Shor&apos;s algorithm, the verifier forces the same{" "}
                <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">(R, s)</code> to
                satisfy{" "}
                <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">
                  s·G = R + H(R || P || tx_sighash)·P
                </code>{" "}
                AND{" "}
                <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">
                  s·G = R + H(R || P || SHA256(mid32))·P
                </code>{" "}
                simultaneously. Subtracting the two equations yields{" "}
                <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">
                  H(R || P || tx_sighash) ≡ H(R || P || M) (mod n)
                </code>{" "}
                - impossible to forge for a different transaction without breaking SHA-256
                collision resistance.
              </div>
            </section>

            {/* SHRINCS Dual-Path */}
            <section className="glass-card space-y-4 rounded-2xl p-6">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="font-display flex items-center gap-2 text-xl font-bold text-[#17202A]">
                  <Zap className="h-5 w-5 text-[#8A5A2B]" />
                  SHRINCS Dual-Path: Fast 256-Bit LMS + MAST SLH-DSA Fallback
                </h2>
                <span className="rounded-full border border-[#E7D3B3] bg-[#FBF3E7] px-3 py-0.5 font-mono text-xs font-semibold text-[#8A5A2B]">
                  Pattern 3A MAST
                </span>
              </div>
              <p className="text-sm leading-relaxed text-[#334150]">
                Stateful LMS gives ~3× smaller spends and 256-bit security, while stateless SLH-DSA
                never runs out of one-time leaves.{" "}
                <strong className="text-[#17202A]">SHRINCS Dual-Path</strong> combines both inside a
                single P2SH32 address using{" "}
                <code className="rounded bg-[#F2EFE8] px-1.5 py-0.5 text-[#17202A]">
                  OP_IF / OP_ELSE
                </code>{" "}
                and lazy-loaded MAST bytecode:
              </p>

              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <div className="space-y-2 rounded-xl border border-[#BCE0CF] bg-[#F7F5F0] p-4">
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-bold text-[#1B6B4F]">
                      Fast Path (<code className="font-mono">OP_IF</code> · Flag = 1)
                    </span>
                    <span className="font-mono text-xs font-semibold text-[#17202A]">~3.0 KB unlock</span>
                  </div>
                  <p className="text-sm leading-relaxed text-[#52606D]">
                    Verifies <strong className="text-[#17202A]">secp256k1 Schnorr</strong> (CS+CDS) +{" "}
                    <strong className="text-[#17202A]">RFC 8554 LMS-256 (H=5)</strong>. Uses 1 of 32
                    one-time leaves per spend; leaf index{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">q</code> is
                    tracked automatically from on-chain spends and embedded in Backup v3.
                  </p>
                </div>

                <div className="space-y-2 rounded-xl border border-[#CDD3E4] bg-[#F7F5F0] p-4">
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-bold text-[#434C6B]">
                      Fallback Path (<code className="font-mono">OP_ELSE</code> · Flag = 0)
                    </span>
                    <span className="font-mono text-xs font-semibold text-[#17202A]">~9.7 KB unlock</span>
                  </div>
                  <p className="text-sm leading-relaxed text-[#52606D]">
                    Only commits the 32-byte{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">SHA256</code> of
                    the canonical {HYBRID_VERIFIER_BODY_BYTES}-byte{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">
                      verifier_body
                    </code>{" "}
                    (56 B universal hybrid_prefix + 613 B slhdsa_cds_body + OP_VERIFY). If all 32 LMS leaves are ever spent (or restored without state),
                    the spender pushes the body, proves its hash, defines &amp; invokes{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">
                      &lt;0x534c48&gt; OP_INVOKE
                    </code>{" "}
                    (3-byte <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">&apos;SLH&apos;</code>{" "}
                    ID, disjoint from internal 4-byte{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">0x534c4800..11</code>),
                    and spends with stateless SLH-DSA-128s.
                  </p>
                </div>
              </div>
            </section>

            {/* Custom N-Way Composition */}
            <section className="glass-card space-y-4 rounded-2xl p-6">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="font-display flex items-center gap-2 text-xl font-bold text-[#17202A]">
                  <Layers className="h-5 w-5 text-[#1D4E6B]" />
                  Custom N-Way Composition (2 to 8 Keys in One Input)
                </h2>
                <span className="rounded-full border border-[#DFD8CB] bg-[#F2EFE8] px-3 py-0.5 font-mono text-xs font-semibold text-[#334150]">
                  ≤ 10,000 B Single-Input
                </span>
              </div>
              <p className="text-sm leading-relaxed text-[#334150]">
                PQVault&apos;s universal compiler (
                <code className="rounded bg-[#F2EFE8] px-1.5 py-0.5 text-[#17202A]">
                  compileUniversalVault
                </code>
                ) composes arbitrary <strong className="text-[#17202A]">2-to-8 key AND-policies</strong>{" "}
                from any combination of{" "}
                <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">secp256k1</code>,{" "}
                <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">LMS-256</code>,{" "}
                <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">LMS-192</code>,{" "}
                <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">SLH-DSA-128s</code>,
                and{" "}
                <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">FN-DSA-512</code>{" "}
                - including external cosigner public keys - as long as the combined unlocking script
                fits within Bitcoin Cash&apos;s 10,000-byte standard input limit.
              </p>

              {/* How Composition Works */}
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-4">
                  <div className="text-sm font-semibold text-[#17202A]">1. Isolated Function IDs</div>
                  <p className="mt-1 text-xs leading-relaxed text-[#52606D]">
                    Every cryptographic engine uses a disjoint{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">OP_DEFINE</code>{" "}
                    namespace (
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">0x534c48..</code>{" "}
                    SLH-DSA <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">&apos;SLH&apos;</code>,{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">0x5051..</code>{" "}
                    BIP-143/LMS helpers,{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">0x5052..</code>{" "}
                    LMS-256,{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">0x5053..</code>{" "}
                    LMS-192,{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">0x20..0x29</code>{" "}
                    FN-DSA-512) so any legs compose with zero symbol collisions.
                  </p>
                </div>
                <div className="rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-4">
                  <div className="text-sm font-semibold text-[#17202A]">2. Shared Sighash Bridge</div>
                  <p className="mt-1 text-xs leading-relaxed text-[#52606D]">
                    The sighash digest{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">M</code> is
                    computed <em>once</em> and duplicated across every leg. If any{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">secp256k1</code>{" "}
                    leg is present, the compiler uses lean CS+CDS; if zero secp256k1 legs exist, it
                    emits full inline BIP-143 CashTokens (
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">0x61</code>).
                  </p>
                </div>
                <div className="rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-4">
                  <div className="text-sm font-semibold text-[#17202A]">3. Shared Subroutines</div>
                  <p className="mt-1 text-xs leading-relaxed text-[#52606D]">
                    Adding a 2nd or 5th LMS leg reuses the already-defined LMS verifier subroutine -
                    each extra leg only adds its pubkey commitment (~50–60 B) and witness bytes.
                  </p>
                </div>
              </div>

              {/* Proven N-Way Recipes Table */}
              <div className="overflow-x-auto rounded-xl border border-[#E3DDD2] bg-white">
                <table className="w-full min-w-[640px] text-left text-sm">
                  <thead className="border-b border-[#E3DDD2] bg-[#F7F5F0] text-xs font-semibold uppercase tracking-wider text-[#52606D]">
                    <tr>
                      <th className="px-4 py-3">Proven N-Way Recipe</th>
                      <th className="px-4 py-3">Security &amp; Sighash</th>
                      <th className="px-4 py-3">Est. Unlock</th>
                      <th className="px-4 py-3">Use Case</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#ECE7DD]">
                    {COMPOSITE_RECIPES.map((r) => (
                      <tr key={r.label} className="transition hover:bg-[#FAF8F4]">
                        <td className="px-4 py-3 align-top">
                          <div className="inline-flex items-center gap-1.5 font-semibold text-[#17202A]">
                            {r.label}
                            {r.usesLattice && (
                              <span
                                title={LATTICE_SAFETY_WARNING}
                                aria-label={LATTICE_SAFETY_WARNING}
                                className="inline-flex items-center text-[#C47B1B]"
                              >
                                <AlertTriangle className="h-4 w-4 shrink-0" />
                              </span>
                            )}
                          </div>
                          <div className="mt-0.5 font-mono text-xs text-[#52606D]">{r.legs}</div>
                        </td>
                        <td className="px-4 py-3 align-top text-xs">
                          <div className="font-medium text-[#17202A]">{r.policy}</div>
                          <div className="mt-0.5 text-[#52606D]">{r.sighash}</div>
                        </td>
                        <td className="px-4 py-3 align-top font-mono text-xs font-semibold text-[#1B6B4F]">
                          {r.approxUnlock}
                        </td>
                        <td className="px-4 py-3 align-top text-xs leading-relaxed text-[#52606D]">
                          {r.useCase}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {/* Phase 2 Multi-Input Note */}
              <div className="rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-4 text-sm leading-relaxed text-[#52606D]">
                <strong className="text-[#17202A]">Beyond 10 KB - Multi-Input Roadmap:</strong>{" "}
                Cross-family combinations whose witnesses exceed 10,000 B (such as{" "}
                <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">
                  SLH-DSA + FN-DSA-512
                </code>{" "}
                AND-hybrids,{" "}
                <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">FN-DSA-1024</code>, or{" "}
                <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">ML-DSA-44</code>) can
                be split across co-spent CashVM sidecar inputs using covenant auth-batons. That
                multi-input design is documented in{" "}
                <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">
                  docs/research/MULTI_INPUT_COMPOSITION.md
                </code>{" "}
                for Phase 2.
              </div>
            </section>
          </div>
        )}

        {/* ═══════════════════════════════════════════════════════════════════ */}
        {/* TAB 3: ARCHITECTURE, VERIFICATION & SECURITY                        */}
        {/* ═══════════════════════════════════════════════════════════════════ */}
        {activeTab === "architecture" && (
          <div className="space-y-6">
            {/* Formal Verification & Differential Audits */}
            <section className="glass-card space-y-4 rounded-2xl border-[#BCE0CF] p-6">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="font-display flex items-center gap-2 text-xl font-bold text-[#17202A]">
                  <CheckCircle2 className="h-5 w-5 text-[#1B6B4F]" />
                  1. Formal Verification &amp; BCHN Master Differential Audits
                </h2>
                <span className="rounded-full border border-[#BCE0CF] bg-[#E7F4EE] px-3 py-0.5 font-mono text-xs font-semibold text-[#1B6B4F]">
                  Z3 + Lean 4 + BCHN C++
                </span>
              </div>
              <p className="text-sm leading-relaxed text-[#334150]">
                PQVault&apos;s compiled CashVM bytecodes are verified by three independent layers -
                symbolic SMT equivalence proofs, a zero-axiom interactive theorem prover kernel, and
                differential execution against Bitcoin Cash Node&apos;s C++ consensus engine:
              </p>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="space-y-1.5 rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-4">
                  <div className="text-sm font-semibold text-[#1B6B4F]">
                    Z3 SMT Equivalence Proofs (<code className="font-mono">UNSAT</code>)
                  </div>
                  <p className="text-xs leading-relaxed text-[#52606D]">
                    Symbolic CashVM interpreter validated against{" "}
                    <strong className="text-[#17202A]">38,347 / 38,347</strong> official BCHN{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">bch_2026_*</code>{" "}
                    VMB &amp; BigInt test vectors, proving exact equivalence (
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">UNSAT</code> =
                    zero counterexamples across all possible byte inputs) across{" "}
                    <strong className="text-[#17202A]">20 / 20 checks</strong> for{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">hybrid</code>{" "}
                    (P2SH20 &amp; P2SH32 Universal Hybrid +{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">
                      HYB-MIG\x02
                    </code>{" "}
                    0-SigCheck Q-Day Escape: 6/6 UNSAT theorems + 14/14 SAT mutations) plus{" "}
                    <strong className="text-[#17202A]">36 / 36 checks</strong> (21 UNSAT + 15 SAT)
                    across{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">FN-DSA-512</code>,{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">LMS-256/192</code>,{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">SHRINCS MAST</code>,{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">
                      Hybrid Escape
                    </code>
                    , and N-Way composites.
                  </p>
                </div>

                <div className="space-y-1.5 rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-4">
                  <div className="text-sm font-semibold text-[#434C6B]">
                    Lean 4 Kernel + BCHN C++ Differential Oracle
                  </div>
                  <p className="text-xs leading-relaxed text-[#52606D]">
                    Pure <strong className="text-[#17202A]">Lean 4.36.0</strong> formalization (
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">Init</code> only,{" "}
                    <strong className="text-[#17202A]">20 / 20 Lake jobs</strong>,{" "}
                    <strong className="text-[#17202A]">143 theorems</strong> incl. P2SH20/P2SH32
                    self-pinning disjointness, canonical router branch guard, 0-SigCheck Q-Day
                    Escape oracle independence, and{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">
                      HYB-MIG\x02
                    </code>{" "}
                    injectivity &amp; domain separation; 0{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">sorry</code>, 0
                    custom axioms) paired with{" "}
                    <strong className="text-[#17202A]">9 / 9 suites, 212 / 212</strong> live BCHN
                    C++20 vs{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">
                      @bitauth/libauth
                    </code>{" "}
                    differential vectors across P2SH20 &amp; P2SH32 - covering NIST FIPS 205 ACVP
                    KATs, strict NULLFAIL, non-canonical router flags, CashTokens, and sighash
                    matrices.
                  </p>
                </div>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-xs">
                <span className="text-[#52606D]">
                  Want to re-verify every Z3, Lean 4, and BCHN C++ check on your own machine?
                </span>
                <Link
                  href="/docs/formal-verification"
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[#BCE0CF] bg-[#E7F4EE] px-3 py-1.5 font-semibold text-[#1B6B4F] transition hover:bg-[#D8ECE3]"
                >
                  <ShieldCheck className="h-3.5 w-3.5" />
                  Formally Verified - Local Reproduction Guide
                </Link>
              </div>
            </section>
            <section className="glass-card space-y-4 rounded-2xl p-6">
              <h2 className="font-display text-lg font-bold text-[#17202A]">
                2. May 2026 (<code className="font-mono">BCH_2026_05</code>) VM Density Budgets
              </h2>
              <p className="text-sm leading-relaxed text-[#334150]">
                Under BCH May 2026 standard relay rules, every input&apos;s execution budget scales
                linearly with{" "}
                <code className="rounded bg-[#F2EFE8] px-1.5 py-0.5 text-[#17202A]">
                  densityControlLength = 41 + scriptSig.length
                </code>{" "}
                (up to 10,000 B standard{" "}
                <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">scriptSig</code>{" "}
                cap):
              </p>
              <pre className="overflow-x-auto rounded-xl border border-[#2C3A4E] bg-[#1E293B] p-4 font-mono text-xs leading-relaxed text-[#E2E8F0]">
{`stdMaxHashIters = floor((41 + scriptSig.length) / 2)   // consensus: 7x higher
stdMaxOpCost    = (41 + scriptSig.length) * 800        // 8,032,800 @ 10,000 B

hybrid        : ${HYBRID_ESCAPE_HYBRID_SCRIPTSIG_BYTES.toLocaleString()} B hybrid | ${HYBRID_ESCAPE_SCRIPTSIG_BYTES.toLocaleString()} B Q-Day escape (${HYBRID_ESCAPE_REDEEM_BYTES} B router on 100', ${HYBRID_ESCAPE_FILLER_BYTES} B filler) -> 4,903 max hashIters
hybrid-escape : 305-317 B Universal Router (e.g. Fast LMS + SPHINCS+ Escape: ~3.3 KB fast / 9,785 B escape)
shrincs-dual  : ~3.1 KB fast LMS-256  |  ~9.75 KB Pattern 3A MAST SLH-DSA fallback
fndsa-512     : ~9.5 KB hybrid / ~9.7 KB pure (0 pad) -> ~6.63-6.66M opCost (~82% of budget)
lms-m32-h5    : ~2.9 KB hybrid / ~3.1 KB pure         -> 256-bit PQ, ~1,100 hashIters
slhdsa-pure   : 9,274 B unlock (1,412 B redeem)       -> 4,657 max hashIters (~96.7% 1st-try, addrnd retry)`}
              </pre>
            </section>

            {/* Inline BIP-143 CashTokens Sighash & Edge Cases */}
            <section className="glass-card space-y-4 rounded-2xl p-6">
              <h2 className="font-display text-lg font-bold text-[#17202A]">
                3. Inline BIP-143 CashTokens Sighash (<code className="font-mono">0x61</code>) &amp;
                Edge-Case Hardening
              </h2>
              <p className="text-sm leading-relaxed text-[#334150]">
                Used automatically by every Pure PQ vault (
                <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">slhdsa-pure</code>,{" "}
                <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">lms-pure</code>,{" "}
                <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">fndsa-pure</code>
                , and zero-secp256k1 N-Way compositions):
              </p>
              <pre className="overflow-x-auto rounded-xl border border-[#2C3A4E] bg-[#1E293B] p-4 font-mono text-xs leading-relaxed text-[#E2E8F0]">
{`M = HASH256(
  LE4(nVersion) || hashPrevouts || hashUtxos || hashSequence ||
  outpoint (txid || LE4(vout)) ||
  inputTokenPrefix || CompactSize(len(activeBytecode)) || activeBytecode ||
  LE8(utxoValue) || LE4(nSequence) || hashOutputs || LE4(nLockTime) || 0x61000000
)`}
              </pre>
              <ul className="space-y-2 text-sm leading-relaxed text-[#334150]">
                <li>
                  <strong className="text-[#17202A]">Top-level OP_ACTIVEBYTECODE:</strong> Always
                  evaluated outside{" "}
                  <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">OP_INVOKE</code>{" "}
                  so it returns the outer redeemScript rather than a subroutine body.
                </li>
                <li>
                  <strong className="text-[#17202A]">64-bit CompactSize &amp; INT64_MAX:</strong>{" "}
                  Handles all 4 CompactSize tiers safely up to CashTokens&apos; consensus maximum{" "}
                  <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">
                    2^63 - 1 = 9,223,372,036,854,775,807
                  </code>
                  .
                </li>
                <li>
                  <strong className="text-[#17202A]">0x30 vs 0x10 Anti-Malleability:</strong> BCH
                  introspection returns identical fields for pure FT (
                  <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">0x10</code>) and
                  FT + empty-commitment immutable NFT (
                  <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">0x30</code>).
                  PQVault&apos;s spend builder automatically splits ambiguous outgoing{" "}
                  <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">0x30</code>{" "}
                  transfers into separate unambiguous FT and NFT outputs.
                </li>
              </ul>
            </section>

            {/* Key Derivation, Backup v3, LMS Safety & Fulcrum Quorum */}
            <section className="glass-card space-y-4 rounded-2xl p-6">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="font-display text-lg font-bold text-[#17202A]">
                  4. Hardened-Only <code className="font-mono">@bitauth/libauth</code> HD Derivation (
                  <code className="font-mono">m/{PQ_HD_PURPOSE}&apos;/...</code>), Backup v3 &amp; Fulcrum Quorum
                </h2>
                <span className="rounded-full border border-[#C5D9E6] bg-[#EBF2F6] px-2.5 py-0.5 font-mono text-xs font-semibold text-[#1D4E6B]">
                  0x5051 = &quot;PQ&quot;
                </span>
              </div>
              <p className="text-sm leading-relaxed text-[#334150]">
                Non-hardened BIP-32 child derivation relies on{" "}
                <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">xpub</code>{" "}
                elliptic-curve point addition and collapses completely against a quantum computer.
                All PQVault profiles use{" "}
                <strong className="text-[#17202A]">
                  strictly hardened-only BIP-32 via{" "}
                  <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">
                    @bitauth/libauth
                  </code>
                </strong>{" "}
                (<code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">
                  deriveHdPrivateNodeFromSeed
                </code>{" "}
                +{" "}
                <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">deriveHdPath</code>
                ) rooted at unique purpose{" "}
                <code className="rounded bg-[#F2EFE8] px-1.5 py-0.5 text-[#17202A]">
                  {PQ_HD_PURPOSE}&apos;
                </code>{" "}
                (<code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">0x5051</code> =
                ASCII <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">&quot;PQ&quot;</code>
                ), with <strong className="text-[#17202A]">Pure PQ schemes preceding Hybrids</strong>{" "}
                and isolated hardened per-leg leaves:
              </p>
              <pre className="overflow-x-auto rounded-xl border border-[#2C3A4E] bg-[#1E293B] p-4 font-mono text-xs leading-relaxed text-[#E2E8F0]">
{`// Path hierarchy (100% hardened - ZERO non-hardened xpub derivation):
m / ${PQ_HD_PURPOSE}' / coin_type' / account' / scheme' / change' / index' / leg'
//   coin_type' : 145' (BCH Mainnet) | 1' (BCH Chipnet, SLIP-0044)
//   scheme'    : 0'..99'    Pure PQ Single-Key  (0'=SLH-DSA, 1'=FN-DSA-512, 2'=LMS-256, 3'=LMS-192)
//                100'..199' Hybrid + Q-Day Escape (100'=LAUNCH DEFAULT: (secp AND SLH-DSA) OR SLH-DSA)
//                200'..299' Dual-Path / MAST    (200'=Pure Dual LMS/SLH, 201'=shrincs-dual legacy)
//                0x40000000 | hash30(policy)    Policy-hashed custom escape (or(and(secp256k1,PQ_1),PQ_2)) & N-way (and(...))
//   change'    : 0' (receive / vault) | 1' (change) - SHARED by P2SH32 and sole-owner Legacy P2SH20!
//   leg'       : 0'=secp256k1, 1'=primary PQ, 2'=hidden Q-Day escape PQ (committed ONLY via HASH256(esc_pk)!)

// Standard @bitauth/libauth BIP-32 Hardened Derivation:
bip39Seed64  = deriveSeedFromBip39Mnemonic(mnemonic, { passphrase })                          // Mode A (Standalone PQ Seed)
walletSeed64 = PBKDF2-SHA512(NFKD(pass), "BCH-PQVAULT-WALLET-HD-PBKDF2-v1" || anchor32, 310k) // Mode B (Wallet + Passphrase 2FA)
masterNode   = deriveHdPrivateNodeFromSeed(rootSeed64)
legNode      = deriveHdPath(masterNode, "m/${PQ_HD_PURPOSE}'/145'/0'/100'/0'/0'/0'")
// Leaf extraction: secp256k1 -> legNode.privateKey (32B); PQ schemes -> legNode.privateKey || legNode.chainCode[0..16] (48B)`}
              </pre>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="space-y-1.5 rounded-xl border border-[#BCE0CF] bg-[#E7F4EE]/55 p-4 text-xs leading-relaxed text-[#334150]">
                  <div className="font-semibold text-[#1B6B4F]">
                    Why Scheme 100&apos; Always Includes Escape &amp; Supports Address Reuse
                  </div>
                  <p>
                    Every <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">OP_CHECKSIG</code>{" "}
                    hybrid vault defaults to{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">
                      (secp256k1 AND SLH-DSA-128s) OR SLH-DSA-128s
                    </code>{" "}
                    on <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">100&apos;</code>{" "}
                    (no hybrid without escape). Because SLH-DSA is stateless and normal spends never
                    reveal <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">leg 2&apos;</code>{" "}
                    (kept behind{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">HASH256(esc_pk)</code>
                    ), reusing one address stays Q-Day-safe and fits single-address WalletConnect v2
                    wallet apps.
                  </p>
                </div>
                <div className="space-y-1.5 rounded-xl border border-[#C5D9E6] bg-[#EBF2F6]/65 p-4 text-xs leading-relaxed text-[#334150]">
                  <div className="font-semibold text-[#1D4E6B]">
                    Why Legacy P2SH20 Shares the Same <code className="font-mono">change&apos; = 0&apos;</code> Path
                  </div>
                  <p>
                    P2SH20 derives the exact same keys as P2SH32 at{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">
                      m/{PQ_HD_PURPOSE}&apos;/145&apos;/0&apos;/100&apos;/0&apos;/index&apos;
                    </code>
                    . Cross-format collision or signature replay is cryptographically impossible
                    across all profiles: hybrid, dual-path, and escape profiles use distinct 12 B{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">[0]</code>{" "}
                    self-pinning preambles (
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">OP_HASH160</code>{" "}
                    vs{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">OP_HASH256</code>
                    ), while pure-PQ profiles rely on distinct{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">OP_UTXOBYTECODE</code>{" "}
                    inside BIP-143{" "}
                    <code className="rounded bg-white px-1 py-0.5 text-[#17202A]">hashUtxos</code>{" "}
                    and distinct outpoints.
                  </p>
                </div>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] px-4 py-2.5 text-xs text-[#52606D]">
                <span>
                  Full BIP-32 specification &amp; design rationale archived in{" "}
                  <code className="font-mono text-[#17202A]">docs/BIP32_DERIVATION.md</code>.
                </span>
                <a
                  href="https://github.com/mainnet-pat/pq-vault/blob/master/docs/BIP32_DERIVATION.md"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 font-semibold text-[#1D4E6B] hover:underline"
                >
                  Read BIP-32 Spec on GitHub
                  <ExternalLink className="h-3.5 w-3.5" />
                </a>
              </div>
              <ul className="space-y-2.5 text-sm leading-relaxed text-[#334150]">
                <li>
                  <strong className="text-[#17202A]">Encrypted Backup v3 (LMS High-Water Marks):</strong>{" "}
                  Encrypted with{" "}
                  <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">AES-256-GCM</code>{" "}
                  (Web Crypto PBKDF2-SHA512 KDF + AAD bound to{" "}
                  <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">
                    network|version|pubkey
                  </code>
                  ) and embeds stateful LMS leaf counters inside the ciphertext so restoring on a
                  new device monotonically preserves your highest spent leaf index{" "}
                  <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">q</code>.
                </li>
                <li>
                  <strong className="text-[#17202A]">Multi-Fulcrum Quorum Mode:</strong> Queries
                  multiple independent Electrum/Fulcrum servers via{" "}
                  <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">
                    @rpckit/cluster
                  </code>{" "}
                  (strict-majority quorum 3-of-4 on Mainnet, 2-of-2 on Chipnet) so no single compromised server can
                  spoof balances, UTXOs, or withhold historical LMS spend indices.
                </li>
                <li>
                  <strong className="text-[#17202A]">Web Worker &amp; Browser Hardening:</strong>{" "}
                  Secrets never leave the isolated Web Worker; HTTP headers enforce per-request
                  nonce CSP,{" "}
                  <code className="rounded bg-[#F2EFE8] px-1 py-0.5 text-[#17202A]">
                    X-Frame-Options: DENY
                  </code>
                  , and self-hosted fonts.
                </li>
              </ul>
            </section>
          </div>
        )}

        {/* ═══════════════════════════════════════════════════════════════════ */}
        {/* TAB 4: SCRIPT OPCODES & BYTECODE WALKTHROUGH                        */}
        {/* ═══════════════════════════════════════════════════════════════════ */}
        {activeTab === "opcodes" && (
          <div className="space-y-6">
            {/* Script Selector + Cross-Scheme Opcode Matrix */}
            <div className="glass-card space-y-4 rounded-2xl p-6">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="font-display text-lg font-bold text-[#17202A]">
                    Inspect Compiled CashVM Script
                  </h2>
                  <p className="mt-0.5 text-xs text-[#52606D]">
                    Switch between the default canonical hybrid verifier and the frozen pure-script
                    Mainnet proof verifier.
                  </p>
                </div>

                <div
                  role="group"
                  aria-label="Select contract bytecode"
                  className="inline-flex rounded-xl border border-[#DFD8CB] bg-[#EFECE4] p-1 text-xs"
                >
                  <button
                    type="button"
                    onClick={() => setScriptMode("hybrid")}
                    className={`rounded-lg px-3 py-1.5 font-semibold transition ${
                      scriptMode === "hybrid"
                        ? "bg-white text-[#1D4E6B] shadow-2xs"
                        : "text-[#52606D] hover:text-[#17202A]"
                    }`}
                  >
                    SPHINCS+ &amp; Schnorr ({HYBRID_ESCAPE_REDEEM_BYTES} B)
                  </button>
                  <button
                    type="button"
                    onClick={() => setScriptMode("v2-cashtokens")}
                    className={`rounded-lg px-3 py-1.5 font-semibold transition ${
                      scriptMode === "v2-cashtokens"
                        ? "bg-white text-[#434C6B] shadow-2xs"
                        : "text-[#52606D] hover:text-[#17202A]"
                    }`}
                  >
                    Pure SLH-DSA (1,412 B)
                  </button>
                </div>
              </div>

              {/* Cross-Family Opcode Summary */}
              <div className="grid grid-cols-1 gap-2.5 text-xs sm:grid-cols-3">
                <div className="rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-3">
                  <div className="font-semibold text-[#1B6B4F]">SLH-DSA / LMS (Hash)</div>
                  <div className="mt-1 text-[#52606D]">
                    <code className="text-[#17202A]">OP_SHA256</code>,{" "}
                    <code className="text-[#17202A]">OP_DEFINE/INVOKE</code>,{" "}
                    <code className="text-[#17202A]">OP_BEGIN/UNTIL</code>,{" "}
                    <code className="text-[#17202A]">OP_LSHIFTNUM/RSHIFTNUM</code>
                  </div>
                </div>
                <div className="rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-3">
                  <div className="inline-flex items-center gap-1.5 font-semibold text-[#8F4F0A]">
                    <span>FN-DSA-512 (Lattice)</span>
                    <span
                      title={LATTICE_SAFETY_WARNING}
                      aria-label={LATTICE_SAFETY_WARNING}
                      className="inline-flex items-center text-[#C47B1B]"
                    >
                      <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                    </span>
                  </div>
                  <div className="mt-1 text-[#52606D]">
                    Adds <code className="text-[#17202A]">OP_MUL/DIV/MOD</code> (Toom-4/Toom-3
                    polynomials) &amp;{" "}
                    <code className="text-[#17202A]">OP_LSHIFTBIN/RSHIFTBIN</code> (SIMD Keccak
                    SHAKE-256)
                  </div>
                </div>
                <div className="rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-3">
                  <div className="font-semibold text-[#434C6B]">Hybrid vs Pure Sighash</div>
                  <div className="mt-1 text-[#52606D]">
                    Hybrids use <code className="text-[#17202A]">OP_CHECKSIG</code> +{" "}
                    <code className="text-[#17202A]">OP_CHECKDATASIG</code>; Pure PQ uses 19
                    Native Introspection &amp; CashTokens opcodes
                  </div>
                </div>
              </div>
            </div>

            {/* Summary Strip */}
            {scriptMode === "hybrid" ? (
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div className="glass-card rounded-2xl p-4">
                  <div className="text-xs text-[#52606D]">RedeemScript</div>
                  <div className="tabular-nums mt-1 font-mono text-xl font-bold text-[#17202A]">
                    {HYBRID_ESCAPE_REDEEM_BYTES} B
                  </div>
                </div>
                <div className="glass-card rounded-2xl p-4">
                  <div className="text-xs text-[#52606D]">Escape Builder</div>
                  <div className="tabular-nums mt-1 font-mono text-xl font-bold text-[#1B6B4F]">
                    {HYBRID_ESCAPE_BUILDER_BYTES} B
                  </div>
                </div>
                <div className="glass-card rounded-2xl p-4">
                  <div className="text-xs text-[#52606D]">MAST Functions</div>
                  <div className="tabular-nums mt-1 font-mono text-xl font-bold text-[#434C6B]">
                    HYB / ESC + 18
                  </div>
                </div>
                <div className="glass-card rounded-2xl p-4">
                  <div className="text-xs text-[#52606D]">Unlock Size</div>
                  <div className="tabular-nums mt-1 font-mono text-xl font-bold text-[#1D4E6B]">
                    {HYBRID_ESCAPE_HYBRID_SCRIPTSIG_BYTES.toLocaleString()} / {HYBRID_ESCAPE_SCRIPTSIG_BYTES.toLocaleString()} B
                  </div>
                </div>
              </div>
            ) : (
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div className="glass-card rounded-2xl p-4">
                  <div className="text-xs text-[#52606D]">RedeemScript</div>
                  <div className="tabular-nums mt-1 font-mono text-xl font-bold text-[#17202A]">
                    1,412 B
                  </div>
                </div>
                <div className="glass-card rounded-2xl p-4">
                  <div className="text-xs text-[#52606D]">Distinct Opcodes</div>
                  <div className="tabular-nums mt-1 font-mono text-xl font-bold text-[#1B6B4F]">
                    62
                  </div>
                </div>
                <div className="glass-card rounded-2xl p-4">
                  <div className="text-xs text-[#52606D]">Defined Functions</div>
                  <div className="tabular-nums mt-1 font-mono text-xl font-bold text-[#434C6B]">
                    22 (0..21)
                  </div>
                </div>
                <div className="glass-card rounded-2xl p-4">
                  <div className="text-xs text-[#52606D]">OP_CHECKSIG / SigChecks</div>
                  <div className="tabular-nums mt-1 font-mono text-xl font-bold text-[#1D4E6B]">
                    0
                  </div>
                </div>
              </div>
            )}

            {/* Search Filter */}
            <div className="relative">
              <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#52606D]" />
              <input
                type="text"
                value={opcodeQuery}
                onChange={(e) => setOpcodeQuery(e.target.value)}
                placeholder="Filter opcodes (e.g. OP_DEFINE, OP_CHECKDATASIG, OP_SHA256, 0x8d, CashTokens)…"
                className="w-full rounded-xl border border-[#D6CFC2] bg-white py-3 pl-10 pr-4 text-sm text-[#17202A] placeholder-[#73808C] shadow-2xs focus:border-[#1D4E6B] focus:outline-none focus:ring-2 focus:ring-[#1D4E6B]/15"
              />
            </div>

            {/* Opcode Reference Groups */}
            {filteredGroups.map((group) => (
              <section key={group.id} className="glass-card rounded-2xl p-6">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                  <h2 className="font-display text-lg font-semibold text-[#17202A]">
                    {group.title}
                  </h2>
                  <span
                    className={`rounded-full border px-2.5 py-0.5 font-mono text-xs font-medium ${group.accent}`}
                  >
                    {group.era}
                  </span>
                </div>
                <p className="mb-4 text-sm leading-relaxed text-[#52606D]">{group.description}</p>

                <div className="divide-y divide-[#E3DDD2] overflow-hidden rounded-xl border border-[#E3DDD2] bg-[#F7F5F0]">
                  {group.opcodes.map((op) => (
                    <div
                      key={op.name}
                      className="grid grid-cols-1 gap-2 px-4 py-3 text-sm sm:grid-cols-12 sm:items-baseline sm:gap-4"
                    >
                      <div className="flex items-center gap-2 sm:col-span-4">
                        <code className="font-mono font-semibold text-[#17202A]">{op.name}</code>
                        <span className="font-mono text-xs text-[#52606D]">{op.hex}</span>
                        <span className="ml-auto rounded border border-[#BCE0CF] bg-[#E7F4EE] px-1.5 py-0.5 font-mono text-xs font-medium text-[#1B6B4F] sm:ml-0">
                          {op.count}×
                        </span>
                      </div>
                      <p className="text-sm leading-relaxed text-[#334150] sm:col-span-8">
                        {op.purpose}
                      </p>
                    </div>
                  ))}
                </div>
              </section>
            ))}

            {/* Annotated Section-by-Section Walkthrough */}
            <div className="space-y-4">
              <h2 className="font-display text-xl font-bold text-[#17202A]">
                {scriptMode === "hybrid"
                  ? `Annotated Script Structure (${HYBRID_ESCAPE_REDEEM_BYTES} B Universal Router + ${HYBRID_ESCAPE_BUILDER_BYTES} B Escape Builder)`
                  : "Annotated Script Structure (1,412 B Pure SLH-DSA)"}
              </h2>
              {activeScriptSections.map((sec) => (
                <section key={sec.title} className="glass-card rounded-2xl p-6">
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                    <h3 className="font-display text-base font-semibold text-[#17202A]">
                      {sec.title}
                    </h3>
                    <span className="rounded-full border border-[#CDD3E4] bg-[#EEF0F6] px-2.5 py-0.5 font-mono text-xs font-semibold text-[#434C6B]">
                      {sec.bytes}
                    </span>
                  </div>
                  <p className="mb-4 text-sm leading-relaxed text-[#52606D]">{sec.summary}</p>
                  <pre className="overflow-x-auto rounded-xl border border-[#2C3A4E] bg-[#1E293B] p-4 font-mono text-xs leading-relaxed text-[#E2E8F0]">
                    {sec.code}
                  </pre>
                </section>
              ))}
            </div>
          </div>
        )}
      </main>

      <footer className="relative z-10 mt-8 border-t border-[#E3DDD2] bg-[#F6F4EF]/85">
        <div className="mx-auto max-w-5xl space-y-2.5 px-4 py-4 text-xs text-[#52606D] sm:px-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>PQVault · SLH-DSA · FN-DSA-512 · LMS-256/192 · SHRINCS · N-Way Hybrids</span>
            <div className="flex flex-wrap items-center gap-3">
              <Link
                href="/docs/formal-verification"
                className="inline-flex items-center gap-1 font-semibold text-[#1B6B4F] transition hover:underline"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                Formally Verified
              </Link>
              <span className="text-[#C8C0B2]">·</span>
              <a
                href="https://about.pqvault.cash"
                target="_blank"
                rel="noopener noreferrer"
                className="transition hover:text-[#1D4E6B]"
              >
                About
              </a>
              <span className="text-[#C8C0B2]">·</span>
              <Link href="/" className="font-mono text-[#334150] transition hover:text-[#1D4E6B]">
                pqvault.cash
              </Link>
            </div>
          </div>
          <DonateFooterLine />
        </div>
      </footer>
    </div>
  );
}
