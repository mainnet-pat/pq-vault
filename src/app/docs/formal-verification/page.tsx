import type { Metadata } from "next";
import Link from "next/link";
import {
  ArrowLeft,
  BookOpen,
  CheckCircle2,
  Cpu,
  ExternalLink,
  FileCode2,
  GitBranch,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { BrandMark } from "@/components/BrandMark";
import { DonateFooterLine } from "@/components/DonateModal";

export const metadata: Metadata = {
  title: "Formally Verified - Local Verification Guide - PQVault",
  description:
    "Machine-checked Lean 4 proofs, Z3 SMT symbolic equivalence proofs over 38,347 official BCHN BCH_2026_05 VMB vectors, and live BCHN C++ differential oracle tests for PQVault, with step-by-step local reproduction instructions.",
};

const REPO_URL = "https://github.com/mainnet-pat/pq-vault";
const FORMAL_DIR_URL = "https://github.com/mainnet-pat/pq-vault/tree/master/formal";
const BCHN_REPO_URL = "https://gitlab.com/bitcoin-cash-node/bitcoin-cash-node";
const PQCASH_REPO_URL = "https://github.com/A60AB5450353F40E/pqcash";

const PILLARS = [
  {
    name: "1. BCHN C++ vs @bitauth/libauth Differential Oracle",
    dir: "formal/bchn-diff/",
    engine: "Bitcoin Cash Node (68a624a97) C++20 VerifyScript vs @bitauth/libauth",
    result:
      "9/9 suites, 212/212 vectors across P2SH20 & P2SH32, Hybrid & 0-SigCheck Q-Day Escape (100% consensus/standard parity; 0 residual opCost delta)",
  },
  {
    name: "2. CashVM BCH_2026_05 Z3 Core + VMB Conformance + Hybrid Proofs",
    dir: "formal/cashvm-z3/",
    engine: "Z3 5.5.0 SMT (QF_UFBV) + official BCHN bch_2026_* VMB & BigInt JSONs",
    result:
      "38,347 / 38,347 BCHN vectors (100.00%) + 20/20 hybrid checks (6/6 UNSAT theorems + 14/14 SAT mutations + 4x P2SH20/P2SH32 E2E)",
  },
  {
    name: "3. Multi-PQ (FN-DSA-512, LMS-256/192, SHRINCS MAST, Hybrid Escape & Composite) Z3 Proofs",
    dir: "formal/cashvm-z3-pq/",
    engine: "Z3 5.5.0 SMT over live-extracted TypeScript bytecode (extract_bytecodes.ts)",
    result: "36/36 PASSED (21 UNSAT soundness proofs + 15 SAT non-vacuity mutation checks)",
  },
  {
    name: "4. Machine-Checked Lean 4 CashVM Kernel & Proofs",
    dir: "formal/cashvm-lean/",
    engine: "Lean 4.36.0 (Init only, zero Mathlib, 0 sorry, 0 custom axioms)",
    result:
      "20/20 Lake jobs PASS, 143 theorems (105 public + 38 private: ScriptNum, Semantics, SelfTest, ShrincsBranch, FndsaKronecker, Merkle, CsCdsBinding, UniversalHybrid)",
  },
];

export default function FormalVerificationPage() {
  return (
    <div className="min-h-screen text-[#17202A]">
      <header className="sticky top-0 z-30 border-b border-[#E3DDD2] bg-[#FAF8F4]/92 backdrop-blur-md">
        <div className="mx-auto flex max-w-5xl items-center justify-between gap-3 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <Link
              href="/"
              className="flex items-center gap-2.5 text-[#17202A] transition hover:opacity-85"
            >
              <BrandMark size={30} />
              <div className="leading-tight">
                <div className="font-display text-sm font-bold tracking-tight">PQVault</div>
                <div className="text-[10px] font-medium text-[#52606D]">
                  Formal Verification
                </div>
              </div>
            </Link>
          </div>
          <div className="flex items-center gap-2">
            <a
              href="https://about.pqvault.cash"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 rounded-lg border border-[#D6CFC2] bg-white px-3 py-1.5 text-xs font-semibold text-[#52606D] transition hover:border-[#1D4E6B] hover:text-[#1D4E6B]"
            >
              About
              <ExternalLink className="h-3 w-3 opacity-70" />
            </a>
            <Link
              href="/docs"
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#D6CFC2] bg-white px-3 py-1.5 text-xs font-semibold text-[#334150] transition hover:border-[#1D4E6B] hover:text-[#1D4E6B]"
            >
              <BookOpen className="h-3.5 w-3.5" />
              All Docs
            </Link>
            <Link
              href="/"
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#1D4E6B] px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-[#163C54]"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              Open App
            </Link>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-5xl space-y-6 px-4 py-8 sm:px-6">
        {/* Hero */}
        <section className="glass-card space-y-4 rounded-2xl border-[#BCE0CF] p-6 sm:p-8">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#BCE0CF] bg-[#E7F4EE] px-3 py-1 text-xs font-semibold text-[#1B6B4F]">
              <ShieldCheck className="h-3.5 w-3.5" />
              Formally Verified · Z3 SMT + Lean 4 + BCHN C++
            </span>
            <span className="font-mono text-xs text-[#52606D]">
              BCH_2026_05 · 0 sorry · 0 custom axioms
            </span>
          </div>

          <h1 className="font-display text-2xl font-bold tracking-tight text-[#17202A] sm:text-3xl">
            PQVault Formal Verification &amp; Local Audit Guide
          </h1>

          <p className="text-sm leading-relaxed text-[#334150]">
            Every PQVault Bitcoin Cash (<code className="rounded bg-[#F2EFE8] px-1.5 py-0.5 font-mono text-xs">BCH_2026_05</code>)
            contract profile - <code className="font-mono text-xs">hybrid</code>,{" "}
            <code className="font-mono text-xs">hybrid-escape</code>,{" "}
            <code className="font-mono text-xs">shrincs-dual</code>,{" "}
            <code className="font-mono text-xs">slhdsa-pure</code>,{" "}
            <code className="font-mono text-xs">lms-pure/hybrid</code>,{" "}
            <code className="font-mono text-xs">fndsa-pure/hybrid</code>, and N-way{" "}
            <code className="font-mono text-xs">composite</code> - is backed by reproducible formal
            proofs and differential tests checked directly into the repository. Do not trust our
            summary: clone the repository and re-verify every theorem on your own machine.
          </p>

          <div className="flex flex-wrap items-center gap-2.5 pt-1">
            <a
              href={REPO_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 rounded-xl bg-[#1D4E6B] px-4 py-2.5 text-xs font-semibold text-white transition hover:bg-[#163C54]"
            >
              <GitBranch className="h-4 w-4" />
              GitHub Repository (mainnet-pat/pq-vault)
              <ExternalLink className="h-3.5 w-3.5 opacity-80" />
            </a>
            <a
              href={FORMAL_DIR_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 rounded-xl border border-[#BCE0CF] bg-[#E7F4EE] px-4 py-2.5 text-xs font-semibold text-[#1B6B4F] transition hover:bg-[#D8ECE3]"
            >
              <FileCode2 className="h-4 w-4" />
              Browse formal/ Proof Suite
              <ExternalLink className="h-3.5 w-3.5 opacity-80" />
            </a>
            <a
              href={PQCASH_REPO_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 rounded-xl border border-[#D6CFC2] bg-white px-4 py-2.5 text-xs font-semibold text-[#334150] transition hover:border-[#1D4E6B] hover:text-[#1D4E6B]"
            >
              Upstream pqcash Spec
              <ExternalLink className="h-3.5 w-3.5 opacity-80" />
            </a>
          </div>
        </section>

        {/* Pillars Summary Table */}
        <section className="glass-card space-y-4 rounded-2xl p-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="font-display flex items-center gap-2 text-lg font-bold text-[#17202A]">
              <CheckCircle2 className="h-5 w-5 text-[#1B6B4F]" />
              Verification Pillars Included in the Repository
            </h2>
            <span className="font-mono text-xs text-[#52606D]">Directory: formal/</span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[#E3DDD2] text-[#52606D]">
                  <th className="py-2.5 pr-4 font-semibold">Track</th>
                  <th className="py-2.5 pr-4 font-semibold">Path</th>
                  <th className="py-2.5 pr-4 font-semibold">Oracle / Kernel</th>
                  <th className="py-2.5 font-semibold">Verified Result</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EFECE4]">
                {PILLARS.map((p) => (
                  <tr key={p.dir} className="align-top">
                    <td className="py-3 pr-4 font-semibold text-[#17202A]">{p.name}</td>
                    <td className="py-3 pr-4 font-mono text-[#1D4E6B]">{p.dir}</td>
                    <td className="py-3 pr-4 text-[#52606D]">{p.engine}</td>
                    <td className="py-3 font-medium text-[#1B6B4F]">{p.result}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Prerequisites */}
        <section className="glass-card space-y-3 rounded-2xl p-6">
          <h2 className="font-display flex items-center gap-2 text-lg font-bold text-[#17202A]">
            <Cpu className="h-5 w-5 text-[#434C6B]" />
            Prerequisites for Local Verification
          </h2>
          <div className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2">
            <div className="rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-3.5">
              <div className="font-semibold text-[#17202A]">Required for Core Proof Tracks</div>
              <ul className="mt-1.5 list-disc space-y-1 pl-4 text-[#52606D]">
                <li>
                  <strong className="text-[#17202A]">Node.js 20+</strong> and <code className="font-mono">npm</code> (live TypeScript compiler extraction + Vitest VM suite)
                </li>
                <li>
                  <strong className="text-[#17202A]">Python 3.11+</strong> with <code className="font-mono">z3-solver</code> (SMT equivalence &amp; mutation proofs)
                </li>
                <li>
                  <strong className="text-[#17202A]">Lean 4.36.0</strong> via <code className="font-mono">elan</code> (pinned automatically by <code className="font-mono">formal/cashvm-lean/lean-toolchain</code>)
                </li>
              </ul>
            </div>
            <div className="rounded-xl border border-[#E3DDD2] bg-[#F7F5F0] p-3.5">
              <div className="font-semibold text-[#17202A]">
                Optional for BCHN VMB Conformance &amp; C++ Differential Oracle
              </div>
              <ul className="mt-1.5 list-disc space-y-1 pl-4 text-[#52606D]">
                <li>
                  Local checkout of{" "}
                  <a
                    href={BCHN_REPO_URL}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="font-semibold text-[#1D4E6B] hover:underline"
                  >
                    Bitcoin Cash Node (master)
                  </a>{" "}
                  pointed to via <code className="font-mono">BCHN_SRC</code>
                </li>
                <li>
                  C++20 build tools: <code className="font-mono">cmake</code>,{" "}
                  <code className="font-mono">ninja</code>, <code className="font-mono">g++</code>,{" "}
                  <code className="font-mono">libgmp-dev</code>,{" "}
                  <code className="font-mono">libboost-dev</code>,{" "}
                  <code className="font-mono">libssl-dev</code>
                </li>
              </ul>
            </div>
          </div>
        </section>

        {/* Step-by-Step Local Verification Instructions */}
        <section className="glass-card space-y-6 rounded-2xl p-6">
          <h2 className="font-display flex items-center gap-2 text-lg font-bold text-[#17202A]">
            <Terminal className="h-5 w-5 text-[#1D4E6B]" />
            Step-by-Step Instructions to Formally Verify Locally
          </h2>

          {/* Step 0 */}
          <div className="space-y-2">
            <h3 className="text-sm font-bold text-[#17202A]">
              Step 0 - Clone PQVault &amp; Run the Built-In Crypto + @bitauth/libauth VM Suite
            </h3>
            <p className="text-xs leading-relaxed text-[#52606D]">
              Verifies NIST FIPS 205 ACVP test vectors, cross-checks against{" "}
              <code className="font-mono">@noble/post-quantum</code>, and executes full spends for
              every vault profile inside <code className="font-mono">@bitauth/libauth</code>{" "}
              <code className="font-mono">BCH_2026_05</code> VM (both standard relay and consensus
              flags).
            </p>
            <pre className="overflow-x-auto rounded-xl border border-[#2C3A4E] bg-[#1E293B] p-4 font-mono text-xs leading-relaxed text-[#E2E8F0]">
{`git clone https://github.com/mainnet-pat/pq-vault.git
cd pq-vault
npm install
npm test`}
            </pre>
          </div>

          {/* Step 1 */}
          <div className="space-y-2">
            <h3 className="text-sm font-bold text-[#17202A]">
              Step 1 - Verify Machine-Checked Lean 4 Proofs (0 sorry, 0 custom axioms)
            </h3>
            <p className="text-xs leading-relaxed text-[#52606D]">
              The Lean 4 kernel formalization depends strictly on Lean&apos;s built-in{" "}
              <code className="font-mono">Init</code> (zero Mathlib downloads).{" "}
              <code className="font-mono">elan</code> automatically installs Lean{" "}
              <code className="font-mono">v4.36.0</code> from{" "}
              <code className="font-mono">formal/cashvm-lean/lean-toolchain</code>.
            </p>
            <pre className="overflow-x-auto rounded-xl border border-[#2C3A4E] bg-[#1E293B] p-4 font-mono text-xs leading-relaxed text-[#E2E8F0]">
{`# Install elan (Lean version manager) if not already installed:
# curl https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh -sSf | sh

cd formal/cashvm-lean
lake build

# Audit that zero unfinished proofs (sorry) or custom axioms exist (ignoring comments):
grep -rnE "^[[:space:]]*(sorry\\b|.*:=.*\\bsorry\\b|axiom\\b)" CashVM/ || echo "CLEAN: 0 sorry, 0 custom axioms"
cd ../..`}
            </pre>
          </div>

          {/* Step 2 */}
          <div className="space-y-2">
            <h3 className="text-sm font-bold text-[#17202A]">
              Step 2 - Run Z3 SMT Proofs Over Live Compiled TypeScript Bytecode
            </h3>
            <p className="text-xs leading-relaxed text-[#52606D]">
              Creates an isolated Python virtual environment with <code className="font-mono">z3-solver</code>.{" "}
              <code className="font-mono">formal/cashvm-z3-pq/run_all.py</code> compiles the live
              TypeScript scripts (<code className="font-mono">fndsa-script.ts</code> &amp;{" "}
              <code className="font-mono">composite-script.ts</code>) fresh via repo-local{" "}
              <code className="font-mono">jiti</code> before proving all 36 UNSAT/SAT checks
              (requires no BCHN checkout).
            </p>
            <pre className="overflow-x-auto rounded-xl border border-[#2C3A4E] bg-[#1E293B] p-4 font-mono text-xs leading-relaxed text-[#E2E8F0]">
{`python3 -m venv formal/.venv
formal/.venv/bin/pip install --upgrade pip z3-solver

# 2a. Multi-PQ Z3 proofs (FN-DSA-512, LMS, SHRINCS MAST, Hybrid Escape & Composite: 36/36, ~4s)
PYTHONDONTWRITEBYTECODE=1 formal/.venv/bin/python formal/cashvm-z3-pq/run_all.py

# 2b. Standalone Universal Hybrid + Q-Day Escape Z3 proofs (20/20 checks; no BCHN checkout required)
PYTHONDONTWRITEBYTECODE=1 formal/.venv/bin/python formal/cashvm-z3/prove_hybrid.py`}
            </pre>
          </div>

          {/* Step 3 */}
          <div className="space-y-2">
            <h3 className="text-sm font-bold text-[#17202A]">
              Step 3 - Run 38,347-Vector BCHN VMB Conformance &amp; Live BCHN C++20 Differential Oracle
            </h3>
            <p className="text-xs leading-relaxed text-[#52606D]">
              Validates our CashVM semantics model against BCHN&apos;s consensus engine by testing
              our <code className="font-mono">cashvm_spec.py</code> semantics against all 38,347
              official Bitcoin Cash Node <code className="font-mono">bch_2026_*</code> VMB and
              BigInt test vectors, then compiling an out-of-tree C++20{" "}
              <code className="font-mono">bchn_vm_eval</code> binary linked against BCHN&apos;s{" "}
              <code className="font-mono">VerifyScript</code> to cross-check every PQVault script
              side-by-side against <code className="font-mono">@bitauth/libauth</code>.
            </p>
            <pre className="overflow-x-auto rounded-xl border border-[#2C3A4E] bg-[#1E293B] p-4 font-mono text-xs leading-relaxed text-[#E2E8F0]">
{`# Clone Bitcoin Cash Node (master) alongside pq-vault:
git clone https://gitlab.com/bitcoin-cash-node/bitcoin-cash-node.git ../bitcoin-cash-node
export BCHN_SRC="$(realpath ../bitcoin-cash-node)"

# 3a. Full 38,347-vector BCHN BCH_2026_05 VMB + BigInt conformance + hybrid Z3 proofs
PYTHONDONTWRITEBYTECODE=1 formal/.venv/bin/python formal/cashvm-z3/run_all.py

# 3b. Build C++20 BCHN VerifyScript oracle binary & run 212/212 differential vectors (9/9 suites)
bash formal/bchn-diff/build.sh
npx vitest run --config formal/bchn-diff/vitest.config.mts formal/bchn-diff/bchn-differential.test.ts`}
            </pre>
          </div>
        </section>

        {/* Honest Scope & Trusted Computing Base Disclosure */}
        <section className="glass-card space-y-4 rounded-2xl border-[#DFD8CB] p-6 text-xs leading-relaxed text-[#52606D]">
          <div>
            <h2 className="font-display text-lg font-bold text-[#17202A]">
              Verification Scope &amp; Trusted Computing Base (TCB)
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-[#52606D]">
              Formal proofs cover the on-chain CashVM script layer and do not replace end-to-end
              operational security. The boundary below separates what is formally verified from what
              remains in the Trusted Computing Base.
            </p>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1.5 rounded-xl border border-[#BCE0CF] bg-[#E7F4EE]/55 p-4">
              <div className="font-semibold text-[#1B6B4F]">
                Formally Verified / Differentially Tested
              </div>
              <ul className="list-disc space-y-1 pl-4 text-[#334150]">
                <li>
                  <strong className="text-[#17202A]">CashVM BCH_2026_05 script predicates &amp; sighash framing:</strong>{" "}
                  equivalence, soundness, strict <code className="font-mono">NULLFAIL</code>, and
                  non-malleability under standard cryptographic assumptions (SHA-256, FIPS 205
                  SLH-DSA, RFC 8554 LMS, FIPS 206 FN-DSA-512).
                </li>
                <li>
                  <strong className="text-[#17202A]">Z3 SMT proofs:</strong> run over live compiled
                  TypeScript bytecodes with uninterpreted crypto oracles, validated against{" "}
                  <strong className="text-[#17202A]">38,347</strong> official BCHN VMB &amp; BigInt
                  test vectors.
                </li>
                <li>
                  <strong className="text-[#17202A]">Lean 4 machine-checked AST proofs:</strong>{" "}
                  143 theorems with 0 <code className="font-mono">sorry</code> and 0 custom axioms.
                </li>
                <li>
                  <strong className="text-[#17202A]">BCHN C++20 differential oracle:</strong>{" "}
                  212 vectors comparing BCHN <code className="font-mono">VerifyScript</code>{" "}
                  directly against <code className="font-mono">@bitauth/libauth</code> across
                  P2SH20 and P2SH32.
                </li>
              </ul>
            </div>
            <div className="space-y-1.5 rounded-xl border border-[#F3D6A4] bg-[#FEF5E4]/65 p-4">
              <div className="font-semibold text-[#8F4F0A]">
                Outside Formal Verification (Trusted Computing Base)
              </div>
              <ul className="list-disc space-y-1 pl-4 text-[#334150]">
                <li>
                  <strong className="text-[#17202A]">Client-side signers:</strong> JavaScript/WASM
                  signing implementations (<code className="font-mono">slhdsa128s.ts</code>,{" "}
                  <code className="font-mono">lms.ts</code>,{" "}
                  <code className="font-mono">fndsa512</code>), covered by NIST ACVP vectors and{" "}
                  <code className="font-mono">@noble/post-quantum</code> cross-checks rather than
                  formal proof.
                </li>
                <li>
                  <strong className="text-[#17202A]">Application layer:</strong> TypeScript
                  transaction builder, wallet connectors, and React UI (covered by{" "}
                  <code className="font-mono">src/lib/__tests__/security-audit.test.ts</code>).
                </li>
                <li>
                  <strong className="text-[#17202A]">Execution &amp; delivery environment:</strong>{" "}
                  browser JavaScript engine, Web Crypto / Web Worker runtime, OS, and web
                  hosting/CDN serving the app bundle.
                </li>
                <li>
                  <strong className="text-[#17202A]">Network &amp; metadata services:</strong>{" "}
                  Fulcrum servers (trusted for UTXO completeness and availability; parent TXs are
                  verified cryptographically on sign) and the BCMR metadata indexer.
                </li>
              </ul>
            </div>
          </div>
        </section>
      </main>

      <footer className="relative z-10 mt-8 border-t border-[#E3DDD2] bg-[#F6F4EF]/85">
        <div className="mx-auto max-w-5xl space-y-2.5 px-4 py-4 text-xs text-[#52606D] sm:px-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>PQVault · Universal Post-Quantum Bitcoin Cash</span>
            <div className="flex flex-wrap items-center gap-3">
              <Link
                href="/docs/formal-verification"
                className="inline-flex items-center gap-1 font-semibold text-[#1B6B4F] transition hover:underline"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                Formally Verified
              </Link>
              <span className="text-[#C8C0B2]">·</span>
              <Link href="/docs" className="transition hover:text-[#1D4E6B]">
                Docs and VM Script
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
