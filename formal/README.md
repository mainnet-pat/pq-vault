# PQVault Formal Verification & BCHN Differential Suite

Machine-checked formal verification and live consensus-engine differential testing covering PQVault's `BCH_2026_05` CashVM post-quantum contracts across both `P2SH20` and `P2SH32` (`hybrid` Universal Hybrid + Q-Day Escape, `hybrid-escape`, `shrincs-dual` Pattern 3A MAST, Pure `SLH-DSA-128s`, `lms-pure`/`lms-hybrid`, `fndsa-pure`/`fndsa-hybrid`, and N-way `composite`).

## Four Verification Pillars

| Track | Directory | Oracle / Kernel | Result |
| --- | --- | --- | --- |
| **1. BCHN C++ vs. Libauth Differential Suite** | `formal/bchn-diff/` | Bitcoin Cash Node (`68a624a97`) C++20 `VerifyScript` + `@bitauth/libauth@3.1.0-next.8` | **9/9 tests, 212/212 vectors** (100% consensus/standard validity parity across P2SH20 & P2SH32, Hybrid & 0-SigCheck Q-Day Escape; exact `OP_DEFINE` opCost delta isolated to 0 residual) |
| **2. CashVM `BCH_2026_05` Z3 Core + VMB Conformance + `hybrid` Proofs** | `formal/cashvm-z3/` | Z3 5.5.0 + official BCHN `bch_2026_*` VMB & BigInt vectors | **38,347 / 38,347 BCHN vectors (100.00%)** + **20/20 `prove_hybrid` checks** (**6/6 `UNSAT` theorems** + **14/14 `SAT` mutations** + 4x concrete P2SH20/P2SH32 E2E passes) |
| **3. Multi-PQ (FN-DSA-512, LMS-256/192, SHRINCS MAST, Hybrid Escape & Composite) Z3 Proofs** | `formal/cashvm-z3-pq/` | Z3 5.5.0 over live-extracted TS bytecode (`extract_bytecodes.ts`, 13 contracts + 10 components) | **36/36 PASSED** (**21 `UNSAT`** formal soundness proofs + **15 `SAT`** mutation/audit checks) |
| **4. Machine-Checked Lean 4 CashVM Kernel & Proofs** | `formal/cashvm-lean/` | Lean 4.36.0 (`Init` only, zero Mathlib, zero `sorry`, zero custom axioms) | **20/20 Lake jobs PASS**, **143 machine-checked theorems** (**105 public + 38 private** across `ScriptNum`, `Semantics`, `SelfTest`, `ShrincsBranch`, `FndsaKronecker`, `Merkle`, `CsCdsBinding`, `UniversalHybrid`) |

## Reproducing All Checks Locally

```bash
# 0. Setup Python Z3 environment (once) & install Node deps
npm install
python3 -m venv formal/.venv
formal/.venv/bin/pip install --upgrade pip z3-solver

# 1. Lean 4 machine-checked proofs (zero sorry, zero custom axioms; elan installs v4.36.0)
(cd formal/cashvm-lean && lake build)

# 2. Multi-PQ Z3 proofs (live TS extraction via repo-local jiti; no BCHN checkout required)
PYTHONDONTWRITEBYTECODE=1 formal/.venv/bin/python formal/cashvm-z3-pq/run_all.py

# 3. Standalone Universal Hybrid + Q-Day Escape Z3 proofs (no BCHN checkout required)
PYTHONDONTWRITEBYTECODE=1 formal/.venv/bin/python formal/cashvm-z3/prove_hybrid.py

# 4. Official BCHN 38,347-vector VMB + BigInt conformance & live BCHN C++ differential oracle
#    (requires a local Bitcoin Cash Node checkout pointed to by BCHN_SRC)
export BCHN_SRC="${BCHN_SRC:-../bitcoin-cash-node}"
PYTHONDONTWRITEBYTECODE=1 formal/.venv/bin/python formal/cashvm-z3/run_all.py
bash formal/bchn-diff/build.sh
npx vitest run --config formal/bchn-diff/vitest.config.mts formal/bchn-diff/bchn-differential.test.ts
```
