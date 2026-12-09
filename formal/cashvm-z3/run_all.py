"""
Master runner for CashVM `BCH_2026_05` Z3 Formal Semantics & `hybrid` Symbolic Prover.

Executes BOTH:
  1. `vmb_conformance.py` - Official BCHN `BCH_2026_05` VMB + BigInt test suite
     (closing the Trusted Computing Base gap between `cashvm_spec.py` and BCHN consensus).
  2. `prove_hybrid.py` - Modular Z3 `QF_UFBV` equivalence, soundness, and non-vacuity
     mutation proof for the 317 B Universal Hybrid + Q-Day Escape `hybrid` router
     (P2SH32 & P2SH20), 56 B `hybrid_prefix`, 613 B `slhdsa_cds_body`,
     670 B `verifier_body`, and 118 B `'HYB-MIG\\x02'` `escape_builder`.

Exits with status code 0 if and only if EVERY conformance vector AND EVERY Z3 theorem passes.
"""

from __future__ import annotations

import sys
import time

import z3

from prove_hybrid import run_all_proofs
from vmb_conformance import run_all_conformance


def main() -> int:
    t0 = time.perf_counter()
    verbose = "--verbose" in sys.argv

    vmb_ok, vmb_summary = run_all_conformance(verbose=verbose)
    print()
    proofs_ok, proof_results = run_all_proofs()

    total_s = time.perf_counter() - t0
    vmb_exec = (
        vmb_summary.vmb_standard_passed
        + vmb_summary.vmb_standard_failed
        + vmb_summary.vmb_invalid_passed
        + vmb_summary.vmb_invalid_failed
    )
    vmb_pass = vmb_summary.vmb_standard_passed + vmb_summary.vmb_invalid_passed
    bigint_exec = vmb_summary.bigint_vectors_passed + vmb_summary.bigint_vectors_failed

    print()
    print("=" * 78)
    print(f"PQVAULT CASHVM-Z3 MASTER VERIFICATION VERDICT (Z3 {z3.get_version_string()})")
    print("=" * 78)
    print(f"  1. BCHN VMB `BCH_2026_05` Conformance : {vmb_pass:,} / {vmb_exec:,} PASSED ({'OK' if vmb_ok else 'FAIL'})")
    print(f"  2. BCHN `bigint_*` Conformance        : {vmb_summary.bigint_vectors_passed:,} / {bigint_exec:,} PASSED ({'OK' if vmb_summary.bigint_vectors_failed == 0 else 'FAIL'})")
    print(f"  3. `hybrid` Z3 Formal Theorems        : {sum(r.passed for r in proof_results)} / {len(proof_results)} VERIFIED ({'OK' if proofs_ok else 'FAIL'})")
    print(f"  Total Wall-Clock Time                 : {total_s:.2f}s")
    verdict = vmb_ok and proofs_ok
    print(f"  OVERALL STATUS                        : {'ALL CHECKS PASSED (EXIT 0)' if verdict else 'FAILED (EXIT 1)'}")
    print("=" * 78)
    return 0 if verdict else 1


if __name__ == "__main__":
    sys.exit(main())
