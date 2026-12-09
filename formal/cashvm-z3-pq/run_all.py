"""
Master Runner for PQVault Post-Quantum CashVM Z3 Formal Verification Suite.

1. Re-extracts REAL compiled CashVM bytecodes directly from PQVault's live TypeScript
   compilers (`fndsa-script.ts` & `composite-script.ts`) via `jiti`.
2. Runs all NIST FIPS 206 FN-DSA-512 proofs (`prove_fndsa512.py`).
3. Runs all RFC 8554 / SP 800-208 LMS-256/192, SHRINCS-Dual Pattern 3 MAST,
   and N-Way `composite` + CS+CDS proofs (`prove_lms_shrincs.py`).
4. Verifies 100% PASS across every UNSAT soundness theorem and SAT mutation check.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time

import z3

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
LOCAL_JITI = os.path.join(REPO_ROOT, "node_modules", ".bin", "jiti")
JITI = os.environ.get("JITI_BIN", LOCAL_JITI)
EXTRACT_TS = os.path.join(HERE, "extract_bytecodes.ts")
BYTECODES_JSON = os.path.join(HERE, "compiled_bytecodes.json")


def main() -> int:
    t_total = time.perf_counter()

    print("=" * 88)
    print(f"PQVault Post-Quantum CashVM Formal Verification Suite (Z3 {z3.get_version_string()})")
    print("=" * 88)

    # Step 1: Extract real compiled CashVM bytecodes from live TS source
    t_ext = time.perf_counter()
    proc = subprocess.run(
        [JITI, EXTRACT_TS, BYTECODES_JSON],
        capture_output=True,
        text=True,
        check=True,
    )
    print(f"[EXTRACT] ({(time.perf_counter() - t_ext) * 1000:6.1f} ms) {proc.stdout.strip()}")

    sys.path.insert(0, HERE)
    import prove_fndsa512
    import prove_lms_shrincs

    # Step 2: FN-DSA-512 proofs
    fndsa_results = prove_fndsa512.run_all_fndsa_proofs()
    print(f"\n--- NIST FIPS 206 FN-DSA-512 CashVM Proofs ({sum(r.ok for r in fndsa_results)}/{len(fndsa_results)} PASS) ---")
    for r in fndsa_results:
        tag = "PASS" if r.ok else "FAIL"
        print(f"  [{tag}] ({r.actual:5s} == {r.expected:5s} | {r.elapsed_ms:7.1f} ms) {r.name}")
        print(f"         {r.details}")

    # Step 3: LMS-256/192, SHRINCS-Dual MAST & Composite proofs
    lms_results = prove_lms_shrincs.run_all_lms_shrincs_proofs()
    print(f"\n--- RFC 8554 LMS-256/192, SHRINCS-Dual MAST & Composite Proofs ({sum(r.ok for r in lms_results)}/{len(lms_results)} PASS) ---")
    for r in lms_results:
        tag = "PASS" if r.ok else "FAIL"
        print(f"  [{tag}] ({r.actual:5s} == {r.expected:5s} | {r.elapsed_ms:7.1f} ms) {r.name}")
        print(f"         {r.details}")

    all_results = fndsa_results + lms_results
    passed = sum(1 for r in all_results if r.ok)
    unsat_cnt = sum(1 for r in all_results if r.expected == "UNSAT" and r.ok)
    sat_cnt = sum(1 for r in all_results if r.expected == "SAT" and r.ok)
    total_ms = (time.perf_counter() - t_total) * 1000

    print("\n" + "=" * 88)
    print(
        f"SUMMARY: {passed}/{len(all_results)} PASSED "
        f"({unsat_cnt} UNSAT formal proofs, {sat_cnt} SAT mutation/audit checks) "
        f"in {total_ms:.1f} ms"
    )
    print("=" * 88)
    return 0 if passed == len(all_results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
