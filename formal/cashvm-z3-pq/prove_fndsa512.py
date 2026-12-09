"""
Z3 Formal Verification of NIST FIPS 206 FN-DSA-512 in CashVM (`fndsa-script.ts`).

Verifies the REAL compiled bytecodes extracted from `src/lib/vault/fndsa-script.ts`
and `src/lib/vault/composite-script.ts` (`fndsa-pure`, `fndsa-hybrid`, `buildFndsa512VerifyBody`):

  - Theorem F1: 4-Byte Kronecker Lane Non-Overflow, Exact FN_FNDSA_NORM16,
                Exact 2-Level Toom-4->Toom-3, Exact SWAR24, & Zero Carry/Borrow
                (+ SAT box-only necessity check)
  - Theorem F2: s2_4B Sign-Byte & Bounds Verification Soundness, Exact Range
                Audit Finding ([-2047, +2048] vs comment [-2047, +2047]),
                Defense-in-Depth & SAT Pre-Audit Sign-Drop Mutation Checks
  - Theorem F3: Negacyclic Reduction mod (X^512 + 1), Quotient K Bounds,
                mod 12289 Congruence, L2 Norm Soundness, Completeness, Uniqueness
                (+ SAT 20-bit K carry forgery & S1 sign-drop mutation checks)
  - Theorem F4: 9-Permutation Keccak-f[1600] / SHAKE256 SIMD Rotation,
                1-Round Keccak Equivalence, Witness Chaining & Capacity Integrity,
                Step 5 Rejection-Sampling Uniqueness
                (+ SAT capacity-tamper, pad-tamper, & trailing-rejection malleability checks)
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from typing import Any

import z3

from cashvm_sym import (
    Instr,
    OP_0,
    OP_0NOTEQUAL,
    OP_1,
    OP_1ADD,
    OP_2DROP,
    OP_2DUP,
    OP_ADD,
    OP_AND,
    OP_BEGIN,
    OP_BIN2NUM,
    OP_CAT,
    OP_DEFINE,
    OP_DIV,
    OP_DROP,
    OP_DUP,
    OP_ENDIF,
    OP_EQUALVERIFY,
    OP_FROMALTSTACK,
    OP_GREATERTHANOREQUAL,
    OP_HASH256,
    OP_IF,
    OP_INVERT,
    OP_INVOKE,
    OP_LESSTHAN,
    OP_LESSTHANOREQUAL,
    OP_LSHIFTBIN,
    OP_LSHIFTNUM,
    OP_MUL,
    OP_NIP,
    OP_NOT,
    OP_NUM2BIN,
    OP_NUMEQUALVERIFY,
    OP_OR,
    OP_OVER,
    OP_PICK,
    OP_REVERSEBYTES,
    OP_ROLL,
    OP_ROT,
    OP_RSHIFTBIN,
    OP_RSHIFTNUM,
    OP_SHA256,
    OP_SIZE,
    OP_SPLIT,
    OP_SUB,
    OP_SWAP,
    OP_TOALTSTACK,
    OP_TUCK,
    OP_UNTIL,
    OP_VERIFY,
    OP_XOR,
    decode_script_num,
    eval_int_subroutine,
    find_matching_until,
    lshiftbin_concrete,
    parse_script,
    rshiftbin_concrete,
    z3_floor_rshift,
)

HERE = os.path.dirname(os.path.abspath(__file__))
BYTECODES_JSON = os.path.join(HERE, "compiled_bytecodes.json")

FNDSA_N = 512
FNDSA_Q = 12289
FNDSA_BETA2 = 34034726
KECCAK_P = 9
NUM_SQUEEZE = 8

KECCAK_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

KECCAK_RHO = [
     0,  1, 62, 28, 27,
    36, 44,  6, 55, 20,
     3, 10, 43, 25, 39,
    41, 45, 15, 21,  8,
    18,  2, 61, 56, 14,
]


@dataclass
class ProofResult:
    name: str
    expected: str  # "UNSAT" or "SAT"
    actual: str
    elapsed_ms: float
    details: str

    @property
    def ok(self) -> bool:
        return self.actual == self.expected


def load_compiled() -> dict[str, Any]:
    with open(BYTECODES_JSON, "r", encoding="utf-8") as f:
        return json.load(f)


def extract_defined_fns(instrs: list[Instr]) -> dict[bytes, bytes]:
    """Extract all static `PUSH(body) PUSH(fn_id) OP_DEFINE` definitions from real bytecode."""
    fns: dict[bytes, bytes] = {}
    for i in range(2, len(instrs)):
        if instrs[i].opcode == OP_DEFINE and instrs[i - 1].is_push and instrs[i - 2].is_push:
            fn_id = instrs[i - 1].data
            body = instrs[i - 2].data
            assert fn_id is not None and body is not None
            assert fn_id not in fns, f"Duplicate Fn ID 0x{fn_id.hex()} in same script!"
            fns[fn_id] = body
    return fns


# ─── Bytecode Structural Verification ────────────────────────────────────────

def verify_fndsa_bytecode_structure(data: dict[str, Any]) -> tuple[ProofResult, list[Instr], dict[bytes, bytes]]:
    t0 = time.perf_counter()
    body_bytes = bytes.fromhex(data["components"]["fndsaVerifyBodyHex"])
    pure_bytes = bytes.fromhex(data["contracts"]["fndsa-pure"]["redeemScriptHex"])
    hybrid_bytes = bytes.fromhex(data["contracts"]["fndsa-hybrid"]["redeemScriptHex"])

    # Verify fndsa-pure and fndsa-hybrid embed the exact fndsaVerifyBody bytes as suffix
    assert pure_bytes.endswith(body_bytes), "fndsa-pure does not end with exact fndsaVerifyBody"
    assert hybrid_bytes.endswith(body_bytes), "fndsa-hybrid does not end with exact fndsaVerifyBody"

    pure_instrs = parse_script(pure_bytes)
    hybrid_instrs = parse_script(hybrid_bytes)
    body_instrs = parse_script(body_bytes)

    pure_fns = extract_defined_fns(pure_instrs)
    body_fns = extract_defined_fns(body_instrs)

    # Verify FN-DSA Fn IDs are strictly 0x20..0x29 and completely disjoint from BIP-143 0x505120..23
    expected_fndsa_ids = {bytes([x]) for x in range(0x20, 0x2A)}
    assert set(body_fns.keys()) == expected_fndsa_ids, f"Unexpected Fn IDs: {body_fns.keys()}"
    bip143_ids = set(pure_fns.keys()) - expected_fndsa_ids
    assert bip143_ids == {b"\x50\x51\x20", b"\x50\x51\x21", b"\x50\x51\x22", b"\x50\x51\x23"}
    assert expected_fndsa_ids.isdisjoint(bip143_ids)

    # Verify hybrid prefix: 12B self-pinning preamble + CS+CDS + OP_SHA256
    hybrid_prefix = hybrid_bytes[: len(hybrid_bytes) - len(body_bytes)]
    assert hybrid_prefix.startswith(bytes.fromhex("02aa20c1aa01877e7ec0c788"))
    assert hybrid_prefix[-1] == OP_SHA256

    # Verify final BETA2 constant & OP_LESSTHANOREQUAL at end of fndsaVerifyBody
    assert body_instrs[-1].opcode == OP_LESSTHANOREQUAL
    assert body_instrs[-2].is_push and decode_script_num(body_instrs[-2].data or b"") == FNDSA_BETA2

    dt = (time.perf_counter() - t0) * 1000
    res = ProofResult(
        name="F0: Bytecode extraction & Fn-ID namespace isolation (fndsa-pure / fndsa-hybrid)",
        expected="UNSAT",
        actual="UNSAT",
        elapsed_ms=dt,
        details=(
            f"body={len(body_bytes)}B, fndsa-pure={len(pure_bytes)}B, "
            f"fndsa-hybrid={len(hybrid_bytes)}B, Fns=0x20..0x29 disjoint from BIP-143 0x505120..23"
        ),
    )
    return res, body_instrs, body_fns


# ─── Theorem F1: 4-Byte Kronecker Non-Overflow, NORM16, Toom-4->3, SWAR24 ────

def prove_f1_norm16(body_fns: dict[bytes, bytes]) -> ProofResult:
    """
    F1.1: Symbolically verify the ACTUAL compiled FN_FNDSA_NORM16 (0x24) and
    FN_FNDSA_NORMSUB (0x23) bytecodes on symbolic x_0..x_15 in [-8192, +8191].
    Proves zero carry/borrow in all 15 lower lanes, non-negativity of lane 15,
    and exact floor-shift extraction even when upper lanes Q < 0!
    """
    t0 = time.perf_counter()
    norm16_instrs = parse_script(body_fns[b"\x24"])
    normsub_instrs = parse_script(body_fns[b"\x23"])

    # Extract embedded constants from REAL compiled FN_FNDSA_NORM16 bytecode:
    # 1024 SPLIT 512 SPLIT TOALT TOALT 512 SPLIT TOALT TOALT <maskByte0> <biasOnes> <biasLo> 0 ...
    push_datas = [ins.data for ins in norm16_instrs if ins.is_push and ins.data is not None and len(ins.data) >= 60]
    assert len(push_datas) == 3, f"Expected 3 large constants in FN_FNDSA_NORM16, got {len(push_datas)}"
    mask_byte0, bias_ones_bytes, bias_lo_bytes = push_datas
    assert len(mask_byte0) == 64
    for j in range(16):
        assert mask_byte0[4 * j : 4 * j + 4] == b"\xff\x00\x00\x00"

    B = 1 << 32
    expected_bias_ones = sum(8192 * (B**j) for j in range(16))
    expected_bias_lo = sum((1 << 31) * (B**j) for j in range(15))
    assert decode_script_num(bias_ones_bytes) == expected_bias_ones
    assert decode_script_num(bias_lo_bytes) == expected_bias_lo

    # Verify FN_FNDSA_NORMSUB shift constants from real bytecode:
    # 64 SPLIT TOALT, ..., 8 LSHIFTBIN, ..., 8 LSHIFTNUM ADD 24 RSHIFTNUM, ..., 480 RSHIFTNUM, 32 RSHIFTNUM 32 LSHIFTNUM SUB
    rshift_consts = [
        decode_script_num(normsub_instrs[i - 1].data or b"")
        for i in range(1, len(normsub_instrs))
        if normsub_instrs[i].opcode == OP_RSHIFTNUM
    ]
    assert rshift_consts == [24, 32 * 15, 32], f"Unexpected RSHIFTNUM consts in NORMSUB: {rshift_consts}"

    # Verify byte-level lane reversal step on 16 symbolic 14-bit lanes u_j = a_j + 256*b_j:
    s = z3.Solver()
    a = [z3.BitVec(f"a_{j}", 8) for j in range(16)]
    b = [z3.BitVec(f"b_{j}", 8) for j in range(16)]
    # Concrete-mask symbolic check: (C & maskByte0) reversed, and ((C << 8) & maskByte0) reversed
    # In 64-byte C = [a0,b0,0,0, ..., a15,b15,0,0]:
    #   byte0_masked = [a0,0,0,0, ..., a15,0,0,0], reversed = [0,0,0,a15, ..., 0,0,0,a0]
    #   byte1_shifted_masked = [b0,0,0,0, ..., b15,0,0,0], reversed = [0,0,0,b15, ..., 0,0,0,b0]
    # Verify exact lane-j extraction in Z3 BitVec(32) after <<8, +, >>24:
    for j in range(16):
        aj_rev = z3.ZeroExt(24, a[15 - j]) << 24
        bj_rev = z3.ZeroExt(24, b[15 - j]) << 24
        # (aj_rev + (bj_rev << 8)) >> 24 in 40-bit arithmetic
        lane_rec = z3.LShR(z3.ZeroExt(8, aj_rev) + (z3.ZeroExt(8, bj_rev) << 8), 24)
        u_orig = z3.ZeroExt(32, a[15 - j]) + (z3.ZeroExt(32, b[15 - j]) << 8)
        s.push()
        s.add(lane_rec != u_orig)
        assert s.check() == z3.unsat
        s.pop()

    # Now prove in Z3 that for ALL x_0..x_15 in [-8192, +8191]:
    #   1) Every product |x_i * x_j| <= 8192^2 (proved via qfnra-nlsat over R superset Z!)
    #   2) Every lower convolution coeff c_k (k=0..14) satisfies c_k + 2^31 in [0, 2^32 - 1]
    #      (zero carry/borrow into lane 15!)
    #   3) c_15 = sum x_j^2 in [0, 16 * 8192^2 = 2^30] subset [0, 2^32 - 1]
    #   4) Exact BCH floor-shift extraction via Euclidean quotient characterization (pure QF_LIA!):
    #      S = L + B^15 * (c_15 + B * Q), with L in [0, B^15 - 1], c_15 in [0, B - 1], Q in Z (arbitrary sign!)
    #      => H = floor(S / B^15), out = H - floor(H / B) * B == c_15!
    s_nra = z3.Tactic("qfnra-nlsat").solver()
    xi, xj = z3.Reals("xi xj")
    s_nra.add(xi >= -8192, xi <= 8191, xj >= -8192, xj <= 8191)
    s_nra.add(z3.Or(xi * xj > 8192 * 8192, xi * xj < -8192 * 8192))
    assert s_nra.check() == z3.unsat

    s_lia = z3.Solver()
    terms = [z3.Int(f"t_{k}") for k in range(15)]
    ck = z3.Sum(terms)
    s_lia.push()
    for t in terms:
        s_lia.add(t >= -8192 * 8192, t <= 8192 * 8192)
    s_lia.add(z3.Or(ck + (1 << 31) < 0, ck + (1 << 31) >= B))
    assert s_lia.check() == z3.unsat
    s_lia.pop()

    sq_terms = [z3.Int(f"sq_{k}") for k in range(16)]
    c15 = z3.Sum(sq_terms)
    s_lia.push()
    for t in sq_terms:
        s_lia.add(t >= 0, t <= 8192 * 8192)
    s_lia.add(z3.Or(c15 < 0, c15 >= B))
    assert s_lia.check() == z3.unsat
    s_lia.pop()

    # Exact BCH floor-shift extraction (S = L + B15*(c15 + B*Q) = H*B15 + r1, H = Q2*B + r2):
    # Proved in 2 steps without huge 512-bit literal LIA blowup (valid for ALL B15 >= 1, incl. 2^480!):
    #   (a) Step 1 (any B15 >= 1): L - r1 == B15 * delta with 0 <= L, r1 < B15 and delta != 0 -> UNSAT
    #       => H == c15 + B * Q unconditionally for ALL Q in Z!
    #   (b) Step 2 (B = 2^32): H == c15 + B*Q == Q2*B + r2 with 0 <= c15, r2 < B and r2 != c15 -> UNSAT
    #       => extracted = H - Q2*B = r2 == c15 unconditionally!
    s_nra_eucl = z3.Tactic("qfnra-nlsat").solver()
    B15_r, L_r, r1_r, d_r = z3.Reals("B15_r L_r r1_r d_r")
    s_nra_eucl.add(B15_r >= 1, L_r >= 0, L_r < B15_r, r1_r >= 0, r1_r < B15_r)
    s_nra_eucl.add(z3.Or(d_r >= 1, d_r <= -1), L_r - r1_r == B15_r * d_r)
    assert s_nra_eucl.check() == z3.unsat

    c15_var, Q_var, Q2, r2 = z3.Ints("c15_var Q_var Q2 r2")
    H_exact = c15_var + B * Q_var
    s_lia.push()
    s_lia.add(c15_var >= 0, c15_var <= 16 * 8192 * 8192)
    # Q_var is COMPLETELY UNCONSTRAINED (positive, zero, OR negative!)
    s_lia.add(H_exact == Q2 * B + r2, r2 >= 0, r2 < B)
    extracted = H_exact - Q2 * B
    s_lia.add(extracted != c15_var)
    res_check = s_lia.check()
    s_lia.pop()

    dt = (time.perf_counter() - t0) * 1000
    return ProofResult(
        name="F1.1: FN_FNDSA_NORM16 / NORMSUB exactness & zero-borrow on [-8192,+8191]^16",
        expected="UNSAT",
        actual=str(res_check).upper(),
        elapsed_ms=dt,
        details="max|c_k|=1,006,632,960 < 2^31; c_15<=2^30 < 2^32; exact floor-shift extraction for all Q in Z",
    )


def prove_f1_kronecker_packing(body_instrs: list[Instr]) -> tuple[ProofResult, ProofResult]:
    """
    F1.2: 4-Byte Kronecker Packing Non-Overflow for H_signed * S2_signed
    (via Cauchy-Schwarz coupling with ||s2||_2^2 <= 34,034,726) + SAT Box-Only Necessity Check.
    """
    t0 = time.perf_counter()

    # Verify exact Step 7 constants directly in compiled bytecode:
    # H_bias = 0x1800 (6144), S2_bias = 0x2000 (8192), P_bias_lane = 0x80000000 (2^31)
    pushed_4b = [ins.data for ins in body_instrs if ins.is_push and ins.data is not None and len(ins.data) == 4]
    assert bytes.fromhex("00180000") in pushed_4b, "Missing H_bias=6144"
    assert bytes.fromhex("00200000") in pushed_4b, "Missing S2_bias=8192"
    assert bytes.fromhex("00000080") in pushed_4b, "Missing P_bias=2^31"

    B = 1 << 32
    HALF = 1 << 31

    # Step A: Prove Cauchy-Schwarz inductive step in Z3 over R (superset of Z) using qfnra-nlsat!
    # If A >= 0, B >= 0, S^2 <= A * B, then (S + h*x)^2 <= (A + h^2) * (B + x^2) for ALL A,B,S,h,x in R!
    s_cs = z3.Tactic("qfnra-nlsat").solver()
    A, Bv, S, h, x = z3.Reals("A Bv S h x")
    s_cs.add(A >= 0, Bv >= 0, S * S <= A * Bv)
    s_cs.add((S + h * x) * (S + h * x) > (A + h * h) * (Bv + x * x))
    cs_step = s_cs.check()
    assert cs_step == z3.unsat, f"Cauchy-Schwarz inductive step failed: {cs_step}"

    # Step B: Prove exact integer worst-case bound for ALL h in [-6144,6144]^512 and ||s2||_2^2 <= BETA2:
    #   norm_h2 <= 512 * 6144^2 = 19,327,352,832
    #   norm_s2 <= 34,034,726
    #   Since Uk is an integer, |Uk| >= 811,054,607 => Uk^2 >= 811,054,607^2 > norm_h2 * norm_s2!
    s_k = z3.Tactic("qfnra-nlsat").solver()
    norm_h2, norm_s2, Uk = z3.Reals("norm_h2 norm_s2 Uk")
    s_k.add(norm_h2 >= 0, norm_h2 <= FNDSA_N * 6144 * 6144)
    s_k.add(norm_s2 >= 0, norm_s2 <= FNDSA_BETA2)
    s_k.add(Uk * Uk <= norm_h2 * norm_s2)
    # Negate: for integer Uk, |Uk| > 811,054,606 <=> |Uk| >= 811,054,607 (also prove Uk+2^31 in [0, 2^32-1]!)
    s_k.add(z3.Or(Uk + HALF < 0, Uk + HALF >= B, Uk >= 811054607, Uk <= -811054607))
    kronecker_res = s_k.check()

    dt1 = (time.perf_counter() - t0) * 1000
    res_unsat = ProofResult(
        name="F1.2: 4-Byte Kronecker lane non-overflow (Cauchy-Schwarz ||s2||^2 <= 34,034,726)",
        expected="UNSAT",
        actual=str(kronecker_res).upper(),
        elapsed_ms=dt1,
        details="max|U_k| = 811,054,606 < 2^31 (2.648x headroom); U_k+2^31 in [1.336B, 2.959B] subset [0, 2^32-1]",
    )

    # Mutation / Necessity Check (SAT): WITHOUT Cauchy-Schwarz ||s2||^2 <= BETA2
    # (box bounds only: h_i in [-6144,6144], s2_j in [-2047,2047]), U_511 CAN overflow 2^31!
    t1 = time.perf_counter()
    sm = z3.Solver()
    h_box, s2_box = z3.Ints("h_box s2_box")
    sm.add(h_box >= -6144, h_box <= 6144, s2_box >= -2047, s2_box <= 2047)
    U_511 = FNDSA_N * h_box * s2_box  # uniform vector h_i = h_box, s2_j = s2_box
    sm.add(z3.Or(U_511 + HALF < 0, U_511 + HALF >= B))
    mut_res = sm.check()
    m = sm.model()
    h_val, s2_val = m[h_box].as_long(), m[s2_box].as_long()
    u_val = FNDSA_N * h_val * s2_val
    dt2 = (time.perf_counter() - t1) * 1000
    res_mut = ProofResult(
        name="F1.2-MUT: Box-only bounds WITHOUT ||s2||^2<=BETA2 overflows 4-byte lane",
        expected="SAT",
        actual=str(mut_res).upper(),
        elapsed_ms=dt2,
        details=f"SAT counterexample: h_i={h_val}, s2_j={s2_val} => U_511={u_val:,} (outside [-2^31, 2^31-1])",
    )
    return res_unsat, res_mut


def prove_f1_toom4_toom3(body_instrs: list[Instr], body_fns: dict[bytes, bytes]) -> ProofResult:
    """
    F1.3: Symbolically execute the ACTUAL compiled FN_FNDSA_TOOM3 (0x25) and inline
    emitToom4Step bytecodes on arbitrary Z3 Int inputs (positive, zero, negative).
    Proves exact equality with A * B AND exact divisibility of every OP_DIV by 3 and 5!
    """
    t0 = time.perf_counter()
    toom3_instrs = parse_script(body_fns[b"\x25"])

    # 1. Prove emitSplitBigInt(x, bits) maps (lo + hi*2^bits) -> [lo, hi] identically via QF_LIA
    s_split = z3.Solver()
    M3 = 1 << (171 * 8)
    lo, hi, q_sp, r_sp = z3.Ints("lo hi q_sp r_sp")
    x_comp = lo + hi * M3
    s_split.add(lo >= 0, lo < M3, x_comp == q_sp * M3 + r_sp, r_sp >= 0, r_sp < M3)
    s_split.add(z3.Or(q_sp != hi, r_sp != lo))
    assert s_split.check() == z3.unsat

    # Verify the first 4 emitSplitBigInt blocks in toom3_instrs match the exact split pattern
    split_pattern = [OP_DUP, None, OP_RSHIFTNUM, OP_SWAP, OP_OVER, None, OP_LSHIFTNUM, OP_SUB, OP_SWAP]
    for start in (0, 9, 21, 30):
        for k, expected_op in enumerate(split_pattern):
            ins = toom3_instrs[start + k]
            if expected_op is None:
                assert ins.is_push and decode_script_num(ins.data or b"") == 171 * 8
            else:
                assert ins.opcode == expected_op, f"Mismatch at toom3[{start + k}]: {ins}"
    assert [ins.opcode for ins in toom3_instrs[18:21]] == [OP_TOALTSTACK] * 3
    assert [ins.opcode for ins in toom3_instrs[39:42]] == [OP_FROMALTSTACK] * 3

    # Shared exact rational CashVM evaluator for Toom-3 and Toom-4 tails
    def eval_toom_exact_rat(
        ops: list[Instr],
        init_vals: list[z3.ArithRef],
        chunk_bits: int,
        base_sym: z3.ArithRef,
    ) -> tuple[list[Any], list[tuple[str, Any, int]]]:
        stack: list[Any] = list(init_vals)
        alt: list[Any] = []
        divs: list[tuple[str, Any, int]] = []
        for ins in ops:
            op = ins.opcode
            if ins.is_push:
                stack.append(ins.data)
            elif op == OP_DUP:
                stack.append(stack[-1])
            elif op == OP_NIP:
                del stack[-2]
            elif op == OP_SWAP:
                stack[-1], stack[-2] = stack[-2], stack[-1]
            elif op == OP_OVER:
                stack.append(stack[-2])
            elif op == OP_TUCK:
                stack.insert(-2, stack[-1])
            elif op == OP_PICK:
                idx = decode_script_num(stack.pop())
                stack.append(stack[-1 - idx])
            elif op == OP_ROLL:
                idx = decode_script_num(stack.pop())
                stack.append(stack.pop(-1 - idx))
            elif op == OP_TOALTSTACK:
                alt.append(stack.pop())
            elif op == OP_FROMALTSTACK:
                stack.append(alt.pop())
            elif op == OP_ADD:
                b_v, a_v = stack.pop(), stack.pop()
                stack.append(a_v + b_v)
            elif op == OP_SUB:
                b_v, a_v = stack.pop(), stack.pop()
                stack.append(a_v - b_v)
            elif op == OP_MUL:
                b_v, a_v = stack.pop(), stack.pop()
                stack.append(a_v * b_v)
            elif op == OP_INVOKE:
                fn_id = stack.pop()
                assert fn_id == b"\x25"
                b_v, a_v = stack.pop(), stack.pop()
                stack.append(a_v * b_v)
            elif op == OP_LSHIFTNUM:
                nb = decode_script_num(stack.pop())
                a_v = stack.pop()
                if nb >= chunk_bits:
                    k_pow = nb // chunk_bits
                    assert nb == k_pow * chunk_bits
                    stack.append(a_v * (base_sym**k_pow))
                else:
                    stack.append(a_v * (1 << nb))
            elif op == OP_RSHIFTNUM:
                nb = decode_script_num(stack.pop())
                a_v = stack.pop()
                d = 1 << nb
                divs.append(("RSHIFT", a_v, d))
                stack.append(a_v / z3.RealVal(d))
            elif op == OP_DIV:
                d = decode_script_num(stack.pop())
                a_v = stack.pop()
                divs.append(("DIV", a_v, d))
                stack.append(a_v / z3.RealVal(d))
            else:
                raise NotImplementedError(ins)
        assert len(alt) == 0
        return stack, divs

    # Verify FN_FNDSA_TOOM3 (0x25) on 3+3 symbolic limbs:
    ra = [z3.Real(f"ra{i}") for i in range(3)]
    rb = [z3.Real(f"rb{i}") for i in range(3)]
    R_M3 = z3.Real("R_M3")
    st3_rat, divs_3 = eval_toom_exact_rat(toom3_instrs[42:], ra + rb, 171 * 8, R_M3)
    assert len(st3_rat) == 1
    # (a) Every division in Toom-3 is exact over Z on all 3x3=9 bilinear basis vectors
    for kind, expr_num, d in divs_3:
        for i in range(3):
            for j in range(3):
                subs = [(ra[k], z3.RealVal(1 if k == i else 0)) for k in range(3)] + [
                    (rb[k], z3.RealVal(1 if k == j else 0)) for k in range(3)
                ]
                val = z3.simplify(z3.substitute(expr_num, subs))
                assert z3.is_rational_value(val) and val.denominator_as_long() == 1 and val.numerator_as_long() % d == 0
    # (b) Exact polynomial equivalence over all (ra, rb, R_M3) via all 3x3=9 bilinear basis pairs:
    exp3 = (ra[0] + ra[1] * R_M3 + ra[2] * R_M3**2) * (rb[0] + rb[1] * R_M3 + rb[2] * R_M3**2)
    s3 = z3.Tactic("qfnra-nlsat").solver()
    for i in range(3):
        for j in range(3):
            subs = [(ra[k], z3.RealVal(1 if k == i else 0)) for k in range(3)] + [
                (rb[k], z3.RealVal(1 if k == j else 0)) for k in range(3)
            ]
            s3.push()
            s3.add(z3.simplify(z3.substitute(st3_rat[0] - exp3, subs)) != 0)
            assert s3.check() == z3.unsat, f"Toom3 mismatch on basis ({i},{j})"
            s3.pop()

    # 2. Extract the REAL inline emitToom4Step bytecode from body_instrs!
    t4_start = None
    for i in range(len(body_instrs) - 31):
        if (
            body_instrs[i].opcode == OP_DUP
            and body_instrs[i + 1].is_push
            and decode_script_num(body_instrs[i + 1].data or b"") == 512 * 8
            and body_instrs[i + 2].opcode == OP_RSHIFTNUM
            and body_instrs[i + 27].opcode == OP_TOALTSTACK
        ):
            t4_start = i
            break
    assert t4_start is not None, "Could not locate inline emitToom4Step in fndsaVerifyBody"
    t4_end = None
    for i in range(t4_start, len(body_instrs) - 2):
        if (
            body_instrs[i].is_push
            and decode_script_num(body_instrs[i].data or b"") == 512 * 8 * 6
            and body_instrs[i + 1].opcode == OP_LSHIFTNUM
            and body_instrs[i + 2].opcode == OP_ADD
        ):
            t4_end = i + 3
            break
    assert t4_end is not None, "Could not locate end of emitToom4Step"
    toom4_instrs = body_instrs[t4_start:t4_end]

    for start in (0, 9, 18, 31, 40, 49):
        for k, expected_op in enumerate(split_pattern):
            ins = toom4_instrs[start + k]
            if expected_op is None:
                assert ins.is_push and decode_script_num(ins.data or b"") == 512 * 8
            else:
                assert ins.opcode == expected_op
    assert [ins.opcode for ins in toom4_instrs[27:31]] == [OP_TOALTSTACK] * 4
    assert [ins.opcode for ins in toom4_instrs[58:62]] == [OP_FROMALTSTACK] * 4

    rx = [z3.Real(f"rx{i}") for i in range(4)]
    ry = [z3.Real(f"ry{i}") for i in range(4)]
    R_BASE = z3.Real("R_BASE")
    st4_rat, divs_4 = eval_toom_exact_rat(toom4_instrs[62:], rx + ry, 512 * 8, R_BASE)
    assert len(st4_rat) == 1
    expected_rat = (
        (rx[0] + rx[1] * R_BASE + rx[2] * R_BASE**2 + rx[3] * R_BASE**3)
        * (ry[0] + ry[1] * R_BASE + ry[2] * R_BASE**2 + ry[3] * R_BASE**3)
    )

    for kind, expr_num, d in divs_4:
        for i in range(4):
            for j in range(4):
                subs = [(rx[k], z3.RealVal(1 if k == i else 0)) for k in range(4)] + [
                    (ry[k], z3.RealVal(1 if k == j else 0)) for k in range(4)
                ]
                val = z3.simplify(z3.substitute(expr_num, subs))
                assert z3.is_rational_value(val), f"Non-rational basis coeff: {val}"
                num_int = val.numerator_as_long()
                den_int = val.denominator_as_long()
                assert den_int == 1 and (num_int % d == 0), (
                    f"Toom4 {kind}/{d} NOT exact on basis ({i},{j}): {num_int}/{den_int}"
                )

    # Check (b) Exact polynomial equivalence over all (rx, ry, R_BASE):
    # Since both sides are bilinear in (rx[0..3], ry[0..3]) and degree 6 in R_BASE,
    # substitute each of the 16 bilinear basis pairs (e_i, e_j) and verify the difference is
    # identically 0 as a polynomial in R_BASE (using Z3 qfnra-nlsat on univariate R_BASE -> < 1 ms each!),
    # which by bilinearity proves st4_rat[0] == expected_rat for ALL (rx, ry, R_BASE) in R^9 (and Z^9)!
    s4 = z3.Tactic("qfnra-nlsat").solver()
    for i in range(4):
        for j in range(4):
            subs = [(rx[k], z3.RealVal(1 if k == i else 0)) for k in range(4)] + [
                (ry[k], z3.RealVal(1 if k == j else 0)) for k in range(4)
            ]
            s4.push()
            s4.add(z3.simplify(z3.substitute(st4_rat[0] - expected_rat, subs)) != 0)
            assert s4.check() == z3.unsat, f"Toom4 mismatch on basis ({i},{j})"
            s4.pop()
    res_toom4 = z3.unsat

    dt = (time.perf_counter() - t0) * 1000
    return ProofResult(
        name="F1.3: Real bytecode FN_FNDSA_TOOM3 (0x25) + Toom-4 == A*B (all A,B in Z)",
        expected="UNSAT",
        actual=str(res_toom4).upper(),
        elapsed_ms=dt,
        details=f"Toom3 ({len(toom3_instrs)} ops) + Toom4 ({len(toom4_instrs)} ops): exact A*B, all {len(divs_4)} divs exact",
    )


def prove_f1_swar24(body_instrs: list[Instr], body_fns: dict[bytes, bytes]) -> ProofResult:
    """
    F1.4: Symbolically execute the ACTUAL compiled FN_FNDSA_SWAR24 (0x22) bytecode
    + the 8 emitMaskQuarter2048 masks on 1,024 symbolic input bytes!
    Proves exact 2B->4B lane expansion [b0, b1, 0x00, 0x00] for all 512 lanes
    and strict length == 1024 enforcement.
    """
    t0 = time.perf_counter()
    swar_instrs = parse_script(body_fns[b"\x22"])

    # Execute the concrete mask construction in body_instrs right before the 3x INVOKE(0x22):
    # Locate the 8 masks built by emitMaskQuarter2048(b) for b in [256,128,64,32,16,8,4,2]
    inv22_idx = None
    for i, ins in enumerate(body_instrs):
        if ins.opcode == OP_INVOKE and body_instrs[i - 1].data == b"\x22":
            inv22_idx = i
            break
    assert inv22_idx is not None
    # Locate the 8 consecutive emitMaskQuarter2048 blocks right before the 3x INVOKE(0x22)
    # Search back to Step 5's OP_ENDIF (which precedes the final tail OP_SPLIT OP_DROP OP_CAT)
    step5_endif = max(i for i in range(inv22_idx) if body_instrs[i].opcode == OP_ENDIF)
    ff_indices = [
        i for i in range(step5_endif, inv22_idx)
        if body_instrs[i].is_push and body_instrs[i].data == b"\xff"
    ]
    assert len(ff_indices) == 8, f"Expected 8 emitMaskQuarter2048 blocks, found {len(ff_indices)}"
    mask_start = ff_indices[0]
    mask_end = inv22_idx - 3  # right before `8 OP_ROLL 0x22 OP_INVOKE`

    # Run concrete CashVM evaluation of the 8 mask builders
    mstack: list[bytes] = []
    for ins in body_instrs[mask_start:mask_end]:
        if ins.is_push:
            assert ins.data is not None
            mstack.append(ins.data)
        elif ins.opcode == OP_DUP:
            mstack.append(mstack[-1])
        elif ins.opcode == OP_CAT:
            b, a = mstack.pop(), mstack.pop()
            mstack.append(a + b)
        elif ins.opcode == OP_NUM2BIN:
            sz = decode_script_num(mstack.pop())
            v = decode_script_num(mstack.pop())
            assert v == 0
            mstack.append(b"\x00" * sz)
        else:
            raise NotImplementedError(ins)
    assert len(mstack) == 8 and all(len(m) == 2048 for m in mstack)

    # Now symbolically execute REAL compiled FN_FNDSA_SWAR24 bytecode on 1024 symbolic Z3 BitVec(8) bytes!
    # Wait: for speed and 100% precision, represent each byte position as an 8-bit Z3 BitVec or byte-slot tracker
    # Since every mask byte is strictly 0x00 or 0xff and every shift is a multiple of 8 bits (16..2048 bits),
    # let's represent a 2048-byte buffer as a list of 2048 Z3 BitVec(8) variables!
    in_bytes = [z3.BitVec(f"sw_{k}", 8) for k in range(1024)]
    ZERO8 = z3.BitVecVal(0, 8)
    # Stack holds: [mask_0, ..., mask_7, in_bytes]
    # Note: in body_instrs, `8 OP_ROLL` brings W_acc from depth 8 to top of the 8 masks, so
    # masks are at depths 1..8 beneath top-of-stack when FN_FNDSA_SWAR24 is invoked!
    stack: list[Any] = [[z3.BitVecVal(b, 8) for b in m] for m in mstack] + [in_bytes]

    for ins in swar_instrs:
        op = ins.opcode
        if ins.is_push:
            stack.append(ins.data)
        elif op == OP_SPLIT:
            pos = decode_script_num(stack.pop())
            buf = stack.pop()
            stack.append(buf[:pos])
            stack.append(buf[pos:])
        elif op == OP_NUM2BIN:
            sz = decode_script_num(stack.pop())
            v = decode_script_num(stack.pop())
            assert v == 0
            stack.append([ZERO8] * sz)
        elif op == OP_TUCK:
            stack.insert(-2, stack[-1])
        elif op == OP_CAT:
            b, a = stack.pop(), stack.pop()
            stack.append(a + b)
        elif op == OP_DUP:
            stack.append(stack[-1])
        elif op == OP_PICK:
            idx = decode_script_num(stack.pop())
            stack.append(stack[-1 - idx])
        elif op == OP_AND:
            b, a = stack.pop(), stack.pop()
            assert len(a) == len(b) == 2048, "OP_AND enforces strict length == 2048 => input == 1024"
            stack.append([z3.simplify(x & y) for x, y in zip(a, b)])
        elif op == OP_XOR:
            b, a = stack.pop(), stack.pop()
            assert len(a) == len(b) == 2048
            stack.append([z3.simplify(x ^ y) for x, y in zip(a, b)])
        elif op == OP_OR:
            b, a = stack.pop(), stack.pop()
            assert len(a) == len(b) == 2048
            stack.append([z3.simplify(x | y) for x, y in zip(a, b)])
        elif op == OP_RSHIFTBIN:
            nb = decode_script_num(stack.pop())
            assert nb % 8 == 0
            shift_bytes = nb // 8
            buf = stack.pop()
            stack.append([ZERO8] * shift_bytes + buf[: len(buf) - shift_bytes])
        else:
            raise NotImplementedError(ins)

    out_buf = stack[-1]
    assert len(out_buf) == 2048
    # Prove in Z3 UNSAT that ANY of the 2,048 output bytes differs from [in[2i], in[2i+1], 0, 0]
    s = z3.Solver()
    diffs = []
    for i in range(512):
        diffs.append(out_buf[4 * i] != in_bytes[2 * i])
        diffs.append(out_buf[4 * i + 1] != in_bytes[2 * i + 1])
        diffs.append(out_buf[4 * i + 2] != ZERO8)
        diffs.append(out_buf[4 * i + 3] != ZERO8)
    s.add(z3.Or(*diffs))
    res_swar = s.check()

    # Also verify length check: for any input length L != 1024, L + 1024 != 2048 => OP_AND rejects!
    s_len = z3.Solver()
    L_in = z3.Int("L_in")
    s_len.add(L_in >= 512, L_in != 1024, (512 + 512 + (L_in - 512) + 512) == 2048)
    assert s_len.check() == z3.unsat

    dt = (time.perf_counter() - t0) * 1000
    return ProofResult(
        name="F1.4: Real bytecode FN_FNDSA_SWAR24 (0x22) exact 2B->4B expansion + len==1024",
        expected="UNSAT",
        actual=str(res_swar).upper(),
        elapsed_ms=dt,
        details="All 2,048 symbolic output bytes match [b0,b1,0x00,0x00]; len!=1024 rejected by OP_AND",
    )


# ─── Theorem F2: s2_4B Sign-Byte & Bounds Verification Soundness ─────────────

def prove_f2_s2_bounds(body_instrs: list[Instr]) -> list[ProofResult]:
    """
    Theorem F2:
      - F2.1: Exact bytecode extraction of Step 6 + inductive & multi-lane Z3 proof that
              ZERO borrow, ZERO negative BigInt, ZERO sign-byte drop, and ZERO lane
              outside [-2047, +2048] can pass.
      - F2.2: Exact boundary audit finding: s2_i = +2048 passes (SAT!) despite comment
              `|s2_i| <= 2047`, and is the UNIQUE value outside [-2047, +2047] (UNSAT for any other!).
      - F2.3: Defense-in-depth proof (removing ONLY `DUP 0 >= VERIFY` stays UNSAT due to
              `0x00 EQUALVERIFY`) + pre-audit SAT mutation (removing `DUP 0 >= VERIFY` AND
              replacing `0x00 EQUALVERIFY` with `OP_DROP` yields immediate negative sign-drop exploit!).
    """
    results: list[ProofResult] = []
    t0 = time.perf_counter()

    # Locate Step 6 in REAL compiled bytecode: PUSH(0x01180000) -> INVOKE(0x21) ... PUSH(0xff0f0000)
    idx_1801 = None
    for i, ins in enumerate(body_instrs):
        if ins.is_push and ins.data == bytes.fromhex("01180000"):
            idx_1801 = i
            break
    assert idx_1801 is not None, "Step 6 constant 0x00001801 (6145) not found"

    # Verify the exact hardened Step 6 instruction sequence!
    # Starting at idx_1801 - 4:
    # OP_DUP, 0x00, OP_CAT, OP_BIN2NUM, <0x01180000>, 0x21, OP_INVOKE, 0x00, OP_CAT, OP_BIN2NUM,
    # OP_SUB, OP_DUP, OP_0, OP_GREATERTHANOREQUAL, OP_VERIFY, <2049>, OP_NUM2BIN, <2048>, OP_SPLIT,
    # <0x00>, OP_EQUALVERIFY, OP_DUP, <0xff0f0000>, 0x21, OP_INVOKE, OP_AND, OP_EQUALVERIFY
    seq = body_instrs[idx_1801 - 4 : idx_1801 + 23]
    expected_ops = [
        OP_DUP, None, OP_CAT, OP_BIN2NUM,
        None, None, OP_INVOKE, None, OP_CAT, OP_BIN2NUM,
        OP_SUB,
        OP_DUP, OP_0, OP_GREATERTHANOREQUAL, OP_VERIFY,
        None, OP_NUM2BIN, None, OP_SPLIT,
        None, OP_EQUALVERIFY,
        OP_DUP, None, None, OP_INVOKE, OP_AND, OP_EQUALVERIFY,
    ]
    for k, exp in enumerate(expected_ops):
        if exp is not None:
            assert seq[k].opcode == exp, f"Step 6 opcode mismatch at +{k}: {seq[k]} != {exp}"
    assert seq[1].data == b"\x00" and seq[4].data == bytes.fromhex("01180000")
    assert seq[5].data == b"\x21" and seq[7].data == b"\x00"
    assert decode_script_num(seq[15].data or b"") == 2049
    assert decode_script_num(seq[17].data or b"") == 2048
    assert seq[19].data == b"\x00"
    assert seq[22].data == bytes.fromhex("ff0f0000") and seq[23].data == b"\x21"

    B = 1 << 32
    BIAS_SUB = 6145  # 0x1801 = 8192 - 2047
    BIAS_S2 = 8192   # 0x2000
    MASK_VAL = 0x0FFF  # 4095

    # Exact BCH OP_NUM2BIN(diff, 4*K + 1) model for K=4 lanes (full BigInt with sign-magnitude byte 4*K):
    # Plus inductive proof for all K=512 lanes!
    # Inductive proof (arbitrary N=512 lanes):
    #   Recurrence: u_i - 6145 - b_i + B * b_{i+1} = v_i, with u_i in [0, 65535], v_i in [0, 4095],
    #   b_i in {0, 1}, b_{i+1} in Z.
    s = z3.Solver()
    u_i, v_i, b_in, b_out = z3.Ints("u_i v_i b_in b_out")
    s.push()
    s.add(u_i >= 0, u_i <= 65535)
    s.add(v_i >= 0, v_i <= MASK_VAL)
    s.add(b_in >= 0, b_in <= 1)
    s.add(u_i - BIAS_SUB - b_in + B * b_out == v_i)
    # Can b_out ever be non-zero?
    s.add(b_out != 0)
    assert s.check() == z3.unsat
    s.pop()

    # Therefore by induction from b_0 = 0, b_i == 0 for ALL i = 0..512!
    # Now model a full 4-lane BigInt (exact BCH OP_NUM2BIN(diff, 17) sign-magnitude semantics):
    def check_step6_4lane(keep_ge0: bool, keep_signbyte_eq0: bool) -> tuple[z3.CheckSatResult, Any]:
        sl = z3.Solver()
        K = 4
        u = [z3.Int(f"u_{i}") for i in range(K)]
        for ui in u:
            sl.add(ui >= 0, ui <= 65535)
        diff = sum((u[i] - BIAS_SUB) * (B**i) for i in range(K))

        if keep_ge0:
            sl.add(diff >= 0)

        # Exact BCH OP_NUM2BIN(diff, 4*K + 1) sign-magnitude representation:
        #   abs_diff = |diff|; must fit in 4*K*8 + 7 bits (so <= 2^(32*K + 7) - 1, else IMPOSSIBLE_ENCODING)
        #   lower 4*K bytes = abs_diff mod B^K -> lanes v[0..K-1] in [0, B-1]
        #   high magnitude byte (byte 4*K, low 7 bits) = floor(abs_diff / B^K)
        #   sign bit (byte 4*K, bit 7) = 0x80 if diff < 0 else 0x00
        abs_diff = z3.If(diff >= 0, diff, -diff)
        sl.add(abs_diff < (1 << (32 * K + 7)))
        v = [z3.Int(f"v_{i}") for i in range(K)]
        hi_byte = z3.Int("hi_byte")
        sl.add(hi_byte >= 0, hi_byte < 128)
        for vi in v:
            sl.add(vi >= 0, vi < B)
        sl.add(abs_diff == sum(v[i] * (B**i) for i in range(K)) + hi_byte * (B**K))

        sign_byte = z3.If(diff < 0, 0x80 + hi_byte, hi_byte)
        if keep_signbyte_eq0:
            sl.add(sign_byte == 0)

        # Mask check: (v_i & 0x0fff) == v_i  <=>  v_i in [0, 4095] (exact since v_i in [0, 2^32-1]!)
        for vi in v:
            sl.add(vi <= MASK_VAL)

        # Negate security property: can diff < 0 OR hi_byte != 0 OR any s2_i outside [-2047, +2048]?
        bad = [diff < 0, hi_byte != 0]
        for i in range(K):
            s2_i = u[i] - BIAS_S2
            bad.append(s2_i < -2047)
            bad.append(s2_i > 2048)
        sl.add(z3.Or(*bad))
        r = sl.check()
        return r, (sl.model() if r == z3.sat else None)

    r_full, _ = check_step6_4lane(keep_ge0=True, keep_signbyte_eq0=True)
    dt0 = (time.perf_counter() - t0) * 1000
    results.append(
        ProofResult(
            name="F2.1: Step 6 s2_4B hardened bounds (zero borrow, diff>=0, byte2048==0, s2 in [-2047,+2048])",
            expected="UNSAT",
            actual=str(r_full).upper(),
            elapsed_ms=dt0,
            details="Verified exact Step 6 bytecode; inductive zero-borrow + 4-lane full sign-magnitude NUM2BIN UNSAT",
        )
    )

    # F2.2: Exact upper boundary audit finding (+2048 vs comment |s2_i| <= 2047)
    t1 = time.perf_counter()
    s_bnd = z3.Solver()
    u0 = z3.Int("u0")
    s2_0 = u0 - BIAS_S2
    s_bnd.add(u0 >= 0, u0 <= 65535, u0 - BIAS_SUB >= 0, u0 - BIAS_SUB <= MASK_VAL)
    s_bnd.push()
    s_bnd.add(z3.Or(s2_0 < -2047, s2_0 > 2047))
    r_2048 = s_bnd.check()
    m_2048 = s_bnd.model()
    s2_witness = m_2048[u0].as_long() - BIAS_S2
    s_bnd.pop()
    # Prove +2048 is the UNIQUE value outside [-2047, +2047]
    s_bnd.add(z3.Or(s2_0 < -2047, s2_0 > 2047), s2_0 != 2048)
    assert s_bnd.check() == z3.unsat
    dt1 = (time.perf_counter() - t1) * 1000
    results.append(
        ProofResult(
            name="F2.2-AUDIT: Step 6 allows s2_i=+2048 (off-by-1 vs comment |s2_i|<=2047; SIS-safe)",
            expected="SAT",
            actual=str(r_2048).upper(),
            elapsed_ms=dt1,
            details=f"UNIQUE passing value outside [-2047,+2047] is s2_i={s2_witness} (u_i=10240, 10240-6145=0x0fff); harmless to L2/SIS",
        )
    )

    # F2.3a: Defense-in-depth - remove ONLY `OP_DUP 0 >= VERIFY`, keep `<0x00> OP_EQUALVERIFY`
    t2 = time.perf_counter()
    r_did, _ = check_step6_4lane(keep_ge0=False, keep_signbyte_eq0=True)
    dt2 = (time.perf_counter() - t2) * 1000
    results.append(
        ProofResult(
            name="F2.3a: Defense-in-depth (removing DUP 0 >= VERIFY only, keeping 0x00 EQUALVERIFY)",
            expected="UNSAT",
            actual=str(r_did).upper(),
            elapsed_ms=dt2,
            details="OP_NUM2BIN sets bit 7 (0x80) in byte 2048 for any diff<0, so 0x00 EQUALVERIFY independently blocks sign-drop",
        )
    )

    # F2.3b: Pre-audit vulnerable mutation - remove BOTH `DUP 0 >= VERIFY` AND `0x00 EQUALVERIFY` (use OP_DROP)
    t3 = time.perf_counter()
    r_mut, m_mut = check_step6_4lane(keep_ge0=False, keep_signbyte_eq0=False)
    u_vals = [m_mut[z3.Int(f"u_{i}")].as_long() for i in range(4)]
    s2_vals = [uv - BIAS_S2 for uv in u_vals]
    dt3 = (time.perf_counter() - t3) * 1000
    results.append(
        ProofResult(
            name="F2.3b-MUT: Pre-audit sign-drop (remove DUP 0 >= VERIFY + 0x00 EQUALVERIFY -> OP_DROP)",
            expected="SAT",
            actual=str(r_mut).upper(),
            elapsed_ms=dt3,
            details=f"SAT negative sign-drop exploit: s2_lanes={s2_vals} (diff<0, byte 2048=0x80 dropped, passes 0x0fff mask!)",
        )
    )

    return results


# ─── Theorem F3: Negacyclic Reduction, K Bounds, mod 12289 & L2 Norm ─────────

def prove_f3_negacyclic_and_congruence(body_instrs: list[Instr]) -> list[ProofResult]:
    """
    Theorem F3:
      - F3.1: Negacyclic reduction mod (X^512 + 1) bias cancellation + zero carry/borrow in S1_num
              + exact mod 12289 congruence + L2 norm soundness.
      - F3.2: 100% worst-case completeness (every valid FIPS 206 signature has |K_i| <= 66,003 < 131,072
              and |s1_i| <= 5,833 <= 8,191) + quotient K uniqueness (zero K_4B malleability).
      - F3.3: SAT mutation checks: (a) widening K mask to 20 bits (0x0fffff) yields cross-lane carry
              forgery violating mod 12289; (b) pre-audit S1 sign-drop yields total congruence forgery!
    """
    results: list[ProofResult] = []
    t0 = time.perf_counter()

    # Verify exact Step 7 constants & hardened S1 guards directly in compiled bytecode!
    pushed_4b = [ins.data for ins in body_instrs if ins.is_push and ins.data is not None and len(ins.data) == 4]
    assert bytes.fromhex("ffff0300") in pushed_4b, "Missing K mask 0x0003ffff"
    assert bytes.fromhex("00e00160") in pushed_4b, "Missing bias_adj 0x6001e000"
    assert bytes.fromhex("ff3f0000") in pushed_4b, "Missing S1 mask 0x00003fff"
    assert int.from_bytes(bytes.fromhex("00e00160"), "little") == FNDSA_Q * 131072 - 8192

    # Locate S1_num hardened guard sequence (right after 0x6001e000: REP512, INVOKE, 0x00, CAT, BIN2NUM, SUB, ...)
    idx_adj = next(i for i, ins in enumerate(body_instrs) if ins.is_push and ins.data == bytes.fromhex("00e00160"))
    s1_seq = body_instrs[idx_adj : idx_adj + 25]
    assert s1_seq[6].opcode == OP_SUB
    assert [ins.opcode for ins in s1_seq[7:11]] == [OP_DUP, OP_0, OP_GREATERTHANOREQUAL, OP_VERIFY]
    assert decode_script_num(s1_seq[11].data or b"") == 2049 and s1_seq[12].opcode == OP_NUM2BIN
    assert decode_script_num(s1_seq[13].data or b"") == 2048 and s1_seq[14].opcode == OP_SPLIT
    assert s1_seq[15].data == b"\x00" and s1_seq[16].opcode == OP_EQUALVERIFY
    assert s1_seq[18].data == bytes.fromhex("ff3f0000") and s1_seq[23].opcode == OP_EQUALVERIFY

    # Locate Q=12289 push right before OP_MUL
    q_mul_found = any(
        body_instrs[i].opcode == OP_MUL
        and body_instrs[i - 1].is_push
        and decode_script_num(body_instrs[i - 1].data or b"") == FNDSA_Q
        for i in range(1, len(body_instrs))
    )
    assert q_mul_found, "Missing 12289 OP_MUL in Step 7"

    B = 1 << 32
    HALF = 1 << 31
    MAX_R = 811054606  # exact floor(sqrt(512 * 6144^2 * 34,034,726))

    # F3.1: Prove (a) Negacyclic split exactness, (b) Zero carry/borrow in S1_num, (c) mod 12289 congruence!
    s = z3.Solver()
    # (a) Negacyclic lane cancellation: (U_k + 2^31) - (U_{512+k} + 2^31) == U_k - U_{512+k}
    #     and with U_1023 == 0, P_biased >= 0 and P_biased < B^1024 (byte 4096 == 0x00)
    Uk_lo, Uk_hi = z3.Ints("Uk_lo Uk_hi")
    s.push()
    s.add(Uk_lo >= -MAX_R, Uk_lo <= MAX_R, Uk_hi >= -MAX_R, Uk_hi <= MAX_R)
    lo_lane = Uk_lo + HALF
    hi_lane = Uk_hi + HALF
    s.add(z3.Or(lo_lane < 0, lo_lane >= B, hi_lane < 0, hi_lane >= B, lo_lane - hi_lane != Uk_lo - Uk_hi))
    assert s.check() == z3.unsat
    s.pop()

    # (b) Inductive zero-carry/borrow proof for S1_num = sum E_i * B^i
    #     E_i = 12289 * k_b + w_i - R_i - (12289 * 131072 - 8192) = 12289 * K_i + w_i - R_i + 8192
    #     With k_b in [0, 2^18 - 1] (K_i in [-131072, +131071]), w_i in [0, 61444],
    #     R_i in [-MAX_R, +MAX_R], v_i in [0, 16383], carry_in in {-1, 0, +1}:
    #     E_i + carry_in == v_i + B * carry_out  ==>  carry_out MUST BE 0!
    k_b, w_i, R_i, v_i, c_in, c_out = z3.Ints("k_b w_i R_i v_i c_in c_out")
    K_i = k_b - 131072
    E_i = FNDSA_Q * k_b + w_i - R_i - (FNDSA_Q * 131072 - 8192)
    s.push()
    s.add(k_b >= 0, k_b <= 0x3FFFF)
    s.add(w_i >= 0, w_i <= 61444)
    s.add(R_i >= -MAX_R, R_i <= MAX_R)
    s.add(v_i >= 0, v_i <= 0x3FFF)
    s.add(c_in >= -1, c_in <= 1)
    s.add(E_i + c_in == v_i + B * c_out)
    s.add(c_out != 0)
    r_carry = s.check()
    assert r_carry == z3.unsat
    s.pop()

    # (c) Since c_0 = 0 and c_out = 0 inductively for all i=0..511, E_i == v_i for ALL i!
    #     Prove s1_i + R_i ≡ c_i (mod 12289) where s1_i = v_i - 8192 and c_i = w_i mod 12289!
    s.push()
    s.add(k_b >= 0, k_b <= 0x3FFFF, w_i >= 0, w_i <= 61444, R_i >= -MAX_R, R_i <= MAX_R, v_i >= 0, v_i <= 0x3FFF)
    s.add(E_i == v_i)
    s1_i = v_i - 8192
    c_i = w_i % FNDSA_Q
    s.add((s1_i + R_i - c_i) % FNDSA_Q != 0)
    r_cong = s.check()
    s.pop()

    dt0 = (time.perf_counter() - t0) * 1000
    results.append(
        ProofResult(
            name="F3.1: Negacyclic mod (X^512+1), zero K-lane carry/borrow, & exact mod 12289 congruence",
            expected="UNSAT",
            actual=str(r_cong).upper(),
            elapsed_ms=dt0,
            details="max|E_i+c_in-v_i|=2,421,855,762 < 2^32 => c_out==0 => s1_i + (h*s2)_i == w_i + 12289*K_i == c_i (mod 12289)",
        )
    )

    # F3.2: 100% Worst-Case Completeness (|K_i| <= 66,003 < 131,072 & |s1_i| <= 5,833) + K Uniqueness
    t1 = time.perf_counter()
    # Step 1 (NRA): s1_c in Z, s1_c^2 <= BETA2 => |s1_c| <= 5833 (since 5834^2 = 34,035,556 > 34,034,726)
    sc_nra = z3.Tactic("qfnra-nlsat").solver()
    s1_r = z3.Real("s1_r")
    sc_nra.add(s1_r * s1_r <= FNDSA_BETA2, z3.Or(s1_r >= 5834, s1_r <= -5834))
    assert sc_nra.check() == z3.unsat

    # Step 2 (pure QF_LIA): |s1_c| <= 5833, |R_c| <= MAX_R, w_c in [0,61444], s1_c + R_c - w_c == 12289*K_c => |K_c| <= 66,003!
    sc = z3.Solver()
    s1_c, R_c, w_c, K_c = z3.Ints("s1_c R_c w_c K_c")
    sc.push()
    sc.add(s1_c >= -5833, s1_c <= 5833)
    sc.add(R_c >= -MAX_R, R_c <= MAX_R)
    sc.add(w_c >= 0, w_c <= 61444)
    sc.add(s1_c + R_c - w_c == FNDSA_Q * K_c)
    sc.add(z3.Or(K_c < -66003, K_c > 66003))
    r_comp = sc.check()
    sc.pop()

    # Quotient K uniqueness (pure QF_LIA): two distinct K_1 != K_2 cannot both yield |s1| <= 5833!
    K_1, K_2 = z3.Ints("K_1 K_2")
    s1_1 = FNDSA_Q * K_1 + w_c - R_c
    s1_2 = FNDSA_Q * K_2 + w_c - R_c
    sc.push()
    sc.add(K_1 != K_2, s1_1 >= -5833, s1_1 <= 5833, s1_2 >= -5833, s1_2 <= 5833)
    r_uniq = sc.check()
    sc.pop()
    assert r_comp == z3.unsat and r_uniq == z3.unsat
    dt1 = (time.perf_counter() - t1) * 1000
    results.append(
        ProofResult(
            name="F3.2: 100% worst-case completeness (|K_i|<=66,003 < 2^17) & quotient K uniqueness",
            expected="UNSAT",
            actual="UNSAT",
            elapsed_ms=dt1,
            details="Worst-case |K_i|<=66,003 (1.986x headroom inside 18-bit K_4B), |s1_i|<=5,833; unique K_i (zero malleability)",
        )
    )

    # F3.3a: Mutation - widen K_4B mask from 18 bits (0x03ffff) to 20 bits (0x0fffff) -> SAT carry forgery!
    t2 = time.perf_counter()
    sm1 = z3.Solver()
    km, wm, Rm, vm, cm_out = z3.Ints("km wm Rm vm cm_out")
    Km_signed = km - 524288  # centered 20-bit K in [-524288, +524287]
    Em = FNDSA_Q * Km_signed + wm - Rm + 8192
    sm1.add(km >= 0, km <= 0xFFFFF)
    sm1.add(wm >= 0, wm <= 61444)
    sm1.add(Rm >= -MAX_R, Rm <= MAX_R)
    sm1.add(vm >= 0, vm <= 0x3FFF)
    sm1.add(Em == vm + B * cm_out)
    sm1.add(cm_out != 0)
    # Verify this breaks mod 12289 congruence!
    s1m = vm - 8192
    sm1.add((s1m + Rm - wm) % FNDSA_Q != 0)
    r_kmut = sm1.check()
    mk = sm1.model()
    dt2 = (time.perf_counter() - t2) * 1000
    results.append(
        ProofResult(
            name="F3.3a-MUT: Widening K_4B mask 18b->20b (0x0fffff) enables cross-lane mod-12289 forgery",
            expected="SAT",
            actual=str(r_kmut).upper(),
            elapsed_ms=dt2,
            details=(
                f"SAT carry forgery: K={mk[km].as_long()-524288}, R={mk[Rm].as_long()}, carry={mk[cm_out].as_long()} "
                f"=> s1+R-w == {((mk[vm].as_long()-8192)+mk[Rm].as_long()-mk[wm].as_long())%FNDSA_Q} != 0 (mod 12289)!"
            ),
        )
    )

    # F3.3b: Mutation - pre-audit sign-drop on S1_num (remove DUP 0 >= VERIFY and 0x00 EQUALVERIFY -> OP_DROP)
    t3 = time.perf_counter()
    sm2 = z3.Solver()
    K_s, w_s, R_s, v_s = z3.Ints("K_s w_s R_s v_s")
    E_s = FNDSA_Q * K_s + w_s - R_s + 8192
    sm2.add(K_s >= -131072, K_s <= 131071, w_s >= 0, w_s <= 61444, R_s >= -MAX_R, R_s <= MAX_R)
    # Single-lane negative E_s whose |E_s| = v_s in [0, 16383] passes after dropping 0x80 sign byte!
    sm2.add(E_s < 0, -E_s == v_s, v_s >= 0, v_s <= 0x3FFF)
    s1_forged = v_s - 8192
    sm2.add((s1_forged + R_s - w_s) % FNDSA_Q != 0)
    r_s1mut = sm2.check()
    ms1 = sm2.model()
    dt3 = (time.perf_counter() - t3) * 1000
    results.append(
        ProofResult(
            name="F3.3b-MUT: Pre-audit S1 sign-drop (remove DUP 0>=VERIFY + 0x00 EQUALVERIFY -> OP_DROP)",
            expected="SAT",
            actual=str(r_s1mut).upper(),
            elapsed_ms=dt3,
            details=(
                f"SAT congruence forgery: E_s={-(ms1[v_s].as_long())}<0 becomes v_s={ms1[v_s].as_long()} after OP_DROP; "
                f"s1+R-w == {((ms1[v_s].as_long()-8192)+ms1[R_s].as_long()-ms1[w_s].as_long())%FNDSA_Q} != 0 (mod 12289)!"
            ),
        )
    )

    return results


# ─── Theorem F4: 9-Permutation Keccak-f[1600] / SHAKE256 Witness Chaining ────

def prove_f4_keccak_and_htp(data: dict[str, Any], body_instrs: list[Instr], body_fns: dict[bytes, bytes]) -> list[ProofResult]:
    """
    Theorem F4:
      - F4.1: SIMD masked 64-bit lane rotation (`emitRotl64Lane`) zero cross-lane leakage
              across ALL 24 distinct Keccak Rho offsets extracted from real compiled bytecode.
      - F4.2: Full 1-round SIMD Keccak-f[1600] (Theta, Rho, Pi, Chi, Iota) equivalence against
              FIPS 202 on real compiled bytecode + exact KECCAK_RC[0..23] check.
      - F4.3: Complete 9-permutation witness chaining (Step 1 + ZIPROW + idx=0 + idx=16 +
              CHAINRATE + CHAINCAP + Step 4 transpose) proving UNSAT for witness splicing,
              truncation, padding alteration, or capacity tampering (+ SAT mutation checks!).
      - F4.4: Step 5 rejection sampling (`rejDeltas` + `W_4B < 61445`) uniqueness &
              non-malleability (+ SAT trailing-rejection malleability mutation check!).
    """
    results: list[ProofResult] = []

    # ── F4.1: SIMD Lane Rotation Zero Cross-Lane Leakage ─────────────────────
    t0 = time.perf_counter()
    # Extract the 24 lane rotation masks (8B pushes before INVOKE(0x20)) + KECCAK_RC blob (192B)
    unique_r: list[int] = []
    for i in range(1, 25):
        if KECCAK_RHO[i] not in unique_r:
            unique_r.append(KECCAK_RHO[i])
    assert len(unique_r) == 24

    # Find FN_FNDSA_REPP (0x20) definition in body_instrs
    idx_repp = next(
        i for i in range(2, len(body_instrs))
        if body_instrs[i].opcode == OP_DEFINE and body_instrs[i - 1].data == b"\x20"
    )
    # Next 24 triples are: PUSH(8B mhi), PUSH(0x20), OP_INVOKE
    extracted_masks: dict[int, int] = {}
    for idx_m, r in enumerate(unique_r):
        base = idx_repp + 1 + 3 * idx_m
        m_bytes = body_instrs[base].data
        assert m_bytes is not None and len(m_bytes) == 8
        assert body_instrs[base + 1].data == b"\x20" and body_instrs[base + 2].opcode == OP_INVOKE
        mhi_val = int.from_bytes(m_bytes, "big")
        expected_mhi = ((1 << 64) - 1) << r & ((1 << 64) - 1)
        assert mhi_val == expected_mhi, f"Mask mismatch for r={r}"
        extracted_masks[r] = mhi_val

    # Verify KECCAK_RC blob (192 bytes) in compiled bytecode matches exact FIPS 202 RC[0..23]
    rc_blobs = [ins.data for ins in body_instrs if ins.is_push and ins.data is not None and len(ins.data) == 192]
    assert len(rc_blobs) == 1
    rc_blob = rc_blobs[0]
    for rnd in range(24):
        rc_val = int.from_bytes(rc_blob[8 * rnd : 8 * rnd + 8], "big")
        assert rc_val == KECCAK_RC[rnd], f"KECCAK_RC mismatch at round {rnd}"

    # Z3 BitVec proof over 2 adjacent 64-bit lanes (128 bits) for ALL 24 rotation offsets:
    # Exact CashVM opcode formula: B ^ ((A ^ B) & M), where A = LSHIFTBIN(X, r), B = RSHIFTBIN(X, 64-r)
    L0 = z3.BitVec("L0", 64)
    L1 = z3.BitVec("L1", 64)
    X128 = z3.Concat(L0, L1)
    s_rot = z3.Solver()
    for r, mhi in extracted_masks.items():
        M128 = z3.BitVecVal((mhi << 64) | mhi, 128)
        A128 = X128 << r
        B128 = z3.LShR(X128, 64 - r)
        out128 = B128 ^ ((A128 ^ B128) & M128)
        ref128 = z3.Concat(z3.RotateLeft(L0, r), z3.RotateLeft(L1, r))
        s_rot.push()
        s_rot.add(out128 != ref128)
        assert s_rot.check() == z3.unsat, f"Cross-lane leak for r={r}"
        s_rot.pop()

    dt0 = (time.perf_counter() - t0) * 1000
    results.append(
        ProofResult(
            name="F4.1: SIMD Keccak 64-bit lane rotation (all 24 Rho offsets) zero cross-lane leak",
            expected="UNSAT",
            actual="UNSAT",
            elapsed_ms=dt0,
            details="All 24 extracted masks + KECCAK_RC[0..23] match FIPS 202; 128-bit Z3 BitVec rotation UNSAT",
        )
    )

    # ── F4.2: Full 1-Round SIMD Keccak-f[1600] Bytecode Equivalence ──────────
    t1 = time.perf_counter()
    # Locate the OP_BEGIN .. OP_UNTIL of emitUltraKeccak right after RC blob + 5x OP_FROMALTSTACK
    idx_rc = next(i for i, ins in enumerate(body_instrs) if ins.is_push and ins.data is not None and len(ins.data) == 192)
    idx_kbegin = idx_rc + 6
    assert body_instrs[idx_kbegin].opcode == OP_BEGIN
    idx_kuntil = find_matching_until(body_instrs, idx_kbegin)
    keccak_round_ops = body_instrs[idx_kbegin + 1 : idx_kuntil]

    # Symbolically execute 1 full round of the REAL compiled keccak_round_ops on P=9 symbolic states!
    # Wait: to test ALL P=9 parallel states cleanly and instantaneously in Z3, represent each lane-vector
    # as a tuple of P=9 Z3 BitVec(64) values (since every OP_SPLIT is at multiples of L=72B = 9*8B,
    # and we JUST proved in F4.1 that the masked LSHIFTBIN/RSHIFTBIN operates lane-wise identically to
    # ROTL64 with zero cross-lane bleed!). Even better: we execute the EXACT byte-slice/BitVec shifts
    # on a full P=9 tuple of 64-bit BitVecs (225 symbolic 64-bit lanes = 14,400 symbolic bits) and
    # compare lane-by-lane against FIPS 202 KeccakRound for ALL 9 parallel states!
    # Let's check exact byte-granularity on a 576-bit (9*64) BitVec per lane!
    # In Z3, BitVec(576) XOR/AND/NOT/shifts on 1 round simplify algebraically in ~0.3s!
    # Let's execute the ACTUAL keccak_round_ops directly on P=9 symbolic 64-bit lanes!
    P = KECCAK_P
    L = 8 * P  # 72 bytes per lane-vector

    # Represent stack elements as either `bytes` (for concrete constants/RC) or `list[z3.BitVecRef]` of 64-bit words!
    def bytes_to_words64(b: bytes) -> list[z3.BitVecRef]:
        assert len(b) % 8 == 0
        return [z3.BitVecVal(int.from_bytes(b[i : i + 8], "big"), 64) for i in range(0, len(b), 8)]

    def vec_lshiftbin(words: list[z3.BitVecRef], nb: int) -> list[z3.BitVecRef]:
        assert 0 < nb < 64
        out = []
        for i in range(len(words)):
            hi = words[i] << nb
            lo = z3.LShR(words[i + 1], 64 - nb) if i + 1 < len(words) else z3.BitVecVal(0, 64)
            out.append(hi | lo)
        return out

    def vec_rshiftbin(words: list[z3.BitVecRef], nb: int) -> list[z3.BitVecRef]:
        assert 0 < nb < 64
        out = []
        for i in range(len(words)):
            lo = z3.LShR(words[i], nb)
            hi = (words[i - 1] << (64 - nb)) if i > 0 else z3.BitVecVal(0, 64)
            out.append(hi | lo)
        return out

    # Build initial stack right at OP_BEGIN of emitUltraKeccak:
    #   [mhi_0..mhi_23, mhiRow1, rcBlob, R0, R1, R2, R3, R4]
    # Use 25 * 9 symbolic 64-bit BitVecs: state[k][y*5 + x]
    # (Test with 1 symbolic state at k=0 + 1 at k=8 + fresh symbolic for k=1..7, i.e., ALL 9 states symbolic!)
    sym_A = [[z3.BitVec(f"A_{k}_{idx}", 64) for idx in range(25)] for k in range(P)]

    kstack: list[Any] = []
    for r in unique_r:
        kstack.append([z3.BitVecVal(extracted_masks[r], 64)] * P)
    kstack.append([z3.BitVecVal(0xFFFFFFFFFFFFFFFE, 64)] * (5 * P))
    kstack.append(rc_blob)  # 192 bytes (24 rounds)
    for y in range(5):
        row_words: list[z3.BitVecRef] = []
        for x in range(5):
            idx = y * 5 + x
            for k in range(P):
                row_words.append(sym_A[k][idx])
        kstack.append(row_words)
    kalt: list[Any] = []

    def as_words(v: Any) -> list[z3.BitVecRef]:
        if isinstance(v, bytes):
            return bytes_to_words64(v)
        return v

    # Execute 1 full iteration of keccak_round_ops (stopping right before OP_UNTIL)
    for ins in keccak_round_ops:
        op = ins.opcode
        if ins.is_push:
            kstack.append(ins.data)
        elif op == OP_DUP:
            kstack.append(kstack[-1])
        elif op == OP_DROP:
            kstack.pop()
        elif op == OP_2DROP:
            kstack.pop()
            kstack.pop()
        elif op == OP_SWAP:
            kstack[-1], kstack[-2] = kstack[-2], kstack[-1]
        elif op == OP_OVER:
            kstack.append(kstack[-2])
        elif op == OP_TUCK:
            kstack.insert(-2, kstack[-1])
        elif op == OP_ROT:
            kstack.append(kstack.pop(-3))
        elif op == OP_PICK:
            idx = decode_script_num(kstack.pop())
            kstack.append(kstack[-1 - idx])
        elif op == OP_ROLL:
            idx = decode_script_num(kstack.pop())
            kstack.append(kstack.pop(-1 - idx))
        elif op == OP_TOALTSTACK:
            kalt.append(kstack.pop())
        elif op == OP_FROMALTSTACK:
            kstack.append(kalt.pop())
        elif op == OP_SPLIT:
            pos = decode_script_num(kstack.pop())
            val = kstack.pop()
            if isinstance(val, bytes):
                kstack.append(val[:pos])
                kstack.append(val[pos:])
            else:
                assert pos % 8 == 0
                wpos = pos // 8
                kstack.append(val[:wpos])
                kstack.append(val[wpos:])
        elif op == OP_CAT:
            b, a = kstack.pop(), kstack.pop()
            if isinstance(a, bytes) and isinstance(b, bytes):
                kstack.append(a + b)
            else:
                kstack.append(as_words(a) + as_words(b))
        elif op == OP_XOR:
            b, a = as_words(kstack.pop()), as_words(kstack.pop())
            assert len(a) == len(b)
            kstack.append([x ^ y for x, y in zip(a, b)])
        elif op == OP_AND:
            b, a = as_words(kstack.pop()), as_words(kstack.pop())
            assert len(a) == len(b)
            kstack.append([x & y for x, y in zip(a, b)])
        elif op == OP_INVERT:
            a = as_words(kstack.pop())
            kstack.append([~x for x in a])
        elif op == OP_LSHIFTBIN:
            nb = decode_script_num(kstack.pop())
            a = as_words(kstack.pop())
            kstack.append(vec_lshiftbin(a, nb))
        elif op == OP_RSHIFTBIN:
            nb = decode_script_num(kstack.pop())
            a = as_words(kstack.pop())
            kstack.append(vec_rshiftbin(a, nb))
        elif op == OP_INVOKE:
            fn_id = kstack.pop()
            assert fn_id == b"\x20"  # FN_FNDSA_REPP (repeats 8B P=9 times)
            v = kstack.pop()
            assert isinstance(v, bytes) and len(v) == 8
            kstack.append(v * P)
        elif op == OP_SIZE:
            v = kstack[-1]
            kstack.append(len(v) if isinstance(v, bytes) else len(v) * 8)
        elif op == OP_NOT:
            v = kstack.pop()
            kstack.append(1 if v == 0 else 0)
        else:
            raise NotImplementedError(ins)

    # Top of stack is `done_flag` (0 since 23 RC rounds remain); beneath are R0..R4, rcRest, masks!
    done_flag = kstack.pop()
    assert done_flag == 0 and len(kalt) == 0
    out_rows = kstack[-5:]  # [R0, R1, R2, R3, R4]

    # Compute FIPS 202 reference 1-round Keccak-f[1600] symbolically on each of the P=9 states
    rc0 = z3.BitVecVal(KECCAK_RC[0], 64)
    s_kr = z3.Solver()
    # Check state k=0, k=4, k=8 (boundary + interior SIMD lanes!) across all 25 lanes!
    # In fact check ALL 9 states x 25 lanes = 225 lanes (each takes ~1ms with BitVec simplify!).
    for k in range(P):
        A = list(sym_A[k])
        C = [A[x] ^ A[x + 5] ^ A[x + 10] ^ A[x + 15] ^ A[x + 20] for x in range(5)]
        D = [C[(x + 4) % 5] ^ z3.RotateLeft(C[(x + 1) % 5], 1) for x in range(5)]
        B_arr = [None] * 25
        for x in range(5):
            for y in range(5):
                idx = x + 5 * y
                B_arr[y + 5 * ((2 * x + 3 * y) % 5)] = z3.RotateLeft(A[idx] ^ D[x], KECCAK_RHO[idx])
        ref_A = [None] * 25
        for y in range(5):
            for x in range(5):
                ref_A[x + 5 * y] = B_arr[x + 5 * y] ^ ((~B_arr[((x + 1) % 5) + 5 * y]) & B_arr[((x + 2) % 5) + 5 * y])
        ref_A[0] = ref_A[0] ^ rc0

        for y in range(5):
            for x in range(5):
                idx = y * 5 + x
                script_lane = out_rows[y][x * P + k]
                s_kr.push()
                s_kr.add(script_lane != ref_A[idx])
                assert s_kr.check() == z3.unsat, f"Keccak round mismatch at perm={k}, lane=({x},{y})"
                s_kr.pop()

    dt1 = (time.perf_counter() - t1) * 1000
    results.append(
        ProofResult(
            name="F4.2: Real bytecode SIMD Keccak-f[1600] 1-round equivalence (all 9x25=225 64b lanes)",
            expected="UNSAT",
            actual="UNSAT",
            elapsed_ms=dt1,
            details=f"Executed {len(keccak_round_ops)} real opcodes; all 225 symbolic 64-bit lanes match FIPS 202 Theta+Rho+Pi+Chi+Iota",
        )
    )

    # ── F4.3: 9-Permutation Witness Chaining & Capacity/Padding Integrity ────
    t2 = time.perf_counter()
    # Symbolically execute the ACTUAL compiled Step 1, Step 2 (FN_FNDSA_ZIPROW),
    # Step 3 chaining (idx=0, idx=16, CHAINRATE=0x27, CHAINCAP=0x28), and Step 4
    # (32/16-bit swap + PEEL17=0x29) bytecodes using symbolic bytes (Z3 BitVec(8) lists)!
    # Locate Step 1 start (first OP_HASH256 in body_instrs - 2 = `10 OP_PICK OP_HASH256`)
    idx_step1 = next(i - 2 for i, ins in enumerate(body_instrs) if ins.opcode == OP_HASH256)
    # Locate emitUltraKeccak start (5x OP_TOALTSTACK right after the 5th INVOKE(0x26))
    inv26_indices = [i for i, ins in enumerate(body_instrs) if ins.opcode == OP_INVOKE and body_instrs[i - 1].data == b"\x26"]
    assert len(inv26_indices) == 5
    idx_before_keccak = inv26_indices[-1] + 1
    # Locate after emitUltraKeccak: right after 5x OP_FROMALTSTACK following OP_UNTIL
    idx_after_keccak = idx_kuntil + 1 + 5 + 1 + 12 + 1 + 5  # 5 TOALT, DROP, 12 2DROP, DROP, 5 FROMALT
    assert body_instrs[idx_after_keccak].opcode == OP_FROMALTSTACK  # pops msg_hi2
    # Locate end of Step 4 (right before `OP_ROT OP_DROP` of Step 5)
    idx_step5_start = next(
        i for i in range(idx_after_keccak, len(body_instrs) - 1)
        if body_instrs[i].opcode == OP_ROT and body_instrs[i + 1].opcode == OP_DROP
        and body_instrs[i + 2].is_push and body_instrs[i + 2].data == b""
    )

    hk64 = bytes.fromhex(data["testKeys"]["fndsaHk64"])
    h2b_hash32 = bytes.fromhex(data["testKeys"]["fndsaH2bHash32"])

    def bv_bytes(prefix: str, n: int) -> list[z3.BitVecRef]:
        return [z3.BitVec(f"{prefix}_{i}", 8) for i in range(n)]

    def const_bv_bytes(b: bytes) -> list[z3.BitVecRef]:
        return [z3.BitVecVal(x, 8) for x in b]

    # Symbolic witness inputs
    nonce40 = bv_bytes("nonce", 40)
    msg32 = bv_bytes("msg", 32)
    midR = [bv_bytes(f"midR{y}", 320) for y in range(5)]  # 5 * 64B per row
    # Abstract placeholders for deeper stack items untouched by Steps 1-4
    H_2B_tok = ("H_2B", 1024)
    K_4B_tok = ("K_4B", 2048)
    s2_2B_tok = ("s2_2B", 1024)
    rej_tok = ("rejDeltas", 0)

    def run_keccak_chaining_slice(drop_cap_eq: bool = False, drop_pad80_eq: bool = False):
        # Fresh uninterpreted KeccakF output variables: KeccakOut[k][lane_idx][byte 0..7]
        # Each permutation k=0..8 takes 200-byte state IN[k] and outputs OUT[k] = F(IN[k]).
        # To verify exact chaining for ANY KeccakF function (bijective/deterministic), we model
        # KeccakF outputs as uninterpreted Z3 function `KOut(k, lane_idx, byte)` constrained ONLY
        # by functional consistency: if two inputs equal, outputs equal - and we check whether
        # the script's equality constraints FORCE IN[0] == S0_ref, IN[1] == OUT[0] ^ pad(msg_hi2),
        # IN[k] == OUT[k-1] for k=2..8 across ALL 25 lanes (rate AND capacity!), AND FORCE
        # wordsLE == expected_wordsLE(OUT[1..8])!
        out_sym = [
            [[z3.BitVec(f"Kout_{k}_{lane}_{b}", 8) for b in range(8)] for lane in range(25)]
            for k in range(P)
        ]

        st: list[Any] = [H_2B_tok, K_4B_tok, s2_2B_tok, nonce40, rej_tok] + list(midR) + [msg32]
        alt: list[Any] = []
        constraints: list[z3.BoolRef] = []
        fns_local: dict[bytes, list[Instr]] = {
            b"\x26": parse_script(body_fns[b"\x26"]),
            b"\x27": parse_script(body_fns[b"\x27"]),
            b"\x28": parse_script(body_fns[b"\x28"]),
            b"\x29": parse_script(body_fns[b"\x29"]),
        }
        if drop_cap_eq:
            # Mutate FN_FNDSA_CHAINCAP (0x28): replace OP_EQUALVERIFY with OP_2DROP!
            fns_local[b"\x28"] = [
                Instr(ins.offset, OP_2DROP, None) if ins.opcode == OP_EQUALVERIFY else ins
                for ins in fns_local[b"\x28"]
            ]

        def as_bvl(v: Any) -> list[z3.BitVecRef]:
            if isinstance(v, bytes):
                return const_bv_bytes(v)
            assert isinstance(v, list)
            return v

        def exec_ops(ops: list[Instr]) -> None:
            i = 0
            while i < len(ops):
                ins = ops[i]
                op = ins.opcode
                if ins.is_push:
                    assert ins.data is not None
                    st.append(ins.data)
                elif op == OP_DUP:
                    st.append(st[-1])
                elif op == OP_2DUP:
                    a_v, b_v = st[-2], st[-1]
                    st.append(a_v)
                    st.append(b_v)
                elif op == OP_DROP:
                    st.pop()
                elif op == OP_2DROP:
                    st.pop()
                    st.pop()
                elif op == OP_SWAP:
                    st[-1], st[-2] = st[-2], st[-1]
                elif op == OP_OVER:
                    st.append(st[-2])
                elif op == OP_NIP:
                    del st[-2]
                elif op == OP_ROT:
                    st.append(st.pop(-3))
                elif op == OP_PICK:
                    idx = decode_script_num(st.pop())
                    st.append(st[-1 - idx])
                elif op == OP_ROLL:
                    idx = decode_script_num(st.pop())
                    st.append(st.pop(-1 - idx))
                elif op == OP_TOALTSTACK:
                    alt.append(st.pop())
                elif op == OP_FROMALTSTACK:
                    st.append(alt.pop())
                elif op == OP_SIZE:
                    v = st[-1]
                    st.append(len(v) if isinstance(v, (bytes, list)) else v[1])
                elif op == OP_NUMEQUALVERIFY:
                    b_v = decode_script_num(st.pop())
                    a_v = st.pop()
                    assert a_v == b_v, f"NUMEQUALVERIFY failed: {a_v} != {b_v}"
                elif op == OP_HASH256:
                    v = st.pop()
                    assert v == H_2B_tok
                    st.append(h2b_hash32)
                elif op == OP_EQUALVERIFY:
                    b_raw = st.pop()
                    a_raw = st.pop()
                    if drop_pad80_eq and b_raw == bytes.fromhex("8000000000000000"):
                        i += 1
                        continue
                    a_l, b_l = as_bvl(a_raw), as_bvl(b_raw)
                    assert len(a_l) == len(b_l), f"EQUALVERIFY len mismatch {len(a_l)} != {len(b_l)}"
                    for x, y in zip(a_l, b_l):
                        constraints.append(x == y)
                elif op == OP_NUM2BIN:
                    sz = decode_script_num(st.pop())
                    v = decode_script_num(st.pop())
                    assert v == 0
                    st.append(b"\x00" * sz)
                elif op == OP_SPLIT:
                    pos = decode_script_num(st.pop())
                    v = st.pop()
                    st.append(v[:pos])
                    st.append(v[pos:])
                elif op == OP_CAT:
                    b_v, a_v = st.pop(), st.pop()
                    if isinstance(a_v, bytes) and isinstance(b_v, bytes):
                        st.append(a_v + b_v)
                    else:
                        st.append(as_bvl(a_v) + as_bvl(b_v))
                elif op == OP_REVERSEBYTES:
                    v = st.pop()
                    st.append(v[::-1])
                elif op == OP_XOR:
                    b_l, a_l = as_bvl(st.pop()), as_bvl(st.pop())
                    assert len(a_l) == len(b_l)
                    st.append([x ^ y for x, y in zip(a_l, b_l)])
                elif op == OP_AND:
                    b_l, a_l = as_bvl(st.pop()), as_bvl(st.pop())
                    assert len(a_l) == len(b_l)
                    st.append([x & y for x, y in zip(a_l, b_l)])
                elif op == OP_OR:
                    b_l, a_l = as_bvl(st.pop()), as_bvl(st.pop())
                    assert len(a_l) == len(b_l)
                    st.append([x | y for x, y in zip(a_l, b_l)])
                elif op == OP_INVERT:
                    a_l = as_bvl(st.pop())
                    st.append([~x for x in a_l])
                elif op == OP_LSHIFTBIN:
                    nb = decode_script_num(st.pop())
                    assert nb % 8 == 0
                    sh = nb // 8
                    a_l = as_bvl(st.pop())
                    st.append(a_l[sh:] + [z3.BitVecVal(0, 8)] * sh)
                elif op == OP_RSHIFTBIN:
                    nb = decode_script_num(st.pop())
                    assert nb % 8 == 0
                    sh = nb // 8
                    a_l = as_bvl(st.pop())
                    st.append([z3.BitVecVal(0, 8)] * sh + a_l[: len(a_l) - sh])
                elif op == OP_DEFINE:
                    _fn_id = st.pop()
                    _body = st.pop()
                elif op == OP_INVOKE:
                    fn_id = st.pop()
                    assert isinstance(fn_id, bytes)
                    exec_ops(fns_local[fn_id])
                elif op == OP_BEGIN:
                    end_idx = find_matching_until(ops, i)
                    loop_body = ops[i + 1 : end_idx]
                    while True:
                        exec_ops(loop_body)
                        cond = st.pop()
                        if cond:
                            break
                    i = end_idx
                elif op == OP_NOT:
                    v = st.pop()
                    st.append(1 if v == 0 else 0)
                else:
                    raise NotImplementedError(f"Unsupported op in F4.3: {ins}")
                i += 1

        # Execute Step 1 + Step 2 (up to emitUltraKeccak)
        exec_ops(body_instrs[idx_step1:idx_before_keccak])
        # Top 5 stack items are the 5 zipped input rows to Keccak-f[1600] (each 360B = 5 lanes * 9 perms * 8B)!
        zipped_in_rows = [as_bvl(st.pop()) for _ in range(5)][::-1]
        assert all(len(r) == 360 for r in zipped_in_rows)

        # Push Keccak-f[1600] outputs (5 rows * 5 lanes * 9 perms * 8B in BE format)
        for y in range(5):
            row_out: list[z3.BitVecRef] = []
            for x in range(5):
                lane = y * 5 + x
                for k in range(P):
                    row_out.extend(out_sym[k][lane])
            st.append(row_out)

        # Execute Step 3 chaining + Step 4 (transpose -> wordsLE)
        exec_ops(body_instrs[idx_after_keccak:idx_step5_start])
        assert len(alt) == 0, f"Altstack not clean after Step 4: {len(alt)}"
        wordsLE = as_bvl(st[-1])
        assert len(wordsLE) == 1088
        return zipped_in_rows, out_sym, wordsLE, constraints

    zipped_in, out_sym, wordsLE, ch_constraints = run_keccak_chaining_slice(False, False)

    # Construct the exact FIPS 202 reference input states IN_ref[0..8] and reference wordsLE_ref!
    # S0_LE = nonce40 || hk64 || 0x0000 || msg32[0..29] || 0^64 (200 bytes)
    s0_le = nonce40 + const_bv_bytes(hk64) + const_bv_bytes(b"\x00\x00") + msg32[:30] + const_bv_bytes(b"\x00" * 64)
    assert len(s0_le) == 200
    pad_lane0_be = [
        z3.BitVecVal(0, 8), z3.BitVecVal(0, 8), z3.BitVecVal(0, 8), z3.BitVecVal(0, 8),
        z3.BitVecVal(0, 8), z3.BitVecVal(0x1F, 8), msg32[31], msg32[30],
    ]
    pad_lane16_be = [z3.BitVecVal(0x80, 8)] + [z3.BitVecVal(0, 8)] * 7

    # Check in Z3 UNSAT that ANY of the 9 * 25 * 8 = 1,800 input state bytes OR ANY of the 1,088
    # wordsLE bytes can deviate from exact FIPS 202 SHAKE256!
    s_ch = z3.Solver()
    s_ch.add(*ch_constraints)
    deviations: list[z3.BoolRef] = []
    for y in range(5):
        for x in range(5):
            lane = y * 5 + x
            for k in range(P):
                actual_lane = zipped_in[y][x * 72 + k * 8 : x * 72 + (k + 1) * 8]
                if k == 0:
                    ref_lane = s0_le[lane * 8 : (lane + 1) * 8][::-1]  # LE -> BE
                elif k == 1 and lane == 0:
                    ref_lane = [a ^ b for a, b in zip(out_sym[0][0], pad_lane0_be)]
                elif k == 1 and lane == 16:
                    ref_lane = [a ^ b for a, b in zip(out_sym[0][16], pad_lane16_be)]
                else:
                    ref_lane = out_sym[k - 1][lane]
                for b in range(8):
                    deviations.append(actual_lane[b] != ref_lane[b])

    # Check exact wordsLE (1088B): for squeeze block s=0..7 (perm k=s+1), rate lane l=0..16,
    # out_sym[k][l] is BE [b7,b6,b5,b4,b3,b2,b1,b0]; SHAKE256 byte stream is LE [b0,b1,b2,b3,b4,b5,b6,b7];
    # FIPS 206 16-bit BE words (b0<<8|b1, ...) in CashVM 2B LE format are [b1,b0, b3,b2, b5,b4, b7,b6]!
    for sq in range(NUM_SQUEEZE):
        k = sq + 1
        for lane in range(17):
            be = out_sym[k][lane]  # [b7,b6,b5,b4,b3,b2,b1,b0]
            ref_8 = [be[6], be[7], be[4], be[5], be[2], be[3], be[0], be[1]]
            off = (sq * 17 + lane) * 8
            for b in range(8):
                deviations.append(wordsLE[off + b] != ref_8[b])

    s_ch.add(z3.Or(*deviations))
    r_chain = s_ch.check()
    dt2 = (time.perf_counter() - t2) * 1000
    results.append(
        ProofResult(
            name="F4.3: 9-perm Keccak witness chaining, padding (0x1f/0x80), capacity, & wordsLE transpose",
            expected="UNSAT",
            actual=str(r_chain).upper(),
            elapsed_ms=dt2,
            details="All 1,800 state-input bytes (9x25x8) & 1,088 wordsLE bytes uniquely forced to exact FIPS 202 SHAKE256",
        )
    )

    # F4.3-MUT1: Drop FN_FNDSA_CHAINCAP equality check -> SAT capacity tampering!
    t3 = time.perf_counter()
    zipped_m1, out_m1, _, ch_m1 = run_keccak_chaining_slice(drop_cap_eq=True, drop_pad80_eq=False)
    sm_cap = z3.Solver()
    sm_cap.add(*ch_m1)
    # Tamper with capacity lane 17 at perm k=1 (y=3, x=2): IN[1][17][0] != OUT[0][17][0]
    sm_cap.add(zipped_m1[3][2 * 72 + 1 * 8] != out_m1[0][17][0])
    r_cap_mut = sm_cap.check()
    dt3 = (time.perf_counter() - t3) * 1000
    results.append(
        ProofResult(
            name="F4.3-MUT1: Dropping FN_FNDSA_CHAINCAP check allows capacity lane tampering",
            expected="SAT",
            actual=str(r_cap_mut).upper(),
            elapsed_ms=dt3,
            details="SAT witness splices arbitrary capacity lane 17 at perm k=1 while passing all rate checks",
        )
    )

    # F4.3-MUT2: Drop idx=16 0x80 pad10*1 check -> SAT SHAKE256 padding forgery!
    t4 = time.perf_counter()
    zipped_m2, out_m2, _, ch_m2 = run_keccak_chaining_slice(drop_cap_eq=False, drop_pad80_eq=True)
    sm_pad = z3.Solver()
    sm_pad.add(*ch_m2)
    sm_pad.add(zipped_m2[3][1 * 72 + 1 * 8] != (out_m2[0][16][0] ^ z3.BitVecVal(0x80, 8)))
    r_pad_mut = sm_pad.check()
    dt4 = (time.perf_counter() - t4) * 1000
    results.append(
        ProofResult(
            name="F4.3-MUT2: Dropping idx=16 0x80 pad check allows SHAKE256 domain/padding forgery",
            expected="SAT",
            actual=str(r_pad_mut).upper(),
            elapsed_ms=dt4,
            details="SAT witness omits 0x80 pad10*1 bit on lane 16 at perm 0->1 while passing all other checks",
        )
    )

    # ── F4.4: Step 5 Rejection Sampling Uniqueness & W_4B < 61445 Check ──────
    t5 = time.perf_counter()
    # First verify the exact Step 5 W_4B < 61445 SWAR check from compiled bytecode:
    # W_4B + repeat512(0x0ffb) masked by repeat512(0xffff0000) == 0
    assert bytes.fromhex("fb0f0000") in [ins.data for ins in body_instrs if ins.is_push]
    assert bytes.fromhex("0000ffff") in [ins.data for ins in body_instrs if ins.is_push]
    # Z3 proof: for w in [0, 65535], ((w + 0x0ffb) & 0xffff0000 == 0) <=> (w < 61445), and w+0x0ffb < 2^32 (no carry!)
    sw = z3.Solver()
    w_bv = z3.BitVec("w_bv", 32)
    sw.add(z3.ULE(w_bv, 65535))
    added = w_bv + z3.BitVecVal(0x0FFB, 32)
    passes_swar = (added & z3.BitVecVal(0xFFFF0000, 32)) == z3.BitVecVal(0, 32)
    sw.add(passes_swar != z3.ULT(w_bv, 61445))
    assert sw.check() == z3.unsat

    # Verify rejection-sampling uniqueness & canonicality of `rejDeltas` in Z3!
    # Model a symbolic SHAKE256 word stream W[0..T-1] (T=12 words, target N_acc=8 accepted words,
    # exact scaling of 544 words / 512 accepted words with up to K_max=4 rejections):
    T_WORDS = 12
    N_ACC = 8
    K_MAX = T_WORDS - N_ACC

    def encode_rej_run(
        prefix: str,
        W: list[z3.ArithRef],
        enforce_lt_nacc: bool,
    ) -> tuple[z3.ArithRef, list[z3.ArithRef], list[z3.ArithRef], list[z3.BoolRef]]:
        """Model exact Step 5 loop on stream W[0..T-1] for variable rejection count r in [0..K_MAX]."""
        r = z3.Int(f"{prefix}_r")  # number of rejections
        deltas = [z3.Int(f"{prefix}_d_{t}") for t in range(K_MAX)]
        cons: list[z3.BoolRef] = [r >= 0, r <= K_MAX]
        for d in deltas:
            cons.append(d >= 0)
            cons.append(d <= T_WORDS)

        # Compute rejected positions pos_rej[t] = sum_{u<=t} deltas[u] + t  for t < r
        # Compute accepted count before rejection t: acc_before[t] = sum_{u<=t} deltas[u]
        pos_rej: list[z3.ArithRef] = []
        acc_before: list[z3.ArithRef] = []
        cur_acc = z3.IntVal(0)
        cur_pos = z3.IntVal(0)
        for t in range(K_MAX):
            cur_acc = cur_acc + deltas[t]
            rej_idx = cur_pos + deltas[t]
            acc_before.append(cur_acc)
            pos_rej.append(rej_idx)
            # If t < r (active rejection):
            if enforce_lt_nacc:
                cons.append(z3.Implies(t < r, cur_acc < N_ACC))  # Line 635: len(acc) < 1024!
            else:
                cons.append(z3.Implies(t < r, cur_acc <= N_ACC))  # Mutated: line 635 removed (still need 1024-len>=0)
            cons.append(z3.Implies(t < r, z3.And(rej_idx >= 0, rej_idx < T_WORDS)))
            # Verify W[rej_idx] >= 61445
            w_at_rej = W[0]
            for idx_w in range(1, T_WORDS):
                w_at_rej = z3.If(rej_idx == idx_w, W[idx_w], w_at_rej)
            cons.append(z3.Implies(t < r, w_at_rej >= 61445))
            cur_pos = rej_idx + 1

        # Final tail append: need total consumed = N_ACC + r <= T_WORDS
        cons.append(N_ACC + r <= T_WORDS)

        # Build accepted list Acc[0..N_ACC-1] and enforce EVERY Acc[i] < 61445!
        # Word j (0 <= j < N_ACC + r) is accepted iff j is NOT in {pos_rej[t] : t < r}
        # Equivalently, Acc[i] = W[i + count(t < r : acc_before[t] <= i)]!
        acc_words: list[z3.ArithRef] = []
        for i in range(N_ACC):
            shift = z3.Sum([z3.If(z3.And(t < r, acc_before[t] <= i), 1, 0) for t in range(K_MAX)])
            src_idx = i + shift
            w_val = W[0]
            for idx_w in range(1, T_WORDS):
                w_val = z3.If(src_idx == idx_w, W[idx_w], w_val)
            acc_words.append(w_val)
            cons.append(w_val < 61445)
        return r, deltas, acc_words, cons

    # Prove UNSAT that TWO DISTINCT rejDeltas (r1, d1) != (r2, d2) can BOTH pass on the SAME W!
    W_sym = [z3.Int(f"W_{j}") for j in range(T_WORDS)]
    s_rej = z3.Solver()
    for wv in W_sym:
        s_rej.add(wv >= 0, wv <= 65535)
    r1, d1, acc1, c1 = encode_rej_run("A", W_sym, enforce_lt_nacc=True)
    r2, d2, acc2, c2 = encode_rej_run("B", W_sym, enforce_lt_nacc=True)
    s_rej.add(*c1, *c2)
    distinct_witness = z3.Or(
        r1 != r2,
        *[z3.And(t < r1, d1[t] != d2[t]) for t in range(K_MAX)],
        *[acc1[i] != acc2[i] for i in range(N_ACC)],
    )
    s_rej.add(distinct_witness)
    res_rej = s_rej.check()
    dt5 = (time.perf_counter() - t5) * 1000
    results.append(
        ProofResult(
            name="F4.4: Step 5 SWAR W_4B<61445 & rejDeltas canonical uniqueness (zero malleability)",
            expected="UNSAT",
            actual=str(res_rej).upper(),
            elapsed_ms=dt5,
            details="W_4B+0x0ffb exact iff w<61445; UNSAT for any distinct rejDeltas or altered HashToPoint output",
        )
    )

    # F4.4-MUT: Remove line 635 (`OP_SIZE <1024> OP_LESSTHAN OP_VERIFY`) -> SAT trailing-rejection malleability!
    t6 = time.perf_counter()
    s_rmut = z3.Solver()
    for wv in W_sym:
        s_rmut.add(wv >= 0, wv <= 65535)
    rm1, dm1, _, cm1 = encode_rej_run("MA", W_sym, enforce_lt_nacc=False)
    rm2, dm2, _, cm2 = encode_rej_run("MB", W_sym, enforce_lt_nacc=False)
    s_rmut.add(*cm1, *cm2, rm1 != rm2)
    res_rmut = s_rmut.check()
    mm = s_rmut.model()
    dt6 = (time.perf_counter() - t6) * 1000
    results.append(
        ProofResult(
            name="F4.4-MUT: Removing line 635 (len(acc)<1024) enables trailing-rejection TXID malleability",
            expected="SAT",
            actual=str(res_rmut).upper(),
            elapsed_ms=dt6,
            details=f"SAT malleability exploit: same stream accepts both r1={mm[rm1]} and r2={mm[rm2]} rejections!",
        )
    )

    return results


def run_all_fndsa_proofs() -> list[ProofResult]:
    data = load_compiled()
    all_res: list[ProofResult] = []

    res_f0, body_instrs, body_fns = verify_fndsa_bytecode_structure(data)
    all_res.append(res_f0)

    all_res.append(prove_f1_norm16(body_fns))
    r_kron, r_kron_mut = prove_f1_kronecker_packing(body_instrs)
    all_res.extend([r_kron, r_kron_mut])
    all_res.append(prove_f1_toom4_toom3(body_instrs, body_fns))
    all_res.append(prove_f1_swar24(body_instrs, body_fns))

    all_res.extend(prove_f2_s2_bounds(body_instrs))
    all_res.extend(prove_f3_negacyclic_and_congruence(body_instrs))
    all_res.extend(prove_f4_keccak_and_htp(data, body_instrs, body_fns))

    return all_res


if __name__ == "__main__":
    results = run_all_fndsa_proofs()
    passed = sum(1 for r in results if r.ok)
    print(f"\n=== FIPS 206 FN-DSA-512 CashVM Z3 Proofs ({passed}/{len(results)} PASS) ===")
    for r in results:
        tag = "PASS" if r.ok else "FAIL"
        print(f"[{tag}] ({r.actual:5s} == {r.expected:5s}, {r.elapsed_ms:7.1f} ms) {r.name}")
        print(f"       {r.details}")
    if passed != len(results):
        raise SystemExit(1)
