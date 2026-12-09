"""
BCH_2026_05 (Upgrade 12) CashVM Disassembler & Z3 Symbolic Execution Helpers.

Matches Bitcoin Cash Node (`src/script/interpreter.cpp`) consensus semantics:
  - OP_DEFINE (0x89) / OP_INVOKE (0x8a) including dynamic bytecode construction
  - OP_BEGIN (0x65) / OP_UNTIL (0x66), OP_IF / OP_ELSE / OP_ENDIF
  - Consensus CastToBool WITHOUT MINIMALIF (any non-zero byte vector enters OP_IF;
    "", 0x00, 0x80, 0x0000, 0x0080, ... enter OP_ELSE)
  - OP_NUM2BIN / OP_BIN2NUM exact sign-magnitude LE encoding
  - OP_LSHIFTNUM / OP_RSHIFTNUM arithmetic 2's complement floor shifts (C++20 >>)
  - OP_LSHIFTBIN / OP_RSHIFTBIN big-endian byte-string bit shifts
  - Strict equal-length enforcement on OP_AND / OP_OR / OP_XOR
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Callable, Optional, Union

import z3

# ─── Opcode constants (BCH_2026_05) ──────────────────────────────────────────

OP_0 = 0x00
OP_PUSHDATA1 = 0x4C
OP_PUSHDATA2 = 0x4D
OP_PUSHDATA4 = 0x4E
OP_1NEGATE = 0x4F
OP_1 = 0x51
OP_2 = 0x52
OP_3 = 0x53
OP_4 = 0x54
OP_5 = 0x55
OP_6 = 0x56
OP_7 = 0x57
OP_8 = 0x58
OP_9 = 0x59
OP_10 = 0x5A
OP_11 = 0x5B
OP_12 = 0x5C
OP_13 = 0x5D
OP_14 = 0x5E
OP_15 = 0x5F
OP_16 = 0x60

OP_IF = 0x63
OP_NOTIF = 0x64
OP_BEGIN = 0x65
OP_UNTIL = 0x66
OP_ELSE = 0x67
OP_ENDIF = 0x68
OP_VERIFY = 0x69

OP_TOALTSTACK = 0x6B
OP_FROMALTSTACK = 0x6C
OP_2DROP = 0x6D
OP_2DUP = 0x6E
OP_3DUP = 0x6F
OP_2OVER = 0x70
OP_2ROT = 0x71
OP_2SWAP = 0x72
OP_DROP = 0x75
OP_DUP = 0x76
OP_NIP = 0x77
OP_OVER = 0x78
OP_PICK = 0x79
OP_ROLL = 0x7A
OP_ROT = 0x7B
OP_SWAP = 0x7C
OP_TUCK = 0x7D

OP_CAT = 0x7E
OP_SPLIT = 0x7F
OP_NUM2BIN = 0x80
OP_BIN2NUM = 0x81
OP_SIZE = 0x82

OP_INVERT = 0x83
OP_AND = 0x84
OP_OR = 0x85
OP_XOR = 0x86
OP_EQUAL = 0x87
OP_EQUALVERIFY = 0x88

OP_DEFINE = 0x89
OP_INVOKE = 0x8A

OP_1ADD = 0x8B
OP_1SUB = 0x8C
OP_LSHIFTNUM = 0x8D
OP_RSHIFTNUM = 0x8E
OP_NOT = 0x91
OP_0NOTEQUAL = 0x92
OP_ADD = 0x93
OP_SUB = 0x94
OP_MUL = 0x95
OP_DIV = 0x96
OP_MOD = 0x97
OP_LSHIFTBIN = 0x98
OP_RSHIFTBIN = 0x99
OP_NUMEQUAL = 0x9C
OP_NUMEQUALVERIFY = 0x9D
OP_NUMNOTEQUAL = 0x9E
OP_LESSTHAN = 0x9F
OP_GREATERTHAN = 0xA0
OP_LESSTHANOREQUAL = 0xA1
OP_GREATERTHANOREQUAL = 0xA2
OP_WITHIN = 0xA5

OP_SHA256 = 0xA8
OP_HASH256 = 0xAA
OP_CHECKSIG = 0xAC
OP_CHECKSIGVERIFY = 0xAD
OP_CHECKDATASIG = 0xBA
OP_CHECKDATASIGVERIFY = 0xBB
OP_REVERSEBYTES = 0xBC

OP_INPUTINDEX = 0xC0
OP_ACTIVEBYTECODE = 0xC1
OP_TXVERSION = 0xC2
OP_TXINPUTCOUNT = 0xC3
OP_TXOUTPUTCOUNT = 0xC4
OP_TXLOCKTIME = 0xC5
OP_UTXOVALUE = 0xC6
OP_UTXOBYTECODE = 0xC7
OP_OUTPOINTTXHASH = 0xC8
OP_OUTPOINTINDEX = 0xC9
OP_INPUTSEQUENCENUMBER = 0xCB
OP_OUTPUTVALUE = 0xCC
OP_OUTPUTBYTECODE = 0xCD
OP_UTXOTOKENCATEGORY = 0xCE
OP_UTXOTOKENCOMMITMENT = 0xCF
OP_UTXOTOKENAMOUNT = 0xD0
OP_OUTPUTTOKENCATEGORY = 0xD1
OP_OUTPUTTOKENCOMMITMENT = 0xD2
OP_OUTPUTTOKENAMOUNT = 0xD3

OP_NAMES: dict[int, str] = {
    v: k for k, v in list(globals().items()) if k.startswith("OP_") and isinstance(v, int)
}


@dataclass(frozen=True)
class Instr:
    offset: int
    opcode: int
    data: Optional[bytes] = None  # non-None for push opcodes (including OP_0, OP_1..16, OP_1NEGATE)

    @property
    def is_push(self) -> bool:
        return self.data is not None

    @property
    def name(self) -> str:
        if self.opcode == OP_0:
            return "OP_0"
        if OP_1 <= self.opcode <= OP_16:
            return f"OP_{self.opcode - 0x50}"
        if self.opcode == OP_1NEGATE:
            return "OP_1NEGATE"
        if self.data is not None:
            return f"PUSH({len(self.data)}B:{self.data[:6].hex()})"
        return OP_NAMES.get(self.opcode, f"0x{self.opcode:02x}")


def parse_script(raw: bytes) -> list[Instr]:
    """Disassemble raw CashVM bytecode using exact Bitcoin Cash GetOp framing."""
    out: list[Instr] = []
    i = 0
    n = len(raw)
    while i < n:
        off = i
        op = raw[i]
        i += 1
        if op == OP_0:
            out.append(Instr(off, op, b""))
        elif 1 <= op <= 0x4B:
            if i + op > n:
                raise ValueError(f"Truncated push at offset {off}: need {op}B, have {n - i}B")
            out.append(Instr(off, op, raw[i : i + op]))
            i += op
        elif op == OP_PUSHDATA1:
            if i + 1 > n:
                raise ValueError(f"Truncated OP_PUSHDATA1 length at {off}")
            ln = raw[i]
            i += 1
            if i + ln > n:
                raise ValueError(f"Truncated OP_PUSHDATA1 payload at {off}")
            out.append(Instr(off, op, raw[i : i + ln]))
            i += ln
        elif op == OP_PUSHDATA2:
            if i + 2 > n:
                raise ValueError(f"Truncated OP_PUSHDATA2 length at {off}")
            ln = int.from_bytes(raw[i : i + 2], "little")
            i += 2
            if i + ln > n:
                raise ValueError(f"Truncated OP_PUSHDATA2 payload at {off}")
            out.append(Instr(off, op, raw[i : i + ln]))
            i += ln
        elif op == OP_PUSHDATA4:
            if i + 4 > n:
                raise ValueError(f"Truncated OP_PUSHDATA4 length at {off}")
            ln = int.from_bytes(raw[i : i + 4], "little")
            i += 4
            if i + ln > n:
                raise ValueError(f"Truncated OP_PUSHDATA4 payload at {off}")
            out.append(Instr(off, op, raw[i : i + ln]))
            i += ln
        elif op == OP_1NEGATE:
            out.append(Instr(off, op, b"\x81"))
        elif OP_1 <= op <= OP_16:
            out.append(Instr(off, op, bytes([op - 0x50])))
        else:
            out.append(Instr(off, op, None))
    return out


# ─── Concrete BCH ScriptNum & CastToBool Helpers ─────────────────────────────

def encode_script_num(v: int) -> bytes:
    if v == 0:
        return b""
    neg = v < 0
    abs_v = -v if neg else v
    out = bytearray()
    while abs_v > 0:
        out.append(abs_v & 0xFF)
        abs_v >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0x00)
    elif neg:
        out[-1] |= 0x80
    return bytes(out)


def decode_script_num(b: bytes) -> int:
    if len(b) == 0:
        return 0
    neg = bool(b[-1] & 0x80)
    arr = bytearray(b)
    arr[-1] &= 0x7F
    mag = int.from_bytes(arr, "little")
    return -mag if neg else mag


def cast_to_bool_concrete(b: bytes) -> bool:
    """Exact BCHN CastToBool (without MINIMALIF)."""
    for idx, byte in enumerate(b):
        if byte != 0:
            if idx == len(b) - 1 and byte == 0x80:
                return False
            return True
    return False


def cast_to_bool_z3(byte_vars: list[z3.BitVecRef]) -> z3.BoolRef:
    """Exact BCHN CastToBool over a symbolic byte vector of fixed length L (WITHOUT MINIMALIF)."""
    L = len(byte_vars)
    if L == 0:
        return z3.BoolVal(False)
    is_false_clauses = [byte_vars[i] == z3.BitVecVal(0, 8) for i in range(L - 1)]
    last = byte_vars[L - 1]
    is_false_clauses.append(z3.Or(last == z3.BitVecVal(0, 8), last == z3.BitVecVal(0x80, 8)))
    return z3.Not(z3.And(*is_false_clauses))


def num2bin_concrete(val: int, size: int) -> bytes:
    raw = bytearray(encode_script_num(val))
    if len(raw) > size:
        raise ValueError(f"OP_NUM2BIN impossible encoding: {len(raw)} > {size}")
    if len(raw) == size:
        return bytes(raw)
    signbit = 0x00
    if len(raw) > 0:
        signbit = raw[-1] & 0x80
        raw[-1] &= 0x7F
    while len(raw) < size - 1:
        raw.append(0x00)
    raw.append(signbit)
    return bytes(raw)


def lshiftbin_concrete(b: bytes, nbits: int) -> bytes:
    if nbits == 0:
        return b
    total_bits = len(b) * 8
    if nbits >= total_bits:
        return b"\x00" * len(b)
    val = int.from_bytes(b, "big")
    mask = (1 << total_bits) - 1
    return ((val << nbits) & mask).to_bytes(len(b), "big")


def rshiftbin_concrete(b: bytes, nbits: int) -> bytes:
    if nbits == 0:
        return b
    total_bits = len(b) * 8
    if nbits >= total_bits:
        return b"\x00" * len(b)
    val = int.from_bytes(b, "big")
    return (val >> nbits).to_bytes(len(b), "big")


def sha256_bytes(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def hash256_bytes(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


# ─── Z3 Symbolic Int CashVM Executor (for Exact Arithmetic Subroutines) ──────

def z3_floor_rshift(x: z3.ArithRef, nbits: int) -> z3.ArithRef:
    """Exact BCH OP_RSHIFTNUM: floor(x / 2^nbits) using Z3 Int division (which is Euclidean/floor for d > 0!)."""
    if nbits == 0:
        return x
    # In Z3, for Int x and positive divisor d = 2^nbits > 0, (x / d) is ALWAYS Euclidean division:
    # x = d * q + r with 0 <= r < d, which is IDENTICAL to floor(x / d) for d > 0!
    d = 1 << nbits
    return x / d


def z3_trunc_div(x: z3.ArithRef, d: int) -> z3.ArithRef:
    """Exact BCH OP_DIV (truncation toward zero) for positive constant divisor d > 0."""
    assert d > 0
    return z3.If(x >= 0, x / d, -((-x) / d))


def eval_int_subroutine(
    instrs: list[Instr],
    init_stack: list[Union[int, z3.ArithRef]],
    fn_bodies: Optional[dict[bytes, list[Instr]]] = None,
    fn_hooks: Optional[dict[bytes, Callable[[list[Any], list[Any]], None]]] = None,
    check_exact_div_constraints: Optional[list[z3.BoolRef]] = None,
) -> tuple[list[Any], list[Any]]:
    """
    Symbolically execute a straight-line CashVM integer arithmetic routine
    (e.g., FN_FNDSA_TOOM3, emitToom4Step) on Z3 Int values.
    Records exact-divisibility checks whenever OP_DIV is executed if requested.
    """
    stack: list[Any] = list(init_stack)
    alt: list[Any] = []
    fn_bodies = fn_bodies or {}
    fn_hooks = fn_hooks or {}

    def to_int(v: Any) -> Union[int, z3.ArithRef]:
        if isinstance(v, (int, z3.ArithRef)):
            return v
        if isinstance(v, bytes):
            return decode_script_num(v)
        raise TypeError(f"Expected int/ArithRef/bytes, got {type(v)}")

    def run(ops: list[Instr]) -> None:
        for ins in ops:
            op = ins.opcode
            if ins.is_push:
                assert ins.data is not None
                stack.append(ins.data)
            elif op == OP_DUP:
                stack.append(stack[-1])
            elif op == OP_DROP:
                stack.pop()
            elif op == OP_2DROP:
                stack.pop()
                stack.pop()
            elif op == OP_SWAP:
                stack[-1], stack[-2] = stack[-2], stack[-1]
            elif op == OP_OVER:
                stack.append(stack[-2])
            elif op == OP_NIP:
                del stack[-2]
            elif op == OP_TUCK:
                stack.insert(-2, stack[-1])
            elif op == OP_ROT:
                v = stack.pop(-3)
                stack.append(v)
            elif op == OP_PICK:
                idx = int(to_int(stack.pop()))
                stack.append(stack[-1 - idx])
            elif op == OP_ROLL:
                idx = int(to_int(stack.pop()))
                v = stack.pop(-1 - idx)
                stack.append(v)
            elif op == OP_TOALTSTACK:
                alt.append(stack.pop())
            elif op == OP_FROMALTSTACK:
                stack.append(alt.pop())
            elif op == OP_ADD:
                b, a = to_int(stack.pop()), to_int(stack.pop())
                stack.append(a + b)
            elif op == OP_SUB:
                b, a = to_int(stack.pop()), to_int(stack.pop())
                stack.append(a - b)
            elif op == OP_MUL:
                b, a = to_int(stack.pop()), to_int(stack.pop())
                stack.append(a * b)
            elif op == OP_DIV:
                b_raw = to_int(stack.pop())
                a = to_int(stack.pop())
                if not isinstance(b_raw, int):
                    raise ValueError("Non-constant divisor in eval_int_subroutine")
                if check_exact_div_constraints is not None and isinstance(a, z3.ArithRef):
                    check_exact_div_constraints.append((a % b_raw) == 0)
                if isinstance(a, int):
                    q = int(a / b_raw) if a >= 0 else -int((-a) / b_raw)
                    stack.append(q)
                else:
                    stack.append(z3_trunc_div(a, b_raw))
            elif op == OP_LSHIFTNUM:
                n_raw = to_int(stack.pop())
                a = to_int(stack.pop())
                assert isinstance(n_raw, int) and n_raw >= 0
                stack.append(a * (1 << n_raw))
            elif op == OP_RSHIFTNUM:
                n_raw = to_int(stack.pop())
                a = to_int(stack.pop())
                assert isinstance(n_raw, int) and n_raw >= 0
                if isinstance(a, int):
                    stack.append(a >> n_raw)
                else:
                    stack.append(z3_floor_rshift(a, n_raw))
            elif op == OP_DEFINE:
                fn_id = stack.pop()
                body = stack.pop()
                assert isinstance(fn_id, bytes) and isinstance(body, bytes)
                fn_bodies[fn_id] = parse_script(body)
            elif op == OP_INVOKE:
                fn_id = stack.pop()
                assert isinstance(fn_id, bytes)
                if fn_id in fn_hooks:
                    fn_hooks[fn_id](stack, alt)
                elif fn_id in fn_bodies:
                    run(fn_bodies[fn_id])
                else:
                    raise KeyError(f"Unknown Fn ID 0x{fn_id.hex()}")
            else:
                raise NotImplementedError(f"Unsupported opcode {ins.name} at offset {ins.offset}")

    run(instrs)
    return stack, alt


# ─── Symbolic Byte-String / BitVec CashVM Executor ───────────────────────────

@dataclass(frozen=True)
class SymExpr:
    """Symbolic byte-string AST node with exact tracked byte length."""
    kind: str
    nbytes: int
    args: tuple[Any, ...]

    def __repr__(self) -> str:
        if self.kind == "var":
            return f"Sym({self.args[0]}:{self.nbytes}B)"
        if self.kind == "bytes":
            b: bytes = self.args[0]
            return f"0x{b.hex()}" if len(b) <= 8 else f"<{len(b)}B:{b[:4].hex()}..>"
        if self.kind == "cat":
            return f"Cat({', '.join(repr(a) for a in self.args)})"
        if self.kind == "slice":
            return f"{repr(self.args[0])}[{self.args[1]}:{self.args[2]}]"
        if self.kind == "sha256":
            return f"SHA256({repr(self.args[0])})"
        if self.kind == "hash256":
            return f"HASH256({repr(self.args[0])})"
        if self.kind == "rev":
            return f"Rev({repr(self.args[0])})"
        return f"{self.kind}({self.args})"


def sym_const(b: bytes) -> SymExpr:
    return SymExpr("bytes", len(b), (b,))


def sym_var(name: str, nbytes: int) -> SymExpr:
    return SymExpr("var", nbytes, (name,))


def sym_cat(a: SymExpr, b: SymExpr) -> SymExpr:
    if a.nbytes == 0:
        return b
    if b.nbytes == 0:
        return a
    if a.kind == "bytes" and b.kind == "bytes":
        return sym_const(a.args[0] + b.args[0])
    parts: list[SymExpr] = []
    for item in (a, b):
        if item.kind == "cat":
            parts.extend(item.args)
        else:
            parts.append(item)
    # Coalesce adjacent concrete bytes
    merged: list[SymExpr] = []
    for p in parts:
        if merged and merged[-1].kind == "bytes" and p.kind == "bytes":
            merged[-1] = sym_const(merged[-1].args[0] + p.args[0])
        else:
            merged.append(p)
    if len(merged) == 1:
        return merged[0]
    return SymExpr("cat", a.nbytes + b.nbytes, tuple(merged))


def sym_slice(x: SymExpr, start: int, end: int) -> SymExpr:
    if start < 0 or end < start or end > x.nbytes:
        raise ValueError(f"Invalid slice [{start}:{end}] on {x.nbytes}B expr {x}")
    if start == 0 and end == x.nbytes:
        return x
    if start == end:
        return sym_const(b"")
    if x.kind == "bytes":
        return sym_const(x.args[0][start:end])
    if x.kind == "slice":
        base, bstart, _ = x.args
        return sym_slice(base, bstart + start, bstart + end)
    if x.kind == "cat":
        res: Optional[SymExpr] = None
        pos = 0
        for part in x.args:
            p_end = pos + part.nbytes
            ov_s = max(start, pos)
            ov_e = min(end, p_end)
            if ov_s < ov_e:
                sub = sym_slice(part, ov_s - pos, ov_e - pos)
                res = sub if res is None else sym_cat(res, sub)
            pos = p_end
        assert res is not None
        return res
    return SymExpr("slice", end - start, (x, start, end))


def sym_rev(x: SymExpr) -> SymExpr:
    if x.nbytes <= 1:
        return x
    if x.kind == "bytes":
        return sym_const(x.args[0][::-1])
    if x.kind == "rev":
        return x.args[0]
    return SymExpr("rev", x.nbytes, (x,))


def sym_sha256(x: SymExpr) -> SymExpr:
    if x.kind == "bytes":
        return sym_const(sha256_bytes(x.args[0]))
    return SymExpr("sha256", 32, (x,))


def sym_hash256(x: SymExpr) -> SymExpr:
    if x.kind == "bytes":
        return sym_const(hash256_bytes(x.args[0]))
    return SymExpr("hash256", 32, (x,))


def find_matching_block(instrs: list[Instr], start_idx: int) -> tuple[int, Optional[int], int]:
    """Given OP_IF/OP_NOTIF at start_idx, return (if_idx, else_idx_or_None, endif_idx)."""
    depth = 0
    else_idx: Optional[int] = None
    for idx in range(start_idx, len(instrs)):
        op = instrs[idx].opcode
        if op in (OP_IF, OP_NOTIF):
            depth += 1
        elif op == OP_ELSE and depth == 1:
            else_idx = idx
        elif op == OP_ENDIF:
            depth -= 1
            if depth == 0:
                return start_idx, else_idx, idx
    raise ValueError(f"Unmatched OP_IF at index {start_idx}")


def find_matching_until(instrs: list[Instr], begin_idx: int) -> int:
    """Given OP_BEGIN at begin_idx, return matching OP_UNTIL index."""
    depth = 0
    for idx in range(begin_idx, len(instrs)):
        op = instrs[idx].opcode
        if op == OP_BEGIN:
            depth += 1
        elif op == OP_UNTIL:
            depth -= 1
            if depth == 0:
                return idx
    raise ValueError(f"Unmatched OP_BEGIN at index {begin_idx}")
