"""
CashVM `BCH_2026_05` (Upgrade 12) Formal Specification - Concrete & Z3 Symbolic Semantics.

This module provides two tightly coupled, auditable layers for Bitcoin Cash's
May 2026 virtual machine (`BCH_2026_05`):

1. **Concrete Reference Interpreter (`eval_script`, `verify_script`)**:
   - Exact signed-magnitude `ScriptNum` encoding/decoding (arbitrary-precision BigInt up to
     10,000 bytes / 79,999 value bits, plus 64-bit legacy index parameters).
   - Minimal-encoding checks (`MINIMALDATA`, `MINIMALIF`, `CLEANSTACK`, `SIGPUSHONLY`),
     exact `CastToBool`, `OP_NUM2BIN`, `OP_BIN2NUM`, `OP_SPLIT`, `OP_CAT`, `OP_REVERSEBYTES`,
     `OP_INVERT`, `OP_AND`/`OP_OR`/`OP_XOR`, `OP_LSHIFTNUM`/`OP_RSHIFTNUM` (arithmetic shift
     rounding toward -inf), `OP_LSHIFTBIN`/`OP_RSHIFTBIN` (big-endian blob shift),
     truncating `OP_DIV`/`OP_MOD`, full stack ops, `OP_IF`/`OP_NOTIF`/`OP_ELSE`/`OP_ENDIF`,
     CHIP-2025-05 `OP_BEGIN`/`OP_UNTIL` loops, `OP_DEFINE`/`OP_INVOKE` functions with
     call-frame isolation & cumulative control-stack depth <= 100, crypto hashes, native
     introspection, P2SH20/P2SH32, and exact CHIP-2021-05 VM limits (`opCost`, `hashIters`,
     `stackSize = stack + altstack + fnTable <= 1000`).

2. **Z3 Symbolic Semantics (`SymVal`, `SymCryptoOracle`, `SymbolicCashVM`)**:
   - Models fixed-length byte arrays as big-endian Z3 `BitVec(8 * L)` and ScriptNums as exact
     signed Z3 `BitVec`s (bridged via exact bit-level `sym_bin2num` / `sym_num2bin` with
     explicit abort predicates).
   - Models `OP_SHA256`, `OP_HASH256`, `OP_HASH160`, `OP_CHECKSIG`, and `OP_CHECKDATASIG` as
     Z3 uninterpreted functions (length-indexed for exact `QF_UFBV` reasoning).
   - Executes real disassembled CashVM bytecode symbolically, tracking path conditions,
     symbolic `OP_IF` merges (`z3.If`), `OP_BEGIN`/`OP_UNTIL` loops, `OP_DEFINE`/`OP_INVOKE`
     (including symbolic dispatch over function tables), and EVERY runtime abort condition.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple, Union

import z3

# =============================================================================
# Consensus & VM Limits Constants (BCHN `vm_limits.h` / `script.h`, BCH_2026_05)
# =============================================================================

MAX_SCRIPT_SIZE = 10_000
MAX_SCRIPT_ELEMENT_SIZE = 10_000
MAX_STACK_SIZE = 1_000
MAX_CONTROL_STACK_DEPTH = 100
MAX_FUNCTION_IDENTIFIER_SIZE = 7
MAX_PUBKEYS_PER_MULTISIG = 20

MAX_BIGINT_BYTES = 10_000
MAX_BIGINT_BITS = MAX_BIGINT_BYTES * 8 - 1  # 79,999
MAX_BIGINT_VAL = (1 << MAX_BIGINT_BITS) - 1
MIN_BIGINT_VAL = -MAX_BIGINT_VAL

MAX_INT64_BYTES = 8
MAX_INT64_BITS = 63
MAX_INT64_VAL = (1 << 63) - 1
MIN_INT64_VAL = -MAX_INT64_VAL  # signed-magnitude: -(2^63 - 1)

INT32_MAX = (1 << 31) - 1
INT32_MIN = -(1 << 31)

OPCODE_COST = 100
SIG_CHECK_COST_FACTOR = 26_000
OP_COST_BUDGET_PER_INPUT_BYTE = 800
INPUT_SCRIPT_SIZE_FIXED_CREDIT = 41
HASH_BLOCK_SIZE = 64
HASH_COST_PENALTY_FOR_STD_TXNS = 3
HASH_ITER_BONUS_FOR_NONSTD_TXNS = 7
LOCKTIME_THRESHOLD = 500_000_000
SEQUENCE_LOCKTIME_DISABLE_FLAG = 1 << 31
SEQUENCE_LOCKTIME_TYPE_FLAG = 1 << 22
SEQUENCE_LOCKTIME_MASK = 0x0000FFFF
SEQUENCE_FINAL = 0xFFFFFFFF

# Script verification flags (matching BCHN `script_flags.h` for BCH_2026_05)
FLAG_P2SH = 1 << 0
FLAG_MINIMALDATA = 1 << 6
FLAG_DISCOURAGE_UPGRADABLE_NOPS = 1 << 7
FLAG_CLEANSTACK = 1 << 8
FLAG_CHECKLOCKTIMEVERIFY = 1 << 9
FLAG_CHECKSEQUENCEVERIFY = 1 << 10
FLAG_MINIMALIF = 1 << 13
FLAG_NULLFAIL = 1 << 14
FLAG_SIGPUSHONLY = 1 << 17
FLAG_P2SH_32 = 1 << 25
FLAG_TOKENS = 1 << 26
FLAG_MAY2025 = 1 << 27
FLAG_VM_LIMITS_STANDARD = 1 << 28
FLAG_MAY2026 = 1 << 29

BCH_2026_STANDARD_FLAGS = (
    FLAG_P2SH
    | FLAG_MINIMALDATA
    | FLAG_DISCOURAGE_UPGRADABLE_NOPS
    | FLAG_CLEANSTACK
    | FLAG_CHECKLOCKTIMEVERIFY
    | FLAG_CHECKSEQUENCEVERIFY
    | FLAG_NULLFAIL
    | FLAG_SIGPUSHONLY
    | FLAG_P2SH_32
    | FLAG_TOKENS
    | FLAG_MAY2025
    | FLAG_VM_LIMITS_STANDARD
    | FLAG_MAY2026
)

BCH_2026_NONSTANDARD_FLAGS = BCH_2026_STANDARD_FLAGS & ~(
    FLAG_VM_LIMITS_STANDARD | FLAG_DISCOURAGE_UPGRADABLE_NOPS
)

# =============================================================================
# Opcode Constants (BCH_2026_05)
# =============================================================================

OP_0 = 0x00
OP_PUSHDATA1 = 0x4C
OP_PUSHDATA2 = 0x4D
OP_PUSHDATA4 = 0x4E
OP_1NEGATE = 0x4F
OP_RESERVED = 0x50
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

OP_NOP = 0x61
OP_VER = 0x62
OP_IF = 0x63
OP_NOTIF = 0x64
OP_BEGIN = 0x65
OP_UNTIL = 0x66
OP_ELSE = 0x67
OP_ENDIF = 0x68
OP_VERIFY = 0x69
OP_RETURN = 0x6A

OP_TOALTSTACK = 0x6B
OP_FROMALTSTACK = 0x6C
OP_2DROP = 0x6D
OP_2DUP = 0x6E
OP_3DUP = 0x6F
OP_2OVER = 0x70
OP_2ROT = 0x71
OP_2SWAP = 0x72
OP_IFDUP = 0x73
OP_DEPTH = 0x74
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
OP_NEGATE = 0x8F
OP_ABS = 0x90
OP_NOT = 0x91
OP_0NOTEQUAL = 0x92
OP_ADD = 0x93
OP_SUB = 0x94
OP_MUL = 0x95
OP_DIV = 0x96
OP_MOD = 0x97
OP_LSHIFTBIN = 0x98
OP_RSHIFTBIN = 0x99
OP_BOOLAND = 0x9A
OP_BOOLOR = 0x9B
OP_NUMEQUAL = 0x9C
OP_NUMEQUALVERIFY = 0x9D
OP_NUMNOTEQUAL = 0x9E
OP_LESSTHAN = 0x9F
OP_GREATERTHAN = 0xA0
OP_LESSTHANOREQUAL = 0xA1
OP_GREATERTHANOREQUAL = 0xA2
OP_MIN = 0xA3
OP_MAX = 0xA4
OP_WITHIN = 0xA5

OP_RIPEMD160 = 0xA6
OP_SHA1 = 0xA7
OP_SHA256 = 0xA8
OP_HASH160 = 0xA9
OP_HASH256 = 0xAA
OP_CODESEPARATOR = 0xAB
OP_CHECKSIG = 0xAC
OP_CHECKSIGVERIFY = 0xAD
OP_CHECKMULTISIG = 0xAE
OP_CHECKMULTISIGVERIFY = 0xAF

OP_NOP1 = 0xB0
OP_CHECKLOCKTIMEVERIFY = 0xB1
OP_CHECKSEQUENCEVERIFY = 0xB2
OP_NOP4 = 0xB3
OP_NOP5 = 0xB4
OP_NOP6 = 0xB5
OP_NOP7 = 0xB6
OP_NOP8 = 0xB7
OP_NOP9 = 0xB8
OP_NOP10 = 0xB9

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
OP_INPUTBYTECODE = 0xCA
OP_INPUTSEQUENCENUMBER = 0xCB
OP_OUTPUTVALUE = 0xCC
OP_OUTPUTBYTECODE = 0xCD
OP_UTXOTOKENCATEGORY = 0xCE
OP_UTXOTOKENCOMMITMENT = 0xCF
OP_UTXOTOKENAMOUNT = 0xD0
OP_OUTPUTTOKENCATEGORY = 0xD1
OP_OUTPUTTOKENCOMMITMENT = 0xD2
OP_OUTPUTTOKENAMOUNT = 0xD3

OP_NAMES: Dict[int, str] = {
    v: k for k, v in list(globals().items()) if k.startswith("OP_") and isinstance(v, int)
}


# =============================================================================
# Exceptions & Script Error Codes
# =============================================================================


class ScriptError(Exception):
    """Consensus-level CashVM script failure."""

    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


class UnsupportedOpcodeError(Exception):
    """Raised when a test vector exercises a feature outside the concrete evaluator's scope."""

    def __init__(self, opcode_name: str, reason: str = ""):
        self.opcode_name = opcode_name
        self.reason = reason
        super().__init__(f"UNSUPPORTED({opcode_name}): {reason}" if reason else opcode_name)


# =============================================================================
# Part A: Exact Concrete BCH_2026_05 ScriptNum, Bitwise & Byte Operations
# =============================================================================


def encode_script_num(n: int) -> bytes:
    """Encode an arbitrary integer in minimal BCH signed-magnitude little-endian format."""
    if n == 0:
        return b""
    neg = n < 0
    abs_n = -n if neg else n
    # Fast exact byte extraction using int.to_bytes
    nbytes = (abs_n.bit_length() + 7) // 8
    raw = bytearray(abs_n.to_bytes(nbytes, "little"))
    if raw[-1] & 0x80:
        raw.append(0x80 if neg else 0x00)
    elif neg:
        raw[-1] |= 0x80
    return bytes(raw)


def is_minimally_encoded(data: bytes, max_len: int = MAX_BIGINT_BYTES) -> bool:
    """Exact match to BCHN `ScriptNumEncoding::IsMinimallyEncoded`."""
    if len(data) > max_len:
        return False
    if len(data) > 0:
        if (data[-1] & 0x7F) == 0:
            if len(data) <= 1 or (data[-2] & 0x80) == 0:
                return False
    return True


def minimally_encode(data: bytes) -> bytes:
    """Exact match to BCHN `ScriptNumEncoding::MinimallyEncode`."""
    n = len(data)
    if n == 0:
        return b""
    last = data[-1]
    if last & 0x7F:
        return data
    if n == 1:
        return b""
    if data[-2] & 0x80:
        return data
    buf = bytearray(data)
    for i in range(n - 1, 0, -1):
        if buf[i - 1] != 0:
            if buf[i - 1] & 0x80:
                buf[i] = last
                return bytes(buf[: i + 1])
            else:
                buf[i - 1] |= last
                return bytes(buf[:i])
    return b""


def decode_script_num(
    data: bytes,
    require_minimal: bool = True,
    max_len: int = MAX_BIGINT_BYTES,
) -> int:
    """Decode signed-magnitude little-endian ScriptNum enforcing BCHN range & minimalness."""
    if len(data) > max_len:
        err = "INVALID_NUMBER_RANGE_BIG_INT" if max_len > 8 else "INVALID_NUMBER_RANGE_64_BIT"
        raise ScriptError(err, f"length {len(data)} > {max_len}")
    if require_minimal and not is_minimally_encoded(data, max_len):
        raise ScriptError("MINIMALDATA", f"non-minimal ScriptNum {data.hex()}")
    if len(data) == 0:
        return 0
    neg = bool(data[-1] & 0x80)
    if len(data) == 1:
        mag = data[0] & 0x7F
    else:
        mag = int.from_bytes(data[:-1], "little") | ((data[-1] & 0x7F) << (8 * (len(data) - 1)))
    if mag == 0:
        return 0
    return -mag if neg else mag


def clamp_int32(n: int) -> int:
    """Saturating cast to int32 matching BCHN `FastBigNum::getint32()`."""
    if n > INT32_MAX:
        return INT32_MAX
    if n < INT32_MIN:
        return INT32_MIN
    return n


def cast_to_bool(data: bytes) -> bool:
    """Exact match to BCHN `CastToBool` (empty, all-zeros, or 0x00..0x80 are False)."""
    n = len(data)
    if n == 0:
        return False
    last = data[-1]
    if last != 0x00 and last != 0x80:
        return True
    if n == 1:
        return False
    # Check if any earlier byte is non-zero
    for b in data[:-1]:
        if b != 0:
            return True
    return False


def check_minimal_push(data: bytes, opcode: int) -> bool:
    """Exact match to BCHN `CheckMinimalPush`."""
    n = len(data)
    if n == 0:
        return opcode == OP_0
    if n == 1 and 1 <= data[0] <= 16:
        return False
    if n == 1 and data[0] == 0x81:
        return False
    if n <= 75:
        return opcode == n
    if n <= 255:
        return opcode == OP_PUSHDATA1
    if n <= 65535:
        return opcode == OP_PUSHDATA2
    return True


def trunc_div(a: int, b: int) -> int:
    """C++/BCHN integer division truncating toward zero."""
    if b == 0:
        raise ScriptError("DIV_BY_ZERO")
    q = abs(a) // abs(b)
    return -q if (a < 0) ^ (b < 0) else q


def trunc_mod(a: int, b: int) -> int:
    """C++/BCHN integer remainder with sign of dividend (matching C++ `a % b`)."""
    if b == 0:
        raise ScriptError("MOD_BY_ZERO")
    r = abs(a) % abs(b)
    return -r if a < 0 else r


def checked_lshift_num(a: int, nbits: int) -> int:
    """Exact match to BCHN `OP_LSHIFTNUM`: `a * 2^nbits`, range `[-2^79999+1, 2^79999-1]`."""
    if nbits < 0:
        raise ScriptError("INVALID_BIT_SHIFT")
    if a == 0:
        return 0
    if nbits + abs(a).bit_length() > MAX_BIGINT_BITS:
        raise ScriptError("INVALID_NUMBER_RANGE_BIG_INT")
    res = a << nbits
    if res > MAX_BIGINT_VAL or res < MIN_BIGINT_VAL:
        raise ScriptError("INVALID_NUMBER_RANGE_BIG_INT")
    return res


def checked_rshift_num(a: int, nbits: int) -> int:
    """Exact match to BCHN `OP_RSHIFTNUM`: arithmetic shift rounding toward -inf."""
    if nbits < 0:
        raise ScriptError("INVALID_BIT_SHIFT")
    if a == 0:
        return 0
    if nbits >= abs(a).bit_length():
        return -1 if a < 0 else 0
    return a >> nbits


def bit_shift_blob(data: bytes, nbits: int, right: bool) -> bytes:
    """Exact match to BCHN `bitShiftBlob` (big-endian bit shift of byte array)."""
    n = len(data)
    if n == 0 or nbits == 0:
        return data
    total_bits = n * 8
    if nbits >= total_bits:
        return b"\x00" * n
    val = int.from_bytes(data, "big")
    if right:
        shifted = val >> nbits
    else:
        mask = (1 << total_bits) - 1
        shifted = (val << nbits) & mask
    return shifted.to_bytes(n, "big")


def num2bin_concrete(raw: bytes, size: int, max_elem: int = MAX_SCRIPT_ELEMENT_SIZE) -> bytes:
    """Exact match to BCHN `OP_NUM2BIN`."""
    if size < 0 or size > max_elem:
        raise ScriptError("PUSH_SIZE")
    m = minimally_encode(raw)
    if len(m) > size:
        raise ScriptError("IMPOSSIBLE_ENCODING")
    if len(m) == size:
        return m
    buf = bytearray(m)
    signbit = 0x00
    if len(buf) > 0:
        signbit = buf[-1] & 0x80
        buf[-1] &= 0x7F
    buf.extend(b"\x00" * (size - 1 - len(buf)))
    buf.append(signbit)
    return bytes(buf)


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def hash256(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def ripemd160(b: bytes) -> bytes:
    return hashlib.new("ripemd160", b).digest()


def hash160(b: bytes) -> bytes:
    return ripemd160(hashlib.sha256(b).digest())


def sha1(b: bytes) -> bytes:
    return hashlib.sha1(b).digest()


# =============================================================================
# Script Disassembler & Bytecode Instruction Stream
# =============================================================================


@dataclass(frozen=True)
class Instruction:
    offset: int
    next_offset: int
    opcode: int
    push_data: Optional[bytes] = None  # non-None iff 0x00 <= opcode <= 0x4e

    @property
    def name(self) -> str:
        if 1 <= self.opcode <= 0x4B:
            return f"PUSH({self.opcode})"
        return OP_NAMES.get(self.opcode, f"OP_UNKNOWN_0x{self.opcode:02x}")

    def format(self) -> str:
        if self.push_data is not None:
            if self.opcode == OP_0:
                return "OP_0"
            if len(self.push_data) <= 16:
                return f"<{len(self.push_data)}B:0x{self.push_data.hex()}>"
            return f"<{len(self.push_data)}B:0x{self.push_data[:8].hex()}..>"
        return self.name


def read_script_op(script: bytes, pc: int) -> Tuple[int, Optional[bytes], int]:
    """Decode one CashVM instruction at byte offset `pc`. Raises ScriptError('BAD_OPCODE') on truncation."""
    n = len(script)
    if pc >= n:
        raise ScriptError("BAD_OPCODE", "unexpected end of script")
    op = script[pc]
    pc += 1
    if op == OP_0:
        return op, b"", pc
    if 1 <= op <= 0x4B:
        end = pc + op
        if end > n:
            raise ScriptError("BAD_OPCODE", "truncated direct push")
        return op, script[pc:end], end
    if op == OP_PUSHDATA1:
        if pc + 1 > n:
            raise ScriptError("BAD_OPCODE", "truncated OP_PUSHDATA1 length")
        sz = script[pc]
        pc += 1
        end = pc + sz
        if end > n:
            raise ScriptError("BAD_OPCODE", "truncated OP_PUSHDATA1 payload")
        return op, script[pc:end], end
    if op == OP_PUSHDATA2:
        if pc + 2 > n:
            raise ScriptError("BAD_OPCODE", "truncated OP_PUSHDATA2 length")
        sz = struct.unpack_from("<H", script, pc)[0]
        pc += 2
        end = pc + sz
        if end > n:
            raise ScriptError("BAD_OPCODE", "truncated OP_PUSHDATA2 payload")
        return op, script[pc:end], end
    if op == OP_PUSHDATA4:
        if pc + 4 > n:
            raise ScriptError("BAD_OPCODE", "truncated OP_PUSHDATA4 length")
        sz = struct.unpack_from("<I", script, pc)[0]
        pc += 4
        end = pc + sz
        if end > n:
            raise ScriptError("BAD_OPCODE", "truncated OP_PUSHDATA4 payload")
        return op, script[pc:end], end
    return op, None, pc


def disassemble(script: bytes) -> List[Instruction]:
    """Disassemble a complete CashVM script into a list of `Instruction` records."""
    out: List[Instruction] = []
    pc = 0
    n = len(script)
    while pc < n:
        op, data, nxt = read_script_op(script, pc)
        out.append(Instruction(offset=pc, next_offset=nxt, opcode=op, push_data=data))
        pc = nxt
    return out


def is_push_only(script: bytes) -> bool:
    """Exact match to BCHN `CScript::IsPushOnly` (all opcodes <= OP_16, valid framing)."""
    pc = 0
    n = len(script)
    while pc < n:
        try:
            op, _, pc = read_script_op(script, pc)
        except ScriptError:
            return False
        if op > OP_16:
            return False
    return True


def encode_push_data(data: bytes) -> bytes:
    """Encode `data` using Bitcoin Cash minimal push opcode."""
    n = len(data)
    if n == 0:
        return bytes([OP_0])
    if n == 1:
        b0 = data[0]
        if 1 <= b0 <= 16:
            return bytes([OP_1 + b0 - 1])
        if b0 == 0x81:
            return bytes([OP_1NEGATE])
    if n <= 0x4B:
        return bytes([n]) + data
    if n <= 0xFF:
        return bytes([OP_PUSHDATA1, n]) + data
    if n <= 0xFFFF:
        return bytes([OP_PUSHDATA2]) + struct.pack("<H", n) + data
    return bytes([OP_PUSHDATA4]) + struct.pack("<I", n) + data


def is_p2sh20(spk: bytes) -> bool:
    return len(spk) == 23 and spk[0] == OP_HASH160 and spk[1] == 0x14 and spk[22] == OP_EQUAL


def is_p2sh32(spk: bytes) -> bool:
    return len(spk) == 35 and spk[0] == OP_HASH256 and spk[1] == 0x20 and spk[34] == OP_EQUAL


# =============================================================================
# Transaction Context & VM Execution Metrics (BCHN `script_metrics.h`)
# =============================================================================


@dataclass
class TokenData:
    category: bytes  # 32 bytes
    has_nft: bool = False
    capability: int = 0  # 0=none, 1=mutable, 2=minting
    commitment: bytes = b""
    amount: int = 0


@dataclass
class TxOut:
    value: int
    script_pub_key: bytes
    token: Optional[TokenData] = None


@dataclass
class TxIn:
    prev_txid: bytes  # 32 bytes (internal byte order)
    prev_vout: int
    script_sig: bytes
    sequence: int


@dataclass
class TxContext:
    version: int
    inputs: List[TxIn]
    outputs: List[TxOut]
    utxos: List[TxOut]
    locktime: int
    input_index: int


@dataclass
class ScriptMetrics:
    op_cost: int = 0
    hash_iters: int = 0
    sig_checks: int = 0
    op_cost_limit: Optional[int] = None
    hash_iters_limit: Optional[int] = None
    standard: bool = True

    def set_limits(self, standard: bool, script_sig_size: int) -> None:
        self.standard = standard
        self.op_cost_limit = (script_sig_size + INPUT_SCRIPT_SIZE_FIXED_CREDIT) * OP_COST_BUDGET_PER_INPUT_BYTE
        factor = 1 if standard else HASH_ITER_BONUS_FOR_NONSTD_TXNS
        self.hash_iters_limit = ((script_sig_size + INPUT_SCRIPT_SIZE_FIXED_CREDIT) * factor) // 2

    def tally_op(self, cost: int) -> None:
        self.op_cost += cost

    def tally_push(self, length: int) -> None:
        self.op_cost += length

    def tally_hash(self, msg_len: int, is_two_round: bool) -> None:
        self.hash_iters += (1 if is_two_round else 0) + 1 + ((msg_len + 8) // HASH_BLOCK_SIZE)

    def tally_sigcheck(self, n: int = 1) -> None:
        self.sig_checks += n

    def composite_op_cost(self) -> int:
        hash_factor = HASH_BLOCK_SIZE * (HASH_COST_PENALTY_FOR_STD_TXNS if self.standard else 1)
        return self.op_cost + self.hash_iters * hash_factor + self.sig_checks * SIG_CHECK_COST_FACTOR

    def check_limits(self) -> None:
        if self.op_cost_limit is not None and self.composite_op_cost() > self.op_cost_limit:
            raise ScriptError("OP_COST")
        if self.hash_iters_limit is not None and self.hash_iters > self.hash_iters_limit:
            raise ScriptError("TOO_MANY_HASH_ITERS")


@dataclass
class _EvalFrame:
    cumulative_ctr: int
    script: bytes
    pc: int = 0
    pbegincodehash: int = 0
    vf_exec: List[bool] = field(default_factory=list)
    # None -> OP_IF/OP_NOTIF; int -> OP_BEGIN loop restart PC
    control_stack: List[Optional[int]] = field(default_factory=list)
    loop_depth: int = 0

    def all_true(self) -> bool:
        return all(self.vf_exec)

    def control_top(self) -> Optional[int]:
        return self.control_stack[-1] if self.control_stack else None


class SigChecker:
    """Pluggable signature checker for OP_CHECKSIG / OP_CHECKDATASIG."""

    def check_sig(self, sig: bytes, pubkey: bytes, script_code: bytes, tx_ctx: Optional[TxContext]) -> Tuple[bool, int]:
        raise UnsupportedOpcodeError("OP_CHECKSIG", "secp256k1 signature checking not configured")

    def check_datasig(self, sig: bytes, msg: bytes, pubkey: bytes) -> bool:
        raise UnsupportedOpcodeError("OP_CHECKDATASIG", "secp256k1 data-signature checking not configured")


def eval_script(
    stack: List[bytes],
    script: bytes,
    flags: int = BCH_2026_STANDARD_FLAGS,
    tx_ctx: Optional[TxContext] = None,
    metrics: Optional[ScriptMetrics] = None,
    sig_checker: Optional[SigChecker] = None,
    fn_table_out: Optional[Dict[bytes, bytes]] = None,
) -> ScriptMetrics:
    """
    Execute a single CashVM `BCH_2026_05` script in-place against `stack`.
    Raises `ScriptError` on consensus failure or `UnsupportedOpcodeError` if an
    unimplemented crypto/multisig opcode is hit without a `SigChecker`.
    """
    if len(script) > MAX_SCRIPT_SIZE:
        raise ScriptError("SCRIPT_SIZE")

    if metrics is None:
        metrics = ScriptMetrics()
        metrics.standard = bool(flags & FLAG_VM_LIMITS_STANDARD)

    req_minimal = bool(flags & FLAG_MINIMALDATA)
    minimal_if = bool(flags & FLAG_MINIMALIF)
    may2025 = bool(flags & FLAG_MAY2025)
    may2026 = bool(flags & FLAG_MAY2026)
    native_tokens = bool(flags & FLAG_TOKENS)
    discourage_nops = bool(flags & FLAG_DISCOURAGE_UPGRADABLE_NOPS)
    nullfail = bool(flags & FLAG_NULLFAIL)

    altstack: List[bytes] = []
    fn_table: Dict[bytes, bytes] = {}
    frames: List[_EvalFrame] = [_EvalFrame(cumulative_ctr=0, script=script)]

    def eval_depth(omit_frames: bool = False) -> int:
        if not frames:
            return 0
        top = frames[-1]
        return top.cumulative_ctr + len(top.vf_exec) + top.loop_depth + (0 if omit_frames else len(frames) - 1)

    while frames:
        frame = frames[-1]
        cur_script = frame.script
        end_pc = len(cur_script)
        pushed_frame = False

        while frame.pc < end_pc and not pushed_frame:
            f_exec = frame.all_true()
            op, push_data, nxt_pc = read_script_op(cur_script, frame.pc)
            frame.pc = nxt_pc

            if push_data is not None and len(push_data) > MAX_SCRIPT_ELEMENT_SIZE:
                raise ScriptError("PUSH_SIZE")

            metrics.tally_op(OPCODE_COST)

            # Disabled opcodes check (BCH_2026_05 re-enables INVERT/LSHIFT*/RSHIFT*)
            if not may2026 and op in (OP_INVERT, OP_LSHIFTNUM, OP_RSHIFTNUM, OP_LSHIFTBIN, OP_RSHIFTBIN):
                raise ScriptError("DISABLED_OPCODE")

            if f_exec and push_data is not None:
                if req_minimal and not check_minimal_push(push_data, op):
                    raise ScriptError("MINIMALDATA")
                stack.append(push_data)
                metrics.tally_push(len(push_data))
            elif f_exec or (OP_IF <= op <= OP_ENDIF):
                # --- Small integer pushes ---
                if op == OP_1NEGATE or (OP_1 <= op <= OP_16):
                    val = op - (OP_1 - 1)
                    enc = encode_script_num(val)
                    stack.append(enc)
                    metrics.tally_push(len(enc))

                elif op == OP_NOP:
                    pass

                elif op in (OP_NOP1, OP_NOP4, OP_NOP5, OP_NOP6, OP_NOP7, OP_NOP8, OP_NOP9, OP_NOP10):
                    if discourage_nops:
                        raise ScriptError("DISCOURAGE_UPGRADABLE_NOPS")

                elif op == OP_CHECKLOCKTIMEVERIFY:
                    if flags & FLAG_CHECKLOCKTIMEVERIFY:
                        if len(stack) < 1:
                            raise ScriptError("INVALID_STACK_OPERATION")
                        n_lt = decode_script_num(stack[-1], req_minimal, 5)
                        if n_lt < 0:
                            raise ScriptError("NEGATIVE_LOCKTIME")
                        if tx_ctx is None:
                            raise UnsupportedOpcodeError("OP_CHECKLOCKTIMEVERIFY", "no tx context")
                        tx_lt = tx_ctx.locktime
                        if not (
                            (tx_lt < LOCKTIME_THRESHOLD and n_lt < LOCKTIME_THRESHOLD)
                            or (tx_lt >= LOCKTIME_THRESHOLD and n_lt >= LOCKTIME_THRESHOLD)
                        ):
                            raise ScriptError("UNSATISFIED_LOCKTIME")
                        if n_lt > tx_lt:
                            raise ScriptError("UNSATISFIED_LOCKTIME")
                        if tx_ctx.inputs[tx_ctx.input_index].sequence == SEQUENCE_FINAL:
                            raise ScriptError("UNSATISFIED_LOCKTIME")

                elif op == OP_CHECKSEQUENCEVERIFY:
                    if flags & FLAG_CHECKSEQUENCEVERIFY:
                        if len(stack) < 1:
                            raise ScriptError("INVALID_STACK_OPERATION")
                        n_seq = decode_script_num(stack[-1], req_minimal, 5)
                        if n_seq < 0:
                            raise ScriptError("NEGATIVE_LOCKTIME")
                        if (n_seq & SEQUENCE_LOCKTIME_DISABLE_FLAG) == 0:
                            if tx_ctx is None:
                                raise UnsupportedOpcodeError("OP_CHECKSEQUENCEVERIFY", "no tx context")
                            if (tx_ctx.version & 0xFFFFFFFF) < 2:
                                raise ScriptError("UNSATISFIED_LOCKTIME")
                            tx_seq = tx_ctx.inputs[tx_ctx.input_index].sequence
                            if tx_seq & SEQUENCE_LOCKTIME_DISABLE_FLAG:
                                raise ScriptError("UNSATISFIED_LOCKTIME")
                            mask = SEQUENCE_LOCKTIME_TYPE_FLAG | SEQUENCE_LOCKTIME_MASK
                            tx_m = tx_seq & mask
                            n_m = n_seq & mask
                            if not (
                                (tx_m < SEQUENCE_LOCKTIME_TYPE_FLAG and n_m < SEQUENCE_LOCKTIME_TYPE_FLAG)
                                or (tx_m >= SEQUENCE_LOCKTIME_TYPE_FLAG and n_m >= SEQUENCE_LOCKTIME_TYPE_FLAG)
                            ):
                                raise ScriptError("UNSATISFIED_LOCKTIME")
                            if n_m > tx_m:
                                raise ScriptError("UNSATISFIED_LOCKTIME")

                # --- Functions (CHIP-2025-05 / BCH_2026_05) ---
                elif op == OP_DEFINE:
                    if not may2026:
                        raise ScriptError("BAD_OPCODE")
                    if len(stack) < 2:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    fn_id = stack[-1]
                    if len(fn_id) > MAX_FUNCTION_IDENTIFIER_SIZE:
                        raise ScriptError("INVALID_FUNCTION_IDENTIFIER")
                    fn_code = stack[-2]
                    if len(fn_code) > MAX_SCRIPT_SIZE:
                        raise ScriptError("SCRIPT_SIZE")
                    if fn_id in fn_table:
                        raise ScriptError("FUNCTION_OVERWRITE_DISALLOWED")
                    fn_table[fn_id] = fn_code
                    stack.pop()
                    stack.pop()
                    metrics.tally_push(len(fn_code))

                elif op == OP_INVOKE:
                    if not may2026:
                        raise ScriptError("BAD_OPCODE")
                    if len(stack) < 1:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    fn_id = stack[-1]
                    if len(fn_id) > MAX_FUNCTION_IDENTIFIER_SIZE:
                        raise ScriptError("INVALID_FUNCTION_IDENTIFIER")
                    if fn_id not in fn_table:
                        raise ScriptError("INVOKED_UNDEFINED_FUNCTION")
                    fn_code = fn_table[fn_id]
                    if len(fn_code) > MAX_SCRIPT_SIZE:
                        raise ScriptError("SCRIPT_SIZE")
                    stack.pop()
                    frames.append(_EvalFrame(cumulative_ctr=eval_depth(omit_frames=True), script=fn_code))
                    pushed_frame = True

                # --- Control flow ---
                elif op in (OP_IF, OP_NOTIF):
                    f_val = False
                    if f_exec:
                        if len(stack) < 1:
                            raise ScriptError("UNBALANCED_CONDITIONAL")
                        item = stack[-1]
                        if minimal_if:
                            if len(item) > 1 or (len(item) == 1 and item[0] != 1):
                                raise ScriptError("MINIMALIF")
                        f_val = cast_to_bool(item)
                        if op == OP_NOTIF:
                            f_val = not f_val
                        stack.pop()
                    frame.vf_exec.append(f_val)
                    frame.control_stack.append(None)

                elif op == OP_BEGIN:
                    if not may2026:
                        raise ScriptError("BAD_OPCODE")
                    frame.control_stack.append(frame.pc)
                    frame.loop_depth += 1

                elif op == OP_UNTIL:
                    if not may2026:
                        raise ScriptError("BAD_OPCODE")
                    loop_pc = frame.control_top()
                    if loop_pc is None:
                        raise ScriptError("UNBALANCED_CONTROL_FLOW")
                    f_val = True
                    if f_exec:
                        if len(stack) < 1:
                            raise ScriptError("INVALID_STACK_OPERATION")
                        f_val = cast_to_bool(stack.pop())
                    if not f_val:
                        frame.pc = loop_pc
                    else:
                        frame.control_stack.pop()
                        frame.loop_depth -= 1

                elif op == OP_ELSE:
                    if not frame.vf_exec:
                        raise ScriptError("UNBALANCED_CONDITIONAL")
                    if frame.control_top() is not None:
                        raise ScriptError("UNBALANCED_CONTROL_FLOW")
                    frame.vf_exec[-1] = not frame.vf_exec[-1]

                elif op == OP_ENDIF:
                    if not frame.vf_exec:
                        raise ScriptError("UNBALANCED_CONDITIONAL")
                    if frame.control_top() is not None:
                        raise ScriptError("UNBALANCED_CONTROL_FLOW")
                    frame.control_stack.pop()
                    frame.vf_exec.pop()

                elif op == OP_VERIFY:
                    if len(stack) < 1:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    if cast_to_bool(stack[-1]):
                        stack.pop()
                    else:
                        raise ScriptError("VERIFY")

                elif op == OP_RETURN:
                    raise ScriptError("OP_RETURN")

                # --- Stack operations ---
                elif op == OP_TOALTSTACK:
                    if len(stack) < 1:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    altstack.append(stack.pop())

                elif op == OP_FROMALTSTACK:
                    if len(altstack) < 1:
                        raise ScriptError("INVALID_ALTSTACK_OPERATION")
                    item = altstack.pop()
                    stack.append(item)
                    metrics.tally_push(len(item))

                elif op == OP_2DROP:
                    if len(stack) < 2:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    stack.pop()
                    stack.pop()

                elif op == OP_2DUP:
                    if len(stack) < 2:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    a, b = stack[-2], stack[-1]
                    stack.append(a)
                    metrics.tally_push(len(a))
                    stack.append(b)
                    metrics.tally_push(len(b))

                elif op == OP_3DUP:
                    if len(stack) < 3:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    a, b, c = stack[-3], stack[-2], stack[-1]
                    stack.append(a)
                    metrics.tally_push(len(a))
                    stack.append(b)
                    metrics.tally_push(len(b))
                    stack.append(c)
                    metrics.tally_push(len(c))

                elif op == OP_2OVER:
                    if len(stack) < 4:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    a, b = stack[-4], stack[-3]
                    stack.append(a)
                    metrics.tally_push(len(a))
                    stack.append(b)
                    metrics.tally_push(len(b))

                elif op == OP_2ROT:
                    if len(stack) < 6:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    a, b = stack[-6], stack[-5]
                    del stack[-6:-4]
                    stack.append(a)
                    metrics.tally_push(len(a))
                    stack.append(b)
                    metrics.tally_push(len(b))

                elif op == OP_2SWAP:
                    if len(stack) < 4:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    stack[-4], stack[-2] = stack[-2], stack[-4]
                    stack[-3], stack[-1] = stack[-1], stack[-3]

                elif op == OP_IFDUP:
                    if len(stack) < 1:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    if cast_to_bool(stack[-1]):
                        stack.append(stack[-1])
                        metrics.tally_push(len(stack[-1]))

                elif op == OP_DEPTH:
                    enc = encode_script_num(len(stack))
                    stack.append(enc)
                    metrics.tally_push(len(enc))

                elif op == OP_DROP:
                    if len(stack) < 1:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    stack.pop()

                elif op == OP_DUP:
                    if len(stack) < 1:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    stack.append(stack[-1])
                    metrics.tally_push(len(stack[-1]))

                elif op == OP_NIP:
                    if len(stack) < 2:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    del stack[-2]

                elif op == OP_OVER:
                    if len(stack) < 2:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    stack.append(stack[-2])
                    metrics.tally_push(len(stack[-1]))

                elif op in (OP_PICK, OP_ROLL):
                    if len(stack) < 2:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    idx = decode_script_num(stack.pop(), req_minimal, MAX_INT64_BYTES)
                    if idx < 0 or idx >= len(stack):
                        raise ScriptError("INVALID_STACK_OPERATION")
                    pos = len(stack) - 1 - idx
                    if op == OP_ROLL:
                        item = stack.pop(pos)
                        metrics.tally_op(idx)
                    else:
                        item = stack[pos]
                    stack.append(item)
                    metrics.tally_push(len(item))

                elif op == OP_ROT:
                    if len(stack) < 3:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    stack[-3], stack[-2], stack[-1] = stack[-2], stack[-1], stack[-3]

                elif op == OP_SWAP:
                    if len(stack) < 2:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    stack[-2], stack[-1] = stack[-1], stack[-2]

                elif op == OP_TUCK:
                    if len(stack) < 2:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    item = stack[-1]
                    metrics.tally_push(len(item))
                    stack.insert(len(stack) - 2, item)

                elif op == OP_SIZE:
                    if len(stack) < 1:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    enc = encode_script_num(len(stack[-1]))
                    stack.append(enc)
                    metrics.tally_push(len(enc))

                # --- Bitwise logic ---
                elif op in (OP_AND, OP_OR, OP_XOR):
                    if len(stack) < 2:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    b = stack[-1]
                    a = stack[-2]
                    if len(a) != len(b):
                        raise ScriptError("INVALID_OPERAND_SIZE")
                    if op == OP_AND:
                        res = bytes(x & y for x, y in zip(a, b))
                    elif op == OP_OR:
                        res = bytes(x | y for x, y in zip(a, b))
                    else:
                        res = bytes(x ^ y for x, y in zip(a, b))
                    stack.pop()
                    stack[-1] = res
                    metrics.tally_op(len(res))

                elif op == OP_INVERT:
                    if len(stack) < 1:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    a = stack[-1]
                    if len(a) > MAX_SCRIPT_ELEMENT_SIZE:
                        raise ScriptError("PUSH_SIZE")
                    res = bytes(x ^ 0xFF for x in a)
                    stack[-1] = res
                    metrics.tally_push(len(res))

                elif op in (OP_EQUAL, OP_EQUALVERIFY):
                    if len(stack) < 2:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    eq = stack[-2] == stack[-1]
                    stack.pop()
                    stack.pop()
                    item = b"\x01" if eq else b""
                    stack.append(item)
                    metrics.tally_push(len(item))
                    if op == OP_EQUALVERIFY:
                        if eq:
                            stack.pop()
                        else:
                            raise ScriptError("EQUALVERIFY")

                # --- Unary numeric ---
                elif op in (OP_1ADD, OP_1SUB, OP_NEGATE, OP_ABS, OP_NOT, OP_0NOTEQUAL):
                    if len(stack) < 1:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    bn = decode_script_num(stack[-1], req_minimal, MAX_BIGINT_BYTES)
                    cost_factor = 2
                    if op == OP_1ADD:
                        bn += 1
                    elif op == OP_1SUB:
                        bn -= 1
                    elif op == OP_NEGATE:
                        bn = -bn
                    elif op == OP_ABS:
                        bn = abs(bn)
                    elif op == OP_NOT:
                        bn = 1 if bn == 0 else 0
                        cost_factor = 1
                    elif op == OP_0NOTEQUAL:
                        bn = 1 if bn != 0 else 0
                        cost_factor = 1
                    if bn > MAX_BIGINT_VAL or bn < MIN_BIGINT_VAL:
                        raise ScriptError("INVALID_NUMBER_RANGE_BIG_INT")
                    enc = encode_script_num(bn)
                    if len(enc) > MAX_SCRIPT_ELEMENT_SIZE:
                        raise ScriptError("INVALID_NUMBER_RANGE_BIG_INT")
                    stack[-1] = enc
                    metrics.tally_push(len(enc) * cost_factor)

                # --- Binary numeric ---
                elif op in (
                    OP_ADD, OP_SUB, OP_MUL, OP_DIV, OP_MOD,
                    OP_BOOLAND, OP_BOOLOR, OP_NUMEQUAL, OP_NUMEQUALVERIFY,
                    OP_NUMNOTEQUAL, OP_LESSTHAN, OP_GREATERTHAN,
                    OP_LESSTHANOREQUAL, OP_GREATERTHANOREQUAL, OP_MIN, OP_MAX,
                ):
                    if len(stack) < 2:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    vch1 = stack[-2]
                    vch2 = stack[-1]
                    bn1 = decode_script_num(vch1, req_minimal, MAX_BIGINT_BYTES)
                    bn2 = decode_script_num(vch2, req_minimal, MAX_BIGINT_BYTES)
                    quad_cost = 0
                    cost_factor = 1
                    if op == OP_ADD:
                        bn = bn1 + bn2
                        cost_factor = 2
                    elif op == OP_SUB:
                        bn = bn1 - bn2
                        cost_factor = 2
                    elif op == OP_MUL:
                        # Fast overflow bound before huge multiplication
                        if bn1 != 0 and bn2 != 0 and (abs(bn1).bit_length() + abs(bn2).bit_length() - 1 > MAX_BIGINT_BITS):
                            raise ScriptError("INVALID_NUMBER_RANGE_BIG_INT")
                        bn = bn1 * bn2
                        quad_cost = len(vch1) * len(vch2)
                        cost_factor = 2
                    elif op == OP_DIV:
                        bn = trunc_div(bn1, bn2)
                        quad_cost = len(vch1) * len(vch2)
                        cost_factor = 2
                    elif op == OP_MOD:
                        bn = trunc_mod(bn1, bn2)
                        quad_cost = len(vch1) * len(vch2)
                        cost_factor = 2
                    elif op == OP_BOOLAND:
                        bn = 1 if (bn1 != 0 and bn2 != 0) else 0
                    elif op == OP_BOOLOR:
                        bn = 1 if (bn1 != 0 or bn2 != 0) else 0
                    elif op in (OP_NUMEQUAL, OP_NUMEQUALVERIFY):
                        bn = 1 if bn1 == bn2 else 0
                    elif op == OP_NUMNOTEQUAL:
                        bn = 1 if bn1 != bn2 else 0
                    elif op == OP_LESSTHAN:
                        bn = 1 if bn1 < bn2 else 0
                    elif op == OP_GREATERTHAN:
                        bn = 1 if bn1 > bn2 else 0
                    elif op == OP_LESSTHANOREQUAL:
                        bn = 1 if bn1 <= bn2 else 0
                    elif op == OP_GREATERTHANOREQUAL:
                        bn = 1 if bn1 >= bn2 else 0
                    elif op == OP_MIN:
                        bn = bn1 if bn1 < bn2 else bn2
                        cost_factor = 2
                    elif op == OP_MAX:
                        bn = bn1 if bn1 > bn2 else bn2
                        cost_factor = 2
                    else:
                        raise AssertionError("unreachable")

                    if bn > MAX_BIGINT_VAL or bn < MIN_BIGINT_VAL:
                        raise ScriptError("INVALID_NUMBER_RANGE_BIG_INT")
                    metrics.tally_op(quad_cost)
                    stack.pop()
                    stack.pop()
                    enc = encode_script_num(bn)
                    if len(enc) > MAX_SCRIPT_ELEMENT_SIZE:
                        raise ScriptError("INVALID_NUMBER_RANGE_BIG_INT")
                    stack.append(enc)
                    metrics.tally_push(len(enc) * cost_factor)
                    if op == OP_NUMEQUALVERIFY:
                        if bn != 0:
                            stack.pop()
                        else:
                            raise ScriptError("NUMEQUALVERIFY")

                # --- Arithmetic shifts (BCH_2026_05) ---
                elif op in (OP_LSHIFTNUM, OP_RSHIFTNUM):
                    if len(stack) < 2:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    nbits_raw = decode_script_num(stack[-1], req_minimal, MAX_BIGINT_BYTES)
                    nbits_i32 = clamp_int32(nbits_raw)
                    if nbits_i32 < 0:
                        raise ScriptError("INVALID_BIT_SHIFT")
                    stack.pop()
                    if nbits_i32 == 0:
                        # Still validate numeric encoding of operand
                        decode_script_num(stack[-1], req_minimal, MAX_BIGINT_BYTES)
                    else:
                        num = decode_script_num(stack.pop(), req_minimal, MAX_BIGINT_BYTES)
                        if op == OP_LSHIFTNUM:
                            res_n = checked_lshift_num(num, nbits_i32)
                        else:
                            res_n = checked_rshift_num(num, nbits_i32)
                        enc = encode_script_num(res_n)
                        if len(enc) > MAX_SCRIPT_ELEMENT_SIZE:
                            raise ScriptError("PUSH_SIZE")
                        stack.append(enc)
                    metrics.tally_push(len(stack[-1]))

                elif op == OP_WITHIN:
                    if len(stack) < 3:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    bn1 = decode_script_num(stack[-3], req_minimal, MAX_BIGINT_BYTES)
                    bn2 = decode_script_num(stack[-2], req_minimal, MAX_BIGINT_BYTES)
                    bn3 = decode_script_num(stack[-1], req_minimal, MAX_BIGINT_BYTES)
                    val = b"\x01" if (bn2 <= bn1 < bn3) else b""
                    stack.pop()
                    stack.pop()
                    stack.pop()
                    stack.append(val)
                    metrics.tally_push(len(val))

                # --- Byte string operations ---
                elif op == OP_CAT:
                    if len(stack) < 2:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    b = stack[-1]
                    a = stack[-2]
                    if len(a) + len(b) > MAX_SCRIPT_ELEMENT_SIZE:
                        raise ScriptError("PUSH_SIZE")
                    res = a + b
                    stack.pop()
                    stack[-1] = res
                    metrics.tally_push(len(res))

                elif op == OP_SPLIT:
                    if len(stack) < 2:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    data = stack[-2]
                    pos = decode_script_num(stack[-1], req_minimal, MAX_INT64_BYTES)
                    if pos < 0 or pos > len(data):
                        raise ScriptError("INVALID_SPLIT_RANGE")
                    n1 = data[:pos]
                    n2 = data[pos:]
                    stack[-2] = n1
                    stack[-1] = n2
                    metrics.tally_push(len(n1) + len(n2))

                elif op == OP_REVERSEBYTES:
                    if len(stack) < 1:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    res = stack[-1][::-1]
                    stack[-1] = res
                    metrics.tally_push(len(res))

                elif op == OP_NUM2BIN:
                    if len(stack) < 2:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    size_raw = decode_script_num(stack[-1], req_minimal, MAX_INT64_BYTES)
                    if size_raw < 0 or size_raw > MAX_SCRIPT_ELEMENT_SIZE:
                        raise ScriptError("PUSH_SIZE")
                    stack.pop()
                    res = num2bin_concrete(stack[-1], size_raw, MAX_SCRIPT_ELEMENT_SIZE)
                    stack[-1] = res
                    metrics.tally_push(len(res))

                elif op == OP_BIN2NUM:
                    if len(stack) < 1:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    res = minimally_encode(stack[-1])
                    stack[-1] = res
                    metrics.tally_push(len(res))
                    if not is_minimally_encoded(res, MAX_BIGINT_BYTES):
                        raise ScriptError("INVALID_NUMBER_RANGE_BIG_INT")

                elif op in (OP_LSHIFTBIN, OP_RSHIFTBIN):
                    if len(stack) < 2:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    nbits_raw = decode_script_num(stack[-1], req_minimal, MAX_BIGINT_BYTES)
                    nbits_i32 = clamp_int32(nbits_raw)
                    if nbits_i32 < 0:
                        raise ScriptError("INVALID_BIT_SHIFT")
                    data = stack[-2]
                    stack.pop()
                    stack.pop()
                    res = bit_shift_blob(data, nbits_i32, right=(op == OP_RSHIFTBIN))
                    if len(res) > MAX_SCRIPT_ELEMENT_SIZE:
                        raise ScriptError("PUSH_SIZE")
                    stack.append(res)
                    metrics.tally_push(len(res))

                # --- Crypto hashes ---
                elif op in (OP_RIPEMD160, OP_SHA1, OP_SHA256, OP_HASH160, OP_HASH256):
                    if len(stack) < 1:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    vch = stack[-1]
                    is_two = op in (OP_HASH160, OP_HASH256)
                    if op == OP_RIPEMD160:
                        digest = ripemd160(vch)
                    elif op == OP_SHA1:
                        digest = sha1(vch)
                    elif op == OP_SHA256:
                        digest = sha256(vch)
                    elif op == OP_HASH160:
                        digest = hash160(vch)
                    else:
                        digest = hash256(vch)
                    metrics.tally_hash(len(vch), is_two)
                    stack[-1] = digest
                    metrics.tally_push(len(digest))

                elif op == OP_CODESEPARATOR:
                    frame.pbegincodehash = frame.pc

                elif op in (OP_CHECKSIG, OP_CHECKSIGVERIFY):
                    if len(stack) < 2:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    if sig_checker is None:
                        raise UnsupportedOpcodeError(OP_NAMES[op], "no SigChecker supplied")
                    vch_sig = stack[-2]
                    vch_pk = stack[-1]
                    script_code = cur_script[frame.pbegincodehash :]
                    f_ok = False
                    if len(vch_sig) > 0:
                        f_ok, bytes_hashed = sig_checker.check_sig(vch_sig, vch_pk, script_code, tx_ctx)
                        metrics.tally_sigcheck(1)
                        if bytes_hashed:
                            metrics.tally_hash(bytes_hashed, True)
                        if not f_ok and nullfail:
                            raise ScriptError("SIG_NULLFAIL")
                    stack.pop()
                    stack.pop()
                    item = b"\x01" if f_ok else b""
                    stack.append(item)
                    metrics.tally_push(len(item))
                    if op == OP_CHECKSIGVERIFY:
                        if f_ok:
                            stack.pop()
                        else:
                            raise ScriptError("CHECKSIGVERIFY")

                elif op in (OP_CHECKDATASIG, OP_CHECKDATASIGVERIFY):
                    if len(stack) < 3:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    if sig_checker is None:
                        raise UnsupportedOpcodeError(OP_NAMES[op], "no SigChecker supplied")
                    vch_sig = stack[-3]
                    vch_msg = stack[-2]
                    vch_pk = stack[-1]
                    f_ok = False
                    if len(vch_sig) > 0:
                        f_ok = sig_checker.check_datasig(vch_sig, vch_msg, vch_pk)
                        metrics.tally_sigcheck(1)
                        metrics.tally_hash(len(vch_msg), False)
                        if not f_ok and nullfail:
                            raise ScriptError("SIG_NULLFAIL")
                    stack.pop()
                    stack.pop()
                    stack.pop()
                    item = b"\x01" if f_ok else b""
                    stack.append(item)
                    metrics.tally_push(len(item))
                    if op == OP_CHECKDATASIGVERIFY:
                        if f_ok:
                            stack.pop()
                        else:
                            raise ScriptError("CHECKDATASIGVERIFY")

                elif op in (OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY):
                    raise UnsupportedOpcodeError(OP_NAMES[op], "multisig out of scope")

                # --- Native Introspection (Nullary) ---
                elif op in (
                    OP_INPUTINDEX, OP_ACTIVEBYTECODE, OP_TXVERSION,
                    OP_TXINPUTCOUNT, OP_TXOUTPUTCOUNT, OP_TXLOCKTIME,
                ):
                    if tx_ctx is None:
                        raise ScriptError("CONTEXT_NOT_PRESENT")
                    if op == OP_INPUTINDEX:
                        val = encode_script_num(tx_ctx.input_index)
                    elif op == OP_ACTIVEBYTECODE:
                        val = cur_script[frame.pbegincodehash :]
                        if len(val) > MAX_SCRIPT_ELEMENT_SIZE:
                            raise ScriptError("PUSH_SIZE")
                    elif op == OP_TXVERSION:
                        # BCHN nVersion is int32_t
                        v = tx_ctx.version
                        if v >= 0x80000000:
                            v -= 0x100000000
                        val = encode_script_num(v)
                    elif op == OP_TXINPUTCOUNT:
                        val = encode_script_num(len(tx_ctx.inputs))
                    elif op == OP_TXOUTPUTCOUNT:
                        val = encode_script_num(len(tx_ctx.outputs))
                    else:  # OP_TXLOCKTIME (uint32_t)
                        val = encode_script_num(tx_ctx.locktime & 0xFFFFFFFF)
                    stack.append(val)
                    metrics.tally_push(len(val))

                # --- Native Introspection (Unary) ---
                elif op in (
                    OP_UTXOVALUE, OP_UTXOBYTECODE, OP_OUTPOINTTXHASH, OP_OUTPOINTINDEX,
                    OP_INPUTBYTECODE, OP_INPUTSEQUENCENUMBER, OP_OUTPUTVALUE, OP_OUTPUTBYTECODE,
                    OP_UTXOTOKENCATEGORY, OP_UTXOTOKENCOMMITMENT, OP_UTXOTOKENAMOUNT,
                    OP_OUTPUTTOKENCATEGORY, OP_OUTPUTTOKENCOMMITMENT, OP_OUTPUTTOKENAMOUNT,
                ):
                    if op >= OP_UTXOTOKENCATEGORY and not native_tokens:
                        raise ScriptError("BAD_OPCODE")
                    if tx_ctx is None:
                        raise ScriptError("CONTEXT_NOT_PRESENT")
                    if len(stack) < 1:
                        raise ScriptError("INVALID_STACK_OPERATION")
                    idx = decode_script_num(stack.pop(), req_minimal, MAX_INT64_BYTES)

                    is_in_op = op in (
                        OP_UTXOVALUE, OP_UTXOBYTECODE, OP_OUTPOINTTXHASH, OP_OUTPOINTINDEX,
                        OP_INPUTBYTECODE, OP_INPUTSEQUENCENUMBER,
                        OP_UTXOTOKENCATEGORY, OP_UTXOTOKENCOMMITMENT, OP_UTXOTOKENAMOUNT,
                    )
                    if is_in_op:
                        if idx < 0 or idx >= len(tx_ctx.inputs):
                            raise ScriptError("INVALID_TX_INPUT_INDEX")
                    else:
                        if idx < 0 or idx >= len(tx_ctx.outputs):
                            raise ScriptError("INVALID_TX_OUTPUT_INDEX")

                    if op == OP_UTXOVALUE:
                        val = encode_script_num(tx_ctx.utxos[idx].value)
                    elif op == OP_UTXOBYTECODE:
                        val = tx_ctx.utxos[idx].script_pub_key
                        if len(val) > MAX_SCRIPT_ELEMENT_SIZE:
                            raise ScriptError("PUSH_SIZE")
                    elif op == OP_OUTPOINTTXHASH:
                        val = tx_ctx.inputs[idx].prev_txid
                    elif op == OP_OUTPOINTINDEX:
                        val = encode_script_num(tx_ctx.inputs[idx].prev_vout & 0xFFFFFFFF)
                    elif op == OP_INPUTBYTECODE:
                        val = tx_ctx.inputs[idx].script_sig
                        if len(val) > MAX_SCRIPT_ELEMENT_SIZE:
                            raise ScriptError("PUSH_SIZE")
                    elif op == OP_INPUTSEQUENCENUMBER:
                        val = encode_script_num(tx_ctx.inputs[idx].sequence & 0xFFFFFFFF)
                    elif op == OP_OUTPUTVALUE:
                        val = encode_script_num(tx_ctx.outputs[idx].value)
                    elif op == OP_OUTPUTBYTECODE:
                        val = tx_ctx.outputs[idx].script_pub_key
                        if len(val) > MAX_SCRIPT_ELEMENT_SIZE:
                            raise ScriptError("PUSH_SIZE")
                    elif op in (OP_UTXOTOKENCATEGORY, OP_OUTPUTTOKENCATEGORY):
                        tok = (tx_ctx.utxos[idx] if op == OP_UTXOTOKENCATEGORY else tx_ctx.outputs[idx]).token
                        if tok is None:
                            val = b""
                        elif tok.has_nft and tok.capability in (1, 2):
                            val = tok.category + bytes([tok.capability])
                        else:
                            val = tok.category
                    elif op in (OP_UTXOTOKENCOMMITMENT, OP_OUTPUTTOKENCOMMITMENT):
                        tok = (tx_ctx.utxos[idx] if op == OP_UTXOTOKENCOMMITMENT else tx_ctx.outputs[idx]).token
                        if tok is None or not tok.has_nft:
                            val = b""
                        else:
                            val = tok.commitment
                            if len(val) > MAX_SCRIPT_ELEMENT_SIZE:
                                raise ScriptError("PUSH_SIZE")
                    else:  # OP_UTXOTOKENAMOUNT / OP_OUTPUTTOKENAMOUNT
                        tok = (tx_ctx.utxos[idx] if op == OP_UTXOTOKENAMOUNT else tx_ctx.outputs[idx]).token
                        val = b"" if tok is None else encode_script_num(tok.amount)

                    stack.append(val)
                    metrics.tally_push(len(val))

                else:
                    raise ScriptError("BAD_OPCODE", f"opcode 0x{op:02x}")

            # --- Post-op consensus limit checks ---
            if len(stack) + len(altstack) + len(fn_table) > MAX_STACK_SIZE:
                raise ScriptError("STACK_SIZE")

            if may2025:
                metrics.check_limits()

            if may2026:
                if eval_depth() > MAX_CONTROL_STACK_DEPTH:
                    raise ScriptError("CONTROL_STACK_DEPTH")
            elif may2025:
                if len(frame.vf_exec) > MAX_CONTROL_STACK_DEPTH:
                    raise ScriptError("CONDITIONAL_STACK_DEPTH")

        if pushed_frame:
            continue

        if frame.vf_exec:
            raise ScriptError("UNBALANCED_CONDITIONAL")
        if frame.control_stack:
            raise ScriptError("UNBALANCED_CONTROL_FLOW")
        frames.pop()

    if fn_table_out is not None:
        fn_table_out.clear()
        fn_table_out.update(fn_table)
    return metrics


def verify_script(
    script_sig: bytes,
    script_pub_key: bytes,
    flags: int = BCH_2026_STANDARD_FLAGS,
    tx_ctx: Optional[TxContext] = None,
    sig_checker: Optional[SigChecker] = None,
) -> Tuple[bool, str, ScriptMetrics]:
    """
    Full CashVM `BCH_2026_05` `VerifyScript` (P2S, P2SH20, and P2SH32).
    Returns `(ok, error_code, metrics)`. Raises `UnsupportedOpcodeError` if an
    unimplemented crypto/multisig opcode is executed.
    """
    metrics = ScriptMetrics()
    if flags & FLAG_MAY2025:
        metrics.set_limits(bool(flags & FLAG_VM_LIMITS_STANDARD), len(script_sig))

    try:
        sig_push_only = False
        if flags & FLAG_SIGPUSHONLY:
            sig_push_only = is_push_only(script_sig)
            if not sig_push_only:
                raise ScriptError("SIG_PUSHONLY")

        stack: List[bytes] = []
        eval_script(stack, script_sig, flags, tx_ctx, metrics, sig_checker)

        p2sh20 = bool(flags & FLAG_P2SH) and is_p2sh20(script_pub_key)
        p2sh32 = bool(flags & FLAG_P2SH) and bool(flags & FLAG_P2SH_32) and is_p2sh32(script_pub_key)
        is_p2sh = p2sh20 or p2sh32

        stack_copy = list(stack) if is_p2sh else []

        eval_script(stack, script_pub_key, flags, tx_ctx, metrics, sig_checker)
        if not stack or not cast_to_bool(stack[-1]):
            raise ScriptError("EVAL_FALSE")

        if is_p2sh:
            if not sig_push_only and not is_push_only(script_sig):
                raise ScriptError("SIG_PUSHONLY")
            stack = stack_copy
            redeem_script = stack.pop()
            eval_script(stack, redeem_script, flags, tx_ctx, metrics, sig_checker)
            if not stack or not cast_to_bool(stack[-1]):
                raise ScriptError("EVAL_FALSE")

        if (flags & FLAG_CLEANSTACK) and len(stack) != 1:
            raise ScriptError("CLEANSTACK")

        return True, "OK", metrics
    except ScriptError as e:
        return False, e.code, metrics


# =============================================================================
# Part B: Z3 Symbolic Semantics for CashVM `BCH_2026_05`
# =============================================================================


class SymCryptoOracle:
    """
    Z3 uninterpreted-function oracle for cryptographic primitives.
    Hash functions are length-indexed (`SHA256_<nbytes>`, `HASH256_<nbytes>`)
    so every call lives in pure `QF_UFBV` (no Array/Seq theory overhead!).
    """

    def __init__(self) -> None:
        self._sha256_fns: Dict[int, z3.FuncDeclRef] = {}
        self._hash256_fns: Dict[int, z3.FuncDeclRef] = {}
        self._hash160_fns: Dict[int, z3.FuncDeclRef] = {}
        # CHECKSIG(sig65, pk33, active_script_hash32) -> Bool
        self.checksig_fn = z3.Function(
            "CHECKSIG", z3.BitVecSort(65 * 8), z3.BitVecSort(33 * 8), z3.BitVecSort(256), z3.BoolSort()
        )
        # CHECKDATASIG(sig64, msg32, pk33) -> Bool
        self.checkdatasig_fn = z3.Function(
            "CHECKDATASIG", z3.BitVecSort(64 * 8), z3.BitVecSort(32 * 8), z3.BitVecSort(33 * 8), z3.BoolSort()
        )
        # Compositional uninterpreted specs for modular proofs (e.g., WOTS / Merkle subroutines)
        self.custom_fns: Dict[str, z3.FuncDeclRef] = {}
        self._checksig_extra: Dict[Tuple[int, int], z3.FuncDeclRef] = {}
        self._checkdatasig_extra: Dict[Tuple[int, int, int], z3.FuncDeclRef] = {}

    def checksig(
        self, sig_bv: Optional[z3.BitVecRef], sig_len: int, pk_bv: Optional[z3.BitVecRef], pk_len: int, sighash: z3.BitVecRef
    ) -> z3.BoolRef:
        if sig_len == 65 and pk_len == 33:
            assert sig_bv is not None and pk_bv is not None
            return self.checksig_fn(sig_bv, pk_bv, sighash)
        key = (sig_len, pk_len)
        fn = self._checksig_extra.get(key)
        if fn is None:
            fn = z3.Function(
                f"CHECKSIG_{sig_len}_{pk_len}",
                z3.BitVecSort(max(1, sig_len * 8)),
                z3.BitVecSort(max(1, pk_len * 8)),
                z3.BitVecSort(256),
                z3.BoolSort(),
            )
            self._checksig_extra[key] = fn
        return fn(
            z3.BitVecVal(0, 1) if sig_len == 0 else sig_bv,
            z3.BitVecVal(0, 1) if pk_len == 0 else pk_bv,
            sighash,
        )

    def checkdatasig(
        self,
        sig_bv: Optional[z3.BitVecRef],
        sig_len: int,
        msg_bv: Optional[z3.BitVecRef],
        msg_len: int,
        pk_bv: Optional[z3.BitVecRef],
        pk_len: int,
    ) -> z3.BoolRef:
        if sig_len == 64 and msg_len == 32 and pk_len == 33:
            assert sig_bv is not None and msg_bv is not None and pk_bv is not None
            return self.checkdatasig_fn(sig_bv, msg_bv, pk_bv)
        key = (sig_len, msg_len, pk_len)
        fn = self._checkdatasig_extra.get(key)
        if fn is None:
            fn = z3.Function(
                f"CHECKDATASIG_{sig_len}_{msg_len}_{pk_len}",
                z3.BitVecSort(max(1, sig_len * 8)),
                z3.BitVecSort(max(1, msg_len * 8)),
                z3.BitVecSort(max(1, pk_len * 8)),
                z3.BoolSort(),
            )
            self._checkdatasig_extra[key] = fn
        return fn(
            z3.BitVecVal(0, 1) if sig_len == 0 else sig_bv,
            z3.BitVecVal(0, 1) if msg_len == 0 else msg_bv,
            z3.BitVecVal(0, 1) if pk_len == 0 else pk_bv,
        )

    def sha256(self, bv: z3.BitVecRef, nbytes: int) -> z3.BitVecRef:
        fn = self._sha256_fns.get(nbytes)
        if fn is None:
            if nbytes == 0:
                fn = z3.Function("SHA256_0", z3.BitVecSort(1), z3.BitVecSort(256))
            else:
                fn = z3.Function(f"SHA256_{nbytes}", z3.BitVecSort(nbytes * 8), z3.BitVecSort(256))
            self._sha256_fns[nbytes] = fn
        return fn(z3.BitVecVal(0, 1) if nbytes == 0 else bv)

    def hash256(self, bv: z3.BitVecRef, nbytes: int) -> z3.BitVecRef:
        fn = self._hash256_fns.get(nbytes)
        if fn is None:
            if nbytes == 0:
                fn = z3.Function("HASH256_0", z3.BitVecSort(1), z3.BitVecSort(256))
            else:
                fn = z3.Function(f"HASH256_{nbytes}", z3.BitVecSort(nbytes * 8), z3.BitVecSort(256))
            self._hash256_fns[nbytes] = fn
        return fn(z3.BitVecVal(0, 1) if nbytes == 0 else bv)

    def hash160(self, bv: z3.BitVecRef, nbytes: int) -> z3.BitVecRef:
        fn = self._hash160_fns.get(nbytes)
        if fn is None:
            if nbytes == 0:
                fn = z3.Function("HASH160_0", z3.BitVecSort(1), z3.BitVecSort(160))
            else:
                fn = z3.Function(f"HASH160_{nbytes}", z3.BitVecSort(nbytes * 8), z3.BitVecSort(160))
            self._hash160_fns[nbytes] = fn
        return fn(z3.BitVecVal(0, 1) if nbytes == 0 else bv)


# Default signed integer BitVec width for symbolic ScriptNum arithmetic (256 bits safely covers
# 168-bit FORS md_int, 144-bit WOTS msg||csum, 54-bit idx_tree, etc. without wraparound).
SYM_NUM_BITS = 256


@dataclass(frozen=True)
class SymVal:
    """
    A symbolic CashVM stack value.

    Two dual representations are carried cleanly:
    - `kind == "bytes"`: fixed-length byte string (`nbytes >= 0`, `bv` is `BitVec(8 * nbytes)`
      in big-endian byte order, or `None` when `nbytes == 0`; `concrete_bytes` if constant).
    - `kind == "num"`: minimal ScriptNum integer (`num` is signed `BitVec(SYM_NUM_BITS)`;
      `concrete_int` if constant; `min_val`/`max_val` optional sound range tracking).
    """

    kind: str  # "bytes" or "num"
    nbytes: Optional[int] = None
    bv: Optional[z3.BitVecRef] = None
    concrete_bytes: Optional[bytes] = None
    num: Optional[z3.BitVecRef] = None
    concrete_int: Optional[int] = None

    @staticmethod
    def const_bytes(b: bytes) -> "SymVal":
        if len(b) == 0:
            return SymVal(kind="bytes", nbytes=0, bv=None, concrete_bytes=b"")
        return SymVal(
            kind="bytes",
            nbytes=len(b),
            bv=z3.BitVecVal(int.from_bytes(b, "big"), len(b) * 8),
            concrete_bytes=b,
        )

    @staticmethod
    def sym_bytes(name: str, nbytes: int) -> "SymVal":
        if nbytes == 0:
            return SymVal.const_bytes(b"")
        return SymVal(kind="bytes", nbytes=nbytes, bv=z3.BitVec(name, nbytes * 8))

    @staticmethod
    def from_bv_bytes(bv: z3.BitVecRef, nbytes: int) -> "SymVal":
        if nbytes == 0:
            return SymVal.const_bytes(b"")
        assert bv.size() == nbytes * 8, f"Expected {nbytes * 8} bits, got {bv.size()}"
        return SymVal(kind="bytes", nbytes=nbytes, bv=bv)

    @staticmethod
    def const_num(val: int) -> "SymVal":
        return SymVal(
            kind="num",
            num=z3.BitVecVal(val, SYM_NUM_BITS),
            concrete_int=val,
        )

    @staticmethod
    def from_bv_num(num: z3.BitVecRef) -> "SymVal":
        if num.size() < SYM_NUM_BITS:
            num = z3.SignExt(SYM_NUM_BITS - num.size(), num)
        elif num.size() > SYM_NUM_BITS:
            num = z3.Extract(SYM_NUM_BITS - 1, 0, num)
        return SymVal(kind="num", num=num)

    @staticmethod
    def from_unsigned_bv_num(u: z3.BitVecRef) -> "SymVal":
        assert u.size() < SYM_NUM_BITS
        return SymVal(kind="num", num=z3.ZeroExt(SYM_NUM_BITS - u.size(), u))

    def is_concrete_bytes(self) -> bool:
        return self.kind == "bytes" and self.concrete_bytes is not None

    def is_concrete_num(self) -> bool:
        return self.concrete_num_or_none() is not None

    def concrete_num_or_none(self) -> Optional[int]:
        if self.concrete_int is not None:
            return self.concrete_int
        if self.concrete_bytes is not None and is_minimally_encoded(self.concrete_bytes, MAX_BIGINT_BYTES):
            return decode_script_num(self.concrete_bytes, require_minimal=True, max_len=MAX_BIGINT_BYTES)
        return None

    def concrete_bytes_or_none(self) -> Optional[bytes]:
        if self.concrete_bytes is not None:
            return self.concrete_bytes
        if self.concrete_int is not None:
            return encode_script_num(self.concrete_int)
        return None

    def as_bytes(self) -> Tuple[Optional[z3.BitVecRef], int]:
        """Return `(bv_or_None, nbytes)` for a fixed-length byte value (or concrete num)."""
        if self.kind == "bytes":
            assert self.nbytes is not None
            return self.bv, self.nbytes
        if self.concrete_int is not None:
            b = encode_script_num(self.concrete_int)
            return SymVal.const_bytes(b).bv, len(b)
        raise TypeError("Symbolic num has variable byte length; convert with OP_NUM2BIN first")

    def as_num(self) -> Tuple[z3.BitVecRef, z3.BoolRef]:
        """
        Interpret stack item as a minimal BCH ScriptNum.
        Returns `(signed_bv_256, abort_cond)` where `abort_cond` holds iff the byte
        representation violates BCH minimal ScriptNum encoding.
        """
        if self.kind == "num":
            assert self.num is not None
            return self.num, z3.BoolVal(False)
        assert self.nbytes is not None
        if self.concrete_bytes is not None:
            if not is_minimally_encoded(self.concrete_bytes, MAX_BIGINT_BYTES):
                return z3.BitVecVal(0, SYM_NUM_BITS), z3.BoolVal(True)
            v = decode_script_num(self.concrete_bytes, require_minimal=True, max_len=MAX_BIGINT_BYTES)
            return z3.BitVecVal(v, SYM_NUM_BITS), z3.BoolVal(False)
        return sym_decode_script_num(self.bv, self.nbytes, require_minimal=True)


def sym_get_byte(bv: z3.BitVecRef, nbytes: int, idx: int) -> z3.BitVecRef:
    """Extract byte `idx` (0 = leftmost/first byte in stream) as an 8-bit BitVec."""
    assert 0 <= idx < nbytes
    hi = (nbytes - idx) * 8 - 1
    lo = hi - 7
    return z3.Extract(hi, lo, bv)


def sym_reverse_bytes(bv: Optional[z3.BitVecRef], nbytes: int) -> Optional[z3.BitVecRef]:
    """Exact symbolic `OP_REVERSEBYTES`."""
    if nbytes == 0 or bv is None:
        return None
    if nbytes == 1:
        return bv
    parts = [sym_get_byte(bv, nbytes, nbytes - 1 - i) for i in range(nbytes)]
    return z3.Concat(*parts)


def sym_decode_script_num(
    bv: Optional[z3.BitVecRef],
    nbytes: int,
    require_minimal: bool = True,
) -> Tuple[z3.BitVecRef, z3.BoolRef]:
    """
    Exact bit-level Z3 semantics of BCH signed-magnitude little-endian ScriptNum decoding.
    Works for BOTH `OP_BIN2NUM` (`require_minimal=False`, arbitrary padding allowed) and
    numeric opcodes (`require_minimal=True`, enforces `IsMinimallyEncoded`).

    Returns `(signed_bv_256, abort_cond)`.
    """
    if nbytes == 0 or bv is None:
        return z3.BitVecVal(0, SYM_NUM_BITS), z3.BoolVal(False)

    assert nbytes * 8 < SYM_NUM_BITS, f"nbytes={nbytes} exceeds symbolic width {SYM_NUM_BITS}"

    # Little-endian bytes: byte 0 is LSB, byte nbytes-1 is MSB (with sign bit at bit 7)
    last_byte = sym_get_byte(bv, nbytes, nbytes - 1)
    sign_bit = z3.Extract(7, 7, last_byte) == z3.BitVecVal(1, 1)
    top_mag = last_byte & z3.BitVecVal(0x7F, 8)

    if nbytes == 1:
        mag_bv = z3.ZeroExt(SYM_NUM_BITS - 8, top_mag)
    else:
        # Assemble magnitude in big-endian bit order: top_mag || byte[n-2] || ... || byte[0]
        mag_bytes = [top_mag] + [sym_get_byte(bv, nbytes, i) for i in range(nbytes - 2, -1, -1)]
        mag_raw = z3.Concat(*mag_bytes)
        mag_bv = z3.ZeroExt(SYM_NUM_BITS - nbytes * 8, mag_raw)

    # Signed value: if mag == 0 -> 0; else -mag if sign_bit else mag
    signed_val = z3.If(sign_bit, -mag_bv, mag_bv)

    if not require_minimal:
        abort = z3.BoolVal(False)
    else:
        # Exact IsMinimallyEncoded: fails iff (last & 0x7f) == 0 and (nbytes <= 1 or (byte[n-2] & 0x80) == 0)
        top_is_zero = (last_byte & z3.BitVecVal(0x7F, 8)) == z3.BitVecVal(0, 8)
        if nbytes == 1:
            abort = top_is_zero
        else:
            prev_byte = sym_get_byte(bv, nbytes, nbytes - 2)
            prev_msb_clear = (prev_byte & z3.BitVecVal(0x80, 8)) == z3.BitVecVal(0, 8)
            abort = z3.And(top_is_zero, prev_msb_clear)

    return signed_val, abort


def sym_num2bin(num: z3.BitVecRef, size: int) -> Tuple[Optional[z3.BitVecRef], z3.BoolRef]:
    """
    Exact bit-level Z3 semantics of `OP_NUM2BIN(num, size)` for a concrete target byte size.

    Returns `(bv_bytes_or_None, abort_cond)` where:
    - `abort_cond` holds iff `num` does NOT fit in `size` signed-magnitude bytes
      (i.e. `num != 0` when `size == 0`, or `abs(num) >= 2^(8*size - 1)` when `size > 0`).
    - `bv_bytes` is the exact little-endian signed-magnitude byte string of length `size`
      (big-endian packed into `BitVec(8*size)` with byte 0 at the top).
    """
    assert size >= 0
    if size == 0:
        return None, num != z3.BitVecVal(0, SYM_NUM_BITS)

    zero = z3.BitVecVal(0, SYM_NUM_BITS)
    is_neg = num < zero
    mag = z3.If(is_neg, -num, num)

    max_mag = (1 << (8 * size - 1)) - 1
    if 8 * size - 1 >= SYM_NUM_BITS - 1:
        abort = z3.BoolVal(False)
    else:
        abort = z3.UGT(mag, z3.BitVecVal(max_mag, SYM_NUM_BITS))

    # Extract `size` little-endian magnitude bytes; place sign bit in MSB of final byte (index size-1)
    # Note: for num == 0, is_neg is False, so all bytes including sign bit are 0x00 (matching BCHN).
    le_bytes = []
    for i in range(size):
        b = z3.Extract(8 * i + 7, 8 * i, mag)
        if i == size - 1:
            b = z3.If(is_neg, b | z3.BitVecVal(0x80, 8), b & z3.BitVecVal(0x7F, 8))
        le_bytes.append(b)
    if size == 1:
        return le_bytes[0], abort
    return z3.Concat(*le_bytes), abort


def sym_cast_to_bool(val: SymVal) -> z3.BoolRef:
    """Exact symbolic `CastToBool`."""
    if val.kind == "num":
        assert val.num is not None
        return val.num != z3.BitVecVal(0, SYM_NUM_BITS)
    assert val.nbytes is not None
    if val.nbytes == 0 or val.bv is None:
        return z3.BoolVal(False)
    if val.concrete_bytes is not None:
        return z3.BoolVal(cast_to_bool(val.concrete_bytes))
    last = sym_get_byte(val.bv, val.nbytes, val.nbytes - 1)
    last_nonzero = z3.And(last != z3.BitVecVal(0x00, 8), last != z3.BitVecVal(0x80, 8))
    if val.nbytes == 1:
        return last_nonzero
    prefix = z3.Extract(val.nbytes * 8 - 1, 8, val.bv)
    return z3.Or(last_nonzero, prefix != z3.BitVecVal(0, (val.nbytes - 1) * 8))


def sym_ite_val(cond: z3.BoolRef, a: SymVal, b: SymVal) -> SymVal:
    """Merge two `SymVal`s across a symbolic `OP_IF`/`OP_ELSE` branch."""
    if a.kind == "bytes" and b.kind == "bytes":
        assert a.nbytes == b.nbytes, f"Symbolic branch byte-length mismatch: {a.nbytes} vs {b.nbytes}"
        if a.nbytes == 0:
            return SymVal.const_bytes(b"")
        assert a.bv is not None and b.bv is not None
        return SymVal.from_bv_bytes(z3.If(cond, a.bv, b.bv), a.nbytes)
    if a.kind == "num" and b.kind == "num":
        assert a.num is not None and b.num is not None
        return SymVal.from_bv_num(z3.If(cond, a.num, b.num))
    # Fallback: promote concrete num to bytes if the other side is bytes of matching length
    if a.kind == "bytes" and b.is_concrete_num():
        bb = encode_script_num(b.concrete_int)  # type: ignore[arg-type]
        if len(bb) == a.nbytes:
            return sym_ite_val(cond, a, SymVal.const_bytes(bb))
    if b.kind == "bytes" and a.is_concrete_num():
        ab = encode_script_num(a.concrete_int)  # type: ignore[arg-type]
        if len(ab) == b.nbytes:
            return sym_ite_val(cond, SymVal.const_bytes(ab), b)
    raise TypeError(f"Cannot merge incompatible SymVals: {a.kind}({a.nbytes}) vs {b.kind}({b.nbytes})")


@dataclass
class SymState:
    stack: List[SymVal]
    altstack: List[SymVal] = field(default_factory=list)
    fn_table: Dict[bytes, bytes] = field(default_factory=dict)
    guards: List[Tuple[str, z3.BoolRef]] = field(default_factory=list)
    aborts: List[Tuple[str, z3.BoolRef]] = field(default_factory=list)

    def clone(self) -> "SymState":
        return SymState(
            stack=list(self.stack),
            altstack=list(self.altstack),
            fn_table=dict(self.fn_table),
            guards=list(self.guards),
            aborts=list(self.aborts),
        )


# Type for compositional function-invoke hooks:
# (fn_id_bytes, state, oracle) -> None (mutates state in place)
SymInvokeHook = Callable[[bytes, SymState, SymCryptoOracle], None]
# Type for symbolic dynamic-ID invoke hook (e.g. WOTS+ 0x5051||d dispatch):
# (sym_fn_id_val, state, oracle) -> None
SymDynInvokeHook = Callable[[SymVal, SymState, SymCryptoOracle], None]


class SymbolicCashVM:
    """
    Auditable Z3 Symbolic CashVM `BCH_2026_05` Executor.

    Executes real disassembled CashVM bytecode against symbolic `SymVal` stacks,
    recording:
    - `state.guards`: all explicit `VERIFY` / `EQUALVERIFY` / `NUMEQUALVERIFY` /
      `CHECKSIGVERIFY` / `CHECKDATASIGVERIFY` predicates that MUST hold for the
      script to succeed.
    - `state.aborts`: every implicit VM abort condition (non-minimal ScriptNum,
      `OP_NUM2BIN` overflow, negative shift, etc.) so proofs can verify `UNSAT(Or(aborts))`.
    - Structured symbolic `OP_IF`/`OP_ELSE`/`OP_ENDIF` branch merging via `z3.If`.
    - Concrete-bounded `OP_BEGIN`/`OP_UNTIL` loop unrolling.
    - `OP_DEFINE`/`OP_INVOKE` (both direct bytecode execution and compositional lemma hooks).
    """

    def __init__(
        self,
        oracle: Optional[SymCryptoOracle] = None,
        active_bytecode: Optional[SymVal] = None,
        utxo_bytecode: Optional[SymVal] = None,
        input_index: int = 0,
        invoke_hooks: Optional[Dict[bytes, SymInvokeHook]] = None,
        dyn_invoke_hook: Optional[SymDynInvokeHook] = None,
        max_steps: int = 20_000,
        fail_fast_false_guard: bool = False,
    ) -> None:
        self.oracle = oracle or SymCryptoOracle()
        self.active_bytecode = active_bytecode
        self.utxo_bytecode = utxo_bytecode
        self.input_index = input_index
        self.invoke_hooks = invoke_hooks or {}
        self.dyn_invoke_hook = dyn_invoke_hook
        self.max_steps = max_steps
        self.fail_fast_false_guard = fail_fast_false_guard
        self.steps = 0

    def run(self, script: bytes, state: SymState, path_cond: z3.BoolRef = z3.BoolVal(True)) -> SymState:
        instrs = disassemble(script)
        self._exec_range(instrs, 0, len(instrs), state, path_cond)
        return state

    def _find_matching_if_blocks(
        self, instrs: List[Instruction], if_idx: int
    ) -> Tuple[Optional[int], int]:
        """Find matching OP_ELSE (optional) and OP_ENDIF indices for `instrs[if_idx]`."""
        depth = 0
        else_idx: Optional[int] = None
        for j in range(if_idx + 1, len(instrs)):
            op = instrs[j].opcode
            if op in (OP_IF, OP_NOTIF):
                depth += 1
            elif op == OP_ELSE and depth == 0:
                else_idx = j
            elif op == OP_ENDIF:
                if depth == 0:
                    return else_idx, j
                depth -= 1
        raise ScriptError("UNBALANCED_CONDITIONAL")

    def _find_matching_until(self, instrs: List[Instruction], begin_idx: int) -> int:
        depth = 0
        for j in range(begin_idx + 1, len(instrs)):
            op = instrs[j].opcode
            if op == OP_BEGIN:
                depth += 1
            elif op == OP_UNTIL:
                if depth == 0:
                    return j
                depth -= 1
        raise ScriptError("UNBALANCED_CONTROL_FLOW")

    def _exec_range(
        self,
        instrs: List[Instruction],
        start: int,
        end: int,
        state: SymState,
        path_cond: z3.BoolRef,
    ) -> None:
        idx = start
        while idx < end:
            self.steps += 1
            if self.steps > self.max_steps:
                raise RuntimeError(f"SymbolicCashVM exceeded max_steps={self.max_steps}")
            ins = instrs[idx]
            op = ins.opcode

            # --- Push data ---
            if ins.push_data is not None:
                state.stack.append(SymVal.const_bytes(ins.push_data))
                idx += 1
                continue

            if op == OP_1NEGATE or (OP_1 <= op <= OP_16):
                state.stack.append(SymVal.const_num(op - (OP_1 - 1)))
                idx += 1
                continue

            # --- Structured OP_IF / OP_NOTIF ---
            if op in (OP_IF, OP_NOTIF):
                cond_val = state.stack.pop()
                else_idx, endif_idx = self._find_matching_if_blocks(instrs, idx)
                cond = sym_cast_to_bool(cond_val)
                if op == OP_NOTIF:
                    cond = z3.Not(cond)
                cond_s = z3.simplify(cond)
                if z3.is_true(cond_s):
                    t_end = else_idx if else_idx is not None else endif_idx
                    self._exec_range(instrs, idx + 1, t_end, state, path_cond)
                elif z3.is_false(cond_s):
                    if else_idx is not None:
                        self._exec_range(instrs, else_idx + 1, endif_idx, state, path_cond)
                else:
                    # Symbolic branch! Execute both sides and merge with z3.If.
                    t_state = state.clone()
                    f_state = state.clone()
                    t_end = else_idx if else_idx is not None else endif_idx
                    self._exec_range(instrs, idx + 1, t_end, t_state, z3.And(path_cond, cond))
                    if else_idx is not None:
                        self._exec_range(
                            instrs, else_idx + 1, endif_idx, f_state, z3.And(path_cond, z3.Not(cond))
                        )
                    assert len(t_state.stack) == len(f_state.stack), (
                        f"Symbolic IF stack depth mismatch: {len(t_state.stack)} vs {len(f_state.stack)}"
                    )
                    assert len(t_state.altstack) == len(f_state.altstack), "Symbolic IF altstack mismatch"
                    state.stack = [sym_ite_val(cond, a, b) for a, b in zip(t_state.stack, f_state.stack)]
                    state.altstack = [
                        sym_ite_val(cond, a, b) for a, b in zip(t_state.altstack, f_state.altstack)
                    ]
                    # Collect new guards / aborts gated by branch condition
                    n_g = len(state.guards)
                    for name, g in t_state.guards[n_g:]:
                        state.guards.append((name, z3.Implies(cond, g)))
                    for name, g in f_state.guards[n_g:]:
                        state.guards.append((name, z3.Implies(z3.Not(cond), g)))
                    n_a = len(state.aborts)
                    for name, a_c in t_state.aborts[n_a:]:
                        state.aborts.append((name, z3.And(cond, a_c)))
                    for name, a_c in f_state.aborts[n_a:]:
                        state.aborts.append((name, z3.And(z3.Not(cond), a_c)))
                idx = endif_idx + 1
                continue

            # --- Structured OP_BEGIN .. OP_UNTIL ---
            if op == OP_BEGIN:
                until_idx = self._find_matching_until(instrs, idx)
                while True:
                    self._exec_range(instrs, idx + 1, until_idx, state, path_cond)
                    done_val = state.stack.pop()
                    done_b = z3.simplify(sym_cast_to_bool(done_val))
                    if z3.is_true(done_b):
                        break
                    elif z3.is_false(done_b):
                        continue
                    else:
                        raise RuntimeError(f"Non-concrete OP_UNTIL loop condition: {done_b}")
                idx = until_idx + 1
                continue

            # --- Functions OP_DEFINE / OP_INVOKE ---
            if op == OP_DEFINE:
                fn_id_val = state.stack.pop()
                fn_code_val = state.stack.pop()
                cb_id = fn_id_val.concrete_bytes_or_none()
                cb_code = fn_code_val.concrete_bytes_or_none()
                if cb_id is not None and cb_code is not None:
                    fn_id_b = cb_id
                    fn_code_b = cb_code
                else:
                    fn_id_bv, fn_id_len = fn_id_val.as_bytes()
                    fn_code_bv, fn_code_len = fn_code_val.as_bytes()
                    # Extract concrete bytes from constant Z3 BitVecVal (e.g. dynamic WOTS table)
                    if fn_id_len == 0:
                        fn_id_b = b""
                    else:
                        s_id = z3.simplify(fn_id_bv)
                        assert z3.is_bv_value(s_id), f"Non-concrete OP_DEFINE id: {s_id}"
                        fn_id_b = s_id.as_long().to_bytes(fn_id_len, "big")
                    if fn_code_len == 0:
                        fn_code_b = b""
                    else:
                        s_code = z3.simplify(fn_code_bv)
                        assert z3.is_bv_value(s_code), f"Non-concrete OP_DEFINE body: {s_code}"
                        fn_code_b = s_code.as_long().to_bytes(fn_code_len, "big")
                if len(fn_id_b) > MAX_FUNCTION_IDENTIFIER_SIZE:
                    raise ScriptError("INVALID_FUNCTION_IDENTIFIER")
                if fn_id_b in state.fn_table:
                    raise ScriptError("FUNCTION_OVERWRITE_DISALLOWED", f"Duplicate OP_DEFINE {fn_id_b.hex()}")
                state.fn_table[fn_id_b] = fn_code_b
                idx += 1
                continue

            if op == OP_INVOKE:
                fn_id_val = state.stack.pop()
                cb_fid = fn_id_val.concrete_bytes_or_none()
                if cb_fid is not None:
                    fid = cb_fid
                    if fid in self.invoke_hooks:
                        self.invoke_hooks[fid](fid, state, self.oracle)
                    else:
                        if fid not in state.fn_table:
                            raise ScriptError("UNDEFINED_FUNCTION", f"Undefined function {fid.hex()}")
                        self.run(state.fn_table[fid], state, path_cond)
                else:
                    # Check if BitVec simplifies to a concrete value
                    bv, nbytes = fn_id_val.as_bytes()
                    s_bv = z3.simplify(bv) if bv is not None else None
                    if nbytes == 0 or (s_bv is not None and z3.is_bv_value(s_bv)):
                        fid = b"" if nbytes == 0 else s_bv.as_long().to_bytes(nbytes, "big")
                        if fid in self.invoke_hooks:
                            self.invoke_hooks[fid](fid, state, self.oracle)
                        else:
                            if fid not in state.fn_table:
                                raise ScriptError("UNDEFINED_FUNCTION", f"Undefined function {fid.hex()}")
                            self.run(state.fn_table[fid], state, path_cond)
                    else:
                        assert self.dyn_invoke_hook is not None, f"Symbolic OP_INVOKE without hook: {fn_id_val}"
                        self.dyn_invoke_hook(fn_id_val, state, self.oracle)
                idx += 1
                continue

            # --- Single-step opcodes ---
            self._step_op(op, state, path_cond)
            idx += 1

    def _record_abort(self, state: SymState, path_cond: z3.BoolRef, label: str, cond: z3.BoolRef) -> None:
        c = z3.simplify(z3.And(path_cond, cond))
        if not z3.is_false(c):
            state.aborts.append((label, c))

    def _record_guard(self, state: SymState, path_cond: z3.BoolRef, label: str, cond: z3.BoolRef) -> None:
        g = z3.Implies(path_cond, cond)
        state.guards.append((label, g))
        if self.fail_fast_false_guard and z3.is_false(z3.simplify(g)):
            raise ScriptError(label, "guard statically false")

    def _step_op(self, op: int, state: SymState, path_cond: z3.BoolRef) -> None:
        st = state.stack
        alt = state.altstack

        # Stack ops
        if op == OP_TOALTSTACK:
            alt.append(st.pop())
        elif op == OP_FROMALTSTACK:
            st.append(alt.pop())
        elif op == OP_2DROP:
            st.pop()
            st.pop()
        elif op == OP_2DUP:
            st.extend([st[-2], st[-1]])
        elif op == OP_3DUP:
            st.extend([st[-3], st[-2], st[-1]])
        elif op == OP_2OVER:
            st.extend([st[-4], st[-3]])
        elif op == OP_2SWAP:
            st[-4], st[-2] = st[-2], st[-4]
            st[-3], st[-1] = st[-1], st[-3]
        elif op == OP_IFDUP:
            cond_b = z3.simplify(sym_cast_to_bool(st[-1]))
            if z3.is_true(cond_b):
                st.append(st[-1])
            elif z3.is_false(cond_b):
                pass
            else:
                raise RuntimeError(f"Non-concrete OP_IFDUP condition changes stack depth: {cond_b}")
        elif op == OP_DROP:
            st.pop()
        elif op == OP_DUP:
            st.append(st[-1])
        elif op == OP_NIP:
            del st[-2]
        elif op == OP_OVER:
            st.append(st[-2])
        elif op in (OP_PICK, OP_ROLL):
            n_val = st.pop()
            n = n_val.concrete_num_or_none()
            assert n is not None, f"Symbolic index in {OP_NAMES[op]}"
            pos = len(st) - 1 - n
            item = st.pop(pos) if op == OP_ROLL else st[pos]
            st.append(item)
        elif op == OP_ROT:
            st[-3], st[-2], st[-1] = st[-2], st[-1], st[-3]
        elif op == OP_SWAP:
            st[-2], st[-1] = st[-1], st[-2]
        elif op == OP_TUCK:
            st.insert(len(st) - 2, st[-1])
        elif op == OP_SIZE:
            _, nb = st[-1].as_bytes()
            st.append(SymVal.const_num(nb))

        # Byte ops
        elif op == OP_CAT:
            b = st.pop()
            a = st.pop()
            cb_a = a.concrete_bytes_or_none()
            cb_b = b.concrete_bytes_or_none()
            if cb_a is not None and cb_b is not None:
                st.append(SymVal.const_bytes(cb_a + cb_b))
            else:
                a_bv, a_len = a.as_bytes()
                b_bv, b_len = b.as_bytes()
                if a_len == 0:
                    st.append(SymVal.from_bv_bytes(b_bv, b_len) if b_len > 0 else SymVal.const_bytes(b""))
                elif b_len == 0:
                    st.append(SymVal.from_bv_bytes(a_bv, a_len))
                else:
                    assert a_bv is not None and b_bv is not None
                    st.append(SymVal.from_bv_bytes(z3.Concat(a_bv, b_bv), a_len + b_len))

        elif op == OP_SPLIT:
            pos_val = st.pop()
            data_val = st.pop()
            pos = pos_val.concrete_num_or_none()
            assert pos is not None, "Symbolic OP_SPLIT position"
            bv, nb = data_val.as_bytes()
            if pos < 0 or pos > nb:
                self._record_abort(state, path_cond, f"OP_SPLIT({pos} out of {nb})", z3.BoolVal(True))
                raise ScriptError("INVALID_SPLIT_RANGE")
            cb_d = data_val.concrete_bytes_or_none()
            if cb_d is not None:
                st.append(SymVal.const_bytes(cb_d[:pos]))
                st.append(SymVal.const_bytes(cb_d[pos:]))
            else:
                left = (
                    SymVal.const_bytes(b"")
                    if pos == 0
                    else SymVal.from_bv_bytes(z3.Extract(nb * 8 - 1, (nb - pos) * 8, bv), pos)
                )
                right = (
                    SymVal.const_bytes(b"")
                    if pos == nb
                    else SymVal.from_bv_bytes(z3.Extract((nb - pos) * 8 - 1, 0, bv), nb - pos)
                )
                st.append(left)
                st.append(right)

        elif op == OP_REVERSEBYTES:
            v = st.pop()
            cb_v = v.concrete_bytes_or_none()
            if cb_v is not None:
                st.append(SymVal.const_bytes(cb_v[::-1]))
            else:
                bv, nb = v.as_bytes()
                rev = sym_reverse_bytes(bv, nb)
                st.append(SymVal.const_bytes(b"") if rev is None else SymVal.from_bv_bytes(rev, nb))

        elif op == OP_NUM2BIN:
            sz_val = st.pop()
            num_val = st.pop()
            sz = sz_val.concrete_num_or_none()
            assert sz is not None, "Symbolic OP_NUM2BIN size"
            cb_n = num_val.concrete_bytes_or_none()
            if cb_n is not None:
                st.append(SymVal.const_bytes(num2bin_concrete(cb_n, sz)))
            else:
                if num_val.kind == "num":
                    assert num_val.num is not None
                    n_bv = num_val.num
                else:
                    n_bv, _ = sym_decode_script_num(num_val.bv, num_val.nbytes or 0, require_minimal=False)
                out_bv, abort = sym_num2bin(n_bv, sz)
                self._record_abort(state, path_cond, f"OP_NUM2BIN(size={sz})", abort)
                st.append(SymVal.const_bytes(b"") if out_bv is None else SymVal.from_bv_bytes(out_bv, sz))

        elif op == OP_BIN2NUM:
            v = st.pop()
            if v.kind == "num":
                st.append(v)
            elif v.concrete_bytes is not None:
                m = minimally_encode(v.concrete_bytes)
                st.append(SymVal.const_num(decode_script_num(m, require_minimal=True)))
            else:
                bv, nb = v.as_bytes()
                n_bv, abort = sym_decode_script_num(bv, nb, require_minimal=False)
                self._record_abort(state, path_cond, f"OP_BIN2NUM(len={nb})", abort)
                st.append(SymVal.from_bv_num(n_bv))

        elif op in (OP_LSHIFTBIN, OP_RSHIFTBIN):
            nbits_val = st.pop()
            data_val = st.pop()
            nbits = nbits_val.concrete_num_or_none()
            assert nbits is not None, f"Symbolic shift count in {OP_NAMES[op]}"
            if nbits < 0:
                self._record_abort(state, path_cond, f"{OP_NAMES[op]}_neg_shift", z3.BoolVal(True))
                raise ScriptError("INVALID_BIT_SHIFT")
            cb_d = data_val.concrete_bytes_or_none()
            if cb_d is not None:
                st.append(SymVal.const_bytes(bit_shift_blob(cb_d, nbits, right=(op == OP_RSHIFTBIN))))
            else:
                bv, nb = data_val.as_bytes()
                if nb == 0 or nbits == 0:
                    st.append(data_val)
                elif nbits >= nb * 8:
                    st.append(SymVal.const_bytes(b"\x00" * nb))
                else:
                    assert bv is not None
                    if op == OP_RSHIFTBIN:
                        st.append(SymVal.from_bv_bytes(z3.LShR(bv, nbits), nb))
                    else:
                        st.append(SymVal.from_bv_bytes(bv << nbits, nb))

        # Bitwise
        elif op in (OP_AND, OP_OR, OP_XOR):
            b = st.pop()
            a = st.pop()
            a_bv, a_len = a.as_bytes()
            b_bv, b_len = b.as_bytes()
            assert a_len == b_len, f"Bitwise size mismatch {a_len} != {b_len}"
            if a_len == 0:
                st.append(SymVal.const_bytes(b""))
            else:
                assert a_bv is not None and b_bv is not None
                if op == OP_AND:
                    res = a_bv & b_bv
                elif op == OP_OR:
                    res = a_bv | b_bv
                else:
                    res = a_bv ^ b_bv
                st.append(SymVal.from_bv_bytes(res, a_len))

        elif op in (OP_EQUAL, OP_EQUALVERIFY):
            b = st.pop()
            a = st.pop()
            a_bv, a_len = a.as_bytes()
            b_bv, b_len = b.as_bytes()
            if a_len != b_len:
                eq = z3.BoolVal(False)
            elif a_len == 0:
                eq = z3.BoolVal(True)
            else:
                assert a_bv is not None and b_bv is not None
                eq = a_bv == b_bv
            if op == OP_EQUALVERIFY:
                self._record_guard(state, path_cond, "OP_EQUALVERIFY", eq)
            else:
                st.append(SymVal.from_bv_num(z3.If(eq, z3.BitVecVal(1, SYM_NUM_BITS), z3.BitVecVal(0, SYM_NUM_BITS))))

        elif op == OP_VERIFY:
            v = st.pop()
            self._record_guard(state, path_cond, "OP_VERIFY", sym_cast_to_bool(v))

        # Numeric ops
        elif op in (OP_1ADD, OP_1SUB, OP_NEGATE, OP_ABS, OP_NOT, OP_0NOTEQUAL):
            a = st.pop()
            ci = a.concrete_num_or_none()
            if ci is not None:
                v = ci
                if op == OP_1ADD:
                    res_i = v + 1
                elif op == OP_1SUB:
                    res_i = v - 1
                elif op == OP_NEGATE:
                    res_i = -v
                elif op == OP_ABS:
                    res_i = abs(v)
                elif op == OP_NOT:
                    res_i = 1 if v == 0 else 0
                else:
                    res_i = 1 if v != 0 else 0
                st.append(SymVal.const_num(res_i))
            else:
                n_bv, abort = a.as_num()
                self._record_abort(state, path_cond, f"{OP_NAMES[op]}_decode", abort)
                zero = z3.BitVecVal(0, SYM_NUM_BITS)
                one = z3.BitVecVal(1, SYM_NUM_BITS)
                if op == OP_1ADD:
                    res = n_bv + one
                elif op == OP_1SUB:
                    res = n_bv - one
                elif op == OP_NEGATE:
                    res = -n_bv
                elif op == OP_ABS:
                    res = z3.If(n_bv < zero, -n_bv, n_bv)
                elif op == OP_NOT:
                    res = z3.If(n_bv == zero, one, zero)
                else:
                    res = z3.If(n_bv != zero, one, zero)
                st.append(SymVal.from_bv_num(res))

        elif op in (
            OP_ADD, OP_SUB, OP_LSHIFTNUM, OP_RSHIFTNUM,
            OP_NUMEQUAL, OP_NUMEQUALVERIFY, OP_NUMNOTEQUAL,
            OP_LESSTHAN, OP_GREATERTHAN, OP_LESSTHANOREQUAL, OP_GREATERTHANOREQUAL,
        ):
            b = st.pop()
            a = st.pop()
            ci_a = a.concrete_num_or_none()
            ci_b = b.concrete_num_or_none()
            if ci_a is not None and ci_b is not None:
                x, y = ci_a, ci_b
                if op == OP_ADD:
                    st.append(SymVal.const_num(x + y))
                elif op == OP_SUB:
                    st.append(SymVal.const_num(x - y))
                elif op == OP_LSHIFTNUM:
                    st.append(SymVal.const_num(checked_lshift_num(x, y)))
                elif op == OP_RSHIFTNUM:
                    st.append(SymVal.const_num(checked_rshift_num(x, y)))
                elif op == OP_NUMEQUAL:
                    st.append(SymVal.const_num(1 if x == y else 0))
                elif op == OP_NUMEQUALVERIFY:
                    self._record_guard(state, path_cond, "OP_NUMEQUALVERIFY", z3.BoolVal(x == y))
                elif op == OP_NUMNOTEQUAL:
                    st.append(SymVal.const_num(1 if x != y else 0))
                elif op == OP_LESSTHAN:
                    st.append(SymVal.const_num(1 if x < y else 0))
                elif op == OP_GREATERTHAN:
                    st.append(SymVal.const_num(1 if x > y else 0))
                elif op == OP_LESSTHANOREQUAL:
                    st.append(SymVal.const_num(1 if x <= y else 0))
                elif op == OP_GREATERTHANOREQUAL:
                    st.append(SymVal.const_num(1 if x >= y else 0))
            else:
                a_bv, a_ab = a.as_num()
                b_bv, b_ab = b.as_num()
                self._record_abort(state, path_cond, f"{OP_NAMES[op]}_lhs", a_ab)
                self._record_abort(state, path_cond, f"{OP_NAMES[op]}_rhs", b_ab)
                zero = z3.BitVecVal(0, SYM_NUM_BITS)
                one = z3.BitVecVal(1, SYM_NUM_BITS)
                if op == OP_ADD:
                    st.append(SymVal.from_bv_num(a_bv + b_bv))
                elif op == OP_SUB:
                    st.append(SymVal.from_bv_num(a_bv - b_bv))
                elif op == OP_LSHIFTNUM:
                    self._record_abort(state, path_cond, "OP_LSHIFTNUM_neg_shift", b_bv < zero)
                    st.append(SymVal.from_bv_num(a_bv << b_bv))
                elif op == OP_RSHIFTNUM:
                    self._record_abort(state, path_cond, "OP_RSHIFTNUM_neg_shift", b_bv < zero)
                    # Z3 `>>` on BitVec is arithmetic right shift (rounds toward -inf, matching BCHN!)
                    st.append(SymVal.from_bv_num(a_bv >> b_bv))
                elif op == OP_NUMEQUAL:
                    st.append(SymVal.from_bv_num(z3.If(a_bv == b_bv, one, zero)))
                elif op == OP_NUMEQUALVERIFY:
                    self._record_guard(state, path_cond, "OP_NUMEQUALVERIFY", a_bv == b_bv)
                elif op == OP_NUMNOTEQUAL:
                    st.append(SymVal.from_bv_num(z3.If(a_bv != b_bv, one, zero)))
                elif op == OP_LESSTHAN:
                    st.append(SymVal.from_bv_num(z3.If(a_bv < b_bv, one, zero)))
                elif op == OP_GREATERTHAN:
                    st.append(SymVal.from_bv_num(z3.If(a_bv > b_bv, one, zero)))
                elif op == OP_LESSTHANOREQUAL:
                    st.append(SymVal.from_bv_num(z3.If(a_bv <= b_bv, one, zero)))
                elif op == OP_GREATERTHANOREQUAL:
                    st.append(SymVal.from_bv_num(z3.If(a_bv >= b_bv, one, zero)))

        # Crypto ops
        elif op == OP_SHA256:
            v = st.pop()
            bv, nb = v.as_bytes()
            st.append(SymVal.from_bv_bytes(self.oracle.sha256(bv, nb), 32))

        elif op == OP_HASH256:
            v = st.pop()
            bv, nb = v.as_bytes()
            st.append(SymVal.from_bv_bytes(self.oracle.hash256(bv, nb), 32))

        elif op == OP_HASH160:
            v = st.pop()
            bv, nb = v.as_bytes()
            st.append(SymVal.from_bv_bytes(self.oracle.hash160(bv, nb), 20))

        elif op in (OP_CHECKSIG, OP_CHECKSIGVERIFY):
            pk = st.pop()
            sig = st.pop()
            sig_bv, sig_len = sig.as_bytes()
            pk_bv, pk_len = pk.as_bytes()
            assert self.active_bytecode is not None
            ab_bv, ab_len = self.active_bytecode.as_bytes()
            tx_sighash = self.oracle.hash256(ab_bv, ab_len)
            ok = self.oracle.checksig(sig_bv, sig_len, pk_bv, pk_len, tx_sighash)
            if op == OP_CHECKSIGVERIFY:
                self._record_guard(state, path_cond, "OP_CHECKSIGVERIFY", ok)
            else:
                st.append(SymVal.from_bv_num(z3.If(ok, z3.BitVecVal(1, SYM_NUM_BITS), z3.BitVecVal(0, SYM_NUM_BITS))))

        elif op in (OP_CHECKDATASIG, OP_CHECKDATASIGVERIFY):
            pk = st.pop()
            msg = st.pop()
            sig = st.pop()
            sig_bv, sig_len = sig.as_bytes()
            msg_bv, msg_len = msg.as_bytes()
            pk_bv, pk_len = pk.as_bytes()
            ok = self.oracle.checkdatasig(sig_bv, sig_len, msg_bv, msg_len, pk_bv, pk_len)
            if op == OP_CHECKDATASIGVERIFY:
                self._record_guard(state, path_cond, "OP_CHECKDATASIGVERIFY", ok)
            else:
                st.append(SymVal.from_bv_num(z3.If(ok, z3.BitVecVal(1, SYM_NUM_BITS), z3.BitVecVal(0, SYM_NUM_BITS))))

        # Introspection ops used by hybrid preamble
        elif op == OP_ACTIVEBYTECODE:
            assert self.active_bytecode is not None
            st.append(self.active_bytecode)
        elif op == OP_INPUTINDEX:
            st.append(SymVal.const_num(self.input_index))
        elif op == OP_UTXOBYTECODE:
            idx_v = st.pop()
            assert idx_v.concrete_num_or_none() == self.input_index
            assert self.utxo_bytecode is not None
            st.append(self.utxo_bytecode)

        elif op == OP_NOP:
            pass

        else:
            raise NotImplementedError(f"SymbolicCashVM opcode not implemented: {OP_NAMES.get(op, hex(op))}")
