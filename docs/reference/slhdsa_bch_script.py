#!/usr/bin/env python3
"""
Pure Bitcoin Cash Script (May 2026 Upgrade 12 VM) implementation of:
  1. FIPS 205 SLH-DSA-SHA2-128s (SPHINCS+-SHA2-128s-simple) signature verification
  2. Native-Introspection BIP-143 SIGHASH_ALL|SIGHASH_FORKID computation (zero secp256k1!)
  3. Full P2SH32 pure-BCH-Script SLH-DSA-SHA2-128s CHECKSIG contract

Every hash primitive uses native OP_SHA256 / OP_HASH256, May 2025 BigInt arithmetic,
and May 2026 OP_BEGIN/OP_UNTIL loops, OP_DEFINE/OP_INVOKE functions, and bit shifts.
"""
import struct

# Bitcoin Cash Script Opcodes (including May 2025 & May 2026 Upgrade 12)
OP_0 = 0x00
OP_PUSHDATA1 = 0x4C
OP_PUSHDATA2 = 0x4D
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
OP_NUMEQUAL = 0x9C
OP_NUMEQUALVERIFY = 0x9D
OP_NUMNOTEQUAL = 0x9E
OP_LESSTHAN = 0x9F
OP_GREATERTHAN = 0xA0

OP_SHA256 = 0xA8
OP_HASH256 = 0xAA
OP_REVERSEBYTES = 0xBC

# Native Introspection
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

OP_NAMES = {v: k for k, v in list(globals().items()) if k.startswith("OP_")}


def encode_scriptnum(n: int) -> bytes:
    if n == 0:
        return b""
    neg = n < 0
    absn = -n if neg else n
    out = bytearray()
    while absn:
        out.append(absn & 0xFF)
        absn >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0x00)
    elif neg:
        out[-1] |= 0x80
    return bytes(out)


def encode_push(data: bytes) -> bytes:
    l = len(data)
    if l == 0:
        return bytes([OP_0])
    if l == 1 and 1 <= data[0] <= 16:
        return bytes([OP_1 - 1 + data[0]])
    if l == 1 and data[0] == 0x81:
        return bytes([OP_1NEGATE])
    if l < OP_PUSHDATA1:
        return bytes([l]) + data
    if l <= 0xFF:
        return bytes([OP_PUSHDATA1, l]) + data
    return bytes([OP_PUSHDATA2]) + struct.pack("<H", l) + data


class ScriptBuilder:
    def __init__(self):
        self.buf = bytearray()
        self.asm: list[str] = []

    def op(self, *ops: int):
        for o in ops:
            self.buf.append(o)
            self.asm.append(OP_NAMES.get(o, f"0x{o:02x}"))
        return self

    def num(self, n: int):
        if n == 0:
            return self.op(OP_0)
        if 1 <= n <= 16:
            return self.op(OP_1 - 1 + n)
        if n == -1:
            return self.op(OP_1NEGATE)
        raw = encode_scriptnum(n)
        self.buf += encode_push(raw)
        self.asm.append(str(n))
        return self

    def data(self, b: bytes, label: str | None = None):
        self.buf += encode_push(b)
        if label:
            self.asm.append(f"<{label}:0x{b.hex()}>" if len(b) <= 32 else f"<{label}:{len(b)}B>")
        else:
            self.asm.append(f"<0x{b.hex()}>" if len(b) <= 32 else f"<{len(b)}B>")
        return self

    def comment(self, text: str):
        self.asm.append(f"// {text}")
        return self

    def raw(self, other: "ScriptBuilder"):
        self.buf += other.buf
        self.asm += other.asm
        return self

    def define_fn(self, fn_id: bytes, body: "ScriptBuilder", name: str):
        self.comment(f"define {name} (id=0x{fn_id.hex()}, {len(body.buf)} B)")
        self.data(bytes(body.buf), f"fn:{name}")
        self.data(fn_id)
        self.op(OP_DEFINE)
        return self

    def invoke(self, fn_id: bytes, name: str = ""):
        self.data(fn_id)
        self.op(OP_INVOKE)
        if name:
            self.asm[-1] = f"OP_INVOKE({name})"
        return self

    def to_bytes(self) -> bytes:
        return bytes(self.buf)

    def to_asm(self) -> str:
        return "\n".join(self.asm)


# Function IDs for OP_DEFINE / OP_INVOKE
# IDs 0..15 (encode_scriptnum(0..15) = b"", b"\x01"..b"\x0f") are reserved for
# the unrolled WOTS+ chain jump table C_0..C_15 so `digit OP_INVOKE` dispatches directly!
FN_MERKLE = b"\x10"
FN_WOTS = b"\x11"
FN_U32LE = b"\x12"
FN_CSIZE = b"\x13"
FN_TOKPREFIX = b"\x14"
FN_SER_TXOUT = b"\x15"


def _emit_wots_chain_step(s: ScriptBuilder, j: int):
    """One unrolled WOTS+ hash step j (0..14) on stack [prefix85, node] -> [prefix85, node']."""
    s.op(OP_OVER)
    s.data(bytes([j]))          # 0 -> 0x01 0x00 (1-byte zero); 1..14 -> OP_1..OP_14 (1-byte)
    s.op(OP_CAT, OP_SWAP, OP_CAT, OP_SHA256).num(16).op(OP_SPLIT, OP_DROP)


def define_wots_chain_table(s: ScriptBuilder):
    """
    Define 16 chunked WOTS+ chain entrypoints C_0..C_15 (IDs = ScriptNum 0..15).
    Each takes [prefix85, node] -> [prefix85, node_after_steps_k..14].
    Uses 5-step unrolled chunks (at most 2 OP_INVOKE hops from C_0 -> C_5 -> C_10).
    """
    # C_15: no-op (0 steps)
    s.define_fn(encode_scriptnum(15), ScriptBuilder(), "C_15")
    # C_14..C_10: unrolled to end (step 14)
    for k in range(14, 9, -1):
        b = ScriptBuilder()
        for j in range(k, 15):
            _emit_wots_chain_step(b, j)
        s.define_fn(encode_scriptnum(k), b, f"C_{k}")
    # C_9..C_5: unrolled up to step 9, then jump to C_10
    for k in range(9, 4, -1):
        b = ScriptBuilder()
        for j in range(k, 10):
            _emit_wots_chain_step(b, j)
        b.invoke(encode_scriptnum(10), "C_10")
        s.define_fn(encode_scriptnum(k), b, f"C_{k}")
    # C_4..C_0: unrolled up to step 4, then jump to C_5
    for k in range(4, -1, -1):
        b = ScriptBuilder()
        for j in range(k, 5):
            _emit_wots_chain_step(b, j)
        b.invoke(encode_scriptnum(5), "C_5")
        s.define_fn(encode_scriptnum(k), b, f"C_{k}")


def build_fn_merkle() -> ScriptBuilder:
    """
    Merkle path verification for both FORS (a=12) and XMSS (hp=9).
    Input stack:  [hdr78, auth (16*steps B), idx, node (16 B), steps]
    Output stack: [root_node (16 B)]

    For h = 1 .. steps:
      sib = auth[0:16], auth = auth[16:]
      next_idx = idx >> 1
      parity = idx - (next_idx << 1)
      pair = (parity == 0) ? (node || sib) : (sib || node)
      node = SHA256(hdr78 || 0x000000 || 1B(h) || toBE4(next_idx) || pair)[0:16]
      idx = next_idx
    """
    s = ScriptBuilder()
    # Initial stack (bottom->top): [hdr78, auth, idx, node, steps]
    # Push h = 1:                  [hdr78, auth, idx, node, steps, h]
    # Loop invariant (-6..-1):     [-6: hdr78, -5: auth, -4: idx, -3: node, -2: steps, -1: h]
    s.num(1)
    s.op(OP_BEGIN)
    # 1. Peel 16 B sib from auth (-5):
    s.num(4).op(OP_ROLL).num(16).op(OP_SPLIT)
    # Stack: [hdr78, idx, node, steps, h, sib, auth']
    s.op(OP_TOALTSTACK)
    # Alt: [auth']
    # Main (-6..-1): [hdr78, idx, node, steps, h, sib]
    # 2. Compute next_idx & parity from idx (-5):
    s.num(4).op(OP_ROLL)
    # Main: [hdr78, node, steps, h, sib, idx]
    s.op(OP_DUP, OP_1, OP_RSHIFTNUM)
    # Main: [hdr78, node, steps, h, sib, idx, next_idx]
    s.op(OP_TUCK, OP_1, OP_LSHIFTNUM, OP_SUB)
    # Main: [hdr78, node, steps, h, sib, next_idx, parity]
    # Save next_idx to altstack while ordering (node, sib)
    s.op(OP_SWAP, OP_TOALTSTACK)
    # Alt: [auth', next_idx]
    # Main (-6..-1): [hdr78, node, steps, h, sib, parity]
    # Bring node (-5) above sib:
    s.num(4).op(OP_ROLL)
    # Main: [hdr78, steps, h, sib, parity, node]
    # Reorder to [hdr78, steps, h, node, sib, parity]:
    s.op(OP_ROT, OP_ROT)
    # Check: (sib, parity, node) -> ROT -> (parity, node, sib) -> ROT -> (node, sib, parity)!
    s.op(OP_IF, OP_SWAP, OP_ENDIF, OP_CAT)
    # Main (-4..-1): [hdr78, steps, h, pair(32)]
    # 3. Build 118-byte SHA-256 input: hdr78 || 0x000000 || 1B(h) || toBE4(next_idx) || pair
    s.op(OP_FROMALTSTACK)
    # Alt: [auth']
    # Main (-5..-1): [hdr78, steps, h, pair, next_idx]
    s.num(4).op(OP_PICK)
    # [..., hdr78]
    s.data(b"\x00\x00\x00").op(OP_CAT)
    # [..., hdr78||000000]
    s.num(3).op(OP_PICK, OP_1, OP_NUM2BIN, OP_CAT)
    # [..., hdr78||000000||h1]
    s.op(OP_OVER, OP_4, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT)
    # [..., hdr86]
    s.op(OP_ROT, OP_CAT)
    # Main: [hdr78, steps, h, next_idx, hdr86||pair(118)]
    s.op(OP_SHA256).num(16).op(OP_SPLIT, OP_DROP)
    # Main: [hdr78, steps, h, next_idx, node'(16)]
    # 4. Restore invariant [hdr78, auth', next_idx, node', steps, h+1] and check loop end
    # Bring auth' from altstack and put back in -5? Wait: put h+1 on top, check h == steps!
    # Reorder [hdr78, steps, h, next_idx, node'] -> bring steps, h to top:
    s.op(OP_FROMALTSTACK)
    # Main (-6..-1): [hdr78, steps, h, next_idx, node', auth']
    # Move auth' below next_idx? Wait: simply roll steps (-5) and h (-4) to top!
    s.num(4).op(OP_ROLL)  # [hdr78, h, next_idx, node', auth', steps]
    s.num(4).op(OP_ROLL)  # [hdr78, next_idx, node', auth', steps, h]
    #Wait: invariant wants [hdr78, auth', next_idx, node', steps, h] - roll auth' down?
    # Better: roll next_idx & node' AFTER auth'! Let's trace:
    # From [hdr78, steps, h, next_idx, node']:
    #   OP_2SWAP -> [hdr78, next_idx, node', steps, h]
    #   Wait: if auth' sits at -5 we'd need auth' before next_idx.
    #   Instead, put `auth'` into -5 via:
    #   At [hdr78, steps, h, next_idx, node']:
    #     OP_FROMALTSTACK -> [hdr78, steps, h, next_idx, node', auth']
    #     We actually want [hdr78, auth', next_idx, node', steps, h+1].
    #     Even cleaner: make invariant [hdr78, idx, node, steps, auth, h]!!
    #     Wait: let's redo those last 4 ops cleanly below!
    return _build_fn_merkle_clean()


def _build_fn_merkle_clean() -> ScriptBuilder:
    """
    Ultra-clean Merkle climb with ZERO wasted rolls!
    Input stack:  [hdr78, auth (16*steps B), idx, node (16 B), steps]
    Output stack: [root_node (16 B)]

    Internal loop invariant (-6..-1):
      [-6: hdr78, -5: steps, -4: idx, -3: node, -2: auth, -1: h]
    """
    s = ScriptBuilder()
    # Initial: [hdr78, auth, idx, node, steps]
    # Transform to [hdr78, steps, idx, node, auth, 1]:
    s.num(3).op(OP_ROLL)   # [hdr78, idx, node, steps, auth]
    s.op(OP_SWAP)          # [hdr78, idx, node, auth, steps]
    s.num(3).op(OP_ROLL)   # [hdr78, node, auth, steps, idx]
    s.num(3).op(OP_ROLL)   # [hdr78, auth, steps, idx, node]
    s.num(3).op(OP_ROLL)   # [hdr78, steps, idx, node, auth]
    s.num(1)               # [hdr78, steps, idx, node, auth, h=1]

    s.op(OP_BEGIN)
    # Invariant: [-6: hdr78, -5: steps, -4: idx, -3: node, -2: auth, -1: h]
    # Peel sib(16) from auth(-2):
    s.op(OP_SWAP).num(16).op(OP_SPLIT)
    # Stack: [hdr78, steps, idx, node, h, sib, auth']
    s.op(OP_TOALTSTACK)
    # Alt: [auth']
    # Main: [-6: hdr78, -5: steps, -4: idx, -3: node, -2: h, -1: sib]
    # Compute next_idx & parity from idx(-4):
    s.num(3).op(OP_ROLL)
    # Main: [hdr78, steps, node, h, sib, idx]
    s.op(OP_DUP, OP_1, OP_RSHIFTNUM)
    # Main: [hdr78, steps, node, h, sib, idx, next_idx]
    s.op(OP_TUCK, OP_1, OP_LSHIFTNUM, OP_SUB)
    # Main: [hdr78, steps, node, h, sib, next_idx, parity]
    s.op(OP_SWAP, OP_TOALTSTACK)
    # Alt: [auth', next_idx]
    # Main: [hdr78, steps, node, h, sib, parity]
    # Move node(-4) to pair with sib(-2) according to parity(-1):
    s.num(3).op(OP_ROLL)
    # Main: [hdr78, steps, h, sib, parity, node]
    s.op(OP_ROT, OP_ROT)
    # Main: [hdr78, steps, h, node, sib, parity]
    s.op(OP_IF, OP_SWAP, OP_ENDIF, OP_CAT)
    # Main: [hdr78, steps, h, pair(32)]
    # Pop next_idx from altstack:
    s.op(OP_FROMALTSTACK)
    # Alt: [auth']
    # Main (-5..-1): [hdr78, steps, h, pair, next_idx]
    # Build 118-byte hash preimage: hdr78 || 0x000000 || 1B(h) || toBE4(next_idx) || pair
    s.num(4).op(OP_PICK).data(b"\x00\x00\x00").op(OP_CAT)
    s.num(3).op(OP_PICK, OP_1, OP_NUM2BIN, OP_CAT)
    s.op(OP_OVER, OP_4, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT)
    s.op(OP_ROT, OP_CAT)
    # Main: [hdr78, steps, h, next_idx, preimage118]
    s.op(OP_SHA256).num(16).op(OP_SPLIT, OP_DROP)
    # Main: [hdr78, steps, h, next_idx, node'(16)]
    # Restore invariant [hdr78, steps, next_idx, node', auth', h+1]:
    s.op(OP_FROMALTSTACK)
    # Main: [hdr78, steps, h, next_idx, node', auth']
    s.num(3).op(OP_ROLL)
    # Main: [hdr78, steps, next_idx, node', auth', h]
    s.op(OP_DUP).num(5).op(OP_PICK, OP_NUMEQUAL)
    # Wait: if h == steps, we are DONE! Otherwise increment h BEFORE loop-back!
    # Check: OP_UNTIL pops top bool; if FALSE it loops back, so increment h BEFORE checking `h > steps`!
    # Let's do: OP_1ADD, OP_DUP, 5 PICK, OP_GREATERTHAN!
    # Check for steps=9: h starts at 1 -> after iter 1, h=2 (2 > 9 false) -> ... -> after iter 9, h=10 (10 > 9 true -> EXIT)!
    return _finalize_merkle_loop(s)


def _finalize_merkle_loop(s: ScriptBuilder) -> ScriptBuilder:
    # Undo the 3 ops we hadn't actually emitted cleanly? No, let's build cleanly from scratch without backtracking!
    s2 = ScriptBuilder()
    # Initial: [hdr78, auth, idx, node, steps]
    s2.num(3).op(OP_ROLL)   # [hdr78, idx, node, steps, auth]
    s2.op(OP_SWAP)          # [hdr78, idx, node, auth, steps]
    s2.num(3).op(OP_ROLL)   # [hdr78, node, auth, steps, idx]
    s2.num(3).op(OP_ROLL)   # [hdr78, auth, steps, idx, node]
    s2.num(3).op(OP_ROLL)   # [hdr78, steps, idx, node, auth]
    s2.num(1)               # [hdr78, steps, idx, node, auth, h=1]

    s2.op(OP_BEGIN)
    # Invariant: [-6: hdr78, -5: steps, -4: idx, -3: node, -2: auth, -1: h]
    s2.op(OP_SWAP).num(16).op(OP_SPLIT, OP_TOALTSTACK)
    # Alt: [auth'], Main: [hdr78, steps, idx, node, h, sib]
    s2.num(3).op(OP_ROLL)
    # Main: [hdr78, steps, node, h, sib, idx]
    s2.op(OP_DUP, OP_1, OP_RSHIFTNUM, OP_TUCK, OP_1, OP_LSHIFTNUM, OP_SUB)
    # Main: [hdr78, steps, node, h, sib, next_idx, parity]
    s2.op(OP_SWAP, OP_TOALTSTACK)
    # Alt: [auth', next_idx], Main: [hdr78, steps, node, h, sib, parity]
    s2.num(3).op(OP_ROLL, OP_ROT, OP_ROT)
    # Main: [hdr78, steps, h, node, sib, parity]
    s2.op(OP_IF, OP_SWAP, OP_ENDIF, OP_CAT)
    # Main: [hdr78, steps, h, pair(32)]
    s2.op(OP_FROMALTSTACK)
    # Alt: [auth'], Main: [hdr78, steps, h, pair, next_idx]
    s2.num(4).op(OP_PICK).data(b"\x00\x00\x00").op(OP_CAT)
    s2.num(3).op(OP_PICK, OP_1, OP_NUM2BIN, OP_CAT)
    s2.op(OP_OVER, OP_4, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT)
    s2.op(OP_ROT, OP_CAT)
    s2.op(OP_SHA256).num(16).op(OP_SPLIT, OP_DROP)
    # Main: [hdr78, steps, h, next_idx, node'(16)]
    s2.op(OP_FROMALTSTACK)
    # Main: [hdr78, steps, h, next_idx, node', auth']
    s2.num(3).op(OP_ROLL, OP_1ADD)
    # Main: [hdr78, steps, next_idx, node', auth', h+1]
    s2.op(OP_DUP).num(5).op(OP_PICK, OP_GREATERTHAN)
    s2.op(OP_UNTIL)

    # Exit stack: [hdr78, steps, idx, node, auth(empty), h]
    # Keep only `node` (-3):
    s2.op(OP_2DROP)         # [hdr78, steps, idx, node]
    s2.op(OP_NIP, OP_NIP, OP_NIP)  # [node(16)]
    return s2


def build_fn_wots() -> ScriptBuilder:
    """
    WOTS+ public key reconstruction from signature (FIPS 205 Algorithm 8).
    Parameters: n=16, w=16, len1=32, len2=3, len=35.
    Input stack:  [p73 (pk_pad||layer||tree), kp4, wots_sig (560 B), msg (16 B)]
    Output stack: [wots_pk (16 B)]
    """
    s = ScriptBuilder()
    # --- Part 1: Compute WOTS+ checksum csum = 480 - sum_{i=0..31} nibble(msg) ---
    # Stack: [p73, kp4, wots_sig, msg(16)]
    # Loop invariant on top: [msg_rem, csum, cnt]
    s.op(OP_DUP)            # [p73, kp4, wots_sig, msg, msg_rem]
    s.num(480)              # csum = 32 * 15 = 480
    s.num(16)               # 16 bytes
    s.op(OP_BEGIN)
    # Top 3: [msg_rem, csum, cnt]
    s.op(OP_ROT).num(1).op(OP_SPLIT)
    # Top 4: [csum, cnt, byte1, msg_rem']
    s.op(OP_SWAP).data(b"\x00").op(OP_CAT, OP_BIN2NUM)
    # Top 4: [csum, cnt, msg_rem', b_val(0..255)]
    s.op(OP_DUP, OP_4, OP_RSHIFTNUM)
    # Top 5: [csum, cnt, msg_rem', b_val, hi]
    s.op(OP_TUCK, OP_4, OP_LSHIFTNUM, OP_SUB, OP_ADD)
    # Check! (b_val, hi) -> TUCK -> (hi, b_val, hi) -> <<4 -> (hi, b_val, hi<<4)
    # -> SUB -> (hi, lo) -> ADD -> (hi + lo)!!
    # Top 4: [csum, cnt, msg_rem', hi+lo]
    s.num(3).op(OP_ROLL, OP_SWAP, OP_SUB)
    # Top 3: [cnt, msg_rem', csum']
    s.op(OP_ROT, OP_1SUB)
    # Top 3: [msg_rem', csum', cnt-1]
    s.op(OP_DUP, OP_NOT)
    s.op(OP_UNTIL)
    # Exit top 3: [msg_rem(empty), csum, 0]
    s.op(OP_DROP, OP_NIP)
    # Stack: [p73, kp4, wots_sig, msg(16), csum]

    # Append toBE2(csum << 4) to msg(16) -> msg18(18 B) -> 144-bit BigInt D_int
    s.op(OP_4, OP_LSHIFTNUM, OP_2, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT)
    s.op(OP_REVERSEBYTES).data(b"\x00").op(OP_CAT, OP_BIN2NUM)
    # Stack: [p73, kp4, wots_sig(560), D_int]

    # Build wots_base78 = p73 || 0x00 (ADRS_WOTS_HASH) || kp4
    # and save wots_pk_hdr86 = p73 || 0x01 (ADRS_WOTS_PK) || kp4 || zeros(8) on altstack!
    s.num(3).op(OP_PICK).data(b"\x01").op(OP_CAT)
    s.num(3).op(OP_PICK, OP_CAT).data(b"\x00" * 8).op(OP_CAT, OP_TOALTSTACK)
    # Alt: [wots_pk_hdr86]
    # Build wots_base78:
    s.num(3).op(OP_ROLL).data(b"\x00").op(OP_CAT)
    s.num(3).op(OP_ROLL, OP_CAT)
    # Stack: [wots_sig, D_int, wots_base78]

    # --- Part 2: 35 WOTS+ chains (c = 0..34, shift = 140 down by 4) ---
    # Loop invariant (-6..-1):
    #   [-6: wots_base78, -5: wots_acc, -4: wots_sig, -3: D_int, -2: c, -1: shift]
    s.data(b"")             # [wots_sig, D_int, wots_base78, wots_acc=""]
    s.op(OP_2SWAP)          # [wots_base78, wots_acc, wots_sig, D_int]
    s.num(0).num(140)       # [wots_base78, wots_acc, wots_sig, D_int, c=0, shift=140]

    s.op(OP_BEGIN)
    # Invariant: [-6: base78, -5: acc, -4: wsig, -3: D, -2: c, -1: shift]
    # Extract nibble digit = D >> shift, update D' = D - (digit << shift):
    s.num(2).op(OP_PICK, OP_OVER, OP_RSHIFTNUM)
    # [..., D, c, shift, digit]
    s.op(OP_DUP, OP_2, OP_PICK, OP_LSHIFTNUM)
    # [..., D, c, shift, digit, digit<<shift]
    s.num(4).op(OP_ROLL, OP_SWAP, OP_SUB)
    # [base78, acc, wsig, c, shift, digit, D']
    s.op(OP_ROT, OP_ROT)
    # Check: (shift, digit, D') -> ROT -> (digit, D', shift) -> ROT -> (D', shift, digit)!
    # Wait: let's check stack order!
    # Before 2x ROT: [base78, acc, wsig, c, shift, digit, D']
    # After  1x ROT: [base78, acc, wsig, c, digit, D', shift]
    # After  2x ROT: [base78, acc, wsig, c, D', shift, digit]  (c is at -4, D' at -3, shift at -2, digit at -1)
    # Peel 16B sig_elem from wsig (-5):
    s.num(4).op(OP_ROLL).num(16).op(OP_SPLIT)
    # [base78, acc, c, D', shift, digit, elem(16), wsig']
    s.op(OP_TOALTSTACK)
    # Alt: [wots_pk_hdr86, wsig']
    # Main (-7..-1): [base78, acc, c, D', shift, digit, elem(16)]
    # Dispatch directly into unrolled WOTS+ chain jump table C_0..C_15 via `digit OP_INVOKE`!
    # Build prefix85 = base78 || 0x000000 || 1B(c) || 0x000000 (85 B)
    s.num(6).op(OP_PICK).data(b"\x00\x00\x00").op(OP_CAT)
    s.num(5).op(OP_PICK, OP_1, OP_NUM2BIN, OP_CAT)
    s.data(b"\x00\x00\x00").op(OP_CAT)
    # Main: [base78, acc, c, D', shift, digit, elem, prefix85]
    s.op(OP_SWAP, OP_ROT, OP_INVOKE, OP_NIP)
    # Main: [base78, acc, c, D', shift, elem_final]
    # Main: [base78, acc, c, D', shift, elem_final]
    # Append elem_final to acc (-5):
    s.num(4).op(OP_ROLL, OP_SWAP, OP_CAT)
    # Main: [base78, c, D', shift, acc']
    # Restore invariant [base78, acc', wsig', D', c+1, shift-4]:
    s.op(OP_FROMALTSTACK)
    # Alt: [wots_pk_hdr86]
    # Main: [base78, c, D', shift, acc', wsig']
    s.num(3).op(OP_ROLL)       # [base78, c, shift, acc', wsig', D']
    s.num(4).op(OP_ROLL, OP_1ADD)  # [base78, shift, acc', wsig', D', c+1]
    s.num(4).op(OP_ROLL, OP_4, OP_SUB)  # [base78, acc', wsig', D', c+1, shift-4]
    s.op(OP_OVER).num(35).op(OP_NUMEQUAL)
    s.op(OP_UNTIL)

    # Exit stack: [base78, wots_acc(560), wsig(empty), D(0), 35, 0]
    s.op(OP_2DROP, OP_2DROP)
    # Main: [base78, wots_acc(560)]
    s.op(OP_NIP)
    # Final WOTS+ PK compression T_35: SHA256(wots_pk_hdr86 || wots_acc(560))[0:16]
    s.op(OP_FROMALTSTACK, OP_SWAP, OP_CAT)
    s.op(OP_SHA256).num(16).op(OP_SPLIT, OP_DROP)
    # Output: [wots_pk(16)]
    return s


def build_slhdsa_verify_body() -> ScriptBuilder:
    """
    Core FIPS 205 SLH-DSA-SHA2-128s verification body (assumes FN_MERKLE and FN_WOTS defined).
    Input stack:  [sig (7856 B), pk (32 B = pk_seed||pk_root), msg (32 B)]
    Output stack: [bool (1 if valid, 0 if invalid)]
    """
    s = ScriptBuilder()
    s.comment("=== SLH-DSA-SHA2-128s VERIFY ===")
    # 1. Split pk -> pk_seed(16), pk_root(16); save pk_root on altstack
    s.op(OP_SWAP).op(OP_SIZE).num(32).op(OP_NUMEQUALVERIFY)
    s.num(16).op(OP_SPLIT)
    # Main: [sig, msg, pk_seed, pk_root]
    s.op(OP_DUP, OP_TOALTSTACK)
    # Alt: [pk_root]

    # 2. Split sig(7856) -> R(16), sig_fors(2912), sig_ht(4928)
    s.num(3).op(OP_ROLL).op(OP_SIZE).num(7856).op(OP_NUMEQUALVERIFY)
    s.num(16).op(OP_SPLIT).num(2912).op(OP_SPLIT)
    # Main: [msg, pk_seed, pk_root, R, sig_fors, sig_ht]
    s.op(OP_TOALTSTACK, OP_TOALTSTACK)
    # Alt: [pk_root, sig_ht, sig_fors]
    # Main: [msg, pk_seed, pk_root, R]

    # 3. Compute H_msg (FIPS 205 pure ctx="" -> domain prefix 0x00 0x00):
    #    D = SHA256(R || pk_seed || pk_root || 0x0000 || msg)
    #    digest30 = SHA256(R || pk_seed || D || 0x00000000)[0:30]
    s.comment("H_msg")
    s.num(2).op(OP_PICK, OP_CAT)
    # [msg, pk_seed, pk_root, R||pk_seed]
    s.op(OP_DUP, OP_ROT, OP_CAT)
    # [msg, pk_seed, R||pk_seed, R||pk_seed||pk_root]
    s.data(b"\x00\x00").op(OP_CAT)
    s.num(3).op(OP_ROLL, OP_CAT)
    # [pk_seed, R||pk_seed, R||pk_seed||pk_root||0000||msg (82 B)]
    s.op(OP_SHA256)
    # [pk_seed, R||pk_seed, D(32)]
    s.op(OP_CAT).data(b"\x00\x00\x00\x00").op(OP_CAT, OP_SHA256)
    s.num(30).op(OP_SPLIT, OP_DROP)
    # [pk_seed, digest30]

    # Build pk_pad = pk_seed || zeros(48) (64 B)
    s.op(OP_SWAP).data(b"\x00" * 48).op(OP_CAT, OP_SWAP)
    # Main: [pk_pad(64), digest30(30)]

    # 4. split_digest(digest30) -> md_int (168b), i_tree (54b), i_leaf (9b)
    s.comment("split_digest")
    s.num(21).op(OP_SPLIT).num(7).op(OP_SPLIT)
    # [pk_pad, md(21), pi_tree(7), pi_leaf(2)]
    s.data(b"\x01\xff").op(OP_AND, OP_REVERSEBYTES).data(b"\x00").op(OP_CAT, OP_BIN2NUM)
    # [pk_pad, md, pi_tree, i_leaf]
    s.op(OP_SWAP).data(b"\x3f\xff\xff\xff\xff\xff\xff").op(OP_AND, OP_REVERSEBYTES).data(b"\x00").op(OP_CAT, OP_BIN2NUM)
    # [pk_pad, md, i_leaf, i_tree]
    s.op(OP_ROT, OP_REVERSEBYTES).data(b"\x00").op(OP_CAT, OP_BIN2NUM)
    # Main: [pk_pad, i_leaf, i_tree, md_int]
    # Alt:  [pk_root, sig_ht, sig_fors]

    # 5. FORS verification (k=14, a=12)
    s.comment("FORS pkFromSig (k=14, a=12)")
    # Build p73 = pk_pad || 0x00 || toBE8(i_tree), kp4 = toBE4(i_leaf)
    s.num(3).op(OP_PICK).data(b"\x00").op(OP_CAT)
    s.num(2).op(OP_PICK, OP_8, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT)
    # [pk_pad, i_leaf, i_tree, md_int, p73]
    s.num(3).op(OP_PICK, OP_4, OP_NUM2BIN, OP_REVERSEBYTES)
    # [pk_pad, i_leaf, i_tree, md_int, p73, kp4]
    # Build base_froots86 = p73 || 0x04 || kp4 || zeros(8) and base_fors78 = p73 || 0x03 || kp4
    s.op(OP_2DUP).data(b"\x04").op(OP_SWAP, OP_CAT, OP_CAT).data(b"\x00" * 8).op(OP_CAT)
    # [pk_pad, i_leaf, i_tree, md_int, p73, kp4, base_froots86]
    s.op(OP_ROT).data(b"\x03").op(OP_CAT, OP_ROT, OP_CAT)
    # [pk_pad, i_leaf, i_tree, md_int, base_froots86, base_fors78]
    # Pop sig_fors from altstack, push base_froots86 onto altstack:
    s.op(OP_FROMALTSTACK, OP_ROT, OP_TOALTSTACK)
    # Alt:  [pk_root, sig_ht, base_froots86]
    # Main: [pk_pad, i_leaf, i_tree, md_int, base_fors78, sig_fors]

    # Setup FORS loop invariant (-6..-1):
    #   [base_fors78, roots_acc, sig_fors, i, md_int, shift]
    s.data(b"").op(OP_SWAP)
    # [pk_pad, i_leaf, i_tree, md_int, base_fors78, roots_acc="", sig_fors]
    s.num(0)
    # [..., md_int, base_fors78, roots_acc, sig_fors, i=0]
    s.num(4).op(OP_ROLL).num(156)
    # Main: [pk_pad, i_leaf, i_tree, base_fors78, roots_acc, sig_fors, i=0, md_int, shift=156]

    s.op(OP_BEGIN)
    # Invariant (-6..-1): [base_fors78, roots_acc, sig_fors, i, md_int, shift]
    # Extract 12-bit vi = md_int >> shift, md_int' = md_int - (vi << shift)
    s.op(OP_2DUP, OP_RSHIFTNUM)
    # [..., i, md_int, shift, vi]
    s.op(OP_DUP, OP_2, OP_PICK, OP_LSHIFTNUM)
    # [..., i, md_int, shift, vi, vi<<shift]
    s.num(3).op(OP_ROLL, OP_SWAP, OP_SUB)
    # [..., i, shift, vi, md_int']
    s.op(OP_ROT, OP_ROT)
    # [..., i, md_int', shift, vi]
    s.num(3).op(OP_PICK).num(12).op(OP_LSHIFTNUM, OP_ADD)
    # [base_fors78, roots_acc, sig_fors, i, md_int', shift, idx]

    # Peel tree_sig(208) from sig_fors(-5):
    s.num(4).op(OP_ROLL).num(208).op(OP_SPLIT, OP_TOALTSTACK)
    # Alt: [pk_root, sig_ht, base_froots86, sig_fors']
    # Main (-7..-1): [base_fors78, roots_acc, i, md_int', shift, idx, tree_sig(208)]
    s.num(16).op(OP_SPLIT)
    # Main (-8..-1): [base_fors78, roots_acc, i, md_int', shift, idx, sk_leaf(16), auth(192)]

    # Leaf hash F: node = SHA256(base_fors78 || 0x00000000 || toBE4(idx) || sk_leaf)[0:16]
    s.num(7).op(OP_PICK).data(b"\x00\x00\x00\x00").op(OP_CAT)
    s.num(3).op(OP_PICK, OP_4, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT)
    s.num(2).op(OP_ROLL, OP_CAT)
    s.op(OP_SHA256).num(16).op(OP_SPLIT, OP_DROP)
    # Main (-7..-1): [base_fors78, roots_acc, i, md_int', shift, idx, auth(192), node(16)]

    # Invoke FN_MERKLE(hdr78=base_fors78, auth=auth(192), idx=idx, node=node(16), steps=12)
    s.num(7).op(OP_PICK)          # push base_fors78 -> [..., shift, idx, auth, node, base_fors78]
    s.num(2).op(OP_ROLL)          # auth -> [..., shift, idx, node, base_fors78, auth]
    s.num(3).op(OP_ROLL)          # idx  -> [..., shift, node, base_fors78, auth, idx]
    s.num(3).op(OP_ROLL)          # node -> [..., shift, base_fors78, auth, idx, node]
    s.num(12)                     # steps=12
    # Verify top 5: [base_fors78, auth, idx, node, 12]!
    # Remaining below top 5: [pk_pad, i_leaf, i_tree, base_fors78, roots_acc, i, md_int', shift]
    s.invoke(FN_MERKLE, "MERKLE")
    # Main: [pk_pad, i_leaf, i_tree, base_fors78, roots_acc, i, md_int', shift, tree_root(16)]

    # Append tree_root to roots_acc (-5):
    s.num(4).op(OP_ROLL, OP_SWAP, OP_CAT)
    # Main: [pk_pad, i_leaf, i_tree, base_fors78, i, md_int', shift, roots_acc']
    # Restore invariant [base_fors78, roots_acc', sig_fors', i+1, md_int', shift-12]:
    s.op(OP_FROMALTSTACK)
    # Alt: [pk_root, sig_ht, base_froots86]
    # Main: [..., base_fors78, i, md_int', shift, roots_acc', sig_fors']
    s.num(4).op(OP_ROLL, OP_1ADD)       # [..., base_fors78, md_int', shift, roots_acc', sig_fors', i+1]
    s.num(4).op(OP_ROLL)                # [..., base_fors78, shift, roots_acc', sig_fors', i+1, md_int']
    s.num(4).op(OP_ROLL).num(12).op(OP_SUB)  # [..., base_fors78, roots_acc', sig_fors', i+1, md_int', shift-12]
    s.num(2).op(OP_PICK).num(14).op(OP_NUMEQUAL)
    s.op(OP_UNTIL)

    # Exit FORS loop: [pk_pad, i_leaf, i_tree, base_fors78, roots_acc(224), sig_fors(empty), 14, 0, -12]
    s.op(OP_2DROP, OP_2DROP, OP_NIP)
    # Main: [pk_pad, i_leaf, i_tree, roots_acc(224)]
    # Compute pk_fors = SHA256(base_froots86 || roots_acc(224))[0:16]:
    s.op(OP_FROMALTSTACK, OP_SWAP, OP_CAT, OP_SHA256).num(16).op(OP_SPLIT, OP_DROP)
    # Main: [pk_pad, i_leaf, i_tree, node=pk_fors(16)]
    # Alt:  [pk_root, sig_ht(4928)]

    # 6. Hypertree verification (d=7 layers, hp=9)
    s.comment("Hypertree verify (d=7, hp=9)")
    # Loop invariant (-5..-1): [pk_pad, i_leaf, i_tree, node(16), layer]
    s.num(0)
    s.op(OP_BEGIN)
    # Invariant: [-5: pk_pad, -4: i_leaf, -3: i_tree, -2: node, -1: layer]
    # Alt: [pk_root, sig_ht_rem]
    # Pop sig_ht_rem, peel 704 B layer_sig, push remainder back to altstack:
    s.op(OP_FROMALTSTACK).num(704).op(OP_SPLIT, OP_TOALTSTACK)
    # Main: [pk_pad, i_leaf, i_tree, node, layer, layer_sig(704)]
    s.num(560).op(OP_SPLIT, OP_TOALTSTACK)
    # Alt:  [pk_root, sig_ht_rem', xmss_auth(144)]
    # Main: [pk_pad, i_leaf, i_tree, node, layer, wots_sig(560)]

    # Build p73 = pk_pad || 1B(layer) || toBE8(i_tree), kp4 = toBE4(i_leaf):
    s.num(5).op(OP_PICK)
    s.num(2).op(OP_PICK, OP_1, OP_NUM2BIN, OP_CAT)
    s.num(4).op(OP_PICK, OP_8, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT)
    # Main: [pk_pad, i_leaf, i_tree, node, layer, wots_sig, p73]
    # Save p73 copy for XMSS tree header too:
    s.op(OP_DUP, OP_TOALTSTACK)
    # Alt:  [pk_root, sig_ht_rem', xmss_auth(144), p73]
    s.num(5).op(OP_PICK, OP_4, OP_NUM2BIN, OP_REVERSEBYTES)
    # Main: [pk_pad, i_leaf, i_tree, node, layer, wots_sig, p73, kp4]
    # Prepare FN_WOTS args: [p73, kp4, wots_sig, node]
    s.num(2).op(OP_ROLL)     # [pk_pad, i_leaf, i_tree, node, layer, p73, kp4, wots_sig]
    s.num(4).op(OP_ROLL)     # [pk_pad, i_leaf, i_tree, layer, p73, kp4, wots_sig, node]
    s.invoke(FN_WOTS, "WOTS")
    # Main: [pk_pad, i_leaf, i_tree, layer, wots_pk(16)]

    # Now XMSS Merkle path: invoke FN_MERKLE(hdr78, xmss_auth, i_leaf, wots_pk, 9)
    # hdr78 = p73 || 0x02 (ADRS_TREE) || 0x00000000 (kp=0)
    s.op(OP_FROMALTSTACK).data(b"\x02\x00\x00\x00\x00").op(OP_CAT)
    # Main: [pk_pad, i_leaf, i_tree, layer, wots_pk, hdr78]
    s.op(OP_FROMALTSTACK)
    # Alt:  [pk_root, sig_ht_rem']
    # Main: [pk_pad, i_leaf, i_tree, layer, wots_pk, hdr78, xmss_auth]
    s.num(5).op(OP_ROLL)     # i_leaf -> [pk_pad, i_tree, layer, wots_pk, hdr78, xmss_auth, i_leaf]
    s.num(3).op(OP_ROLL)     # wots_pk -> [pk_pad, i_tree, layer, hdr78, xmss_auth, i_leaf, wots_pk]
    s.num(9)
    s.invoke(FN_MERKLE, "MERKLE")
    # Main: [pk_pad, i_tree, layer, node'(16)]

    # Advance layer, i_leaf, i_tree:
    # next_tree = i_tree >> 9, next_leaf = i_tree - (next_tree << 9)
    s.op(OP_SWAP, OP_1ADD)   # [pk_pad, i_tree, node', layer+1]
    s.num(2).op(OP_ROLL)     # [pk_pad, node', layer+1, i_tree]
    s.op(OP_DUP, OP_9, OP_RSHIFTNUM)
    # [pk_pad, node', layer+1, i_tree, next_tree]
    s.op(OP_TUCK, OP_9, OP_LSHIFTNUM, OP_SUB)
    # [pk_pad, node', layer+1, next_tree, next_leaf]
    # Reorder to [pk_pad, next_leaf, next_tree, node', layer+1]:
    s.op(OP_SWAP)            # [pk_pad, node', layer+1, next_leaf, next_tree]
    s.op(OP_2SWAP)           # [pk_pad, next_leaf, next_tree, node', layer+1]
    s.op(OP_DUP, OP_7, OP_NUMEQUAL)
    s.op(OP_UNTIL)

    # Exit HT loop: [pk_pad, next_leaf, next_tree, final_root(16), 7]
    # Alt: [pk_root, sig_ht(empty)]
    s.op(OP_DROP)            # [pk_pad, next_leaf, next_tree, final_root]
    s.op(OP_NIP, OP_NIP, OP_NIP)  # [final_root(16)]
    s.op(OP_FROMALTSTACK, OP_DROP)  # discard empty sig_ht
    s.op(OP_FROMALTSTACK)    # [final_root(16), pk_root(16)]
    s.op(OP_EQUAL)           # [bool]
    return s


def build_fn_u32le() -> ScriptBuilder:
    """Convert unsigned 32-bit ScriptNum to 4-byte little-endian."""
    s = ScriptBuilder()
    s.num(5).op(OP_NUM2BIN).num(4).op(OP_SPLIT, OP_DROP)
    return s


def build_fn_csize() -> ScriptBuilder:
    """Convert non-negative ScriptNum (0..65535) to Bitcoin CompactSize bytes."""
    s = ScriptBuilder()
    s.op(OP_DUP).num(253).op(OP_LESSTHAN, OP_IF)
    s.num(2).op(OP_NUM2BIN).num(1).op(OP_SPLIT, OP_DROP)
    s.op(OP_ELSE)
    s.num(3).op(OP_NUM2BIN).num(2).op(OP_SPLIT, OP_DROP)
    s.data(b"\xfd").op(OP_SWAP, OP_CAT)
    s.op(OP_ENDIF)
    return s


def build_fn_bip143_sighash() -> ScriptBuilder:
    """
    Pure Native-Introspection BIP-143 SIGHASH_ALL | SIGHASH_FORKID (0x41) computation.
    Zero secp256k1 dependence! Enforces no unauthenticated CashTokens on inputs/outputs.
    Input stack:  []
    Output stack: [sighash (32 B)]
    """
    s = ScriptBuilder()
    # 1. hashPrevouts = HASH256(for i=0..nin-1: outpointHash(i) || u32le(outpointIdx(i)))
    #    hashSequence = HASH256(for i=0..nin-1: u32le(sequence(i)))
    #    Compute BOTH in ONE loop over inputs!
    #    Stack invariant: [prevouts_acc, seq_acc, i]
    s.data(b"").data(b"").num(0)
    s.op(OP_BEGIN)
    # [prev_acc, seq_acc, i]
    s.op(OP_DUP, OP_OUTPOINTTXHASH)
    s.op(OP_OVER, OP_OUTPOINTINDEX).invoke(FN_U32LE, "U32LE").op(OP_CAT)
    # [prev_acc, seq_acc, i, outpoint36]
    s.num(3).op(OP_ROLL, OP_SWAP, OP_CAT)
    # [seq_acc, i, prev_acc']
    s.op(OP_OVER, OP_INPUTSEQUENCENUMBER).invoke(FN_U32LE, "U32LE")
    # [seq_acc, i, prev_acc', seq4]
    s.num(3).op(OP_ROLL, OP_SWAP, OP_CAT)
    # [i, prev_acc', seq_acc']
    s.op(OP_ROT, OP_1ADD)
    # [prev_acc', seq_acc', i+1]
    s.op(OP_DUP, OP_TXINPUTCOUNT, OP_NUMEQUAL)
    s.op(OP_UNTIL)
    s.op(OP_DROP)            # [prevouts_raw, seq_raw]
    s.op(OP_HASH256, OP_SWAP, OP_HASH256, OP_SWAP)
    # Stack: [hashPrevouts(32), hashSequence(32)]

    # 2. hashOutputs = HASH256(for i=0..nout-1: value8 || csize(len(spk)) || spk)
    #    Enforce non-token outputs (OP_OUTPUTTOKENCATEGORY == empty) for zero token malleability
    s.data(b"").num(0)
    s.op(OP_BEGIN)
    # [..., out_acc, i]
    s.op(OP_DUP, OP_OUTPUTTOKENCATEGORY, OP_NOT, OP_VERIFY)
    s.op(OP_DUP, OP_OUTPUTVALUE).num(8).op(OP_NUM2BIN)
    # [..., out_acc, i, val8]
    s.op(OP_OVER, OP_OUTPUTBYTECODE)
    # [..., out_acc, i, val8, spk]
    s.op(OP_SIZE).invoke(FN_CSIZE, "CSIZE").op(OP_SWAP, OP_CAT)
    # [..., out_acc, i, val8, csize||spk]
    s.op(OP_CAT)
    # [..., out_acc, i, txout_ser]
    s.op(OP_ROT, OP_SWAP, OP_CAT)
    # [..., i, out_acc']
    s.op(OP_SWAP, OP_1ADD)
    # [..., out_acc', i+1]
    s.op(OP_DUP, OP_TXOUTPUTCOUNT, OP_NUMEQUAL)
    s.op(OP_UNTIL)
    s.op(OP_DROP, OP_HASH256)
    # Stack: [hashPrevouts(32), hashSequence(32), hashOutputs(32)]

    # Enforce non-token on this input's UTXO as well:
    s.op(OP_INPUTINDEX, OP_UTXOTOKENCATEGORY, OP_NOT, OP_VERIFY)

    # 3. Assemble BIP-143 preimage:
    #    u32le(nVersion) || hashPrevouts || hashSequence
    #    || thisOutpoint(36) || csize(len(activeBytecode)) || activeBytecode
    #    || u64le(utxoValue) || u32le(thisSequence)
    #    || hashOutputs || u32le(nLockTime) || 0x41000000
    s.op(OP_TXVERSION).invoke(FN_U32LE, "U32LE")
    s.num(3).op(OP_ROLL, OP_CAT)              # || hashPrevouts
    s.num(2).op(OP_ROLL, OP_CAT)              # || hashSequence
    # Stack: [hashOutputs, preimage_so_far]
    s.op(OP_INPUTINDEX, OP_OUTPOINTTXHASH, OP_CAT)
    s.op(OP_INPUTINDEX, OP_OUTPOINTINDEX).invoke(FN_U32LE, "U32LE").op(OP_CAT)
    s.op(OP_ACTIVEBYTECODE, OP_SIZE).invoke(FN_CSIZE, "CSIZE").op(OP_SWAP, OP_CAT, OP_CAT)
    s.op(OP_INPUTINDEX, OP_UTXOVALUE).num(8).op(OP_NUM2BIN, OP_CAT)
    s.op(OP_INPUTINDEX, OP_INPUTSEQUENCENUMBER).invoke(FN_U32LE, "U32LE").op(OP_CAT)
    s.op(OP_SWAP, OP_CAT)                     # || hashOutputs
    s.op(OP_TXLOCKTIME).invoke(FN_U32LE, "U32LE").op(OP_CAT)
    s.data(b"\x41\x00\x00\x00").op(OP_CAT)    # SIGHASH_ALL | SIGHASH_FORKID
    s.op(OP_HASH256)
    # Output: [sighash(32)]
    return s


def build_slhdsa_checkdatasig_script() -> ScriptBuilder:
    """
    Standalone pure-BCH-Script SLH-DSA-SHA2-128s CHECKDATASIG.
    Expects stack: [sig(7856), pk(32), msg(32)] -> [bool]
    """
    s = ScriptBuilder()
    define_wots_chain_table(s)
    s.define_fn(FN_MERKLE, build_fn_merkle(), "MERKLE")
    s.define_fn(FN_WOTS, build_fn_wots(), "WOTS")
    s.raw(build_slhdsa_verify_body())
    return s


def build_slhdsa_checksig_redeem_script(pubkey32: bytes) -> ScriptBuilder:
    """
    Full pure-BCH-Script P2SH32 redeemScript implementing SLH-DSA-SHA2-128s CHECKSIG.
    - scriptPubKey: OP_HASH256 <32-byte HASH256(redeemScript)> OP_EQUAL  (35 B P2SH32)
    - scriptSig:    <7856-byte FIPS 205 SLH-DSA-SHA2-128s sig> <redeemScript>
    Zero secp256k1 opcodes anywhere!
    """
    assert len(pubkey32) == 32, "SLH-DSA-SHA2-128s pubkey must be 32 bytes (PK.seed || PK.root)"
    s = ScriptBuilder()
    define_wots_chain_table(s)
    s.define_fn(FN_MERKLE, build_fn_merkle(), "MERKLE")
    s.define_fn(FN_WOTS, build_fn_wots(), "WOTS")
    s.define_fn(FN_U32LE, build_fn_u32le(), "U32LE")
    s.define_fn(FN_CSIZE, build_fn_csize(), "CSIZE")
    # Stack currently has: [sig(7856)]
    s.data(pubkey32, "SLHDSA_PK32")
    # Compute BIP-143 SIGHASH_ALL|FORKID inline at top level so OP_ACTIVEBYTECODE
    # pushes this exact redeemScript (matching BIP-143 scriptCode!).
    s.raw(build_fn_bip143_sighash())
    # Stack: [sig(7856), pk(32), sighash(32)]
    s.raw(build_slhdsa_verify_body())
    return s


def build_fn_csize64() -> ScriptBuilder:
    """Convert non-negative ScriptNum (0 .. 2^63-1) to Bitcoin CompactSize bytes."""
    s = ScriptBuilder()
    s.op(OP_DUP).num(253).op(OP_LESSTHAN, OP_IF)
    s.num(2).op(OP_NUM2BIN).num(1).op(OP_SPLIT, OP_DROP)
    s.op(OP_ELSE)
    s.op(OP_DUP).num(65536).op(OP_LESSTHAN, OP_IF)
    s.num(3).op(OP_NUM2BIN).num(2).op(OP_SPLIT, OP_DROP)
    s.data(b"\xfd").op(OP_SWAP, OP_CAT)
    s.op(OP_ELSE)
    s.op(OP_DUP).num(4294967296).op(OP_LESSTHAN, OP_IF)
    s.num(5).op(OP_NUM2BIN).num(4).op(OP_SPLIT, OP_DROP)
    s.data(b"\xfe").op(OP_SWAP, OP_CAT)
    s.op(OP_ELSE)
    s.num(8).op(OP_NUM2BIN)
    s.data(b"\xff").op(OP_SWAP, OP_CAT)
    s.op(OP_ENDIF)
    s.op(OP_ENDIF)
    s.op(OP_ENDIF)
    return s


def build_fn_tokprefix() -> ScriptBuilder:
    """
    Serialize CashTokens wire prefix from Native Introspection values:
    Input:  [cat, comm, amt]
    Output: [prefix]  (empty if no tokens, else 0xef||tokId(32)||bf(1)||[csize||comm]||[csize(amt)])
    """
    s = ScriptBuilder()
    # If len(cat) == 0 -> no tokens -> drop comm, amt, leaving b"" (cat)
    s.num(2).op(OP_PICK, OP_SIZE, OP_NIP, OP_NOT, OP_IF)
    s.op(OP_2DROP)
    s.op(OP_ELSE)
    # Step A: amt -> [cat, comm, amt_ser, bf]
    s.op(OP_DUP, OP_IF)
    s.invoke(FN_CSIZE, "CSIZE").num(16)
    s.op(OP_ELSE)
    s.num(0)
    s.op(OP_ENDIF)
    # Step B: comm -> [cat, payload_tail, bf]
    s.num(2).op(OP_ROLL)
    s.op(OP_SIZE, OP_DUP, OP_IF)
    s.invoke(FN_CSIZE, "CSIZE").op(OP_SWAP, OP_CAT)
    s.num(2).op(OP_ROLL, OP_CAT)
    s.op(OP_SWAP).num(64).op(OP_ADD)
    s.op(OP_ELSE)
    s.op(OP_2DROP)
    s.op(OP_ENDIF)
    # Step C: cat -> tokId(32) + cap_bytes -> compute exact bitfield & prefix with 0xef
    s.num(2).op(OP_ROLL).num(32).op(OP_SPLIT)
    s.op(OP_SWAP, OP_TOALTSTACK)
    s.op(OP_DUP, OP_IF)
    s.op(OP_BIN2NUM).num(32).op(OP_ADD, OP_ADD)
    s.op(OP_ELSE)
    s.op(OP_DROP)
    s.op(OP_DUP).num(16).op(OP_NUMNOTEQUAL, OP_IF)
    s.num(32).op(OP_ADD)
    s.op(OP_ENDIF)
    s.op(OP_ENDIF)
    s.num(1).op(OP_NUM2BIN)
    s.op(OP_FROMALTSTACK, OP_SWAP, OP_CAT)
    s.data(b"\xef").op(OP_SWAP, OP_CAT)
    s.op(OP_SWAP, OP_CAT)
    s.op(OP_ENDIF)
    return s


def build_fn_ser_txout() -> ScriptBuilder:
    """
    Serialize CTxOut for hashUtxos / hashOutputs:
    Input:  [val, tok_prefix, spk]
    Output: [u64le(val) || csize(len(tok_prefix||spk)) || tok_prefix || spk]
    """
    s = ScriptBuilder()
    s.op(OP_CAT)
    s.op(OP_SIZE).invoke(FN_CSIZE, "CSIZE")
    s.op(OP_SWAP, OP_CAT)
    s.op(OP_SWAP).num(8).op(OP_NUM2BIN, OP_SWAP, OP_CAT)
    return s


def build_fn_bip143_sighash_cashtokens() -> ScriptBuilder:
    """
    Full CashTokens-aware BIP-143 SIGHASH_ALL | SIGHASH_UTXOS | SIGHASH_FORKID (0x61)
    via pure Native Introspection (zero secp256k1!).
    Commits to all prevouts, all input UTXOs (amounts + token prefixes + bytecodes),
    all sequences, this input's token prefix + activeBytecode, and all outputs
    (amounts + token prefixes + bytecodes).
    """
    s = ScriptBuilder()
    # 1. Single loop over inputs i = 0..nin-1 -> [prev_acc, utxos_acc, seq_acc, i]
    s.data(b"").data(b"").data(b"").num(0)
    s.op(OP_BEGIN)
    # 1a. prev_acc ||= outpointTxHash(i) || u32le(outpointIndex(i))
    s.op(OP_DUP, OP_OUTPOINTTXHASH)
    s.op(OP_OVER, OP_OUTPOINTINDEX).invoke(FN_U32LE, "U32LE").op(OP_CAT)
    s.num(4).op(OP_ROLL, OP_SWAP, OP_CAT)
    # [utxos, seq, i, prev']
    # 1b. utxos_acc ||= ser_txout(utxoValue(i), tokPrefix(utxo(i)), utxoBytecode(i))
    s.op(OP_OVER, OP_UTXOVALUE)
    s.num(2).op(OP_PICK, OP_UTXOTOKENCATEGORY)
    s.num(3).op(OP_PICK, OP_UTXOTOKENCOMMITMENT)
    s.num(4).op(OP_PICK, OP_UTXOTOKENAMOUNT)
    s.invoke(FN_TOKPREFIX, "TOKPREFIX")
    s.num(3).op(OP_PICK, OP_UTXOBYTECODE)
    s.invoke(FN_SER_TXOUT, "SER_TXOUT")
    s.num(4).op(OP_ROLL, OP_SWAP, OP_CAT)
    # [seq, i, prev', utxos']
    # 1c. seq_acc ||= u32le(inputSequenceNumber(i))
    s.num(2).op(OP_PICK, OP_INPUTSEQUENCENUMBER).invoke(FN_U32LE, "U32LE")
    s.num(4).op(OP_ROLL, OP_SWAP, OP_CAT)
    # [i, prev', utxos', seq']
    s.num(3).op(OP_ROLL, OP_1ADD)
    s.op(OP_DUP, OP_TXINPUTCOUNT, OP_NUMEQUAL)
    s.op(OP_UNTIL)
    s.op(OP_DROP)
    # [prev_raw, utxos_raw, seq_raw] -> [hashPrev, hashUtxos, hashSeq]
    s.op(OP_HASH256, OP_ROT, OP_HASH256, OP_ROT, OP_HASH256, OP_ROT)

    # 2. Loop over outputs i = 0..nout-1 -> hashOutputs
    s.data(b"").num(0)
    s.op(OP_BEGIN)
    s.op(OP_DUP, OP_OUTPUTVALUE)
    s.op(OP_OVER, OP_OUTPUTTOKENCATEGORY)
    s.num(2).op(OP_PICK, OP_OUTPUTTOKENCOMMITMENT)
    s.num(3).op(OP_PICK, OP_OUTPUTTOKENAMOUNT)
    s.invoke(FN_TOKPREFIX, "TOKPREFIX")
    s.num(2).op(OP_PICK, OP_OUTPUTBYTECODE)
    s.invoke(FN_SER_TXOUT, "SER_TXOUT")
    s.op(OP_ROT, OP_SWAP, OP_CAT)
    s.op(OP_SWAP, OP_1ADD)
    s.op(OP_DUP, OP_TXOUTPUTCOUNT, OP_NUMEQUAL)
    s.op(OP_UNTIL)
    s.op(OP_DROP, OP_HASH256)
    # Stack: [hashPrev, hashUtxos, hashSeq, hashOutputs]

    # 3. Assemble BIP-143 SIGHASH_ALL | SIGHASH_UTXOS | SIGHASH_FORKID preimage:
    s.op(OP_TXVERSION).invoke(FN_U32LE, "U32LE")
    s.num(4).op(OP_ROLL, OP_CAT)              # || hashPrevouts
    s.num(3).op(OP_ROLL, OP_CAT)              # || hashUtxos
    s.num(2).op(OP_ROLL, OP_CAT)              # || hashSequence
    # Stack: [hashOutputs, preimage_so_far]
    s.op(OP_INPUTINDEX, OP_OUTPOINTTXHASH, OP_CAT)
    s.op(OP_INPUTINDEX, OP_OUTPOINTINDEX).invoke(FN_U32LE, "U32LE").op(OP_CAT)
    # Prepend this input's CashTokens prefix (if any) directly before csize(scriptCode)||scriptCode
    s.op(OP_INPUTINDEX, OP_UTXOTOKENCATEGORY)
    s.op(OP_INPUTINDEX, OP_UTXOTOKENCOMMITMENT)
    s.op(OP_INPUTINDEX, OP_UTXOTOKENAMOUNT)
    s.invoke(FN_TOKPREFIX, "TOKPREFIX").op(OP_CAT)
    s.op(OP_ACTIVEBYTECODE, OP_SIZE).invoke(FN_CSIZE, "CSIZE").op(OP_SWAP, OP_CAT, OP_CAT)
    s.op(OP_INPUTINDEX, OP_UTXOVALUE).num(8).op(OP_NUM2BIN, OP_CAT)
    s.op(OP_INPUTINDEX, OP_INPUTSEQUENCENUMBER).invoke(FN_U32LE, "U32LE").op(OP_CAT)
    s.op(OP_SWAP, OP_CAT)                     # || hashOutputs
    s.op(OP_TXLOCKTIME).invoke(FN_U32LE, "U32LE").op(OP_CAT)
    s.data(b"\x61\x00\x00\x00").op(OP_CAT)    # SIGHASH_ALL | SIGHASH_UTXOS | SIGHASH_FORKID
    s.op(OP_HASH256)
    return s


def build_slhdsa_cashtokens_checksig_redeem_script(pubkey32: bytes) -> ScriptBuilder:
    """
    Full CashTokens-aware pure-BCH-Script P2SH32 redeemScript implementing
    SLH-DSA-SHA2-128s CHECKSIG with BIP-143 SIGHASH_ALL|SIGHASH_UTXOS|SIGHASH_FORKID (0x61).
    Supports Fungible Tokens (64-bit amounts), Immutable/Mutable/Minting NFTs,
    and NFT commitments on both inputs and outputs - zero secp256k1 anywhere!
    """
    assert len(pubkey32) == 32, "SLH-DSA-SHA2-128s pubkey must be 32 bytes (PK.seed || PK.root)"
    s = ScriptBuilder()
    define_wots_chain_table(s)
    s.define_fn(FN_MERKLE, build_fn_merkle(), "MERKLE")
    s.define_fn(FN_WOTS, build_fn_wots(), "WOTS")
    s.define_fn(FN_U32LE, build_fn_u32le(), "U32LE")
    s.define_fn(FN_CSIZE, build_fn_csize64(), "CSIZE64")
    s.define_fn(FN_TOKPREFIX, build_fn_tokprefix(), "TOKPREFIX")
    s.define_fn(FN_SER_TXOUT, build_fn_ser_txout(), "SER_TXOUT")
    # Stack currently has: [sig(7856)]
    s.data(pubkey32, "SLHDSA_PK32")
    s.raw(build_fn_bip143_sighash_cashtokens())
    # Stack: [sig(7856), pk(32), sighash(32)]
    s.raw(build_slhdsa_verify_body())
    return s


if __name__ == "__main__":
    cds = build_slhdsa_checkdatasig_script()
    chk = build_slhdsa_checksig_redeem_script(b"\x00" * 32)
    ctk = build_slhdsa_cashtokens_checksig_redeem_script(b"\x00" * 32)
    print(f"SLH-DSA-128s CHECKDATASIG script size        : {len(cds.to_bytes())} bytes")
    print(f"SLH-DSA-128s CHECKSIG (v1 no-token) redeem   : {len(chk.to_bytes())} bytes")
    print(f"SLH-DSA-128s CHECKSIG (CashTokens+UTXOS) red : {len(ctk.to_bytes())} bytes")
    print(f"CashTokens P2SH32 scriptSig total size       : {7856 + 3 + len(ctk.to_bytes()) + 3} bytes (limit 10,000 B)")
