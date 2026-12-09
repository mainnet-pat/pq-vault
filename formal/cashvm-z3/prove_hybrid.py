"""
Modular Z3 Symbolic Equivalence, Soundness, and Non-Vacuity Proof for the
Production 317 B Universal Hybrid + Q-Day Escape `hybrid` Contract.

Extracts the EXACT live bytecodes directly from:
    `src/lib/vault/composite-script.ts`
and asserts exact byte lengths and SHA-256 commitments:
    - P2SH32 & P2SH20 `hybrid` redeemScript : 317 B (12 B self-pinning preamble)
    - `hybrid_prefix`                       :  56 B (SHA256 = 17ebc58c...002a)
    - `slhdsa_init`                         : 294 B (SHA256 = 76894a2a...0ee7)
    - `slhdsa_cds_core`                     : 319 B (SHA256 = d4236ef4...1663)
    - `slhdsa_cds_body`                     : 613 B (SHA256 = 8ecc835c...5b37)
    - `verifier_body`                       : 670 B (SHA256 = 2f90d80d...1b24)
    - `escape_builder` (`'HYB-MIG\\x02'`)   : 118 B (SHA256 = 6c7e005a...31ba)

Theorems proved via Z3 (`QF_UFBV` / `QF_NRA` / `QF_UFLIA`, `UNSAT` checks)
directly over disassembled CashVM bytecode:
  - Theorem 1: P2SH32 (`02aa20c1aa01877e7ec0c788`) and P2SH20
               (`02a914c1a901877e7ec0c788`) 12 B self-pinning preambles and
               cross-format non-replayability.
  - Theorem 2: Canonical branch-flag guard (`OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF`):
               only `0x01` enters branch `<1>` (hybrid) and only `""` enters
               branch `<0>` (escape), even without `MINIMALIF`.
  - Theorem 3: Branch `<1>` Hybrid CS+CDS router: 800 B zero filler,
               `slhdsa_cds_body` MAST hash commit, `HASH256(compound_pk)` auth,
               56 B `hybrid_prefix` (`0x08` dispatch byte, strict `0x40` 64 B
               Schnorr tag, strict `>1 B` `pq_sig` NULLFAIL guard, empty-sig
               passthrough), and quantum-sound CS+CDS binding (`M_tx == SHA256(mid32)`).
  - Theorem 4: Branch `<0>` Q-Day Escape router: 800 B zero filler, 118 B
               `'HYB-MIG\\x02'` `escape_builder` full-TX rolling-hash symbolic
               equivalence (1-in/1-out & 2-in/2-out, zero NUM2BIN overflow),
               `HASH256(esc_pk)` auth, 0 `OP_CHECKSIG`/`OP_CHECKSIGVERIFY`
               opcodes on the entire escape path, and strict NULLFAIL.
  - Theorem 5: `slhdsa_init` (294 B) dynamic WOTS+ chain generator
               (`0x534c4800..0x534c480f`), `fn_merkle` (`0x534c4810`, 66 B), and
               `fn_wots` (`0x534c4811`, 143 B) bit-exact equivalence to NIST FIPS 205.
  - Theorem 6: `slhdsa_cds_core` (319 B) full NIST FIPS 205 equivalence
               (`H_msg` 2^240 digests, FORS 14x12, Hypertree 7x9, strict NULLFAIL)
               + Concrete end-to-end execution across ALL 4 modes
               (P2SH32 & P2SH20 x Hybrid `<1>` & Q-Day Escape `<0>`).
  - Mutations M1-M14: 14 "Break-the-Proof" SAT non-vacuity checks directly mutating
               real bytecode guards and proving Z3 flips from `UNSAT` to `SAT`.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

import z3

from cashvm_spec import (
    BCH_2026_STANDARD_FLAGS,
    OP_2DROP,
    OP_CHECKDATASIG,
    OP_CHECKDATASIGVERIFY,
    OP_CHECKMULTISIG,
    OP_CHECKMULTISIGVERIFY,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    OP_DEFINE,
    OP_DROP,
    OP_DUP,
    OP_EQUALVERIFY,
    OP_IF,
    OP_INPUTINDEX,
    OP_INPUTSEQUENCENUMBER,
    OP_NOP,
    OP_OUTPOINTINDEX,
    OP_OUTPOINTTXHASH,
    OP_OUTPUTBYTECODE,
    OP_OUTPUTTOKENAMOUNT,
    OP_OUTPUTTOKENCATEGORY,
    OP_OUTPUTTOKENCOMMITMENT,
    OP_OUTPUTVALUE,
    OP_SIZE,
    OP_TXINPUTCOUNT,
    OP_TXLOCKTIME,
    OP_TXOUTPUTCOUNT,
    OP_TXVERSION,
    OP_UTXOBYTECODE,
    OP_UTXOTOKENAMOUNT,
    OP_UTXOTOKENCATEGORY,
    OP_UTXOTOKENCOMMITMENT,
    OP_UTXOVALUE,
    SYM_NUM_BITS,
    SigChecker,
    SymCryptoOracle,
    SymState,
    SymVal,
    SymbolicCashVM,
    TokenData,
    TxContext,
    TxIn,
    TxOut,
    disassemble,
    encode_push_data,
    encode_script_num,
    eval_script,
    hash160,
    hash256,
    sym_cast_to_bool,
    sym_num2bin,
    verify_script,
)

REPO_ROOT = Path(__file__).resolve().parents[2]

EXPECTED_P2SH32_PREAMBLE = bytes.fromhex("02aa20c1aa01877e7ec0c788")
EXPECTED_P2SH20_PREAMBLE = bytes.fromhex("02a914c1a901877e7ec0c788")
EXPECTED_REDEEM_LEN = 317
EXPECTED_FILLER_LEN = 800
EXPECTED_HYBRID_PREFIX_LEN = 56
EXPECTED_HYBRID_PREFIX_SHA256 = "17ebc58c78af740a5226a809a2b882c8f021cfbd31e7dffd74283b5a4e0d002a"
EXPECTED_SLHDSA_INIT_LEN = 294
EXPECTED_SLHDSA_INIT_SHA256 = "76894a2a1b554bc360ed5c1a100cd988e52538217196af13b5775f6fbe6f0ee7"
EXPECTED_SLHDSA_CDS_CORE_LEN = 319
EXPECTED_SLHDSA_CDS_CORE_SHA256 = "d4236ef48ad5dd6694202fe5dbbc0b330607b11dbc5e8915a7aef8bb46071663"
EXPECTED_SLHDSA_CDS_BODY_LEN = 613
EXPECTED_SLHDSA_CDS_BODY_SHA256 = "8ecc835c00c712cdccd365813294507f90388f3a255c30a486b23dd2f44b5b37"
EXPECTED_VERIFIER_BODY_LEN = 670
EXPECTED_VERIFIER_BODY_SHA256 = "2f90d80d4f4a6c42c112c73e73c9521b40cd0aacb52d8dbf10f813c998bf1b24"
EXPECTED_ESCAPE_BUILDER_LEN = 118
EXPECTED_ESCAPE_BUILDER_SHA256 = "6c7e005a07012b0720fe2e08c1a928c0f50fc493c1e20fdba286e17bb76931ba"
EXPECTED_HYBRID_SCRIPTSIG_LEN = 9765
EXPECTED_ESCAPE_SCRIPTSIG_LEN = 9785

FN_HYB_CDS = b"HYB-CDS"
FN_ESC_BLD = b"ESC-BLD"
FN_ESC_CDS = b"ESC-CDS"
SLH_FN_PREFIX = b"SLH"  # 0x534c48
HYB_MIG_V2_DOMAIN = b"HYB-MIG\x02"

SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

# Exact byte layout inside the 317 B Universal Hybrid + Q-Day Escape `hybrid` router:
#   [  0.. 12] (12 B): P2SH32 or P2SH20 self-pinning preamble
#   [ 12.. 16] ( 4 B): OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF
#   --- Branch <1> Hybrid (`rdm[16:169]`, 153 B) ---
#   [ 16.. 22] ( 6 B): OP_0 <800> OP_NUM2BIN OP_EQUALVERIFY
#   [ 22.. 67] (45 B): OP_DUP OP_SHA256 <32B slhdsa_cds_body sha256> OP_EQUALVERIFY <'HYB-CDS'> OP_DEFINE
#   [ 67..103] (36 B): OP_DUP OP_HASH256 <32B compound_pk_hash> OP_EQUALVERIFY
#   [103..104] ( 1 B): OP_8 (0x08 dispatch tag)
#   [104..160] (56 B): hybrid_prefix
#   [160..169] ( 9 B): <'HYB-CDS'> OP_INVOKE
#   [169..170] ( 1 B): OP_ELSE
#   --- Branch <0> Q-Day Escape (`rdm[170:316]`, 146 B) ---
#   [170..176] ( 6 B): OP_0 <800> OP_NUM2BIN OP_EQUALVERIFY
#   [176..223] (47 B): OP_DUP OP_SHA256 <32B escape_builder sha256> OP_EQUALVERIFY <'ESC-BLD'> OP_TUCK OP_DEFINE OP_INVOKE
#   [223..226] ( 3 B): OP_3 OP_PICK OP_EQUALVERIFY
#   [226..271] (45 B): OP_DUP OP_SHA256 <32B slhdsa_cds_body sha256> OP_EQUALVERIFY <'ESC-CDS'> OP_DEFINE
#   [271..307] (36 B): OP_DUP OP_HASH256 <32B esc_pk_hash> OP_EQUALVERIFY
#   [307..316] ( 9 B): <'ESC-CDS'> OP_INVOKE
#   [316..317] ( 1 B): OP_ENDIF


@dataclass
class ProofResult:
    name: str
    passed: bool
    status: str  # "UNSAT" / "SAT" / etc.
    expected: str  # "UNSAT" or "SAT"
    elapsed_s: float
    details: str


def _check_unsat(solver: z3.Solver, label: str) -> Tuple[bool, str]:
    res = solver.check()
    if res == z3.unsat:
        return True, "UNSAT"
    if res == z3.sat:
        return False, f"UNEXPECTED SAT ({label}): {solver.model()}"
    return False, f"UNKNOWN ({label})"


# =============================================================================
# Live Bytecode & Real FIPS 205 Witness Extraction from `composite-script.ts`
# =============================================================================


def extract_live_hybrid() -> Dict[str, object]:
    """
    Dynamically load `src/lib/vault/composite-script.ts` and
    `src/lib/crypto/slhdsa128s.ts` from `REPO_ROOT` using repo-local `jiti`,
    returning exact live compiled contracts, canonical modular components, and
    real deterministic FIPS 205 SLH-DSA-SHA2-128s witnesses for both branches.
    """
    jiti_mjs = REPO_ROOT / "node_modules" / "jiti" / "lib" / "jiti.mjs"
    if not jiti_mjs.exists():
        raise FileNotFoundError(f"Repo-local jiti not found at {jiti_mjs}")

    node_script = """
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';

const repoRoot = process.env.PQVAULT_REPO_ROOT;
const { createJiti } = await import(pathToFileURL(repoRoot + '/node_modules/jiti/lib/jiti.mjs').href);
const jiti = createJiti(pathToFileURL(repoRoot + '/package.json').href);

const cs = await jiti.import(repoRoot + '/src/lib/vault/composite-script.ts');
const slh = await jiti.import(repoRoot + '/src/lib/crypto/slhdsa128s.ts');

const sha256Buf = (b) => createHash('sha256').update(b).digest();
const hash256Buf = (b) => sha256Buf(sha256Buf(b));

// Deterministic 48-byte seeds for real FIPS 205 SLH-DSA-SHA2-128s keypairs (main + escape)
const seedMain = new Uint8Array(48);
const seedEsc = new Uint8Array(48);
for (let i = 0; i < 48; i++) {
  seedMain[i] = (i * 7 + 3) & 0xff;
  seedEsc[i] = (i * 11 + 19) & 0xff;
}
const kpMain = slh.slhdsaKeygenSeeded(seedMain);
const kpEsc = slh.slhdsaKeygenSeeded(seedEsc);

const secpPkHex = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
const slhPkHex = Buffer.from(kpMain.publicKey).toString('hex');
const escPkHex = Buffer.from(kpEsc.publicKey).toString('hex');
const escPkHashHex = hash256Buf(kpEsc.publicKey).toString('hex');

const baseSpec = {
  profile: 'hybrid',
  legs: [
    { kind: 'secp256k1', pubkeyHex: secpPkHex },
    { kind: 'slhdsa-128s', pubkeyHex: slhPkHex },
  ],
  escapePqKind: 'slhdsa-128s',
  escapePkHashHex: escPkHashHex,
};

const comp32 = cs.compileUniversalVault({ ...baseSpec, lockingType: 'p2sh32' });
const comp20 = cs.compileUniversalVault({ ...baseSpec, lockingType: 'p2sh20' });

// Hybrid branch concrete witness (mid -> M = SHA256(mid))
const mid = new Uint8Array(32);
for (let i = 0; i < 32; i++) mid[i] = (0xa0 + i) & 0xff;
const mHybrid = new Uint8Array(sha256Buf(mid));
const slhSigMain = slh.slhdsaSign(kpMain.secretKey, mHybrid, { deterministic: true });
if (!slh.slhdsaVerifyMessage(kpMain.publicKey, slhSigMain, mHybrid)) {
  throw new Error('Native slhdsaVerifyMessage (hybrid) failed');
}

// Escape branch concrete transaction & real 'HYB-MIG\\x02' digest + SLH-DSA signature
const makeEscapeWitness = (lockingBytecode) => {
  const tx = {
    version: 2,
    inputs: [
      {
        outpointTransactionHash: new Uint8Array(32).fill(0x11),
        outpointIndex: 0,
        unlockingBytecode: new Uint8Array(0),
        sequenceNumber: 0xffffffff,
      },
    ],
    outputs: [
      {
        valueSatoshis: 10000n,
        lockingBytecode: Uint8Array.of(0x51),
      },
    ],
    locktime: 0,
  };
  const sourceOutputs = [
    {
      valueSatoshis: 20000n,
      lockingBytecode,
    },
  ];
  const digest = cs.computeHybMigV2Digest(tx, sourceOutputs, 0);
  const sig = slh.slhdsaSign(kpEsc.secretKey, digest, { deterministic: true });
  if (!slh.slhdsaVerifyMessage(kpEsc.publicKey, sig, digest)) {
    throw new Error('Native slhdsaVerifyMessage (escape) failed');
  }
  return {
    digestHex: Buffer.from(digest).toString('hex'),
    sigHex: Buffer.from(sig).toString('hex'),
  };
};

const escWit32 = makeEscapeWitness(comp32.lockingScript);
const escWit20 = makeEscapeWitness(comp20.lockingScript);

const compoundPk = cs.buildUniversalCompoundPubkey(
  Uint8Array.from(Buffer.from(secpPkHex, 'hex')),
  'slhdsa-128s',
  kpMain.publicKey
);

console.log(JSON.stringify({
  redeem32Hex: comp32.redeemScriptHex,
  redeem20Hex: comp20.redeemScriptHex,
  locking32Hex: comp32.lockingScriptHex,
  locking20Hex: comp20.lockingScriptHex,
  hybridPrefixHex: Buffer.from(cs.buildHybridPrefix().toBytes()).toString('hex'),
  slhdsaInitHex: Buffer.from(cs.buildHybridSlhdsaInit().toBytes()).toString('hex'),
  slhdsaCdsCoreHex: Buffer.from(cs.buildHybridSlhdsaCdsCore().toBytes()).toString('hex'),
  slhdsaCdsBodyHex: Buffer.from(cs.getCanonicalHybridSlhdsaCdsBodyBytes()).toString('hex'),
  verifierBodyHex: Buffer.from(cs.getCanonicalHybridVerifierBodyBytes()).toString('hex'),
  escapeBuilderHex: Buffer.from(cs.getCanonicalHybridEscapeBuilderBytes()).toString('hex'),
  compoundPkHex: Buffer.from(compoundPk).toString('hex'),
  compoundPkHashHex: hash256Buf(compoundPk).toString('hex'),
  secpPkHex,
  slhPkHex,
  escPkHex,
  escPkHashHex,
  midHex: Buffer.from(mid).toString('hex'),
  slhSigMainHex: Buffer.from(slhSigMain).toString('hex'),
  escDigest32Hex: escWit32.digestHex,
  escSig32Hex: escWit32.sigHex,
  escDigest20Hex: escWit20.digestHex,
  escSig20Hex: escWit20.sigHex,
}));
"""
    env = dict(os.environ)
    env["PQVAULT_REPO_ROOT"] = str(REPO_ROOT)
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", node_script],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(proc.stdout.strip().splitlines()[-1])

    rdm32 = bytes.fromhex(data["redeem32Hex"])
    rdm20 = bytes.fromhex(data["redeem20Hex"])
    lock32 = bytes.fromhex(data["locking32Hex"])
    lock20 = bytes.fromhex(data["locking20Hex"])
    prefix = bytes.fromhex(data["hybridPrefixHex"])
    slh_init = bytes.fromhex(data["slhdsaInitHex"])
    slh_core = bytes.fromhex(data["slhdsaCdsCoreHex"])
    slh_body = bytes.fromhex(data["slhdsaCdsBodyHex"])
    vbody = bytes.fromhex(data["verifierBodyHex"])
    esc_builder = bytes.fromhex(data["escapeBuilderHex"])
    compound_pk = bytes.fromhex(data["compoundPkHex"])
    compound_pk_hash = bytes.fromhex(data["compoundPkHashHex"])
    esc_pk_hash = bytes.fromhex(data["escPkHashHex"])

    # Strict byte-length and SHA-256 assertions against live production compiler
    assert len(rdm32) == EXPECTED_REDEEM_LEN, f"rdm32 len {len(rdm32)} != {EXPECTED_REDEEM_LEN}"
    assert len(rdm20) == EXPECTED_REDEEM_LEN, f"rdm20 len {len(rdm20)} != {EXPECTED_REDEEM_LEN}"
    assert rdm32[0:12] == EXPECTED_P2SH32_PREAMBLE, "P2SH32 preamble mismatch"
    assert rdm20[0:12] == EXPECTED_P2SH20_PREAMBLE, "P2SH20 preamble mismatch"
    assert rdm32[12:] == rdm20[12:], "P2SH32 and P2SH20 router bodies differ after preamble"

    assert len(prefix) == EXPECTED_HYBRID_PREFIX_LEN
    assert hashlib.sha256(prefix).hexdigest() == EXPECTED_HYBRID_PREFIX_SHA256
    assert len(slh_init) == EXPECTED_SLHDSA_INIT_LEN
    assert hashlib.sha256(slh_init).hexdigest() == EXPECTED_SLHDSA_INIT_SHA256
    assert len(slh_core) == EXPECTED_SLHDSA_CDS_CORE_LEN
    assert hashlib.sha256(slh_core).hexdigest() == EXPECTED_SLHDSA_CDS_CORE_SHA256
    assert len(slh_body) == EXPECTED_SLHDSA_CDS_BODY_LEN
    assert hashlib.sha256(slh_body).hexdigest() == EXPECTED_SLHDSA_CDS_BODY_SHA256
    assert slh_body == slh_init + slh_core
    assert len(vbody) == EXPECTED_VERIFIER_BODY_LEN
    assert hashlib.sha256(vbody).hexdigest() == EXPECTED_VERIFIER_BODY_SHA256
    assert vbody == bytes([0x58]) + prefix + slh_body  # OP_8 || hybrid_prefix || slhdsa_cds_body
    assert len(esc_builder) == EXPECTED_ESCAPE_BUILDER_LEN
    assert hashlib.sha256(esc_builder).hexdigest() == EXPECTED_ESCAPE_BUILDER_SHA256

    # Assert exact layout inside 317 B router
    assert rdm32[12:16] == bytes([OP_DUP, OP_SIZE, OP_EQUALVERIFY, OP_IF])
    assert rdm32[16:22] == bytes.fromhex("000220038088")  # <0> <800> OP_NUM2BIN OP_EQUALVERIFY
    assert rdm32[104:160] == prefix
    assert rdm32[170:176] == bytes.fromhex("000220038088")  # <0> <800> OP_NUM2BIN OP_EQUALVERIFY

    # Locate fn_merkle (0x534c4810) and fn_wots (0x534c4811) inside slhdsa_init
    init_instrs = disassemble(slh_init)
    fn_merkle_code: Optional[bytes] = None
    fn_wots_code: Optional[bytes] = None
    wots_table_end = None
    for i, ins in enumerate(init_instrs):
        if ins.opcode == OP_DEFINE:
            fid = init_instrs[i - 1].push_data
            if fid == SLH_FN_PREFIX + b"\x00":
                wots_table_end = ins.next_offset
            elif fid == SLH_FN_PREFIX + b"\x10":
                fn_merkle_code = init_instrs[i - 2].push_data
            elif fid == SLH_FN_PREFIX + b"\x11":
                fn_wots_code = init_instrs[i - 2].push_data
    assert wots_table_end == 70
    assert fn_merkle_code is not None and len(fn_merkle_code) == 66
    assert fn_wots_code is not None and len(fn_wots_code) == 143

    return {
        "redeem32": rdm32,
        "redeem20": rdm20,
        "locking32": lock32,
        "locking20": lock20,
        "hybrid_prefix": prefix,
        "slhdsa_init": slh_init,
        "slhdsa_cds_core": slh_core,
        "slhdsa_cds_body": slh_body,
        "verifier_body": vbody,
        "escape_builder": esc_builder,
        "wots_table_code": slh_init[0:70],
        "fn_merkle": fn_merkle_code,
        "fn_wots": fn_wots_code,
        "compound_pk": compound_pk,
        "compound_pk_hash": compound_pk_hash,
        "secp_pk": bytes.fromhex(data["secpPkHex"]),
        "slh_pk": bytes.fromhex(data["slhPkHex"]),
        "esc_pk": bytes.fromhex(data["escPkHex"]),
        "esc_pk_hash": esc_pk_hash,
        "mid": bytes.fromhex(data["midHex"]),
        "slh_sig_main": bytes.fromhex(data["slhSigMainHex"]),
        "esc_digest32": bytes.fromhex(data["escDigest32Hex"]),
        "esc_sig32": bytes.fromhex(data["escSig32Hex"]),
        "esc_digest20": bytes.fromhex(data["escDigest20Hex"]),
        "esc_sig20": bytes.fromhex(data["escSig20Hex"]),
    }


# =============================================================================
# Introspection-Aware Symbolic CashVM Subclass (for 118 B `escape_builder`)
# =============================================================================


@dataclass
class SymTxInput:
    outpoint_txhash: SymVal       # 32 B
    outpoint_index: SymVal        # num in [0, 2^32 - 1]
    utxo_value: SymVal            # num in [0, 2^63 - 1]
    sequence: SymVal              # num in [0, 2^32 - 1]
    utxo_token_amount: SymVal     # num in [0, 2^63 - 1]
    utxo_bytecode: SymVal         # bytes
    utxo_token_category: SymVal   # bytes (0, 32, or 33 B)
    utxo_token_commitment: SymVal # bytes


@dataclass
class SymTxOutput:
    value: SymVal                 # num in [0, 2^63 - 1]
    token_amount: SymVal          # num in [0, 2^63 - 1]
    bytecode: SymVal              # bytes
    token_category: SymVal        # bytes
    token_commitment: SymVal      # bytes


@dataclass
class SymTxEnv:
    version: SymVal               # num in [-2^31, 2^31 - 1]
    locktime: SymVal              # num in [0, 2^32 - 1]
    input_index: int
    inputs: List[SymTxInput]
    outputs: List[SymTxOutput]


class IntrospectionSymbolicCashVM(SymbolicCashVM):
    """Extends `SymbolicCashVM` with full symbolic native transaction introspection."""

    def __init__(self, *args, sym_tx: Optional[SymTxEnv] = None, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.sym_tx = sym_tx

    def _step_op(self, op: int, state: SymState, path_cond: z3.BoolRef) -> None:
        if self.sym_tx is not None:
            tx = self.sym_tx
            st = state.stack
            if op == OP_TXVERSION:
                st.append(tx.version)
                return
            if op == OP_TXINPUTCOUNT:
                st.append(SymVal.const_num(len(tx.inputs)))
                return
            if op == OP_TXOUTPUTCOUNT:
                st.append(SymVal.const_num(len(tx.outputs)))
                return
            if op == OP_TXLOCKTIME:
                st.append(tx.locktime)
                return
            if op == OP_INPUTINDEX:
                st.append(SymVal.const_num(tx.input_index))
                return
            if op in (
                OP_OUTPOINTTXHASH,
                OP_OUTPOINTINDEX,
                OP_UTXOVALUE,
                OP_UTXOBYTECODE,
                OP_INPUTSEQUENCENUMBER,
                OP_UTXOTOKENAMOUNT,
                OP_UTXOTOKENCATEGORY,
                OP_UTXOTOKENCOMMITMENT,
            ):
                idx = st.pop().concrete_num_or_none()
                assert idx is not None and 0 <= idx < len(tx.inputs)
                inp = tx.inputs[idx]
                mapping = {
                    OP_OUTPOINTTXHASH: inp.outpoint_txhash,
                    OP_OUTPOINTINDEX: inp.outpoint_index,
                    OP_UTXOVALUE: inp.utxo_value,
                    OP_UTXOBYTECODE: inp.utxo_bytecode,
                    OP_INPUTSEQUENCENUMBER: inp.sequence,
                    OP_UTXOTOKENAMOUNT: inp.utxo_token_amount,
                    OP_UTXOTOKENCATEGORY: inp.utxo_token_category,
                    OP_UTXOTOKENCOMMITMENT: inp.utxo_token_commitment,
                }
                st.append(mapping[op])
                return
            if op in (
                OP_OUTPUTVALUE,
                OP_OUTPUTTOKENAMOUNT,
                OP_OUTPUTBYTECODE,
                OP_OUTPUTTOKENCATEGORY,
                OP_OUTPUTTOKENCOMMITMENT,
            ):
                idx = st.pop().concrete_num_or_none()
                assert idx is not None and 0 <= idx < len(tx.outputs)
                out = tx.outputs[idx]
                mapping = {
                    OP_OUTPUTVALUE: out.value,
                    OP_OUTPUTTOKENAMOUNT: out.token_amount,
                    OP_OUTPUTBYTECODE: out.bytecode,
                    OP_OUTPUTTOKENCATEGORY: out.token_category,
                    OP_OUTPUTTOKENCOMMITMENT: out.token_commitment,
                }
                st.append(mapping[op])
                return
        super()._step_op(op, state, path_cond)


# =============================================================================
# Independent NIST FIPS 205 Symbolic Reference Specifications (SLH-DSA-SHA2-128s)
# =============================================================================


def fips205_t1(oracle: SymCryptoOracle, prefix85: z3.BitVecRef, hash_addr_byte: int, node16: z3.BitVecRef) -> z3.BitVecRef:
    """NIST FIPS 205 `F(PK.seed, ADRS, node) = trunc_16(SHA256(PK.seed||0^48||ADRS^c[0:21]||hash_addr||node))`."""
    inp102 = z3.Concat(prefix85, z3.BitVecVal(hash_addr_byte, 8), node16)
    return z3.Extract(255, 128, oracle.sha256(inp102, 102))


def fips205_wots_chain(
    oracle: SymCryptoOracle, prefix85: z3.BitVecRef, tmp16: z3.BitVecRef, start_d: int
) -> z3.BitVecRef:
    """NIST FIPS 205 Algorithm 5 `chain(X, i=start_d, s=15-start_d, PK.seed, ADRS)`."""
    cur = tmp16
    for addr in range(start_d, 15):
        cur = fips205_t1(oracle, prefix85, addr, cur)
    return cur


def fips205_compute_root(
    oracle: SymCryptoOracle,
    adrs_prefix78: z3.BitVecRef,
    auth_path: z3.BitVecRef,
    leaf_idx_u32: z3.BitVecRef,
    leaf_node16: z3.BitVecRef,
    height: int,
) -> z3.BitVecRef:
    """Independent NIST FIPS 205 `computeRoot` (Algorithms 14/16/17)."""
    node = leaf_node16
    total_auth_bits = height * 128
    for k in range(height):
        hi = total_auth_bits - 1 - k * 128
        lo = hi - 127
        auth_k = z3.Extract(hi, lo, auth_path)
        bit_k = z3.Extract(k, k, leaf_idx_u32) == z3.BitVecVal(1, 1)
        tree_height_be4 = z3.BitVecVal(k + 1, 32)
        tree_index_be4 = z3.LShR(leaf_idx_u32, k + 1)
        children32 = z3.If(bit_k, z3.Concat(auth_k, node), z3.Concat(node, auth_k))
        inp118 = z3.Concat(adrs_prefix78, tree_height_be4, tree_index_be4, children32)
        node = z3.Extract(255, 128, oracle.sha256(inp118, 118))
    return node


def fips205_wots_digits(msg16: z3.BitVecRef) -> Tuple[List[z3.BitVecRef], z3.BitVecRef]:
    """Independent NIST FIPS 205 Algorithm 7 (`wots_pkFromSig`) digit & checksum spec."""
    nibbles: List[z3.BitVecRef] = []
    csum = z3.BitVecVal(0, 16)
    for i in range(32):
        hi = 127 - 4 * i
        lo = hi - 3
        nib = z3.ZeroExt(4, z3.Extract(hi, lo, msg16))
        nibbles.append(nib)
        csum = csum + (z3.BitVecVal(15, 16) - z3.ZeroExt(8, nib))
    c0 = z3.Extract(11, 8, csum)
    c1 = z3.Extract(7, 4, csum)
    c2 = z3.Extract(3, 0, csum)
    nibbles.extend([z3.ZeroExt(4, c0), z3.ZeroExt(4, c1), z3.ZeroExt(4, c2)])
    return nibbles, csum


def hyb_mig_v2_spec(oracle: SymCryptoOracle, tx: SymTxEnv) -> z3.BitVecRef:
    """Independent symbolic specification of `'HYB-MIG\\x02'` full-TX rolling-hash digest."""

    def le_bytes(val: SymVal, size: int) -> z3.BitVecRef:
        num, _ = val.as_num()
        bv, _ = sym_num2bin(num, size)
        assert bv is not None
        return bv

    # Input rolling hash: i = n_in - 1 down to 0
    acc_in: Optional[z3.BitVecRef] = None
    acc_in_len = 0
    for i in range(len(tx.inputs) - 1, -1, -1):
        inp = tx.inputs[i]
        txh_bv, txh_len = inp.outpoint_txhash.as_bytes()
        assert txh_bv is not None and txh_len == 32
        spk_bv, spk_len = inp.utxo_bytecode.as_bytes()
        cat_bv, cat_len = inp.utxo_token_category.as_bytes()
        com_bv, com_len = inp.utxo_token_commitment.as_bytes()
        parts: List[z3.BitVecRef] = []
        if acc_in is not None:
            parts.append(acc_in)
        parts.extend([
            txh_bv,
            le_bytes(inp.outpoint_index, 5),
            le_bytes(inp.utxo_value, 8),
            le_bytes(inp.sequence, 5),
            le_bytes(inp.utxo_token_amount, 8),
            oracle.sha256(spk_bv, spk_len),
            oracle.sha256(cat_bv, cat_len),
            oracle.sha256(com_bv, com_len),
        ])
        preimage_len = acc_in_len + 32 + 5 + 8 + 5 + 8 + 32 + 32 + 32
        acc_in = oracle.sha256(z3.Concat(*parts), preimage_len)
        acc_in_len = 32
    assert acc_in is not None

    # Output rolling hash: j = n_out - 1 down to 0
    acc_out: Optional[z3.BitVecRef] = None
    acc_out_len = 0
    for j in range(len(tx.outputs) - 1, -1, -1):
        out = tx.outputs[j]
        spk_bv, spk_len = out.bytecode.as_bytes()
        cat_bv, cat_len = out.token_category.as_bytes()
        com_bv, com_len = out.token_commitment.as_bytes()
        parts = []
        if acc_out is not None:
            parts.append(acc_out)
        parts.extend([
            le_bytes(out.value, 8),
            le_bytes(out.token_amount, 8),
            oracle.sha256(spk_bv, spk_len),
            oracle.sha256(cat_bv, cat_len),
            oracle.sha256(com_bv, com_len),
        ])
        preimage_len = acc_out_len + 8 + 8 + 32 + 32 + 32
        acc_out = oracle.sha256(z3.Concat(*parts), preimage_len)
        acc_out_len = 32
    assert acc_out is not None

    curr = tx.inputs[tx.input_index]
    curr_txh, _ = curr.outpoint_txhash.as_bytes()
    assert curr_txh is not None
    domain_bv = z3.BitVecVal(int.from_bytes(HYB_MIG_V2_DOMAIN, "big"), 8 * 8)
    final_preimage = z3.Concat(
        domain_bv,
        le_bytes(tx.version, 5),
        le_bytes(tx.locktime, 5),
        le_bytes(SymVal.const_num(tx.input_index), 4),
        le_bytes(SymVal.const_num(len(tx.inputs)), 4),
        le_bytes(SymVal.const_num(len(tx.outputs)), 4),
        curr_txh,
        le_bytes(curr.outpoint_index, 5),
        acc_in,
        acc_out,
    )
    assert final_preimage.size() == 131 * 8
    return oracle.sha256(final_preimage, 131)


# =============================================================================
# THEOREM 1: P2SH32 & P2SH20 Self-Pinning Preambles & Cross-Format Non-Replay
# =============================================================================


def prove_theorem_1_preambles(ctx: Dict[str, object]) -> ProofResult:
    t0 = time.perf_counter()
    rdm32: bytes = ctx["redeem32"]  # type: ignore[assignment]
    rdm20: bytes = ctx["redeem20"]  # type: ignore[assignment]

    oracle = SymCryptoOracle()

    # 1a. P2SH32 self-pinning preamble (12 B: 02aa20c1aa01877e7ec0c788)
    utxo35 = z3.BitVec("utxo_p2sh32", 35 * 8)
    vm32 = SymbolicCashVM(
        oracle=oracle,
        active_bytecode=SymVal.const_bytes(rdm32),
        utxo_bytecode=SymVal.from_bv_bytes(utxo35, 35),
        input_index=0,
    )
    st32 = SymState(stack=[])
    vm32.run(rdm32[0:12], st32)
    assert len(st32.stack) == 0 and len(st32.altstack) == 0 and len(st32.aborts) == 0
    g32 = z3.And([g for _, g in st32.guards])
    exp32 = z3.Concat(
        z3.BitVecVal(0xAA20, 16),
        oracle.hash256(SymVal.const_bytes(rdm32).bv, len(rdm32)),
        z3.BitVecVal(0x87, 8),
    )
    s = z3.Solver()
    s.add(g32 != (utxo35 == exp32))
    ok, msg = _check_unsat(s, "P2SH32 preamble equiv")
    if not ok:
        return ProofResult("Theorem 1 (P2SH32 & P2SH20 Self-Pin Preambles)", False, msg, "UNSAT", time.perf_counter() - t0, "")

    # 1b. P2SH20 self-pinning preamble (12 B: 02a914c1a901877e7ec0c788)
    utxo23 = z3.BitVec("utxo_p2sh20", 23 * 8)
    vm20 = SymbolicCashVM(
        oracle=oracle,
        active_bytecode=SymVal.const_bytes(rdm20),
        utxo_bytecode=SymVal.from_bv_bytes(utxo23, 23),
        input_index=0,
    )
    st20 = SymState(stack=[])
    vm20.run(rdm20[0:12], st20)
    assert len(st20.stack) == 0 and len(st20.altstack) == 0 and len(st20.aborts) == 0
    g20 = z3.And([g for _, g in st20.guards])
    exp20 = z3.Concat(
        z3.BitVecVal(0xA914, 16),
        oracle.hash160(SymVal.const_bytes(rdm20).bv, len(rdm20)),
        z3.BitVecVal(0x87, 8),
    )
    s = z3.Solver()
    s.add(g20 != (utxo23 == exp20))
    ok, msg = _check_unsat(s, "P2SH20 preamble equiv")
    if not ok:
        return ProofResult("Theorem 1 (P2SH32 & P2SH20 Self-Pin Preambles)", False, msg, "UNSAT", time.perf_counter() - t0, "")

    # 1c. Cross-format non-replayability:
    #     - P2SH32 preamble against ANY 23 B P2SH20 UTXO lockingScript -> UNSAT
    #     - P2SH20 preamble against ANY 35 B P2SH32 UTXO lockingScript -> UNSAT
    vm32_on_20 = SymbolicCashVM(
        oracle=oracle,
        active_bytecode=SymVal.const_bytes(rdm32),
        utxo_bytecode=SymVal.from_bv_bytes(utxo23, 23),
        input_index=0,
    )
    st32_on_20 = SymState(stack=[])
    vm32_on_20.run(rdm32[0:12], st32_on_20)
    s_cross1 = z3.Solver()
    s_cross1.add(z3.And([g for _, g in st32_on_20.guards]))
    ok, msg = _check_unsat(s_cross1, "P2SH32 preamble on P2SH20 UTXO")
    if not ok:
        return ProofResult("Theorem 1 (P2SH32 & P2SH20 Self-Pin Preambles)", False, msg, "UNSAT", time.perf_counter() - t0, "")

    vm20_on_32 = SymbolicCashVM(
        oracle=oracle,
        active_bytecode=SymVal.const_bytes(rdm20),
        utxo_bytecode=SymVal.from_bv_bytes(utxo35, 35),
        input_index=0,
    )
    st20_on_32 = SymState(stack=[])
    vm20_on_32.run(rdm20[0:12], st20_on_32)
    s_cross2 = z3.Solver()
    s_cross2.add(z3.And([g for _, g in st20_on_32.guards]))
    ok, msg = _check_unsat(s_cross2, "P2SH20 preamble on P2SH32 UTXO")
    if not ok:
        return ProofResult("Theorem 1 (P2SH32 & P2SH20 Self-Pin Preambles)", False, msg, "UNSAT", time.perf_counter() - t0, "")

    dt = time.perf_counter() - t0
    return ProofResult(
        name="Theorem 1 (P2SH32 & P2SH20 Self-Pin Preambles)",
        passed=True,
        status="UNSAT",
        expected="UNSAT",
        elapsed_s=dt,
        details=(
            "Both 12 B preambles (`02aa20c1aa01877e7ec0c788` & `02a914c1a901877e7ec0c788`) exact iff UTXO lock match, "
            "stack 0->0, cross-format replay UNSAT"
        ),
    )


# =============================================================================
# THEOREM 2: Canonical Branch-Flag Guard (`OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF`)
# =============================================================================


def prove_theorem_2_branch_guard(ctx: Dict[str, object]) -> ProofResult:
    t0 = time.perf_counter()
    rdm32: bytes = ctx["redeem32"]  # type: ignore[assignment]
    guard_bytes = rdm32[12:15]  # OP_DUP OP_SIZE OP_EQUALVERIFY
    assert guard_bytes == bytes([OP_DUP, OP_SIZE, OP_EQUALVERIFY])
    assert rdm32[15] == OP_IF

    # 2a. Execute REAL `rdm32[12:15]` symbolically for every byte length L = 0..16
    #     under exact BCH `CastToBool` WITHOUT `MINIMALIF`.
    oracle = SymCryptoOracle()
    for L in range(0, 17):
        flag_val = SymVal.const_bytes(b"") if L == 0 else SymVal.sym_bytes(f"flag_L{L}", L)
        st = SymState(stack=[flag_val])
        SymbolicCashVM(oracle=oracle).run(guard_bytes, st)
        assert len(st.stack) == 1 and len(st.altstack) == 0 and len(st.aborts) == 0

        guard_ok = z3.And([g for _, g in st.guards])
        enters_hybrid = sym_cast_to_bool(st.stack[0])
        enters_escape = z3.Not(enters_hybrid)

        is_exact_01 = (flag_val.bv == z3.BitVecVal(0x01, 8)) if L == 1 else z3.BoolVal(False)
        is_exact_empty = z3.BoolVal(True) if L == 0 else z3.BoolVal(False)

        s = z3.Solver()
        s.add(
            z3.Or(
                z3.And(guard_ok, enters_hybrid, z3.Not(is_exact_01)),
                z3.And(guard_ok, enters_escape, z3.Not(is_exact_empty)),
                z3.And(is_exact_01, z3.Not(z3.And(guard_ok, enters_hybrid))),
                z3.And(is_exact_empty, z3.Not(z3.And(guard_ok, enters_escape))),
            )
        )
        ok, msg = _check_unsat(s, f"branch guard L={L}")
        if not ok:
            return ProofResult("Theorem 2 (Canonical Branch-Flag Guard)", False, msg, "UNSAT", time.perf_counter() - t0, "")

    # 2b. Universal mathematical proof for ALL L in [2, 10000] (MAX_SCRIPT_ELEMENT_SIZE):
    #     minimal ScriptNum encoding length `enc_len(L)` for positive L:
    #       L in [1, 127]      -> 1 B
    #       L in [128, 32767]  -> 2 B
    #     Therefore for ALL L in [2, 10000], enc_len(L) != L => OP_EQUALVERIFY is ALWAYS False!
    s_all = z3.Solver()
    L_int = z3.Int("L_int")
    enc_len = z3.If(L_int <= 127, 1, 2)
    s_all.add(L_int >= 2, L_int <= 10_000, enc_len == L_int)
    ok, msg = _check_unsat(s_all, "universal L in [2, 10000]")
    if not ok:
        return ProofResult("Theorem 2 (Canonical Branch-Flag Guard)", False, msg, "UNSAT", time.perf_counter() - t0, "")

    dt = time.perf_counter() - t0
    return ProofResult(
        name="Theorem 2 (Canonical Branch-Flag Guard)",
        passed=True,
        status="UNSAT",
        expected="UNSAT",
        elapsed_s=dt,
        details=(
            "`OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF` forces exact `0x01` on branch <1> and exact `''` on branch <0> "
            "(all L=0..16 symbolic + universal L in [2..10,000], without MINIMALIF)"
        ),
    )


# =============================================================================
# THEOREM 3: Branch <1> Hybrid CS+CDS + 56 B `hybrid_prefix` + Quantum Soundness
# =============================================================================


def build_branch1_router_sym(
    branch1_code: bytes,
    active_bytecode: bytes,
    compound_sig_len: int,
    compound_pk_len: int,
    mid_len: int,
    filler_len: int,
    oracle: SymCryptoOracle,
    cds_body_len: int = EXPECTED_SLHDSA_CDS_BODY_LEN,
) -> Tuple[SymState, Dict[str, object]]:
    """
    Symbolically execute Branch <1> of the 317 B router (`rdm[16:169]`) up through
    `<'HYB-CDS'> OP_INVOKE` (using a compositional invoke hook for `'HYB-CDS'`) on
    symbolic witness `[compound_sig, mid, compound_pk, cds_body, filler]`.
    """
    compound_sig = SymVal.const_bytes(b"") if compound_sig_len == 0 else SymVal.sym_bytes("compound_sig", compound_sig_len)
    mid = SymVal.sym_bytes("mid", mid_len)
    compound_pk = SymVal.sym_bytes("compound_pk", compound_pk_len)
    cds_body = SymVal.sym_bytes("cds_body", cds_body_len)
    filler = SymVal.sym_bytes("filler", filler_len)

    # Note: OP_DEFINE requires concrete bytes for fn_table in SymbolicCashVM;
    # we keep `cds_body` symbolic through `OP_DUP OP_SHA256 <hash> OP_EQUALVERIFY`,
    # and handle `OP_DEFINE` + `OP_INVOKE` cleanly via the live bytecode.
    # Specifically, split `branch1_code` around `OP_DEFINE` (offset 50..51 in branch1 = 66..67 in rdm32)!
    # Inside branch1 (`rdm[16:169]`):
    #   [0:6]     filler check
    #   [6:42]    OP_DUP OP_SHA256 <32B hash> OP_EQUALVERIFY
    #   [42:51]   <'HYB-CDS'> OP_DEFINE
    #   [51:144]  pk_hash check + OP_8 + 56 B hybrid_prefix
    #   [144:153] <'HYB-CDS'> OP_INVOKE
    assert branch1_code[50] == OP_DEFINE
    assert branch1_code[42:50] == bytes([7]) + FN_HYB_CDS
    assert branch1_code[-9:-1] == bytes([7]) + FN_HYB_CDS

    invoked_args: List[List[SymVal]] = []
    hyb_cds_res = z3.Bool("hyb_cds_result")

    def hyb_cds_hook(_fid: bytes, st_in: SymState, _o: SymCryptoOracle) -> None:
        assert len(st_in.stack) == 3, f"HYB-CDS expected 3 stack args, got {len(st_in.stack)}"
        assert len(st_in.altstack) == 0, f"HYB-CDS non-empty altstack: {len(st_in.altstack)}"
        pk_arg = st_in.stack.pop()
        msg_arg = st_in.stack.pop()
        sig_arg = st_in.stack.pop()
        invoked_args.append([sig_arg, msg_arg, pk_arg])
        st_in.stack.append(
            SymVal.from_bv_num(z3.If(hyb_cds_res, z3.BitVecVal(1, SYM_NUM_BITS), z3.BitVecVal(0, SYM_NUM_BITS)))
        )

    vm = SymbolicCashVM(
        oracle=oracle,
        active_bytecode=SymVal.const_bytes(active_bytecode),
        input_index=0,
        invoke_hooks={FN_HYB_CDS: hyb_cds_hook},
    )
    st = SymState(stack=[compound_sig, mid, compound_pk, cds_body, filler])
    # Execute filler check + SHA256 commitment check on symbolic `cds_body`
    vm.run(branch1_code[0:42], st)
    # Consume `cds_body` via OP_DEFINE under FN_HYB_CDS (identical stack effect: pops body, registers FN_HYB_CDS)
    defined_body = st.stack.pop()
    assert defined_body is cds_body
    # Execute pk_hash check + OP_8 + 56 B hybrid_prefix + <'HYB-CDS'> OP_INVOKE
    vm.run(branch1_code[51:], st)

    return st, {
        "compound_sig": compound_sig,
        "mid": mid,
        "compound_pk": compound_pk,
        "cds_body": cds_body,
        "filler": filler,
        "invoked_args": invoked_args,
        "hyb_cds_res": hyb_cds_res,
    }


def prove_theorem_3_hybrid_branch(ctx: Dict[str, object]) -> ProofResult:
    t0 = time.perf_counter()
    rdm32: bytes = ctx["redeem32"]  # type: ignore[assignment]
    prefix: bytes = ctx["hybrid_prefix"]  # type: ignore[assignment]
    compound_pk_hash: bytes = ctx["compound_pk_hash"]  # type: ignore[assignment]
    slh_body: bytes = ctx["slhdsa_cds_body"]  # type: ignore[assignment]
    slh_body_sha256 = hashlib.sha256(slh_body).digest()

    branch1 = rdm32[16:169]
    oracle = SymCryptoOracle()

    # 3a. Non-empty compound_sig (7,922 B) full symbolic proof of Branch <1>
    st1, v1 = build_branch1_router_sym(branch1, rdm32, 7922, 66, 32, 800, oracle)
    assert len(st1.stack) == 1 and len(st1.altstack) == 0 and len(st1.aborts) == 0
    invoked = v1["invoked_args"]
    assert len(invoked) == 1
    out_pq_sig, out_msg, out_pq_pk = invoked[0]
    out_sig_bv, out_sig_len = out_pq_sig.as_bytes()
    out_msg_bv, out_msg_len = out_msg.as_bytes()
    out_pk_bv, out_pk_len = out_pq_pk.as_bytes()
    assert (out_sig_len, out_msg_len, out_pk_len) == (7856, 32, 32)

    all_guards = z3.And([g for _, g in st1.guards])
    ab_hash = oracle.hash256(SymVal.const_bytes(rdm32).bv, len(rdm32))
    csig_bv = v1["compound_sig"].bv
    cpk_bv = v1["compound_pk"].bv
    mid_bv = v1["mid"].bv
    fil_bv = v1["filler"].bv
    cds_bv = v1["cds_body"].bv

    secp_pk33 = z3.Extract(66 * 8 - 1, 33 * 8, cpk_bv)
    tag_byte = z3.Extract(33 * 8 - 1, 32 * 8, cpk_bv)
    slh_pk32 = z3.Extract(32 * 8 - 1, 0, cpk_bv)

    sig_tag = z3.Extract(7922 * 8 - 1, 7921 * 8, csig_bv)
    schnorr64 = z3.Extract(7921 * 8 - 1, 7857 * 8, csig_bv)
    slh_sig7856 = z3.Extract(7857 * 8 - 1, 8, csig_bv)
    ht1 = z3.Extract(7, 0, csig_bv)
    schnorr65 = z3.Concat(schnorr64, ht1)

    spec_holds = z3.And(
        fil_bv == z3.BitVecVal(0, 800 * 8),
        oracle.sha256(cds_bv, EXPECTED_SLHDSA_CDS_BODY_LEN)
        == z3.BitVecVal(int.from_bytes(slh_body_sha256, "big"), 256),
        oracle.hash256(cpk_bv, 66) == z3.BitVecVal(int.from_bytes(compound_pk_hash, "big"), 256),
        tag_byte == z3.BitVecVal(0x08, 8),
        sig_tag == z3.BitVecVal(0x40, 8),
        oracle.checksig(schnorr65, 65, secp_pk33, 33, ab_hash),
        oracle.checkdatasig(schnorr64, 64, mid_bv, 32, secp_pk33, 33),
    )
    spec_outputs = z3.And(
        out_sig_bv == slh_sig7856,
        out_msg_bv == oracle.sha256(mid_bv, 32),
        out_pk_bv == slh_pk32,
    )

    s1 = z3.Solver()
    s1.add(
        z3.Or(
            z3.And(all_guards, z3.Not(z3.And(spec_holds, spec_outputs))),
            z3.And(spec_holds, z3.Not(all_guards)),
        )
    )
    ok, msg = _check_unsat(s1, "Branch <1> non-empty hybrid_prefix & router")
    if not ok:
        return ProofResult("Theorem 3 (Branch <1> Hybrid CS+CDS & Quantum Binding)", False, msg, "UNSAT", time.perf_counter() - t0, "3a")

    # 3b. Strict `>1 B` `pq_sig` NULLFAIL guard inside `hybrid_prefix`:
    #     A non-empty 66 B `compound_sig` (`0x40 || schnorr64 || ht1`, empty `pq_sig`) MUST be rejected (`UNSAT`)!
    st_empty_pq, _ = build_branch1_router_sym(branch1, rdm32, 66, 66, 32, 800, oracle)
    s_epq = z3.Solver()
    s_epq.add(z3.And([g for _, g in st_empty_pq.guards]))
    ok, msg = _check_unsat(s_epq, "66B compound_sig with empty pq_sig rejected")
    if not ok:
        return ProofResult("Theorem 3 (Branch <1> Hybrid CS+CDS & Quantum Binding)", False, msg, "UNSAT", time.perf_counter() - t0, "3b")

    # 3c. Empty `compound_sig` (0 B) strict NULLFAIL passthrough in `hybrid_prefix`:
    #     Passes `[b"", mid32, compound_pk]` cleanly to `'HYB-CDS'` (no CHECKSIG/CDS abort, empty altstack)!
    st_empty_sig, v_es = build_branch1_router_sym(branch1, rdm32, 0, 66, 32, 800, oracle)
    assert len(st_empty_sig.stack) == 1 and len(st_empty_sig.altstack) == 0 and len(st_empty_sig.aborts) == 0
    es_sig, es_msg, es_pk = v_es["invoked_args"][0]
    assert es_sig.as_bytes()[1] == 0
    assert es_msg.as_bytes()[1] == 32
    assert es_pk.as_bytes()[1] == 66

    # 3d. Quantum-sound CS+CDS binding theorem (even against unbounded quantum attacker knowing secp256k1 `sk`):
    #     In BCH Schnorr over secp256k1 prime order N:
    #       CHECKSIGVERIFY((R, s), P=sk*G, M_tx)      <=> s = k + e1*sk + q1*N
    #       CHECKDATASIGVERIFY((R, s), P=sk*G, mid32) <=> s = k + e2*sk + q2*N
    #     With non-zero sk (P != O => exists inv_sk, q_inv: sk*inv_sk = 1 + q_inv*N):
    #       Step 1 (QF_NRA): (e1 - e2) == (inv_sk*(q2 - q1) - (e1 - e2)*q_inv) * N
    #       Step 2 (UFLIA):  e1, e2 in [0, N-1] & (e1 - e2) = m*N => e1 == e2 => M_tx == SHA256(mid32)!
    s_nra = z3.Tactic("qfnra-nlsat").solver()
    rk, rs, rsk, rinv, re1, re2, rq1, rq2, rqinv, rN = z3.Reals(
        "rk rs rsk rinv re1 re2 rq1 rq2 rqinv rN"
    )
    s_nra.add(rsk * rinv == 1 + rqinv * rN)
    s_nra.add(rs == rk + re1 * rsk + rq1 * rN)
    s_nra.add(rs == rk + re2 * rsk + rq2 * rN)
    s_nra.add((re1 - re2) != (rinv * (rq2 - rq1) - (re1 - re2) * rqinv) * rN)
    ok, msg = _check_unsat(s_nra, "CS+CDS QF_NRA algebraic step")
    if not ok:
        return ProofResult("Theorem 3 (Branch <1> Hybrid CS+CDS & Quantum Binding)", False, msg, "UNSAT", time.perf_counter() - t0, "3d-nra")

    s_qs = z3.Solver()
    Msg32 = z3.DeclareSort("Msg32_Hybrid")
    M_tx, mid_hash = z3.Consts("M_tx mid_hash", Msg32)
    e_hash = z3.Function("e_hash_Hybrid", Msg32, z3.IntSort())
    s_qs.add(z3.Implies(e_hash(M_tx) == e_hash(mid_hash), M_tx == mid_hash))
    e1, e2 = e_hash(M_tx), e_hash(mid_hash)
    m_int = z3.Int("m_int")
    s_qs.add(e1 >= 0, e1 < SECP256K1_ORDER, e2 >= 0, e2 < SECP256K1_ORDER)
    s_qs.add(e1 - e2 == m_int * SECP256K1_ORDER)
    s_qs.add(M_tx != mid_hash)
    ok, msg = _check_unsat(s_qs, "CS+CDS quantum soundness")
    if not ok:
        return ProofResult("Theorem 3 (Branch <1> Hybrid CS+CDS & Quantum Binding)", False, msg, "UNSAT", time.perf_counter() - t0, "3d-qs")

    # 3e. Concrete length-guard rejection checks on Branch <1>
    class _AcceptSig(SigChecker):
        def check_sig(self, sig, pk, sc, tx):
            return True, len(sc) + 156

        def check_datasig(self, sig, msg_b, pk):
            return True

    for bad_name, (sig_l, pk_l, mid_l, fil_l) in (
        ("filler=799B", (7922, 66, 32, 799)),
        ("filler=801B", (7922, 66, 32, 801)),
        ("mid=31B", (7922, 66, 31, 800)),
        ("mid=33B", (7922, 66, 33, 800)),
        ("compound_pk=65B", (7922, 65, 32, 800)),
        ("compound_pk=67B", (7922, 67, 32, 800)),
        ("compound_sig=66B(empty pq_sig)", (66, 66, 32, 800)),
        ("compound_sig=7921B", (7921, 66, 32, 800)),
        ("compound_sig=7923B", (7923, 66, 32, 800)),
    ):
        fake_pk = (bytes([0x02] * 33) + bytes([0x08]) + bytes([0x11] * max(0, pk_l - 34)))[:pk_l]
        fake_rdm = rdm32[0:70] + hash256(fake_pk) + rdm32[102:]
        fake_utxo = b"\xaa\x20" + hash256(fake_rdm) + b"\x87"
        fake_sig = (b"\x40" + b"\x01" * max(0, sig_l - 1))[:sig_l]
        script_sig = (
            encode_push_data(fake_sig)
            + encode_push_data(b"\x22" * mid_l)
            + encode_push_data(fake_pk)
            + encode_push_data(slh_body)
            + encode_push_data(b"\x00" * fil_l)
            + encode_push_data(b"\x01")
            + encode_push_data(fake_rdm)
        )
        tx_ctx = TxContext(
            version=2,
            inputs=[TxIn(b"\x00" * 32, 0, script_sig, 0xFFFFFFFF)],
            outputs=[TxOut(1000, b"\x51")],
            utxos=[TxOut(2000, fake_utxo)],
            locktime=0,
            input_index=0,
        )
        res_ok, _, _ = verify_script(script_sig, fake_utxo, BCH_2026_STANDARD_FLAGS, tx_ctx, _AcceptSig())
        assert not res_ok, f"Length bypass accepted: {bad_name}"

    dt = time.perf_counter() - t0
    return ProofResult(
        name="Theorem 3 (Branch <1> Hybrid CS+CDS & Quantum Binding)",
        passed=True,
        status="UNSAT",
        expected="UNSAT",
        elapsed_s=dt,
        details=(
            "56 B `hybrid_prefix` + 800 B filler + `0x40` 64 B Schnorr + `>1 B` pq_sig NULLFAIL guard + `0x08` tag + "
            "`HASH256(compound_pk)` + quantum-sound CS+CDS (`M_tx == SHA256(mid32)`) + 9 length checks"
        ),
    )


# =============================================================================
# THEOREM 4: Branch <0> Q-Day Escape + 118 B `'HYB-MIG\x02'` + 0-SigCheck
# =============================================================================


def build_branch0_router_sym(
    branch0_code: bytes,
    oracle: SymCryptoOracle,
    esc_sig_len: int = 7856,
    esc_msg_len: int = 32,
    esc_pk_len: int = 32,
    filler_len: int = 800,
) -> Tuple[SymState, Dict[str, object]]:
    """
    Symbolically execute Branch <0> Q-Day Escape (`rdm[170:316]`, 146 B) on symbolic witness
    `[esc_sig, esc_msg_hash, esc_pk, esc_cds_body, escape_builder, esc_filler]`.
    """
    # Layout inside branch0 (`rdm[170:316]`, 146 B):
    #   [  0:  6] filler check (<0> <800> OP_NUM2BIN OP_EQUALVERIFY)
    #   [  6: 42] OP_DUP OP_SHA256 <32B esc_builder_sha256> OP_EQUALVERIFY
    #   [ 42: 53] <'ESC-BLD'> OP_TUCK OP_DEFINE OP_INVOKE
    #   [ 53: 56] OP_3 OP_PICK OP_EQUALVERIFY
    #   [ 56: 92] OP_DUP OP_SHA256 <32B slhdsa_cds_body_sha256> OP_EQUALVERIFY
    #   [ 92:101] <'ESC-CDS'> OP_DEFINE
    #   [101:137] OP_DUP OP_HASH256 <32B esc_pk_hash> OP_EQUALVERIFY
    #   [137:146] <'ESC-CDS'> OP_INVOKE
    assert branch0_code[42:50] == bytes([7]) + FN_ESC_BLD
    assert branch0_code[51] == OP_DEFINE
    assert branch0_code[92:100] == bytes([7]) + FN_ESC_CDS
    assert branch0_code[100] == OP_DEFINE
    assert branch0_code[137:145] == bytes([7]) + FN_ESC_CDS

    esc_sig = SymVal.const_bytes(b"") if esc_sig_len == 0 else SymVal.sym_bytes("esc_sig", esc_sig_len)
    esc_msg = SymVal.sym_bytes("esc_msg_hash", esc_msg_len)
    esc_pk = SymVal.sym_bytes("esc_pk", esc_pk_len)
    esc_cds_body = SymVal.sym_bytes("esc_cds_body", EXPECTED_SLHDSA_CDS_BODY_LEN)
    esc_builder = SymVal.sym_bytes("esc_builder", EXPECTED_ESCAPE_BUILDER_LEN)
    esc_filler = SymVal.sym_bytes("esc_filler", filler_len)
    computed_m_esc = SymVal.sym_bytes("M_esc_builder", 32)

    invoked_cds_args: List[List[SymVal]] = []
    esc_cds_res = z3.Bool("esc_cds_result")

    def esc_cds_hook(_fid: bytes, st_in: SymState, _o: SymCryptoOracle) -> None:
        assert len(st_in.stack) == 3, f"ESC-CDS expected 3 stack args, got {len(st_in.stack)}"
        assert len(st_in.altstack) == 0, f"ESC-CDS non-empty altstack: {len(st_in.altstack)}"
        pk_a = st_in.stack.pop()
        msg_a = st_in.stack.pop()
        sig_a = st_in.stack.pop()
        invoked_cds_args.append([sig_a, msg_a, pk_a])
        st_in.stack.append(
            SymVal.from_bv_num(z3.If(esc_cds_res, z3.BitVecVal(1, SYM_NUM_BITS), z3.BitVecVal(0, SYM_NUM_BITS)))
        )

    vm = SymbolicCashVM(oracle=oracle, invoke_hooks={FN_ESC_CDS: esc_cds_hook})
    st = SymState(stack=[esc_sig, esc_msg, esc_pk, esc_cds_body, esc_builder, esc_filler])

    # Filler check + escape_builder SHA256 commit
    vm.run(branch0_code[0:42], st)
    # `<'ESC-BLD'> OP_TUCK OP_DEFINE OP_INVOKE`: pops esc_builder, defines & invokes 'ESC-BLD', pushes M_esc(32B)
    defined_bld = st.stack.pop()
    assert defined_bld is esc_builder
    st.stack.append(computed_m_esc)
    # OP_3 OP_PICK OP_EQUALVERIFY + esc_cds_body SHA256 commit
    vm.run(branch0_code[53:92], st)
    # `<'ESC-CDS'> OP_DEFINE`: pops esc_cds_body
    defined_cds = st.stack.pop()
    assert defined_cds is esc_cds_body
    # esc_pk HASH256 check + <'ESC-CDS'> OP_INVOKE
    vm.run(branch0_code[101:], st)

    return st, {
        "esc_sig": esc_sig,
        "esc_msg": esc_msg,
        "esc_pk": esc_pk,
        "esc_cds_body": esc_cds_body,
        "esc_builder": esc_builder,
        "esc_filler": esc_filler,
        "computed_m_esc": computed_m_esc,
        "invoked_cds_args": invoked_cds_args,
        "esc_cds_res": esc_cds_res,
    }


def _prove_escape_builder_for_tx_shape(
    esc_builder: bytes,
    n_inputs: int,
    n_outputs: int,
    input_index: int,
    with_tokens: bool,
) -> Tuple[bool, str]:
    """Symbolically execute the ACTUAL 118 B `escape_builder` on a symbolic N-in/M-out transaction."""
    oracle = SymCryptoOracle()
    domain_constraints: List[z3.BoolRef] = []

    def mk_u32(name: str) -> SymVal:
        v = z3.BitVec(name, 32)
        return SymVal.from_unsigned_bv_num(v)

    def mk_i32(name: str) -> SymVal:
        v = z3.BitVec(name, 32)
        return SymVal.from_bv_num(v)

    def mk_i64_nonneg(name: str) -> SymVal:
        v = z3.BitVec(name, 63)
        return SymVal.from_unsigned_bv_num(v)

    sym_inputs: List[SymTxInput] = []
    for i in range(n_inputs):
        sym_inputs.append(
            SymTxInput(
                outpoint_txhash=SymVal.sym_bytes(f"in{i}_txh", 32),
                outpoint_index=mk_u32(f"in{i}_vout"),
                utxo_value=mk_i64_nonneg(f"in{i}_val"),
                sequence=mk_u32(f"in{i}_seq"),
                utxo_token_amount=mk_i64_nonneg(f"in{i}_tamt") if with_tokens else SymVal.const_num(0),
                utxo_bytecode=SymVal.sym_bytes(f"in{i}_spk", 35),
                utxo_token_category=SymVal.sym_bytes(f"in{i}_tcat", 33) if with_tokens else SymVal.const_bytes(b""),
                utxo_token_commitment=SymVal.sym_bytes(f"in{i}_tcom", 16) if with_tokens else SymVal.const_bytes(b""),
            )
        )

    sym_outputs: List[SymTxOutput] = []
    for j in range(n_outputs):
        sym_outputs.append(
            SymTxOutput(
                value=mk_i64_nonneg(f"out{j}_val"),
                token_amount=mk_i64_nonneg(f"out{j}_tamt") if with_tokens else SymVal.const_num(0),
                bytecode=SymVal.sym_bytes(f"out{j}_spk", 25),
                token_category=SymVal.sym_bytes(f"out{j}_tcat", 32) if with_tokens else SymVal.const_bytes(b""),
                token_commitment=SymVal.sym_bytes(f"out{j}_tcom", 8) if with_tokens else SymVal.const_bytes(b""),
            )
        )

    tx = SymTxEnv(
        version=mk_i32("tx_ver"),
        locktime=mk_u32("tx_lt"),
        input_index=input_index,
        inputs=sym_inputs,
        outputs=sym_outputs,
    )

    vm = IntrospectionSymbolicCashVM(oracle=oracle, sym_tx=tx)
    st = SymState(stack=[])
    vm.run(esc_builder, st)

    assert len(st.stack) == 1, f"escape_builder exit stack {len(st.stack)} != 1"
    assert len(st.altstack) == 0, f"escape_builder non-empty altstack ({len(st.altstack)})"
    assert len(st.guards) == 0
    out_bv, out_len = st.stack[0].as_bytes()
    assert out_len == 32 and out_bv is not None

    # Prove zero NUM2BIN/arithmetic aborts across entire symbolic TX domain!
    if st.aborts:
        s_ab = z3.Solver()
        s_ab.add(*domain_constraints)
        s_ab.add(z3.Or([c for _, c in st.aborts]))
        ok, msg = _check_unsat(s_ab, f"escape_builder aborts ({n_inputs}in/{n_outputs}out)")
        if not ok:
            return False, msg

    # Prove bit-exact equivalence against independent `'HYB-MIG\x02'` rolling-hash spec!
    spec_bv = hyb_mig_v2_spec(oracle, tx)
    s_eq = z3.Solver()
    s_eq.add(*domain_constraints)
    s_eq.add(out_bv != spec_bv)
    return _check_unsat(s_eq, f"escape_builder equiv ({n_inputs}in/{n_outputs}out, tok={with_tokens})")


def prove_theorem_4_escape_branch(ctx: Dict[str, object]) -> ProofResult:
    t0 = time.perf_counter()
    rdm32: bytes = ctx["redeem32"]  # type: ignore[assignment]
    esc_builder: bytes = ctx["escape_builder"]  # type: ignore[assignment]
    slh_body: bytes = ctx["slhdsa_cds_body"]  # type: ignore[assignment]
    esc_pk_hash: bytes = ctx["esc_pk_hash"]  # type: ignore[assignment]
    branch0 = rdm32[170:316]

    # 4a. Static 0-SigCheck Audit: ZERO secp256k1 opcodes on the ENTIRE Q-Day Escape path!
    forbidden_sig_ops = {
        OP_CHECKSIG,
        OP_CHECKSIGVERIFY,
        OP_CHECKMULTISIG,
        OP_CHECKMULTISIGVERIFY,
        OP_CHECKDATASIG,
        OP_CHECKDATASIGVERIFY,
    }
    for part_name, part_bytes in (
        ("Branch <0> router", branch0),
        ("escape_builder (118 B)", esc_builder),
        ("slhdsa_cds_body (613 B)", slh_body),
    ):
        for ins in disassemble(part_bytes):
            assert ins.opcode not in forbidden_sig_ops, (
                f"Forbidden signature-check opcode {ins.name} found in {part_name}!"
            )

    # Also check Function ID disjointness across router and SLH-DSA namespaces
    router_ids = {FN_HYB_CDS, FN_ESC_BLD, FN_ESC_CDS}
    slh_ids = {SLH_FN_PREFIX} | {SLH_FN_PREFIX + bytes([k]) for k in range(18)}
    assert router_ids.isdisjoint(slh_ids)

    # 4b. Symbolic verification of Branch <0> Escape router (`rdm[170:316]`)
    oracle = SymCryptoOracle()
    st0, v0 = build_branch0_router_sym(branch0, oracle)
    assert len(st0.stack) == 1 and len(st0.altstack) == 0 and len(st0.aborts) == 0
    assert len(v0["invoked_cds_args"]) == 1
    out_sig, out_msg, out_pk = v0["invoked_cds_args"][0]
    out_sig_bv, out_sig_len = out_sig.as_bytes()
    out_msg_bv, out_msg_len = out_msg.as_bytes()
    out_pk_bv, out_pk_len = out_pk.as_bytes()
    assert (out_sig_len, out_msg_len, out_pk_len) == (7856, 32, 32)

    all_guards0 = z3.And([g for _, g in st0.guards])
    spec_holds0 = z3.And(
        v0["esc_filler"].bv == z3.BitVecVal(0, 800 * 8),
        oracle.sha256(v0["esc_builder"].bv, EXPECTED_ESCAPE_BUILDER_LEN)
        == z3.BitVecVal(int.from_bytes(hashlib.sha256(esc_builder).digest(), "big"), 256),
        v0["computed_m_esc"].bv == v0["esc_msg"].bv,
        oracle.sha256(v0["esc_cds_body"].bv, EXPECTED_SLHDSA_CDS_BODY_LEN)
        == z3.BitVecVal(int.from_bytes(hashlib.sha256(slh_body).digest(), "big"), 256),
        oracle.hash256(v0["esc_pk"].bv, 32)
        == z3.BitVecVal(int.from_bytes(esc_pk_hash, "big"), 256),
    )
    spec_out0 = z3.And(
        out_sig_bv == v0["esc_sig"].bv,
        out_msg_bv == v0["computed_m_esc"].bv,
        out_pk_bv == v0["esc_pk"].bv,
    )
    s0 = z3.Solver()
    s0.add(
        z3.Or(
            z3.And(all_guards0, z3.Not(z3.And(spec_holds0, spec_out0))),
            z3.And(spec_holds0, z3.Not(all_guards0)),
        )
    )
    ok, msg = _check_unsat(s0, "Branch <0> Escape router")
    if not ok:
        return ProofResult("Theorem 4 (Branch <0> Q-Day Escape & 'HYB-MIG\\x02')", False, msg, "UNSAT", time.perf_counter() - t0, "4b")

    # 4c. Symbolic equivalence of REAL 118 B `escape_builder` across multiple TX shapes
    for shape_lbl, n_in, n_out, cur_idx, tok in (
        ("1-in/1-out plain", 1, 1, 0, False),
        ("1-in/1-out CashTokens", 1, 1, 0, True),
        ("2-in/2-out CashTokens (input_index=1)", 2, 2, 1, True),
    ):
        ok, msg = _prove_escape_builder_for_tx_shape(esc_builder, n_in, n_out, cur_idx, tok)
        if not ok:
            return ProofResult("Theorem 4 (Branch <0> Q-Day Escape & 'HYB-MIG\\x02')", False, msg, "UNSAT", time.perf_counter() - t0, shape_lbl)

    # 4d. Concrete match: `eval_script` of 118 B `escape_builder` == live TS `computeHybMigV2Digest`
    lock32: bytes = ctx["locking32"]  # type: ignore[assignment]
    esc_digest32: bytes = ctx["esc_digest32"]  # type: ignore[assignment]
    tx_concrete = TxContext(
        version=2,
        inputs=[TxIn(b"\x11" * 32, 0, b"", 0xFFFFFFFF)],
        outputs=[TxOut(10_000, b"\x51")],
        utxos=[TxOut(20_000, lock32)],
        locktime=0,
        input_index=0,
    )
    st_conc: List[bytes] = []
    eval_script(st_conc, esc_builder, BCH_2026_STANDARD_FLAGS, tx_ctx=tx_concrete)
    assert len(st_conc) == 1 and st_conc[0] == esc_digest32, "escape_builder concrete output != computeHybMigV2Digest"

    dt = time.perf_counter() - t0
    return ProofResult(
        name="Theorem 4 (Branch <0> Q-Day Escape & 'HYB-MIG\\x02')",
        passed=True,
        status="UNSAT",
        expected="UNSAT",
        elapsed_s=dt,
        details=(
            "118 B `escape_builder` ('HYB-MIG\\x02') proved UNSAT across 1-in/1-out & 2-in/2-out CashTokens TXs "
            "(zero NUM2BIN overflow), `HASH256(esc_pk)` auth, 0 OP_CHECKSIG/CDS opcodes, concrete TS digest match"
        ),
    )


# =============================================================================
# THEOREM 5: `slhdsa_init` (294 B) WOTS+ Chains, `fn_merkle` (66 B), `fn_wots` (143 B)
# =============================================================================


def prove_theorem_5_slhdsa_init(ctx: Dict[str, object]) -> ProofResult:
    t0 = time.perf_counter()
    slh_init: bytes = ctx["slhdsa_init"]  # type: ignore[assignment]
    wots_table_code: bytes = ctx["wots_table_code"]  # type: ignore[assignment]
    fn_merkle: bytes = ctx["fn_merkle"]  # type: ignore[assignment]
    fn_wots: bytes = ctx["fn_wots"]  # type: ignore[assignment]

    oracle = SymCryptoOracle()

    # -------------------------------------------------------------------------
    # 5a. Dynamic WOTS+ Chain Generator (`0x534c4800..0x534c480f`, net 2 -> 1)
    # -------------------------------------------------------------------------
    st_init = SymState(stack=[])
    SymbolicCashVM(oracle=oracle).run(slh_init, st_init)
    assert len(st_init.stack) == 0 and len(st_init.altstack) == 0 and len(st_init.aborts) == 0
    assert len(st_init.fn_table) == 18

    c_stack: List[bytes] = []
    eval_script(c_stack, slh_init, BCH_2026_STANDARD_FLAGS)
    assert len(c_stack) == 0

    expected_suffix = bytes.fromhex("7e7c7ea8607f75")  # OP_CAT OP_SWAP OP_CAT OP_SHA256 <16> OP_SPLIT OP_DROP
    prefix85 = z3.BitVec("prefix85", 85 * 8)
    tmp16 = z3.BitVec("tmp16", 16 * 8)

    for d in range(16):
        fid = SLH_FN_PREFIX + bytes([d])
        assert fid in st_init.fn_table
        code = st_init.fn_table[fid]

        # Build independent expected straight-line bytecode for d (step 14 consumes prefix85; d=15 is OP_NIP)
        exp_code = bytearray()
        if d == 15:
            exp_code += bytes([0x77])  # OP_NIP
        else:
            for addr in range(d, 15):
                if addr == 14:
                    exp_code += bytes([0x7C, 0x5E]) + expected_suffix  # OP_SWAP OP_14 + suffix
                elif addr == 0:
                    exp_code += bytes([0x78, 0x01, 0x00]) + expected_suffix  # OP_OVER <0x00> + suffix
                else:
                    exp_code += bytes([0x78, 0x50 + addr]) + expected_suffix  # OP_OVER OP_<addr> + suffix
        assert code == bytes(exp_code), f"WOTS chain d={d} mismatch: {code.hex()} != {exp_code.hex()}"

        sub_st = SymState(stack=[SymVal.from_bv_bytes(prefix85, 85), SymVal.from_bv_bytes(tmp16, 16)])
        SymbolicCashVM(oracle=oracle).run(code, sub_st)
        assert len(sub_st.stack) == 1 and len(sub_st.altstack) == 0
        assert len(sub_st.aborts) == 0 and len(sub_st.guards) == 0
        out_bv, out_len = sub_st.stack[0].as_bytes()
        assert out_len == 16

        spec_node = fips205_wots_chain(oracle, prefix85, tmp16, start_d=d)
        s = z3.Solver()
        s.add(out_bv != spec_node)
        ok, msg = _check_unsat(s, f"WOTS chain d={d}")
        if not ok:
            return ProofResult("Theorem 5 (`slhdsa_init` WOTS+ & Merkle FIPS 205)", False, msg, "UNSAT", time.perf_counter() - t0, f"d={d}")

    # -------------------------------------------------------------------------
    # 5b. `fn_merkle` (`0x534c4810`, 66 B, hoisted 81 B `adrs_prefix78 || 0x000000`)
    # -------------------------------------------------------------------------
    for label, height, max_idx in (
        ("FORS h=12 (all 57,344 indices)", 12, 14 * 4096 - 1),
        ("XMSS h=9 (all 512 indices)", 9, 511),
    ):
        adrs78 = z3.BitVec(f"adrs78_h{height}", 78 * 8)
        adrs81 = z3.Concat(adrs78, z3.BitVecVal(0, 24))  # hoisted 0x000000
        auth_path = z3.BitVec(f"auth_h{height}", height * 16 * 8)
        leaf_node = z3.BitVec(f"leaf_h{height}", 16 * 8)
        leaf_idx_u32 = z3.BitVec(f"idx_h{height}", 32)
        idx_domain = z3.ULE(leaf_idx_u32, z3.BitVecVal(max_idx, 32))

        st_m = SymState(
            stack=[
                SymVal.from_bv_bytes(adrs81, 81),
                SymVal.from_bv_bytes(auth_path, height * 16),
                SymVal.from_unsigned_bv_num(leaf_idx_u32),
                SymVal.from_bv_bytes(leaf_node, 16),
                SymVal.const_num(height),
            ]
        )
        SymbolicCashVM(oracle=oracle).run(fn_merkle, st_m)
        assert len(st_m.stack) == 1 and len(st_m.altstack) == 0
        out_root_bv, out_root_len = st_m.stack[0].as_bytes()
        assert out_root_len == 16

        if st_m.aborts:
            s_ab = z3.Solver()
            s_ab.add(idx_domain, z3.Or([c for _, c in st_m.aborts]))
            ok, msg = _check_unsat(s_ab, f"{label} abort")
            if not ok:
                return ProofResult("Theorem 5 (`slhdsa_init` WOTS+ & Merkle FIPS 205)", False, msg, "UNSAT", time.perf_counter() - t0, label)

        spec_root = fips205_compute_root(oracle, adrs78, auth_path, leaf_idx_u32, leaf_node, height)
        s_eq = z3.Solver()
        s_eq.add(idx_domain, out_root_bv != spec_root)
        ok, msg = _check_unsat(s_eq, f"{label} equiv")
        if not ok:
            return ProofResult("Theorem 5 (`slhdsa_init` WOTS+ & Merkle FIPS 205)", False, msg, "UNSAT", time.perf_counter() - t0, label)

    # -------------------------------------------------------------------------
    # 5c. `fn_wots` (`0x534c4811`, 143 B): Backward Checksum + 35-Chain + T_35
    # -------------------------------------------------------------------------
    # Exact byte structure inside 143 B `fn_wots`:
    #   [  0:  6] OP_DUP <-480> OP_TOALTSTACK OP_16
    #   [  6:  7] OP_BEGIN
    #   [  7: 25] backward OP_RSHIFTBIN / OP_15 OP_AND checksum loop body + OP_IFDUP OP_NOT
    #   [ 25: 26] OP_UNTIL
    #   [ 26: 40] OP_DROP OP_FROMALTSTACK OP_NEGATE OP_4 OP_LSHIFTNUM OP_2 OP_NUM2BIN OP_REVERSEBYTES OP_CAT
    #             OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM
    #   [ 40:143] ADRS_WOTS_PK + ADRS_WOTS_HASH + 35-chain dispatch (0x534c48||d) + T_35
    assert fn_wots[6] == 0x65 and fn_wots[25] == 0x66 and fn_wots[39] == 0x81
    wots_init = fn_wots[0:6]
    wots_csum_body = fn_wots[7:25]
    wots_pack = fn_wots[26:40]
    wots_tail = fn_wots[40:143]

    msg16 = z3.BitVec("msg16_wots", 16 * 8)
    # Base case init
    st_wi = SymState(stack=[SymVal.from_bv_bytes(msg16, 16)])
    SymbolicCashVM(oracle=oracle).run(wots_init, st_wi)
    assert len(st_wi.stack) == 3 and len(st_wi.altstack) == 1 and len(st_wi.aborts) == 0
    assert st_wi.altstack[0].concrete_num_or_none() == -480
    assert st_wi.stack[2].concrete_num_or_none() == 16

    # Inductive step over ALL 16 backward iterations (cnt = 16 down to 1, byte idx k = cnt - 1):
    zero256 = z3.BitVecVal(0, SYM_NUM_BITS)
    for k in range(15, -1, -1):
        cnt_before = k + 1
        acc_before = z3.BitVec(f"acc_k{k}", SYM_NUM_BITS)
        b_k = z3.BitVec(f"byte_k{k}", 8)
        if k > 0:
            rem_prefix = z3.BitVec(f"rem_pref_k{k}", k * 8)
            rem_in = SymVal.from_bv_bytes(z3.Concat(rem_prefix, b_k), k + 1)
        else:
            rem_prefix = None
            rem_in = SymVal.from_bv_bytes(b_k, 1)

        st_step = SymState(
            stack=[SymVal.from_bv_bytes(msg16, 16), rem_in, SymVal.const_num(cnt_before)],
            altstack=[SymVal.from_bv_num(acc_before)],
        )
        SymbolicCashVM(oracle=oracle).run(wots_csum_body, st_step)
        assert len(st_step.altstack) == 1
        acc_after, ab_acc = st_step.altstack[0].as_num()
        exit_flag, ab_ex = st_step.stack[-1].as_num()
        if k > 0:
            # OP_IFDUP duplicated k (truthy) -> stack is [msg16, rem_prefix, k, exit_flag]
            assert len(st_step.stack) == 4
            rem_out_bv, rem_out_len = st_step.stack[1].as_bytes()
            assert rem_out_len == k
            cnt_out, ab_cnt = st_step.stack[2].as_num()
        else:
            # OP_IFDUP did NOT duplicate 0 -> stack is [msg16, b"", exit_flag]
            assert len(st_step.stack) == 3
            _, rem_out_len = st_step.stack[1].as_bytes()
            assert rem_out_len == 0
            rem_out_bv = None
            cnt_out, ab_cnt = zero256, z3.BoolVal(False)

        hi_nib = z3.ZeroExt(SYM_NUM_BITS - 4, z3.Extract(7, 4, b_k))
        lo_nib = z3.ZeroExt(SYM_NUM_BITS - 4, z3.Extract(3, 0, b_k))
        expected_acc = acc_before + hi_nib + lo_nib
        acc_dom = z3.And(acc_before >= z3.BitVecVal(-480, SYM_NUM_BITS), acc_before <= zero256)

        bad_clauses = [
            ab_acc,
            ab_ex,
            ab_cnt,
            *[c for _, c in st_step.aborts],
            acc_after != expected_acc,
            (exit_flag != zero256) != (k == 0),
        ]
        if k > 0:
            bad_clauses.append(rem_out_bv != rem_prefix)
            bad_clauses.append(cnt_out != z3.BitVecVal(k, SYM_NUM_BITS))

        s_step = z3.Solver()
        s_step.add(acc_dom, z3.Or(*bad_clauses))
        ok, msg = _check_unsat(s_step, f"fn_wots backward checksum step k={k}")
        if not ok:
            return ProofResult("Theorem 5 (`slhdsa_init` WOTS+ & Merkle FIPS 205)", False, msg, "UNSAT", time.perf_counter() - t0, f"k={k}")

    # Post-loop negation + packing (`fn_wots[26:40]`): for ANY acc_final in [-480, 0] (i.e. csum = -acc_final in [0, 480])
    csum_final = z3.BitVec("csum_final_wots", SYM_NUM_BITS)
    csum_dom = z3.And(csum_final >= zero256, csum_final <= z3.BitVecVal(480, SYM_NUM_BITS))
    st_pack = SymState(
        stack=[SymVal.from_bv_bytes(msg16, 16), SymVal.const_bytes(b"")],
        altstack=[SymVal.from_bv_num(-csum_final)],
    )
    SymbolicCashVM(oracle=oracle).run(wots_pack, st_pack)
    assert len(st_pack.stack) == 1 and len(st_pack.altstack) == 0
    val144_vm, ab_v144 = st_pack.stack[0].as_num()
    spec_packed144 = z3.Concat(msg16, z3.Extract(11, 0, csum_final), z3.BitVecVal(0, 4))
    spec_val144 = z3.ZeroExt(SYM_NUM_BITS - 144, spec_packed144)

    s_pack = z3.Solver()
    s_pack.add(
        csum_dom,
        z3.Or(
            ab_v144,
            *[c for _, c in st_pack.aborts],
            (csum_final << z3.BitVecVal(4, SYM_NUM_BITS)) >= z3.BitVecVal(0x8000, SYM_NUM_BITS),
            val144_vm != spec_val144,
        ),
    )
    ok, msg = _check_unsat(s_pack, "fn_wots csum<<4 sign-safety & 18B packing")
    if not ok:
        return ProofResult("Theorem 5 (`slhdsa_init` WOTS+ & Merkle FIPS 205)", False, msg, "UNSAT", time.perf_counter() - t0, "wots_pack")

    # 35-chain dispatch & T_35 compression (`fn_wots[40:143]`):
    seed_layer_tree73 = z3.BitVec("seed_layer_tree73", 73 * 8)
    kp_be4 = z3.BitVec("kp_be4", 4 * 8)
    wots_sig560 = z3.BitVec("wots_sig560", 560 * 8)
    packed144_sym = z3.BitVec("packed144", 144)

    observed_calls: List[Tuple[z3.BitVecRef, z3.BitVecRef, z3.BitVecRef]] = []
    spec_chain_vars = [z3.BitVec(f"chain_out_{c}", 16 * 8) for c in range(35)]

    def dyn_wots_chain_hook(fn_id_val: SymVal, state: SymState, _oracle: SymCryptoOracle) -> None:
        fid_bv, fid_len = fn_id_val.as_bytes()
        assert fid_len == 4 and fid_bv is not None
        prefix_hi = z3.Extract(31, 8, fid_bv)
        d_u8 = z3.Extract(7, 0, fid_bv)
        state.aborts.append(("wots_fn_prefix", prefix_hi != z3.BitVecVal(0x534C48, 24)))
        state.aborts.append(("wots_fn_range", z3.UGT(d_u8, z3.BitVecVal(15, 8))))
        tmp_val = state.stack.pop()
        pref_val = state.stack.pop()  # New chains consume prefix85 (net 2 -> 1)!
        p_bv, p_len = pref_val.as_bytes()
        t_bv, t_len = tmp_val.as_bytes()
        assert p_len == 85 and t_len == 16 and p_bv is not None and t_bv is not None
        idx_c = len(observed_calls)
        observed_calls.append((d_u8, p_bv, t_bv))
        state.stack.append(SymVal.from_bv_bytes(spec_chain_vars[idx_c], 16))

    st_tail = SymState(
        stack=[
            SymVal.from_bv_bytes(seed_layer_tree73, 73),
            SymVal.from_bv_bytes(kp_be4, 4),
            SymVal.from_bv_bytes(wots_sig560, 560),
            SymVal.from_unsigned_bv_num(packed144_sym),
        ]
    )
    SymbolicCashVM(oracle=oracle, dyn_invoke_hook=dyn_wots_chain_hook).run(wots_tail, st_tail)
    assert len(st_tail.stack) == 1 and len(st_tail.altstack) == 0 and len(observed_calls) == 35
    out_pk_bv, out_pk_len = st_tail.stack[0].as_bytes()
    assert out_pk_len == 16

    s_ab_t = z3.Solver()
    s_ab_t.add(z3.Or([c for _, c in st_tail.aborts]))
    ok, msg = _check_unsat(s_ab_t, "fn_wots tail aborts")
    if not ok:
        return ProofResult("Theorem 5 (`slhdsa_init` WOTS+ & Merkle FIPS 205)", False, msg, "UNSAT", time.perf_counter() - t0, "wots_aborts")

    s_calls = z3.Solver()
    mismatches = []
    for c in range(35):
        obs_d, obs_p85, obs_sig16 = observed_calls[c]
        spec_d = z3.ZeroExt(4, z3.Extract(143 - 4 * c, 140 - 4 * c, packed144_sym))
        hi = 560 * 8 - 1 - c * 128
        spec_sig16 = z3.Extract(hi, hi - 127, wots_sig560)
        spec_p85 = z3.Concat(
            seed_layer_tree73,
            z3.BitVecVal(0, 8),
            kp_be4,
            z3.BitVecVal(c, 32),
            z3.BitVecVal(0, 24),
        )
        mismatches.extend([obs_d != spec_d, obs_p85 != spec_p85, obs_sig16 != spec_sig16])
    s_calls.add(z3.Or(*mismatches))
    ok, msg = _check_unsat(s_calls, "fn_wots 35 chain args")
    if not ok:
        return ProofResult("Theorem 5 (`slhdsa_init` WOTS+ & Merkle FIPS 205)", False, msg, "UNSAT", time.perf_counter() - t0, "wots_calls")

    wots_pk_adrs86 = z3.Concat(seed_layer_tree73, z3.BitVecVal(1, 8), kp_be4, z3.BitVecVal(0, 64))
    spec_wots_pk = z3.Extract(255, 128, oracle.sha256(z3.Concat(wots_pk_adrs86, *spec_chain_vars), 646))
    s_pk = z3.Solver()
    s_pk.add(out_pk_bv != spec_wots_pk)
    ok, msg = _check_unsat(s_pk, "fn_wots T_35 equiv")
    if not ok:
        return ProofResult("Theorem 5 (`slhdsa_init` WOTS+ & Merkle FIPS 205)", False, msg, "UNSAT", time.perf_counter() - t0, "wots_t35")

    dt = time.perf_counter() - t0
    return ProofResult(
        name="Theorem 5 (`slhdsa_init` WOTS+ & Merkle FIPS 205)",
        passed=True,
        status="UNSAT",
        expected="UNSAT",
        elapsed_s=dt,
        details=(
            "16/16 WOTS+ chains (`0x534c4800..0f`, net 2->1) + 66 B `fn_merkle` (h=12 & h=9) + "
            "143 B `fn_wots` (backward OP_RSHIFTBIN csum over 2^128 msgs + 35 chains + T_35) proved UNSAT vs FIPS 205"
        ),
    )


# =============================================================================
# THEOREM 6: `slhdsa_cds_core` (319 B) + Strict NULLFAIL + 4x Concrete E2E
# =============================================================================


def prove_theorem_6_slhdsa_core_and_e2e(ctx: Dict[str, object]) -> ProofResult:
    t0 = time.perf_counter()
    core: bytes = ctx["slhdsa_cds_core"]  # type: ignore[assignment]
    oracle = SymCryptoOracle()

    # -------------------------------------------------------------------------
    # 6a. `H_msg` 30-byte Unpacking Sign-Safety (`core[58:93]`, ALL 2^240 digests!)
    # -------------------------------------------------------------------------
    digest30 = z3.BitVec("digest30_core", 30 * 8)
    st_hmsg = SymState(stack=[SymVal.from_bv_bytes(digest30, 30)])
    SymbolicCashVM(oracle=oracle).run(core[58:93], st_hmsg)
    assert len(st_hmsg.stack) == 3 and len(st_hmsg.aborts) == 0

    idx_leaf_vm, ab_l = st_hmsg.stack[0].as_num()
    idx_tree_vm, ab_t = st_hmsg.stack[1].as_num()
    md_vm, ab_m = st_hmsg.stack[2].as_num()

    md_spec = z3.ZeroExt(SYM_NUM_BITS - 168, z3.Extract(239, 72, digest30))
    idx_tree_spec = z3.ZeroExt(SYM_NUM_BITS - 54, z3.Extract(69, 16, digest30))
    idx_leaf_spec = z3.ZeroExt(SYM_NUM_BITS - 9, z3.Extract(8, 0, digest30))

    zero256 = z3.BitVecVal(0, SYM_NUM_BITS)
    s_hmsg = z3.Solver()
    s_hmsg.add(
        z3.Or(
            ab_l, ab_t, ab_m,
            md_vm != md_spec,
            idx_tree_vm != idx_tree_spec,
            idx_leaf_vm != idx_leaf_spec,
            idx_tree_vm < zero256, idx_tree_vm >= z3.BitVecVal(1 << 54, SYM_NUM_BITS),
            idx_leaf_vm < zero256, idx_leaf_vm >= z3.BitVecVal(1 << 9, SYM_NUM_BITS),
            md_vm < zero256, md_vm >= z3.BitVecVal(1 << 168, SYM_NUM_BITS),
        )
    )
    ok, msg = _check_unsat(s_hmsg, "H_msg 30-byte unpacking")
    if not ok:
        return ProofResult("Theorem 6 (`slhdsa_cds_core` FIPS 205 + 4x E2E)", False, msg, "UNSAT", time.perf_counter() - t0, "6a")

    # -------------------------------------------------------------------------
    # 6b. Full `slhdsa_cds_core` (319 B) on non-empty 7,856 B sig (strict NULLFAIL)
    # -------------------------------------------------------------------------
    merkle12_uf = z3.Function(
        "MERKLE_H12_THM5", z3.BitVecSort(81 * 8), z3.BitVecSort(192 * 8), z3.BitVecSort(32), z3.BitVecSort(16 * 8), z3.BitVecSort(16 * 8)
    )
    merkle9_uf = z3.Function(
        "MERKLE_H9_THM5", z3.BitVecSort(81 * 8), z3.BitVecSort(144 * 8), z3.BitVecSort(32), z3.BitVecSort(16 * 8), z3.BitVecSort(16 * 8)
    )
    wots_pk_uf = z3.Function(
        "WOTS_PK_THM5", z3.BitVecSort(73 * 8), z3.BitVecSort(4 * 8), z3.BitVecSort(560 * 8), z3.BitVecSort(16 * 8), z3.BitVecSort(16 * 8)
    )

    def merkle_hook(_fid: bytes, state: SymState, _o: SymCryptoOracle) -> None:
        h_val = state.stack.pop()
        leaf_val = state.stack.pop()
        idx_val = state.stack.pop()
        auth_val = state.stack.pop()
        adrs_val = state.stack.pop()
        h = h_val.concrete_num_or_none()
        assert h in (9, 12)
        adrs_bv, adrs_len = adrs_val.as_bytes()
        auth_bv, auth_len = auth_val.as_bytes()
        leaf_bv, leaf_len = leaf_val.as_bytes()
        idx_num, idx_ab = idx_val.as_num()
        assert adrs_len == 81 and auth_len == h * 16 and leaf_len == 16
        state.aborts.append((f"merkle_h{h}_idx_decode", idx_ab))
        max_idx = 14 * 4096 - 1 if h == 12 else 511
        state.aborts.append((f"merkle_h{h}_idx_neg", idx_num < zero256))
        state.aborts.append((f"merkle_h{h}_idx_oob", idx_num > z3.BitVecVal(max_idx, SYM_NUM_BITS)))
        idx_u32 = z3.Extract(31, 0, idx_num)
        uf = merkle12_uf if h == 12 else merkle9_uf
        state.stack.append(SymVal.from_bv_bytes(uf(adrs_bv, auth_bv, idx_u32, leaf_bv), 16))

    def wots_hook(_fid: bytes, state: SymState, _o: SymCryptoOracle) -> None:
        msg_val = state.stack.pop()
        sig_val = state.stack.pop()
        kp_val = state.stack.pop()
        slt_val = state.stack.pop()
        slt_bv, slt_len = slt_val.as_bytes()
        kp_bv, kp_len = kp_val.as_bytes()
        sig_bv, sig_len = sig_val.as_bytes()
        msg_bv, msg_len = msg_val.as_bytes()
        assert (slt_len, kp_len, sig_len, msg_len) == (73, 4, 560, 16)
        state.stack.append(SymVal.from_bv_bytes(wots_pk_uf(slt_bv, kp_bv, sig_bv, msg_bv), 16))

    slh_sig_sym = z3.BitVec("core_slh_sig", 7856 * 8)
    m_sym = z3.BitVec("core_M_32", 32 * 8)
    slh_pk_sym = z3.BitVec("core_slh_pk", 32 * 8)

    vm_core = SymbolicCashVM(
        oracle=oracle,
        invoke_hooks={
            SLH_FN_PREFIX + b"\x10": merkle_hook,
            SLH_FN_PREFIX + b"\x11": wots_hook,
        },
    )
    st_core = SymState(
        stack=[
            SymVal.from_bv_bytes(slh_sig_sym, 7856),
            SymVal.from_bv_bytes(m_sym, 32),
            SymVal.from_bv_bytes(slh_pk_sym, 32),
        ]
    )
    vm_core.run(core, st_core)
    assert len(st_core.stack) == 1 and len(st_core.altstack) == 0
    assert st_core.stack[0].concrete_num_or_none() == 1  # Strict NULLFAIL pushes OP_1 only after OP_EQUALVERIFY!

    if st_core.aborts:
        s_ab = z3.Solver()
        s_ab.add(z3.Or([c for _, c in st_core.aborts]))
        ok, msg = _check_unsat(s_ab, "slhdsa_cds_core aborts")
        if not ok:
            return ProofResult("Theorem 6 (`slhdsa_cds_core` FIPS 205 + 4x E2E)", False, msg, "UNSAT", time.perf_counter() - t0, "6b aborts")

    # Build independent NIST FIPS 205 `slh_verify` reference
    pk_seed = z3.Extract(255, 128, slh_pk_sym)
    pk_root = z3.Extract(127, 0, slh_pk_sym)
    seed_pad64 = z3.Concat(pk_seed, z3.BitVecVal(0, 48 * 8))
    r16 = z3.Extract(7856 * 8 - 1, (7856 - 16) * 8, slh_sig_sym)
    sig_fors = z3.Extract((7856 - 16) * 8 - 1, 4928 * 8, slh_sig_sym)
    sig_ht = z3.Extract(4928 * 8 - 1, 0, slh_sig_sym)

    inner32 = oracle.sha256(z3.Concat(r16, pk_seed, pk_root, z3.BitVecVal(0, 16), m_sym), 82)
    hmsg30 = z3.Extract(255, 16, oracle.sha256(z3.Concat(r16, pk_seed, inner32, z3.BitVecVal(0, 32)), 68))
    md168 = z3.Extract(239, 72, hmsg30)
    idx_tree54 = z3.Extract(69, 16, hmsg30)
    idx_leaf9 = z3.Extract(8, 0, hmsg30)

    fors_tree_adrs81 = z3.Concat(
        seed_pad64,
        z3.BitVecVal(0, 8),
        z3.ZeroExt(10, idx_tree54),
        z3.BitVecVal(3, 8),
        z3.ZeroExt(23, idx_leaf9),
        z3.BitVecVal(0, 24),  # hoisted 0x000000
    )
    fors_roots: List[z3.BitVecRef] = []
    for i in range(14):
        idx_i = z3.Extract(167 - 12 * i, 156 - 12 * i, md168)
        full_leaf_idx = z3.ZeroExt(20, idx_i) + z3.BitVecVal(i << 12, 32)
        chunk_hi = 2912 * 8 - 1 - i * 208 * 8
        sk_i = z3.Extract(chunk_hi, chunk_hi - 127, sig_fors)
        auth_i = z3.Extract(chunk_hi - 128, chunk_hi - 208 * 8 + 1, sig_fors)
        leaf_inp102 = z3.Concat(fors_tree_adrs81, z3.BitVecVal(0, 8), full_leaf_idx, sk_i)
        leaf_i = z3.Extract(255, 128, oracle.sha256(leaf_inp102, 102))
        fors_roots.append(merkle12_uf(fors_tree_adrs81, auth_i, full_leaf_idx, leaf_i))

    fors_roots_adrs86 = z3.Concat(
        seed_pad64,
        z3.BitVecVal(0, 8),
        z3.ZeroExt(10, idx_tree54),
        z3.BitVecVal(4, 8),
        z3.ZeroExt(23, idx_leaf9),
        z3.BitVecVal(0, 64),
    )
    cur_node = z3.Extract(255, 128, oracle.sha256(z3.Concat(fors_roots_adrs86, *fors_roots), 310))

    cur_tree_u64 = z3.ZeroExt(10, idx_tree54)
    cur_leaf_u32 = z3.ZeroExt(23, idx_leaf9)
    for layer in range(7):
        layer_hi = 4928 * 8 - 1 - layer * 704 * 8
        wots_sig_l = z3.Extract(layer_hi, layer_hi - 560 * 8 + 1, sig_ht)
        xmss_auth_l = z3.Extract(layer_hi - 560 * 8, layer_hi - 704 * 8 + 1, sig_ht)
        slt73 = z3.Concat(seed_pad64, z3.BitVecVal(layer, 8), cur_tree_u64)
        wots_pk_l = wots_pk_uf(slt73, cur_leaf_u32, wots_sig_l, cur_node)
        tree_adrs81 = z3.Concat(slt73, z3.BitVecVal(2, 8), z3.BitVecVal(0, 56))  # ADRS_TREE=2 + kp(4B 0) + hoisted 3B 0
        cur_node = merkle9_uf(tree_adrs81, xmss_auth_l, cur_leaf_u32, wots_pk_l)
        cur_leaf_u32 = z3.ZeroExt(23, z3.Extract(8, 0, cur_tree_u64))
        cur_tree_u64 = z3.LShR(cur_tree_u64, 9)

    spec_accept = cur_node == pk_root
    vm_guards_core = z3.And([g for _, g in st_core.guards])

    s_core = z3.Solver()
    s_core.add(vm_guards_core != spec_accept)
    ok, msg = _check_unsat(s_core, "slhdsa_cds_core FIPS 205 strict NULLFAIL equiv")
    if not ok:
        return ProofResult("Theorem 6 (`slhdsa_cds_core` FIPS 205 + 4x E2E)", False, msg, "UNSAT", time.perf_counter() - t0, "6b equiv")

    # 6c. Empty sig (0 B) strict NULLFAIL passthrough in `slhdsa_cds_core`
    for pk_len in (32, 66):
        st_es = SymState(
            stack=[SymVal.const_bytes(b""), SymVal.sym_bytes("m_es", 32), SymVal.sym_bytes("pk_es", pk_len)]
        )
        SymbolicCashVM(oracle=oracle).run(core, st_es)
        assert len(st_es.stack) == 1 and len(st_es.altstack) == 0
        assert len(st_es.aborts) == 0 and len(st_es.guards) == 0
        assert st_es.stack[0].concrete_num_or_none() == 0

    # -------------------------------------------------------------------------
    # 6d. Concrete End-to-End Execution Across ALL 4 Modes (P2SH32/P2SH20 x Hybrid/Escape)
    # -------------------------------------------------------------------------
    rdm32: bytes = ctx["redeem32"]  # type: ignore[assignment]
    rdm20: bytes = ctx["redeem20"]  # type: ignore[assignment]
    lock32: bytes = ctx["locking32"]  # type: ignore[assignment]
    lock20: bytes = ctx["locking20"]  # type: ignore[assignment]
    slh_body: bytes = ctx["slhdsa_cds_body"]  # type: ignore[assignment]
    esc_builder: bytes = ctx["escape_builder"]  # type: ignore[assignment]
    compound_pk: bytes = ctx["compound_pk"]  # type: ignore[assignment]
    secp_pk: bytes = ctx["secp_pk"]  # type: ignore[assignment]
    esc_pk: bytes = ctx["esc_pk"]  # type: ignore[assignment]
    mid: bytes = ctx["mid"]  # type: ignore[assignment]
    slh_sig_main: bytes = ctx["slh_sig_main"]  # type: ignore[assignment]
    esc_digest32: bytes = ctx["esc_digest32"]  # type: ignore[assignment]
    esc_sig32: bytes = ctx["esc_sig32"]  # type: ignore[assignment]
    esc_digest20: bytes = ctx["esc_digest20"]  # type: ignore[assignment]
    esc_sig20: bytes = ctx["esc_sig20"]  # type: ignore[assignment]

    schnorr64 = bytes((0x30 + i) & 0xFF for i in range(64))
    sighash_type = b"\x61"
    compound_sig = b"\x40" + schnorr64 + slh_sig_main + sighash_type
    filler_800 = b"\x00" * EXPECTED_FILLER_LEN

    def make_mock_secp(expected_rdm: bytes) -> SigChecker:
        class _ExactMockSecp(SigChecker):
            def check_sig(self, sig: bytes, pk: bytes, sc: bytes, tx: Optional[TxContext]) -> Tuple[bool, int]:
                return (sig == schnorr64 + sighash_type and pk == secp_pk and sc == expected_rdm), len(sc) + 156

            def check_datasig(self, sig: bytes, msg_b: bytes, pk: bytes) -> bool:
                return sig == schnorr64 and msg_b == mid and pk == secp_pk

        return _ExactMockSecp()

    # Mode 1 & 2: Hybrid Branch <1> on P2SH32 and P2SH20
    metrics_hyb32 = None
    for fmt_name, rdm, lock in (("P2SH32", rdm32, lock32), ("P2SH20", rdm20, lock20)):
        ssig = (
            encode_push_data(compound_sig)
            + encode_push_data(mid)
            + encode_push_data(compound_pk)
            + encode_push_data(slh_body)
            + encode_push_data(filler_800)
            + encode_push_data(b"\x01")
            + encode_push_data(rdm)
        )
        assert len(ssig) == EXPECTED_HYBRID_SCRIPTSIG_LEN, f"{fmt_name} hybrid scriptSig {len(ssig)} != {EXPECTED_HYBRID_SCRIPTSIG_LEN}"
        tx_h = TxContext(
            version=2,
            inputs=[TxIn(b"\x11" * 32, 0, ssig, 0xFFFFFFFF)],
            outputs=[TxOut(10_000, b"\x51")],
            utxos=[TxOut(20_000, lock)],
            locktime=0,
            input_index=0,
        )
        ok_e2e, err_e2e, m_h = verify_script(ssig, lock, BCH_2026_STANDARD_FLAGS, tx_h, make_mock_secp(rdm))
        assert ok_e2e, f"{fmt_name} Hybrid E2E failed: {err_e2e}"
        if fmt_name == "P2SH32":
            metrics_hyb32 = m_h
        # Negative check: 1-bit corruption in SLH-DSA sig MUST fail!
        bad_sig = b"\x40" + schnorr64 + bytes([slh_sig_main[0] ^ 0x01]) + slh_sig_main[1:] + sighash_type
        bad_ssig = (
            encode_push_data(bad_sig)
            + encode_push_data(mid)
            + encode_push_data(compound_pk)
            + encode_push_data(slh_body)
            + encode_push_data(filler_800)
            + encode_push_data(b"\x01")
            + encode_push_data(rdm)
        )
        ok_bad, _, _ = verify_script(bad_ssig, lock, BCH_2026_STANDARD_FLAGS, tx_h, make_mock_secp(rdm))
        assert not ok_bad, f"{fmt_name} corrupted SLH-DSA sig unexpectedly passed!"

    # Mode 3 & 4: Q-Day Escape Branch <0> on P2SH32 and P2SH20 (with NO SigChecker -> proves 0 SigChecks!)
    metrics_esc32 = None
    for fmt_name, rdm, lock, esc_dig, esc_sig in (
        ("P2SH32", rdm32, lock32, esc_digest32, esc_sig32),
        ("P2SH20", rdm20, lock20, esc_digest20, esc_sig20),
    ):
        ssig_esc = (
            encode_push_data(esc_sig)
            + encode_push_data(esc_dig)
            + encode_push_data(esc_pk)
            + encode_push_data(slh_body)
            + encode_push_data(esc_builder)
            + encode_push_data(filler_800)
            + encode_push_data(b"")
            + encode_push_data(rdm)
        )
        assert len(ssig_esc) == EXPECTED_ESCAPE_SCRIPTSIG_LEN, f"{fmt_name} escape scriptSig {len(ssig_esc)} != {EXPECTED_ESCAPE_SCRIPTSIG_LEN}"
        tx_e = TxContext(
            version=2,
            inputs=[TxIn(b"\x11" * 32, 0, ssig_esc, 0xFFFFFFFF)],
            outputs=[TxOut(10_000, b"\x51")],
            utxos=[TxOut(20_000, lock)],
            locktime=0,
            input_index=0,
        )
        # sig_checker=None -> ANY OP_CHECKSIG / OP_CHECKDATASIG would immediately raise UnsupportedOpcodeError!
        ok_esc, err_esc, m_e = verify_script(ssig_esc, lock, BCH_2026_STANDARD_FLAGS, tx_e, sig_checker=None)
        assert ok_esc and m_e.sig_checks == 0, f"{fmt_name} Escape E2E failed: {err_esc}, sig_checks={m_e.sig_checks}"
        if fmt_name == "P2SH32":
            metrics_esc32 = m_e
        # Negative check: mutating output value by 1 satoshi MUST break `'HYB-MIG\x02'` and reject!
        tx_tampered = TxContext(
            version=2,
            inputs=[TxIn(b"\x11" * 32, 0, ssig_esc, 0xFFFFFFFF)],
            outputs=[TxOut(10_001, b"\x51")],
            utxos=[TxOut(20_000, lock)],
            locktime=0,
            input_index=0,
        )
        ok_tamp, _, _ = verify_script(ssig_esc, lock, BCH_2026_STANDARD_FLAGS, tx_tampered, sig_checker=None)
        assert not ok_tamp, f"{fmt_name} Escape tampered output unexpectedly passed!"

    assert metrics_hyb32 is not None and metrics_esc32 is not None
    dt = time.perf_counter() - t0
    return ProofResult(
        name="Theorem 6 (`slhdsa_cds_core` FIPS 205 + 4x E2E)",
        passed=True,
        status="UNSAT + 4x E2E",
        expected="UNSAT",
        elapsed_s=dt,
        details=(
            f"H_msg (2^240) + FORS 14x12 + HT 7x9 + NULLFAIL UNSAT; 4x E2E PASS: "
            f"Hybrid 9,765 B (opCost={metrics_hyb32.composite_op_cost():,}/{metrics_hyb32.op_cost_limit:,}), "
            f"Escape 9,785 B (sigChecks={metrics_esc32.sig_checks}, opCost={metrics_esc32.composite_op_cost():,}/{metrics_esc32.op_cost_limit:,})"
        ),
    )


# =============================================================================
# MUTATIONS M1-M14: Comprehensive SAT Non-Vacuity Guard Mutation Checks
# =============================================================================


def prove_mutations_sat(ctx: Dict[str, object]) -> List[ProofResult]:
    rdm32: bytes = ctx["redeem32"]  # type: ignore[assignment]
    rdm20: bytes = ctx["redeem20"]  # type: ignore[assignment]
    prefix: bytes = ctx["hybrid_prefix"]  # type: ignore[assignment]
    core: bytes = ctx["slhdsa_cds_core"]  # type: ignore[assignment]
    fn_merkle: bytes = ctx["fn_merkle"]  # type: ignore[assignment]
    fn_wots: bytes = ctx["fn_wots"]  # type: ignore[assignment]
    compound_pk_hash: bytes = ctx["compound_pk_hash"]  # type: ignore[assignment]
    esc_pk_hash: bytes = ctx["esc_pk_hash"]  # type: ignore[assignment]

    results: List[ProofResult] = []

    def run_mutant(name: str, check_fn: Callable[[], Tuple[z3.CheckSatResult, str]]) -> None:
        t0 = time.perf_counter()
        res, detail = check_fn()
        passed = res == z3.sat
        results.append(
            ProofResult(
                name=name,
                passed=passed,
                status="SAT" if passed else f"UNEXPECTED {res}",
                expected="SAT",
                elapsed_s=time.perf_counter() - t0,
                details=detail,
            )
        )

    # M1: Drop P2SH32 self-pinning preamble (`OP_EQUALVERIFY` at rdm32[11] -> `OP_2DROP`)
    def m1() -> Tuple[z3.CheckSatResult, str]:
        oracle = SymCryptoOracle()
        mut = bytearray(rdm32)
        assert mut[11] == OP_EQUALVERIFY
        mut[11] = OP_2DROP
        utxo35 = z3.BitVec("m1_utxo35", 35 * 8)
        st = SymState(stack=[])
        SymbolicCashVM(oracle=oracle, active_bytecode=SymVal.const_bytes(bytes(mut)), utxo_bytecode=SymVal.from_bv_bytes(utxo35, 35)).run(bytes(mut[0:12]), st)
        exp = z3.Concat(z3.BitVecVal(0xAA20, 16), oracle.hash256(SymVal.const_bytes(bytes(mut)).bv, len(mut)), z3.BitVecVal(0x87, 8))
        s = z3.Solver()
        s.add(z3.And([g for _, g in st.guards]), utxo35 != exp)
        r = s.check()
        ce = f"forged utxo[0..4]={s.model().eval(z3.Extract(35*8-1, 31*8, utxo35), True).as_long():08x}" if r == z3.sat else ""
        return r, ce

    run_mutant("M1-MUT: Drop P2SH32 self-pin preamble", m1)

    # M2: Drop P2SH20 self-pinning preamble (`OP_EQUALVERIFY` at rdm20[11] -> `OP_2DROP`)
    def m2() -> Tuple[z3.CheckSatResult, str]:
        oracle = SymCryptoOracle()
        mut = bytearray(rdm20)
        assert mut[11] == OP_EQUALVERIFY
        mut[11] = OP_2DROP
        utxo23 = z3.BitVec("m2_utxo23", 23 * 8)
        st = SymState(stack=[])
        SymbolicCashVM(oracle=oracle, active_bytecode=SymVal.const_bytes(bytes(mut)), utxo_bytecode=SymVal.from_bv_bytes(utxo23, 23)).run(bytes(mut[0:12]), st)
        exp = z3.Concat(z3.BitVecVal(0xA914, 16), oracle.hash160(SymVal.const_bytes(bytes(mut)).bv, len(mut)), z3.BitVecVal(0x87, 8))
        s = z3.Solver()
        s.add(z3.And([g for _, g in st.guards]), utxo23 != exp)
        r = s.check()
        ce = f"forged utxo[0..4]={s.model().eval(z3.Extract(23*8-1, 19*8, utxo23), True).as_long():08x}" if r == z3.sat else ""
        return r, ce

    run_mutant("M2-MUT: Drop P2SH20 self-pin preamble", m2)

    # M3: Drop canonical branch-flag guard (`OP_DUP OP_SIZE OP_EQUALVERIFY` -> NOPs)
    def m3() -> Tuple[z3.CheckSatResult, str]:
        oracle = SymCryptoOracle()
        flag1 = SymVal.sym_bytes("m3_flag1", 1)
        st = SymState(stack=[flag1])
        SymbolicCashVM(oracle=oracle).run(bytes([OP_NOP, OP_NOP, OP_NOP]), st)
        s = z3.Solver()
        s.add(sym_cast_to_bool(st.stack[0]), flag1.bv != z3.BitVecVal(0x01, 8))
        r1 = s.check()
        bad_true = s.model().eval(flag1.bv, True).as_long() if r1 == z3.sat else -1
        # Also confirm 0x80 (negative zero) enters branch <0> without guard!
        s2 = z3.Solver()
        s2.add(z3.Not(sym_cast_to_bool(st.stack[0])), flag1.bv == z3.BitVecVal(0x80, 8))
        r2 = s2.check()
        assert r2 == z3.sat
        return r1, f"non-canonical flags accepted: 0x{bad_true:02x} -> <1>, 0x80 -> <0>"

    run_mutant("M3-MUT: Drop canonical branch-flag guard", m3)

    # M4: Drop Branch <1> 800 B zero-filler check (`rdm32[16:22]` -> `OP_DROP` + 5x `OP_NOP`)
    def m4() -> Tuple[z3.CheckSatResult, str]:
        oracle = SymCryptoOracle()
        mut_b1 = bytearray(rdm32[16:169])
        assert bytes(mut_b1[0:6]) == bytes.fromhex("000220038088")
        mut_b1[0:6] = bytes([OP_DROP, OP_NOP, OP_NOP, OP_NOP, OP_NOP, OP_NOP])
        st, v = build_branch1_router_sym(bytes(mut_b1), rdm32, 7922, 66, 32, 800, oracle)
        s = z3.Solver()
        s.add(z3.And([g for _, g in st.guards]), v["filler"].bv != z3.BitVecVal(0, 800 * 8))
        r = s.check()
        ce = f"non-zero filler[0]={s.model().eval(z3.Extract(800*8-1, 799*8, v['filler'].bv), True).as_long():#04x}" if r == z3.sat else ""
        return r, ce

    run_mutant("M4-MUT: Drop Branch <1> 800 B zero-filler check", m4)

    # M5: Drop Branch <1> `HASH256(compound_pk)` auth check (`OP_EQUALVERIFY` at rdm32[102] -> `OP_2DROP`)
    def m5() -> Tuple[z3.CheckSatResult, str]:
        oracle = SymCryptoOracle()
        mut_b1 = bytearray(rdm32[16:169])
        assert mut_b1[102 - 16] == OP_EQUALVERIFY
        mut_b1[102 - 16] = OP_2DROP
        st, v = build_branch1_router_sym(bytes(mut_b1), rdm32, 7922, 66, 32, 800, oracle)
        s = z3.Solver()
        s.add(
            z3.And([g for _, g in st.guards]),
            oracle.hash256(v["compound_pk"].bv, 66) != z3.BitVecVal(int.from_bytes(compound_pk_hash, "big"), 256),
        )
        r = s.check()
        return r, "forged compound_pk with wrong HASH256 accepted" if r == z3.sat else ""

    run_mutant("M5-MUT: Drop Branch <1> HASH256(compound_pk) check", m5)

    # M6: Drop `hybrid_prefix` `0x08` dispatch byte check (`OP_EQUALVERIFY` at prefix[12] -> `OP_2DROP`)
    def m6() -> Tuple[z3.CheckSatResult, str]:
        oracle = SymCryptoOracle()
        mut_b1 = bytearray(rdm32[16:169])
        off = (104 - 16) + 12
        assert mut_b1[off] == OP_EQUALVERIFY
        mut_b1[off] = OP_2DROP
        st, v = build_branch1_router_sym(bytes(mut_b1), rdm32, 7922, 66, 32, 800, oracle)
        tag_bv = z3.Extract(33 * 8 - 1, 32 * 8, v["compound_pk"].bv)
        s = z3.Solver()
        s.add(z3.And([g for _, g in st.guards]), tag_bv != z3.BitVecVal(0x08, 8))
        r = s.check()
        ce = f"forged PQ dispatch tag={s.model().eval(tag_bv, True).as_long():#04x}" if r == z3.sat else ""
        return r, ce

    run_mutant("M6-MUT: Drop hybrid_prefix 0x08 dispatch tag check", m6)

    # M7: Drop `hybrid_prefix` `0x40` Schnorr length tag check (`OP_EQUALVERIFY` at prefix[20] -> `OP_2DROP`)
    def m7() -> Tuple[z3.CheckSatResult, str]:
        oracle = SymCryptoOracle()
        mut_b1 = bytearray(rdm32[16:169])
        off = (104 - 16) + 20
        assert mut_b1[off] == OP_EQUALVERIFY
        mut_b1[off] = OP_2DROP
        st, v = build_branch1_router_sym(bytes(mut_b1), rdm32, 7922, 66, 32, 800, oracle)
        sig_tag_bv = z3.Extract(7922 * 8 - 1, 7921 * 8, v["compound_sig"].bv)
        s = z3.Solver()
        s.add(z3.And([g for _, g in st.guards]), sig_tag_bv != z3.BitVecVal(0x40, 8))
        r = s.check()
        ce = f"forged sig tag={s.model().eval(sig_tag_bv, True).as_long():#04x} != 0x40" if r == z3.sat else ""
        return r, ce

    run_mutant("M7-MUT: Drop hybrid_prefix 0x40 Schnorr tag check", m7)

    # M8: Drop `hybrid_prefix` strict `>1 B` `pq_sig` NULLFAIL guard (`OP_DUP OP_VERIFY` at prefix[26:28] -> NOPs)
    def m8() -> Tuple[z3.CheckSatResult, str]:
        oracle = SymCryptoOracle()
        mut_b1 = bytearray(rdm32[16:169])
        off = (104 - 16) + 26
        assert bytes(mut_b1[off : off + 2]) == bytes([OP_DUP, 0x69])  # OP_DUP OP_VERIFY
        mut_b1[off : off + 2] = bytes([OP_NOP, OP_NOP])
        # Feed 66 B non-empty compound_sig (0x40 || schnorr64 || ht1 -> 0 B pq_sig!)
        st, v = build_branch1_router_sym(bytes(mut_b1), rdm32, 66, 66, 32, 800, oracle)
        out_pq_sig = v["invoked_args"][0][0]
        assert out_pq_sig.as_bytes()[1] == 0
        s = z3.Solver()
        s.add(z3.And([g for _, g in st.guards]))
        r = s.check()
        return r, "non-empty 66 B compound_sig smuggled 0 B pq_sig past hybrid_prefix" if r == z3.sat else ""

    run_mutant("M8-MUT: Drop hybrid_prefix >1 B pq_sig NULLFAIL guard", m8)

    # M9: Drop `hybrid_prefix` `OP_CHECKDATASIGVERIFY` (`prefix[45]`)
    def m9() -> Tuple[z3.CheckSatResult, str]:
        oracle = SymCryptoOracle()
        assert prefix[45] == OP_CHECKDATASIGVERIFY
        mut_prefix = prefix[0:45] + bytes([OP_2DROP, OP_DROP]) + prefix[46:]
        mut_b1 = rdm32[16:104] + mut_prefix + rdm32[160:169]
        st, v = build_branch1_router_sym(mut_b1, rdm32, 7922, 66, 32, 800, oracle)
        secp_pk33 = z3.Extract(66 * 8 - 1, 33 * 8, v["compound_pk"].bv)
        schnorr64 = z3.Extract(7921 * 8 - 1, 7857 * 8, v["compound_sig"].bv)
        s = z3.Solver()
        s.add(
            z3.And([g for _, g in st.guards]),
            z3.Not(oracle.checkdatasig(schnorr64, 64, v["mid"].bv, 32, secp_pk33, 33)),
        )
        r = s.check()
        return r, "CHECKDATASIG(schnorr64, mid32, secp_pk)=False accepted (CS+CDS broken)" if r == z3.sat else ""

    run_mutant("M9-MUT: Drop hybrid_prefix OP_CHECKDATASIGVERIFY", m9)

    # M10: Drop Branch <0> Escape `OP_3 OP_PICK OP_EQUALVERIFY` (`rdm32[223:226]` -> `OP_DROP OP_NOP OP_NOP`)
    def m10() -> Tuple[z3.CheckSatResult, str]:
        oracle = SymCryptoOracle()
        mut_b0 = bytearray(rdm32[170:316])
        off = 223 - 170
        assert bytes(mut_b0[off : off + 3]) == bytes([0x53, 0x79, OP_EQUALVERIFY])
        mut_b0[off : off + 3] = bytes([OP_DROP, OP_NOP, OP_NOP])
        st, v = build_branch0_router_sym(bytes(mut_b0), oracle)
        s = z3.Solver()
        s.add(z3.And([g for _, g in st.guards]), v["esc_msg"].bv != v["computed_m_esc"].bv)
        r = s.check()
        return r, "forged esc_msg_hash != escape_builder digest accepted" if r == z3.sat else ""

    run_mutant("M10-MUT: Drop Escape M_esc == esc_msg_hash check", m10)

    # M11: Drop Branch <0> Escape `HASH256(esc_pk)` auth check (`OP_EQUALVERIFY` at rdm32[306] -> `OP_2DROP`)
    def m11() -> Tuple[z3.CheckSatResult, str]:
        oracle = SymCryptoOracle()
        mut_b0 = bytearray(rdm32[170:316])
        off = 306 - 170
        assert mut_b0[off] == OP_EQUALVERIFY
        mut_b0[off] = OP_2DROP
        st, v = build_branch0_router_sym(bytes(mut_b0), oracle)
        s = z3.Solver()
        s.add(
            z3.And([g for _, g in st.guards]),
            oracle.hash256(v["esc_pk"].bv, 32) != z3.BitVecVal(int.from_bytes(esc_pk_hash, "big"), 256),
        )
        r = s.check()
        return r, "forged esc_pk with wrong HASH256 accepted" if r == z3.sat else ""

    run_mutant("M11-MUT: Drop Escape HASH256(esc_pk) auth check", m11)

    # M12: Drop `slhdsa_cds_core` `idx_tree` 54-bit bitmask (`core[73:82]` -> NOPs)
    def m12() -> Tuple[z3.CheckSatResult, str]:
        oracle = SymCryptoOracle()
        mut_hmsg = bytearray(core[58:93])
        assert bytes(mut_hmsg[15:24]) == bytes.fromhex("073fffffffffffff84")
        mut_hmsg[15:24] = bytes([OP_NOP] * 9)
        d30 = z3.BitVec("m12_d30", 30 * 8)
        st = SymState(stack=[SymVal.from_bv_bytes(d30, 30)])
        SymbolicCashVM(oracle=oracle).run(bytes(mut_hmsg), st)
        tree_v, _ = st.stack[1].as_num()
        s = z3.Solver()
        s.add(tree_v >= z3.BitVecVal(1 << 54, SYM_NUM_BITS))
        r = s.check()
        ce = f"idx_tree={s.model().eval(tree_v, True).as_long():#x} >= 2^54" if r == z3.sat else ""
        return r, ce

    run_mutant("M12-MUT: Drop SLH-DSA idx_tree 54-bit mask", m12)

    # M13: Mutate `fn_merkle` (`OP_IF OP_SWAP OP_ENDIF` -> `OP_IF OP_NOP OP_ENDIF`)
    def m13() -> Tuple[z3.CheckSatResult, str]:
        oracle = SymCryptoOracle()
        mut_m = bytearray(fn_merkle)
        pos = fn_merkle.index(bytes([0x63, 0x7C, 0x68]))
        mut_m[pos + 1] = OP_NOP
        adrs78 = z3.BitVec("m13_adrs78", 78 * 8)
        adrs81 = z3.Concat(adrs78, z3.BitVecVal(0, 24))
        auth9 = z3.BitVec("m13_auth9", 9 * 16 * 8)
        leaf16 = z3.BitVec("m13_leaf16", 16 * 8)
        idx_u32 = z3.BitVec("m13_idx", 32)
        st = SymState(
            stack=[
                SymVal.from_bv_bytes(adrs81, 81),
                SymVal.from_bv_bytes(auth9, 9 * 16),
                SymVal.from_unsigned_bv_num(idx_u32),
                SymVal.from_bv_bytes(leaf16, 16),
                SymVal.const_num(9),
            ]
        )
        SymbolicCashVM(oracle=oracle).run(bytes(mut_m), st)
        out_bv, _ = st.stack[0].as_bytes()
        spec = fips205_compute_root(oracle, adrs78, auth9, idx_u32, leaf16, 9)
        s = z3.Solver()
        s.add(z3.ULE(idx_u32, z3.BitVecVal(511, 32)), out_bv != spec)
        r = s.check()
        ce = f"leaf_idx={s.model().eval(idx_u32, True).as_long()} diverges from FIPS 205" if r == z3.sat else ""
        return r, ce

    run_mutant("M13-MUT: Mutate fn_merkle child swap", m13)

    # M14: Mutate `fn_wots` checksum base constant `-480` (`02 e0 81` -> `-479` `02 df 81`)
    def m14() -> Tuple[z3.CheckSatResult, str]:
        oracle = SymCryptoOracle()
        mut_w = bytearray(fn_wots[0:40])
        assert bytes(mut_w[1:4]) == bytes.fromhex("02e081")
        mut_w[2] = 0xDF  # -479 instead of -480
        msg16 = z3.BitVec("m14_msg16", 16 * 8)
        st = SymState(stack=[SymVal.from_bv_bytes(msg16, 16)])
        SymbolicCashVM(oracle=oracle).run(bytes(mut_w), st)
        val_vm, _ = st.stack[0].as_num()
        _, csum_spec = fips205_wots_digits(msg16)
        spec = z3.ZeroExt(SYM_NUM_BITS - 144, z3.Concat(msg16, z3.Extract(11, 0, csum_spec), z3.BitVecVal(0, 4)))
        s = z3.Solver()
        s.add(val_vm != spec)
        r = s.check()
        ce = f"msg16={s.model().eval(msg16, True).as_long():032x} off-by-1 csum" if r == z3.sat else ""
        return r, ce

    run_mutant("M14-MUT: Mutate fn_wots checksum base -480 -> -479", m14)

    return results


# =============================================================================
# Main Entrypoint
# =============================================================================


def run_all_proofs() -> Tuple[bool, List[ProofResult]]:
    t_start = time.perf_counter()
    ctx = extract_live_hybrid()

    print("=" * 78)
    print(f"Z3 Formal Verification: 317 B Universal Hybrid + Q-Day Escape (Z3 {z3.get_version_string()})")
    print("=" * 78)
    print("Source         : src/lib/vault/composite-script.ts (live via repo-local jiti)")
    print(f"redeemScript   : {len(ctx['redeem32'])} B (P2SH32 & P2SH20, 12 B self-pin + 800 B filler)")
    print(f"hybrid_prefix  : {EXPECTED_HYBRID_PREFIX_LEN} B (SHA256 = {EXPECTED_HYBRID_PREFIX_SHA256})")
    print(f"slhdsa_cds_body: {EXPECTED_SLHDSA_CDS_BODY_LEN} B (SHA256 = {EXPECTED_SLHDSA_CDS_BODY_SHA256})")
    print(f"verifier_body  : {EXPECTED_VERIFIER_BODY_LEN} B (SHA256 = {EXPECTED_VERIFIER_BODY_SHA256})")
    print(f"escape_builder : {EXPECTED_ESCAPE_BUILDER_LEN} B (SHA256 = {EXPECTED_ESCAPE_BUILDER_SHA256})")
    print("-" * 78)

    results: List[ProofResult] = []
    for prover in (
        prove_theorem_1_preambles,
        prove_theorem_2_branch_guard,
        prove_theorem_3_hybrid_branch,
        prove_theorem_4_escape_branch,
        prove_theorem_5_slhdsa_init,
        prove_theorem_6_slhdsa_core_and_e2e,
    ):
        r = prover(ctx)
        results.append(r)
        mark = "PASS" if r.passed else "FAIL"
        print(f"[{mark}] {r.name:54s} | {r.status:14s} | {r.elapsed_s:.2f}s", flush=True)
        if r.details:
            print(f"       {r.details}", flush=True)

    mut_results = prove_mutations_sat(ctx)
    results.extend(mut_results)
    for r in mut_results:
        mark = "PASS" if r.passed else "FAIL"
        print(f"[{mark}] {r.name:54s} | {r.status:14s} | {r.elapsed_s:.2f}s", flush=True)
        if r.details:
            print(f"       {r.details}", flush=True)

    all_ok = all(r.passed for r in results)
    unsat_ok = sum(1 for r in results if r.expected == "UNSAT" and r.passed)
    unsat_tot = sum(1 for r in results if r.expected == "UNSAT")
    sat_ok = sum(1 for r in results if r.expected == "SAT" and r.passed)
    sat_tot = sum(1 for r in results if r.expected == "SAT")
    print("-" * 78)
    print(
        f"HYBRID FORMAL PROOF SUMMARY: "
        f"{sum(r.passed for r in results)}/{len(results)} VERIFIED "
        f"({unsat_ok}/{unsat_tot} UNSAT theorems, {sat_ok}/{sat_tot} SAT mutations) "
        f"in {time.perf_counter() - t_start:.2f}s"
    )
    print("=" * 78)
    return all_ok, results


if __name__ == "__main__":
    ok, _ = run_all_proofs()
    sys.exit(0 if ok else 1)
