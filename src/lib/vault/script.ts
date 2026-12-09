/**
 * Pure Bitcoin Cash Script (May 2026 Upgrade 12 VM) compiler for:
 *   - FIPS 205 SLH-DSA-SHA2-128s (SPHINCS+) signature verification
 *   - Full CashTokens + BIP-143 SIGHASH_ALL|SIGHASH_UTXOS|SIGHASH_FORKID (0x61)
 *     P2SH32 redeemScript (1,412 B; 9,274 B scriptSig; zero secp256k1)
 *   - Standalone SLH-DSA-SHA2-128s CHECKDATASIG verifier (1,052 B)
 *
 * Byte-for-byte identical to the live BCH Mainnet proof:
 *   - CashTokens spend: 6302dd40acf9af4ead81d75f8042e878c9670d0bc65c6b5930f5e78e3321cf86
 */

import { hash256 } from "@bitauth/libauth";
import { bytesToHex, concatBytes } from "../crypto/bytes";
import {
  type CashAddrPrefix,
  buildP2sh32LockingScript,
  encodeCashAddr,
  lockingScriptToElectrumScripthash,
} from "../bch/cashaddr";
import {
  OP_0,
  OP_0NOTEQUAL,
  OP_1,
  OP_10,
  OP_11,
  OP_12,
  OP_13,
  OP_14,
  OP_15,
  OP_16,
  OP_1ADD,
  OP_1NEGATE,
  OP_1SUB,
  OP_2,
  OP_2DROP,
  OP_2DUP,
  OP_2OVER,
  OP_2ROT,
  OP_2SWAP,
  OP_3,
  OP_3DUP,
  OP_4,
  OP_5,
  OP_6,
  OP_7,
  OP_8,
  OP_9,
  OP_ACTIVEBYTECODE,
  OP_ADD,
  OP_AND,
  OP_BEGIN,
  OP_BIN2NUM,
  OP_CAT,
  OP_DEFINE,
  OP_DROP,
  OP_DUP,
  OP_ELSE,
  OP_ENDIF,
  OP_EQUAL,
  OP_EQUALVERIFY,
  OP_FROMALTSTACK,
  OP_GREATERTHAN,
  OP_HASH256,
  OP_IF,
  OP_INPUTINDEX,
  OP_INPUTSEQUENCENUMBER,
  OP_INVERT,
  OP_INVOKE,
  OP_LESSTHAN,
  OP_LSHIFTNUM,
  OP_NIP,
  OP_NOT,
  OP_NOTIF,
  OP_NUM2BIN,
  OP_NUMEQUAL,
  OP_NUMEQUALVERIFY,
  OP_NUMNOTEQUAL,
  OP_OR,
  OP_OUTPOINTINDEX,
  OP_OUTPOINTTXHASH,
  OP_OUTPUTBYTECODE,
  OP_OUTPUTTOKENAMOUNT,
  OP_OUTPUTTOKENCATEGORY,
  OP_OUTPUTTOKENCOMMITMENT,
  OP_OUTPUTVALUE,
  OP_OVER,
  OP_PICK,
  OP_PUSHDATA1,
  OP_PUSHDATA2,
  OP_REVERSEBYTES,
  OP_ROLL,
  OP_ROT,
  OP_RSHIFTNUM,
  OP_SHA256,
  OP_SIZE,
  OP_SPLIT,
  OP_SUB,
  OP_SWAP,
  OP_TOALTSTACK,
  OP_TUCK,
  OP_TXINPUTCOUNT,
  OP_TXLOCKTIME,
  OP_TXOUTPUTCOUNT,
  OP_TXVERSION,
  OP_UNTIL,
  OP_UTXOBYTECODE,
  OP_UTXOTOKENAMOUNT,
  OP_UTXOTOKENCATEGORY,
  OP_UTXOTOKENCOMMITMENT,
  OP_UTXOVALUE,
  OP_VERIFY,
  OP_XOR,
  ScriptBuilder,
  encodeMinimalPush,
  encodeScriptNum,
} from "./opcodes";

export {
  OP_0,
  OP_0NOTEQUAL,
  OP_1,
  OP_10,
  OP_11,
  OP_12,
  OP_13,
  OP_14,
  OP_15,
  OP_16,
  OP_1ADD,
  OP_1NEGATE,
  OP_1SUB,
  OP_2,
  OP_2DROP,
  OP_2DUP,
  OP_2OVER,
  OP_2ROT,
  OP_2SWAP,
  OP_3,
  OP_3DUP,
  OP_4,
  OP_5,
  OP_6,
  OP_7,
  OP_8,
  OP_9,
  OP_ACTIVEBYTECODE,
  OP_ADD,
  OP_AND,
  OP_BEGIN,
  OP_BIN2NUM,
  OP_CAT,
  OP_DEFINE,
  OP_DROP,
  OP_DUP,
  OP_ELSE,
  OP_ENDIF,
  OP_EQUAL,
  OP_EQUALVERIFY,
  OP_FROMALTSTACK,
  OP_GREATERTHAN,
  OP_HASH256,
  OP_IF,
  OP_INPUTINDEX,
  OP_INPUTSEQUENCENUMBER,
  OP_INVERT,
  OP_INVOKE,
  OP_LESSTHAN,
  OP_LSHIFTNUM,
  OP_NIP,
  OP_NOT,
  OP_NOTIF,
  OP_NUM2BIN,
  OP_NUMEQUAL,
  OP_NUMEQUALVERIFY,
  OP_NUMNOTEQUAL,
  OP_OR,
  OP_OUTPOINTINDEX,
  OP_OUTPOINTTXHASH,
  OP_OUTPUTBYTECODE,
  OP_OUTPUTTOKENAMOUNT,
  OP_OUTPUTTOKENCATEGORY,
  OP_OUTPUTTOKENCOMMITMENT,
  OP_OUTPUTVALUE,
  OP_OVER,
  OP_PICK,
  OP_PUSHDATA1,
  OP_PUSHDATA2,
  OP_REVERSEBYTES,
  OP_ROLL,
  OP_ROT,
  OP_RSHIFTNUM,
  OP_SHA256,
  OP_SIZE,
  OP_SPLIT,
  OP_SUB,
  OP_SWAP,
  OP_TOALTSTACK,
  OP_TUCK,
  OP_TXINPUTCOUNT,
  OP_TXLOCKTIME,
  OP_TXOUTPUTCOUNT,
  OP_TXVERSION,
  OP_UNTIL,
  OP_UTXOBYTECODE,
  OP_UTXOTOKENAMOUNT,
  OP_UTXOTOKENCATEGORY,
  OP_UTXOTOKENCOMMITMENT,
  OP_UTXOVALUE,
  OP_VERIFY,
  OP_XOR,
  ScriptBuilder,
  encodeMinimalPush,
  encodeScriptNum,
};

export type VaultScriptVersion = "v2-cashtokens";

// Function IDs: 0..15 reserved for unrolled WOTS+ jump table C_0..C_15
const FN_MERKLE = Uint8Array.of(0x10);
const FN_WOTS = Uint8Array.of(0x11);
const FN_U32LE = Uint8Array.of(0x12);
const FN_CSIZE = Uint8Array.of(0x13);
const FN_TOKPREFIX = Uint8Array.of(0x14);
const FN_SER_TXOUT = Uint8Array.of(0x15);

const ZEROS_3 = new Uint8Array(3);
const ZEROS_4 = new Uint8Array(4);
const ZEROS_8 = new Uint8Array(8);
const ZEROS_48 = new Uint8Array(48);

function emitWotsChainStep(s: ScriptBuilder, j: number): void {
  s.op(OP_OVER);
  s.data(Uint8Array.of(j));
  s.op(OP_CAT, OP_SWAP, OP_CAT, OP_SHA256).num(16).op(OP_SPLIT, OP_DROP);
}

function defineWotsChainTable(s: ScriptBuilder): void {
  // C_15: no-op
  s.defineFn(encodeScriptNum(15), new ScriptBuilder(), "C_15");
  // C_14..C_10
  for (let k = 14; k >= 10; k--) {
    const b = new ScriptBuilder();
    for (let j = k; j < 15; j++) emitWotsChainStep(b, j);
    s.defineFn(encodeScriptNum(k), b, `C_${k}`);
  }
  // C_9..C_5 -> jump to C_10
  for (let k = 9; k >= 5; k--) {
    const b = new ScriptBuilder();
    for (let j = k; j < 10; j++) emitWotsChainStep(b, j);
    b.invoke(encodeScriptNum(10), "C_10");
    s.defineFn(encodeScriptNum(k), b, `C_${k}`);
  }
  // C_4..C_0 -> jump to C_5
  for (let k = 4; k >= 0; k--) {
    const b = new ScriptBuilder();
    for (let j = k; j < 5; j++) emitWotsChainStep(b, j);
    b.invoke(encodeScriptNum(5), "C_5");
    s.defineFn(encodeScriptNum(k), b, `C_${k}`);
  }
}

function buildFnMerkle(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.num(3).op(OP_ROLL);
  s.op(OP_SWAP);
  s.num(3).op(OP_ROLL);
  s.num(3).op(OP_ROLL);
  s.num(3).op(OP_ROLL);
  s.num(1);

  s.op(OP_BEGIN);
  s.op(OP_SWAP).num(16).op(OP_SPLIT, OP_TOALTSTACK);
  s.num(3).op(OP_ROLL);
  s.op(OP_DUP, OP_1, OP_RSHIFTNUM, OP_TUCK, OP_1, OP_LSHIFTNUM, OP_SUB);
  s.op(OP_SWAP, OP_TOALTSTACK);
  s.num(3).op(OP_ROLL, OP_ROT, OP_ROT);
  s.op(OP_IF, OP_SWAP, OP_ENDIF, OP_CAT);
  s.op(OP_FROMALTSTACK);
  s.num(4).op(OP_PICK).data(ZEROS_3).op(OP_CAT);
  s.num(3).op(OP_PICK, OP_1, OP_NUM2BIN, OP_CAT);
  s.op(OP_OVER, OP_4, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT);
  s.op(OP_ROT, OP_CAT);
  s.op(OP_SHA256).num(16).op(OP_SPLIT, OP_DROP);
  s.op(OP_FROMALTSTACK);
  s.num(3).op(OP_ROLL, OP_1ADD);
  s.op(OP_DUP).num(5).op(OP_PICK, OP_GREATERTHAN);
  s.op(OP_UNTIL);

  s.op(OP_2DROP);
  s.op(OP_NIP, OP_NIP, OP_NIP);
  return s;
}

function buildFnWots(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.op(OP_DUP).num(480).num(16);
  s.op(OP_BEGIN);
  s.op(OP_ROT).num(1).op(OP_SPLIT);
  s.op(OP_SWAP).data(Uint8Array.of(0x00)).op(OP_CAT, OP_BIN2NUM);
  s.op(OP_DUP, OP_4, OP_RSHIFTNUM);
  s.op(OP_TUCK, OP_4, OP_LSHIFTNUM, OP_SUB, OP_ADD);
  s.num(3).op(OP_ROLL, OP_SWAP, OP_SUB);
  s.op(OP_ROT, OP_1SUB);
  s.op(OP_DUP, OP_NOT);
  s.op(OP_UNTIL);
  s.op(OP_DROP, OP_NIP);

  s.op(OP_4, OP_LSHIFTNUM, OP_2, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT);
  s.op(OP_REVERSEBYTES).data(Uint8Array.of(0x00)).op(OP_CAT, OP_BIN2NUM);

  s.num(3).op(OP_PICK).data(Uint8Array.of(0x01)).op(OP_CAT);
  s.num(3).op(OP_PICK, OP_CAT).data(ZEROS_8).op(OP_CAT, OP_TOALTSTACK);
  s.num(3).op(OP_ROLL).data(Uint8Array.of(0x00)).op(OP_CAT);
  s.num(3).op(OP_ROLL, OP_CAT);

  s.data(new Uint8Array(0)).op(OP_2SWAP).num(0).num(140);
  s.op(OP_BEGIN);
  s.num(2).op(OP_PICK, OP_OVER, OP_RSHIFTNUM);
  s.op(OP_DUP, OP_2, OP_PICK, OP_LSHIFTNUM);
  s.num(4).op(OP_ROLL, OP_SWAP, OP_SUB);
  s.op(OP_ROT, OP_ROT);
  s.num(4).op(OP_ROLL).num(16).op(OP_SPLIT, OP_TOALTSTACK);
  s.num(6).op(OP_PICK).data(ZEROS_3).op(OP_CAT);
  s.num(5).op(OP_PICK, OP_1, OP_NUM2BIN, OP_CAT);
  s.data(ZEROS_3).op(OP_CAT);
  s.op(OP_SWAP, OP_ROT, OP_INVOKE, OP_NIP);
  s.num(4).op(OP_ROLL, OP_SWAP, OP_CAT);
  s.op(OP_FROMALTSTACK);
  s.num(3).op(OP_ROLL);
  s.num(4).op(OP_ROLL, OP_1ADD);
  s.num(4).op(OP_ROLL, OP_4, OP_SUB);
  s.op(OP_OVER).num(35).op(OP_NUMEQUAL);
  s.op(OP_UNTIL);

  s.op(OP_2DROP, OP_2DROP, OP_NIP);
  s.op(OP_FROMALTSTACK, OP_SWAP, OP_CAT);
  s.op(OP_SHA256).num(16).op(OP_SPLIT, OP_DROP);
  return s;
}

function buildSlhDsaVerifyBody(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.comment("=== SLH-DSA-SHA2-128s VERIFY ===");
  s.op(OP_SWAP).op(OP_SIZE).num(32).op(OP_NUMEQUALVERIFY);
  s.num(16).op(OP_SPLIT);
  s.op(OP_DUP, OP_TOALTSTACK);

  s.num(3).op(OP_ROLL).op(OP_SIZE).num(7856).op(OP_NUMEQUALVERIFY);
  s.num(16).op(OP_SPLIT).num(2912).op(OP_SPLIT);
  s.op(OP_TOALTSTACK, OP_TOALTSTACK);

  s.comment("H_msg");
  s.num(2).op(OP_PICK, OP_CAT);
  s.op(OP_DUP, OP_ROT, OP_CAT);
  s.data(Uint8Array.of(0x00, 0x00)).op(OP_CAT);
  s.num(3).op(OP_ROLL, OP_CAT);
  s.op(OP_SHA256);
  s.op(OP_CAT).data(ZEROS_4).op(OP_CAT, OP_SHA256);
  s.num(30).op(OP_SPLIT, OP_DROP);

  s.op(OP_SWAP).data(ZEROS_48).op(OP_CAT, OP_SWAP);

  s.comment("split_digest");
  s.num(21).op(OP_SPLIT).num(7).op(OP_SPLIT);
  s.data(Uint8Array.of(0x01, 0xff))
    .op(OP_AND, OP_REVERSEBYTES)
    .data(Uint8Array.of(0x00))
    .op(OP_CAT, OP_BIN2NUM);
  s.op(OP_SWAP)
    .data(Uint8Array.of(0x3f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff))
    .op(OP_AND, OP_REVERSEBYTES)
    .data(Uint8Array.of(0x00))
    .op(OP_CAT, OP_BIN2NUM);
  s.op(OP_ROT, OP_REVERSEBYTES).data(Uint8Array.of(0x00)).op(OP_CAT, OP_BIN2NUM);

  s.comment("FORS pkFromSig (k=14, a=12)");
  s.num(3).op(OP_PICK).data(Uint8Array.of(0x00)).op(OP_CAT);
  s.num(2).op(OP_PICK, OP_8, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT);
  s.num(3).op(OP_PICK, OP_4, OP_NUM2BIN, OP_REVERSEBYTES);
  s.op(OP_2DUP).data(Uint8Array.of(0x04)).op(OP_SWAP, OP_CAT, OP_CAT).data(ZEROS_8).op(OP_CAT);
  s.op(OP_ROT).data(Uint8Array.of(0x03)).op(OP_CAT, OP_ROT, OP_CAT);
  s.op(OP_FROMALTSTACK, OP_ROT, OP_TOALTSTACK);

  s.data(new Uint8Array(0)).op(OP_SWAP);
  s.num(0);
  s.num(4).op(OP_ROLL).num(156);

  s.op(OP_BEGIN);
  s.op(OP_2DUP, OP_RSHIFTNUM);
  s.op(OP_DUP, OP_2, OP_PICK, OP_LSHIFTNUM);
  s.num(3).op(OP_ROLL, OP_SWAP, OP_SUB);
  s.op(OP_ROT, OP_ROT);
  s.num(3).op(OP_PICK).num(12).op(OP_LSHIFTNUM, OP_ADD);

  s.num(4).op(OP_ROLL).num(208).op(OP_SPLIT, OP_TOALTSTACK);
  s.num(16).op(OP_SPLIT);

  s.num(7).op(OP_PICK).data(ZEROS_4).op(OP_CAT);
  s.num(3).op(OP_PICK, OP_4, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT);
  s.num(2).op(OP_ROLL, OP_CAT);
  s.op(OP_SHA256).num(16).op(OP_SPLIT, OP_DROP);

  s.num(7).op(OP_PICK);
  s.num(2).op(OP_ROLL);
  s.num(3).op(OP_ROLL);
  s.num(3).op(OP_ROLL);
  s.num(12);
  s.invoke(FN_MERKLE, "MERKLE");

  s.num(4).op(OP_ROLL, OP_SWAP, OP_CAT);
  s.op(OP_FROMALTSTACK);
  s.num(4).op(OP_ROLL, OP_1ADD);
  s.num(4).op(OP_ROLL);
  s.num(4).op(OP_ROLL).num(12).op(OP_SUB);
  s.num(2).op(OP_PICK).num(14).op(OP_NUMEQUAL);
  s.op(OP_UNTIL);

  s.op(OP_2DROP, OP_2DROP, OP_NIP);
  s.op(OP_FROMALTSTACK, OP_SWAP, OP_CAT, OP_SHA256).num(16).op(OP_SPLIT, OP_DROP);

  s.comment("Hypertree verify (d=7, hp=9)");
  s.num(0);
  s.op(OP_BEGIN);
  s.op(OP_FROMALTSTACK).num(704).op(OP_SPLIT, OP_TOALTSTACK);
  s.num(560).op(OP_SPLIT, OP_TOALTSTACK);

  s.num(5).op(OP_PICK);
  s.num(2).op(OP_PICK, OP_1, OP_NUM2BIN, OP_CAT);
  s.num(4).op(OP_PICK, OP_8, OP_NUM2BIN, OP_REVERSEBYTES, OP_CAT);
  s.op(OP_DUP, OP_TOALTSTACK);
  s.num(5).op(OP_PICK, OP_4, OP_NUM2BIN, OP_REVERSEBYTES);
  s.num(2).op(OP_ROLL);
  s.num(4).op(OP_ROLL);
  s.invoke(FN_WOTS, "WOTS");

  s.op(OP_FROMALTSTACK).data(Uint8Array.of(0x02, 0x00, 0x00, 0x00, 0x00)).op(OP_CAT);
  s.op(OP_FROMALTSTACK);
  s.num(5).op(OP_ROLL);
  s.num(3).op(OP_ROLL);
  s.num(9);
  s.invoke(FN_MERKLE, "MERKLE");

  s.op(OP_SWAP, OP_1ADD);
  s.num(2).op(OP_ROLL);
  s.op(OP_DUP, OP_9, OP_RSHIFTNUM);
  s.op(OP_TUCK, OP_9, OP_LSHIFTNUM, OP_SUB);
  s.op(OP_SWAP);
  s.op(OP_2SWAP);
  s.op(OP_DUP, OP_7, OP_NUMEQUAL);
  s.op(OP_UNTIL);

  s.op(OP_DROP);
  s.op(OP_NIP, OP_NIP, OP_NIP);
  s.op(OP_FROMALTSTACK, OP_DROP);
  s.op(OP_FROMALTSTACK);
  s.op(OP_EQUAL);
  return s;
}

function buildFnU32Le(): ScriptBuilder {
  return new ScriptBuilder().num(5).op(OP_NUM2BIN).num(4).op(OP_SPLIT, OP_DROP);
}

function buildFnCsize64(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.op(OP_DUP).num(253).op(OP_LESSTHAN, OP_IF);
  s.num(2).op(OP_NUM2BIN).num(1).op(OP_SPLIT, OP_DROP);
  s.op(OP_ELSE);
  s.op(OP_DUP).num(65536).op(OP_LESSTHAN, OP_IF);
  s.num(3).op(OP_NUM2BIN).num(2).op(OP_SPLIT, OP_DROP);
  s.data(Uint8Array.of(0xfd)).op(OP_SWAP, OP_CAT);
  s.op(OP_ELSE);
  s.op(OP_DUP).num(4294967296n).op(OP_LESSTHAN, OP_IF);
  s.num(5).op(OP_NUM2BIN).num(4).op(OP_SPLIT, OP_DROP);
  s.data(Uint8Array.of(0xfe)).op(OP_SWAP, OP_CAT);
  s.op(OP_ELSE);
  s.num(8).op(OP_NUM2BIN);
  s.data(Uint8Array.of(0xff)).op(OP_SWAP, OP_CAT);
  s.op(OP_ENDIF);
  s.op(OP_ENDIF);
  s.op(OP_ENDIF);
  return s;
}

function buildFnTokPrefix(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.num(2).op(OP_PICK, OP_SIZE, OP_NIP, OP_NOT, OP_IF);
  s.op(OP_2DROP);
  s.op(OP_ELSE);
  s.op(OP_DUP, OP_IF);
  s.invoke(FN_CSIZE, "CSIZE").num(16);
  s.op(OP_ELSE);
  s.num(0);
  s.op(OP_ENDIF);
  s.num(2).op(OP_ROLL);
  s.op(OP_SIZE, OP_DUP, OP_IF);
  s.invoke(FN_CSIZE, "CSIZE").op(OP_SWAP, OP_CAT);
  s.num(2).op(OP_ROLL, OP_CAT);
  s.op(OP_SWAP).num(64).op(OP_ADD);
  s.op(OP_ELSE);
  s.op(OP_2DROP);
  s.op(OP_ENDIF);
  s.num(2).op(OP_ROLL).num(32).op(OP_SPLIT);
  s.op(OP_SWAP, OP_TOALTSTACK);
  s.op(OP_DUP, OP_IF);
  s.op(OP_BIN2NUM).num(32).op(OP_ADD, OP_ADD);
  s.op(OP_ELSE);
  s.op(OP_DROP);
  s.op(OP_DUP).num(16).op(OP_NUMNOTEQUAL, OP_IF);
  s.num(32).op(OP_ADD);
  s.op(OP_ENDIF);
  s.op(OP_ENDIF);
  s.num(1).op(OP_NUM2BIN);
  s.op(OP_FROMALTSTACK, OP_SWAP, OP_CAT);
  s.data(Uint8Array.of(0xef)).op(OP_SWAP, OP_CAT);
  s.op(OP_SWAP, OP_CAT);
  s.op(OP_ENDIF);
  return s;
}

function buildFnSerTxOut(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.op(OP_CAT);
  s.op(OP_SIZE).invoke(FN_CSIZE, "CSIZE");
  s.op(OP_SWAP, OP_CAT);
  s.op(OP_SWAP).num(8).op(OP_NUM2BIN, OP_SWAP, OP_CAT);
  return s;
}

function buildBip143SighashCashTokens(): ScriptBuilder {
  const s = new ScriptBuilder();
  s.comment("=== BIP-143 CashTokens + SIGHASH_ALL|UTXOS|FORKID (0x61) ===");
  s.data(new Uint8Array(0)).data(new Uint8Array(0)).data(new Uint8Array(0)).num(0);
  s.op(OP_BEGIN);
  s.op(OP_DUP, OP_OUTPOINTTXHASH);
  s.op(OP_OVER, OP_OUTPOINTINDEX).invoke(FN_U32LE, "U32LE").op(OP_CAT);
  s.num(4).op(OP_ROLL, OP_SWAP, OP_CAT);

  s.op(OP_OVER, OP_UTXOVALUE);
  s.num(2).op(OP_PICK, OP_UTXOTOKENCATEGORY);
  s.num(3).op(OP_PICK, OP_UTXOTOKENCOMMITMENT);
  s.num(4).op(OP_PICK, OP_UTXOTOKENAMOUNT);
  s.invoke(FN_TOKPREFIX, "TOKPREFIX");
  s.num(3).op(OP_PICK, OP_UTXOBYTECODE);
  s.invoke(FN_SER_TXOUT, "SER_TXOUT");
  s.num(4).op(OP_ROLL, OP_SWAP, OP_CAT);

  s.num(2).op(OP_PICK, OP_INPUTSEQUENCENUMBER).invoke(FN_U32LE, "U32LE");
  s.num(4).op(OP_ROLL, OP_SWAP, OP_CAT);

  s.num(3).op(OP_ROLL, OP_1ADD);
  s.op(OP_DUP, OP_TXINPUTCOUNT, OP_NUMEQUAL);
  s.op(OP_UNTIL);
  s.op(OP_DROP);
  s.op(OP_HASH256, OP_ROT, OP_HASH256, OP_ROT, OP_HASH256, OP_ROT);

  s.data(new Uint8Array(0)).num(0);
  s.op(OP_BEGIN);
  s.op(OP_DUP, OP_OUTPUTVALUE);
  s.op(OP_OVER, OP_OUTPUTTOKENCATEGORY);
  s.num(2).op(OP_PICK, OP_OUTPUTTOKENCOMMITMENT);
  s.num(3).op(OP_PICK, OP_OUTPUTTOKENAMOUNT);
  s.invoke(FN_TOKPREFIX, "TOKPREFIX");
  s.num(2).op(OP_PICK, OP_OUTPUTBYTECODE);
  s.invoke(FN_SER_TXOUT, "SER_TXOUT");
  s.op(OP_ROT, OP_SWAP, OP_CAT);
  s.op(OP_SWAP, OP_1ADD);
  s.op(OP_DUP, OP_TXOUTPUTCOUNT, OP_NUMEQUAL);
  s.op(OP_UNTIL);
  s.op(OP_DROP, OP_HASH256);

  s.op(OP_TXVERSION).invoke(FN_U32LE, "U32LE");
  s.num(4).op(OP_ROLL, OP_CAT);
  s.num(3).op(OP_ROLL, OP_CAT);
  s.num(2).op(OP_ROLL, OP_CAT);
  s.op(OP_INPUTINDEX, OP_OUTPOINTTXHASH, OP_CAT);
  s.op(OP_INPUTINDEX, OP_OUTPOINTINDEX).invoke(FN_U32LE, "U32LE").op(OP_CAT);
  s.op(OP_INPUTINDEX, OP_UTXOTOKENCATEGORY);
  s.op(OP_INPUTINDEX, OP_UTXOTOKENCOMMITMENT);
  s.op(OP_INPUTINDEX, OP_UTXOTOKENAMOUNT);
  s.invoke(FN_TOKPREFIX, "TOKPREFIX").op(OP_CAT);
  s.op(OP_ACTIVEBYTECODE, OP_SIZE).invoke(FN_CSIZE, "CSIZE").op(OP_SWAP, OP_CAT, OP_CAT);
  s.op(OP_INPUTINDEX, OP_UTXOVALUE).num(8).op(OP_NUM2BIN, OP_CAT);
  s.op(OP_INPUTINDEX, OP_INPUTSEQUENCENUMBER).invoke(FN_U32LE, "U32LE").op(OP_CAT);
  s.op(OP_SWAP, OP_CAT);
  s.op(OP_TXLOCKTIME).invoke(FN_U32LE, "U32LE").op(OP_CAT);
  s.data(Uint8Array.of(0x61, 0x00, 0x00, 0x00)).op(OP_CAT);
  s.op(OP_HASH256);
  return s;
}

export function buildSlhDsaCheckDataSigScript(): ScriptBuilder {
  const s = new ScriptBuilder();
  defineWotsChainTable(s);
  s.defineFn(FN_MERKLE, buildFnMerkle(), "MERKLE");
  s.defineFn(FN_WOTS, buildFnWots(), "WOTS");
  s.raw(buildSlhDsaVerifyBody());
  return s;
}

export function buildVaultRedeemScript(
  pubkey32: Uint8Array,
  _version: VaultScriptVersion = "v2-cashtokens"
): ScriptBuilder {
  if (pubkey32.length !== 32) {
    throw new Error(`SLH-DSA-SHA2-128s public key must be 32 bytes, got ${pubkey32.length}`);
  }
  const s = new ScriptBuilder();
  defineWotsChainTable(s);
  s.defineFn(FN_MERKLE, buildFnMerkle(), "MERKLE");
  s.defineFn(FN_WOTS, buildFnWots(), "WOTS");
  s.defineFn(FN_U32LE, buildFnU32Le(), "U32LE");
  s.defineFn(FN_CSIZE, buildFnCsize64(), "CSIZE64");
  s.defineFn(FN_TOKPREFIX, buildFnTokPrefix(), "TOKPREFIX");
  s.defineFn(FN_SER_TXOUT, buildFnSerTxOut(), "SER_TXOUT");
  s.data(pubkey32, "SLHDSA_PK32");
  s.raw(buildBip143SighashCashTokens());
  s.raw(buildSlhDsaVerifyBody());
  return s;
}

export interface CompiledVaultContract {
  version: VaultScriptVersion;
  pubkey32: Uint8Array;
  pubkey32Hex: string;
  redeemScript: Uint8Array;
  redeemScriptHex: string;
  redeemScriptAsm: string;
  redeemHash32: Uint8Array;
  redeemHash32Hex: string;
  lockingScript: Uint8Array;
  lockingScriptHex: string;
  cashAddr: string;
  tokenCashAddr: string;
  electrumScripthash: string;
  sighashType: number;
  expectedScriptSigBytes: number;
}

export function compileVaultContract(
  pubkey32: Uint8Array,
  prefix: CashAddrPrefix = "bitcoincash",
  version: VaultScriptVersion = "v2-cashtokens"
): CompiledVaultContract {
  const builder = buildVaultRedeemScript(pubkey32, version);
  const redeemScript = builder.toBytes();
  const redeemHash32 = hash256(redeemScript);
  const lockingScript = buildP2sh32LockingScript(redeemHash32);
  const cashAddr = encodeCashAddr(prefix, "p2sh", redeemHash32, false);
  const tokenCashAddr = encodeCashAddr(prefix, "p2sh", redeemHash32, true);
  const electrumScripthash = lockingScriptToElectrumScripthash(lockingScript);
  // scriptSig = OP_PUSHDATA2 <7856> <sig> OP_PUSHDATA2 <len> <redeem>
  const expectedScriptSigBytes = 3 + 7856 + 3 + redeemScript.length;
  return {
    version,
    pubkey32,
    pubkey32Hex: bytesToHex(pubkey32),
    redeemScript,
    redeemScriptHex: bytesToHex(redeemScript),
    redeemScriptAsm: builder.toAsm(),
    redeemHash32,
    redeemHash32Hex: bytesToHex(redeemHash32),
    lockingScript,
    lockingScriptHex: bytesToHex(lockingScript),
    cashAddr,
    tokenCashAddr,
    electrumScripthash,
    sighashType: 0x61,
    expectedScriptSigBytes,
  };
}

/** Build minimal push-only P2SH32 scriptSig: <7856-byte SLH-DSA sig> <redeemScript>. */
export function buildVaultScriptSig(sig7856: Uint8Array, redeemScript: Uint8Array): Uint8Array {
  if (sig7856.length !== 7856) {
    throw new Error(`Expected 7856-byte SLH-DSA signature, got ${sig7856.length}`);
  }
  return concatBytes(encodeMinimalPush(sig7856), encodeMinimalPush(redeemScript));
}
