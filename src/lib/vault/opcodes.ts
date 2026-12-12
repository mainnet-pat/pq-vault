/**
 * Bitcoin Cash May 2026 (Upgrade 12 / BCH_2026_05) Script opcodes, minimal push helpers,
 * and `ScriptBuilder` backed by `@bitauth/libauth`'s `OpcodesBch`, `bigIntToVmNumber`,
 * and `encodeDataPush` (100% pure JS, zero WASM).
 */

import {
  OpcodesBch,
  bigIntToVmNumber,
  encodeDataPush,
} from "@bitauth/libauth";
import { bytesToHex, concatBytes } from "../crypto/bytes";

export const OP_0 = OpcodesBch.OP_0;
export const OP_PUSHDATA1 = OpcodesBch.OP_PUSHDATA_1;
export const OP_PUSHDATA2 = OpcodesBch.OP_PUSHDATA_2;
export const OP_1NEGATE = OpcodesBch.OP_1NEGATE;
export const OP_1 = OpcodesBch.OP_1;
export const OP_2 = OpcodesBch.OP_2;
export const OP_3 = OpcodesBch.OP_3;
export const OP_4 = OpcodesBch.OP_4;
export const OP_5 = OpcodesBch.OP_5;
export const OP_6 = OpcodesBch.OP_6;
export const OP_7 = OpcodesBch.OP_7;
export const OP_8 = OpcodesBch.OP_8;
export const OP_9 = OpcodesBch.OP_9;
export const OP_10 = OpcodesBch.OP_10;
export const OP_11 = OpcodesBch.OP_11;
export const OP_12 = OpcodesBch.OP_12;
export const OP_13 = OpcodesBch.OP_13;
export const OP_14 = OpcodesBch.OP_14;
export const OP_15 = OpcodesBch.OP_15;
export const OP_16 = OpcodesBch.OP_16;

export const OP_IF = OpcodesBch.OP_IF;
export const OP_NOTIF = OpcodesBch.OP_NOTIF;
export const OP_BEGIN = OpcodesBch.OP_BEGIN;
export const OP_UNTIL = OpcodesBch.OP_UNTIL;
export const OP_ELSE = OpcodesBch.OP_ELSE;
export const OP_ENDIF = OpcodesBch.OP_ENDIF;
export const OP_VERIFY = OpcodesBch.OP_VERIFY;
export const OP_RETURN = OpcodesBch.OP_RETURN;

export const OP_TOALTSTACK = OpcodesBch.OP_TOALTSTACK;
export const OP_FROMALTSTACK = OpcodesBch.OP_FROMALTSTACK;
export const OP_2DROP = OpcodesBch.OP_2DROP;
export const OP_2DUP = OpcodesBch.OP_2DUP;
export const OP_3DUP = OpcodesBch.OP_3DUP;
export const OP_2OVER = OpcodesBch.OP_2OVER;
export const OP_2ROT = OpcodesBch.OP_2ROT;
export const OP_2SWAP = OpcodesBch.OP_2SWAP;
export const OP_IFDUP = OpcodesBch.OP_IFDUP;
export const OP_DEPTH = OpcodesBch.OP_DEPTH;
export const OP_DROP = OpcodesBch.OP_DROP;
export const OP_DUP = OpcodesBch.OP_DUP;
export const OP_NIP = OpcodesBch.OP_NIP;
export const OP_OVER = OpcodesBch.OP_OVER;
export const OP_PICK = OpcodesBch.OP_PICK;
export const OP_ROLL = OpcodesBch.OP_ROLL;
export const OP_ROT = OpcodesBch.OP_ROT;
export const OP_SWAP = OpcodesBch.OP_SWAP;
export const OP_TUCK = OpcodesBch.OP_TUCK;

export const OP_CAT = OpcodesBch.OP_CAT;
export const OP_SPLIT = OpcodesBch.OP_SPLIT;
export const OP_NUM2BIN = OpcodesBch.OP_NUM2BIN;
export const OP_BIN2NUM = OpcodesBch.OP_BIN2NUM;
export const OP_SIZE = OpcodesBch.OP_SIZE;

export const OP_INVERT = OpcodesBch.OP_INVERT;
export const OP_AND = OpcodesBch.OP_AND;
export const OP_OR = OpcodesBch.OP_OR;
export const OP_XOR = OpcodesBch.OP_XOR;
export const OP_EQUAL = OpcodesBch.OP_EQUAL;
export const OP_EQUALVERIFY = OpcodesBch.OP_EQUALVERIFY;

export const OP_DEFINE = OpcodesBch.OP_DEFINE;
export const OP_INVOKE = OpcodesBch.OP_INVOKE;

export const OP_1ADD = OpcodesBch.OP_1ADD;
export const OP_1SUB = OpcodesBch.OP_1SUB;
export const OP_LSHIFTNUM = OpcodesBch.OP_LSHIFTNUM;
export const OP_RSHIFTNUM = OpcodesBch.OP_RSHIFTNUM;
export const OP_NEGATE = OpcodesBch.OP_NEGATE;
export const OP_NOT = OpcodesBch.OP_NOT;
export const OP_0NOTEQUAL = OpcodesBch.OP_0NOTEQUAL;
export const OP_ADD = OpcodesBch.OP_ADD;
export const OP_SUB = OpcodesBch.OP_SUB;
export const OP_MUL = OpcodesBch.OP_MUL;
export const OP_DIV = OpcodesBch.OP_DIV;
export const OP_MOD = OpcodesBch.OP_MOD;
export const OP_LSHIFTBIN = OpcodesBch.OP_LSHIFTBIN;
export const OP_RSHIFTBIN = OpcodesBch.OP_RSHIFTBIN;
export const OP_NUMEQUAL = OpcodesBch.OP_NUMEQUAL;
export const OP_NUMEQUALVERIFY = OpcodesBch.OP_NUMEQUALVERIFY;
export const OP_NUMNOTEQUAL = OpcodesBch.OP_NUMNOTEQUAL;
export const OP_LESSTHAN = OpcodesBch.OP_LESSTHAN;
export const OP_GREATERTHAN = OpcodesBch.OP_GREATERTHAN;
export const OP_LESSTHANOREQUAL = OpcodesBch.OP_LESSTHANOREQUAL;
export const OP_GREATERTHANOREQUAL = OpcodesBch.OP_GREATERTHANOREQUAL;
export const OP_WITHIN = OpcodesBch.OP_WITHIN;

export const OP_SHA256 = OpcodesBch.OP_SHA256;
export const OP_HASH160 = OpcodesBch.OP_HASH160;
export const OP_HASH256 = OpcodesBch.OP_HASH256;
export const OP_CHECKSIG = OpcodesBch.OP_CHECKSIG;
export const OP_CHECKSIGVERIFY = OpcodesBch.OP_CHECKSIGVERIFY;
export const OP_CHECKDATASIG = OpcodesBch.OP_CHECKDATASIG;
export const OP_CHECKDATASIGVERIFY = OpcodesBch.OP_CHECKDATASIGVERIFY;
export const OP_REVERSEBYTES = OpcodesBch.OP_REVERSEBYTES;

// Native Introspection
export const OP_INPUTINDEX = OpcodesBch.OP_INPUTINDEX;
export const OP_ACTIVEBYTECODE = OpcodesBch.OP_ACTIVEBYTECODE;
export const OP_TXVERSION = OpcodesBch.OP_TXVERSION;
export const OP_TXINPUTCOUNT = OpcodesBch.OP_TXINPUTCOUNT;
export const OP_TXOUTPUTCOUNT = OpcodesBch.OP_TXOUTPUTCOUNT;
export const OP_TXLOCKTIME = OpcodesBch.OP_TXLOCKTIME;
export const OP_UTXOVALUE = OpcodesBch.OP_UTXOVALUE;
export const OP_UTXOBYTECODE = OpcodesBch.OP_UTXOBYTECODE;
export const OP_OUTPOINTTXHASH = OpcodesBch.OP_OUTPOINTTXHASH;
export const OP_OUTPOINTINDEX = OpcodesBch.OP_OUTPOINTINDEX;
export const OP_INPUTBYTECODE = OpcodesBch.OP_INPUTBYTECODE;
export const OP_INPUTSEQUENCENUMBER = OpcodesBch.OP_INPUTSEQUENCENUMBER;
export const OP_OUTPUTVALUE = OpcodesBch.OP_OUTPUTVALUE;
export const OP_OUTPUTBYTECODE = OpcodesBch.OP_OUTPUTBYTECODE;
export const OP_UTXOTOKENCATEGORY = OpcodesBch.OP_UTXOTOKENCATEGORY;
export const OP_UTXOTOKENCOMMITMENT = OpcodesBch.OP_UTXOTOKENCOMMITMENT;
export const OP_UTXOTOKENAMOUNT = OpcodesBch.OP_UTXOTOKENAMOUNT;
export const OP_OUTPUTTOKENCATEGORY = OpcodesBch.OP_OUTPUTTOKENCATEGORY;
export const OP_OUTPUTTOKENCOMMITMENT = OpcodesBch.OP_OUTPUTTOKENCOMMITMENT;
export const OP_OUTPUTTOKENAMOUNT = OpcodesBch.OP_OUTPUTTOKENAMOUNT;

export const OP_NAMES: Record<number, string> = OpcodesBch;

export function encodeScriptNum(n: number | bigint): Uint8Array {
  return bigIntToVmNumber(typeof n === "bigint" ? n : BigInt(n));
}

export const encodeMinimalPush: (data: Uint8Array) => Uint8Array = encodeDataPush;

export function minimalPushLen(payloadLen: number): number {
  if (payloadLen === 0) return 1;
  if (payloadLen < OP_PUSHDATA1) return 1 + payloadLen;
  if (payloadLen <= 0xff) return 2 + payloadLen;
  return 3 + payloadLen;
}

export class ScriptBuilder {
  private readonly chunks: Uint8Array[] = [];
  private readonly asmLines: string[] = [];

  op(...ops: number[]): this {
    this.chunks.push(Uint8Array.from(ops));
    for (const o of ops) {
      this.asmLines.push(OP_NAMES[o] ?? `0x${o.toString(16).padStart(2, "0")}`);
    }
    return this;
  }

  num(n: number | bigint): this {
    if (n === 0 || n === 0n) return this.op(OP_0);
    if (typeof n === "number" && n >= 1 && n <= 16) return this.op(OP_1 - 1 + n);
    if (typeof n === "bigint" && n >= 1n && n <= 16n) return this.op(OP_1 - 1 + Number(n));
    if (n === -1 || n === -1n) return this.op(OP_1NEGATE);
    const raw = encodeScriptNum(n);
    this.chunks.push(encodeMinimalPush(raw));
    this.asmLines.push(n.toString());
    return this;
  }

  data(b: Uint8Array, label?: string): this {
    this.chunks.push(encodeMinimalPush(b));
    if (label) {
      this.asmLines.push(`<${label}:${b.length}B>`);
    } else if (b.length <= 16) {
      this.asmLines.push(`0x${bytesToHex(b)}`);
    } else {
      this.asmLines.push(`<${b.length}B:0x${bytesToHex(b.subarray(0, 6))}..>`);
    }
    return this;
  }

  comment(text: string): this {
    this.asmLines.push(`# ${text}`);
    return this;
  }

  raw(other: ScriptBuilder): this {
    this.chunks.push(other.toBytes());
    this.asmLines.push(...other.asmLines);
    return this;
  }

  rawBytes(bytes: Uint8Array, asm?: string): this {
    this.chunks.push(bytes);
    if (asm) this.asmLines.push(asm);
    return this;
  }

  defineFn(fnId: Uint8Array, body: ScriptBuilder, name: string): this {
    const bodyBytes = body.toBytes();
    this.data(bodyBytes, `FN_${name}`);
    this.data(fnId, `ID_${name}`);
    this.op(OP_DEFINE);
    return this;
  }

  invoke(fnId: Uint8Array, name?: string): this {
    this.data(fnId);
    this.op(OP_INVOKE);
    if (name) {
      this.asmLines[this.asmLines.length - 1] = `OP_INVOKE(${name})`;
    }
    return this;
  }

  toBytes(): Uint8Array {
    return concatBytes(...this.chunks);
  }

  toAsm(): string {
    return this.asmLines.join("\n");
  }
}
