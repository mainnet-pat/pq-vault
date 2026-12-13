/**
 * Annotated Bitauth IDE WalletTemplate (`wallet-template-v0`) builder for PQVault's
 * 1,412-byte Pure SLH-DSA (`v2-cashtokens`) P2SH32 redeemScript and Universal Hybrid + Q-Day Escape
 * `(secp256k1 AND PQ_1) OR PQ_2` (`hybrid` on `100'` / `hybrid-escape`, 305-317 B P2SH32/P2SH20 router).
 *
 * Uses only pure-JS `@bitauth/libauth` format codecs (`binToBase64`, `utf8ToBin`) so UI routes (`/`)
 * stay zero-WASM; exact byte-for-byte equivalence against `compileVaultContract()` and
 * `compileUniversalVault()` is verified in tests via `@bitauth/libauth`'s `walletTemplateToCompilerBch`.
 */

import { binToBase64, sha256, utf8ToBin } from "@bitauth/libauth";
import { MAINNET_PROOFS } from "../network/config";
import { bytesToHex, hexToBytes } from "../crypto/bytes";
import type { VaultScriptVersion } from "./script";
import {
  type PqLegKind,
  UNIVERSAL_PQ_SCHEME_META,
  buildUniversalCompoundPubkey,
  computeUniversalEscapePkHash32,
  encodePqLegWirePubkey,
  getCanonicalPqCdsBodyBytes,
} from "./composite-script";

export interface BitauthWalletTemplate {
  $schema: "https://libauth.org/schemas/wallet-template-v0.schema.json";
  name: string;
  description: string;
  entities: Record<string, never>;
  scenarios: Record<
    string,
    {
      name: string;
      description: string;
      transaction?: {
        version: number;
        inputs: Array<{
          outpointTransactionHash: string;
          outpointIndex: number;
          unlockingBytecode: ["slot"];
          sequenceNumber: number;
        }>;
        outputs: Array<{
          lockingBytecode: string;
          valueSatoshis: number;
          token?: {
            amount: string;
            category: string;
            nft?: {
              capability: "none" | "mutable" | "minting";
              commitment: string;
            };
          };
        }>;
        locktime: number;
      };
      sourceOutputs?: Array<{
        lockingBytecode: ["slot"];
        valueSatoshis: number;
        token?: {
          amount: string;
          category: string;
          nft?: {
            capability: "none" | "mutable" | "minting";
            commitment: string;
          };
        };
      }>;
    }
  >;
  scripts: Record<
    string,
    {
      name: string;
      script: string;
      lockingType?: "p2sh32" | "p2sh20";
      unlocks?: string;
      passes?: string[];
    }
  >;
  supported: ["BCH_2026_05"] | ["BCH_2026_05", "BCH_SPEC"];
}

function wotsStepAsm(step: number): string {
  const pushStep = step === 0 ? "<0x00>" : `<${step}>`;
  return `OP_OVER ${pushStep} OP_CAT OP_SWAP OP_CAT OP_SHA256 <16> OP_SPLIT OP_DROP`;
}

function buildStaticWotsTableAsm(): string {
  const lines: string[] = [
    "// ============================================================================",
    "// 1. 5-Step Chunked WOTS+ Hash-Chain Dispatch Table (Functions 0..15, 474 B)",
    "// ============================================================================",
    "// Invoking Fn d runs hash steps d..14 in at most 2 hops (C_0..4 -> C_5 -> C_10).",
    "// Kept static at 474 B for maximum May 2026 standard density headroom (+277 hashes)",
    "// and exact P2SH32 compatibility with live BCH Mainnet Proof #2.",
    "<0> <15> OP_DEFINE // Fn 15: no-op (0 steps)",
  ];

  // C_14..C_10 (direct steps k..14)
  for (let k = 14; k >= 10; k--) {
    const steps: string[] = [];
    for (let j = k; j < 15; j++) steps.push(wotsStepAsm(j));
    lines.push(`<${steps.join(" ")}> <${k}> OP_DEFINE // Fn ${k}: steps ${k}..14`);
  }

  // C_9..C_5 (steps k..9, then tail-call Fn 10)
  for (let k = 9; k >= 5; k--) {
    const steps: string[] = [];
    for (let j = k; j < 10; j++) steps.push(wotsStepAsm(j));
    steps.push("<10> OP_INVOKE");
    lines.push(`<${steps.join(" ")}> <${k}> OP_DEFINE // Fn ${k}: steps ${k}..9 -> Fn 10`);
  }

  // C_4..C_0 (steps k..4, then tail-call Fn 5)
  for (let k = 4; k >= 0; k--) {
    const steps: string[] = [];
    for (let j = k; j < 5; j++) steps.push(wotsStepAsm(j));
    steps.push("<5> OP_INVOKE");
    lines.push(`<${steps.join(" ")}> <${k}> OP_DEFINE // Fn ${k}: steps ${k}..4 -> Fn 5`);
  }

  return lines.join("\n");
}

const FN_MERKLE_ASM = `// Fn 16 (0x10): Walk a Merkle authentication path (shared by FORS and XMSS)
// Input:  [adrs_prefix, auth_path, leaf_node, leaf_idx, tree_height]
// Output: [root_node]
<3> OP_ROLL OP_SWAP
<3> OP_ROLL
<3> OP_ROLL
<3> OP_ROLL
<1>  // height h = 1
OP_BEGIN
  // Split next 16-byte sibling node from auth_path
  OP_SWAP <16> OP_SPLIT OP_TOALTSTACK

  // Compute bit = idx & 1 and idx = idx >> 1
  <3> OP_ROLL
  OP_DUP <1> OP_RSHIFTNUM
  OP_TUCK <1> OP_LSHIFTNUM OP_SUB
  OP_SWAP OP_TOALTSTACK

  // Order (left || right) based on parity bit
  <3> OP_ROLL OP_ROT OP_ROT
  OP_IF
    OP_SWAP
  OP_ENDIF
  OP_CAT

  // Build compressed ADRS: adrs_prefix || 0x000000 || byte(h) || BE4(idx >> h)
  OP_FROMALTSTACK
  <4> OP_PICK <0x000000> OP_CAT
  <3> OP_PICK <1> OP_NUM2BIN OP_CAT
  OP_OVER <4> OP_NUM2BIN OP_REVERSEBYTES OP_CAT
  OP_ROT OP_CAT

  // Hash parent node (truncated SHA-256, 16 bytes)
  OP_SHA256 <16> OP_SPLIT OP_DROP

  // Advance h++ until h > tree_height
  OP_FROMALTSTACK
  <3> OP_ROLL OP_1ADD
  OP_DUP <5> OP_PICK OP_GREATERTHAN
OP_UNTIL
OP_2DROP OP_NIP OP_NIP OP_NIP`;

const FN_WOTS_PK_ASM = `// Fn 17 (0x11): Recover 16-byte WOTS+ public key from 560-byte signature
// Input:  [layer_tree_prefix, kp_be4, wots_sig, msg_16B]
// Output: [wots_pk_16B]

// 1. Compute WOTS+ checksum: csum = 480 - sum(32 nibbles of msg_16B)
OP_DUP
<480>  // 32 * (w - 1) = 32 * 15
<16>   // 16 bytes in msg
OP_BEGIN
  OP_ROT <1> OP_SPLIT OP_SWAP
  <0x00> OP_CAT OP_BIN2NUM
  OP_DUP <4> OP_RSHIFTNUM
  OP_TUCK <4> OP_LSHIFTNUM OP_SUB
  OP_ADD
  <3> OP_ROLL OP_SWAP OP_SUB
  OP_ROT OP_1SUB
  OP_DUP OP_NOT
OP_UNTIL
OP_DROP OP_NIP

// 2. Pack msg (16B) || (csum << 4) (2B BE) into a 144-bit BigInt
<4> OP_LSHIFTNUM <2> OP_NUM2BIN OP_REVERSEBYTES
OP_CAT OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM

// 3. Stash WOTS_PK (type = 1) prefix on altstack, prepare WOTS_HASH (type = 0) prefix
<3> OP_PICK <0x01> OP_CAT
<3> OP_PICK OP_CAT
<0x0000000000000000> OP_CAT
OP_TOALTSTACK
<3> OP_ROLL <0x00> OP_CAT
<3> OP_ROLL OP_CAT

// 4. Loop over all 35 chains (32 msg + 3 checksum), extracting 4-bit nibbles
<0> OP_2SWAP <0> <140>  // chain_idx = 0, shift = 140 down to 4
OP_BEGIN
  // Extract 4-bit digit d = packed >> shift; packed -= d << shift
  <2> OP_PICK OP_OVER OP_RSHIFTNUM
  OP_DUP <2> OP_PICK OP_LSHIFTNUM
  <4> OP_ROLL OP_SWAP OP_SUB
  OP_ROT OP_ROT

  // Split next 16-byte signature chunk
  <4> OP_ROLL <16> OP_SPLIT OP_TOALTSTACK

  // Build chain prefix: wots_hash_prefix || 0x000000 || byte(chain_idx) || 0x000000
  <6> OP_PICK <0x000000> OP_CAT
  <5> OP_PICK <1> OP_NUM2BIN OP_CAT
  <0x000000> OP_CAT

  // Dynamic dispatch into Fn d (executes hash steps d..14)
  OP_SWAP OP_ROT OP_INVOKE
  OP_NIP

  // Append endpoint to accumulator, advance chain_idx++ and shift -= 4
  <4> OP_ROLL OP_SWAP OP_CAT
  OP_FROMALTSTACK
  <3> OP_ROLL <4> OP_ROLL OP_1ADD
  <4> OP_ROLL <4> OP_SUB
  OP_OVER <35> OP_NUMEQUAL
OP_UNTIL
OP_2DROP OP_2DROP OP_NIP

// 5. Compress all 35 endpoints under WOTS_PK -> 16-byte wots_pk
OP_FROMALTSTACK OP_SWAP OP_CAT
OP_SHA256 <16> OP_SPLIT OP_DROP`;

const FN_LE4_ASM = `// Fn 18 (0x12): Encode unsigned integer as 4-byte little-endian
<5> OP_NUM2BIN
<4> OP_SPLIT OP_DROP`;

const FN_VARINT_ASM = `// Fn 19 (0x13): Encode non-negative integer as Bitcoin CompactSize (VarInt, up to 64-bit)
OP_DUP <253> OP_LESSTHAN
OP_IF
  <2> OP_NUM2BIN <1> OP_SPLIT OP_DROP
OP_ELSE
  OP_DUP <65536> OP_LESSTHAN
  OP_IF
    <3> OP_NUM2BIN <2> OP_SPLIT OP_DROP
    <0xfd> OP_SWAP OP_CAT
  OP_ELSE
    OP_DUP <4294967296> OP_LESSTHAN
    OP_IF
      <5> OP_NUM2BIN <4> OP_SPLIT OP_DROP
      <0xfe> OP_SWAP OP_CAT
    OP_ELSE
      <8> OP_NUM2BIN
      <0xff> OP_SWAP OP_CAT
    OP_ENDIF
  OP_ENDIF
OP_ENDIF`;

const FN_TOKEN_PREFIX_ASM = `// Fn 20 (0x14): Serialize CashTokens PREFIX_TOKEN (0xef)
// Input:  [category, commitment, amount]
// Output: [serialized_token_prefix] (empty if no token)
<2> OP_PICK OP_SIZE OP_NIP OP_NOT
OP_IF
  OP_2DROP  // No token on this UTXO/output -> returns empty byte array
OP_ELSE
  // Encode fungible amount (bitfield flag 0x10 = 16)
  OP_DUP
  OP_IF
    <19> OP_INVOKE <16>
  OP_ELSE
    <0>
  OP_ENDIF

  // Encode NFT commitment if non-empty (bitfield flag 0x40 = 64)
  <2> OP_ROLL OP_SIZE OP_DUP
  OP_IF
    <19> OP_INVOKE OP_SWAP OP_CAT
    <2> OP_ROLL OP_CAT
    OP_SWAP <64> OP_ADD
  OP_ELSE
    OP_2DROP
  OP_ENDIF

  // Split 32-byte category ID from optional capability byte (flag 0x20 = 32)
  <2> OP_ROLL <32> OP_SPLIT OP_SWAP OP_TOALTSTACK
  OP_DUP
  OP_IF
    OP_BIN2NUM <32> OP_ADD OP_ADD
  OP_ELSE
    OP_DROP
    OP_DUP <16> OP_NUMNOTEQUAL
    OP_IF
      <32> OP_ADD
    OP_ENDIF
  OP_ENDIF

  // Assemble 0xef || category(32B) || bitfield(1B) || commitment || amount
  <1> OP_NUM2BIN
  OP_FROMALTSTACK OP_SWAP OP_CAT
  <0xef> OP_SWAP OP_CAT
  OP_SWAP OP_CAT
OP_ENDIF`;

const FN_SERIALIZE_OUT_ASM = `// Fn 21 (0x15): Serialize UTXO or transaction output for sighash
// Input:  [value, token_prefix, locking_bytecode]
// Output: [LE8(value) || varint(len(token_prefix||bytecode)) || token_prefix || bytecode]
OP_CAT
OP_SIZE <19> OP_INVOKE OP_SWAP OP_CAT
OP_SWAP <8> OP_NUM2BIN OP_SWAP OP_CAT`;

const SIGHASH_V2_ASM = `// ============================================================================
// 4. Reconstruct BCH Sighash 0x61 (SIGHASH_ALL | SIGHASH_UTXOS | SIGHASH_FORKID)
// ============================================================================
// 4a. Accumulate all inputs -> hashPrevouts, hashUtxos, hashSequence
<0> <0> <0> <0>  // [prevouts='', utxos='', sequences='', i=0]
OP_BEGIN
  // Outpoint: txid || LE4(vout)
  OP_DUP OP_OUTPOINTTXHASH
  OP_OVER OP_OUTPOINTINDEX <18> OP_INVOKE
  OP_CAT
  <4> OP_ROLL OP_SWAP OP_CAT

  // Spent UTXO (including CashTokens)
  OP_OVER OP_UTXOVALUE
  <2> OP_PICK OP_UTXOTOKENCATEGORY
  <3> OP_PICK OP_UTXOTOKENCOMMITMENT
  <4> OP_PICK OP_UTXOTOKENAMOUNT
  <20> OP_INVOKE
  <3> OP_PICK OP_UTXOBYTECODE
  <21> OP_INVOKE
  <4> OP_ROLL OP_SWAP OP_CAT

  // Sequence number: LE4(nSequence)
  <2> OP_PICK OP_INPUTSEQUENCENUMBER <18> OP_INVOKE
  <4> OP_ROLL OP_SWAP OP_CAT

  // Next input
  <3> OP_ROLL OP_1ADD
  OP_DUP OP_TXINPUTCOUNT OP_NUMEQUAL
OP_UNTIL
OP_DROP
OP_HASH256 OP_ROT  // hashSequence
OP_HASH256 OP_ROT  // hashPrevouts
OP_HASH256 OP_ROT  // hashUtxos

// 4b. Accumulate all outputs -> hashOutputs
<0> <0>  // [outputs='', i=0]
OP_BEGIN
  OP_DUP OP_OUTPUTVALUE
  OP_OVER OP_OUTPUTTOKENCATEGORY
  <2> OP_PICK OP_OUTPUTTOKENCOMMITMENT
  <3> OP_PICK OP_OUTPUTTOKENAMOUNT
  <20> OP_INVOKE
  <2> OP_PICK OP_OUTPUTBYTECODE
  <21> OP_INVOKE
  OP_ROT OP_SWAP OP_CAT
  OP_SWAP OP_1ADD
  OP_DUP OP_TXOUTPUTCOUNT OP_NUMEQUAL
OP_UNTIL
OP_DROP
OP_HASH256  // hashOutputs

// 4c. Assemble full preimage and double-SHA256 -> 32-byte message M
OP_TXVERSION <18> OP_INVOKE
<4> OP_ROLL OP_CAT                                     // || hashPrevouts
<3> OP_ROLL OP_CAT                                     // || hashUtxos
<2> OP_ROLL OP_CAT                                     // || hashSequence
OP_INPUTINDEX OP_OUTPOINTTXHASH OP_CAT                 // || current txid
OP_INPUTINDEX OP_OUTPOINTINDEX <18> OP_INVOKE OP_CAT   // || LE4(vout)
OP_INPUTINDEX OP_UTXOTOKENCATEGORY
OP_INPUTINDEX OP_UTXOTOKENCOMMITMENT
OP_INPUTINDEX OP_UTXOTOKENAMOUNT
<20> OP_INVOKE OP_CAT                                  // || current token prefix
OP_ACTIVEBYTECODE
OP_SIZE <19> OP_INVOKE OP_SWAP OP_CAT OP_CAT           // || varint || scriptCode
OP_INPUTINDEX OP_UTXOVALUE <8> OP_NUM2BIN OP_CAT       // || LE8(value)
OP_INPUTINDEX OP_INPUTSEQUENCENUMBER <18> OP_INVOKE OP_CAT // || LE4(nSequence)
OP_SWAP OP_CAT                                         // || hashOutputs
OP_TXLOCKTIME <18> OP_INVOKE OP_CAT                    // || LE4(nLockTime)
<0x61000000> OP_CAT                                    // || sighash type 0x61
OP_HASH256                                             // M = HASH256(preimage)`;

const SLHDSA_VERIFY_BODY_ASM = `// ============================================================================
// 5. Parse Public Key & 7,856-byte Signature, Compute H_msg (m = 30 bytes)
// ============================================================================
OP_SWAP
OP_SIZE <32> OP_NUMEQUALVERIFY
<16> OP_SPLIT                                          // PK.seed (16B) || PK.root (16B)
OP_DUP OP_TOALTSTACK                                   // Altstack: [PK.root]

<3> OP_ROLL
OP_SIZE <7856> OP_NUMEQUALVERIFY                       // SLH-DSA-128s sig length
<16> OP_SPLIT                                          // R (16B) || rest
<2912> OP_SPLIT                                        // SIG_FORS (2,912B) || SIG_HT (4,928B)
OP_TOALTSTACK                                          // Altstack: [PK.root, SIG_HT]
OP_TOALTSTACK                                          // Altstack: [PK.root, SIG_HT, SIG_FORS]

// FIPS 205 Pure SLH-DSA H_msg (ctx = '' -> domain 0x00 || len 0x00 || M):
//   inner  = SHA256(R || PK.seed || PK.root || 0x0000 || M)
//   digest = SHA256(R || PK.seed || inner || 0x00000000)[0..30]
<2> OP_PICK OP_CAT                                     // R || PK.seed
OP_DUP OP_ROT OP_CAT                                   // R || PK.seed || PK.root
<0x0000> OP_CAT                                        // || 0x00 || 0x00
<3> OP_ROLL OP_CAT                                     // || M
OP_SHA256
OP_CAT                                                 // R || PK.seed || inner
<0x00000000> OP_CAT                                    // || MGF1 counter 0
OP_SHA256
<30> OP_SPLIT OP_DROP                                  // 30-byte digest

// Pad PK.seed to 64-byte SHA-256 block size (PK.seed || 48 zero bytes)
OP_SWAP
<0x000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000>
OP_CAT
OP_SWAP

// Split digest into md (21B = 168b), idx_tree (54b), idx_leaf (9b)
<21> OP_SPLIT
<7> OP_SPLIT
<0x01ff> OP_AND OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM             // idx_leaf (0..511)
OP_SWAP
<0x3fffffffffffff> OP_AND OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM   // idx_tree (54-bit)
OP_ROT
OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM                             // md (168-bit BigInt)

// ============================================================================
// 6. FORS Verification (k = 14 trees, height a = 12)
// ============================================================================
// Build compressed ADRS prefixes for FORS_ROOTS (type = 4) and FORS_TREE (type = 3)
<3> OP_PICK <0x00> OP_CAT                              // PK.seed_pad || layer(0)
<2> OP_PICK <8> OP_NUM2BIN OP_REVERSEBYTES OP_CAT      // || BE8(idx_tree)
<3> OP_PICK <4> OP_NUM2BIN OP_REVERSEBYTES             // BE4(idx_leaf)
OP_2DUP
<0x04> OP_SWAP OP_CAT OP_CAT                           // || type=4 || BE4(kp)
<0x0000000000000000> OP_CAT                            // || height(0) || index(0)
OP_ROT <0x03> OP_CAT OP_ROT OP_CAT                     // || type=3 || BE4(kp)
OP_FROMALTSTACK                                        // Pop SIG_FORS
OP_ROT OP_TOALTSTACK                                   // Save FORS_ROOTS prefix

<0> OP_SWAP <0> <4> OP_ROLL <156>                      // i = 0, shift = 156 down to 0
OP_BEGIN
  // Extract next 12-bit leaf index from md
  OP_2DUP OP_RSHIFTNUM
  OP_DUP <2> OP_PICK OP_LSHIFTNUM
  <3> OP_ROLL OP_SWAP OP_SUB
  OP_ROT OP_ROT

  // Global FORS leaf index = (i << 12) + idx_i
  <3> OP_PICK <12> OP_LSHIFTNUM OP_ADD

  // Split 208B from SIG_FORS: 16B secret leaf || 192B auth path (12 * 16B)
  <4> OP_ROLL <208> OP_SPLIT OP_TOALTSTACK
  <16> OP_SPLIT

  // Hash secret leaf at tree_height = 0
  <7> OP_PICK
  <0x00000000> OP_CAT                                  // BE4(tree_height = 0)
  <3> OP_PICK <4> OP_NUM2BIN OP_REVERSEBYTES OP_CAT    // BE4(tree_index)
  <2> OP_ROLL OP_CAT                                   // || secret_leaf
  OP_SHA256 <16> OP_SPLIT OP_DROP

  // Compute 16-byte FORS tree root via Fn 16 (height = 12)
  <7> OP_PICK
  <2> OP_ROLL <3> OP_ROLL <3> OP_ROLL
  <12> <16> OP_INVOKE

  // Append root to accumulator, advance i++ and shift -= 12
  <4> OP_ROLL OP_SWAP OP_CAT
  OP_FROMALTSTACK
  <4> OP_ROLL OP_1ADD
  <4> OP_ROLL <4> OP_ROLL <12> OP_SUB
  <2> OP_PICK <14> OP_NUMEQUAL
OP_UNTIL
OP_2DROP OP_2DROP OP_NIP

// Compress all 14 FORS roots under FORS_ROOTS -> 16-byte fors_pk
OP_FROMALTSTACK OP_SWAP OP_CAT
OP_SHA256 <16> OP_SPLIT OP_DROP

// ============================================================================
// 7. XMSS Hypertree Verification (d = 7 layers, subtree height h' = 9)
// ============================================================================
<0>  // layer = 0
OP_BEGIN
  // Split 704B from SIG_HT: 560B WOTS+ sig || 144B XMSS auth path (9 * 16B)
  OP_FROMALTSTACK
  <704> OP_SPLIT OP_TOALTSTACK
  <560> OP_SPLIT OP_TOALTSTACK

  // Build layer/tree ADRS prefix: PK.seed_pad || byte(layer) || BE8(idx_tree)
  <5> OP_PICK
  <2> OP_PICK <1> OP_NUM2BIN OP_CAT
  <4> OP_PICK <8> OP_NUM2BIN OP_REVERSEBYTES OP_CAT
  OP_DUP OP_TOALTSTACK

  // Recover 16-byte WOTS+ public key via Fn 17
  <5> OP_PICK <4> OP_NUM2BIN OP_REVERSEBYTES           // BE4(idx_leaf)
  <2> OP_ROLL <4> OP_ROLL                              // wots_sig, current node
  <17> OP_INVOKE

  // Walk 9-level XMSS Merkle path (type = TREE(2), kp = 0) via Fn 16
  OP_FROMALTSTACK <0x0200000000> OP_CAT
  OP_FROMALTSTACK
  <5> OP_ROLL <3> OP_ROLL
  <9> <16> OP_INVOKE

  // Advance layer++ and shift indices: idx_leaf = idx_tree & 0x1ff, idx_tree >>= 9
  OP_SWAP OP_1ADD
  <2> OP_ROLL
  OP_DUP <9> OP_RSHIFTNUM
  OP_TUCK <9> OP_LSHIFTNUM OP_SUB
  OP_SWAP OP_2SWAP
  OP_DUP <7> OP_NUMEQUAL
OP_UNTIL

// ============================================================================
// 8. Final Cleanup & Root Verification
// ============================================================================
OP_DROP OP_NIP OP_NIP OP_NIP
OP_FROMALTSTACK OP_DROP  // Drop empty SIG_HT remainder
OP_FROMALTSTACK          // Pop hardcoded PK.root
OP_EQUAL`;

/**
 * Construct a fully annotated Bitauth IDE WalletTemplate (`wallet-template-v0`)
 * that compiles byte-for-byte identically to `compileVaultContract(pubkey32, prefix, version)`.
 */
export function buildVaultBitauthTemplate(params: {
  pubkey32Hex: string;
  version?: VaultScriptVersion;
  lockingType?: "p2sh32" | "p2sh20";
  label?: string;
}): BitauthWalletTemplate {
  const lockingType = params.lockingType ?? "p2sh32";
  const pkHex = params.pubkey32Hex.trim().toLowerCase().replace(/^0x/i, "");
  if (!/^[0-9a-f]{64}$/.test(pkHex)) {
    throw new Error("Expected 32-byte (64-hex) SLH-DSA-SHA2-128s public key");
  }

  const fnDefs = [
    "// ============================================================================",
    "// 2. Register SLH-DSA & BCH Sighash Subroutines (Functions 16..21)",
    "// ============================================================================",
    "<fn_merkle>        <16> OP_DEFINE",
    "<fn_wots_pk>       <17> OP_DEFINE",
    "<fn_le4>           <18> OP_DEFINE",
    "<fn_varint>        <19> OP_DEFINE",
    "<fn_token_prefix>  <20> OP_DEFINE",
    "<fn_serialize_out> <21> OP_DEFINE",
  ].join("\n");

  const pkSection = [
    "// ============================================================================",
    "// 3. Hardcoded SLH-DSA-SHA2-128s Public Key (PK.seed 16B || PK.root 16B)",
    "// ============================================================================",
    `<0x${pkHex}>`,
  ].join("\n");

  const prevoutScript = [
    buildStaticWotsTableAsm(),
    "",
    fnDefs,
    "",
    pkSection,
    "",
    SIGHASH_V2_ASM,
    "",
    SLHDSA_VERIFY_BODY_ASM,
  ].join("\n");

  const isMainnetProof = pkHex === MAINNET_PROOFS.v2CashTokens.pubkey32Hex;

  const scenarios: BitauthWalletTemplate["scenarios"] = isMainnetProof
    ? {
        debug_tx_input_0: {
          name: "Mainnet Proof (Input 0)",
          description: `Live BCH Mainnet CashTokens spend ${MAINNET_PROOFS.v2CashTokens.spendTxid}`,
          transaction: {
            version: 2,
            inputs: [
              {
                outpointTransactionHash: MAINNET_PROOFS.v2CashTokens.fundingTxid,
                outpointIndex: 0,
                unlockingBytecode: ["slot"],
                sequenceNumber: 4294967295,
              },
            ],
            outputs: [
              {
                lockingBytecode: "76a914006e739017dde1a4054d72e21096b182f3d7f04988ac",
                valueSatoshis: 8500,
                token: {
                  amount: "2100000000000000",
                  category: MAINNET_PROOFS.v2CashTokens.category,
                  nft: {
                    capability: "mutable",
                    commitment: "50512d5350454e542d534c482d4453412d31323873",
                  },
                },
              },
              {
                lockingBytecode:
                  "6a3c534c482d4453412d534841322d31323873202b2043617368546f6b656e7320534947484153485f5554584f5320707572652042434820536372697074",
                valueSatoshis: 0,
              },
            ],
            locktime: 0,
          },
          sourceOutputs: [
            {
              lockingBytecode: ["slot"],
              valueSatoshis: 20000,
              token: {
                amount: "2100000000000000",
                category: MAINNET_PROOFS.v2CashTokens.category,
                nft: {
                  capability: "mutable",
                  commitment: "535048494e43532b207631",
                },
              },
            },
          ],
        },
      }
    : {
        debug_tx_input_0: {
          name: "Vault Spend (Input 0)",
          description: `Bitauth IDE template for ${params.label ?? "PQVault"}`,
          transaction: {
            version: 2,
            inputs: [
              {
                outpointTransactionHash: "00".repeat(32),
                outpointIndex: 0,
                unlockingBytecode: ["slot"],
                sequenceNumber: 4294967295,
              },
            ],
            outputs: [
              {
                lockingBytecode: "76a914000000000000000000000000000000000000000088ac",
                valueSatoshis: 8500,
              },
            ],
            locktime: 0,
          },
          sourceOutputs: [
            {
              lockingBytecode: ["slot"],
              valueSatoshis: 20000,
            },
          ],
        },
      };

  const scripts: BitauthWalletTemplate["scripts"] = {
    input_0: {
      name: "input_0",
      script: "<> // Paste 7,856-byte SLH-DSA-SHA2-128s signature here",
      unlocks: "prevout_0",
      passes: ["debug_tx_input_0"],
    },
    prevout_0: {
      name: "prevout_0",
      lockingType,
      script: prevoutScript,
    },
    fn_merkle: {
      name: "Fn 16: Merkle Auth Path",
      script: FN_MERKLE_ASM,
    },
    fn_wots_pk: {
      name: "Fn 17: wots_pkFromSig",
      script: FN_WOTS_PK_ASM,
    },
    fn_le4: {
      name: "Fn 18: LE4 Encoder",
      script: FN_LE4_ASM,
    },
    fn_varint: {
      name: "Fn 19: CompactSize VarInt (64-bit)",
      script: FN_VARINT_ASM,
    },
    fn_token_prefix: {
      name: "Fn 20: CashTokens Prefix",
      script: FN_TOKEN_PREFIX_ASM,
    },
    fn_serialize_out: {
      name: "Fn 21: Serialize Output/UTXO",
      script: FN_SERIALIZE_OUT_ASM,
    },
  };

  return {
    $schema: "https://libauth.org/schemas/wallet-template-v0.schema.json",
    name: params.label
      ? `PQVault · ${params.label}`
      : "PQVault SLH-DSA-SHA2-128s",
    description:
      `FIPS 205 Pure SLH-DSA-SHA2-128s ${lockingType.toUpperCase()} verifier (1,412 B) with CashTokens SIGHASH_UTXOS (0x61) in BCH Script`,
    entities: {},
    scenarios,
    scripts,
    supported: ["BCH_2026_05", "BCH_SPEC"],
  };
}

const PQCASH_V2_WOTS_STEP_SUFFIX_ASM = `// Shared 7-byte suffix for each WOTS+ hash chain step:
// Steps 0..13: [prefix, x, prefix, byte(step)] -> [prefix, x']
// Step 14:     [x, prefix, 0x0e]               -> [x_15] (consumes prefix)
OP_CAT
OP_SWAP
OP_CAT
OP_SHA256
<16> OP_SPLIT OP_DROP // [[ x_next ]]`;

const PQCASH_V2_FN_MERKLE_ASM = `// Fn 0x534c4810: Walk a Merkle authentication path (shared by FORS and XMSS)
// Input:  [adrs_prefix (81B, ending in 0x000000), auth_path, leaf_idx, leaf_node, tree_height]
// Output: [root_node]
<3> OP_ROLL OP_SWAP
<3> OP_ROLL
<3> OP_ROLL
<3> OP_ROLL
<1>                                            // [[ h ]]
OP_BEGIN
  // Split next 16-byte sibling node from auth_path
  OP_SWAP <16> OP_SPLIT OP_TOALTSTACK          // [[ sibling ]]

  // Compute bit = idx & 1 and idx = idx >> 1
  <3> OP_ROLL
  OP_DUP <1> OP_RSHIFTNUM                      // [[ parent_idx ]]
  OP_TUCK <1> OP_LSHIFTNUM OP_SUB              // [[ parity_bit ]]
  OP_SWAP OP_TOALTSTACK

  // Order (left || right) based on parity bit
  <3> OP_ROLL OP_ROT OP_ROT
  OP_IF
    OP_SWAP
  OP_ENDIF
  OP_CAT                                       // [[ children_32B ]]

  // Build compressed ADRS: adrs_prefix (ends in 0x000000) || byte(h) || BE4(idx >> h)
  OP_FROMALTSTACK                              // [[ parent_idx ]]
  <4> OP_PICK
  <3> OP_PICK <1> OP_NUM2BIN OP_CAT
  OP_OVER <4> OP_NUM2BIN OP_REVERSEBYTES OP_CAT
  OP_ROT OP_CAT                                // [[ parent_preimage ]]

  // Hash parent node (truncated SHA-256, 16 bytes)
  OP_SHA256 <16> OP_SPLIT OP_DROP              // [[ parent_node ]]

  // Advance h++ until h > tree_height
  OP_FROMALTSTACK                              // [[ auth_path_rem ]]
  <3> OP_ROLL OP_1ADD                          // [[ h ]]
  OP_DUP <5> OP_PICK OP_GREATERTHAN
OP_UNTIL
OP_2DROP OP_NIP OP_NIP OP_NIP                  // [[ root_node ]]`;

const PQCASH_V2_FN_WOTS_PK_ASM = `// Fn 0x534c4811: Recover 16-byte WOTS+ public key from 560-byte signature
// Input:  [layer_tree_prefix, kp_be4, wots_sig, msg_16B]
// Output: [wots_pk_16B]

// 1. Compute WOTS+ checksum backward: csum = 480 - sum(32 nibbles of msg_16B)
OP_DUP                                         // [[ msg_rem ]]
<-480> OP_TOALTSTACK                           // Alt: [..., -480]
<16>                                           // [[ byte_i ]]
OP_BEGIN
  OP_1SUB
  OP_TUCK OP_SPLIT                             // [[ msg_rem, byte ]]
  OP_DUP
  <4> OP_RSHIFTBIN OP_BIN2NUM                  // [[ hi_nibble ]]
  OP_SWAP <0x0f> OP_AND OP_BIN2NUM             // [[ lo_nibble ]]
  OP_ADD
  OP_FROMALTSTACK OP_ADD OP_TOALTSTACK
  OP_SWAP
  OP_IFDUP OP_NOT
OP_UNTIL
OP_DROP
OP_FROMALTSTACK OP_NEGATE                      // [[ csum ]]

// 2. Pack msg (16B) || (csum << 4) (2B BE) into a 144-bit BigInt
<4> OP_LSHIFTNUM <2> OP_NUM2BIN OP_REVERSEBYTES // [[ csum_be2 ]]
OP_CAT OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM // [[ packed_144b ]]

// 3. Stash WOTS_PK (type = 1) prefix on altstack, prepare WOTS_HASH (type = 0, + 0x000000) prefix
<3> OP_PICK <0x01> OP_CAT
<3> OP_PICK OP_CAT
<0> <8> OP_NUM2BIN OP_CAT                      // [[ wots_pk_adrs ]]
OP_TOALTSTACK
<3> OP_ROLL <0x00> OP_CAT
<3> OP_ROLL OP_CAT
<0x000000> OP_CAT                              // [[ wots_hash_adrs ]]

// 4. Loop over all 35 chains (32 msg + 3 checksum), extracting 4-bit nibbles
<0> OP_2SWAP <0> <140>                         // [[ endpoints, wots_sig, packed_rem, chain_idx, shift ]]
OP_BEGIN
  // Extract 4-bit digit d = packed >> shift; packed -= d << shift
  <2> OP_PICK OP_OVER OP_RSHIFTNUM             // [[ digit_d ]]
  OP_DUP <2> OP_PICK OP_LSHIFTNUM
  <4> OP_ROLL OP_SWAP OP_SUB
  OP_ROT OP_ROT

  // Split next 16-byte signature chunk
  <4> OP_ROLL <16> OP_SPLIT OP_TOALTSTACK      // [[ sig_chunk ]]

  // Build chain prefix: wots_hash_prefix (ends in 0x000000) || byte(chain_idx) || 0x000000
  <6> OP_PICK
  <5> OP_PICK <1> OP_NUM2BIN OP_CAT
  <0x000000> OP_CAT                            // [[ chain_prefix ]]

  // Dynamic dispatch into Fn 0x534c48||byte(d) (runs steps d..14 and consumes chain_prefix)
  OP_SWAP OP_ROT
  <0x534c48> OP_SWAP <1> OP_NUM2BIN OP_CAT     // [[ chain_fn_id ]]
  OP_INVOKE                                    // [[ chain_endpoint ]]

  // Append endpoint to accumulator, advance chain_idx++ and shift -= 4
  <4> OP_ROLL OP_SWAP OP_CAT                   // [[ endpoints ]]
  OP_FROMALTSTACK                              // [[ wots_sig_rem ]]
  <3> OP_ROLL <4> OP_ROLL OP_1ADD              // [[ chain_idx ]]
  <4> OP_ROLL <4> OP_SUB                       // [[ shift ]]
  OP_OVER <35> OP_NUMEQUAL
OP_UNTIL
OP_2DROP OP_2DROP OP_NIP

// 5. Compress all 35 endpoints under WOTS_PK -> 16-byte wots_pk
OP_FROMALTSTACK OP_SWAP OP_CAT
OP_SHA256 <16> OP_SPLIT OP_DROP                // [[ wots_pk ]]`;

function buildP2shSelfPinAsm(lockingType: "p2sh32" | "p2sh20" = "p2sh20"): string {
  if (lockingType === "p2sh20") {
    return [
      "// Must match prevout_0.lockingType ('p2sh20' or 'p2sh32').",
      "// P2SH20 (sole-owner vaults only; broader exchange compatibility including Legacy 3... addresses;",
      "// 80-bit Grover preimage is practical vs QC due to poor quantum parallelization, but unsafe",
      "// if an untrusted party influences redeemScript due to 2^80 classical ASIC collision search):",
      "<0xa914> OP_ACTIVEBYTECODE OP_HASH160 <0x87> OP_CAT OP_CAT // [[ expected_p2sh ]]",
      "OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY",
      "// P2SH32 (privacy over convenience; 128-bit classical & PQ security; required for multi-party vaults):",
      "// <0xaa20> OP_ACTIVEBYTECODE OP_HASH256 <0x87> OP_CAT OP_CAT // [[ expected_p2sh ]]",
      "// OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY",
    ].join("\n");
  }
  return [
    "// Must match prevout_0.lockingType ('p2sh20' or 'p2sh32').",
    "// P2SH32 (privacy over convenience; 128-bit classical & PQ security; required for multi-party vaults):",
    "<0xaa20> OP_ACTIVEBYTECODE OP_HASH256 <0x87> OP_CAT OP_CAT // [[ expected_p2sh ]]",
    "OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY",
    "// P2SH20 (sole-owner vaults only; also set prevout_0.lockingType = 'p2sh20';",
    "// 80-bit Grover preimage is practical vs QC due to poor quantum parallelization, but unsafe",
    "// if an untrusted party influences redeemScript due to 2^80 classical ASIC collision search):",
    "// <0xa914> OP_ACTIVEBYTECODE OP_HASH160 <0x87> OP_CAT OP_CAT // [[ expected_p2sh ]]",
    "// OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY",
  ].join("\n");
}

const HYBRID_ESCAPE_BUILDER_ASM = `// Pure (0 -> 1) custom rolling-hash full-transaction commitment (analogous to SIGHASH_ALL | SIGHASH_UTXOS,
// not BIP143 wire-compatible); zero altstack usage. Explicit curr outpoint enables O(1) escape DSProofs.
// Integer encodings: LE4 = OP_NUM2BIN(x, 4) (tx-local counts/indices), LE5 = OP_NUM2BIN(x, 5) (32-bit wire fields;
// BCH sign-magnitude LE, identical to unsigned 5B LE for [0, 2^32 - 1] and LE4(|nVersion|) || 0x80 for negative int32 nVersion), LE8 = OP_NUM2BIN(x, 8).
// Escape signer splits any ambiguous FT + empty-commitment immutable NFT across outputs and refuses txs where any input carries an ambiguous combo, supplies/burns a minting/mutable/empty-immutable NFT of category C, or creates genesis category C (vout == 0, txhash == C) alongside an FT-only/ambiguous output of category C.
// Input rolling hash (init acc = '' (0B); i = inCnt - 1 down to 0): acc = SHA256(acc || txhash || LE5(vout) || LE8(val) || LE5(seq) || LE8(tamt) || sha(bc) || sha(cat) || sha(comm))
<0> OP_TXINPUTCOUNT                               // [[ in_acc, in_i ]]
OP_BEGIN
  OP_1SUB OP_SWAP
  OP_OVER OP_OUTPOINTTXHASH OP_CAT
  OP_OVER OP_OUTPOINTINDEX <5> OP_NUM2BIN OP_CAT
  OP_OVER OP_UTXOVALUE <8> OP_NUM2BIN OP_CAT
  OP_OVER OP_INPUTSEQUENCENUMBER <5> OP_NUM2BIN OP_CAT
  OP_OVER OP_UTXOTOKENAMOUNT <8> OP_NUM2BIN OP_CAT
  OP_OVER OP_UTXOBYTECODE OP_SHA256 OP_CAT
  OP_OVER OP_UTXOTOKENCATEGORY OP_SHA256 OP_CAT
  OP_OVER OP_UTXOTOKENCOMMITMENT OP_SHA256 OP_CAT
  OP_SHA256                                       // [[ in_acc ]]
  OP_SWAP OP_IFDUP OP_NOT
OP_UNTIL                                          // [[ in_hash ]]

// Output rolling hash (init acc = '' (0B); i = outCnt - 1 down to 0): acc = SHA256(acc || LE8(val) || LE8(tamt) || sha(bc) || sha(cat) || sha(comm))
<0> OP_TXOUTPUTCOUNT                              // [[ out_acc, out_i ]]
OP_BEGIN
  OP_1SUB OP_SWAP
  OP_OVER OP_OUTPUTVALUE <8> OP_NUM2BIN OP_CAT
  OP_OVER OP_OUTPUTTOKENAMOUNT <8> OP_NUM2BIN OP_CAT
  OP_OVER OP_OUTPUTBYTECODE OP_SHA256 OP_CAT
  OP_OVER OP_OUTPUTTOKENCATEGORY OP_SHA256 OP_CAT
  OP_OVER OP_OUTPUTTOKENCOMMITMENT OP_SHA256 OP_CAT
  OP_SHA256                                       // [[ out_acc ]]
  OP_SWAP OP_IFDUP OP_NOT
OP_UNTIL                                          // [[ out_hash ]]

// Final digest (131B): SHA256('HYB-MIG\\x02' || LE5(ver) || LE5(locktime) || LE4(inIdx) || LE4(inCnt) || LE4(outCnt) || curr_txhash || LE5(curr_vout) || in_hash || out_hash)
OP_CAT                                            // [[ in_out_hashes ]]
<0x4859422d4d494702>                              // 'HYB-MIG' || 0x02
OP_TXVERSION <5> OP_NUM2BIN OP_CAT
OP_TXLOCKTIME <5> OP_NUM2BIN OP_CAT
OP_INPUTINDEX <4> OP_NUM2BIN OP_CAT
OP_TXINPUTCOUNT <4> OP_NUM2BIN OP_CAT
OP_TXOUTPUTCOUNT <4> OP_NUM2BIN OP_CAT
OP_INPUTINDEX OP_OUTPOINTTXHASH OP_CAT
OP_INPUTINDEX OP_OUTPOINTINDEX <5> OP_NUM2BIN OP_CAT
OP_SWAP OP_CAT
OP_SHA256                                         // [[ hyb_mig_digest ]]`;

const HYBRID_PREFIX_ASM = `// Stack on entry: [compound_sig, mid, compound_pk, pq_tag (1B)]
// Stack on exit:  [pq_sig, M, pq_pk] (or ['', mid, compound_pk] if empty sig)
OP_TOALTSTACK                         // Alt: [..., pq_tag]
OP_ROT OP_SIZE OP_IF                  // [[ mid, compound_pk, compound_sig ]]
  // Parse compound_pk: secp_pk (33B) || pq_tag (1B) || pq_pk (len validated by CDS body)
  OP_SWAP                             // [[ mid, compound_sig, compound_pk ]]
  <33> OP_SPLIT                       // [[ secp_pk, pq_elem ]]
  <1> OP_SPLIT                        // [[ dispatch, pq_pk ]]
  OP_SWAP OP_FROMALTSTACK OP_EQUALVERIFY // Verify dispatch == pq_tag; Alt: [...]
  OP_TOALTSTACK                       // Alt: [..., pq_pk]

  // Parse compound_sig: 0x40 || secp_sig (64B) || pq_sig (>=1B) || ht (1B)
  OP_SWAP                             // [[ mid, secp_pk, compound_sig ]]
  <1> OP_SPLIT                        // [[ len_byte, rest ]]
  OP_SWAP <0x40> OP_EQUALVERIFY       // Strictly require 64B Schnorr (PQ soundness!)
  <64> OP_SPLIT                       // [[ secp_sig, after_secp ]]
  OP_SIZE OP_1SUB OP_DUP OP_VERIFY OP_SPLIT // Require len(pq_sig) >= 1 (strict NULLFAIL) [[ pq_sig, ht ]]
  OP_SWAP OP_TOALTSTACK               // Alt: [..., pq_pk, pq_sig]

  // Verify secp_sig || ht against TX sighash via OP_CHECKSIGVERIFY
  OP_OVER OP_SWAP OP_CAT              // [[ secp_sig_ht ]]
  <2> OP_PICK                         // [[ secp_pk ]]
  OP_CHECKSIGVERIFY

  // Enforce canonical 32B mid and verify the SAME 64B Schnorr sig via OP_CHECKDATASIGVERIFY
  <2> OP_PICK                         // [[ mid ]]
  OP_SIZE <32> OP_NUMEQUALVERIFY
  <2> OP_ROLL                         // [[ mid, secp_pk ]]
  OP_CHECKDATASIGVERIFY

  // Compute M = SHA256(mid) = HASH256(preimage) -> [pq_sig, M, pq_pk]
  OP_SHA256                           // [[ M ]]
  OP_FROMALTSTACK                     // [[ pq_sig ]]
  OP_SWAP                             // [[ pq_sig, M ]]
  OP_FROMALTSTACK                     // [[ pq_pk ]]
OP_ELSE
  OP_FROMALTSTACK OP_DROP             // Drop pq_tag; Alt: [...]
  OP_ROT OP_ROT                       // [[ '', mid, compound_pk ]]
OP_ENDIF`;

const HYBRID_SLHDSA_INIT_ASM = `// Stack neutral (0 -> 0); registers 18 functions in namespace 'SLH' || 0x00..0x11:
<0x77> <0x534c480f> OP_DEFINE         // Fn ...0f (d=15): OP_NIP (0 hashes)
<wots_step_suffix>                    // [[ wots_step_suffix ]]
<0x7c5e> OP_OVER OP_CAT               // Step 14 = OP_SWAP || OP_14 || wots_step_suffix [[ wots_chain_14 ]]
OP_DUP <0x534c480e> OP_DEFINE         // Fn ...0e (d=14): 1-step chain
<13>                                  // [[ step_k ]]
OP_BEGIN
  <0x78>                              // OP_OVER
  OP_OVER <80> OP_ADD                 // Opcode byte OP_k (0x50 + k, for k = 1..13)
  OP_CAT
  <3> OP_PICK OP_CAT                  // Step k = OP_OVER || OP_k || wots_step_suffix
  OP_ROT OP_CAT                       // Prepend step k to body(k+1) [[ wots_chain_k ]]
  OP_TUCK OP_OVER
  <0x534c48> OP_SWAP OP_CAT           // Fn ID: 'SLH' || byte(k) [[ fn_id ]]
  OP_DEFINE                           // Register Fn ...01..0d, keep body(k)
  OP_1SUB OP_IFDUP OP_NOT
OP_UNTIL
OP_SWAP
<0x780100>                            // Step 0 prefix: OP_OVER <0x00> (1-byte zero)
OP_SWAP OP_CAT
OP_SWAP OP_CAT                        // [[ wots_chain_0 ]]
<0x534c4800> OP_DEFINE                // Fn ...00 (d=0): full 15-step chain (steps 0..14)

<fn_merkle>  <0x534c4810> OP_DEFINE
<fn_wots_pk> <0x534c4811> OP_DEFINE`;

const HYBRID_SLHDSA_CDS_CORE_ASM = `// Prerequisite:   slhdsa_init executed once earlier in the same input evaluation
// Stack on entry: [slhdsa_sig (7,856B or ''), msg (<= 9,950B), slhdsa_pk (32B)]
// Stack on exit:  [valid (bool)] (strict NULLFAIL)
OP_ROT
OP_SIZE OP_DUP OP_IF
  <7856> OP_NUMEQUALVERIFY
  OP_SWAP OP_SIZE <32> OP_NUMEQUALVERIFY
  <16> OP_SPLIT
  OP_DUP OP_TOALTSTACK
  <2> OP_ROLL
  <16> OP_SPLIT
  <2912> OP_SPLIT
  OP_TOALTSTACK
  OP_TOALTSTACK
  <2> OP_PICK OP_CAT
  OP_DUP OP_ROT OP_CAT
  <0x0000> OP_CAT
  <3> OP_ROLL OP_CAT
  OP_SHA256
  OP_CAT
  <0> <4> OP_NUM2BIN OP_CAT
  OP_SHA256
  <30> OP_SPLIT OP_DROP
  OP_SWAP
  <0> <48> OP_NUM2BIN
  OP_CAT
  OP_SWAP
  <21> OP_SPLIT
  <7> OP_SPLIT
  <0x01ff> OP_AND OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM
  OP_SWAP
  <0x3fffffffffffff> OP_AND OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM
  OP_ROT
  OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM
  <3> OP_PICK <0x00> OP_CAT
  <2> OP_PICK <8> OP_NUM2BIN OP_REVERSEBYTES OP_CAT
  <3> OP_PICK <4> OP_NUM2BIN OP_REVERSEBYTES
  OP_2DUP
  <0x04> OP_SWAP OP_CAT OP_CAT
  <0> <8> OP_NUM2BIN OP_CAT
  OP_ROT <0x03> OP_CAT OP_ROT OP_CAT <0x000000> OP_CAT
  OP_FROMALTSTACK
  OP_ROT OP_TOALTSTACK
  <0> OP_SWAP <0> <4> OP_ROLL <156>
  OP_BEGIN
    OP_2DUP OP_RSHIFTNUM
    OP_DUP <2> OP_PICK OP_LSHIFTNUM
    <3> OP_ROLL OP_SWAP OP_SUB
    OP_ROT OP_ROT
    <3> OP_PICK <12> OP_LSHIFTNUM OP_ADD
    <4> OP_ROLL <208> OP_SPLIT OP_TOALTSTACK
    <16> OP_SPLIT
    <7> OP_PICK
    <0x00> OP_CAT
    <3> OP_PICK <4> OP_NUM2BIN OP_REVERSEBYTES OP_CAT
    <2> OP_ROLL OP_CAT
    OP_SHA256 <16> OP_SPLIT OP_DROP
    <7> OP_PICK
    <2> OP_ROLL <3> OP_ROLL <3> OP_ROLL
    <12> <0x534c4810> OP_INVOKE
    <4> OP_ROLL OP_SWAP OP_CAT
    OP_FROMALTSTACK
    <4> OP_ROLL OP_1ADD
    <4> OP_ROLL <4> OP_ROLL <12> OP_SUB
    <2> OP_PICK <14> OP_NUMEQUAL
  OP_UNTIL
  OP_2DROP OP_2DROP OP_NIP
  OP_FROMALTSTACK OP_SWAP OP_CAT
  OP_SHA256 <16> OP_SPLIT OP_DROP
  <0>
  OP_BEGIN
    OP_FROMALTSTACK
    <704> OP_SPLIT OP_TOALTSTACK
    <560> OP_SPLIT OP_TOALTSTACK
    <5> OP_PICK
    <2> OP_PICK <1> OP_NUM2BIN OP_CAT
    <4> OP_PICK <8> OP_NUM2BIN OP_REVERSEBYTES OP_CAT
    OP_DUP OP_TOALTSTACK
    <5> OP_PICK <4> OP_NUM2BIN OP_REVERSEBYTES
    <2> OP_ROLL <4> OP_ROLL
    <0x534c4811> OP_INVOKE
    OP_FROMALTSTACK <2> <8> OP_NUM2BIN OP_CAT
    OP_FROMALTSTACK
    <5> OP_ROLL <3> OP_ROLL
    <9> <0x534c4810> OP_INVOKE
    OP_SWAP OP_1ADD
    <2> OP_ROLL
    OP_DUP <9> OP_RSHIFTNUM
    OP_TUCK <9> OP_LSHIFTNUM OP_SUB
    OP_SWAP OP_2SWAP
    OP_DUP <7> OP_NUMEQUAL
  OP_UNTIL
  OP_DROP OP_NIP OP_NIP OP_NIP
  OP_FROMALTSTACK OP_DROP
  OP_FROMALTSTACK
  OP_EQUALVERIFY <1>
OP_ELSE
  OP_2DROP OP_2DROP <0>
OP_ENDIF`;

const HYBRID_SLHDSA_CDS_BODY_ASM = `slhdsa_init
slhdsa_cds_core`;

const HYBRID_VERIFIER_BODY_ASM = `// Inline (3 -> 1) standalone composition: param_pq_scheme_tag_1b || hybrid_prefix || plugin_main_pq_cds_body
// Stack on entry: [compound_sig, mid (32B), compound_pk]
// Stack on exit:  [valid (bool)] (strict NULLFAIL)
param_pq_scheme_tag_1b
hybrid_prefix
plugin_main_pq_cds_body`;

const UNIVERSAL_PREVOUT_0_ASM = [
  "// [0] P2SH32 / P2SH20 self-pinning preamble (12B): bind signed redeemScript to exact UTXO locking bytecode (DSProof support)",
  "param_p2sh_self_pin",
  "",
  "// [1] Universal P2PKH32 + MAST hybrid / migration-escape router (zero altstack usage)",
  "//     Hybrid unlock: [sig, msg(mid),          pk(compound), cds_body,              (filler), <1>]",
  "//     Escape unlock: [sig, msg(esc_msg_hash), pk(esc_pk),   cds_body, esc_builder, (filler), <0>]",
  "OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF // Strict {0, 1} selector (closes non-MINIMALIF gap)",
  "  main_filler_check",
  "  OP_DUP OP_SHA256 param_main_cds_hash OP_EQUALVERIFY",
  "  <'HYB-CDS'> OP_DEFINE",
  "  OP_DUP OP_HASH256 param_compound_pk_hash OP_EQUALVERIFY",
  "  param_pq_scheme_tag_1b // [[ pq_tag ]]",
  "  hybrid_prefix",
  "  <'HYB-CDS'> OP_INVOKE",
  "OP_ELSE",
  "  esc_filler_check",
  "  OP_DUP OP_SHA256 param_esc_builder_hash OP_EQUALVERIFY",
  "  <'ESC-BLD'> OP_TUCK OP_DEFINE OP_INVOKE // [[ computed_digest ]]",
  "  <3> OP_PICK OP_EQUALVERIFY // Enforces computed_digest == esc_msg_hash (stack symmetry with hybrid branch)",
  "  OP_DUP OP_SHA256 param_esc_cds_hash OP_EQUALVERIFY",
  "  <'ESC-CDS'> OP_DEFINE",
  "  OP_DUP OP_HASH256 param_esc_pk_hash OP_EQUALVERIFY",
  "  <'ESC-CDS'> OP_INVOKE",
  "OP_ENDIF",
].join("\n");

/**
 * Scheme-agnostic blank Universal CHIP-2026-06 Hybrid + Escape Bitauth IDE WalletTemplate.
 * Matches the canonical Universal Hybrid PQ Wrapper (Blank) specification (`pqcash` `master`).
 */
export function buildBlankHybridEscapeBitauthTemplate(
  lockingType: "p2sh32" | "p2sh20" = "p2sh32"
): BitauthWalletTemplate {
  return {
    $schema: "https://libauth.org/schemas/wallet-template-v0.schema.json",
    description:
      `Universal CHIP-2026-06 Hybrid (Schnorr-secp256k1 + lazy-loaded strict-NULLFAIL PQ CheckDataSig) ${lockingType.toUpperCase()} wrapper with P2PKH32 key auth on both branches, DSProof self-pinning, and hidden full-transaction ('HYB-MIG\\x02') migration escape (scheme-agnostic blank wrapper)`,
    name: "Universal Hybrid PQ Wrapper (Blank)",
    entities: {},
    scenarios: {
      debug_tx_input_0: {
        description:
          "Hybrid spend stub - replace with scenario from https://tx-debugger-4e98d2.gitlab.io/",
        name: "Debug Stub (Hybrid)",
      },
      debug_tx_input_0_escape: {
        description:
          "Migration escape spend stub - replace with scenario from https://tx-debugger-4e98d2.gitlab.io/",
        name: "Debug Stub (Escape)",
      },
    },
    scripts: {
      input_0: {
        passes: ["debug_tx_input_0"],
        name: "input_0 (Hybrid Spend)",
        script: [
          "</* compound signature: 0x40 || secp_sig (64B) || pq_sig || ht (1B) */> // [[ compound_sig ]]",
          "</* sha256(preimage) (32B) */> // [[ mid ]]",
          "param_compound_pk // [[ compound_pk ]]",
          "<plugin_main_pq_cds_body> // [[ main_cds_body ]]",
          "main_filler_push",
          "<1> // [[ branch_hybrid ]]",
        ].join("\n"),
        unlocks: "prevout_0",
      },
      input_0_escape: {
        passes: ["debug_tx_input_0_escape"],
        name: "input_0_escape (Migration Escape)",
        script: [
          "</* escape pq signature */> // [[ esc_sig ]]",
          "</* esc_msg_hash = HYB-MIG\\x02 tx commitment (32B; kept for [sig, msg, pk] stack symmetry) */> // [[ esc_msg_hash ]]",
          "param_esc_pq_pk // [[ esc_pk ]]",
          "<plugin_esc_pq_cds_body> // [[ esc_cds_body ]]",
          "<escape_builder> // [[ escape_builder ]]",
          "esc_filler_push",
          "<0> // [[ branch_escape ]]",
        ].join("\n"),
        unlocks: "prevout_0",
      },
      prevout_0: {
        lockingType,
        name: "prevout_0 (Universal P2SH Router)",
        script: UNIVERSAL_PREVOUT_0_ASM,
      },
      param_p2sh_self_pin: {
        name: "Param: P2SH Self-Pinning Preamble (12B)",
        script: buildP2shSelfPinAsm(lockingType),
      },
      param_pq_scheme_tag_1b: {
        name: "Param: Main PQ Scheme Tag (1B)",
        script:
          "// CHIP-2026-06 1-byte PQ scheme tag (e.g. <0x08> for SLH-DSA-SHA2-128s)\n</* pq_tag (1B) */>",
      },
      param_main_filler_size: {
        name: "Param: Main Branch Filler Size",
        script:
          "// Optional VM budget filler byte length F_main (uncomment main_filler_* if needed)\n<0>",
      },
      param_esc_filler_size: {
        name: "Param: Escape Branch Filler Size",
        script:
          "// Optional VM budget filler byte length F_esc (uncomment esc_filler_* if needed)\n<0>",
      },
      param_compound_pk: {
        name: "Param: Compound Public Key",
        script:
          "// Per-address CHIP-2026-06 compound pubkey: secp_pk (33B) || pq_tag (1B) || pq_pk\n</* compound pubkey */>",
      },
      param_compound_pk_hash: {
        name: "Param: Compound Public Key Hash (P2PKH32)",
        script:
          "// Auto-computed from param_compound_pk; replace with literal 32B push for watch-only templates\n<$(param_compound_pk OP_HASH256)>",
      },
      param_esc_pq_pk: {
        name: "Param: Escape PQ Public Key",
        script:
          "// Per-address secret escape PQ pubkey (kept private until escape spend)\n</* escape pq_pk */>",
      },
      param_esc_pk_hash: {
        name: "Param: Escape Public Key Hash (P2PKH32)",
        script:
          "// Auto-computed from param_esc_pq_pk; replace with literal 32B push for watch-only templates or hybrid spend vectors (to keep esc_pk private)\n<$(param_esc_pq_pk OP_HASH256)>",
      },
      param_main_cds_hash: {
        name: "Param: Main CDS Body SHA256",
        script:
          "// Auto-computed from plugin_main_pq_cds_body\n<$(<plugin_main_pq_cds_body> OP_SHA256)>",
      },
      param_esc_cds_hash: {
        name: "Param: Escape CDS Body SHA256",
        script:
          "// Auto-computed from plugin_esc_pq_cds_body\n<$(<plugin_esc_pq_cds_body> OP_SHA256)>",
      },
      param_esc_builder_hash: {
        name: "Param: Escape Builder SHA256",
        script: "// Auto-computed from escape_builder\n<$(<escape_builder> OP_SHA256)>",
      },
      plugin_main_pq_cds_body: {
        name: "Plug-in: Main PQ CheckDataSig Body (3 -> 1)",
        script:
          "// Plug in a (3 -> 1) strict-NULLFAIL PQ CheckDataSig body: [pq_sig, msg_32B, pq_pk] -> [valid]\n// Must validate pq_sig/pq_pk lengths, restore altstack, and avoid Fn IDs 'HYB-CDS', 'ESC-CDS', 'ESC-BLD'",
      },
      plugin_esc_pq_cds_body: {
        name: "Plug-in: Escape PQ CheckDataSig Body (3 -> 1)",
        script:
          "// Plug in a (3 -> 1) strict-NULLFAIL escape PQ CheckDataSig body (same or independent PQ family)\n// Must validate pq_sig/pq_pk lengths, restore altstack, and avoid Fn IDs 'HYB-CDS', 'ESC-CDS', 'ESC-BLD'",
      },
      main_filler_check: {
        name: "Wrapper: Main Filler Check",
        script:
          "// Uncomment if the main PQ scheme needs non-malleable VM budget padding\n// <0> param_main_filler_size OP_NUM2BIN OP_EQUALVERIFY",
      },
      main_filler_push: {
        name: "Wrapper: Main Filler Push",
        script:
          "// Uncomment if main_filler_check is enabled\n// <$(<0> param_main_filler_size OP_NUM2BIN)> // [[ main_filler ]]",
      },
      esc_filler_check: {
        name: "Wrapper: Escape Filler Check",
        script:
          "// Uncomment if the escape PQ scheme needs non-malleable VM budget padding\n// <0> param_esc_filler_size OP_NUM2BIN OP_EQUALVERIFY",
      },
      esc_filler_push: {
        name: "Wrapper: Escape Filler Push",
        script:
          "// Uncomment if esc_filler_check is enabled\n// <$(<0> param_esc_filler_size OP_NUM2BIN)> // [[ esc_filler ]]",
      },
      verifier_body: {
        name: "Wrapper: Standalone Hybrid Verifier Body (3 -> 1)",
        script: HYBRID_VERIFIER_BODY_ASM,
      },
      hybrid_prefix: {
        name: "Wrapper: Universal Hybrid Schnorr + CDS Prefix (56B)",
        script: HYBRID_PREFIX_ASM,
      },
      escape_builder: {
        name: "Wrapper: Full-TX Commitment Builder (118B, 'HYB-MIG\\x02')",
        script: HYBRID_ESCAPE_BUILDER_ASM,
      },
    },
    supported: ["BCH_2026_05"],
  };
}

/**
 * Canonical Bitauth IDE WalletTemplate for the Universal 305-317 B P2SH32 / P2SH20 Hybrid + Escape Wrapper
 * (`(secp256k1 AND PQ_1) OR PQ_2`, `hybrid-escape`):
 *   - Default SLH-DSA pair: 317 B `prevout_0`, 56 B `hybrid_prefix`, 118 B `escape_builder`,
 *     613 B `slhdsa_cds_body`, 670 B `verifier_body`, 800 B filler, 9,765 B hybrid / 9,785 B escape.
 *   - Generalized (`hybrid-escape`): supports any `(PQ_1, PQ_2)` pair in
 *     `{slhdsa-128s, lms-m32-h5, lms-m24-h5, fndsa-512}` with exact byte-for-byte `prevout_0` parity!
 *
 * Security note: pass `escapePkHashHex` (without `escapePqPubkeyHex` / `escapeSlhdsaPubkey32Hex`)
 * for watch-only and shareable templates so `esc_pk` remains hidden behind `HASH256(esc_pk)`.
 */
export function buildHybridEscapeBitauthTemplate(params: {
  secp256k1Pubkey33Hex: string;
  /** Primary PQ public key hex (`slhdsaPubkey32Hex` alias kept for compatibility). */
  pq1PubkeyHex?: string;
  slhdsaPubkey32Hex?: string;
  pq1Kind?: PqLegKind;
  pq2Kind?: PqLegKind;
  /** 32-byte `HASH256(esc_pk_wire)` commitment (keeps raw escape pubkey hidden!). */
  escapePkHashHex?: string;
  /** Optional raw escape PQ pubkey hex (for local offline debugging only - never share publicly). */
  escapePqPubkeyHex?: string;
  escapeSlhdsaPubkey32Hex?: string;
  /** P2SH locking type matching `param_p2sh_self_pin` (default `"p2sh32"`). */
  lockingType?: "p2sh32" | "p2sh20";
  label?: string;
}): BitauthWalletTemplate {
  const pq1Kind: PqLegKind = params.pq1Kind ?? "slhdsa-128s";
  const pq2Kind: PqLegKind = params.pq2Kind ?? "slhdsa-128s";
  const lockingType = params.lockingType ?? "p2sh32";
  const m1 = UNIVERSAL_PQ_SCHEME_META[pq1Kind];
  const m2 = UNIVERSAL_PQ_SCHEME_META[pq2Kind];

  const secpPk = hexToBytes(params.secp256k1Pubkey33Hex.trim().replace(/^0x/i, ""));
  const rawPq1Hex = (params.pq1PubkeyHex ?? params.slhdsaPubkey32Hex ?? "").trim().replace(/^0x/i, "");
  const pq1RawPk = hexToBytes(rawPq1Hex);
  const compoundPkHex = bytesToHex(buildUniversalCompoundPubkey(secpPk, pq1Kind, pq1RawPk));

  const rawEscPkInput = params.escapePqPubkeyHex ?? params.escapeSlhdsaPubkey32Hex;
  let escapeWirePkHex: string | undefined;
  let escapePkHashHex: string;
  if (rawEscPkInput) {
    const escRawPk = hexToBytes(rawEscPkInput.trim().replace(/^0x/i, ""));
    const escWirePk = encodePqLegWirePubkey(pq2Kind, escRawPk);
    escapeWirePkHex = bytesToHex(escWirePk);
    escapePkHashHex = bytesToHex(computeUniversalEscapePkHash32(pq2Kind, escRawPk));
  } else if (params.escapePkHashHex) {
    const h = hexToBytes(params.escapePkHashHex.trim().replace(/^0x/i, ""));
    if (h.length !== 32) {
      throw new Error(`Expected 32-byte escapePkHashHex, got ${h.length} B`);
    }
    escapePkHashHex = bytesToHex(h);
  } else {
    escapePkHashHex = bytesToHex(sha256.hash(new Uint8Array(32)));
  }

  const mainCdsBytes = getCanonicalPqCdsBodyBytes(pq1Kind);
  const escCdsBytes = getCanonicalPqCdsBodyBytes(pq2Kind);
  const tagHex = m1.tagByte.toString(16).padStart(2, "0");
  const isDefaultSlhPair = pq1Kind === "slhdsa-128s" && pq2Kind === "slhdsa-128s";
  const routerBytes = 305 + (m1.fillerBytes > 0 ? 6 : 0) + (m2.fillerBytes > 0 ? 6 : 0);

  const scripts: BitauthWalletTemplate["scripts"] = {
    input_0: {
      name: "input_0 (Hybrid Spend)",
      script: [
        `</* compound signature: 0x40 || secp_sig (64B) || ${pq1Kind}_sig || ht (1B) */> // [[ compound_sig ]]`,
        "</* sha256(preimage) (32B) */> // [[ mid ]]",
        "param_compound_pk // [[ compound_pk ]]",
        "<plugin_main_pq_cds_body> // [[ main_cds_body ]]",
        "main_filler_push",
        "<1> // [[ branch_hybrid ]]",
      ].join("\n"),
      unlocks: "prevout_0",
      passes: ["debug_tx_input_0"],
    },
    input_0_escape: {
      name: "input_0_escape (Migration Escape)",
      script: [
        `</* escape ${pq2Kind} signature */> // [[ esc_sig ]]`,
        "</* esc_msg_hash = HYB-MIG\\x02 tx commitment (32B; kept for [sig, msg, pk] stack symmetry) */> // [[ esc_msg_hash ]]",
        "param_esc_pq_pk // [[ esc_pk ]]",
        "<plugin_esc_pq_cds_body> // [[ esc_cds_body ]]",
        "<escape_builder> // [[ escape_builder ]]",
        "esc_filler_push",
        "<0> // [[ branch_escape ]]",
      ].join("\n"),
      unlocks: "prevout_0",
      passes: ["debug_tx_input_0_escape"],
    },
    prevout_0: {
      name: `prevout_0 (${routerBytes}B Universal ${lockingType.toUpperCase()} Router)`,
      lockingType,
      script: UNIVERSAL_PREVOUT_0_ASM,
    },
    param_p2sh_self_pin: {
      name: "Param: P2SH Self-Pinning Preamble (12B)",
      script: buildP2shSelfPinAsm(lockingType),
    },
    param_pq_scheme_tag_1b: {
      name: "Param: Main PQ Scheme Tag (1B)",
      script: `// CHIP-2026-06 1-byte PQ scheme tag: 0x${tagHex} = ${pq1Kind}\n<0x${tagHex}>`,
    },
    param_main_filler_size: {
      name: "Param: Main Branch Filler Size",
      script:
        m1.fillerBytes > 0
          ? `// VM budget filler byte length F_main (${m1.fillerBytes}B for ${pq1Kind})\n<${m1.fillerBytes}>`
          : `// Optional VM budget filler byte length F_main (0 for ${pq1Kind})\n<0>`,
    },
    param_esc_filler_size: {
      name: "Param: Escape Branch Filler Size",
      script:
        m2.fillerBytes > 0
          ? `// VM budget filler byte length F_esc (${m2.fillerBytes}B for ${pq2Kind})\n<${m2.fillerBytes}>`
          : `// Optional VM budget filler byte length F_esc (0 for ${pq2Kind})\n<0>`,
    },
    param_compound_pk: {
      name: "Param: Compound Public Key",
      script: `// Per-address CHIP-2026-06 compound pubkey (${compoundPkHex.length / 2}B): secp33 || 0x${tagHex} || ${pq1Kind}_pk\n<0x${compoundPkHex}>`,
    },
    param_compound_pk_hash: {
      name: "Param: Compound Public Key Hash (P2PKH32)",
      script:
        "// Auto-computed from param_compound_pk; replace with literal 32B push for watch-only templates\n<$(param_compound_pk OP_HASH256)>",
    },
    param_esc_pq_pk: {
      name: "Param: Escape PQ Public Key",
      script: escapeWirePkHex
        ? `// Secret escape ${pq2Kind} pubkey (${escapeWirePkHex.length / 2}B; keep private until escape spend)\n<0x${escapeWirePkHex}>`
        : `// REDACTED escape ${pq2Kind} pubkey - kept strictly private behind HASH256(esc_pk)!\n</* REDACTED escape ${pq2Kind} pubkey */>`,
    },
    param_esc_pk_hash: {
      name: "Param: Escape Public Key Hash (P2PKH32)",
      script: escapeWirePkHex
        ? "// Auto-computed from param_esc_pq_pk; replace with literal 32B push for watch-only templates or hybrid spend vectors (to keep esc_pk private)\n<$(param_esc_pq_pk OP_HASH256)>"
        : `// Literal 32B HASH256(esc_pk) commitment (raw escape pubkey stays hidden!)\n<0x${escapePkHashHex}>`,
    },
    param_main_cds_hash: {
      name: "Param: Main CDS Body SHA256",
      script:
        "// Auto-computed from plugin_main_pq_cds_body\n<$(<plugin_main_pq_cds_body> OP_SHA256)>",
    },
    param_esc_cds_hash: {
      name: "Param: Escape CDS Body SHA256",
      script:
        "// Auto-computed from plugin_esc_pq_cds_body\n<$(<plugin_esc_pq_cds_body> OP_SHA256)>",
    },
    param_esc_builder_hash: {
      name: "Param: Escape Builder SHA256",
      script: "// Auto-computed from escape_builder\n<$(<escape_builder> OP_SHA256)>",
    },
    plugin_main_pq_cds_body: {
      name: "Plug-in: Main PQ CheckDataSig Body (3 -> 1)",
      script:
        pq1Kind === "slhdsa-128s"
          ? "slhdsa_cds_body"
          : `// Canonical ${pq1Kind} (3 -> 1) strict-NULLFAIL PQ CheckDataSig body (${mainCdsBytes.length}B)\n0x${bytesToHex(mainCdsBytes)}`,
    },
    plugin_esc_pq_cds_body: {
      name: "Plug-in: Escape PQ CheckDataSig Body (3 -> 1)",
      script:
        pq2Kind === "slhdsa-128s"
          ? "slhdsa_cds_body"
          : `// Canonical ${pq2Kind} (3 -> 1) strict-NULLFAIL PQ CheckDataSig body (${escCdsBytes.length}B)\n0x${bytesToHex(escCdsBytes)}`,
    },
    main_filler_check: {
      name: "Wrapper: Main Filler Check",
      script:
        m1.fillerBytes > 0
          ? "<0> param_main_filler_size OP_NUM2BIN OP_EQUALVERIFY"
          : `// No filler needed for ${pq1Kind}\n// <0> param_main_filler_size OP_NUM2BIN OP_EQUALVERIFY`,
    },
    main_filler_push: {
      name: "Wrapper: Main Filler Push",
      script:
        m1.fillerBytes > 0
          ? "<$(<0> param_main_filler_size OP_NUM2BIN)> // [[ main_filler ]]"
          : `// No filler push for ${pq1Kind}\n// <$(<0> param_main_filler_size OP_NUM2BIN)> // [[ main_filler ]]`,
    },
    esc_filler_check: {
      name: "Wrapper: Escape Filler Check",
      script:
        m2.fillerBytes > 0
          ? "<0> param_esc_filler_size OP_NUM2BIN OP_EQUALVERIFY"
          : `// No filler needed for ${pq2Kind}\n// <0> param_esc_filler_size OP_NUM2BIN OP_EQUALVERIFY`,
    },
    esc_filler_push: {
      name: "Wrapper: Escape Filler Push",
      script:
        m2.fillerBytes > 0
          ? "<$(<0> param_esc_filler_size OP_NUM2BIN)> // [[ esc_filler ]]"
          : `// No filler push for ${pq2Kind}\n// <$(<0> param_esc_filler_size OP_NUM2BIN)> // [[ esc_filler ]]`,
    },
    verifier_body: {
      name: "Wrapper: Standalone Hybrid Verifier Body (3 -> 1)",
      script: HYBRID_VERIFIER_BODY_ASM,
    },
    hybrid_prefix: {
      name: "Wrapper: Universal Hybrid Schnorr + CDS Prefix (56B)",
      script: HYBRID_PREFIX_ASM,
    },
    escape_builder: {
      name: "Wrapper: Full-TX Commitment Builder (118B, 'HYB-MIG\\x02')",
      script: HYBRID_ESCAPE_BUILDER_ASM,
    },
  };

  if (pq1Kind === "slhdsa-128s" || pq2Kind === "slhdsa-128s") {
    scripts.slhdsa_cds_body = {
      name: "SLH-DSA: CheckDataSig Body (613B, 1-Shot)",
      script: HYBRID_SLHDSA_CDS_BODY_ASM,
    };
    scripts.slhdsa_init = {
      name: "SLH-DSA: Function Table Initializer (294B)",
      script: HYBRID_SLHDSA_INIT_ASM,
    };
    scripts.slhdsa_cds_core = {
      name: "SLH-DSA: CheckDataSig Core (319B, Reusable)",
      script: HYBRID_SLHDSA_CDS_CORE_ASM,
    };
    scripts.wots_step_suffix = {
      name: "SLH-DSA: WOTS+ Chain Step Suffix (7B)",
      script: PQCASH_V2_WOTS_STEP_SUFFIX_ASM,
    };
    scripts.fn_merkle = {
      name: "SLH-DSA: Fn 0x534c4810 Merkle Auth Path (66B)",
      script: PQCASH_V2_FN_MERKLE_ASM,
    };
    scripts.fn_wots_pk = {
      name: "SLH-DSA: Fn 0x534c4811 wots_pkFromSig (143B)",
      script: PQCASH_V2_FN_WOTS_PK_ASM,
    };
  }

  return {
    $schema: "https://libauth.org/schemas/wallet-template-v0.schema.json",
    name: params.label
      ? `PQVault secp256k1 Escape · ${params.label}`
      : isDefaultSlhPair
        ? "Universal Hybrid PQ Wrapper (SLH-DSA-SHA2-128s)"
        : `Universal Hybrid + Escape ((secp256k1 AND ${pq1Kind}) OR ${pq2Kind})`,
    description: `Universal CHIP-2026-06 Hybrid + Escape ${lockingType.toUpperCase()} router ((secp256k1 AND ${pq1Kind}) OR ${pq2Kind}) with P2PKH32 key auth on both branches, 12B DSProof self-pinning, 56B universal hybrid_prefix, and 118B 'HYB-MIG\\x02' full-TX escape_builder`,
    entities: {},
    scenarios: {
      debug_tx_input_0: {
        name: "Debug Stub (Hybrid)",
        description: `Hybrid spend stub for ${params.label ?? "PQVault secp256k1 Escape"} - replace with scenario from https://tx-debugger-4e98d2.gitlab.io/`,
        transaction: {
          version: 2,
          inputs: [
            {
              outpointTransactionHash: "00".repeat(32),
              outpointIndex: 0,
              unlockingBytecode: ["slot"],
              sequenceNumber: 4294967295,
            },
          ],
          outputs: [
            {
              lockingBytecode: "76a914000000000000000000000000000000000000000088ac",
              valueSatoshis: 38000,
            },
          ],
          locktime: 0,
        },
        sourceOutputs: [{ lockingBytecode: ["slot"], valueSatoshis: 50000 }],
      },
      debug_tx_input_0_escape: {
        name: "Debug Stub (Escape)",
        description: `Migration escape spend stub for ${params.label ?? "PQVault secp256k1 Escape"} - replace with scenario from https://tx-debugger-4e98d2.gitlab.io/`,
        transaction: {
          version: 2,
          inputs: [
            {
              outpointTransactionHash: "00".repeat(32),
              outpointIndex: 0,
              unlockingBytecode: ["slot"],
              sequenceNumber: 4294967295,
            },
          ],
          outputs: [
            {
              lockingBytecode: "76a914000000000000000000000000000000000000000088ac",
              valueSatoshis: 38000,
            },
          ],
          locktime: 0,
        },
        sourceOutputs: [{ lockingBytecode: ["slot"], valueSatoshis: 50000 }],
      },
    },
    scripts,
    supported: ["BCH_2026_05"],
  };
}

function bytesToBase64Url(bytes: Uint8Array): string {
  return binToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

/**
 * Canonical Bitauth IDE WalletTemplate for the default `hybrid` (`100'`) Universal Hybrid + Q-Day
 * Escape `(secp256k1 AND SLH-DSA-SHA2-128s) OR SLH-DSA-SHA2-128s` contract (317 B P2SH32 / P2SH20).
 */
export function buildHybridBitauthTemplate(params: {
  secp256k1Pubkey33Hex: string;
  slhdsaPubkey32Hex: string;
  escapeSlhdsaPubkey32Hex?: string;
  escapePkHashHex?: string;
  /** P2SH locking type matching `param_p2sh_self_pin` (default `"p2sh32"`). */
  lockingType?: "p2sh32" | "p2sh20";
  label?: string;
}): BitauthWalletTemplate {
  return buildHybridEscapeBitauthTemplate({
    secp256k1Pubkey33Hex: params.secp256k1Pubkey33Hex,
    pq1Kind: "slhdsa-128s",
    pq1PubkeyHex: params.slhdsaPubkey32Hex,
    pq2Kind: "slhdsa-128s",
    escapeSlhdsaPubkey32Hex: params.escapeSlhdsaPubkey32Hex,
    escapePkHashHex: params.escapePkHashHex,
    lockingType: params.lockingType,
    label: params.label,
  });
}

/**
 * Canonical Bitauth IDE WalletTemplate for Universal Post-Quantum Vault v4.1 Profile A
 * (`router_a`: `(secp0 AND slh1) OR slh2`, 57 B shell + 169 B router + 59 B followers +
 * Mode 1 `cs_cds_tail` / Mode 2 `tx_builder` `'HYB-AGG\x01'`).
 */
export function buildV4RouterABitauthTemplate(params: {
  secp256k1Pubkey33Hex: string;
  slhdsaPubkey32Hex: string;
  escapePkHashHex?: string;
  escapeSlhdsaPubkey32Hex?: string;
  lockingType?: "p2sh32" | "p2sh20";
  label?: string;
}): BitauthWalletTemplate {
  const lockingType = params.lockingType ?? "p2sh32";
  const secpPk = hexToBytes(params.secp256k1Pubkey33Hex.trim().replace(/^0x/i, ""));
  const slh1Pk = hexToBytes(params.slhdsaPubkey32Hex.trim().replace(/^0x/i, ""));
  const compoundPkHex = bytesToHex(buildUniversalCompoundPubkey(secpPk, "slhdsa-128s", slh1Pk));

  let escPkHex: string | undefined;
  let escPkHashHex: string;
  if (params.escapeSlhdsaPubkey32Hex) {
    const raw = hexToBytes(params.escapeSlhdsaPubkey32Hex.trim().replace(/^0x/i, ""));
    escPkHex = bytesToHex(raw);
    escPkHashHex = bytesToHex(computeUniversalEscapePkHash32("slhdsa-128s", raw));
  } else if (params.escapePkHashHex) {
    const h = hexToBytes(params.escapePkHashHex.trim().replace(/^0x/i, ""));
    if (h.length !== 32) throw new Error(`Expected 32-byte escapePkHashHex, got ${h.length} B`);
    escPkHashHex = bytesToHex(h);
  } else {
    escPkHashHex = bytesToHex(sha256.hash(new Uint8Array(32)));
  }

  return {
    $schema: "https://libauth.org/schemas/wallet-template-v0.schema.json",
    name: params.label
      ? `PQVault v4 Router A · ${params.label}`
      : "Universal Post-Quantum Vault v4 (Profile A: SLH-DSA-SHA2-128s)",
    description:
      `Universal 3-Layer Post-Quantum Vault v4 Profile A ((secp0 AND slh1) OR slh2) ${lockingType.toUpperCase()} shell (57B) + router_a (169B) + 59B followers + cs_cds_tail (12B) / tx_builder (316B)`,
    entities: {},
    scenarios: {
      debug_a_hybrid_agg: {
        name: "Debug Stub (Profile A: Hybrid Leader)",
        description: "Profile A Hybrid leader (cs_cds_tail, aggregating)",
      },
      debug_a_escape_agg: {
        name: "Debug Stub (Profile A: Escape Leader)",
        description: "Profile A Escape leader (tx_builder, zero OP_CHECKSIG)",
      },
      debug_a_follower: {
        name: "Debug Stub (Profile A: Follower)",
        description: "Profile A Aggregated follower (59B unlock / 100B wire)",
      },
    },
    scripts: {
      prevout_a: {
        lockingType,
        name: "Layer 1: prevout_a - Profile A Shell (57B)",
        script: [
          "OP_DEPTH OP_1SUB OP_IF",
          "  OP_DUP OP_SHA256 param_router_a_hash OP_EQUALVERIFY",
          "  <6> OP_DEFINE <6> OP_INVOKE",
          "OP_ELSE",
          "  OP_DUP OP_UTXOBYTECODE OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY",
          "  OP_INPUTBYTECODE <1> OP_SPLIT OP_DROP <0x4f> OP_EQUAL",
          "OP_ENDIF",
        ].join("\n"),
      },
      router_a: {
        name: "Layer 2: Profile A Router - (secp0 AND slh1) OR slh2 (169B, Fn <6>)",
        script: [
          "OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF",
          "  param_compound_pk_hash",
          "  param_main_cds_hash",
          "OP_ELSE",
          "  param_esc_pk_hash",
          "  param_esc_cds_hash",
          "OP_ENDIF",
          "OP_ROT OP_DUP OP_SHA256 OP_ROT OP_EQUALVERIFY",
          "<1> OP_DEFINE",
          "OP_SWAP OP_DUP OP_HASH256 OP_ROT OP_EQUALVERIFY",
          "OP_ROT OP_DUP <2> OP_DEFINE",
          "OP_INPUTINDEX OP_OUTPOINTTXHASH OP_CAT",
          "OP_INPUTINDEX OP_OUTPOINTINDEX <5> OP_NUM2BIN OP_CAT",
          "OP_SWAP <1> OP_INVOKE OP_VERIFY",
          "<2> OP_INVOKE",
          "<1>",
        ].join("\n"),
      },
      cs_cds_tail: {
        name: "Layer 3: cs_cds_tail (12B, Fn <7>)",
        script: [
          "<3> OP_PICK OP_SIZE <64> OP_NUMEQUALVERIFY",
          "<2> OP_ROLL OP_CAT",
          "OP_OVER OP_CHECKSIGVERIFY",
          "OP_CHECKDATASIGVERIFY",
        ].join("\n"),
      },
      spend_script_cs_cds_agg: {
        name: "Layer 3: Aggregating cs_cds_tail spend_script",
        script: [
          "filler_check",
          "</* mid (32B) */>",
          "<0x61>",
          `<0x${bytesToHex(secpPk)}>`,
          "<cs_cds_tail> <7> OP_DEFINE <7> OP_INVOKE",
          "<-1> OP_EQUALVERIFY",
        ].join("\n"),
      },
      spend_script_tx_builder_agg: {
        name: "Layer 3: Zero-OP_CHECKSIG Aggregating spend_script ('HYB-AGG\\x01')",
        script: [
          "filler_check",
          "<-1> OP_EQUALVERIFY",
          "<0x01>",
          "tx_builder",
          "</* hyb_agg_digest (32B) */> OP_EQUALVERIFY",
        ].join("\n"),
      },
      input_a_hybrid_agg: {
        passes: ["debug_a_hybrid_agg"],
        name: "Unlock (Profile A): Hybrid Aggregating Leader (cs_cds_tail)",
        unlocks: "prevout_a",
        script: [
          "<-1>",
          "</* secp_tx_sig (64B) */>",
          "filler_push",
          "<spend_script_cs_cds_agg>",
          "</* compound_cds_sig (7,921B) */>",
          "param_compound_pk",
          "<verifier_body>",
          "<1>",
          "<router_a>",
        ].join("\n"),
      },
      input_a_escape_agg: {
        passes: ["debug_a_escape_agg"],
        name: "Unlock (Profile A): Escape Aggregating Leader (tx_builder)",
        unlocks: "prevout_a",
        script: [
          "<-1>",
          "filler_push",
          "<spend_script_tx_builder_agg>",
          "</* slh2_sig (7,856B) */>",
          "param_esc_pq_pk",
          "<plugin_esc_pq_cds_body>",
          "<0>",
          "<router_a>",
        ].join("\n"),
      },
      input_a_follower: {
        passes: ["debug_a_follower"],
        name: "Unlock (Profile A): Aggregated Follower (59B)",
        unlocks: "prevout_a",
        script: "<0> // leader_idx",
      },
      param_pq_scheme_tag_1b: { name: "Param: PQ Scheme Tag (1B)", script: "<0x08>" },
      param_filler_size: { name: "Param: Spend-Time Filler Size F", script: "<800>" },
      filler_check: {
        name: "Spend-Time Helper: Filler Check",
        script: "<0> param_filler_size OP_NUM2BIN OP_EQUALVERIFY",
      },
      filler_push: {
        name: "Spend-Time Helper: Filler Push",
        script: "<$(<0> param_filler_size OP_NUM2BIN)>",
      },
      param_compound_pk: { name: "Param: Compound Public Key (66B)", script: `<0x${compoundPkHex}>` },
      param_compound_pk_hash: {
        name: "Param: Compound Public Key Hash",
        script: "<$(param_compound_pk OP_HASH256)>",
      },
      param_esc_pq_pk: {
        name: "Param: Escape PQ Public Key (32B)",
        script: escPkHex ? `<0x${escPkHex}>` : "</* REDACTED slh2 pubkey */>",
      },
      param_esc_pk_hash: {
        name: "Param: Escape Public Key Hash",
        script: escPkHex ? "<$(param_esc_pq_pk OP_HASH256)>" : `<0x${escPkHashHex}>`,
      },
      param_main_cds_hash: {
        name: "Param: Hybrid CDS Verifier SHA256",
        script: "<$(<verifier_body> OP_SHA256)>",
      },
      param_esc_cds_hash: {
        name: "Param: Escape PQ CDS Verifier SHA256",
        script: "<$(<plugin_esc_pq_cds_body> OP_SHA256)>",
      },
      param_router_a_hash: {
        name: "Param: router_a SHA256",
        script: "<$(<router_a> OP_SHA256)>",
      },
      plugin_main_pq_cds_body: { name: "Plug-in: Main PQ CDS Body", script: "slhdsa_cds_body" },
      plugin_esc_pq_cds_body: { name: "Plug-in: Escape PQ CDS Body", script: "slhdsa_cds_body" },
      verifier_body: {
        name: "Module: v4 Hybrid CDS Verifier Body (655B)",
        script: "param_pq_scheme_tag_1b\nhybrid_cds_prefix\nplugin_main_pq_cds_body",
      },
      hybrid_cds_prefix: {
        name: "Module: v4 Hybrid Schnorr CDS Prefix (41B)",
        script: [
          "OP_TOALTSTACK",
          "OP_ROT OP_SIZE OP_IF",
          "  OP_SWAP <33> OP_SPLIT <1> OP_SPLIT",
          "  OP_SWAP OP_FROMALTSTACK OP_EQUALVERIFY OP_TOALTSTACK",
          "  OP_SWAP <1> OP_SPLIT OP_SWAP <0x40> OP_EQUALVERIFY",
          "  <64> OP_SPLIT OP_SIZE OP_VERIFY OP_TOALTSTACK",
          "  <2> OP_PICK <2> OP_ROLL OP_CHECKDATASIGVERIFY",
          "  OP_FROMALTSTACK OP_SWAP OP_FROMALTSTACK",
          "OP_ELSE",
          "  OP_FROMALTSTACK OP_DROP OP_ROT OP_ROT",
          "OP_ENDIF",
        ].join("\n"),
      },
      s16_flush: {
        name: "SHA256-S16: Fn <3> Block Flush (11B)",
        script: "<1014> OP_SPLIT OP_SWAP <0x00> OP_CAT OP_SHA256 OP_SWAP OP_CAT",
      },
      tok_in_prefix: {
        name: "SHA256-S16: Fn <4> Token Prevout Prefix (32B)",
        script: [
          "<0x00> OP_CAT <33> OP_SPLIT OP_DROP",
          "OP_OVER OP_UTXOVALUE <8> OP_NUM2BIN <0x01> OP_CAT",
          "<2> OP_PICK OP_UTXOTOKENAMOUNT <8> OP_NUM2BIN OP_CAT",
          "OP_SWAP OP_CAT",
          "OP_OVER OP_UTXOTOKENCOMMITMENT OP_SHA256 OP_CAT",
          "OP_FROMALTSTACK OP_FROMALTSTACK <73> OP_ADD OP_TOALTSTACK OP_TOALTSTACK",
        ].join("\n"),
      },
      tok_out_prefix: {
        name: "SHA256-S16: Fn <5> Token Output Prefix (30B)",
        script: [
          "<0x00> OP_CAT <33> OP_SPLIT OP_DROP",
          "OP_OVER OP_OUTPUTVALUE <8> OP_NUM2BIN <0x01> OP_CAT",
          "<2> OP_PICK OP_OUTPUTTOKENAMOUNT <8> OP_NUM2BIN OP_CAT",
          "OP_SWAP OP_CAT",
          "OP_OVER OP_OUTPUTTOKENCOMMITMENT OP_SHA256 OP_CAT",
          "OP_FROMALTSTACK <73> OP_ADD OP_TOALTSTACK",
        ].join("\n"),
      },
      tx_builder: {
        name: "Module: Zero-OP_CHECKSIG Full-TX Builder (316B, 'HYB-AGG\\x01')",
        script: [
          "<s16_flush> <3> OP_DEFINE",
          "<tok_in_prefix> <4> OP_DEFINE",
          "<tok_out_prefix> <5> OP_DEFINE",
          "OP_DUP <0xfe> OP_AND <0x00> OP_EQUALVERIFY",
          "OP_DUP OP_IF",
          "  OP_INPUTINDEX OP_UTXOBYTECODE OP_DUP OP_SHA256",
          "OP_ELSE",
          "  <0x6a> <0>",
          "OP_ENDIF",
          "OP_TXINPUTCOUNT <41> OP_MUL OP_TOALTSTACK",
          "<1> <32> OP_NUM2BIN OP_TOALTSTACK",
          "<2> <32> OP_NUM2BIN",
          "OP_TXINPUTCOUNT",
          "OP_BEGIN",
          "  OP_1SUB",
          "  OP_DUP OP_OUTPOINTTXHASH",
          "  OP_OVER OP_OUTPOINTINDEX <5> OP_NUM2BIN OP_CAT",
          "  OP_OVER OP_INPUTSEQUENCENUMBER <5> OP_NUM2BIN OP_CAT",
          "  OP_FROMALTSTACK OP_SWAP OP_CAT",
          "  OP_SIZE <1014> OP_GREATERTHAN OP_IF <3> OP_INVOKE OP_ENDIF",
          "  OP_TOALTSTACK",
          "  OP_DUP OP_UTXOTOKENCATEGORY OP_SIZE OP_IF",
          "    <4> OP_INVOKE",
          "  OP_ELSE",
          "    OP_DROP OP_DUP OP_UTXOVALUE <9> OP_NUM2BIN",
          "  OP_ENDIF",
          "  OP_OVER OP_UTXOBYTECODE",
          "  OP_DUP <6> OP_PICK OP_EQUAL OP_IF",
          "    OP_DROP",
          "    OP_OVER OP_INPUTINDEX OP_NUMNOTEQUAL OP_IF",
          "      OP_OVER OP_INPUTBYTECODE OP_SIZE OP_NIP <64> OP_LESSTHAN OP_VERIFY",
          "    OP_ENDIF",
          "    <3> OP_PICK",
          "  OP_ELSE",
          "    OP_SHA256",
          "  OP_ENDIF",
          "  OP_CAT",
          "  OP_ROT OP_SWAP OP_CAT",
          "  OP_SIZE <1014> OP_GREATERTHAN OP_IF <3> OP_INVOKE OP_ENDIF",
          "  OP_SWAP OP_IFDUP OP_NOT",
          "OP_UNTIL",
          "OP_NIP OP_NIP",
          "OP_FROMALTSTACK",
          "OP_TXINPUTCOUNT <42> OP_MUL <8> OP_NUM2BIN OP_CAT <0x01> OP_CAT OP_SHA256",
          "OP_SWAP",
          "OP_FROMALTSTACK <8> OP_NUM2BIN OP_CAT <0x01> OP_CAT OP_SHA256",
          "OP_CAT",
          "OP_TXOUTPUTCOUNT <41> OP_MUL OP_TOALTSTACK",
          "<3> <32> OP_NUM2BIN",
          "OP_TXOUTPUTCOUNT",
          "OP_BEGIN",
          "  OP_1SUB",
          "  OP_DUP OP_OUTPUTTOKENCATEGORY OP_SIZE OP_IF",
          "    <5> OP_INVOKE",
          "  OP_ELSE",
          "    OP_DROP OP_DUP OP_OUTPUTVALUE <9> OP_NUM2BIN",
          "  OP_ENDIF",
          "  OP_OVER OP_OUTPUTBYTECODE OP_SHA256 OP_CAT",
          "  OP_ROT OP_SWAP OP_CAT",
          "  OP_SIZE <1014> OP_GREATERTHAN OP_IF <3> OP_INVOKE OP_ENDIF",
          "  OP_SWAP OP_IFDUP OP_NOT",
          "OP_UNTIL",
          "OP_FROMALTSTACK <8> OP_NUM2BIN OP_CAT <0x01> OP_CAT OP_SHA256",
          "OP_CAT OP_SWAP",
          "<0x4859422d41474701> OP_SWAP OP_CAT",
          "OP_TXVERSION <5> OP_NUM2BIN OP_CAT",
          "OP_TXLOCKTIME <5> OP_NUM2BIN OP_CAT",
          "OP_INPUTINDEX <4> OP_NUM2BIN OP_CAT",
          "OP_TXINPUTCOUNT <4> OP_NUM2BIN OP_CAT",
          "OP_TXOUTPUTCOUNT <4> OP_NUM2BIN OP_CAT",
          "OP_INPUTINDEX OP_OUTPOINTTXHASH OP_CAT",
          "OP_INPUTINDEX OP_OUTPOINTINDEX <5> OP_NUM2BIN OP_CAT",
          "OP_SWAP OP_CAT OP_SHA256",
        ].join("\n"),
      },
      slhdsa_cds_body: { name: "SLH-DSA: CheckDataSig Body (613B)", script: HYBRID_SLHDSA_CDS_BODY_ASM },
      slhdsa_init: { name: "SLH-DSA: Function Table Initializer (294B)", script: HYBRID_SLHDSA_INIT_ASM },
      slhdsa_cds_core: { name: "SLH-DSA: CheckDataSig Core (319B)", script: HYBRID_SLHDSA_CDS_CORE_ASM },
      wots_step_suffix: { name: "SLH-DSA: WOTS+ Chain Step Suffix (7B)", script: PQCASH_V2_WOTS_STEP_SUFFIX_ASM },
      fn_merkle: { name: "SLH-DSA: Fn 0x534c4810 Merkle Auth Path (66B)", script: PQCASH_V2_FN_MERKLE_ASM },
      fn_wots_pk: { name: "SLH-DSA: Fn 0x534c4811 wots_pkFromSig (143B)", script: PQCASH_V2_FN_WOTS_PK_ASM },
    },
    supported: ["BCH_2026_05"],
  };
}

/**
 * Canonical Bitauth IDE WalletTemplate for Universal Post-Quantum Vault v4.1 Profile B
 * (`router_b`: `Schnorr OR slh`, 57 B shell + 153 B router + 315 B classical leader +
 * 59 B followers + Mode 2 `tx_builder` `'HYB-AGG\x01'` escape).
 */
export function buildV4RouterBBitauthTemplate(params: {
  secp256k1Pubkey33Hex?: string;
  secpPkHashHex?: string;
  escapePkHashHex?: string;
  escapeSlhdsaPubkey32Hex?: string;
  lockingType?: "p2sh32" | "p2sh20";
  label?: string;
}): BitauthWalletTemplate {
  const lockingType = params.lockingType ?? "p2sh32";
  let secpPkHex: string | undefined;
  let secpPkHashHex: string;
  if (params.secp256k1Pubkey33Hex) {
    const raw = hexToBytes(params.secp256k1Pubkey33Hex.trim().replace(/^0x/i, ""));
    if (raw.length !== 33) throw new Error(`Expected 33-byte secp256k1 pubkey, got ${raw.length} B`);
    secpPkHex = bytesToHex(raw);
    secpPkHashHex = "";
  } else if (params.secpPkHashHex) {
    const h = hexToBytes(params.secpPkHashHex.trim().replace(/^0x/i, ""));
    if (h.length !== 32) throw new Error(`Expected 32-byte secpPkHashHex, got ${h.length} B`);
    secpPkHashHex = bytesToHex(h);
  } else {
    throw new Error("Provide either secp256k1Pubkey33Hex or secpPkHashHex for Profile B template");
  }

  let escPkHex: string | undefined;
  let escPkHashHex: string;
  if (params.escapeSlhdsaPubkey32Hex) {
    const raw = hexToBytes(params.escapeSlhdsaPubkey32Hex.trim().replace(/^0x/i, ""));
    escPkHex = bytesToHex(raw);
    escPkHashHex = bytesToHex(computeUniversalEscapePkHash32("slhdsa-128s", raw));
  } else if (params.escapePkHashHex) {
    const h = hexToBytes(params.escapePkHashHex.trim().replace(/^0x/i, ""));
    if (h.length !== 32) throw new Error(`Expected 32-byte escapePkHashHex, got ${h.length} B`);
    escPkHashHex = bytesToHex(h);
  } else {
    escPkHashHex = bytesToHex(sha256.hash(new Uint8Array(32)));
  }

  return {
    $schema: "https://libauth.org/schemas/wallet-template-v0.schema.json",
    name: params.label
      ? `PQVault v4 Router B · ${params.label}`
      : "Universal Post-Quantum Vault v4 (Profile B: Schnorr OR SLH-DSA-128s)",
    description:
      `Universal 3-Layer Post-Quantum Vault v4 Profile B (Schnorr OR slh) ${lockingType.toUpperCase()} shell (57B) + router_b (153B) + 315B classical leader + 59B followers + tx_builder (316B)`,
    entities: {},
    scenarios: {
      debug_b_classical: {
        name: "Debug Stub (Profile B: Classical Leader)",
        description: "Profile B Classical Schnorr leader (315B unlock / 358B wire w/ <-1>)",
      },
      debug_b_escape_agg: {
        name: "Debug Stub (Profile B: Escape Leader)",
        description: "Profile B Pure-PQ Escape leader (tx_builder, zero OP_CHECKSIG)",
      },
      debug_b_follower: {
        name: "Debug Stub (Profile B: Follower)",
        description: "Profile B Aggregated follower (59B unlock / 100B wire)",
      },
    },
    scripts: {
      prevout_b: {
        lockingType,
        name: "Layer 1: prevout_b - Profile B Shell (57B)",
        script: [
          "OP_DEPTH OP_1SUB OP_IF",
          "  OP_DUP OP_SHA256 param_router_b_hash OP_EQUALVERIFY",
          "  <6> OP_DEFINE <6> OP_INVOKE",
          "OP_ELSE",
          "  OP_DUP OP_UTXOBYTECODE OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY",
          "  OP_INPUTBYTECODE <1> OP_SPLIT OP_DROP <0x4f> OP_EQUAL",
          "OP_ENDIF",
        ].join("\n"),
      },
      router_b: {
        name: "Layer 2: Profile B Router - Schnorr OR PQ Escape (153B, Fn <6>)",
        script: [
          "OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF",
          "  OP_DUP OP_HASH256 param_secp_pk_hash OP_EQUALVERIFY",
          "  OP_OVER OP_SIZE OP_1SUB OP_SPLIT OP_NIP OP_TOALTSTACK",
          "  OP_CHECKSIGVERIFY",
          "  OP_FROMALTSTACK <0xdf> OP_AND <0x41> OP_EQUAL OP_IF",
          "    <-1> OP_EQUALVERIFY",
          "  OP_ENDIF",
          "OP_ELSE",
          "  OP_DUP OP_SHA256 param_esc_cds_hash OP_EQUALVERIFY",
          "  <1> OP_DEFINE",
          "  OP_DUP OP_HASH256 param_esc_pk_hash OP_EQUALVERIFY",
          "  OP_ROT OP_DUP <2> OP_DEFINE",
          "  OP_INPUTINDEX OP_OUTPOINTTXHASH OP_CAT",
          "  OP_INPUTINDEX OP_OUTPOINTINDEX <5> OP_NUM2BIN OP_CAT",
          "  OP_SWAP <1> OP_INVOKE OP_VERIFY",
          "  <2> OP_INVOKE",
          "OP_ENDIF",
          "<1>",
        ].join("\n"),
      },
      spend_script_tx_builder_agg: {
        name: "Layer 3: Zero-OP_CHECKSIG Aggregating spend_script ('HYB-AGG\\x01')",
        script: [
          "filler_check",
          "<-1> OP_EQUALVERIFY",
          "<0x01>",
          "tx_builder",
          "</* hyb_agg_digest (32B) */> OP_EQUALVERIFY",
        ].join("\n"),
      },
      input_b_classical: {
        passes: ["debug_b_classical"],
        name: "Unlock (Profile B): Classical Schnorr Leader (315B)",
        unlocks: "prevout_b",
        script: [
          "<-1>",
          "</* secp_sig_ht (65B BCH Schnorr || ht; scriptCode = router_b) */>",
          "param_secp_pk",
          "<1>",
          "<router_b>",
        ].join("\n"),
      },
      input_b_escape_agg: {
        passes: ["debug_b_escape_agg"],
        name: "Unlock (Profile B): Escape Aggregating Leader (tx_builder)",
        unlocks: "prevout_b",
        script: [
          "<-1>",
          "filler_push",
          "<spend_script_tx_builder_agg>",
          "</* esc_sig (7,856B) */>",
          "param_esc_pq_pk",
          "<plugin_esc_pq_cds_body>",
          "<0>",
          "<router_b>",
        ].join("\n"),
      },
      input_b_follower: {
        passes: ["debug_b_follower"],
        name: "Unlock (Profile B): Aggregated Follower (59B)",
        unlocks: "prevout_b",
        script: "<0> // leader_idx",
      },
      param_filler_size: { name: "Param: Spend-Time Filler Size F", script: "<912>" },
      filler_check: {
        name: "Spend-Time Helper: Filler Check",
        script: "<0> param_filler_size OP_NUM2BIN OP_EQUALVERIFY",
      },
      filler_push: {
        name: "Spend-Time Helper: Filler Push",
        script: "<$(<0> param_filler_size OP_NUM2BIN)>",
      },
      param_secp_pk: {
        name: "Param: Classical secp256k1 Public Key (33B)",
        script: secpPkHex ? `<0x${secpPkHex}>` : "</* REDACTED secp_pk */>",
      },
      param_secp_pk_hash: {
        name: "Param: Classical secp256k1 Public Key Hash",
        script: secpPkHex ? "<$(param_secp_pk OP_HASH256)>" : `<0x${secpPkHashHex}>`,
      },
      param_esc_pq_pk: {
        name: "Param: Escape PQ Public Key (32B)",
        script: escPkHex ? `<0x${escPkHex}>` : "</* REDACTED esc slh pubkey */>",
      },
      param_esc_pk_hash: {
        name: "Param: Escape Public Key Hash",
        script: escPkHex ? "<$(param_esc_pq_pk OP_HASH256)>" : `<0x${escPkHashHex}>`,
      },
      param_esc_cds_hash: {
        name: "Param: Escape PQ CDS Verifier SHA256",
        script: "<$(<plugin_esc_pq_cds_body> OP_SHA256)>",
      },
      param_router_b_hash: {
        name: "Param: router_b SHA256",
        script: "<$(<router_b> OP_SHA256)>",
      },
      plugin_esc_pq_cds_body: { name: "Plug-in: Escape PQ CDS Body", script: "slhdsa_cds_body" },
      s16_flush: {
        name: "SHA256-S16: Fn <3> Block Flush (11B)",
        script: "<1014> OP_SPLIT OP_SWAP <0x00> OP_CAT OP_SHA256 OP_SWAP OP_CAT",
      },
      tok_in_prefix: {
        name: "SHA256-S16: Fn <4> Token Prevout Prefix (32B)",
        script: [
          "<0x00> OP_CAT <33> OP_SPLIT OP_DROP",
          "OP_OVER OP_UTXOVALUE <8> OP_NUM2BIN <0x01> OP_CAT",
          "<2> OP_PICK OP_UTXOTOKENAMOUNT <8> OP_NUM2BIN OP_CAT",
          "OP_SWAP OP_CAT",
          "OP_OVER OP_UTXOTOKENCOMMITMENT OP_SHA256 OP_CAT",
          "OP_FROMALTSTACK OP_FROMALTSTACK <73> OP_ADD OP_TOALTSTACK OP_TOALTSTACK",
        ].join("\n"),
      },
      tok_out_prefix: {
        name: "SHA256-S16: Fn <5> Token Output Prefix (30B)",
        script: [
          "<0x00> OP_CAT <33> OP_SPLIT OP_DROP",
          "OP_OVER OP_OUTPUTVALUE <8> OP_NUM2BIN <0x01> OP_CAT",
          "<2> OP_PICK OP_OUTPUTTOKENAMOUNT <8> OP_NUM2BIN OP_CAT",
          "OP_SWAP OP_CAT",
          "OP_OVER OP_OUTPUTTOKENCOMMITMENT OP_SHA256 OP_CAT",
          "OP_FROMALTSTACK <73> OP_ADD OP_TOALTSTACK",
        ].join("\n"),
      },
      tx_builder: {
        name: "Module: Zero-OP_CHECKSIG Full-TX Builder (316B, 'HYB-AGG\\x01')",
        script: [
          "<s16_flush> <3> OP_DEFINE",
          "<tok_in_prefix> <4> OP_DEFINE",
          "<tok_out_prefix> <5> OP_DEFINE",
          "OP_DUP <0xfe> OP_AND <0x00> OP_EQUALVERIFY",
          "OP_DUP OP_IF",
          "  OP_INPUTINDEX OP_UTXOBYTECODE OP_DUP OP_SHA256",
          "OP_ELSE",
          "  <0x6a> <0>",
          "OP_ENDIF",
          "OP_TXINPUTCOUNT <41> OP_MUL OP_TOALTSTACK",
          "<1> <32> OP_NUM2BIN OP_TOALTSTACK",
          "<2> <32> OP_NUM2BIN",
          "OP_TXINPUTCOUNT",
          "OP_BEGIN",
          "  OP_1SUB",
          "  OP_DUP OP_OUTPOINTTXHASH",
          "  OP_OVER OP_OUTPOINTINDEX <5> OP_NUM2BIN OP_CAT",
          "  OP_OVER OP_INPUTSEQUENCENUMBER <5> OP_NUM2BIN OP_CAT",
          "  OP_FROMALTSTACK OP_SWAP OP_CAT",
          "  OP_SIZE <1014> OP_GREATERTHAN OP_IF <3> OP_INVOKE OP_ENDIF",
          "  OP_TOALTSTACK",
          "  OP_DUP OP_UTXOTOKENCATEGORY OP_SIZE OP_IF",
          "    <4> OP_INVOKE",
          "  OP_ELSE",
          "    OP_DROP OP_DUP OP_UTXOVALUE <9> OP_NUM2BIN",
          "  OP_ENDIF",
          "  OP_OVER OP_UTXOBYTECODE",
          "  OP_DUP <6> OP_PICK OP_EQUAL OP_IF",
          "    OP_DROP",
          "    OP_OVER OP_INPUTINDEX OP_NUMNOTEQUAL OP_IF",
          "      OP_OVER OP_INPUTBYTECODE OP_SIZE OP_NIP <64> OP_LESSTHAN OP_VERIFY",
          "    OP_ENDIF",
          "    <3> OP_PICK",
          "  OP_ELSE",
          "    OP_SHA256",
          "  OP_ENDIF",
          "  OP_CAT",
          "  OP_ROT OP_SWAP OP_CAT",
          "  OP_SIZE <1014> OP_GREATERTHAN OP_IF <3> OP_INVOKE OP_ENDIF",
          "  OP_SWAP OP_IFDUP OP_NOT",
          "OP_UNTIL",
          "OP_NIP OP_NIP",
          "OP_FROMALTSTACK",
          "OP_TXINPUTCOUNT <42> OP_MUL <8> OP_NUM2BIN OP_CAT <0x01> OP_CAT OP_SHA256",
          "OP_SWAP",
          "OP_FROMALTSTACK <8> OP_NUM2BIN OP_CAT <0x01> OP_CAT OP_SHA256",
          "OP_CAT",
          "OP_TXOUTPUTCOUNT <41> OP_MUL OP_TOALTSTACK",
          "<3> <32> OP_NUM2BIN",
          "OP_TXOUTPUTCOUNT",
          "OP_BEGIN",
          "  OP_1SUB",
          "  OP_DUP OP_OUTPUTTOKENCATEGORY OP_SIZE OP_IF",
          "    <5> OP_INVOKE",
          "  OP_ELSE",
          "    OP_DROP OP_DUP OP_OUTPUTVALUE <9> OP_NUM2BIN",
          "  OP_ENDIF",
          "  OP_OVER OP_OUTPUTBYTECODE OP_SHA256 OP_CAT",
          "  OP_ROT OP_SWAP OP_CAT",
          "  OP_SIZE <1014> OP_GREATERTHAN OP_IF <3> OP_INVOKE OP_ENDIF",
          "  OP_SWAP OP_IFDUP OP_NOT",
          "OP_UNTIL",
          "OP_FROMALTSTACK <8> OP_NUM2BIN OP_CAT <0x01> OP_CAT OP_SHA256",
          "OP_CAT OP_SWAP",
          "<0x4859422d41474701> OP_SWAP OP_CAT",
          "OP_TXVERSION <5> OP_NUM2BIN OP_CAT",
          "OP_TXLOCKTIME <5> OP_NUM2BIN OP_CAT",
          "OP_INPUTINDEX <4> OP_NUM2BIN OP_CAT",
          "OP_TXINPUTCOUNT <4> OP_NUM2BIN OP_CAT",
          "OP_TXOUTPUTCOUNT <4> OP_NUM2BIN OP_CAT",
          "OP_INPUTINDEX OP_OUTPOINTTXHASH OP_CAT",
          "OP_INPUTINDEX OP_OUTPOINTINDEX <5> OP_NUM2BIN OP_CAT",
          "OP_SWAP OP_CAT OP_SHA256",
        ].join("\n"),
      },
      slhdsa_cds_body: { name: "SLH-DSA: CheckDataSig Body (613B)", script: HYBRID_SLHDSA_CDS_BODY_ASM },
      slhdsa_init: { name: "SLH-DSA: Function Table Initializer (294B)", script: HYBRID_SLHDSA_INIT_ASM },
      slhdsa_cds_core: { name: "SLH-DSA: CheckDataSig Core (319B)", script: HYBRID_SLHDSA_CDS_CORE_ASM },
      wots_step_suffix: { name: "SLH-DSA: WOTS+ Chain Step Suffix (7B)", script: PQCASH_V2_WOTS_STEP_SUFFIX_ASM },
      fn_merkle: { name: "SLH-DSA: Fn 0x534c4810 Merkle Auth Path (66B)", script: PQCASH_V2_FN_MERKLE_ASM },
      fn_wots_pk: { name: "SLH-DSA: Fn 0x534c4811 wots_pkFromSig (143B)", script: PQCASH_V2_FN_WOTS_PK_ASM },
    },
    supported: ["BCH_2026_05"],
  };
}

/**
 * Canonical Bitauth IDE WalletTemplate for Universal Post-Quantum Vault v4.1 Profile C
 * (`router_c`: Single-Leg `Pure PQ` SLH-DSA-128s, 57 B shell + 89 B router + 59 B followers +
 * Mode 1 ephemeral `cs_cds_tail` / Mode 2 `tx_builder` `'HYB-AGG\x01'`).
 */
export function buildV4RouterCBitauthTemplate(params: {
  slhdsaPubkey32Hex: string;
  lockingType?: "p2sh32" | "p2sh20";
  label?: string;
}): BitauthWalletTemplate {
  const lockingType = params.lockingType ?? "p2sh32";
  const pkBytes = hexToBytes(params.slhdsaPubkey32Hex.trim().replace(/^0x/i, ""));
  if (pkBytes.length !== 32) {
    throw new Error(`Expected 32-byte SLH-DSA-128s pubkey, got ${pkBytes.length} B`);
  }
  const pkHex = bytesToHex(pkBytes);

  return {
    $schema: "https://libauth.org/schemas/wallet-template-v0.schema.json",
    name: params.label
      ? `PQVault v4 Router C · ${params.label}`
      : "Universal Post-Quantum Vault v4 (Profile C: Pure SLH-DSA-SHA2-128s)",
    description:
      `Universal 3-Layer Post-Quantum Vault v4 Profile C (Pure SLH-DSA-128s, zero secp256k1 keys at rest) ${lockingType.toUpperCase()} shell (57B) + router_c (89B) + 59B followers + ephemeral cs_cds_tail (12B) / tx_builder (316B)`,
    entities: {},
    scenarios: {
      debug_c_cs_cds_agg: {
        name: "Debug Stub (Profile C: Pure-PQ Leader)",
        description: "Profile C Pure-PQ leader (ephemeral cs_cds_tail, ~880+ inputs/TX)",
      },
      debug_c_tx_builder_agg: {
        name: "Debug Stub (Profile C: Pure-PQ 0-CS Leader)",
        description: "Profile C Pure-PQ leader (tx_builder, zero OP_CHECKSIG)",
      },
      debug_c_follower: {
        name: "Debug Stub (Profile C: Follower)",
        description: "Profile C Aggregated follower (59B unlock / 100B wire)",
      },
    },
    scripts: {
      prevout_c: {
        lockingType,
        name: "Layer 1: prevout_c - Profile C Shell (57B)",
        script: [
          "OP_DEPTH OP_1SUB OP_IF",
          "  OP_DUP OP_SHA256 param_router_c_hash OP_EQUALVERIFY",
          "  <6> OP_DEFINE <6> OP_INVOKE",
          "OP_ELSE",
          "  OP_DUP OP_UTXOBYTECODE OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY",
          "  OP_INPUTBYTECODE <1> OP_SPLIT OP_DROP <0x4f> OP_EQUAL",
          "OP_ENDIF",
        ].join("\n"),
      },
      router_c: {
        name: "Layer 2: Profile C Router - Single-Leg Pure PQ (89B, Fn <6>)",
        script: [
          "OP_DUP OP_SHA256 param_pq_cds_hash OP_EQUALVERIFY",
          "<1> OP_DEFINE",
          "OP_SWAP OP_DUP <2> OP_DEFINE",
          "OP_INPUTINDEX OP_OUTPOINTTXHASH OP_CAT",
          "OP_INPUTINDEX OP_OUTPOINTINDEX <5> OP_NUM2BIN OP_CAT",
          "param_pq_pk",
          "<1> OP_INVOKE OP_VERIFY",
          "<2> OP_INVOKE",
          "<1>",
        ].join("\n"),
      },
      cs_cds_tail: {
        name: "Layer 3: cs_cds_tail (12B, Fn <7>)",
        script: [
          "<3> OP_PICK OP_SIZE <64> OP_NUMEQUALVERIFY",
          "<2> OP_ROLL OP_CAT",
          "OP_OVER OP_CHECKSIGVERIFY",
          "OP_CHECKDATASIGVERIFY",
        ].join("\n"),
      },
      spend_script_cs_cds_agg: {
        name: "Layer 3: Aggregating Ephemeral cs_cds_tail spend_script",
        script: [
          "filler_check",
          "</* mid (32B) */>",
          "<0x61>",
          "</* fresh ephemeral secp256k1 pubkey P_eph (33B) */>",
          "<cs_cds_tail> <7> OP_DEFINE <7> OP_INVOKE",
          "<-1> OP_EQUALVERIFY",
        ].join("\n"),
      },
      spend_script_tx_builder_agg: {
        name: "Layer 3: Zero-OP_CHECKSIG Aggregating spend_script ('HYB-AGG\\x01')",
        script: [
          "filler_check",
          "<-1> OP_EQUALVERIFY",
          "<0x01>",
          "tx_builder",
          "</* hyb_agg_digest (32B) */> OP_EQUALVERIFY",
        ].join("\n"),
      },
      input_c_cs_cds_agg: {
        passes: ["debug_c_cs_cds_agg"],
        name: "Unlock (Profile C): Pure-PQ Leader (ephemeral cs_cds_tail)",
        unlocks: "prevout_c",
        script: [
          "<-1>",
          "</* secp_tx_sig (64B ephemeral Schnorr) */>",
          "filler_push",
          "<spend_script_cs_cds_agg>",
          "</* pq_sig (7,856B) */>",
          "<plugin_main_pq_cds_body>",
          "<router_c>",
        ].join("\n"),
      },
      input_c_tx_builder_agg: {
        passes: ["debug_c_tx_builder_agg"],
        name: "Unlock (Profile C): Pure-PQ Leader (tx_builder, 0 OP_CHECKSIG)",
        unlocks: "prevout_c",
        script: [
          "<-1>",
          "filler_push",
          "<spend_script_tx_builder_agg>",
          "</* pq_sig (7,856B) */>",
          "<plugin_main_pq_cds_body>",
          "<router_c>",
        ].join("\n"),
      },
      input_c_follower: {
        passes: ["debug_c_follower"],
        name: "Unlock (Profile C): Aggregated Follower (59B)",
        unlocks: "prevout_c",
        script: "<0> // leader_idx",
      },
      param_filler_size: { name: "Param: Spend-Time Filler Size F", script: "<800>" },
      filler_check: {
        name: "Spend-Time Helper: Filler Check",
        script: "<0> param_filler_size OP_NUM2BIN OP_EQUALVERIFY",
      },
      filler_push: {
        name: "Spend-Time Helper: Filler Push",
        script: "<$(<0> param_filler_size OP_NUM2BIN)>",
      },
      param_pq_pk: { name: "Param: Pure-PQ Public Key (32B)", script: `<0x${pkHex}>` },
      param_pq_cds_hash: {
        name: "Param: Pure-PQ CDS Verifier SHA256",
        script: "<$(<plugin_main_pq_cds_body> OP_SHA256)>",
      },
      param_router_c_hash: {
        name: "Param: router_c SHA256",
        script: "<$(<router_c> OP_SHA256)>",
      },
      plugin_main_pq_cds_body: { name: "Plug-in: Main PQ CDS Body", script: "slhdsa_cds_body" },
      s16_flush: {
        name: "SHA256-S16: Fn <3> Block Flush (11B)",
        script: "<1014> OP_SPLIT OP_SWAP <0x00> OP_CAT OP_SHA256 OP_SWAP OP_CAT",
      },
      tok_in_prefix: {
        name: "SHA256-S16: Fn <4> Token Prevout Prefix (32B)",
        script: [
          "<0x00> OP_CAT <33> OP_SPLIT OP_DROP",
          "OP_OVER OP_UTXOVALUE <8> OP_NUM2BIN <0x01> OP_CAT",
          "<2> OP_PICK OP_UTXOTOKENAMOUNT <8> OP_NUM2BIN OP_CAT",
          "OP_SWAP OP_CAT",
          "OP_OVER OP_UTXOTOKENCOMMITMENT OP_SHA256 OP_CAT",
          "OP_FROMALTSTACK OP_FROMALTSTACK <73> OP_ADD OP_TOALTSTACK OP_TOALTSTACK",
        ].join("\n"),
      },
      tok_out_prefix: {
        name: "SHA256-S16: Fn <5> Token Output Prefix (30B)",
        script: [
          "<0x00> OP_CAT <33> OP_SPLIT OP_DROP",
          "OP_OVER OP_OUTPUTVALUE <8> OP_NUM2BIN <0x01> OP_CAT",
          "<2> OP_PICK OP_OUTPUTTOKENAMOUNT <8> OP_NUM2BIN OP_CAT",
          "OP_SWAP OP_CAT",
          "OP_OVER OP_OUTPUTTOKENCOMMITMENT OP_SHA256 OP_CAT",
          "OP_FROMALTSTACK <73> OP_ADD OP_TOALTSTACK",
        ].join("\n"),
      },
      tx_builder: {
        name: "Module: Zero-OP_CHECKSIG Full-TX Builder (316B, 'HYB-AGG\\x01')",
        script: [
          "<s16_flush> <3> OP_DEFINE",
          "<tok_in_prefix> <4> OP_DEFINE",
          "<tok_out_prefix> <5> OP_DEFINE",
          "OP_DUP <0xfe> OP_AND <0x00> OP_EQUALVERIFY",
          "OP_DUP OP_IF",
          "  OP_INPUTINDEX OP_UTXOBYTECODE OP_DUP OP_SHA256",
          "OP_ELSE",
          "  <0x6a> <0>",
          "OP_ENDIF",
          "OP_TXINPUTCOUNT <41> OP_MUL OP_TOALTSTACK",
          "<1> <32> OP_NUM2BIN OP_TOALTSTACK",
          "<2> <32> OP_NUM2BIN",
          "OP_TXINPUTCOUNT",
          "OP_BEGIN",
          "  OP_1SUB",
          "  OP_DUP OP_OUTPOINTTXHASH",
          "  OP_OVER OP_OUTPOINTINDEX <5> OP_NUM2BIN OP_CAT",
          "  OP_OVER OP_INPUTSEQUENCENUMBER <5> OP_NUM2BIN OP_CAT",
          "  OP_FROMALTSTACK OP_SWAP OP_CAT",
          "  OP_SIZE <1014> OP_GREATERTHAN OP_IF <3> OP_INVOKE OP_ENDIF",
          "  OP_TOALTSTACK",
          "  OP_DUP OP_UTXOTOKENCATEGORY OP_SIZE OP_IF",
          "    <4> OP_INVOKE",
          "  OP_ELSE",
          "    OP_DROP OP_DUP OP_UTXOVALUE <9> OP_NUM2BIN",
          "  OP_ENDIF",
          "  OP_OVER OP_UTXOBYTECODE",
          "  OP_DUP <6> OP_PICK OP_EQUAL OP_IF",
          "    OP_DROP",
          "    OP_OVER OP_INPUTINDEX OP_NUMNOTEQUAL OP_IF",
          "      OP_OVER OP_INPUTBYTECODE OP_SIZE OP_NIP <64> OP_LESSTHAN OP_VERIFY",
          "    OP_ENDIF",
          "    <3> OP_PICK",
          "  OP_ELSE",
          "    OP_SHA256",
          "  OP_ENDIF",
          "  OP_CAT",
          "  OP_ROT OP_SWAP OP_CAT",
          "  OP_SIZE <1014> OP_GREATERTHAN OP_IF <3> OP_INVOKE OP_ENDIF",
          "  OP_SWAP OP_IFDUP OP_NOT",
          "OP_UNTIL",
          "OP_NIP OP_NIP",
          "OP_FROMALTSTACK",
          "OP_TXINPUTCOUNT <42> OP_MUL <8> OP_NUM2BIN OP_CAT <0x01> OP_CAT OP_SHA256",
          "OP_SWAP",
          "OP_FROMALTSTACK <8> OP_NUM2BIN OP_CAT <0x01> OP_CAT OP_SHA256",
          "OP_CAT",
          "OP_TXOUTPUTCOUNT <41> OP_MUL OP_TOALTSTACK",
          "<3> <32> OP_NUM2BIN",
          "OP_TXOUTPUTCOUNT",
          "OP_BEGIN",
          "  OP_1SUB",
          "  OP_DUP OP_OUTPUTTOKENCATEGORY OP_SIZE OP_IF",
          "    <5> OP_INVOKE",
          "  OP_ELSE",
          "    OP_DROP OP_DUP OP_OUTPUTVALUE <9> OP_NUM2BIN",
          "  OP_ENDIF",
          "  OP_OVER OP_OUTPUTBYTECODE OP_SHA256 OP_CAT",
          "  OP_ROT OP_SWAP OP_CAT",
          "  OP_SIZE <1014> OP_GREATERTHAN OP_IF <3> OP_INVOKE OP_ENDIF",
          "  OP_SWAP OP_IFDUP OP_NOT",
          "OP_UNTIL",
          "OP_FROMALTSTACK <8> OP_NUM2BIN OP_CAT <0x01> OP_CAT OP_SHA256",
          "OP_CAT OP_SWAP",
          "<0x4859422d41474701> OP_SWAP OP_CAT",
          "OP_TXVERSION <5> OP_NUM2BIN OP_CAT",
          "OP_TXLOCKTIME <5> OP_NUM2BIN OP_CAT",
          "OP_INPUTINDEX <4> OP_NUM2BIN OP_CAT",
          "OP_TXINPUTCOUNT <4> OP_NUM2BIN OP_CAT",
          "OP_TXOUTPUTCOUNT <4> OP_NUM2BIN OP_CAT",
          "OP_INPUTINDEX OP_OUTPOINTTXHASH OP_CAT",
          "OP_INPUTINDEX OP_OUTPOINTINDEX <5> OP_NUM2BIN OP_CAT",
          "OP_SWAP OP_CAT OP_SHA256",
        ].join("\n"),
      },
      slhdsa_cds_body: { name: "SLH-DSA: CheckDataSig Body (613B)", script: HYBRID_SLHDSA_CDS_BODY_ASM },
      slhdsa_init: { name: "SLH-DSA: Function Table Initializer (294B)", script: HYBRID_SLHDSA_INIT_ASM },
      slhdsa_cds_core: { name: "SLH-DSA: CheckDataSig Core (319B)", script: HYBRID_SLHDSA_CDS_CORE_ASM },
      wots_step_suffix: { name: "SLH-DSA: WOTS+ Chain Step Suffix (7B)", script: PQCASH_V2_WOTS_STEP_SUFFIX_ASM },
      fn_merkle: { name: "SLH-DSA: Fn 0x534c4810 Merkle Auth Path (66B)", script: PQCASH_V2_FN_MERKLE_ASM },
      fn_wots_pk: { name: "SLH-DSA: Fn 0x534c4811 wots_pkFromSig (143B)", script: PQCASH_V2_FN_WOTS_PK_ASM },
    },
    supported: ["BCH_2026_05"],
  };
}

/**
 * Compress a Bitauth IDE WalletTemplate using standard RFC 1950 zlib (`CompressionStream("deflate")`)
 * and build a direct `https://ide.bitauth.com/import-template/<base64url>` URL.
 */
export async function encodeBitauthIdeImportUrl(template: BitauthWalletTemplate): Promise<string> {
  if (typeof CompressionStream !== "function") {
    throw new Error("CompressionStream is unavailable in this browser - copy the JSON template instead.");
  }
  const jsonBytes = utf8ToBin(JSON.stringify(template));
  const stream = new Blob([jsonBytes as Uint8Array<ArrayBuffer>])
    .stream()
    .pipeThrough(new CompressionStream("deflate"));
  const compressed = new Uint8Array(await new Response(stream).arrayBuffer());
  return `https://ide.bitauth.com/import-template/${bytesToBase64Url(compressed)}`;
}
