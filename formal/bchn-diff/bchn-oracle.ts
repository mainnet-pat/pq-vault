/**
 * TypeScript bridge to the compiled fresh BCHN master C++ (`bchn_vm_eval`) script oracle.
 *
 * Evaluates batches of BCH transactions in a single child process invocation over NDJSON
 * stdin/stdout and performs exact side-by-side differential comparisons against
 * `@bitauth/libauth`'s `BCH_2026_05` VM (`evaluateInputWithLibauth`).
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  type Output,
  type TransactionBch,
  createVirtualMachineBch2026,
  encodeTransactionBch,
} from "@bitauth/libauth";
import { bytesToHex } from "../../src/lib/crypto/bytes";
import { type LibauthInputVmMetrics, evaluateInputWithLibauth } from "../../src/lib/vault/vm";

const ORACLE_DIR = path.dirname(fileURLToPath(import.meta.url));

export const BCHN_VM_EVAL_BIN = path.resolve(
  ORACLE_DIR,
  "build",
  "bchn_vm_eval"
);

export interface BchnTokenJson {
  category: string;
  amount: string;
  nft?: {
    capability: "none" | "mutable" | "minting";
    commitment: string;
  };
}

export interface BchnSourceOutputJson {
  valueSat: string;
  lockingScriptHex: string;
  token?: BchnTokenJson;
}

export interface BchnVectorInput {
  id: string;
  txHex: string;
  inputIndex: number;
  sourceOutputs: BchnSourceOutputJson[];
}

export interface BchnEvalResult {
  id: string;
  consensusValid: boolean;
  consensusError: string | null;
  standardValid: boolean;
  standardError: string | null;
  opCost: number;
  standardOpCost: number;
  consensusOpCost: number;
  baseOpCost: number;
  hashIters: number;
  sigChecks: number;
  scriptSigBytes: number;
  opCostLimit: number;
  standardHashItersLimit: number;
  consensusHashItersLimit: number;
}

export interface DiffVector {
  id: string;
  tx: TransactionBch;
  sourceOutputs: Output[];
  inputIndex: number;
  /** Optional expectation for valid/invalid checks. */
  expectConsensus?: boolean;
  expectStandard?: boolean;
}

export interface DiffComparison {
  id: string;
  bchn: BchnEvalResult;
  libauth: LibauthInputVmMetrics;
  /**
   * Sum of byte lengths of all OP_DEFINE function bodies registered during execution.
   * BCHN master (src/script/interpreter.cpp:625) charges `metrics.TallyPushOp(funcCode.size())`
   * on OP_DEFINE per final CHIP-2025-05 Functions spec, whereas `@bitauth/libauth@3.1.0-next.8`
   * omits `funcCode.length` in `createOpDefine`. Every other opcode/hash/BigInt/sigcheck cost
   * matches bit-for-bit (`bchn.opCost - libauth.standardOperationCost === definedFnBodyBytes`).
   */
  definedFnBodyBytes: number;
  opCostDeltaAfterOpDefine: number;
  consensusHashItersLibauth: number;
}

const probeStdVm = createVirtualMachineBch2026(true);
const probeConsVm = createVirtualMachineBch2026(false);

export function libauthOutputToBchnJson(out: Output): BchnSourceOutputJson {
  const res: BchnSourceOutputJson = {
    valueSat: out.valueSatoshis.toString(),
    lockingScriptHex: bytesToHex(out.lockingBytecode),
  };
  if (out.token) {
    res.token = {
      category: bytesToHex(out.token.category),
      amount: out.token.amount.toString(),
      ...(out.token.nft
        ? {
            nft: {
              capability: out.token.nft.capability,
              commitment: bytesToHex(out.token.nft.commitment),
            },
          }
        : {}),
    };
  }
  return res;
}

export function toBchnVector(
  id: string,
  tx: TransactionBch,
  sourceOutputs: Output[],
  inputIndex = 0
): BchnVectorInput {
  return {
    id,
    txHex: bytesToHex(encodeTransactionBch(tx)),
    inputIndex,
    sourceOutputs: sourceOutputs.map(libauthOutputToBchnJson),
  };
}

export function evaluateBatchWithBchn(vectors: BchnVectorInput[]): BchnEvalResult[] {
  if (!fs.existsSync(BCHN_VM_EVAL_BIN)) {
    throw new Error(
      `Missing BCHN oracle binary at ${BCHN_VM_EVAL_BIN}. Run formal/bchn-diff/build.sh first.`
    );
  }
  if (vectors.length === 0) return [];

  const ndjson = vectors.map((v) => JSON.stringify(v)).join("\n") + "\n";
  const stdout = execFileSync(BCHN_VM_EVAL_BIN, [], {
    input: ndjson,
    encoding: "utf8",
    maxBuffer: 128 * 1024 * 1024,
  });

  const lines = stdout
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  if (lines.length !== vectors.length) {
    throw new Error(
      `BCHN oracle returned ${lines.length} lines for ${vectors.length} input vectors`
    );
  }
  return lines.map((line) => JSON.parse(line) as BchnEvalResult);
}

function sumFunctionTableBytes(fnTable: Record<string, Uint8Array> | undefined): number {
  if (!fnTable) return 0;
  let total = 0;
  for (const body of Object.values(fnTable)) {
    total += body.length;
  }
  return total;
}

/**
 * Evaluate a batch of transactions on BOTH fresh BCHN master C++ (`bchn_vm_eval`)
 * and `@bitauth/libauth` (`evaluateInputWithLibauth`) side-by-side, asserting
 * 100% agreement on consensusValid, standardValid, hashIters, sigChecks, scriptSigBytes,
 * and exact opCost parity (accounting for the known `@bitauth/libauth@3.1.0-next.8`
 * missing `OP_DEFINE` body-byte tallying relative to BCHN `interpreter.cpp:625`).
 */
export function runDifferentialBatch(vectors: DiffVector[]): DiffComparison[] {
  const bchnInputs = vectors.map((v) =>
    toBchnVector(v.id, v.tx, v.sourceOutputs, v.inputIndex)
  );
  const bchnResults = evaluateBatchWithBchn(bchnInputs);

  const comparisons: DiffComparison[] = [];
  for (let i = 0; i < vectors.length; i++) {
    const v = vectors[i];
    const bchn = bchnResults[i];
    const libauth = evaluateInputWithLibauth(v.tx, v.sourceOutputs, v.inputIndex);

    if (bchn.id !== v.id) {
      throw new Error(`Result id mismatch at index ${i}: expected ${v.id}, got ${bchn.id}`);
    }

    // 1. Validity parity (consensus & standard)
    if (bchn.consensusValid !== libauth.consensusValid) {
      throw new Error(
        `[${v.id}] CONSENSUS MISMATCH! BCHN=${bchn.consensusValid} (${bchn.consensusError}) vs Libauth=${libauth.consensusValid} (${libauth.consensusError})`
      );
    }
    if (bchn.standardValid !== libauth.standardValid) {
      throw new Error(
        `[${v.id}] STANDARD MISMATCH! BCHN=${bchn.standardValid} (${bchn.standardError}) vs Libauth=${libauth.standardValid} (${libauth.standardError})`
      );
    }

    // 2. Optional test-specified ground truth assertions
    if (v.expectConsensus !== undefined && bchn.consensusValid !== v.expectConsensus) {
      throw new Error(
        `[${v.id}] Expected consensusValid=${v.expectConsensus}, got ${bchn.consensusValid} (BCHN err=${bchn.consensusError}, Libauth err=${libauth.consensusError})`
      );
    }
    if (v.expectStandard !== undefined && bchn.standardValid !== v.expectStandard) {
      throw new Error(
        `[${v.id}] Expected standardValid=${v.expectStandard}, got ${bchn.standardValid} (BCHN err=${bchn.standardError}, Libauth err=${libauth.standardError})`
      );
    }

    // 3. Exact scriptSig length parity
    if (bchn.scriptSigBytes !== libauth.scriptSigBytes) {
      throw new Error(
        `[${v.id}] scriptSigBytes mismatch: BCHN=${bchn.scriptSigBytes} vs Libauth=${libauth.scriptSigBytes}`
      );
    }

    let definedFnBodyBytes = 0;
    let opCostDeltaAfterOpDefine = 0;
    let consensusHashItersLibauth = libauth.hashDigestIterations;

    // 4. Exact VM resource-metrics parity whenever execution succeeds
    if (bchn.standardValid && libauth.standardValid) {
      const probeState = probeStdVm.evaluate({
        inputIndex: v.inputIndex,
        sourceOutputs: v.sourceOutputs,
        transaction: v.tx,
      });
      definedFnBodyBytes = sumFunctionTableBytes(
        (probeState as { functionTable?: Record<string, Uint8Array> }).functionTable
      );

      opCostDeltaAfterOpDefine =
        bchn.standardOpCost - (libauth.standardOperationCost + definedFnBodyBytes);
      if (opCostDeltaAfterOpDefine !== 0) {
        throw new Error(
          `[${v.id}] standard opCost mismatch beyond OP_DEFINE (${definedFnBodyBytes} B): BCHN=${bchn.standardOpCost} vs Libauth=${libauth.standardOperationCost} (residual delta=${opCostDeltaAfterOpDefine})`
        );
      }

      const consDelta =
        bchn.consensusOpCost - (libauth.consensusOperationCost + definedFnBodyBytes);
      if (consDelta !== 0) {
        throw new Error(
          `[${v.id}] consensus opCost mismatch beyond OP_DEFINE (${definedFnBodyBytes} B): BCHN=${bchn.consensusOpCost} vs Libauth=${libauth.consensusOperationCost} (residual delta=${consDelta})`
        );
      }

      if (bchn.hashIters !== libauth.hashDigestIterations) {
        throw new Error(
          `[${v.id}] hashIters mismatch: BCHN=${bchn.hashIters} vs Libauth=${libauth.hashDigestIterations}`
        );
      }
      if (bchn.sigChecks !== libauth.signatureCheckCount) {
        throw new Error(
          `[${v.id}] sigChecks mismatch: BCHN=${bchn.sigChecks} vs Libauth=${libauth.signatureCheckCount}`
        );
      }
    } else if (bchn.consensusValid && libauth.consensusValid) {
      const probeCons = probeConsVm.evaluate({
        inputIndex: v.inputIndex,
        sourceOutputs: v.sourceOutputs,
        transaction: v.tx,
      });
      definedFnBodyBytes = sumFunctionTableBytes(
        (probeCons as { functionTable?: Record<string, Uint8Array> }).functionTable
      );
      consensusHashItersLibauth = probeCons.metrics.hashDigestIterations;

      opCostDeltaAfterOpDefine =
        bchn.consensusOpCost - (libauth.consensusOperationCost + definedFnBodyBytes);
      if (opCostDeltaAfterOpDefine !== 0) {
        throw new Error(
          `[${v.id}] consensus-only opCost mismatch beyond OP_DEFINE (${definedFnBodyBytes} B): BCHN=${bchn.consensusOpCost} vs Libauth=${libauth.consensusOperationCost} (residual delta=${opCostDeltaAfterOpDefine})`
        );
      }
      if (bchn.hashIters !== consensusHashItersLibauth) {
        throw new Error(
          `[${v.id}] consensus-only hashIters mismatch: BCHN=${bchn.hashIters} vs Libauth=${consensusHashItersLibauth}`
        );
      }
      if (bchn.sigChecks !== probeCons.metrics.signatureCheckCount) {
        throw new Error(
          `[${v.id}] consensus-only sigChecks mismatch: BCHN=${bchn.sigChecks} vs Libauth=${probeCons.metrics.signatureCheckCount}`
        );
      }
    }

    comparisons.push({
      id: v.id,
      bchn,
      libauth,
      definedFnBodyBytes,
      opCostDeltaAfterOpDefine,
      consensusHashItersLibauth,
    });
  }

  return comparisons;
}
