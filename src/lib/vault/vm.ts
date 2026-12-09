/**
 * Official `@bitauth/libauth` May 2026 (`BCH_2026_05`) Virtual Machine verifier
 * & exact resource-limit profiler for pure-BCH-Script SPHINCS+ transactions.
 */

import {
  type Output,
  type TransactionBch,
  createVirtualMachineBch2026,
  decodeTransactionBch,
} from "@bitauth/libauth";
import { hexToBytes } from "../crypto/bytes";

export interface LibauthInputVmMetrics {
  inputIndex: number;
  standardValid: boolean;
  standardError?: string;
  consensusValid: boolean;
  consensusError?: string;
  scriptSigBytes: number;
  densityControlLength: number;
  evaluatedInstructionCount: number;
  hashDigestIterations: number;
  standardMaxHashDigestIterations: number;
  consensusMaxHashDigestIterations: number;
  standardOperationCost: number;
  consensusOperationCost: number;
  maximumOperationCost: number;
  stackPushedBytes: number;
  arithmeticCost: number;
  definedFunctions: number;
  signatureCheckCount: number;
  finalStackDepth: number;
  durationMs: number;
}

export interface LibauthTxVerificationResult {
  standardValid: boolean;
  standardError?: string;
  consensusValid: boolean;
  consensusError?: string;
  inputs: LibauthInputVmMetrics[];
  totalDurationMs: number;
}

// Lazy singletons inside each JS realm (main thread or Web Worker)
let stdVm: ReturnType<typeof createVirtualMachineBch2026> | null = null;
let consVm: ReturnType<typeof createVirtualMachineBch2026> | null = null;

function getStdVm() {
  if (!stdVm) stdVm = createVirtualMachineBch2026(true);
  return stdVm;
}

function getConsVm() {
  if (!consVm) consVm = createVirtualMachineBch2026(false);
  return consVm;
}

export function decodeBchTx(rawTx: Uint8Array | string): TransactionBch {
  const bytes = typeof rawTx === "string" ? hexToBytes(rawTx) : rawTx;
  const decoded = decodeTransactionBch(bytes);
  if (typeof decoded === "string") {
    throw new Error(`libauth decodeTransactionBch failed: ${decoded}`);
  }
  return decoded;
}

/**
 * Evaluate and verify a single input using `@bitauth/libauth`'s official `BCH_2026_05`
 * standard and consensus VMs, returning exact May 2026 VM resource metrics.
 */
export function evaluateInputWithLibauth(
  transaction: TransactionBch,
  sourceOutputs: Output[],
  inputIndex: number
): LibauthInputVmMetrics {
  const t0 = performance.now();
  const program = { inputIndex, sourceOutputs, transaction };

  const vmStd = getStdVm();
  const stateStd = vmStd.evaluate(program);
  const stdOk = vmStd.stateSuccess(stateStd);

  const vmCons = getConsVm();
  const stateCons = vmCons.evaluate(program);
  const consOk = vmCons.stateSuccess(stateCons);

  const durationMs = Math.round((performance.now() - t0) * 10) / 10;
  const scriptSigBytes = transaction.inputs[inputIndex]?.unlockingBytecode.length ?? 0;

  return {
    inputIndex,
    standardValid: stdOk === true,
    standardError: stdOk === true ? undefined : stdOk,
    consensusValid: consOk === true,
    consensusError: consOk === true ? undefined : consOk,
    scriptSigBytes,
    densityControlLength: stateStd.metrics.densityControlLength,
    evaluatedInstructionCount: stateStd.metrics.evaluatedInstructionCount,
    hashDigestIterations: stateStd.metrics.hashDigestIterations,
    standardMaxHashDigestIterations: stateStd.metrics.maximumHashDigestIterations,
    consensusMaxHashDigestIterations: stateCons.metrics.maximumHashDigestIterations,
    standardOperationCost: stateStd.metrics.operationCost,
    consensusOperationCost: stateCons.metrics.operationCost,
    maximumOperationCost: stateStd.metrics.maximumOperationCost,
    stackPushedBytes: stateStd.metrics.stackPushedBytes,
    arithmeticCost: stateStd.metrics.arithmeticCost,
    definedFunctions: stateStd.metrics.definedFunctions,
    signatureCheckCount: stateStd.metrics.signatureCheckCount,
    finalStackDepth: stateStd.stack.length,
    durationMs,
  };
}

/**
 * Full transaction verification (`vm.verify` + per-input exact metrics) using
 * `@bitauth/libauth`'s official May 2026 (`BCH_2026_05`) standard + consensus VMs.
 */
export function verifyTransactionWithLibauth(
  txInput: TransactionBch | Uint8Array | string,
  sourceOutputs: Output[]
): LibauthTxVerificationResult {
  const t0 = performance.now();
  const transaction =
    txInput instanceof Uint8Array || typeof txInput === "string"
      ? decodeBchTx(txInput)
      : txInput;

  const vmStd = getStdVm();
  const vmCons = getConsVm();

  const stdVerify = vmStd.verify({ sourceOutputs, transaction });
  const consVerify = vmCons.verify({ sourceOutputs, transaction });

  const inputs: LibauthInputVmMetrics[] = [];
  for (let i = 0; i < transaction.inputs.length; i++) {
    inputs.push(evaluateInputWithLibauth(transaction, sourceOutputs, i));
  }

  return {
    standardValid: stdVerify === true,
    standardError: stdVerify === true ? undefined : stdVerify,
    consensusValid: consVerify === true,
    consensusError: consVerify === true ? undefined : consVerify,
    inputs,
    totalDurationMs: Math.round((performance.now() - t0) * 10) / 10,
  };
}
