import {
  createVirtualMachineBch2026,
  createInstructionSetBch2026,
  createVirtualMachine,
  encodeDataPush,
  bigIntToVmNumber,
  vmNumberToBigInt,
  binToHex,
  hexToBin,
  sha256,
} from '@bitauth/libauth';
import { OpcodesBch2026 as OP } from '../../../node_modules/@bitauth/libauth/build/lib/vm/instruction-sets/bch/2026/bch-2026-opcodes.js';

export { OP, encodeDataPush, bigIntToVmNumber, vmNumberToBigInt, binToHex, hexToBin, sha256 };

export function hash256(data) {
  return sha256.hash(sha256.hash(data));
}

export function pushBytes(bytes) {
  if (!(bytes instanceof Uint8Array)) bytes = new Uint8Array(bytes);
  return encodeDataPush(bytes);
}

export function pushInt(n) {
  const bi = BigInt(n);
  if (bi === 0n) return Uint8Array.of(OP.OP_0);
  if (bi === -1n) return Uint8Array.of(OP.OP_1NEGATE);
  if (bi >= 1n && bi <= 16n) return Uint8Array.of(OP.OP_1 + Number(bi) - 1);
  return encodeDataPush(bigIntToVmNumber(bi));
}

export function concat(...parts) {
  const arrs = parts.flat(Infinity).map((p) =>
    typeof p === 'number' ? Uint8Array.of(p) : p
  );
  const total = arrs.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrs) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

export function makeP2SH32LockingBytecode(redeemScript) {
  const h = hash256(redeemScript);
  return concat(OP.OP_HASH256, pushBytes(h), OP.OP_EQUAL);
}

/**
 * Create an uncapped BCH 2026 VM purely for measuring costs that exceed 8,032,800.
 */
export function createUncappedVmBch2026(standard = true) {
  const base = createInstructionSetBch2026(standard);
  return createVirtualMachine({
    ...base,
    initialize: (program) => {
      const s = base.initialize(program);
      s.metrics.maximumOperationCost = 1_000_000_000;
      s.metrics.maximumHashDigestIterations = 1_000_000_000;
      return s;
    },
    every: (state) => {
      const prevMaxOp = state.metrics.maximumOperationCost;
      const prevMaxHash = state.metrics.maximumHashDigestIterations;
      state.metrics.maximumOperationCost = 1_000_000_000;
      state.metrics.maximumHashDigestIterations = 1_000_000_000;
      const next = base.every(state);
      next.metrics.maximumOperationCost = prevMaxOp;
      next.metrics.maximumHashDigestIterations = prevMaxHash;
      return next;
    },
  });
}

/**
 * Evaluate a P2SH32 input (or bare script) in real BCH_2026_05 VM.
 * @param {Uint8Array[]} witnessItems - stack items pushed in unlockingBytecode before redeemScript
 * @param {Uint8Array} redeemScript - executed as P2SH32 redeem script
 * @param {object} opts
 */
export function evalP2SH32(witnessItems, redeemScript, opts = {}) {
  const { standard = true, padTo = 0, uncapped = false } = opts;

  let effectiveRedeem = redeemScript;
  let effectiveWitness = [...witnessItems];

  let unlockingBytecode = concat(
    ...effectiveWitness.map((w) => pushBytes(w)),
    pushBytes(effectiveRedeem)
  );

  let padBytes = 0;
  if (padTo > 0 && unlockingBytecode.length < padTo) {
    // Add OP_DROP at start of redeemScript and push a pad item at top of witness
    effectiveRedeem = concat(OP.OP_DROP, redeemScript);
    const baseLen = concat(
      ...effectiveWitness.map((w) => pushBytes(w)),
      pushBytes(effectiveRedeem)
    ).length;
    // Account for push prefix (3 bytes for OP_PUSHDATA2 if >= 256)
    let targetPadPayload = padTo - baseLen - 3;
    if (targetPadPayload < 256 && targetPadPayload >= 76) targetPadPayload = padTo - baseLen - 2;
    else if (targetPadPayload < 76 && targetPadPayload >= 1) targetPadPayload = padTo - baseLen - 1;
    if (targetPadPayload > 0) {
      padBytes = targetPadPayload;
      effectiveWitness.push(new Uint8Array(targetPadPayload));
      unlockingBytecode = concat(
        ...effectiveWitness.map((w) => pushBytes(w)),
        pushBytes(effectiveRedeem)
      );
    }
  }

  const lockingBytecode = makeP2SH32LockingBytecode(effectiveRedeem);

  const tx = {
    version: 2,
    inputs: [
      {
        outpointIndex: 0,
        outpointTransactionHash: new Uint8Array(32),
        sequenceNumber: 0xffffffff,
        unlockingBytecode,
      },
    ],
    outputs: [
      {
        lockingBytecode: new Uint8Array([OP.OP_RETURN, 4, 1, 2, 3, 4]),
        valueSatoshis: 1000n,
      },
    ],
    locktime: 0,
  };

  const sourceOutputs = [
    {
      lockingBytecode,
      valueSatoshis: 10000n,
    },
  ];

  const program = { inputIndex: 0, sourceOutputs, transaction: tx };
  const vm = uncapped ? createUncappedVmBch2026(standard) : createVirtualMachineBch2026(standard);
  const state = vm.evaluate(program);
  const verifyResult = uncapped ? (state.error ? state.error : vm.stateSuccess(state)) : vm.verify({ sourceOutputs, transaction: tx });

  // Measure real opCost (subtracting dummy pad push + drop if padded)
  const padOverhead = padBytes > 0 ? (100 + padBytes + 100) : 0;

  return {
    ok: verifyResult === true && state.error === undefined,
    error: state.error ?? (verifyResult === true ? undefined : verifyResult),
    unlockingBytes: unlockingBytecode.length,
    unpaddedUnlockingBytes: unlockingBytecode.length - (padBytes > 0 ? pushBytes(new Uint8Array(padBytes)).length + 1 : 0),
    redeemBytes: redeemScript.length,
    metrics: state.metrics,
    opCostRaw: state.metrics.operationCost,
    opCostNet: state.metrics.operationCost - padOverhead,
    maxOpCostAt10k: (10000 + 41) * 800,
    maxOpCostActual: (unlockingBytecode.length + 41) * 800,
    stackTopHex: state.stack.length > 0 ? binToHex(state.stack[state.stack.length - 1]) : null,
    finalStackDepth: state.stack.length,
  };
}
