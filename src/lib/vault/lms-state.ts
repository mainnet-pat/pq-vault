/**
 * Privacy-preserving, on-chain reconstructible stateful LMS leaf-index (`q`) tracker.
 *
 * How stateful LMS safety works with ZERO cloud/backend:
 *   1. On-chain reconstruction (`reconstructLmsStateFromRawTxs`):
 *      Every RFC 8554 LMS `scriptSig` embeds its exact 4-byte leaf index `q` and typecodes.
 *      When syncing a stateful LMS / SHRINCS vault from Fulcrum, PQVault fetches any historical
 *      transactions spending that vault's redeemScript, parses every push-only `scriptSig`
 *      matching the exact `redeemScript`, and extracts `max(q_chain)` for each LMS leg!
 *   2. Local write-ahead counter (`localStorage`, opaque SHA-256 key only):
 *      Records `nextQ = q + 1` BEFORE signing/broadcasting so an unbroadcast or dropped TX
 *      can never cause leaf `q` to be reused on the same browser - while storing ZERO
 *      addresses, balances, or vault metadata (keyed only by `SHA256("pqvault-lms-q:" + vaultId + ":" + legIdx)`).
 *   3. Final next leaf index:
 *      `nextQ = max(q_chain + 1, q_local)` - guaranteed monotonic!
 *   4. SHRINCS Dual-Path restored-device safety:
 *      If a SHRINCS vault is opened with no local state and `history.length > 0` (or leaves
 *      exhausted), the UI highlights stateless `SLH-DSA-128s` fallback or runs on-chain scan
 *      before allowing an LMS spend.
 */

import {
  authenticationInstructionsAreMalformed,
  bigIntToVmNumber,
  binsAreEqual,
  decodeAuthenticationInstructions,
  pushNumberOpcodeToNumber,
  sha256,
  stackItemIsTruthy,
} from "@bitauth/libauth";
import { bytesToHex, hexToBytes, utf8ToBytes } from "../crypto/bytes";
import { LMS_PARAMS, type LmsParamId, extractLmsLeafIndexFromSig } from "../crypto/lms";

const LMS_LOCAL_STATE_KEY = "pqvault_lms_state_v1";

export interface LmsLegTrackerState {
  legIndex: number;
  paramId: LmsParamId;
  maxLeaves: number;
  /** Highest leaf index `q` observed on-chain (-1 if none observed yet). */
  chainMaxQ: number;
  /** Next unused leaf index persisted write-ahead locally (0 if never spent locally). */
  localNextQ: number;
  /** Safe next leaf index to use: `Math.max(chainMaxQ + 1, localNextQ)`. */
  nextQ: number;
  /** True when `nextQ >= maxLeaves` (all one-time leaves exhausted; sweep via SLH-DSA fallback or rotate). */
  exhausted: boolean;
  /** True when at least one on-chain scan completed for this vault. */
  chainScanned: boolean;
  /** Number of independent Fulcrum peers that reached consensus (`>= 2` in cluster quorum mode). */
  quorumCount?: number;
  /** Total Fulcrum peers configured in the active cluster (`1` in single-node mode). */
  quorumTotal?: number;
}

/** Push-only Bitcoin Script disassembler backed by `@bitauth/libauth` instruction decoding. */
export function parsePushOnlyScriptSig(scriptSig: Uint8Array): Uint8Array[] | null {
  const instructions = decodeAuthenticationInstructions(scriptSig);
  if (authenticationInstructionsAreMalformed(instructions)) {
    return null;
  }
  const pushes: Uint8Array[] = [];
  for (const ins of instructions) {
    if ("data" in ins) {
      pushes.push(ins.data);
      continue;
    }
    const pushNum = pushNumberOpcodeToNumber(ins.opcode);
    if (pushNum === false) {
      return null;
    }
    pushes.push(bigIntToVmNumber(BigInt(pushNum)));
  }
  return pushes;
}

function opaqueStateKey(vaultId: string, legIndex: number): string {
  return bytesToHex(sha256.hash(utf8ToBytes(`pqvault-lms-q-v1:${vaultId}:${legIndex}`))).slice(0, 24);
}

function loadLocalCounterMap(): Record<string, number> {
  if (typeof window === "undefined") return {};
  try {
    const raw = localStorage.getItem(LMS_LOCAL_STATE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object") return {};
    const out: Record<string, number> = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (typeof v === "number" && Number.isInteger(v) && v >= 0) {
        out[k] = v;
      }
    }
    return out;
  } catch {
    return {};
  }
}

function saveLocalCounterMap(map: Record<string, number>): void {
  if (typeof window === "undefined") return;
  try {
    localStorage.setItem(LMS_LOCAL_STATE_KEY, JSON.stringify(map));
  } catch {
    // ignore storage quota errors
  }
}

/** Read locally persisted write-ahead `nextQ` for `(vaultId, legIndex)`. */
export function getLocalLmsNextQ(vaultId: string, legIndex: number): number {
  const map = loadLocalCounterMap();
  return map[opaqueStateKey(vaultId, legIndex)] ?? 0;
}

/**
 * Monotonically advance the write-ahead local counter BEFORE signing/broadcasting
 * (`nextQ = Math.max(existing, usedQ + 1)`).
 */
export function reserveLocalLmsLeaves(
  vaultId: string,
  legIndex: number,
  highestUsedQ: number
): number {
  const map = loadLocalCounterMap();
  const key = opaqueStateKey(vaultId, legIndex);
  const next = Math.max(map[key] ?? 0, highestUsedQ + 1);
  map[key] = next;
  saveLocalCounterMap(map);
  return next;
}

/**
 * Atomically allocate & write-ahead-reserve `count` consecutive LMS leaf indices for
 * every LMS leg of `vaultId` BEFORE calling the signer, serialized across browser tabs
 * via the Web Locks API (`navigator.locks`) and re-reading `localStorage` fresh.
 */
export async function reserveLmsBatchAtomic(params: {
  vaultId: string;
  lmsLegs: Array<{ legIndex: number; paramId: LmsParamId }>;
  chainMaxQByLeg: Record<number, number>;
  count: number;
}): Promise<Record<number, number>> {
  const count = Math.max(1, params.count);
  const execute = (): Record<number, number> => {
    const map = loadLocalCounterMap();
    const startQByLeg: Record<number, number> = {};
    for (const leg of params.lmsLegs) {
      const spec = LMS_PARAMS[leg.paramId];
      const key = opaqueStateKey(params.vaultId, leg.legIndex);
      const localNextQ = map[key] ?? 0;
      const chainMaxQ = params.chainMaxQByLeg[leg.legIndex] ?? -1;
      const startQ = Math.max(chainMaxQ + 1, localNextQ);
      if (startQ + count > spec.maxLeaves) {
        throw new Error(
          `Not enough remaining one-time LMS leaves on leg #${leg.legIndex} (need ${count}, have ${Math.max(0, spec.maxLeaves - startQ)}/${spec.maxLeaves})`
        );
      }
      startQByLeg[leg.legIndex] = startQ;
      map[key] = startQ + count;
    }
    saveLocalCounterMap(map);
    return startQByLeg;
  };

  if (typeof navigator !== "undefined" && navigator.locks?.request) {
    const lockName = `pqvault-lms:${opaqueStateKey(params.vaultId, -1)}`;
    return navigator.locks.request(lockName, () => execute());
  }
  return execute();
}

/**
 * Monotonically apply an offline high-water mark (e.g. from an authenticated Backup v3 file)
 * to `localStorage` under Web Locks so `localNextQ = Math.max(existing, backupMinNextQ)`.
 * Never decreases an already-higher local counter.
 */
export async function applyLmsFloorAtomic(
  vaultId: string,
  floorByLeg: Record<number, number>
): Promise<Record<number, number>> {
  const entries = Object.entries(floorByLeg)
    .map(([k, v]) => [Number(k), v] as const)
    .filter(([legIdx, v]) => Number.isInteger(legIdx) && legIdx >= 0 && Number.isInteger(v) && v >= 0);
  if (entries.length === 0) return {};

  const execute = (): Record<number, number> => {
    const map = loadLocalCounterMap();
    const applied: Record<number, number> = {};
    for (const [legIdx, minNextQ] of entries) {
      const key = opaqueStateKey(vaultId, legIdx);
      const next = Math.max(map[key] ?? 0, minNextQ);
      map[key] = next;
      applied[legIdx] = next;
    }
    saveLocalCounterMap(map);
    return applied;
  };

  if (typeof navigator !== "undefined" && navigator.locks?.request) {
    const lockName = `pqvault-lms:${opaqueStateKey(vaultId, -1)}`;
    return navigator.locks.request(lockName, () => execute());
  }
  return execute();
}

/**
 * Compute the highest known safe `nextQ` high-water mark per LMS leg (for Backup v3 export),
 * combining local write-ahead counters and any observed on-chain `chainMaxQ + 1`.
 */
export function collectLmsHighWaterMark(
  vaultId: string,
  lmsLegs: Array<{ legIndex: number; paramId: LmsParamId }>,
  trackerStates?: LmsLegTrackerState[]
): Record<number, number> {
  const out: Record<number, number> = {};
  for (const leg of lmsLegs) {
    const spec = LMS_PARAMS[leg.paramId];
    const localNextQ = getLocalLmsNextQ(vaultId, leg.legIndex);
    const tracked = trackerStates?.find((s) => s.legIndex === leg.legIndex);
    const chainNextQ = tracked && tracked.chainMaxQ >= 0 ? tracked.chainMaxQ + 1 : 0;
    const merged = Math.max(localNextQ, chainNextQ, tracked?.nextQ ?? 0);
    out[leg.legIndex] = Math.min(spec.maxLeaves, Math.max(0, merged));
  }
  return out;
}

/** Subscribe to cross-tab localStorage updates for stateful LMS counters. */
export function subscribeLmsStateStorage(onChange: () => void): () => void {
  if (typeof window === "undefined") return () => undefined;
  const handler = (ev: StorageEvent) => {
    if (ev.key === LMS_LOCAL_STATE_KEY || ev.key === null) {
      onChange();
    }
  };
  window.addEventListener("storage", handler);
  return () => window.removeEventListener("storage", handler);
}

/**
 * Extract the highest on-chain used LMS leaf index `q` for each LMS leg of a vault
 * by scanning decoded transaction inputs whose final `scriptSig` push matches `redeemScriptHex`.
 *
 * Works uniformly for:
 *   - Pure LMS (`lms-pure`)
 *   - Hybrid secp256k1 + LMS (`lms-hybrid`)
 *   - SHRINCS Dual-Path (`shrincs-dual` - skips `OP_ELSE` SLH-DSA fallback spends automatically!)
 *   - N-Way Composite vaults with multiple LMS legs (matching each LMS push in leg order!)
 */
export function scanLmsMaxQFromDecodedInputs(params: {
  redeemScriptHex: string;
  lmsLegs: Array<{
    legIndex: number;
    paramId: LmsParamId;
    pushPositionFromStart: number;
    sigByteOffset?: number;
    requiredBranchTruthy?: boolean;
  }>;
  /** All unlockingBytecode buffers from historical transactions touching this vault. */
  unlockingBytecodes: Uint8Array[];
  /** Optional: for dual-branch vaults, index of the branch selector push (negative = from end). */
  branchFlagPushIndex?: number;
}): Record<number, number> {
  const redeemBytes = hexToBytes(params.redeemScriptHex);
  const maxByLeg: Record<number, number> = {};
  for (const leg of params.lmsLegs) {
    maxByLeg[leg.legIndex] = -1;
  }

  for (const scriptSig of params.unlockingBytecodes) {
    const pushes = parsePushOnlyScriptSig(scriptSig);
    if (!pushes || pushes.length < 2) continue;
    // Last push in P2SH32 scriptSig MUST match this vault's exact redeemScript!
    if (!binsAreEqual(pushes[pushes.length - 1], redeemBytes)) continue;

    let branchTruthy: boolean | undefined;
    if (params.branchFlagPushIndex !== undefined) {
      const idx =
        params.branchFlagPushIndex < 0
          ? pushes.length + params.branchFlagPushIndex
          : params.branchFlagPushIndex;
      const flag = pushes[idx];
      if (flag === undefined) continue;
      branchTruthy = stackItemIsTruthy(flag);
    }

    for (const leg of params.lmsLegs) {
      // Branch gating: SHRINCS defaults to truthy (<1>); hybrid-escape specifies per-leg truthy/falsy
      if (branchTruthy !== undefined) {
        const wantTruthy = leg.requiredBranchTruthy ?? true;
        if (branchTruthy !== wantTruthy) continue;
      }
      const rawPush = pushes[leg.pushPositionFromStart];
      if (!rawPush) continue;
      const offset = leg.sigByteOffset ?? 0;
      const expectedLen = LMS_PARAMS[leg.paramId].sigBytes;
      // Inside CHIP compound_sig: 0x40 || secp_sig(64) || lms_sig(expectedLen) || ht(1)
      const sigBytes =
        offset > 0
          ? rawPush.length >= offset + expectedLen
            ? rawPush.subarray(offset, offset + expectedLen)
            : null
          : rawPush;
      if (!sigBytes) continue;
      const q = extractLmsLeafIndexFromSig(sigBytes, leg.paramId);
      if (q !== null && q > maxByLeg[leg.legIndex]) {
        maxByLeg[leg.legIndex] = q;
      }
    }
  }

  return maxByLeg;
}

export function buildLmsTrackerStates(params: {
  vaultId: string;
  lmsLegs: Array<{ legIndex: number; paramId: LmsParamId }>;
  chainMaxQByLeg: Record<number, number>;
  chainScanned: boolean;
  quorumCount?: number;
  quorumTotal?: number;
}): LmsLegTrackerState[] {
  return params.lmsLegs.map((leg) => {
    const spec = LMS_PARAMS[leg.paramId];
    const chainMaxQ = params.chainMaxQByLeg[leg.legIndex] ?? -1;
    const localNextQ = getLocalLmsNextQ(params.vaultId, leg.legIndex);
    const nextQ = Math.max(chainMaxQ + 1, localNextQ);
    return {
      legIndex: leg.legIndex,
      paramId: leg.paramId,
      maxLeaves: spec.maxLeaves,
      chainMaxQ,
      localNextQ,
      nextQ,
      exhausted: nextQ >= spec.maxLeaves,
      chainScanned: params.chainScanned,
      ...(params.quorumCount !== undefined ? { quorumCount: params.quorumCount } : {}),
      ...(params.quorumTotal !== undefined ? { quorumTotal: params.quorumTotal } : {}),
    };
  });
}
