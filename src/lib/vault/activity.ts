import type { BchNetworkId } from "@/lib/network/config";

export const ACTIVITY_LOG_KEY = "sphincs_vault_activity_v1";
export const MAX_ACTIVITY_EVENTS = 60;

export type VaultActivityKind =
  | "vault_created"
  | "vault_unlocked"
  | "vault_derived"
  | "vault_imported"
  | "vault_watched"
  | "backup_exported"
  | "deposit_sent"
  | "withdrawal_sent";

/** Non-secret public activity entry (never stores seeds, passphrases, or private keys). */
export interface VaultActivityEvent {
  id: string;
  network: BchNetworkId;
  vaultId: string;
  kind: VaultActivityKind;
  title: string;
  detail: string;
  badge?: string;
  txid?: string;
  timestamp: number;
}

export function loadActivityEvents(network: BchNetworkId): VaultActivityEvent[] {
  if (typeof window === "undefined") return [];
  try {
    const raw = localStorage.getItem(ACTIVITY_LOG_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as VaultActivityEvent[];
    return Array.isArray(parsed)
      ? parsed.filter((e) => e && e.network === network && typeof e.title === "string")
      : [];
  } catch {
    return [];
  }
}

export function saveActivityEvents(events: VaultActivityEvent[], network: BchNetworkId): void {
  if (typeof window === "undefined") return;
  try {
    const raw = localStorage.getItem(ACTIVITY_LOG_KEY);
    const existing: VaultActivityEvent[] = raw ? JSON.parse(raw) : [];
    const others = Array.isArray(existing) ? existing.filter((e) => e.network !== network) : [];
    localStorage.setItem(
      ACTIVITY_LOG_KEY,
      JSON.stringify([...others, ...events.slice(0, MAX_ACTIVITY_EVENTS)])
    );
  } catch {
    // ignore quota errors
  }
}

export function clearAllActivityEvents(): void {
  if (typeof window === "undefined") return;
  try {
    localStorage.removeItem(ACTIVITY_LOG_KEY);
  } catch {
    // ignore storage errors
  }
}

export function formatActivityTime(ts: number, now = Date.now()): string {
  const diffSec = Math.max(0, Math.floor((now - ts) / 1000));
  if (diffSec < 45) return "Just now";
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  return new Date(ts).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}
