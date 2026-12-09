"use client";

import { useEffect, useState } from "react";
import {
  type BchNetworkId,
  EXPLORER_CHANGED_EVENT,
  EXPLORER_PREFS_KEY,
  getDefaultExplorerId,
  loadExplorerId,
} from "./config";

/**
 * Hydration-safe client hook returning the active block explorer ID for `network`
 * and re-rendering immediately when the user changes it in Settings.
 */
export function useActiveExplorerId(network: BchNetworkId): string {
  const [explorerId, setExplorerId] = useState<string>(() => getDefaultExplorerId(network));

  useEffect(() => {
    setExplorerId(loadExplorerId(network));
    const sync = () => setExplorerId(loadExplorerId(network));
    const onStorage = (e: StorageEvent) => {
      if (e.key === EXPLORER_PREFS_KEY || e.key === null) sync();
    };
    window.addEventListener(EXPLORER_CHANGED_EVENT, sync);
    window.addEventListener("storage", onStorage);
    return () => {
      window.removeEventListener(EXPLORER_CHANGED_EVENT, sync);
      window.removeEventListener("storage", onStorage);
    };
  }, [network]);

  return explorerId;
}
