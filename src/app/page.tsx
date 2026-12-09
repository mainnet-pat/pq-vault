"use client";

import React, { useCallback, useEffect, useState } from "react";
import { WalletProvider } from "@/contexts/WalletContext";
import { DEFAULT_NETWORK, type BchNetworkId } from "@/lib/network/config";
import { PQVaultApp } from "@/components/SphincsVaultApp";

const NETWORK_STORAGE_KEY = "sphincsvault_network_v1";

function parseNetworkParam(val: string | null | undefined): BchNetworkId | null {
  if (!val) return null;
  const clean = val.trim().toLowerCase();
  if (clean === "mainnet" || clean === "chipnet") return clean;
  return null;
}

export default function HomePage() {
  const [network, setNetworkState] = useState<BchNetworkId>(DEFAULT_NETWORK);

  // Hydrate initial network from URL `?network=chipnet|mainnet` or localStorage
  useEffect(() => {
    try {
      const urlParam = parseNetworkParam(
        new URLSearchParams(window.location.search).get("network")
      );
      if (urlParam) {
        setNetworkState(urlParam);
        localStorage.setItem(NETWORK_STORAGE_KEY, urlParam);
        return;
      }
      const saved = parseNetworkParam(localStorage.getItem(NETWORK_STORAGE_KEY));
      if (saved) {
        setNetworkState(saved);
      }
    } catch {
      // ignore storage / URL access errors
    }
  }, []);

  const setNetwork = useCallback((next: BchNetworkId) => {
    setNetworkState(next);
    try {
      localStorage.setItem(NETWORK_STORAGE_KEY, next);
      const url = new URL(window.location.href);
      if (next === "chipnet") {
        url.searchParams.set("network", "chipnet");
      } else {
        url.searchParams.delete("network");
      }
      window.history.replaceState({}, "", url.toString());
    } catch {
      // ignore
    }
  }, []);

  return (
    <WalletProvider network={network} setNetwork={setNetwork}>
      <PQVaultApp />
    </WalletProvider>
  );
}
