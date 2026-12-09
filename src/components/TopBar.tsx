"use client";

import React from "react";
import Link from "next/link";
import { BookOpen, ExternalLink, Info, LogOut, Server, Wallet } from "lucide-react";
import { BrandMark } from "./BrandMark";
import type { ActiveConnectorKind } from "@/contexts/WalletContext";
import type { BchNetworkId } from "@/lib/network/config";
import { truncateMiddle } from "@/lib/format";

export function TopBar({
  network,
  isDeriving,
  wsStatus,
  nodeStatusLabel,
  settingsOpen,
  connected,
  walletAddress,
  walletName,
  connectorKind,
  hasVaultSession,
  onSelectNetwork,
  onToggleSettings,
  onOpenConnectModal,
  onSignOut,
  onDisconnectWalletOnly,
}: {
  network: BchNetworkId;
  isDeriving: boolean;
  wsStatus: "connecting" | "connected" | "error";
  nodeStatusLabel?: string;
  settingsOpen: boolean;
  connected: boolean;
  walletAddress: string | null;
  walletName: string | null;
  connectorKind: ActiveConnectorKind;
  hasVaultSession: boolean;
  onSelectNetwork: (net: BchNetworkId) => void;
  onToggleSettings: () => void;
  onOpenConnectModal: () => void;
  onSignOut: () => void;
  onDisconnectWalletOnly: () => void;
}) {
  return (
    <div className="mx-auto flex max-w-4xl items-center justify-between gap-2 px-4 py-3 sm:gap-3 sm:px-6">
      <div className="flex min-w-0 items-center gap-2.5 sm:gap-3">
        <div className="flex items-center gap-2.5">
          <BrandMark size={32} variant="full" animated className="shrink-0" />
          <span className="font-display text-base font-bold tracking-tight text-[#17202A] sm:text-lg">
            PQVault
          </span>
        </div>
        <Link
          href="/docs"
          className="inline-flex items-center gap-1 rounded-lg px-2 py-1 text-xs font-medium text-[#52606D] transition hover:bg-[#EFECE4] hover:text-[#17202A]"
        >
          <BookOpen className="h-3.5 w-3.5 shrink-0" />
          <span className="hidden xs:inline sm:inline">Docs</span>
        </Link>
        <a
          href="https://about.pqvault.cash"
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1 rounded-lg px-2 py-1 text-xs font-medium text-[#52606D] transition hover:bg-[#EFECE4] hover:text-[#17202A]"
        >
          <Info className="h-3.5 w-3.5 shrink-0" />
          <span className="hidden sm:inline">About</span>
          <ExternalLink className="hidden h-2.5 w-2.5 opacity-60 sm:inline" />
        </a>
      </div>

      <div className="flex items-center gap-1.5 sm:gap-2">
        {/* Network Toggle */}
        <div
          role="group"
          aria-label="Network switcher"
          className="flex rounded-xl border border-[#DFD8CB] bg-[#EFECE4] p-0.5 text-xs"
        >
          {(["mainnet", "chipnet"] as const).map((net) => (
            <button
              key={net}
              type="button"
              disabled={isDeriving}
              onClick={() => onSelectNetwork(net)}
              className={`rounded-lg px-2 py-1.5 font-semibold transition disabled:opacity-50 sm:px-2.5 ${
                network === net
                  ? net === "mainnet"
                    ? "bg-white text-[#1B6B4F] shadow-2xs ring-1 ring-[#BCE0CF]"
                    : "bg-white text-[#8F4F0A] shadow-2xs ring-1 ring-[#F3D6A4]"
                  : "text-[#52606D] hover:text-[#17202A]"
              }`}
            >
              {net === "mainnet" ? "Mainnet" : "Chipnet"}
            </button>
          ))}
        </div>

        {/* Node Settings */}
        <button
          type="button"
          onClick={onToggleSettings}
          title={nodeStatusLabel ? `Node settings · ${nodeStatusLabel}` : "Node settings"}
          aria-label={nodeStatusLabel ? `Node settings (${nodeStatusLabel})` : "Node settings"}
          aria-expanded={settingsOpen}
          className={`relative rounded-xl border p-2 transition ${
            settingsOpen
              ? "border-[#1D4E6B]/45 bg-[#EBF2F6] text-[#1D4E6B]"
              : "border-[#DFD8CB] bg-white text-[#52606D] hover:border-[#C5D9E6] hover:text-[#17202A]"
          }`}
        >
          <Server className="h-4 w-4" />
          <span
            className={`absolute right-1.5 top-1.5 h-1.5 w-1.5 rounded-full ${
              wsStatus === "connected"
                ? "bg-[#1B6B4F]"
                : wsStatus === "connecting"
                  ? "bg-[#C47B1B]"
                  : "bg-[#9B2226]"
            }`}
          />
        </button>

        {/* Single Unified Wallet & Sign-Out Control */}
        {connected && walletAddress ? (
          <div className="flex items-center gap-1.5 rounded-xl border border-[#BCE0CF] bg-[#E7F4EE] py-1 pl-2.5 pr-1 text-xs">
            <span className="max-w-[76px] truncate font-semibold text-[#1B6B4F] sm:max-w-none">
              {walletName || (connectorKind === "injected" ? "Wallet" : "WC2")}
            </span>
            <span className="hidden font-mono text-[#17202A] md:inline">
              {truncateMiddle(walletAddress, 8, 5)}
            </span>
            <button
              type="button"
              onClick={hasVaultSession ? onSignOut : onDisconnectWalletOnly}
              title={hasVaultSession ? "Sign out & disconnect wallet" : "Disconnect wallet"}
              aria-label={hasVaultSession ? "Sign out and disconnect wallet" : "Disconnect wallet"}
              className="inline-flex items-center gap-1 rounded-lg border border-[#D4E6DC] bg-white/90 px-2 py-1 font-medium text-[#334150] transition hover:bg-white hover:text-[#17202A]"
            >
              <LogOut className="h-3.5 w-3.5 shrink-0" />
              {hasVaultSession && <span className="hidden sm:inline">Sign Out</span>}
            </button>
          </div>
        ) : (
          <>
            <button
              type="button"
              onClick={onOpenConnectModal}
              className={`inline-flex items-center gap-1.5 rounded-xl px-3 py-2 text-xs font-semibold transition ${
                hasVaultSession
                  ? "border border-[#DFD8CB] bg-white text-[#17202A] hover:border-[#1D4E6B]/50 hover:bg-[#EBF2F6]/40"
                  : "bg-[#1D4E6B] text-white shadow-2xs hover:bg-[#163C54]"
              }`}
            >
              <Wallet className="h-3.5 w-3.5 shrink-0" />
              <span>Connect</span>
            </button>
            {hasVaultSession && (
              <button
                type="button"
                onClick={onSignOut}
                title="Sign out"
                aria-label="Sign out"
                className="inline-flex items-center gap-1.5 rounded-xl border border-[#DFD8CB] bg-white px-2.5 py-2 text-xs font-medium text-[#334150] transition hover:border-[#C5BCB0] hover:text-[#17202A]"
              >
                <LogOut className="h-3.5 w-3.5 shrink-0" />
                <span className="hidden sm:inline">Sign Out</span>
              </button>
            )}
          </>
        )}
      </div>
    </div>
  );
}
