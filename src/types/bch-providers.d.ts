/**
 * Type definitions for Cashonize Browser Extension (src-bex/provider.ts),
 * BCH EIP-6963 provider discovery (`bitcoincash:requestProvider` / `bitcoincash:announceProvider`),
 * and legacy `window.bitcoincash` / `window.paytaca` injected providers.
 */

export interface BchInjectedProviderInfo {
  uuid: string;
  name: string;
  icon?: string;
  rdns: string;
}

export interface BchInjectedProvider {
  isCashonize?: boolean;
  isBitcoinCash?: boolean;
  chainId?: string;
  networkVersion?: string;
  selectedAddress?: string;
  request?: (args: { method: string; params?: unknown }) => Promise<unknown>;
  send?: (message: {
    jsonrpc: "2.0";
    id: number;
    method: string;
    params?: unknown;
  }) => Promise<{ jsonrpc: "2.0"; id: number; result?: unknown; error?: { code: number; message: string } }>;
  on?: (event: string, listener: (...args: unknown[]) => void) => unknown;
  removeListener?: (event: string, listener: (...args: unknown[]) => void) => unknown;
  address?: () => Promise<string | undefined>;
  connect?: (options?: { chainId?: string; dappMetadata?: unknown }) => Promise<void>;
  connected?: () => Promise<boolean>;
  disconnect?: () => Promise<void>;
  signTransaction?: (options: unknown) => Promise<{ signedTransaction: string; signedTransactionHash: string } | undefined>;
  signMessage?: (options: { message: string; userPrompt?: string }) => Promise<string | undefined>;
  enable?: () => Promise<unknown>;
}

export interface BchAnnouncedProviderDetail {
  info: BchInjectedProviderInfo;
  provider: BchInjectedProvider;
}

declare global {
  interface Window {
    cashonize?: BchInjectedProvider;
    bitcoincash?: BchInjectedProvider;
    paytaca?: BchInjectedProvider;
  }
}

export {};
