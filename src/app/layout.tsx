import type { Metadata, Viewport } from "next";
import { headers } from "next/headers";
import localFont from "next/font/local";
import { Toaster } from "sonner";
import "./globals.css";

// Self-hosted SIL Open Font License (OFL) variable fonts for deterministic offline builds
// and zero third-party Google Fonts network requests at build time or runtime.
const spaceGrotesk = localFont({
  src: "./fonts/space-grotesk-latin.woff2",
  weight: "500 700",
  style: "normal",
  variable: "--font-display",
  display: "swap",
});

const inter = localFont({
  src: "./fonts/inter-latin.woff2",
  weight: "400 700",
  style: "normal",
  variable: "--font-sans",
  display: "swap",
});

const jetbrainsMono = localFont({
  src: "./fonts/jetbrains-mono-latin.woff2",
  weight: "400 600",
  style: "normal",
  variable: "--font-mono",
  display: "swap",
});

export const viewport: Viewport = {
  themeColor: "#F6F4EF",
  colorScheme: "light",
};

export const metadata: Metadata = {
  metadataBase: new URL("https://pqvault.cash"),
  title: "PQVault · Post-Quantum Bitcoin Cash Vaults",
  description:
    "Non-custodial formally verified post-quantum Bitcoin Cash vaults: Universal Hybrid + Q-Day Escape ((secp256k1 AND SLH-DSA) OR SLH-DSA) live on Mainnet with CashTokens, P2SH20 & P2SH32, plus additional PQ schemes on Chipnet.",
  applicationName: "PQVault",
  keywords: [
    "Bitcoin Cash",
    "BCH",
    "Post-Quantum",
    "PQVault",
    "SPHINCS+",
    "SLH-DSA",
    "FIPS 205",
    "FN-DSA",
    "Falcon-512",
    "FIPS 206",
    "LMS",
    "Q-Day Escape",
    "CashTokens",
    "P2SH20",
    "P2SH32",
  ],
  openGraph: {
    type: "website",
    url: "https://pqvault.cash",
    siteName: "PQVault",
    title: "PQVault · Post-Quantum Bitcoin Cash Vaults",
    description:
      "Formally verified post-quantum Bitcoin Cash vaults with Hybrid + Q-Day Escape, CashTokens, and P2SH20/P2SH32 - live on Mainnet today.",
    images: [
      {
        url: "/og-banner.jpg",
        width: 1344,
        height: 756,
        alt: "PQVault - Post-Quantum Bitcoin Cash Vaults Live on Mainnet",
      },
    ],
  },
  twitter: {
    card: "summary_large_image",
    title: "PQVault · Post-Quantum Bitcoin Cash Vaults",
    description:
      "Formally verified post-quantum Bitcoin Cash vaults with Hybrid + Q-Day Escape, CashTokens, and P2SH20/P2SH32 - live on Mainnet today.",
    images: ["/twitter-banner.jpg"],
  },
};

export default async function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  // Reading x-nonce from proxy opts into dynamic per-request CSP nonce propagation.
  const nonce = (await headers()).get("x-nonce") ?? undefined;

  return (
    <html
      lang="en"
      className={`${spaceGrotesk.variable} ${inter.variable} ${jetbrainsMono.variable}`}
      data-csp-nonce={nonce ? "active" : undefined}
    >
      <body className="min-h-screen bg-[#F6F4EF] text-[#17202A] antialiased selection:bg-[#1D4E6B]/18 selection:text-[#17202A]">
        {children}
        <Toaster
          theme="light"
          position="bottom-right"
          toastOptions={{
            style: {
              background: "rgba(253, 252, 249, 0.96)",
              border: "1px solid #DFD8CB",
              color: "#17202A",
              boxShadow: "0 4px 20px -6px rgba(23, 32, 42, 0.14)",
              backdropFilter: "blur(12px)",
            },
          }}
        />
      </body>
    </html>
  );
}
