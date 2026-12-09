import type { MetadataRoute } from "next";

export default function manifest(): MetadataRoute.Manifest {
  return {
    name: "PQVault - Post-Quantum Bitcoin Cash Vaults",
    short_name: "PQVault",
    description:
      "Formally verified Bitcoin Cash post-quantum & hybrid vaults (P2SH20 & P2SH32) with CashTokens support.",
    start_url: "/",
    display: "standalone",
    background_color: "#F6F4EF",
    theme_color: "#F6F4EF",
    icons: [
      {
        src: "/icon.svg",
        sizes: "any",
        type: "image/svg+xml",
      },
    ],
  };
}
