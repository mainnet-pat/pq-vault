#!/usr/bin/env node
/**
 * Live HTTP/SSR E2E smoke test for PQVault routes, security headers, metadata endpoints,
 * lattice warnings, donations footer, and zero em-dash verification.
 *
 * Usage:
 *   BASE_URL=http://127.0.0.1:3000 npm run test:e2e
 */

const baseUrl = (process.env.BASE_URL || "http://127.0.0.1:3000").replace(/\/+$/, "");
const EM_DASH = String.fromCharCode(0x2014);

async function checkRoute(path, expectedStatus, assertions) {
  const res = await fetch(`${baseUrl}${path}`, { redirect: "manual" });
  const body = await res.text();
  if (res.status !== expectedStatus) {
    throw new Error(`${path}: expected HTTP ${expectedStatus}, got ${res.status}`);
  }
  if (body.includes(EM_DASH)) {
    throw new Error(`${path}: response body contains forbidden U+2014 em-dash`);
  }
  if (body.includes("v2-cashtokens")) {
    throw new Error(`${path}: response body leaks legacy v2-cashtokens string`);
  }
  await assertions(res, body);
  console.log(`PASS ${path} (HTTP ${res.status}, ${body.length} B)`);
}

async function main() {
  await checkRoute("/", 200, (res, body) => {
    const csp = res.headers.get("content-security-policy") || "";
    if (!csp.includes("wasm-unsafe-eval")) {
      throw new Error("/: missing wasm-unsafe-eval in Content-Security-Policy");
    }
    if (!body.includes("Donate BCH")) {
      throw new Error("/: missing donations line in footer");
    }
    if (!body.includes("/docs/formal-verification") || !body.includes("Formally Verified")) {
      throw new Error("/: missing Formally Verified link in footer");
    }
    if (!body.includes("PQVault")) {
      throw new Error("/: missing PQVault branding");
    }
  });

  await checkRoute("/docs", 200, (_res, body) => {
    if (!body.includes("not proven to be as safe as hash-based schemes")) {
      throw new Error("/docs: missing lattice safety warning copy");
    }
    if (!body.includes("lucide-triangle-alert")) {
      throw new Error("/docs: missing lattice warning icon");
    }
    if (!body.includes("/docs/formal-verification") || !body.includes("Formally Verified")) {
      throw new Error("/docs: missing Formally Verified link in footer");
    }
    if (!body.includes("Donate BCH")) {
      throw new Error("/docs: missing donations line in footer");
    }
  });

  await checkRoute("/docs/formal-verification", 200, (_res, body) => {
    if (!body.includes("https://github.com/mainnet-pat/pq-vault")) {
      throw new Error("/docs/formal-verification: missing GitHub repository link");
    }
    if (!body.includes("lake build") || !body.includes("z3-solver")) {
      throw new Error("/docs/formal-verification: missing local Lean 4 / Z3 verification instructions");
    }
    if (!body.includes("Donate BCH")) {
      throw new Error("/docs/formal-verification: missing donations line in footer");
    }
  });

  await checkRoute("/manifest.webmanifest", 200, (_res, body) => {
    const m = JSON.parse(body);
    if (m.short_name !== "PQVault" || m.start_url !== "/") {
      throw new Error("/manifest.webmanifest: unexpected manifest content");
    }
  });

  await checkRoute("/robots.txt", 200, (_res, body) => {
    if (!body.includes("Sitemap: https://pqvault.cash/sitemap.xml")) {
      throw new Error("/robots.txt: missing sitemap pointer");
    }
  });

  await checkRoute("/sitemap.xml", 200, (_res, body) => {
    if (!body.includes("https://pqvault.cash/docs")) {
      throw new Error("/sitemap.xml: missing /docs entry");
    }
    if (!body.includes("https://pqvault.cash/docs/formal-verification")) {
      throw new Error("/sitemap.xml: missing /docs/formal-verification entry");
    }
  });

  await checkRoute("/nonexistent-pqvault-route-404", 404, (_res, body) => {
    if (!body.includes("404 - Page Not Found")) {
      throw new Error("404 route: custom NotFound page did not render");
    }
  });

  console.log("ALL PQVault E2E checks passed.");
}

main().catch((err) => {
  console.error("E2E FAILED:", err);
  process.exit(1);
});
