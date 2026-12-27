import type { NextConfig } from "next";

// Pages get their script policy, with a fresh nonce, from proxy.ts. This is the policy of everything else (files, API
// answers, the static error page): nothing there runs a script.
const contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

const securityHeaders = [
  { key: "Content-Security-Policy", value: contentSecurityPolicy },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=(), payment=(), usb=()" },
  { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
];

const config: NextConfig = {
  async redirects() {
    return [{ source: "/", destination: "/uz", permanent: false }];
  },
  async headers() {
    const [policy, ...rest] = securityHeaders;
    return [{ source: "/:path*", headers: rest }, { source: "/(api|_next)/:path*", headers: [policy] }];
  },
  output: "standalone",
  // Knowledge uploads are forwarded by a server action; the API enforces its own 10 MB limit.
  // A page visited in the last 20 seconds opens from the browser's memory at once; dashboards then refresh their
  // figures in the background. Signing in or out and every saved change empty that memory.
  experimental: { serverActions: { bodySizeLimit: "11mb" }, staleTimes: { dynamic: 20 } },
  poweredByHeader: false,
};

export default config;
