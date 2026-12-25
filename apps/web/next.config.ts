import type { NextConfig } from "next";

// Next.js streams React Server Component payloads through inline <script> tags, so script-src needs
// 'unsafe-inline' until nonce-based CSP is adopted (tracked in docs/KNOWN_LIMITATIONS.md). Everything
// else is locked to this origin, and framing is forbidden to stop clickjacking of admin actions.
const contentSecurityPolicy = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join("; ");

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
    return [{ source: "/:path*", headers: securityHeaders }];
  },
  output: "standalone",
  // Knowledge uploads are forwarded by a server action; the API enforces its own 10 MB limit.
  // A page visited in the last 20 seconds opens from the browser's memory at once; dashboards then refresh their
  // figures in the background. Signing in or out and every saved change empty that memory.
  experimental: { serverActions: { bodySizeLimit: "11mb" }, staleTimes: { dynamic: 20 } },
  poweredByHeader: false,
};

export default config;
