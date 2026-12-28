import type { NextConfig } from "next";

const connectOrigins = ["'self'", "http://127.0.0.1:*", "http://localhost:*"];
if (process.env.NEXT_PUBLIC_API_BASE_URL) {
  try {
    connectOrigins.push(new URL(process.env.NEXT_PUBLIC_API_BASE_URL).origin);
  } catch {
    // Ignore malformed build-time URL; fallback to same-origin + localhost.
  }
}

const securityHeaders = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Permissions-Policy", value: "geolocation=(), microphone=(), camera=()" },
  {
    key: "Content-Security-Policy",
    // Next.js App Router emits inline bootstrap scripts unless nonce middleware is configured at the proxy.
    value: `default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src ${connectOrigins.join(" ")}; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`,
  },
];

if (process.env.SAMPATI_ENABLE_HSTS === "1") {
  securityHeaders.push({
    key: "Strict-Transport-Security",
    value: "max-age=63072000; includeSubDomains",
  });
}

const nextConfig: NextConfig = {
  output: "standalone",
  reactStrictMode: true,
  poweredByHeader: false,
  devIndicators: {
    position: "bottom-right",
  },
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: securityHeaders,
      },
    ];
  },
};

export default nextConfig;
