/** @type {import('next').NextConfig} */
const nextConfig = {
  // Security headers applied to every response
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [
          // Prevent clickjacking
          { key: "X-Frame-Options", value: "DENY" },
          // Prevent MIME type sniffing
          { key: "X-Content-Type-Options", value: "nosniff" },
          // Block XSS in older browsers
          { key: "X-XSS-Protection", value: "1; mode=block" },
          // Don't leak referrer info to external sites
          { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
          // Content Security Policy — restrict what can load
          {
            key: "Content-Security-Policy",
            value: [
              "default-src 'self'",
              "script-src 'self' 'unsafe-eval' 'unsafe-inline'", // needed for Next.js
              "style-src 'self' 'unsafe-inline'",                 // needed for Tailwind
              "img-src 'self' data: blob:",
              "connect-src 'self'",                                // all external APIs are called server-side
              "font-src 'self'",
              "frame-ancestors 'none'",
            ].join("; "),
          },
          // Prevent sending to HTTP once on HTTPS
          { key: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains; preload" },
          // Disable browser features we don't use
          { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=(), payment=()" },
        ],
      },
    ];
  },
};

module.exports = nextConfig;
