/** @type {import('next').NextConfig} */
const BACKEND_ORIGIN = process.env.NEXT_PUBLIC_BACKEND_URL || "http://localhost:8000";

const nextConfig = {
  async rewrites() {
    return [
      {
        source: "/v1/:path*",
        destination: `${BACKEND_ORIGIN}/v1/:path*`,
      },
      {
        source: "/api/:path*",
        destination: `${BACKEND_ORIGIN}/api/:path*`,
      },
      {
        source: "/health",
        destination: `${BACKEND_ORIGIN}/health`,
      },
    ];
  },
};

export default nextConfig;
