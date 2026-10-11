/** @type {import('next').NextConfig} */
const nextConfig = {
  experimental: {
    proxyTimeout: 120000,
  },
  async rewrites() {
    return [
      {
        source: '/backend/:path*',
        destination: 'http://api:8000/:path*',
      },
    ];
  },
};

module.exports = nextConfig;
