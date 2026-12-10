import path from 'node:path';
import type { NextConfig } from 'next';

const nextConfig: NextConfig = {
  transpilePackages: ['@cuashield/dom-scanner', '@cuashield/sanitizer'],
  reactStrictMode: true,
  outputFileTracingRoot: path.join(import.meta.dirname, '../../'),
};

export default nextConfig;
