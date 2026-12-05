
import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // Disable Turbopack's filesystem cache to prevent EPERM rmdir errors on Windows.
  // The cache tries to remove .next/dev/build/chunks between restarts and can fail
  // when the directory is locked. Turbopack itself still runs (zero-config PostCSS
  // support via native worker pool, which avoids the webpack ERR_REQUIRE_ESM issue
  // with @tailwindcss/postcss v4's ESM-only dependencies).
  experimental: {
    turbopackFileSystemCacheForDev: false,
  },
};

export default nextConfig;
