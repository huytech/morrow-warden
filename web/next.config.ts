import type { NextConfig } from "next";
import path from "node:path";

const config: NextConfig = {
  poweredByHeader: false,
  agentRules: false,
  output: "standalone",
  turbopack: { root: path.resolve(__dirname) },
};

export default config;
