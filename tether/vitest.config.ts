import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

const EXT_ROOT = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  root: EXT_ROOT,
  test: {
    testTimeout: 30000,
    hookTimeout: 60000,
    globals: true,
    environment: "node",
    pool: "forks",
    include: ["host/src/**/*.test.ts"],
    exclude: ["**/node_modules/**", "**/dist/**", "**/crates/**"],
  },
});
