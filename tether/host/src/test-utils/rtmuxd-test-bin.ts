import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_EXT_ROOT = path.resolve(MODULE_DIR, "..", "..", "..");

export function resolveNativeRtmuxdTestBin(extRoot: string = DEFAULT_EXT_ROOT): string {
  const debugBin = path.join(
    extRoot,
    "crates",
    "target",
    "debug",
    process.platform === "win32" ? "rtmuxd.exe" : "rtmuxd",
  );
  if (existsSync(debugBin)) {
    return debugBin;
  }
  if (process.platform === "linux" && process.arch === "x64") {
    const distLinuxBin = path.join(extRoot, "dist", "rtmuxd-x86_64-unknown-linux-musl");
    if (existsSync(distLinuxBin)) {
      return distLinuxBin;
    }
  }
  return debugBin;
}

export function shouldSkipHostRtmuxdE2eInPublicExport(extRoot: string = DEFAULT_EXT_ROOT): boolean {
  if (existsSync(path.join(extRoot, "crates"))) {
    return false;
  }
  return !existsSync(resolveNativeRtmuxdTestBin(extRoot));
}
