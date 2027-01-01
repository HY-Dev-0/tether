import { spawn, spawnSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { transformPlatformPolicySource } from "../targets/standalone/aot-shims.js";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(SCRIPT_DIR, "..");
const REPO_ROOT = path.resolve(EXT_ROOT, "..");
const PAGE_SIZE = 4096;

export interface BenchArgs {
  dryCheck: boolean;
  heapMiB: number;
  sequentialCount: number;
  concurrentWaves: number;
  waveSize: number;
  maxMedianStallMs: number;
  maxP95StallMs: number;
}

export function parseBenchArgs(argv: readonly string[]): BenchArgs {
  let dryCheck = false;
  let heapMiB = 1536;
  let sequentialCount = 20;
  let concurrentWaves = 3;
  let waveSize = 20;
  let maxMedianStallMs = 25;
  let maxP95StallMs = 75;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--dry-check") {
      dryCheck = true;
    } else if (arg.startsWith("--heap-mib=")) {
      heapMiB = Number(arg.slice("--heap-mib=".length));
    } else if (arg === "--heap-mib" && argv[i + 1]) {
      heapMiB = Number(argv[i + 1]!);
      i += 1;
    } else if (arg.startsWith("--max-median-stall-ms=")) {
      maxMedianStallMs = Number(arg.slice("--max-median-stall-ms=".length));
    } else if (arg.startsWith("--max-p95-stall-ms=")) {
      maxP95StallMs = Number(arg.slice("--max-p95-stall-ms=".length));
    } else if (arg.startsWith("--waves=")) {
      concurrentWaves = Number(arg.slice("--waves=".length));
    } else if (arg.startsWith("--wave-size=")) {
      waveSize = Number(arg.slice("--wave-size=".length));
    } else if (arg.startsWith("--sequential=")) {
      sequentialCount = Number(arg.slice("--sequential=".length));
    } else {
      throw new Error(`Unknown bench-linux-large-heap-spawn option: ${arg}`);
    }
  }

  if (!Number.isFinite(heapMiB) || heapMiB < 1) {
    throw new Error(`Invalid --heap-mib value: ${String(heapMiB)}`);
  }
  return {
    dryCheck,
    heapMiB: Math.floor(heapMiB),
    sequentialCount,
    concurrentWaves,
    waveSize,
    maxMedianStallMs,
    maxP95StallMs,
  };
}

export async function evaluateAotPlatformPolicyCheck(): Promise<{
  aotPlatformPolicyDirectOnLinuxBun: boolean;
  resolvedAutoMode: string;
}> {
  const policyPath = path.join(
    REPO_ROOT,
    "packages",
    "server",
    "dist",
    "server",
    "process-launcher",
    "internal",
    "platform-policy.js",
  );
  const raw = await readFile(policyPath, "utf8");
  const transformed = transformPlatformPolicySource(raw, policyPath);
  const runnable = transformed.replace(/export\s+function\s+/gu, "function ");
  const sandbox = {
    process: {
      platform: "linux",
      versions: { bun: "1.5.0", uv: "1.51.0" },
    },
  };
  const fn = vm.runInNewContext(`${runnable}\nresolveProcessLauncherMode;`, sandbox) as (opts?: {
    mode?: string;
    platform?: string;
    uvVersion?: string;
  }) => string;
  const resolvedAutoMode = fn({ mode: "auto", platform: "linux", uvVersion: "1.51.0" });
  return {
    aotPlatformPolicyDirectOnLinuxBun: resolvedAutoMode === "direct",
    resolvedAutoMode,
  };
}

function percentile(values: readonly number[], p: number): number {
  const sorted = [...values].sort((a, b) => a - b);
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx]!.toFixed(3));
}

async function readLinuxRssMiB(): Promise<number | null> {
  try {
    const statm = (await readFile("/proc/self/statm", "utf8")).trim().split(/\s+/u);
    const residentPages = Number(statm[1] ?? "0");
    return Number(((residentPages * PAGE_SIZE) / (1024 * 1024)).toFixed(2));
  } catch {
    return null;
  }
}

function spawnTrueAsync(): Promise<number> {
  return new Promise((resolve, reject) => {
    const child = spawn("/bin/true", [], { stdio: "ignore", shell: false });
    child.once("error", reject);
    child.once("close", (code) => resolve(code ?? 1));
  });
}

async function faultHeapPages(heapMiB: number): Promise<Buffer[]> {
  const chunkMiB = 64;
  const buffers: Buffer[] = [];
  let remaining = heapMiB;
  while (remaining > 0) {
    const sizeMiB = Math.min(chunkMiB, remaining);
    const buf = Buffer.allocUnsafe(sizeMiB * 1024 * 1024);
    for (let offset = 0; offset < buf.length; offset += PAGE_SIZE) {
      buf[offset] = (offset >>> 12) & 0xff;
    }
    buffers.push(buf);
    remaining -= sizeMiB;
  }
  return buffers;
}

export async function runBench(args: BenchArgs): Promise<Record<string, unknown>> {
  const versions = process.versions as Record<string, string | undefined>;
  const isBun = Boolean(versions.bun);
  const policyCheck = await evaluateAotPlatformPolicyCheck();

  if (args.dryCheck) {
    return {
      mode: "dry-check",
      platform: process.platform,
      arch: process.arch,
      isBun,
      versions: {
        node: versions.node ?? null,
        bun: versions.bun ?? null,
        uv: versions.uv ?? null,
      },
      ...policyCheck,
      heapMiB: args.heapMiB,
    };
  }

  if (process.platform !== "linux") {
    throw new Error(
      `Full large-heap fork/posix_spawn benchmark requires Linux (current platform: ${process.platform}). Use --dry-check on non-Linux hosts.`,
    );
  }
  if (!policyCheck.aotPlatformPolicyDirectOnLinuxBun) {
    throw new Error("AOT platform policy check failed: Linux Bun auto mode did not return direct");
  }

  const retained = await faultHeapPages(args.heapMiB);
  const rssMiB = await readLinuxRssMiB();
  const seqStallsMs: number[] = [];
  for (let i = 0; i < args.sequentialCount; i += 1) {
    const t0 = performance.now();
    const res = spawnSync("/bin/true", [], { stdio: "ignore", shell: false });
    const elapsed = performance.now() - t0;
    if (res.status !== 0) {
      throw new Error(`/bin/true exited with ${String(res.status)}`);
    }
    seqStallsMs.push(elapsed);
  }

  const waveTimesMs: number[] = [];
  for (let w = 0; w < args.concurrentWaves; w += 1) {
    const t0 = performance.now();
    const codes = await Promise.all(Array.from({ length: args.waveSize }, () => spawnTrueAsync()));
    if (codes.some((code) => code !== 0)) {
      throw new Error(`Concurrent /bin/true wave ${w} returned non-zero exit code`);
    }
    waveTimesMs.push(performance.now() - t0);
  }

  // Keep allocated pages live until all spawn measurements complete.
  const checksum = retained.reduce((acc, buf) => acc ^ (buf[0] ?? 0), 0);
  const medianStallMs = percentile(seqStallsMs, 50);
  const p95StallMs = percentile(seqStallsMs, 95);
  const medianWaveMs = percentile(waveTimesMs, 50);

  if (medianStallMs > args.maxMedianStallMs || p95StallMs > args.maxP95StallMs) {
    throw new Error(
      `Linux large-heap spawn stall exceeded threshold: median=${medianStallMs}ms (max ${args.maxMedianStallMs}ms), p95=${p95StallMs}ms (max ${args.maxP95StallMs}ms)`,
    );
  }

  return {
    mode: "linux-full",
    platform: process.platform,
    arch: process.arch,
    isBun,
    versions: {
      node: versions.node ?? null,
      bun: versions.bun ?? null,
      uv: versions.uv ?? null,
    },
    ...policyCheck,
    heapMiB: args.heapMiB,
    rssMiB,
    checksum,
    medianStallMs,
    p95StallMs,
    medianWaveMs,
  };
}

async function main(): Promise<void> {
  const args = parseBenchArgs(process.argv.slice(2));
  const result = await runBench(args);
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
}

const isMain =
  typeof process.argv[1] === "string" &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  await main();
}
