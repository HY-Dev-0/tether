import { spawnSync } from "node:child_process";
import { chmod, copyFile, mkdir, readFile, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  dedupeMappings,
  parseProtoStatusDirs,
  type ProtoStatusDirs,
  resolveProtoToolDirs,
  shouldUseCargoOffline,
} from "./rust-build-utils.js";

export { parseProtoStatusDirs, type ProtoStatusDirs };

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(SCRIPT_DIR, "..");
const REPO_ROOT = path.resolve(EXT_ROOT, "..");
const CARGO_TOML = path.join(EXT_ROOT, "crates", "Cargo.toml");
const DIST_DIR = path.join(EXT_ROOT, "dist");
const ZIG_WRAP_DIR = path.join(DIST_DIR, ".zig-cc");
const TARGET_TRIPLE = "x86_64-unknown-linux-musl";
const OUT_BIN = path.join(DIST_DIR, `rtmuxd-${TARGET_TRIPLE}`);

function runChecked(command: string, args: readonly string[], env?: NodeJS.ProcessEnv): string {
  const result = spawnSync(command, args, {
    cwd: EXT_ROOT,
    env: env ?? process.env,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (result.status !== 0) {
    throw new Error(
      `Command failed (${result.status}): ${command} ${args.join(" ")}\n${result.stderr}\n${result.stdout}`,
    );
  }
  return result.stdout.trim();
}

export interface ToolchainPaths {
  cargoBin: string;
  rustBinDir?: string;
  rustLld: string;
  zigBin: string;
}

export interface ResolveToolchainDeps {
  platform?: NodeJS.Platform;
  getProtoStatus?: () => ProtoStatusDirs;
  runCommand?: (command: string, args: readonly string[]) => string;
  findOnPath?: (name: string) => string | undefined;
}

export interface ZigWrapperScripts {
  zigCcWrapper: string;
  zigCcContent: string;
  zigArWrapper: string;
  zigArContent: string;
  executableMode: number | null;
}

function findCommandOnPath(name: string, platform: NodeJS.Platform): string | undefined {
  const probe = platform === "win32" ? "where" : "which";
  const result = spawnSync(probe, [name], {
    cwd: EXT_ROOT,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "ignore"],
    shell: false,
  });
  if (result.error || result.status !== 0) return undefined;
  const firstLine = result.stdout.trim().split(/\r?\n/u)[0]?.trim();
  return firstLine || undefined;
}

export function resolveToolchainPaths(deps: ResolveToolchainDeps = {}): ToolchainPaths {
  const platform = deps.platform ?? process.platform;
  const p = platform === "win32" ? path.win32 : path.posix;
  const protoDirs = (deps.getProtoStatus ?? (() => resolveProtoToolDirs(EXT_ROOT)))();
  const runCmd = deps.runCommand ?? ((command, args) => runChecked(command, args));
  const findOnPath = deps.findOnPath ?? ((name) => findCommandOnPath(name, platform));

  const rustBinDir = protoDirs.rustDir ? p.join(protoDirs.rustDir, "bin") : undefined;
  const exeSuffix = platform === "win32" ? ".exe" : "";
  const cargoBin = rustBinDir ? p.join(rustBinDir, `cargo${exeSuffix}`) : "cargo";
  const rustcBin = rustBinDir ? p.join(rustBinDir, `rustc${exeSuffix}`) : "rustc";

  const sysroot = runCmd(rustcBin, ["--print", "sysroot"]).trim();
  if (!sysroot) {
    throw new Error(`Could not determine Rust sysroot via '${rustcBin} --print sysroot'`);
  }
  const verbose = runCmd(rustcBin, ["-vV"]);
  const hostTriple = /^host:\s*(\S+)/mu.exec(verbose)?.[1];
  if (!hostTriple) {
    throw new Error(`Could not determine Rust host triple via '${rustcBin} -vV'`);
  }
  const rustLld = p.join(sysroot, "lib", "rustlib", hostTriple, "bin", `rust-lld${exeSuffix}`);

  const zigBin = protoDirs.zigDir
    ? p.join(protoDirs.zigDir, `zig${exeSuffix}`)
    : (findOnPath(`zig${exeSuffix}`) ?? findOnPath("zig"));
  if (!zigBin) {
    throw new Error("Could not resolve 'zig' binary via `proto status` or PATH");
  }

  return { cargoBin, rustBinDir, rustLld, zigBin };
}

export function buildZigWrapperScripts(options: {
  wrapDir: string;
  execPath: string;
  zigCcShim: string;
  zigBin: string;
  platform?: NodeJS.Platform;
}): ZigWrapperScripts {
  const platform = options.platform ?? process.platform;
  if (platform === "win32") {
    return {
      zigCcWrapper: path.win32.join(options.wrapDir, "zig-cc-x86_64-musl.cmd"),
      zigCcContent: `@echo off\r\n"${options.execPath}" "${options.zigCcShim}" %*\r\n`,
      zigArWrapper: path.win32.join(options.wrapDir, "zig-ar.cmd"),
      zigArContent: `@echo off\r\n"${options.zigBin}" ar %*\r\n`,
      executableMode: null,
    };
  }
  return {
    zigCcWrapper: path.posix.join(options.wrapDir, "zig-cc-x86_64-musl.sh"),
    zigCcContent: `#!/usr/bin/env sh\nexec "${options.execPath}" "${options.zigCcShim}" "$@"\n`,
    zigArWrapper: path.posix.join(options.wrapDir, "zig-ar.sh"),
    zigArContent: `#!/usr/bin/env sh\nexec "${options.zigBin}" ar "$@"\n`,
    executableMode: 0o755,
  };
}

function countForbiddenMarker(bytes: Buffer): number {
  const needle = Buffer.from("paseo", "ascii");
  const lower = Buffer.allocUnsafe(bytes.length);
  for (let i = 0; i < bytes.length; i += 1) {
    const b = bytes[i]!;
    lower[i] = b >= 0x41 && b <= 0x5a ? b + 32 : b;
  }
  let count = 0;
  let idx = 0;
  while (idx <= lower.length - needle.length) {
    const found = lower.indexOf(needle, idx);
    if (found === -1) break;
    count += 1;
    idx = found + 1;
  }
  return count;
}

function buildPrefixMappings(
  rustBinDir: string | undefined,
  zigBin: string,
): {
  rustMappings: Array<{ from: string; to: string }>;
  cMappings: Array<{ from: string; to: string }>;
} {
  const homeDir = os.homedir();
  const cargoHome = process.env.CARGO_HOME?.trim() || path.join(homeDir, ".cargo");
  const rustupHome = process.env.RUSTUP_HOME?.trim() || path.join(homeDir, ".rustup");
  const protoHome = process.env.PROTO_HOME?.trim() || path.join(homeDir, ".proto");
  const protoTools = path.join(protoHome, "tools");
  const zigRoot = path.dirname(zigBin);

  const specificEntries: Array<[string, string]> = [
    [REPO_ROOT, "/ws"],
    [cargoHome, "/cargo"],
    [rustupHome, "/rustup"],
    [protoTools, "/proto/tools"],
    [protoHome, "/proto"],
    [zigRoot, "/zig"],
  ];
  if (rustBinDir) {
    specificEntries.push([path.resolve(rustBinDir, ".."), "/rust"]);
  }
  const homeEntries: Array<[string, string]> = [[homeDir, "/home"]];

  return {
    // rustc applies last matching --remap-path-prefix, so keep generic home first.
    rustMappings: dedupeMappings([...homeEntries, ...specificEntries]),
    // zig cc / clang prefix maps keep specific roots first before generic home fallback.
    cMappings: dedupeMappings([...specificEntries, ...homeEntries]),
  };
}

function formatCFlagPrefixMap(from: string, to: string): string {
  const flag = `-ffile-prefix-map=${from}=${to}`;
  return /\s/u.test(flag) ? `"${flag}"` : flag;
}

async function main(): Promise<void> {
  await mkdir(ZIG_WRAP_DIR, { recursive: true });
  const { cargoBin, rustBinDir, rustLld, zigBin } = resolveToolchainPaths();

  const zigCcShim = path.join(ZIG_WRAP_DIR, "zig-cc-shim.mjs");
  const wrappers = buildZigWrapperScripts({
    wrapDir: ZIG_WRAP_DIR,
    execPath: process.execPath,
    zigCcShim,
    zigBin,
  });
  const shimSource = [
    'import { spawnSync } from "node:child_process";',
    "const rawArgs = process.argv.slice(2);",
    "const filtered = [];",
    "for (let i = 0; i < rawArgs.length; i += 1) {",
    "  const arg = rawArgs[i];",
    '  if (arg.startsWith("--target=")) continue;',
    '  if (arg === "-target" || arg === "--target") { i += 1; continue; }',
    "  filtered.push(arg);",
    "}",
    'const res = spawnSync(process.env.RTMUX_ZIG_BIN, ["cc", "-target", "x86_64-linux-musl", ...filtered], {',
    '  stdio: "inherit",',
    "});",
    "process.exit(res.status ?? 1);",
    "",
  ].join("\n");
  await writeFile(zigCcShim, shimSource, "utf8");
  await writeFile(wrappers.zigCcWrapper, wrappers.zigCcContent, "utf8");
  await writeFile(wrappers.zigArWrapper, wrappers.zigArContent, "utf8");
  if (wrappers.executableMode !== null) {
    await chmod(wrappers.zigCcWrapper, wrappers.executableMode);
    await chmod(wrappers.zigArWrapper, wrappers.executableMode);
  }

  const portableCpu = process.env.RTMUX_PORTABLE_CPU === "1";
  const cpuProfileLabel = portableCpu ? "portable-cpu" : "x86-64-v3+aes+pclmulqdq";
  const { rustMappings, cMappings } = buildPrefixMappings(rustBinDir, zigBin);
  const rustFlags = [
    ...rustMappings.map(({ from, to }) => `--remap-path-prefix=${from}=${to}`),
    ...(portableCpu ? [] : ["-C", "target-cpu=x86-64-v3", "-C", "target-feature=+aes,+pclmulqdq"]),
  ];
  const encodedRustFlags = rustFlags.join("\x1f");
  const existingCFlags = process.env.CFLAGS_x86_64_unknown_linux_musl?.trim();
  const muslCFlags = [
    ...(existingCFlags ? [existingCFlags] : []),
    ...(portableCpu ? [] : ["-march=x86_64_v3", "-maes", "-mpclmul"]),
    ...cMappings.map(({ from, to }) => formatCFlagPrefixMap(from, to)),
  ].join(" ");

  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ...(rustBinDir ? { PATH: `${rustBinDir}${path.delimiter}${process.env.PATH ?? ""}` } : {}),
    RTMUX_ZIG_BIN: zigBin,
    CC_x86_64_unknown_linux_musl: wrappers.zigCcWrapper,
    AR_x86_64_unknown_linux_musl: wrappers.zigArWrapper,
    CFLAGS_x86_64_unknown_linux_musl: muslCFlags,
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER: rustLld,
    CARGO_ENCODED_RUSTFLAGS: encodedRustFlags,
  };
  delete env.RUSTFLAGS;

  const cargoArgs = [
    "build",
    ...(shouldUseCargoOffline(env) ? ["--offline"] : []),
    "--locked",
    "--manifest-path",
    CARGO_TOML,
    "-p",
    "rtmux-daemon",
    "--bin",
    "rtmuxd",
    "--release",
    "--target",
    TARGET_TRIPLE,
    ...(portableCpu ? ["--features", "rtmux-protocol/portable-cpu"] : []),
  ];

  console.log(`Building rtmuxd (${TARGET_TRIPLE}, ${cpuProfileLabel}) via rust + zig...`);
  const buildResult = spawnSync(cargoBin, cargoArgs, { cwd: EXT_ROOT, env, stdio: "inherit" });
  if (buildResult.status !== 0) {
    throw new Error(`cargo cross-build failed with exit ${String(buildResult.status)}`);
  }

  const builtPath = path.join(EXT_ROOT, "crates", "target", TARGET_TRIPLE, "release", "rtmuxd");
  await copyFile(builtPath, OUT_BIN);
  const binBytes = await readFile(OUT_BIN);

  const isElf64 =
    binBytes.length > 64 &&
    binBytes[0] === 0x7f &&
    binBytes[1] === 0x45 &&
    binBytes[2] === 0x4c &&
    binBytes[3] === 0x46 &&
    binBytes[4] === 2;
  if (!isElf64) {
    throw new Error(`Built artifact ${OUT_BIN} is not a valid ELF64 binary`);
  }

  const forbiddenCount = countForbiddenMarker(binBytes);
  if (forbiddenCount > 0) {
    throw new Error(
      `Stealth check failed: found ${forbiddenCount} forbidden string matches in ${OUT_BIN}`,
    );
  }

  console.log(
    `OK: ${OUT_BIN} (${(binBytes.length / 1024).toFixed(1)} KiB, ELF64, ${cpuProfileLabel}, 0 forbidden bytes)`,
  );
}

const isMain =
  (import.meta as ImportMeta & { main?: boolean }).main === true ||
  (typeof process.argv[1] === "string" &&
    path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url)));

if (isMain) {
  main().catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  });
}
