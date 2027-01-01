import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFile, mkdir, readFile, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync, gzipSync } from "node:zlib";
import {
  dedupeMappings,
  findBinaryLeakTokens,
  resolveProtoToolDirs,
  shouldUseCargoOffline,
} from "./rust-build-utils.js";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(SCRIPT_DIR, "..");
const REPO_ROOT = path.resolve(EXT_ROOT, "..");
const CARGO_TOML = path.join(EXT_ROOT, "crates", "Cargo.toml");
const DIST_DIR = path.join(EXT_ROOT, "dist");
const NATIVE_DIST_DIR = path.join(DIST_DIR, "native");
const CORE_DIST_DIR = path.join(DIST_DIR, "core");
const RTMUXD_LINUX_BIN = path.join(DIST_DIR, "rtmuxd-x86_64-unknown-linux-musl");

interface CliOptions {
  dryRun: boolean;
  nativeOnly: boolean;
  skipRtmuxd: boolean;
  portableCpu: boolean;
  version: string;
  targets: string[];
}

interface TargetSpec {
  triple: string;
  platform: string;
  arch: string;
  cdylibName: string;
  nodeFileName: string;
  isWindowsMsvc: boolean;
  isLinux: boolean;
}

interface TarEntry {
  tarPath: string;
  mode: number;
  data: Buffer;
}

interface CoreManifestArtifact {
  tarPath: string;
  kind: "native-addon" | "remote-daemon";
  target?: string;
  sizeBytes: number;
  sha256: string;
  mode: string;
}

interface CoreManifest {
  name: string;
  version: string;
  profile: string;
  cpuProfile: string;
  reproducible: boolean;
  artifacts: CoreManifestArtifact[];
}

function defaultHostTriple(): string {
  if (process.platform === "win32" && process.arch === "x64") return "x86_64-pc-windows-msvc";
  if (process.platform === "win32" && process.arch === "arm64") return "aarch64-pc-windows-msvc";
  if (process.platform === "darwin" && process.arch === "arm64") return "aarch64-apple-darwin";
  if (process.platform === "linux" && process.arch === "arm64") return "aarch64-unknown-linux-gnu";
  if (process.platform === "linux" && process.arch === "x64") return "x86_64-unknown-linux-gnu";
  throw new Error(`Unsupported host platform/arch: ${process.platform}-${process.arch}`);
}

export function resolveTargetSpec(triple: string): TargetSpec {
  const map: Record<string, Omit<TargetSpec, "triple">> = {
    "x86_64-pc-windows-msvc": {
      platform: "win32",
      arch: "x64",
      cdylibName: "tether_host_core.dll",
      nodeFileName: "tether-host-core.win32-x64.node",
      isWindowsMsvc: true,
      isLinux: false,
    },
    "aarch64-pc-windows-msvc": {
      platform: "win32",
      arch: "arm64",
      cdylibName: "tether_host_core.dll",
      nodeFileName: "tether-host-core.win32-arm64.node",
      isWindowsMsvc: true,
      isLinux: false,
    },
    "x86_64-unknown-linux-gnu": {
      platform: "linux",
      arch: "x64",
      cdylibName: "libtether_host_core.so",
      nodeFileName: "tether-host-core.linux-x64.node",
      isWindowsMsvc: false,
      isLinux: true,
    },
    "aarch64-unknown-linux-gnu": {
      platform: "linux",
      arch: "arm64",
      cdylibName: "libtether_host_core.so",
      nodeFileName: "tether-host-core.linux-arm64.node",
      isWindowsMsvc: false,
      isLinux: true,
    },
    "aarch64-apple-darwin": {
      platform: "darwin",
      arch: "arm64",
      cdylibName: "libtether_host_core.dylib",
      nodeFileName: "tether-host-core.darwin-arm64.node",
      isWindowsMsvc: false,
      isLinux: false,
    },
  };
  const spec = map[triple];
  if (!spec) {
    throw new Error(`Unsupported tether-host-core target triple: ${triple}`);
  }
  return { triple, ...spec };
}

async function readExtVersion(): Promise<string> {
  const raw = JSON.parse(await readFile(path.join(EXT_ROOT, "package.json"), "utf8")) as {
    version?: string;
  };
  return raw.version?.trim() || "0.1.0";
}

const VERSION_RE = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$/u;

function readOptionValue(
  argv: readonly string[],
  index: number,
  flag: string,
): { value: string; nextIndex: number } | null {
  const arg = argv[index]!;
  const prefix = `${flag}=`;
  if (arg === flag) {
    const raw = argv[index + 1]?.trim();
    if (!raw) throw new Error(`Missing value for ${flag}`);
    return { value: raw, nextIndex: index + 1 };
  }
  if (arg.startsWith(prefix)) {
    const raw = arg.slice(prefix.length).trim();
    if (!raw) throw new Error(`Missing value for ${flag}`);
    return { value: raw, nextIndex: index };
  }
  return null;
}

function parseTargetList(raw: string): string[] {
  const list = raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  if (list.length === 0) throw new Error("Missing value for --targets");
  return list;
}

export function parseCliArgs(
  argv: readonly string[],
  defaultVersion = "0.1.0",
  env: NodeJS.ProcessEnv = process.env,
): CliOptions {
  let dryRun = false;
  let nativeOnly = false;
  let skipRtmuxd = false;
  let portableCpu = env.RTMUX_PORTABLE_CPU === "1";
  let version = defaultVersion;
  const targets: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--dry-run") {
      dryRun = true;
      continue;
    }
    if (arg === "--native-only") {
      nativeOnly = true;
      continue;
    }
    if (arg === "--skip-rtmuxd") {
      skipRtmuxd = true;
      continue;
    }
    if (arg === "--portable-cpu") {
      portableCpu = true;
      continue;
    }
    const verOpt = readOptionValue(argv, i, "--version");
    if (verOpt) {
      version = verOpt.value;
      i = verOpt.nextIndex;
      continue;
    }
    const targetOpt = readOptionValue(argv, i, "--target");
    if (targetOpt) {
      targets.push(targetOpt.value);
      i = targetOpt.nextIndex;
      continue;
    }
    const targetsOpt = readOptionValue(argv, i, "--targets");
    if (targetsOpt) {
      targets.push(...parseTargetList(targetsOpt.value));
      i = targetsOpt.nextIndex;
      continue;
    }
    throw new Error(`Unknown build-tether-core option: ${arg}`);
  }

  if (!VERSION_RE.test(version)) {
    throw new Error(`Invalid build-tether-core version: ${version}`);
  }
  const finalTargets = targets.length > 0 ? [...new Set(targets)] : [defaultHostTriple()];
  return { dryRun, nativeOnly, skipRtmuxd, portableCpu, version, targets: finalTargets };
}

function buildPrefixMappings(
  rustRoot?: string,
  zigRoot?: string,
): {
  rustMappings: Array<{ from: string; to: string }>;
  cMappings: Array<{ from: string; to: string }>;
} {
  const homeDir = os.homedir();
  const cargoHome = process.env.CARGO_HOME?.trim() || path.join(homeDir, ".cargo");
  const rustupHome = process.env.RUSTUP_HOME?.trim() || path.join(homeDir, ".rustup");
  const protoHome = process.env.PROTO_HOME?.trim() || path.join(homeDir, ".proto");
  const protoTools = path.join(protoHome, "tools");
  const specificEntries: Array<[string, string]> = [
    [REPO_ROOT, "/ws"],
    [cargoHome, "/cargo"],
    [rustupHome, "/rustup"],
    [protoTools, "/proto/tools"],
    [protoHome, "/proto"],
  ];
  if (rustRoot) specificEntries.push([rustRoot, "/rust"]);
  if (zigRoot) specificEntries.push([zigRoot, "/zig"]);
  const homeEntries: Array<[string, string]> = [[homeDir, "/home"]];
  return {
    rustMappings: dedupeMappings([...homeEntries, ...specificEntries]),
    cMappings: dedupeMappings([...specificEntries, ...homeEntries]),
  };
}

function quoteIfWhitespace(flag: string): string {
  return /\s/u.test(flag) ? `"${flag}"` : flag;
}

export function buildTargetRustFlags(
  spec: Pick<TargetSpec, "triple" | "isWindowsMsvc" | "nodeFileName">,
  rustMappings: ReadonlyArray<{ from: string; to: string }>,
  portableCpu: boolean,
): string[] {
  const flags = rustMappings.map(({ from, to }) => `--remap-path-prefix=${from}=${to}`);
  if (!portableCpu) {
    if (spec.triple.startsWith("x86_64-")) {
      flags.push("-C", "target-cpu=x86-64-v3", "-C", "target-feature=+aes,+pclmulqdq");
    } else if (spec.triple.startsWith("aarch64-")) {
      flags.push("-C", "target-feature=+aes");
    }
  }
  if (spec.isWindowsMsvc) {
    flags.push("-C", "link-arg=/DEBUG:NONE", "-C", "link-arg=/BREPRO");
  }
  if (spec.triple.endsWith("-apple-darwin")) {
    flags.push(
      "-C",
      `link-arg=-Wl,-install_name,@rpath/${spec.nodeFileName}`,
      "-C",
      "link-arg=-Wl,-S",
    );
  }
  return flags;
}

export function buildTargetCFlags(
  spec: Pick<TargetSpec, "triple" | "isWindowsMsvc">,
  cMappings: ReadonlyArray<{ from: string; to: string }>,
  portableCpu: boolean,
  hostPlatform: NodeJS.Platform = process.platform,
  usesZigCc = false,
): string {
  if (spec.isWindowsMsvc && hostPlatform === "win32") {
    const parts = ["/Brepro", "/DNDEBUG"];
    for (const { from } of cMappings) {
      parts.push(quoteIfWhitespace(`/d1trimfile:${from}`));
    }
    return parts.join(" ");
  }
  if (spec.isWindowsMsvc) {
    const parts = ["/Brepro", "/DNDEBUG"];
    for (const { from, to } of cMappings) {
      parts.push(quoteIfWhitespace(`/clang:-ffile-prefix-map=${from}=${to}`));
    }
    return parts.join(" ");
  }
  const parts: string[] = [];
  if (!portableCpu && spec.triple.startsWith("x86_64-")) {
    parts.push(usesZigCc ? "-march=x86_64_v3" : "-march=x86-64-v3", "-maes", "-mpclmul");
  }
  for (const { from, to } of cMappings) {
    parts.push(quoteIfWhitespace(`-ffile-prefix-map=${from}=${to}`));
  }
  return parts.join(" ");
}

export function selectCargoSubcommand(
  spec: Pick<TargetSpec, "triple" | "isWindowsMsvc" | "isLinux">,
  hostTriple: string,
  hostPlatform: NodeJS.Platform = process.platform,
): string[] {
  if (spec.triple === hostTriple) return ["build"];
  if (hostPlatform === "linux" && spec.isWindowsMsvc) return ["xwin", "build"];
  if (hostPlatform === "linux" && spec.isLinux) return ["zigbuild"];
  if (hostPlatform !== "darwin" && spec.triple.endsWith("-apple-darwin")) return ["zigbuild"];
  return ["build"];
}

function validateBinaryMagic(bytes: Buffer, spec: TargetSpec, filePath: string): void {
  if (bytes.length < 64) {
    throw new Error(`Built artifact ${filePath} is unexpectedly small (${bytes.length} bytes)`);
  }
  if (spec.isWindowsMsvc) {
    if (bytes[0] !== 0x4d || bytes[1] !== 0x5a) {
      throw new Error(`Built artifact ${filePath} is not a valid Windows PE DLL (missing MZ)`);
    }
    return;
  }
  if (spec.isLinux) {
    const isElf = bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46;
    if (!isElf) throw new Error(`Built artifact ${filePath} is not a valid ELF shared library`);
    return;
  }
  const magic = bytes.readUInt32BE(0);
  const validMachO = new Set([0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe, 0xcafebabe]);
  if (!validMachO.has(magic)) {
    throw new Error(`Built artifact ${filePath} is not a valid Mach-O dylib`);
  }
}

function scanBinaryForLeaks(bytes: Buffer, label: string): void {
  const hits = findBinaryLeakTokens(bytes, { repoRoot: REPO_ROOT });
  if (hits.length > 0) {
    throw new Error(`Stealth check failed for ${label}: leaked tokens [${hits.join(", ")}]`);
  }
}

export function writeOctalField(
  header: Buffer,
  offset: number,
  width: number,
  value: number,
): void {
  if (!Number.isInteger(width) || width < 2 || !Number.isInteger(value) || value < 0) {
    throw new Error(`Invalid USTAR octal field value (${value}) for width ${width}`);
  }
  const oct = value.toString(8);
  if (oct.length >= width) {
    throw new Error(`USTAR octal field overflow (${value} does not fit width ${width})`);
  }
  header.write(`${oct.padStart(width - 1, "0")}\0`, offset, width, "ascii");
}

export function splitTarPath(tarPath: string): { name: string; prefix: string } {
  if (Buffer.byteLength(tarPath, "utf8") <= 100) return { name: tarPath, prefix: "" };
  let searchFrom = tarPath.length - 1;
  while (searchFrom > 0) {
    const slash = tarPath.lastIndexOf("/", searchFrom);
    if (slash <= 0) break;
    const prefix = tarPath.slice(0, slash);
    const name = tarPath.slice(slash + 1);
    if (
      prefix.length > 0 &&
      name.length > 0 &&
      Buffer.byteLength(prefix, "utf8") <= 155 &&
      Buffer.byteLength(name, "utf8") <= 100
    ) {
      return { name, prefix };
    }
    searchFrom = slash - 1;
  }
  throw new Error(`Tar entry path exceeds USTAR limits: ${tarPath}`);
}

function buildUstarArchive(rawEntries: readonly TarEntry[]): Buffer {
  const sorted = [...rawEntries].sort((a, b) =>
    Buffer.compare(Buffer.from(a.tarPath, "utf8"), Buffer.from(b.tarPath, "utf8")),
  );
  const blocks: Buffer[] = [];
  for (const entry of sorted) {
    const header = Buffer.alloc(512, 0);
    const { name, prefix } = splitTarPath(entry.tarPath);
    header.write(name, 0, 100, "utf8");
    writeOctalField(header, 100, 8, entry.mode);
    writeOctalField(header, 108, 8, 0); // uid = 0
    writeOctalField(header, 116, 8, 0); // gid = 0
    writeOctalField(header, 124, 12, entry.data.length);
    writeOctalField(header, 136, 12, 0); // mtime = 0
    header.fill(0x20, 148, 156); // checksum placeholder
    header[156] = 0x30; // regular file '0'
    header.write("ustar\0", 257, 6, "ascii");
    header.write("00", 263, 2, "ascii");
    if (prefix) header.write(prefix, 345, 155, "utf8");

    let sum = 0;
    for (let i = 0; i < 512; i += 1) sum += header[i]!;
    const sumOct = sum.toString(8).padStart(6, "0");
    header.write(`${sumOct}\0 `, 148, 8, "ascii");

    blocks.push(header);
    if (entry.data.length > 0) {
      blocks.push(entry.data);
      const rem = entry.data.length % 512;
      if (rem !== 0) blocks.push(Buffer.alloc(512 - rem, 0));
    }
  }
  blocks.push(Buffer.alloc(1024, 0));
  return Buffer.concat(blocks);
}

function sha256Hex(buf: Buffer): string {
  return createHash("sha256").update(buf).digest("hex");
}

function gzipDeterministic(tarBuf: Buffer): Buffer {
  const gz = Buffer.from(gzipSync(tarBuf, { level: 9 }));
  // RFC 1952: zero MTIME (bytes 4..7) and pin OS=Unix (byte 9 = 3) for deterministic SHA-256.
  gz.writeUInt32LE(0, 4);
  gz[9] = 3;
  return gz;
}

async function buildNativeTarget(
  spec: TargetSpec,
  hostTriple: string,
  options: CliOptions,
  toolDirs: { rustDir?: string; zigDir?: string },
): Promise<Buffer> {
  const rustBinDir = toolDirs.rustDir ? path.join(toolDirs.rustDir, "bin") : undefined;
  const cargoExe = rustBinDir
    ? path.join(rustBinDir, process.platform === "win32" ? "cargo.exe" : "cargo")
    : "cargo";
  const { rustMappings, cMappings } = buildPrefixMappings(toolDirs.rustDir, toolDirs.zigDir);
  const rustFlags = buildTargetRustFlags(spec, rustMappings, options.portableCpu);
  const targetEnvKey = `CFLAGS_${spec.triple.replaceAll("-", "_")}`;
  const subcmd = selectCargoSubcommand(spec, hostTriple);
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ...(rustBinDir ? { PATH: `${rustBinDir}${path.delimiter}${process.env.PATH ?? ""}` } : {}),
    CARGO_ENCODED_RUSTFLAGS: rustFlags.join("\x1f"),
    [targetEnvKey]: buildTargetCFlags(
      spec,
      cMappings,
      options.portableCpu,
      process.platform,
      subcmd[0] === "zigbuild",
    ),
  };
  delete env.RUSTFLAGS;

  const args = [
    ...subcmd,
    ...(shouldUseCargoOffline(env) ? ["--offline"] : []),
    "--locked",
    "--manifest-path",
    CARGO_TOML,
    "-p",
    "tether-host-core",
    "--lib",
    "--release",
    "--target",
    spec.triple,
    ...(options.portableCpu ? ["--features", "portable-cpu"] : []),
  ];

  console.log(`Building tether-host-core (${spec.triple}) -> ${spec.nodeFileName}...`);
  const result = spawnSync(cargoExe, args, { cwd: EXT_ROOT, env, stdio: "inherit" });
  if (result.status !== 0) {
    throw new Error(`cargo build failed for ${spec.triple} with exit ${String(result.status)}`);
  }

  const builtPath = path.join(
    EXT_ROOT,
    "crates",
    "target",
    spec.triple,
    "release",
    spec.cdylibName,
  );
  const outPath = path.join(NATIVE_DIST_DIR, spec.nodeFileName);
  await mkdir(NATIVE_DIST_DIR, { recursive: true });
  await copyFile(builtPath, outPath);
  const bytes = await readFile(outPath);
  validateBinaryMagic(bytes, spec, outPath);
  scanBinaryForLeaks(bytes, outPath);
  console.log(`OK: ${outPath} (${(bytes.length / 1024).toFixed(1)} KiB, 0 leaked tokens)`);
  return bytes;
}

async function ensureRtmuxdBinary(portableCpu: boolean): Promise<Buffer> {
  console.log(
    portableCpu
      ? "Building portable-cpu rtmuxd Linux musl binary via build-rtmuxd-linux.ts..."
      : "Building hw-aes-avx2 rtmuxd Linux musl binary via build-rtmuxd-linux.ts...",
  );
  const childEnv: NodeJS.ProcessEnv = { ...process.env };
  if (portableCpu) {
    childEnv.RTMUX_PORTABLE_CPU = "1";
  } else {
    delete childEnv.RTMUX_PORTABLE_CPU;
  }
  const res = spawnSync(process.execPath, [path.join(SCRIPT_DIR, "build-rtmuxd-linux.ts")], {
    cwd: EXT_ROOT,
    env: childEnv,
    stdio: "inherit",
  });
  if (res.status !== 0) {
    throw new Error(`build-rtmuxd-linux.ts failed with exit ${String(res.status)}`);
  }
  const bytes = await readFile(RTMUXD_LINUX_BIN);
  scanBinaryForLeaks(bytes, RTMUXD_LINUX_BIN);
  return bytes;
}

async function main(): Promise<void> {
  const defaultVersion = await readExtVersion();
  const options = parseCliArgs(process.argv.slice(2), defaultVersion);
  const hostTriple = defaultHostTriple();
  const specs = options.targets.map(resolveTargetSpec);
  const cpuProfile = options.portableCpu ? "portable-cpu" : "hw-aes-avx2";
  const tarballName = `tether-core-${options.version}.tar.gz`;
  const shaName = `tether-core-${options.version}.sha256`;
  const manifestName = `tether-core-${options.version}.manifest.json`;

  if (options.dryRun) {
    console.log(
      JSON.stringify(
        {
          dryRun: true,
          version: options.version,
          hostTriple,
          nativeOnly: options.nativeOnly,
          skipRtmuxd: options.skipRtmuxd,
          cpuProfile,
          targets: specs.map((s) => ({ triple: s.triple, nodeFileName: s.nodeFileName })),
          includeRtmuxd: !options.nativeOnly && !options.skipRtmuxd,
          outputs: options.nativeOnly
            ? specs.map((s) => `dist/native/${s.nodeFileName}`)
            : [
                ...specs.map((s) => `dist/native/${s.nodeFileName}`),
                `dist/core/${tarballName}`,
                `dist/core/${shaName}`,
                `dist/core/${manifestName}`,
              ],
        },
        null,
        2,
      ),
    );
    return;
  }

  const toolDirs = resolveProtoToolDirs(EXT_ROOT);
  const tarEntries: TarEntry[] = [];
  const artifacts: CoreManifestArtifact[] = [];

  for (const spec of specs) {
    const bytes = await buildNativeTarget(spec, hostTriple, options, toolDirs);
    const tarPath = `native/${spec.nodeFileName}`;
    tarEntries.push({ tarPath, mode: 0o755, data: bytes });
    artifacts.push({
      tarPath,
      kind: "native-addon",
      target: spec.triple,
      sizeBytes: bytes.length,
      sha256: sha256Hex(bytes),
      mode: "0755",
    });
  }

  if (options.nativeOnly) {
    return;
  }

  if (!options.skipRtmuxd) {
    const rtmuxdBytes = await ensureRtmuxdBinary(options.portableCpu);
    const tarPath = "rtmuxd/rtmuxd-x86_64-unknown-linux-musl";
    tarEntries.push({ tarPath, mode: 0o755, data: rtmuxdBytes });
    artifacts.push({
      tarPath,
      kind: "remote-daemon",
      target: "x86_64-unknown-linux-musl",
      sizeBytes: rtmuxdBytes.length,
      sha256: sha256Hex(rtmuxdBytes),
      mode: "0755",
    });
  }

  artifacts.sort((a, b) => Buffer.compare(Buffer.from(a.tarPath), Buffer.from(b.tarPath)));
  const manifest: CoreManifest = {
    name: "tether-core",
    version: options.version,
    profile: "release",
    cpuProfile,
    reproducible: true,
    artifacts,
  };
  const manifestBuf = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`, "utf8");
  tarEntries.push({ tarPath: "manifest.json", mode: 0o644, data: manifestBuf });

  const tarBuf = buildUstarArchive(tarEntries);
  const gzBuf = gzipDeterministic(tarBuf);
  const verifiedTar = gunzipSync(gzBuf);
  if (verifiedTar.subarray(257, 263).toString("ascii") !== "ustar\0") {
    throw new Error("Reproducible tar.gz self-verification failed: missing USTAR magic");
  }

  await mkdir(CORE_DIST_DIR, { recursive: true });
  const tarballPath = path.join(CORE_DIST_DIR, tarballName);
  const shaPath = path.join(CORE_DIST_DIR, shaName);
  const manifestPath = path.join(CORE_DIST_DIR, manifestName);
  const digest = sha256Hex(gzBuf);

  await writeFile(tarballPath, gzBuf);
  await writeFile(shaPath, `${digest}  ${tarballName}\n`, "utf8");
  await writeFile(manifestPath, manifestBuf);
  console.log(`OK: ${tarballPath} (${(gzBuf.length / 1024).toFixed(1)} KiB, sha256=${digest})`);
}

const isMainModule =
  (import.meta as ImportMeta & { main?: boolean }).main === true ||
  (process.argv[1] !== undefined &&
    path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url)));

if (isMainModule) {
  main().catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  });
}
