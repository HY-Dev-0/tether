import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  chmodSync,
  existsSync,
  linkSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { gunzipSync, gzipSync } from "node:zlib";

export const TETHER_APP_NAME = "Tether";
export const TETHER_PROD_LISTEN = "127.0.0.1:6777";
export const TETHER_DEV_LISTEN = "127.0.0.1:6778";
export const RUNTIME_MARKER_FILE = "tether-standalone-runtime.json";
export const RTMUXD_BINARY_NAME = "rtmuxd-x86_64-unknown-linux-musl";

const ARCHIVE_MAGIC = Buffer.from("TSB1", "ascii");
const SCRIPT_EXTENSION_RE = /\.(?:[cm]?js|[cm]?ts)$/iu;
const MODULE_SYNTAX_RE = /(?:^|\n)\s*(?:import\s|export\s)/u;
const FORBIDDEN_URL_PUNCTUATION = new Set(['"', "'", "`", "\\", ";", "<", ">", "{", "}", "|", "^"]);

function hasForbiddenUrlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f || FORBIDDEN_URL_PUNCTUATION.has(value[i]!)) {
      return true;
    }
  }
  return false;
}

const NODE_VALUE_FLAGS = new Set([
  "--import",
  "-r",
  "--require",
  "--loader",
  "--conditions",
  "-C",
  "--env-file",
  "--report-directory",
]);

const NODE_BOOLEAN_FLAGS = new Set([
  "--experimental-strip-types",
  "--no-warnings",
  "--enable-source-maps",
  "--preserve-symlinks",
  "--report-on-fatalerror",
  "--inspect",
  "--inspect-brk",
]);

const NODE_PREFIX_FLAGS = [
  "--disable-warning=",
  "--inspect=",
  "--inspect-brk=",
  "--max-old-space-size=",
  "--heapsnapshot-near-heap-limit=",
  "--report-directory=",
  "--input-type=",
  "--import=",
  "--require=",
  "--loader=",
  "--conditions=",
] as const;

export interface RuntimeArchiveEntry {
  path: string;
  data: Uint8Array;
  mode?: number;
}

export interface StandaloneRuntimePaths {
  runtimeDir: string;
  webUiDir: string;
  hostEntry: string;
  pluginDir: string;
  rtmuxdPath: string;
  cliEntry: string;
  supervisorEntry: string;
  daemonControlEntry: string;
  tetherPluginDir: string;
  builtinPluginsDir: string;
  terminalWorkerAssetsDir: string;
  aotRtmuxdPath: string;
}

export interface ExtractStandaloneRuntimeOptions {
  homeDir: string;
  version: string;
  payloadHash: string;
  files?: readonly RuntimeArchiveEntry[];
  loadFiles?: () => Promise<readonly RuntimeArchiveEntry[]>;
}

export interface ExtractStandaloneRuntimeResult {
  runtimeDir: string;
  extracted: boolean;
  prunedDirs: string[];
  paths: StandaloneRuntimePaths;
}

export interface PrepareStandaloneEnvironmentOptions {
  env: Record<string, string | undefined>;
  homedir?: string;
  runtimePaths: StandaloneRuntimePaths;
  aotMode?: boolean;
}

export interface PrepareStandaloneEnvironmentResult {
  appName: string;
  homeDir: string;
  configPath: string;
  seeded: boolean;
  defaultListen: string;
  isDev: boolean;
  disableBuiltinBrowserTools: boolean;
  envPatch: Record<string, string>;
}

export interface ChildDispatchDependencies {
  cwd?: string;
  env?: Record<string, string | undefined>;
  loadScript?: (scriptPath: string) => Promise<unknown>;
  evalCode?: (code: string, options: { isModule: boolean; restArgs: string[] }) => Promise<void>;
}

export type ChildDispatchResult =
  | { handled: false }
  | { handled: true; mode: "eval" }
  | { handled: true; mode: "script"; scriptPath: string; scriptArgs: string[] };

export interface AppWindowCommand {
  command: string;
  args: string[];
  shell: false;
}

export interface ResolveAppWindowCommandOptions {
  platform?: NodeJS.Platform;
  which?: (cmd: string) => string | null;
  exists?: (candidatePath: string) => boolean;
  env?: Record<string, string | undefined>;
}

interface ParsedNodeArgs {
  inputType: string | null;
  evalCode: string | null;
  rest: string[];
}

function readTrimmedEnv(env: Record<string, string | undefined>, key: string): string | null {
  const value = env[key];
  return typeof value === "string" && value.trim() ? value.trim() : null;
}

function normalizeArchiveEntryPath(rawPath: string): string {
  const posix = rawPath.replaceAll("\\", "/");
  if (!posix || posix.startsWith("/") || /^[A-Za-z]:/u.test(posix)) {
    throw new Error(`Invalid archive entry path (must be relative): ${rawPath}`);
  }
  const normalized = path.posix.normalize(posix);
  if (
    normalized === "." ||
    normalized === ".." ||
    normalized.startsWith("../") ||
    normalized.includes("/../")
  ) {
    throw new Error(`Archive entry escapes runtime root: ${rawPath}`);
  }
  return normalized;
}

export function packRuntimeArchive(entries: readonly RuntimeArchiveEntry[]): Buffer {
  const normalized = entries
    .map((entry) => ({
      path: normalizeArchiveEntryPath(entry.path),
      mode: entry.mode ?? 0o644,
      data: Buffer.from(entry.data),
    }))
    .sort((a, b) => a.path.localeCompare(b.path));

  const chunks: Buffer[] = [];
  const header = Buffer.alloc(8);
  ARCHIVE_MAGIC.copy(header, 0);
  header.writeUInt32BE(normalized.length, 4);
  chunks.push(header);

  for (const entry of normalized) {
    const pathBuf = Buffer.from(entry.path, "utf8");
    const meta = Buffer.alloc(12);
    meta.writeUInt32BE(pathBuf.length, 0);
    meta.writeUInt32BE(entry.mode & 0o777, 4);
    meta.writeUInt32BE(entry.data.length, 8);
    chunks.push(meta, pathBuf, entry.data);
  }

  return gzipSync(Buffer.concat(chunks), { level: 6 });
}

export function unpackRuntimeArchive(gzipped: Uint8Array): RuntimeArchiveEntry[] {
  const raw = gunzipSync(gzipped);
  if (raw.length < 8 || !raw.subarray(0, 4).equals(ARCHIVE_MAGIC)) {
    throw new Error("Invalid standalone runtime archive header");
  }
  const count = raw.readUInt32BE(4);
  const entries: RuntimeArchiveEntry[] = [];
  let offset = 8;

  for (let i = 0; i < count; i += 1) {
    if (offset + 12 > raw.length) {
      throw new Error("Truncated standalone runtime archive entry header");
    }
    const pathLen = raw.readUInt32BE(offset);
    const mode = raw.readUInt32BE(offset + 4);
    const dataLen = raw.readUInt32BE(offset + 8);
    offset += 12;

    if (offset + pathLen + dataLen > raw.length) {
      throw new Error("Truncated standalone runtime archive entry body");
    }
    const entryPath = normalizeArchiveEntryPath(
      raw.subarray(offset, offset + pathLen).toString("utf8"),
    );
    offset += pathLen;
    const data = new Uint8Array(raw.subarray(offset, offset + dataLen));
    offset += dataLen;
    entries.push({ path: entryPath, mode, data });
  }

  return entries;
}

function isNodePrefixFlag(arg: string): boolean {
  return NODE_PREFIX_FLAGS.some((prefix) => arg.startsWith(prefix));
}

function parseLeadingNodeArgs(args: readonly string[]): ParsedNodeArgs {
  let inputType: string | null = null;
  let index = 0;

  while (index < args.length) {
    const current = args[index]!;
    if (current === "--") {
      index += 1;
      break;
    }
    if (current === "-e" || current === "--eval") {
      const code = args[index + 1];
      if (code === undefined) {
        break;
      }
      return { inputType, evalCode: code, rest: args.slice(index + 2) };
    }
    if (current.startsWith("--eval=")) {
      return {
        inputType,
        evalCode: current.slice("--eval=".length),
        rest: args.slice(index + 1),
      };
    }
    if (current === "--input-type") {
      const value = args[index + 1];
      if (value === undefined) {
        break;
      }
      inputType = value;
      index += 2;
      continue;
    }
    if (current.startsWith("--input-type=")) {
      inputType = current.slice("--input-type=".length);
      index += 1;
      continue;
    }
    if (NODE_VALUE_FLAGS.has(current)) {
      index += 2;
      continue;
    }
    if (NODE_BOOLEAN_FLAGS.has(current) || isNodePrefixFlag(current)) {
      index += 1;
      continue;
    }
    break;
  }

  return { inputType, evalCode: null, rest: args.slice(index) };
}

async function defaultEvalCode(
  code: string,
  options: { isModule: boolean; restArgs: string[] },
): Promise<void> {
  process.argv = [process.execPath, ...options.restArgs];
  if (options.isModule) {
    const url = `data:text/javascript;base64,${Buffer.from(code, "utf8").toString("base64")}`;
    await import(url);
    return;
  }
  const cwd = process.cwd();
  const localRequire = createRequire(path.join(cwd, "index.cjs"));
  const runner = new Function("require", "__filename", "__dirname", code) as (
    req: NodeRequire,
    filename: string,
    dirname: string,
  ) => unknown;
  const result = runner(localRequire, "[eval]", cwd);
  if (result && typeof (result as PromiseLike<unknown>).then === "function") {
    await result;
  }
}

async function defaultLoadScript(scriptPath: string): Promise<unknown> {
  return import(pathToFileURL(scriptPath).href);
}

function hasValidRuntimeMarkerAt(dir: string, resolvedScript: string): boolean {
  const markerPath = path.join(dir, RUNTIME_MARKER_FILE);
  if (!existsSync(markerPath)) {
    return false;
  }
  try {
    const parsed = JSON.parse(readFileSync(markerPath, "utf8")) as {
      version?: unknown;
      payloadHash?: unknown;
    };
    if (typeof parsed.version !== "string" || typeof parsed.payloadHash !== "string") {
      return false;
    }
    const rel = path.relative(dir, resolvedScript);
    return Boolean(rel && !rel.startsWith("..") && !path.isAbsolute(rel));
  } catch {
    return false;
  }
}

function findStandaloneRuntimeDirForScript(scriptPath: string): string | null {
  const resolvedScript = path.resolve(scriptPath);
  let current = path.dirname(resolvedScript);
  while (true) {
    if (hasValidRuntimeMarkerAt(current, resolvedScript)) {
      return current;
    }
    const parent = path.dirname(current);
    if (parent === current) {
      return null;
    }
    current = parent;
  }
}

function applyStandaloneRuntimeChildEnv(
  runtimeDir: string,
  env: Record<string, string | undefined>,
): void {
  const runtimePaths = buildStandaloneRuntimePaths(runtimeDir);
  if (!readTrimmedEnv(env, "PASEO_TEST_APP_NAME")) {
    env.PASEO_TEST_APP_NAME = TETHER_APP_NAME;
  }
  if (!readTrimmedEnv(env, "PASEO_WEB_UI_ENABLED")) {
    env.PASEO_WEB_UI_ENABLED = "true";
  }
  if (!readTrimmedEnv(env, "PASEO_WEB_UI_DIST_DIR")) {
    env.PASEO_WEB_UI_DIST_DIR = runtimePaths.webUiDir;
  }
  if (!readTrimmedEnv(env, "PASEO_EXT_SSH_ENTRY")) {
    env.PASEO_EXT_SSH_ENTRY = runtimePaths.hostEntry;
  }
  if (!readTrimmedEnv(env, "PASEO_EXT_PLUGIN_DIRS")) {
    env.PASEO_EXT_PLUGIN_DIRS = runtimePaths.pluginDir;
  }
  if (!readTrimmedEnv(env, "RTMUXD_LOCAL_BIN")) {
    env.RTMUXD_LOCAL_BIN = runtimePaths.rtmuxdPath;
  }
  if (env.TETHER_ALLOW_BUILTIN_BROWSER_TOOLS !== "1") {
    env.TETHER_DISABLE_BUILTIN_BROWSER_TOOLS = "1";
  }
}

export async function tryDispatchChildInvocation(
  args: readonly string[],
  deps: ChildDispatchDependencies = {},
): Promise<ChildDispatchResult> {
  const parsed = parseLeadingNodeArgs(args);

  if (parsed.evalCode !== null) {
    const restArgs = parsed.rest[0] === "--" ? parsed.rest.slice(1) : [...parsed.rest];
    const isModule = parsed.inputType === "module" || MODULE_SYNTAX_RE.test(parsed.evalCode);
    const runEval = deps.evalCode ?? defaultEvalCode;
    await runEval(parsed.evalCode, { isModule, restArgs });
    return { handled: true, mode: "eval" };
  }

  const candidate = parsed.rest[0];
  if (!candidate || candidate.startsWith("-") || !SCRIPT_EXTENSION_RE.test(candidate)) {
    return { handled: false };
  }
  const baseCwd = deps.cwd ?? process.cwd();
  const resolvedScriptPath = path.resolve(baseCwd, candidate);
  if (!existsSync(resolvedScriptPath)) {
    return { handled: false };
  }
  if (!statSync(resolvedScriptPath).isFile()) {
    return { handled: false };
  }
  const runtimeDir = findStandaloneRuntimeDirForScript(resolvedScriptPath);
  if (runtimeDir) {
    applyStandaloneRuntimeChildEnv(runtimeDir, deps.env ?? process.env);
  }
  const scriptArgs = parsed.rest.slice(1);
  process.argv = [process.execPath, resolvedScriptPath, ...scriptArgs];
  const loadScript = deps.loadScript ?? defaultLoadScript;
  await loadScript(resolvedScriptPath);
  return { handled: true, mode: "script", scriptPath: resolvedScriptPath, scriptArgs };
}

function isSafeSingleSegmentName(name: string | null): name is string {
  return Boolean(
    name &&
    name !== "." &&
    name !== ".." &&
    !name.includes("/") &&
    !name.includes("\\") &&
    !name.includes("\0") &&
    !/^[A-Za-z]:/u.test(name),
  );
}

function parseTerminalWorkerRuntimeArgs(restArgs: readonly string[]): {
  runtimeName: string | null;
  paseoHomeArg: string | null;
} {
  let runtimeName: string | null = null;
  let paseoHomeArg: string | null = null;
  for (let i = 0; i < restArgs.length; i += 1) {
    const arg = restArgs[i]!;
    if (arg === "--runtime") {
      runtimeName = restArgs[i + 1] ?? null;
      i += 1;
    } else if (arg.startsWith("--runtime=")) {
      runtimeName = arg.slice("--runtime=".length);
    } else if (arg === "--paseo-home") {
      paseoHomeArg = restArgs[i + 1] ?? null;
      i += 1;
    } else if (arg.startsWith("--paseo-home=")) {
      paseoHomeArg = arg.slice("--paseo-home=".length);
    }
  }
  return { runtimeName, paseoHomeArg };
}

export function resolveActiveTerminalWorkerAssetsDir(
  homeDir: string,
  restArgs: readonly string[],
  fallbackAssetsDir: string,
): string {
  const { runtimeName, paseoHomeArg } = parseTerminalWorkerRuntimeArgs(restArgs);
  if (!isSafeSingleSegmentName(runtimeName)) {
    return fallbackAssetsDir;
  }
  const effectiveHomeDir = paseoHomeArg && paseoHomeArg.trim() ? paseoHomeArg.trim() : homeDir;
  const twRoot = path.resolve(effectiveHomeDir, "terminal-worker");
  const candidate = path.resolve(twRoot, runtimeName);
  if (path.dirname(candidate) !== twRoot) {
    return fallbackAssetsDir;
  }
  try {
    return statSync(candidate).isDirectory() ? candidate : fallbackAssetsDir;
  } catch {
    return fallbackAssetsDir;
  }
}

export function restoreAotChildRoleEnv(
  runtimeDir: string,
  env: Record<string, string | undefined>,
): void {
  const runtimePaths = buildStandaloneRuntimePaths(runtimeDir);
  if (!readTrimmedEnv(env, "PASEO_TEST_APP_NAME")) {
    env.PASEO_TEST_APP_NAME = TETHER_APP_NAME;
  }
  env.TETHER_AOT_STANDALONE = "1";
  if (!readTrimmedEnv(env, "PASEO_WEB_UI_ENABLED")) {
    env.PASEO_WEB_UI_ENABLED = "true";
  }
  env.PASEO_WEB_UI_DIST_DIR = runtimePaths.webUiDir;
  env.PASEO_EXT_PLUGIN_DIRS = runtimePaths.tetherPluginDir;
  env.TETHER_BUILTIN_PLUGINS_DIR = runtimePaths.builtinPluginsDir;
  env.TETHER_TERMINAL_WORKER_ASSETS_DIR = runtimePaths.terminalWorkerAssetsDir;
  env.RTMUXD_LOCAL_BIN = runtimePaths.aotRtmuxdPath;
  if (env.TETHER_ALLOW_BUILTIN_BROWSER_TOOLS !== "1") {
    env.TETHER_DISABLE_BUILTIN_BROWSER_TOOLS = "1";
  }
}

export function buildStandaloneRuntimePaths(runtimeDir: string): StandaloneRuntimePaths {
  return {
    runtimeDir,
    webUiDir: path.join(runtimeDir, "web-ui"),
    hostEntry: path.join(runtimeDir, "tether", "dist", "host", "index.js"),
    pluginDir: path.join(runtimeDir, "tether", "plugin"),
    rtmuxdPath: path.join(runtimeDir, "tether", "dist", RTMUXD_BINARY_NAME),
    cliEntry: path.join(runtimeDir, "node_modules", "@getpaseo", "cli", "dist", "index.js"),
    supervisorEntry: path.join(
      runtimeDir,
      "node_modules",
      "@getpaseo",
      "server",
      "dist",
      "scripts",
      "supervisor-entrypoint.js",
    ),
    daemonControlEntry: path.join(
      runtimeDir,
      "node_modules",
      "@getpaseo",
      "server",
      "dist",
      "server",
      "server",
      "daemon-instance.js",
    ),
    tetherPluginDir: path.join(runtimeDir, "tether-plugin"),
    builtinPluginsDir: path.join(runtimeDir, "builtin-plugins"),
    terminalWorkerAssetsDir: path.join(runtimeDir, "terminal-worker-assets"),
    aotRtmuxdPath: path.join(runtimeDir, RTMUXD_BINARY_NAME),
  };
}

function sanitizeVersionSegment(version: string): string {
  const cleaned = version.replace(/[^A-Za-z0-9._-]/gu, "_");
  return cleaned || "0.0.0";
}

function hasMatchingRuntimeMarker(
  runtimeDir: string,
  version: string,
  payloadHash: string,
): boolean {
  const markerPath = path.join(runtimeDir, RUNTIME_MARKER_FILE);
  if (!existsSync(markerPath)) {
    return false;
  }
  try {
    const parsed = JSON.parse(readFileSync(markerPath, "utf8")) as {
      version?: unknown;
      payloadHash?: unknown;
    };
    return parsed.version === version && parsed.payloadHash === payloadHash;
  } catch {
    return false;
  }
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) {
    return false;
  }
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
}

function parseTempDirPid(dirName: string): number | null {
  const match = /^\.tmp-(?:(?:broken|prune)-)?(\d+)-/u.exec(dirName);
  if (!match) {
    return null;
  }
  const pid = Number(match[1]);
  return Number.isInteger(pid) && pid > 0 ? pid : null;
}

function hasLiveDaemonPid(homeDir: string): boolean {
  const pidPath = path.join(homeDir, "paseo.pid");
  if (!existsSync(pidPath)) {
    return false;
  }
  try {
    const raw = readFileSync(pidPath, "utf8").trim();
    if (!raw) {
      return false;
    }
    let pid: number | null = null;
    if (/^\d+$/u.test(raw)) {
      pid = Number(raw);
    } else {
      const parsed = JSON.parse(raw) as { pid?: unknown };
      if (typeof parsed?.pid === "number" && Number.isInteger(parsed.pid)) {
        pid = parsed.pid;
      }
    }
    return pid !== null && isPidAlive(pid);
  } catch {
    return false;
  }
}

function pruneStaleRuntimeDirs(
  homeDir: string,
  runtimeRoot: string,
  activeDirName: string,
): string[] {
  const pruned: string[] = [];
  if (!existsSync(runtimeRoot)) {
    return pruned;
  }
  const daemonAlive = hasLiveDaemonPid(homeDir);
  for (const entry of readdirSync(runtimeRoot, { withFileTypes: true })) {
    if (!entry.isDirectory() || entry.name === activeDirName) {
      continue;
    }
    const candidate = path.join(runtimeRoot, entry.name);
    const hasMarker = existsSync(path.join(candidate, RUNTIME_MARKER_FILE));
    const isStaleTemp = entry.name.startsWith(".tmp-");
    if (!hasMarker && !isStaleTemp) {
      continue;
    }
    if (isStaleTemp) {
      const ownerPid = parseTempDirPid(entry.name);
      if (ownerPid !== null && isPidAlive(ownerPid)) {
        continue;
      }
    } else if (daemonAlive) {
      continue;
    }
    const doomed = entry.name.startsWith(".tmp-prune-")
      ? candidate
      : path.join(runtimeRoot, `.tmp-prune-${process.pid}-${randomBytes(6).toString("hex")}`);
    try {
      if (doomed !== candidate) {
        renameSync(candidate, doomed);
      }
      rmSync(doomed, { recursive: true, force: true });
      pruned.push(candidate);
    } catch {
      // A still-running older standalone instance may hold files open on Windows.
    }
  }
  return pruned;
}

function writeArchiveEntries(tempDir: string, entries: readonly RuntimeArchiveEntry[]): void {
  const resolvedRoot = path.resolve(tempDir);
  for (const entry of entries) {
    const safeRel = normalizeArchiveEntryPath(entry.path);
    const destPath = path.resolve(resolvedRoot, ...safeRel.split("/"));
    if (destPath !== resolvedRoot && !destPath.startsWith(resolvedRoot + path.sep)) {
      throw new Error(`Archive entry escapes runtime root: ${entry.path}`);
    }
    mkdirSync(path.dirname(destPath), { recursive: true, mode: 0o700 });
    writeFileSync(destPath, entry.data);
    if (process.platform !== "win32" && entry.mode !== undefined) {
      chmodSync(destPath, entry.mode & 0o777);
    }
  }
}

function commitStagedRuntimeDir(input: {
  tempDir: string;
  runtimeDir: string;
  runtimeRoot: string;
  version: string;
  payloadHash: string;
}): boolean {
  try {
    renameSync(input.tempDir, input.runtimeDir);
    return true;
  } catch (renameErr) {
    if (hasMatchingRuntimeMarker(input.runtimeDir, input.version, input.payloadHash)) {
      rmSync(input.tempDir, { recursive: true, force: true });
      return false;
    }
    if (!existsSync(input.runtimeDir)) {
      throw renameErr;
    }
    const brokenDir = path.join(
      input.runtimeRoot,
      `.tmp-broken-${process.pid}-${randomBytes(6).toString("hex")}`,
    );
    try {
      renameSync(input.runtimeDir, brokenDir);
    } catch {
      if (hasMatchingRuntimeMarker(input.runtimeDir, input.version, input.payloadHash)) {
        rmSync(input.tempDir, { recursive: true, force: true });
        return false;
      }
      throw renameErr;
    }
    try {
      renameSync(input.tempDir, input.runtimeDir);
    } catch (retryErr) {
      if (hasMatchingRuntimeMarker(input.runtimeDir, input.version, input.payloadHash)) {
        rmSync(input.tempDir, { recursive: true, force: true });
        rmSync(brokenDir, { recursive: true, force: true });
        return false;
      }
      throw retryErr;
    }
    try {
      rmSync(brokenDir, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup of replaced broken runtime directory.
    }
    return true;
  }
}

export async function extractStandaloneRuntime(
  options: ExtractStandaloneRuntimeOptions,
): Promise<ExtractStandaloneRuntimeResult> {
  const runtimeRoot = path.join(options.homeDir, "runtime");
  mkdirSync(runtimeRoot, { recursive: true, mode: 0o700 });
  const hash12 = options.payloadHash.slice(0, 12).toLowerCase();
  const dirName = `${sanitizeVersionSegment(options.version)}-${hash12}`;
  const runtimeDir = path.join(runtimeRoot, dirName);

  if (hasMatchingRuntimeMarker(runtimeDir, options.version, options.payloadHash)) {
    const prunedDirs = pruneStaleRuntimeDirs(options.homeDir, runtimeRoot, dirName);
    return {
      runtimeDir,
      extracted: false,
      prunedDirs,
      paths: buildStandaloneRuntimePaths(runtimeDir),
    };
  }

  const entries = options.files ?? (options.loadFiles ? await options.loadFiles() : null);
  if (!entries) {
    throw new Error("Missing runtime payload entries for standalone extraction");
  }

  if (hasMatchingRuntimeMarker(runtimeDir, options.version, options.payloadHash)) {
    const prunedDirs = pruneStaleRuntimeDirs(options.homeDir, runtimeRoot, dirName);
    return {
      runtimeDir,
      extracted: false,
      prunedDirs,
      paths: buildStandaloneRuntimePaths(runtimeDir),
    };
  }

  // Validate all archive entry paths before touching disk.
  for (const entry of entries) {
    normalizeArchiveEntryPath(entry.path);
  }

  const nonce = randomBytes(6).toString("hex");
  const tempDir = path.join(runtimeRoot, `.tmp-${process.pid}-${nonce}`);
  mkdirSync(tempDir, { recursive: false, mode: 0o700 });

  try {
    writeArchiveEntries(tempDir, entries);
    const markerPath = path.join(tempDir, RUNTIME_MARKER_FILE);
    writeFileSync(
      markerPath,
      `${JSON.stringify({ version: options.version, payloadHash: options.payloadHash }, null, 2)}\n`,
      { encoding: "utf8", mode: 0o600 },
    );
    const extracted = commitStagedRuntimeDir({
      tempDir,
      runtimeDir,
      runtimeRoot,
      version: options.version,
      payloadHash: options.payloadHash,
    });
    const prunedDirs = pruneStaleRuntimeDirs(options.homeDir, runtimeRoot, dirName);
    return {
      runtimeDir,
      extracted,
      prunedDirs,
      paths: buildStandaloneRuntimePaths(runtimeDir),
    };
  } catch (error) {
    rmSync(tempDir, { recursive: true, force: true });
    if (hasMatchingRuntimeMarker(runtimeDir, options.version, options.payloadHash)) {
      const prunedDirs = pruneStaleRuntimeDirs(options.homeDir, runtimeRoot, dirName);
      return {
        runtimeDir,
        extracted: false,
        prunedDirs,
        paths: buildStandaloneRuntimePaths(runtimeDir),
      };
    }
    throw error;
  }
}

export function ensureStandaloneDefaultConfigSeed(input: { homeDir: string; listen?: string }): {
  seeded: boolean;
  configPath: string;
} {
  const listen = input.listen ?? TETHER_PROD_LISTEN;
  const configPath = path.join(input.homeDir, "config.json");
  if (existsSync(configPath)) {
    return { seeded: false, configPath };
  }
  mkdirSync(input.homeDir, { recursive: true, mode: 0o700 });
  const payload = `${JSON.stringify({ daemon: { listen }, pluginsEnabled: true }, null, 2)}\n`;
  const tmpPath = path.join(input.homeDir, `.config.json.${process.pid}.${Date.now()}.tmp`);
  try {
    writeFileSync(tmpPath, payload, { encoding: "utf8", mode: 0o600, flag: "wx" });
    try {
      linkSync(tmpPath, configPath);
      unlinkSync(tmpPath);
      return { seeded: true, configPath };
    } catch (linkErr) {
      rmSync(tmpPath, { force: true });
      if ((linkErr as NodeJS.ErrnoException).code === "EEXIST") {
        return { seeded: false, configPath };
      }
      try {
        writeFileSync(configPath, payload, { encoding: "utf8", mode: 0o600, flag: "wx" });
        return { seeded: true, configPath };
      } catch (wxErr) {
        if ((wxErr as NodeJS.ErrnoException).code === "EEXIST") {
          return { seeded: false, configPath };
        }
        throw wxErr;
      }
    }
  } catch (err) {
    rmSync(tmpPath, { force: true });
    if ((err as NodeJS.ErrnoException).code === "EEXIST") {
      return { seeded: false, configPath };
    }
    throw err;
  }
}

export function resolveStandaloneHomeDir(
  env: Record<string, string | undefined>,
  homedir = os.homedir(),
): { homeDir: string; defaultListen: string; isDev: boolean } {
  const isDev = env.TETHER_DEV === "1";
  const defaultHome = path.join(homedir, isDev ? ".tether-dev" : ".tether");
  const homeDir = readTrimmedEnv(env, "PASEO_HOME") ?? defaultHome;
  const defaultListen = isDev ? TETHER_DEV_LISTEN : TETHER_PROD_LISTEN;
  return { homeDir, defaultListen, isDev };
}

export function prepareStandaloneEnvironment(
  options: PrepareStandaloneEnvironmentOptions,
): PrepareStandaloneEnvironmentResult {
  const { homeDir, defaultListen, isDev } = resolveStandaloneHomeDir(options.env, options.homedir);
  const seed = ensureStandaloneDefaultConfigSeed({ homeDir, listen: defaultListen });
  const disableBuiltinBrowserTools = options.env.TETHER_ALLOW_BUILTIN_BROWSER_TOOLS !== "1";

  const envPatch: Record<string, string> = options.aotMode
    ? {
        PASEO_TEST_APP_NAME: readTrimmedEnv(options.env, "PASEO_TEST_APP_NAME") ?? TETHER_APP_NAME,
        PASEO_HOME: homeDir,
        TETHER_AOT_STANDALONE: "1",
        PASEO_WEB_UI_ENABLED: "true",
        PASEO_WEB_UI_DIST_DIR: options.runtimePaths.webUiDir,
        PASEO_EXT_PLUGIN_DIRS: options.runtimePaths.tetherPluginDir,
        TETHER_BUILTIN_PLUGINS_DIR: options.runtimePaths.builtinPluginsDir,
        TETHER_TERMINAL_WORKER_ASSETS_DIR: options.runtimePaths.terminalWorkerAssetsDir,
        RTMUXD_LOCAL_BIN: options.runtimePaths.aotRtmuxdPath,
      }
    : {
        PASEO_TEST_APP_NAME: readTrimmedEnv(options.env, "PASEO_TEST_APP_NAME") ?? TETHER_APP_NAME,
        PASEO_HOME: homeDir,
        PASEO_WEB_UI_ENABLED: "true",
        PASEO_WEB_UI_DIST_DIR: options.runtimePaths.webUiDir,
        PASEO_EXT_SSH_ENTRY: options.runtimePaths.hostEntry,
        PASEO_EXT_PLUGIN_DIRS: options.runtimePaths.pluginDir,
        RTMUXD_LOCAL_BIN: options.runtimePaths.rtmuxdPath,
      };
  if (disableBuiltinBrowserTools) {
    envPatch.TETHER_DISABLE_BUILTIN_BROWSER_TOOLS = "1";
  }

  return {
    appName: TETHER_APP_NAME,
    homeDir,
    configPath: seed.configPath,
    seeded: seed.seeded,
    defaultListen,
    isDev,
    disableBuiltinBrowserTools,
    envPatch,
  };
}

export function validateStandaloneAppUrl(rawUrl: string): string {
  if (typeof rawUrl !== "string" || !rawUrl || hasForbiddenUrlChars(rawUrl)) {
    throw new Error(`Invalid standalone app URL: ${JSON.stringify(rawUrl)}`);
  }
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Unsupported standalone app URL scheme: ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("Standalone app URL must not embed credentials");
  }
  if (!parsed.hostname) {
    throw new Error(`Missing hostname in standalone app URL: ${rawUrl}`);
  }
  if (!parsed.port) {
    throw new Error(`Standalone app URL must include an explicit port: ${rawUrl}`);
  }
  const port = Number(parsed.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid port in standalone app URL: ${parsed.port}`);
  }
  return parsed.toString();
}

function isFilePath(candidate: string): boolean {
  try {
    return statSync(candidate).isFile();
  } catch {
    return false;
  }
}

function defaultWhich(
  cmd: string,
  env: Record<string, string | undefined>,
  platform: NodeJS.Platform = process.platform,
): string | null {
  const pathValue = env.PATH ?? env.Path ?? "";
  const dirs = pathValue.split(path.delimiter).filter(Boolean);
  const exts = platform === "win32" ? [".exe"] : [""];
  for (const dir of dirs) {
    for (const ext of exts) {
      const fileName = ext && cmd.toLowerCase().endsWith(ext.toLowerCase()) ? cmd : `${cmd}${ext}`;
      const candidate = path.join(dir, fileName);
      if (isFilePath(candidate)) {
        return candidate;
      }
    }
  }
  return null;
}

function resolveWindowsAppCommand(
  url: string,
  which: (cmd: string) => string | null,
  exists: (candidate: string) => boolean,
  env: Record<string, string | undefined>,
): AppWindowCommand | null {
  for (const cmd of ["msedge", "chrome"]) {
    const found = which(cmd);
    if (found) {
      return { command: found, args: [`--app=${url}`], shell: false };
    }
  }
  const pf = env.ProgramFiles ?? "C:\\Program Files";
  const pf86 = env["ProgramFiles(x86)"] ?? "C:\\Program Files (x86)";
  const localAppData = env.LOCALAPPDATA ?? "";
  const candidates = [
    path.join(pf86, "Microsoft", "Edge", "Application", "msedge.exe"),
    path.join(pf, "Microsoft", "Edge", "Application", "msedge.exe"),
    path.join(pf, "Google", "Chrome", "Application", "chrome.exe"),
    path.join(pf86, "Google", "Chrome", "Application", "chrome.exe"),
    ...(localAppData
      ? [path.join(localAppData, "Google", "Chrome", "Application", "chrome.exe")]
      : []),
  ];
  for (const candidate of candidates) {
    if (exists(candidate)) {
      return { command: candidate, args: [`--app=${url}`], shell: false };
    }
  }
  return null;
}

function resolveDarwinAppCommand(
  url: string,
  which: (cmd: string) => string | null,
  exists: (candidate: string) => boolean,
): AppWindowCommand | null {
  const candidates = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
  ];
  for (const candidate of candidates) {
    if (exists(candidate)) {
      return { command: candidate, args: [`--app=${url}`], shell: false };
    }
  }
  const openBin = which("open") ?? (exists("/usr/bin/open") ? "/usr/bin/open" : null);
  if (openBin) {
    return { command: openBin, args: [url], shell: false };
  }
  return null;
}

function resolveLinuxAppCommand(
  url: string,
  which: (cmd: string) => string | null,
): AppWindowCommand | null {
  const browsers = [
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
    "microsoft-edge",
    "microsoft-edge-stable",
    "brave-browser",
  ];
  for (const browser of browsers) {
    const found = which(browser);
    if (found) {
      return { command: found, args: [`--app=${url}`], shell: false };
    }
  }
  const xdgOpen = which("xdg-open");
  if (xdgOpen) {
    return { command: xdgOpen, args: [url], shell: false };
  }
  return null;
}

export function resolveAppWindowCommand(
  rawUrl: string,
  options: ResolveAppWindowCommandOptions = {},
): AppWindowCommand | null {
  const url = validateStandaloneAppUrl(rawUrl);
  const platform = options.platform ?? process.platform;
  const env = options.env ?? process.env;
  const which = options.which ?? ((cmd: string) => defaultWhich(cmd, env, platform));
  const exists = options.exists ?? isFilePath;

  if (platform === "win32") {
    return resolveWindowsAppCommand(url, which, exists, env);
  }
  if (platform === "darwin") {
    return resolveDarwinAppCommand(url, which, exists);
  }
  return resolveLinuxAppCommand(url, which);
}

export function openStandaloneAppWindow(
  rawUrl: string,
  options: ResolveAppWindowCommandOptions = {},
): boolean {
  const spec = resolveAppWindowCommand(rawUrl, options);
  if (!spec) {
    return false;
  }
  const child = spawn(spec.command, spec.args, {
    detached: true,
    stdio: "ignore",
    shell: false,
    windowsHide: true,
  });
  child.on("error", () => {});
  child.unref();
  return true;
}
