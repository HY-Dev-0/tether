import { execFile, spawn, spawnSync, type ChildProcess } from "node:child_process";
import { existsSync } from "node:fs";
import {
  chmod,
  copyFile,
  mkdir,
  mkdtemp,
  open,
  readdir,
  readFile,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { createRequire } from "node:module";
import { createServer } from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(SCRIPT_DIR, "..");
const REPO_ROOT = path.resolve(EXT_ROOT, "..");
const rootRequire = createRequire(path.join(REPO_ROOT, "package.json"));

const EXCLUDED_PORTS = new Set([6767, 6768, 6777, 6778]);
const REQUIRED_PLUGIN_ID = "ssh-remote-hosts";
const WASM_BASE64_MAGIC = "AGFzbQE";

export type UiSmokeMode = "standalone" | "desktop";

export interface CiUiSmokeArgs {
  readonly dryCheck: boolean;
  readonly mode: UiSmokeMode | null;
  readonly binaryPath: string | null;
  readonly appDir: string | null;
  readonly timeoutMs: number;
}

interface PlaywrightPageLike {
  on(event: "pageerror", listener: (err: Error) => void): void;
  goto(url: string, options?: { waitUntil?: "domcontentloaded" | "load" }): Promise<unknown>;
  title(): Promise<string>;
}

interface PlaywrightContextLike {
  pages(): PlaywrightPageLike[];
  newPage(): Promise<PlaywrightPageLike>;
  on?(event: "page", listener: (page: PlaywrightPageLike) => void): void;
}

interface PlaywrightBrowserLike {
  contexts(): PlaywrightContextLike[];
  newPage(): Promise<PlaywrightPageLike>;
  close(): Promise<void>;
}

interface PlaywrightChromiumLike {
  launch(options: {
    headless: boolean;
    executablePath?: string;
    args?: string[];
  }): Promise<PlaywrightBrowserLike>;
  connectOverCDP(endpointUrl: string): Promise<PlaywrightBrowserLike>;
}

interface DaemonClientLike {
  connect(): Promise<void>;
  close(): Promise<void>;
  getPluginCatalog(): Promise<Array<{ id: string; clientBundle?: string }>>;
  getDaemonConfig(): Promise<{
    config: {
      tools?: { groups?: { browser?: boolean } };
      browserTools?: { enabled?: boolean };
    };
  }>;
}

interface DaemonClientModuleLike {
  DaemonClient: new (config: {
    url: string;
    clientId: string;
    appVersion?: string;
    reconnect?: { enabled?: boolean };
    webSocketFactory: (
      url: string,
      options?: { protocols?: string | string[]; headers?: Record<string, string> },
    ) => unknown;
  }) => DaemonClientLike;
}

type WsCtorLike = new (
  url: string,
  protocols?: string | string[],
  options?: { headers?: Record<string, string> },
) => unknown;

function readValueOption(
  argv: readonly string[],
  index: number,
  flag: string,
): { value: string; nextIndex: number } | null {
  const arg = argv[index]!;
  if (arg === flag) {
    const val = argv[index + 1];
    if (!val) throw new Error(`Missing value for ${flag}`);
    return { value: val, nextIndex: index + 1 };
  }
  const prefix = `${flag}=`;
  if (arg.startsWith(prefix)) {
    const val = arg.slice(prefix.length);
    if (!val) throw new Error(`Missing value for ${flag}`);
    return { value: val, nextIndex: index };
  }
  return null;
}

export function parseCiUiSmokeArgs(argv: readonly string[]): CiUiSmokeArgs {
  let dryCheck = false;
  let mode: UiSmokeMode | null = null;
  let binaryPath: string | null = null;
  let appDir: string | null = null;
  let timeoutMs = 45_000;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--dry-check") {
      dryCheck = true;
      continue;
    }
    const modeOpt = readValueOption(argv, i, "--mode");
    if (modeOpt) {
      if (modeOpt.value !== "standalone" && modeOpt.value !== "desktop") {
        throw new Error(`Invalid --mode value: ${modeOpt.value}`);
      }
      mode = modeOpt.value;
      i = modeOpt.nextIndex;
      continue;
    }
    const binOpt = readValueOption(argv, i, "--binary");
    if (binOpt) {
      binaryPath = path.resolve(binOpt.value);
      i = binOpt.nextIndex;
      continue;
    }
    const appOpt = readValueOption(argv, i, "--app-dir");
    if (appOpt) {
      appDir = path.resolve(appOpt.value);
      i = appOpt.nextIndex;
      continue;
    }
    const timeoutOpt = readValueOption(argv, i, "--timeout-ms");
    if (timeoutOpt) {
      const parsed = Number(timeoutOpt.value);
      if (!Number.isInteger(parsed) || parsed < 1000 || parsed > 300_000) {
        throw new Error(`Invalid --timeout-ms value: ${timeoutOpt.value}`);
      }
      timeoutMs = parsed;
      i = timeoutOpt.nextIndex;
      continue;
    }
    throw new Error(`Unknown ci-ui-smoke-e2e option: ${arg}`);
  }

  if (!dryCheck && !mode) {
    throw new Error("Missing --mode=standalone|desktop (or pass --dry-check)");
  }
  if (!dryCheck && mode === "standalone" && !binaryPath) {
    throw new Error("Missing --binary <path> for --mode=standalone");
  }
  if (!dryCheck && mode === "desktop" && !appDir) {
    throw new Error("Missing --app-dir <dir> for --mode=desktop");
  }

  return { dryCheck, mode, binaryPath, appDir, timeoutMs };
}

function findExecutableOnPath(cmd: string): string | null {
  const probe = process.platform === "win32" ? "where" : "which";
  try {
    const res = spawnSync(probe, [cmd], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      shell: false,
    });
    if (res.status === 0 && res.stdout.trim()) {
      return res.stdout.trim().split(/\r?\n/u)[0]!.trim();
    }
  } catch {
    return null;
  }
  return null;
}

function findWindowsBrowser(
  env: NodeJS.ProcessEnv,
  exists: (filePath: string) => boolean,
): string | null {
  const pf = env.ProgramFiles ?? "C:\\Program Files";
  const pf86 = env["ProgramFiles(x86)"] ?? "C:\\Program Files (x86)";
  const localAppData = env.LOCALAPPDATA ?? "";
  const candidates = [
    path.join(pf, "Google", "Chrome", "Application", "chrome.exe"),
    path.join(pf86, "Google", "Chrome", "Application", "chrome.exe"),
    path.join(pf, "Microsoft", "Edge", "Application", "msedge.exe"),
    path.join(pf86, "Microsoft", "Edge", "Application", "msedge.exe"),
  ];
  if (localAppData) {
    candidates.push(path.join(localAppData, "Google", "Chrome", "Application", "chrome.exe"));
  }
  return candidates.find((p) => exists(p)) ?? null;
}

export function findBrowserExecutable(options?: {
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  exists?: (filePath: string) => boolean;
  which?: (cmd: string) => string | null;
}): string | null {
  const platform = options?.platform ?? process.platform;
  const env = options?.env ?? process.env;
  const exists = options?.exists ?? existsSync;
  const which = options?.which ?? findExecutableOnPath;

  for (const key of ["CHROME_PATH", "MSEDGE_PATH", "PLAYWRIGHT_CHROME_PATH"] as const) {
    const explicit = env[key]?.trim();
    if (explicit && exists(explicit)) {
      return explicit;
    }
  }
  if (platform === "win32") {
    return findWindowsBrowser(env, exists);
  }
  if (platform === "darwin") {
    const candidates = [
      "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
      "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
      "/Applications/Chromium.app/Contents/MacOS/Chromium",
    ];
    return candidates.find((p) => exists(p)) ?? null;
  }
  for (const bin of ["google-chrome", "chromium", "chromium-browser", "microsoft-edge"]) {
    const found = which(bin);
    if (found) return found;
  }
  return null;
}

async function listFilesRecursive(dir: string): Promise<string[]> {
  const out: string[] = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...(await listFilesRecursive(full)));
    } else if (entry.isFile()) {
      out.push(path.relative(dir, full).replaceAll("\\", "/"));
    }
  }
  return out.sort();
}

export async function assertPackagedPluginZeroSource(
  pluginDir: string,
  options: { strictFiles?: boolean } = {},
): Promise<{ files: string[]; hasRustWasmMagic: boolean }> {
  const files = await listFilesRecursive(pluginDir);
  const tsLeaks = files.filter((rel) => /\.tsx?$/iu.test(rel));
  if (tsLeaks.length > 0) {
    throw new Error(`Packaged plugin leaked TypeScript sources: ${tsLeaks.join(", ")}`);
  }
  if (options.strictFiles) {
    const expected = ["paseo-plugin.bundles.json", "paseo-plugin.json"];
    if (JSON.stringify(files) !== JSON.stringify(expected)) {
      throw new Error(
        `Expected strictly ${JSON.stringify(expected)} in ${pluginDir}, got ${JSON.stringify(files)}`,
      );
    }
  }
  const bundlesPath = path.join(pluginDir, "paseo-plugin.bundles.json");
  if (!existsSync(bundlesPath)) {
    throw new Error(`Missing plugin bundles JSON: ${bundlesPath}`);
  }
  const bundles = JSON.parse(await readFile(bundlesPath, "utf8")) as {
    serverBundle?: unknown;
    clientBundle?: unknown;
  };
  if (typeof bundles.serverBundle !== "string" || !bundles.serverBundle) {
    throw new Error(`Missing serverBundle in ${bundlesPath}`);
  }
  if (
    typeof bundles.clientBundle !== "string" ||
    !bundles.clientBundle.includes(WASM_BASE64_MAGIC)
  ) {
    throw new Error(`clientBundle in ${bundlesPath} missing embedded WASM magic`);
  }
  return { files, hasRustWasmMagic: true };
}

function reserveSinglePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      server.close((err) => {
        if (err) {
          reject(err);
          return;
        }
        if (!addr || typeof addr === "string") {
          reject(new Error("Missing loopback TCP address"));
          return;
        }
        resolve(addr.port);
      });
    });
  });
}

async function reserveSafeEphemeralPort(): Promise<number> {
  for (let i = 0; i < 16; i += 1) {
    const port = await reserveSinglePort();
    if (!EXCLUDED_PORTS.has(port)) return port;
  }
  throw new Error("Failed to reserve safe ephemeral loopback port");
}

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

async function pollHttpOk(
  url: string,
  timeoutMs: number,
  proc?: Pick<ChildProcess, "exitCode" | "signalCode"> | null,
): Promise<Response> {
  const deadline = Date.now() + timeoutMs;
  let lastErr = "no response";
  while (Date.now() < deadline) {
    if (proc && (proc.exitCode !== null || proc.signalCode !== null)) {
      throw new Error(
        `Process exited prematurely before ${url} became ready (exitCode=${String(proc.exitCode)}, signal=${String(proc.signalCode)})`,
      );
    }
    try {
      const res = await fetch(url);
      if (res.status === 200) return res;
      lastErr = `HTTP ${String(res.status)}`;
    } catch (error) {
      lastErr = error instanceof Error ? error.message : String(error);
    }
    if (proc && (proc.exitCode !== null || proc.signalCode !== null)) {
      throw new Error(
        `Process exited prematurely before ${url} became ready (exitCode=${String(proc.exitCode)}, signal=${String(proc.signalCode)})`,
      );
    }
    await sleepMs(150);
  }
  throw new Error(`Timed out polling ${url} (${lastErr})`);
}

export async function removeSmokeTempDir(
  tmpRoot: string,
  deps?: { rmFn?: typeof rm },
): Promise<void> {
  try {
    await (deps?.rmFn ?? rm)(tmpRoot, {
      recursive: true,
      force: true,
      maxRetries: 10,
      retryDelay: 200,
    });
  } catch (error) {
    const code =
      error && typeof error === "object" && "code" in error
        ? String((error as { code?: unknown }).code)
        : undefined;
    if (code !== "ENOENT") {
      const msg = error instanceof Error ? error.message : String(error);
      process.stderr.write(`[ci-ui-smoke] Warning: failed to remove ${tmpRoot}: ${msg}\n`);
    }
  }
}

async function finalizeChildProcess(proc: ChildProcess | null, timeoutMs = 3_000): Promise<void> {
  if (!proc) return;
  proc.stdin?.destroy();
  proc.stdout?.destroy();
  proc.stderr?.destroy();
  proc.unref?.();
  if (proc.exitCode !== null || proc.signalCode !== null) {
    return;
  }
  let onExit: (() => void) | null = null;
  const exitPromise = new Promise<void>((resolve) => {
    onExit = () => {
      resolve();
    };
    proc.once("exit", onExit);
  });
  try {
    await Promise.race([exitPromise, sleepMs(timeoutMs)]);
  } finally {
    if (onExit) {
      proc.removeListener("exit", onExit);
    }
  }
}

async function readLogTail(filePath: string, maxBytes = 8192): Promise<string> {
  if (!existsSync(filePath)) return "";
  let handle: Awaited<ReturnType<typeof open>> | null = null;
  try {
    handle = await open(filePath, "r");
    const info = await handle.stat();
    if (info.size <= 0) return "";
    const readSize = Math.min(info.size, maxBytes);
    const startPos = info.size - readSize;
    const buf = Buffer.alloc(readSize);
    const { bytesRead } = await handle.read(buf, 0, readSize, startPos);
    return buf.subarray(0, bytesRead).toString("utf8").trim();
  } catch {
    return "";
  } finally {
    await handle?.close().catch(() => undefined);
  }
}

const MAX_DESKTOP_OUTPUT_CHARS = 1_500;

export async function formatDesktopErrorDetail(
  diagText: string,
  tmpRoot: string,
  homeDir: string,
  directProbeDetail?: string,
): Promise<string> {
  const sections: string[] = [];
  const daemonLogTail = await readLogTail(path.join(homeDir, "daemon.log"));
  if (daemonLogTail) {
    sections.push(`daemon.log tail:\n${daemonLogTail}`);
  }
  const mainLogTail = await readLogTail(path.join(tmpRoot, "user-data", "logs", "main.log"));
  if (mainLogTail) {
    sections.push(`main.log tail:\n${mainLogTail}`);
  }
  const probeTrimmed = directProbeDetail?.trim() ?? "";
  if (probeTrimmed) {
    sections.push(`Direct daemon probe:\n${probeTrimmed}`);
  }
  const diagTrimmed = diagText.trim();
  if (diagTrimmed) {
    const tail =
      diagTrimmed.length > MAX_DESKTOP_OUTPUT_CHARS
        ? diagTrimmed.slice(diagTrimmed.length - MAX_DESKTOP_OUTPUT_CHARS)
        : diagTrimmed;
    sections.push(`Desktop output:\n${tail}`);
  }
  return sections.join("\n");
}

function runDirectDaemonDiagnosticProbe(
  executablePath: string,
  resourcesDir: string,
  homeDir: string,
  desktopEnv: NodeJS.ProcessEnv,
): string {
  const runnerPath = path.join(
    resourcesDir,
    "app.asar.unpacked",
    "dist",
    "daemon",
    "node-entrypoint-runner.js",
  );
  const supervisorPath = path.join(
    resourcesDir,
    "app.asar",
    "node_modules",
    "@getpaseo",
    "server",
    "dist",
    "scripts",
    "supervisor-entrypoint.js",
  );
  const res = spawnSync(
    executablePath,
    ["--disable-warning=DEP0040", runnerPath, "node-script", supervisorPath],
    {
      cwd: homeDir,
      env: {
        ...desktopEnv,
        ELECTRON_RUN_AS_NODE: "1",
        PASEO_NODE_ENV: "production",
      },
      encoding: "utf8",
      timeout: 5_000,
      stdio: ["ignore", "pipe", "pipe"],
      shell: false,
    },
  );
  const parts = [
    `status=${String(res.status)} signal=${String(res.signal)} error=${res.error ? res.error.message : "none"}`,
  ];
  const stderr = typeof res.stderr === "string" ? res.stderr.trim() : "";
  const stdout = typeof res.stdout === "string" ? res.stdout.trim() : "";
  if (stderr) parts.push(`stderr:\n${stderr}`);
  if (stdout) parts.push(`stdout:\n${stdout}`);
  return parts.join("\n");
}

const MAX_DIAGNOSTIC_BYTES = 16 * 1024;

function createBoundedDiagnosticBuffer(maxBytes = MAX_DIAGNOSTIC_BYTES): {
  append(chunk: Buffer | string): void;
  read(): string;
} {
  let buf = Buffer.alloc(0);
  return {
    append(chunk) {
      const incoming = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      if (incoming.length === 0) return;
      const merged = Buffer.concat([buf, incoming]);
      buf = merged.length > maxBytes ? merged.subarray(merged.length - maxBytes) : merged;
    },
    read() {
      return buf.toString("utf8").trim();
    },
  };
}

function attachDiagnosticDrain(
  proc: ChildProcess,
  diag: { append(chunk: Buffer | string): void },
): void {
  proc.stdout?.on("data", (chunk: Buffer | string) => {
    diag.append(chunk);
  });
  proc.stderr?.on("data", (chunk: Buffer | string) => {
    diag.append(chunk);
  });
}

function trySignal(
  killFn: (targetPid: number, signal?: NodeJS.Signals | 0) => void,
  targetPid: number,
  signal: NodeJS.Signals | 0,
): boolean {
  try {
    killFn(targetPid, signal);
    return true;
  } catch {
    return false;
  }
}

export async function terminateProcessTree(
  pid: number | undefined,
  deps?: {
    platform?: NodeJS.Platform;
    graceMs?: number;
    killFn?: (targetPid: number, signal?: NodeJS.Signals | 0) => void;
    sleepFn?: (ms: number) => Promise<void>;
  },
): Promise<void> {
  if (!pid || !Number.isInteger(pid) || pid <= 0) return;
  const platform = deps?.platform ?? process.platform;
  if (platform === "win32") {
    await execFileAsync("taskkill", ["/PID", String(pid), "/T", "/F"]).catch(() => undefined);
    return;
  }
  const killFn = deps?.killFn ?? ((targetPid, sig) => process.kill(targetPid, sig));
  const sleepFn = deps?.sleepFn ?? sleepMs;
  const graceMs = deps?.graceMs ?? 1_500;
  const pollMs = 50;
  const maxSteps = Math.max(1, Math.ceil(graceMs / pollMs));

  const signaledGroup = trySignal(killFn, -pid, "SIGTERM");
  const signaledSelf = trySignal(killFn, pid, "SIGTERM");
  if (!signaledGroup && !signaledSelf) return;

  for (let i = 0; i < maxSteps; i += 1) {
    if (!trySignal(killFn, -pid, 0) && !trySignal(killFn, pid, 0)) {
      return;
    }
    await sleepFn(pollMs);
  }
  trySignal(killFn, -pid, "SIGKILL");
  trySignal(killFn, pid, "SIGKILL");
}

async function readDaemonPidFile(homeDir: string): Promise<number | null> {
  const pidPath = path.join(homeDir, "paseo.pid");
  if (!existsSync(pidPath)) return null;
  try {
    const raw = (await readFile(pidPath, "utf8")).trim();
    if (/^\d+$/u.test(raw)) return Number.parseInt(raw, 10);
    const parsed = JSON.parse(raw) as { pid?: unknown };
    return typeof parsed.pid === "number" && parsed.pid > 0 ? parsed.pid : null;
  } catch {
    return null;
  }
}

async function loadSmokeDependencies(): Promise<{
  chromium: PlaywrightChromiumLike;
  WsCtor: WsCtorLike;
  DaemonClient: DaemonClientModuleLike["DaemonClient"];
}> {
  const pw = rootRequire("playwright") as { chromium: PlaywrightChromiumLike };
  const WsCtor = rootRequire("ws") as WsCtorLike;
  const clientModUrl = pathToFileURL(
    path.join(REPO_ROOT, "packages", "client", "dist", "daemon-client.js"),
  ).href;
  const clientMod = (await import(clientModUrl)) as DaemonClientModuleLike;
  return { chromium: pw.chromium, WsCtor, DaemonClient: clientMod.DaemonClient };
}

async function verifyWebBrandingResponses(baseUrl: string): Promise<string> {
  const htmlRes = await fetch(`${baseUrl}/`);
  if (htmlRes.status !== 200) {
    throw new Error(`Expected HTTP 200 from /, got ${String(htmlRes.status)}`);
  }
  const html = await htmlRes.text();
  const patchMatch = /<script\s+src="(\/tether-i18n-patch\.[^"]+\.js)"/iu.exec(html);
  if (!patchMatch) {
    throw new Error('Root HTML missing <script src="/tether-i18n-patch.*.js"> tag');
  }
  const patchSrc = patchMatch[1]!;
  const patchRes = await fetch(`${baseUrl}${patchSrc}`);
  if (patchRes.status !== 200) {
    throw new Error(`Expected HTTP 200 from ${patchSrc}, got ${String(patchRes.status)}`);
  }
  const patchBody = await patchRes.text();
  if (!patchBody.includes("Tether")) {
    throw new Error(`i18n patch ${patchSrc} does not contain "Tether"`);
  }

  const manifestMatch = /<link[^>]+rel="manifest"[^>]+href="([^"]+)"/iu.exec(html);
  if (manifestMatch) {
    const manifestUrl = new URL(manifestMatch[1]!, baseUrl).href;
    const manifestRes = await fetch(manifestUrl);
    if (manifestRes.status !== 200) {
      throw new Error(`Manifest fetch failed with HTTP ${String(manifestRes.status)}`);
    }
    const manifestText = await manifestRes.text();
    if (!manifestText.includes("Tether") || manifestText.includes("Paseo")) {
      throw new Error(`Manifest branding invalid: ${manifestText.slice(0, 200)}`);
    }
  }
  return patchSrc;
}

const TRANSIENT_DAEMON_CONNECT_RE =
  /\b503\b|ECONNREFUSED|ECONNRESET|socket hang up|Transport disconnected before connect/iu;

export async function connectDaemonClientWithRetry<
  T extends Pick<DaemonClientLike, "connect" | "close">,
>(
  createClient: () => T,
  timeoutMs: number,
  sleepFn: (ms: number) => Promise<void> = sleepMs,
): Promise<T> {
  const deadline = Date.now() + Math.min(timeoutMs, 20_000);
  while (true) {
    const client = createClient();
    try {
      await client.connect();
      return client;
    } catch (error) {
      await client.close().catch(() => undefined);
      const msg = error instanceof Error ? error.message : String(error);
      if (!TRANSIENT_DAEMON_CONNECT_RE.test(msg) || Date.now() >= deadline) {
        throw error;
      }
      await sleepFn(200);
    }
  }
}

async function verifyDaemonRpc(
  DaemonClient: DaemonClientModuleLike["DaemonClient"],
  WsCtor: WsCtorLike,
  port: number,
  timeoutMs: number,
  options: { checkBrowserToolsDisabled: boolean },
): Promise<void> {
  const client = await connectDaemonClientWithRetry(
    () =>
      new DaemonClient({
        url: `ws://127.0.0.1:${String(port)}/ws`,
        clientId: "tether-ci-ui-smoke",
        appVersion: "0.23.2",
        reconnect: { enabled: false },
        webSocketFactory: (url, opts) =>
          new WsCtor(url, opts?.protocols, opts?.headers ? { headers: opts.headers } : undefined),
      }),
    timeoutMs,
  );
  try {
    const deadline = Date.now() + Math.min(timeoutMs, 15_000);
    let foundEntry: { id: string; clientBundle?: string } | undefined;
    while (Date.now() < deadline) {
      const catalog = await client.getPluginCatalog();
      foundEntry = catalog.find((entry) => entry.id === REQUIRED_PLUGIN_ID);
      if (foundEntry) break;
      await sleepMs(200);
    }
    if (!foundEntry) {
      throw new Error(`Plugin '${REQUIRED_PLUGIN_ID}' not active in daemon plugin catalog`);
    }
    if (foundEntry.clientBundle && !foundEntry.clientBundle.includes(WASM_BASE64_MAGIC)) {
      throw new Error(`Active plugin '${REQUIRED_PLUGIN_ID}' missing Rust WASM payload`);
    }
    if (options.checkBrowserToolsDisabled) {
      const cfg = (await client.getDaemonConfig()).config;
      if (cfg.browserTools?.enabled === true || cfg.tools?.groups?.browser === true) {
        throw new Error("Expected builtin browser tools to remain disabled in standalone mode");
      }
    }
  } finally {
    await client.close().catch(() => undefined);
  }
}

export async function resolveExtractedStandaloneRuntimeDir(runtimeRoot: string): Promise<string> {
  const entries = await readdir(runtimeRoot, { withFileTypes: true });
  const dirNames = entries
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort((a, b) => a.localeCompare(b));
  if (dirNames.length === 0) {
    throw new Error(`No extracted runtime directory found under ${runtimeRoot}`);
  }
  for (const name of dirNames) {
    const candidate = path.join(runtimeRoot, name);
    const markerPath = path.join(candidate, "tether-standalone-runtime.json");
    const hasMarker = await stat(markerPath).then(
      (info) => info.isFile(),
      () => false,
    );
    if (hasMarker) {
      return candidate;
    }
  }
  throw new Error(
    `No extracted runtime directory containing tether-standalone-runtime.json found under ${runtimeRoot} (checked: ${dirNames.join(", ")})`,
  );
}

async function verifyExtractedStandaloneRuntime(homeDir: string): Promise<string> {
  const runtimeRoot = path.join(homeDir, "runtime");
  const activeDir = await resolveExtractedStandaloneRuntimeDir(runtimeRoot);
  const builtinPluginDir = path.join(activeDir, "builtin-plugins", REQUIRED_PLUGIN_ID);
  const tetherPluginDir = path.join(activeDir, "tether-plugin");

  if (existsSync(path.join(activeDir, "builtin-plugins"))) {
    const allBuiltinFiles = await listFilesRecursive(path.join(activeDir, "builtin-plugins"));
    const leakedTs = allBuiltinFiles.filter((rel) => /\.tsx?$/iu.test(rel));
    if (leakedTs.length > 0) {
      throw new Error(`Extracted builtin-plugins leaked TS sources: ${leakedTs.join(", ")}`);
    }
  }

  let verifiedPluginDir: string | null = null;
  if (existsSync(path.join(tetherPluginDir, "paseo-plugin.bundles.json"))) {
    await assertPackagedPluginZeroSource(tetherPluginDir);
    verifiedPluginDir = tetherPluginDir;
  } else if (existsSync(path.join(builtinPluginDir, "paseo-plugin.bundles.json"))) {
    await assertPackagedPluginZeroSource(builtinPluginDir);
    verifiedPluginDir = builtinPluginDir;
  }
  if (!verifiedPluginDir) {
    throw new Error(`Missing extracted ${REQUIRED_PLUGIN_ID} bundle under ${activeDir}`);
  }
  return verifiedPluginDir;
}

async function runStandaloneSmoke(
  binaryPath: string,
  timeoutMs: number,
): Promise<Record<string, unknown>> {
  const { chromium, WsCtor, DaemonClient } = await loadSmokeDependencies();
  const executablePath = findBrowserExecutable();
  const tmpRoot = await mkdtemp(path.join(os.tmpdir(), "tether-ui-smoke-"));
  const homeDir = path.join(tmpRoot, "home");
  const workDir = path.join(tmpRoot, "work");
  const copiedBin = path.join(workDir, path.basename(binaryPath));
  let proc: ChildProcess | null = null;
  let browser: PlaywrightBrowserLike | null = null;
  const diag = createBoundedDiagnosticBuffer();

  try {
    await mkdir(workDir, { recursive: true });
    await copyFile(binaryPath, copiedBin);
    if (process.platform !== "win32") {
      await chmod(copiedBin, 0o755);
    }

    const port = await reserveSafeEphemeralPort();
    const baseUrl = `http://127.0.0.1:${String(port)}`;
    const childEnv: NodeJS.ProcessEnv = { ...process.env, PASEO_HOME: homeDir };
    delete childEnv.PASEO_LISTEN;
    delete childEnv.TETHER_DEV;

    proc = spawn(
      copiedBin,
      ["serve", "--foreground", "--no-open", "--listen", `127.0.0.1:${String(port)}`],
      {
        cwd: workDir,
        env: childEnv,
        detached: process.platform !== "win32",
        stdio: ["ignore", "pipe", "pipe"],
        shell: false,
      },
    );
    attachDiagnosticDrain(proc, diag);

    await pollHttpOk(`${baseUrl}/api/status`, timeoutMs);
    const patchSrc = await verifyWebBrandingResponses(baseUrl);

    browser = await chromium.launch({
      headless: true,
      ...(executablePath ? { executablePath } : {}),
      ...(process.platform === "linux" ? { args: ["--no-sandbox", "--disable-gpu"] } : {}),
    });
    const page = await browser.newPage();
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => {
      pageErrors.push(err.message);
    });
    await page.goto(`${baseUrl}/`, { waitUntil: "domcontentloaded" });
    const title = await page.title();
    if (title !== "Tether") {
      throw new Error(`Expected page title "Tether", got ${JSON.stringify(title)}`);
    }
    if (pageErrors.length > 0) {
      throw new Error(`Uncaught pageerror(s): ${pageErrors.join("; ")}`);
    }

    await verifyDaemonRpc(DaemonClient, WsCtor, port, timeoutMs, {
      checkBrowserToolsDisabled: true,
    });
    const verifiedPluginDir = await verifyExtractedStandaloneRuntime(homeDir);

    return {
      ok: true,
      mode: "standalone",
      port,
      browserExecutable: executablePath ?? "playwright-default",
      title,
      i18nPatchSrc: patchSrc,
      pluginDirVerified: path.basename(verifiedPluginDir),
      pageErrors: 0,
    };
  } catch (error) {
    const detail = diag.read();
    const msg = error instanceof Error ? error.message : String(error);
    throw new Error(detail ? `${msg}\nDaemon output:\n${detail}` : msg, { cause: error });
  } finally {
    await browser?.close().catch(() => undefined);
    const daemonPid = await readDaemonPidFile(homeDir);
    await terminateProcessTree(daemonPid ?? undefined);
    if (proc?.pid && proc.pid !== daemonPid) {
      await terminateProcessTree(proc.pid);
    }
    await finalizeChildProcess(proc);
    await removeSmokeTempDir(tmpRoot);
  }
}

function resolveDesktopResourcesAndBinary(appDir: string): {
  resourcesDir: string;
  executablePath: string;
} {
  if (process.platform === "darwin") {
    const nestedApp = path.join(appDir, "Tether.app");
    const appBundle = existsSync(nestedApp) ? nestedApp : appDir;
    return {
      resourcesDir: path.join(appBundle, "Contents", "Resources"),
      executablePath: path.join(appBundle, "Contents", "MacOS", "Tether"),
    };
  }
  const exeName = process.platform === "win32" ? "Tether.exe" : "Tether";
  return {
    resourcesDir: path.join(appDir, "resources"),
    executablePath: path.join(appDir, exeName),
  };
}

export function buildDesktopSmokeEnv(
  tmpRoot: string,
  homeDir: string,
  listenPort: number,
  baseEnv: NodeJS.ProcessEnv = process.env,
  options?: { cdpPort?: number; platform?: NodeJS.Platform },
): NodeJS.ProcessEnv {
  const sanitized: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(baseEnv)) {
    const upper = key.toUpperCase();
    if (upper.startsWith("PASEO_") || upper === "ELECTRON_RUN_AS_NODE") {
      continue;
    }
    sanitized[key] = value;
  }
  const env: NodeJS.ProcessEnv = {
    ...sanitized,
    HOME: homeDir,
    USERPROFILE: homeDir,
    APPDATA: path.join(tmpRoot, "appdata"),
    LOCALAPPDATA: path.join(tmpRoot, "localappdata"),
    XDG_CONFIG_HOME: path.join(tmpRoot, "xdg-config"),
    PASEO_HOME: homeDir,
    PASEO_ELECTRON_USER_DATA_DIR: path.join(tmpRoot, "user-data"),
    PASEO_LISTEN: `127.0.0.1:${String(listenPort)}`,
    PASEO_DISABLE_SINGLE_INSTANCE_LOCK: "1",
  };
  if (
    typeof options?.cdpPort === "number" &&
    Number.isInteger(options.cdpPort) &&
    options.cdpPort > 0
  ) {
    const targetPlatform = options.platform ?? process.platform;
    const extraFlags = targetPlatform === "linux" ? " --no-sandbox --disable-gpu" : "";
    env.PASEO_ELECTRON_FLAGS = `--remote-debugging-address=127.0.0.1 --remote-debugging-port=${String(options.cdpPort)}${extraFlags}`;
  }
  return env;
}

export async function waitForDesktopPage(
  browser: Pick<PlaywrightBrowserLike, "contexts">,
  options: {
    statusUrl?: string;
    timeoutMs: number;
    settleMs?: number;
    fetchImpl?: (url: string) => Promise<{ status: number }>;
  },
): Promise<{ title: string; pageErrors: string[] }> {
  const deadline = Date.now() + options.timeoutMs;
  const settleMs = options.settleMs ?? 150;
  const fetchImpl = options.fetchImpl ?? fetch;
  const attachedPages = new WeakSet<object>();
  const attachedContexts = new WeakSet<object>();
  const pageErrors: string[] = [];
  let statusReady = !options.statusUrl;

  const attachPage = (page: PlaywrightPageLike) => {
    if (attachedPages.has(page)) return;
    attachedPages.add(page);
    page.on("pageerror", (err) => {
      pageErrors.push(err.message);
    });
  };
  const syncContexts = () => {
    for (const ctx of browser.contexts()) {
      if (!attachedContexts.has(ctx)) {
        attachedContexts.add(ctx);
        ctx.on?.("page", attachPage);
      }
      for (const page of ctx.pages()) {
        attachPage(page);
      }
    }
  };
  const findReadyTitle = async (): Promise<boolean> => {
    for (const ctx of browser.contexts()) {
      for (const page of ctx.pages()) {
        if ((await page.title().catch(() => "")) === "Tether") {
          return true;
        }
      }
    }
    return false;
  };

  while (Date.now() < deadline) {
    syncContexts();
    if (!statusReady && options.statusUrl) {
      statusReady = await fetchImpl(options.statusUrl).then(
        (res) => res.status === 200,
        () => false,
      );
    }
    if (statusReady && (await findReadyTitle())) {
      await sleepMs(settleMs);
      syncContexts();
      if (pageErrors.length > 0) {
        throw new Error(`Uncaught desktop pageerror(s): ${pageErrors.join("; ")}`);
      }
      return { title: "Tether", pageErrors };
    }
    await sleepMs(200);
  }
  const errSuffix = pageErrors.length > 0 ? ` (pageerrors: ${pageErrors.join("; ")})` : "";
  throw new Error(`Timed out waiting for packaged desktop window with title "Tether"${errSuffix}`);
}

async function runDesktopSmoke(
  appDir: string,
  timeoutMs: number,
): Promise<Record<string, unknown>> {
  const { chromium, WsCtor, DaemonClient } = await loadSmokeDependencies();
  const { resourcesDir, executablePath } = resolveDesktopResourcesAndBinary(appDir);
  if (!existsSync(executablePath)) {
    throw new Error(`Missing packaged desktop executable: ${executablePath}`);
  }
  const pluginDir = path.join(resourcesDir, "tether", "plugin");
  await assertPackagedPluginZeroSource(pluginDir, { strictFiles: true });

  const nativePath = path.join(
    resourcesDir,
    "tether",
    "native",
    `tether-host-core.${process.platform}-${process.arch}.node`,
  );
  if (!existsSync(nativePath)) {
    throw new Error(`Missing packaged native addon: ${nativePath}`);
  }

  const tmpRoot = await mkdtemp(path.join(os.tmpdir(), "tether-desktop-smoke-"));
  const homeDir = path.join(tmpRoot, "home");
  let proc: ChildProcess | null = null;
  let browser: PlaywrightBrowserLike | null = null;
  let desktopEnv: NodeJS.ProcessEnv = process.env;
  const diag = createBoundedDiagnosticBuffer();

  try {
    await Promise.all([
      mkdir(homeDir, { recursive: true }),
      mkdir(path.join(tmpRoot, "appdata"), { recursive: true }),
      mkdir(path.join(tmpRoot, "localappdata"), { recursive: true }),
      mkdir(path.join(tmpRoot, "xdg-config"), { recursive: true }),
      mkdir(path.join(tmpRoot, "user-data"), { recursive: true }),
    ]);
    const listenPort = await reserveSafeEphemeralPort();
    const cdpPort = await reserveSafeEphemeralPort();
    await writeFile(
      path.join(homeDir, "config.json"),
      JSON.stringify({
        version: 1,
        daemon: { listen: `127.0.0.1:${String(listenPort)}`, relay: { enabled: false } },
        pluginsEnabled: true,
      }),
      "utf8",
    );

    const launchArgs = process.platform === "linux" ? ["--no-sandbox", "--disable-gpu"] : [];
    desktopEnv = buildDesktopSmokeEnv(tmpRoot, homeDir, listenPort, process.env, { cdpPort });
    proc = spawn(executablePath, launchArgs, {
      env: desktopEnv,
      detached: process.platform !== "win32",
      stdio: ["ignore", "pipe", "pipe"],
      shell: false,
    });
    attachDiagnosticDrain(proc, diag);

    await pollHttpOk(`http://127.0.0.1:${String(cdpPort)}/json/version`, timeoutMs, proc);
    browser = await chromium.connectOverCDP(`http://127.0.0.1:${String(cdpPort)}`);
    const win = await waitForDesktopPage(browser, {
      statusUrl: `http://127.0.0.1:${String(listenPort)}/api/status`,
      timeoutMs,
    });

    await verifyDaemonRpc(DaemonClient, WsCtor, listenPort, timeoutMs, {
      checkBrowserToolsDisabled: false,
    });

    return {
      ok: true,
      mode: "desktop",
      listenPort,
      cdpPort,
      title: win.title,
      pageErrors: 0,
    };
  } catch (error) {
    const existingDaemonLog = await readLogTail(path.join(homeDir, "daemon.log"));
    const directProbeDetail = existingDaemonLog
      ? undefined
      : runDirectDaemonDiagnosticProbe(executablePath, resourcesDir, homeDir, desktopEnv);
    const detail = await formatDesktopErrorDetail(diag.read(), tmpRoot, homeDir, directProbeDetail);
    const msg = error instanceof Error ? error.message : String(error);
    const fullMessage = detail ? `${msg}\n${detail}` : msg;
    process.stderr.write(`[ci-ui-smoke] Desktop smoke failure:\n${fullMessage}\n`);
    throw new Error(fullMessage, { cause: error });
  } finally {
    await browser?.close().catch(() => undefined);
    const daemonPid = await readDaemonPidFile(homeDir);
    await terminateProcessTree(daemonPid ?? undefined);
    if (proc?.pid && proc.pid !== daemonPid) {
      await terminateProcessTree(proc.pid);
    }
    await finalizeChildProcess(proc);
    await removeSmokeTempDir(tmpRoot);
  }
}

async function main(): Promise<void> {
  const args = parseCiUiSmokeArgs(process.argv.slice(2));
  if (args.dryCheck) {
    const deps = await loadSmokeDependencies();
    const browserExecutable = findBrowserExecutable();
    process.stdout.write(
      `${JSON.stringify(
        {
          ok: true,
          mode: "dry-check",
          playwrightLoaded: Boolean(deps.chromium),
          wsLoaded: Boolean(deps.WsCtor),
          daemonClientLoaded: Boolean(deps.DaemonClient),
          browserExecutable,
        },
        null,
        2,
      )}\n`,
    );
    return;
  }

  const result =
    args.mode === "standalone"
      ? await runStandaloneSmoke(args.binaryPath!, args.timeoutMs)
      : await runDesktopSmoke(args.appDir!, args.timeoutMs);
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
}

const isMain =
  (import.meta as ImportMeta & { main?: boolean }).main === true ||
  (typeof process.argv[1] === "string" &&
    path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url)));

if (isMain) {
  await main();
}
