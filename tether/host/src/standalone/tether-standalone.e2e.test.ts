import { execFile, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { createServer } from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";
import vm from "node:vm";
import { brotliDecompressSync, gunzipSync } from "node:zlib";
import { afterEach, describe, expect, it } from "vitest";

const execFileAsync = promisify(execFile);
const nodeRequire = createRequire(import.meta.url);

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(TEST_DIR, "..", "..", "..");
const REPO_ROOT = path.resolve(EXT_ROOT, "..");
const BRAND_DIR = path.join(EXT_ROOT, "targets", "brand");
const BRAND_ASSETS_DIR = path.join(BRAND_DIR, "assets");
const BRAND_SCRIPT_CJS = path.join(BRAND_DIR, "brand-web-ui.cjs");
const AFTER_PACK_CJS = path.join(EXT_ROOT, "targets", "desktop", "after-pack.cjs");
const STANDALONE_RUNTIME_TS = path.join(EXT_ROOT, "targets", "standalone", "standalone-runtime.ts");
const STANDALONE_ENTRY_TS = path.join(EXT_ROOT, "targets", "standalone", "standalone-entry.ts");
const STANDALONE_ROLES_TS = path.join(EXT_ROOT, "targets", "standalone", "standalone-roles.ts");
const AOT_SHIMS_TS = path.join(EXT_ROOT, "targets", "standalone", "aot-shims.ts");
const BUILD_STANDALONE_SCRIPT = path.join(EXT_ROOT, "scripts", "build-standalone.ts");

interface BrandWebUiModule {
  DEFAULT_I18N_PATCHES_DIR: string;
  loadI18nPatches(i18nPatchesDir?: string): Record<string, Record<string, string>>;
  buildI18nPatchRuntimeScript(patchesByLocale: Record<string, Record<string, string>>): string;
  brandHtmlDocument(
    html: string,
    brandName?: string,
    options?: { i18nPatchScriptSrc?: string | null },
  ): string;
  applyInPlaceWebUiBranding(options: {
    targetDistDir: string;
    brandAssetsDir?: string;
    brandName?: string;
    i18nPatchesDir?: string | null;
    precompress?: boolean;
    brotliQuality?: number;
  }): {
    targetDistDir: string;
    htmlFiles: number;
    compressedFiles: number;
    i18nPatchFile: string | null;
  };
  stageBrandedWebUi(options: {
    sourceDistDir: string;
    targetDistDir: string;
    brandAssetsDir?: string;
    brandName?: string;
    i18nPatchesDir?: string | null;
    precompress?: boolean;
    brotliQuality?: number;
  }): {
    targetDistDir: string;
    htmlFiles: number;
    compressedFiles: number;
    i18nPatchFile: string | null;
  };
}

interface AfterPackModule {
  default(context: {
    appOutDir: string;
    electronPlatformName: string;
    arch: number;
  }): Promise<void>;
}

interface StandaloneRuntimePaths {
  runtimeDir: string;
  webUiDir: string;
  hostEntry: string;
  pluginDir: string;
  rtmuxdPath: string;
  cliEntry: string;
  supervisorEntry: string;
  daemonControlEntry: string;
}

interface RuntimeArchiveEntry {
  path: string;
  data: Uint8Array;
  mode?: number;
}

interface StandaloneRuntimeModule {
  RUNTIME_MARKER_FILE: string;
  buildStandaloneRuntimePaths(runtimeDir: string): Record<string, string>;
  restoreAotChildRoleEnv(runtimeDir: string, env: Record<string, string | undefined>): void;
  resolveActiveTerminalWorkerAssetsDir(
    homeDir: string,
    restArgs: readonly string[],
    fallbackAssetsDir: string,
  ): string;
  extractStandaloneRuntime(options: {
    homeDir: string;
    version: string;
    payloadHash: string;
    files?: readonly RuntimeArchiveEntry[];
    loadFiles?: () => Promise<readonly RuntimeArchiveEntry[]>;
  }): Promise<{
    runtimeDir: string;
    extracted: boolean;
    prunedDirs: string[];
    paths: StandaloneRuntimePaths;
  }>;
  prepareStandaloneEnvironment(options: {
    env: Record<string, string | undefined>;
    homedir: string;
    runtimePaths: StandaloneRuntimePaths;
    aotMode?: boolean;
  }): {
    appName: string;
    homeDir: string;
    configPath: string;
    seeded: boolean;
    defaultListen: string;
    disableBuiltinBrowserTools: boolean;
    envPatch: Record<string, string>;
  };
  resolveAppWindowCommand(
    url: string,
    options?: {
      platform?: NodeJS.Platform;
      which?: (cmd: string) => string | null;
      exists?: (candidatePath: string) => boolean;
      env?: Record<string, string | undefined>;
    },
  ): { command: string; args: string[]; shell: false } | null;
  openStandaloneAppWindow(
    url: string,
    options?: {
      platform?: NodeJS.Platform;
      which?: (cmd: string) => string | null;
      exists?: (candidatePath: string) => boolean;
      env?: Record<string, string | undefined>;
    },
  ): boolean;
  tryDispatchChildInvocation(
    args: readonly string[],
    deps?: {
      cwd?: string;
      env?: Record<string, string | undefined>;
      loadScript?: (scriptPath: string) => Promise<unknown>;
      evalCode?: (
        code: string,
        options: { isModule: boolean; restArgs: string[] },
      ) => Promise<void>;
    },
  ): Promise<
    | { handled: false }
    | { handled: true; mode: "eval" }
    | { handled: true; mode: "script"; scriptPath: string; scriptArgs: string[] }
  >;
}

interface StandaloneEntryModule {
  formatBrowserUrl(listen: string): string | null;
}

interface BuildStandaloneModule {
  normalizeArchiveEntryMode(relPath: string, statMode: number): number;
  resolveDefaultPrivateMapPath(outPath: string): string;
  assertZeroSidecarEntries(entries: readonly RuntimeArchiveEntry[]): void;
  relocatePrivateMapFiles(
    outPath: string,
    targetMapPath: string,
    deps?: {
      rename?: (src: string, dest: string) => Promise<void>;
      copyFile?: (src: string, dest: string) => Promise<void>;
      rm?: (target: string, options?: { force?: boolean }) => Promise<void>;
    },
  ): Promise<string>;
}

interface StandaloneRolesModule {
  runStandaloneRoles(options: {
    version: string;
    payloadHash: string;
    args?: readonly string[];
    env?: Record<string, string | undefined>;
    homedir?: string;
    embeddedHostModule: Record<string, unknown>;
    loadPayloadArchive: () => Promise<Uint8Array>;
    loadSupervisor: () => Promise<unknown>;
    loadDaemonWorker: () => Promise<unknown>;
    loadTerminalWorker: () => Promise<unknown>;
    loadDaemonControl: () => Promise<unknown>;
    loadCli: () => Promise<unknown>;
  }): Promise<void>;
}

interface AotShimsModule {
  transformTerminalWorkerRuntimeSource(source: string, filePath?: string): string;
}

interface BrowserToolProbeScenarioResult {
  startupConfig: {
    tools?: { groups?: { browser?: boolean } };
    browserTools?: { enabled?: boolean };
  };
  startupBrowserTools: string[];
  afterReloadConfig: {
    tools?: { groups?: { browser?: boolean } };
    browserTools?: { enabled?: boolean };
  };
  afterPatchConfig: {
    tools?: { groups?: { browser?: boolean } };
    browserTools?: { enabled?: boolean };
    autoArchiveAfterMerge?: boolean;
  };
  afterPatchBrowserTools: string[];
}

function closeServerAsync(server: ReturnType<typeof createServer>): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((err) => {
      if (err) {
        reject(err);
        return;
      }
      resolve();
    });
  });
}

async function reserveFreeLoopbackPort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address();
  await closeServerAsync(server);
  if (!addr || typeof addr === "string") {
    throw new Error("Missing TCP address");
  }
  return addr.port;
}

async function forceKillPidFile(pidPath: string): Promise<void> {
  if (!existsSync(pidPath)) {
    return;
  }
  try {
    const raw = JSON.parse(await readFile(pidPath, "utf8")) as { pid?: number };
    if (typeof raw.pid !== "number" || raw.pid <= 0) {
      return;
    }
    if (process.platform === "win32") {
      await execFileAsync("taskkill", ["/PID", String(raw.pid), "/T", "/F"]).catch(() => undefined);
    } else {
      process.kill(raw.pid, "SIGKILL");
    }
  } catch {
    // Ignore cleanup errors for already-exited PIDs.
  }
}

function sha256Hex(data: Buffer | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

async function snapshotDirHashes(rootDir: string): Promise<Map<string, string>> {
  const out = new Map<string, string>();
  async function walk(current: string): Promise<void> {
    const entries = await readdir(current, { withFileTypes: true });
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        await walk(full);
      } else if (entry.isFile()) {
        const rel = path.relative(rootDir, full).replaceAll("\\", "/");
        out.set(rel, sha256Hex(await readFile(full)));
      }
    }
  }
  await walk(rootDir);
  return out;
}

function spawnReadFd3Json(
  command: string,
  args: string[],
  env: NodeJS.ProcessEnv,
): Promise<{ pid: number; exitCode: number | null; stderr: string; fd3: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      env,
      stdio: ["ignore", "pipe", "pipe", "pipe"],
      shell: false,
    });
    const childPid = child.pid ?? -1;
    let stderr = "";
    let fd3 = "";
    child.stderr?.setEncoding("utf8");
    child.stderr?.on("data", (chunk: string) => {
      stderr += chunk;
    });
    const fd3Stream = child.stdio[3] as NodeJS.ReadableStream | null;
    if (fd3Stream) {
      fd3Stream.setEncoding("utf8");
      fd3Stream.on("data", (chunk: string) => {
        fd3 += chunk;
      });
    }
    child.once("error", reject);
    child.once("close", (exitCode) => {
      resolve({ pid: childPid, exitCode, stderr, fd3 });
    });
  });
}

async function createSyntheticAppDist(dir: string): Promise<void> {
  await mkdir(path.join(dir, "sub"), { recursive: true });
  await writeFile(
    path.join(dir, "index.html"),
    [
      "<!doctype html>",
      '<html><head><meta charset="utf-8" />',
      '<meta name="apple-mobile-web-app-title" content="Paseo" />',
      "<title>Paseo</title></head>",
      '<body><div id="root"></div></body></html>',
      "",
    ].join("\n"),
    "utf8",
  );
  await writeFile(
    path.join(dir, "sub", "page.html"),
    '<!doctype html><html><head><meta charset="utf-8" /></head><body>sub</body></html>\n',
    "utf8",
  );
  await writeFile(path.join(dir, "index.html.br"), "stale-br", "utf8");
  await writeFile(path.join(dir, "index.html.gz"), "stale-gz", "utf8");
  await writeFile(
    path.join(dir, "manifest.json"),
    JSON.stringify({ name: "Paseo", short_name: "Paseo", start_url: "/" }, null, 2),
    "utf8",
  );
  await writeFile(path.join(dir, "app.js"), "console.log('tether-web-asset');\n", "utf8");
  await writeFile(path.join(dir, "styles.css"), "body{background:#111;color:#eee;}\n", "utf8");
  await writeFile(
    path.join(dir, "logo.svg"),
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"></svg>\n',
    "utf8",
  );
  await writeFile(path.join(dir, "apple-touch-icon.png"), "placeholder-apple", "utf8");
  await writeFile(path.join(dir, "pwa-icon-192.png"), "placeholder-192", "utf8");
  await writeFile(path.join(dir, "128x128.png"), "placeholder-128", "utf8");
}

function buildBrowserToolsProbeScript(): string {
  const serverDistBase = path.join(REPO_ROOT, "packages", "server", "dist", "server", "server");
  const bootstrapUrl = pathToFileURL(path.join(serverDistBase, "bootstrap.js")).href;
  const configUrl = pathToFileURL(path.join(serverDistBase, "config.js")).href;
  const builtinUrl = pathToFileURL(
    path.join(serverDistBase, "plugins", "builtin", "index.js"),
  ).href;
  const clientNodeUrl = pathToFileURL(
    path.join(REPO_ROOT, "packages", "client", "dist", "node", "index.js"),
  ).href;
  const serverPkgJson = path.join(REPO_ROOT, "packages", "server", "package.json");

  return [
    'import { mkdtemp, rm, writeFile } from "node:fs/promises";',
    'import { createRequire } from "node:module";',
    'import os from "node:os";',
    'import path from "node:path";',
    `import { createPaseoDaemon } from ${JSON.stringify(bootstrapUrl)};`,
    `import { loadConfig } from ${JSON.stringify(configUrl)};`,
    `import { BuiltinPluginLoader } from ${JSON.stringify(builtinUrl)};`,
    `import { createHostClient } from ${JSON.stringify(clientNodeUrl)};`,
    `const req = createRequire(${JSON.stringify(serverPkgJson)});`,
    'const pino = req("pino");',
    "async function runScenario(disableEnv) {",
    '  const home = await mkdtemp(path.join(os.tmpdir(), "tether-browser-gate-"));',
    '  const cfgPath = path.join(home, "config.json");',
    "  const prev = process.env.TETHER_DISABLE_BUILTIN_BROWSER_TOOLS;",
    "  const enabledJson = JSON.stringify({",
    '    daemon: { listen: "127.0.0.1:0", tools: { enabled: true, groups: { browser: true } }, browserTools: { enabled: true } },',
    "  });",
    "  let client = null;",
    "  let daemon = null;",
    "  try {",
    '    await writeFile(cfgPath, enabledJson, "utf8");',
    '    if (disableEnv) process.env.TETHER_DISABLE_BUILTIN_BROWSER_TOOLS = "1";',
    "    else delete process.env.TETHER_DISABLE_BUILTIN_BROWSER_TOOLS;",
    "    const cfg = loadConfig(home);",
    '    daemon = await createPaseoDaemon(cfg, pino({ level: "silent" }), {',
    "      builtinPlugins: new BuiltinPluginLoader(undefined, []),",
    "      lazyTerminalWorker: true,",
    "      virtualHostProviders: [],",
    "    });",
    "    await daemon.start();",
    "    const target = daemon.getListenTarget();",
    '    if (!target || target.type !== "tcp") throw new Error("Expected TCP listen target");',
    '    client = createHostClient(`127.0.0.1:${target.port}`, { clientId: "tether-browser-gate-probe", appVersion: "0.23.2" });',
    "    await client.connect();",
    "    const listBrowserTools = () => {",
    "      const factory = daemon.agentManager.paseoToolCatalogFactory;",
    '      if (typeof factory !== "function") throw new Error("Missing paseoToolCatalogFactory");',
    '      const catalog = factory({ callerAgentId: "probe-agent", paseoToolPolicy: {} });',
    '      return [...catalog.tools.keys()].filter((name) => name.startsWith("browser_")).sort();',
    "    };",
    "    const startupConfig = (await client.getDaemonConfig()).config;",
    "    const startupBrowserTools = listBrowserTools();",
    '    await writeFile(cfgPath, enabledJson, "utf8");',
    "    await client.reloadDaemonConfig();",
    "    const afterReloadConfig = (await client.getDaemonConfig()).config;",
    "    await client.patchDaemonConfig({ autoArchiveAfterMerge: true, tools: { groups: { browser: true } }, browserTools: { enabled: true } });",
    "    const afterPatchConfig = (await client.getDaemonConfig()).config;",
    "    const afterPatchBrowserTools = listBrowserTools();",
    "    return { startupConfig, startupBrowserTools, afterReloadConfig, afterPatchConfig, afterPatchBrowserTools };",
    "  } finally {",
    "    if (client) await client.close().catch(() => undefined);",
    "    if (daemon) await daemon.stop().catch(() => undefined);",
    "    if (prev === undefined) delete process.env.TETHER_DISABLE_BUILTIN_BROWSER_TOOLS;",
    "    else process.env.TETHER_DISABLE_BUILTIN_BROWSER_TOOLS = prev;",
    "    await rm(home, { recursive: true, force: true });",
    "  }",
    "}",
    "const gated = await runScenario(true);",
    "const control = await runScenario(false);",
    "process.stdout.write(JSON.stringify({ gated, control }));",
    "",
  ].join("\n");
}

describe("W10B brand staging, standalone packaging, and browser-tools gate", () => {
  const tempDirs: string[] = [];

  async function makeTempDir(prefix: string): Promise<string> {
    const dir = await mkdtemp(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(async () => {
    while (tempDirs.length > 0) {
      await rm(tempDirs.pop()!, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  it("brands a staged web-ui copy without mutating sourceDistDir and brands packaged app-dist in afterPack", async () => {
    const brandMod = nodeRequire(BRAND_SCRIPT_CJS) as BrandWebUiModule;
    const sourceDistDir = await makeTempDir("tether-brand-src-");
    const targetDistDir = await makeTempDir("tether-brand-dst-");
    await createSyntheticAppDist(sourceDistDir);
    const sourceBefore = await snapshotDirHashes(sourceDistDir);

    const brandRes = brandMod.stageBrandedWebUi({
      sourceDistDir,
      targetDistDir,
      brandAssetsDir: BRAND_ASSETS_DIR,
      precompress: true,
    });

    const sourceAfter = await snapshotDirHashes(sourceDistDir);
    expect([...sourceAfter.entries()]).toEqual([...sourceBefore.entries()]);

    expect(brandRes.i18nPatchFile).toMatch(/^tether-i18n-patch\.[0-9a-f]{16}\.js$/u);
    const patchFile = brandRes.i18nPatchFile!;
    const patchTag = `<script src="/${patchFile}"></script>`;

    const indexHtml = await readFile(path.join(targetDistDir, "index.html"), "utf8");
    expect(indexHtml).toContain("<title>Tether</title>");
    expect(indexHtml).toMatch(/<meta\s+name="application-name"\s+content="Tether"\s*\/?>/iu);
    expect(indexHtml).toMatch(
      /<meta\s+name="apple-mobile-web-app-title"\s+content="Tether"\s*\/?>/iu,
    );
    expect(indexHtml).toContain(patchTag);
    expect(indexHtml.indexOf(patchTag)).toBeLessThan(indexHtml.indexOf("</head>"));
    expect(indexHtml).toContain("</head>");
    await expect(stat(path.join(targetDistDir, "index.html.br"))).rejects.toThrow();
    await expect(stat(path.join(targetDistDir, "index.html.gz"))).rejects.toThrow();

    const subHtml = await readFile(path.join(targetDistDir, "sub", "page.html"), "utf8");
    expect(subHtml).toContain("<title>Tether</title>");
    expect(subHtml).toContain(patchTag);
    expect(subHtml.indexOf(patchTag)).toBeLessThan(subHtml.indexOf("</head>"));
    expect(subHtml).toContain("</head>");

    const manifestRaw = await readFile(path.join(targetDistDir, "manifest.json"));
    const manifestJson = JSON.parse(manifestRaw.toString("utf8")) as {
      name: string;
      short_name: string;
    };
    expect(manifestJson.name).toBe("Tether");
    expect(manifestJson.short_name).toBe("Tether");
    expect(
      brotliDecompressSync(await readFile(path.join(targetDistDir, "manifest.json.br"))),
    ).toEqual(manifestRaw);
    expect(gunzipSync(await readFile(path.join(targetDistDir, "manifest.json.gz")))).toEqual(
      manifestRaw,
    );

    const iconIco = await readFile(path.join(BRAND_ASSETS_DIR, "icon.ico"));
    const icon128 = await readFile(path.join(BRAND_ASSETS_DIR, "128x128.png"));
    const iconPng = await readFile(path.join(BRAND_ASSETS_DIR, "icon.png"));
    expect(await readFile(path.join(targetDistDir, "favicon.ico"))).toEqual(iconIco);
    expect(await readFile(path.join(targetDistDir, "128x128.png"))).toEqual(icon128);
    expect(await readFile(path.join(targetDistDir, "apple-touch-icon.png"))).toEqual(iconPng);
    expect(await readFile(path.join(targetDistDir, "pwa-icon-192.png"))).toEqual(iconPng);

    for (const asset of ["app.js", "styles.css", "logo.svg", "favicon.ico", patchFile]) {
      const original = await readFile(path.join(targetDistDir, asset));
      expect(brotliDecompressSync(await readFile(path.join(targetDistDir, `${asset}.br`)))).toEqual(
        original,
      );
      expect(gunzipSync(await readFile(path.join(targetDistDir, `${asset}.gz`)))).toEqual(original);
    }

    const afterPack = nodeRequire(AFTER_PACK_CJS) as AfterPackModule;
    const appOutDir = await makeTempDir("tether-afterpack-brand-");
    const appDistDir = path.join(appOutDir, "resources", "app-dist");
    await createSyntheticAppDist(appDistDir);
    await afterPack.default({ appOutDir, electronPlatformName: "win32", arch: 1 });
    const packedIndex = await readFile(path.join(appDistDir, "index.html"), "utf8");
    expect(packedIndex).toContain("<title>Tether</title>");
    expect(packedIndex).toContain(patchTag);
    expect((await stat(path.join(appDistDir, patchFile))).isFile()).toBe(true);
    expect(packedIndex).toContain("</head>");
  });

  it("extracts standalone runtime atomically with cache reuse, pruning, traversal rejection, and cold config seeding", async () => {
    const runtimeMod = (await import(
      pathToFileURL(STANDALONE_RUNTIME_TS).href
    )) as StandaloneRuntimeModule;

    const fakeHomeRoot = await makeTempDir("tether-standalone-home-");
    const tetherHome = path.join(fakeHomeRoot, ".tether");
    const staleDir = path.join(tetherHome, "runtime", "0.0.1-000000000000");
    await mkdir(staleDir, { recursive: true });
    await writeFile(
      path.join(staleDir, runtimeMod.RUNTIME_MARKER_FILE),
      JSON.stringify({ version: "0.0.1", payloadHash: "000000000000" }),
      "utf8",
    );

    const payloadHash = sha256Hex(Buffer.from("standalone-payload-v1", "utf8"));
    const first = await runtimeMod.extractStandaloneRuntime({
      homeDir: tetherHome,
      version: "0.23.2",
      payloadHash,
      files: [{ path: "web-ui/index.html", data: Buffer.from("<title>Tether</title>") }],
    });
    expect(first.extracted).toBe(true);
    expect(first.prunedDirs).toContain(staleDir);
    expect(existsSync(staleDir)).toBe(false);
    expect(existsSync(path.join(first.runtimeDir, runtimeMod.RUNTIME_MARKER_FILE))).toBe(true);

    const second = await runtimeMod.extractStandaloneRuntime({
      homeDir: tetherHome,
      version: "0.23.2",
      payloadHash,
      files: [{ path: "web-ui/index.html", data: Buffer.from("<title>Tether</title>") }],
    });
    expect(second.extracted).toBe(false);
    expect(second.runtimeDir).toBe(first.runtimeDir);

    await expect(
      runtimeMod.extractStandaloneRuntime({
        homeDir: tetherHome,
        version: "0.23.2",
        payloadHash: sha256Hex(Buffer.from("traversal-payload", "utf8")),
        files: [{ path: "../escape.txt", data: Buffer.from("boom") }],
      }),
    ).rejects.toThrow();

    const prodHomeRoot = await makeTempDir("tether-env-prod-");
    const prod = runtimeMod.prepareStandaloneEnvironment({
      env: {},
      homedir: prodHomeRoot,
      runtimePaths: first.paths,
    });
    expect(prod.homeDir).toBe(path.join(prodHomeRoot, ".tether"));
    expect(prod.seeded).toBe(true);
    expect(prod.defaultListen).toBe("127.0.0.1:6777");
    expect(prod.disableBuiltinBrowserTools).toBe(true);
    expect(prod.envPatch.PASEO_TEST_APP_NAME).toBe("Tether");
    expect(prod.envPatch.TETHER_DISABLE_BUILTIN_BROWSER_TOOLS).toBe("1");
    expect(prod.envPatch.PASEO_WEB_UI_ENABLED).toBe("true");
    expect(prod.envPatch.PASEO_WEB_UI_DIST_DIR).toBe(first.paths.webUiDir);
    expect(prod.envPatch.PASEO_EXT_SSH_ENTRY).toBe(first.paths.hostEntry);
    expect(prod.envPatch.PASEO_EXT_PLUGIN_DIRS).toBe(first.paths.pluginDir);
    expect(prod.envPatch.RTMUXD_LOCAL_BIN).toBe(first.paths.rtmuxdPath);
    expect(JSON.parse(await readFile(prod.configPath, "utf8"))).toEqual({
      daemon: { listen: "127.0.0.1:6777" },
      pluginsEnabled: true,
    });

    const dev = runtimeMod.prepareStandaloneEnvironment({
      env: { TETHER_DEV: "1" },
      homedir: prodHomeRoot,
      runtimePaths: first.paths,
    });
    expect(dev.homeDir).toBe(path.join(prodHomeRoot, ".tether-dev"));
    expect(dev.defaultListen).toBe("127.0.0.1:6778");

    const customCfg = '{"daemon":{"listen":"127.0.0.1:6888"},"pluginsEnabled":false}\n';
    await writeFile(prod.configPath, customCfg, "utf8");
    const preserved = runtimeMod.prepareStandaloneEnvironment({
      env: { TETHER_ALLOW_BUILTIN_BROWSER_TOOLS: "1" },
      homedir: prodHomeRoot,
      runtimePaths: first.paths,
    });
    expect(preserved.seeded).toBe(false);
    expect(preserved.disableBuiltinBrowserTools).toBe(false);
    expect(preserved.envPatch.TETHER_DISABLE_BUILTIN_BROWSER_TOOLS).toBeUndefined();
    expect(await readFile(prod.configPath, "utf8")).toBe(customCfg);
  });

  it("resolves cross-platform --app= launch commands safely and rejects bad URLs", async () => {
    const runtimeMod = (await import(
      pathToFileURL(STANDALONE_RUNTIME_TS).href
    )) as StandaloneRuntimeModule;

    const winCmd = runtimeMod.resolveAppWindowCommand("http://127.0.0.1:6777/", {
      platform: "win32",
      which: (cmd) => (cmd === "msedge" ? "C:\\Edge\\msedge.exe" : null),
      exists: () => false,
    });
    expect(winCmd).toEqual({
      command: "C:\\Edge\\msedge.exe",
      args: ["--app=http://127.0.0.1:6777/"],
      shell: false,
    });

    const macChrome = runtimeMod.resolveAppWindowCommand("http://127.0.0.1:6777/", {
      platform: "darwin",
      which: () => null,
      exists: (candidate) => candidate.includes("Google Chrome"),
    });
    expect(macChrome?.shell).toBe(false);
    expect(macChrome?.args).toEqual(["--app=http://127.0.0.1:6777/"]);

    const macFallback = runtimeMod.resolveAppWindowCommand("http://127.0.0.1:6777/", {
      platform: "darwin",
      which: (cmd) => (cmd === "open" ? "/usr/bin/open" : null),
      exists: () => false,
    });
    expect(macFallback).toEqual({
      command: "/usr/bin/open",
      args: ["http://127.0.0.1:6777/"],
      shell: false,
    });

    const linuxChrome = runtimeMod.resolveAppWindowCommand("http://127.0.0.1:6777/", {
      platform: "linux",
      which: (cmd) => (cmd === "chromium" ? "/usr/bin/chromium" : null),
      exists: () => false,
    });
    expect(linuxChrome).toEqual({
      command: "/usr/bin/chromium",
      args: ["--app=http://127.0.0.1:6777/"],
      shell: false,
    });

    const linuxFallback = runtimeMod.resolveAppWindowCommand("http://127.0.0.1:6777/", {
      platform: "linux",
      which: (cmd) => (cmd === "xdg-open" ? "/usr/bin/xdg-open" : null),
      exists: () => false,
    });
    expect(linuxFallback).toEqual({
      command: "/usr/bin/xdg-open",
      args: ["http://127.0.0.1:6777/"],
      shell: false,
    });

    const badUrls = [
      "file:///etc/passwd",
      "javascript:alert(1)",
      "http://127.0.0.1",
      "http://127.0.0.1:99999",
      "http://127.0.0.1:6777/ & calc.exe",
      "http://127.0.0.1:6777/\n--evil",
      "http://user:pass@127.0.0.1:6777/",
    ];
    for (const badUrl of badUrls) {
      expect(
        () =>
          runtimeMod.resolveAppWindowCommand(badUrl, {
            platform: "linux",
            which: () => "/usr/bin/chromium",
          }),
        badUrl,
      ).toThrow();
    }
  });

  it("scopes HTML branding to <head>, handles nested/malformed manifests, removes stale sidecars without precompress, and rejects bidirectional overlap", async () => {
    const brandMod = nodeRequire(BRAND_SCRIPT_CJS) as BrandWebUiModule;
    const trickyHtml = [
      "<!doctype html>",
      "<html><head>",
      '<script>const s = "<title>Fake</title>$& $1";</script>',
      "<style>/* <title>Css</title> */</style>",
      "<!-- <title>Comment</title> -->",
      "<title>Paseo</title>",
      "</head>",
      '<body><svg><title>Icon</title></svg><script>document.title="<title>BodyFake</title>";</script></body></html>',
    ].join("\n");
    const branded = brandMod.brandHtmlDocument(trickyHtml, "Tether");
    expect(branded).toContain("<title>Tether</title>");
    expect(branded).toMatch(/<meta\s+name="application-name"\s+content="Tether"\s*\/?>/iu);
    expect(branded).toMatch(
      /<meta\s+name="apple-mobile-web-app-title"\s+content="Tether"\s*\/?>/iu,
    );
    expect(branded).toContain('<script>const s = "<title>Fake</title>$& $1";</script>');
    expect(branded).toContain("<style>/* <title>Css</title> */</style>");
    expect(branded).toContain("<!-- <title>Comment</title> -->");
    expect(branded).toContain("<svg><title>Icon</title></svg>");
    expect(branded).toContain('<script>document.title="<title>BodyFake</title>";</script>');

    const noTitleHtml =
      '<html><head><script>const x="<title>Fake</title>";</script></head><body><svg><title>Icon</title></svg></body></html>';
    const brandedNoTitle = brandMod.brandHtmlDocument(noTitleHtml, "Tether");
    expect(brandedNoTitle).toContain("<title>Tether</title>");
    expect(brandedNoTitle).toContain('<script>const x="<title>Fake</title>";</script>');
    expect(brandedNoTitle).toContain("<svg><title>Icon</title></svg>");

    // Verify i18n patch script insertion before first non-comment <head><script> and idempotent replacement.
    const withCommentAndScript =
      '<html><head><!-- <script src="/commented.js"></script> --><script src="/entry.js"></script><title>Paseo</title></head><body></body></html>';
    const patchedOnce = brandMod.brandHtmlDocument(withCommentAndScript, "Tether", {
      i18nPatchScriptSrc: "/tether-i18n-patch.aaaaaaaaaaaaaaaa.js",
    });
    const firstTag = '<script src="/tether-i18n-patch.aaaaaaaaaaaaaaaa.js"></script>';
    expect(patchedOnce).toContain(firstTag);
    expect(patchedOnce.indexOf(firstTag)).toBeLessThan(
      patchedOnce.indexOf('<script src="/entry.js">'),
    );
    expect(patchedOnce.indexOf(firstTag)).toBeGreaterThan(patchedOnce.indexOf("-->"));
    const patchedTwice = brandMod.brandHtmlDocument(patchedOnce, "Tether", {
      i18nPatchScriptSrc: "/tether-i18n-patch.bbbbbbbbbbbbbbbb.js",
    });
    const secondTag = '<script src="/tether-i18n-patch.bbbbbbbbbbbbbbbb.js"></script>';
    expect(patchedTwice).not.toContain("tether-i18n-patch.aaaaaaaaaaaaaaaa.js");
    expect(patchedTwice.split(secondTag)).toHaveLength(2);

    const distDir = await makeTempDir("tether-brand-neg-");
    await createSyntheticAppDist(distDir);
    await mkdir(path.join(distDir, "sub"), { recursive: true });
    await mkdir(path.join(distDir, "broken"), { recursive: true });
    await writeFile(
      path.join(distDir, "sub", "manifest.webmanifest"),
      JSON.stringify({ name: "Paseo", short_name: "Paseo" }),
      "utf8",
    );
    await writeFile(path.join(distDir, "broken", "manifest.json"), "{not valid json", "utf8");
    await writeFile(path.join(distDir, "manifest.json.br"), "stale", "utf8");
    await writeFile(path.join(distDir, "manifest.json.gz"), "stale", "utf8");
    await writeFile(path.join(distDir, "sub", "manifest.webmanifest.br"), "stale", "utf8");
    await writeFile(path.join(distDir, "sub", "manifest.webmanifest.gz"), "stale", "utf8");
    await writeFile(path.join(distDir, "favicon.ico.br"), "stale", "utf8");
    await writeFile(path.join(distDir, "favicon.ico.gz"), "stale", "utf8");
    await writeFile(path.join(distDir, "128x128.png.br"), "stale", "utf8");
    await writeFile(path.join(distDir, "128x128.png.gz"), "stale", "utf8");
    await writeFile(path.join(distDir, "apple-touch-icon.png.br"), "stale", "utf8");
    await writeFile(path.join(distDir, "apple-touch-icon.png.gz"), "stale", "utf8");

    let noPrecompressRes!: { i18nPatchFile: string | null };
    expect(() => {
      noPrecompressRes = brandMod.applyInPlaceWebUiBranding({
        targetDistDir: distDir,
        brandAssetsDir: BRAND_ASSETS_DIR,
        precompress: false,
      });
    }).not.toThrow();

    expect(noPrecompressRes.i18nPatchFile).toMatch(/^tether-i18n-patch\.[0-9a-f]{16}\.js$/u);
    await expect(
      stat(path.join(distDir, `${noPrecompressRes.i18nPatchFile!}.br`)),
    ).rejects.toThrow();
    await expect(
      stat(path.join(distDir, `${noPrecompressRes.i18nPatchFile!}.gz`)),
    ).rejects.toThrow();

    // Verify stale tether-i18n-patch.*.js (+ .br/.gz) is removed when patches change, and null disables injection.
    const customPatchesDir = await makeTempDir("tether-custom-patches-");
    for (const loc of ["en", "zh-CN", "ja", "ko", "es", "fr", "pt-BR", "ru", "ar"]) {
      await writeFile(
        path.join(customPatchesDir, `${loc}.json`),
        loc === "en" ? JSON.stringify({ "onboarding.title": "Welcome to Tether Custom" }) : "{}",
        "utf8",
      );
    }
    const stalePreName = noPrecompressRes.i18nPatchFile!;
    await writeFile(path.join(distDir, `${stalePreName}.br`), "stale-br", "utf8");
    await writeFile(path.join(distDir, `${stalePreName}.gz`), "stale-gz", "utf8");
    const rotatedRes = brandMod.applyInPlaceWebUiBranding({
      targetDistDir: distDir,
      brandAssetsDir: BRAND_ASSETS_DIR,
      i18nPatchesDir: customPatchesDir,
      precompress: false,
    });
    expect(rotatedRes.i18nPatchFile).not.toBe(stalePreName);
    await expect(stat(path.join(distDir, stalePreName))).rejects.toThrow();
    await expect(stat(path.join(distDir, `${stalePreName}.br`))).rejects.toThrow();
    await expect(stat(path.join(distDir, `${stalePreName}.gz`))).rejects.toThrow();

    const disabledDist = await makeTempDir("tether-brand-no-i18n-");
    await createSyntheticAppDist(disabledDist);
    const disabledRes = brandMod.applyInPlaceWebUiBranding({
      targetDistDir: disabledDist,
      brandAssetsDir: BRAND_ASSETS_DIR,
      i18nPatchesDir: null,
      precompress: false,
    });
    expect(disabledRes.i18nPatchFile).toBeNull();
    expect(await readFile(path.join(disabledDist, "index.html"), "utf8")).not.toContain(
      "tether-i18n-patch",
    );

    const nestedManifest = JSON.parse(
      await readFile(path.join(distDir, "sub", "manifest.webmanifest"), "utf8"),
    ) as { name: string; short_name: string };
    expect(nestedManifest.name).toBe("Tether");
    expect(nestedManifest.short_name).toBe("Tether");
    expect(await readFile(path.join(distDir, "broken", "manifest.json"), "utf8")).toBe(
      "{not valid json",
    );

    for (const stale of [
      "manifest.json.br",
      "manifest.json.gz",
      "sub/manifest.webmanifest.br",
      "sub/manifest.webmanifest.gz",
      "favicon.ico.br",
      "favicon.ico.gz",
      "128x128.png.br",
      "128x128.png.gz",
      "apple-touch-icon.png.br",
      "apple-touch-icon.png.gz",
    ]) {
      await expect(stat(path.join(distDir, stale))).rejects.toThrow();
    }

    const srcDir = await makeTempDir("tether-brand-overlap-src-");
    await createSyntheticAppDist(srcDir);
    expect(() =>
      brandMod.stageBrandedWebUi({
        sourceDistDir: srcDir,
        targetDistDir: path.join(srcDir, "nested-out"),
        brandAssetsDir: BRAND_ASSETS_DIR,
      }),
    ).toThrow(/overlap/iu);
    expect(() =>
      brandMod.stageBrandedWebUi({
        sourceDistDir: srcDir,
        targetDistDir: srcDir,
        brandAssetsDir: BRAND_ASSETS_DIR,
      }),
    ).toThrow(/overlap/iu);
    const parentDir = path.dirname(srcDir);
    expect(() =>
      brandMod.stageBrandedWebUi({
        sourceDistDir: srcDir,
        targetDistDir: parentDir,
        brandAssetsDir: BRAND_ASSETS_DIR,
      }),
    ).toThrow(/overlap/iu);
  });

  it("handles concurrent cold extraction, broken runtime dirs, live .tmp dirs, and live paseo.pid pruning protection", async () => {
    const runtimeMod = (await import(
      pathToFileURL(STANDALONE_RUNTIME_TS).href
    )) as StandaloneRuntimeModule;

    const raceHome = await makeTempDir("tether-race-home-");
    const raceHash = sha256Hex(Buffer.from("concurrent-payload-v1", "utf8"));
    let releaseSecond!: () => void;
    const secondGate = new Promise<void>((resolve) => {
      releaseSecond = resolve;
    });
    const [firstRace, secondRace] = await Promise.all([
      runtimeMod.extractStandaloneRuntime({
        homeDir: raceHome,
        version: "0.23.2",
        payloadHash: raceHash,
        loadFiles: async () => {
          const files = [
            { path: "web-ui/index.html", data: Buffer.from("<title>Tether</title>") },
            { path: "tether/ok.txt", data: Buffer.from("winner") },
          ];
          setTimeout(releaseSecond, 20);
          return files;
        },
      }),
      runtimeMod.extractStandaloneRuntime({
        homeDir: raceHome,
        version: "0.23.2",
        payloadHash: raceHash,
        loadFiles: async () => {
          await secondGate;
          return [
            { path: "web-ui/index.html", data: Buffer.from("<title>Tether</title>") },
            { path: "tether/ok.txt", data: Buffer.from("loser") },
          ];
        },
      }),
    ]);
    expect(firstRace.runtimeDir).toBe(secondRace.runtimeDir);
    expect([firstRace.extracted, secondRace.extracted].filter(Boolean)).toHaveLength(1);
    expect(existsSync(path.join(firstRace.runtimeDir, runtimeMod.RUNTIME_MARKER_FILE))).toBe(true);
    expect(await readFile(path.join(firstRace.runtimeDir, "tether", "ok.txt"), "utf8")).toBe(
      "winner",
    );
    const raceRuntimeEntries = await readdir(path.join(raceHome, "runtime"));
    expect(raceRuntimeEntries.filter((name) => name.startsWith(".tmp-"))).toEqual([]);

    const brokenHome = await makeTempDir("tether-broken-home-");
    const brokenHash = sha256Hex(Buffer.from("broken-payload-v1", "utf8"));
    const brokenDir = path.join(brokenHome, "runtime", `0.23.2-${brokenHash.slice(0, 12)}`);
    await mkdir(brokenDir, { recursive: true });
    await writeFile(path.join(brokenDir, "leftover.txt"), "stale", "utf8");
    const recovered = await runtimeMod.extractStandaloneRuntime({
      homeDir: brokenHome,
      version: "0.23.2",
      payloadHash: brokenHash,
      files: [{ path: "web-ui/index.html", data: Buffer.from("<title>Recovered</title>") }],
    });
    expect(recovered.extracted).toBe(true);
    expect(existsSync(path.join(recovered.runtimeDir, runtimeMod.RUNTIME_MARKER_FILE))).toBe(true);
    expect(existsSync(path.join(recovered.runtimeDir, "leftover.txt"))).toBe(false);

    const pruneHome = await makeTempDir("tether-prune-home-");
    const runtimeRoot = path.join(pruneHome, "runtime");
    const liveTmpDir = path.join(runtimeRoot, `.tmp-${process.pid}-live`);
    const deadTmpDir = path.join(runtimeRoot, ".tmp-99999999-dead");
    const oldCompletedDir = path.join(runtimeRoot, "0.0.1-oldhash00000");
    await mkdir(liveTmpDir, { recursive: true });
    await mkdir(deadTmpDir, { recursive: true });
    await mkdir(oldCompletedDir, { recursive: true });
    await writeFile(
      path.join(oldCompletedDir, runtimeMod.RUNTIME_MARKER_FILE),
      JSON.stringify({ version: "0.0.1", payloadHash: "oldhash00000" }),
      "utf8",
    );
    await writeFile(
      path.join(pruneHome, "paseo.pid"),
      JSON.stringify({ pid: process.pid }),
      "utf8",
    );

    const pruneHash = sha256Hex(Buffer.from("prune-payload-v1", "utf8"));
    await runtimeMod.extractStandaloneRuntime({
      homeDir: pruneHome,
      version: "0.23.2",
      payloadHash: pruneHash,
      files: [{ path: "web-ui/index.html", data: Buffer.from("<title>New</title>") }],
    });
    expect(existsSync(liveTmpDir)).toBe(true);
    expect(existsSync(deadTmpDir)).toBe(false);
    expect(existsSync(oldCompletedDir)).toBe(true);

    // Also protect completed runtime dirs when paseo.pid contains a plain numeric live PID.
    await writeFile(path.join(pruneHome, "paseo.pid"), `${process.pid}\n`, "utf8");
    await runtimeMod.extractStandaloneRuntime({
      homeDir: pruneHome,
      version: "0.23.2",
      payloadHash: pruneHash,
      files: [{ path: "web-ui/index.html", data: Buffer.from("<title>New</title>") }],
    });
    expect(existsSync(oldCompletedDir)).toBe(true);

    // Once paseo.pid references a dead PID, completed non-current runtime dirs can be pruned.
    await writeFile(path.join(pruneHome, "paseo.pid"), JSON.stringify({ pid: 99999999 }), "utf8");
    await runtimeMod.extractStandaloneRuntime({
      homeDir: pruneHome,
      version: "0.23.2",
      payloadHash: pruneHash,
      files: [{ path: "web-ui/index.html", data: Buffer.from("<title>New</title>") }],
    });
    expect(existsSync(oldCompletedDir)).toBe(false);
  });

  it("restores standalone env for child scripts, handles --input-type module, swallows spawn error, skips non-.exe/dirs in PATH, and rejects non-TCP browser URLs", async () => {
    const runtimeMod = (await import(
      pathToFileURL(STANDALONE_RUNTIME_TS).href
    )) as StandaloneRuntimeModule;
    const entryMod = (await import(
      pathToFileURL(STANDALONE_ENTRY_TS).href
    )) as StandaloneEntryModule;

    const runtimeDir = await makeTempDir("tether-child-runtime-");
    await writeFile(
      path.join(runtimeDir, runtimeMod.RUNTIME_MARKER_FILE),
      JSON.stringify({ version: "0.23.2", payloadHash: "abc123def456" }),
      "utf8",
    );
    const scriptPath = path.join(
      runtimeDir,
      "node_modules",
      "@getpaseo",
      "server",
      "dist",
      "scripts",
      "supervisor-entrypoint.js",
    );
    await mkdir(path.dirname(scriptPath), { recursive: true });
    await writeFile(scriptPath, "// stub\n", "utf8");

    const restoredEnv: Record<string, string | undefined> = {};
    let seenDuringLoad: Record<string, string | undefined> = {};
    const dispatchRes = await runtimeMod.tryDispatchChildInvocation([scriptPath], {
      env: restoredEnv,
      loadScript: async () => {
        seenDuringLoad = { ...restoredEnv };
      },
    });
    expect(dispatchRes.handled).toBe(true);
    expect(seenDuringLoad.PASEO_TEST_APP_NAME).toBe("Tether");
    expect(seenDuringLoad.PASEO_WEB_UI_ENABLED).toBe("true");
    expect(seenDuringLoad.PASEO_WEB_UI_DIST_DIR).toBe(path.join(runtimeDir, "web-ui"));
    expect(seenDuringLoad.PASEO_EXT_SSH_ENTRY).toBe(
      path.join(runtimeDir, "tether", "dist", "host", "index.js"),
    );
    expect(seenDuringLoad.PASEO_EXT_PLUGIN_DIRS).toBe(path.join(runtimeDir, "tether", "plugin"));
    expect(seenDuringLoad.RTMUXD_LOCAL_BIN).toBe(
      path.join(runtimeDir, "tether", "dist", "rtmuxd-x86_64-unknown-linux-musl"),
    );
    expect(seenDuringLoad.TETHER_DISABLE_BUILTIN_BROWSER_TOOLS).toBe("1");

    const respectEnv: Record<string, string | undefined> = {
      PASEO_WEB_UI_ENABLED: "false",
      TETHER_ALLOW_BUILTIN_BROWSER_TOOLS: "1",
    };
    await runtimeMod.tryDispatchChildInvocation([scriptPath], {
      env: respectEnv,
      loadScript: async () => {},
    });
    expect(respectEnv.PASEO_WEB_UI_ENABLED).toBe("false");
    expect(respectEnv.TETHER_DISABLE_BUILTIN_BROWSER_TOOLS).toBeUndefined();

    const outsideDir = await makeTempDir("tether-outside-script-");
    const outsideScript = path.join(outsideDir, "plain.js");
    await writeFile(outsideScript, "// plain\n", "utf8");
    const outsideEnv: Record<string, string | undefined> = {};
    await runtimeMod.tryDispatchChildInvocation([outsideScript], {
      env: outsideEnv,
      loadScript: async () => {},
    });
    expect(outsideEnv).toEqual({});

    let evalOpts: { isModule: boolean; restArgs: string[] } | null = null;
    const evalRes = await runtimeMod.tryDispatchChildInvocation(
      ["--input-type", "module", "-e", "console.log(1)"],
      {
        evalCode: async (_code, opts) => {
          evalOpts = opts;
        },
      },
    );
    expect(evalRes).toEqual({ handled: true, mode: "eval" });
    expect(evalOpts).toEqual({ isModule: true, restArgs: [] });

    const opened = runtimeMod.openStandaloneAppWindow("http://127.0.0.1:6777/", {
      platform: "linux",
      which: () => "/nonexistent/tether-missing-browser-bin",
    });
    expect(opened).toBe(true);
    await new Promise((resolve) => setTimeout(resolve, 100));

    const winBinDir = await makeTempDir("tether-win-path-");
    await mkdir(path.join(winBinDir, "msedge.exe"), { recursive: true });
    await writeFile(path.join(winBinDir, "msedge.cmd"), "@echo off\r\n", "utf8");
    await writeFile(path.join(winBinDir, "chrome.bat"), "@echo off\r\n", "utf8");
    const winChromeExe = path.join(winBinDir, "chrome.exe");
    await writeFile(winChromeExe, "fake-exe", "utf8");
    const winResolved = runtimeMod.resolveAppWindowCommand("http://127.0.0.1:6777/", {
      platform: "win32",
      env: {
        PATH: winBinDir,
        PATHEXT: ".CMD;.BAT;.EXE",
        ProgramFiles: "",
        "ProgramFiles(x86)": "",
        LOCALAPPDATA: "",
      },
    });
    expect(winResolved).toEqual({
      command: winChromeExe,
      args: ["--app=http://127.0.0.1:6777/"],
      shell: false,
    });

    const linuxBinDir = await makeTempDir("tether-linux-path-");
    await mkdir(path.join(linuxBinDir, "chromium"), { recursive: true });
    const linuxChrome = path.join(linuxBinDir, "google-chrome");
    await writeFile(linuxChrome, "#!/bin/sh\n", "utf8");
    const linuxResolved = runtimeMod.resolveAppWindowCommand("http://127.0.0.1:6777/", {
      platform: "linux",
      env: { PATH: linuxBinDir },
    });
    expect(linuxResolved).toEqual({
      command: linuxChrome,
      args: ["--app=http://127.0.0.1:6777/"],
      shell: false,
    });

    expect(entryMod.formatBrowserUrl("unix:///tmp/paseo.sock")).toBeNull();
    expect(entryMod.formatBrowserUrl("/tmp/paseo.sock")).toBeNull();
    expect(entryMod.formatBrowserUrl("\\\\.\\pipe\\paseo")).toBeNull();
    expect(entryMod.formatBrowserUrl("0.0.0.0:6777")).toBe("http://127.0.0.1:6777/");
    expect(entryMod.formatBrowserUrl("[::]:6777")).toBe("http://127.0.0.1:6777/");
  });

  it("normalizes executable modes in standalone archives", async () => {
    const buildMod = (await import(
      pathToFileURL(BUILD_STANDALONE_SCRIPT).href
    )) as BuildStandaloneModule;
    expect(
      buildMod.normalizeArchiveEntryMode("tether/dist/rtmuxd-x86_64-unknown-linux-musl", 0o644),
    ).toBe(0o755);
    expect(
      buildMod.normalizeArchiveEntryMode(
        "node_modules/node-pty/prebuilds/darwin-arm64/spawn-helper",
        0o644,
      ),
    ).toBe(0o755);
    expect(buildMod.normalizeArchiveEntryMode("node_modules/@getpaseo/cli/bin/paseo", 0o644)).toBe(
      0o755,
    );
    expect(buildMod.normalizeArchiveEntryMode("web-ui/index.html", 0o644)).toBe(0o644);
  });

  it("compiles a real standalone executable via bun build --compile and passes selftest, fd3 child dispatch, and out-of-repo daemon start", async () => {
    const workDir = await makeTempDir("tether-compile-e2e-");
    const appDistDir = path.join(workDir, "app-dist");
    await createSyntheticAppDist(appDistDir);
    await writeFile(path.join(appDistDir, "app.js.map"), '{"version":3}', "utf8");
    await writeFile(path.join(appDistDir, "app.js.map.br"), "fake-br", "utf8");

    const ext = process.platform === "win32" ? ".exe" : "";
    const outBinary = path.join(workDir, `tether-test${ext}`);
    await execFileAsync(
      "bun",
      [BUILD_STANDALONE_SCRIPT, "--app-dist", appDistDir, "--out", outBinary],
      { cwd: EXT_ROOT, maxBuffer: 16 * 1024 * 1024 },
    );
    expect((await stat(outBinary)).isFile()).toBe(true);

    const fakeProfile = path.join(workDir, "profile");
    const fakeHome = path.join(fakeProfile, ".tether");
    const childEnv: NodeJS.ProcessEnv = {
      ...process.env,
      USERPROFILE: fakeProfile,
      HOME: fakeProfile,
      PASEO_HOME: fakeHome,
    };
    delete childEnv.TETHER_DEV;
    delete childEnv.TETHER_ALLOW_BUILTIN_BROWSER_TOOLS;

    const firstRun = await execFileAsync(outBinary, ["--tether-standalone-selftest"], {
      env: childEnv,
      cwd: workDir,
    });
    const firstMeta = JSON.parse(firstRun.stdout.trim()) as {
      aotMode: boolean;
      nativeCoreLoaded: boolean;
      nativeCorePath: string;
      seeded: boolean;
      extracted: boolean;
      disableBuiltinBrowserTools: boolean;
      configPath: string;
      runtimeDir: string;
      webUiDir: string;
    };
    expect(firstMeta.aotMode).toBe(true);
    expect(firstMeta.nativeCoreLoaded).toBe(true);
    expect(firstMeta.nativeCorePath).toBe("embedded-aot");
    expect(firstMeta.seeded).toBe(true);
    expect(firstMeta.extracted).toBe(true);
    expect(firstMeta.disableBuiltinBrowserTools).toBe(true);
    expect(JSON.parse(await readFile(firstMeta.configPath, "utf8"))).toEqual({
      daemon: { listen: "127.0.0.1:6777" },
      pluginsEnabled: true,
    });
    expect(existsSync(path.join(firstMeta.runtimeDir, "tether-standalone-runtime.json"))).toBe(
      true,
    );
    const runtimeEntries = [...(await snapshotDirHashes(firstMeta.runtimeDir)).keys()];
    expect(runtimeEntries.filter((rel) => rel.toLowerCase().endsWith(".node"))).toEqual([]);
    expect(runtimeEntries.filter((rel) => rel.toLowerCase().includes("node-pty"))).toEqual([]);
    expect(runtimeEntries.filter((rel) => rel.toLowerCase().includes("sherpa-onnx"))).toEqual([]);
    expect(runtimeEntries.filter((rel) => rel === "tether/dist/host/index.js")).toEqual([]);
    expect(
      runtimeEntries.filter((rel) => rel.includes("@getpaseo/") && /\.[cm]?js$/iu.test(rel)),
    ).toEqual([]);
    expect(
      runtimeEntries.filter(
        (rel) =>
          (rel.startsWith("tether-plugin/") || rel.startsWith("builtin-plugins/")) &&
          /\.tsx?$/iu.test(rel),
      ),
    ).toEqual([]);
    expect(
      runtimeEntries.filter((rel) => /(?:\.map(?:\.js)?(?:\.(?:br|gz))?|\.pdb)$/iu.test(rel)),
    ).toEqual([]);
    const stagedHtml = await readFile(path.join(firstMeta.webUiDir, "index.html"), "utf8");
    expect(stagedHtml).toContain("<title>Tether</title>");
    expect(stagedHtml).toContain("</head>");

    const secondRun = await execFileAsync(outBinary, ["--tether-standalone-selftest"], {
      env: childEnv,
      cwd: workDir,
    });
    const secondMeta = JSON.parse(secondRun.stdout.trim()) as {
      aotMode: boolean;
      nativeCoreLoaded: boolean;
      nativeCorePath: string;
      seeded: boolean;
      extracted: boolean;
    };
    expect(secondMeta.aotMode).toBe(true);
    expect(secondMeta.nativeCoreLoaded).toBe(true);
    expect(secondMeta.nativeCorePath).toBe("embedded-aot");
    expect(secondMeta.seeded).toBe(false);
    expect(secondMeta.extracted).toBe(false);

    const evalCode =
      'require("node:fs").writeSync(3, JSON.stringify({ pid: process.pid, mode: "eval" }) + "\\n");';
    const evalRes = await spawnReadFd3Json(outBinary, ["-e", evalCode], childEnv);
    expect(evalRes.exitCode, evalRes.stderr).toBe(0);
    expect(JSON.parse(evalRes.fd3.trim())).toEqual({ pid: evalRes.pid, mode: "eval" });

    // Reserve an isolated ephemeral loopback port (never 6767/6777/6768).
    const port = await reserveFreeLoopbackPort();
    expect([6767, 6777, 6768]).not.toContain(port);

    const daemonHome = path.join(workDir, "daemon-home");
    await mkdir(daemonHome, { recursive: true });
    await writeFile(
      path.join(daemonHome, "config.json"),
      JSON.stringify({ daemon: { listen: `127.0.0.1:${port}` }, pluginsEnabled: true }, null, 2),
      "utf8",
    );
    const daemonEnv: NodeJS.ProcessEnv = {
      ...process.env,
      USERPROFILE: workDir,
      HOME: workDir,
      PASEO_HOME: daemonHome,
    };
    for (const key of [
      "PASEO_WEB_UI_ENABLED",
      "PASEO_WEB_UI_DIST_DIR",
      "PASEO_EXT_SSH_ENTRY",
      "PASEO_EXT_PLUGIN_DIRS",
      "RTMUXD_LOCAL_BIN",
      "PASEO_LISTEN",
      "TETHER_DEV",
      "TETHER_ALLOW_BUILTIN_BROWSER_TOOLS",
      "TETHER_DISABLE_BUILTIN_BROWSER_TOOLS",
    ]) {
      delete daemonEnv[key];
    }

    const pidPath = path.join(daemonHome, "paseo.pid");
    try {
      await execFileAsync(outBinary, ["daemon", "start", "--timeout", "45"], {
        cwd: os.tmpdir(),
        env: daemonEnv,
        timeout: 60_000,
      });
      const apiStatusRes = await fetch(`http://127.0.0.1:${port}/api/status`);
      expect(apiStatusRes.status).toBe(200);
      const apiStatusJson = (await apiStatusRes.json()) as { status?: string };
      expect(apiStatusJson.status).toBe("server_info");

      const httpRes = await fetch(`http://127.0.0.1:${port}/`);
      expect(httpRes.status).toBe(200);
      const html = await httpRes.text();
      expect(html).toContain("<title>Tether</title>");
      expect(html).toContain("window.__PASEO_INITIAL_DAEMON_CONNECTION__");
      const patchScriptMatch =
        /<script src="(\/tether-i18n-patch\.[0-9a-f]{16}\.js)"><\/script>/u.exec(html);
      expect(patchScriptMatch).not.toBeNull();
      const patchJsRes = await fetch(`http://127.0.0.1:${port}${patchScriptMatch![1]}`);
      expect(patchJsRes.status).toBe(200);
      const patchJsCode = await patchJsRes.text();

      const auditMod = (await import(
        pathToFileURL(path.join(EXT_ROOT, "scripts", "audit-i18n.ts")).href
      )) as {
        loadUpstreamResources(repoRoot?: string): Promise<Record<string, Record<string, unknown>>>;
      };
      const upstreamResources = await auditMod.loadUpstreamResources(REPO_ROOT);
      const vmModules = new Map<
        number,
        {
          factory: (...args: unknown[]) => void;
          initialized: boolean;
          exports: Record<string, unknown>;
        }
      >();
      const vmSandbox: Record<string, unknown> = {
        console,
        Object,
        WeakMap,
        WeakSet,
        Map,
        Set,
        Array,
        String,
        Error,
        TypeError,
      };
      vmSandbox.globalThis = vmSandbox;
      vmSandbox.window = vmSandbox;
      const vmCtx = vm.createContext(vmSandbox);
      vm.runInContext(patchJsCode, vmCtx, { filename: "tether-i18n-patch.js" });
      vmSandbox.__d = (factory: (...args: unknown[]) => void, id: number) => {
        vmModules.set(id, { factory, initialized: false, exports: {} });
      };
      const vmRequire = (id: number): Record<string, unknown> => {
        const rec = vmModules.get(id)!;
        if (!rec.initialized) {
          rec.initialized = true;
          const modObj = { exports: rec.exports };
          rec.factory(vmSandbox, vmRequire, undefined, undefined, modObj, rec.exports, []);
          rec.exports = modObj.exports;
        }
        return rec.exports;
      };
      const define = vmSandbox.__d as (factory: (...args: unknown[]) => void, id: number) => void;
      define((_g, _r, _iD, _iA, _m, ex) => {
        (ex as Record<string, unknown>).en = upstreamResources.en;
      }, 1);
      define((_g, _r, _iD, _iA, _m, ex) => {
        (ex as Record<string, unknown>).ja = upstreamResources.ja;
      }, 2);
      define((_g, _r, _iD, _iA, _m, ex) => {
        (ex as Record<string, unknown>).ar = upstreamResources.ar;
      }, 3);
      define((_g, _r, _iD, _iA, _m, ex) => {
        (ex as Record<string, unknown>).es = upstreamResources.es;
      }, 4);
      define((_g, _r, _iD, _iA, _m, ex) => {
        (ex as Record<string, unknown>).zhCN = upstreamResources["zh-CN"];
      }, 5);

      const rootReq = createRequire(path.join(REPO_ROOT, "package.json"));
      const i18next = rootReq("i18next") as {
        createInstance(): {
          init(opts: Record<string, unknown>): Promise<unknown>;
          addResourceBundle(
            lng: string,
            ns: string,
            res: Record<string, unknown>,
            deep?: boolean,
            overwrite?: boolean,
          ): void;
          getFixedT(lng: string): (key: string) => string;
        };
      };
      const i18n = i18next.createInstance();
      await i18n.init({
        compatibilityJSON: "v4",
        fallbackLng: "en",
        lng: "en",
        resources: { en: { translation: vmRequire(1).en } },
      });
      i18n.addResourceBundle(
        "ja",
        "translation",
        vmRequire(2).ja as Record<string, unknown>,
        true,
        true,
      );
      i18n.addResourceBundle(
        "ar",
        "translation",
        vmRequire(3).ar as Record<string, unknown>,
        true,
        true,
      );
      i18n.addResourceBundle(
        "es",
        "translation",
        vmRequire(4).es as Record<string, unknown>,
        true,
        true,
      );
      i18n.addResourceBundle(
        "zh-CN",
        "translation",
        vmRequire(5).zhCN as Record<string, unknown>,
        true,
        true,
      );
      expect(i18n.getFixedT("en")("onboarding.title")).toBe("Welcome to Tether");
      expect(i18n.getFixedT("zh-CN")("onboarding.title")).toContain("Tether");
      expect(i18n.getFixedT("zh-CN")("onboarding.title")).not.toMatch(/paseo/iu);
      expect(i18n.getFixedT("ja")("settings.plugins.logs.action")).not.toBe("Logs");
      expect(i18n.getFixedT("ar")("settings.plugins.logs.action")).not.toBe("Logs");
      expect(i18n.getFixedT("es")("settings.plugins.logs.action")).not.toBe("Logs");

      const statusRes = await execFileAsync(outBinary, ["daemon", "status", "--json"], {
        cwd: os.tmpdir(),
        env: daemonEnv,
        timeout: 30_000,
      });
      const statusJson = JSON.parse(statusRes.stdout.trim()) as {
        localDaemon?: string;
        connectedDaemon?: string;
        listen?: string | null;
      };
      expect(statusJson.localDaemon).toBe("running");
      expect(statusJson.connectedDaemon).toBe("reachable");
      expect(statusJson.listen).toContain(`:${port}`);

      await execFileAsync(outBinary, ["daemon", "stop", "--timeout", "15"], {
        cwd: os.tmpdir(),
        env: daemonEnv,
        timeout: 30_000,
      });
      expect(existsSync(pidPath)).toBe(false);
    } finally {
      if (existsSync(pidPath)) {
        await execFileAsync(outBinary, ["daemon", "stop", "--force", "--timeout", "10"], {
          cwd: os.tmpdir(),
          env: daemonEnv,
          timeout: 15_000,
        }).catch(() => undefined);
      }
      await forceKillPidFile(pidPath);
    }
  }, 180_000);

  it("emits deterministic JSON from build-standalone.ts --dry-run", async () => {
    const res = await execFileAsync("bun", [BUILD_STANDALONE_SCRIPT, "--dry-run"], {
      cwd: EXT_ROOT,
    });
    const manifest = JSON.parse(res.stdout) as {
      aotMode: boolean;
      productName: string;
      pluginBundleCompiled: boolean;
      serverBundleBytes: number;
      stagingFiles: string[];
      upstreamReady: Record<string, boolean>;
    };
    expect(manifest.aotMode).toBe(true);
    expect(manifest.productName).toBe("Tether");
    expect(manifest.pluginBundleCompiled).toBe(true);
    expect(manifest.serverBundleBytes).toBeGreaterThan(500);
    expect(manifest.stagingFiles).toContain("tether/targets/brand/brand-web-ui.cjs");
    for (const loc of ["en", "zh-CN", "ja", "ko", "es", "fr", "pt-BR", "ru", "ar"]) {
      expect(manifest.stagingFiles).toContain(`tether/targets/brand/i18n-patches/${loc}.json`);
    }
    expect(manifest.stagingFiles).toContain("tether/targets/standalone/standalone-entry.ts");
    expect(manifest.stagingFiles).toContain("tether/targets/standalone/aot-shims.ts");
    expect(manifest.stagingFiles).toContain(
      `tether/dist/native/tether-host-core.${process.platform}-${process.arch}.node`,
    );
    expect(typeof manifest.upstreamReady).toBe("object");
    for (const flag of Object.values(manifest.upstreamReady)) {
      expect(typeof flag).toBe("boolean");
    }
  });

  it("forces builtin browser tools off when TETHER_DISABLE_BUILTIN_BROWSER_TOOLS=1 even across reload and patchDaemonConfig", async () => {
    const probeScript = buildBrowserToolsProbeScript();
    const res = await execFileAsync("node", ["--input-type=module", "-e", probeScript], {
      cwd: REPO_ROOT,
      maxBuffer: 8 * 1024 * 1024,
    });
    const parsed = JSON.parse(res.stdout.trim()) as {
      gated: BrowserToolProbeScenarioResult;
      control: BrowserToolProbeScenarioResult;
    };

    expect(parsed.gated.startupConfig.tools?.groups?.browser).toBe(false);
    expect(parsed.gated.startupConfig.browserTools?.enabled).toBe(false);
    expect(parsed.gated.startupBrowserTools).toEqual([]);
    expect(parsed.gated.afterReloadConfig.tools?.groups?.browser).toBe(false);
    expect(parsed.gated.afterReloadConfig.browserTools?.enabled).toBe(false);
    expect(parsed.gated.afterPatchConfig.tools?.groups?.browser).toBe(false);
    expect(parsed.gated.afterPatchConfig.browserTools?.enabled).toBe(false);
    expect(parsed.gated.afterPatchConfig.autoArchiveAfterMerge).toBe(true);
    expect(parsed.gated.afterPatchBrowserTools).toEqual([]);

    expect(parsed.control.startupConfig.tools?.groups?.browser).toBe(true);
    expect(parsed.control.startupConfig.browserTools?.enabled).toBe(true);
    expect(parsed.control.startupBrowserTools).toEqual(
      expect.arrayContaining(["browser_navigate", "browser_snapshot"]),
    );
  }, 90_000);

  it("handles i18nPatchesDir: null cleanup, relative script replacement, and repeated no-<head> calls without duplicate tags (MF-4)", async () => {
    const brandMod = nodeRequire(BRAND_SCRIPT_CJS) as BrandWebUiModule;

    // Case 1: applyInPlaceWebUiBranding followed by re-run with i18nPatchesDir: null
    const distDir = await makeTempDir("tether-mf4-cleanup-");
    await createSyntheticAppDist(distDir);
    const first = brandMod.applyInPlaceWebUiBranding({
      targetDistDir: distDir,
      brandAssetsDir: BRAND_ASSETS_DIR,
      precompress: true,
    });
    expect(first.i18nPatchFile).toMatch(/^tether-i18n-patch\.[0-9a-f]{16}\.js$/u);
    const patchFile = first.i18nPatchFile!;
    const patchTag = `<script src="/${patchFile}"></script>`;
    expect((await stat(path.join(distDir, patchFile))).isFile()).toBe(true);
    expect((await stat(path.join(distDir, `${patchFile}.br`))).isFile()).toBe(true);
    expect((await stat(path.join(distDir, `${patchFile}.gz`))).isFile()).toBe(true);
    expect(await readFile(path.join(distDir, "index.html"), "utf8")).toContain(patchTag);
    expect(await readFile(path.join(distDir, "sub", "page.html"), "utf8")).toContain(patchTag);

    const second = brandMod.applyInPlaceWebUiBranding({
      targetDistDir: distDir,
      brandAssetsDir: BRAND_ASSETS_DIR,
      i18nPatchesDir: null,
      precompress: false,
    });
    expect(second.i18nPatchFile).toBeNull();
    await expect(stat(path.join(distDir, patchFile))).rejects.toThrow();
    await expect(stat(path.join(distDir, `${patchFile}.br`))).rejects.toThrow();
    await expect(stat(path.join(distDir, `${patchFile}.gz`))).rejects.toThrow();
    expect(await readFile(path.join(distDir, "index.html"), "utf8")).not.toContain(
      "tether-i18n-patch",
    );
    expect(await readFile(path.join(distDir, "sub", "page.html"), "utf8")).not.toContain(
      "tether-i18n-patch",
    );

    // Case 2: relative double-quoted and single-quoted patch script replacement/removal + 2-arg compat
    const htmlWithRelative =
      '<html><head><script src="tether-i18n-patch.old.js"></script><script src="/entry.js"></script><title>Paseo</title></head><body></body></html>';
    const replacedRel = brandMod.brandHtmlDocument(htmlWithRelative, "Tether", {
      i18nPatchScriptSrc: "/tether-i18n-patch.1111222233334444.js",
    });
    const newRelTag = '<script src="/tether-i18n-patch.1111222233334444.js"></script>';
    expect(replacedRel).not.toContain("tether-i18n-patch.old.js");
    expect(replacedRel.split(newRelTag)).toHaveLength(2);
    expect(replacedRel.indexOf(newRelTag)).toBeLessThan(
      replacedRel.indexOf('<script src="/entry.js">'),
    );

    const htmlWithSingleQuoted =
      "<html><head><script src='tether-i18n-patch.old.js'></script><title>Paseo</title></head><body></body></html>";
    expect(
      brandMod.brandHtmlDocument(htmlWithSingleQuoted, "Tether", { i18nPatchScriptSrc: null }),
    ).not.toContain("tether-i18n-patch");
    expect(brandMod.brandHtmlDocument(htmlWithRelative, "Tether")).toContain(
      'src="tether-i18n-patch.old.js"',
    );

    // Case 3: repeated no-<head> calls are idempotent and null removes the script tag
    const tagA = '<script src="/tether-i18n-patch.aaaaaaaaaaaaaaaa.js"></script>';
    const tagB = '<script src="/tether-i18n-patch.bbbbbbbbbbbbbbbb.js"></script>';
    for (const sample of ["<div>Bare app</div>", '<div>App</div><script src="/app.js"></script>']) {
      const once = brandMod.brandHtmlDocument(sample, "Tether", {
        i18nPatchScriptSrc: "/tether-i18n-patch.aaaaaaaaaaaaaaaa.js",
      });
      expect(once.split(tagA)).toHaveLength(2);
      const twice = brandMod.brandHtmlDocument(once, "Tether", {
        i18nPatchScriptSrc: "/tether-i18n-patch.bbbbbbbbbbbbbbbb.js",
      });
      expect(twice).not.toContain("tether-i18n-patch.aaaaaaaaaaaaaaaa.js");
      expect(twice.split(tagB)).toHaveLength(2);
      const thrice = brandMod.brandHtmlDocument(twice, "Tether", {
        i18nPatchScriptSrc: "/tether-i18n-patch.bbbbbbbbbbbbbbbb.js",
      });
      expect(thrice).toBe(twice);
      expect(
        brandMod.brandHtmlDocument(twice, "Tether", { i18nPatchScriptSrc: null }),
      ).not.toContain("tether-i18n-patch");
    }
  });

  it("isolates private obfuscation maps with EXDEV fallback and fail-closed checks, blocks archive debug sidecars, and deletes unused esbuild staging (MF-8, SBD-2)", async () => {
    const buildMod = (await import(
      pathToFileURL(BUILD_STANDALONE_SCRIPT).href
    )) as BuildStandaloneModule;
    const runtimeMod = (await import(
      pathToFileURL(STANDALONE_RUNTIME_TS).href
    )) as StandaloneRuntimeModule;

    // Default private map path lives under tether/release/private/, never alongside public binary.
    const sampleOut = path.join(EXT_ROOT, "release", "standalone", "tether-sample");
    const defaultMap = buildMod.resolveDefaultPrivateMapPath(sampleOut);
    expect(path.resolve(defaultMap)).toBe(
      path.resolve(EXT_ROOT, "release", "private", "tether-sample.private.map"),
    );

    const obfDry = await execFileAsync(
      "bun",
      [BUILD_STANDALONE_SCRIPT, "--dry-run", "--obfuscate"],
      { cwd: EXT_ROOT },
    );
    const obfJson = JSON.parse(obfDry.stdout) as { privateMapPath: string };
    expect(obfJson.privateMapPath.replaceAll("\\", "/")).toMatch(
      /^tether\/release\/private\/.*\.private\.map$/u,
    );

    // Same-dir relocation rejected and cleans up raw map files.
    const sameDir = await makeTempDir("tether-map-same-");
    const sameBin = path.join(sameDir, "tether");
    await writeFile(`${sameBin}.map`, "map-data", "utf8");
    await writeFile(`${sameBin}.map.js`, "map-js-data", "utf8");
    await expect(
      buildMod.relocatePrivateMapFiles(sameBin, path.join(sameDir, "tether.private.map")),
    ).rejects.toThrow(/same directory/iu);
    expect(existsSync(`${sameBin}.map`)).toBe(false);
    expect(existsSync(`${sameBin}.map.js`)).toBe(false);

    // EXDEV fallback copies and removes source files cleanly.
    const srcDir = await makeTempDir("tether-map-src-");
    const privDir = await makeTempDir("tether-map-priv-");
    const binPath = path.join(srcDir, "tether");
    const targetMap = path.join(privDir, "tether.private.map");
    await writeFile(`${binPath}.map`, "map-exdev", "utf8");
    await writeFile(`${binPath}.map.js`, "map-js-exdev", "utf8");
    await buildMod.relocatePrivateMapFiles(binPath, targetMap, {
      async rename() {
        const err = new Error("cross-device") as NodeJS.ErrnoException;
        err.code = "EXDEV";
        throw err;
      },
    });
    expect(await readFile(targetMap, "utf8")).toBe("map-exdev");
    expect(await readFile(`${targetMap}.js`, "utf8")).toBe("map-js-exdev");
    expect(existsSync(`${binPath}.map`)).toBe(false);
    expect(existsSync(`${binPath}.map.js`)).toBe(false);

    // Fail-closed when movedCount === 0.
    const emptySrc = await makeTempDir("tether-map-empty-");
    const emptyPriv = await makeTempDir("tether-map-empty-priv-");
    await expect(
      buildMod.relocatePrivateMapFiles(
        path.join(emptySrc, "tether"),
        path.join(emptyPriv, "tether.private.map"),
      ),
    ).rejects.toThrow(/no private map/iu);

    // Fail-closed when stray .pdb or .map remains in output directory.
    const strayDir = await makeTempDir("tether-map-stray-");
    const strayPriv = await makeTempDir("tether-map-stray-priv-");
    const strayBin = path.join(strayDir, "tether");
    await writeFile(`${strayBin}.map`, "ok", "utf8");
    await writeFile(path.join(strayDir, "leak.pdb"), "pdb", "utf8");
    await expect(
      buildMod.relocatePrivateMapFiles(strayBin, path.join(strayPriv, "tether.private.map")),
    ).rejects.toThrow(/pdb|debug|map/iu);

    // Cleanup raw .map on copy failure.
    const failCopyDir = await makeTempDir("tether-map-failcopy-");
    const failCopyPriv = await makeTempDir("tether-map-failcopy-priv-");
    const failCopyBin = path.join(failCopyDir, "tether");
    await writeFile(`${failCopyBin}.map`, "sensitive", "utf8");
    await expect(
      buildMod.relocatePrivateMapFiles(failCopyBin, path.join(failCopyPriv, "tether.private.map"), {
        async rename() {
          const err = new Error("cross-device") as NodeJS.ErrnoException;
          err.code = "EXDEV";
          throw err;
        },
        async copyFile() {
          throw new Error("disk full");
        },
      }),
    ).rejects.toThrow(/disk full/iu);
    expect(existsSync(`${failCopyBin}.map`)).toBe(false);

    // assertZeroSidecarEntries blocks all .map/.map.js/.br/.gz/.pdb variants.
    for (const badPath of [
      "web-ui/app.js.map",
      "web-ui/app.js.map.js",
      "web-ui/app.js.map.br",
      "web-ui/app.js.map.gz",
      "web-ui/app.js.map.js.br",
      "web-ui/app.js.map.js.gz",
      "native/foo.pdb",
    ]) {
      expect(
        () => buildMod.assertZeroSidecarEntries([{ path: badPath, data: Buffer.from("x") }]),
        badPath,
      ).toThrow(/zero-sidecar/iu);
    }

    // SBD-2: unused esbuild staging and runtime env removed.
    const buildSrc = await readFile(BUILD_STANDALONE_SCRIPT, "utf8");
    expect(buildSrc).not.toContain("stageOptionalEsbuildBinary");
    expect(buildSrc).not.toContain("esbuild\\/bin\\/esbuild");
    const rtPaths = runtimeMod.buildStandaloneRuntimePaths("/tmp/rt");
    expect("esbuildBinaryPath" in rtPaths).toBe(false);
    const aotPrep = runtimeMod.prepareStandaloneEnvironment({
      env: {},
      homedir: await makeTempDir("tether-sbd2-home-"),
      runtimePaths: rtPaths as unknown as StandaloneRuntimePaths,
      aotMode: true,
    });
    expect("ESBUILD_BINARY_PATH" in aotPrep.envPatch).toBe(false);
  });

  it("unconditionally rebinds AOT child role paths and hashes terminal-worker assets across upgrades (MF-9)", async () => {
    const runtimeMod = (await import(
      pathToFileURL(STANDALONE_RUNTIME_TS).href
    )) as StandaloneRuntimeModule;
    const rolesMod = (await import(
      pathToFileURL(STANDALONE_ROLES_TS).href
    )) as StandaloneRolesModule;
    const shimsMod = (await import(pathToFileURL(AOT_SHIMS_TS).href)) as AotShimsModule;

    // 1. restoreAotChildRoleEnv unconditionally overwrites the 5 runtime paths, keeps app name & web ui enabled.
    const newRuntimeDir = path.join(os.tmpdir(), "tether-new-rt-mf9");
    const staleEnv: Record<string, string | undefined> = {
      PASEO_TEST_APP_NAME: "CustomTether",
      PASEO_WEB_UI_ENABLED: "false",
      PASEO_WEB_UI_DIST_DIR: "/stale/web-ui",
      PASEO_EXT_PLUGIN_DIRS: "/stale/plugin",
      TETHER_BUILTIN_PLUGINS_DIR: "/stale/builtin",
      TETHER_TERMINAL_WORKER_ASSETS_DIR: "/stale/tw-assets",
      RTMUXD_LOCAL_BIN: "/stale/rtmuxd",
    };
    runtimeMod.restoreAotChildRoleEnv(newRuntimeDir, staleEnv);
    expect(staleEnv.PASEO_TEST_APP_NAME).toBe("CustomTether");
    expect(staleEnv.PASEO_WEB_UI_ENABLED).toBe("false");
    expect(staleEnv.PASEO_WEB_UI_DIST_DIR).toBe(path.join(newRuntimeDir, "web-ui"));
    expect(staleEnv.PASEO_EXT_PLUGIN_DIRS).toBe(path.join(newRuntimeDir, "tether-plugin"));
    expect(staleEnv.TETHER_BUILTIN_PLUGINS_DIR).toBe(path.join(newRuntimeDir, "builtin-plugins"));
    expect(staleEnv.TETHER_TERMINAL_WORKER_ASSETS_DIR).toBe(
      path.join(newRuntimeDir, "terminal-worker-assets"),
    );
    expect(staleEnv.RTMUXD_LOCAL_BIN).toBe(
      path.join(newRuntimeDir, "rtmuxd-x86_64-unknown-linux-musl"),
    );
    expect(staleEnv.ESBUILD_BINARY_PATH).toBeUndefined();

    // 2. resolveActiveTerminalWorkerAssetsDir validates single-segment dir and falls back safely.
    const homeDir = await makeTempDir("tether-tw-home-");
    const activeTwDir = path.join(homeDir, "terminal-worker", "0.23.2-aot-111122223333");
    await mkdir(activeTwDir, { recursive: true });
    const fallbackAssets = path.join(newRuntimeDir, "terminal-worker-assets");
    expect(
      runtimeMod.resolveActiveTerminalWorkerAssetsDir(
        homeDir,
        ["--runtime", "0.23.2-aot-111122223333"],
        fallbackAssets,
      ),
    ).toBe(activeTwDir);
    const customHome = await makeTempDir("tether-tw-custom-home-");
    const customActiveTwDir = path.join(customHome, "terminal-worker", "0.23.2-aot-444455556666");
    await mkdir(customActiveTwDir, { recursive: true });
    expect(
      runtimeMod.resolveActiveTerminalWorkerAssetsDir(
        homeDir,
        [
          "--paseo-terminal-worker",
          "rec1",
          "--paseo-home",
          customHome,
          "--runtime",
          "0.23.2-aot-444455556666",
        ],
        fallbackAssets,
      ),
    ).toBe(customActiveTwDir);
    expect(
      runtimeMod.resolveActiveTerminalWorkerAssetsDir(
        homeDir,
        [
          "--paseo-terminal-worker",
          "rec1",
          `--paseo-home=${customHome}`,
          "--runtime",
          "0.23.2-aot-444455556666",
        ],
        fallbackAssets,
      ),
    ).toBe(customActiveTwDir);
    for (const badArgs of [
      [],
      ["--runtime", "missing-dir"],
      ["--runtime", "../escape"],
      ["--runtime", "a/b"],
      ["--runtime", "a\\b"],
      ["--runtime", "."],
      ["--runtime", ".."],
    ]) {
      expect(
        runtimeMod.resolveActiveTerminalWorkerAssetsDir(homeDir, badArgs, fallbackAssets),
        JSON.stringify(badArgs),
      ).toBe(fallbackAssets);
    }

    // 3. runStandaloneRoles wires resolveActiveTerminalWorkerAssetsDir for terminal-worker role.
    const savedArgv = process.argv;
    const g = globalThis as Record<string, unknown>;
    const savedHost = g.__TETHER_EMBEDDED_HOST_MODULE__;
    const savedCore = g.__TETHER_EMBEDDED_NATIVE_CORE__;
    const { packRuntimeArchive } = (await import(pathToFileURL(STANDALONE_RUNTIME_TS).href)) as {
      packRuntimeArchive(entries: readonly RuntimeArchiveEntry[]): Buffer;
    };
    const archive = packRuntimeArchive([
      { path: "web-ui/index.html", data: Buffer.from("<title>Tether</title>") },
    ]);
    const payloadHash = sha256Hex(archive);
    try {
      const twEnv: Record<string, string | undefined> = {
        PASEO_HOME: homeDir,
        PASEO_WEB_UI_DIST_DIR: "/stale/web-ui",
        PASEO_EXT_PLUGIN_DIRS: "/stale/plugin",
        TETHER_BUILTIN_PLUGINS_DIR: "/stale/builtin",
        TETHER_TERMINAL_WORKER_ASSETS_DIR: "/stale/tw-assets",
        RTMUXD_LOCAL_BIN: "/stale/rtmuxd",
      };
      await rolesMod.runStandaloneRoles({
        version: "0.23.2",
        payloadHash,
        args: ["--tether-role=terminal-worker", "--runtime", "0.23.2-aot-111122223333"],
        env: twEnv,
        homedir: homeDir,
        embeddedHostModule: {},
        loadPayloadArchive: async () => archive,
        loadSupervisor: async () => {},
        loadDaemonWorker: async () => {},
        loadTerminalWorker: async () => {},
        loadDaemonControl: async () => ({}),
        loadCli: async () => {},
      });
      expect(twEnv.TETHER_TERMINAL_WORKER_ASSETS_DIR).toBe(activeTwDir);
      expect(twEnv.PASEO_WEB_UI_DIST_DIR).toContain(path.join(homeDir, "runtime"));
      expect(twEnv.PASEO_EXT_PLUGIN_DIRS).toContain(path.join(homeDir, "runtime"));
      expect(twEnv.TETHER_BUILTIN_PLUGINS_DIR).toContain(path.join(homeDir, "runtime"));
      expect(twEnv.RTMUXD_LOCAL_BIN).toContain(path.join(homeDir, "runtime"));

      const badTwEnv: Record<string, string | undefined> = {
        PASEO_HOME: homeDir,
        TETHER_TERMINAL_WORKER_ASSETS_DIR: "/stale/tw-assets",
      };
      await rolesMod.runStandaloneRoles({
        version: "0.23.2",
        payloadHash,
        args: ["--tether-role=terminal-worker", "--runtime", "../escape"],
        env: badTwEnv,
        homedir: homeDir,
        embeddedHostModule: {},
        loadPayloadArchive: async () => archive,
        loadSupervisor: async () => {},
        loadDaemonWorker: async () => {},
        loadTerminalWorker: async () => {},
        loadDaemonControl: async () => ({}),
        loadCli: async () => {},
      });
      expect(badTwEnv.TETHER_TERMINAL_WORKER_ASSETS_DIR).toBe(
        path.join(
          homeDir,
          "runtime",
          `0.23.2-${payloadHash.slice(0, 12)}`,
          "terminal-worker-assets",
        ),
      );
    } finally {
      process.argv = savedArgv;
      g.__TETHER_EMBEDDED_HOST_MODULE__ = savedHost;
      g.__TETHER_EMBEDDED_NATIVE_CORE__ = savedCore;
    }

    // 4. transformTerminalWorkerRuntimeSource creates distinct content-hashed dirs for wasm / shell-integration changes.
    const realSrc = await readFile(
      path.join(
        REPO_ROOT,
        "packages",
        "server",
        "dist",
        "server",
        "terminal",
        "terminal-worker-runtime.js",
      ),
      "utf8",
    );
    const transformed = shimsMod
      .transformTerminalWorkerRuntimeSource(realSrc, "terminal-worker-runtime.js")
      .replace(
        "../server/private-files.js",
        pathToFileURL(
          path.join(
            REPO_ROOT,
            "packages",
            "server",
            "dist",
            "server",
            "server",
            "private-files.js",
          ),
        ).href,
      )
      .replace(
        "./terminal-worker-record.js",
        pathToFileURL(
          path.join(
            REPO_ROOT,
            "packages",
            "server",
            "dist",
            "server",
            "terminal",
            "terminal-worker-record.js",
          ),
        ).href,
      );
    const modDir = await makeTempDir("tether-tw-mod-");
    const modPath = path.join(modDir, "terminal-worker-runtime.mjs");
    await writeFile(modPath, transformed, "utf8");
    const twMod = (await import(pathToFileURL(modPath).href)) as {
      resolveTerminalWorkerEntry(input: { paseoHome: string; paseoVersion: string }): {
        scriptPath: string;
        execArgv: string[];
        runtime: string;
      };
    };

    const assetsA = path.join(modDir, "assets-a");
    const assetsB = path.join(modDir, "assets-b");
    const assetsC = path.join(modDir, "assets-c");
    for (const [dir, wasmContent, zshContent] of [
      [assetsA, "wasm-v1", "zsh-v1"],
      [assetsB, "wasm-v2", "zsh-v1"],
      [assetsC, "wasm-v1", "zsh-v2"],
    ] as const) {
      await mkdir(path.join(dir, "wasm"), { recursive: true });
      await mkdir(path.join(dir, "shell-integration", "zsh"), { recursive: true });
      await writeFile(path.join(dir, "wasm", "ghostty.wasm"), wasmContent, "utf8");
      await writeFile(path.join(dir, "shell-integration", "zsh", ".zshenv"), zshContent, "utf8");
    }

    const prevAot = process.env.TETHER_AOT_STANDALONE;
    const prevAssets = process.env.TETHER_TERMINAL_WORKER_ASSETS_DIR;
    const twHome = path.join(modDir, "home");
    try {
      process.env.TETHER_AOT_STANDALONE = "1";
      process.env.TETHER_TERMINAL_WORKER_ASSETS_DIR = assetsA;
      const entryA = twMod.resolveTerminalWorkerEntry({
        paseoHome: twHome,
        paseoVersion: "0.23.2",
      });
      process.env.TETHER_TERMINAL_WORKER_ASSETS_DIR = assetsB;
      const entryB = twMod.resolveTerminalWorkerEntry({
        paseoHome: twHome,
        paseoVersion: "0.23.2",
      });
      process.env.TETHER_TERMINAL_WORKER_ASSETS_DIR = assetsC;
      const entryC = twMod.resolveTerminalWorkerEntry({
        paseoHome: twHome,
        paseoVersion: "0.23.2",
      });

      expect(entryA.runtime).toMatch(/^0\.23\.2-aot-[0-9a-f]{12}$/u);
      expect(entryB.runtime).toMatch(/^0\.23\.2-aot-[0-9a-f]{12}$/u);
      expect(entryC.runtime).toMatch(/^0\.23\.2-aot-[0-9a-f]{12}$/u);
      expect(entryA.runtime).not.toBe(entryB.runtime);
      expect(entryA.runtime).not.toBe(entryC.runtime);
      expect(entryB.runtime).not.toBe(entryC.runtime);
      expect(
        existsSync(
          path.join(
            twHome,
            "terminal-worker",
            entryA.runtime,
            "paseo-terminal-worker-runtime.json",
          ),
        ),
      ).toBe(true);
      expect(
        existsSync(
          path.join(
            twHome,
            "terminal-worker",
            entryB.runtime,
            "paseo-terminal-worker-runtime.json",
          ),
        ),
      ).toBe(true);
      expect(
        existsSync(
          path.join(
            twHome,
            "terminal-worker",
            entryC.runtime,
            "paseo-terminal-worker-runtime.json",
          ),
        ),
      ).toBe(true);
    } finally {
      if (prevAot === undefined) delete process.env.TETHER_AOT_STANDALONE;
      else process.env.TETHER_AOT_STANDALONE = prevAot;
      if (prevAssets === undefined) delete process.env.TETHER_TERMINAL_WORKER_ASSETS_DIR;
      else process.env.TETHER_TERMINAL_WORKER_ASSETS_DIR = prevAssets;
    }
  });

  it("W13A: stages built-in plugin static assets recursively with zero code or config leaks", async () => {
    const buildMod = (await import(
      pathToFileURL(BUILD_STANDALONE_SCRIPT).href
    )) as BuildStandaloneModule & {
      stageBuiltinPluginsAssets?: (stageDir: string, srcRoot?: string) => Promise<void>;
    };
    expect(typeof buildMod.stageBuiltinPluginsAssets).toBe("function");

    const srcRoot = await makeTempDir("tether-w13a-bp-src-");
    const stageDir = await makeTempDir("tether-w13a-bp-stage-");
    const pluginSrc = path.join(srcRoot, "sample-plugin");
    await mkdir(path.join(pluginSrc, "assets"), { recursive: true });
    await mkdir(path.join(pluginSrc, "server"), { recursive: true });
    await writeFile(path.join(pluginSrc, "paseo-plugin.json"), '{"id":"sample"}\n', "utf8");
    await writeFile(path.join(pluginSrc, "paseo-plugin.bundles.json"), "{}\n", "utf8");
    for (const rel of [
      "icon.svg",
      "assets/a.png",
      "assets/b.webp",
      "assets/c.ico",
      "assets/d.gif",
      "assets/e.jpg",
      "assets/f.jpeg",
    ]) {
      await writeFile(path.join(pluginSrc, ...rel.split("/")), `asset:${rel}\n`, "utf8");
    }
    for (const rel of [
      "index.server.ts",
      "view.tsx",
      "a.js",
      "b.cjs",
      "c.mjs",
      "a.js.map",
      "package.json",
      "tsconfig.json",
      "tsconfig.build.json",
      "server/code.ts",
    ]) {
      await writeFile(path.join(pluginSrc, ...rel.split("/")), `forbidden:${rel}\n`, "utf8");
    }

    await buildMod.stageBuiltinPluginsAssets!(stageDir, srcRoot);
    const outPlugin = path.join(stageDir, "builtin-plugins", "sample-plugin");
    const stagedRel: string[] = [];
    const walk = async (dir: string): Promise<void> => {
      for (const entry of await readdir(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          await walk(full);
        } else if (entry.isFile()) {
          stagedRel.push(path.relative(outPlugin, full).replaceAll("\\", "/"));
        }
      }
    };
    await walk(outPlugin);
    stagedRel.sort();
    expect(stagedRel).toEqual([
      "assets/a.png",
      "assets/b.webp",
      "assets/c.ico",
      "assets/d.gif",
      "assets/e.jpg",
      "assets/f.jpeg",
      "icon.svg",
      "paseo-plugin.bundles.json",
      "paseo-plugin.json",
    ]);
    expect(existsSync(path.join(outPlugin, "server"))).toBe(false);
    buildMod.assertZeroSidecarEntries(
      stagedRel.map((rel) => ({
        path: `builtin-plugins/sample-plugin/${rel}`,
        data: Buffer.from("x"),
      })),
    );

    const realSrcRoot = path.join(
      REPO_ROOT,
      "packages",
      "server",
      "dist",
      "server",
      "builtin-plugins",
    );
    if (existsSync(realSrcRoot)) {
      const realStage = await makeTempDir("tether-w13a-bp-real-");
      await buildMod.stageBuiltinPluginsAssets!(realStage, realSrcRoot);
      const realOut = path.join(realStage, "builtin-plugins");
      const allReal: string[] = [];
      const walkReal = async (dir: string): Promise<void> => {
        for (const entry of await readdir(dir, { withFileTypes: true })) {
          const full = path.join(dir, entry.name);
          if (entry.isDirectory()) {
            await walkReal(full);
          } else if (entry.isFile()) {
            allReal.push(path.relative(realOut, full).replaceAll("\\", "/"));
          }
        }
      };
      await walkReal(realOut);
      const icons = allReal.filter((rel) => rel.endsWith("/icon.svg"));
      const leaked = allReal.filter((rel) =>
        /(?:\.(?:tsx?|[cm]?js|map)$|\/package\.json$|\/tsconfig.*\.json$)/iu.test(rel),
      );
      expect(icons.length).toBeGreaterThanOrEqual(8);
      expect(leaked).toEqual([]);
    }
  });
});
