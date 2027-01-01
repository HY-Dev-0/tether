import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import {
  copyFile,
  cp,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rename,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  packRuntimeArchive,
  RTMUXD_BINARY_NAME,
  type RuntimeArchiveEntry,
} from "../targets/standalone/standalone-runtime.js";
import {
  createTetherStandaloneAotPlugin,
  type BunPluginLike,
} from "../targets/standalone/aot-shims.js";
import type * as BrandWebUi from "../targets/brand/brand-web-ui.js";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(SCRIPT_DIR, "..");
const REPO_ROOT = path.resolve(EXT_ROOT, "..");
const BRAND_DIR = path.join(EXT_ROOT, "targets", "brand");
const BRAND_ASSETS_DIR = path.join(BRAND_DIR, "assets");
const BRAND_I18N_PATCHES_DIR = path.join(BRAND_DIR, "i18n-patches");
const I18N_PATCH_LOCALES = ["en", "zh-CN", "ja", "ko", "es", "fr", "pt-BR", "ru", "ar"] as const;
const BRAND_SCRIPT_CJS = path.join(BRAND_DIR, "brand-web-ui.cjs");
const STANDALONE_DIR = path.join(EXT_ROOT, "targets", "standalone");

const REQUIRED_AOT_TRANSFORMS = [
  "compiler",
  "platformPolicy",
  "bootstrap",
  "builtinPlugins",
  "supervisorEntrypoint",
  "terminalWorkerRuntime",
  "terminalWorkerProcess",
  "ghosttyVtIndex",
  "terminalZshDir",
  "cliDaemonRunner",
] as const;

const OPENCODE_BRIDGE_ASSETS = [
  "bridge-plugin.bundle.mjs",
  "v2/bridge-plugin.bundle.mjs",
  "v2/state.mjs",
] as const;

const nodeRequire = createRequire(import.meta.url);

interface BunBuildOutputLike {
  success: boolean;
  logs?: Array<{ message?: string; text?: string }>;
}

interface BunBuilderSurface {
  build(options: {
    entrypoints: string[];
    outdir: string;
    naming: string;
    target: "bun";
    format: "esm";
    splitting: boolean;
    external: string[];
    plugins: BunPluginLike[];
  }): Promise<BunBuildOutputLike>;
}

interface CompilerBuildModule {
  compileDirectoryPlugin(
    directory: string,
    version: string,
    builtinId?: string,
  ): Promise<{
    serverBundle: string | null;
    clientBundle: string | null;
  }>;
}

export interface CliOptions {
  dryRun: boolean;
  obfuscate: boolean;
  appDistOverride: string | null;
  outOverride: string | null;
  privateMapOutOverride: string | null;
}

function parseValueOption(
  argv: readonly string[],
  index: number,
  flag: string,
): { value: string; nextIndex: number } | null {
  const arg = argv[index]!;
  if (arg === flag) {
    const raw = argv[index + 1];
    if (!raw) throw new Error(`Missing value for ${flag}`);
    return { value: raw, nextIndex: index + 1 };
  }
  const prefix = `${flag}=`;
  if (arg.startsWith(prefix)) {
    const raw = arg.slice(prefix.length);
    if (!raw) throw new Error(`Missing value for ${flag}`);
    return { value: raw, nextIndex: index };
  }
  return null;
}

export function parseCliOptions(argv: readonly string[]): CliOptions {
  let dryRun = false;
  let obfuscate = false;
  let appDistOverride: string | null = null;
  let outOverride: string | null = null;
  let privateMapOutOverride: string | null = null;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--dry-run") {
      dryRun = true;
      continue;
    }
    if (arg === "--obfuscate") {
      obfuscate = true;
      continue;
    }
    const appDistOpt = parseValueOption(argv, i, "--app-dist");
    if (appDistOpt) {
      appDistOverride = path.resolve(appDistOpt.value);
      i = appDistOpt.nextIndex;
      continue;
    }
    const outOpt = parseValueOption(argv, i, "--out");
    if (outOpt) {
      outOverride = path.resolve(outOpt.value);
      i = outOpt.nextIndex;
      continue;
    }
    const mapOpt = parseValueOption(argv, i, "--private-map-out");
    if (mapOpt) {
      privateMapOutOverride = path.resolve(mapOpt.value);
      i = mapOpt.nextIndex;
      continue;
    }
    throw new Error(`Unknown build-standalone option: ${arg}`);
  }

  return { dryRun, obfuscate, appDistOverride, outOverride, privateMapOutOverride };
}

function assertExists(filePath: string, label: string): void {
  if (!existsSync(filePath)) {
    throw new Error(`Missing required ${label}: ${filePath}`);
  }
}

function hostAddonFileName(): string {
  return `tether-host-core.${process.platform}-${process.arch}.node`;
}

function collectRequiredStagingFiles(): string[] {
  const addonName = hostAddonFileName();
  const files = [
    path.join(EXT_ROOT, "package.json"),
    path.join(EXT_ROOT, "LICENSE"),
    path.join(EXT_ROOT, "dist", "native", addonName),
    path.join(EXT_ROOT, "dist", RTMUXD_BINARY_NAME),
    path.join(EXT_ROOT, "host", "src", "index.ts"),
    path.join(EXT_ROOT, "plugin", "paseo-plugin.json"),
    path.join(REPO_ROOT, "LICENSE"),
    path.join(REPO_ROOT, "NOTICE"),
    path.join(BRAND_DIR, "brand-web-ui.cjs"),
    ...I18N_PATCH_LOCALES.map((locale) => path.join(BRAND_I18N_PATCHES_DIR, `${locale}.json`)),
    path.join(BRAND_ASSETS_DIR, "icon.png"),
    path.join(BRAND_ASSETS_DIR, "128x128.png"),
    path.join(BRAND_ASSETS_DIR, "icon.ico"),
    path.join(STANDALONE_DIR, "standalone-entry.ts"),
    path.join(STANDALONE_DIR, "standalone-runtime.ts"),
    path.join(STANDALONE_DIR, "standalone-roles.ts"),
    path.join(STANDALONE_DIR, "aot-shims.ts"),
    path.join(STANDALONE_DIR, "bun-terminal-pty.ts"),
  ];
  for (const filePath of files) {
    assertExists(filePath, "staging input");
  }
  return files.map((filePath) => path.relative(REPO_ROOT, filePath).replaceAll("\\", "/"));
}

function checkUpstreamStandaloneInputs(appDistDir: string): Record<string, boolean> {
  return {
    serverDist: existsSync(
      path.join(REPO_ROOT, "packages", "server", "dist", "scripts", "supervisor-entrypoint.js"),
    ),
    cliDist: existsSync(path.join(REPO_ROOT, "packages", "cli", "dist", "index.js")),
    builtinPluginsDist: existsSync(
      path.join(REPO_ROOT, "packages", "server", "dist", "server", "builtin-plugins"),
    ),
    terminalWorkerAssetsDist: existsSync(
      path.join(REPO_ROOT, "packages", "server", "dist", "server", "terminal-worker", "wasm"),
    ),
    appDist: existsSync(appDistDir),
  };
}

function assertUpstreamReady(status: Record<string, boolean>): void {
  const missing = Object.entries(status)
    .filter(([, present]) => !present)
    .map(([name]) => name);
  if (missing.length > 0) {
    throw new Error(`Missing standalone build inputs: ${missing.join(", ")}`);
  }
}

const { minifyWrappedServerBundle } = nodeRequire(
  path.join(EXT_ROOT, "targets", "desktop", "after-pack.cjs"),
) as {
  minifyWrappedServerBundle(serverBundle: string): Promise<string>;
};

async function precompilePluginToTemp(tempDir: string): Promise<{
  bundlesPath: string;
  serverBundleBytes: number;
  clientBundleBytes: number;
}> {
  const rootPkg = JSON.parse(await readFile(path.join(REPO_ROOT, "package.json"), "utf8")) as {
    version?: string;
  };
  const version = rootPkg.version ?? "0.0.0";
  const compilerPath = path.join(
    REPO_ROOT,
    "packages",
    "server",
    "src",
    "server",
    "plugins",
    "compiler-build.ts",
  );
  const compiler = (await import(pathToFileURL(compilerPath).href)) as CompilerBuildModule;
  const compiled = await compiler.compileDirectoryPlugin(
    path.join(EXT_ROOT, "plugin"),
    version,
    "ssh-remote-hosts",
  );
  if (!compiled.serverBundle) {
    throw new Error("Plugin precompilation produced no serverBundle");
  }
  const serverBundle = await minifyWrappedServerBundle(compiled.serverBundle);
  const bundlesJson = JSON.stringify({
    serverBundle,
    clientBundle: compiled.clientBundle ?? null,
  });
  const bundlesPath = path.join(tempDir, "paseo-plugin.bundles.json");
  await writeFile(bundlesPath, bundlesJson, "utf8");
  return {
    bundlesPath,
    serverBundleBytes: Buffer.byteLength(serverBundle, "utf8"),
    clientBundleBytes: compiled.clientBundle ? Buffer.byteLength(compiled.clientBundle, "utf8") : 0,
  };
}

const BUILTIN_PLUGIN_STATIC_ASSET_EXTS = new Set([
  ".svg",
  ".png",
  ".webp",
  ".ico",
  ".gif",
  ".jpg",
  ".jpeg",
]);
const BUILTIN_PLUGIN_EXCLUDED_FILE_RE =
  /(?:\.(?:tsx?|[cm]?js|map)$|^package\.json$|^tsconfig.*\.json$)/iu;

async function copyBuiltinPluginStaticAssets(srcDir: string, destDir: string): Promise<void> {
  for (const entry of await readdir(srcDir, { withFileTypes: true })) {
    const srcPath = path.join(srcDir, entry.name);
    const destPath = path.join(destDir, entry.name);
    if (entry.isDirectory()) {
      await copyBuiltinPluginStaticAssets(srcPath, destPath);
      continue;
    }
    if (!entry.isFile()) continue;
    if (BUILTIN_PLUGIN_EXCLUDED_FILE_RE.test(entry.name)) continue;
    if (!BUILTIN_PLUGIN_STATIC_ASSET_EXTS.has(path.extname(entry.name).toLowerCase())) continue;
    await mkdir(path.dirname(destPath), { recursive: true });
    await copyFile(srcPath, destPath);
  }
}

export async function stageBuiltinPluginsAssets(
  stageDir: string,
  srcRoot: string = path.join(REPO_ROOT, "packages", "server", "dist", "server", "builtin-plugins"),
): Promise<void> {
  const destRoot = path.join(stageDir, "builtin-plugins");
  await mkdir(destRoot, { recursive: true });
  for (const entry of await readdir(srcRoot, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const pluginSrc = path.join(srcRoot, entry.name);
    const manifestSrc = path.join(pluginSrc, "paseo-plugin.json");
    const bundlesSrc = path.join(pluginSrc, "paseo-plugin.bundles.json");
    if (!existsSync(manifestSrc) || !existsSync(bundlesSrc)) continue;
    const pluginDest = path.join(destRoot, entry.name);
    await mkdir(pluginDest, { recursive: true });
    await cp(manifestSrc, path.join(pluginDest, "paseo-plugin.json"));
    await cp(bundlesSrc, path.join(pluginDest, "paseo-plugin.bundles.json"));
    await copyBuiltinPluginStaticAssets(pluginSrc, pluginDest);
  }
}

async function stageTerminalWorkerAssets(stageDir: string): Promise<void> {
  const srcRoot = path.join(REPO_ROOT, "packages", "server", "dist", "server", "terminal-worker");
  const destRoot = path.join(stageDir, "terminal-worker-assets");
  await mkdir(destRoot, { recursive: true });
  const shellIntSrc = path.join(srcRoot, "shell-integration");
  const wasmSrc = path.join(srcRoot, "wasm");
  if (existsSync(shellIntSrc)) {
    await cp(shellIntSrc, path.join(destRoot, "shell-integration"), { recursive: true });
  }
  if (existsSync(wasmSrc)) {
    await cp(wasmSrc, path.join(destRoot, "wasm"), { recursive: true });
  }
}

const FORBIDDEN_ARCHIVE_DEBUG_RE = /(?:\.map(?:\.js)?(?:\.(?:br|gz))?|\.pdb)$/iu;
const FORBIDDEN_PUBLIC_DEBUG_RE = /(?:\.map|\.map\.js|\.pdb)$/iu;

async function stripDebugSidecars(rootDir: string): Promise<void> {
  if (!existsSync(rootDir)) return;
  for (const entry of await readdir(rootDir, { withFileTypes: true })) {
    const fullPath = path.join(rootDir, entry.name);
    if (entry.isDirectory()) {
      await stripDebugSidecars(fullPath);
    } else if (entry.isFile() && FORBIDDEN_ARCHIVE_DEBUG_RE.test(entry.name)) {
      await rm(fullPath, { force: true });
    }
  }
}

async function stageAotRuntimeAssets(
  stageDir: string,
  appDistDir: string,
  bundlesPath: string,
): Promise<void> {
  const brandMod = nodeRequire(BRAND_SCRIPT_CJS) as typeof BrandWebUi;
  const webUiDir = path.join(stageDir, "web-ui");
  brandMod.stageBrandedWebUi({
    sourceDistDir: appDistDir,
    targetDistDir: webUiDir,
    brandAssetsDir: BRAND_ASSETS_DIR,
    precompress: true,
  });
  await stripDebugSidecars(webUiDir);

  await cp(path.join(REPO_ROOT, "LICENSE"), path.join(stageDir, "LICENSE"));
  await cp(path.join(REPO_ROOT, "NOTICE"), path.join(stageDir, "NOTICE"));
  await mkdir(path.join(stageDir, "tether"), { recursive: true });
  await cp(path.join(EXT_ROOT, "LICENSE"), path.join(stageDir, "tether", "LICENSE"));
  await cp(
    path.join(EXT_ROOT, "dist", RTMUXD_BINARY_NAME),
    path.join(stageDir, RTMUXD_BINARY_NAME),
  );

  const tetherPluginDest = path.join(stageDir, "tether-plugin");
  await mkdir(tetherPluginDest, { recursive: true });
  await cp(
    path.join(EXT_ROOT, "plugin", "paseo-plugin.json"),
    path.join(tetherPluginDest, "paseo-plugin.json"),
  );
  await cp(bundlesPath, path.join(tetherPluginDest, "paseo-plugin.bundles.json"));

  await stageBuiltinPluginsAssets(stageDir);
  await stageTerminalWorkerAssets(stageDir);
}

export function assertZeroSidecarEntries(entries: readonly RuntimeArchiveEntry[]): void {
  const violations: string[] = [];
  for (const entry of entries) {
    const p = entry.path.replaceAll("\\", "/");
    const lower = p.toLowerCase();
    if (lower.endsWith(".node")) {
      violations.push(`forbidden .node sidecar: ${p}`);
    } else if (FORBIDDEN_ARCHIVE_DEBUG_RE.test(p)) {
      violations.push(`forbidden debug/map sidecar: ${p}`);
    } else if (lower.includes("node-pty")) {
      violations.push(`forbidden node-pty entry: ${p}`);
    } else if (lower.includes("sherpa-onnx")) {
      violations.push(`forbidden sherpa-onnx entry: ${p}`);
    } else if (p === "tether/dist/host/index.js") {
      violations.push(`forbidden host JS on disk: ${p}`);
    } else if (p.includes("@getpaseo/") && /\.[cm]?js$/iu.test(p)) {
      violations.push(`forbidden @getpaseo JS on disk: ${p}`);
    } else if (
      (p.startsWith("tether-plugin/") || p.startsWith("builtin-plugins/")) &&
      /\.tsx?$/iu.test(p)
    ) {
      violations.push(`forbidden plugin TS source on disk: ${p}`);
    }
  }
  if (violations.length > 0) {
    throw new Error(`AOT runtime archive violated zero-sidecar policy:\n${violations.join("\n")}`);
  }
}

export function normalizeArchiveEntryMode(relPath: string, statMode: number): number {
  const posix = relPath.replaceAll("\\", "/");
  if (
    posix === RTMUXD_BINARY_NAME ||
    posix === `tether/dist/${RTMUXD_BINARY_NAME}` ||
    posix === "spawn-helper" ||
    posix.endsWith("/spawn-helper") ||
    /(?:^|\/)\.?bin\/[^/]+$/u.test(posix)
  ) {
    return 0o755;
  }
  return statMode & 0o777 || 0o644;
}

async function collectArchiveEntries(rootDir: string): Promise<RuntimeArchiveEntry[]> {
  const entries: RuntimeArchiveEntry[] = [];
  async function walk(current: string): Promise<void> {
    const dirEntries = await readdir(current, { withFileTypes: true });
    dirEntries.sort((a, b) => a.name.localeCompare(b.name));
    for (const dirEntry of dirEntries) {
      const fullPath = path.join(current, dirEntry.name);
      if (dirEntry.isDirectory()) {
        await walk(fullPath);
      } else if (dirEntry.isFile()) {
        const info = await stat(fullPath);
        const rel = path.relative(rootDir, fullPath).replaceAll("\\", "/");
        entries.push({
          path: rel,
          data: await readFile(fullPath),
          mode: normalizeArchiveEntryMode(rel, info.mode),
        });
      }
    }
  }
  await walk(rootDir);
  return entries;
}

async function stageOpenCodeBridgeAssets(tempDir: string): Promise<string[]> {
  const srcRoot = path.join(
    REPO_ROOT,
    "packages",
    "server",
    "dist",
    "server",
    "server",
    "agent",
    "providers",
    "opencode",
  );
  const assetFlags: string[] = [];
  for (const rel of OPENCODE_BRIDGE_ASSETS) {
    const src = path.join(srcRoot, ...rel.split("/"));
    if (!existsSync(src)) continue;
    const dest = path.join(tempDir, ...rel.split("/"));
    await mkdir(path.dirname(dest), { recursive: true });
    await cp(src, dest);
    assetFlags.push("--asset", rel);
  }
  return assetFlags;
}

function getBunBuilder(): BunBuilderSurface {
  const candidate = (globalThis as { Bun?: BunBuilderSurface }).Bun;
  if (!candidate || typeof candidate.build !== "function") {
    throw new Error("build-standalone.ts must be executed with Bun >= 1.5");
  }
  return candidate;
}

async function buildStage1Bundle(tempDir: string, version: string): Promise<string> {
  const stage1Entry = path.join(tempDir, "stage1-entry.ts");
  const rolesPath = path.join(STANDALONE_DIR, "standalone-roles.ts");
  const hostIndexPath = path.join(EXT_ROOT, "host", "src", "index.ts");
  const supervisorPath = path.join(
    REPO_ROOT,
    "packages",
    "server",
    "dist",
    "scripts",
    "supervisor-entrypoint.js",
  );
  const daemonWorkerPath = path.join(
    REPO_ROOT,
    "packages",
    "server",
    "dist",
    "server",
    "server",
    "daemon-worker.js",
  );
  const terminalWorkerPath = path.join(
    REPO_ROOT,
    "packages",
    "server",
    "dist",
    "server",
    "terminal",
    "terminal-worker-process.js",
  );
  const daemonControlPath = path.join(
    REPO_ROOT,
    "packages",
    "server",
    "dist",
    "server",
    "server",
    "daemon-instance.js",
  );
  const cliPath = path.join(REPO_ROOT, "packages", "cli", "dist", "index.js");

  const stage1Source = [
    `import * as embeddedHostModule from ${JSON.stringify(hostIndexPath)};`,
    `import { runStandaloneRoles } from ${JSON.stringify(rolesPath)};`,
    `export async function runCompiledStandalone(input) {`,
    `  await runStandaloneRoles({`,
    `    version: input.version,`,
    `    payloadHash: input.payloadHash,`,
    `    embeddedNativeCore: input.embeddedNativeCore,`,
    `    embeddedHostModule,`,
    `    loadPayloadArchive: input.loadPayloadArchive,`,
    `    loadSupervisor: () => import(${JSON.stringify(supervisorPath)}),`,
    `    loadDaemonWorker: () => import(${JSON.stringify(daemonWorkerPath)}),`,
    `    loadTerminalWorker: () => import(${JSON.stringify(terminalWorkerPath)}),`,
    `    loadDaemonControl: () => import(${JSON.stringify(daemonControlPath)}),`,
    `    loadCli: () => import(${JSON.stringify(cliPath)}),`,
    `  });`,
    `}`,
    "",
  ].join("\n");
  await writeFile(stage1Entry, stage1Source, "utf8");

  const matched = new Set<string>();
  const bunBuilder = getBunBuilder();
  const result = await bunBuilder.build({
    entrypoints: [stage1Entry],
    outdir: tempDir,
    naming: "standalone-roles.bundle.js",
    target: "bun",
    format: "esm",
    splitting: false,
    external: ["esbuild"],
    plugins: [
      createTetherStandaloneAotPlugin({
        repoRoot: REPO_ROOT,
        version,
        onTransformMatched: (name) => {
          matched.add(name);
        },
      }),
    ],
  });

  if (!result.success) {
    const details = (result.logs ?? [])
      .map((log) => log.message ?? log.text ?? String(log))
      .join("\n");
    throw new Error(`Stage 1 Bun.build failed:\n${details}`);
  }

  const missingTransforms = REQUIRED_AOT_TRANSFORMS.filter((name) => !matched.has(name));
  if (missingTransforms.length > 0) {
    throw new Error(
      `Stage 1 AOT plugin did not match required transforms: ${missingTransforms.join(", ")}`,
    );
  }
  return path.join(tempDir, "standalone-roles.bundle.js");
}

function toWindowsVersion(rawVersion: string): string {
  const parts = rawVersion
    .split(/[^0-9]+/u)
    .filter(Boolean)
    .slice(0, 3);
  while (parts.length < 3) parts.push("0");
  return `${parts.join(".")}.0`;
}

export function resolveDefaultPrivateMapPath(outPath: string): string {
  return path.join(EXT_ROOT, "release", "private", `${path.basename(outPath)}.private.map`);
}

export interface RelocateMapDeps {
  rename?: (src: string, dest: string) => Promise<void>;
  copyFile?: (src: string, dest: string) => Promise<void>;
  rm?: (target: string, options?: { force?: boolean }) => Promise<void>;
}

async function moveFileWithExdevFallback(
  src: string,
  dest: string,
  deps: RelocateMapDeps,
): Promise<void> {
  const doRename = deps.rename ?? rename;
  const doCopy = deps.copyFile ?? copyFile;
  const doRm = deps.rm ?? rm;
  try {
    await doRename(src, dest);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EXDEV") {
      throw error;
    }
    await doCopy(src, dest);
    await doRm(src, { force: true });
  }
}

function sameDir(dirA: string, dirB: string): boolean {
  const a = path.resolve(dirA);
  const b = path.resolve(dirB);
  return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
}

export async function relocatePrivateMapFiles(
  outPath: string,
  targetMapPath: string,
  deps: RelocateMapDeps = {},
): Promise<string> {
  const rawMapPath = `${outPath}.map`;
  const rawMapJsPath = `${outPath}.map.js`;
  const outDir = path.dirname(outPath);
  const doRm = deps.rm ?? rm;

  try {
    if (sameDir(path.dirname(targetMapPath), outDir)) {
      throw new Error(
        `Refusing private map output in the same directory as public binary: ${targetMapPath}`,
      );
    }

    let movedCount = 0;
    if (existsSync(rawMapPath)) {
      await mkdir(path.dirname(targetMapPath), { recursive: true });
      await moveFileWithExdevFallback(rawMapPath, targetMapPath, deps);
      movedCount += 1;
    }
    if (existsSync(rawMapJsPath)) {
      const targetMapJsPath = `${targetMapPath}.js`;
      await mkdir(path.dirname(targetMapJsPath), { recursive: true });
      await moveFileWithExdevFallback(rawMapJsPath, targetMapJsPath, deps);
      movedCount += 1;
    }
    if (movedCount === 0) {
      throw new Error(`Obfuscated build produced no private map files for ${outPath}`);
    }

    const leftovers = (await readdir(outDir, { withFileTypes: true }))
      .filter((entry) => entry.isFile() && FORBIDDEN_PUBLIC_DEBUG_RE.test(entry.name))
      .map((entry) => entry.name);
    if (leftovers.length > 0) {
      throw new Error(
        `Forbidden debug/map files remained in public output directory ${outDir}: ${leftovers.join(", ")}`,
      );
    }
    return targetMapPath;
  } catch (error) {
    await doRm(rawMapPath, { force: true }).catch(() => undefined);
    await doRm(rawMapJsPath, { force: true }).catch(() => undefined);
    throw error;
  }
}

function compileAotExecutable(options: {
  tempDir: string;
  entryFile: string;
  outPath: string;
  version: string;
  obfuscate: boolean;
  assetFlags: string[];
}): void {
  const args = [
    "build",
    "--compile",
    "--aot",
    "--no-compile-function-source",
    "--no-compile-autoload-dotenv",
    "--no-compile-autoload-bunfig",
    "--external",
    "esbuild",
    ...(options.obfuscate ? ["--obfuscate"] : []),
    ...options.assetFlags,
    "--outfile",
    options.outPath,
  ];
  if (process.platform === "win32") {
    args.push(
      "--windows-icon",
      path.join(BRAND_ASSETS_DIR, "icon.ico"),
      "--windows-title",
      "Tether",
      "--windows-publisher",
      "He Yang (贺旸, @wildfire / HY-Dev)",
      "--windows-description",
      "Tether Standalone",
      "--windows-copyright",
      "Copyright (c) 2026-present He Yang (贺旸, @wildfire / HY-Dev). All Rights Reserved.",
      "--windows-version",
      toWindowsVersion(options.version),
    );
  }
  args.push(options.entryFile);

  const result = spawnSync("bun", args, {
    cwd: options.tempDir,
    stdio: "inherit",
    shell: false,
  });
  if (result.error) {
    throw result.error;
  }
  if (result.status !== 0) {
    throw new Error(`bun build --compile --aot exited with code ${String(result.status)}`);
  }
  if (process.platform === "darwin") {
    const signRes = spawnSync("codesign", ["--force", "--sign", "-", options.outPath], {
      stdio: "inherit",
      shell: false,
    });
    if (signRes.error) {
      throw signRes.error;
    }
    if (signRes.status !== 0) {
      throw new Error(`codesign ad-hoc signing failed with code ${String(signRes.status)}`);
    }
  }
}

async function main(): Promise<void> {
  const options = parseCliOptions(process.argv.slice(2));
  const stagingFiles = collectRequiredStagingFiles();
  const appDistDir = options.appDistOverride ?? path.join(REPO_ROOT, "packages", "app", "dist");
  const defaultOutName = process.platform === "win32" ? "tether.exe" : "tether";
  const outPath =
    options.outOverride ?? path.join(EXT_ROOT, "release", "standalone", defaultOutName);
  const privateMapPath = options.obfuscate
    ? (options.privateMapOutOverride ?? resolveDefaultPrivateMapPath(outPath))
    : null;
  const upstreamReady = checkUpstreamStandaloneInputs(appDistDir);
  const rootPkg = JSON.parse(await readFile(path.join(REPO_ROOT, "package.json"), "utf8")) as {
    version?: string;
  };
  const version = rootPkg.version ?? "0.0.0";
  const tempDir = await mkdtemp(path.join(os.tmpdir(), "tether-standalone-build-"));

  try {
    const precompiled = await precompilePluginToTemp(tempDir);
    if (options.dryRun) {
      process.stdout.write(
        `${JSON.stringify(
          {
            productName: "Tether",
            aotMode: true,
            version,
            obfuscate: options.obfuscate,
            outputPath: path.relative(REPO_ROOT, outPath).replaceAll("\\", "/"),
            privateMapPath: privateMapPath
              ? path.relative(REPO_ROOT, privateMapPath).replaceAll("\\", "/")
              : null,
            pluginBundleCompiled: true,
            serverBundleBytes: precompiled.serverBundleBytes,
            clientBundleBytes: precompiled.clientBundleBytes,
            stagingFiles,
            upstreamReady,
          },
          null,
          2,
        )}\n`,
      );
      return;
    }

    assertUpstreamReady(upstreamReady);

    // Stage 1: Bun.build pre-bundle with AOT shims (no .node import in Stage 1).
    await buildStage1Bundle(tempDir, version);

    // Stage 2: Pure static runtime asset archive (zero JS/node-pty/sherpa/.node sidecars).
    const stageDir = path.join(tempDir, "runtime-stage");
    await mkdir(stageDir, { recursive: true });
    await stageAotRuntimeAssets(stageDir, appDistDir, precompiled.bundlesPath);

    const entries = await collectArchiveEntries(stageDir);
    assertZeroSidecarEntries(entries);
    const packed = packRuntimeArchive(entries);
    const payloadHash = createHash("sha256").update(packed).digest("hex");
    await writeFile(path.join(tempDir, "runtime-assets.bin"), packed);

    const addonName = hostAddonFileName();
    await cp(path.join(EXT_ROOT, "dist", "native", addonName), path.join(tempDir, addonName));
    const assetFlags = await stageOpenCodeBridgeAssets(tempDir);

    const registerNativePath = path.join(tempDir, "register-native.ts");
    await writeFile(
      registerNativePath,
      [
        `import addon from ${JSON.stringify(`./${addonName}`)};`,
        `(globalThis as Record<string, unknown>).__TETHER_EMBEDDED_NATIVE_CORE__ = addon;`,
        `export { addon };`,
        "",
      ].join("\n"),
      "utf8",
    );

    const entryPath = path.join(tempDir, "aot-entry.ts");
    await writeFile(
      entryPath,
      [
        `import { addon } from "./register-native.ts";`,
        `import payloadAssetPath from "./runtime-assets.bin" with { type: "file" };`,
        `import { runCompiledStandalone } from "./standalone-roles.bundle.js";`,
        `await runCompiledStandalone({`,
        `  version: ${JSON.stringify(version)},`,
        `  payloadHash: ${JSON.stringify(payloadHash)},`,
        `  embeddedNativeCore: addon,`,
        `  loadPayloadArchive: async () => new Uint8Array(await Bun.file(payloadAssetPath).arrayBuffer()),`,
        `});`,
        "",
      ].join("\n"),
      "utf8",
    );

    await mkdir(path.dirname(outPath), { recursive: true });
    compileAotExecutable({
      tempDir,
      entryFile: entryPath,
      outPath,
      version,
      obfuscate: options.obfuscate,
      assetFlags,
    });

    if (options.obfuscate && privateMapPath) {
      await relocatePrivateMapFiles(outPath, privateMapPath);
    }
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
}

const isMain =
  typeof process.argv[1] === "string" &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  await main();
}
