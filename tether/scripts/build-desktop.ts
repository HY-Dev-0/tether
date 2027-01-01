import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(SCRIPT_DIR, "..");
const REPO_ROOT = path.resolve(EXT_ROOT, "..");
const DESKTOP_PKG_DIR = path.join(REPO_ROOT, "packages", "desktop");
const OVERLAY_DIR = path.join(EXT_ROOT, "targets", "desktop");
const BRAND_DIR = path.join(EXT_ROOT, "targets", "brand");
const BRAND_ASSETS_DIR = path.join(BRAND_DIR, "assets");
const BRAND_I18N_PATCHES_DIR = path.join(BRAND_DIR, "i18n-patches");
const I18N_PATCH_LOCALES = ["en", "zh-CN", "ja", "ko", "es", "fr", "pt-BR", "ru", "ar"] as const;
const BUILDER_CONFIG = path.join(OVERLAY_DIR, "electron-builder.tether.yml");
const BOOTSTRAP_SRC = path.join(OVERLAY_DIR, "tether-bootstrap.cjs");
const BOOTSTRAP_TEMP_DEST = path.join(DESKTOP_PKG_DIR, "dist", "tether-bootstrap.cjs");
const RUNTIME_SSH_DEPS = ["ssh2", "asn1", "bcrypt-pbkdf", "safer-buffer", "tweetnacl"] as const;

const nodeRequire = createRequire(import.meta.url);

interface BuilderYamlConfig {
  appId?: string;
  productName?: string;
  executableName?: string;
  protocols?: Array<{ name?: string; schemes?: string[] }>;
  publish?: unknown[];
  afterPack?: string;
  directories?: { output?: string };
  extraMetadata?: { main?: string };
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

function assertExists(filePath: string, label: string): void {
  if (!existsSync(filePath)) {
    throw new Error(`Missing required ${label}: ${filePath}`);
  }
}

async function validateBuilderConfig(): Promise<BuilderYamlConfig> {
  const yaml = nodeRequire("js-yaml") as { load(text: string): unknown };
  const raw = await readFile(BUILDER_CONFIG, "utf8");
  const cfg = yaml.load(raw) as BuilderYamlConfig;
  if (cfg.appId !== "hydev.tether") {
    throw new Error(`Expected appId "hydev.tether", got ${JSON.stringify(cfg.appId)}`);
  }
  if (cfg.productName !== "Tether" || cfg.executableName !== "Tether") {
    throw new Error('Expected productName and executableName to be "Tether"');
  }
  const schemes = cfg.protocols?.flatMap((p) => p.schemes ?? []) ?? [];
  if (schemes.length !== 1 || schemes[0] !== "tether") {
    throw new Error(`Expected protocols strictly ["tether"], got ${JSON.stringify(schemes)}`);
  }
  if (!Array.isArray(cfg.publish) || cfg.publish.length !== 0) {
    throw new Error("Expected publish: [] to disable upstream release publishing");
  }
  return cfg;
}

const { minifyWrappedServerBundle } = nodeRequire(path.join(OVERLAY_DIR, "after-pack.cjs")) as {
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

function collectRequiredStagingFiles(): string[] {
  const files = [
    path.join(EXT_ROOT, "package.json"),
    path.join(EXT_ROOT, "LICENSE"),
    path.join(EXT_ROOT, "dist", "host", "index.js"),
    path.join(
      EXT_ROOT,
      "dist",
      "native",
      `tether-host-core.${process.platform}-${process.arch}.node`,
    ),
    path.join(EXT_ROOT, "dist", "rtmuxd-x86_64-unknown-linux-musl"),
    path.join(EXT_ROOT, "plugin", "paseo-plugin.json"),
    path.join(REPO_ROOT, "LICENSE"),
    path.join(REPO_ROOT, "NOTICE"),
    BOOTSTRAP_SRC,
    path.join(OVERLAY_DIR, "after-pack.cjs"),
    path.join(OVERLAY_DIR, "bin", "tether"),
    path.join(OVERLAY_DIR, "bin", "tether.cmd"),
    path.join(BRAND_DIR, "brand-web-ui.cjs"),
    ...I18N_PATCH_LOCALES.map((locale) => path.join(BRAND_I18N_PATCHES_DIR, `${locale}.json`)),
    path.join(BRAND_ASSETS_DIR, "icon.png"),
    path.join(BRAND_ASSETS_DIR, "128x128.png"),
    path.join(BRAND_ASSETS_DIR, "icon.ico"),
  ];
  for (const filePath of files) {
    assertExists(filePath, "staging input");
  }
  for (const dep of RUNTIME_SSH_DEPS) {
    const depPkg = path.join(EXT_ROOT, "node_modules", dep, "package.json");
    assertExists(depPkg, `runtime dependency ${dep}`);
    files.push(depPkg);
  }
  return files.map((filePath) => path.relative(REPO_ROOT, filePath).replaceAll("\\", "/"));
}

function checkUpstreamDesktopInputs(): Record<string, boolean> {
  return {
    desktopMainJs: existsSync(path.join(DESKTOP_PKG_DIR, "dist", "main.js")),
    appDist: existsSync(path.join(REPO_ROOT, "packages", "app", "dist")),
    builtinPluginsDist: existsSync(
      path.join(REPO_ROOT, "packages", "server", "dist", "server", "builtin-plugins"),
    ),
    electronBuilder: existsSync(path.join(REPO_ROOT, "node_modules", "electron-builder")),
  };
}

function assertUpstreamReady(status: Record<string, boolean>): void {
  const missing = Object.entries(status)
    .filter(([, present]) => !present)
    .map(([name]) => name);
  if (missing.length > 0) {
    throw new Error(
      `Upstream desktop build inputs missing (${missing.join(", ")}). Run upstream build first: npm run build:app-deps:clean && npm run build:clean --workspace=@getpaseo/server && npm run build:clean --workspace=@getpaseo/cli && npm run build:main --workspace=@getpaseo/desktop`,
    );
  }
}

export interface BuildElectronBuilderCliArgsInput {
  readonly isDir: boolean;
  readonly passthroughArgs: readonly string[];
  readonly platform?: NodeJS.Platform;
  readonly env?: NodeJS.ProcessEnv;
}

export function buildElectronBuilderCliArgs(input: BuildElectronBuilderCliArgsInput): string[] {
  const platform = input.platform ?? process.platform;
  const env = input.env ?? process.env;
  const targetsMac =
    input.passthroughArgs.includes("--mac") ||
    input.passthroughArgs.includes("-m") ||
    (platform === "darwin" &&
      !input.passthroughArgs.includes("--win") &&
      !input.passthroughArgs.includes("-w") &&
      !input.passthroughArgs.includes("--linux") &&
      !input.passthroughArgs.includes("-l"));
  const hasExplicitMacIdentityArg = input.passthroughArgs.some((arg) =>
    arg.startsWith("-c.mac.identity="),
  );
  const hasSigningCredentials = Boolean(env.CSC_LINK?.trim()) || Boolean(env.CSC_NAME?.trim());
  const useMacAdHocSign =
    targetsMac &&
    env.CSC_IDENTITY_AUTO_DISCOVERY === "false" &&
    !hasSigningCredentials &&
    !hasExplicitMacIdentityArg;

  return [
    "--config",
    "../../tether/targets/desktop/electron-builder.tether.yml",
    "--publish",
    "never",
    "-c.extraMetadata.main=dist/tether-bootstrap.cjs",
    ...(useMacAdHocSign
      ? ["-c.mac.identity=-", "-c.mac.hardenedRuntime=false", "-c.mac.timestamp=none"]
      : []),
    ...(input.isDir ? ["--dir"] : []),
    ...input.passthroughArgs,
  ];
}

async function main(): Promise<void> {
  const rawArgs = process.argv.slice(2);
  const dryRun = rawArgs.includes("--dry-run");
  const isDir = rawArgs.includes("--dir");
  const passthroughArgs = rawArgs.filter((arg) => arg !== "--dry-run" && arg !== "--dir");

  const cfg = await validateBuilderConfig();
  const stagingFiles = collectRequiredStagingFiles();
  const upstreamReady = checkUpstreamDesktopInputs();
  const tempDir = await mkdtemp(path.join(os.tmpdir(), "tether-desktop-build-"));
  let wroteTempBootstrap = false;

  try {
    const precompiled = await precompilePluginToTemp(tempDir);
    if (dryRun) {
      process.stdout.write(
        `${JSON.stringify(
          {
            appId: cfg.appId,
            productName: cfg.productName,
            executableName: cfg.executableName,
            outputDir: cfg.directories?.output ?? null,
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
    await mkdir(path.dirname(BOOTSTRAP_TEMP_DEST), { recursive: true });
    wroteTempBootstrap = true;
    await copyFile(BOOTSTRAP_SRC, BOOTSTRAP_TEMP_DEST);

    const desktopRequire = createRequire(path.join(DESKTOP_PKG_DIR, "package.json"));
    const builderCliJs = desktopRequire.resolve("electron-builder/cli.js");
    const builderArgs = buildElectronBuilderCliArgs({ isDir, passthroughArgs });
    const result = spawnSync("node", [builderCliJs, ...builderArgs], {
      cwd: DESKTOP_PKG_DIR,
      stdio: "inherit",
      env: {
        ...process.env,
        TETHER_PRECOMPILED_PLUGIN_BUNDLES: precompiled.bundlesPath,
      },
      shell: false,
    });
    if (result.error) {
      throw result.error;
    }
    if (result.status !== 0) {
      throw new Error(`electron-builder exited with code ${String(result.status)}`);
    }
  } finally {
    if (wroteTempBootstrap) {
      await rm(BOOTSTRAP_TEMP_DEST, { force: true });
    }
    await rm(tempDir, { recursive: true, force: true });
  }
}

const isMain =
  (import.meta as ImportMeta & { main?: boolean }).main === true ||
  (typeof process.argv[1] === "string" &&
    path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url)));

if (isMain) {
  await main();
}
