import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import EventEmitter from "node:events";
import {
  chmod,
  copyFile,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import Module, { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { afterEach, describe, expect, it } from "vitest";

const execFileAsync = promisify(execFile);
const nodeRequire = createRequire(import.meta.url);

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(TEST_DIR, "..", "..", "..");
const REPO_ROOT = path.resolve(EXT_ROOT, "..");
const DESKTOP_OVERLAY_DIR = path.join(EXT_ROOT, "targets", "desktop");
const BUILDER_YML = path.join(DESKTOP_OVERLAY_DIR, "electron-builder.tether.yml");
const BOOTSTRAP_CJS = path.join(DESKTOP_OVERLAY_DIR, "tether-bootstrap.cjs");
const AFTER_PACK_CJS = path.join(DESKTOP_OVERLAY_DIR, "after-pack.cjs");
const ASSETS_DIR = path.join(EXT_ROOT, "targets", "brand", "assets");
const BUILD_DESKTOP_SCRIPT = path.join(EXT_ROOT, "scripts", "build-desktop.ts");

interface BuilderConfig {
  appId?: string;
  productName?: string;
  executableName?: string;
  copyright?: string;
  protocols?: Array<{ name?: string; schemes?: string[] }>;
  publish?: unknown[];
  afterPack?: string;
  directories?: { output?: string };
  extraMetadata?: {
    main?: string;
    productName?: string;
    desktopName?: string;
    author?: { name?: string };
  };
  linux?: { maintainer?: string; vendor?: string };
  deb?: { afterInstall?: string };
  win?: {
    artifactName?: string;
    target?: Array<{ target?: string; arch?: string[] }>;
  };
  mac?: {
    artifactName?: string;
    hardenedRuntime?: boolean;
    sign?: string;
    entitlements?: string;
    entitlementsInherit?: string;
  };
  appImage?: { artifactName?: string; executableArgs?: string[] };
}

interface TetherBootstrapModule {
  resolveTetherEnvironment(input: {
    env: Record<string, string | undefined>;
    homedir: string;
    resourcesPath?: string;
    isPackaged?: boolean;
  }): {
    appName: string;
    homeDir: string;
    defaultListen: string;
    isDev: boolean;
    envPatch: Record<string, string>;
  };
  ensureTetherDefaultConfigSeed(input: { homeDir: string; listen: string }): {
    seeded: boolean;
    configPath: string;
  };
  rewriteTetherDeepLinkArgv(argv: string[]): string[];
  matchesScriptFilename(argvEntry: string, targetFile: string): boolean;
  installInertAutoUpdaterHook(moduleApi?: typeof Module): {
    autoUpdater: EventEmitter & {
      checkForUpdates(): Promise<null>;
      checkForUpdatesAndNotify(): Promise<null>;
      downloadUpdate(): Promise<never>;
      quitAndInstall(): never;
      setFeedURL(options: unknown): void;
    };
    uninstall(): void;
  };
  bootTetherMain(deps?: {
    electron?: {
      app: EventEmitter & {
        isPackaged: boolean;
        setName(name: string): void;
        setAppUserModelId?(id: string): void;
        setDesktopName?(name: string): void;
      };
    };
    env?: Record<string, string | undefined>;
    argv?: string[];
    homedir?: string;
    resourcesPath?: string;
    platform?: NodeJS.Platform;
    moduleApi?: typeof Module;
    loadMain?: () => unknown;
  }): {
    homeDir: string;
    configPath: string;
    seeded: boolean;
    uninstallUpdaterHook(): void;
  };
}

interface AfterPackModule {
  default(context: {
    appOutDir: string;
    electronPlatformName: string;
    arch: number;
    precompiledPluginBundlesPath?: string;
  }): Promise<void>;
}

interface BuildDesktopModule {
  buildElectronBuilderCliArgs?: (input: {
    readonly isDir: boolean;
    readonly passthroughArgs: readonly string[];
    readonly platform?: NodeJS.Platform;
    readonly env?: NodeJS.ProcessEnv;
  }) => string[];
}

const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const ICO_MAGIC = Buffer.from([0x00, 0x00, 0x01, 0x00]);

function sha256Hex(buf: Buffer): string {
  return createHash("sha256").update(buf).digest("hex");
}

function readPngDimensions(buf: Buffer): { width: number; height: number } {
  expect(buf.subarray(0, 8).equals(PNG_MAGIC)).toBe(true);
  expect(buf.subarray(12, 16).toString("ascii")).toBe("IHDR");
  return {
    width: buf.readUInt32BE(16),
    height: buf.readUInt32BE(20),
  };
}

describe("Tether zero-touch Electron overlay packaging", () => {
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

  it("defines isolated Tether builder config and distinct generated PNG/ICO icons", async () => {
    const yaml = nodeRequire("js-yaml") as { load(text: string): unknown };
    const rawYml = await readFile(BUILDER_YML, "utf8");
    const cfg = yaml.load(rawYml) as BuilderConfig;

    expect(cfg.appId).toBe("hydev.tether");
    expect(cfg.productName).toBe("Tether");
    expect(cfg.executableName).toBe("Tether");
    expect(cfg.protocols).toHaveLength(1);
    expect(cfg.protocols?.[0]?.schemes).toEqual(["tether"]);
    expect(cfg.publish).toEqual([]);
    expect(cfg.directories?.output).toBe("../../tether/release");
    expect(cfg.afterPack).toBe("../../tether/targets/desktop/after-pack.cjs");
    expect(cfg.extraMetadata?.main).toBe("dist/tether-bootstrap.cjs");
    expect(cfg.win?.artifactName).toBe("Tether-Setup-${version}-${arch}.${ext}");
    expect(cfg.mac?.artifactName).toBe("Tether-${version}-${arch}.${ext}");
    expect(cfg.appImage?.artifactName).toBe("Tether-${arch}.${ext}");
    expect(cfg.appImage?.executableArgs).toContain("--class=Tether");

    const iconPng = await readFile(path.join(ASSETS_DIR, "icon.png"));
    const icon128 = await readFile(path.join(ASSETS_DIR, "128x128.png"));
    const iconIco = await readFile(path.join(ASSETS_DIR, "icon.ico"));
    expect(readPngDimensions(iconPng)).toEqual({ width: 512, height: 512 });
    expect(readPngDimensions(icon128)).toEqual({ width: 128, height: 128 });
    expect(iconIco.subarray(0, 4).equals(ICO_MAGIC)).toBe(true);
    expect(iconIco.readUInt16LE(4)).toBeGreaterThanOrEqual(2);

    const upstreamPng = await readFile(
      path.join(REPO_ROOT, "packages", "desktop", "assets", "icon.png"),
    );
    const upstreamIco = await readFile(
      path.join(REPO_ROOT, "packages", "desktop", "assets", "icon.ico"),
    );
    expect(sha256Hex(iconPng)).not.toBe(sha256Hex(upstreamPng));
    expect(sha256Hex(iconIco)).not.toBe(sha256Hex(upstreamIco));
  });

  it("seeds ~/.tether config safely, wires resources/tether env, rewrites tether:// links, and blocks electron-updater", async () => {
    const bootstrap = nodeRequire(BOOTSTRAP_CJS) as TetherBootstrapModule;
    const fakeHome = await makeTempDir("tether-home-");
    const fakeResources = await makeTempDir("tether-res-");
    const hostEntry = path.join(fakeResources, "tether", "dist", "host", "index.js");
    const pluginDir = path.join(fakeResources, "tether", "plugin");
    const binPath = path.join(fakeResources, "tether", "dist", "rtmuxd-x86_64-unknown-linux-musl");
    await mkdir(path.dirname(hostEntry), { recursive: true });
    await mkdir(pluginDir, { recursive: true });
    await writeFile(hostEntry, "export {};\n", "utf8");
    await writeFile(
      path.join(pluginDir, "paseo-plugin.json"),
      '{"id":"ssh-remote-hosts"}\n',
      "utf8",
    );
    await writeFile(binPath, "elf", "utf8");

    // Prod defaults + bundled tether wiring
    const prodEnv = bootstrap.resolveTetherEnvironment({
      env: {},
      homedir: fakeHome,
      resourcesPath: fakeResources,
      isPackaged: true,
    });
    expect(prodEnv.appName).toBe("Tether");
    expect(prodEnv.isDev).toBe(false);
    expect(prodEnv.homeDir).toBe(path.join(fakeHome, ".tether"));
    expect(prodEnv.defaultListen).toBe("127.0.0.1:6777");
    expect(prodEnv.envPatch.PASEO_TEST_APP_NAME).toBe("Tether");
    expect(prodEnv.envPatch.PASEO_HOME).toBe(path.join(fakeHome, ".tether"));
    expect(prodEnv.envPatch.PASEO_EXT_SSH_ENTRY).toBe(hostEntry);
    expect(prodEnv.envPatch.PASEO_EXT_PLUGIN_DIRS).toBe(pluginDir);
    expect(prodEnv.envPatch.RTMUXD_LOCAL_BIN).toBe(binPath);

    // Dev defaults + explicit env overrides preserved
    const devEnv = bootstrap.resolveTetherEnvironment({
      env: { TETHER_DEV: "1" },
      homedir: fakeHome,
      resourcesPath: fakeResources,
      isPackaged: true,
    });
    expect(devEnv.isDev).toBe(true);
    expect(devEnv.homeDir).toBe(path.join(fakeHome, ".tether-dev"));
    expect(devEnv.defaultListen).toBe("127.0.0.1:6778");

    const customHome = path.join(fakeHome, "custom-home");
    const customEnv = bootstrap.resolveTetherEnvironment({
      env: {
        PASEO_HOME: customHome,
        PASEO_EXT_SSH_ENTRY: "/custom/entry.js",
        PASEO_EXT_PLUGIN_DIRS: "/custom/plugin",
        RTMUXD_LOCAL_BIN: "/custom/rtmuxd",
      },
      homedir: fakeHome,
      resourcesPath: fakeResources,
      isPackaged: true,
    });
    expect(customEnv.homeDir).toBe(customHome);
    expect(customEnv.envPatch.PASEO_EXT_SSH_ENTRY).toBe("/custom/entry.js");
    expect(customEnv.envPatch.PASEO_EXT_PLUGIN_DIRS).toBe("/custom/plugin");
    expect(customEnv.envPatch.RTMUXD_LOCAL_BIN).toBe("/custom/rtmuxd");

    // Create-only atomic config seeding: never overwrites existing config.json
    const seed1 = bootstrap.ensureTetherDefaultConfigSeed({
      homeDir: prodEnv.homeDir,
      listen: prodEnv.defaultListen,
    });
    expect(seed1.seeded).toBe(true);
    expect(JSON.parse(await readFile(seed1.configPath, "utf8"))).toEqual({
      daemon: { listen: "127.0.0.1:6777" },
      pluginsEnabled: true,
    });

    const devSeed = bootstrap.ensureTetherDefaultConfigSeed({
      homeDir: devEnv.homeDir,
      listen: devEnv.defaultListen,
    });
    expect(devSeed.seeded).toBe(true);
    expect(JSON.parse(await readFile(devSeed.configPath, "utf8"))).toEqual({
      daemon: { listen: "127.0.0.1:6778" },
      pluginsEnabled: true,
    });

    const customContent = '{"daemon":{"listen":"127.0.0.1:6999"},"pluginsEnabled":false}\n';
    await writeFile(seed1.configPath, customContent, "utf8");
    const seed2 = bootstrap.ensureTetherDefaultConfigSeed({
      homeDir: prodEnv.homeDir,
      listen: prodEnv.defaultListen,
    });
    expect(seed2.seeded).toBe(false);
    expect(await readFile(seed1.configPath, "utf8")).toBe(customContent);

    // Deep-link translation
    expect(
      bootstrap.rewriteTetherDeepLinkArgv([
        "Tether.exe",
        "tether://settings/hosts",
        "TETHER://h/srv1/agent/a1",
        "--flag=value",
      ]),
    ).toEqual(["Tether.exe", "paseo://settings/hosts", "paseo://h/srv1/agent/a1", "--flag=value"]);

    // Inert electron-updater hook & clean uninstall verified under real Node.js (Electron's CJS Module._load)
    const hookCheck = await execFileAsync(
      "node",
      [
        "-e",
        [
          `const EventEmitter = require("node:events");`,
          `const Module = require("node:module");`,
          `const { installInertAutoUpdaterHook } = require(${JSON.stringify(BOOTSTRAP_CJS)});`,
          `const origLoad = Module._load;`,
          `const hook = installInertAutoUpdaterHook(Module);`,
          `(async () => {`,
          `  const mod = require("electron-updater");`,
          `  if (!(mod.autoUpdater instanceof EventEmitter)) throw new Error("not EventEmitter");`,
          `  if ((await mod.autoUpdater.checkForUpdates()) !== null) throw new Error("checkForUpdates not null");`,
          `  if ((await mod.autoUpdater.checkForUpdatesAndNotify()) !== null) throw new Error("checkForUpdatesAndNotify not null");`,
          `  let dlErr = "";`,
          `  try { await mod.autoUpdater.downloadUpdate(); } catch (e) { dlErr = e.message; }`,
          `  if (!dlErr.includes("Automatic updates from upstream Paseo are disabled in Tether")) throw new Error("bad dlErr: " + dlErr);`,
          `  let qiErr = "";`,
          `  try { mod.autoUpdater.quitAndInstall(); } catch (e) { qiErr = e.message; }`,
          `  if (!qiErr.includes("Automatic updates from upstream Paseo are disabled in Tether")) throw new Error("bad qiErr: " + qiErr);`,
          `  hook.uninstall();`,
          `  if (Module._load !== origLoad) throw new Error("Module._load not restored");`,
          `  console.log("HOOK_OK");`,
          `})().catch((e) => { console.error(e); process.exit(1); });`,
        ].join(" "),
      ],
      { cwd: fakeHome },
    );
    expect(hookCheck.stdout.trim()).toBe("HOOK_OK");

    // bootTetherMain wires app identity, open-url rewrite, second-instance rewrite, and loadMain
    const fakeApp = Object.assign(new EventEmitter(), {
      isPackaged: true,
      appName: "",
      appUserModelId: "",
      setName(name: string) {
        this.appName = name;
      },
      setAppUserModelId(id: string) {
        this.appUserModelId = id;
      },
    });
    let mainLoaded = false;
    const bootHome = await makeTempDir("tether-boot-home-");
    const bootEnv: Record<string, string | undefined> = {};
    const bootArgv = ["Tether.exe", "tether://settings/hosts"];
    const bootRes = bootstrap.bootTetherMain({
      electron: { app: fakeApp },
      env: bootEnv,
      argv: bootArgv,
      homedir: bootHome,
      resourcesPath: fakeResources,
      platform: "win32",
      moduleApi: Module,
      loadMain: () => {
        mainLoaded = true;
      },
    });
    try {
      expect(mainLoaded).toBe(true);
      expect(fakeApp.appName).toBe("Tether");
      expect(fakeApp.appUserModelId).toBe("hydev.tether");
      expect(bootArgv[1]).toBe("paseo://settings/hosts");
      expect(bootEnv.PASEO_HOME).toBe(path.join(bootHome, ".tether"));
      expect(bootRes.seeded).toBe(true);

      const seenUrls: string[] = [];
      let prevented = false;
      fakeApp.on("open-url", (_ev: unknown, url: string) => {
        seenUrls.push(url);
      });
      fakeApp.emit(
        "open-url",
        {
          preventDefault() {
            prevented = true;
          },
        },
        "tether://h/ssh_1/workspace/w1",
      );
      expect(prevented).toBe(true);
      expect(seenUrls).toEqual(["paseo://h/ssh_1/workspace/w1"]);

      const cmdLine = ["Tether.exe", "tether://sessions"];
      fakeApp.emit("second-instance", {}, cmdLine);
      expect(cmdLine[1]).toBe("paseo://sessions");
    } finally {
      bootRes.uninstallUpdaterHook();
    }
  });

  it("stages isolated resources/tether, removes update metadata, writes shims, and runs dist/host/index.js cleanly under Node", async () => {
    const afterPack = nodeRequire(AFTER_PACK_CJS) as AfterPackModule;

    const hostPlatform = process.platform;
    const hostArchCode = process.arch === "arm64" ? 3 : 1;
    const hostPrebuildTag = `${hostPlatform}-${process.arch}`;
    const foreignPrebuildTag = hostPrebuildTag === "darwin-arm64" ? "win32-x64" : "darwin-arm64";
    const foreignClaudePkg =
      hostPrebuildTag === "darwin-arm64"
        ? "claude-agent-sdk-win32-x64"
        : "claude-agent-sdk-darwin-arm64";

    // Current host platform staging layout
    const hostRoot = await makeTempDir("tether-pack-host-");
    const hostRes =
      hostPlatform === "darwin"
        ? path.join(hostRoot, "Tether.app", "Contents", "Resources")
        : path.join(hostRoot, "resources");
    const unpackedNm = path.join(hostRes, "app.asar.unpacked", "node_modules");
    await mkdir(path.join(unpackedNm, "@anthropic-ai", foreignClaudePkg), {
      recursive: true,
    });
    await mkdir(path.join(unpackedNm, "node-pty", "prebuilds", foreignPrebuildTag), {
      recursive: true,
    });
    await mkdir(path.join(unpackedNm, "node-pty", "prebuilds", hostPrebuildTag), {
      recursive: true,
    });
    await writeFile(path.join(hostRes, "app-update.yml"), "provider: github\n", "utf8");
    await writeFile(path.join(hostRes, "dev-app-update.yml"), "provider: github\n", "utf8");
    await writeFile(
      path.join(unpackedNm, "@anthropic-ai", foreignClaudePkg, "claude"),
      "foreign",
      "utf8",
    );
    await writeFile(
      path.join(unpackedNm, "node-pty", "prebuilds", foreignPrebuildTag, "pty.node"),
      "foreign",
      "utf8",
    );
    await writeFile(
      path.join(unpackedNm, "node-pty", "prebuilds", hostPrebuildTag, "pty.node"),
      "keep",
      "utf8",
    );

    await afterPack.default({
      appOutDir: hostRoot,
      electronPlatformName: hostPlatform,
      arch: hostArchCode,
    });

    await expect(stat(path.join(hostRes, "app-update.yml"))).rejects.toThrow();
    await expect(stat(path.join(hostRes, "dev-app-update.yml"))).rejects.toThrow();
    await expect(stat(path.join(unpackedNm, "@anthropic-ai", foreignClaudePkg))).rejects.toThrow();
    await expect(
      stat(path.join(unpackedNm, "node-pty", "prebuilds", foreignPrebuildTag)),
    ).rejects.toThrow();
    expect(
      (
        await stat(path.join(unpackedNm, "node-pty", "prebuilds", hostPrebuildTag, "pty.node"))
      ).isFile(),
    ).toBe(true);

    expect(await readFile(path.join(hostRes, "LICENSE"), "utf8")).toBe(
      await readFile(path.join(REPO_ROOT, "LICENSE"), "utf8"),
    );
    expect(await readFile(path.join(hostRes, "NOTICE"), "utf8")).toBe(
      await readFile(path.join(REPO_ROOT, "NOTICE"), "utf8"),
    );

    const stagedExt = path.join(hostRes, "tether");
    expect(await readFile(path.join(stagedExt, "LICENSE"), "utf8")).toBe(
      await readFile(path.join(EXT_ROOT, "LICENSE"), "utf8"),
    );
    expect((await stat(path.join(stagedExt, "package.json"))).isFile()).toBe(true);
    expect((await stat(path.join(stagedExt, "dist", "host", "index.js"))).isFile()).toBe(true);
    expect(
      (await stat(path.join(stagedExt, "dist", "rtmuxd-x86_64-unknown-linux-musl"))).isFile(),
    ).toBe(true);
    const hostAddonName = `tether-host-core.${process.platform}-${process.arch}.node`;
    const stagedAddonPath = path.join(stagedExt, "native", hostAddonName);
    const sourceAddonPath = path.join(EXT_ROOT, "dist", "native", hostAddonName);
    expect((await stat(stagedAddonPath)).isFile()).toBe(true);
    expect((await readFile(stagedAddonPath)).equals(await readFile(sourceAddonPath))).toBe(true);
    expect((await stat(path.join(stagedExt, "plugin", "paseo-plugin.json"))).isFile()).toBe(true);
    expect((await readdir(path.join(stagedExt, "plugin"))).sort()).toEqual([
      "paseo-plugin.bundles.json",
      "paseo-plugin.json",
    ]);
    expect(await readFile(AFTER_PACK_CJS, "utf8")).not.toContain("copyPluginDirectory");
    const bundles = JSON.parse(
      await readFile(path.join(stagedExt, "plugin", "paseo-plugin.bundles.json"), "utf8"),
    ) as Record<string, unknown>;
    expect(Object.keys(bundles).sort()).toEqual(["clientBundle", "serverBundle"]);
    expect(typeof bundles.serverBundle).toBe("string");
    expect((bundles.serverBundle as string).length).toBeGreaterThan(500);
    expect((bundles.serverBundle as string).split("\n").length - 1).toBeLessThan(10);
    expect(typeof bundles.clientBundle).toBe("string");
    expect((bundles.clientBundle as string).length).toBeGreaterThan(1000);

    const evaluatorMod = (await import(
      pathToFileURL(
        path.join(
          REPO_ROOT,
          "packages",
          "server",
          "src",
          "server",
          "plugins",
          "bundle-evaluator.ts",
        ),
      ).href
    )) as {
      evaluateBundle(
        bundle: string,
      ): (ctx: {
        handle(contract: { name: string }, handler: () => Promise<unknown>): void;
      }) => () => void;
    };
    const setup = evaluatorMod.evaluateBundle(bundles.serverBundle as string);
    expect(typeof setup).toBe("function");
    const registeredRpcs: string[] = [];
    const cleanup = setup({
      handle(contract: { name: string }) {
        registeredRpcs.push(contract.name);
      },
    });
    expect(registeredRpcs.sort()).toEqual(
      [
        "ssh.backup.export",
        "ssh.backup.import",
        "ssh.hosts.delete",
        "ssh.hosts.list",
        "ssh.hosts.upsert",
        "ssh.migration.plan",
        "ssh.sync.evaluate-path",
        "ssh.sync.get-project-patch",
        "ssh.sync.upsert-project-patch",
        "ssh.totp.export-uri",
        "ssh.totp.preview",
      ].sort(),
    );
    expect(() => cleanup()).not.toThrow();

    const builtinMod = (await import(
      pathToFileURL(
        path.join(
          REPO_ROOT,
          "packages",
          "server",
          "src",
          "server",
          "plugins",
          "builtin",
          "index.ts",
        ),
      ).href
    )) as {
      loadBuiltinPlugin(input: {
        plugin: { id: string; directory: string };
        version: string;
        compileSource: () => Promise<never>;
      }): Promise<{
        manifest: { id: string };
        serverBundle: string;
        clientBundle: string | null;
      }>;
    };
    const loadedBuiltin = await builtinMod.loadBuiltinPlugin({
      plugin: { id: "ssh-remote-hosts", directory: path.join(stagedExt, "plugin") },
      version: "0.23.2",
      compileSource: async () => {
        throw new Error("must use prebuilt bundles");
      },
    });
    expect(loadedBuiltin.manifest.id).toBe("ssh-remote-hosts");
    expect(loadedBuiltin.serverBundle).toBe(bundles.serverBundle);
    expect(loadedBuiltin.clientBundle).toBe(bundles.clientBundle);

    // Passing an unminified wrapped bundle via precompiledPluginBundlesPath minifies it safely.
    const rawBundlesDir = await makeTempDir("tether-raw-bundles-");
    const rawBundlesPath = path.join(rawBundlesDir, "paseo-plugin.bundles.json");
    const rawWrappedServer = [
      "(function(require) {",
      "const module = { exports: {} };",
      "const exports = module.exports;",
      "const helperValue = 1 + 2;",
      "const longFunctionName = () => {",
      "  return () => {};",
      "};",
      "exports.default = function contribute(server) {",
      "  server.handle({ name: 'ssh.hosts.list' }, async () => ({ count: helperValue }));",
      "  return longFunctionName();",
      "};",
      "return module.exports;",
      "})",
    ].join("\n");
    await writeFile(
      rawBundlesPath,
      JSON.stringify({ serverBundle: rawWrappedServer, clientBundle: null }),
      "utf8",
    );
    const rePackRoot = await makeTempDir("tether-repack-win-");
    await afterPack.default({
      appOutDir: rePackRoot,
      electronPlatformName: "win32",
      arch: 1,
      precompiledPluginBundlesPath: rawBundlesPath,
    });
    const rePackedBundles = JSON.parse(
      await readFile(
        path.join(rePackRoot, "resources", "tether", "plugin", "paseo-plugin.bundles.json"),
        "utf8",
      ),
    ) as { serverBundle: string; clientBundle: string | null };
    expect(rePackedBundles.serverBundle.split("\n").length - 1).toBeLessThan(10);
    const rePackedSetup = evaluatorMod.evaluateBundle(rePackedBundles.serverBundle);
    const rePackedRpcs: string[] = [];
    const rePackedCleanup = rePackedSetup({
      handle(contract: { name: string }) {
        rePackedRpcs.push(contract.name);
      },
    });
    expect(rePackedRpcs).toEqual(["ssh.hosts.list"]);
    expect(() => rePackedCleanup()).not.toThrow();

    const extPkgJson = JSON.parse(await readFile(path.join(EXT_ROOT, "package.json"), "utf8")) as {
      scripts?: Record<string, string>;
    };
    expect(extPkgJson.scripts?.["build:host"]).toContain("--minify");
    const builtHostBytes = await readFile(path.join(EXT_ROOT, "dist", "host", "index.js"));
    const freshHostBuild = await execFileAsync(
      "bun",
      [
        "build",
        "host/src/index.ts",
        "--target",
        "node",
        "--format",
        "esm",
        "--minify",
        "--external",
        "ssh2",
      ],
      { cwd: EXT_ROOT, encoding: "buffer", maxBuffer: 16 * 1024 * 1024 },
    );
    expect(builtHostBytes.equals(freshHostBuild.stdout)).toBe(true);

    for (const dep of ["ssh2", "asn1", "bcrypt-pbkdf", "safer-buffer", "tweetnacl"]) {
      expect((await stat(path.join(stagedExt, "node_modules", dep, "package.json"))).isFile()).toBe(
        true,
      );
    }

    for (const shim of ["tether.cmd", "paseo.cmd"]) {
      const content = await readFile(path.join(rePackRoot, "resources", "bin", shim), "utf8");
      expect(content).toContain("Tether.exe");
      expect(content).not.toContain("Paseo.exe");
      expect(content).toContain(".tether");
      expect(content).toContain("PASEO_EXT_SSH_ENTRY");
      expect(content).toContain("PASEO_EXT_PLUGIN_DIRS");
      expect(content).toContain("RTMUXD_LOCAL_BIN");
    }

    // Load staged dist/host/index.js in an isolated Node ESM process outside the repo
    const isolatedCwd = await makeTempDir("tether-isolated-node-");
    const stagedHostUrl = pathToFileURL(path.join(stagedExt, "dist", "host", "index.js")).href;
    const nodeRes = await execFileAsync(
      "node",
      [
        "--input-type=module",
        "-e",
        [
          `const m = await import(${JSON.stringify(stagedHostUrl)});`,
          `if (typeof m.createExtSshVirtualHostProvider !== "function") throw new Error("missing createExtSshVirtualHostProvider");`,
          `if (typeof m.SshCredentialStore !== "function") throw new Error("missing SshCredentialStore");`,
          `if (typeof m.SshVirtualHostRuntime !== "function") throw new Error("missing SshVirtualHostRuntime");`,
          `if (typeof m.RtmuxClient !== "function") throw new Error("missing RtmuxClient");`,
          `if (JSON.stringify(m.DEFAULT_EXCLUDED_LOOPBACK_PORTS) !== "[6767,6768,6777,6778]") throw new Error("bad ports: " + JSON.stringify(m.DEFAULT_EXCLUDED_LOOPBACK_PORTS));`,
          `if (m.isNativeCoreLoaded() !== true) throw new Error("native core not loaded");`,
          `const corePath = m.getNativeCorePath();`,
          `if (!corePath || !corePath.includes(${JSON.stringify(path.join("tether", "native", hostAddonName))})) throw new Error("bad corePath: " + String(corePath));`,
          `console.log("OK");`,
        ].join(" "),
      ],
      { cwd: isolatedCwd },
    );
    expect(nodeRes.stdout.trim()).toBe("OK");

    // macOS staging layout
    const macRoot = await makeTempDir("tether-pack-mac-");
    const macRes = path.join(macRoot, "Tether.app", "Contents", "Resources");
    await mkdir(macRes, { recursive: true });
    await writeFile(path.join(macRes, "app-update.yml"), "provider: github\n", "utf8");
    await afterPack.default({ appOutDir: macRoot, electronPlatformName: "darwin", arch: 3 });
    await expect(stat(path.join(macRes, "app-update.yml"))).rejects.toThrow();
    for (const shim of ["tether", "paseo"]) {
      const content = await readFile(path.join(macRes, "bin", shim), "utf8");
      expect(content).toContain("Tether Helper (Plugin)");
      expect(content).not.toContain("Paseo Helper (Plugin)");
      expect(content).toContain(".tether");
      expect(content).toContain("PASEO_EXT_SSH_ENTRY");
    }
  }, 30_000);

  it("runs build-desktop.ts --dry-run cleanly with zero changes in packages/desktop", async () => {
    const res = await execFileAsync("bun", [BUILD_DESKTOP_SCRIPT, "--dry-run"], {
      cwd: EXT_ROOT,
    });
    const manifest = JSON.parse(res.stdout) as {
      appId: string;
      productName: string;
      pluginBundleCompiled: boolean;
      stagingFiles: string[];
    };
    expect(manifest.appId).toBe("hydev.tether");
    expect(manifest.productName).toBe("Tether");
    expect(manifest.pluginBundleCompiled).toBe(true);
    expect(manifest.stagingFiles.length).toBeGreaterThan(0);
    expect(manifest.stagingFiles).toContain(
      `tether/dist/native/tether-host-core.${process.platform}-${process.arch}.node`,
    );

    const status = await execFileAsync(
      "git",
      ["-c", "core.quotepath=false", "status", "--porcelain", "--", "packages/desktop"],
      { cwd: REPO_ROOT },
    );
    expect(status.stdout.trim()).toBe("");
  });

  it("enforces MF-2 cold CLI seeding, SBD-3 shim dedup, MF-4 Linux deb/class/node safety, and SBD-2 direct electron-builder cli.js", async () => {
    // SBD-3: duplicate source shims deleted from tether/targets/desktop/bin/
    await expect(stat(path.join(DESKTOP_OVERLAY_DIR, "bin", "paseo"))).rejects.toThrow();
    await expect(stat(path.join(DESKTOP_OVERLAY_DIR, "bin", "paseo.cmd"))).rejects.toThrow();

    // MF-4: Linux .deb sandbox, maintainer, vendor, desktopName, author, productName
    const yaml = nodeRequire("js-yaml") as { load(text: string): unknown };
    const cfg = yaml.load(await readFile(BUILDER_YML, "utf8")) as BuilderConfig;
    const expectedHolder = "He Yang (贺旸, @wildfire / HY-Dev)";
    const expectedCopyright = `Copyright (c) 2026-present ${expectedHolder}. All Rights Reserved.`;
    expect(cfg.deb?.afterInstall).toBe("scripts/linux-sandbox/after-install.tpl");
    expect(cfg.copyright).toBe(expectedCopyright);
    expect(cfg.linux?.maintainer).toBe(`${expectedHolder} <support@hydev.local>`);
    expect(cfg.linux?.vendor).toBe(expectedHolder);
    expect(cfg.extraMetadata?.productName).toBe("Tether");
    expect(cfg.extraMetadata?.desktopName).toBe("Tether.desktop");
    expect(cfg.extraMetadata?.author?.name).toBe(expectedHolder);

    // MF-4: plain `node tether-bootstrap.cjs` exits 0 without triggering Electron download
    const nodeBoot = await execFileAsync("node", [BOOTSTRAP_CJS], { cwd: DESKTOP_OVERLAY_DIR });
    expect(nodeBoot.stderr).toBe("");

    // MF-4: bootTetherMain appends --class=Tether on Linux when absent, skips when already set
    const bootstrap = nodeRequire(BOOTSTRAP_CJS) as TetherBootstrapModule;
    const makeLinuxApp = (existingClass: boolean) => {
      const appended: Array<[string, string | undefined]> = [];
      return {
        appended,
        app: Object.assign(new EventEmitter(), {
          isPackaged: true,
          setName() {},
          commandLine: {
            hasSwitch: (name: string) => name === "class" && existingClass,
            appendSwitch: (name: string, val?: string) => {
              appended.push([name, val]);
            },
          },
        }),
      };
    };
    const fakeRes = await makeTempDir("tether-linux-res-");
    const fakeHome = await makeTempDir("tether-linux-home-");
    const linuxApp1 = makeLinuxApp(false);
    const r1 = bootstrap.bootTetherMain({
      electron: { app: linuxApp1.app },
      env: {},
      argv: ["Tether"],
      homedir: fakeHome,
      resourcesPath: fakeRes,
      platform: "linux",
      moduleApi: Module,
      loadMain: () => {},
    });
    r1.uninstallUpdaterHook();
    expect(linuxApp1.appended).toEqual([["class", "Tether"]]);

    const linuxApp2 = makeLinuxApp(true);
    const r2 = bootstrap.bootTetherMain({
      electron: { app: linuxApp2.app },
      env: {},
      argv: ["Tether"],
      homedir: fakeHome,
      resourcesPath: fakeRes,
      platform: "linux",
      moduleApi: Module,
      loadMain: () => {},
    });
    r2.uninstallUpdaterHook();
    expect(linuxApp2.appended).toEqual([]);

    // SBD-2: build-desktop.ts removes resolveElectronBuilderBin & shell: win32 and sets wroteTempBootstrap before copyFile
    const buildScriptText = await readFile(BUILD_DESKTOP_SCRIPT, "utf8");
    expect(buildScriptText).not.toContain("resolveElectronBuilderBin");
    expect(buildScriptText).not.toContain("shell: process.platform");
    expect(buildScriptText).toContain("electron-builder/cli.js");
    const flagIdx = buildScriptText.indexOf("wroteTempBootstrap = true");
    const copyIdx = buildScriptText.indexOf("copyFile(BOOTSTRAP_SRC, BOOTSTRAP_TEMP_DEST)");
    expect(flagIdx).toBeGreaterThan(-1);
    expect(copyIdx).toBeGreaterThan(flagIdx);

    // MF-2 + SBD-3: afterPack stages tether-bootstrap.cjs and cold CLI shim seeds config.json before CLI runs
    const afterPack = nodeRequire(AFTER_PACK_CJS) as AfterPackModule;
    const appDir = await makeTempDir("tether-cli-e2e-");
    const resDir = path.join(appDir, "resources");
    await mkdir(resDir, { recursive: true });
    await afterPack.default({ appOutDir: appDir, electronPlatformName: "win32", arch: 1 });
    expect((await stat(path.join(resDir, "tether", "tether-bootstrap.cjs"))).isFile()).toBe(true);

    const tetherShim = await readFile(path.join(resDir, "bin", "tether.cmd"), "utf8");
    const compatShim = await readFile(path.join(resDir, "bin", "paseo.cmd"), "utf8");
    expect(tetherShim).toContain("tether-bootstrap.cjs");
    expect(tetherShim).toContain("--tether-cli");
    expect(compatShim).toBe(tetherShim);

    let execResDir = resDir;
    if (process.platform === "win32") {
      await copyFile(process.execPath, path.join(appDir, "Tether.exe"));
    } else {
      const posixAppDir = await makeTempDir("tether-cli-posix-e2e-");
      const posixResDir = path.join(posixAppDir, "resources");
      await mkdir(posixResDir, { recursive: true });
      await afterPack.default({
        appOutDir: posixAppDir,
        electronPlatformName: "linux",
        arch: process.arch === "arm64" ? 3 : 1,
      });
      await writeFile(path.join(posixAppDir, "Tether"), '#!/bin/sh\nexec node "$@"\n', "utf8");
      await chmod(path.join(posixAppDir, "Tether"), 0o755);
      execResDir = posixResDir;
    }
    const runnerPath = path.join(
      execResDir,
      "app.asar.unpacked",
      "dist",
      "daemon",
      "node-entrypoint-runner.js",
    );
    await mkdir(path.dirname(runnerPath), { recursive: true });
    await writeFile(
      runnerPath,
      [
        'const { pathToFileURL } = require("node:url");',
        "const [mode, entryPath, ...args] = process.argv.slice(2);",
        'if (mode !== "node-script" || !entryPath) process.exit(2);',
        "process.argv = [process.argv[0], entryPath, ...args];",
        "import(pathToFileURL(entryPath).href).catch((e) => { console.error(e); process.exit(1); });",
        "",
      ].join("\n"),
      "utf8",
    );

    const cliDir = path.join(execResDir, "app.asar", "node_modules", "@getpaseo", "cli");
    await mkdir(path.join(cliDir, "dist"), { recursive: true });
    await writeFile(path.join(cliDir, "package.json"), '{"type":"module"}\n', "utf8");
    await writeFile(
      path.join(cliDir, "dist", "index.js"),
      [
        'import { readFileSync } from "node:fs";',
        'import path from "node:path";',
        'const cfgPath = path.join(process.env.PASEO_HOME, "config.json");',
        'const cfg = JSON.parse(readFileSync(cfgPath, "utf8"));',
        "process.stdout.write(JSON.stringify({ argv: process.argv.slice(2), home: process.env.PASEO_HOME, config: cfg }));",
        "",
      ].join("\n"),
      "utf8",
    );

    const runShim = async (
      shimBase: "tether" | "paseo",
      userProfile: string,
      extraEnv: Record<string, string> = {},
    ) => {
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        USERPROFILE: userProfile,
        HOME: userProfile,
      };
      delete env.PASEO_HOME;
      delete env.TETHER_DEV;
      Object.assign(env, extraEnv);
      const out =
        process.platform === "win32"
          ? await execFileAsync(
              "cmd.exe",
              [
                "/d",
                "/s",
                "/c",
                path.join(execResDir, "bin", `${shimBase}.cmd`),
                "daemon",
                "status",
              ],
              { env },
            )
          : await execFileAsync(
              "/bin/sh",
              [path.join(execResDir, "bin", shimBase), "daemon", "status"],
              { env },
            );
      return JSON.parse(out.stdout.trim()) as {
        argv: string[];
        home: string;
        config: { daemon: { listen: string }; pluginsEnabled?: boolean };
      };
    };

    const prodProfile = await makeTempDir("tether-cold-prod-");
    const prodRun = await runShim("tether", prodProfile);
    expect(prodRun.argv).toEqual(["daemon", "status"]);
    expect(prodRun.home).toBe(path.join(prodProfile, ".tether"));
    expect(prodRun.config).toEqual({ daemon: { listen: "127.0.0.1:6777" }, pluginsEnabled: true });

    const compatProfile = await makeTempDir("tether-cold-compat-");
    const compatRun = await runShim("paseo", compatProfile);
    expect(compatRun.config).toEqual({
      daemon: { listen: "127.0.0.1:6777" },
      pluginsEnabled: true,
    });

    const devProfile = await makeTempDir("tether-cold-dev-");
    const devRun = await runShim("tether", devProfile, { TETHER_DEV: "1" });
    expect(devRun.home).toBe(path.join(devProfile, ".tether-dev"));
    expect(devRun.config).toEqual({ daemon: { listen: "127.0.0.1:6778" }, pluginsEnabled: true });

    const customHome = path.join(prodProfile, ".tether");
    await writeFile(
      path.join(customHome, "config.json"),
      JSON.stringify({ daemon: { listen: "127.0.0.1:6999" }, pluginsEnabled: false }),
      "utf8",
    );
    const keepRun = await runShim("tether", prodProfile);
    expect(keepRun.config).toEqual({
      daemon: { listen: "127.0.0.1:6999" },
      pluginsEnabled: false,
    });
  });

  it("overrides upstream app.setDesktopName back to Tether.desktop after loadMain on Linux only (MF-R2-4)", async () => {
    const bootstrap = nodeRequire(BOOTSTRAP_CJS) as TetherBootstrapModule;
    const fakeRes = await makeTempDir("tether-desktopname-res-");
    const fakeHome = await makeTempDir("tether-desktopname-home-");

    const linuxDesktopNames: string[] = [];
    const linuxApp = Object.assign(new EventEmitter(), {
      isPackaged: true,
      setName() {},
      setDesktopName(name: string) {
        linuxDesktopNames.push(name);
      },
    });
    const linuxRes = bootstrap.bootTetherMain({
      electron: { app: linuxApp },
      env: {},
      argv: ["Tether"],
      homedir: fakeHome,
      resourcesPath: fakeRes,
      platform: "linux",
      moduleApi: Module,
      loadMain: () => {
        linuxApp.setDesktopName("Paseo.desktop");
      },
    });
    linuxRes.uninstallUpdaterHook();
    expect(linuxDesktopNames).toEqual(["Paseo.desktop", "Tether.desktop"]);

    const winDesktopNames: string[] = [];
    const winApp = Object.assign(new EventEmitter(), {
      isPackaged: true,
      setName() {},
      setAppUserModelId() {},
      setDesktopName(name: string) {
        winDesktopNames.push(name);
      },
    });
    const winRes = bootstrap.bootTetherMain({
      electron: { app: winApp },
      env: {},
      argv: ["Tether.exe"],
      homedir: fakeHome,
      resourcesPath: fakeRes,
      platform: "win32",
      moduleApi: Module,
      loadMain: () => {},
    });
    winRes.uninstallUpdaterHook();
    expect(winDesktopNames).toEqual([]);
  });

  it("configures macOS Hardened Runtime signing entitlements and restricts Windows targets to x64 (MF-2)", async () => {
    const yaml = nodeRequire("js-yaml") as { load(text: string): unknown };
    const cfg = yaml.load(await readFile(BUILDER_YML, "utf8")) as BuilderConfig;

    expect(cfg.mac?.hardenedRuntime).toBe(true);
    expect(cfg.mac?.sign).toBe("./scripts/mac-sign.js");
    expect(cfg.mac?.entitlements).toBe("build/entitlements.mac.plist");
    expect(cfg.mac?.entitlementsInherit).toBe("build/entitlements.mac.inherit.plist");

    const desktopDir = path.join(REPO_ROOT, "packages", "desktop");
    for (const rel of [
      "scripts/mac-sign.js",
      "build/entitlements.mac.plist",
      "build/entitlements.mac.inherit.plist",
    ]) {
      expect((await stat(path.join(desktopDir, rel))).isFile(), rel).toBe(true);
    }

    const targets = cfg.win?.target ?? [];
    expect(targets.find((t) => t.target === "nsis")?.arch).toEqual(["x64"]);
    expect(targets.find((t) => t.target === "zip")?.arch).toEqual(["x64"]);
  });

  it("W12A-R2 SBD-3: reuses minifyWrappedServerBundle from after-pack.cjs without duplicating it", async () => {
    for (const rel of ["scripts/build-desktop.ts", "scripts/build-standalone.ts"]) {
      const content = await readFile(path.join(EXT_ROOT, rel), "utf8");
      expect(content, rel).not.toContain("RAW_SERVER_PREFIX");
      expect(content, rel).not.toContain("MIN_SERVER_PREFIX");
      expect(content, rel).not.toContain("function minifyWrappedServerBundle");
      expect(content, rel).toContain("after-pack.cjs");
      expect(content, rel).toContain("minifyWrappedServerBundle");
    }
  });

  it("W12P: matchesScriptFilename canonicalizes symlinked/junction script paths", async () => {
    const bootstrap = nodeRequire(BOOTSTRAP_CJS) as TetherBootstrapModule;
    const root = await makeTempDir("tether-match-link-");
    const realDir = path.join(root, "real-dir");
    const linkDir = path.join(root, "link-dir");
    await mkdir(realDir, { recursive: true });
    const realBootstrap = path.join(realDir, "tether-bootstrap.cjs");
    await copyFile(BOOTSTRAP_CJS, realBootstrap);
    await symlink(realDir, linkDir, process.platform === "win32" ? "junction" : "dir");
    const linkedBootstrap = path.join(linkDir, "tether-bootstrap.cjs");

    expect(typeof bootstrap.matchesScriptFilename).toBe("function");
    expect(bootstrap.matchesScriptFilename(linkedBootstrap, realBootstrap)).toBe(true);
    expect(bootstrap.matchesScriptFilename(realBootstrap, linkedBootstrap)).toBe(true);
    expect(bootstrap.matchesScriptFilename(path.join(realDir, "other.cjs"), realBootstrap)).toBe(
      false,
    );
    expect(bootstrap.matchesScriptFilename("", realBootstrap)).toBe(false);
  });

  it("W12P: dynamic import() CLI invocation succeeds across symlinked/junction bootstrap path", async () => {
    const root = await makeTempDir("tether-import-link-");
    const fakeHome = await makeTempDir("tether-import-home-");
    const realDir = path.join(root, "real-dir");
    const linkDir = path.join(root, "link-dir");
    await mkdir(realDir, { recursive: true });
    await copyFile(BOOTSTRAP_CJS, path.join(realDir, "tether-bootstrap.cjs"));
    const cliScript = path.join(realDir, "cli.mjs");
    await writeFile(
      cliScript,
      [
        'import { readFileSync } from "node:fs";',
        'import path from "node:path";',
        'const cfgPath = path.join(process.env.PASEO_HOME, "config.json");',
        'const cfg = JSON.parse(readFileSync(cfgPath, "utf8"));',
        "process.stdout.write(JSON.stringify({ argv: process.argv.slice(2), home: process.env.PASEO_HOME, config: cfg }));",
        "",
      ].join("\n"),
      "utf8",
    );
    await symlink(realDir, linkDir, process.platform === "win32" ? "junction" : "dir");
    const linkedBootstrap = path.join(linkDir, "tether-bootstrap.cjs");

    const env: NodeJS.ProcessEnv = { ...process.env, USERPROFILE: fakeHome, HOME: fakeHome };
    delete env.PASEO_HOME;
    delete env.TETHER_DEV;

    const evalCode = [
      'const { pathToFileURL } = require("node:url");',
      "import(pathToFileURL(process.argv[1]).href).catch((e) => { console.error(e); process.exit(1); });",
    ].join(" ");
    const out = await execFileAsync(
      "node",
      ["-e", evalCode, "--", linkedBootstrap, "--tether-cli", cliScript, "daemon", "status"],
      { env },
    );
    const parsed = JSON.parse(out.stdout.trim()) as {
      argv: string[];
      home: string;
      config: { daemon: { listen: string }; pluginsEnabled?: boolean };
    };
    expect(parsed.argv).toEqual(["daemon", "status"]);
    expect(parsed.home).toBe(path.join(fakeHome, ".tether"));
    expect(parsed.config).toEqual({
      daemon: { listen: "127.0.0.1:6777" },
      pluginsEnabled: true,
    });
  });

  it("W12Q: writes commonjs boundary in app.asar.unpacked/dist so node-entrypoint-runner.js survives ESM ancestor package.json", async () => {
    const afterPack = nodeRequire(AFTER_PACK_CJS) as AfterPackModule;
    const esmParent = await makeTempDir("tether-w12q-esm-parent-");
    await writeFile(path.join(esmParent, "package.json"), '{"type":"module"}\n', "utf8");

    const appOutDir = path.join(esmParent, "release", "app");
    const resourcesDir =
      process.platform === "darwin"
        ? path.join(appOutDir, "Tether.app", "Contents", "Resources")
        : path.join(appOutDir, "resources");
    const runnerPath = path.join(
      resourcesDir,
      "app.asar.unpacked",
      "dist",
      "daemon",
      "node-entrypoint-runner.js",
    );
    await mkdir(path.dirname(runnerPath), { recursive: true });
    await writeFile(
      runnerPath,
      [
        '"use strict";',
        'Object.defineProperty(exports, "__esModule", { value: true });',
        'const { pathToFileURL } = require("node:url");',
        "const [, , mode, entry] = process.argv;",
        'if (mode !== "node-script" || !entry) process.exit(2);',
        "import(pathToFileURL(entry).href).catch((err) => { console.error(err); process.exit(1); });",
        "",
      ].join("\n"),
      "utf8",
    );

    const okMjsPath = path.join(esmParent, "ok.mjs");
    await writeFile(okMjsPath, 'console.log("RUNNER_OK");\n', "utf8");

    await afterPack.default({
      appOutDir,
      electronPlatformName: process.platform,
      arch: process.arch === "arm64" ? 3 : 1,
    });

    const boundaryPath = path.join(resourcesDir, "app.asar.unpacked", "dist", "package.json");
    expect(JSON.parse(await readFile(boundaryPath, "utf8"))).toEqual({ type: "commonjs" });

    const out = await execFileAsync("node", [runnerPath, "node-script", okMjsPath], {
      cwd: esmParent,
    });
    expect(out.stdout.trim()).toBe("RUNNER_OK");
  });

  it("W13E: injects macOS ad-hoc signing flags only for unsigned macOS builds and skips main() on import", async () => {
    const savedArgv = [...process.argv];
    const savedStdoutWrite = process.stdout.write.bind(process.stdout);
    let capturedStdout = "";
    let mod: BuildDesktopModule;
    try {
      process.argv.push("--dry-run");
      process.stdout.write = (chunk: Uint8Array | string): boolean => {
        capturedStdout += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
        return true;
      };
      mod = (await import(pathToFileURL(BUILD_DESKTOP_SCRIPT).href)) as BuildDesktopModule;
    } finally {
      process.stdout.write = savedStdoutWrite;
      process.argv.splice(0, process.argv.length, ...savedArgv);
    }

    expect(typeof mod.buildElectronBuilderCliArgs).toBe("function");
    expect(capturedStdout).toBe("");
    const buildArgs = mod.buildElectronBuilderCliArgs;
    if (typeof buildArgs !== "function") {
      throw new Error("missing buildElectronBuilderCliArgs");
    }

    // Unsigned macOS CI / release with explicit --mac --arm64
    const macDirArgs = buildArgs({
      isDir: true,
      passthroughArgs: ["--mac", "--arm64"],
      platform: "darwin",
      env: { CSC_IDENTITY_AUTO_DISCOVERY: "false" },
    });
    for (const expected of [
      "--config",
      "../../tether/targets/desktop/electron-builder.tether.yml",
      "--publish",
      "never",
      "-c.extraMetadata.main=dist/tether-bootstrap.cjs",
      "-c.mac.identity=-",
      "-c.mac.hardenedRuntime=false",
      "-c.mac.timestamp=none",
      "--dir",
      "--mac",
      "--arm64",
    ]) {
      expect(macDirArgs).toContain(expected);
    }

    // Short -m flag without --dir
    const macShortArgs = buildArgs({
      isDir: false,
      passthroughArgs: ["-m", "--arm64"],
      platform: "linux",
      env: { CSC_IDENTITY_AUTO_DISCOVERY: "false" },
    });
    expect(macShortArgs).toContain("-c.mac.identity=-");
    expect(macShortArgs).toContain("-c.mac.hardenedRuntime=false");
    expect(macShortArgs).toContain("-c.mac.timestamp=none");
    expect(macShortArgs).not.toContain("--dir");

    // Native darwin host without explicit platform flag
    const nativeDarwinArgs = buildArgs({
      isDir: true,
      passthroughArgs: ["--arm64"],
      platform: "darwin",
      env: { CSC_IDENTITY_AUTO_DISCOVERY: "false" },
    });
    expect(nativeDarwinArgs).toContain("-c.mac.identity=-");
    expect(nativeDarwinArgs).toContain("-c.mac.hardenedRuntime=false");
    expect(nativeDarwinArgs).toContain("-c.mac.timestamp=none");

    // Native darwin cross-targeting linux or win
    const crossTargets = [
      ["--linux", "--x64"],
      ["-l", "--x64"],
      ["--win", "--x64"],
      ["-w", "--x64"],
    ];
    for (const passthroughArgs of crossTargets) {
      const args = buildArgs({
        isDir: true,
        passthroughArgs,
        platform: "darwin",
        env: { CSC_IDENTITY_AUTO_DISCOVERY: "false" },
      });
      expect(args.some((arg) => arg.startsWith("-c.mac."))).toBe(false);
    }

    // Signed macOS Developer ID release or auto-discovery enabled / unset
    const signedEnvs: NodeJS.ProcessEnv[] = [
      { CSC_IDENTITY_AUTO_DISCOVERY: "true" },
      { CSC_IDENTITY_AUTO_DISCOVERY: "false", CSC_NAME: "He Yang (TEAM123)" },
      { CSC_IDENTITY_AUTO_DISCOVERY: "false", CSC_LINK: "/tmp/cert.p12" },
      {},
    ];
    for (const env of signedEnvs) {
      const args = buildArgs({
        isDir: false,
        passthroughArgs: ["--mac", "--arm64"],
        platform: "darwin",
        env,
      });
      expect(args.some((arg) => arg.startsWith("-c.mac."))).toBe(false);
    }

    // Explicit caller override for -c.mac.identity=...
    const overrideArgs = buildArgs({
      isDir: false,
      passthroughArgs: ["--mac", "--arm64", "-c.mac.identity=Developer ID Application: Foo"],
      platform: "darwin",
      env: { CSC_IDENTITY_AUTO_DISCOVERY: "false" },
    });
    expect(overrideArgs).not.toContain("-c.mac.identity=-");
    expect(overrideArgs).not.toContain("-c.mac.hardenedRuntime=false");
    expect(overrideArgs).not.toContain("-c.mac.timestamp=none");
    expect(overrideArgs).toContain("-c.mac.identity=Developer ID Application: Foo");

    // Windows and Linux explicit targets
    const winArgs = buildArgs({
      isDir: true,
      passthroughArgs: ["--win", "--x64"],
      platform: "win32",
      env: { CSC_IDENTITY_AUTO_DISCOVERY: "false" },
    });
    const linuxArgs = buildArgs({
      isDir: true,
      passthroughArgs: ["--linux", "--x64"],
      platform: "linux",
      env: { CSC_IDENTITY_AUTO_DISCOVERY: "false" },
    });
    expect(winArgs.some((arg) => arg.startsWith("-c.mac."))).toBe(false);
    expect(linuxArgs.some((arg) => arg.startsWith("-c.mac."))).toBe(false);
  });
});
