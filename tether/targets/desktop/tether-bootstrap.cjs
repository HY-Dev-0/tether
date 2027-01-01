"use strict";

const { EventEmitter } = require("node:events");
const fs = require("node:fs");
const Module = require("node:module");
const os = require("node:os");
const path = require("node:path");
const { pathToFileURL } = require("node:url");

const TETHER_APP_NAME = "Tether";
const TETHER_DESKTOP_NAME = "Tether.desktop";
const TETHER_APP_USER_MODEL_ID = "hydev.tether";
const TETHER_PROD_LISTEN = "127.0.0.1:6777";
const TETHER_DEV_LISTEN = "127.0.0.1:6778";
const TETHER_SCHEME_RE = /^tether:\/\//iu;
const DISABLED_UPDATER_MESSAGE = "Automatic updates from upstream Paseo are disabled in Tether";
const RTMUXD_BINARY_NAME = "rtmuxd-x86_64-unknown-linux-musl";

function readTrimmedEnv(env, key) {
  const val = env[key];
  return typeof val === "string" && val.trim() ? val.trim() : null;
}

function applyExtEnvKey(envPatch, env, key, candidatePath) {
  const explicit = readTrimmedEnv(env, key);
  if (explicit) {
    envPatch[key] = explicit;
  } else if (candidatePath && fs.existsSync(candidatePath)) {
    envPatch[key] = candidatePath;
  }
}

function resolveTetherEnvironment(input = {}) {
  const env = input.env || process.env;
  const homedir = input.homedir || os.homedir();
  const isDev = env.TETHER_DEV === "1";
  const defaultHome = path.join(homedir, isDev ? ".tether-dev" : ".tether");
  const homeDir = readTrimmedEnv(env, "PASEO_HOME") || defaultHome;
  const defaultListen = isDev ? TETHER_DEV_LISTEN : TETHER_PROD_LISTEN;
  const resourcesPath = input.resourcesPath || (input.isPackaged ? process.resourcesPath : null);

  const envPatch = {
    PASEO_TEST_APP_NAME: readTrimmedEnv(env, "PASEO_TEST_APP_NAME") || TETHER_APP_NAME,
    PASEO_HOME: homeDir,
  };

  const extRoot = resourcesPath ? path.join(resourcesPath, "tether") : null;
  const pluginDir = extRoot ? path.join(extRoot, "plugin") : null;
  applyExtEnvKey(
    envPatch,
    env,
    "PASEO_EXT_SSH_ENTRY",
    extRoot ? path.join(extRoot, "dist", "host", "index.js") : null,
  );
  applyExtEnvKey(
    envPatch,
    env,
    "PASEO_EXT_PLUGIN_DIRS",
    pluginDir && fs.existsSync(path.join(pluginDir, "paseo-plugin.json")) ? pluginDir : null,
  );
  applyExtEnvKey(
    envPatch,
    env,
    "RTMUXD_LOCAL_BIN",
    extRoot ? path.join(extRoot, "dist", RTMUXD_BINARY_NAME) : null,
  );

  return {
    appName: TETHER_APP_NAME,
    homeDir,
    defaultListen,
    isDev,
    envPatch,
  };
}

function ensureTetherDefaultConfigSeed(input) {
  const homeDir = input.homeDir;
  const listen = input.listen || TETHER_PROD_LISTEN;
  const configPath = path.join(homeDir, "config.json");

  if (fs.existsSync(configPath)) {
    return { seeded: false, configPath };
  }

  fs.mkdirSync(homeDir, { recursive: true, mode: 0o700 });
  const payload = JSON.stringify(
    {
      daemon: { listen },
      pluginsEnabled: true,
    },
    null,
    2,
  );
  const tmpPath = path.join(homeDir, `.config.json.${process.pid}.${Date.now()}.tmp`);

  try {
    fs.writeFileSync(tmpPath, `${payload}\n`, { encoding: "utf8", mode: 0o600, flag: "wx" });
    try {
      fs.linkSync(tmpPath, configPath);
      fs.unlinkSync(tmpPath);
      return { seeded: true, configPath };
    } catch (linkErr) {
      if (linkErr && linkErr.code === "EEXIST") {
        fs.rmSync(tmpPath, { force: true });
        return { seeded: false, configPath };
      }
      fs.rmSync(tmpPath, { force: true });
      try {
        fs.writeFileSync(configPath, `${payload}\n`, { encoding: "utf8", mode: 0o600, flag: "wx" });
        return { seeded: true, configPath };
      } catch (wxErr) {
        if (wxErr && wxErr.code === "EEXIST") {
          return { seeded: false, configPath };
        }
        throw wxErr;
      }
    }
  } catch (err) {
    fs.rmSync(tmpPath, { force: true });
    if (err && err.code === "EEXIST") {
      return { seeded: false, configPath };
    }
    throw err;
  }
}

function rewriteTetherDeepLink(arg) {
  if (typeof arg !== "string" || !TETHER_SCHEME_RE.test(arg)) {
    return arg;
  }
  return `paseo://${arg.slice("tether://".length)}`;
}

function rewriteTetherDeepLinkArgv(argv) {
  return argv.map((arg) => rewriteTetherDeepLink(arg));
}

function mutateDeepLinkArgvInPlace(argv) {
  for (let i = 0; i < argv.length; i += 1) {
    const rewritten = rewriteTetherDeepLink(argv[i]);
    if (rewritten !== argv[i]) {
      argv[i] = rewritten;
    }
  }
}

function createInertAutoUpdater() {
  const updater = new EventEmitter();
  updater.autoDownload = false;
  updater.autoInstallOnAppQuit = false;
  updater.autoRunAppAfterInstall = false;
  updater.allowPrerelease = false;
  updater.allowDowngrade = false;
  updater.channel = null;
  updater.logger = null;
  updater.setFeedURL = function setFeedURL() {};
  updater.checkForUpdates = function checkForUpdates() {
    return Promise.resolve(null);
  };
  updater.checkForUpdatesAndNotify = function checkForUpdatesAndNotify() {
    return Promise.resolve(null);
  };
  updater.downloadUpdate = function downloadUpdate() {
    return Promise.reject(new Error(DISABLED_UPDATER_MESSAGE));
  };
  updater.quitAndInstall = function quitAndInstall() {
    throw new Error(DISABLED_UPDATER_MESSAGE);
  };
  updater.isUserWithinRollout = function isUserWithinRollout() {
    return Promise.resolve(false);
  };
  return updater;
}

function installInertAutoUpdaterHook(moduleApi = Module) {
  const originalLoad = moduleApi._load;
  const autoUpdater = createInertAutoUpdater();
  class AppUpdater extends EventEmitter {}
  const stubExports = {
    autoUpdater,
    AppUpdater,
    default: { autoUpdater, AppUpdater },
  };
  let uninstalled = false;

  const patchedLoad = function patchedModuleLoad(request, parent, isMain) {
    if (request === "electron-updater") {
      return stubExports;
    }
    return originalLoad.call(this, request, parent, isMain);
  };
  moduleApi._load = patchedLoad;

  return {
    autoUpdater,
    uninstall() {
      if (uninstalled) return;
      uninstalled = true;
      if (moduleApi._load === patchedLoad) {
        moduleApi._load = originalLoad;
      }
    },
  };
}

function applyLinuxWmClassSwitch(app, platform) {
  if (
    platform === "linux" &&
    app &&
    app.commandLine &&
    typeof app.commandLine.hasSwitch === "function" &&
    typeof app.commandLine.appendSwitch === "function" &&
    !app.commandLine.hasSwitch("class")
  ) {
    app.commandLine.appendSwitch("class", TETHER_APP_NAME);
  }
}

function bootTetherMain(deps = {}) {
  const electron = deps.electron || require("electron");
  const env = deps.env || process.env;
  const argv = deps.argv || process.argv;
  const platform = deps.platform || process.platform;
  const moduleApi = deps.moduleApi || Module;
  const app = electron.app;

  const resolved = resolveTetherEnvironment({
    env,
    homedir: deps.homedir,
    resourcesPath: deps.resourcesPath,
    isPackaged: Boolean(app && app.isPackaged),
  });
  Object.assign(env, resolved.envPatch);

  if (app && typeof app.setName === "function") {
    app.setName(resolved.appName);
  }
  if (platform === "win32" && app && typeof app.setAppUserModelId === "function") {
    app.setAppUserModelId(TETHER_APP_USER_MODEL_ID);
  }
  applyLinuxWmClassSwitch(app, platform);

  const seed = ensureTetherDefaultConfigSeed({
    homeDir: resolved.homeDir,
    listen: resolved.defaultListen,
  });

  mutateDeepLinkArgvInPlace(argv);
  if (app && typeof app.on === "function") {
    const origOn = app.on.bind(app);
    const wrapOpenUrlListener = (listener) => {
      return function rewriteOpenUrl(event, url, ...rest) {
        if (typeof url === "string" && TETHER_SCHEME_RE.test(url)) {
          if (event && typeof event.preventDefault === "function") {
            event.preventDefault();
          }
          return listener.call(this, event, rewriteTetherDeepLink(url), ...rest);
        }
        return listener.call(this, event, url, ...rest);
      };
    };
    app.on = function patchedOn(eventName, listener) {
      if (eventName === "open-url" && typeof listener === "function") {
        return origOn(eventName, wrapOpenUrlListener(listener));
      }
      return origOn(eventName, listener);
    };
    origOn("second-instance", (_event, commandLine) => {
      if (Array.isArray(commandLine)) {
        mutateDeepLinkArgvInPlace(commandLine);
      }
    });
  }

  const updaterHook = installInertAutoUpdaterHook(moduleApi);
  const loadMain =
    deps.loadMain ||
    function loadUpstreamMain() {
      return require("./main.js");
    };
  loadMain();
  if (platform === "linux" && app && typeof app.setDesktopName === "function") {
    app.setDesktopName(TETHER_DESKTOP_NAME);
  }

  return {
    homeDir: resolved.homeDir,
    configPath: seed.configPath,
    seeded: seed.seeded,
    uninstallUpdaterHook: updaterHook.uninstall,
  };
}

function canonicalizeScriptPath(filePath) {
  const resolved = path.resolve(filePath);
  if (typeof fs.realpathSync.native === "function") {
    try {
      return fs.realpathSync.native(resolved);
    } catch {
      // Fall through to fs.realpathSync
    }
  }
  try {
    return fs.realpathSync(resolved);
  } catch {
    return resolved;
  }
}

function matchesScriptFilename(argvEntry, targetFile) {
  if (typeof argvEntry !== "string" || !argvEntry) {
    return false;
  }
  try {
    const a = canonicalizeScriptPath(argvEntry);
    const b = canonicalizeScriptPath(targetFile);
    return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
  } catch {
    return false;
  }
}

async function runTetherCliEntry(argv = process.argv, deps = {}) {
  const flagIndex = argv[2] === "--tether-cli" ? 2 : -1;
  const cliEntrypoint = flagIndex === 2 ? argv[3] : null;
  if (!cliEntrypoint) {
    throw new Error("Missing CLI entrypoint path after --tether-cli");
  }
  const cliArgs = argv.slice(4);
  const env = deps.env || process.env;
  const scriptDir = path.dirname(__filename);
  const inferredResourcesPath =
    path.basename(scriptDir) === "tether" ? path.dirname(scriptDir) : null;
  const resolved = resolveTetherEnvironment({
    env,
    homedir: deps.homedir,
    resourcesPath: deps.resourcesPath || inferredResourcesPath,
    isPackaged: Boolean(inferredResourcesPath),
  });
  Object.assign(env, resolved.envPatch);
  const seed = ensureTetherDefaultConfigSeed({
    homeDir: resolved.homeDir,
    listen: resolved.defaultListen,
  });
  const nextArgv = [argv[0] || process.execPath, cliEntrypoint, ...cliArgs];
  if (argv === process.argv) {
    process.argv = nextArgv;
  }
  const loadCli = deps.loadCli || ((entry) => import(pathToFileURL(entry).href));
  await loadCli(cliEntrypoint);
  return {
    homeDir: resolved.homeDir,
    configPath: seed.configPath,
    seeded: seed.seeded,
    argv: nextArgv,
  };
}

const isDirectBootstrapScript =
  require.main === module || matchesScriptFilename(process.argv[1], __filename);

if (isDirectBootstrapScript && process.argv[2] === "--tether-cli") {
  void runTetherCliEntry(process.argv).catch((error) => {
    const message = error instanceof Error ? error.stack || error.message : String(error);
    process.stderr.write(`${message}\n`);
    process.exit(1);
  });
} else if (require.main === module && Boolean(process.versions && process.versions.electron)) {
  bootTetherMain();
}

module.exports = {
  TETHER_APP_NAME,
  TETHER_APP_USER_MODEL_ID,
  DISABLED_UPDATER_MESSAGE,
  resolveTetherEnvironment,
  ensureTetherDefaultConfigSeed,
  rewriteTetherDeepLink,
  rewriteTetherDeepLinkArgv,
  installInertAutoUpdaterHook,
  bootTetherMain,
  runTetherCliEntry,
  matchesScriptFilename,
};
