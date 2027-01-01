"use strict";

const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const { createRequire } = require("node:module");
const path = require("node:path");
const { pathToFileURL } = require("node:url");
const { applyInPlaceWebUiBranding } = require("../brand/brand-web-ui.cjs");

const RAW_SERVER_PREFIX =
  "(function(require) {\nconst module = { exports: {} };\nconst exports = module.exports;\n";
const RAW_SERVER_SUFFIX = "\nreturn module.exports;\n})";
const MIN_SERVER_PREFIX = "(function(require){const module={exports:{}},exports=module.exports;";
const MIN_SERVER_SUFFIX = "return module.exports})";

const EXECUTABLE_NAME = "Tether";
const EXT_ROOT = path.resolve(__dirname, "..", "..");
const REPO_ROOT = path.resolve(EXT_ROOT, "..");
const RUNTIME_SSH_DEPS = ["ssh2", "asn1", "bcrypt-pbkdf", "safer-buffer", "tweetnacl"];
const ARCH_MAP = { 0: "ia32", 1: "x64", 2: "armv7l", 3: "arm64", 4: "universal" };
const RIPGREP_PLATFORM_DIR = {
  darwin: { arm64: "arm64-darwin", x64: "x64-darwin" },
  linux: { arm64: "arm64-linux", x64: "x64-linux" },
  win32: { arm64: "arm64-win32", x64: "x64-win32" },
};

function rmSafe(target) {
  fs.rmSync(target, { recursive: true, force: true });
}

function pruneChildrenExcept(parent, keep) {
  if (!fs.existsSync(parent)) return;
  for (const entry of fs.readdirSync(parent)) {
    if (!keep.has(entry)) {
      rmSafe(path.join(parent, entry));
    }
  }
}

function pruneClaudeAgentSdk(nodeModules, platform, arch) {
  const keepName = RIPGREP_PLATFORM_DIR[platform]?.[arch];
  const roots = [nodeModules, path.join(nodeModules, "@getpaseo", "server", "node_modules")];

  for (const root of roots) {
    const vendorRoot = path.join(root, "@anthropic-ai", "claude-agent-sdk", "vendor");
    if (keepName) {
      pruneChildrenExcept(path.join(vendorRoot, "ripgrep"), new Set(["COPYING", keepName]));
      pruneChildrenExcept(path.join(vendorRoot, "tree-sitter-bash"), new Set([keepName]));
    }
    const anthropicDir = path.join(root, "@anthropic-ai");
    if (fs.existsSync(anthropicDir)) {
      for (const entry of fs.readdirSync(anthropicDir)) {
        if (entry.startsWith("claude-agent-sdk-")) {
          rmSafe(path.join(anthropicDir, entry));
        }
      }
    }
  }
}

function pruneNodePty(nodeModules, platform, arch) {
  const prebuilds = path.join(nodeModules, "node-pty", "prebuilds");
  pruneChildrenExcept(prebuilds, new Set([`${platform}-${arch}`]));
  if (platform !== "win32") {
    rmSafe(path.join(nodeModules, "node-pty", "third_party"));
  }
}

function pruneSharpLibvips(nodeModules, platform, arch) {
  const prefix = `sharp-libvips-${platform}-${arch}`;
  const imgDir = path.join(nodeModules, "@img");
  if (!fs.existsSync(imgDir)) return;
  for (const entry of fs.readdirSync(imgDir)) {
    if (
      entry.startsWith("sharp-") &&
      entry !== prefix &&
      !entry.startsWith(`sharp-${platform}-${arch}`)
    ) {
      rmSafe(path.join(imgDir, entry));
    }
  }
}

function resolveResourcesDir(appOutDir, platform) {
  if (platform === "darwin") {
    return path.join(appOutDir, `${EXECUTABLE_NAME}.app`, "Contents", "Resources");
  }
  return path.join(appOutDir, "resources");
}

function pruneNativeModules(resourcesDir, platform, arch) {
  const nodeModules = path.join(resourcesDir, "app.asar.unpacked", "node_modules");
  if (!fs.existsSync(nodeModules)) return;
  pruneClaudeAgentSdk(nodeModules, platform, arch);
  pruneNodePty(nodeModules, platform, arch);
  pruneSharpLibvips(nodeModules, platform, arch);
}

function installUnpackedCommonJsBoundary(resourcesDir) {
  const unpackedDistDir = path.join(resourcesDir, "app.asar.unpacked", "dist");
  if (!fs.existsSync(unpackedDistDir)) {
    return;
  }
  fs.writeFileSync(
    path.join(unpackedDistDir, "package.json"),
    `${JSON.stringify({ type: "commonjs" })}\n`,
    "utf8",
  );
}

function installLinuxTetherLauncher(appOutDir) {
  const launcher = path.join(appOutDir, EXECUTABLE_NAME);
  const upstreamScript = path.join(
    REPO_ROOT,
    "packages",
    "desktop",
    "scripts",
    "linux-sandbox",
    "launcher.sh",
  );
  if (!fs.existsSync(launcher) || !fs.existsSync(upstreamScript)) {
    return;
  }
  if (!fs.existsSync(`${launcher}.bin`)) {
    fs.renameSync(launcher, `${launcher}.bin`);
  }
  fs.copyFileSync(upstreamScript, launcher);
  fs.chmodSync(launcher, 0o755);
}

function removeUpdateMetadata(resourcesDir) {
  rmSafe(path.join(resourcesDir, "app-update.yml"));
  rmSafe(path.join(resourcesDir, "dev-app-update.yml"));
}

async function minifyWrappedServerBundle(serverBundle) {
  let inner;
  if (serverBundle.startsWith(RAW_SERVER_PREFIX) && serverBundle.endsWith(RAW_SERVER_SUFFIX)) {
    inner = serverBundle.slice(
      RAW_SERVER_PREFIX.length,
      serverBundle.length - RAW_SERVER_SUFFIX.length,
    );
  } else if (
    serverBundle.startsWith(MIN_SERVER_PREFIX) &&
    serverBundle.endsWith(MIN_SERVER_SUFFIX)
  ) {
    inner = serverBundle.slice(
      MIN_SERVER_PREFIX.length,
      serverBundle.length - MIN_SERVER_SUFFIX.length,
    );
  } else {
    throw new Error("Unexpected serverBundle wrapper format; refusing unsafe minification");
  }
  const serverRequire = createRequire(path.join(REPO_ROOT, "packages", "server", "package.json"));
  const esbuild = serverRequire("esbuild");
  const transformed = await esbuild.transform(inner, {
    loader: "js",
    minifyWhitespace: true,
    minifySyntax: true,
    minifyIdentifiers: true,
    target: "node20",
    legalComments: "none",
  });
  const body = transformed.code.trim();
  const sep = body.length === 0 || body.endsWith(";") ? "" : ";";
  return `${MIN_SERVER_PREFIX}${body}${sep}${MIN_SERVER_SUFFIX}`;
}

async function readAndValidateBundlesFile(filePath) {
  const parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
  if (
    !parsed ||
    typeof parsed.serverBundle !== "string" ||
    !parsed.serverBundle ||
    (parsed.clientBundle !== null && typeof parsed.clientBundle !== "string")
  ) {
    throw new Error(`Invalid precompiled plugin bundles at ${filePath}`);
  }
  const serverBundle = await minifyWrappedServerBundle(parsed.serverBundle);
  return JSON.stringify({
    serverBundle,
    clientBundle: parsed.clientBundle,
  });
}

async function compilePluginBundlesViaBun() {
  const compilerPath = path.join(
    REPO_ROOT,
    "packages",
    "server",
    "src",
    "server",
    "plugins",
    "compiler-build.ts",
  );
  const pluginDir = path.join(EXT_ROOT, "plugin");
  const pkgJson = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "package.json"), "utf8"));
  const version = typeof pkgJson.version === "string" ? pkgJson.version : "0.0.0";
  const script = [
    `import { compileDirectoryPlugin } from ${JSON.stringify(pathToFileURL(compilerPath).href)};`,
    `const compiled = await compileDirectoryPlugin(${JSON.stringify(pluginDir)}, ${JSON.stringify(version)}, "ssh-remote-hosts");`,
    `if (!compiled.serverBundle) throw new Error("Missing serverBundle");`,
    `process.stdout.write(JSON.stringify({ serverBundle: compiled.serverBundle, clientBundle: compiled.clientBundle ?? null }));`,
  ].join("\n");
  const out = execFileSync("bun", ["-e", script], {
    cwd: REPO_ROOT,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
  const parsed = JSON.parse(out);
  const serverBundle = await minifyWrappedServerBundle(parsed.serverBundle);
  return JSON.stringify({
    serverBundle,
    clientBundle: parsed.clientBundle,
  });
}

async function resolvePrecompiledBundlesJson(context) {
  const explicitPath =
    context.precompiledPluginBundlesPath || process.env.TETHER_PRECOMPILED_PLUGIN_BUNDLES;
  if (explicitPath && fs.existsSync(explicitPath)) {
    return readAndValidateBundlesFile(explicitPath);
  }
  const repoBundlesPath = path.join(EXT_ROOT, "plugin", "paseo-plugin.bundles.json");
  if (fs.existsSync(repoBundlesPath)) {
    return readAndValidateBundlesFile(repoBundlesPath);
  }
  return compilePluginBundlesViaBun();
}

async function stageExtSshResources(resourcesDir, context, platform, arch) {
  const extDest = path.join(resourcesDir, "tether");
  rmSafe(extDest);
  fs.mkdirSync(path.join(extDest, "dist", "host"), { recursive: true });
  fs.mkdirSync(path.join(extDest, "node_modules"), { recursive: true });

  fs.copyFileSync(path.join(EXT_ROOT, "package.json"), path.join(extDest, "package.json"));
  fs.copyFileSync(path.join(EXT_ROOT, "LICENSE"), path.join(extDest, "LICENSE"));
  fs.copyFileSync(
    path.join(__dirname, "tether-bootstrap.cjs"),
    path.join(extDest, "tether-bootstrap.cjs"),
  );
  fs.copyFileSync(
    path.join(EXT_ROOT, "dist", "host", "index.js"),
    path.join(extDest, "dist", "host", "index.js"),
  );

  const addonFileName = `tether-host-core.${platform}-${arch}.node`;
  const addonSrc = path.join(EXT_ROOT, "dist", "native", addonFileName);
  if (fs.existsSync(addonSrc)) {
    const nativeDestDir = path.join(extDest, "native");
    const addonDest = path.join(nativeDestDir, addonFileName);
    fs.mkdirSync(nativeDestDir, { recursive: true });
    fs.copyFileSync(addonSrc, addonDest);
    if (platform !== "win32" && process.platform !== "win32") {
      fs.chmodSync(addonDest, 0o755);
    }
  } else if (platform === process.platform && arch === process.arch) {
    throw new Error(`Missing required native host core addon: ${addonSrc}`);
  }

  const rtmuxdSrc = path.join(EXT_ROOT, "dist", "rtmuxd-x86_64-unknown-linux-musl");
  const rtmuxdDest = path.join(extDest, "dist", "rtmuxd-x86_64-unknown-linux-musl");
  fs.copyFileSync(rtmuxdSrc, rtmuxdDest);
  if (process.platform !== "win32") {
    fs.chmodSync(rtmuxdDest, 0o755);
  }

  const pluginDest = path.join(extDest, "plugin");
  fs.mkdirSync(pluginDest, { recursive: true });
  fs.copyFileSync(
    path.join(EXT_ROOT, "plugin", "paseo-plugin.json"),
    path.join(pluginDest, "paseo-plugin.json"),
  );
  const bundlesJson = await resolvePrecompiledBundlesJson(context);
  fs.writeFileSync(path.join(pluginDest, "paseo-plugin.bundles.json"), bundlesJson, "utf8");

  for (const dep of RUNTIME_SSH_DEPS) {
    const depSrc = path.join(EXT_ROOT, "node_modules", dep);
    if (!fs.existsSync(depSrc)) {
      throw new Error(`Missing required tether runtime dependency: ${depSrc}`);
    }
    fs.cpSync(depSrc, path.join(extDest, "node_modules", dep), {
      recursive: true,
      dereference: true,
    });
  }
}

function installLegalFiles(resourcesDir) {
  fs.mkdirSync(resourcesDir, { recursive: true });
  fs.copyFileSync(path.join(REPO_ROOT, "LICENSE"), path.join(resourcesDir, "LICENSE"));
  fs.copyFileSync(path.join(REPO_ROOT, "NOTICE"), path.join(resourcesDir, "NOTICE"));
}

function installCliShims(resourcesDir, platform) {
  const binSrcDir = path.join(__dirname, "bin");
  const binDestDir = path.join(resourcesDir, "bin");
  fs.mkdirSync(binDestDir, { recursive: true });

  const sourceShim = platform === "win32" ? "tether.cmd" : "tether";
  const destShims = platform === "win32" ? ["tether.cmd", "paseo.cmd"] : ["tether", "paseo"];
  const sourcePath = path.join(binSrcDir, sourceShim);
  for (const shim of destShims) {
    const destPath = path.join(binDestDir, shim);
    fs.copyFileSync(sourcePath, destPath);
    if (platform !== "win32") {
      fs.chmodSync(destPath, 0o755);
    }
  }
}

function brandPackagedAppDist(resourcesDir) {
  const appDistDir = path.join(resourcesDir, "app-dist");
  if (!fs.existsSync(appDistDir) || !fs.statSync(appDistDir).isDirectory()) {
    return;
  }
  applyInPlaceWebUiBranding({
    targetDistDir: appDistDir,
    brandAssetsDir: path.join(EXT_ROOT, "targets", "brand", "assets"),
  });
}

async function afterPack(context) {
  const platform = context.electronPlatformName;
  const arch = ARCH_MAP[context.arch] || process.arch;
  const resourcesDir = resolveResourcesDir(context.appOutDir, platform);

  pruneNativeModules(resourcesDir, platform, arch);
  installUnpackedCommonJsBoundary(resourcesDir);
  if (platform === "linux") {
    installLinuxTetherLauncher(context.appOutDir);
  }
  removeUpdateMetadata(resourcesDir);
  installLegalFiles(resourcesDir);
  await stageExtSshResources(resourcesDir, context, platform, arch);
  installCliShims(resourcesDir, platform);
  brandPackagedAppDist(resourcesDir);
}

exports.default = afterPack;
exports.afterPack = afterPack;
exports.RUNTIME_SSH_DEPS = RUNTIME_SSH_DEPS;
exports.minifyWrappedServerBundle = minifyWrappedServerBundle;
