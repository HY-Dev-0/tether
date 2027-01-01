import path from "node:path";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

export interface BunResolveArgsLike {
  path: string;
  importer?: string;
  namespace?: string;
  resolveDir?: string;
}

export interface BunResolveResultLike {
  path: string;
  namespace?: string;
  external?: boolean;
}

export interface BunLoadArgsLike {
  path: string;
  namespace?: string;
}

export interface BunLoadResultLike {
  contents: string;
  loader?: "js" | "ts" | "json" | "text";
}

export interface BunPluginBuilderLike {
  onResolve(
    options: { filter: RegExp; namespace?: string },
    callback: (args: BunResolveArgsLike) => BunResolveResultLike | null | undefined,
  ): void;
  onLoad(
    options: { filter: RegExp; namespace?: string },
    callback: (
      args: BunLoadArgsLike,
    ) => BunLoadResultLike | null | undefined | Promise<BunLoadResultLike | null | undefined>,
  ): void;
}

export interface BunPluginLike {
  name: string;
  setup(build: BunPluginBuilderLike): void;
}

export interface TetherStandaloneAotPluginOptions {
  repoRoot: string;
  version: string;
  onTransformMatched?: (transformName: string) => void;
}

const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
const BUN_TERMINAL_PTY_PATH = path.join(MODULE_DIR, "bun-terminal-pty.ts");

function assertReplaced(
  transformName: string,
  filePath: string,
  before: string,
  after: string,
  anchorDescription: string,
): string {
  if (after === before) {
    throw new Error(
      `AOT shim '${transformName}' failed to match ${anchorDescription} in ${filePath}`,
    );
  }
  return after;
}

export function buildSherpaOnnxStubSource(): string {
  return [
    'import { existsSync } from "node:fs";',
    'import os from "node:os";',
    'import path from "node:path";',
    "let cachedAddon = null;",
    "function tryLoadOptionalSherpaAddon() {",
    "  if (cachedAddon) return cachedAddon;",
    '  const home = process.env.PASEO_HOME?.trim() || path.join(os.homedir(), ".tether");',
    '  const plat = process.platform === "win32" ? "win" : process.platform;',
    '  const addonsDir = path.join(home, "addons");',
    "  const candidates = [",
    '    path.join(addonsDir, "sherpa-onnx", "sherpa-onnx.node"),',
    '    path.join(addonsDir, `sherpa-onnx-${plat}-${process.arch}`, "sherpa-onnx.node"),',
    '    path.join(addonsDir, "sherpa-onnx.node"),',
    "  ];",
    "  for (const candidate of candidates) {",
    "    if (!existsSync(candidate)) continue;",
    "    const mod = { exports: {} };",
    "    process.dlopen(mod, candidate);",
    "    cachedAddon = mod.exports;",
    "    return cachedAddon;",
    "  }",
    "  return null;",
    "}",
    "export function loadOptionalSherpaAddon() {",
    "  const addon = tryLoadOptionalSherpaAddon();",
    "  if (!addon) {",
    '    throw new Error("Offline sherpa-onnx voice pack is not installed in $PASEO_HOME/addons/. Use cloud OpenAI STT/TTS or install the optional addon pack.");',
    "  }",
    "  return addon;",
    "}",
    "export default new Proxy({}, {",
    "  get(_target, prop) {",
    '    if (prop === "__esModule") return true;',
    '    if (prop === "then") return undefined;',
    '    if (prop === "loadOptionalSherpaAddon") return loadOptionalSherpaAddon;',
    "    const addon = tryLoadOptionalSherpaAddon();",
    "    if (addon && prop in addon) return addon[prop];",
    "    return function unavailableSherpaExport() {",
    '      throw new Error(`Offline sherpa-onnx feature "${String(prop)}" is not bundled in Tether standalone AOT. Place the optional pack under $PASEO_HOME/addons/ or configure cloud OpenAI STT/TTS.`);',
    "    };",
    "  },",
    "});",
    "",
  ].join("\n");
}

export function buildBakedPackageVersionSource(version: string): string {
  const safeVersion = JSON.stringify(version);
  return [
    'import { z } from "zod";',
    "export const packageJsonSchema = z.object({",
    "  name: z.string().optional(),",
    "  version: z.string().optional(),",
    "});",
    "export class PackageVersionResolutionError extends Error {",
    "  constructor(params) {",
    "    super(`Unable to resolve ${params.packageName} version from module URL ${params.moduleUrl}.`);",
    '    this.name = "PackageVersionResolutionError";',
    "  }",
    "}",
    "export function resolvePackageVersion() {",
    `  return ${safeVersion};`,
    "}",
    "",
  ].join("\n");
}

export function transformPluginCompilerSource(source: string, filePath = "compiler.js"): string {
  const refNeedle = ".channel?.ref()";
  const unrefNeedle = ".channel?.unref()";
  if (!source.includes(refNeedle) || !source.includes(unrefNeedle)) {
    throw new Error(
      `AOT shim 'compiler' failed to match ${refNeedle} / ${unrefNeedle} in ${filePath}`,
    );
  }
  return source
    .replaceAll(refNeedle, ".channel?.ref?.()")
    .replaceAll(unrefNeedle, ".channel?.unref?.()");
}

export function transformPlatformPolicySource(
  source: string,
  filePath = "platform-policy.js",
): string {
  const anchor = 'const mode = options?.mode ?? "auto";';
  const replacement = [
    anchor,
    '    if (Boolean(process.versions.bun) && mode === "auto") {',
    '        return "direct";',
    "    }",
  ].join("\n");
  return assertReplaced(
    "platformPolicy",
    filePath,
    source,
    source.replace(anchor, () => replacement),
    anchor,
  );
}

export function transformBootstrapSource(source: string, filePath = "bootstrap.js"): string {
  const anchor =
    /async function resolveVirtualHosts\(c, log, d\)\s*\{\s*if \(d\.virtualHostProviders\)\s*return d\.virtualHostProviders;/u;
  const after = source.replace(anchor, (match) =>
    [
      match,
      "    const emb = globalThis.__TETHER_EMBEDDED_HOST_MODULE__;",
      '    if (typeof emb?.createExtSshVirtualHostProvider === "function")',
      "        return [emb.createExtSshVirtualHostProvider({ home: c.paseoHome })];",
    ].join("\n"),
  );
  return assertReplaced(
    "bootstrap",
    filePath,
    source,
    after,
    "resolveVirtualHosts virtualHostProviders guard",
  );
}

export function transformBuiltinPluginsSource(
  source: string,
  filePath = "builtin/index.js",
): string {
  const anchor = /export function resolveBuiltinPluginsRoot\([^)]*\)\s*\{/u;
  const after = source.replace(
    anchor,
    (match) =>
      `${match}\n    if (process.env.TETHER_BUILTIN_PLUGINS_DIR) return process.env.TETHER_BUILTIN_PLUGINS_DIR;`,
  );
  return assertReplaced(
    "builtinPlugins",
    filePath,
    source,
    after,
    "resolveBuiltinPluginsRoot signature",
  );
}

export function transformSupervisorEntrypointSource(
  source: string,
  filePath = "supervisor-entrypoint.js",
): string {
  const anchor = "resolveWorkerSpawnSpec: packagedNodeEntrypointRunner";
  const replacement = [
    'resolveWorkerSpawnSpec: process.env.TETHER_AOT_STANDALONE === "1"',
    "            ? () => ({",
    "                command: process.execPath,",
    '                args: ["--tether-role=daemon-worker", ...config.workerArgs],',
    "                env: workerEnv,",
    "            })",
    "            : packagedNodeEntrypointRunner",
  ].join("\n");
  return assertReplaced(
    "supervisorEntrypoint",
    filePath,
    source,
    source.replace(anchor, () => replacement),
    anchor,
  );
}

export function transformTerminalWorkerRuntimeSource(
  source: string,
  filePath = "terminal-worker-runtime.js",
): string {
  const anchor = /export function resolveTerminalWorkerEntry\(input\)\s*\{/u;
  const snippet = [
    '    if (process.env.TETHER_AOT_STANDALONE === "1") {',
    "        const assetsDir = process.env.TETHER_TERMINAL_WORKER_ASSETS_DIR;",
    '        if (!assetsDir) throw new TerminalWorkerRuntimeError("Missing TETHER_TERMINAL_WORKER_ASSETS_DIR for AOT standalone mode");',
    "        const root = terminalWorkerDirectory(input.paseoHome);",
    "        ensurePrivateDirectory(root);",
    '        const safeVersion = input.paseoVersion.replace(/[^A-Za-z0-9._-]/g, "_");',
    '        const hash = createHash("sha256");',
    "        const hashTree = (rootDir, prefix) => {",
    "            if (!existsSync(rootDir)) return;",
    "            for (const entry of readdirSync(rootDir).sort()) {",
    "                const full = path.join(rootDir, entry);",
    "                const rel = prefix ? `${prefix}/${entry}` : entry;",
    "                const st = statSync(full);",
    "                if (st.isDirectory()) {",
    "                    hashTree(full, rel);",
    "                } else if (st.isFile()) {",
    "                    hash.update(rel);",
    '                    hash.update("\\0");',
    "                    hash.update(readFileSync(full));",
    '                    hash.update("\\0");',
    "                }",
    "            }",
    "        };",
    "        hashTree(path.join(assetsDir, GHOSTTY_WASM_DIRECTORY), GHOSTTY_WASM_DIRECTORY);",
    '        hashTree(path.join(assetsDir, "shell-integration"), "shell-integration");',
    "        hash.update(`${process.platform}-${process.arch}`);",
    '        const hash12 = hash.digest("hex").slice(0, 12);',
    "        const name = `${safeVersion}-aot-${hash12}`;",
    "        const directory = path.join(root, name);",
    "        if (!isCompleteRuntime(directory)) {",
    "            rmSync(directory, { recursive: true, force: true });",
    "            const temporary = path.join(root, `${TEMP_PREFIX}${name}-${randomUUID()}`);",
    "            try {",
    "                mkdirSync(temporary, { recursive: true });",
    '                copyTree(path.join(assetsDir, "shell-integration"), path.join(temporary, "shell-integration"));',
    "                copyTree(path.join(assetsDir, GHOSTTY_WASM_DIRECTORY), path.join(temporary, GHOSTTY_WASM_DIRECTORY));",
    "                writeFileSync(path.join(temporary, RUNTIME_MARKER), `${JSON.stringify({ paseoVersion: input.paseoVersion, aot: true, copiedAt: new Date().toISOString() })}\\n`);",
    "                renameSync(temporary, directory);",
    "            } catch (error) {",
    "                rmSync(temporary, { recursive: true, force: true });",
    "                if (!isCompleteRuntime(directory)) throw error;",
    "            }",
    "        }",
    '        return { scriptPath: "--tether-role=terminal-worker", execArgv: [], runtime: name };',
    "    }",
  ].join("\n");
  const after = source.replace(anchor, (match) => `${match}\n${snippet}`);
  return assertReplaced(
    "terminalWorkerRuntime",
    filePath,
    source,
    after,
    "resolveTerminalWorkerEntry signature",
  );
}

export function transformTerminalWorkerProcessSource(
  source: string,
  filePath = "terminal-worker-process.js",
): string {
  const anchor = "        fileURLToPath(import.meta.url),";
  const replacement =
    '        (process.env.TETHER_AOT_STANDALONE === "1" ? "--tether-role=terminal-worker" : fileURLToPath(import.meta.url)),';
  return assertReplaced(
    "terminalWorkerProcess",
    filePath,
    source,
    source.replace(anchor, () => replacement),
    "runLauncher fileURLToPath(import.meta.url) argument",
  );
}

export function transformGhosttyVtIndexSource(
  source: string,
  filePath = "ghostty-vt/index.js",
): string {
  const anchor =
    'const directory = toPath(source.wasmDirectory ?? new URL("./wasm/", import.meta.url));';
  const replacement =
    'const directory = toPath(source.wasmDirectory ?? (process.env.TETHER_AOT_STANDALONE === "1" && process.env.TETHER_TERMINAL_WORKER_ASSETS_DIR ? path.join(process.env.TETHER_TERMINAL_WORKER_ASSETS_DIR, "wasm") : new URL("./wasm/", import.meta.url)));';
  return assertReplaced(
    "ghosttyVtIndex",
    filePath,
    source,
    source.replace(anchor, () => replacement),
    anchor,
  );
}

export function transformTerminalZshDirSource(source: string, filePath = "terminal.js"): string {
  const anchor =
    /export function resolveZshShellIntegrationDir\(\)\s*\{\s*return fileURLToPath\(new URL\("\.\/shell-integration\/zsh", import\.meta\.url\)\);/u;
  const after = source.replace(anchor, () =>
    [
      "export function resolveZshShellIntegrationDir() {",
      '    if (process.env.TETHER_AOT_STANDALONE === "1" && process.env.TETHER_TERMINAL_WORKER_ASSETS_DIR) {',
      '        return join(process.env.TETHER_TERMINAL_WORKER_ASSETS_DIR, "shell-integration", "zsh");',
      "    }",
      '    return fileURLToPath(new URL("./shell-integration/zsh", import.meta.url));',
    ].join("\n"),
  );
  return assertReplaced(
    "terminalZshDir",
    filePath,
    source,
    after,
    "resolveZshShellIntegrationDir body",
  );
}

export function transformCliDaemonRunnerSource(
  source: string,
  filePath = "packages/cli/dist",
): string {
  const unminifiedAnchor = /function resolveDaemonRunnerEntry\(\)\s*\{/u;
  if (unminifiedAnchor.test(source)) {
    return source.replace(
      unminifiedAnchor,
      (match) =>
        `${match} if (process.env.TETHER_AOT_STANDALONE === "1") return "--tether-role=supervisor";`,
    );
  }
  const minifiedAnchor =
    /function ([A-Za-z0-9_$]+)\(\)\{let [A-Za-z0-9_$]+=[A-Za-z0-9_$]+\.resolve\("@getpaseo\/server"\)/u;
  if (
    source.includes("Unable to resolve @getpaseo/server package root for daemon runner") &&
    minifiedAnchor.test(source)
  ) {
    return source.replace(
      minifiedAnchor,
      (match) =>
        `${match.slice(0, match.indexOf("{") + 1)}if(process.env.TETHER_AOT_STANDALONE==="1")return"--tether-role=supervisor";${match.slice(match.indexOf("{") + 1)}`,
    );
  }
  throw new Error(
    `AOT shim 'cliDaemonRunner' failed to match resolveDaemonRunnerEntry in ${filePath}`,
  );
}

function normalizePosix(filePath: string): string {
  return filePath.replaceAll("\\", "/");
}

function matchTransformRule(
  posixPath: string,
  repoRootPosix: string,
): { name: string; transform: (src: string, filePath: string) => string } | null {
  if (!posixPath.startsWith(repoRootPosix)) {
    return null;
  }
  const rel = posixPath.slice(repoRootPosix.length);
  if (rel === "/packages/server/dist/server/server/plugins/compiler.js") {
    return { name: "compiler", transform: transformPluginCompilerSource };
  }
  if (
    rel === "/packages/server/dist/server/process-launcher/internal/platform-policy.js" ||
    rel === "/packages/server/dist/src/process-launcher/internal/platform-policy.js"
  ) {
    return { name: "platformPolicy", transform: transformPlatformPolicySource };
  }
  if (rel === "/packages/server/dist/server/server/bootstrap.js") {
    return { name: "bootstrap", transform: transformBootstrapSource };
  }
  if (rel === "/packages/server/dist/server/server/plugins/builtin/index.js") {
    return { name: "builtinPlugins", transform: transformBuiltinPluginsSource };
  }
  if (rel === "/packages/server/dist/scripts/supervisor-entrypoint.js") {
    return { name: "supervisorEntrypoint", transform: transformSupervisorEntrypointSource };
  }
  if (
    rel === "/packages/server/dist/server/terminal/terminal-worker-runtime.js" ||
    rel === "/packages/server/dist/src/terminal/terminal-worker-runtime.js"
  ) {
    return { name: "terminalWorkerRuntime", transform: transformTerminalWorkerRuntimeSource };
  }
  if (rel === "/packages/server/dist/server/terminal/terminal-worker-process.js") {
    return { name: "terminalWorkerProcess", transform: transformTerminalWorkerProcessSource };
  }
  if (
    rel === "/packages/server/dist/server/terminal/ghostty-vt/index.js" ||
    rel === "/packages/server/dist/src/terminal/ghostty-vt/index.js"
  ) {
    return { name: "ghosttyVtIndex", transform: transformGhosttyVtIndexSource };
  }
  if (
    rel === "/packages/server/dist/server/terminal/terminal.js" ||
    rel === "/packages/server/dist/src/terminal/terminal.js"
  ) {
    return { name: "terminalZshDir", transform: transformTerminalZshDirSource };
  }
  return null;
}

export function createTetherStandaloneAotPlugin(
  options: TetherStandaloneAotPluginOptions,
): BunPluginLike {
  const repoRootPosix = normalizePosix(path.resolve(options.repoRoot)).replace(/\/+$/u, "");
  const sherpaStubSource = buildSherpaOnnxStubSource();
  const bakedVersionSource = buildBakedPackageVersionSource(options.version);
  const nodePtyPkgJson = JSON.stringify({ name: "node-pty", version: "1.2.0-bun-terminal-shim" });

  return {
    name: "tether-standalone-aot-shims",
    setup(build) {
      build.onResolve({ filter: /^node-pty$/u }, () => ({ path: BUN_TERMINAL_PTY_PATH }));
      build.onResolve({ filter: /^node-pty\/package\.json$/u }, () => ({
        path: "node-pty-package-json",
        namespace: "tether-aot-virtual",
      }));
      build.onResolve({ filter: /^sherpa-onnx-/u }, () => ({
        path: "sherpa-onnx-stub",
        namespace: "tether-aot-virtual",
      }));
      build.onResolve({ filter: /^tsx(\/|$)/u }, () => ({
        path: "tsx-empty-stub",
        namespace: "tether-aot-virtual",
      }));
      build.onResolve({ filter: /package-version\.js$/u }, () => ({
        path: "baked-package-version",
        namespace: "tether-aot-virtual",
      }));

      build.onLoad({ filter: /.*/u, namespace: "tether-aot-virtual" }, (args) => {
        if (args.path === "node-pty-package-json") {
          return { contents: nodePtyPkgJson, loader: "json" };
        }
        if (args.path === "sherpa-onnx-stub") {
          return { contents: sherpaStubSource, loader: "js" };
        }
        if (args.path === "tsx-empty-stub") {
          return { contents: "export {};\n", loader: "js" };
        }
        if (args.path === "baked-package-version") {
          return { contents: bakedVersionSource, loader: "js" };
        }
        return null;
      });

      build.onLoad({ filter: /\.js$/u }, async (args) => {
        const posixPath = normalizePosix(path.resolve(args.path));
        const serverRule = matchTransformRule(posixPath, repoRootPosix);
        if (serverRule) {
          const source = await readFile(args.path, "utf8");
          const transformed = serverRule.transform(source, args.path);
          options.onTransformMatched?.(serverRule.name);
          return { contents: transformed, loader: "js" };
        }
        if (posixPath.startsWith(`${repoRootPosix}/packages/cli/dist/`)) {
          const source = await readFile(args.path, "utf8");
          if (
            source.includes("Unable to resolve @getpaseo/server package root for daemon runner")
          ) {
            const transformed = transformCliDaemonRunnerSource(source, args.path);
            options.onTransformMatched?.("cliDaemonRunner");
            return { contents: transformed, loader: "js" };
          }
        }
        return null;
      });
    },
  };
}
