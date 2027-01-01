import { pathToFileURL } from "node:url";
import { getNativeCorePath, isNativeCoreLoaded } from "../../host/src/native/index.js";
import {
  extractStandaloneRuntime,
  openStandaloneAppWindow,
  prepareStandaloneEnvironment,
  resolveStandaloneHomeDir,
  tryDispatchChildInvocation,
  unpackRuntimeArchive,
  validateStandaloneAppUrl,
  type RuntimeArchiveEntry,
} from "./standalone-runtime.js";

export interface DaemonInstanceModule {
  startDaemonInstance(input: {
    home: string;
    command: string;
    args: string[];
    env: Record<string, string | undefined>;
    mode: "managed" | "deployment";
    foreground?: boolean;
    onReady?: (instance: { pid: number; listen: string }) => void;
  }): Promise<{
    instance: { pid: number; listen: string | null };
    spawned: boolean;
    exitCode?: number;
  }>;
}

export interface AotEntryHooks {
  loadDaemonControl: () => Promise<DaemonInstanceModule>;
  loadCli: () => Promise<unknown>;
}

export interface RunStandaloneEntryOptions {
  version: string;
  payloadHash: string;
  args?: readonly string[];
  env?: Record<string, string | undefined>;
  homedir?: string;
  loadPayloadArchive: () => Promise<Uint8Array>;
  aot?: AotEntryHooks;
}

interface ServeOptions {
  isServe: boolean;
  shouldOpen: boolean;
  foreground: boolean;
  listen: string | null;
}

function parseServeArgs(args: readonly string[]): ServeOptions | null {
  if (args.length === 0) {
    return { isServe: true, shouldOpen: true, foreground: false, listen: null };
  }
  let startIdx = 0;
  if (args[0] === "serve") {
    startIdx = 1;
  } else if (!args[0]!.startsWith("-")) {
    return null;
  }

  let shouldOpen = true;
  let foreground = false;
  let listen: string | null = null;

  for (let i = startIdx; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === "--no-open") {
      shouldOpen = false;
    } else if (arg === "--open") {
      shouldOpen = true;
    } else if (arg === "--foreground") {
      foreground = true;
    } else if (arg === "--listen" && args[i + 1]) {
      listen = args[i + 1]!;
      i += 1;
    } else if (arg.startsWith("--listen=")) {
      listen = arg.slice("--listen=".length);
    } else {
      return null;
    }
  }

  return { isServe: true, shouldOpen, foreground, listen };
}

export function formatBrowserUrl(listen: string): string | null {
  const first = listen.split(",")[0]?.trim() ?? "";
  if (
    !first ||
    /^unix:/iu.test(first) ||
    first.startsWith("/") ||
    first.startsWith("./") ||
    first.startsWith("../") ||
    first.startsWith("\\\\.\\pipe\\") ||
    /\.sock(?:$|\b)/iu.test(first)
  ) {
    return null;
  }
  const candidate =
    first.startsWith("http://") || first.startsWith("https://")
      ? first
      : `http://${first
          .replace(/^0\.0\.0\.0:/u, "127.0.0.1:")
          .replace(/^\[::\]:/u, "127.0.0.1:")
          .replace(/^:::/u, "127.0.0.1:")}/`;
  try {
    return validateStandaloneAppUrl(candidate);
  } catch {
    return null;
  }
}

function validateListenArg(listen: string): string {
  const trimmed = listen.trim();
  const match = /^([A-Za-z0-9._:-]+|\[[0-9A-Fa-f:]+\]):(\d{1,5})$/u.exec(trimmed);
  if (!match) {
    throw new Error(`Invalid --listen value: ${listen}`);
  }
  const port = Number(match[2]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid --listen port: ${match[2]}`);
  }
  return trimmed;
}

export async function runStandaloneEntry(options: RunStandaloneEntryOptions): Promise<void> {
  const args = options.args ?? process.argv.slice(2);
  const env = options.env ?? process.env;

  const dispatched = await tryDispatchChildInvocation(args, { env });
  if (dispatched.handled) {
    return;
  }

  const { homeDir } = resolveStandaloneHomeDir(env, options.homedir);
  const extraction = await extractStandaloneRuntime({
    homeDir,
    version: options.version,
    payloadHash: options.payloadHash,
    loadFiles: async (): Promise<readonly RuntimeArchiveEntry[]> => {
      const archiveBytes = await options.loadPayloadArchive();
      return unpackRuntimeArchive(archiveBytes);
    },
  });

  const prepared = prepareStandaloneEnvironment({
    env,
    homedir: options.homedir,
    runtimePaths: extraction.paths,
    aotMode: Boolean(options.aot),
  });
  Object.assign(env, prepared.envPatch);

  if (args.length === 1 && args[0] === "--tether-standalone-selftest") {
    process.stdout.write(
      `${JSON.stringify({
        appName: prepared.appName,
        version: options.version,
        aotMode: Boolean(options.aot),
        nativeCoreLoaded: isNativeCoreLoaded(),
        nativeCorePath: getNativeCorePath(),
        homeDir: prepared.homeDir,
        configPath: prepared.configPath,
        seeded: prepared.seeded,
        runtimeDir: extraction.runtimeDir,
        extracted: extraction.extracted,
        webUiDir: extraction.paths.webUiDir,
        disableBuiltinBrowserTools: prepared.disableBuiltinBrowserTools,
        listen: prepared.defaultListen,
      })}\n`,
    );
    return;
  }

  const serve = parseServeArgs(args);
  if (serve) {
    if (serve.listen) {
      env.PASEO_LISTEN = validateListenArg(serve.listen);
    }
    const daemonControl = options.aot
      ? await options.aot.loadDaemonControl()
      : ((await import(
          pathToFileURL(extraction.paths.daemonControlEntry).href
        )) as DaemonInstanceModule);
    const supervisorArgs = options.aot
      ? ["--tether-role=supervisor"]
      : [extraction.paths.supervisorEntry];
    const result = await daemonControl.startDaemonInstance({
      home: prepared.homeDir,
      command: process.execPath,
      args: supervisorArgs,
      env,
      mode: "deployment",
      foreground: serve.foreground,
      onReady: serve.foreground
        ? (instance) => {
            const readyUrl = formatBrowserUrl(instance.listen) ?? instance.listen;
            process.stdout.write(`Tether listening on ${readyUrl}\n`);
          }
        : undefined,
    });
    if (serve.foreground) {
      process.exitCode = result.exitCode ?? 0;
      return;
    }
    const listen = result.instance.listen ?? serve.listen ?? prepared.defaultListen;
    const appUrl = formatBrowserUrl(listen);
    process.stdout.write(
      `Tether ${result.spawned ? "started" : "already running"} at ${appUrl ?? listen} (PID ${result.instance.pid})\n`,
    );
    if (serve.shouldOpen && appUrl) {
      openStandaloneAppWindow(appUrl, { env });
    }
    return;
  }

  if (options.aot) {
    process.argv = [process.execPath, "tether", ...args];
    await options.aot.loadCli();
    return;
  }

  process.argv = [process.execPath, extraction.paths.cliEntry, ...args];
  await import(pathToFileURL(extraction.paths.cliEntry).href);
}
