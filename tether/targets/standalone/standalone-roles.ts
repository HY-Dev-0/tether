import { registerNativeCoreBindings } from "../../host/src/native/index.js";
import { runStandaloneEntry, type DaemonInstanceModule } from "./standalone-entry.js";
import {
  extractStandaloneRuntime,
  resolveActiveTerminalWorkerAssetsDir,
  resolveStandaloneHomeDir,
  restoreAotChildRoleEnv,
  unpackRuntimeArchive,
  type RuntimeArchiveEntry,
} from "./standalone-runtime.js";

export type TetherStandaloneRole = "supervisor" | "daemon-worker" | "terminal-worker";

export interface RunStandaloneRolesOptions {
  version: string;
  payloadHash: string;
  args?: readonly string[];
  env?: Record<string, string | undefined>;
  homedir?: string;
  embeddedNativeCore?: unknown;
  embeddedHostModule: Record<string, unknown>;
  loadPayloadArchive: () => Promise<Uint8Array>;
  loadSupervisor: () => Promise<unknown>;
  loadDaemonWorker: () => Promise<unknown>;
  loadTerminalWorker: () => Promise<unknown>;
  loadDaemonControl: () => Promise<DaemonInstanceModule>;
  loadCli: () => Promise<unknown>;
}

const ROLE_FLAG_PREFIX = "--tether-role=";
const VALID_ROLES = new Set<TetherStandaloneRole>([
  "supervisor",
  "daemon-worker",
  "terminal-worker",
]);

export function parseTetherRole(
  args: readonly string[],
): { role: TetherStandaloneRole; restArgs: string[] } | null {
  const first = args[0];
  if (!first || !first.startsWith(ROLE_FLAG_PREFIX)) {
    return null;
  }
  const roleCandidate = first.slice(ROLE_FLAG_PREFIX.length) as TetherStandaloneRole;
  if (!VALID_ROLES.has(roleCandidate)) {
    return null;
  }
  return { role: roleCandidate, restArgs: args.slice(1) };
}

function registerEmbeddedGlobals(options: RunStandaloneRolesOptions): void {
  const g = globalThis as Record<string, unknown>;
  g.__TETHER_EMBEDDED_HOST_MODULE__ = options.embeddedHostModule;
  if (options.embeddedNativeCore !== undefined) {
    g.__TETHER_EMBEDDED_NATIVE_CORE__ = options.embeddedNativeCore;
    registerNativeCoreBindings(options.embeddedNativeCore, "embedded-aot");
  }
}

export async function runStandaloneRoles(options: RunStandaloneRolesOptions): Promise<void> {
  registerEmbeddedGlobals(options);
  const args = options.args ?? process.argv.slice(2);
  const env = options.env ?? process.env;
  const parsed = parseTetherRole(args);

  if (!parsed) {
    await runStandaloneEntry({
      version: options.version,
      payloadHash: options.payloadHash,
      args,
      env,
      homedir: options.homedir,
      loadPayloadArchive: options.loadPayloadArchive,
      aot: {
        loadDaemonControl: options.loadDaemonControl,
        loadCli: options.loadCli,
      },
    });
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
  restoreAotChildRoleEnv(extraction.runtimeDir, env);
  if (parsed.role === "terminal-worker") {
    env.TETHER_TERMINAL_WORKER_ASSETS_DIR = resolveActiveTerminalWorkerAssetsDir(
      homeDir,
      parsed.restArgs,
      extraction.paths.terminalWorkerAssetsDir,
    );
  }
  process.argv = [process.argv[0] ?? process.execPath, "tether", ...parsed.restArgs];

  switch (parsed.role) {
    case "supervisor": {
      await options.loadSupervisor();
      return;
    }
    case "daemon-worker": {
      await options.loadDaemonWorker();
      return;
    }
    case "terminal-worker": {
      await options.loadTerminalWorker();
      return;
    }
  }
}
