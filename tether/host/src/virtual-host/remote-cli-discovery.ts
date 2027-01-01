import {
  scrubOutboundEnv,
  type RtmuxExecRequest,
  type RtmuxExecResponse,
  type RtmuxHelloResponse,
} from "../transport/mux-client.js";
import { normalizeRemotePosixPath } from "./host-runtime.js";

export const DEFAULT_REMOTE_CLI_PROBE_TIMEOUT_MS = 2000;
export const MAX_REMOTE_CLI_VERSION_OUTPUT_BYTES = 64 * 1024;

export const DEFAULT_REMOTE_PROVIDER_BINARIES: Readonly<Record<string, string>> = {
  claude: "claude",
  codex: "codex",
  opencode: "opencode",
  copilot: "copilot",
  pi: "pi",
  omp: "omp",
};

export interface RemoteCliExecRuntime {
  exec(req: RtmuxExecRequest): Promise<RtmuxExecResponse>;
  getHelloInfo(): RtmuxHelloResponse | null;
}

export type RemoteProviderCommandOverride =
  | string
  | readonly string[]
  | { readonly mode: "default" }
  | { readonly mode: "append"; readonly args?: readonly string[] }
  | { readonly mode: "replace"; readonly argv: readonly string[] };

export interface RemoteProviderRuntimeSettings {
  readonly command?: RemoteProviderCommandOverride;
  readonly args?: readonly string[];
  readonly env?: Readonly<Record<string, string>>;
  readonly unsetEnv?: readonly string[];
  readonly extends?: string;
  readonly enabled?: boolean;
}

export interface InspectRemoteCliOptions {
  readonly defaultBinary: string;
  readonly runtimeSettings?: RemoteProviderRuntimeSettings;
  readonly timeoutMs?: number;
  readonly maxOutputBytes?: number;
}

export type RemoteCliInspectionResult =
  | {
      readonly status: "installed";
      readonly resolvedPath: string;
      readonly version?: string;
    }
  | {
      readonly status: "not_installed";
      readonly reason?: string;
    };

export interface InspectRemoteProvidersOptions {
  readonly providerIds?: readonly string[];
  readonly providerSettings?: Readonly<Record<string, RemoteProviderRuntimeSettings>>;
  readonly timeoutMs?: number;
  readonly maxOutputBytes?: number;
}

interface ResolvedLaunch {
  readonly executable: string;
  readonly prefixArgs: readonly string[];
}

const ESC_CHAR = String.fromCharCode(0x1b);
const BEL_CHAR = String.fromCharCode(0x07);
const ANSI_ESCAPE_RE = new RegExp(
  `${ESC_CHAR}\\[[0-9;?]*[ -/]*[@-~]|${ESC_CHAR}\\][^${BEL_CHAR}${ESC_CHAR}]*(?:${BEL_CHAR}|${ESC_CHAR}\\\\)`,
  "gu",
);
const CONTROL_CHAR_RE = /\p{Cc}/u;
const BRAND_TOKEN_RE = new RegExp(["pa", "seo"].join(""), "iu");
const WHITESPACE_OR_SHELL_META_RE = /[\s;|&$`<>\\'"()]/u;
const LIST_PATH_CANDIDATES_SCRIPT =
  'set -f; IFS=:; found=0; for d in $PATH; do case "$d" in /*) d="${d%/}"; p="$d/$1"; if [ -f "$p" ] && [ -x "$p" ]; then printf \'%s\\n\' "$p"; found=1; fi ;; esac; done; [ "$found" -eq 1 ]';

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function normalizeProviderCommand(
  raw: unknown,
): { ok: true; value: RemoteProviderCommandOverride | undefined } | { ok: false } {
  if (raw === undefined) {
    return { ok: true, value: undefined };
  }
  if (typeof raw === "string") {
    return { ok: true, value: raw };
  }
  if (Array.isArray(raw)) {
    return raw.length > 0 && isStringArray(raw) ? { ok: true, value: [...raw] } : { ok: false };
  }
  if (!isPlainRecord(raw)) {
    return { ok: false };
  }
  if (raw.mode === "default") {
    return { ok: true, value: { mode: "default" } };
  }
  if (raw.mode === "append") {
    if (raw.args !== undefined && !isStringArray(raw.args)) {
      return { ok: false };
    }
    return {
      ok: true,
      value: raw.args ? { mode: "append", args: [...raw.args] } : { mode: "append" },
    };
  }
  if (raw.mode === "replace" && Array.isArray(raw.argv) && raw.argv.length > 0) {
    return isStringArray(raw.argv)
      ? { ok: true, value: { mode: "replace", argv: [...raw.argv] } }
      : { ok: false };
  }
  return { ok: false };
}

function parseEnvRecord(raw: unknown): Record<string, string> | undefined {
  if (!isPlainRecord(raw)) {
    return undefined;
  }
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(raw)) {
    if (typeof value === "string") {
      env[key] = value;
    }
  }
  return env;
}

export function normalizeRemoteProviderEntry(raw: unknown): RemoteProviderRuntimeSettings | null {
  if (!isPlainRecord(raw)) {
    return null;
  }
  const cmd = normalizeProviderCommand(raw.command);
  if (!cmd.ok) {
    return null;
  }
  if (raw.args !== undefined && !isStringArray(raw.args)) {
    return null;
  }
  if (raw.unsetEnv !== undefined && !isStringArray(raw.unsetEnv)) {
    return null;
  }
  const env = parseEnvRecord(raw.env);
  const extendsId =
    typeof raw.extends === "string" && raw.extends.trim().length > 0
      ? raw.extends.trim()
      : undefined;
  const enabled = typeof raw.enabled === "boolean" ? raw.enabled : undefined;

  return {
    ...(cmd.value !== undefined ? { command: cmd.value } : {}),
    ...(raw.args !== undefined ? { args: [...raw.args] } : {}),
    ...(env !== undefined ? { env } : {}),
    ...(raw.unsetEnv !== undefined ? { unsetEnv: [...raw.unsetEnv] } : {}),
    ...(extendsId !== undefined ? { extends: extendsId } : {}),
    ...(enabled !== undefined ? { enabled } : {}),
  };
}

export function normalizeRemoteProviderSettingsMap(
  raw: unknown,
): Record<string, RemoteProviderRuntimeSettings> {
  if (!isPlainRecord(raw)) {
    return {};
  }
  const out: Record<string, RemoteProviderRuntimeSettings> = {};
  for (const [providerId, entry] of Object.entries(raw)) {
    const normalized = normalizeRemoteProviderEntry(entry);
    if (normalized) {
      out[providerId] = normalized;
    }
  }
  return out;
}

function stripAnsi(text: string): string {
  return text.replace(ANSI_ESCAPE_RE, "");
}

function extractLines(buf: Buffer, maxOutputBytes: number): string[] {
  const capped = buf.length > maxOutputBytes ? buf.subarray(0, maxOutputBytes) : buf;
  const cleaned = stripAnsi(capped.toString("utf8"));
  const lines: string[] = [];
  for (const line of cleaned.split(/\r?\n/u)) {
    const trimmed = line.trim();
    if (trimmed.length > 0) {
      lines.push(trimmed);
    }
  }
  return lines;
}

function extractFirstLine(buf: Buffer, maxOutputBytes: number): string | undefined {
  return extractLines(buf, maxOutputBytes)[0];
}

function validateExecutableToken(
  raw: string,
): { ok: true; value: string } | { ok: false; reason: string } {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, reason: "Command executable must be non-empty" };
  }
  if (CONTROL_CHAR_RE.test(raw) || CONTROL_CHAR_RE.test(trimmed)) {
    return { ok: false, reason: "Command executable contains forbidden control characters" };
  }
  if (BRAND_TOKEN_RE.test(raw) || BRAND_TOKEN_RE.test(trimmed)) {
    return { ok: false, reason: "Command executable contains forbidden token" };
  }
  const hasSlash = trimmed.includes("/") || trimmed === "~";
  if (!hasSlash) {
    if (trimmed === "." || trimmed === ".." || trimmed.startsWith("-")) {
      return { ok: false, reason: "Bare command name is invalid" };
    }
    if (WHITESPACE_OR_SHELL_META_RE.test(trimmed)) {
      return { ok: false, reason: "Bare command name contains invalid characters" };
    }
  }
  return { ok: true, value: trimmed };
}

function extractCommandOverride(
  defaultBinary: string,
  command: RemoteProviderCommandOverride | undefined,
): { ok: true; executable: string; args: string[] } | { ok: false; reason: string } {
  if (command === undefined) {
    return { ok: true, executable: defaultBinary, args: [] };
  }
  if (typeof command === "string") {
    return { ok: true, executable: command, args: [] };
  }
  if (Array.isArray(command)) {
    if (command.length === 0 || !isStringArray(command)) {
      return { ok: false, reason: "Command override array must be a non-empty string array" };
    }
    return { ok: true, executable: command[0]!, args: command.slice(1) };
  }
  if (!isPlainRecord(command)) {
    return { ok: false, reason: "Command override object is invalid" };
  }
  if (command.mode === "default") {
    return { ok: true, executable: defaultBinary, args: [] };
  }
  if (command.mode === "append") {
    if (command.args !== undefined && !isStringArray(command.args)) {
      return { ok: false, reason: "Append command args must be strings" };
    }
    return {
      ok: true,
      executable: defaultBinary,
      args: command.args ? [...command.args] : [],
    };
  }
  if (command.mode === "replace") {
    if (!Array.isArray(command.argv) || command.argv.length === 0 || !isStringArray(command.argv)) {
      return { ok: false, reason: "Replace command argv must be a non-empty string array" };
    }
    return { ok: true, executable: command.argv[0]!, args: command.argv.slice(1) };
  }
  return { ok: false, reason: "Unsupported command override mode" };
}

function resolveRemoteCliLaunch(
  defaultBinary: string,
  runtimeSettings?: RemoteProviderRuntimeSettings,
): { ok: true; launch: ResolvedLaunch } | { ok: false; reason: string } {
  const override = extractCommandOverride(defaultBinary, runtimeSettings?.command);
  if (!override.ok) {
    return override;
  }
  const checked = validateExecutableToken(override.executable);
  if (!checked.ok) {
    return checked;
  }
  if (runtimeSettings?.args !== undefined && !isStringArray(runtimeSettings.args)) {
    return { ok: false, reason: "Provider args must be strings" };
  }
  const prefixArgs = [...override.args, ...(runtimeSettings?.args ?? [])];
  for (const arg of prefixArgs) {
    if (CONTROL_CHAR_RE.test(arg)) {
      return { ok: false, reason: "Command argument contains forbidden control characters" };
    }
    if (BRAND_TOKEN_RE.test(arg)) {
      return { ok: false, reason: "Command argument contains forbidden token" };
    }
  }
  return { ok: true, launch: { executable: checked.value, prefixArgs } };
}

function buildProbeEnv(
  helloInfo: RtmuxHelloResponse | null,
  runtimeSettings?: RemoteProviderRuntimeSettings,
): { env: Record<string, string>; envRemove: string[] } {
  const env = scrubOutboundEnv(runtimeSettings?.env ?? {});
  const envRemove = (runtimeSettings?.unsetEnv ?? []).filter(
    (key) =>
      typeof key === "string" &&
      key.length > 0 &&
      !CONTROL_CHAR_RE.test(key) &&
      !BRAND_TOKEN_RE.test(key),
  );
  if (
    env.PATH === undefined &&
    helloInfo?.hydratedPath &&
    helloInfo.hydratedPath.trim().length > 0 &&
    !envRemove.includes("PATH")
  ) {
    env.PATH = helloInfo.hydratedPath;
  }
  return { env, envRemove };
}

async function resolveExecutableCandidates(
  runtime: RemoteCliExecRuntime,
  executable: string,
  helloInfo: RtmuxHelloResponse | null,
  env: Record<string, string>,
  envRemove: string[],
  timeoutMs: number,
  maxOutputBytes: number,
): Promise<{ ok: true; candidates: string[] } | { ok: false; reason: string }> {
  if (executable.includes("/") || executable === "~") {
    try {
      const normalized = normalizeRemotePosixPath(executable, helloInfo?.homeDir, {
        strictPosixAbsolute: true,
      });
      if (BRAND_TOKEN_RE.test(normalized)) {
        return { ok: false, reason: "Resolved command path contains forbidden token" };
      }
      return { ok: true, candidates: [normalized] };
    } catch (error) {
      return { ok: false, reason: error instanceof Error ? error.message : String(error) };
    }
  }

  const res = await runtime.exec({
    command: "/bin/sh",
    args: ["-c", LIST_PATH_CANDIDATES_SCRIPT, "/bin/sh", executable],
    env,
    ...(envRemove.length > 0 ? { envRemove } : {}),
    timeoutMs,
  });
  if (res.timedOut) {
    return { ok: false, reason: `PATH lookup timed out after ${timeoutMs}ms` };
  }
  if (res.error && res.exitCode === null) {
    return { ok: false, reason: res.error };
  }
  const seen = new Set<string>();
  const candidates: string[] = [];
  for (const line of extractLines(res.stdout, maxOutputBytes)) {
    if (BRAND_TOKEN_RE.test(line)) continue;
    try {
      const normalized = normalizeRemotePosixPath(line, null, { strictPosixAbsolute: true });
      if (!seen.has(normalized)) {
        seen.add(normalized);
        candidates.push(normalized);
      }
    } catch {
      // Ignore malformed candidate lines.
    }
  }
  if (candidates.length === 0) {
    const detail = extractFirstLine(res.stderr, maxOutputBytes);
    return { ok: false, reason: detail ?? `Command '${executable}' not found in login PATH` };
  }
  return { ok: true, candidates };
}

export async function inspectRemoteCli(
  runtime: RemoteCliExecRuntime,
  options: InspectRemoteCliOptions,
): Promise<RemoteCliInspectionResult> {
  if (options.runtimeSettings?.enabled === false) {
    return { status: "not_installed", reason: "Provider is disabled" };
  }

  const timeoutMs = options.timeoutMs ?? DEFAULT_REMOTE_CLI_PROBE_TIMEOUT_MS;
  const maxOutputBytes = options.maxOutputBytes ?? MAX_REMOTE_CLI_VERSION_OUTPUT_BYTES;
  const launchRes = resolveRemoteCliLaunch(options.defaultBinary, options.runtimeSettings);
  if (!launchRes.ok) {
    return { status: "not_installed", reason: launchRes.reason };
  }

  const helloInfo = runtime.getHelloInfo();
  const { env, envRemove } = buildProbeEnv(helloInfo, options.runtimeSettings);
  const candRes = await resolveExecutableCandidates(
    runtime,
    launchRes.launch.executable,
    helloInfo,
    env,
    envRemove,
    timeoutMs,
    maxOutputBytes,
  );
  if (!candRes.ok) {
    return { status: "not_installed", reason: candRes.reason };
  }

  let lastReason = `Command '${launchRes.launch.executable}' failed version probe`;
  for (const candidate of candRes.candidates) {
    const versionRes = await runtime.exec({
      command: candidate,
      args: [...launchRes.launch.prefixArgs, "--version"],
      env,
      ...(envRemove.length > 0 ? { envRemove } : {}),
      timeoutMs,
    });
    if (versionRes.timedOut) {
      lastReason = `Version probe timed out after ${timeoutMs}ms`;
      continue;
    }
    if (versionRes.exitCode === null && versionRes.error) {
      lastReason = versionRes.error;
      continue;
    }
    if (versionRes.exitCode !== 0) {
      lastReason =
        extractFirstLine(versionRes.stderr, maxOutputBytes) ??
        extractFirstLine(versionRes.stdout, maxOutputBytes) ??
        versionRes.error ??
        `Version probe exited with code ${String(versionRes.exitCode)}`;
      continue;
    }
    const version =
      extractFirstLine(versionRes.stdout, maxOutputBytes) ??
      extractFirstLine(versionRes.stderr, maxOutputBytes);
    return version
      ? { status: "installed", resolvedPath: candidate, version }
      : { status: "installed", resolvedPath: candidate };
  }
  return { status: "not_installed", reason: lastReason };
}

function resolveDefaultBinaryForProvider(
  providerId: string,
  providerSettings: Readonly<Record<string, RemoteProviderRuntimeSettings>>,
): string {
  const direct = DEFAULT_REMOTE_PROVIDER_BINARIES[providerId];
  if (direct) {
    return direct;
  }
  const visited = new Set<string>([providerId]);
  let current = providerId;
  while (true) {
    const ext = providerSettings[current]?.extends?.trim();
    if (!ext || visited.has(ext)) {
      break;
    }
    const mapped = DEFAULT_REMOTE_PROVIDER_BINARIES[ext];
    if (mapped) {
      return mapped;
    }
    visited.add(ext);
    current = ext;
  }
  return current;
}

export async function inspectRemoteProviders(
  runtime: RemoteCliExecRuntime,
  options: InspectRemoteProvidersOptions = {},
): Promise<Record<string, RemoteCliInspectionResult>> {
  const providerSettings = options.providerSettings ?? {};
  const rawIds = options.providerIds
    ? [...options.providerIds]
    : [...Object.keys(DEFAULT_REMOTE_PROVIDER_BINARIES), ...Object.keys(providerSettings)];
  const providerIds = Array.from(new Set(rawIds));

  const entries = await Promise.all(
    providerIds.map(async (providerId) => {
      const defaultBinary = resolveDefaultBinaryForProvider(providerId, providerSettings);
      const result = await inspectRemoteCli(runtime, {
        defaultBinary,
        ...(providerSettings[providerId] !== undefined
          ? { runtimeSettings: providerSettings[providerId] }
          : {}),
        ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
        ...(options.maxOutputBytes !== undefined ? { maxOutputBytes: options.maxOutputBytes } : {}),
      });
      return [providerId, result] as const;
    }),
  );

  return Object.fromEntries(entries);
}
