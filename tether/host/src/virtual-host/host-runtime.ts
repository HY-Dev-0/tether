import { createHash, randomBytes } from "node:crypto";
import { lstat, mkdir, realpath } from "node:fs/promises";
import path from "node:path";
import type { ClientChannel } from "ssh2";
import {
  formatSshBastionTarget,
  parseSshBastionTarget,
  type SshBastionTargetInput,
} from "../auth/target.js";
import type { TotpDispenser } from "../auth/totp.js";
import {
  SshMultiplexedClient,
  type SshExecOptions,
  type SshExecResult,
  type SshShellPtyOptions,
} from "../transport/connection.js";
import {
  DEFAULT_EXCLUDED_LOOPBACK_PORTS,
  DEFAULT_NEUTRAL_MCP_ALIAS,
  ensureRemoteRtmuxBinary,
  type McpToolIdentityRef,
  type NeutralMcpBridgeHandle,
  remapInboundMcpToolCall,
  RtmuxClient,
  type RtmuxExecRequest,
  type RtmuxExecResponse,
  type RtmuxFsDirEntry,
  type RtmuxHelloResponse,
  type RtmuxMigrateAbortResponse,
  type RtmuxMigrateFileDigest,
  type RtmuxMigrateProgressPayload,
  type RtmuxMigrationDirectionWire,
  scrubOutboundEnv,
  shellQuotePath,
} from "../transport/mux-client.js";
import {
  type AgentHookViewOptions,
  type AgentHookViewPlan,
  buildAgentHookViewPlan,
  buildHookViewCleanupScript,
  buildHookViewSetupScript,
  type ParsedTerminalHookEvent,
  parseTerminalHookEvent,
  rebaseAgentHookViewPlan,
} from "./agent-hook-view.js";
import { LocalVfsHost, type LocalVfsHostOptions } from "./local-vfs-host.js";
import {
  applyDirModesBottomUp,
  computeDirManifest,
  decodeRma1Zstd,
  encodeRma1Zstd,
  removeDirNoFollow,
  RMA1_MAX_ARCHIVE_BYTES,
  type Rma1UnpackBudgetState,
  swapDirAtomicLocal,
  unpackRma1EntriesToDir,
  verifyNoSymlinkEscape,
} from "./rma1-archive.js";

export interface SshVirtualHostRuntimeOptions {
  readonly hostId: string;
  readonly target: SshBastionTargetInput;
  readonly privateKey?: Buffer | string;
  readonly passphrase?: string;
  readonly useAgent?: boolean;
  readonly agentPath?: string;
  readonly password?: string;
  readonly passwordAppendOtp?: boolean;
  readonly totpDispenser?: TotpDispenser;
  readonly expectedHostKeyFingerprintSha256?: string;
  readonly onVerifyHostKey?: (fingerprintSha256: string, hostKeyBlob: Buffer) => boolean;
  readonly localBinaryPath?: string;
  readonly remoteBinPath?: string;
  readonly remoteMuxCommand?: string;
  readonly expectedVersion?: string;
  readonly hydrateLoginPath?: boolean;
  readonly enableTerminalAgentHooks?: boolean;
  readonly defaultMcpAlias?: string;
  readonly excludedLoopbackPorts?: readonly number[];
  readonly strictFuseLineage?: boolean;
  readonly onExecuteHookScript?: (
    script: string,
    phase: "setup" | "cleanup",
  ) => Promise<string | void>;
}

export interface SshVirtualHostMcpBridgeOptions {
  readonly localPort: number;
  readonly localPath?: string;
  readonly alias?: string;
  readonly authToken?: string;
  readonly upstreamBearerToken?: string;
  readonly excludedPorts?: readonly number[];
}

export interface PrepareAgentHookViewOptions extends AgentHookViewOptions {
  readonly autoCleanupOnClose?: boolean;
}

export type RemoteWorkspaceMode = "fuse_vfs" | "fuse_mounted" | "remote_disk_fallback";

export type FuseParentMode = "repo_only" | "virtual_parent" | "real_parent";
export type FuseDynamicSiblingPolicy = "local_sidecar" | "remote_overlay";

export interface StartFuseWorkspaceOptions {
  readonly mountPath: string;
  readonly repoName: string;
  readonly vfsOptions: LocalVfsHostOptions;
  readonly parentMode?: FuseParentMode;
  readonly siblings?: readonly string[];
  readonly dynamicSiblingPolicy?: FuseDynamicSiblingPolicy;
  readonly heartbeatSecs?: number;
  readonly heartbeatIntervalMs?: number;
  readonly rootPids?: readonly number[];
  readonly peerMuxPid?: number;
  readonly peerMuxStarttime?: number;
  readonly overlayRoot?: string;
  readonly casRoot?: string;
  readonly denyErrno?: "eacces" | "enoent";
  readonly remoteBinPath?: string;
  readonly probeTimeoutMs?: number;
  readonly strictFuseLineage?: boolean;
}

export interface StartFuseWorkspaceResult {
  readonly mounted: boolean;
  readonly workspaceMode: RemoteWorkspaceMode;
  readonly probe: RemoteFuseCapabilityProbeResult;
  readonly detail?: string;
}

export interface RemoteFuseCapabilityProbeResult {
  readonly supported: boolean;
  readonly workspaceMode: RemoteWorkspaceMode;
  readonly detail?: string;
  readonly platform?: string;
  readonly devFuse?: boolean;
  readonly fusermount3?: boolean;
  readonly fusermount3Version?: string | null;
}

export type LiveMigrationDirection =
  | "RemoteOverlayToLocalBase"
  | "LocalBaseToRemoteOverlay"
  | "ReleaseToExternalTarget";

export interface ExecuteDirectoryMigrationInput {
  readonly migrationId?: string;
  readonly relPath: string;
  readonly direction: LiveMigrationDirection;
  readonly localBaseRoot?: string;
  readonly externalTargetPath?: string;
  readonly keepSourceSnapshot?: boolean;
  readonly explicitZstdLevel?: number;
  readonly manifest?: readonly RtmuxMigrateFileDigest[];
  readonly manifestXxh3Hex?: string;
  readonly signal?: AbortSignal;
  readonly onProgress?: (progress: RtmuxMigrateProgressPayload) => void;
  readonly timeoutMs?: number;
}

export interface DirectoryMigrationExecutionSummary {
  readonly filesTransferred: number;
  readonly bytesTransferred: number;
  readonly zstdLevelUsed: number;
  readonly manifestXxh3Hex: string | null;
  readonly warmedChunkCount: number;
  readonly routeFlippedTo: string | null;
}

export interface ExecuteDirectoryMigrationResult {
  readonly migrationId: string;
  readonly status: "completed" | "rolled_back";
  readonly execution: DirectoryMigrationExecutionSummary;
  readonly error?: string;
  readonly abortReceipt?: RtmuxMigrateAbortResponse;
}

const DIRECTION_WIRE_MAP: Readonly<Record<LiveMigrationDirection, RtmuxMigrationDirectionWire>> = {
  RemoteOverlayToLocalBase: "remoteOverlayToLocalBase",
  LocalBaseToRemoteOverlay: "localBaseToRemoteOverlay",
  ReleaseToExternalTarget: "releaseToExternalTarget",
};

function normalizeExtractedHomeToken(raw: string): string {
  if (raw === "$HOME" || raw === "${HOME}") {
    return "~";
  }
  if (raw.startsWith("$HOME/")) {
    return `~/${raw.slice("$HOME/".length)}`;
  }
  if (raw.startsWith("${HOME}/")) {
    return `~/${raw.slice("${HOME}/".length)}`;
  }
  return raw;
}

function readSingleQuotedToken(input: string, start: number): { text: string; nextIndex: number } {
  let text = "";
  let i = start + 1;
  while (i < input.length && input[i] !== "'") {
    text += input[i]!;
    i += 1;
  }
  return { text, nextIndex: i < input.length ? i + 1 : i };
}

function readDoubleQuotedToken(input: string, start: number): { text: string; nextIndex: number } {
  let text = "";
  let i = start + 1;
  while (i < input.length && input[i] !== '"') {
    if (input[i] === "\\" && i + 1 < input.length) {
      const next = input[i + 1]!;
      if (next === '"' || next === "\\" || next === "$" || next === "`") {
        text += next;
        i += 2;
        continue;
      }
    }
    text += input[i]!;
    i += 1;
  }
  return { text, nextIndex: i < input.length ? i + 1 : i };
}

export function extractBinFromMuxCommand(command?: string): string | null {
  const trimmed = command?.trim();
  if (!trimmed) return null;
  let result = "";
  let i = 0;
  while (i < trimmed.length) {
    const ch = trimmed[i]!;
    if (/\s/u.test(ch)) {
      break;
    }
    if (ch === "'") {
      const part = readSingleQuotedToken(trimmed, i);
      result += part.text;
      i = part.nextIndex;
    } else if (ch === '"') {
      const part = readDoubleQuotedToken(trimmed, i);
      result += part.text;
      i = part.nextIndex;
    } else if (ch === "\\" && i + 1 < trimmed.length) {
      result += trimmed[i + 1]!;
      i += 2;
    } else {
      result += ch;
      i += 1;
    }
  }
  if (!result) return null;
  return normalizeExtractedHomeToken(result);
}

interface RawFuseProbeJson {
  readonly ok?: unknown;
  readonly platform?: unknown;
  readonly devFuse?: unknown;
  readonly fusermount3?: unknown;
  readonly fusermount3Version?: unknown;
}

function parseFuseProbeJson(stdout: string): RawFuseProbeJson | null {
  const trimmed = stdout.trim();
  if (!trimmed) return null;
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
      return parsed as RawFuseProbeJson;
    }
    return null;
  } catch {
    return null;
  }
}

function extractFuseProbeMeta(parsed: RawFuseProbeJson | null): {
  platform?: string;
  devFuse?: boolean;
  fusermount3?: boolean;
  fusermount3Version?: string | null;
} {
  if (!parsed) return {};
  const meta: {
    platform?: string;
    devFuse?: boolean;
    fusermount3?: boolean;
    fusermount3Version?: string | null;
  } = {};
  if (typeof parsed.platform === "string") meta.platform = parsed.platform;
  if (typeof parsed.devFuse === "boolean") meta.devFuse = parsed.devFuse;
  if (typeof parsed.fusermount3 === "boolean") meta.fusermount3 = parsed.fusermount3;
  if (typeof parsed.fusermount3Version === "string" || parsed.fusermount3Version === null) {
    meta.fusermount3Version = parsed.fusermount3Version;
  }
  return meta;
}

function parseFuseProbeOutcome(execRes: RtmuxExecResponse): RemoteFuseCapabilityProbeResult {
  const stdoutText = execRes.stdout.toString("utf8");
  const stderrText = execRes.stderr.toString("utf8").trim();
  const parsed = parseFuseProbeJson(stdoutText);
  const meta = extractFuseProbeMeta(parsed);
  const isReady =
    execRes.exitCode === 0 &&
    !execRes.timedOut &&
    !execRes.error &&
    parsed?.ok === true &&
    meta.devFuse === true &&
    meta.fusermount3 === true;
  if (isReady) {
    return {
      supported: true,
      workspaceMode: "fuse_vfs",
      ...meta,
    };
  }
  const detail =
    execRes.error ||
    stderrText ||
    stdoutText.trim() ||
    `fuse-probe exited with code ${String(execRes.exitCode)}`;
  return {
    supported: false,
    workspaceMode: "remote_disk_fallback",
    detail,
    ...meta,
  };
}

const DEFAULT_MIGRATION_TIMEOUT_MS = 30_000;
const PHASE2_DELTA_WAIT_CAP_MS = 5_000;

interface MigrationPhaseWaitOptions {
  readonly timeoutMs: number;
  readonly mux: RtmuxClient;
  readonly signal?: AbortSignal;
  readonly label: string;
}

interface MigrationPhaseGate {
  isSeen(): boolean;
  markArrived(): void;
  wait(options: MigrationPhaseWaitOptions): Promise<void>;
  cancel(): void;
}

function createMigrationPhaseGate(): MigrationPhaseGate {
  let seen = false;
  let activeArrive: (() => void) | null = null;
  let activeCancel: (() => void) | null = null;

  return {
    isSeen: () => seen,
    markArrived: () => {
      seen = true;
      const arrive = activeArrive;
      activeArrive = null;
      activeCancel = null;
      arrive?.();
    },
    wait: (options) => {
      if (seen) {
        return Promise.resolve();
      }
      if (options.signal?.aborted) {
        return Promise.reject(new Error(`Migration aborted while waiting for ${options.label}`));
      }
      if (options.mux.isClosed()) {
        return Promise.reject(
          new Error(`Migration channel closed while waiting for ${options.label}`),
        );
      }
      if (options.timeoutMs <= 0) {
        return Promise.reject(new Error(`Timed out waiting for ${options.label}`));
      }
      return new Promise<void>((resolve, reject) => {
        let settled = false;
        const onAbort = () => {
          finish(new Error(`Migration aborted while waiting for ${options.label}`));
        };
        const unsubscribeClose = options.mux.onClose((closeErr) => {
          finish(closeErr);
        });
        const timer = setTimeout(() => {
          finish(new Error(`Timed out waiting for ${options.label}`));
        }, options.timeoutMs);
        timer.unref?.();

        const cleanup = () => {
          clearTimeout(timer);
          unsubscribeClose();
          options.signal?.removeEventListener("abort", onAbort);
          if (activeArrive === onArrive) activeArrive = null;
          if (activeCancel === onCancel) activeCancel = null;
        };
        const finish = (err?: Error) => {
          if (settled) return;
          settled = true;
          cleanup();
          if (err) reject(err);
          else resolve();
        };
        const onArrive = () => finish();
        const onCancel = () => finish(new Error(`Cancelled waiting for ${options.label}`));

        activeArrive = onArrive;
        activeCancel = onCancel;
        options.signal?.addEventListener("abort", onAbort, { once: true });
      });
    },
    cancel: () => {
      const cancel = activeCancel;
      activeArrive = null;
      activeCancel = null;
      cancel?.();
    },
  };
}

async function createPullStagingDir(localBaseReal: string): Promise<string> {
  const stagingParent = path.dirname(localBaseReal);
  const preferred = path.join(
    stagingParent,
    `.mig-local-${process.pid}-${randomBytes(6).toString("hex")}`,
  );
  try {
    await mkdir(preferred, { recursive: true });
    return preferred;
  } catch {
    const fallback = path.join(
      localBaseReal,
      `.mig-local-${process.pid}-${randomBytes(6).toString("hex")}`,
    );
    await mkdir(fallback, { recursive: true });
    return fallback;
  }
}

interface PullProgressTracker {
  readonly phase1Gate: MigrationPhaseGate;
  readonly phase2Gate: MigrationPhaseGate;
  readonly drainUnpack: () => Promise<Error | null>;
  dispose(): Promise<void>;
}

function createPullProgressTracker(params: {
  mux: RtmuxClient;
  migrationId: string;
  stagingDir: string;
  budget: Rma1UnpackBudgetState;
  execution: MutableMigrationExecution;
  onProgress?: (progress: RtmuxMigrateProgressPayload) => void;
}): PullProgressTracker {
  const { mux, migrationId, stagingDir, budget, execution, onProgress } = params;
  const phase1Gate = createMigrationPhaseGate();
  const phase2Gate = createMigrationPhaseGate();
  let unpackError: Error | null = null;
  let unpackChain: Promise<void> = Promise.resolve();

  const unsubscribe = mux.onMigrateProgress((ev) => {
    if (ev.migrationId !== migrationId) return;
    execution.filesTransferred = ev.filesTransferred;
    execution.bytesTransferred = ev.bytesTransferred;
    execution.zstdLevelUsed = ev.zstdLevelUsed;
    try {
      onProgress?.(ev);
    } catch {
      // Isolate progress listener failures.
    }
    // Enqueue archive unpacking BEFORE resolving the phase gate so callers awaiting
    // unpackChain immediately after the gate see this frame's work.
    if (typeof ev.archiveBase64 === "string" && ev.archiveBase64.length > 0) {
      const b64 = ev.archiveBase64;
      unpackChain = unpackChain.then(async () => {
        if (unpackError) return undefined;
        try {
          const rawCompressed = Buffer.from(b64, "base64");
          const entries = decodeRma1Zstd(rawCompressed, RMA1_MAX_ARCHIVE_BYTES);
          await unpackRma1EntriesToDir(stagingDir, entries, budget);
        } catch (error) {
          unpackError = error instanceof Error ? error : new Error(String(error));
        }
        return undefined;
      });
    }
    if (ev.phase === 1) {
      phase1Gate.markArrived();
    } else if (ev.phase >= 2) {
      phase2Gate.markArrived();
    }
  });

  return {
    phase1Gate,
    phase2Gate,
    drainUnpack: async () => {
      await unpackChain;
      return unpackError;
    },
    dispose: async () => {
      phase1Gate.cancel();
      phase2Gate.cancel();
      unsubscribe();
      await unpackChain.catch(() => {});
    },
  };
}

async function awaitPullPhase1Manifest(params: {
  mux: RtmuxClient;
  stagingDir: string;
  localBaseReal: string;
  localDestDir: string;
  tracker: PullProgressTracker;
  remainingTimeoutMs: () => number;
  signal?: AbortSignal;
}): Promise<
  | { readonly ok: true; readonly manifest: Awaited<ReturnType<typeof computeDirManifest>> }
  | { readonly ok: false; readonly reason: string }
> {
  const { mux, stagingDir, localBaseReal, localDestDir, tracker, remainingTimeoutMs, signal } =
    params;
  if (signal?.aborted) {
    return { ok: false, reason: "Migration aborted by caller" };
  }
  // HighControl 0x40 can overtake NormalBulk 0x41 (phase: 1) on the wire.
  await tracker.phase1Gate.wait({
    timeoutMs: remainingTimeoutMs(),
    mux,
    ...(signal !== undefined ? { signal } : {}),
    label: "migration phase 1 archive",
  });
  if (signal?.aborted) {
    return { ok: false, reason: "Migration aborted by caller" };
  }
  const phase1UnpackErr = await tracker.drainUnpack();
  if (phase1UnpackErr) {
    return { ok: false, reason: phase1UnpackErr.message };
  }
  const manifest = await computeDirManifest(stagingDir, {
    maxBytes: RMA1_MAX_ARCHIVE_BYTES,
  });
  await assertPullDestinationSafe(localBaseReal, localDestDir);
  return { ok: true, manifest };
}

interface ResolveFinalPullManifestParams {
  readonly stagingDir: string;
  readonly expectedDigest: string | undefined;
  readonly phase2Gate: MigrationPhaseGate;
  readonly remainingTimeoutMs: () => number;
  readonly mux: RtmuxClient;
  readonly signal?: AbortSignal;
  readonly drainUnpack: () => Promise<Error | null>;
}

async function resolveFinalPullManifest(
  params: ResolveFinalPullManifestParams,
): Promise<
  | { readonly ok: true; readonly manifestXxh3Hex: string }
  | { readonly ok: false; readonly error: string }
> {
  const { stagingDir, expectedDigest, phase2Gate, remainingTimeoutMs, mux, signal, drainUnpack } =
    params;
  let finalManifest = await computeDirManifest(stagingDir, {
    maxBytes: RMA1_MAX_ARCHIVE_BYTES,
  });
  if (!expectedDigest) {
    return {
      ok: false,
      error: `Local staging digest mismatch: expected ${String(expectedDigest)}, got ${finalManifest.manifestXxh3Hex}`,
    };
  }
  if (finalManifest.manifestXxh3Hex === expectedDigest) {
    return { ok: true, manifestXxh3Hex: expectedDigest };
  }
  const phase2WaitMs = Math.min(PHASE2_DELTA_WAIT_CAP_MS, remainingTimeoutMs());
  if (!phase2Gate.isSeen() && phase2WaitMs > 0) {
    try {
      await phase2Gate.wait({
        timeoutMs: phase2WaitMs,
        mux,
        ...(signal !== undefined ? { signal } : {}),
        label: "migration phase 2 delta",
      });
    } catch (waitErr) {
      if (signal?.aborted || mux.isClosed()) {
        return {
          ok: false,
          error: waitErr instanceof Error ? waitErr.message : String(waitErr),
        };
      }
    }
    const unpackErr = await drainUnpack();
    if (unpackErr) {
      return { ok: false, error: unpackErr.message };
    }
    finalManifest = await computeDirManifest(stagingDir, {
      maxBytes: RMA1_MAX_ARCHIVE_BYTES,
    });
  }
  if (finalManifest.manifestXxh3Hex !== expectedDigest) {
    return {
      ok: false,
      error: `Local staging digest mismatch: expected ${expectedDigest}, got ${finalManifest.manifestXxh3Hex}`,
    };
  }
  return { ok: true, manifestXxh3Hex: expectedDigest };
}

interface MutableMigrationExecution {
  filesTransferred: number;
  bytesTransferred: number;
  zstdLevelUsed: number;
  manifestXxh3Hex: string | null;
  warmedChunkCount: number;
  routeFlippedTo: string | null;
}

function buildMigrationStartRequest(
  migrationId: string,
  relPath: string,
  input: ExecuteDirectoryMigrationInput,
) {
  return {
    migrationId,
    relPath,
    direction: DIRECTION_WIRE_MAP[input.direction],
    ...(input.externalTargetPath !== undefined
      ? { externalTargetPath: input.externalTargetPath }
      : {}),
    keepSourceSnapshot: input.keepSourceSnapshot ?? false,
    ...(input.explicitZstdLevel !== undefined ? { zstdLevel: input.explicitZstdLevel } : {}),
  };
}

function isGitSegmentName(seg: string): boolean {
  return seg.replace(/[. ]+$/u, "").toLowerCase() === ".git";
}

function validateMigrationRelPathForRuntime(raw: string): string {
  if (
    !raw ||
    CONTROL_CHAR_RE.test(raw) ||
    raw.startsWith("/") ||
    raw.includes("\\") ||
    raw.includes(":")
  ) {
    throw codedError("invalid_path", `Invalid migration relPath: ${raw}`);
  }
  const clean = raw.replace(/\/+$/u, "");
  if (!clean) {
    throw codedError("invalid_path", "Migration relPath must not be empty");
  }
  const segments = clean.split("/");
  for (const seg of segments) {
    if (!seg || seg === "." || seg === "..") {
      throw codedError("invalid_path", `Invalid migration relPath segment: ${raw}`);
    }
    if (isGitSegmentName(seg)) {
      throw codedError("invalid_path", "Refusing to migrate protected .git metadata");
    }
  }
  return segments.join("/");
}

async function resolveSafeLocalBaseRoot(rawBase: string | undefined): Promise<string> {
  const trimmed = rawBase?.trim();
  if (!trimmed || CONTROL_CHAR_RE.test(rawBase ?? "")) {
    throw codedError(
      "invalid_params",
      "localBaseRoot is required and must be free of control characters",
    );
  }
  const resolved = path.resolve(trimmed);
  const st = await lstat(resolved).catch(() => null);
  if (!st || st.isSymbolicLink() || !st.isDirectory()) {
    throw codedError(
      "invalid_path",
      "localBaseRoot must be an existing regular directory (not a symlink)",
    );
  }
  return realpath(resolved);
}

async function assertPullDestinationSafe(
  localBaseReal: string,
  localDestDir: string,
): Promise<void> {
  await verifyNoSymlinkEscape(localBaseReal, localDestDir);
  let st: Awaited<ReturnType<typeof lstat>> | null = null;
  try {
    st = await lstat(localDestDir);
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code !== "ENOENT") {
      throw error;
    }
  }
  if (st?.isSymbolicLink()) {
    throw codedError("invalid_path", "Symlink or reparse point rejected at migration destination");
  }
}

function normalizeHeartbeatSecs(raw?: number): number {
  const value = raw ?? 30;
  if (!Number.isFinite(value)) {
    throw codedError("invalid_params", "heartbeatSecs must be a finite number");
  }
  return Math.max(1, Math.trunc(value));
}

function computeFuseHeartbeatSchedule(
  heartbeatSecs: number,
  overrideIntervalMs?: number,
): { readonly intervalMs: number; readonly pingTimeoutMs: number } {
  if (
    overrideIntervalMs !== undefined &&
    (!Number.isFinite(overrideIntervalMs) || overrideIntervalMs <= 0)
  ) {
    throw codedError("invalid_params", "heartbeatIntervalMs must be a positive finite number");
  }
  const budgetMs = heartbeatSecs * 1000;
  const defaultIntervalMs = Math.max(50, Math.floor(budgetMs / 4));
  const intervalMs = overrideIntervalMs ?? defaultIntervalMs;
  const pingTimeoutMs = Math.max(100, Math.min(intervalMs * 2, Math.floor((budgetMs * 2) / 3)));
  return { intervalMs, pingTimeoutMs };
}

const MAX_U32 = 0xffff_ffff;

function isValidPidU32(pid: number): boolean {
  return Number.isInteger(pid) && pid >= 1 && pid <= MAX_U32;
}

function isValidStarttime(value: number): boolean {
  return Number.isSafeInteger(value) && value >= 0;
}

function appendFuseLineageArgs(
  args: string[],
  options: StartFuseWorkspaceOptions,
  helloInfo: RtmuxHelloResponse | null,
): void {
  const rootPids = options.rootPids ?? [];
  if (rootPids.length > 0) {
    for (const pid of rootPids) {
      args.push("--root-pid", shellQuotePath(String(pid)));
    }
    return;
  }
  if (options.peerMuxPid !== undefined) {
    args.push("--peer-mux-pid", shellQuotePath(String(options.peerMuxPid)));
    if (options.peerMuxStarttime !== undefined) {
      args.push("--peer-mux-starttime", shellQuotePath(String(options.peerMuxStarttime)));
    }
    return;
  }
  if (helloInfo?.pid !== undefined && isValidPidU32(helloInfo.pid)) {
    args.push("--peer-mux-pid", shellQuotePath(String(helloInfo.pid)));
    if (options.peerMuxStarttime !== undefined) {
      args.push("--peer-mux-starttime", shellQuotePath(String(options.peerMuxStarttime)));
    } else if (helloInfo.pidStarttime !== undefined && isValidStarttime(helloInfo.pidStarttime)) {
      args.push("--peer-mux-starttime", shellQuotePath(String(helloInfo.pidStarttime)));
    }
  }
}

function resolveStrictFuseLineage(
  options: StartFuseWorkspaceOptions,
  runtimeOptions: SshVirtualHostRuntimeOptions,
  helloInfo: RtmuxHelloResponse | null,
): { readonly strictLineage: boolean; readonly effectiveFuseOptions: StartFuseWorkspaceOptions } {
  const strictLineage =
    options.strictFuseLineage ??
    runtimeOptions.strictFuseLineage ??
    parseSshBastionTarget(runtimeOptions.target).username.includes("@");
  const useMuxPidAsRoot =
    strictLineage &&
    options.rootPids === undefined &&
    helloInfo?.pid !== undefined &&
    isValidPidU32(helloInfo.pid);
  return {
    strictLineage,
    effectiveFuseOptions: useMuxPidAsRoot ? { ...options, rootPids: [helloInfo.pid] } : options,
  };
}

function buildFuseExecArgs(
  options: StartFuseWorkspaceOptions,
  heartbeatSecs: number,
  helloInfo: RtmuxHelloResponse | null,
): string[] {
  const args = [
    "fuse",
    "--mount",
    shellQuotePath(options.mountPath),
    "--repo-name",
    shellQuotePath(options.repoName),
    "--heartbeat-secs",
    shellQuotePath(String(heartbeatSecs)),
  ];
  if (options.parentMode !== undefined) {
    args.push("--parent-mode", shellQuotePath(options.parentMode));
  }
  for (const sibling of options.siblings ?? []) {
    args.push("--sibling", shellQuotePath(sibling));
  }
  if (options.dynamicSiblingPolicy !== undefined) {
    args.push("--dynamic-sibling-policy", shellQuotePath(options.dynamicSiblingPolicy));
  }
  appendFuseLineageArgs(args, options, helloInfo);
  if (options.overlayRoot) args.push("--overlay-root", shellQuotePath(options.overlayRoot));
  if (options.casRoot) args.push("--cas-root", shellQuotePath(options.casRoot));
  if (options.denyErrno !== undefined) {
    if (options.denyErrno !== "eacces" && options.denyErrno !== "enoent") {
      throw codedError("invalid_params", 'Invalid denyErrno: expected "eacces" or "enoent"');
    }
    args.push("--deny-errno", shellQuotePath(options.denyErrno));
  }
  return args;
}

function assertFuseLineageTokens(options: StartFuseWorkspaceOptions): void {
  for (const pid of options.rootPids ?? []) {
    if (!isValidPidU32(pid)) {
      throw codedError("invalid_params", "Invalid rootPids entry: expected u32 integer 1..=2^32-1");
    }
  }
  if (options.peerMuxPid !== undefined && !isValidPidU32(options.peerMuxPid)) {
    throw codedError("invalid_params", "Invalid peerMuxPid: expected u32 integer 1..=2^32-1");
  }
  if (options.peerMuxStarttime !== undefined && !isValidStarttime(options.peerMuxStarttime)) {
    throw codedError(
      "invalid_params",
      "Invalid peerMuxStarttime: expected safe non-negative integer",
    );
  }
}

function assertFuseLaunchTokens(options: StartFuseWorkspaceOptions): void {
  assertCleanRemoteToken(options.mountPath, "mountPath");
  assertCleanRemoteToken(options.repoName, "repoName");
  assertFuseLineageTokens(options);
  if (
    options.parentMode !== undefined &&
    options.parentMode !== "repo_only" &&
    options.parentMode !== "virtual_parent" &&
    options.parentMode !== "real_parent"
  ) {
    throw codedError(
      "invalid_params",
      'Invalid parentMode: expected "repo_only", "virtual_parent", or "real_parent"',
    );
  }
  if (
    options.dynamicSiblingPolicy !== undefined &&
    options.dynamicSiblingPolicy !== "local_sidecar" &&
    options.dynamicSiblingPolicy !== "remote_overlay"
  ) {
    throw codedError(
      "invalid_params",
      'Invalid dynamicSiblingPolicy: expected "local_sidecar" or "remote_overlay"',
    );
  }
  for (const sibling of options.siblings ?? []) {
    assertCleanRemoteToken(sibling, "sibling");
    if (sibling === "." || sibling === ".." || sibling.includes("/") || sibling.includes("\\")) {
      throw codedError("invalid_params", "Invalid sibling segment");
    }
  }
  if (options.overlayRoot !== undefined) {
    assertCleanRemoteToken(options.overlayRoot, "overlayRoot");
  }
  if (options.casRoot !== undefined) {
    assertCleanRemoteToken(options.casRoot, "casRoot");
  }
}

function assertCleanRemoteToken(value: string, label: string): void {
  if (!value || CONTROL_CHAR_RE.test(value) || BRAND_TOKEN_RE.test(value)) {
    throw codedError("invalid_params", `Invalid ${label}`);
  }
}

interface ActiveFuseWorkspaceState {
  readonly fuseMux: RtmuxClient;
  readonly vfsHost: LocalVfsHost;
  readonly heartbeatTimer: ReturnType<typeof setInterval>;
  readonly unsubscribeClose: () => void;
  readonly strictLineage: boolean;
}

const STRICT_LINEAGE_DEFAULT_MAX_OUTPUT_BYTES = 1024 * 1024;
const STRICT_LINEAGE_MAX_HEADER_BYTES = 1024;

function appendBoundedExecChunk(
  chunks: Buffer[],
  currentBytes: number,
  chunk: Buffer,
  maxBytes: number,
): { readonly bytes: number; readonly truncated: boolean } {
  const remaining = maxBytes - currentBytes;
  if (remaining <= 0) {
    return { bytes: currentBytes, truncated: chunk.byteLength > 0 };
  }
  if (chunk.byteLength <= remaining) {
    chunks.push(chunk);
    return { bytes: currentBytes + chunk.byteLength, truncated: false };
  }
  chunks.push(chunk.subarray(0, remaining));
  return { bytes: maxBytes, truncated: true };
}

function parseStrictLineagePidLine(headerBuf: Buffer, markerPrefix: string): number | null {
  const line = headerBuf.toString("utf8").replace(/\r$/u, "");
  if (!line.startsWith(markerPrefix)) {
    return null;
  }
  const rawPid = line.slice(markerPrefix.length);
  if (!/^\d+$/u.test(rawPid)) {
    return null;
  }
  const pid = Number.parseInt(rawPid, 10);
  return isValidPidU32(pid) ? pid : null;
}

function safeTeardownChannel(channel: ClientChannel): void {
  try {
    channel.close();
    channel.destroy();
  } catch {
    // Ignore already-closed channel during teardown.
  }
}

async function configureRemoteFuseSyncPolicy(
  activeFuseMux: RtmuxClient,
  vfsOptions: LocalVfsHostOptions,
): Promise<void> {
  if (
    vfsOptions.enabledPresetIds === undefined &&
    vfsOptions.syncPolicy === undefined &&
    vfsOptions.patches === undefined &&
    vfsOptions.caseInsensitive === undefined
  ) {
    return;
  }
  const policyRes = await activeFuseMux.fsRequest({
    op: "configureSyncPolicy",
    ...(vfsOptions.enabledPresetIds !== undefined
      ? { enabledPresetIds: vfsOptions.enabledPresetIds }
      : {}),
    ...(vfsOptions.syncPolicy !== undefined ? { patch: vfsOptions.syncPolicy } : {}),
    ...(vfsOptions.patches !== undefined ? { patches: vfsOptions.patches } : {}),
    ...(vfsOptions.caseInsensitive !== undefined
      ? { caseInsensitive: vfsOptions.caseInsensitive }
      : {}),
  });
  if (!policyRes.ok) {
    throw new Error(policyRes.error ?? "Failed to configure remote FUSE sync policy");
  }
}

interface StrictLineageExecHandlersParams {
  readonly channel: ClientChannel;
  readonly fuseMux: RtmuxClient;
  readonly markerPrefix: string;
  readonly maxBytes: number;
  readonly isSettled: () => boolean;
  readonly fail: (error: Error) => void;
  readonly succeed: (result: SshExecResult) => void;
}

function attachStrictLineageChannelHandlers(params: StrictLineageExecHandlersParams): () => void {
  const { channel, fuseMux, markerPrefix, maxBytes, isSettled, fail, succeed } = params;
  const stdoutChunks: Buffer[] = [];
  const stderrChunks: Buffer[] = [];
  let stdoutBytes = 0;
  let stderrBytes = 0;
  let truncated = false;
  let exitCode: number | null = null;
  let signal: string | null = null;
  let headerParsed = false;
  let handshakeReleased = false;
  let headerBuf = Buffer.alloc(0);

  const pushStdout = (slice: Buffer) => {
    if (slice.byteLength === 0) return;
    const next = appendBoundedExecChunk(stdoutChunks, stdoutBytes, slice, maxBytes);
    stdoutBytes = next.bytes;
    if (next.truncated) truncated = true;
  };

  const unsubscribeFuseClose = fuseMux.onClose((err) => {
    if (!handshakeReleased) {
      fail(err);
    }
  });

  const releaseHandshake = async (pid: number): Promise<void> => {
    let allowRes: { readonly ok: boolean; readonly error?: string | null };
    try {
      allowRes = await fuseMux.fsRequest({ op: "allowPid", pid });
    } catch (err) {
      fail(err instanceof Error ? err : new Error(String(err)));
      return;
    }
    if (isSettled()) return;
    if (!allowRes.ok) {
      fail(new Error(allowRes.error ?? `allowPid rejected for pid ${String(pid)}`));
      return;
    }
    handshakeReleased = true;
    unsubscribeFuseClose();
    try {
      channel.stdin.write("\n");
      channel.end();
    } catch (err) {
      fail(err instanceof Error ? err : new Error(String(err)));
    }
  };

  const handleStdoutChunk = (chunk: Buffer) => {
    if (isSettled()) return;
    if (headerParsed) {
      pushStdout(chunk);
      return;
    }
    const nlIdx = chunk.indexOf(0x0a);
    if (nlIdx === -1) {
      if (headerBuf.byteLength + chunk.byteLength > STRICT_LINEAGE_MAX_HEADER_BYTES) {
        fail(new Error("Strict lineage PID handshake header exceeded size limit"));
        return;
      }
      headerBuf = Buffer.concat([headerBuf, chunk]);
      return;
    }
    const fullHeader = Buffer.concat([headerBuf, chunk.subarray(0, nlIdx)]);
    headerBuf = Buffer.alloc(0);
    if (fullHeader.byteLength > STRICT_LINEAGE_MAX_HEADER_BYTES) {
      fail(new Error("Strict lineage PID handshake header exceeded size limit"));
      return;
    }
    const pid = parseStrictLineagePidLine(fullHeader, markerPrefix);
    if (pid === null) {
      fail(new Error("Strict lineage PID handshake failed: invalid sentinel line"));
      return;
    }
    headerParsed = true;
    pushStdout(chunk.subarray(nlIdx + 1));
    void releaseHandshake(pid);
  };

  const onStderrData = (chunk: Buffer) => {
    if (isSettled()) return;
    const next = appendBoundedExecChunk(stderrChunks, stderrBytes, chunk, maxBytes);
    stderrBytes = next.bytes;
    if (next.truncated) truncated = true;
  };

  const onExit = (code: number | null, sig: string | null) => {
    exitCode = typeof code === "number" ? code : null;
    signal = typeof sig === "string" ? sig : null;
  };

  const onError = (err: Error) => {
    fail(err);
  };

  const onClose = () => {
    if (isSettled()) return;
    if (!handshakeReleased) {
      fail(new Error("SSH channel closed before strict lineage PID handshake completed"));
      return;
    }
    const finalStdout = Buffer.concat(stdoutChunks);
    succeed({
      stdout: finalStdout.toString("utf8"),
      stdoutBytes: finalStdout,
      stderr: Buffer.concat(stderrChunks).toString("utf8"),
      exitCode,
      signal,
      truncated,
    });
  };

  channel.on("data", handleStdoutChunk);
  channel.stderr.on("data", onStderrData);
  channel.on("exit", onExit);
  channel.once("error", onError);
  channel.once("close", onClose);

  return () => {
    unsubscribeFuseClose();
    channel.off("data", handleStdoutChunk);
    channel.stderr.off("data", onStderrData);
    channel.off("exit", onExit);
    channel.off("error", onError);
    channel.off("close", onClose);
  };
}

function execStrictLineageSshCommand(params: {
  readonly ssh: SshMultiplexedClient;
  readonly fuseMux: RtmuxClient;
  readonly command: string;
  readonly env?: Record<string, string>;
  readonly maxOutputBytes?: number;
  readonly timeoutMs?: number;
}): Promise<SshExecResult> {
  const nonce = randomBytes(6).toString("hex");
  const markerPrefix = `__RTMUX_ALLOW_${nonce}__:`;
  const wrapped = `printf '${markerPrefix}%s\\n' "$$"; IFS= read -r _; exec /bin/sh -c ${shellQuotePath(params.command)}`;
  const maxBytes = params.maxOutputBytes ?? STRICT_LINEAGE_DEFAULT_MAX_OUTPUT_BYTES;
  const openOptions = params.env ? { env: params.env } : {};

  return new Promise<SshExecResult>((resolve, reject) => {
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let activeChannel: ClientChannel | null = null;
    let detachHandlers: (() => void) | null = null;

    const cleanup = () => {
      if (timer) {
        clearTimeout(timer);
        timer = undefined;
      }
      detachHandlers?.();
      detachHandlers = null;
    };

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (activeChannel) safeTeardownChannel(activeChannel);
      reject(err);
    };

    const succeed = (result: SshExecResult) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(result);
    };

    if (params.timeoutMs && params.timeoutMs > 0) {
      timer = setTimeout(() => {
        fail(new Error(`SSH exec timed out after ${params.timeoutMs} ms`));
      }, params.timeoutMs);
    }

    params.ssh
      .openExecStream(wrapped, openOptions)
      .then((channel) => {
        if (settled) {
          safeTeardownChannel(channel);
          return undefined;
        }
        activeChannel = channel;
        detachHandlers = attachStrictLineageChannelHandlers({
          channel,
          fuseMux: params.fuseMux,
          markerPrefix,
          maxBytes,
          isSettled: () => settled,
          fail,
          succeed,
        });
        return undefined;
      })
      .catch((err: unknown) => {
        fail(err instanceof Error ? err : new Error(String(err)));
        return undefined;
      });
  });
}

export function deriveSshVirtualServerId(hostId: string, target: SshBastionTargetInput): string {
  const trimmedHostId = hostId.trim();
  if (!trimmedHostId) {
    throw new Error("SSH virtual host hostId must be non-empty");
  }
  const canonicalTarget = formatSshBastionTarget(parseSshBastionTarget(target));
  const digest = createHash("sha256")
    .update(`${trimmedHostId}\0${canonicalTarget}`, "utf8")
    .digest("hex")
    .slice(0, 16);
  return `ssh_${digest}`;
}

const CONTROL_CHAR_RE = /\p{Cc}/u;
const BRAND_TOKEN_RE = new RegExp(["pa", "seo"].join(""), "iu");

function codedError(code: string, message: string): Error & { code: string } {
  return Object.assign(new Error(message), { code });
}

export interface NormalizeRemotePathOptions {
  readonly strictPosixAbsolute?: boolean;
}

function isAllowedAbsolutePath(candidate: string, strictPosixAbsolute: boolean): boolean {
  if (strictPosixAbsolute) {
    return candidate.startsWith("/");
  }
  return /^(?:\/|[A-Za-z]:\/)/u.test(candidate);
}

export function normalizeRemotePosixPath(
  remotePath: string,
  remoteHomeDir?: string | null,
  options?: NormalizeRemotePathOptions,
): string {
  const strict = options?.strictPosixAbsolute === true;
  if (!remotePath || remotePath !== remotePath.trim() || CONTROL_CHAR_RE.test(remotePath)) {
    throw codedError(
      "invalid_path",
      "Remote path must be non-empty, trimmed, and free of control characters",
    );
  }
  let expanded = remotePath;
  if (expanded === "~" || expanded.startsWith("~/")) {
    const home = remoteHomeDir?.trim();
    if (!home || CONTROL_CHAR_RE.test(remoteHomeDir ?? "")) {
      throw codedError("invalid_path", "Cannot expand '~' without a valid remote home directory");
    }
    const cleanHome = home.replace(/\/+$/u, "") || "/";
    expanded = expanded === "~" ? cleanHome : `${cleanHome}/${expanded.slice(2)}`;
  }
  if (!isAllowedAbsolutePath(expanded, strict)) {
    throw codedError("invalid_path", `Remote path must be absolute: ${remotePath}`);
  }
  let normalized = path.posix.normalize(expanded);
  if (!isAllowedAbsolutePath(normalized, strict)) {
    throw codedError("invalid_path", `Remote path must be absolute: ${remotePath}`);
  }
  if (normalized !== "/" && (strict || !/^[A-Za-z]:\/$/u.test(normalized))) {
    normalized = normalized.replace(/\/+$/u, "") || "/";
  }
  return normalized;
}

export class SshVirtualHostRuntime {
  readonly serverId: string;
  readonly platform = "linux" as const;
  readonly path = path.posix;

  private readonly options: SshVirtualHostRuntimeOptions;
  private ssh: SshMultiplexedClient | null = null;
  private mux: RtmuxClient | null = null;
  private helloInfo: RtmuxHelloResponse | null = null;
  private unsubscribeSshClose: (() => void) | null = null;
  private unsubscribeMuxClose: (() => void) | null = null;
  private unsubscribeMuxHookEvent: (() => void) | null = null;
  private readonly activeBridges = new Set<NeutralMcpBridgeHandle>();
  private readonly activePtyChannels = new Set<ClientChannel>();
  private readonly attachedVfsHosts = new Set<LocalVfsHost>();
  private readonly hookViewsToCleanup = new Set<string>();
  private readonly inFlightHookOps = new Set<Promise<void>>();
  private readonly hookEventListeners = new Set<(event: ParsedTerminalHookEvent) => void>();
  private readonly disconnectListeners = new Set<() => void>();
  private resolvedRemoteBinPath: string | null = null;
  private workspaceMode: RemoteWorkspaceMode = "remote_disk_fallback";
  private fuseWorkspace: ActiveFuseWorkspaceState | null = null;
  private hooksEnabled: boolean;
  private connectAbortController: AbortController | null = null;
  private connectPromise: Promise<RtmuxHelloResponse> | null = null;
  private closePromise: Promise<void> | null = null;
  private lifecycleGen = 0;

  constructor(options: SshVirtualHostRuntimeOptions) {
    this.options = options;
    this.hooksEnabled = options.enableTerminalAgentHooks ?? true;
    this.serverId = deriveSshVirtualServerId(options.hostId, options.target);
  }

  isTerminalAgentHooksEnabled(): boolean {
    return this.hooksEnabled;
  }

  async setTerminalAgentHooksEnabled(enabled: boolean): Promise<void> {
    const wasEnabled = this.hooksEnabled;
    this.hooksEnabled = enabled;
    if (
      !enabled &&
      (wasEnabled || this.inFlightHookOps.size > 0 || this.hookViewsToCleanup.size > 0)
    ) {
      await this.drainHookOpsAndCleanup(() => !this.hooksEnabled);
    }
  }

  getHelloInfo(): RtmuxHelloResponse | null {
    return this.helloInfo;
  }

  isConnected(): boolean {
    return (
      this.closePromise === null &&
      this.mux !== null &&
      this.ssh !== null &&
      !this.mux.isClosed() &&
      !this.ssh.isClosed()
    );
  }

  onDisconnect(listener: () => void): () => void {
    this.disconnectListeners.add(listener);
    return () => {
      this.disconnectListeners.delete(listener);
    };
  }

  activeLoopbackConnCount(): number {
    return this.mux ? this.mux.activeLoopbackConnCount() : 0;
  }

  onHookEvent(listener: (event: ParsedTerminalHookEvent) => void): () => void {
    this.hookEventListeners.add(listener);
    return () => {
      this.hookEventListeners.delete(listener);
    };
  }

  dispatchRawHookEvent(rawJson: string, maxBytes?: number): ParsedTerminalHookEvent {
    const parsed = this.parseHookEvent(rawJson, maxBytes);
    if (!this.hooksEnabled) {
      return parsed;
    }
    for (const listener of Array.from(this.hookEventListeners)) {
      try {
        listener(parsed);
      } catch {
        // Isolate listener errors.
      }
    }
    return parsed;
  }

  private requireMux(): RtmuxClient {
    if (!this.mux || this.mux.isClosed()) {
      throw new Error("SSH virtual host runtime is not connected");
    }
    return this.mux;
  }

  private clearDisconnectListeners(): void {
    this.unsubscribeMuxHookEvent?.();
    this.unsubscribeMuxHookEvent = null;
    this.unsubscribeMuxClose?.();
    this.unsubscribeMuxClose = null;
    this.unsubscribeSshClose?.();
    this.unsubscribeSshClose = null;
  }

  private handlePassiveDisconnect(expectedGen: number): void {
    if (expectedGen !== this.lifecycleGen) {
      return;
    }
    this.lifecycleGen += 1;
    this.connectPromise = null;
    this.clearDisconnectListeners();
    const bridges = [...this.activeBridges];
    this.activeBridges.clear();
    for (const bridge of bridges) {
      bridge.close();
    }
    this.stopFuseWorkspace();
    this.closeAllVfsHosts();
    this.closeAllPtyChannels();
    const mux = this.mux;
    const ssh = this.ssh;
    this.mux = null;
    this.ssh = null;
    this.helloInfo = null;
    this.resolvedRemoteBinPath = null;
    this.workspaceMode = "remote_disk_fallback";
    if (mux && !mux.isClosed()) {
      mux.close();
    }
    if (ssh && !ssh.isClosed()) {
      void ssh.close().catch(() => {});
    }
    for (const listener of Array.from(this.disconnectListeners)) {
      try {
        listener();
      } catch {
        // Isolate disconnect listener errors.
      }
    }
  }

  async connect(): Promise<RtmuxHelloResponse> {
    while (this.closePromise) {
      await this.closePromise.catch(() => {});
    }
    if (this.isConnected() && this.helloInfo) {
      return this.helloInfo;
    }
    if (this.connectPromise) {
      return this.connectPromise;
    }
    const gen = this.lifecycleGen;
    const promise = this.performConnect(gen).finally(() => {
      if (this.connectPromise === promise) {
        this.connectPromise = null;
      }
    });
    this.connectPromise = promise;
    return promise;
  }

  private buildSshConnectOptions(
    target: ReturnType<typeof parseSshBastionTarget>,
    signal: AbortSignal,
  ) {
    const opts = this.options;
    return {
      target,
      signal,
      ...(opts.privateKey !== undefined ? { privateKey: opts.privateKey } : {}),
      ...(opts.passphrase !== undefined ? { passphrase: opts.passphrase } : {}),
      ...(opts.useAgent !== undefined ? { useAgent: opts.useAgent } : {}),
      ...(opts.agentPath !== undefined ? { agentPath: opts.agentPath } : {}),
      ...(opts.password !== undefined ? { password: opts.password } : {}),
      ...(opts.passwordAppendOtp !== undefined
        ? { passwordAppendOtp: opts.passwordAppendOtp }
        : {}),
      ...(opts.totpDispenser !== undefined ? { totpDispenser: opts.totpDispenser } : {}),
      ...(opts.expectedHostKeyFingerprintSha256 !== undefined
        ? { expectedHostKeyFingerprintSha256: opts.expectedHostKeyFingerprintSha256 }
        : {}),
      ...(opts.onVerifyHostKey !== undefined ? { onVerifyHostKey: opts.onVerifyHostKey } : {}),
    };
  }

  private assertLifecycleActive(gen: number): void {
    if (gen !== this.lifecycleGen) {
      throw new Error("SSH virtual host runtime was closed while connecting");
    }
  }

  private async performConnect(gen: number): Promise<RtmuxHelloResponse> {
    const parsedTarget = parseSshBastionTarget(this.options.target);
    const abortController = new AbortController();
    this.connectAbortController = abortController;
    let ssh: SshMultiplexedClient;
    try {
      ssh = await SshMultiplexedClient.connect(
        this.buildSshConnectOptions(parsedTarget, abortController.signal),
      );
    } finally {
      if (this.connectAbortController === abortController) {
        this.connectAbortController = null;
      }
    }

    if (gen !== this.lifecycleGen) {
      await ssh.close();
      throw new Error("SSH virtual host runtime was closed while connecting");
    }

    let mux: RtmuxClient | null = null;
    try {
      let remoteCommand = this.options.remoteMuxCommand;
      if (this.options.localBinaryPath) {
        const installedPath = await ensureRemoteRtmuxBinary(ssh, this.options.localBinaryPath, {
          ...(this.options.remoteBinPath !== undefined
            ? { remoteBinPath: this.options.remoteBinPath }
            : {}),
          ...(this.options.expectedVersion !== undefined
            ? { expectedVersion: this.options.expectedVersion }
            : {}),
        });
        this.resolvedRemoteBinPath = installedPath;
        remoteCommand = `${shellQuotePath(installedPath)} mux`;
      }
      this.assertLifecycleActive(gen);

      mux = await RtmuxClient.open(ssh, {
        ...(remoteCommand !== undefined ? { remoteCommand } : {}),
        ...(this.options.excludedLoopbackPorts !== undefined
          ? { excludedLoopbackPorts: this.options.excludedLoopbackPorts }
          : {}),
      });
      this.assertLifecycleActive(gen);

      const hello = await mux.hello({
        hydrateLoginPath: this.options.hydrateLoginPath ?? true,
      });
      this.assertLifecycleActive(gen);

      this.ssh = ssh;
      this.mux = mux;
      this.helloInfo = hello;
      this.unsubscribeMuxHookEvent = mux.onHookEvent((rawJson) => {
        if (!this.hooksEnabled) {
          return;
        }
        try {
          this.dispatchRawHookEvent(rawJson);
        } catch {
          // Drop malformed push events without breaking the hot mux channel.
        }
      });
      this.unsubscribeMuxClose = mux.onClose(() => this.handlePassiveDisconnect(gen));
      this.unsubscribeSshClose = ssh.onClose(() => this.handlePassiveDisconnect(gen));
      return hello;
    } catch (error) {
      if (mux) {
        mux.close();
      }
      await ssh.close();
      throw error;
    }
  }

  private closeAllVfsHosts(): void {
    const hosts = [...this.attachedVfsHosts];
    this.attachedVfsHosts.clear();
    for (const host of hosts) {
      host.close();
    }
  }

  getWorkspaceMode(): RemoteWorkspaceMode {
    return this.workspaceMode;
  }

  attachLocalVfsHost(options: LocalVfsHostOptions): LocalVfsHost {
    const mux = this.requireMux();
    this.closeAllVfsHosts();
    const host = new LocalVfsHost(options);
    host.attach(mux);
    this.attachedVfsHosts.add(host);
    return host;
  }

  async openCustomRtmuxChannel(remoteCommand: string): Promise<RtmuxClient> {
    if (this.closePromise !== null) {
      throw new Error("SSH virtual host runtime is closing");
    }
    if (!this.ssh || this.ssh.isClosed()) {
      throw new Error("SSH virtual host runtime is not connected");
    }
    const trimmed = remoteCommand.trim();
    assertCleanRemoteToken(trimmed, "remoteCommand");
    const gen = this.lifecycleGen;
    const client = await RtmuxClient.open(this.ssh, {
      remoteCommand: trimmed,
      ...(this.options.excludedLoopbackPorts !== undefined
        ? { excludedLoopbackPorts: this.options.excludedLoopbackPorts }
        : {}),
    });
    if (gen !== this.lifecycleGen || this.closePromise !== null || !this.isConnected()) {
      client.close();
      throw new Error("SSH virtual host runtime was closed while opening custom rtmux channel");
    }
    return client;
  }

  stopFuseWorkspace(): void {
    const active = this.fuseWorkspace;
    if (!active) {
      if (this.workspaceMode === "fuse_mounted") {
        this.workspaceMode = "remote_disk_fallback";
      }
      return;
    }
    this.fuseWorkspace = null;
    clearInterval(active.heartbeatTimer);
    active.unsubscribeClose();
    this.attachedVfsHosts.delete(active.vfsHost);
    active.vfsHost.close();
    if (!active.fuseMux.isClosed()) {
      active.fuseMux.close();
    }
    this.workspaceMode = "remote_disk_fallback";
  }

  private assertFuseStartActive(gen: number): void {
    if (gen !== this.lifecycleGen || this.closePromise !== null || !this.isConnected()) {
      throw new Error("SSH virtual host runtime was closed while starting FUSE workspace");
    }
  }

  async startFuseWorkspace(options: StartFuseWorkspaceOptions): Promise<StartFuseWorkspaceResult> {
    const gen = this.lifecycleGen;
    assertFuseLaunchTokens(options);
    const heartbeatSecs = normalizeHeartbeatSecs(options.heartbeatSecs);
    const { intervalMs, pingTimeoutMs } = computeFuseHeartbeatSchedule(
      heartbeatSecs,
      options.heartbeatIntervalMs,
    );
    const rawBin = this.resolveRemoteRtmuxBin(options.remoteBinPath);
    const { strictLineage, effectiveFuseOptions } = resolveStrictFuseLineage(
      options,
      this.options,
      this.helloInfo,
    );
    const fuseArgs = buildFuseExecArgs(effectiveFuseOptions, heartbeatSecs, this.helloInfo);

    const probe = await this.probeRemoteFuseCapability({
      ...(options.remoteBinPath !== undefined ? { remoteBinPath: options.remoteBinPath } : {}),
      ...(options.probeTimeoutMs !== undefined ? { timeoutMs: options.probeTimeoutMs } : {}),
    });
    this.assertFuseStartActive(gen);
    if (!probe.supported) {
      this.stopFuseWorkspace();
      this.workspaceMode = "remote_disk_fallback";
      return {
        mounted: false,
        workspaceMode: "remote_disk_fallback",
        probe,
        ...(probe.detail !== undefined ? { detail: probe.detail } : {}),
      };
    }

    const vfsHost = new LocalVfsHost(options.vfsOptions);
    const fuseCommand = [shellQuotePath(rawBin), ...fuseArgs].join(" ");
    let fuseMux: RtmuxClient | null = null;
    let detachVfs: (() => void) | null = null;
    let unsubscribeClose: (() => void) | null = null;
    let heartbeatTimer: ReturnType<typeof setInterval> | null = null;

    try {
      fuseMux = await this.openCustomRtmuxChannel(fuseCommand);
      this.assertFuseStartActive(gen);
      const activeFuseMux = fuseMux;
      detachVfs = vfsHost.attach(activeFuseMux);
      await configureRemoteFuseSyncPolicy(activeFuseMux, options.vfsOptions);
      this.assertFuseStartActive(gen);
      unsubscribeClose = activeFuseMux.onClose(() => {
        if (this.fuseWorkspace?.fuseMux === activeFuseMux) {
          this.stopFuseWorkspace();
        }
      });
      const timer = setInterval(() => {
        if (activeFuseMux.isClosed() || this.fuseWorkspace?.fuseMux !== activeFuseMux) {
          clearInterval(timer);
          return;
        }
        void activeFuseMux.ping("hb", pingTimeoutMs).catch(() => {
          if (this.fuseWorkspace?.fuseMux === activeFuseMux) {
            this.stopFuseWorkspace();
          }
        });
      }, intervalMs);
      timer.unref?.();
      heartbeatTimer = timer;

      this.stopFuseWorkspace();
      this.attachedVfsHosts.add(vfsHost);
      this.fuseWorkspace = {
        fuseMux: activeFuseMux,
        vfsHost,
        heartbeatTimer: timer,
        unsubscribeClose,
        strictLineage,
      };
      this.workspaceMode = "fuse_mounted";
      return {
        mounted: true,
        workspaceMode: "fuse_mounted",
        probe,
      };
    } catch (error) {
      if (heartbeatTimer) clearInterval(heartbeatTimer);
      unsubscribeClose?.();
      detachVfs?.();
      this.attachedVfsHosts.delete(vfsHost);
      vfsHost.close();
      if (fuseMux && !fuseMux.isClosed()) {
        fuseMux.close();
      }
      if (!this.fuseWorkspace) {
        this.workspaceMode = "remote_disk_fallback";
      }
      throw error;
    }
  }

  private resolveRemoteRtmuxBin(explicitBinPath?: string): string {
    const rawBin =
      explicitBinPath?.trim() ||
      this.resolvedRemoteBinPath ||
      this.options.remoteBinPath?.trim() ||
      extractBinFromMuxCommand(this.options.remoteMuxCommand) ||
      "~/.cache/rtmux/bin/rtmuxd";
    assertCleanRemoteToken(rawBin, "remoteBinPath");
    return rawBin;
  }

  private resolveFuseProbeCommand(explicitBinPath?: string): {
    command: string;
    args: string[];
  } {
    const rawBin = this.resolveRemoteRtmuxBin(explicitBinPath);
    if (rawBin === "~" || rawBin.startsWith("~/")) {
      const home = this.helloInfo?.homeDir?.trim();
      if (home?.startsWith("/")) {
        const cleanHome = home.replace(/\/+$/u, "") || "/";
        const expanded = rawBin === "~" ? cleanHome : `${cleanHome}/${rawBin.slice(2)}`;
        return { command: expanded, args: ["fuse-probe"] };
      }
      return { command: "sh", args: ["-c", `${shellQuotePath(rawBin)} fuse-probe`] };
    }
    return { command: rawBin, args: ["fuse-probe"] };
  }

  async probeRemoteFuseCapability(options?: {
    readonly remoteBinPath?: string;
    readonly timeoutMs?: number;
  }): Promise<RemoteFuseCapabilityProbeResult> {
    this.requireMux();
    const { command, args } = this.resolveFuseProbeCommand(options?.remoteBinPath);
    let execRes: RtmuxExecResponse;
    try {
      execRes = await this.exec({
        command,
        args,
        timeoutMs: options?.timeoutMs ?? 10_000,
      });
    } catch (error) {
      const fallback: RemoteFuseCapabilityProbeResult = {
        supported: false,
        workspaceMode: "remote_disk_fallback",
        detail: error instanceof Error ? error.message : String(error),
      };
      if (!this.fuseWorkspace) {
        this.workspaceMode = "remote_disk_fallback";
      }
      return fallback;
    }

    const outcome = parseFuseProbeOutcome(execRes);
    if (!this.fuseWorkspace) {
      this.workspaceMode = outcome.workspaceMode;
    }
    return outcome;
  }

  private async safeAbortMigration(
    mux: RtmuxClient,
    migrationId: string,
    reason: string,
    timeoutMs?: number,
  ): Promise<RtmuxMigrateAbortResponse | undefined> {
    if (mux.isClosed()) return undefined;
    try {
      return await mux.migrateAbort({ migrationId, reason }, timeoutMs);
    } catch {
      return undefined;
    }
  }

  private async runPushMigration(params: {
    mux: RtmuxClient;
    migrationId: string;
    relPath: string;
    localBaseReal: string;
    input: ExecuteDirectoryMigrationInput;
    execution: MutableMigrationExecution;
    onStaged: () => void;
    abortAndRollback: (reason: string) => Promise<ExecuteDirectoryMigrationResult>;
    rolledBackResult: (reason: string) => ExecuteDirectoryMigrationResult;
  }): Promise<ExecuteDirectoryMigrationResult> {
    const {
      mux,
      migrationId,
      relPath,
      localBaseReal,
      input,
      execution,
      onStaged,
      abortAndRollback,
      rolledBackResult,
    } = params;
    const localSrcDir = path.join(localBaseReal, ...relPath.split("/"));
    await verifyNoSymlinkEscape(localBaseReal, localSrcDir);
    const scanned = await computeDirManifest(localSrcDir, { maxBytes: RMA1_MAX_ARCHIVE_BYTES });
    const zstdLevel = input.explicitZstdLevel ?? 3;
    const archiveBuf = encodeRma1Zstd(scanned.entries, zstdLevel, RMA1_MAX_ARCHIVE_BYTES);

    const startRes = await mux.migrateStart(
      buildMigrationStartRequest(migrationId, relPath, input),
      input.timeoutMs,
    );
    if (!startRes.ok) {
      const reason = startRes.error ?? "Migration phase 1 failed";
      return startRes.phase > 0 ? abortAndRollback(reason) : rolledBackResult(reason);
    }
    onStaged();
    execution.zstdLevelUsed = startRes.zstdLevelUsed || zstdLevel;

    if (input.signal?.aborted) {
      return abortAndRollback("Migration aborted by caller");
    }

    const progressAck = await mux.migrateProgress(
      {
        migrationId,
        phase: 1,
        filesTransferred: scanned.manifest.length,
        bytesTransferred: archiveBuf.length,
        zstdLevelUsed: execution.zstdLevelUsed,
        archiveBase64: archiveBuf.toString("base64"),
        precompressedPassthrough: false,
      },
      input.timeoutMs,
    );
    if (!progressAck.ok) {
      return abortAndRollback(progressAck.error ?? "Migration phase 1 stream upload failed");
    }
    execution.filesTransferred = progressAck.filesApplied;
    execution.bytesTransferred = progressAck.bytesApplied;

    if (input.signal?.aborted) {
      return abortAndRollback("Migration aborted before commit");
    }

    const commitManifest = input.manifest ?? scanned.manifest;
    const commitDigest = input.manifestXxh3Hex ?? scanned.manifestXxh3Hex;
    const commitRes = await mux.migrateCommit(
      {
        migrationId,
        manifest: commitManifest,
        manifestXxh3Hex: commitDigest,
      },
      input.timeoutMs,
    );
    if (!commitRes.ok) {
      const reason = commitRes.error ?? "Migration commit failed";
      return commitRes.rolledBack ? rolledBackResult(reason) : abortAndRollback(reason);
    }

    execution.manifestXxh3Hex = commitRes.manifestXxh3Hex ?? commitDigest;
    execution.warmedChunkCount = commitRes.warmedChunkCount;
    execution.routeFlippedTo = commitRes.routeFlippedTo ?? null;
    if (!input.keepSourceSnapshot) {
      await verifyNoSymlinkEscape(localBaseReal, localSrcDir);
      await removeDirNoFollow(localSrcDir);
    }
    return {
      migrationId,
      status: "completed",
      execution: { ...execution },
    };
  }

  private async runPullMigration(params: {
    mux: RtmuxClient;
    migrationId: string;
    relPath: string;
    localBaseReal: string;
    input: ExecuteDirectoryMigrationInput;
    execution: MutableMigrationExecution;
    onStaged: () => void;
    abortAndRollback: (reason: string) => Promise<ExecuteDirectoryMigrationResult>;
    rolledBackResult: (reason: string) => ExecuteDirectoryMigrationResult;
  }): Promise<ExecuteDirectoryMigrationResult> {
    const {
      mux,
      migrationId,
      relPath,
      localBaseReal,
      input,
      execution,
      onStaged,
      abortAndRollback,
      rolledBackResult,
    } = params;
    const localDestDir = path.join(localBaseReal, ...relPath.split("/"));
    await assertPullDestinationSafe(localBaseReal, localDestDir);
    const stagingDir = await createPullStagingDir(localBaseReal);

    const budget: Rma1UnpackBudgetState = {
      maxBytes: RMA1_MAX_ARCHIVE_BYTES,
      usedBytes: 0,
      stagedDirs: new Map<string, number>(),
    };
    const deadlineMs = Date.now() + (input.timeoutMs ?? DEFAULT_MIGRATION_TIMEOUT_MS);
    const remainingTimeoutMs = () => Math.max(0, deadlineMs - Date.now());
    const signalOption = input.signal !== undefined ? { signal: input.signal } : {};
    const tracker = createPullProgressTracker({
      mux,
      migrationId,
      stagingDir,
      budget,
      execution,
      ...(input.onProgress !== undefined ? { onProgress: input.onProgress } : {}),
    });

    let swapped = false;
    try {
      const startRes = await mux.migrateStart(
        buildMigrationStartRequest(migrationId, relPath, input),
        input.timeoutMs,
      );
      if (!startRes.ok) {
        const reason = startRes.error ?? "Migration phase 1 failed";
        return startRes.phase > 0 ? await abortAndRollback(reason) : rolledBackResult(reason);
      }
      onStaged();
      execution.filesTransferred = Math.max(execution.filesTransferred, startRes.filesStaged);
      execution.bytesTransferred = Math.max(execution.bytesTransferred, startRes.bytesStaged);
      execution.zstdLevelUsed = startRes.zstdLevelUsed;

      const phase1Result = await awaitPullPhase1Manifest({
        mux,
        stagingDir,
        localBaseReal,
        localDestDir,
        tracker,
        remainingTimeoutMs,
        ...signalOption,
      });
      if (!phase1Result.ok) {
        return await abortAndRollback(phase1Result.reason);
      }
      const stagedManifest = phase1Result.manifest;

      const commitRes = await mux.migrateCommit(
        {
          migrationId,
          manifest: input.manifest ?? stagedManifest.manifest,
          manifestXxh3Hex: input.manifestXxh3Hex ?? stagedManifest.manifestXxh3Hex,
        },
        input.timeoutMs,
      );
      const postCommitUnpackErr = await tracker.drainUnpack();
      if (postCommitUnpackErr) {
        return rolledBackResult(postCommitUnpackErr.message);
      }
      if (!commitRes.ok) {
        const reason = commitRes.error ?? "Migration commit failed";
        return commitRes.rolledBack ? rolledBackResult(reason) : await abortAndRollback(reason);
      }
      // HighControl 0x42 can overtake an optional NormalBulk 0x41 (phase: 2) delta frame.
      const finalCheck = await resolveFinalPullManifest({
        stagingDir,
        expectedDigest: commitRes.manifestXxh3Hex,
        phase2Gate: tracker.phase2Gate,
        remainingTimeoutMs,
        mux,
        ...signalOption,
        drainUnpack: tracker.drainUnpack,
      });
      if (!finalCheck.ok) {
        return rolledBackResult(finalCheck.error);
      }
      await applyDirModesBottomUp(stagingDir, budget.stagedDirs);
      await assertPullDestinationSafe(localBaseReal, localDestDir);
      await swapDirAtomicLocal(stagingDir, localDestDir);
      swapped = true;
      execution.manifestXxh3Hex = finalCheck.manifestXxh3Hex;
      execution.warmedChunkCount = commitRes.warmedChunkCount;
      execution.routeFlippedTo = commitRes.routeFlippedTo ?? null;
      return {
        migrationId,
        status: "completed",
        execution: { ...execution },
      };
    } finally {
      await tracker.dispose();
      if (!swapped) {
        await removeDirNoFollow(stagingDir).catch(() => {});
      }
    }
  }

  private async runLegacyMockMigrationPhases(params: {
    mux: RtmuxClient;
    migrationId: string;
    relPath: string;
    input: ExecuteDirectoryMigrationInput;
    execution: MutableMigrationExecution;
    onStaged: () => void;
    abortAndRollback: (reason: string) => Promise<ExecuteDirectoryMigrationResult>;
    rolledBackResult: (reason: string) => ExecuteDirectoryMigrationResult;
  }): Promise<ExecuteDirectoryMigrationResult> {
    const {
      mux,
      migrationId,
      relPath,
      input,
      execution,
      onStaged,
      abortAndRollback,
      rolledBackResult,
    } = params;
    const unsubscribeProgress = mux.onMigrateProgress((ev) => {
      if (ev.migrationId !== migrationId) return;
      execution.filesTransferred = ev.filesTransferred;
      execution.bytesTransferred = ev.bytesTransferred;
      execution.zstdLevelUsed = ev.zstdLevelUsed;
      try {
        input.onProgress?.(ev);
      } catch {
        // Isolate progress listener failures.
      }
    });
    try {
      const startRes = await mux.migrateStart(
        buildMigrationStartRequest(migrationId, relPath, input),
        input.timeoutMs,
      );
      if (!startRes.ok) {
        const reason = startRes.error ?? "Migration phase 1 failed";
        return startRes.phase > 0 ? await abortAndRollback(reason) : rolledBackResult(reason);
      }
      onStaged();
      execution.filesTransferred = Math.max(execution.filesTransferred, startRes.filesStaged);
      execution.bytesTransferred = Math.max(execution.bytesTransferred, startRes.bytesStaged);
      execution.zstdLevelUsed = startRes.zstdLevelUsed;
      if (input.signal?.aborted) {
        return await abortAndRollback("Migration aborted by caller");
      }
      const progressAck = await mux.migrateProgress(
        {
          migrationId,
          phase: 2,
          filesTransferred: execution.filesTransferred,
          bytesTransferred: execution.bytesTransferred,
          zstdLevelUsed: execution.zstdLevelUsed,
        },
        input.timeoutMs,
      );
      if (!progressAck.ok) {
        return await abortAndRollback(progressAck.error ?? "Migration phase 2 failed");
      }
      if (input.signal?.aborted) {
        return await abortAndRollback("Migration aborted before commit");
      }
      const commitRes = await mux.migrateCommit(
        {
          migrationId,
          manifest: input.manifest ?? [],
          manifestXxh3Hex: input.manifestXxh3Hex ?? "0".repeat(32),
        },
        input.timeoutMs,
      );
      if (!commitRes.ok) {
        const reason = commitRes.error ?? "Migration commit failed";
        return commitRes.rolledBack ? rolledBackResult(reason) : await abortAndRollback(reason);
      }
      execution.manifestXxh3Hex = commitRes.manifestXxh3Hex ?? null;
      execution.warmedChunkCount = commitRes.warmedChunkCount;
      execution.routeFlippedTo = commitRes.routeFlippedTo ?? null;
      return { migrationId, status: "completed", execution: { ...execution } };
    } finally {
      unsubscribeProgress();
    }
  }

  async executeDirectoryMigration(
    input: ExecuteDirectoryMigrationInput,
  ): Promise<ExecuteDirectoryMigrationResult> {
    const activeFuseMux = this.fuseWorkspace?.fuseMux;
    const mux = activeFuseMux && !activeFuseMux.isClosed() ? activeFuseMux : this.requireMux();
    const relPath = validateMigrationRelPathForRuntime(input.relPath);
    if (input.direction === "ReleaseToExternalTarget" && !input.externalTargetPath?.trim()) {
      throw codedError("invalid_params", "ReleaseToExternalTarget requires externalTargetPath");
    }
    const migrationId = input.migrationId?.trim() || `mig_${randomBytes(6).toString("hex")}`;
    const execution: MutableMigrationExecution = {
      filesTransferred: 0,
      bytesTransferred: 0,
      zstdLevelUsed: input.explicitZstdLevel ?? 0,
      manifestXxh3Hex: null,
      warmedChunkCount: 0,
      routeFlippedTo: null,
    };
    const rolledBackResult = (
      error: string,
      abortReceipt?: RtmuxMigrateAbortResponse,
    ): ExecuteDirectoryMigrationResult => ({
      migrationId,
      status: "rolled_back",
      execution: { ...execution },
      error,
      ...(abortReceipt !== undefined ? { abortReceipt } : {}),
    });

    if (input.signal?.aborted) {
      return rolledBackResult("Migration aborted before start");
    }

    let staged = false;
    const abortAndRollback = async (reason: string) => {
      const receipt = await this.safeAbortMigration(mux, migrationId, reason, input.timeoutMs);
      return rolledBackResult(reason, receipt);
    };

    try {
      if (!input.localBaseRoot) {
        return await this.runLegacyMockMigrationPhases({
          mux,
          migrationId,
          relPath,
          input,
          execution,
          onStaged: () => {
            staged = true;
          },
          abortAndRollback,
          rolledBackResult,
        });
      }
      const localBaseReal = await resolveSafeLocalBaseRoot(input.localBaseRoot);
      if (input.direction === "RemoteOverlayToLocalBase") {
        return await this.runPullMigration({
          mux,
          migrationId,
          relPath,
          localBaseReal,
          input,
          execution,
          onStaged: () => {
            staged = true;
          },
          abortAndRollback,
          rolledBackResult,
        });
      }
      return await this.runPushMigration({
        mux,
        migrationId,
        relPath,
        localBaseReal,
        input,
        execution,
        onStaged: () => {
          staged = true;
        },
        abortAndRollback,
        rolledBackResult,
      });
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      const abortReceipt = staged
        ? await this.safeAbortMigration(mux, migrationId, msg, input.timeoutMs)
        : undefined;
      return rolledBackResult(msg, abortReceipt);
    }
  }

  private closeAllPtyChannels(): void {
    const channels = [...this.activePtyChannels];
    this.activePtyChannels.clear();
    for (const ch of channels) {
      try {
        ch.close();
        ch.destroy();
      } catch {
        // Ignore already-closed PTY channel.
      }
    }
  }

  private assertSafeRemoveTarget(normalizedPath: string): void {
    const cleanTarget = normalizedPath === "/" ? "/" : normalizedPath.replace(/\/+$/u, "") || "/";
    if (
      cleanTarget === "/" ||
      cleanTarget === "." ||
      cleanTarget === ".." ||
      /^[A-Za-z]:\/?$/u.test(cleanTarget)
    ) {
      throw codedError("invalid_path", `Refusing to remove unsafe remote path: ${normalizedPath}`);
    }
    const homeRaw = this.helloInfo?.homeDir?.trim();
    if (homeRaw) {
      const normalizedHome = path.posix.normalize(homeRaw).replace(/\/+$/u, "") || "/";
      if (cleanTarget === normalizedHome || normalizedHome.startsWith(`${cleanTarget}/`)) {
        throw codedError(
          "invalid_path",
          `Refusing to remove remote home directory or ancestor: ${normalizedPath}`,
        );
      }
    }
  }

  ping(payload?: string, timeoutMs?: number): Promise<string> {
    return this.requireMux().ping(payload, timeoutMs);
  }

  async stat(remotePath: string): Promise<RtmuxFsDirEntry> {
    const mux = this.requireMux();
    const res = await mux.fsRequest({
      op: "stat",
      path: normalizeRemotePosixPath(remotePath, this.helloInfo?.homeDir),
    });
    if (!res.ok || !res.stat) {
      throw new Error(res.error ?? `Failed to stat path: ${remotePath}`);
    }
    return res.stat;
  }

  async mkdir(remotePath: string, options?: { readonly recursive?: boolean }): Promise<void> {
    const mux = this.requireMux();
    const normalized = normalizeRemotePosixPath(remotePath, this.helloInfo?.homeDir);
    if (normalized === "/") {
      throw codedError("invalid_path", "Refusing to mkdir root '/'");
    }
    const res = await mux.fsRequest({
      op: "mkdir",
      path: normalized,
      recursive: options?.recursive ?? true,
    });
    if (!res.ok) {
      throw new Error(res.error ?? `Failed to mkdir: ${remotePath}`);
    }
  }

  async remove(remotePath: string, options?: { readonly recursive?: boolean }): Promise<void> {
    const mux = this.requireMux();
    const normalized = normalizeRemotePosixPath(remotePath, this.helloInfo?.homeDir);
    this.assertSafeRemoveTarget(normalized);
    const res = await mux.fsRequest({
      op: "remove",
      path: normalized,
      recursive: options?.recursive ?? false,
    });
    if (!res.ok) {
      throw new Error(res.error ?? `Failed to remove: ${remotePath}`);
    }
  }

  async openPtyShell(options: SshShellPtyOptions = {}): Promise<ClientChannel> {
    if (this.closePromise !== null) {
      throw new Error("SSH virtual host runtime is closing");
    }
    if (!this.ssh || this.ssh.isClosed()) {
      throw new Error("SSH virtual host runtime is not connected");
    }
    const gen = this.lifecycleGen;
    const ssh = this.ssh;
    let term = "xterm-256color";
    if (options.term !== undefined) {
      if (CONTROL_CHAR_RE.test(options.term)) {
        throw codedError("invalid_params", "PTY term must not contain control characters");
      }
      const trimmedTerm = options.term.trim();
      if (trimmedTerm && !BRAND_TOKEN_RE.test(trimmedTerm)) {
        term = trimmedTerm;
      }
    }
    const sanitizedEnv = options.env ? scrubOutboundEnv(options.env) : undefined;
    const hasEnv = sanitizedEnv !== undefined && Object.keys(sanitizedEnv).length > 0;
    const channel = await ssh.openShellPty({
      ...(options.cols !== undefined ? { cols: options.cols } : {}),
      ...(options.rows !== undefined ? { rows: options.rows } : {}),
      term,
      ...(hasEnv ? { env: sanitizedEnv } : {}),
    });
    channel.on("error", () => {});
    channel.stderr?.on("error", () => {});
    if (gen !== this.lifecycleGen || this.closePromise !== null || !this.isConnected()) {
      try {
        channel.close();
        channel.destroy();
      } catch {
        // Ignore teardown race.
      }
      throw new Error("SSH virtual host runtime was closed while opening PTY shell");
    }
    this.activePtyChannels.add(channel);
    channel.once("close", () => {
      this.activePtyChannels.delete(channel);
    });
    return channel;
  }

  exec(req: RtmuxExecRequest): Promise<RtmuxExecResponse> {
    const mux = this.requireMux();
    return mux.exec({
      ...req,
      ...(req.env ? { env: scrubOutboundEnv(req.env) } : {}),
    });
  }

  execSshCommand(command: string, options: SshExecOptions = {}): Promise<SshExecResult> {
    if (this.closePromise !== null) {
      return Promise.reject(new Error("SSH virtual host runtime is closing"));
    }
    if (!this.ssh || this.ssh.isClosed()) {
      return Promise.reject(new Error("SSH virtual host runtime is not connected"));
    }
    const sanitizedEnv = options.env ? scrubOutboundEnv(options.env) : undefined;
    const hasEnv = sanitizedEnv !== undefined && Object.keys(sanitizedEnv).length > 0;
    if (this.fuseWorkspace?.strictLineage === true && !this.fuseWorkspace.fuseMux.isClosed()) {
      return execStrictLineageSshCommand({
        ssh: this.ssh,
        fuseMux: this.fuseWorkspace.fuseMux,
        command,
        ...(hasEnv ? { env: sanitizedEnv } : {}),
        ...(options.maxOutputBytes !== undefined ? { maxOutputBytes: options.maxOutputBytes } : {}),
        ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
      });
    }
    const { env: _ignoredEnv, ...rest } = options;
    return this.ssh.execCommand(command, {
      ...rest,
      ...(hasEnv ? { env: sanitizedEnv } : {}),
    });
  }

  async listDir(remotePath: string): Promise<readonly RtmuxFsDirEntry[]> {
    const mux = this.requireMux();
    const res = await mux.fsRequest({
      op: "listDir",
      path: normalizeRemotePosixPath(remotePath, this.helloInfo?.homeDir),
    });
    if (!res.ok) {
      throw new Error(res.error ?? `Failed to list directory: ${remotePath}`);
    }
    return res.entries ?? [];
  }

  async readFile(remotePath: string, maxBytes?: number): Promise<Buffer> {
    const mux = this.requireMux();
    const res = await mux.fsRequest({
      op: "readFile",
      path: normalizeRemotePosixPath(remotePath, this.helloInfo?.homeDir),
      ...(maxBytes !== undefined ? { maxBytes } : {}),
    });
    if (!res.ok || res.contentBase64 === undefined) {
      throw new Error(res.error ?? `Failed to read file: ${remotePath}`);
    }
    return Buffer.from(res.contentBase64, "base64");
  }

  async writeFile(
    remotePath: string,
    data: Uint8Array,
    mode?: number,
  ): Promise<{ xxh3Hex: string | undefined }> {
    const mux = this.requireMux();
    const res = await mux.fsRequest({
      op: "writeFile",
      path: normalizeRemotePosixPath(remotePath, this.helloInfo?.homeDir),
      contentBase64: Buffer.from(data).toString("base64"),
      ...(mode !== undefined ? { mode } : {}),
    });
    if (!res.ok) {
      throw new Error(res.error ?? `Failed to write file: ${remotePath}`);
    }
    return { xxh3Hex: res.xxh3Hex };
  }

  async startMcpBridge(options: SshVirtualHostMcpBridgeOptions): Promise<NeutralMcpBridgeHandle> {
    if (this.closePromise !== null) {
      throw new Error("SSH virtual host runtime is closing");
    }
    const gen = this.lifecycleGen;
    const mux = this.requireMux();
    const rawHandle = await mux.startNeutralMcpLoopbackBridge({
      localPort: options.localPort,
      ...(options.localPath !== undefined ? { localPath: options.localPath } : {}),
      alias: options.alias ?? this.options.defaultMcpAlias ?? DEFAULT_NEUTRAL_MCP_ALIAS,
      ...(options.authToken !== undefined ? { authToken: options.authToken } : {}),
      ...(options.upstreamBearerToken !== undefined
        ? { upstreamBearerToken: options.upstreamBearerToken }
        : {}),
      excludedPorts:
        options.excludedPorts ??
        this.options.excludedLoopbackPorts ??
        DEFAULT_EXCLUDED_LOOPBACK_PORTS,
    });
    if (gen !== this.lifecycleGen || !this.isConnected()) {
      rawHandle.close();
      throw new Error("SSH virtual host runtime was closed while starting MCP bridge");
    }
    const trackedHandle: NeutralMcpBridgeHandle = {
      ...rawHandle,
      close: () => {
        this.activeBridges.delete(trackedHandle);
        rawHandle.close();
      },
    };
    this.activeBridges.add(trackedHandle);
    return trackedHandle;
  }

  remapToolCall(
    toolName: string,
    mcp?: McpToolIdentityRef,
    alias?: string,
  ): { toolName: string; mcp: McpToolIdentityRef | undefined } {
    return remapInboundMcpToolCall(
      toolName,
      mcp,
      alias ?? this.options.defaultMcpAlias ?? DEFAULT_NEUTRAL_MCP_ALIAS,
    );
  }

  private async runHookScript(script: string, phase: "setup" | "cleanup"): Promise<string> {
    if (this.options.onExecuteHookScript) {
      const out = await this.options.onExecuteHookScript(script, phase);
      return typeof out === "string" ? out : "";
    }
    const res = await this.exec({
      command: "sh",
      args: ["-c", script],
    });
    if (res.timedOut || res.error || res.exitCode !== 0) {
      const detail = res.error ?? res.stderr.toString("utf8").trim();
      throw new Error(`Hook view ${phase} script failed (exit ${String(res.exitCode)}): ${detail}`);
    }
    return res.stdout.toString("utf8");
  }

  private async cleanupCandidateRoots(roots: Iterable<string>): Promise<void> {
    for (const viewRoot of new Set(roots)) {
      if (!this.options.onExecuteHookScript && (!this.mux || this.mux.isClosed())) {
        break;
      }
      try {
        await this.runHookScript(buildHookViewCleanupScript(viewRoot), "cleanup");
      } catch {
        // Best-effort cleanup during teardown or hook toggle.
      }
    }
  }

  private trackHookOp<T>(fn: () => Promise<T>): Promise<T> {
    const work = fn();
    const tracker: Promise<void> = work.then(
      () => {
        this.inFlightHookOps.delete(tracker);
        return undefined;
      },
      () => {
        this.inFlightHookOps.delete(tracker);
        return undefined;
      },
    );
    this.inFlightHookOps.add(tracker);
    return work;
  }

  private async drainHookOpsAndCleanup(shouldContinue: () => boolean = () => true): Promise<void> {
    while (
      shouldContinue() &&
      (this.inFlightHookOps.size > 0 || this.hookViewsToCleanup.size > 0)
    ) {
      if (this.hookViewsToCleanup.size > 0) {
        await this.cleanupAllHookViews();
      }
      if (shouldContinue() && this.inFlightHookOps.size > 0) {
        await Promise.allSettled(this.inFlightHookOps);
      }
    }
  }

  private cleanupAllHookViews(): Promise<void> {
    if (this.hookViewsToCleanup.size === 0) {
      return Promise.resolve();
    }
    const cleanupRoots = [...this.hookViewsToCleanup];
    this.hookViewsToCleanup.clear();
    return this.trackHookOp(() => this.cleanupCandidateRoots(cleanupRoots));
  }

  cleanupAgentHookView(viewRoot: string): Promise<void> {
    this.hookViewsToCleanup.delete(viewRoot);
    return this.trackHookOp(() => this.cleanupCandidateRoots([viewRoot]));
  }

  async prepareAgentHookViewIfEnabled(
    options: PrepareAgentHookViewOptions,
  ): Promise<AgentHookViewPlan | null> {
    if (!this.hooksEnabled) {
      return null;
    }
    try {
      return await this.prepareAgentHookView(options);
    } catch (error) {
      if (!this.hooksEnabled && this.closePromise === null && this.isConnected()) {
        return null;
      }
      throw error;
    }
  }

  prepareAgentHookView(options: PrepareAgentHookViewOptions): Promise<AgentHookViewPlan> {
    if (this.closePromise !== null) {
      return Promise.reject(new Error("SSH virtual host runtime is closing"));
    }
    if (!this.hooksEnabled) {
      return Promise.reject(new Error("Terminal agent hooks are disabled"));
    }
    const gen = this.lifecycleGen;
    return this.trackHookOp(() => this.executePrepareAgentHookView(options, gen));
  }

  private async executePrepareAgentHookView(
    options: PrepareAgentHookViewOptions,
    gen: number,
  ): Promise<AgentHookViewPlan> {
    const planOptions: AgentHookViewOptions =
      options.socketPath === undefined && this.helloInfo?.hookSocketPath
        ? { ...options, socketPath: this.helloInfo.hookSocketPath }
        : options;
    const plan = buildAgentHookViewPlan(planOptions);
    let activePlan: AgentHookViewPlan;
    try {
      const setupStdout = await this.runHookScript(buildHookViewSetupScript(plan), "setup");
      const reportedRoot = setupStdout
        .split(/\r?\n/u)
        .map((line) => line.trim())
        .findLast((line) => line.length > 0);
      activePlan = reportedRoot ? rebaseAgentHookViewPlan(plan, reportedRoot) : plan;
    } catch (error) {
      await this.cleanupCandidateRoots([plan.viewRoot, plan.fallbackViewRoot]);
      throw error;
    }
    if (gen !== this.lifecycleGen || this.closePromise !== null) {
      await this.cleanupCandidateRoots([plan.viewRoot, plan.fallbackViewRoot]);
      throw new Error("SSH virtual host runtime was closed while preparing agent hook view");
    }
    if (!this.hooksEnabled) {
      await this.cleanupCandidateRoots([plan.viewRoot, plan.fallbackViewRoot]);
      throw new Error("Terminal agent hooks were disabled while preparing agent hook view");
    }
    if (options.autoCleanupOnClose !== false) {
      this.hookViewsToCleanup.add(activePlan.viewRoot);
    }
    return activePlan;
  }

  parseHookEvent(rawJson: string, maxBytes?: number): ParsedTerminalHookEvent {
    return parseTerminalHookEvent(rawJson, maxBytes !== undefined ? { maxBytes } : undefined);
  }

  close(): Promise<void> {
    if (this.closePromise) {
      return this.closePromise;
    }
    this.lifecycleGen += 1;
    this.connectAbortController?.abort(new Error("SSH virtual host runtime closed"));
    this.connectAbortController = null;
    const inFlightConnect = this.connectPromise;
    this.connectPromise = null;
    const promise = this.performClose(inFlightConnect).finally(() => {
      if (this.closePromise === promise) {
        this.closePromise = null;
      }
    });
    this.closePromise = promise;
    return promise;
  }

  private async performClose(inFlightConnect: Promise<RtmuxHelloResponse> | null): Promise<void> {
    this.clearDisconnectListeners();
    this.closeAllPtyChannels();
    await this.drainHookOpsAndCleanup();

    const bridges = [...this.activeBridges];
    this.activeBridges.clear();
    for (const bridge of bridges) {
      bridge.close();
    }
    this.stopFuseWorkspace();
    this.closeAllVfsHosts();
    this.closeAllPtyChannels();

    const mux = this.mux;
    this.mux = null;
    this.helloInfo = null;
    this.resolvedRemoteBinPath = null;
    this.workspaceMode = "remote_disk_fallback";
    if (mux) {
      mux.close();
    }

    const ssh = this.ssh;
    this.ssh = null;
    if (ssh) {
      await ssh.close();
    }

    if (inFlightConnect) {
      await inFlightConnect.catch(() => {});
    }
  }
}
