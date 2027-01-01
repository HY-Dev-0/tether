import { createHash } from "node:crypto";
import { existsSync, watch, type FSWatcher } from "node:fs";
import { readFile, stat } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { SshCredentialStore, type SshHostPublicSummary } from "../auth/credential-store.js";
import { formatSshBastionTarget, parseSshBastionTarget } from "../auth/target.js";
import { type TotpConfig, TotpDispenser } from "../auth/totp.js";
import { deriveSshVirtualServerId, SshVirtualHostRuntime } from "./host-runtime.js";
import type { LocalVfsHostOptions } from "./local-vfs-host.js";
import {
  normalizeRemoteProviderSettingsMap,
  type RemoteProviderRuntimeSettings,
} from "./remote-cli-discovery.js";
import {
  createVirtualSessionRouteHandle,
  type VirtualHostRouteHandle,
  type VirtualHostRouteInput,
} from "./virtual-session-bridge.js";

export type { VirtualHostRouteHandle, VirtualHostRouteInput };

export type VirtualHostStatus = "connecting" | "online" | "offline" | "error" | "disabled";

export interface VirtualHostSummary {
  registrationId: string;
  serverId: string | null;
  label: string | null;
  source: { id: string; key: string };
  metadata: Record<string, string>;
  enabled: boolean;
  status: VirtualHostStatus;
  targetDescription: string;
  lastOnlineAt: string | null;
  nextRetryAt: string | null;
  error: { code: string; message: string } | null;
  version?: string | null;
  connectedAt?: string | null;
}

export interface SshConnectedHostsConfigFsOps {
  readonly stat?: (
    targetPath: string,
  ) => Promise<{ dev: number; ino: number; size: number; mtimeMs: number }>;
  readonly readFile?: (targetPath: string, encoding: BufferEncoding) => Promise<string>;
}

export interface SshConnectedHostsProviderOptions {
  readonly home: string;
  readonly store?: SshCredentialStore;
  readonly localBinaryPath?: string;
  readonly remoteMuxCommand?: string;
  readonly hydrateLoginPath?: boolean;
  readonly autoConnect?: boolean;
  readonly retryDelaysMs?: readonly number[];
  readonly configFsOps?: SshConnectedHostsConfigFsOps;
  readonly routeHandler?: (
    runtime: SshVirtualHostRuntime,
    input: VirtualHostRouteInput,
  ) => Promise<VirtualHostRouteHandle>;
}

interface ManagedHostState {
  hostId: string;
  registrationId: string;
  serverId: string;
  label: string;
  target: string;
  fingerprint: string | null;
  updatedAt: string;
  vfsDigest: string;
  enabled: boolean;
  manuallyDisconnected: boolean;
  connectGen: number;
  cancelGen: number;
  status: VirtualHostStatus;
  lastOnlineAt: string | null;
  nextRetryAt: string | null;
  retryAttempt: number;
  retryTimer: ReturnType<typeof setTimeout> | null;
  connectedAt: string | null;
  version: string | null;
  error: { code: string; message: string } | null;
  runtime: SshVirtualHostRuntime | null;
  connecting: Promise<SshVirtualHostRuntime> | null;
  unsubscribeDisconnect: (() => void) | null;
}

interface TrackedRoute {
  hostId: string;
  close(code?: string, message?: string): void;
}

const SOURCE_ID = "plugin:ssh-remote-hosts";
const VAULT_WATCH_DEBOUNCE_MS = 40;
const HOST_CONFIG_FILENAME = "config.json";
const MAX_CONFIG_TRANSIENT_RETRIES = 5;
const DEFAULT_RTMUXD_BINARY_NAME = "rtmuxd-x86_64-unknown-linux-musl";
const DEFAULT_RETRY_DELAYS_MS: readonly number[] = [2_000, 5_000, 15_000, 60_000];
const CONTROL_CHAR_RE = /\p{Cc}/u;
const BRAND_TOKEN_RE = new RegExp(["pa", "seo"].join(""), "iu");

export function resolveDefaultLocalBinaryPath(
  env: NodeJS.ProcessEnv = process.env,
): string | undefined {
  const envBin = env.RTMUXD_LOCAL_BIN?.trim();
  if (envBin && existsSync(envBin)) {
    return envBin;
  }
  const moduleDir = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(moduleDir, "..", DEFAULT_RTMUXD_BINARY_NAME),
    path.resolve(moduleDir, "..", "..", "..", "dist", DEFAULT_RTMUXD_BINARY_NAME),
  ];
  return candidates.find((candidate) => existsSync(candidate));
}

function sanitizeRemoteRepoName(rawBase: string): string {
  const cleaned = rawBase.trim();
  if (
    !cleaned ||
    cleaned === "." ||
    cleaned === ".." ||
    cleaned.includes("/") ||
    cleaned.includes("\\") ||
    cleaned.includes(":") ||
    CONTROL_CHAR_RE.test(cleaned) ||
    BRAND_TOKEN_RE.test(cleaned) ||
    !/^[a-zA-Z0-9._-]+$/u.test(cleaned)
  ) {
    return "workspace";
  }
  return cleaned;
}

function sanitizeSiblingWhitelist(
  raw: readonly string[] | undefined,
  repoName: string,
  sidecarDirName?: string,
): string[] {
  if (!raw || raw.length === 0) {
    return [];
  }
  const seen = new Set<string>([repoName.toLowerCase()]);
  if (sidecarDirName) {
    seen.add(sidecarDirName.toLowerCase());
  }
  const out: string[] = [];
  for (const item of raw) {
    const cleaned = item.trim();
    if (
      !cleaned ||
      cleaned === "." ||
      cleaned === ".." ||
      cleaned.includes("/") ||
      cleaned.includes("\\") ||
      cleaned.includes(":") ||
      CONTROL_CHAR_RE.test(cleaned) ||
      BRAND_TOKEN_RE.test(cleaned)
    ) {
      continue;
    }
    const key = cleaned.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(cleaned);
  }
  return out;
}

function resolveRemoteMountBaseDir(homeDir: string | null | undefined): string {
  const trimmed = homeDir?.trim();
  if (
    trimmed &&
    trimmed.startsWith("/") &&
    !CONTROL_CHAR_RE.test(trimmed) &&
    !BRAND_TOKEN_RE.test(trimmed)
  ) {
    return trimmed.replace(/\/+$/u, "") || "/tmp";
  }
  return "/tmp";
}

function sanitizeMountHostId(hostId: string): string {
  const cleaned = hostId.replace(/[^a-zA-Z0-9._-]/gu, "_");
  if (!cleaned || BRAND_TOKEN_RE.test(cleaned)) {
    return "ws";
  }
  return cleaned.slice(0, 48);
}

interface ParsedHostDaemonConfig {
  readonly enableTerminalAgentHooks: boolean;
  readonly providerOverrides: Readonly<Record<string, RemoteProviderRuntimeSettings>>;
}

const DEFAULT_HOST_DAEMON_CONFIG: ParsedHostDaemonConfig = {
  enableTerminalAgentHooks: false,
  providerOverrides: {},
};

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseHostDaemonConfig(rawText: string): ParsedHostDaemonConfig {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText.replace(/^\uFEFF/u, ""));
  } catch {
    return DEFAULT_HOST_DAEMON_CONFIG;
  }
  if (!isPlainRecord(parsed)) {
    return DEFAULT_HOST_DAEMON_CONFIG;
  }
  const daemonSection = isPlainRecord(parsed.daemon) ? parsed.daemon : null;
  const enableTerminalAgentHooks = daemonSection?.enableTerminalAgentHooks === true;

  const agentsSection = isPlainRecord(parsed.agents) ? parsed.agents : null;
  const providerOverrides = normalizeRemoteProviderSettingsMap(agentsSection?.providers);

  return {
    enableTerminalAgentHooks,
    providerOverrides,
  };
}

function codedError(code: string, message: string): Error & { code: string } {
  return Object.assign(new Error(message), { code });
}

function safeTargetDescription(rawTarget: string): string {
  try {
    return formatSshBastionTarget(parseSshBastionTarget(rawTarget));
  } catch {
    return rawTarget;
  }
}

function computeServerId(summary: SshHostPublicSummary): string {
  try {
    return deriveSshVirtualServerId(summary.id, { target: summary.target });
  } catch {
    return `ssh_${summary.id}`;
  }
}

function fingerprintTotpConfig(config: TotpConfig): string {
  const secretHex = Buffer.from(config.secret).toString("hex");
  return createHash("sha256")
    .update(`${secretHex}\0${config.algorithm}\0${config.digits}\0${config.periodSeconds}`, "utf8")
    .digest("hex");
}

const activeProvidersByHome = new Map<string, SshConnectedHostsProvider>();

export class SshConnectedHostsProvider {
  private readonly homeKey: string;
  private readonly storeDir: string;
  private readonly configPath: string;
  private readonly store: SshCredentialStore;
  private readonly hasInjectedStore: boolean;
  private readonly options: SshConnectedHostsProviderOptions;
  private readonly autoConnect: boolean;
  private readonly retryDelaysMs: readonly number[];
  private readonly states = new Map<string, ManagedHostState>();
  private readonly dispensersByFingerprint = new Map<string, TotpDispenser>();
  private readonly hostFingerprints = new Map<string, string>();
  private readonly activeRoutes = new Set<TrackedRoute>();
  private readonly listeners = new Set<() => void>();
  private syncQueue: Promise<void> = Promise.resolve();
  private configSyncQueue: Promise<void> = Promise.resolve();
  private hostConfig: ParsedHostDaemonConfig = DEFAULT_HOST_DAEMON_CONFIG;
  private lastConfigFingerprint: string | null = null;
  private hasLoadedConfigOnce = false;
  private configTransientRetries = 0;
  private seenHomeDir: boolean;
  private lastVaultFingerprint: string | null = null;
  private hasLoadedOnce = false;
  private lastVisibleOrderKey = "";
  private watcher: FSWatcher | null = null;
  private watchedDir: string | null = null;
  private watchTimer: ReturnType<typeof setTimeout> | null = null;
  private configWatcher: FSWatcher | null = null;
  private configWatchTimer: ReturnType<typeof setTimeout> | null = null;
  private closed = false;

  constructor(options: SshConnectedHostsProviderOptions) {
    this.options = options;
    this.autoConnect = options.autoConnect === true;
    this.retryDelaysMs =
      options.retryDelaysMs && options.retryDelaysMs.length > 0
        ? options.retryDelaysMs
        : DEFAULT_RETRY_DELAYS_MS;
    this.homeKey = path.resolve(options.home);
    this.storeDir = path.join(this.homeKey, "ssh-hosts");
    this.configPath = path.join(this.homeKey, HOST_CONFIG_FILENAME);
    this.hasInjectedStore = options.store !== undefined;
    this.store = options.store ?? new SshCredentialStore(this.storeDir);
    this.seenHomeDir = existsSync(this.homeKey);
    this.ensureWatcher();
    this.ensureConfigWatcher();
    void this.syncHostConfig(false).catch(() => {});
    if (this.autoConnect) {
      void this.syncFromVault(false).catch(() => {});
    }
  }

  isTerminalAgentHooksEnabled(): boolean {
    return this.hostConfig.enableTerminalAgentHooks;
  }

  activeTotpDispenserCount(): number {
    return this.dispensersByFingerprint.size;
  }

  getProviderOverrides(): Readonly<Record<string, RemoteProviderRuntimeSettings>> {
    return this.hostConfig.providerOverrides;
  }

  async notifyHostConfigChanged(): Promise<void> {
    await this.syncHostConfig(true);
  }

  private clearConfigWatcher(): void {
    if (this.configWatchTimer !== null) {
      clearTimeout(this.configWatchTimer);
      this.configWatchTimer = null;
    }
    if (this.configWatcher !== null) {
      try {
        this.configWatcher.close();
      } catch {
        // Ignore already-closed watcher.
      }
      this.configWatcher = null;
    }
  }

  private scheduleConfigReload(resetRetries = true): void {
    if (this.closed) return;
    if (resetRetries) {
      this.configTransientRetries = 0;
    }
    if (this.configWatchTimer !== null) {
      clearTimeout(this.configWatchTimer);
    }
    this.configWatchTimer = setTimeout(() => {
      this.configWatchTimer = null;
      if (this.closed) return;
      void this.syncHostConfig(true).catch(() => {});
    }, VAULT_WATCH_DEBOUNCE_MS);
    this.configWatchTimer.unref?.();
  }

  private ensureConfigWatcher(): boolean {
    if (this.closed || this.configWatcher !== null || !existsSync(this.homeKey)) {
      return false;
    }
    try {
      const watcher = watch(this.homeKey, (_eventType, filename) => {
        if (this.closed) return;
        if (!filename || path.basename(String(filename)) === HOST_CONFIG_FILENAME) {
          this.scheduleConfigReload(true);
        }
      });
      watcher.on("error", () => {
        if (this.configWatcher === watcher) {
          this.clearConfigWatcher();
        }
      });
      watcher.unref?.();
      this.configWatcher = watcher;
      return true;
    } catch {
      this.configWatcher = null;
      return false;
    }
  }

  private async readConfigFingerprint(): Promise<string> {
    const statFn = this.options.configFsOps?.stat ?? stat;
    try {
      const st = await statFn(this.configPath);
      return `${st.dev}:${st.ino}:${st.size}:${st.mtimeMs}`;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        return "absent";
      }
      return "unreadable";
    }
  }

  private enqueueConfigSync<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.configSyncQueue.then(fn, fn);
    this.configSyncQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  private scheduleTransientConfigRetry(): void {
    if (this.configTransientRetries >= MAX_CONFIG_TRANSIENT_RETRIES) {
      return;
    }
    this.configTransientRetries += 1;
    this.scheduleConfigReload(false);
  }

  private async syncHostConfigUnlocked(forceReload: boolean): Promise<ParsedHostDaemonConfig> {
    if (this.closed) return this.hostConfig;
    this.ensureConfigWatcher();
    const fingerprint = await this.readConfigFingerprint();
    if (this.closed) return this.hostConfig;

    if (fingerprint === "unreadable") {
      this.scheduleTransientConfigRetry();
      return this.hostConfig;
    }

    if (!forceReload && this.hasLoadedConfigOnce && fingerprint === this.lastConfigFingerprint) {
      return this.hostConfig;
    }

    const readFileFn = this.options.configFsOps?.readFile ?? readFile;
    let effectiveFingerprint = fingerprint;
    let nextConfig = DEFAULT_HOST_DAEMON_CONFIG;
    if (fingerprint !== "absent") {
      try {
        const raw = await readFileFn(this.configPath, "utf8");
        nextConfig = parseHostDaemonConfig(raw);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT") {
          effectiveFingerprint = "absent";
          nextConfig = DEFAULT_HOST_DAEMON_CONFIG;
        } else {
          this.scheduleTransientConfigRetry();
          return this.hostConfig;
        }
      }
    }
    if (this.closed) return this.hostConfig;

    this.configTransientRetries = 0;
    const prevEnabled = this.hostConfig.enableTerminalAgentHooks;
    this.hostConfig = nextConfig;
    this.lastConfigFingerprint = effectiveFingerprint;
    this.hasLoadedConfigOnce = true;

    const nextEnabled = nextConfig.enableTerminalAgentHooks;
    const runtimesToSync: SshVirtualHostRuntime[] = [];
    for (const state of this.states.values()) {
      if (
        state.runtime &&
        (prevEnabled !== nextEnabled || state.runtime.isTerminalAgentHooksEnabled() !== nextEnabled)
      ) {
        runtimesToSync.push(state.runtime);
      }
    }
    if (runtimesToSync.length > 0) {
      await Promise.all(
        runtimesToSync.map((rt) => rt.setTerminalAgentHooksEnabled(nextEnabled).catch(() => {})),
      );
    }
    return this.hostConfig;
  }

  private syncHostConfig(forceReload: boolean): Promise<ParsedHostDaemonConfig> {
    return this.enqueueConfigSync(() => this.syncHostConfigUnlocked(forceReload));
  }

  private resolveWatchTargetDir(): string | null {
    if (existsSync(this.storeDir)) return this.storeDir;
    if (existsSync(this.homeKey)) return this.homeKey;
    return null;
  }

  private clearWatcher(): void {
    if (this.watchTimer !== null) {
      clearTimeout(this.watchTimer);
      this.watchTimer = null;
    }
    if (this.watcher !== null) {
      try {
        this.watcher.close();
      } catch {
        // Ignore already-closed watcher.
      }
      this.watcher = null;
    }
    this.watchedDir = null;
  }

  private scheduleVaultReload(): void {
    if (this.closed) return;
    if (this.watchTimer !== null) {
      clearTimeout(this.watchTimer);
    }
    this.watchTimer = setTimeout(() => {
      this.watchTimer = null;
      if (this.closed) return;
      void this.notifyVaultChanged().catch(() => {});
    }, VAULT_WATCH_DEBOUNCE_MS);
    this.watchTimer.unref?.();
  }

  private ensureWatcher(): void {
    if (this.closed) return;
    const targetDir = this.resolveWatchTargetDir();
    if (targetDir === null) {
      this.clearWatcher();
      return;
    }
    if (this.watcher !== null && this.watchedDir === targetDir) {
      return;
    }
    this.clearWatcher();
    try {
      const watcher = watch(targetDir, (_eventType, filename) => {
        if (this.closed) return;
        if (targetDir !== this.storeDir) {
          if (existsSync(this.storeDir)) {
            this.ensureWatcher();
            this.scheduleVaultReload();
          }
          return;
        }
        if (!filename || String(filename).includes("vault.enc.json")) {
          this.scheduleVaultReload();
        }
      });
      watcher.on("error", () => {
        if (this.watcher === watcher) {
          this.clearWatcher();
        }
      });
      watcher.unref?.();
      this.watcher = watcher;
      this.watchedDir = targetDir;
    } catch {
      this.watcher = null;
      this.watchedDir = null;
    }
  }

  private async readVaultFingerprint(): Promise<string> {
    try {
      const st = await stat(path.join(this.storeDir, "vault.enc.json"));
      return `${st.dev}:${st.ino}:${st.size}:${st.mtimeMs}`;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        return "absent";
      }
      throw error;
    }
  }

  private enqueueSync<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.syncQueue.then(fn, fn);
    this.syncQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  private emitChanged(): void {
    for (const listener of Array.from(this.listeners)) {
      try {
        listener();
      } catch {
        // Isolate observer callback errors.
      }
    }
  }

  private closeRoutesForHost(hostId: string, code: string, message: string): void {
    for (const route of Array.from(this.activeRoutes)) {
      if (route.hostId === hostId) {
        route.close(code, message);
      }
    }
  }

  private detachRuntime(state: ManagedHostState): SshVirtualHostRuntime | null {
    state.unsubscribeDisconnect?.();
    state.unsubscribeDisconnect = null;
    const rt = state.runtime;
    state.runtime = null;
    return rt;
  }

  private clearRetryTimer(state: ManagedHostState, resetAttempt = true): void {
    if (state.retryTimer !== null) {
      clearTimeout(state.retryTimer);
      state.retryTimer = null;
    }
    state.nextRetryAt = null;
    if (resetAttempt) {
      state.retryAttempt = 0;
    }
  }

  private isConnectStale(hostId: string, state: ManagedHostState, gen: number): boolean {
    return (
      this.closed ||
      !state.enabled ||
      state.manuallyDisconnected ||
      this.states.get(hostId) !== state ||
      state.connectGen !== gen
    );
  }

  private scheduleRetry(hostId: string, state: ManagedHostState): void {
    if (
      !this.autoConnect ||
      this.closed ||
      !state.enabled ||
      state.manuallyDisconnected ||
      this.states.get(hostId) !== state
    ) {
      return;
    }
    if (state.retryTimer !== null) {
      return;
    }
    const idx = Math.min(state.retryAttempt, this.retryDelaysMs.length - 1);
    const delayMs = this.retryDelaysMs[idx]!;
    state.retryAttempt += 1;
    state.nextRetryAt = new Date(Date.now() + delayMs).toISOString();
    const scheduledGen = state.connectGen;
    const timer = setTimeout(() => {
      state.retryTimer = null;
      if (this.isConnectStale(hostId, state, scheduledGen)) {
        return;
      }
      if (state.runtime?.isConnected() || state.connecting) {
        return;
      }
      void this.autoConnectHost(hostId, state, scheduledGen).catch(() => {});
    }, delayMs);
    timer.unref?.();
    state.retryTimer = timer;
  }

  private triggerAutoConnect(hostId: string, state: ManagedHostState): void {
    if (
      !this.autoConnect ||
      this.closed ||
      !state.enabled ||
      state.manuallyDisconnected ||
      state.status !== "offline" ||
      state.connecting !== null ||
      state.runtime?.isConnected() === true ||
      state.retryTimer !== null
    ) {
      return;
    }
    void this.autoConnectHost(hostId, state, state.connectGen).catch(() => {});
  }

  private ensureState(summary: SshHostPublicSummary): ManagedHostState {
    const serverId = computeServerId(summary);
    const existing = this.states.get(summary.id);
    if (existing) {
      return existing;
    }
    const created: ManagedHostState = {
      hostId: summary.id,
      registrationId: `hst_ssh_${summary.id}`,
      serverId,
      label: summary.label,
      target: summary.target,
      fingerprint: summary.hostKeyFingerprintSha256,
      updatedAt: summary.updatedAt,
      vfsDigest: JSON.stringify(summary.vfs),
      enabled: true,
      manuallyDisconnected: false,
      connectGen: 0,
      cancelGen: 0,
      status: "offline",
      lastOnlineAt: null,
      nextRetryAt: null,
      retryAttempt: 0,
      retryTimer: null,
      connectedAt: null,
      version: null,
      error: null,
      runtime: null,
      connecting: null,
      unsubscribeDisconnect: null,
    };
    this.states.set(summary.id, created);
    return created;
  }

  private reconcileHostSummary(
    summary: SshHostPublicSummary,
    evicted: SshVirtualHostRuntime[],
  ): boolean {
    const nextServerId = computeServerId(summary);
    const nextVfsDigest = JSON.stringify(summary.vfs);
    const existing = this.states.get(summary.id);
    if (!existing) {
      this.ensureState(summary);
      return true;
    }
    const runtimeInvalidated =
      existing.target !== summary.target ||
      existing.fingerprint !== summary.hostKeyFingerprintSha256 ||
      existing.serverId !== nextServerId ||
      existing.updatedAt !== summary.updatedAt ||
      existing.vfsDigest !== nextVfsDigest;
    const summaryChanged = runtimeInvalidated || existing.label !== summary.label;
    if (runtimeInvalidated) {
      existing.connectGen += 1;
      this.closeRoutesForHost(summary.id, "host_offline", "SSH host configuration changed");
      this.clearRetryTimer(existing, true);
      existing.manuallyDisconnected = false;
      existing.connecting = null;
      const rt = this.detachRuntime(existing);
      if (rt) evicted.push(rt);
      existing.target = summary.target;
      existing.fingerprint = summary.hostKeyFingerprintSha256;
      existing.serverId = nextServerId;
      existing.version = null;
      existing.connectedAt = null;
      existing.error = null;
      existing.status = existing.enabled ? "offline" : "disabled";
    }
    if (!summary.hasTotp) {
      this.unlinkHostTotpFingerprint(summary.id);
    }
    if (summaryChanged) {
      existing.label = summary.label;
      existing.updatedAt = summary.updatedAt;
      existing.vfsDigest = nextVfsDigest;
      return true;
    }
    return false;
  }

  private async evictAllHosts(): Promise<boolean> {
    const hadChanges = this.states.size > 0 || this.lastVisibleOrderKey !== "";
    const evicted: SshVirtualHostRuntime[] = [];
    for (const [hostId, state] of this.states) {
      state.connectGen += 1;
      state.cancelGen += 1;
      this.closeRoutesForHost(hostId, "host_unknown", "SSH host removed");
      this.clearRetryTimer(state, true);
      state.connecting = null;
      const rt = this.detachRuntime(state);
      if (rt) evicted.push(rt);
    }
    this.states.clear();
    this.hostFingerprints.clear();
    this.dispensersByFingerprint.clear();
    this.lastVisibleOrderKey = "";
    if (evicted.length > 0) {
      await Promise.all(evicted.map((rt) => rt.close().catch(() => {})));
    }
    return hadChanges;
  }

  private shouldReloadVault(fingerprint: string, forceReload: boolean): boolean {
    if (forceReload || !this.hasLoadedOnce) return true;
    if (fingerprint === this.lastVaultFingerprint) return false;
    return !(
      this.hasInjectedStore &&
      fingerprint === "absent" &&
      this.lastVaultFingerprint === null
    );
  }

  private reconcileRemovedHosts(
    seenIds: ReadonlySet<string>,
    evicted: SshVirtualHostRuntime[],
  ): boolean {
    let changed = false;
    for (const [hostId, state] of Array.from(this.states.entries())) {
      if (seenIds.has(hostId)) continue;
      changed = true;
      state.connectGen += 1;
      state.cancelGen += 1;
      this.closeRoutesForHost(hostId, "host_unknown", "SSH host removed");
      this.clearRetryTimer(state, true);
      state.connecting = null;
      const rt = this.detachRuntime(state);
      if (rt) evicted.push(rt);
      this.states.delete(hostId);
      this.unlinkHostTotpFingerprint(hostId);
    }
    return changed;
  }

  private async reconcileSummaries(summaries: readonly SshHostPublicSummary[]): Promise<void> {
    const seenIds = new Set<string>();
    const evicted: SshVirtualHostRuntime[] = [];
    let changed = false;

    for (const summary of summaries) {
      seenIds.add(summary.id);
      if (this.reconcileHostSummary(summary, evicted)) {
        changed = true;
      }
    }
    if (this.reconcileRemovedHosts(seenIds, evicted)) {
      changed = true;
    }

    const nextVisibleOrderKey = summaries.map((s) => s.id).join("\0");
    if (nextVisibleOrderKey !== this.lastVisibleOrderKey) {
      this.lastVisibleOrderKey = nextVisibleOrderKey;
      changed = true;
    }

    if (evicted.length > 0) {
      await Promise.all(evicted.map((rt) => rt.close().catch(() => {})));
    }
    if (changed && !this.closed) {
      this.emitChanged();
    }
    if (this.autoConnect && !this.closed) {
      for (const summary of summaries) {
        const state = this.states.get(summary.id);
        if (state) {
          this.triggerAutoConnect(summary.id, state);
        }
      }
    }
  }

  private async syncFromVaultUnlocked(forceReload: boolean): Promise<SshHostPublicSummary[]> {
    if (this.closed) return [];
    const homeExists = existsSync(this.homeKey);
    const newlyObservedHome = !this.seenHomeDir && homeExists;
    if (homeExists) {
      this.seenHomeDir = true;
    }
    const configWatcherAttached = this.ensureConfigWatcher();
    if (newlyObservedHome || configWatcherAttached) {
      await this.syncHostConfig(false);
      if (this.closed) return [];
    }
    this.ensureWatcher();
    const fingerprint = await this.readVaultFingerprint();
    if (this.closed) return [];

    if (fingerprint === "absent" && !this.hasInjectedStore) {
      this.lastVaultFingerprint = "absent";
      this.hasLoadedOnce = true;
      const cleared = await this.evictAllHosts();
      if (cleared && !this.closed) this.emitChanged();
      return [];
    }

    if (this.shouldReloadVault(fingerprint, forceReload)) {
      await this.store.load();
      if (this.closed) return [];
      this.lastVaultFingerprint = fingerprint;
      this.hasLoadedOnce = true;
    }

    const summaries = await this.store.listHosts();
    if (this.closed) return [];
    await this.reconcileSummaries(summaries);
    return summaries;
  }

  private syncFromVault(forceReload: boolean): Promise<SshHostPublicSummary[]> {
    return this.enqueueSync(() => this.syncFromVaultUnlocked(forceReload));
  }

  private toHostSummary(
    summary: SshHostPublicSummary,
    state: ManagedHostState,
  ): VirtualHostSummary {
    const isOnline = state.status === "online" && state.runtime?.isConnected() === true;
    let effectiveStatus: VirtualHostStatus = state.status;
    if (state.status === "online" && !isOnline) {
      effectiveStatus = state.enabled ? "offline" : "disabled";
    }
    return {
      registrationId: state.registrationId,
      serverId: state.serverId,
      label: summary.label || null,
      source: { id: SOURCE_ID, key: summary.id },
      metadata: {
        transport: "tether-ssh",
        platform: "linux",
        parentMode: summary.vfs.parentMode,
        workspaceMode:
          isOnline && state.runtime ? state.runtime.getWorkspaceMode() : "remote_disk_fallback",
      },
      enabled: state.enabled,
      status: effectiveStatus,
      targetDescription: safeTargetDescription(summary.target),
      lastOnlineAt: state.lastOnlineAt,
      nextRetryAt: state.nextRetryAt,
      error: state.error ? { ...state.error } : null,
      ...(isOnline && state.version !== null ? { version: state.version } : {}),
      ...(isOnline && state.connectedAt !== null ? { connectedAt: state.connectedAt } : {}),
    };
  }

  async list(): Promise<VirtualHostSummary[]> {
    const summaries = await this.syncFromVault(false);
    return summaries.map((summary) => this.toHostSummary(summary, this.ensureState(summary)));
  }

  observe(changed: () => void): () => void {
    this.listeners.add(changed);
    return () => {
      this.listeners.delete(changed);
    };
  }

  async notifyVaultChanged(): Promise<void> {
    await this.syncFromVault(true);
  }

  async setHostEnabled(hostId: string, enabled: boolean): Promise<void> {
    await this.syncFromVault(false);
    await this.syncHostConfig(false);
    const state = this.states.get(hostId);
    if (!state) {
      throw codedError("host_unknown", `Unknown SSH host: ${hostId}`);
    }
    state.enabled = enabled;
    if (!enabled) {
      state.connectGen += 1;
      state.cancelGen += 1;
      this.closeRoutesForHost(hostId, "host_disabled", `SSH host ${hostId} is disabled`);
      this.clearRetryTimer(state, true);
      state.manuallyDisconnected = false;
      state.connecting = null;
      const rt = this.detachRuntime(state);
      state.status = "disabled";
      state.connectedAt = null;
      state.version = null;
      state.error = null;
      if (rt) {
        await rt.close().catch(() => {});
      }
    } else if (state.status === "disabled") {
      this.clearRetryTimer(state, true);
      state.manuallyDisconnected = false;
      state.status = "offline";
      state.error = null;
    } else {
      state.manuallyDisconnected = false;
    }
    this.emitChanged();
    if (enabled && this.autoConnect) {
      this.triggerAutoConnect(hostId, state);
    }
  }

  private unlinkHostTotpFingerprint(hostId: string): void {
    const prevFp = this.hostFingerprints.get(hostId);
    if (prevFp === undefined) {
      return;
    }
    this.hostFingerprints.delete(hostId);
    for (const fp of this.hostFingerprints.values()) {
      if (fp === prevFp) {
        return;
      }
    }
    this.dispensersByFingerprint.delete(prevFp);
  }

  private getOrCreateTotpDispenser(
    hostId: string,
    totpConfig: TotpConfig | null,
  ): TotpDispenser | undefined {
    if (totpConfig === null) {
      this.unlinkHostTotpFingerprint(hostId);
      return undefined;
    }
    const fingerprint = fingerprintTotpConfig(totpConfig);
    const prevFp = this.hostFingerprints.get(hostId);
    if (prevFp !== undefined && prevFp !== fingerprint) {
      this.unlinkHostTotpFingerprint(hostId);
    }
    this.hostFingerprints.set(hostId, fingerprint);
    let dispenser = this.dispensersByFingerprint.get(fingerprint);
    if (!dispenser) {
      dispenser = new TotpDispenser(totpConfig);
      this.dispensersByFingerprint.set(fingerprint, dispenser);
    }
    return dispenser;
  }

  private buildRuntimeOptions(
    creds: Awaited<ReturnType<SshCredentialStore["getHostRuntimeCredentials"]>>,
  ) {
    const passphrase =
      creds.record.privateKeyFormat === "openssh" && creds.record.privateKeyPassphrase !== null
        ? creds.record.privateKeyPassphrase
        : undefined;
    const effectiveLocalBinaryPath =
      this.options.localBinaryPath ??
      (this.options.remoteMuxCommand === undefined ? resolveDefaultLocalBinaryPath() : undefined);
    const totpDispenser = this.getOrCreateTotpDispenser(creds.record.id, creds.totpConfig);
    return {
      hostId: creds.record.id,
      target: { target: creds.record.target },
      ...(creds.openSshPrivateKeyPem !== null ? { privateKey: creds.openSshPrivateKeyPem } : {}),
      ...(passphrase !== undefined ? { passphrase } : {}),
      ...(creds.record.password !== null ? { password: creds.record.password } : {}),
      passwordAppendOtp: creds.record.passwordAppendOtp,
      ...(totpDispenser !== undefined ? { totpDispenser } : {}),
      ...(creds.record.hostKeyFingerprintSha256 !== null
        ? { expectedHostKeyFingerprintSha256: creds.record.hostKeyFingerprintSha256 }
        : {}),
      ...(effectiveLocalBinaryPath !== undefined
        ? { localBinaryPath: effectiveLocalBinaryPath }
        : {}),
      ...(this.options.remoteMuxCommand !== undefined
        ? { remoteMuxCommand: this.options.remoteMuxCommand }
        : {}),
      ...(this.options.hydrateLoginPath !== undefined
        ? { hydrateLoginPath: this.options.hydrateLoginPath }
        : {}),
      enableTerminalAgentHooks: this.hostConfig.enableTerminalAgentHooks,
    };
  }

  private buildAutoFuseLaunchPlan(
    hostId: string,
    vfs: Awaited<ReturnType<SshCredentialStore["getHostRuntimeCredentials"]>>["record"]["vfs"],
    localRepoRoot: string,
    homeDir: string | null | undefined,
    syncEval: Awaited<ReturnType<SshCredentialStore["resolveEffectiveSyncEvalOptions"]>>,
  ) {
    const repoName = sanitizeRemoteRepoName(path.basename(localRepoRoot));
    const localMode: "repo_only" | "virtual_parent" | "real_parent" =
      vfs.parentMode === "virtual_sandbox" ? "virtual_parent" : vfs.parentMode;
    const dynamicSiblingPolicy = vfs.dynamicSiblingPolicy ?? "local_sidecar";
    const localParentRoot = localMode === "repo_only" ? undefined : path.dirname(localRepoRoot);
    const useSidecar =
      localMode === "virtual_parent" &&
      dynamicSiblingPolicy === "local_sidecar" &&
      localParentRoot !== undefined &&
      path.resolve(localParentRoot) !== path.resolve(localRepoRoot);
    const sidecarDirName = useSidecar ? `${repoName}.ws` : undefined;
    const localSidecarRoot =
      localParentRoot !== undefined && sidecarDirName !== undefined
        ? path.join(localParentRoot, sidecarDirName)
        : undefined;
    const siblings =
      localMode === "virtual_parent"
        ? sanitizeSiblingWhitelist(vfs.siblingWhitelist, repoName, sidecarDirName)
        : [];
    const safeHome = resolveRemoteMountBaseDir(homeDir);
    const mountPath = `${safeHome}/.cache/rtmux/mnt-${sanitizeMountHostId(hostId)}`;
    const vfsOptions: LocalVfsHostOptions = {
      mode: localMode,
      localRepoRoot,
      repoName,
      ...(localParentRoot !== undefined ? { localParentRoot } : {}),
      ...(localSidecarRoot !== undefined ? { localSidecarRoot } : {}),
      ...(siblings.length > 0 ? { siblingWhitelist: siblings } : {}),
      ...(syncEval.patches && syncEval.patches.length > 0 ? { patches: syncEval.patches } : {}),
      ...(syncEval.enabledPresetIds ? { enabledPresetIds: syncEval.enabledPresetIds } : {}),
    };
    return {
      mountPath,
      repoName,
      parentMode: localMode,
      ...(siblings.length > 0 ? { siblings } : {}),
      dynamicSiblingPolicy,
      vfsOptions,
    };
  }

  private async tryAutoStartFuseWorkspace(
    hostId: string,
    runtime: SshVirtualHostRuntime,
    creds: Awaited<ReturnType<SshCredentialStore["getHostRuntimeCredentials"]>>,
    hello: Awaited<ReturnType<SshVirtualHostRuntime["connect"]>>,
  ): Promise<void> {
    const vfs = creds.record.vfs;
    const localRepoRoot = vfs.localWorkspaceBaseDir?.trim();
    if (!vfs.enabled || !localRepoRoot) {
      return;
    }
    try {
      const syncEval = await this.store.resolveEffectiveSyncEvalOptions({ hostId });
      await runtime.startFuseWorkspace(
        this.buildAutoFuseLaunchPlan(hostId, vfs, localRepoRoot, hello.homeDir, syncEval),
      );
    } catch {
      runtime.stopFuseWorkspace();
    }
  }

  private staleHostError(hostId: string, state: ManagedHostState): Error {
    return codedError(
      state.enabled ? "host_offline" : "host_disabled",
      `SSH host ${hostId} is no longer active`,
    );
  }

  private async closeIfStaleRuntime(
    hostId: string,
    state: ManagedHostState,
    gen: number,
    runtime: SshVirtualHostRuntime,
  ): Promise<void> {
    if (!this.isConnectStale(hostId, state, gen) && state.runtime === runtime) {
      return;
    }
    if (state.runtime === runtime) {
      this.detachRuntime(state);
    }
    await runtime.close().catch(() => {});
    throw this.staleHostError(hostId, state);
  }

  private async activateRuntime(
    hostId: string,
    state: ManagedHostState,
    gen: number,
    runtime: SshVirtualHostRuntime,
    creds: Awaited<ReturnType<SshCredentialStore["getHostRuntimeCredentials"]>>,
  ): Promise<SshVirtualHostRuntime> {
    if (this.isConnectStale(hostId, state, gen)) {
      await runtime.close().catch(() => {});
      throw this.staleHostError(hostId, state);
    }
    state.runtime = runtime;
    state.status = "connecting";
    state.error = null;
    state.unsubscribeDisconnect = runtime.onDisconnect(() => {
      if (state.runtime !== runtime) return;
      this.closeRoutesForHost(hostId, "host_offline", `SSH host ${hostId} disconnected`);
      state.unsubscribeDisconnect = null;
      state.runtime = null;
      state.connectedAt = null;
      state.version = null;
      state.status = state.enabled ? "offline" : "disabled";
      if (this.autoConnect && state.enabled && !state.manuallyDisconnected) {
        this.scheduleRetry(hostId, state);
      }
      this.emitChanged();
    });
    this.emitChanged();

    try {
      const hello = await runtime.connect();
      await this.closeIfStaleRuntime(hostId, state, gen, runtime);
      this.clearRetryTimer(state, true);
      const nowIso = new Date().toISOString();
      state.status = "online";
      state.lastOnlineAt = nowIso;
      state.connectedAt = nowIso;
      state.version = hello.daemonVersion;
      state.error = null;
      if (runtime.isTerminalAgentHooksEnabled() !== this.hostConfig.enableTerminalAgentHooks) {
        await runtime
          .setTerminalAgentHooksEnabled(this.hostConfig.enableTerminalAgentHooks)
          .catch(() => {});
      }
      await this.tryAutoStartFuseWorkspace(hostId, runtime, creds, hello);
      await this.closeIfStaleRuntime(hostId, state, gen, runtime);
      this.emitChanged();
      return runtime;
    } catch (error) {
      const stale = this.isConnectStale(hostId, state, gen);
      if (state.runtime === runtime && !stale) {
        this.detachRuntime(state);
        state.connectedAt = null;
        state.version = null;
        state.status = state.enabled ? "error" : "disabled";
        state.error = {
          code: "host_offline",
          message: error instanceof Error ? error.message : String(error),
        };
        if (this.autoConnect && state.enabled && !state.manuallyDisconnected) {
          this.scheduleRetry(hostId, state);
        }
        this.emitChanged();
      } else if (state.runtime === runtime) {
        this.detachRuntime(state);
      }
      await runtime.close().catch(() => {});
      if (stale) {
        throw this.staleHostError(hostId, state);
      }
      throw error;
    }
  }

  private startHostConnect(
    hostId: string,
    state: ManagedHostState,
    gen: number,
  ): Promise<SshVirtualHostRuntime> {
    if (this.isConnectStale(hostId, state, gen)) {
      return Promise.reject(
        codedError(
          state.enabled ? "host_offline" : "host_disabled",
          `SSH host ${hostId} is no longer active`,
        ),
      );
    }
    if (state.runtime?.isConnected()) {
      return Promise.resolve(state.runtime);
    }
    if (state.connecting) {
      return state.connecting;
    }
    this.clearRetryTimer(state, false);
    const connectPromise = (async () => {
      let creds: Awaited<ReturnType<SshCredentialStore["getHostRuntimeCredentials"]>>;
      try {
        creds = await this.store.getHostRuntimeCredentials(hostId);
      } catch (error) {
        if (!this.isConnectStale(hostId, state, gen)) {
          state.status = "error";
          state.error = {
            code: "host_offline",
            message: error instanceof Error ? error.message : String(error),
          };
          if (this.autoConnect) {
            this.scheduleRetry(hostId, state);
          }
          this.emitChanged();
        }
        throw error;
      }
      if (this.isConnectStale(hostId, state, gen)) {
        throw codedError(
          state.enabled ? "host_offline" : "host_disabled",
          `SSH host ${hostId} is no longer active`,
        );
      }
      const runtime = new SshVirtualHostRuntime(this.buildRuntimeOptions(creds));
      const stale = this.detachRuntime(state);
      if (stale) {
        await stale.close().catch(() => {});
      }
      if (this.isConnectStale(hostId, state, gen)) {
        await runtime.close().catch(() => {});
        throw codedError(
          state.enabled ? "host_offline" : "host_disabled",
          `SSH host ${hostId} is no longer active`,
        );
      }
      return this.activateRuntime(hostId, state, gen, runtime, creds);
    })().finally(() => {
      if (state.connecting === connectPromise) {
        state.connecting = null;
      }
    });
    state.connecting = connectPromise;
    return connectPromise;
  }

  private async autoConnectHost(
    hostId: string,
    expectedState: ManagedHostState,
    expectedGen: number,
  ): Promise<SshVirtualHostRuntime> {
    if (this.isConnectStale(hostId, expectedState, expectedGen)) {
      throw codedError(
        expectedState.enabled ? "host_offline" : "host_disabled",
        `SSH host ${hostId} is no longer active`,
      );
    }
    await this.syncFromVault(false);
    if (this.isConnectStale(hostId, expectedState, expectedGen)) {
      throw codedError(
        expectedState.enabled ? "host_offline" : "host_disabled",
        `SSH host ${hostId} is no longer active`,
      );
    }
    await this.syncHostConfig(false);
    if (this.isConnectStale(hostId, expectedState, expectedGen)) {
      throw codedError(
        expectedState.enabled ? "host_offline" : "host_disabled",
        `SSH host ${hostId} is no longer active`,
      );
    }
    return this.startHostConnect(hostId, expectedState, expectedGen);
  }

  async connectHost(hostId: string): Promise<SshVirtualHostRuntime> {
    if (this.closed) {
      throw codedError("host_offline", "SSH host provider is closed");
    }
    const existingBeforeSync = this.states.get(hostId);
    const preSyncCancelGen = existingBeforeSync?.cancelGen;
    if (existingBeforeSync && existingBeforeSync.enabled) {
      existingBeforeSync.manuallyDisconnected = false;
    }
    await this.syncFromVault(false);
    await this.syncHostConfig(false);
    if (this.closed) {
      throw codedError("host_offline", "SSH host provider is closed");
    }
    const state = this.states.get(hostId);
    if (!state) {
      throw codedError("host_unknown", `Unknown SSH host: ${hostId}`);
    }
    if (!state.enabled) {
      throw codedError("host_disabled", `SSH host ${hostId} is disabled`);
    }
    if (preSyncCancelGen !== undefined) {
      if (state !== existingBeforeSync || state.cancelGen !== preSyncCancelGen) {
        throw codedError("host_offline", `SSH host ${hostId} is no longer active`);
      }
    } else if (state.cancelGen !== 0 || state.manuallyDisconnected) {
      throw codedError("host_offline", `SSH host ${hostId} is no longer active`);
    }
    state.manuallyDisconnected = false;
    return this.startHostConnect(hostId, state, state.connectGen);
  }

  async disconnectHost(hostId: string): Promise<void> {
    const state = this.states.get(hostId);
    if (!state) {
      return;
    }
    state.connectGen += 1;
    state.cancelGen += 1;
    this.closeRoutesForHost(hostId, "host_offline", `SSH host ${hostId} disconnected`);
    this.clearRetryTimer(state, true);
    state.manuallyDisconnected = true;
    state.connecting = null;
    const rt = this.detachRuntime(state);
    state.connectedAt = null;
    state.version = null;
    state.status = state.enabled ? "offline" : "disabled";
    if (rt) {
      await rt.close().catch(() => {});
    }
    this.emitChanged();
  }

  getRuntime(idOrServerId: string): SshVirtualHostRuntime | undefined {
    const direct = this.states.get(idOrServerId);
    if (direct?.runtime) {
      return direct.runtime;
    }
    for (const state of this.states.values()) {
      if (state.registrationId === idOrServerId || state.serverId === idOrServerId) {
        return state.runtime ?? undefined;
      }
    }
    return undefined;
  }

  async openRoute(input: VirtualHostRouteInput): Promise<VirtualHostRouteHandle | null> {
    if (!input.serverId.startsWith("ssh_")) {
      return null;
    }
    if (this.closed) {
      throw codedError("host_offline", "SSH host provider is closed");
    }
    await this.syncFromVault(false);
    await this.syncHostConfig(false);
    let targetState: ManagedHostState | null = null;
    for (const state of this.states.values()) {
      if (state.serverId === input.serverId) {
        targetState = state;
        break;
      }
    }
    if (!targetState) {
      return null;
    }
    if (!targetState.enabled) {
      throw codedError("host_disabled", `Enable host ${input.serverId} before using it`);
    }
    if (this.autoConnect && (!targetState.runtime || !targetState.runtime.isConnected())) {
      await this.connectHost(targetState.hostId);
    }
    const runtime = targetState.runtime;
    if (!runtime || !runtime.isConnected()) {
      throw codedError("host_offline", `Host ${input.serverId} is offline`);
    }
    if (this.options.routeHandler) {
      return this.options.routeHandler(runtime, input);
    }

    let tracked!: TrackedRoute;
    const handle = createVirtualSessionRouteHandle(runtime, input, {
      serverId: targetState.serverId,
      getProviderOverrides: async () => {
        await this.syncHostConfig(false);
        return this.hostConfig.providerOverrides;
      },
      onClose: () => {
        this.activeRoutes.delete(tracked);
      },
    });
    tracked = {
      hostId: targetState.hostId,
      close: (code, message) => handle.close(code, message),
    };
    if (!input.signal.aborted && runtime.isConnected()) {
      this.activeRoutes.add(tracked);
    }
    return handle;
  }

  async close(): Promise<void> {
    if (this.closed) {
      return;
    }
    this.closed = true;
    this.clearWatcher();
    this.clearConfigWatcher();
    for (const route of Array.from(this.activeRoutes)) {
      route.close("host_offline", "SSH host provider is closing");
    }
    const runtimes: SshVirtualHostRuntime[] = [];
    for (const state of this.states.values()) {
      state.connectGen += 1;
      state.cancelGen += 1;
      this.clearRetryTimer(state, true);
      state.connecting = null;
      const rt = this.detachRuntime(state);
      if (rt) runtimes.push(rt);
      state.connectedAt = null;
      state.version = null;
      state.status = state.enabled ? "offline" : "disabled";
    }
    this.states.clear();
    this.hostFingerprints.clear();
    this.dispensersByFingerprint.clear();
    this.listeners.clear();
    if (activeProvidersByHome.get(this.homeKey) === this) {
      activeProvidersByHome.delete(this.homeKey);
    }
    await Promise.all(runtimes.map((rt) => rt.close().catch(() => {})));
  }
}

export function createExtSshVirtualHostProvider(
  options: SshConnectedHostsProviderOptions,
): SshConnectedHostsProvider {
  const provider = new SshConnectedHostsProvider({
    ...options,
    autoConnect: options.autoConnect ?? true,
  });
  activeProvidersByHome.set(path.resolve(options.home), provider);
  return provider;
}

export function getExtSshVirtualHostProvider(home: string): SshConnectedHostsProvider | undefined {
  return activeProvidersByHome.get(path.resolve(home));
}
