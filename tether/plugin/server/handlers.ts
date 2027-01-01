import { randomBytes } from "node:crypto";
import os from "node:os";
import path from "node:path";
import {
  type DeleteHostInput,
  type DeleteHostOutput,
  type EvaluateSyncPathInput,
  type EvaluateSyncPathOutput,
  type ExportBackupInput,
  type ExportBackupOutput,
  type ExportTotpUriInput,
  type ExportTotpUriOutput,
  type GetProjectSyncPatchInput,
  type GetProjectSyncPatchOutput,
  type ImportBackupInput,
  type ImportBackupOutput,
  type ListHostsInput,
  type ListHostsOutput,
  type MigrationExecutionSummary,
  type MigrationPlanResult,
  type PlanDirectoryMigrationInput,
  type PlanDirectoryMigrationOutput,
  type PreviewTotpInput,
  type PreviewTotpOutput,
  SshHostPublicSummarySchema,
  type SshHostVfsConfig,
  toContractSyncRulePatch,
  type UpsertHostInput,
  type UpsertHostOutput,
  type UpsertProjectSyncPatchInput,
  type UpsertProjectSyncPatchOutput,
} from "../shared/contracts.js";
import {
  evaluateSyncRouteWithTrace,
  SYNC_PRESET_GROUPS,
  type SyncRouteEvalOptions,
  type SyncRulePatch,
} from "../shared/sync-policy.js";
import {
  type ExtSshHostModule,
  loadExtSshHostModule,
  resolveDefaultSshHostsDir,
  type SshCredentialStoreLike,
  type StoreHostVfsConfigLike,
  type StoredSshHostRecordLike,
  type TotpConfigLike,
  type UpsertSshHostStoreInput,
} from "./host-bridge.js";

export interface LiveMigrationExecutorRequest {
  readonly migrationId: string;
  readonly hostId: string;
  readonly relPath: string;
  readonly direction: PlanDirectoryMigrationInput["direction"];
  readonly localBaseRoot?: string;
  readonly externalTargetPath: string | null;
  readonly keepSourceSnapshot: boolean;
  readonly explicitZstdLevel?: number;
}

export interface LiveMigrationExecutorResult {
  readonly migrationId?: string;
  readonly status: "completed" | "rolled_back";
  readonly execution: MigrationExecutionSummary;
  readonly error?: string;
  readonly warning?: string | null;
}

export type LiveMigrationExecutor = (
  request: LiveMigrationExecutorRequest,
) => Promise<LiveMigrationExecutorResult>;

interface LiveMigrationRuntimeLike {
  isConnected(): boolean;
  executeDirectoryMigration(input: {
    readonly migrationId?: string;
    readonly relPath: string;
    readonly direction: PlanDirectoryMigrationInput["direction"];
    readonly localBaseRoot?: string;
    readonly externalTargetPath?: string;
    readonly keepSourceSnapshot?: boolean;
    readonly explicitZstdLevel?: number;
  }): Promise<{
    readonly migrationId: string;
    readonly status: "completed" | "rolled_back";
    readonly execution: MigrationExecutionSummary;
    readonly error?: string;
  }>;
}

interface ExtSshHostModuleWithProvider extends ExtSshHostModule {
  getExtSshVirtualHostProvider?(home: string):
    | {
        getRuntime(idOrServerId: string): LiveMigrationRuntimeLike | undefined;
      }
    | undefined;
}

export interface SshPluginHandlersOptions {
  readonly homeDir?: string;
  readonly storeDir?: string;
  readonly explicitHostEntry?: string;
  readonly hostModule?: ExtSshHostModule;
  readonly store?: SshCredentialStoreLike;
  readonly migrationExecutor?: LiveMigrationExecutor;
  readonly now?: () => number;
}

export interface SshPluginHandlers {
  listHosts(input: ListHostsInput): Promise<ListHostsOutput>;
  upsertHost(input: UpsertHostInput): Promise<UpsertHostOutput>;
  deleteHost(input: DeleteHostInput): Promise<DeleteHostOutput>;
  previewTotp(input: PreviewTotpInput): Promise<PreviewTotpOutput>;
  exportTotpUri(input: ExportTotpUriInput): Promise<ExportTotpUriOutput>;
  exportBackup(input: ExportBackupInput): Promise<ExportBackupOutput>;
  importBackup(input: ImportBackupInput): Promise<ImportBackupOutput>;
  getProjectSyncPatch(input: GetProjectSyncPatchInput): Promise<GetProjectSyncPatchOutput>;
  upsertProjectSyncPatch(input: UpsertProjectSyncPatchInput): Promise<UpsertProjectSyncPatchOutput>;
  evaluateSyncPath(input: EvaluateSyncPathInput): Promise<EvaluateSyncPathOutput>;
  planDirectoryMigration(input: PlanDirectoryMigrationInput): Promise<PlanDirectoryMigrationOutput>;
  dispose(): void;
}

const BRAND_RE = new RegExp(["pa", "seo"].join(""), "iu");
const CONTROL_CHAR_RE = /\p{Cc}/u;
const DEFAULT_CASE_INSENSITIVE = process.platform === "win32" || process.platform === "darwin";
const WINDOWS_DRIVE_RE = /^[A-Za-z]:/u;
const FORBIDDEN_EXTERNAL_ROOTS = new Set([
  "/",
  "/etc",
  "/bin",
  "/sbin",
  "/usr",
  "/lib",
  "/lib64",
  "/proc",
  "/sys",
  "/dev",
  "/boot",
  "/run",
  "/var/run",
]);

function defaultPresetIds(): string[] {
  return SYNC_PRESET_GROUPS.filter((g) => g.defaultEnabled && !g.roamingOnly).map((g) => g.id);
}

function normalizeMigrationRelPath(raw: string): string {
  if (CONTROL_CHAR_RE.test(raw)) {
    throw new Error(
      `Migration relPath contains forbidden control character: ${JSON.stringify(raw)}`,
    );
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed.startsWith("/") || trimmed.startsWith("\\")) {
    throw new Error(`Invalid migration relPath: ${JSON.stringify(raw)}`);
  }
  if (trimmed.includes("\\") || trimmed.includes("\0") || WINDOWS_DRIVE_RE.test(trimmed)) {
    throw new Error(`Migration relPath contains forbidden character: ${JSON.stringify(raw)}`);
  }
  if (BRAND_RE.test(trimmed)) {
    throw new Error("Migration relPath must not reference host application brand");
  }
  const stripped = trimmed.replace(/\/+$/u, "");
  if (!stripped) {
    throw new Error("Migration relPath must not be empty");
  }
  const segments = stripped.split("/");
  for (const seg of segments) {
    if (!seg || seg === "." || seg === "..") {
      throw new Error(`Migration relPath contains invalid segment: ${JSON.stringify(raw)}`);
    }
  }
  return segments.join("/");
}

function isProtectedGitPath(relPath: string): boolean {
  const first = relPath.split("/")[0] ?? "";
  return first.replace(/[. ]+$/u, "").toLowerCase() === ".git";
}

function normalizeExternalTargetPath(raw: string): string {
  if (CONTROL_CHAR_RE.test(raw)) {
    throw new Error("externalTargetPath contains forbidden control character");
  }
  const trimmed = raw.trim();
  if (!trimmed || !trimmed.startsWith("/")) {
    throw new Error("externalTargetPath must be an absolute POSIX path");
  }
  if (trimmed.includes("\\") || trimmed.includes("\0")) {
    throw new Error("externalTargetPath contains forbidden character");
  }
  if (BRAND_RE.test(trimmed)) {
    throw new Error("externalTargetPath must not reference host application brand");
  }
  const segments = trimmed.split("/");
  const clean: string[] = [];
  for (const seg of segments) {
    if (!seg) continue;
    if (seg === "." || seg === "..") {
      throw new Error("externalTargetPath must not contain '.' or '..' segments");
    }
    clean.push(seg);
  }
  const normalized = clean.length === 0 ? "/" : `/${clean.join("/")}`;
  for (const forbidden of FORBIDDEN_EXTERNAL_ROOTS) {
    if (normalized === forbidden) {
      throw new Error(`externalTargetPath cannot target protected system path: ${normalized}`);
    }
    if (forbidden !== "/" && normalized.startsWith(`${forbidden}/`)) {
      throw new Error(`externalTargetPath cannot target protected system path: ${normalized}`);
    }
  }
  return normalized;
}

function mergeVfsConfig(
  existing: StoreHostVfsConfigLike | undefined,
  patch: Partial<SshHostVfsConfig> | undefined,
): Partial<StoreHostVfsConfigLike> | undefined {
  if (!existing && !patch) return undefined;
  return {
    ...existing,
    ...patch,
  };
}

function resolvePrivateKeyPassphrase(
  input: UpsertHostInput,
  existing: StoredSshHostRecordLike | null,
): string | null {
  if (input.privateKeyPassphrase !== undefined) {
    return input.privateKeyPassphrase;
  }
  if (input.privateKeyOriginal !== undefined) {
    return null;
  }
  return existing?.privateKeyPassphrase ?? null;
}

function foldSegmentForCompare(segment: string, caseInsensitive: boolean): string {
  return caseInsensitive ? segment.replace(/[. ]+$/u, "").toLowerCase() : segment;
}

function normalizeRuleForDescendantCheck(rawPattern: string, caseInsensitive: boolean): string {
  const trimmed = rawPattern.trim();
  const unescaped = trimmed.startsWith("./:") ? trimmed.slice(2) : trimmed;
  const stripped = unescaped.replace(/^\/+/u, "");
  return stripped
    .split("/")
    .map((seg) => foldSegmentForCompare(seg, caseInsensitive))
    .join("/");
}

function findDescendantLocalPrivateRule(
  relPath: string,
  evalOpts: SyncRouteEvalOptions,
): string | null {
  const caseInsensitive = Boolean(evalOpts.caseInsensitive);
  const prefix = `${relPath
    .split("/")
    .map((seg) => foldSegmentForCompare(seg, caseInsensitive))
    .join("/")}/`;
  const allPatches: SyncRulePatch[] = [];
  if (evalOpts.patches) allPatches.push(...evalOpts.patches);
  if (evalOpts.patch) allPatches.push(evalOpts.patch);

  for (const patch of allPatches) {
    for (const pattern of patch.localPrivate ?? []) {
      if (normalizeRuleForDescendantCheck(pattern, caseInsensitive).startsWith(prefix)) {
        return pattern;
      }
    }
    for (const rule of patch.orderedRules ?? []) {
      if (rule.mode !== "localPrivate") continue;
      if (normalizeRuleForDescendantCheck(rule.pattern, caseInsensitive).startsWith(prefix)) {
        return rule.pattern;
      }
    }
  }
  return null;
}

function buildUpsertPayload(
  input: UpsertHostInput,
  existing: StoredSshHostRecordLike | null,
  hostMod: ExtSshHostModule,
): UpsertSshHostStoreInput {
  const privateKeyOriginal =
    input.privateKeyOriginal !== undefined
      ? input.privateKeyOriginal
      : (existing?.privateKeyOriginal ?? null);
  const privateKeyPassphrase = resolvePrivateKeyPassphrase(input, existing);
  const password = input.password !== undefined ? input.password : (existing?.password ?? null);
  const passwordAppendOtp = input.passwordAppendOtp ?? existing?.passwordAppendOtp ?? false;

  let totpInput: string | null = null;
  if (input.totpInput !== undefined) {
    totpInput = input.totpInput;
  } else if (existing?.totp) {
    totpInput = hostMod.formatOtpAuthUri(existing.totp);
  }

  return {
    ...(input.id ? { id: input.id } : {}),
    label: input.label,
    target: input.target,
    ...(input.hostKeyFingerprintSha256 !== undefined
      ? { hostKeyFingerprintSha256: input.hostKeyFingerprintSha256 }
      : {}),
    privateKeyOriginal,
    privateKeyPassphrase,
    password,
    passwordAppendOtp,
    totpInput,
    ...(input.totpAccountHint !== undefined ? { totpAccountHint: input.totpAccountHint } : {}),
    vfs: mergeVfsConfig(existing?.vfs, input.vfs),
  };
}

function assertMigrationPathAllowed(
  relPath: string,
  evalOpts: SyncRouteEvalOptions,
): string | null {
  const evalAsDir = evaluateSyncRouteWithTrace(relPath, { ...evalOpts, isDirectory: true });
  const evalAsFile = evaluateSyncRouteWithTrace(relPath, { ...evalOpts, isDirectory: false });
  let blockedEval = null;
  if (evalAsDir.mode === "localPrivate") blockedEval = evalAsDir;
  else if (evalAsFile.mode === "localPrivate") blockedEval = evalAsFile;
  if (blockedEval) {
    throw new Error(
      `Refusing to migrate localPrivate path '${relPath}' (matched ${blockedEval.matchedPattern ?? blockedEval.matchedSource})`,
    );
  }
  const descendantRule = findDescendantLocalPrivateRule(relPath, evalOpts);
  if (descendantRule !== null) {
    throw new Error(
      `Refusing to migrate path '${relPath}' containing localPrivate rule '${descendantRule}'`,
    );
  }
  if (evalAsDir.yieldedByGitTracked || evalAsFile.yieldedByGitTracked) {
    return "路径当前因受 Git 跟踪保留双端同步，迁移后请确认工作区状态。";
  }
  return null;
}

function buildMigrationPhases(
  direction: PlanDirectoryMigrationInput["direction"],
  relPath: string,
  externalTargetPath: string | null,
): MigrationPlanResult["phases"] {
  let targetLabel = "本机托管旁路目录";
  if (direction === "ReleaseToExternalTarget") {
    targetLabel = `目标机外部目录 ${externalTargetPath}`;
  } else if (direction === "LocalBaseToRemoteOverlay") {
    targetLabel = "目标机本地直通目录";
  }
  return [
    {
      phase: 1,
      name: "后台流式预传",
      description: `经 Bulk 低优车道使用 zstd LDM 流式同步 ${relPath} 至 ${targetLabel} 临时区，不阻塞终端交互。`,
    },
    {
      phase: 2,
      name: "写屏障追平",
      description: `短暂暂停 ${relPath} 新写入，补传增量脏文件并重绑定已打开文件句柄。`,
    },
    {
      phase: 3,
      name: "校验并原子切换",
      description: "核对清单与 XXH3_128 摘要后原子翻转路由表并清理临时区；异常自动回滚。",
    },
  ];
}

function resolveBackends(direction: PlanDirectoryMigrationInput["direction"]): {
  sourceBackend: MigrationPlanResult["sourceBackend"];
  targetBackend: MigrationPlanResult["targetBackend"];
} {
  if (direction === "RemoteOverlayToLocalBase") {
    return { sourceBackend: "RemoteOverlay", targetBackend: "LocalBase" };
  }
  if (direction === "LocalBaseToRemoteOverlay") {
    return { sourceBackend: "LocalBase", targetBackend: "RemoteOverlay" };
  }
  return { sourceBackend: "LocalBase", targetBackend: "ExternalRemotePath" };
}

function resolveProviderHomeDir(options: SshPluginHandlersOptions): string {
  if (options.homeDir?.trim()) {
    return path.resolve(options.homeDir.trim());
  }
  if (options.storeDir?.trim()) {
    return path.dirname(path.resolve(options.storeDir.trim()));
  }
  const envHome = process.env.PASEO_HOME?.trim();
  if (envHome) {
    return path.resolve(envHome);
  }
  return path.join(os.homedir(), ".paseo");
}

function validateMigrationRequest(input: PlanDirectoryMigrationInput): {
  relPath: string;
  externalTargetPath: string | null;
} {
  const relPath = normalizeMigrationRelPath(input.relPath);
  if (isProtectedGitPath(relPath)) {
    throw new Error(`Refusing to migrate protected Git metadata path: ${relPath}`);
  }
  const isRelease = input.direction === "ReleaseToExternalTarget";
  if (isRelease) {
    if (!input.externalTargetPath?.trim()) {
      throw new Error("ReleaseToExternalTarget requires externalTargetPath");
    }
    return {
      relPath,
      externalTargetPath: normalizeExternalTargetPath(input.externalTargetPath),
    };
  }
  if (input.externalTargetPath !== undefined && input.externalTargetPath.trim() !== "") {
    throw new Error("externalTargetPath is only valid for ReleaseToExternalTarget");
  }
  return { relPath, externalTargetPath: null };
}

function buildMigrationBasePlan(params: {
  input: PlanDirectoryMigrationInput;
  relPath: string;
  externalTargetPath: string | null;
  warning: string | null;
  dryRun: boolean;
}): MigrationPlanResult {
  const { input, relPath, externalTargetPath, warning, dryRun } = params;
  const { sourceBackend, targetBackend } = resolveBackends(input.direction);
  const zstdStrategy = input.explicitZstdLevel
    ? `zstd --long (128 MiB LDM, 固定 L${input.explicitZstdLevel})`
    : "zstd --long (128 MiB LDM, 水位自适应 L3-L15)";
  return {
    migrationId: `mig_${randomBytes(6).toString("hex")}`,
    status: "planned",
    dryRun,
    relPath,
    direction: input.direction,
    sourceBackend,
    targetBackend,
    externalTargetPath,
    keepSourceSnapshot: input.keepSourceSnapshot ?? false,
    zstdStrategy,
    phases: buildMigrationPhases(input.direction, relPath, externalTargetPath),
    warning,
  };
}

function mergeMigrationWarning(
  baseWarning: string | null,
  extraWarning: string | null | undefined,
): string | null {
  const parts: string[] = [];
  if (baseWarning?.trim()) parts.push(baseWarning.trim());
  if (extraWarning?.trim()) {
    const clean = extraWarning.trim().replace(new RegExp(BRAND_RE.source, "giu"), "host");
    if (!parts.includes(clean)) parts.push(clean);
  }
  return parts.length > 0 ? parts.join("；") : null;
}

export function createSshPluginHandlers(options: SshPluginHandlersOptions = {}): SshPluginHandlers {
  const now = options.now ?? Date.now;
  let hostModulePromise: Promise<ExtSshHostModule> | null = options.hostModule
    ? Promise.resolve(options.hostModule)
    : null;
  let storeInstance: SshCredentialStoreLike | null = options.store ?? null;

  async function getHostModule(): Promise<ExtSshHostModule> {
    if (!hostModulePromise) {
      hostModulePromise = loadExtSshHostModule({ explicitEntry: options.explicitHostEntry });
    }
    return hostModulePromise;
  }

  async function getStore(): Promise<SshCredentialStoreLike> {
    if (storeInstance) return storeInstance;
    const hostMod = await getHostModule();
    const storeDir = resolveDefaultSshHostsDir({
      homeDir: options.homeDir,
      storeDir: options.storeDir,
    });
    storeInstance = new hostMod.SshCredentialStore(storeDir);
    return storeInstance;
  }

  async function findExistingHostRecord(
    store: SshCredentialStoreLike,
    hostId: string | undefined,
  ): Promise<StoredSshHostRecordLike | null> {
    if (!hostId) return null;
    const hosts = await store.listHosts();
    if (!hosts.some((h) => h.id === hostId)) return null;
    const runtime = await store.getHostRuntimeCredentials(hostId);
    return runtime.record;
  }

  async function resolveSyncEvalOptions(
    store: SshCredentialStoreLike | null,
    input: {
      hostId?: string;
      projectKey?: string;
      isDirectory?: boolean;
      isGitTracked?: boolean;
      caseInsensitive?: boolean;
      enabledPresetIds?: readonly string[];
      overridePatch?: SyncRulePatch;
      overridePatches?: readonly SyncRulePatch[];
    },
  ): Promise<SyncRouteEvalOptions> {
    let baseOpts: SyncRouteEvalOptions;
    if (input.hostId && store) {
      baseOpts = await store.resolveEffectiveSyncEvalOptions({
        hostId: input.hostId,
        projectKey: input.projectKey,
        isDirectory: input.isDirectory,
        isGitTracked: input.isGitTracked,
        caseInsensitive: input.caseInsensitive,
      });
    } else {
      const projectPatch =
        input.projectKey && store ? await store.getProjectSyncPatch(input.projectKey) : null;
      baseOpts = {
        isDirectory: input.isDirectory,
        isGitTracked: input.isGitTracked,
        caseInsensitive: input.caseInsensitive,
        ...(projectPatch?.enabledPresetIds !== undefined
          ? { enabledPresetIds: [...projectPatch.enabledPresetIds] }
          : {}),
        patches: projectPatch ? [projectPatch] : [],
      };
    }

    const extraPatches: SyncRulePatch[] = [
      ...(input.overridePatches ?? []),
      ...(input.overridePatch ? [input.overridePatch] : []),
    ];
    if (input.enabledPresetIds === undefined && extraPatches.length === 0) {
      return baseOpts;
    }
    const resolvedEnabledPresetIds =
      input.enabledPresetIds ??
      input.overridePatch?.enabledPresetIds ??
      input.overridePatches?.find((p) => p.enabledPresetIds !== undefined)?.enabledPresetIds ??
      baseOpts.enabledPresetIds;
    return {
      ...baseOpts,
      ...(resolvedEnabledPresetIds !== undefined
        ? { enabledPresetIds: [...resolvedEnabledPresetIds] }
        : {}),
      patches: [...(baseOpts.patches ?? []), ...extraPatches],
    };
  }

  async function executeLiveMigration(params: {
    migrationId: string;
    hostId: string;
    relPath: string;
    direction: PlanDirectoryMigrationInput["direction"];
    localBaseRoot: string;
    externalTargetPath: string | null;
    keepSourceSnapshot: boolean;
    explicitZstdLevel?: number;
  }): Promise<LiveMigrationExecutorResult> {
    if (options.migrationExecutor) {
      return options.migrationExecutor({
        migrationId: params.migrationId,
        hostId: params.hostId,
        relPath: params.relPath,
        direction: params.direction,
        localBaseRoot: params.localBaseRoot,
        externalTargetPath: params.externalTargetPath,
        keepSourceSnapshot: params.keepSourceSnapshot,
        ...(params.explicitZstdLevel !== undefined
          ? { explicitZstdLevel: params.explicitZstdLevel }
          : {}),
      });
    }
    const hostMod = (await getHostModule()) as ExtSshHostModuleWithProvider;
    const home = resolveProviderHomeDir(options);
    const runtime = hostMod.getExtSshVirtualHostProvider?.(home)?.getRuntime(params.hostId);
    if (!runtime || !runtime.isConnected()) {
      throw new Error(`SSH 主机 ${params.hostId} 当前未在线，无法执行实时热迁移，请先建立连接。`);
    }
    return runtime.executeDirectoryMigration({
      migrationId: params.migrationId,
      relPath: params.relPath,
      direction: params.direction,
      localBaseRoot: params.localBaseRoot,
      ...(params.externalTargetPath !== null
        ? { externalTargetPath: params.externalTargetPath }
        : {}),
      keepSourceSnapshot: params.keepSourceSnapshot,
      ...(params.explicitZstdLevel !== undefined
        ? { explicitZstdLevel: params.explicitZstdLevel }
        : {}),
    });
  }

  return {
    async listHosts(): Promise<ListHostsOutput> {
      const store = await getStore();
      const hosts = await store.listHosts();
      return { hosts: hosts.map((h) => SshHostPublicSummarySchema.parse(h)) };
    },

    async upsertHost(input: UpsertHostInput): Promise<UpsertHostOutput> {
      const hostMod = await getHostModule();
      const store = await getStore();
      const existing = await findExistingHostRecord(store, input.id);
      const summary = await store.upsertHost(buildUpsertPayload(input, existing, hostMod));
      return { host: SshHostPublicSummarySchema.parse(summary) };
    },

    async deleteHost(input: DeleteHostInput): Promise<DeleteHostOutput> {
      const store = await getStore();
      const existing = await store.listHosts();
      const found = existing.some((h) => h.id === input.hostId);
      if (!found) {
        return { deleted: false, hostId: input.hostId };
      }
      await store.removeHost(input.hostId);
      return { deleted: true, hostId: input.hostId };
    },

    async previewTotp(input: PreviewTotpInput): Promise<PreviewTotpOutput> {
      const hostMod = await getHostModule();
      const timestampMs = input.timestampMs ?? now();
      let config: TotpConfigLike;
      if (input.totpInput) {
        config = hostMod.parseTotpInput(input.totpInput, { accountHint: input.accountHint });
      } else if (input.hostId) {
        const store = await getStore();
        const creds = await store.getHostRuntimeCredentials(input.hostId);
        if (!creds.totpConfig) {
          throw new Error(`Host ${input.hostId} has no TOTP credential configured`);
        }
        config = creds.totpConfig;
      } else {
        throw new Error("Either hostId or totpInput is required for TOTP preview");
      }
      const snapshot = hostMod.computeTotpAt(config, timestampMs);
      return {
        code: snapshot.code,
        counter: snapshot.counter,
        periodSeconds: snapshot.periodSeconds,
        expiresAtMs: snapshot.expiresAtMs,
        remainingMs: snapshot.remainingMs,
        digits: config.digits,
        algorithm: config.algorithm,
      };
    },

    async exportTotpUri(input: ExportTotpUriInput): Promise<ExportTotpUriOutput> {
      const store = await getStore();
      const otpAuthUri = await store.exportHostOtpAuthUri(input.hostId);
      return { hostId: input.hostId, otpAuthUri };
    },

    async exportBackup(input: ExportBackupInput): Promise<ExportBackupOutput> {
      const store = await getStore();
      const hosts = await store.listHosts();
      const idSet = input.hostIds ? new Set(input.hostIds) : null;
      const hostCount = idSet ? hosts.filter((h) => idSet.has(h.id)).length : hosts.length;
      const projectPatches = await store.listProjectSyncPatches();
      const envelope = await store.exportEncryptedBackup(
        input.backupPassword,
        input.hostIds,
        input.kdfOverrides,
      );
      return {
        envelope,
        hostCount,
        projectPatchCount: Object.keys(projectPatches).length,
      };
    },

    async importBackup(input: ImportBackupInput): Promise<ImportBackupOutput> {
      const store = await getStore();
      const imported = await store.importEncryptedBackup(
        input.envelope,
        input.backupPassword,
        input.mode,
      );
      const allHosts = await store.listHosts();
      const projectPatches = await store.listProjectSyncPatches();
      return {
        importedHosts: imported.map((h) => SshHostPublicSummarySchema.parse(h)),
        totalHosts: allHosts.length,
        projectPatchCount: Object.keys(projectPatches).length,
      };
    },

    async getProjectSyncPatch(input: GetProjectSyncPatchInput): Promise<GetProjectSyncPatchOutput> {
      const store = await getStore();
      const patch = await store.getProjectSyncPatch(input.projectKey);
      return {
        projectKey: input.projectKey,
        patch: patch === null ? null : toContractSyncRulePatch(patch),
      };
    },

    async upsertProjectSyncPatch(
      input: UpsertProjectSyncPatchInput,
    ): Promise<UpsertProjectSyncPatchOutput> {
      const store = await getStore();
      const patch = await store.upsertProjectSyncPatch(input.projectKey, input.patch);
      return {
        projectKey: input.projectKey,
        patch: patch === null ? null : toContractSyncRulePatch(patch),
      };
    },

    async evaluateSyncPath(input: EvaluateSyncPathInput): Promise<EvaluateSyncPathOutput> {
      const store = await getStore();
      const evalOptions = await resolveSyncEvalOptions(store, input);
      const evaluation = evaluateSyncRouteWithTrace(input.path, evalOptions);
      const effectiveEnabledPresetIds =
        evalOptions.enabledPresetIds !== undefined
          ? [...evalOptions.enabledPresetIds]
          : defaultPresetIds();
      const trace = evaluation.trace.map((step) => {
        const entry: EvaluateSyncPathOutput["evaluation"]["trace"][number] = {
          sourceKind: step.sourceKind,
          sourceId: step.sourceId,
          pattern: step.pattern,
          mode: step.mode,
          applied: step.applied,
          reasonZh: step.reasonZh,
        };
        if (step.yieldedByGitTracked !== undefined) {
          entry.yieldedByGitTracked = step.yieldedByGitTracked;
        }
        return entry;
      });
      return {
        evaluation: {
          path: evaluation.path,
          mode: evaluation.mode,
          yieldedByGitTracked: evaluation.yieldedByGitTracked,
          matchedSource: evaluation.matchedSource,
          matchedPattern: evaluation.matchedPattern,
          trace,
        },
        effectiveEnabledPresetIds,
      };
    },

    async planDirectoryMigration(
      input: PlanDirectoryMigrationInput,
    ): Promise<PlanDirectoryMigrationOutput> {
      const { relPath, externalTargetPath } = validateMigrationRequest(input);
      const store = input.hostId || input.projectKey ? await getStore() : null;
      const evalOpts = await resolveSyncEvalOptions(store, {
        hostId: input.hostId,
        projectKey: input.projectKey,
        caseInsensitive: DEFAULT_CASE_INSENSITIVE,
        overridePatch: input.overridePatch,
      });
      const warning = assertMigrationPathAllowed(relPath, evalOpts);
      const dryRun = input.dryRun ?? true;
      const basePlan = buildMigrationBasePlan({
        input,
        relPath,
        externalTargetPath,
        warning,
        dryRun,
      });
      if (dryRun) {
        return basePlan;
      }
      const hostId = input.hostId?.trim();
      if (!hostId) {
        throw new Error("执行实时热迁移前请先选择目标 SSH 主机（缺少 hostId）。");
      }
      const resolvedStore = store ?? (await getStore());
      const hostSummary = (await resolvedStore.listHosts()).find((h) => h.id === hostId);
      const localBaseRoot =
        input.localRootPath?.trim() || hostSummary?.vfs.localWorkspaceBaseDir?.trim() || "";
      if (!localBaseRoot) {
        throw new Error(
          "执行实时热迁移前请配置本机工作区根目录（缺少 localRootPath 或 hostRecord.vfs.localWorkspaceBaseDir）。",
        );
      }
      if (CONTROL_CHAR_RE.test(localBaseRoot)) {
        throw new Error("localRootPath contains forbidden control character");
      }
      const execRes = await executeLiveMigration({
        migrationId: basePlan.migrationId,
        hostId,
        relPath,
        direction: input.direction,
        localBaseRoot,
        externalTargetPath,
        keepSourceSnapshot: basePlan.keepSourceSnapshot,
        explicitZstdLevel: input.explicitZstdLevel,
      });
      return {
        ...basePlan,
        migrationId: execRes.migrationId ?? basePlan.migrationId,
        status: execRes.status,
        dryRun: false,
        execution: execRes.execution,
        warning: mergeMigrationWarning(warning, execRes.warning ?? execRes.error),
      };
    },

    dispose(): void {
      if (!options.store) {
        storeInstance = null;
      }
      if (!options.hostModule) {
        hostModulePromise = null;
      }
    },
  };
}
