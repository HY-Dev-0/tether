import { createCipheriv, createDecipheriv, randomBytes, timingSafeEqual } from "node:crypto";
import * as nodeCrypto from "node:crypto";
import { chmod, mkdir, open, readFile, rename, rm } from "node:fs/promises";
import path from "node:path";
import {
  evaluateSyncRoute,
  type OrderedSyncRule,
  SYNC_PRESET_GROUPS,
  SyncPolicyError,
  type SyncRouteEvalOptions,
  type SyncRouteMode,
  type SyncRulePatch,
} from "../routing/sync-policy.js";
import { convertPuTTYPrivateKeyToOpenSsh, isPuTTYPrivateKey, PuTTYKeyError } from "./ppk.js";
import { parseSshBastionTarget } from "./target.js";
import {
  type CanonicalTotpRecord,
  formatOtpAuthUri,
  fromCanonicalTotpRecord,
  parseTotpInput,
  toCanonicalTotpRecord,
  type TotpConfig,
} from "./totp.js";

export type SshDynamicSiblingPolicy = "local_sidecar" | "remote_overlay";

export interface SshHostRoamingConfig {
  readonly enabled: boolean;
  readonly localConfigBaseDir?: string;
}

export interface ResolveEffectiveSyncEvalParams {
  readonly hostId: string;
  readonly projectKey?: string;
  readonly isDirectory?: boolean;
  readonly isGitTracked?: boolean;
  readonly caseInsensitive?: boolean;
}

export interface SshHostVfsConfig {
  readonly enabled: boolean;
  readonly parentMode: "virtual_sandbox" | "real_parent" | "repo_only";
  readonly localWorkspaceBaseDir?: string;
  readonly siblingWhitelist?: readonly string[];
  readonly overlayPrefixes?: readonly string[];
  readonly dynamicSiblingPolicy?: SshDynamicSiblingPolicy;
  readonly syncPolicy?: SyncRulePatch;
  readonly roamingConfig?: SshHostRoamingConfig;
  readonly maxCacheBytes?: number;
  readonly cipherPolicy?: "auto" | "aegis-128l" | "chacha8-poly1305" | "plaintext";
  readonly mcpAlias?: string;
}

export interface StoredSshHostRecord {
  readonly id: string;
  readonly label: string;
  readonly target: string;
  readonly hostKeyFingerprintSha256: string | null;
  readonly privateKeyOriginal: string | null;
  readonly privateKeyFormat: "ppk" | "openssh" | null;
  readonly privateKeyPassphrase: string | null;
  readonly password: string | null;
  readonly passwordAppendOtp: boolean;
  readonly totp: CanonicalTotpRecord | null;
  readonly vfs: SshHostVfsConfig;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface SshHostPublicSummary {
  readonly id: string;
  readonly label: string;
  readonly target: string;
  readonly hostKeyFingerprintSha256: string | null;
  readonly hasPrivateKey: boolean;
  readonly privateKeyFormat: "ppk" | "openssh" | null;
  readonly hasPassphrase: boolean;
  readonly hasPassword: boolean;
  readonly passwordAppendOtp: boolean;
  readonly hasTotp: boolean;
  readonly totpLabel: string | null;
  readonly totpIssuer: string | null;
  readonly vfs: SshHostVfsConfig;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface UpsertSshHostInput {
  readonly id?: string;
  readonly label: string;
  readonly target: string;
  readonly hostKeyFingerprintSha256?: string | null;
  readonly privateKeyOriginal?: string | null;
  readonly privateKeyPassphrase?: string | null;
  readonly password?: string | null;
  readonly passwordAppendOtp?: boolean;
  readonly totpInput?: string | null;
  readonly totpAccountHint?: string;
  readonly vfs?: Partial<SshHostVfsConfig>;
}

export interface EncryptedEnvelope {
  readonly version: 1;
  readonly kdf: "argon2id" | "local-master-key";
  readonly argon2?: {
    readonly memoryKiB: number;
    readonly passes: number;
    readonly parallelism: number;
    readonly saltBase64: string;
  };
  readonly ivBase64: string;
  readonly tagBase64: string;
  readonly ciphertextBase64: string;
}

export interface CredentialBackupPayload {
  readonly version: 1;
  readonly exportedAt: string;
  readonly hosts: readonly StoredSshHostRecord[];
  readonly projectSyncPatches?: Readonly<Record<string, SyncRulePatch>>;
}

export class CredentialStoreError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CredentialStoreError";
  }
}

interface NodeArgon2Params {
  readonly message: Buffer;
  readonly nonce: Buffer;
  readonly parallelism: number;
  readonly tagLength: number;
  readonly memory: number;
  readonly passes: number;
}

type NodeArgon2Fn = (
  algorithm: "argon2id",
  parameters: NodeArgon2Params,
  callback: (err: Error | null, derivedKey: Buffer) => void,
) => void;

const DEFAULT_BACKUP_ARGON2_MEMORY_KIB = 16_384;
const DEFAULT_BACKUP_ARGON2_PASSES = 3;
const DEFAULT_BACKUP_ARGON2_PARALLELISM = 1;
const MIN_BACKUP_ARGON2_MEMORY_KIB = 8192;
const MAX_BACKUP_ARGON2_MEMORY_KIB = 1_048_576;
const MIN_BACKUP_ARGON2_PASSES = 1;
const MAX_BACKUP_ARGON2_PASSES = 16;
const MIN_BACKUP_ARGON2_PARALLELISM = 1;
const MAX_BACKUP_ARGON2_PARALLELISM = 16;
const MIN_BACKUP_SALT_BYTES = 16;
const AES_GCM_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;
const MASTER_KEY_FILE = "master.key";
const VAULT_FILE = "vault.enc.json";
const BACKUP_AAD = Buffer.from("rtmux-ssh-credential-backup-v1", "utf8");
const VAULT_AAD = Buffer.from("rtmux-ssh-credential-vault-v1", "utf8");
const FORBIDDEN_BRAND_RE = /paseo/iu;
const VALID_SYNC_PRESET_IDS = new Set(SYNC_PRESET_GROUPS.map((group) => group.id));
const VALID_SYNC_ROUTE_MODES = new Set<SyncRouteMode>(["sync", "serverOnly", "localPrivate"]);
const FORBIDDEN_PROJECT_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const TRAVERSAL_SEGMENT_RE = /(?:^|[/,{])\.\.(?:[/,}]|$)/u;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function validateDynamicSiblingPolicy(raw: unknown): SshDynamicSiblingPolicy {
  if (raw === "local_sidecar" || raw === "remote_overlay") {
    return raw;
  }
  throw new CredentialStoreError(
    `Invalid vfs.dynamicSiblingPolicy: ${JSON.stringify(raw)} (expected "local_sidecar" or "remote_overlay")`,
  );
}

function validateRoamingConfig(raw: unknown): SshHostRoamingConfig {
  if (!isPlainRecord(raw) || typeof raw.enabled !== "boolean") {
    throw new CredentialStoreError("vfs.roamingConfig must be an object with boolean enabled");
  }
  if (raw.localConfigBaseDir === undefined) {
    return { enabled: raw.enabled };
  }
  if (typeof raw.localConfigBaseDir !== "string" || raw.localConfigBaseDir.includes("\0")) {
    throw new CredentialStoreError("vfs.roamingConfig.localConfigBaseDir must be a valid string");
  }
  const trimmed = raw.localConfigBaseDir.trim();
  if (!trimmed) {
    throw new CredentialStoreError("vfs.roamingConfig.localConfigBaseDir must not be blank");
  }
  return { enabled: raw.enabled, localConfigBaseDir: trimmed };
}

function validateSinglePattern(raw: unknown, fieldLabel: string): string {
  if (typeof raw !== "string") {
    throw new CredentialStoreError(`${fieldLabel} entries must be strings`);
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new CredentialStoreError(`${fieldLabel} must not contain empty patterns`);
  }
  if (trimmed.includes("\\") || trimmed.includes("\0")) {
    throw new CredentialStoreError(
      `${fieldLabel} contains forbidden character: ${JSON.stringify(raw)}`,
    );
  }
  if (TRAVERSAL_SEGMENT_RE.test(trimmed)) {
    throw new CredentialStoreError(
      `${fieldLabel} must not contain path traversal segments: ${JSON.stringify(raw)}`,
    );
  }
  return trimmed;
}

function validatePatternList(raw: unknown, fieldLabel: string): string[] {
  if (!Array.isArray(raw)) {
    throw new CredentialStoreError(`${fieldLabel} must be an array of strings`);
  }
  return raw.map((entry) => validateSinglePattern(entry, fieldLabel));
}

function validateOrderedRules(raw: unknown, contextLabel: string): OrderedSyncRule[] {
  if (!Array.isArray(raw)) {
    throw new CredentialStoreError(`${contextLabel}.orderedRules must be an array`);
  }
  const result: OrderedSyncRule[] = [];
  for (const entry of raw) {
    if (!isPlainRecord(entry)) {
      throw new CredentialStoreError(`${contextLabel}.orderedRules entries must be objects`);
    }
    if (
      typeof entry.mode !== "string" ||
      !VALID_SYNC_ROUTE_MODES.has(entry.mode as SyncRouteMode)
    ) {
      throw new CredentialStoreError(
        `Invalid ${contextLabel}.orderedRules mode: ${JSON.stringify(entry.mode)}`,
      );
    }
    result.push({
      mode: entry.mode as SyncRouteMode,
      pattern: validateSinglePattern(entry.pattern, `${contextLabel}.orderedRules[].pattern`),
    });
  }
  return result;
}

function validateEnabledPresetIds(raw: unknown, contextLabel: string): string[] {
  if (!Array.isArray(raw)) {
    throw new CredentialStoreError(`${contextLabel}.enabledPresetIds must be an array of strings`);
  }
  const result: string[] = [];
  for (const entry of raw) {
    if (typeof entry !== "string" || !VALID_SYNC_PRESET_IDS.has(entry)) {
      throw new CredentialStoreError(
        `Unknown preset id in ${contextLabel}.enabledPresetIds: ${JSON.stringify(entry)}`,
      );
    }
    result.push(entry);
  }
  return result;
}

function validateSyncPatchWithPolicyEngine(patch: SyncRulePatch, contextLabel: string): void {
  const hasGroupedRules =
    (patch.serverOnly?.length ?? 0) > 0 ||
    (patch.syncOverride?.length ?? 0) > 0 ||
    (patch.localPrivate?.length ?? 0) > 0;
  try {
    if (hasGroupedRules) {
      evaluateSyncRoute("probe.txt", {
        enabledPresetIds: [],
        patch: {
          ...(patch.serverOnly ? { serverOnly: patch.serverOnly } : {}),
          ...(patch.syncOverride ? { syncOverride: patch.syncOverride } : {}),
          ...(patch.localPrivate ? { localPrivate: patch.localPrivate } : {}),
        },
      });
    }
    if ((patch.orderedRules?.length ?? 0) > 0) {
      evaluateSyncRoute("probe.txt", {
        enabledPresetIds: [],
        patch: { orderedRules: patch.orderedRules },
      });
    }
  } catch (error) {
    if (error instanceof SyncPolicyError) {
      throw new CredentialStoreError(`Invalid ${contextLabel}: ${error.message}`);
    }
    throw error;
  }
}

function validateAndCloneSyncRulePatch(raw: unknown, contextLabel: string): SyncRulePatch {
  if (!isPlainRecord(raw)) {
    throw new CredentialStoreError(`${contextLabel} must be an object`);
  }
  const enabledPresetIds =
    raw.enabledPresetIds === undefined
      ? undefined
      : validateEnabledPresetIds(raw.enabledPresetIds, contextLabel);
  const serverOnly =
    raw.serverOnly === undefined
      ? undefined
      : validatePatternList(raw.serverOnly, `${contextLabel}.serverOnly`);
  const syncOverride =
    raw.syncOverride === undefined
      ? undefined
      : validatePatternList(raw.syncOverride, `${contextLabel}.syncOverride`);
  const localPrivate =
    raw.localPrivate === undefined
      ? undefined
      : validatePatternList(raw.localPrivate, `${contextLabel}.localPrivate`);
  const orderedRules =
    raw.orderedRules === undefined
      ? undefined
      : validateOrderedRules(raw.orderedRules, contextLabel);

  const patch: SyncRulePatch = {
    ...(enabledPresetIds !== undefined ? { enabledPresetIds } : {}),
    ...(serverOnly !== undefined ? { serverOnly } : {}),
    ...(syncOverride !== undefined ? { syncOverride } : {}),
    ...(localPrivate !== undefined ? { localPrivate } : {}),
    ...(orderedRules !== undefined ? { orderedRules } : {}),
  };
  validateSyncPatchWithPolicyEngine(patch, contextLabel);
  return patch;
}

function cloneSyncRulePatch(patch: SyncRulePatch): SyncRulePatch {
  return {
    ...(patch.enabledPresetIds !== undefined
      ? { enabledPresetIds: [...patch.enabledPresetIds] }
      : {}),
    ...(patch.serverOnly !== undefined ? { serverOnly: [...patch.serverOnly] } : {}),
    ...(patch.syncOverride !== undefined ? { syncOverride: [...patch.syncOverride] } : {}),
    ...(patch.localPrivate !== undefined ? { localPrivate: [...patch.localPrivate] } : {}),
    ...(patch.orderedRules !== undefined
      ? {
          orderedRules: patch.orderedRules.map((rule) => ({
            mode: rule.mode,
            pattern: rule.pattern,
          })),
        }
      : {}),
  };
}

function cloneVfsConfig(vfs: SshHostVfsConfig): SshHostVfsConfig {
  return {
    enabled: vfs.enabled,
    parentMode: vfs.parentMode,
    ...(vfs.localWorkspaceBaseDir !== undefined
      ? { localWorkspaceBaseDir: vfs.localWorkspaceBaseDir }
      : {}),
    ...(vfs.siblingWhitelist !== undefined ? { siblingWhitelist: [...vfs.siblingWhitelist] } : {}),
    ...(vfs.overlayPrefixes !== undefined ? { overlayPrefixes: [...vfs.overlayPrefixes] } : {}),
    ...(vfs.dynamicSiblingPolicy !== undefined
      ? { dynamicSiblingPolicy: vfs.dynamicSiblingPolicy }
      : {}),
    ...(vfs.syncPolicy !== undefined ? { syncPolicy: cloneSyncRulePatch(vfs.syncPolicy) } : {}),
    ...(vfs.roamingConfig !== undefined ? { roamingConfig: { ...vfs.roamingConfig } } : {}),
    ...(vfs.maxCacheBytes !== undefined ? { maxCacheBytes: vfs.maxCacheBytes } : {}),
    ...(vfs.cipherPolicy !== undefined ? { cipherPolicy: vfs.cipherPolicy } : {}),
    ...(vfs.mcpAlias !== undefined ? { mcpAlias: vfs.mcpAlias } : {}),
  };
}

function normalizeProjectKey(raw: unknown): string {
  if (typeof raw !== "string" || raw.includes("\0")) {
    throw new CredentialStoreError("projectKey must be a valid string without NUL bytes");
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new CredentialStoreError("projectKey must not be empty");
  }
  if (FORBIDDEN_PROJECT_KEYS.has(trimmed)) {
    throw new CredentialStoreError(`Forbidden projectKey: ${JSON.stringify(trimmed)}`);
  }
  return trimmed;
}

function validateAndCloneProjectSyncPatches(raw: unknown): Map<string, SyncRulePatch> {
  if (!isPlainRecord(raw)) {
    throw new CredentialStoreError("projectSyncPatches must be a plain object");
  }
  const result = new Map<string, SyncRulePatch>();
  for (const [rawKey, rawPatch] of Object.entries(raw)) {
    const key = normalizeProjectKey(rawKey);
    result.set(
      key,
      validateAndCloneSyncRulePatch(rawPatch, `projectSyncPatches[${JSON.stringify(key)}]`),
    );
  }
  return result;
}

function projectPatchesMapToRecord(
  map: ReadonlyMap<string, SyncRulePatch>,
): Record<string, SyncRulePatch> {
  const out: Record<string, SyncRulePatch> = {};
  for (const [key, patch] of map.entries()) {
    out[key] = cloneSyncRulePatch(patch);
  }
  return out;
}

function buildLegacyOverlayFallbackPatch(overlayPrefixes: readonly string[]): SyncRulePatch | null {
  const rules: string[] = [];
  for (const entry of overlayPrefixes) {
    const validated = validateSinglePattern(entry, "vfs.overlayPrefixes");
    const body = validated.replace(/^\/+|\/+$/gu, "");
    if (!body) {
      throw new CredentialStoreError(
        `vfs.overlayPrefixes entry has no target segment: ${JSON.stringify(entry)}`,
      );
    }
    rules.push(`/${body}/`);
  }
  if (rules.length === 0) {
    return null;
  }
  return validateAndCloneSyncRulePatch({ serverOnly: rules }, "vfs.overlayPrefixes");
}

function validateArgon2Params(
  memoryKiB: number,
  passes: number,
  parallelism: number,
  salt?: Buffer,
): void {
  if (
    !Number.isInteger(memoryKiB) ||
    memoryKiB < MIN_BACKUP_ARGON2_MEMORY_KIB ||
    memoryKiB > MAX_BACKUP_ARGON2_MEMORY_KIB
  ) {
    throw new CredentialStoreError(
      `Argon2 memoryKiB (${memoryKiB}) must be an integer between ${MIN_BACKUP_ARGON2_MEMORY_KIB} and ${MAX_BACKUP_ARGON2_MEMORY_KIB}`,
    );
  }
  if (
    !Number.isInteger(passes) ||
    passes < MIN_BACKUP_ARGON2_PASSES ||
    passes > MAX_BACKUP_ARGON2_PASSES
  ) {
    throw new CredentialStoreError(
      `Argon2 passes (${passes}) must be an integer between ${MIN_BACKUP_ARGON2_PASSES} and ${MAX_BACKUP_ARGON2_PASSES}`,
    );
  }
  if (
    !Number.isInteger(parallelism) ||
    parallelism < MIN_BACKUP_ARGON2_PARALLELISM ||
    parallelism > MAX_BACKUP_ARGON2_PARALLELISM
  ) {
    throw new CredentialStoreError(
      `Argon2 parallelism (${parallelism}) must be an integer between ${MIN_BACKUP_ARGON2_PARALLELISM} and ${MAX_BACKUP_ARGON2_PARALLELISM}`,
    );
  }
  if (salt !== undefined && salt.length < MIN_BACKUP_SALT_BYTES) {
    throw new CredentialStoreError(
      `Argon2 salt length (${salt.length}) must be at least ${MIN_BACKUP_SALT_BYTES} bytes`,
    );
  }
}

function validateMcpAlias(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new CredentialStoreError("vfs.mcpAlias must not be empty");
  }
  if (/\s/u.test(trimmed)) {
    throw new CredentialStoreError("vfs.mcpAlias must not contain whitespace");
  }
  if (FORBIDDEN_BRAND_RE.test(trimmed)) {
    throw new CredentialStoreError("vfs.mcpAlias must not reference the host application brand");
  }
  return trimmed;
}

function getArgon2(): NodeArgon2Fn {
  const fn = (nodeCrypto as unknown as { argon2?: unknown }).argon2;
  if (typeof fn !== "function") {
    throw new CredentialStoreError(
      "Runtime does not provide native crypto.argon2 required for encrypted credential packs",
    );
  }
  return fn as NodeArgon2Fn;
}

function deriveArgon2Key(
  passphrase: string,
  salt: Buffer,
  memoryKiB: number,
  passes: number,
  parallelism: number,
): Promise<Buffer> {
  validateArgon2Params(memoryKiB, passes, parallelism, salt);
  const argon2Fn = getArgon2();
  return new Promise((resolve, reject) => {
    try {
      argon2Fn(
        "argon2id",
        {
          message: Buffer.from(passphrase, "utf8"),
          nonce: salt,
          memory: memoryKiB,
          passes,
          parallelism,
          tagLength: 32,
        },
        (err, derived) => {
          if (err) {
            reject(
              err instanceof CredentialStoreError
                ? err
                : new CredentialStoreError(`Argon2 key derivation failed: ${err.message}`),
            );
            return;
          }
          resolve(derived);
        },
      );
    } catch (error) {
      reject(
        error instanceof CredentialStoreError
          ? error
          : new CredentialStoreError(
              `Argon2 key derivation failed: ${error instanceof Error ? error.message : String(error)}`,
            ),
      );
    }
  });
}

function encryptAesGcm(
  key: Buffer,
  aad: Buffer,
  plaintext: Buffer,
): {
  iv: Buffer;
  tag: Buffer;
  ciphertext: Buffer;
} {
  const iv = randomBytes(AES_GCM_IV_BYTES);
  const cipher = createCipheriv("aes-256-gcm", key, iv, { authTagLength: AES_GCM_TAG_BYTES });
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { iv, tag: cipher.getAuthTag(), ciphertext };
}

function decryptAesGcm(
  key: Buffer,
  aad: Buffer,
  iv: Buffer,
  tag: Buffer,
  ciphertext: Buffer,
): Buffer {
  if (iv.length !== AES_GCM_IV_BYTES || tag.length !== AES_GCM_TAG_BYTES) {
    throw new CredentialStoreError(
      "Failed to decrypt credential store (invalid AES-GCM IV or authentication tag length)",
    );
  }
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, iv, {
      authTagLength: AES_GCM_TAG_BYTES,
    });
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new CredentialStoreError(
      "Failed to decrypt credential store (wrong password or corrupted data)",
    );
  }
}

async function writePrivateFileAtomic(filePath: string, content: string): Promise<void> {
  const dir = path.dirname(filePath);
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const tmpPath = path.join(
    dir,
    `.${path.basename(filePath)}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`,
  );
  let handle: Awaited<ReturnType<typeof open>> | null = null;
  try {
    handle = await open(tmpPath, "wx", 0o600);
    await handle.writeFile(content, "utf8");
    await handle.sync();
    await handle.close();
    handle = null;
    await chmod(tmpPath, 0o600).catch(() => {});
    await rename(tmpPath, filePath);
  } catch (error) {
    if (handle) {
      await handle.close().catch(() => {});
    }
    await rm(tmpPath, { force: true });
    throw error;
  }
}

function defaultVfsConfig(patch?: Partial<SshHostVfsConfig>): SshHostVfsConfig {
  const base: SshHostVfsConfig = {
    enabled: patch?.enabled ?? false,
    parentMode: patch?.parentMode ?? "virtual_sandbox",
    ...(patch?.localWorkspaceBaseDir ? { localWorkspaceBaseDir: patch.localWorkspaceBaseDir } : {}),
    ...(patch?.siblingWhitelist ? { siblingWhitelist: [...patch.siblingWhitelist] } : {}),
    ...(patch?.overlayPrefixes ? { overlayPrefixes: [...patch.overlayPrefixes] } : {}),
    ...(patch?.maxCacheBytes !== undefined ? { maxCacheBytes: patch.maxCacheBytes } : {}),
    cipherPolicy: patch?.cipherPolicy ?? "auto",
    mcpAlias: patch?.mcpAlias === undefined ? "hostbridge" : validateMcpAlias(patch.mcpAlias),
  };
  return attachValidatedVfsDec012Fields(base, patch);
}

function attachValidatedVfsDec012Fields(
  base: SshHostVfsConfig,
  patch?: Partial<SshHostVfsConfig>,
): SshHostVfsConfig {
  const dynamicSiblingPolicy =
    patch?.dynamicSiblingPolicy === undefined
      ? undefined
      : validateDynamicSiblingPolicy(patch.dynamicSiblingPolicy);
  const syncPolicy =
    patch?.syncPolicy === undefined
      ? undefined
      : validateAndCloneSyncRulePatch(patch.syncPolicy, "vfs.syncPolicy");
  const roamingConfig =
    patch?.roamingConfig === undefined ? undefined : validateRoamingConfig(patch.roamingConfig);
  return {
    ...base,
    ...(dynamicSiblingPolicy !== undefined ? { dynamicSiblingPolicy } : {}),
    ...(syncPolicy !== undefined ? { syncPolicy } : {}),
    ...(roamingConfig !== undefined ? { roamingConfig } : {}),
  };
}

function toPublicSummary(record: StoredSshHostRecord): SshHostPublicSummary {
  return {
    id: record.id,
    label: record.label,
    target: record.target,
    hostKeyFingerprintSha256: record.hostKeyFingerprintSha256,
    hasPrivateKey: record.privateKeyOriginal !== null,
    privateKeyFormat: record.privateKeyFormat,
    hasPassphrase: record.privateKeyPassphrase !== null,
    hasPassword: record.password !== null,
    passwordAppendOtp: record.passwordAppendOtp,
    hasTotp: record.totp !== null,
    totpLabel: record.totp?.label ?? null,
    totpIssuer: record.totp?.issuer ?? null,
    vfs: cloneVfsConfig(record.vfs),
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
  };
}

async function normalizeAndVerifyPrivateKey(
  rawKey: string | null | undefined,
  passphrase: string | null | undefined,
): Promise<{
  original: string | null;
  format: "ppk" | "openssh" | null;
  openSshPem: string | null;
}> {
  if (!rawKey || rawKey.trim().length === 0) {
    return { original: null, format: null, openSshPem: null };
  }
  const trimmed = rawKey.trim();
  if (isPuTTYPrivateKey(trimmed)) {
    try {
      const converted = await convertPuTTYPrivateKeyToOpenSsh(trimmed, passphrase ?? undefined);
      return { original: `${trimmed}\n`, format: "ppk", openSshPem: converted };
    } catch (error) {
      if (error instanceof PuTTYKeyError) {
        throw new CredentialStoreError(`Invalid PPK key or passphrase: ${error.message}`);
      }
      throw error;
    }
  }
  return { original: `${trimmed}\n`, format: "openssh", openSshPem: `${trimmed}\n` };
}

async function validateImportedHostRecord(raw: unknown): Promise<{
  record: StoredSshHostRecord;
  openSshPem: string | null;
}> {
  if (typeof raw !== "object" || raw === null) {
    throw new CredentialStoreError("Invalid host record in credential backup");
  }
  const host = raw as StoredSshHostRecord;
  if (typeof host.id !== "string" || host.id.trim().length === 0) {
    throw new CredentialStoreError("Imported host record is missing a valid id");
  }
  if (typeof host.target !== "string") {
    throw new CredentialStoreError(`Imported host '${host.id}' is missing a valid target`);
  }
  const parsedTarget = parseSshBastionTarget(host.target);
  const totp = host.totp ? toCanonicalTotpRecord(fromCanonicalTotpRecord(host.totp)) : null;
  const verifiedKey = await normalizeAndVerifyPrivateKey(
    host.privateKeyOriginal,
    host.privateKeyPassphrase,
  );
  const vfs = defaultVfsConfig(host.vfs);
  const now = new Date().toISOString();

  return {
    record: {
      id: host.id.trim(),
      label:
        typeof host.label === "string" && host.label.trim().length > 0
          ? host.label.trim()
          : `${parsedTarget.username}@${parsedTarget.host}`,
      target: host.target.trim(),
      hostKeyFingerprintSha256:
        typeof host.hostKeyFingerprintSha256 === "string" &&
        host.hostKeyFingerprintSha256.trim().length > 0
          ? host.hostKeyFingerprintSha256.trim()
          : null,
      privateKeyOriginal: verifiedKey.original,
      privateKeyFormat: verifiedKey.format,
      privateKeyPassphrase:
        typeof host.privateKeyPassphrase === "string" ? host.privateKeyPassphrase : null,
      password: typeof host.password === "string" ? host.password : null,
      passwordAppendOtp: Boolean(host.passwordAppendOtp),
      totp,
      vfs,
      createdAt: typeof host.createdAt === "string" && host.createdAt ? host.createdAt : now,
      updatedAt: typeof host.updatedAt === "string" && host.updatedAt ? host.updatedAt : now,
    },
    openSshPem: verifiedKey.openSshPem,
  };
}

function parseMasterKeyHex(raw: string): Buffer {
  const hex = raw.trim();
  if (!/^[0-9a-f]{64}$/iu.test(hex)) {
    throw new CredentialStoreError("Invalid local master key format or length");
  }
  return Buffer.from(hex, "hex");
}

function generateHostId(): string {
  return `sh_${randomBytes(8).toString("hex")}`;
}

export class SshCredentialStore {
  private readonly dir: string;
  private readonly unlockedKeyCache = new Map<string, string>();
  private records: StoredSshHostRecord[] = [];
  private projectSyncPatches = new Map<string, SyncRulePatch>();
  private loaded = false;
  private opQueue: Promise<void> = Promise.resolve();

  constructor(storeDir: string) {
    this.dir = storeDir;
  }

  private runExclusive<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.opQueue.then(fn, fn);
    this.opQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  private async ensureMasterKey(): Promise<Buffer> {
    const keyPath = path.join(this.dir, MASTER_KEY_FILE);
    try {
      return parseMasterKeyHex(await readFile(keyPath, "utf8"));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
        throw error;
      }
    }

    await mkdir(this.dir, { recursive: true, mode: 0o700 });
    const created = randomBytes(32);
    let handle: Awaited<ReturnType<typeof open>> | null = null;
    try {
      handle = await open(keyPath, "wx", 0o600);
      await handle.writeFile(`${created.toString("hex")}\n`, "utf8");
      await handle.sync();
      await handle.close();
      handle = null;
      await chmod(keyPath, 0o600).catch(() => {});
      return created;
    } catch (error) {
      if (handle) {
        await handle.close().catch(() => {});
      }
      if ((error as NodeJS.ErrnoException).code === "EEXIST") {
        return parseMasterKeyHex(await readFile(keyPath, "utf8"));
      }
      await rm(keyPath, { force: true }).catch(() => {});
      throw error;
    }
  }

  private async loadUnlocked(): Promise<void> {
    const masterKey = await this.ensureMasterKey();
    const vaultPath = path.join(this.dir, VAULT_FILE);
    let raw: string;
    try {
      raw = await readFile(vaultPath, "utf8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        this.records = [];
        this.projectSyncPatches = new Map();
        this.loaded = true;
        return;
      }
      throw error;
    }
    const envelope = JSON.parse(raw) as EncryptedEnvelope;
    if (envelope.version !== 1 || envelope.kdf !== "local-master-key") {
      throw new CredentialStoreError("Unsupported local vault envelope format");
    }
    const plain = decryptAesGcm(
      masterKey,
      VAULT_AAD,
      Buffer.from(envelope.ivBase64, "base64"),
      Buffer.from(envelope.tagBase64, "base64"),
      Buffer.from(envelope.ciphertextBase64, "base64"),
    );
    const parsed = JSON.parse(plain.toString("utf8")) as {
      hosts?: StoredSshHostRecord[];
      projectSyncPatches?: unknown;
    };
    const nextProjectPatches =
      parsed.projectSyncPatches === undefined
        ? new Map<string, SyncRulePatch>()
        : validateAndCloneProjectSyncPatches(parsed.projectSyncPatches);
    this.records = Array.isArray(parsed.hosts) ? parsed.hosts : [];
    this.projectSyncPatches = nextProjectPatches;
    this.loaded = true;
  }

  load(): Promise<void> {
    return this.runExclusive(() => this.loadUnlocked());
  }

  private async ensureLoadedUnlocked(): Promise<void> {
    if (!this.loaded) {
      await this.loadUnlocked();
    }
  }

  private async persist(): Promise<void> {
    const masterKey = await this.ensureMasterKey();
    const vaultPayload = {
      version: 1,
      hosts: this.records,
      ...(this.projectSyncPatches.size > 0
        ? { projectSyncPatches: projectPatchesMapToRecord(this.projectSyncPatches) }
        : {}),
    };
    const plaintext = Buffer.from(JSON.stringify(vaultPayload), "utf8");
    const { iv, tag, ciphertext } = encryptAesGcm(masterKey, VAULT_AAD, plaintext);
    const envelope: EncryptedEnvelope = {
      version: 1,
      kdf: "local-master-key",
      ivBase64: iv.toString("base64"),
      tagBase64: tag.toString("base64"),
      ciphertextBase64: ciphertext.toString("base64"),
    };
    await writePrivateFileAtomic(
      path.join(this.dir, VAULT_FILE),
      JSON.stringify(envelope, null, 2),
    );
  }

  listHosts(): Promise<SshHostPublicSummary[]> {
    return this.runExclusive(async () => {
      await this.ensureLoadedUnlocked();
      return this.records.map(toPublicSummary);
    });
  }

  getProjectSyncPatch(projectKey: string): Promise<SyncRulePatch | null> {
    return this.runExclusive(async () => {
      await this.ensureLoadedUnlocked();
      const key = normalizeProjectKey(projectKey);
      const existing = this.projectSyncPatches.get(key);
      return existing ? cloneSyncRulePatch(existing) : null;
    });
  }

  upsertProjectSyncPatch(
    projectKey: string,
    patch: SyncRulePatch | null,
  ): Promise<SyncRulePatch | null> {
    return this.runExclusive(async () => {
      await this.ensureLoadedUnlocked();
      const key = normalizeProjectKey(projectKey);
      const validated =
        patch === null
          ? null
          : validateAndCloneSyncRulePatch(patch, `projectSyncPatches[${JSON.stringify(key)}]`);
      const prevPatches = this.projectSyncPatches;
      const nextPatches = new Map(this.projectSyncPatches);
      if (validated === null) {
        nextPatches.delete(key);
      } else {
        nextPatches.set(key, validated);
      }
      this.projectSyncPatches = nextPatches;
      try {
        await this.persist();
      } catch (error) {
        this.projectSyncPatches = prevPatches;
        throw error;
      }
      return validated ? cloneSyncRulePatch(validated) : null;
    });
  }

  listProjectSyncPatches(): Promise<Readonly<Record<string, SyncRulePatch>>> {
    return this.runExclusive(async () => {
      await this.ensureLoadedUnlocked();
      return projectPatchesMapToRecord(this.projectSyncPatches);
    });
  }

  resolveEffectiveSyncEvalOptions(
    params: ResolveEffectiveSyncEvalParams,
  ): Promise<SyncRouteEvalOptions> {
    return this.runExclusive(async () => {
      await this.ensureLoadedUnlocked();
      const host = this.records.find((r) => r.id === params.hostId);
      if (!host) {
        throw new CredentialStoreError(`Unknown SSH host id: ${params.hostId}`);
      }
      let hostPatch: SyncRulePatch | null = null;
      if (host.vfs.syncPolicy !== undefined) {
        hostPatch = cloneSyncRulePatch(host.vfs.syncPolicy);
      } else if (host.vfs.overlayPrefixes && host.vfs.overlayPrefixes.length > 0) {
        hostPatch = buildLegacyOverlayFallbackPatch(host.vfs.overlayPrefixes);
      }

      let projectPatch: SyncRulePatch | null = null;
      if (params.projectKey !== undefined) {
        const key = normalizeProjectKey(params.projectKey);
        const found = this.projectSyncPatches.get(key);
        projectPatch = found ? cloneSyncRulePatch(found) : null;
      }

      const patches: SyncRulePatch[] = [];
      if (hostPatch) {
        patches.push(hostPatch);
      }
      if (projectPatch) {
        patches.push(projectPatch);
      }
      const enabledPresetIds = projectPatch?.enabledPresetIds ?? hostPatch?.enabledPresetIds;

      return {
        ...(params.isDirectory !== undefined ? { isDirectory: params.isDirectory } : {}),
        ...(params.isGitTracked !== undefined ? { isGitTracked: params.isGitTracked } : {}),
        ...(params.caseInsensitive !== undefined
          ? { caseInsensitive: params.caseInsensitive }
          : {}),
        ...(enabledPresetIds !== undefined ? { enabledPresetIds: [...enabledPresetIds] } : {}),
        patches,
      };
    });
  }

  upsertHost(input: UpsertSshHostInput): Promise<SshHostPublicSummary> {
    return this.runExclusive(async () => {
      await this.ensureLoadedUnlocked();
      const parsedTarget = parseSshBastionTarget(input.target);
      const id = input.id?.trim() || generateHostId();
      const existing = this.records.find((r) => r.id === id);
      const now = new Date().toISOString();
      const vfs = defaultVfsConfig(input.vfs);

      const verifiedKey = await normalizeAndVerifyPrivateKey(
        input.privateKeyOriginal,
        input.privateKeyPassphrase,
      );
      let totp: CanonicalTotpRecord | null = null;
      if (input.totpInput && input.totpInput.trim().length > 0) {
        const cfg = parseTotpInput(input.totpInput, {
          accountHint: input.totpAccountHint ?? parsedTarget.username,
        });
        totp = toCanonicalTotpRecord(cfg);
      }

      const nextTarget = input.target.trim();
      let hostKeyFingerprintSha256: string | null;
      if (input.hostKeyFingerprintSha256 !== undefined) {
        hostKeyFingerprintSha256 = input.hostKeyFingerprintSha256?.trim() || null;
      } else if (existing && existing.target === nextTarget) {
        hostKeyFingerprintSha256 = existing.hostKeyFingerprintSha256;
      } else {
        hostKeyFingerprintSha256 = null;
      }

      const record: StoredSshHostRecord = {
        id,
        label: input.label.trim() || `${parsedTarget.username}@${parsedTarget.host}`,
        target: nextTarget,
        hostKeyFingerprintSha256,
        privateKeyOriginal: verifiedKey.original,
        privateKeyFormat: verifiedKey.format,
        privateKeyPassphrase: input.privateKeyPassphrase ?? null,
        password: input.password ?? null,
        passwordAppendOtp: input.passwordAppendOtp ?? false,
        totp,
        vfs,
        createdAt: existing?.createdAt ?? now,
        updatedAt: now,
      };

      const nextRecords = [...this.records];
      const idx = nextRecords.findIndex((r) => r.id === id);
      if (idx === -1) {
        nextRecords.push(record);
      } else {
        nextRecords[idx] = record;
      }
      const prevRecords = this.records;
      this.records = nextRecords;
      try {
        await this.persist();
      } catch (error) {
        this.records = prevRecords;
        throw error;
      }

      if (verifiedKey.openSshPem) {
        this.unlockedKeyCache.set(id, verifiedKey.openSshPem);
      } else {
        this.unlockedKeyCache.delete(id);
      }
      return toPublicSummary(record);
    });
  }

  private async getHostRuntimeCredentialsUnlocked(hostId: string): Promise<{
    record: StoredSshHostRecord;
    openSshPrivateKeyPem: string | null;
    totpConfig: TotpConfig | null;
  }> {
    await this.ensureLoadedUnlocked();
    const record = this.records.find((r) => r.id === hostId);
    if (!record) {
      throw new CredentialStoreError(`Unknown SSH host id: ${hostId}`);
    }
    let openSshPem = this.unlockedKeyCache.get(hostId) ?? null;
    if (!openSshPem && record.privateKeyOriginal) {
      const verified = await normalizeAndVerifyPrivateKey(
        record.privateKeyOriginal,
        record.privateKeyPassphrase,
      );
      openSshPem = verified.openSshPem;
      if (openSshPem) {
        this.unlockedKeyCache.set(hostId, openSshPem);
      }
    }
    const totpConfig = record.totp ? fromCanonicalTotpRecord(record.totp) : null;
    return {
      record: { ...record, vfs: cloneVfsConfig(record.vfs) },
      openSshPrivateKeyPem: openSshPem,
      totpConfig,
    };
  }

  getHostRuntimeCredentials(hostId: string): Promise<{
    record: StoredSshHostRecord;
    openSshPrivateKeyPem: string | null;
    totpConfig: TotpConfig | null;
  }> {
    return this.runExclusive(() => this.getHostRuntimeCredentialsUnlocked(hostId));
  }

  verifyHostKeyPin(hostId: string, fingerprintSha256: string): Promise<boolean> {
    return this.runExclusive(async () => {
      await this.ensureLoadedUnlocked();
      const idx = this.records.findIndex((r) => r.id === hostId);
      if (idx === -1) {
        throw new CredentialStoreError(`Unknown SSH host id: ${hostId}`);
      }
      const record = this.records[idx]!;
      if (!record.hostKeyFingerprintSha256) {
        const prevRecords = this.records;
        const nextRecords = [...this.records];
        nextRecords[idx] = {
          ...record,
          hostKeyFingerprintSha256: fingerprintSha256,
          updatedAt: new Date().toISOString(),
        };
        this.records = nextRecords;
        try {
          await this.persist();
        } catch (error) {
          this.records = prevRecords;
          throw error;
        }
        return true;
      }
      const expected = Buffer.from(record.hostKeyFingerprintSha256, "utf8");
      const actual = Buffer.from(fingerprintSha256, "utf8");
      return expected.length === actual.length && timingSafeEqual(expected, actual);
    });
  }

  removeHost(hostId: string): Promise<void> {
    return this.runExclusive(async () => {
      await this.ensureLoadedUnlocked();
      const prevRecords = this.records;
      this.records = this.records.filter((r) => r.id !== hostId);
      try {
        await this.persist();
      } catch (error) {
        this.records = prevRecords;
        throw error;
      }
      this.unlockedKeyCache.delete(hostId);
    });
  }

  exportHostOtpAuthUri(hostId: string): Promise<string> {
    return this.runExclusive(async () => {
      await this.ensureLoadedUnlocked();
      const record = this.records.find((r) => r.id === hostId);
      if (!record?.totp) {
        throw new CredentialStoreError(`Host ${hostId} has no TOTP credential configured`);
      }
      return formatOtpAuthUri(record.totp);
    });
  }

  exportHostPrivateKey(
    hostId: string,
    format: "original" | "openssh",
  ): Promise<{ content: string; format: "ppk" | "openssh" }> {
    return this.runExclusive(async () => {
      const runtime = await this.getHostRuntimeCredentialsUnlocked(hostId);
      if (!runtime.record.privateKeyOriginal || !runtime.record.privateKeyFormat) {
        throw new CredentialStoreError(`Host ${hostId} has no private key stored`);
      }
      if (format === "original") {
        return {
          content: runtime.record.privateKeyOriginal,
          format: runtime.record.privateKeyFormat,
        };
      }
      if (!runtime.openSshPrivateKeyPem) {
        throw new CredentialStoreError(`Failed to export OpenSSH key for host ${hostId}`);
      }
      return { content: runtime.openSshPrivateKeyPem, format: "openssh" };
    });
  }

  exportEncryptedBackup(
    backupPassword: string,
    hostIds?: readonly string[],
    kdfOverrides?: { memoryKiB?: number; passes?: number; parallelism?: number },
  ): Promise<EncryptedEnvelope> {
    return this.runExclusive(async () => {
      await this.ensureLoadedUnlocked();
      if (!backupPassword || backupPassword.length < 4) {
        throw new CredentialStoreError("Backup password must be at least 4 characters long");
      }
      const idSet = hostIds ? new Set(hostIds) : null;
      const hosts: StoredSshHostRecord[] = [];
      for (const record of this.records) {
        if (idSet && !idSet.has(record.id)) continue;
        hosts.push({
          ...record,
          vfs: cloneVfsConfig(record.vfs),
        });
      }
      const payload: CredentialBackupPayload = {
        version: 1,
        exportedAt: new Date().toISOString(),
        hosts,
        ...(this.projectSyncPatches.size > 0
          ? { projectSyncPatches: projectPatchesMapToRecord(this.projectSyncPatches) }
          : {}),
      };

      const memoryKiB = kdfOverrides?.memoryKiB ?? DEFAULT_BACKUP_ARGON2_MEMORY_KIB;
      const passes = kdfOverrides?.passes ?? DEFAULT_BACKUP_ARGON2_PASSES;
      const parallelism = kdfOverrides?.parallelism ?? DEFAULT_BACKUP_ARGON2_PARALLELISM;
      const salt = randomBytes(MIN_BACKUP_SALT_BYTES);
      validateArgon2Params(memoryKiB, passes, parallelism, salt);
      const key = await deriveArgon2Key(backupPassword, salt, memoryKiB, passes, parallelism);
      const { iv, tag, ciphertext } = encryptAesGcm(
        key,
        BACKUP_AAD,
        Buffer.from(JSON.stringify(payload), "utf8"),
      );

      return {
        version: 1,
        kdf: "argon2id",
        argon2: {
          memoryKiB,
          passes,
          parallelism,
          saltBase64: salt.toString("base64"),
        },
        ivBase64: iv.toString("base64"),
        tagBase64: tag.toString("base64"),
        ciphertextBase64: ciphertext.toString("base64"),
      };
    });
  }

  importEncryptedBackup(
    envelope: EncryptedEnvelope,
    backupPassword: string,
    mode: "merge" | "replace" = "merge",
  ): Promise<SshHostPublicSummary[]> {
    return this.runExclusive(async () => {
      await this.ensureLoadedUnlocked();
      if (envelope.version !== 1 || envelope.kdf !== "argon2id" || !envelope.argon2) {
        throw new CredentialStoreError("Unsupported encrypted backup envelope format");
      }
      const salt = Buffer.from(envelope.argon2.saltBase64, "base64");
      validateArgon2Params(
        envelope.argon2.memoryKiB,
        envelope.argon2.passes,
        envelope.argon2.parallelism,
        salt,
      );
      const key = await deriveArgon2Key(
        backupPassword,
        salt,
        envelope.argon2.memoryKiB,
        envelope.argon2.passes,
        envelope.argon2.parallelism,
      );
      const plaintext = decryptAesGcm(
        key,
        BACKUP_AAD,
        Buffer.from(envelope.ivBase64, "base64"),
        Buffer.from(envelope.tagBase64, "base64"),
        Buffer.from(envelope.ciphertextBase64, "base64"),
      );
      const payload = JSON.parse(plaintext.toString("utf8")) as CredentialBackupPayload;
      if (payload.version !== 1 || !Array.isArray(payload.hosts)) {
        throw new CredentialStoreError("Invalid decrypted credential backup payload");
      }

      // Stage and validate every record and project sync patch before touching in-memory state or caches.
      const stagedEntries: Array<{ record: StoredSshHostRecord; openSshPem: string | null }> = [];
      for (const host of payload.hosts) {
        stagedEntries.push(await validateImportedHostRecord(host));
      }
      const stagedProjectPatches =
        payload.projectSyncPatches === undefined
          ? new Map<string, SyncRulePatch>()
          : validateAndCloneProjectSyncPatches(payload.projectSyncPatches);

      const nextRecords = mode === "replace" ? [] : [...this.records];
      for (const entry of stagedEntries) {
        const idx = nextRecords.findIndex((r) => r.id === entry.record.id);
        if (idx === -1) {
          nextRecords.push(entry.record);
        } else {
          nextRecords[idx] = entry.record;
        }
      }
      const nextProjectPatches =
        mode === "replace"
          ? new Map(stagedProjectPatches)
          : new Map([...this.projectSyncPatches, ...stagedProjectPatches]);

      const prevRecords = this.records;
      const prevProjectPatches = this.projectSyncPatches;
      this.records = nextRecords;
      this.projectSyncPatches = nextProjectPatches;
      try {
        await this.persist();
      } catch (error) {
        this.records = prevRecords;
        this.projectSyncPatches = prevProjectPatches;
        throw error;
      }

      if (mode === "replace") {
        this.unlockedKeyCache.clear();
      }
      for (const entry of stagedEntries) {
        if (entry.openSshPem) {
          this.unlockedKeyCache.set(entry.record.id, entry.openSshPem);
        } else {
          this.unlockedKeyCache.delete(entry.record.id);
        }
      }
      return stagedEntries.map((entry) => toPublicSummary(entry.record));
    });
  }
}
