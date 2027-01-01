import { stat } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { EncryptedEnvelope, SshHostVfsConfig } from "../shared/contracts.js";
import type { SyncRouteEvalOptions, SyncRulePatch } from "../shared/sync-policy.js";

export type TotpAlgorithm = "SHA1" | "SHA256" | "SHA512";

export interface TotpConfigLike {
  readonly secret: Uint8Array;
  readonly algorithm: TotpAlgorithm;
  readonly digits: 6 | 8;
  readonly periodSeconds: number;
  readonly issuer?: string;
  readonly label?: string;
}

export interface CanonicalTotpRecordLike {
  readonly secretBase32: string;
  readonly algorithm: TotpAlgorithm;
  readonly digits: 6 | 8;
  readonly periodSeconds: number;
  readonly issuer?: string;
  readonly label?: string;
}

export interface TotpSnapshotLike {
  readonly code: string;
  readonly counter: number;
  readonly periodSeconds: number;
  readonly expiresAtMs: number;
  readonly remainingMs: number;
}

export interface StoreHostVfsConfigLike {
  readonly enabled: boolean;
  readonly parentMode: SshHostVfsConfig["parentMode"];
  readonly localWorkspaceBaseDir?: string;
  readonly siblingWhitelist?: readonly string[];
  readonly overlayPrefixes?: readonly string[];
  readonly dynamicSiblingPolicy?: SshHostVfsConfig["dynamicSiblingPolicy"];
  readonly syncPolicy?: SyncRulePatch;
  readonly roamingConfig?: SshHostVfsConfig["roamingConfig"];
  readonly maxCacheBytes?: number;
  readonly cipherPolicy?: SshHostVfsConfig["cipherPolicy"];
  readonly mcpAlias?: string;
}

export interface StoreHostPublicSummaryLike {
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
  readonly vfs: StoreHostVfsConfigLike;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface StoredSshHostRecordLike {
  readonly id: string;
  readonly label: string;
  readonly target: string;
  readonly hostKeyFingerprintSha256: string | null;
  readonly privateKeyOriginal: string | null;
  readonly privateKeyFormat: "ppk" | "openssh" | null;
  readonly privateKeyPassphrase: string | null;
  readonly password: string | null;
  readonly passwordAppendOtp: boolean;
  readonly totp: CanonicalTotpRecordLike | null;
  readonly vfs: StoreHostVfsConfigLike;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface UpsertSshHostStoreInput {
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
  readonly vfs?: Partial<StoreHostVfsConfigLike>;
}

export interface SshCredentialStoreLike {
  listHosts(): Promise<StoreHostPublicSummaryLike[]>;
  upsertHost(input: UpsertSshHostStoreInput): Promise<StoreHostPublicSummaryLike>;
  removeHost(hostId: string): Promise<void>;
  getHostRuntimeCredentials(hostId: string): Promise<{
    record: StoredSshHostRecordLike;
    openSshPrivateKeyPem: string | null;
    totpConfig: TotpConfigLike | null;
  }>;
  exportHostOtpAuthUri(hostId: string): Promise<string>;
  exportEncryptedBackup(
    backupPassword: string,
    hostIds?: readonly string[],
    kdfOverrides?: { memoryKiB?: number; passes?: number; parallelism?: number },
  ): Promise<EncryptedEnvelope>;
  importEncryptedBackup(
    envelope: EncryptedEnvelope,
    backupPassword: string,
    mode?: "merge" | "replace",
  ): Promise<StoreHostPublicSummaryLike[]>;
  getProjectSyncPatch(projectKey: string): Promise<SyncRulePatch | null>;
  upsertProjectSyncPatch(
    projectKey: string,
    patch: SyncRulePatch | null,
  ): Promise<SyncRulePatch | null>;
  listProjectSyncPatches(): Promise<Readonly<Record<string, SyncRulePatch>>>;
  resolveEffectiveSyncEvalOptions(params: {
    hostId: string;
    projectKey?: string;
    isDirectory?: boolean;
    isGitTracked?: boolean;
    caseInsensitive?: boolean;
  }): Promise<SyncRouteEvalOptions>;
}

export interface ExtSshHostModule {
  readonly SshCredentialStore: new (storeDir: string) => SshCredentialStoreLike;
  readonly computeTotpAt: (config: TotpConfigLike, timestampMs: number) => TotpSnapshotLike;
  readonly parseTotpInput: (input: string, options?: { accountHint?: string }) => TotpConfigLike;
  readonly formatOtpAuthUri: (input: TotpConfigLike | CanonicalTotpRecordLike) => string;
}

export interface ResolveEntryCandidatesOptions {
  readonly explicitEntry?: string;
  readonly cwd?: string;
  readonly argv1?: string;
}

export interface LoadHostModuleOptions extends ResolveEntryCandidatesOptions {
  readonly bypassCache?: boolean;
}

const HOST_ENTRY_SUFFIXES = [
  path.join("tether", "dist", "host", "index.js"),
  path.join("tether", "host", "dist", "index.js"),
  path.join("tether", "host", "src", "index.ts"),
  path.join("dist", "host", "index.js"),
  path.join("host", "dist", "index.js"),
  path.join("host", "src", "index.ts"),
] as const;

const cachedModules = new Map<string, ExtSshHostModule>();

function safeImportMetaUrl(): string | undefined {
  try {
    const candidate = typeof import.meta === "object" ? import.meta.url : undefined;
    return typeof candidate === "string" && candidate.startsWith("file:") ? candidate : undefined;
  } catch {
    return undefined;
  }
}

export function resolveDefaultSshHostsDir(options?: {
  readonly homeDir?: string;
  readonly storeDir?: string;
}): string {
  if (options?.storeDir?.trim()) {
    return path.resolve(options.storeDir.trim());
  }
  const homeDir =
    options?.homeDir?.trim() || process.env.PASEO_HOME?.trim() || path.join(os.homedir(), ".paseo");
  return path.join(path.resolve(homeDir), "ssh-hosts");
}

function collectAncestorCandidates(startDir: string, levels: number, out: string[]): void {
  let cursor = path.resolve(startDir);
  for (let depth = 0; depth <= levels; depth += 1) {
    for (const suffix of HOST_ENTRY_SUFFIXES) {
      out.push(path.join(cursor, suffix));
    }
    const parent = path.dirname(cursor);
    if (parent === cursor) break;
    cursor = parent;
  }
}

export function resolveExtSshHostEntryCandidates(
  options: ResolveEntryCandidatesOptions = {},
): string[] {
  const rawList: string[] = [];
  const explicit = options.explicitEntry?.trim() || process.env.PASEO_EXT_SSH_ENTRY?.trim();
  if (explicit) {
    rawList.push(path.resolve(explicit));
  }

  collectAncestorCandidates(options.cwd ?? process.cwd(), 8, rawList);

  const argv1 = (options.argv1 ?? process.argv[1])?.trim();
  if (argv1) {
    collectAncestorCandidates(path.dirname(path.resolve(argv1)), 8, rawList);
  }

  const metaUrl = safeImportMetaUrl();
  if (metaUrl) {
    const moduleDir = path.dirname(fileURLToPath(metaUrl));
    rawList.push(path.resolve(moduleDir, "..", "..", "dist", "host", "index.js"));
    rawList.push(path.resolve(moduleDir, "..", "..", "host", "dist", "index.js"));
    rawList.push(path.resolve(moduleDir, "..", "..", "host", "src", "index.ts"));
    rawList.push(path.resolve(moduleDir, "..", "..", "..", "tether", "dist", "host", "index.js"));
    rawList.push(path.resolve(moduleDir, "..", "..", "..", "tether", "host", "dist", "index.js"));
    rawList.push(path.resolve(moduleDir, "..", "..", "..", "tether", "host", "src", "index.ts"));
  }

  const seen = new Set<string>();
  const deduped: string[] = [];
  for (const item of rawList) {
    const resolved = path.resolve(item);
    if (seen.has(resolved)) continue;
    seen.add(resolved);
    deduped.push(resolved);
  }
  return deduped;
}

function isValidExtSshHostModule(value: unknown): value is ExtSshHostModule {
  if (typeof value !== "object" || value === null) return false;
  const record = value as Record<string, unknown>;
  return (
    typeof record.SshCredentialStore === "function" &&
    typeof record.computeTotpAt === "function" &&
    typeof record.parseTotpInput === "function" &&
    typeof record.formatOtpAuthUri === "function"
  );
}

async function isRegularFile(filePath: string): Promise<boolean> {
  const info = await stat(filePath).catch(() => null);
  return info?.isFile() === true;
}

export async function loadExtSshHostModule(
  options: LoadHostModuleOptions = {},
): Promise<ExtSshHostModule> {
  if (!options.explicitEntry?.trim()) {
    const embedded = (globalThis as Record<string, unknown>).__TETHER_EMBEDDED_HOST_MODULE__;
    if (isValidExtSshHostModule(embedded)) {
      return embedded;
    }
  }
  const candidates = resolveExtSshHostEntryCandidates(options);
  let lastError: unknown = null;

  for (const candidate of candidates) {
    if (!(await isRegularFile(candidate))) continue;
    if (!options.bypassCache) {
      const cached = cachedModules.get(candidate);
      if (cached) return cached;
    }
    try {
      const href = pathToFileURL(candidate).href;
      const loaded: unknown = await import(href);
      if (!isValidExtSshHostModule(loaded)) {
        lastError = new Error(`Module at ${candidate} is missing required SSH host exports`);
        continue;
      }
      cachedModules.set(candidate, loaded);
      return loaded;
    } catch (error) {
      lastError = error;
    }
  }

  const attempted = candidates.join(", ");
  throw new Error(
    `Unable to dynamically load tether host module from candidates: [${attempted}]`,
    lastError !== null ? { cause: lastError } : undefined,
  );
}

export function clearExtSshHostModuleCache(): void {
  cachedModules.clear();
}
