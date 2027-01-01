import { defineRpc, type RpcInput, type RpcOutput } from "@getpaseo/plugin";
import { z } from "zod";
import type { SyncRulePatch } from "./sync-policy.js";

export const SyncRouteModeSchema = z.enum(["sync", "serverOnly", "localPrivate"]);
export type SyncRouteModeContract = z.infer<typeof SyncRouteModeSchema>;

export const OrderedSyncRuleSchema = z.object({
  mode: SyncRouteModeSchema,
  pattern: z.string().min(1),
});

export const SyncRulePatchSchema = z.object({
  enabledPresetIds: z.array(z.string()).optional(),
  serverOnly: z.array(z.string()).optional(),
  syncOverride: z.array(z.string()).optional(),
  localPrivate: z.array(z.string()).optional(),
  orderedRules: z.array(OrderedSyncRuleSchema).optional(),
});
export type SyncRulePatchContract = z.infer<typeof SyncRulePatchSchema>;

export function toContractSyncRulePatch(patch: SyncRulePatch): SyncRulePatchContract {
  const out: SyncRulePatchContract = {};
  if (patch.enabledPresetIds !== undefined) out.enabledPresetIds = [...patch.enabledPresetIds];
  if (patch.serverOnly !== undefined) out.serverOnly = [...patch.serverOnly];
  if (patch.syncOverride !== undefined) out.syncOverride = [...patch.syncOverride];
  if (patch.localPrivate !== undefined) out.localPrivate = [...patch.localPrivate];
  if (patch.orderedRules !== undefined) {
    out.orderedRules = patch.orderedRules.map((rule) => ({
      mode: rule.mode,
      pattern: rule.pattern,
    }));
  }
  return out;
}

export const SyncRouteTraceStepSchema = z.object({
  sourceKind: z.enum(["default", "preset", "patch"]),
  sourceId: z.string(),
  pattern: z.string(),
  mode: SyncRouteModeSchema,
  applied: z.boolean(),
  yieldedByGitTracked: z.boolean().optional(),
  reasonZh: z.string(),
});

export const SyncRouteEvaluationSchema = z.object({
  path: z.string(),
  mode: SyncRouteModeSchema,
  yieldedByGitTracked: z.boolean(),
  matchedSource: z.string(),
  matchedPattern: z.string().nullable(),
  trace: z.array(SyncRouteTraceStepSchema),
});

export const SshParentModeSchema = z.enum(["virtual_sandbox", "real_parent", "repo_only"]);
export type SshParentMode = z.infer<typeof SshParentModeSchema>;

export const SshDynamicSiblingPolicySchema = z.enum(["local_sidecar", "remote_overlay"]);
export type SshDynamicSiblingPolicy = z.infer<typeof SshDynamicSiblingPolicySchema>;

export const SshCipherPolicySchema = z.enum([
  "auto",
  "aegis-128l",
  "chacha8-poly1305",
  "plaintext",
]);
export type SshCipherPolicy = z.infer<typeof SshCipherPolicySchema>;

export const SshHostRoamingConfigSchema = z.object({
  enabled: z.boolean(),
  localConfigBaseDir: z.string().optional(),
});

export const SshHostVfsConfigSchema = z.object({
  enabled: z.boolean(),
  parentMode: SshParentModeSchema,
  localWorkspaceBaseDir: z.string().optional(),
  siblingWhitelist: z.array(z.string()).optional(),
  overlayPrefixes: z.array(z.string()).optional(),
  dynamicSiblingPolicy: SshDynamicSiblingPolicySchema.optional(),
  syncPolicy: SyncRulePatchSchema.optional(),
  roamingConfig: SshHostRoamingConfigSchema.optional(),
  maxCacheBytes: z.number().int().positive().optional(),
  cipherPolicy: SshCipherPolicySchema.optional(),
  mcpAlias: z.string().min(1).optional(),
});
export type SshHostVfsConfig = z.infer<typeof SshHostVfsConfigSchema>;

export const SshHostPublicSummarySchema = z.strictObject({
  id: z.string().min(1),
  label: z.string(),
  target: z.string(),
  hostKeyFingerprintSha256: z.string().nullable(),
  hasPrivateKey: z.boolean(),
  privateKeyFormat: z.enum(["ppk", "openssh"]).nullable(),
  hasPassphrase: z.boolean(),
  hasPassword: z.boolean(),
  passwordAppendOtp: z.boolean(),
  hasTotp: z.boolean(),
  totpLabel: z.string().nullable(),
  totpIssuer: z.string().nullable(),
  vfs: SshHostVfsConfigSchema,
  createdAt: z.string(),
  updatedAt: z.string(),
});
export type SshHostPublicSummary = z.infer<typeof SshHostPublicSummarySchema>;

export const EncryptedEnvelopeSchema = z.object({
  version: z.literal(1),
  kdf: z.enum(["argon2id", "local-master-key"]),
  argon2: z
    .object({
      memoryKiB: z.number().int().positive(),
      passes: z.number().int().positive(),
      parallelism: z.number().int().positive(),
      saltBase64: z.string().min(1),
    })
    .optional(),
  ivBase64: z.string().min(1),
  tagBase64: z.string().min(1),
  ciphertextBase64: z.string().min(1),
});
export type EncryptedEnvelope = z.infer<typeof EncryptedEnvelopeSchema>;

export const MigrationDirectionSchema = z.enum([
  "RemoteOverlayToLocalBase",
  "LocalBaseToRemoteOverlay",
  "ReleaseToExternalTarget",
]);
export type MigrationDirection = z.infer<typeof MigrationDirectionSchema>;

export const MigrationPlanPhaseSchema = z.object({
  phase: z.number().int().min(1).max(3),
  name: z.string(),
  description: z.string(),
});

export const MigrationExecutionSummarySchema = z.object({
  filesTransferred: z.number().int().nonnegative(),
  bytesTransferred: z.number().int().nonnegative(),
  zstdLevelUsed: z.number().int().nonnegative(),
  manifestXxh3Hex: z.string().nullable(),
  warmedChunkCount: z.number().int().nonnegative(),
  routeFlippedTo: z.string().nullable(),
});
export type MigrationExecutionSummary = z.infer<typeof MigrationExecutionSummarySchema>;

export const MigrationPlanResultSchema = z.object({
  migrationId: z.string(),
  status: z.enum(["planned", "completed", "rolled_back"]),
  dryRun: z.boolean(),
  relPath: z.string(),
  direction: MigrationDirectionSchema,
  sourceBackend: z.enum(["LocalBase", "RemoteOverlay"]),
  targetBackend: z.enum(["LocalBase", "RemoteOverlay", "ExternalRemotePath"]),
  externalTargetPath: z.string().nullable(),
  keepSourceSnapshot: z.boolean(),
  zstdStrategy: z.string(),
  phases: z.array(MigrationPlanPhaseSchema),
  warning: z.string().nullable(),
  execution: MigrationExecutionSummarySchema.optional(),
});
export type MigrationPlanResult = z.infer<typeof MigrationPlanResultSchema>;

export const TotpPreviewResultSchema = z.object({
  code: z.string(),
  counter: z.number().int().nonnegative(),
  periodSeconds: z.number().int().positive(),
  expiresAtMs: z.number().nonnegative(),
  remainingMs: z.number().nonnegative(),
  digits: z.union([z.literal(6), z.literal(8)]),
  algorithm: z.enum(["SHA1", "SHA256", "SHA512"]),
});
export type TotpPreviewResult = z.infer<typeof TotpPreviewResultSchema>;

export const listHosts = defineRpc({
  name: "ssh.hosts.list",
  input: z.object({}),
  output: z.object({ hosts: z.array(SshHostPublicSummarySchema) }),
});

export const upsertHost = defineRpc({
  name: "ssh.hosts.upsert",
  input: z.object({
    id: z.string().min(1).optional(),
    label: z.string().default(""),
    target: z.string().min(1),
    hostKeyFingerprintSha256: z.string().nullable().optional(),
    privateKeyOriginal: z.string().nullable().optional(),
    privateKeyPassphrase: z.string().nullable().optional(),
    password: z.string().nullable().optional(),
    passwordAppendOtp: z.boolean().optional(),
    totpInput: z.string().nullable().optional(),
    totpAccountHint: z.string().optional(),
    vfs: SshHostVfsConfigSchema.partial().optional(),
  }),
  output: z.object({ host: SshHostPublicSummarySchema }),
});

export const deleteHost = defineRpc({
  name: "ssh.hosts.delete",
  input: z.object({ hostId: z.string().min(1) }),
  output: z.object({ deleted: z.boolean(), hostId: z.string() }),
});

export const previewTotp = defineRpc({
  name: "ssh.totp.preview",
  input: z.object({
    hostId: z.string().min(1).optional(),
    totpInput: z.string().min(1).optional(),
    accountHint: z.string().optional(),
    timestampMs: z.number().finite().nonnegative().optional(),
  }),
  output: TotpPreviewResultSchema,
});

export const exportTotpUri = defineRpc({
  name: "ssh.totp.export-uri",
  input: z.object({ hostId: z.string().min(1) }),
  output: z.object({ hostId: z.string(), otpAuthUri: z.string() }),
});

export const exportBackup = defineRpc({
  name: "ssh.backup.export",
  input: z.object({
    backupPassword: z.string().min(4),
    hostIds: z.array(z.string().min(1)).optional(),
    kdfOverrides: z
      .object({
        memoryKiB: z.number().int().positive().optional(),
        passes: z.number().int().positive().optional(),
        parallelism: z.number().int().positive().optional(),
      })
      .optional(),
  }),
  output: z.object({
    envelope: EncryptedEnvelopeSchema,
    hostCount: z.number().int().nonnegative(),
    projectPatchCount: z.number().int().nonnegative(),
  }),
});

export const importBackup = defineRpc({
  name: "ssh.backup.import",
  input: z.object({
    envelope: EncryptedEnvelopeSchema,
    backupPassword: z.string().min(1),
    mode: z.enum(["merge", "replace"]).default("merge"),
  }),
  output: z.object({
    importedHosts: z.array(SshHostPublicSummarySchema),
    totalHosts: z.number().int().nonnegative(),
    projectPatchCount: z.number().int().nonnegative(),
  }),
});

export const getProjectSyncPatch = defineRpc({
  name: "ssh.sync.get-project-patch",
  input: z.object({ projectKey: z.string().min(1) }),
  output: z.object({
    projectKey: z.string(),
    patch: SyncRulePatchSchema.nullable(),
  }),
});

export const upsertProjectSyncPatch = defineRpc({
  name: "ssh.sync.upsert-project-patch",
  input: z.object({
    projectKey: z.string().min(1),
    patch: SyncRulePatchSchema.nullable(),
  }),
  output: z.object({
    projectKey: z.string(),
    patch: SyncRulePatchSchema.nullable(),
  }),
});

export const evaluateSyncPath = defineRpc({
  name: "ssh.sync.evaluate-path",
  input: z.object({
    hostId: z.string().min(1).optional(),
    projectKey: z.string().min(1).optional(),
    path: z.string().min(1),
    isDirectory: z.boolean().optional(),
    isGitTracked: z.boolean().optional(),
    caseInsensitive: z.boolean().optional(),
    enabledPresetIds: z.array(z.string()).optional(),
    overridePatches: z.array(SyncRulePatchSchema).optional(),
    overridePatch: SyncRulePatchSchema.optional(),
  }),
  output: z.object({
    evaluation: SyncRouteEvaluationSchema,
    effectiveEnabledPresetIds: z.array(z.string()),
  }),
});

export const planDirectoryMigration = defineRpc({
  name: "ssh.migration.plan",
  input: z.object({
    hostId: z.string().min(1).optional(),
    projectKey: z.string().min(1).optional(),
    relPath: z.string().min(1),
    direction: MigrationDirectionSchema,
    localRootPath: z.string().min(1).optional(),
    externalTargetPath: z.string().optional(),
    keepSourceSnapshot: z.boolean().optional(),
    explicitZstdLevel: z.number().int().min(1).max(19).optional(),
    dryRun: z.boolean().optional(),
    overridePatch: SyncRulePatchSchema.optional(),
  }),
  output: MigrationPlanResultSchema,
});

export type ListHostsInput = RpcInput<typeof listHosts>;
export type ListHostsOutput = RpcOutput<typeof listHosts>;
export type UpsertHostInput = RpcInput<typeof upsertHost>;
export type UpsertHostOutput = RpcOutput<typeof upsertHost>;
export type DeleteHostInput = RpcInput<typeof deleteHost>;
export type DeleteHostOutput = RpcOutput<typeof deleteHost>;
export type PreviewTotpInput = RpcInput<typeof previewTotp>;
export type PreviewTotpOutput = RpcOutput<typeof previewTotp>;
export type ExportTotpUriInput = RpcInput<typeof exportTotpUri>;
export type ExportTotpUriOutput = RpcOutput<typeof exportTotpUri>;
export type ExportBackupInput = RpcInput<typeof exportBackup>;
export type ExportBackupOutput = RpcOutput<typeof exportBackup>;
export type ImportBackupInput = RpcInput<typeof importBackup>;
export type ImportBackupOutput = RpcOutput<typeof importBackup>;
export type GetProjectSyncPatchInput = RpcInput<typeof getProjectSyncPatch>;
export type GetProjectSyncPatchOutput = RpcOutput<typeof getProjectSyncPatch>;
export type UpsertProjectSyncPatchInput = RpcInput<typeof upsertProjectSyncPatch>;
export type UpsertProjectSyncPatchOutput = RpcOutput<typeof upsertProjectSyncPatch>;
export type EvaluateSyncPathInput = RpcInput<typeof evaluateSyncPath>;
export type EvaluateSyncPathOutput = RpcOutput<typeof evaluateSyncPath>;
export type PlanDirectoryMigrationInput = RpcInput<typeof planDirectoryMigration>;
export type PlanDirectoryMigrationOutput = RpcOutput<typeof planDirectoryMigration>;
