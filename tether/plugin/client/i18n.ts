import { defineTranslations, useTranslation } from "@getpaseo/plugin/client";
import type {
  MigrationDirection,
  MigrationPlanResult,
  SshCipherPolicy,
  SshDynamicSiblingPolicy,
  SshParentMode,
} from "../shared/contracts.js";
import {
  SyncPolicyParseError,
  type SyncPresetGroup,
  type SyncRouteMode,
  type SyncRouteTraceStep,
} from "../shared/sync-policy.js";
import ar from "./locales/ar.json";
import en from "./locales/en.json";
import es from "./locales/es.json";
import fr from "./locales/fr.json";
import ja from "./locales/ja.json";
import ko from "./locales/ko.json";
import ptBR from "./locales/pt-BR.json";
import ru from "./locales/ru.json";
import zhCN from "./locales/zh-CN.json";

export const tetherPluginTranslations = defineTranslations({
  resources: {
    en,
    "zh-CN": zhCN,
    ja,
    ko,
    es,
    fr,
    "pt-BR": ptBR,
    ru,
    ar,
  },
});

export function useTetherPluginTranslation() {
  return useTranslation(tetherPluginTranslations);
}

export type TetherTranslator = ReturnType<typeof useTetherPluginTranslation>["t"];

const SERVER_ERROR_MISSING_HOST_ID =
  "\u6267\u884C\u5B9E\u65F6\u70ED\u8FC1\u79FB\u524D\u8BF7\u5148\u9009\u62E9\u76EE\u6807 SSH \u4E3B\u673A\uFF08\u7F3A\u5C11 hostId\uFF09\u3002";
const SERVER_ERROR_MISSING_LOCAL_ROOT =
  "\u6267\u884C\u5B9E\u65F6\u70ED\u8FC1\u79FB\u524D\u8BF7\u914D\u7F6E\u672C\u673A\u5DE5\u4F5C\u533A\u6839\u76EE\u5F55\uFF08\u7F3A\u5C11 localRootPath \u6216 hostRecord.vfs.localWorkspaceBaseDir\uFF09\u3002";
const SERVER_ERROR_HOST_OFFLINE_RE =
  /^SSH \u4E3B\u673A .+ \u5F53\u524D\u672A\u5728\u7EBF\uFF0C\u65E0\u6CD5\u6267\u884C\u5B9E\u65F6\u70ED\u8FC1\u79FB\uFF0C\u8BF7\u5148\u5EFA\u7ACB\u8FDE\u63A5\u3002$/u;
const SERVER_WARNING_SEPARATOR = "\uFF1B";
const SERVER_WARNING_GIT_TRACKED =
  "\u8DEF\u5F84\u5F53\u524D\u56E0\u53D7 Git \u8DDF\u8E2A\u4FDD\u7559\u53CC\u7AEF\u540C\u6B65\uFF0C\u8FC1\u79FB\u540E\u8BF7\u786E\u8BA4\u5DE5\u4F5C\u533A\u72B6\u6001\u3002";
const SERVER_WARNING_ROLLBACK =
  "\u8FC1\u79FB\u6458\u8981\u6821\u9A8C\u5931\u8D25\uFF0C\u5DF2\u81EA\u52A8\u56DE\u6EDA\u3002";

export function getParentModeLabel(t: TetherTranslator, mode: SshParentMode): string {
  switch (mode) {
    case "virtual_sandbox":
      return t("parentModes.virtual_sandbox");
    case "real_parent":
      return t("parentModes.real_parent");
    case "repo_only":
      return t("parentModes.repo_only");
  }
}

export function getSiblingPolicyLabel(
  t: TetherTranslator,
  policy: SshDynamicSiblingPolicy,
): string {
  switch (policy) {
    case "local_sidecar":
      return t("siblingPolicies.local_sidecar");
    case "remote_overlay":
      return t("siblingPolicies.remote_overlay");
  }
}

export function getCipherPolicyLabel(t: TetherTranslator, policy: SshCipherPolicy): string {
  switch (policy) {
    case "auto":
      return t("cipherPolicies.auto");
    case "aegis-128l":
      return "AEGIS-128L";
    case "chacha8-poly1305":
      return "ChaCha8-Poly1305";
    case "plaintext":
      return t("cipherPolicies.plaintext");
  }
}

export function getBackupModeLabel(t: TetherTranslator, mode: "merge" | "replace"): string {
  return mode === "replace" ? t("backupModes.replace") : t("backupModes.merge");
}

export function getSyncModeCopy(
  t: TetherTranslator,
  mode: SyncRouteMode,
): { readonly label: string; readonly summary: string; readonly examplesTip: string } {
  switch (mode) {
    case "sync":
      return {
        label: t("syncPolicy.modes.sync.label"),
        summary: t("syncPolicy.modes.sync.summary"),
        examplesTip: t("syncPolicy.modes.sync.examplesTip"),
      };
    case "serverOnly":
      return {
        label: t("syncPolicy.modes.serverOnly.label"),
        summary: t("syncPolicy.modes.serverOnly.summary"),
        examplesTip: t("syncPolicy.modes.serverOnly.examplesTip"),
      };
    case "localPrivate":
      return {
        label: t("syncPolicy.modes.localPrivate.label"),
        summary: t("syncPolicy.modes.localPrivate.summary"),
        examplesTip: t("syncPolicy.modes.localPrivate.examplesTip"),
      };
  }
}

export function getSyncPresetCopy(
  t: TetherTranslator,
  group: Pick<SyncPresetGroup, "id" | "label" | "description">,
): { readonly label: string; readonly description: string } {
  switch (group.id) {
    case "core":
      return {
        label: t("syncPolicy.presets.core.label"),
        description: t("syncPolicy.presets.core.description"),
      };
    case "bun-node":
      return {
        label: t("syncPolicy.presets.bunNode.label"),
        description: t("syncPolicy.presets.bunNode.description"),
      };
    case "rust":
      return {
        label: "Rust",
        description: t("syncPolicy.presets.rust.description"),
      };
    case "go":
      return {
        label: "Go",
        description: t("syncPolicy.presets.go.description"),
      };
    case "env-logs":
      return {
        label: t("syncPolicy.presets.envLogs.label"),
        description: t("syncPolicy.presets.envLogs.description"),
      };
    case "python":
      return {
        label: "Python",
        description: t("syncPolicy.presets.python.description"),
      };
    case "c-zig":
      return {
        label: "C / C++ / Zig",
        description: t("syncPolicy.presets.cZig.description"),
      };
    case "jvm-gradle":
      return {
        label: "JVM / Gradle",
        description: t("syncPolicy.presets.jvmGradle.description"),
      };
    case "agent-roaming-auth":
      return {
        label: t("syncPolicy.presets.agentRoamingAuth.label"),
        description: t("syncPolicy.presets.agentRoamingAuth.description"),
      };
    default:
      return {
        label: group.id,
        description: group.description,
      };
  }
}

function getPresetLabelById(t: TetherTranslator, presetId: string): string {
  return getSyncPresetCopy(t, { id: presetId, label: presetId, description: "" }).label;
}

export function formatTraceStepReason(t: TetherTranslator, step: SyncRouteTraceStep): string {
  if (step.sourceKind === "default") {
    return t("syncPolicy.trace.defaultReason");
  }
  if (step.sourceKind === "preset") {
    if (step.sourceId.endsWith(":locked")) {
      return t("syncPolicy.trace.coreLockedReason", { pattern: step.pattern });
    }
    const presetId = step.sourceId.startsWith("preset:")
      ? step.sourceId.slice("preset:".length)
      : step.sourceId;
    const label = getPresetLabelById(t, presetId);
    if (step.yieldedByGitTracked) {
      return t("syncPolicy.trace.presetYieldReason", { label, pattern: step.pattern });
    }
    const modeLabel = getSyncModeCopy(t, step.mode).label;
    return t("syncPolicy.trace.presetMatchedReason", {
      label,
      pattern: step.pattern,
      mode: modeLabel,
    });
  }
  const modeLabel = getSyncModeCopy(t, step.mode).label;
  return t("syncPolicy.trace.patchMatchedReason", { pattern: step.pattern, mode: modeLabel });
}

export function getMigrationDirectionLabel(
  t: TetherTranslator,
  direction: MigrationDirection,
): string {
  switch (direction) {
    case "RemoteOverlayToLocalBase":
      return t("migration.directions.RemoteOverlayToLocalBase");
    case "LocalBaseToRemoteOverlay":
      return t("migration.directions.LocalBaseToRemoteOverlay");
    case "ReleaseToExternalTarget":
      return t("migration.directions.ReleaseToExternalTarget");
  }
}

export function formatMigrationStatusTitle(
  t: TetherTranslator,
  plan: Pick<MigrationPlanResult, "status" | "migrationId">,
): string {
  if (plan.status === "completed") {
    return t("migration.statusCompleted", { id: plan.migrationId });
  }
  if (plan.status === "rolled_back") {
    return t("migration.statusRolledBack", { id: plan.migrationId });
  }
  return t("migration.statusPlanned", { id: plan.migrationId });
}

export function formatRouteFlipLabel(
  t: TetherTranslator,
  plan: Pick<MigrationPlanResult, "status" | "execution">,
): string {
  if (plan.status === "rolled_back") {
    return t("migration.routeRolledBack");
  }
  return plan.execution?.routeFlippedTo ?? t("migration.routeExternal");
}

export function formatMigrationZstdStrategy(
  t: TetherTranslator,
  plan: Pick<MigrationPlanResult, "zstdStrategy">,
): string {
  const fixedMatch = /L(\d+)(?!\s*-)/u.exec(plan.zstdStrategy);
  if (fixedMatch && !plan.zstdStrategy.includes("L3-L15")) {
    return t("migration.zstdFixedStrategy", { level: fixedMatch[1]! });
  }
  return t("migration.zstdAdaptiveStrategy");
}

export function formatMigrationPhase(
  t: TetherTranslator,
  plan: Pick<MigrationPlanResult, "direction" | "relPath" | "externalTargetPath">,
  phase: MigrationPlanResult["phases"][number],
): { readonly header: string; readonly description: string } {
  let target = t("migration.targetLocalSidecar");
  if (plan.direction === "ReleaseToExternalTarget") {
    target = t("migration.targetExternalDir", { path: plan.externalTargetPath ?? "" });
  } else if (plan.direction === "LocalBaseToRemoteOverlay") {
    target = t("migration.targetRemoteOverlay");
  }

  if (phase.phase === 1) {
    return {
      header: t("migration.phaseHeader", { phase: phase.phase, name: t("migration.phase1Name") }),
      description: t("migration.phase1Desc", { relPath: plan.relPath, target }),
    };
  }
  if (phase.phase === 2) {
    return {
      header: t("migration.phaseHeader", { phase: phase.phase, name: t("migration.phase2Name") }),
      description: t("migration.phase2Desc", { relPath: plan.relPath }),
    };
  }
  return {
    header: t("migration.phaseHeader", { phase: phase.phase, name: t("migration.phase3Name") }),
    description: t("migration.phase3Desc"),
  };
}

export function formatMigrationWarning(
  t: TetherTranslator,
  plan: Pick<MigrationPlanResult, "warning" | "status">,
): string | null {
  if (!plan.warning) return null;
  const parts = plan.warning
    .split(SERVER_WARNING_SEPARATOR)
    .map((segment) => {
      const trimmed = segment.trim();
      if (!trimmed) return "";
      if (trimmed === SERVER_WARNING_GIT_TRACKED) {
        return t("migration.gitTrackedWarning");
      }
      if (trimmed === SERVER_WARNING_ROLLBACK) {
        return t("migration.rollbackWarning");
      }
      return trimmed;
    })
    .filter((segment) => segment.length > 0);
  return parts.length > 0 ? parts.join("; ") : null;
}

export function formatPluginError(t: TetherTranslator, error: unknown): string {
  if (error instanceof SyncPolicyParseError) {
    const rawDetail = error.message.replace(/^Line\s+\d+:\s*/u, "");
    return t("syncPolicy.batch.lineError", { line: error.line, message: rawDetail });
  }
  const raw = error instanceof Error ? error.message : String(error);
  if (raw === SERVER_ERROR_MISSING_HOST_ID) {
    return t("errors.missingHostId");
  }
  if (raw === SERVER_ERROR_MISSING_LOCAL_ROOT) {
    return t("errors.missingLocalRoot");
  }
  if (SERVER_ERROR_HOST_OFFLINE_RE.test(raw)) {
    return t("errors.hostOffline");
  }
  return raw;
}
