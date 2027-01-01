import { useRpc, useWorkspace, type PluginWorkspacePanelProps } from "@getpaseo/plugin/client";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Pressable, ScrollView, Switch, Text, TextInput, View } from "react-native";
import {
  getProjectSyncPatch,
  listHosts,
  planDirectoryMigration,
  toContractSyncRulePatch,
  upsertProjectSyncPatch,
  type MigrationDirection,
  type MigrationPlanResult,
  type SshHostPublicSummary,
} from "../shared/contracts.js";
import type { SyncRulePatch } from "../shared/sync-policy.js";
import {
  formatMigrationPhase,
  formatMigrationStatusTitle,
  formatMigrationWarning,
  formatMigrationZstdStrategy,
  formatPluginError,
  formatRouteFlipLabel,
  getMigrationDirectionLabel,
  useTetherPluginTranslation,
  type TetherTranslator,
} from "./i18n.js";
import { createSshPluginStyles, type SshPluginStyles } from "./styles.js";
import { SyncPolicyEditor } from "./sync-policy-editor.js";

const MIGRATION_DIRECTIONS: readonly MigrationDirection[] = [
  "RemoteOverlayToLocalBase",
  "LocalBaseToRemoteOverlay",
  "ReleaseToExternalTarget",
];

function HostSelectorPill({
  host,
  selected,
  onSelect,
  styles,
}: {
  readonly host: SshHostPublicSummary;
  readonly selected: boolean;
  readonly onSelect: (hostId: string) => void;
  readonly styles: SshPluginStyles;
}) {
  const handlePress = useCallback(() => {
    onSelect(host.id);
  }, [host.id, onSelect]);
  return (
    <Pressable
      accessibilityRole="button"
      onPress={handlePress}
      style={selected ? styles.pillActive : styles.pillInactive}
    >
      <Text style={selected ? styles.pillActiveText : styles.pillInactiveText}>
        {host.label || host.target}
      </Text>
    </Pressable>
  );
}

function DirectionPill({
  value,
  label,
  selected,
  onSelect,
  styles,
}: {
  readonly value: MigrationDirection;
  readonly label: string;
  readonly selected: boolean;
  readonly onSelect: (value: MigrationDirection) => void;
  readonly styles: SshPluginStyles;
}) {
  const handlePress = useCallback(() => {
    onSelect(value);
  }, [onSelect, value]);
  return (
    <Pressable
      accessibilityRole="button"
      onPress={handlePress}
      style={selected ? styles.pillActive : styles.pillInactive}
    >
      <Text style={selected ? styles.pillActiveText : styles.pillInactiveText}>{label}</Text>
    </Pressable>
  );
}

function parseExplicitZstdLevel(
  raw: string,
  t: TetherTranslator,
): { level?: number; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) return {};
  if (!/^\d+$/u.test(trimmed)) {
    return { error: t("migration.zstdLevelInvalid") };
  }
  const level = Number.parseInt(trimmed, 10);
  if (level < 1 || level > 19) {
    return { error: t("migration.zstdLevelInvalid") };
  }
  return { level };
}

function MigrationPlanCard({
  plan,
  styles,
  t,
}: {
  readonly plan: MigrationPlanResult;
  readonly styles: SshPluginStyles;
  readonly t: TetherTranslator;
}) {
  const execution = plan.execution;
  const warningText = formatMigrationWarning(t, plan);
  return (
    <View style={styles.subCard}>
      <View style={styles.rowBetween}>
        <Text style={styles.label}>{formatMigrationStatusTitle(t, plan)}</Text>
        <Text style={styles.muted}>
          {plan.sourceBackend} → {plan.targetBackend}
        </Text>
      </View>
      <Text style={styles.codeText}>{plan.relPath}</Text>
      {plan.externalTargetPath ? (
        <Text style={styles.codeText}>
          {t("migration.externalTargetLine", { path: plan.externalTargetPath })}
        </Text>
      ) : null}
      <Text style={styles.muted}>
        {t("migration.compressionLine", { strategy: formatMigrationZstdStrategy(t, plan) })}
      </Text>
      {execution ? (
        <View style={styles.traceRow}>
          <Text style={styles.label}>{t("migration.summaryTitle")}</Text>
          <Text style={styles.muted}>
            {t("migration.summaryMetrics", {
              files: execution.filesTransferred,
              bytes: execution.bytesTransferred,
              level: execution.zstdLevelUsed,
              chunks: execution.warmedChunkCount,
            })}
          </Text>
          <Text style={styles.muted}>
            {t("migration.routeSwitchLine", { route: formatRouteFlipLabel(t, plan) })}
          </Text>
          <Text style={styles.codeText}>
            {t("migration.digestLine", {
              digest: execution.manifestXxh3Hex ?? t("migration.digestPending"),
            })}
          </Text>
        </View>
      ) : null}
      {warningText ? (
        <View style={styles.alertWarning}>
          <Text style={styles.warningText}>{warningText}</Text>
        </View>
      ) : null}
      {plan.phases.map((phase) => {
        const localized = formatMigrationPhase(t, plan, phase);
        return (
          <View key={phase.phase} style={styles.traceRow}>
            <Text style={styles.label}>{localized.header}</Text>
            <Text style={styles.tip}>{localized.description}</Text>
          </View>
        );
      })}
    </View>
  );
}

function MigrationConsoleSection({
  relPath,
  direction,
  externalTargetPath,
  keepSourceSnapshot,
  zstdLevelText,
  plan,
  error,
  isMigrating,
  onChangeRelPath,
  onChangeDirection,
  onChangeExternalTargetPath,
  onChangeKeepSnapshot,
  onChangeZstdLevel,
  onPreview,
  onTrigger,
  styles,
  t,
}: {
  readonly relPath: string;
  readonly direction: MigrationDirection;
  readonly externalTargetPath: string;
  readonly keepSourceSnapshot: boolean;
  readonly zstdLevelText: string;
  readonly plan: MigrationPlanResult | null;
  readonly error: string | null;
  readonly isMigrating: boolean;
  readonly onChangeRelPath: (v: string) => void;
  readonly onChangeDirection: (v: MigrationDirection) => void;
  readonly onChangeExternalTargetPath: (v: string) => void;
  readonly onChangeKeepSnapshot: (v: boolean) => void;
  readonly onChangeZstdLevel: (v: string) => void;
  readonly onPreview: () => void;
  readonly onTrigger: () => void;
  readonly styles: SshPluginStyles;
  readonly t: TetherTranslator;
}) {
  return (
    <View style={styles.card}>
      <Text style={styles.sectionTitle}>{t("migration.title")}</Text>
      <Text style={styles.tip}>{t("migration.tip")}</Text>
      <View style={styles.rowWrap}>
        {MIGRATION_DIRECTIONS.map((value) => (
          <DirectionPill
            key={value}
            value={value}
            label={getMigrationDirectionLabel(t, value)}
            selected={direction === value}
            onSelect={onChangeDirection}
            styles={styles}
          />
        ))}
      </View>
      <Text style={styles.label}>{t("migration.relPathLabel")}</Text>
      <TextInput
        accessibilityLabel={t("migration.relPathA11y")}
        value={relPath}
        onChangeText={onChangeRelPath}
        placeholder={t("migration.relPathPlaceholder")}
        autoCapitalize="none"
        autoCorrect={false}
        style={styles.input}
      />
      {direction === "ReleaseToExternalTarget" ? (
        <View style={styles.column}>
          <Text style={styles.label}>{t("migration.externalPathLabel")}</Text>
          <TextInput
            accessibilityLabel={t("migration.externalPathA11y")}
            value={externalTargetPath}
            onChangeText={onChangeExternalTargetPath}
            placeholder="/home/ubuntu/releases/v1"
            autoCapitalize="none"
            autoCorrect={false}
            style={styles.input}
          />
        </View>
      ) : null}
      <View style={styles.rowBetween}>
        <Text style={styles.label}>{t("migration.keepSnapshotLabel")}</Text>
        <Switch value={keepSourceSnapshot} onValueChange={onChangeKeepSnapshot} />
      </View>
      <Text style={styles.label}>{t("migration.zstdLevelLabel")}</Text>
      <TextInput
        accessibilityLabel={t("migration.zstdLevelA11y")}
        value={zstdLevelText}
        onChangeText={onChangeZstdLevel}
        placeholder={t("migration.zstdLevelPlaceholder")}
        keyboardType="numeric"
        style={styles.input}
      />
      <View style={styles.rowWrap}>
        <Pressable
          accessibilityRole="button"
          disabled={isMigrating}
          onPress={onPreview}
          style={styles.buttonSecondary}
        >
          <Text style={styles.buttonSecondaryText}>{t("migration.previewButton")}</Text>
        </Pressable>
        <Pressable
          accessibilityRole="button"
          disabled={isMigrating}
          onPress={onTrigger}
          style={styles.buttonPrimary}
        >
          <Text style={styles.buttonPrimaryText}>
            {isMigrating ? t("migration.runningButton") : t("migration.runButton")}
          </Text>
        </Pressable>
      </View>
      {error ? (
        <View style={styles.alertError}>
          <Text accessibilityRole="alert" style={styles.errorText}>
            {error}
          </Text>
        </View>
      ) : null}
      {plan ? <MigrationPlanCard plan={plan} styles={styles} t={t} /> : null}
    </View>
  );
}

export function SandboxPanel({ theme, layout, workspaceId }: PluginWorkspacePanelProps) {
  const { t } = useTetherPluginTranslation();
  const styles = useMemo(
    () => createSshPluginStyles(theme, layout.compact),
    [theme, layout.compact],
  );
  const workspace = useWorkspace(workspaceId, (ws) => ({
    name: ws.name,
    projectId: ws.projectId,
    projectDisplayName: ws.projectDisplayName,
  }));
  const projectKey = workspace?.projectId ?? workspaceId;

  const callListHosts = useRpc(listHosts);
  const callGetPatch = useRpc(getProjectSyncPatch);
  const callUpsertPatch = useRpc(upsertProjectSyncPatch);
  const callPlanMigration = useRpc(planDirectoryMigration);

  const [hosts, setHosts] = useState<SshHostPublicSummary[]>([]);
  const [selectedHostId, setSelectedHostId] = useState<string | undefined>(undefined);
  const [projectPatch, setProjectPatch] = useState<SyncRulePatch>({});
  const [patchStatus, setPatchStatus] = useState<string | null>(null);
  const [patchError, setPatchError] = useState<string | null>(null);

  const [relPath, setRelPath] = useState("dist");
  const [direction, setDirection] = useState<MigrationDirection>("RemoteOverlayToLocalBase");
  const [externalTargetPath, setExternalTargetPath] = useState("");
  const [keepSourceSnapshot, setKeepSourceSnapshot] = useState(false);
  const [zstdLevelText, setZstdLevelText] = useState("");
  const [migrationPlan, setMigrationPlan] = useState<MigrationPlanResult | null>(null);
  const [migrationError, setMigrationError] = useState<string | null>(null);
  const [isMigrating, setIsMigrating] = useState(false);

  const mountedRef = useRef(true);
  const activeProjectKeyRef = useRef(projectKey);
  const migratingRef = useRef(false);
  const migrationGenRef = useRef(0);
  const patchOpGenRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    const projectChanged = activeProjectKeyRef.current !== projectKey;
    activeProjectKeyRef.current = projectKey;
    migrationGenRef.current += 1;
    patchOpGenRef.current += 1;
    migratingRef.current = false;
    if (projectChanged) {
      setIsMigrating(false);
      setProjectPatch({});
      setPatchStatus(null);
      setPatchError(null);
      setMigrationPlan(null);
      setMigrationError(null);
    }
    let active = true;
    const reqProjectKey = projectKey;
    void Promise.all([callListHosts({}), callGetPatch({ projectKey: reqProjectKey })]).then(
      ([hostsRes, patchRes]) => {
        if (!active || !mountedRef.current || activeProjectKeyRef.current !== reqProjectKey) {
          return undefined;
        }
        setHosts(hostsRes.hosts);
        setSelectedHostId((current) => current ?? hostsRes.hosts[0]?.id);
        setProjectPatch(patchRes.patch ?? {});
        return undefined;
      },
      (err: unknown) => {
        if (!active || !mountedRef.current || activeProjectKeyRef.current !== reqProjectKey) {
          return;
        }
        setPatchError(formatPluginError(t, err));
      },
    );
    return () => {
      active = false;
    };
  }, [callGetPatch, callListHosts, projectKey, t]);

  const selectedHost = useMemo(
    () => hosts.find((h) => h.id === selectedHostId),
    [hosts, selectedHostId],
  );
  const basePatches = useMemo(
    () => (selectedHost?.vfs.syncPolicy ? [selectedHost.vfs.syncPolicy] : []),
    [selectedHost],
  );

  const handleSavePatch = useCallback(async () => {
    const reqProjectKey = projectKey;
    const opGen = ++patchOpGenRef.current;
    setPatchError(null);
    setPatchStatus(null);
    try {
      await callUpsertPatch({
        projectKey: reqProjectKey,
        patch: toContractSyncRulePatch(projectPatch),
      });
      if (
        !mountedRef.current ||
        activeProjectKeyRef.current !== reqProjectKey ||
        patchOpGenRef.current !== opGen
      ) {
        return;
      }
      setPatchStatus(t("sandbox.patchSaved"));
    } catch (err) {
      if (
        !mountedRef.current ||
        activeProjectKeyRef.current !== reqProjectKey ||
        patchOpGenRef.current !== opGen
      ) {
        return;
      }
      setPatchError(formatPluginError(t, err));
    }
  }, [callUpsertPatch, projectKey, projectPatch, t]);

  const handleClearPatch = useCallback(async () => {
    const reqProjectKey = projectKey;
    const opGen = ++patchOpGenRef.current;
    setPatchError(null);
    setPatchStatus(null);
    try {
      await callUpsertPatch({ projectKey: reqProjectKey, patch: null });
      if (
        !mountedRef.current ||
        activeProjectKeyRef.current !== reqProjectKey ||
        patchOpGenRef.current !== opGen
      ) {
        return;
      }
      setProjectPatch({});
      setPatchStatus(t("sandbox.patchCleared"));
    } catch (err) {
      if (
        !mountedRef.current ||
        activeProjectKeyRef.current !== reqProjectKey ||
        patchOpGenRef.current !== opGen
      ) {
        return;
      }
      setPatchError(formatPluginError(t, err));
    }
  }, [callUpsertPatch, projectKey, t]);

  const runMigration = useCallback(
    async (targetPath: string, targetDir: MigrationDirection, dryRun: boolean) => {
      if (migratingRef.current || isMigrating) {
        return;
      }
      setMigrationError(null);
      const parsedLevel = parseExplicitZstdLevel(zstdLevelText, t);
      if (parsedLevel.error) {
        setMigrationPlan(null);
        setMigrationError(parsedLevel.error);
        return;
      }
      const reqProjectKey = projectKey;
      const migGen = ++migrationGenRef.current;
      migratingRef.current = true;
      setIsMigrating(true);
      try {
        const res = await callPlanMigration({
          ...(selectedHostId ? { hostId: selectedHostId } : {}),
          projectKey: reqProjectKey,
          relPath: targetPath,
          direction: targetDir,
          ...(targetDir === "ReleaseToExternalTarget" ? { externalTargetPath } : {}),
          keepSourceSnapshot,
          ...(parsedLevel.level !== undefined ? { explicitZstdLevel: parsedLevel.level } : {}),
          dryRun,
          overridePatch: toContractSyncRulePatch(projectPatch),
        });
        if (
          !mountedRef.current ||
          activeProjectKeyRef.current !== reqProjectKey ||
          migrationGenRef.current !== migGen
        ) {
          return;
        }
        setMigrationPlan(res);
      } catch (err) {
        if (
          !mountedRef.current ||
          activeProjectKeyRef.current !== reqProjectKey ||
          migrationGenRef.current !== migGen
        ) {
          return;
        }
        setMigrationPlan(null);
        setMigrationError(formatPluginError(t, err));
      } finally {
        if (migrationGenRef.current === migGen) {
          migratingRef.current = false;
          if (mountedRef.current && activeProjectKeyRef.current === reqProjectKey) {
            setIsMigrating(false);
          }
        }
      }
    },
    [
      callPlanMigration,
      externalTargetPath,
      isMigrating,
      keepSourceSnapshot,
      projectKey,
      projectPatch,
      selectedHostId,
      t,
      zstdLevelText,
    ],
  );

  const handlePreview = useCallback(() => {
    void runMigration(relPath, direction, true);
  }, [direction, relPath, runMigration]);

  const handleTrigger = useCallback(() => {
    void runMigration(relPath, direction, false);
  }, [direction, relPath, runMigration]);

  const handleRequestMigration = useCallback(
    (targetPath: string, targetDir: MigrationDirection) => {
      if (migratingRef.current || isMigrating) {
        return;
      }
      setRelPath(targetPath);
      setDirection(targetDir);
      void runMigration(targetPath, targetDir, true);
    },
    [isMigrating, runMigration],
  );

  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.scrollContent}>
      <View style={styles.card}>
        <Text style={styles.title}>{t("sandbox.title")}</Text>
        <Text style={styles.muted}>
          {t("sandbox.currentProject", {
            name: workspace?.projectDisplayName ?? workspace?.name ?? projectKey,
            key: projectKey,
          })}
        </Text>
        <Text style={styles.label}>{t("sandbox.hostContextLabel")}</Text>
        <View style={styles.rowWrap}>
          {hosts.length === 0 ? <Text style={styles.muted}>{t("sandbox.noHosts")}</Text> : null}
          {hosts.map((host) => (
            <HostSelectorPill
              key={host.id}
              host={host}
              selected={host.id === selectedHostId}
              onSelect={setSelectedHostId}
              styles={styles}
            />
          ))}
        </View>
      </View>

      <View style={styles.card}>
        <View style={styles.rowBetween}>
          <Text style={styles.sectionTitle}>{t("sandbox.projectPatchTitle")}</Text>
          <View style={styles.row}>
            <Pressable
              accessibilityRole="button"
              onPress={handleClearPatch}
              style={styles.buttonSmall}
            >
              <Text style={styles.buttonSecondaryText}>{t("sandbox.clear")}</Text>
            </Pressable>
            <Pressable
              accessibilityRole="button"
              onPress={handleSavePatch}
              style={styles.buttonPrimary}
            >
              <Text style={styles.buttonPrimaryText}>{t("sandbox.savePatch")}</Text>
            </Pressable>
          </View>
        </View>
        <Text style={styles.tip}>{t("sandbox.patchTip")}</Text>
        {patchStatus ? (
          <View style={styles.alertSuccess}>
            <Text style={styles.successText}>{patchStatus}</Text>
          </View>
        ) : null}
        {patchError ? (
          <View style={styles.alertError}>
            <Text accessibilityRole="alert" style={styles.errorText}>
              {patchError}
            </Text>
          </View>
        ) : null}
        <SyncPolicyEditor
          key={projectKey}
          value={projectPatch}
          onChange={setProjectPatch}
          theme={theme}
          compact={layout.compact}
          basePatches={basePatches}
          baseEnabledPresetIds={selectedHost?.vfs.syncPolicy?.enabledPresetIds}
          onRequestMigration={handleRequestMigration}
        />
      </View>

      <MigrationConsoleSection
        relPath={relPath}
        direction={direction}
        externalTargetPath={externalTargetPath}
        keepSourceSnapshot={keepSourceSnapshot}
        zstdLevelText={zstdLevelText}
        plan={migrationPlan}
        error={migrationError}
        isMigrating={isMigrating}
        onChangeRelPath={setRelPath}
        onChangeDirection={setDirection}
        onChangeExternalTargetPath={setExternalTargetPath}
        onChangeKeepSnapshot={setKeepSourceSnapshot}
        onChangeZstdLevel={setZstdLevelText}
        onPreview={handlePreview}
        onTrigger={handleTrigger}
        styles={styles}
        t={t}
      />
    </ScrollView>
  );
}
