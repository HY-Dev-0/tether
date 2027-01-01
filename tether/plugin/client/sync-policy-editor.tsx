import type { PluginTheme } from "@getpaseo/plugin";
import { useRpc } from "@getpaseo/plugin/client";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Pressable, Switch, Text, TextInput, View } from "react-native";
import {
  evaluateSyncPath,
  toContractSyncRulePatch,
  type MigrationDirection,
} from "../shared/contracts.js";
import {
  evaluateSyncRouteWithTrace,
  formatSyncPatchBatchText,
  isSyncPolicyWasmSupported,
  parseSyncPatchBatchText,
  splitChipInput,
  SYNC_PRESET_GROUPS,
  validateRulePattern,
  type OrderedSyncRule,
  type SyncPresetGroup,
  type SyncRouteEvaluation,
  type SyncRouteMode,
  type SyncRouteTraceStep,
  type SyncRulePatch,
} from "../shared/sync-policy.js";
import {
  formatPluginError,
  formatTraceStepReason,
  getSyncModeCopy,
  getSyncPresetCopy,
  useTetherPluginTranslation,
  type TetherTranslator,
} from "./i18n.js";
import { createSshPluginStyles, type SshPluginStyles } from "./styles.js";

export interface SyncPolicyEditorProps {
  readonly value: SyncRulePatch;
  readonly onChange: (next: SyncRulePatch) => void;
  readonly theme: PluginTheme;
  readonly compact: boolean;
  readonly basePatches?: readonly SyncRulePatch[];
  readonly baseEnabledPresetIds?: readonly string[];
  readonly onRequestMigration?: (relPath: string, direction: MigrationDirection) => void;
}

type ChipBucketField = "serverOnly" | "syncOverride" | "localPrivate";
type EditorViewMode = "chips" | "batch";

const DEFAULT_EXPANDED_PRESETS = SYNC_PRESET_GROUPS.filter(
  (g) => !g.roamingOnly && !g.defaultCollapsed,
);
const DEFAULT_COLLAPSED_PRESETS = SYNC_PRESET_GROUPS.filter(
  (g) => !g.roamingOnly && g.defaultCollapsed,
);
const MODE_TAG_MAP: Readonly<Record<SyncRouteMode, ":sync" | ":server" | ":hide">> = {
  sync: ":sync",
  serverOnly: ":server",
  localPrivate: ":hide",
};

function getDefaultPresetIds(): string[] {
  return SYNC_PRESET_GROUPS.filter((g) => g.defaultEnabled && !g.roamingOnly).map((g) => g.id);
}

function appendUniqueChips(
  existing: readonly string[] | undefined,
  incoming: readonly string[],
): string[] {
  const seen = new Set(existing ?? []);
  const next = [...(existing ?? [])];
  for (const item of incoming) {
    if (!seen.has(item)) {
      seen.add(item);
      next.push(item);
    }
  }
  return next;
}

function removeChipAt(existing: readonly string[] | undefined, chip: string): string[] {
  return (existing ?? []).filter((item) => item !== chip);
}

const MODE_ORDER_RANK: Readonly<Record<SyncRouteMode, number>> = {
  serverOnly: 0,
  sync: 1,
  localPrivate: 2,
};

function hasNonStandardOrderedRules(orderedRules: readonly OrderedSyncRule[] | undefined): boolean {
  if (!orderedRules || orderedRules.length === 0) return false;
  let maxRank = -1;
  for (const rule of orderedRules) {
    const rank = MODE_ORDER_RANK[rule.mode];
    if (rank < maxRank) return true;
    maxRank = rank;
  }
  return false;
}

function serializeSyncRulePatchRules(patch: SyncRulePatch): string {
  return JSON.stringify({
    serverOnly: patch.serverOnly ?? [],
    syncOverride: patch.syncOverride ?? [],
    localPrivate: patch.localPrivate ?? [],
    orderedRules: patch.orderedRules ?? [],
  });
}

function deriveBucketsFromPatch(patch: SyncRulePatch): {
  serverOnly: string[];
  syncOverride: string[];
  localPrivate: string[];
} {
  const hasGrouped =
    (patch.serverOnly?.length ?? 0) > 0 ||
    (patch.syncOverride?.length ?? 0) > 0 ||
    (patch.localPrivate?.length ?? 0) > 0;
  if (hasGrouped || !patch.orderedRules || patch.orderedRules.length === 0) {
    return {
      serverOnly: patch.serverOnly ? [...patch.serverOnly] : [],
      syncOverride: patch.syncOverride ? [...patch.syncOverride] : [],
      localPrivate: patch.localPrivate ? [...patch.localPrivate] : [],
    };
  }
  const serverOnly: string[] = [];
  const syncOverride: string[] = [];
  const localPrivate: string[] = [];
  const seenServer = new Set<string>();
  const seenSync = new Set<string>();
  const seenPrivate = new Set<string>();
  const pushUnique = (list: string[], seen: Set<string>, pattern: string) => {
    if (seen.has(pattern)) return;
    seen.add(pattern);
    list.push(pattern);
  };
  for (const rule of patch.orderedRules) {
    if (rule.mode === "serverOnly") pushUnique(serverOnly, seenServer, rule.pattern);
    else if (rule.mode === "sync") pushUnique(syncOverride, seenSync, rule.pattern);
    else pushUnique(localPrivate, seenPrivate, rule.pattern);
  }
  return { serverOnly, syncOverride, localPrivate };
}

function validateChipCandidates(candidates: readonly string[]): {
  valid: string[];
  error: string | null;
} {
  const valid: string[] = [];
  for (const candidate of candidates) {
    try {
      valid.push(validateRulePattern(candidate));
    } catch (error) {
      return {
        valid: [],
        error: error instanceof Error ? error.message : String(error),
      };
    }
  }
  return { valid, error: null };
}

function SyncModeGuideCard({
  styles,
  t,
}: {
  readonly styles: SshPluginStyles;
  readonly t: TetherTranslator;
}) {
  const syncCopy = getSyncModeCopy(t, "sync");
  const serverCopy = getSyncModeCopy(t, "serverOnly");
  const hideCopy = getSyncModeCopy(t, "localPrivate");
  return (
    <View style={styles.subCard}>
      <Text style={styles.label}>{t("syncPolicy.guideTitle")}</Text>
      <Text style={styles.tip}>{t("syncPolicy.priorityTip")}</Text>
      <View style={styles.divider} />
      <View style={styles.column}>
        <Text style={styles.badgeSyncText}>
          {syncCopy.label} ({MODE_TAG_MAP.sync})
        </Text>
        <Text style={styles.tip}>{syncCopy.summary}</Text>
        <Text style={styles.muted}>{syncCopy.examplesTip}</Text>
      </View>
      <View style={styles.column}>
        <Text style={styles.badgeServerText}>
          {serverCopy.label} ({MODE_TAG_MAP.serverOnly})
        </Text>
        <Text style={styles.tip}>{serverCopy.summary}</Text>
        <Text style={styles.muted}>{serverCopy.examplesTip}</Text>
      </View>
      <View style={styles.column}>
        <Text style={styles.badgeHideText}>
          {hideCopy.label} ({MODE_TAG_MAP.localPrivate})
        </Text>
        <Text style={styles.tip}>{hideCopy.summary}</Text>
        <Text style={styles.muted}>{hideCopy.examplesTip}</Text>
      </View>
    </View>
  );
}

function PresetToggleItem({
  group,
  enabled,
  onToggle,
  styles,
  t,
}: {
  readonly group: SyncPresetGroup;
  readonly enabled: boolean;
  readonly onToggle: (id: string, nextValue: boolean) => void;
  readonly styles: SshPluginStyles;
  readonly t: TetherTranslator;
}) {
  const copy = getSyncPresetCopy(t, group);
  const handleChange = useCallback(
    (nextValue: boolean) => {
      onToggle(group.id, nextValue);
    },
    [group.id, onToggle],
  );
  return (
    <View style={styles.rowBetween}>
      <View style={styles.flex1}>
        <Text style={styles.label}>{copy.label}</Text>
        <Text style={styles.tip}>{copy.description}</Text>
      </View>
      <Switch
        accessibilityLabel={t("syncPolicy.presetToggleA11y", { label: copy.label })}
        value={enabled}
        onValueChange={handleChange}
      />
    </View>
  );
}

function PresetGroupSection({
  enabledIds,
  onTogglePreset,
  styles,
  t,
}: {
  readonly enabledIds: readonly string[];
  readonly onTogglePreset: (id: string, nextValue: boolean) => void;
  readonly styles: SshPluginStyles;
  readonly t: TetherTranslator;
}) {
  const [drawerOpen, setDrawerOpen] = useState(false);
  const enabledSet = useMemo(() => new Set(enabledIds), [enabledIds]);
  const toggleDrawer = useCallback(() => {
    setDrawerOpen((open) => !open);
  }, []);

  return (
    <View style={styles.subCard}>
      <Text style={styles.label}>{t("syncPolicy.presetsTitle")}</Text>
      {DEFAULT_EXPANDED_PRESETS.map((group) => (
        <PresetToggleItem
          key={group.id}
          group={group}
          enabled={enabledSet.has(group.id)}
          onToggle={onTogglePreset}
          styles={styles}
          t={t}
        />
      ))}
      <View style={styles.divider} />
      <Pressable accessibilityRole="button" onPress={toggleDrawer} style={styles.buttonSmall}>
        <Text style={styles.buttonSecondaryText}>
          {drawerOpen ? t("syncPolicy.collapseMorePresets") : t("syncPolicy.expandMorePresets")}
        </Text>
      </Pressable>
      {drawerOpen
        ? DEFAULT_COLLAPSED_PRESETS.map((group) => (
            <PresetToggleItem
              key={group.id}
              group={group}
              enabled={enabledSet.has(group.id)}
              onToggle={onTogglePreset}
              styles={styles}
              t={t}
            />
          ))
        : null}
    </View>
  );
}

function getChipStylePair(mode: SyncRouteMode, styles: SshPluginStyles) {
  if (mode === "localPrivate") {
    return { chipStyle: styles.chipHide, textStyle: styles.chipTextHide };
  }
  if (mode === "sync") {
    return { chipStyle: styles.chipSync, textStyle: styles.chipTextSync };
  }
  return { chipStyle: styles.chipServer, textStyle: styles.chipTextServer };
}

function getBadgeStylePair(mode: SyncRouteMode | null, styles: SshPluginStyles) {
  if (mode === "localPrivate") {
    return { badgeStyle: styles.badgeHide, badgeTextStyle: styles.badgeHideText };
  }
  if (mode === "serverOnly") {
    return { badgeStyle: styles.badgeServer, badgeTextStyle: styles.badgeServerText };
  }
  return { badgeStyle: styles.badgeSync, badgeTextStyle: styles.badgeSyncText };
}

function ChipPill({
  label,
  mode,
  onRemove,
  styles,
  t,
}: {
  readonly label: string;
  readonly mode: SyncRouteMode;
  readonly onRemove: (value: string) => void;
  readonly styles: SshPluginStyles;
  readonly t: TetherTranslator;
}) {
  const handlePress = useCallback(() => {
    onRemove(label);
  }, [label, onRemove]);
  const { chipStyle, textStyle } = getChipStylePair(mode, styles);
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityLabel={t("syncPolicy.boxes.removeA11y", { label })}
      onPress={handlePress}
      style={chipStyle}
    >
      <Text style={textStyle}>{label}</Text>
      <Text style={textStyle}>×</Text>
    </Pressable>
  );
}

function RuleChipBox({
  title,
  mode,
  examplesTip,
  chips,
  field,
  onAddChips,
  onRemoveChip,
  styles,
  t,
}: {
  readonly title: string;
  readonly mode: SyncRouteMode;
  readonly examplesTip: string;
  readonly chips: readonly string[];
  readonly field: ChipBucketField;
  readonly onAddChips: (field: ChipBucketField, values: string[]) => void;
  readonly onRemoveChip: (field: ChipBucketField, chip: string) => void;
  readonly styles: SshPluginStyles;
  readonly t: TetherTranslator;
}) {
  const [draft, setDraft] = useState("");
  const [inputError, setInputError] = useState<string | null>(null);
  const rowInputStyle = useMemo(() => [styles.input, styles.flex1], [styles.flex1, styles.input]);
  const commitDraft = useCallback(
    (rawText: string) => {
      const parsed = splitChipInput(rawText);
      if (parsed.length === 0) {
        setDraft("");
        setInputError(null);
        return;
      }
      const checked = validateChipCandidates(parsed);
      if (checked.error) {
        setInputError(checked.error);
        return;
      }
      setInputError(null);
      onAddChips(field, checked.valid);
      setDraft("");
    },
    [field, onAddChips],
  );
  const handleChangeText = useCallback(
    (next: string) => {
      if (!next.includes("|")) {
        setDraft(next);
        if (inputError) setInputError(null);
        return;
      }
      const trailingPipe = next.endsWith("|");
      const parts = next.split("|");
      const remainder = trailingPipe ? "" : (parts.pop() ?? "");
      const ready = parts.join("|");
      const parsed = splitChipInput(ready);
      const checked = validateChipCandidates(parsed);
      if (checked.error) {
        setInputError(checked.error);
        setDraft(next);
        return;
      }
      setInputError(null);
      if (checked.valid.length > 0) {
        onAddChips(field, checked.valid);
      }
      setDraft(remainder);
    },
    [field, inputError, onAddChips],
  );
  const handleSubmit = useCallback(() => {
    commitDraft(draft);
  }, [commitDraft, draft]);
  const handleRemove = useCallback(
    (chip: string) => {
      onRemoveChip(field, chip);
    },
    [field, onRemoveChip],
  );

  return (
    <View style={styles.subCard}>
      <Text style={styles.label}>{title}</Text>
      <Text style={styles.muted}>
        {t("syncPolicy.boxes.examplesHint", { examples: examplesTip })}
      </Text>
      <View style={styles.rowWrap}>
        {chips.length === 0 ? (
          <Text style={styles.muted}>{t("syncPolicy.boxes.empty")}</Text>
        ) : null}
        {chips.map((chip) => (
          <ChipPill
            key={chip}
            label={chip}
            mode={mode}
            onRemove={handleRemove}
            styles={styles}
            t={t}
          />
        ))}
      </View>
      <View style={styles.row}>
        <TextInput
          accessibilityLabel={title}
          value={draft}
          onChangeText={handleChangeText}
          onSubmitEditing={handleSubmit}
          placeholder={t("syncPolicy.boxes.inputPlaceholder")}
          autoCapitalize="none"
          autoCorrect={false}
          style={rowInputStyle}
        />
        <Pressable accessibilityRole="button" onPress={handleSubmit} style={styles.buttonSmall}>
          <Text style={styles.buttonSecondaryText}>{t("syncPolicy.boxes.add")}</Text>
        </Pressable>
      </View>
      {inputError ? (
        <View style={styles.alertError}>
          <Text accessibilityRole="alert" style={styles.errorText}>
            {inputError}
          </Text>
        </View>
      ) : null}
    </View>
  );
}

function BatchTextSection({
  batchText,
  parseError,
  onChangeBatchText,
  styles,
  t,
}: {
  readonly batchText: string;
  readonly parseError: string | null;
  readonly onChangeBatchText: (next: string) => void;
  readonly styles: SshPluginStyles;
  readonly t: TetherTranslator;
}) {
  return (
    <View style={styles.subCard}>
      <Text style={styles.label}>{t("syncPolicy.batch.title")}</Text>
      <Text style={styles.muted}>{t("syncPolicy.batch.hint")}</Text>
      <TextInput
        accessibilityLabel={t("syncPolicy.batch.a11yLabel")}
        value={batchText}
        onChangeText={onChangeBatchText}
        multiline
        autoCapitalize="none"
        autoCorrect={false}
        placeholder=":server  node_modules/ | my build/\n:sync  dist/**/*.md\n:hide  *.ppk | .env.prod*"
        style={styles.multilineInput}
      />
      {parseError ? (
        <View style={styles.alertError}>
          <Text accessibilityRole="alert" style={styles.errorText}>
            {parseError}
          </Text>
        </View>
      ) : null}
    </View>
  );
}

function TraceStepRow({
  step,
  styles,
  t,
}: {
  readonly step: SyncRouteTraceStep;
  readonly styles: SshPluginStyles;
  readonly t: TetherTranslator;
}) {
  return (
    <View style={step.yieldedByGitTracked ? styles.traceYieldRow : styles.traceRow}>
      <Text style={styles.codeText}>
        {step.sourceId} ({step.pattern})
      </Text>
      <Text style={step.yieldedByGitTracked ? styles.successText : styles.tip}>
        {formatTraceStepReason(t, step)}
      </Text>
    </View>
  );
}

function PathEvaluatorSection({
  effectivePatch,
  basePatches,
  effectivePresetIds,
  onRequestMigration,
  styles,
  t,
}: {
  readonly effectivePatch: SyncRulePatch;
  readonly basePatches?: readonly SyncRulePatch[];
  readonly effectivePresetIds: readonly string[];
  readonly onRequestMigration?: (relPath: string, direction: MigrationDirection) => void;
  readonly styles: SshPluginStyles;
  readonly t: TetherTranslator;
}) {
  const callEvaluateSyncPath = useRpc(evaluateSyncPath);
  const wasmSupported = isSyncPolicyWasmSupported();
  const [samplePath, setSamplePath] = useState("dist/docs/guide.md");
  const [isDirectory, setIsDirectory] = useState(false);
  const [isGitTracked, setIsGitTracked] = useState(false);
  const [rpcEvalResult, setRpcEvalResult] = useState<{
    evaluation: SyncRouteEvaluation | null;
    error: string | null;
  }>({ evaluation: null, error: null });

  const localEvalResult = useMemo(() => {
    if (!wasmSupported) return { evaluation: null, error: null };
    const trimmed = samplePath.trim();
    if (!trimmed) return { evaluation: null, error: null };
    try {
      const patches = [...(basePatches ?? []), effectivePatch];
      const evaluation = evaluateSyncRouteWithTrace(trimmed, {
        isDirectory,
        isGitTracked,
        enabledPresetIds: effectivePresetIds,
        patches,
      });
      return { evaluation, error: null };
    } catch (error) {
      return {
        evaluation: null,
        error: error instanceof Error ? error.message : String(error),
      };
    }
  }, [
    basePatches,
    effectivePatch,
    effectivePresetIds,
    isDirectory,
    isGitTracked,
    samplePath,
    wasmSupported,
  ]);

  useEffect(() => {
    if (wasmSupported) return undefined;
    const trimmed = samplePath.trim();
    if (!trimmed) {
      return undefined;
    }
    let cancelled = false;
    const overridePatches = [
      ...(basePatches ?? []).map(toContractSyncRulePatch),
      toContractSyncRulePatch(effectivePatch),
    ];
    void callEvaluateSyncPath({
      path: trimmed,
      isDirectory,
      isGitTracked,
      enabledPresetIds: [...effectivePresetIds],
      overridePatches,
    }).then(
      (res) => {
        if (cancelled) return undefined;
        setRpcEvalResult({ evaluation: res.evaluation, error: null });
        return undefined;
      },
      (error: unknown) => {
        if (cancelled) return undefined;
        setRpcEvalResult({
          evaluation: null,
          error: error instanceof Error ? error.message : String(error),
        });
        return undefined;
      },
    );
    return () => {
      cancelled = true;
    };
  }, [
    basePatches,
    callEvaluateSyncPath,
    effectivePatch,
    effectivePresetIds,
    isDirectory,
    isGitTracked,
    samplePath,
    wasmSupported,
  ]);

  let evalResult: {
    readonly evaluation: SyncRouteEvaluation | null;
    readonly error: string | null;
  } = localEvalResult;
  if (!wasmSupported) {
    evalResult = samplePath.trim() ? rpcEvalResult : { evaluation: null, error: null };
  }

  const handlePull = useCallback(() => {
    if (evalResult.evaluation && onRequestMigration) {
      onRequestMigration(evalResult.evaluation.path, "RemoteOverlayToLocalBase");
    }
  }, [evalResult.evaluation, onRequestMigration]);

  const handlePush = useCallback(() => {
    if (evalResult.evaluation && onRequestMigration) {
      onRequestMigration(evalResult.evaluation.path, "LocalBaseToRemoteOverlay");
    }
  }, [evalResult.evaluation, onRequestMigration]);

  const mode = evalResult.evaluation?.mode ?? null;
  const { badgeStyle, badgeTextStyle } = getBadgeStylePair(mode, styles);

  return (
    <View style={styles.subCard}>
      <Text style={styles.label}>{t("syncPolicy.evaluator.title")}</Text>
      <TextInput
        accessibilityLabel={t("syncPolicy.evaluator.inputA11y")}
        value={samplePath}
        onChangeText={setSamplePath}
        placeholder={t("syncPolicy.evaluator.inputPlaceholder")}
        autoCapitalize="none"
        autoCorrect={false}
        style={styles.input}
      />
      <View style={styles.rowBetween}>
        <View style={styles.row}>
          <Text style={styles.muted}>{t("syncPolicy.evaluator.isDirectory")}</Text>
          <Switch
            accessibilityLabel={t("syncPolicy.evaluator.isDirectory")}
            value={isDirectory}
            onValueChange={setIsDirectory}
          />
        </View>
        <View style={styles.row}>
          <Text style={styles.muted}>{t("syncPolicy.evaluator.isGitTracked")}</Text>
          <Switch
            accessibilityLabel={t("syncPolicy.evaluator.isGitTracked")}
            value={isGitTracked}
            onValueChange={setIsGitTracked}
          />
        </View>
      </View>
      {evalResult.error ? (
        <View style={styles.alertError}>
          <Text style={styles.errorText}>{evalResult.error}</Text>
        </View>
      ) : null}
      {evalResult.evaluation ? (
        <View style={styles.column}>
          <View style={styles.rowBetween}>
            <View style={badgeStyle}>
              <Text style={badgeTextStyle}>
                {t("syncPolicy.evaluator.resolvedMode", {
                  mode: getSyncModeCopy(t, evalResult.evaluation.mode).label,
                })}
              </Text>
            </View>
            <Text style={styles.muted}>
              {t("syncPolicy.evaluator.matchedSource", {
                source: evalResult.evaluation.matchedSource,
              })}
            </Text>
          </View>
          {evalResult.evaluation.yieldedByGitTracked ? (
            <View style={styles.alertSuccess}>
              <Text style={styles.successText}>{t("syncPolicy.evaluator.gitYieldBanner")}</Text>
            </View>
          ) : null}
          {evalResult.evaluation.trace.map((step) => (
            <TraceStepRow
              key={`${step.sourceId}:${step.pattern}:${step.mode}:${step.applied ? "1" : "0"}`}
              step={step}
              styles={styles}
              t={t}
            />
          ))}
          {onRequestMigration && evalResult.evaluation.mode !== "localPrivate" ? (
            <View style={styles.rowWrap}>
              <Pressable accessibilityRole="button" onPress={handlePull} style={styles.buttonSmall}>
                <Text style={styles.buttonSecondaryText}>
                  {t("syncPolicy.evaluator.pullToLocal")}
                </Text>
              </Pressable>
              <Pressable accessibilityRole="button" onPress={handlePush} style={styles.buttonSmall}>
                <Text style={styles.buttonSecondaryText}>
                  {t("syncPolicy.evaluator.pushToRemote")}
                </Text>
              </Pressable>
            </View>
          ) : null}
        </View>
      ) : null}
    </View>
  );
}

export function SyncPolicyEditor({
  value,
  onChange,
  theme,
  compact,
  basePatches,
  baseEnabledPresetIds,
  onRequestMigration,
}: SyncPolicyEditorProps) {
  const { t } = useTetherPluginTranslation();
  const styles = useMemo(() => createSshPluginStyles(theme, compact), [theme, compact]);
  const [viewMode, setViewMode] = useState<EditorViewMode>("chips");
  const externalRuleSignature = useMemo(() => serializeSyncRulePatchRules(value), [value]);
  const [syncedSignature, setSyncedSignature] = useState(externalRuleSignature);
  const [batchText, setBatchText] = useState(() => formatSyncPatchBatchText(value));
  const [batchError, setBatchError] = useState<string | null>(null);

  if (syncedSignature !== externalRuleSignature) {
    setSyncedSignature(externalRuleSignature);
    setBatchText(formatSyncPatchBatchText(value));
    setBatchError(null);
  }

  const buckets = useMemo(() => deriveBucketsFromPatch(value), [value]);
  const showNormalizedNotice = useMemo(
    () => hasNonStandardOrderedRules(value.orderedRules),
    [value.orderedRules],
  );

  const effectivePresetIds = useMemo(() => {
    if (value.enabledPresetIds !== undefined) return value.enabledPresetIds;
    if (baseEnabledPresetIds !== undefined) return baseEnabledPresetIds;
    return getDefaultPresetIds();
  }, [baseEnabledPresetIds, value.enabledPresetIds]);

  const handleTogglePreset = useCallback(
    (id: string, nextValue: boolean) => {
      const current = new Set(effectivePresetIds);
      if (nextValue) current.add(id);
      else current.delete(id);
      onChange({ ...value, enabledPresetIds: [...current] });
    },
    [effectivePresetIds, onChange, value],
  );

  const applyNormalizedBucket = useCallback(
    (field: ChipBucketField, nextBucket: string[]) => {
      const next: SyncRulePatch = {
        ...(value.enabledPresetIds !== undefined
          ? { enabledPresetIds: value.enabledPresetIds }
          : {}),
        serverOnly: field === "serverOnly" ? nextBucket : buckets.serverOnly,
        syncOverride: field === "syncOverride" ? nextBucket : buckets.syncOverride,
        localPrivate: field === "localPrivate" ? nextBucket : buckets.localPrivate,
      };
      setSyncedSignature(serializeSyncRulePatchRules(next));
      setBatchText(formatSyncPatchBatchText(next));
      setBatchError(null);
      onChange(next);
    },
    [buckets, onChange, value.enabledPresetIds],
  );

  const handleAddChips = useCallback(
    (field: ChipBucketField, incoming: string[]) => {
      applyNormalizedBucket(field, appendUniqueChips(buckets[field], incoming));
    },
    [applyNormalizedBucket, buckets],
  );

  const handleRemoveChip = useCallback(
    (field: ChipBucketField, chip: string) => {
      applyNormalizedBucket(field, removeChipAt(buckets[field], chip));
    },
    [applyNormalizedBucket, buckets],
  );

  const handleSwitchChips = useCallback(() => {
    setViewMode("chips");
  }, []);

  const handleSwitchBatch = useCallback(() => {
    setBatchText(formatSyncPatchBatchText(value));
    setBatchError(null);
    setViewMode("batch");
  }, [value]);

  const handleBatchChange = useCallback(
    (nextText: string) => {
      setBatchText(nextText);
      try {
        const parsed = parseSyncPatchBatchText(nextText);
        setBatchError(null);
        const next: SyncRulePatch = {
          ...(value.enabledPresetIds !== undefined
            ? { enabledPresetIds: value.enabledPresetIds }
            : {}),
          serverOnly: parsed.serverOnly,
          syncOverride: parsed.syncOverride,
          localPrivate: parsed.localPrivate,
          ...(parsed.orderedRules.length > 0 ? { orderedRules: parsed.orderedRules } : {}),
        };
        setSyncedSignature(serializeSyncRulePatchRules(next));
        onChange(next);
      } catch (error) {
        setBatchError(formatPluginError(t, error));
      }
    },
    [onChange, t, value.enabledPresetIds],
  );

  const serverCopy = getSyncModeCopy(t, "serverOnly");
  const syncCopy = getSyncModeCopy(t, "sync");
  const hideCopy = getSyncModeCopy(t, "localPrivate");

  return (
    <View style={styles.column}>
      <SyncModeGuideCard styles={styles} t={t} />
      <PresetGroupSection
        enabledIds={effectivePresetIds}
        onTogglePreset={handleTogglePreset}
        styles={styles}
        t={t}
      />
      <View style={styles.row}>
        <Pressable
          accessibilityRole="button"
          onPress={handleSwitchChips}
          style={viewMode === "chips" ? styles.tabActive : styles.tabInactive}
        >
          <Text style={viewMode === "chips" ? styles.tabActiveText : styles.tabInactiveText}>
            {t("syncPolicy.views.chips")}
          </Text>
        </Pressable>
        <Pressable
          accessibilityRole="button"
          onPress={handleSwitchBatch}
          style={viewMode === "batch" ? styles.tabActive : styles.tabInactive}
        >
          <Text style={viewMode === "batch" ? styles.tabActiveText : styles.tabInactiveText}>
            {t("syncPolicy.views.batch")}
          </Text>
        </Pressable>
      </View>
      {viewMode === "chips" ? (
        <View style={styles.column}>
          {showNormalizedNotice ? (
            <View style={styles.alertWarning}>
              <Text style={styles.warningText}>{t("syncPolicy.normalizedNotice")}</Text>
            </View>
          ) : null}
          <RuleChipBox
            title={t("syncPolicy.boxes.serverOnlyTitle")}
            mode="serverOnly"
            examplesTip={serverCopy.examplesTip}
            chips={buckets.serverOnly}
            field="serverOnly"
            onAddChips={handleAddChips}
            onRemoveChip={handleRemoveChip}
            styles={styles}
            t={t}
          />
          <RuleChipBox
            title={t("syncPolicy.boxes.syncOverrideTitle")}
            mode="sync"
            examplesTip={syncCopy.examplesTip}
            chips={buckets.syncOverride}
            field="syncOverride"
            onAddChips={handleAddChips}
            onRemoveChip={handleRemoveChip}
            styles={styles}
            t={t}
          />
          <RuleChipBox
            title={t("syncPolicy.boxes.localPrivateTitle")}
            mode="localPrivate"
            examplesTip={hideCopy.examplesTip}
            chips={buckets.localPrivate}
            field="localPrivate"
            onAddChips={handleAddChips}
            onRemoveChip={handleRemoveChip}
            styles={styles}
            t={t}
          />
        </View>
      ) : (
        <BatchTextSection
          batchText={batchText}
          parseError={batchError}
          onChangeBatchText={handleBatchChange}
          styles={styles}
          t={t}
        />
      )}
      <PathEvaluatorSection
        effectivePatch={value}
        basePatches={basePatches}
        effectivePresetIds={effectivePresetIds}
        onRequestMigration={onRequestMigration}
        styles={styles}
        t={t}
      />
    </View>
  );
}
