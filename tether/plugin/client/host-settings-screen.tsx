import type { PluginTheme } from "@getpaseo/plugin";
import { useRpc, type PluginSurfaceProps } from "@getpaseo/plugin/client";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Pressable, Switch, Text, TextInput, View } from "react-native";
import {
  deleteHost,
  EncryptedEnvelopeSchema,
  exportBackup,
  exportTotpUri,
  importBackup,
  listHosts,
  previewTotp,
  toContractSyncRulePatch,
  upsertHost,
  type SshCipherPolicy,
  type SshDynamicSiblingPolicy,
  type SshHostPublicSummary,
  type SshParentMode,
  type TotpPreviewResult,
} from "../shared/contracts.js";
import type { SyncRulePatch } from "../shared/sync-policy.js";
import {
  formatPluginError,
  getBackupModeLabel,
  getCipherPolicyLabel,
  getParentModeLabel,
  getSiblingPolicyLabel,
  useTetherPluginTranslation,
  type TetherTranslator,
} from "./i18n.js";
import { createSshPluginStyles, type SshPluginStyles } from "./styles.js";
import { SyncPolicyEditor } from "./sync-policy-editor.js";

interface HostFormDraft {
  readonly id?: string;
  readonly label: string;
  readonly target: string;
  readonly hostKeyFingerprintSha256: string;
  readonly privateKeyOriginal: string;
  readonly privateKeyPassphrase: string;
  readonly password: string;
  readonly passwordAppendOtp: boolean;
  readonly totpInput: string;
  readonly totpAccountHint: string;
  readonly vfsEnabled: boolean;
  readonly parentMode: SshParentMode;
  readonly dynamicSiblingPolicy: SshDynamicSiblingPolicy;
  readonly cipherPolicy: SshCipherPolicy;
  readonly mcpAlias: string;
  readonly roamingEnabled: boolean;
  readonly localConfigBaseDir: string;
  readonly syncPolicy: SyncRulePatch;
  readonly hasStoredPrivateKey: boolean;
  readonly hasStoredPassphrase: boolean;
  readonly hasStoredPassword: boolean;
  readonly hasStoredTotp: boolean;
  readonly clearPrivateKey: boolean;
  readonly clearPrivateKeyPassphrase: boolean;
  readonly clearPassword: boolean;
  readonly clearTotp: boolean;
}

const EMPTY_DRAFT: HostFormDraft = {
  label: "",
  target: "",
  hostKeyFingerprintSha256: "",
  privateKeyOriginal: "",
  privateKeyPassphrase: "",
  password: "",
  passwordAppendOtp: false,
  totpInput: "",
  totpAccountHint: "",
  vfsEnabled: true,
  parentMode: "virtual_sandbox",
  dynamicSiblingPolicy: "local_sidecar",
  cipherPolicy: "auto",
  mcpAlias: "hostbridge",
  roamingEnabled: false,
  localConfigBaseDir: "",
  syncPolicy: {},
  hasStoredPrivateKey: false,
  hasStoredPassphrase: false,
  hasStoredPassword: false,
  hasStoredTotp: false,
  clearPrivateKey: false,
  clearPrivateKeyPassphrase: false,
  clearPassword: false,
  clearTotp: false,
};

const PARENT_MODES: readonly SshParentMode[] = ["virtual_sandbox", "real_parent", "repo_only"];
const SIBLING_POLICIES: readonly SshDynamicSiblingPolicy[] = ["local_sidecar", "remote_overlay"];
const CIPHER_POLICIES: readonly SshCipherPolicy[] = [
  "auto",
  "aegis-128l",
  "chacha8-poly1305",
  "plaintext",
];
const BACKUP_MODES: readonly ("merge" | "replace")[] = ["merge", "replace"];
const TOTP_FIELD_LABEL = "TOTP (Base32 / otpauth:// / otpauth-migration://)";

function draftFromHost(host: SshHostPublicSummary): HostFormDraft {
  return {
    id: host.id,
    label: host.label,
    target: host.target,
    hostKeyFingerprintSha256: host.hostKeyFingerprintSha256 ?? "",
    privateKeyOriginal: "",
    privateKeyPassphrase: "",
    password: "",
    passwordAppendOtp: host.passwordAppendOtp,
    totpInput: "",
    totpAccountHint: "",
    vfsEnabled: host.vfs.enabled,
    parentMode: host.vfs.parentMode,
    dynamicSiblingPolicy: host.vfs.dynamicSiblingPolicy ?? "local_sidecar",
    cipherPolicy: host.vfs.cipherPolicy ?? "auto",
    mcpAlias: host.vfs.mcpAlias ?? "hostbridge",
    roamingEnabled: host.vfs.roamingConfig?.enabled ?? false,
    localConfigBaseDir: host.vfs.roamingConfig?.localConfigBaseDir ?? "",
    syncPolicy: host.vfs.syncPolicy ?? {},
    hasStoredPrivateKey: host.hasPrivateKey,
    hasStoredPassphrase: host.hasPassphrase,
    hasStoredPassword: host.hasPassword,
    hasStoredTotp: host.hasTotp,
    clearPrivateKey: false,
    clearPrivateKeyPassphrase: false,
    clearPassword: false,
    clearTotp: false,
  };
}

function resolveOptionalSecretInput(
  rawValue: string,
  shouldClear: boolean,
): string | null | undefined {
  if (rawValue.length > 0) return rawValue;
  if (shouldClear) return null;
  return undefined;
}

function ClearCredentialSwitch({
  label,
  value,
  onToggle,
  styles,
}: {
  readonly label: string;
  readonly value: boolean;
  readonly onToggle: (next: boolean) => void;
  readonly styles: SshPluginStyles;
}) {
  return (
    <View style={styles.rowBetween}>
      <Text style={styles.muted}>{label}</Text>
      <Switch accessibilityLabel={label} value={value} onValueChange={onToggle} />
    </View>
  );
}

function ChoicePill<T extends string>({
  value,
  label,
  selected,
  onSelect,
  styles,
}: {
  readonly value: T;
  readonly label: string;
  readonly selected: boolean;
  readonly onSelect: (value: T) => void;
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

function HostSummaryCard({
  host,
  onEdit,
  onPreviewTotp,
  onExportUri,
  onDelete,
  styles,
  t,
}: {
  readonly host: SshHostPublicSummary;
  readonly onEdit: (host: SshHostPublicSummary) => void;
  readonly onPreviewTotp: (hostId: string) => void;
  readonly onExportUri: (hostId: string) => void;
  readonly onDelete: (hostId: string) => void;
  readonly styles: SshPluginStyles;
  readonly t: TetherTranslator;
}) {
  const handleEdit = useCallback(() => onEdit(host), [host, onEdit]);
  const handlePreview = useCallback(() => onPreviewTotp(host.id), [host.id, onPreviewTotp]);
  const handleExport = useCallback(() => onExportUri(host.id), [host.id, onExportUri]);
  const handleDelete = useCallback(() => onDelete(host.id), [host.id, onDelete]);

  const storedLabel = t("hosts.card.statusStored");
  const notSetLabel = t("hosts.card.statusNotConfigured");
  const keyValue = host.hasPrivateKey ? (host.privateKeyFormat ?? storedLabel) : notSetLabel;
  const passwordValue = host.hasPassword ? storedLabel : notSetLabel;
  const totpValue = host.hasTotp ? storedLabel : notSetLabel;
  const roamingValue = host.vfs.roamingConfig?.enabled
    ? t("hosts.card.statusEnabled")
    : t("hosts.card.statusDisabled");

  return (
    <View style={styles.subCard}>
      <View style={styles.rowBetween}>
        <Text style={styles.label}>{host.label || host.target}</Text>
        <Text style={styles.muted}>{getParentModeLabel(t, host.vfs.parentMode)}</Text>
      </View>
      <Text style={styles.codeText}>{host.target}</Text>
      <View style={styles.rowWrap}>
        <Text style={styles.muted}>{t("hosts.card.keyLabel", { value: keyValue })}</Text>
        <Text style={styles.muted}>{t("hosts.card.passwordLabel", { value: passwordValue })}</Text>
        <Text style={styles.muted}>{t("hosts.card.totpLabel", { value: totpValue })}</Text>
        <Text style={styles.muted}>{t("hosts.card.roamingLabel", { value: roamingValue })}</Text>
      </View>
      <View style={styles.rowWrap}>
        <Pressable accessibilityRole="button" onPress={handleEdit} style={styles.buttonSmall}>
          <Text style={styles.buttonSecondaryText}>{t("hosts.card.edit")}</Text>
        </Pressable>
        {host.hasTotp ? (
          <Pressable accessibilityRole="button" onPress={handlePreview} style={styles.buttonSmall}>
            <Text style={styles.buttonSecondaryText}>{t("hosts.card.previewTotp")}</Text>
          </Pressable>
        ) : null}
        {host.hasTotp ? (
          <Pressable accessibilityRole="button" onPress={handleExport} style={styles.buttonSmall}>
            <Text style={styles.buttonSecondaryText}>{t("hosts.card.exportUri")}</Text>
          </Pressable>
        ) : null}
        <Pressable accessibilityRole="button" onPress={handleDelete} style={styles.buttonDanger}>
          <Text style={styles.buttonDangerText}>{t("hosts.card.delete")}</Text>
        </Pressable>
      </View>
    </View>
  );
}

function HostEditorForm({
  draft,
  saving,
  theme,
  compact,
  styles,
  t,
  onChangeDraft,
  onSave,
  onCancel,
  onPreviewDraftTotp,
}: {
  readonly draft: HostFormDraft;
  readonly saving: boolean;
  readonly theme: PluginTheme;
  readonly compact: boolean;
  readonly styles: SshPluginStyles;
  readonly t: TetherTranslator;
  readonly onChangeDraft: (next: HostFormDraft) => void;
  readonly onSave: () => void;
  readonly onCancel: () => void;
  readonly onPreviewDraftTotp: () => void;
}) {
  const updateField = useCallback(
    <K extends keyof HostFormDraft>(key: K, val: HostFormDraft[K]) => {
      onChangeDraft({ ...draft, [key]: val });
    },
    [draft, onChangeDraft],
  );
  const onLabel = useCallback((v: string) => updateField("label", v), [updateField]);
  const onTarget = useCallback((v: string) => updateField("target", v), [updateField]);
  const onFp = useCallback(
    (v: string) => updateField("hostKeyFingerprintSha256", v),
    [updateField],
  );
  const onKey = useCallback((v: string) => updateField("privateKeyOriginal", v), [updateField]);
  const onPassphrase = useCallback(
    (v: string) => updateField("privateKeyPassphrase", v),
    [updateField],
  );
  const onPassword = useCallback((v: string) => updateField("password", v), [updateField]);
  const onAppendOtp = useCallback(
    (v: boolean) => updateField("passwordAppendOtp", v),
    [updateField],
  );
  const onTotp = useCallback((v: string) => updateField("totpInput", v), [updateField]);
  const onHint = useCallback((v: string) => updateField("totpAccountHint", v), [updateField]);
  const onVfsEnabled = useCallback((v: boolean) => updateField("vfsEnabled", v), [updateField]);
  const onParentMode = useCallback(
    (v: SshParentMode) => updateField("parentMode", v),
    [updateField],
  );
  const onSibling = useCallback(
    (v: SshDynamicSiblingPolicy) => updateField("dynamicSiblingPolicy", v),
    [updateField],
  );
  const onCipher = useCallback(
    (v: SshCipherPolicy) => updateField("cipherPolicy", v),
    [updateField],
  );
  const onMcpAlias = useCallback((v: string) => updateField("mcpAlias", v), [updateField]);
  const onRoaming = useCallback((v: boolean) => updateField("roamingEnabled", v), [updateField]);
  const onRoamingDir = useCallback(
    (v: string) => updateField("localConfigBaseDir", v),
    [updateField],
  );
  const rowInputStyle = useMemo(() => [styles.input, styles.flex1], [styles.flex1, styles.input]);
  const onSyncPolicy = useCallback(
    (v: SyncRulePatch) => updateField("syncPolicy", v),
    [updateField],
  );
  const onClearKey = useCallback((v: boolean) => updateField("clearPrivateKey", v), [updateField]);
  const onClearPassphrase = useCallback(
    (v: boolean) => updateField("clearPrivateKeyPassphrase", v),
    [updateField],
  );
  const onClearPassword = useCallback(
    (v: boolean) => updateField("clearPassword", v),
    [updateField],
  );
  const onClearTotp = useCallback((v: boolean) => updateField("clearTotp", v), [updateField]);

  return (
    <View style={styles.card}>
      <Text style={styles.sectionTitle}>
        {draft.id ? t("hosts.editor.titleEdit") : t("hosts.editor.titleCreate")}
      </Text>
      <Text style={styles.muted}>{t("hosts.editor.preserveSecretsTip")}</Text>
      <Text style={styles.label}>{t("hosts.editor.displayNameLabel")}</Text>
      <TextInput
        value={draft.label}
        onChangeText={onLabel}
        placeholder={t("hosts.editor.displayNamePlaceholder")}
        style={styles.input}
      />
      <Text style={styles.label}>{t("hosts.editor.targetLabel")}</Text>
      <TextInput
        value={draft.target}
        onChangeText={onTarget}
        placeholder="user@target-user@198.51.100.20@198.51.100.10:22"
        autoCapitalize="none"
        autoCorrect={false}
        style={styles.input}
      />
      <Text style={styles.label}>{t("hosts.editor.fingerprintLabel")}</Text>
      <TextInput
        value={draft.hostKeyFingerprintSha256}
        onChangeText={onFp}
        placeholder="SHA256:..."
        autoCapitalize="none"
        autoCorrect={false}
        style={styles.input}
      />
      <Text style={styles.label}>{t("hosts.editor.privateKeyLabel")}</Text>
      <TextInput
        value={draft.privateKeyOriginal}
        onChangeText={onKey}
        multiline
        autoCapitalize="none"
        autoCorrect={false}
        placeholder={t("hosts.editor.privateKeyPlaceholder")}
        style={styles.multilineInput}
      />
      {draft.id && draft.hasStoredPrivateKey ? (
        <ClearCredentialSwitch
          label={t("hosts.editor.clearPrivateKey")}
          value={draft.clearPrivateKey}
          onToggle={onClearKey}
          styles={styles}
        />
      ) : null}
      <Text style={styles.label}>{t("hosts.editor.passphraseLabel")}</Text>
      <TextInput
        value={draft.privateKeyPassphrase}
        onChangeText={onPassphrase}
        secureTextEntry
        placeholder={t("hosts.editor.passphrasePlaceholder")}
        style={styles.input}
      />
      {draft.id && draft.hasStoredPassphrase ? (
        <ClearCredentialSwitch
          label={t("hosts.editor.clearPassphrase")}
          value={draft.clearPrivateKeyPassphrase}
          onToggle={onClearPassphrase}
          styles={styles}
        />
      ) : null}
      <Text style={styles.label}>{t("hosts.editor.passwordLabel")}</Text>
      <TextInput
        value={draft.password}
        onChangeText={onPassword}
        secureTextEntry
        placeholder={t("hosts.editor.passwordPlaceholder")}
        style={styles.input}
      />
      {draft.id && draft.hasStoredPassword ? (
        <ClearCredentialSwitch
          label={t("hosts.editor.clearPassword")}
          value={draft.clearPassword}
          onToggle={onClearPassword}
          styles={styles}
        />
      ) : null}
      <View style={styles.rowBetween}>
        <Text style={styles.label}>{t("hosts.editor.appendOtpLabel")}</Text>
        <Switch value={draft.passwordAppendOtp} onValueChange={onAppendOtp} />
      </View>
      <Text style={styles.label}>{TOTP_FIELD_LABEL}</Text>
      <TextInput
        value={draft.totpInput}
        onChangeText={onTotp}
        autoCapitalize="none"
        autoCorrect={false}
        placeholder={t("hosts.editor.totpPlaceholder")}
        style={styles.input}
      />
      {draft.id && draft.hasStoredTotp ? (
        <ClearCredentialSwitch
          label={t("hosts.editor.clearTotp")}
          value={draft.clearTotp}
          onToggle={onClearTotp}
          styles={styles}
        />
      ) : null}
      <View style={styles.row}>
        <TextInput
          value={draft.totpAccountHint}
          onChangeText={onHint}
          placeholder={t("hosts.editor.totpHintPlaceholder")}
          autoCapitalize="none"
          style={rowInputStyle}
        />
        <Pressable
          accessibilityRole="button"
          onPress={onPreviewDraftTotp}
          style={styles.buttonSmall}
        >
          <Text style={styles.buttonSecondaryText}>{t("hosts.editor.previewDraftTotp")}</Text>
        </Pressable>
      </View>
      <View style={styles.divider} />
      <View style={styles.rowBetween}>
        <Text style={styles.label}>{t("hosts.editor.vfsEnabledLabel")}</Text>
        <Switch value={draft.vfsEnabled} onValueChange={onVfsEnabled} />
      </View>
      <Text style={styles.label}>{t("hosts.editor.parentModeLabel")}</Text>
      <View style={styles.rowWrap}>
        {PARENT_MODES.map((value) => (
          <ChoicePill
            key={value}
            value={value}
            label={getParentModeLabel(t, value)}
            selected={draft.parentMode === value}
            onSelect={onParentMode}
            styles={styles}
          />
        ))}
      </View>
      <Text style={styles.label}>{t("hosts.editor.siblingPolicyLabel")}</Text>
      <View style={styles.rowWrap}>
        {SIBLING_POLICIES.map((value) => (
          <ChoicePill
            key={value}
            value={value}
            label={getSiblingPolicyLabel(t, value)}
            selected={draft.dynamicSiblingPolicy === value}
            onSelect={onSibling}
            styles={styles}
          />
        ))}
      </View>
      <Text style={styles.label}>{t("hosts.editor.cipherPolicyLabel")}</Text>
      <View style={styles.rowWrap}>
        {CIPHER_POLICIES.map((value) => (
          <ChoicePill
            key={value}
            value={value}
            label={getCipherPolicyLabel(t, value)}
            selected={draft.cipherPolicy === value}
            onSelect={onCipher}
            styles={styles}
          />
        ))}
      </View>
      <Text style={styles.label}>{t("hosts.editor.mcpAliasLabel")}</Text>
      <TextInput
        value={draft.mcpAlias}
        onChangeText={onMcpAlias}
        placeholder="hostbridge"
        autoCapitalize="none"
        autoCorrect={false}
        style={styles.input}
      />
      <View style={styles.rowBetween}>
        <Text style={styles.label}>{t("hosts.editor.roamingEnabledLabel")}</Text>
        <Switch value={draft.roamingEnabled} onValueChange={onRoaming} />
      </View>
      {draft.roamingEnabled ? (
        <TextInput
          value={draft.localConfigBaseDir}
          onChangeText={onRoamingDir}
          placeholder={t("hosts.editor.roamingDirPlaceholder")}
          autoCapitalize="none"
          autoCorrect={false}
          style={styles.input}
        />
      ) : null}
      <View style={styles.divider} />
      <Text style={styles.sectionTitle}>{t("hosts.editor.syncPolicyTitle")}</Text>
      <SyncPolicyEditor
        value={draft.syncPolicy}
        onChange={onSyncPolicy}
        theme={theme}
        compact={compact}
      />
      <View style={styles.rowWrap}>
        <Pressable
          accessibilityRole="button"
          disabled={saving}
          onPress={onSave}
          style={saving ? styles.buttonDisabled : styles.buttonPrimary}
        >
          <Text style={styles.buttonPrimaryText}>
            {saving ? t("hosts.editor.saving") : t("hosts.editor.saveHost")}
          </Text>
        </Pressable>
        <Pressable accessibilityRole="button" onPress={onCancel} style={styles.buttonSecondary}>
          <Text style={styles.buttonSecondaryText}>{t("hosts.editor.cancel")}</Text>
        </Pressable>
      </View>
    </View>
  );
}

function BackupPackSection({
  styles,
  t,
  onImported,
}: {
  readonly styles: SshPluginStyles;
  readonly t: TetherTranslator;
  readonly onImported: () => void;
}) {
  const callExport = useRpc(exportBackup);
  const callImport = useRpc(importBackup);
  const [backupPassword, setBackupPassword] = useState("");
  const [mode, setMode] = useState<"merge" | "replace">("merge");
  const [payloadText, setPayloadText] = useState("");
  const [status, setStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleExport = useCallback(async () => {
    setError(null);
    setStatus(null);
    try {
      const res = await callExport({ backupPassword });
      setPayloadText(JSON.stringify(res.envelope, null, 2));
      setStatus(
        t("backup.exportSuccess", {
          hosts: t("counts.hosts", { count: res.hostCount }),
          patches: t("counts.patches", { count: res.projectPatchCount }),
        }),
      );
    } catch (err) {
      setError(formatPluginError(t, err));
    }
  }, [backupPassword, callExport, t]);

  const handleImport = useCallback(async () => {
    setError(null);
    setStatus(null);
    try {
      const envelope = EncryptedEnvelopeSchema.parse(JSON.parse(payloadText));
      const res = await callImport({ envelope, backupPassword, mode });
      setStatus(
        t("backup.importSuccess", {
          mode: getBackupModeLabel(t, mode),
          hosts: t("counts.hosts", { count: res.totalHosts }),
          patches: t("counts.patches", { count: res.projectPatchCount }),
        }),
      );
      onImported();
    } catch (err) {
      setError(formatPluginError(t, err));
    }
  }, [backupPassword, callImport, mode, onImported, payloadText, t]);

  return (
    <View style={styles.card}>
      <Text style={styles.sectionTitle}>{t("backup.title")}</Text>
      <Text style={styles.muted}>{t("backup.subtitle")}</Text>
      <TextInput
        value={backupPassword}
        onChangeText={setBackupPassword}
        secureTextEntry
        placeholder={t("backup.passwordPlaceholder")}
        style={styles.input}
      />
      <View style={styles.rowWrap}>
        {BACKUP_MODES.map((value) => (
          <ChoicePill
            key={value}
            value={value}
            label={getBackupModeLabel(t, value)}
            selected={mode === value}
            onSelect={setMode}
            styles={styles}
          />
        ))}
        <Pressable accessibilityRole="button" onPress={handleExport} style={styles.buttonSecondary}>
          <Text style={styles.buttonSecondaryText}>{t("backup.exportButton")}</Text>
        </Pressable>
        <Pressable accessibilityRole="button" onPress={handleImport} style={styles.buttonPrimary}>
          <Text style={styles.buttonPrimaryText}>{t("backup.importButton")}</Text>
        </Pressable>
      </View>
      <TextInput
        value={payloadText}
        onChangeText={setPayloadText}
        multiline
        autoCapitalize="none"
        autoCorrect={false}
        placeholder={t("backup.payloadPlaceholder")}
        style={styles.multilineInput}
      />
      {status ? (
        <View style={styles.alertSuccess}>
          <Text style={styles.successText}>{status}</Text>
        </View>
      ) : null}
      {error ? (
        <View style={styles.alertError}>
          <Text accessibilityRole="alert" style={styles.errorText}>
            {error}
          </Text>
        </View>
      ) : null}
    </View>
  );
}

export function HostSettingsScreen({ theme, layout }: PluginSurfaceProps) {
  const { t } = useTetherPluginTranslation();
  const styles = useMemo(
    () => createSshPluginStyles(theme, layout.compact),
    [theme, layout.compact],
  );
  const callList = useRpc(listHosts);
  const callUpsert = useRpc(upsertHost);
  const callDelete = useRpc(deleteHost);
  const callPreview = useRpc(previewTotp);
  const callExportUri = useRpc(exportTotpUri);

  const [hosts, setHosts] = useState<SshHostPublicSummary[]>([]);
  const [draft, setDraft] = useState<HostFormDraft | null>(null);
  const [saving, setSaving] = useState(false);
  const [totpPreview, setTotpPreview] = useState<TotpPreviewResult | null>(null);
  const [exportedUri, setExportedUri] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    setError(null);
    try {
      const res = await callList({});
      setHosts(res.hosts);
    } catch (err) {
      setError(formatPluginError(t, err));
    }
  }, [callList, t]);

  useEffect(() => {
    let active = true;
    void callList({}).then(
      (res) => {
        if (!active) return undefined;
        setHosts(res.hosts);
        return undefined;
      },
      (err: unknown) => {
        if (!active) return;
        setError(formatPluginError(t, err));
      },
    );
    return () => {
      active = false;
    };
  }, [callList, t]);

  const handleNewHost = useCallback(() => {
    setDraft(EMPTY_DRAFT);
    setTotpPreview(null);
    setExportedUri(null);
    setMessage(null);
    setError(null);
  }, []);

  const handleEditHost = useCallback((host: SshHostPublicSummary) => {
    setDraft(draftFromHost(host));
    setTotpPreview(null);
    setExportedUri(null);
    setMessage(null);
    setError(null);
  }, []);

  const handleCancelEdit = useCallback(() => {
    setDraft(null);
  }, []);

  const handleSave = useCallback(async () => {
    if (!draft) return;
    setSaving(true);
    setError(null);
    setMessage(null);
    try {
      const trimmedKey = draft.privateKeyOriginal.trim();
      const trimmedPass = draft.privateKeyPassphrase;
      const trimmedPw = draft.password;
      const trimmedTotp = draft.totpInput.trim();
      const trimmedFp = draft.hostKeyFingerprintSha256.trim();
      const nextFp = trimmedFp || (draft.id ? null : undefined);
      const nextKey = resolveOptionalSecretInput(trimmedKey, draft.clearPrivateKey);
      const nextPass = resolveOptionalSecretInput(trimmedPass, draft.clearPrivateKeyPassphrase);
      const nextPw = resolveOptionalSecretInput(trimmedPw, draft.clearPassword);
      const nextTotp = resolveOptionalSecretInput(trimmedTotp, draft.clearTotp);
      await callUpsert({
        ...(draft.id ? { id: draft.id } : {}),
        label: draft.label,
        target: draft.target,
        ...(nextFp !== undefined ? { hostKeyFingerprintSha256: nextFp } : {}),
        ...(nextKey !== undefined ? { privateKeyOriginal: nextKey } : {}),
        ...(nextPass !== undefined ? { privateKeyPassphrase: nextPass } : {}),
        ...(nextPw !== undefined ? { password: nextPw } : {}),
        passwordAppendOtp: draft.passwordAppendOtp,
        ...(nextTotp !== undefined ? { totpInput: nextTotp } : {}),
        ...(draft.totpAccountHint.trim() ? { totpAccountHint: draft.totpAccountHint.trim() } : {}),
        vfs: {
          enabled: draft.vfsEnabled,
          parentMode: draft.parentMode,
          dynamicSiblingPolicy: draft.dynamicSiblingPolicy,
          cipherPolicy: draft.cipherPolicy,
          mcpAlias: draft.mcpAlias.trim() || "hostbridge",
          syncPolicy: toContractSyncRulePatch(draft.syncPolicy),
          roamingConfig: {
            enabled: draft.roamingEnabled,
            ...(draft.localConfigBaseDir.trim()
              ? { localConfigBaseDir: draft.localConfigBaseDir.trim() }
              : {}),
          },
        },
      });
      setMessage(t("hosts.screen.savedMessage"));
      setDraft(null);
      await refresh();
    } catch (err) {
      setError(formatPluginError(t, err));
    } finally {
      setSaving(false);
    }
  }, [callUpsert, draft, refresh, t]);

  const handleDeleteHost = useCallback(
    async (hostId: string) => {
      setError(null);
      try {
        await callDelete({ hostId });
        setMessage(t("hosts.screen.deletedMessage"));
        await refresh();
      } catch (err) {
        setError(formatPluginError(t, err));
      }
    },
    [callDelete, refresh, t],
  );

  const handlePreviewHostTotp = useCallback(
    async (hostId: string) => {
      setError(null);
      try {
        const res = await callPreview({ hostId });
        setTotpPreview(res);
      } catch (err) {
        setError(formatPluginError(t, err));
      }
    },
    [callPreview, t],
  );

  const handlePreviewDraftTotp = useCallback(async () => {
    if (!draft) return;
    setError(null);
    try {
      const res = await callPreview({
        ...(draft.totpInput.trim() ? { totpInput: draft.totpInput.trim() } : { hostId: draft.id }),
        ...(draft.totpAccountHint.trim() ? { accountHint: draft.totpAccountHint.trim() } : {}),
      });
      setTotpPreview(res);
    } catch (err) {
      setError(formatPluginError(t, err));
    }
  }, [callPreview, draft, t]);

  const handleExportUri = useCallback(
    async (hostId: string) => {
      setError(null);
      try {
        const res = await callExportUri({ hostId });
        setExportedUri(res.otpAuthUri);
      } catch (err) {
        setError(formatPluginError(t, err));
      }
    },
    [callExportUri, t],
  );

  return (
    <View style={styles.column}>
      <View style={styles.card}>
        <View style={styles.rowBetween}>
          <Text style={styles.title}>{t("hosts.screen.title")}</Text>
          <View style={styles.row}>
            <Pressable accessibilityRole="button" onPress={refresh} style={styles.buttonSmall}>
              <Text style={styles.buttonSecondaryText}>{t("hosts.screen.refresh")}</Text>
            </Pressable>
            <Pressable
              accessibilityRole="button"
              onPress={handleNewHost}
              style={styles.buttonPrimary}
            >
              <Text style={styles.buttonPrimaryText}>{t("hosts.screen.addHost")}</Text>
            </Pressable>
          </View>
        </View>
        <Text style={styles.tip}>{t("hosts.screen.securityTip")}</Text>
        {hosts.length === 0 ? <Text style={styles.muted}>{t("hosts.screen.empty")}</Text> : null}
        {hosts.map((host) => (
          <HostSummaryCard
            key={host.id}
            host={host}
            onEdit={handleEditHost}
            onPreviewTotp={handlePreviewHostTotp}
            onExportUri={handleExportUri}
            onDelete={handleDeleteHost}
            styles={styles}
            t={t}
          />
        ))}
      </View>

      {message ? (
        <View style={styles.alertSuccess}>
          <Text style={styles.successText}>{message}</Text>
        </View>
      ) : null}
      {error ? (
        <View style={styles.alertError}>
          <Text accessibilityRole="alert" style={styles.errorText}>
            {error}
          </Text>
        </View>
      ) : null}
      {totpPreview ? (
        <View style={styles.card}>
          <Text style={styles.label}>
            {t("hosts.screen.totpPreviewTitle", { algorithm: totpPreview.algorithm })}
          </Text>
          <Text style={styles.totpCode}>{totpPreview.code}</Text>
          <Text style={styles.muted}>
            {t("hosts.screen.totpRemaining", {
              remaining: t("counts.seconds", {
                count: Math.ceil(totpPreview.remainingMs / 1000),
              }),
              period: t("counts.seconds", { count: totpPreview.periodSeconds }),
            })}
          </Text>
        </View>
      ) : null}
      {exportedUri ? (
        <View style={styles.card}>
          <Text style={styles.label}>{t("hosts.screen.exportedUriTitle")}</Text>
          <TextInput value={exportedUri} editable={false} multiline style={styles.multilineInput} />
        </View>
      ) : null}

      {draft ? (
        <HostEditorForm
          key={draft.id ?? "__new__"}
          draft={draft}
          saving={saving}
          theme={theme}
          compact={layout.compact}
          styles={styles}
          t={t}
          onChangeDraft={setDraft}
          onSave={handleSave}
          onCancel={handleCancelEdit}
          onPreviewDraftTotp={handlePreviewDraftTotp}
        />
      ) : null}

      <BackupPackSection styles={styles} t={t} onImported={refresh} />
    </View>
  );
}
