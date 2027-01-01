import type { PluginTheme } from "@getpaseo/plugin";
import type { TextStyle, ViewStyle } from "react-native";

export interface SshPluginStyles {
  readonly screen: ViewStyle;
  readonly scrollContent: ViewStyle;
  readonly card: ViewStyle;
  readonly subCard: ViewStyle;
  readonly row: ViewStyle;
  readonly rowBetween: ViewStyle;
  readonly rowWrap: ViewStyle;
  readonly column: ViewStyle;
  readonly flex1: ViewStyle;
  readonly title: TextStyle;
  readonly sectionTitle: TextStyle;
  readonly label: TextStyle;
  readonly body: TextStyle;
  readonly muted: TextStyle;
  readonly tip: TextStyle;
  readonly codeText: TextStyle;
  readonly errorText: TextStyle;
  readonly successText: TextStyle;
  readonly warningText: TextStyle;
  readonly input: TextStyle;
  readonly multilineInput: TextStyle;
  readonly buttonPrimary: ViewStyle;
  readonly buttonSecondary: ViewStyle;
  readonly buttonDanger: ViewStyle;
  readonly buttonSmall: ViewStyle;
  readonly buttonDisabled: ViewStyle;
  readonly buttonPrimaryText: TextStyle;
  readonly buttonSecondaryText: TextStyle;
  readonly buttonDangerText: TextStyle;
  readonly pillActive: ViewStyle;
  readonly pillInactive: ViewStyle;
  readonly pillActiveText: TextStyle;
  readonly pillInactiveText: TextStyle;
  readonly chipServer: ViewStyle;
  readonly chipSync: ViewStyle;
  readonly chipHide: ViewStyle;
  readonly chipTextServer: TextStyle;
  readonly chipTextSync: TextStyle;
  readonly chipTextHide: TextStyle;
  readonly badgeSync: ViewStyle;
  readonly badgeServer: ViewStyle;
  readonly badgeHide: ViewStyle;
  readonly badgeSyncText: TextStyle;
  readonly badgeServerText: TextStyle;
  readonly badgeHideText: TextStyle;
  readonly traceRow: ViewStyle;
  readonly traceYieldRow: ViewStyle;
  readonly divider: ViewStyle;
  readonly alertError: ViewStyle;
  readonly alertSuccess: ViewStyle;
  readonly alertWarning: ViewStyle;
  readonly tabActive: ViewStyle;
  readonly tabInactive: ViewStyle;
  readonly tabActiveText: TextStyle;
  readonly tabInactiveText: TextStyle;
  readonly totpCode: TextStyle;
}

export function createSshPluginStyles(theme: PluginTheme, compact: boolean): SshPluginStyles {
  const c = theme.colors;
  const pad = compact ? 12 : 18;
  const gap = compact ? 10 : 14;
  const baseFont = theme.fontSize?.base ?? 14;
  const smFont = theme.fontSize?.sm ?? 12;
  const lgFont = theme.fontSize?.lg ?? 16;

  return {
    screen: {
      flex: 1,
      backgroundColor: c.surface0,
    },
    scrollContent: {
      padding: pad,
      gap,
    },
    card: {
      backgroundColor: c.surface1,
      borderColor: c.border,
      borderWidth: 1,
      borderRadius: 10,
      padding: pad,
      gap: 10,
    },
    subCard: {
      backgroundColor: c.surface2,
      borderColor: c.border,
      borderWidth: 1,
      borderRadius: 8,
      padding: compact ? 10 : 12,
      gap: 8,
    },
    row: {
      flexDirection: "row",
      alignItems: "center",
      gap: 8,
    },
    rowBetween: {
      flexDirection: "row",
      alignItems: "center",
      justifyContent: "space-between",
      gap: 8,
      flexWrap: "wrap",
    },
    rowWrap: {
      flexDirection: "row",
      alignItems: "center",
      flexWrap: "wrap",
      gap: 6,
    },
    column: {
      gap: 6,
    },
    flex1: {
      flex: 1,
      minWidth: 140,
    },
    title: {
      color: c.foreground,
      fontSize: compact ? lgFont + 1 : lgFont + 3,
      fontWeight: "600",
    },
    sectionTitle: {
      color: c.foreground,
      fontSize: baseFont + 1,
      fontWeight: "600",
    },
    label: {
      color: c.foreground,
      fontSize: smFont + 1,
      fontWeight: "500",
    },
    body: {
      color: c.foreground,
      fontSize: baseFont,
    },
    muted: {
      color: c.foregroundMuted,
      fontSize: smFont,
    },
    tip: {
      color: c.foregroundMuted,
      fontSize: smFont,
      lineHeight: smFont + 5,
    },
    codeText: {
      color: c.foreground,
      fontSize: smFont,
      fontFamily: "monospace",
    },
    errorText: {
      color: c.statusDanger,
      fontSize: smFont,
    },
    successText: {
      color: c.statusSuccess,
      fontSize: smFont,
    },
    warningText: {
      color: c.statusWarning,
      fontSize: smFont,
    },
    input: {
      backgroundColor: c.surface0,
      borderColor: c.border,
      borderWidth: 1,
      borderRadius: 6,
      paddingHorizontal: 10,
      paddingVertical: compact ? 7 : 8,
      color: c.foreground,
      fontSize: smFont + 1,
    },
    multilineInput: {
      backgroundColor: c.surface0,
      borderColor: c.border,
      borderWidth: 1,
      borderRadius: 6,
      paddingHorizontal: 10,
      paddingVertical: 8,
      color: c.foreground,
      fontSize: smFont,
      minHeight: 84,
      textAlignVertical: "top",
    },
    buttonPrimary: {
      backgroundColor: c.accent,
      borderRadius: 6,
      paddingHorizontal: 12,
      paddingVertical: compact ? 7 : 8,
      alignItems: "center",
      justifyContent: "center",
    },
    buttonSecondary: {
      backgroundColor: c.surface2,
      borderColor: c.border,
      borderWidth: 1,
      borderRadius: 6,
      paddingHorizontal: 12,
      paddingVertical: compact ? 7 : 8,
      alignItems: "center",
      justifyContent: "center",
    },
    buttonDanger: {
      backgroundColor: c.surface0,
      borderColor: c.statusDanger,
      borderWidth: 1,
      borderRadius: 6,
      paddingHorizontal: 12,
      paddingVertical: compact ? 7 : 8,
      alignItems: "center",
      justifyContent: "center",
    },
    buttonSmall: {
      backgroundColor: c.surface2,
      borderColor: c.border,
      borderWidth: 1,
      borderRadius: 6,
      paddingHorizontal: 9,
      paddingVertical: 5,
      alignItems: "center",
      justifyContent: "center",
    },
    buttonDisabled: {
      backgroundColor: c.surface2,
      borderColor: c.border,
      borderWidth: 1,
      borderRadius: 6,
      paddingHorizontal: 12,
      paddingVertical: compact ? 7 : 8,
      alignItems: "center",
      justifyContent: "center",
      opacity: 0.55,
    },
    buttonPrimaryText: {
      color: c.accentForeground,
      fontSize: smFont,
      fontWeight: "600",
    },
    buttonSecondaryText: {
      color: c.foreground,
      fontSize: smFont,
      fontWeight: "500",
    },
    buttonDangerText: {
      color: c.statusDanger,
      fontSize: smFont,
      fontWeight: "500",
    },
    pillActive: {
      backgroundColor: c.accent,
      borderColor: c.accent,
      borderWidth: 1,
      borderRadius: 999,
      paddingHorizontal: 10,
      paddingVertical: 5,
    },
    pillInactive: {
      backgroundColor: c.surface0,
      borderColor: c.border,
      borderWidth: 1,
      borderRadius: 999,
      paddingHorizontal: 10,
      paddingVertical: 5,
    },
    pillActiveText: {
      color: c.accentForeground,
      fontSize: smFont,
      fontWeight: "600",
    },
    pillInactiveText: {
      color: c.foreground,
      fontSize: smFont,
    },
    chipServer: {
      flexDirection: "row",
      alignItems: "center",
      gap: 6,
      backgroundColor: c.surface0,
      borderColor: c.statusWarning,
      borderWidth: 1,
      borderRadius: 999,
      paddingHorizontal: 9,
      paddingVertical: 4,
    },
    chipSync: {
      flexDirection: "row",
      alignItems: "center",
      gap: 6,
      backgroundColor: c.surface0,
      borderColor: c.statusSuccess,
      borderWidth: 1,
      borderRadius: 999,
      paddingHorizontal: 9,
      paddingVertical: 4,
    },
    chipHide: {
      flexDirection: "row",
      alignItems: "center",
      gap: 6,
      backgroundColor: c.surface0,
      borderColor: c.statusDanger,
      borderWidth: 1,
      borderRadius: 999,
      paddingHorizontal: 9,
      paddingVertical: 4,
    },
    chipTextServer: {
      color: c.statusWarning,
      fontSize: smFont,
    },
    chipTextSync: {
      color: c.statusSuccess,
      fontSize: smFont,
    },
    chipTextHide: {
      color: c.statusDanger,
      fontSize: smFont,
    },
    badgeSync: {
      backgroundColor: c.surface0,
      borderColor: c.statusSuccess,
      borderWidth: 1,
      borderRadius: 6,
      paddingHorizontal: 8,
      paddingVertical: 3,
      alignSelf: "flex-start",
    },
    badgeServer: {
      backgroundColor: c.surface0,
      borderColor: c.statusWarning,
      borderWidth: 1,
      borderRadius: 6,
      paddingHorizontal: 8,
      paddingVertical: 3,
      alignSelf: "flex-start",
    },
    badgeHide: {
      backgroundColor: c.surface0,
      borderColor: c.statusDanger,
      borderWidth: 1,
      borderRadius: 6,
      paddingHorizontal: 8,
      paddingVertical: 3,
      alignSelf: "flex-start",
    },
    badgeSyncText: {
      color: c.statusSuccess,
      fontSize: smFont,
      fontWeight: "600",
    },
    badgeServerText: {
      color: c.statusWarning,
      fontSize: smFont,
      fontWeight: "600",
    },
    badgeHideText: {
      color: c.statusDanger,
      fontSize: smFont,
      fontWeight: "600",
    },
    traceRow: {
      backgroundColor: c.surface0,
      borderColor: c.border,
      borderWidth: 1,
      borderRadius: 6,
      padding: 8,
      gap: 2,
    },
    traceYieldRow: {
      backgroundColor: c.surface0,
      borderColor: c.statusSuccess,
      borderWidth: 1,
      borderRadius: 6,
      padding: 8,
      gap: 2,
    },
    divider: {
      height: 1,
      backgroundColor: c.border,
    },
    alertError: {
      backgroundColor: c.surface0,
      borderColor: c.statusDanger,
      borderWidth: 1,
      borderRadius: 6,
      padding: 9,
      gap: 4,
    },
    alertSuccess: {
      backgroundColor: c.surface0,
      borderColor: c.statusSuccess,
      borderWidth: 1,
      borderRadius: 6,
      padding: 9,
      gap: 4,
    },
    alertWarning: {
      backgroundColor: c.surface0,
      borderColor: c.statusWarning,
      borderWidth: 1,
      borderRadius: 6,
      padding: 9,
      gap: 4,
    },
    tabActive: {
      backgroundColor: c.accent,
      borderColor: c.accent,
      borderWidth: 1,
      borderRadius: 6,
      paddingHorizontal: 10,
      paddingVertical: 6,
    },
    tabInactive: {
      backgroundColor: c.surface0,
      borderColor: c.border,
      borderWidth: 1,
      borderRadius: 6,
      paddingHorizontal: 10,
      paddingVertical: 6,
    },
    tabActiveText: {
      color: c.accentForeground,
      fontSize: smFont,
      fontWeight: "600",
    },
    tabInactiveText: {
      color: c.foreground,
      fontSize: smFont,
    },
    totpCode: {
      color: c.accent,
      fontSize: lgFont + 4,
      fontWeight: "700",
      letterSpacing: 2,
    },
  };
}
