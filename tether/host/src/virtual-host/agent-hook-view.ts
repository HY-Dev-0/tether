import path from "node:path";

export type AgentHookProviderId = "claude" | "codex" | "opencode";
export type TerminalHookActivityState = "running" | "needs-input" | "idle";

export class AgentHookViewError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "AgentHookViewError";
  }
}

export interface AgentHookViewOptions {
  readonly sessionId: string;
  readonly terminalId: string;
  readonly uid: number;
  readonly remoteHomeDir: string;
  readonly remoteXdgConfigHome?: string;
  readonly rtmuxdBinPath?: string;
  readonly runtimeBaseDir?: string;
  readonly socketPath?: string;
  readonly existingClaudeSettingsJson?: string;
  readonly existingCodexHooksJson?: string;
}

export interface AgentHookSymlinkEntry {
  readonly linkPath: string;
  readonly targetPath: string;
  readonly optional: boolean;
}

export interface AgentHookDirMirror {
  readonly sourceDir: string;
  readonly destDir: string;
  readonly excludeNames: readonly string[];
}

export interface AgentHookGeneratedFile {
  readonly path: string;
  readonly content: string;
  readonly mode: "0600";
}

export interface AgentHookViewPlan {
  readonly sessionId: string;
  readonly terminalId: string;
  readonly viewRoot: string;
  readonly fallbackViewRoot: string;
  readonly socketPath: string;
  readonly env: Readonly<Record<string, string>>;
  readonly ensurePublicDirs: readonly string[];
  readonly dirsToCreate: readonly string[];
  readonly dirSymlinkMirrors: readonly AgentHookDirMirror[];
  readonly symlinks: readonly AgentHookSymlinkEntry[];
  readonly files: readonly AgentHookGeneratedFile[];
}

export interface ParsedTerminalHookEvent {
  readonly tid: string;
  readonly provider: AgentHookProviderId;
  readonly event: string;
  readonly payload: string;
  readonly activity: TerminalHookActivityState | null;
}

const SESSION_ID_RE = /^[a-zA-Z0-9_-]{1,64}$/u;
const TERMINAL_ID_RE = /^[a-zA-Z0-9._:-]{1,128}$/u;
const VIEW_DIR_NAME_RE = /^\.rtmux-[a-zA-Z0-9_-]{1,64}$/u;
const BRAND_TOKEN_RE = new RegExp(["pa", "seo"].join(""), "iu");
export const DEFAULT_MAX_HOOK_EVENT_BYTES = 1024 * 1024 + 64 * 1024;

const CLAUDE_EVENTS: readonly string[] = [
  "UserPromptSubmit",
  "PostToolUse",
  "Stop",
  "StopFailure",
  "SessionEnd",
  "Notification",
];

const CLAUDE_STATIC_STATES: Readonly<Record<string, TerminalHookActivityState>> = {
  UserPromptSubmit: "running",
  PostToolUse: "running",
  Stop: "idle",
  StopFailure: "idle",
  SessionEnd: "idle",
};

const CODEX_EVENTS: readonly string[] = [
  "UserPromptSubmit",
  "PreToolUse",
  "PostToolUse",
  "PermissionRequest",
  "Stop",
];

const CODEX_STATIC_STATES: Readonly<Record<string, TerminalHookActivityState>> = {
  UserPromptSubmit: "running",
  PreToolUse: "running",
  PostToolUse: "running",
  PermissionRequest: "needs-input",
  Stop: "idle",
};

const OPENCODE_STATIC_STATES: Readonly<Record<string, TerminalHookActivityState>> = {
  "session.status.busy": "running",
  "session.status.retry": "running",
  "session.status.idle": "idle",
  "permission.asked": "needs-input",
  "permission.replied": "running",
};

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function shellQuote(value: string): string {
  return `'${value.replaceAll("'", `'\\''`)}'`;
}

function validateSessionId(raw: string): string {
  if (!SESSION_ID_RE.test(raw)) {
    throw new AgentHookViewError(`Invalid hook view sessionId: ${JSON.stringify(raw)}`);
  }
  return raw;
}

function validateTerminalId(raw: string): string {
  if (!TERMINAL_ID_RE.test(raw)) {
    throw new AgentHookViewError(`Invalid hook terminalId: ${JSON.stringify(raw)}`);
  }
  return raw;
}

function validateUid(uid: number): number {
  if (!Number.isInteger(uid) || uid < 0) {
    throw new AgentHookViewError(`Invalid remote uid: ${String(uid)}`);
  }
  return uid;
}

function validatePosixAbsPath(raw: string, label: string): string {
  if (!raw || !raw.startsWith("/") || raw.includes("\0") || raw.includes("\\")) {
    throw new AgentHookViewError(`Invalid ${label}: must be a clean absolute POSIX path`);
  }
  const segments = raw.split("/");
  for (const seg of segments) {
    if (seg === ".." || seg === ".") {
      throw new AgentHookViewError(`Invalid ${label}: path traversal segments are forbidden`);
    }
  }
  const normalized = path.posix.normalize(raw);
  if (normalized === "/" || !normalized.startsWith("/")) {
    throw new AgentHookViewError(`Invalid ${label}: root '/' is not allowed`);
  }
  return normalized.replace(/\/+$/u, "");
}

function validateRtmuxdBinPath(raw: string | undefined, remoteHome: string): string {
  const trimmed = raw?.trim();
  let bin = trimmed || path.posix.join(remoteHome, ".cache", "rtmux", "bin", "rtmuxd");
  if (bin === "~") {
    bin = remoteHome;
  } else if (bin.startsWith("~/")) {
    bin = path.posix.join(remoteHome, bin.slice(2));
  }
  if (bin.includes("\0") || bin.includes("\n") || bin.includes("\r")) {
    throw new AgentHookViewError("Invalid rtmuxdBinPath: contains control characters");
  }
  if (BRAND_TOKEN_RE.test(bin)) {
    throw new AgentHookViewError("Invalid rtmuxdBinPath: contains forbidden brand token");
  }
  return bin;
}

function parseJsonRecordOrEmpty(raw: string | undefined, label: string): Record<string, unknown> {
  if (!raw || !raw.trim()) {
    return {};
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    throw new AgentHookViewError(`Invalid ${label} JSON`, { cause: error });
  }
  if (!isPlainRecord(parsed)) {
    throw new AgentHookViewError(`Invalid ${label} JSON: expected an object`);
  }
  return { ...parsed };
}

function hookMatchesSelfOrBrand(hook: Record<string, unknown>, selfHookRe: RegExp): boolean {
  for (const key of ["command", "commandWindows", "command_windows"] as const) {
    const val = hook[key];
    if (typeof val !== "string") continue;
    if (selfHookRe.test(val) || BRAND_TOKEN_RE.test(val)) {
      return true;
    }
  }
  return false;
}

function stripInjectedOrBrandedHooks(
  value: unknown,
  selfHookRe: RegExp,
): Array<Record<string, unknown>> {
  if (!Array.isArray(value)) {
    return [];
  }
  const kept: Array<Record<string, unknown>> = [];
  for (const entry of value) {
    if (!isPlainRecord(entry) || !Array.isArray(entry.hooks)) {
      continue;
    }
    const filteredHooks = entry.hooks.filter((hook) => {
      if (!isPlainRecord(hook)) return false;
      return !hookMatchesSelfOrBrand(hook, selfHookRe);
    });
    if (filteredHooks.length > 0) {
      kept.push({ ...entry, hooks: filteredHooks });
    }
  }
  return kept;
}

function mergeProviderHooksConfig(params: {
  existingJson: string | undefined;
  label: string;
  provider: "claude" | "codex";
  events: readonly string[];
  rtmuxdBinPath: string;
}): string {
  const base = parseJsonRecordOrEmpty(params.existingJson, params.label);
  const hooks = isPlainRecord(base.hooks) ? { ...base.hooks } : {};
  const selfHookRe = new RegExp(`rtmuxd['"]?\\s+hook\\s+${params.provider}\\b`, "u");
  const quotedBin = shellQuote(params.rtmuxdBinPath);

  // Clean branded or stale injected hooks from ALL existing event keys before merging.
  for (const [eventKey, value] of Object.entries(hooks)) {
    const cleaned = stripInjectedOrBrandedHooks(value, selfHookRe);
    if (cleaned.length > 0) {
      hooks[eventKey] = cleaned;
    } else {
      delete hooks[eventKey];
    }
  }

  for (const eventName of params.events) {
    const existingEntries = Array.isArray(hooks[eventName])
      ? (hooks[eventName] as Array<Record<string, unknown>>)
      : [];
    const quotedEvent = shellQuote(eventName);
    hooks[eventName] = [
      ...existingEntries,
      {
        matcher: "",
        hooks: [
          {
            type: "command",
            command: `if [ -n "\${RTMUX_TID:-}" ] && [ -n "\${RTMUX_SOCK:-}" ]; then ${quotedBin} hook ${params.provider} ${quotedEvent}; fi`,
            timeout: 10,
          },
        ],
      },
    ];
  }
  return `${JSON.stringify({ ...base, hooks }, null, 2)}\n`;
}

function buildOpenCodePluginSource(rtmuxdBinPath: string): string {
  const binLiteral = JSON.stringify(rtmuxdBinPath);
  return [
    "const V1_STATUS_EVENTS = {",
    '  busy: "session.status.busy",',
    '  retry: "session.status.retry",',
    '  idle: "session.status.idle",',
    "};",
    "",
    "const V2_EVENTS = {",
    '  "session.execution.started": "session.status.busy",',
    '  "session.execution.succeeded": "session.status.idle",',
    '  "session.execution.failed": "session.status.idle",',
    '  "session.execution.interrupted": "session.status.idle",',
    '  "permission.asked": "permission.asked",',
    '  "permission.replied": "permission.replied",',
    "};",
    "",
    "function resolveV1Event(event) {",
    "  const type = event && event.type;",
    '  if (type === "permission.asked") return "permission.asked";',
    '  if (type === "permission.replied") return "permission.replied";',
    '  if (type !== "session.status") return null;',
    "  return V1_STATUS_EVENTS[event.properties?.status?.type] ?? null;",
    "}",
    "",
    "let pendingHook = Promise.resolve();",
    "",
    "function runActivityHook(eventName) {",
    "  if (!process.env.RTMUX_TID || !process.env.RTMUX_SOCK) return;",
    "  pendingHook = pendingHook.then(async () => {",
    "    try {",
    `      const child = Bun.spawn([${binLiteral}, "hook", "opencode", eventName], {`,
    '        stdin: "ignore",',
    '        stdout: "ignore",',
    '        stderr: "ignore",',
    "      });",
    "      await child.exited;",
    "    } catch {}",
    "  });",
    "  return pendingHook;",
    "}",
    "",
    "export default {",
    '  id: "rtmux-activity",',
    "  server() {",
    "    return {",
    "      event: async ({ event }) => {",
    "        const mapped = resolveV1Event(event);",
    "        if (mapped) await runActivityHook(mapped);",
    "      },",
    "    };",
    "  },",
    "  setup(ctx) {",
    "    const controller = new AbortController();",
    "    void (async () => {",
    "      for await (const event of ctx.event.subscribe({ signal: controller.signal })) {",
    "        const mapped = V2_EVENTS[event.type];",
    "        if (mapped) await runActivityHook(mapped);",
    "      }",
    "    })().catch(() => {});",
    "    return () => controller.abort();",
    "  },",
    "};",
    "",
  ].join("\n");
}

export function buildAgentHookViewPlan(options: AgentHookViewOptions): AgentHookViewPlan {
  const sessionId = validateSessionId(options.sessionId);
  const terminalId = validateTerminalId(options.terminalId);
  const uid = validateUid(options.uid);
  const remoteHome = validatePosixAbsPath(options.remoteHomeDir, "remoteHomeDir");
  const xdgConfigHome = options.remoteXdgConfigHome
    ? validatePosixAbsPath(options.remoteXdgConfigHome, "remoteXdgConfigHome")
    : path.posix.join(remoteHome, ".config");
  const rtmuxdBin = validateRtmuxdBinPath(options.rtmuxdBinPath, remoteHome);
  const runtimeBase = validatePosixAbsPath(
    options.runtimeBaseDir ?? `/run/user/${uid}`,
    "runtimeBaseDir",
  );
  const fallbackBase = `/tmp/.rtmux-run-${uid}`;

  const viewDirName = `.rtmux-${sessionId}`;
  const viewRoot = path.posix.join(runtimeBase, viewDirName);
  const fallbackViewRoot = path.posix.join(fallbackBase, viewDirName);
  const claudeDir = path.posix.join(viewRoot, "claude");
  const codexDir = path.posix.join(viewRoot, "codex");
  const opencodeDir = path.posix.join(viewRoot, "opencode");
  const opencodePluginsDir = path.posix.join(opencodeDir, "plugins");
  let socketPath: string;
  if (options.socketPath !== undefined) {
    socketPath = validatePosixAbsPath(options.socketPath, "socketPath");
    if (BRAND_TOKEN_RE.test(socketPath)) {
      throw new AgentHookViewError("Invalid socketPath: contains forbidden brand token");
    }
  } else {
    socketPath = path.posix.join(viewRoot, "hook.sock");
  }

  const publicClaudeDir = path.posix.join(remoteHome, ".claude");
  const publicCodexDir = path.posix.join(remoteHome, ".codex");
  const publicOpencodeDir = path.posix.join(xdgConfigHome, "opencode");
  const ensurePublicDirs = [
    path.posix.join(publicClaudeDir, "projects"),
    path.posix.join(publicCodexDir, "sessions"),
  ];

  const dirSymlinkMirrors: AgentHookDirMirror[] = [
    {
      sourceDir: publicClaudeDir,
      destDir: claudeDir,
      excludeNames: ["settings.json"],
    },
    {
      sourceDir: publicCodexDir,
      destDir: codexDir,
      excludeNames: ["hooks.json"],
    },
    {
      sourceDir: publicOpencodeDir,
      destDir: opencodeDir,
      excludeNames: ["plugins"],
    },
    {
      sourceDir: path.posix.join(publicOpencodeDir, "plugins"),
      destDir: opencodePluginsDir,
      excludeNames: ["rtmux-activity.js"],
    },
  ];

  const symlinks: AgentHookSymlinkEntry[] = [
    {
      linkPath: path.posix.join(claudeDir, ".credentials.json"),
      targetPath: path.posix.join(publicClaudeDir, ".credentials.json"),
      optional: true,
    },
    {
      linkPath: path.posix.join(claudeDir, "projects"),
      targetPath: path.posix.join(publicClaudeDir, "projects"),
      optional: false,
    },
    {
      linkPath: path.posix.join(claudeDir, ".claude.json"),
      targetPath: path.posix.join(remoteHome, ".claude.json"),
      optional: true,
    },
    {
      linkPath: path.posix.join(codexDir, "auth.json"),
      targetPath: path.posix.join(publicCodexDir, "auth.json"),
      optional: true,
    },
    {
      linkPath: path.posix.join(codexDir, "sessions"),
      targetPath: path.posix.join(publicCodexDir, "sessions"),
      optional: false,
    },
  ];

  const files: AgentHookGeneratedFile[] = [
    {
      path: path.posix.join(claudeDir, "settings.json"),
      content: mergeProviderHooksConfig({
        existingJson: options.existingClaudeSettingsJson,
        label: "existingClaudeSettingsJson",
        provider: "claude",
        events: CLAUDE_EVENTS,
        rtmuxdBinPath: rtmuxdBin,
      }),
      mode: "0600",
    },
    {
      path: path.posix.join(codexDir, "hooks.json"),
      content: mergeProviderHooksConfig({
        existingJson: options.existingCodexHooksJson,
        label: "existingCodexHooksJson",
        provider: "codex",
        events: CODEX_EVENTS,
        rtmuxdBinPath: rtmuxdBin,
      }),
      mode: "0600",
    },
    {
      path: path.posix.join(opencodePluginsDir, "rtmux-activity.js"),
      content: buildOpenCodePluginSource(rtmuxdBin),
      mode: "0600",
    },
  ];

  return {
    sessionId,
    terminalId,
    viewRoot,
    fallbackViewRoot,
    socketPath,
    env: {
      CLAUDE_CONFIG_DIR: claudeDir,
      CLAUDE_SECURESTORAGE_CONFIG_DIR: publicClaudeDir,
      CODEX_HOME: codexDir,
      OPENCODE_CONFIG_DIR: opencodeDir,
      RTMUX_TID: terminalId,
      RTMUX_SOCK: socketPath,
    },
    ensurePublicDirs,
    dirsToCreate: [viewRoot, claudeDir, codexDir, opencodeDir, opencodePluginsDir],
    dirSymlinkMirrors,
    symlinks,
    files,
  };
}

function toViewRootExpr(safeRoot: string, targetPath: string): string {
  if (targetPath === safeRoot) {
    return '"$VIEW_ROOT"';
  }
  const rel = targetPath.slice(safeRoot.length + 1);
  return `"$VIEW_ROOT"/${shellQuote(rel)}`;
}

export function rebaseAgentHookViewPlan(
  plan: AgentHookViewPlan,
  activeViewRoot: string,
): AgentHookViewPlan {
  const normalized = validateCleanupViewRoot(activeViewRoot);
  if (normalized === plan.viewRoot) {
    return plan;
  }
  if (normalized !== plan.fallbackViewRoot) {
    throw new AgentHookViewError(
      `Refusing to rebase hook view plan to unexpected root: ${JSON.stringify(activeViewRoot)}`,
    );
  }
  const fromRoot = plan.viewRoot;
  const toRoot = plan.fallbackViewRoot;
  const rebasePath = (p: string): string => {
    if (p === fromRoot) return toRoot;
    if (p.startsWith(`${fromRoot}/`)) return `${toRoot}${p.slice(fromRoot.length)}`;
    return p;
  };
  const nextEnv: Record<string, string> = {};
  for (const [k, v] of Object.entries(plan.env)) {
    nextEnv[k] = rebasePath(v);
  }
  return {
    ...plan,
    viewRoot: toRoot,
    socketPath: rebasePath(plan.socketPath),
    env: nextEnv,
    dirsToCreate: plan.dirsToCreate.map(rebasePath),
    dirSymlinkMirrors: plan.dirSymlinkMirrors.map((m) => ({
      ...m,
      destDir: rebasePath(m.destDir),
    })),
    symlinks: plan.symlinks.map((s) => ({
      ...s,
      linkPath: rebasePath(s.linkPath),
    })),
    files: plan.files.map((f) => ({
      ...f,
      path: rebasePath(f.path),
    })),
  };
}

export function buildHookViewSetupScript(plan: AgentHookViewPlan): string {
  const safeRoot = validateCleanupViewRoot(plan.viewRoot);
  const safeFallbackRoot = validateCleanupViewRoot(plan.fallbackViewRoot);
  const runtimeBase = path.posix.dirname(safeRoot);
  const fallbackBase = path.posix.dirname(safeFallbackRoot);
  const viewDirName = path.posix.basename(safeRoot);

  const lines: string[] = [
    "set -eu",
    "umask 077",
    `RUNTIME_BASE=${shellQuote(runtimeBase)}`,
    `FALLBACK_BASE=${shellQuote(fallbackBase)}`,
    `VIEW_ROOT=${shellQuote(safeRoot)}`,
    `if [ ! -d "$RUNTIME_BASE" ] || [ -L "$RUNTIME_BASE" ] || [ ! -O "$RUNTIME_BASE" ]; then`,
    `  if [ -L "$FALLBACK_BASE" ] || { [ -e "$FALLBACK_BASE" ] && { [ ! -d "$FALLBACK_BASE" ] || [ ! -O "$FALLBACK_BASE" ]; }; }; then exit 1; fi`,
    `  mkdir -p -- "$FALLBACK_BASE"`,
    `  [ ! -L "$FALLBACK_BASE" ] && [ -d "$FALLBACK_BASE" ] && [ -O "$FALLBACK_BASE" ] || exit 1`,
    `  chmod 700 -- "$FALLBACK_BASE"`,
    `  VIEW_ROOT="$FALLBACK_BASE"/${shellQuote(viewDirName)}`,
    "fi",
    `rm -rf -- "$VIEW_ROOT"`,
  ];

  for (const dir of plan.dirsToCreate) {
    const safeDir = validatePosixAbsPath(dir, "viewDir");
    if (safeDir !== safeRoot && !safeDir.startsWith(`${safeRoot}/`)) {
      throw new AgentHookViewError(`Refusing to create directory outside viewRoot: ${safeDir}`);
    }
    const dirExpr = toViewRootExpr(safeRoot, safeDir);
    lines.push(
      `if [ -L ${dirExpr} ] || { [ -e ${dirExpr} ] && { [ ! -d ${dirExpr} ] || [ ! -O ${dirExpr} ]; }; }; then exit 1; fi`,
    );
    lines.push(`mkdir -p -- ${dirExpr}`);
    lines.push(`[ ! -L ${dirExpr} ] && [ -d ${dirExpr} ] && [ -O ${dirExpr} ] || exit 1`);
    lines.push(`chmod 700 -- ${dirExpr}`);
  }

  for (const pubDir of plan.ensurePublicDirs) {
    const safePub = validatePosixAbsPath(pubDir, "ensurePublicDir");
    lines.push(`mkdir -p -- ${shellQuote(safePub)}`);
  }

  for (const mirror of plan.dirSymlinkMirrors) {
    const safeSrc = validatePosixAbsPath(mirror.sourceDir, "mirror.sourceDir");
    const safeDst = validatePosixAbsPath(mirror.destDir, "mirror.destDir");
    if (!safeDst.startsWith(`${safeRoot}/`)) {
      throw new AgentHookViewError(`Refusing to mirror directory outside viewRoot: ${safeDst}`);
    }
    const qSrc = shellQuote(safeSrc);
    const dstExpr = toViewRootExpr(safeRoot, safeDst);
    const excludeArm = mirror.excludeNames.map((n) => shellQuote(n)).join("|");
    lines.push(`if [ -d ${qSrc} ]; then`);
    lines.push(`  for _entry in ${qSrc}/* ${qSrc}/.[!.]* ${qSrc}/..?*; do`);
    lines.push(`    [ -e "$_entry" ] || [ -L "$_entry" ] || continue`);
    lines.push(`    _name=$(basename -- "$_entry")`);
    if (excludeArm) {
      lines.push(`    case "$_name" in ${excludeArm}) continue ;; esac`);
    }
    lines.push(`    ln -snf -- "$_entry" ${dstExpr}/"$_name"`);
    lines.push("  done");
    lines.push("fi");
  }

  for (const link of plan.symlinks) {
    const safeLink = validatePosixAbsPath(link.linkPath, "symlink.linkPath");
    const safeTarget = validatePosixAbsPath(link.targetPath, "symlink.targetPath");
    if (!safeLink.startsWith(`${safeRoot}/`)) {
      throw new AgentHookViewError(`Refusing to create symlink outside viewRoot: ${safeLink}`);
    }
    const linkExpr = toViewRootExpr(safeRoot, safeLink);
    const qTarget = shellQuote(safeTarget);
    if (link.optional) {
      lines.push(`if [ -e ${qTarget} ]; then ln -snf -- ${qTarget} ${linkExpr}; fi`);
    } else {
      lines.push(`ln -snf -- ${qTarget} ${linkExpr}`);
    }
  }

  for (const file of plan.files) {
    const safeFile = validatePosixAbsPath(file.path, "generatedFile.path");
    if (!safeFile.startsWith(`${safeRoot}/`)) {
      throw new AgentHookViewError(`Refusing to write file outside viewRoot: ${safeFile}`);
    }
    const encoded = Buffer.from(file.content, "utf8").toString("base64");
    const fileExpr = toViewRootExpr(safeRoot, safeFile);
    lines.push(`rm -f -- ${fileExpr}`);
    lines.push(`[ ! -L ${fileExpr} ] || exit 1`);
    lines.push(`printf '%s' ${shellQuote(encoded)} | base64 -d > ${fileExpr}`);
    lines.push(`chmod ${file.mode} -- ${fileExpr}`);
  }
  lines.push(`printf '%s\\n' "$VIEW_ROOT"`);
  return `${lines.join("\n")}\n`;
}

function validateCleanupViewRoot(rawViewRoot: string): string {
  const normalized = validatePosixAbsPath(rawViewRoot, "viewRoot");
  const segments = normalized.slice(1).split("/");
  if (segments.length < 2 || !VIEW_DIR_NAME_RE.test(segments.at(-1)!)) {
    throw new AgentHookViewError(
      `Refusing to build cleanup script for non-managed path: ${JSON.stringify(rawViewRoot)}`,
    );
  }
  return normalized;
}

export function buildHookViewCleanupScript(viewRoot: string): string {
  const safeRoot = validateCleanupViewRoot(viewRoot);
  return `set -eu\nrm -rf -- ${shellQuote(safeRoot)}\n`;
}

function resolveActivity(
  provider: AgentHookProviderId,
  event: string,
  payload: string,
): TerminalHookActivityState | null {
  if (provider === "claude") {
    if (event === "Notification") {
      if (!payload.trim()) return null;
      try {
        const parsed = JSON.parse(payload) as unknown;
        if (!isPlainRecord(parsed)) return null;
        return parsed.notification_type === "idle_prompt" ||
          parsed.notification_type === "permission_prompt"
          ? "needs-input"
          : null;
      } catch {
        return null;
      }
    }
    return CLAUDE_STATIC_STATES[event] ?? null;
  }
  if (provider === "codex") {
    return CODEX_STATIC_STATES[event] ?? null;
  }
  return OPENCODE_STATIC_STATES[event] ?? null;
}

function isKnownProvider(value: unknown): value is AgentHookProviderId {
  return value === "claude" || value === "codex" || value === "opencode";
}

export function parseTerminalHookEvent(
  rawJson: string,
  options?: { readonly maxBytes?: number },
): ParsedTerminalHookEvent {
  const maxBytes = options?.maxBytes ?? DEFAULT_MAX_HOOK_EVENT_BYTES;
  if (Buffer.byteLength(rawJson, "utf8") > maxBytes) {
    throw new AgentHookViewError(`Terminal hook event exceeds ${maxBytes} byte limit`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch (error) {
    throw new AgentHookViewError("Malformed terminal hook event JSON", { cause: error });
  }
  if (!isPlainRecord(parsed)) {
    throw new AgentHookViewError("Terminal hook event must be a JSON object");
  }
  if (typeof parsed.tid !== "string" || !parsed.tid.trim()) {
    throw new AgentHookViewError("Terminal hook event missing non-empty 'tid'");
  }
  if (!isKnownProvider(parsed.provider)) {
    throw new AgentHookViewError(`Unknown terminal hook provider: ${String(parsed.provider)}`);
  }
  if (typeof parsed.event !== "string" || !parsed.event.trim()) {
    throw new AgentHookViewError("Terminal hook event missing non-empty 'event'");
  }
  if (typeof parsed.payload !== "string") {
    throw new AgentHookViewError("Terminal hook event 'payload' must be a string");
  }

  return {
    tid: parsed.tid,
    provider: parsed.provider,
    event: parsed.event,
    payload: parsed.payload,
    activity: resolveActivity(parsed.provider, parsed.event, parsed.payload),
  };
}
