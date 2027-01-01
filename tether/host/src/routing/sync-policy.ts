export type SyncRouteMode = "sync" | "serverOnly" | "localPrivate";

export interface SyncModeMeta {
  readonly mode: SyncRouteMode;
  readonly tag: ":sync" | ":server" | ":hide";
  readonly label: string;
  readonly subtitle: string;
  readonly summary: string;
  readonly examplesTip: string;
}

export interface SyncPresetGroup {
  readonly id: string;
  readonly label: string;
  readonly description: string;
  readonly defaultEnabled: boolean;
  readonly defaultCollapsed: boolean;
  readonly roamingOnly?: boolean;
  readonly syncLocked?: readonly string[];
  readonly serverOnly?: readonly string[];
  readonly syncOverride?: readonly string[];
  readonly localPrivate?: readonly string[];
}

export interface OrderedSyncRule {
  readonly mode: SyncRouteMode;
  readonly pattern: string;
}

export interface SyncRulePatch {
  readonly enabledPresetIds?: readonly string[];
  readonly serverOnly?: readonly string[];
  readonly syncOverride?: readonly string[];
  readonly localPrivate?: readonly string[];
  readonly orderedRules?: readonly OrderedSyncRule[];
}

export interface SyncRouteEvalOptions {
  readonly isDirectory?: boolean;
  readonly isGitTracked?: boolean;
  readonly caseInsensitive?: boolean;
  readonly enabledPresetIds?: readonly string[];
  readonly patch?: SyncRulePatch;
  readonly patches?: readonly SyncRulePatch[];
}

export interface SyncRouteTraceStep {
  readonly sourceKind: "default" | "preset" | "patch";
  readonly sourceId: string;
  readonly pattern: string;
  readonly mode: SyncRouteMode;
  readonly applied: boolean;
  readonly yieldedByGitTracked?: boolean;
  readonly reasonZh: string;
}

export interface SyncRouteEvaluation {
  readonly path: string;
  readonly mode: SyncRouteMode;
  readonly yieldedByGitTracked: boolean;
  readonly matchedSource: string;
  readonly matchedPattern: string | null;
  readonly trace: readonly SyncRouteTraceStep[];
}

export interface ParsedSyncPatchBatch {
  readonly serverOnly: string[];
  readonly syncOverride: string[];
  readonly localPrivate: string[];
  readonly orderedRules: OrderedSyncRule[];
}

export interface SyncPolicyGoldenVector {
  readonly name: string;
  readonly path: string;
  readonly options?: SyncRouteEvalOptions;
  readonly expectedMode: SyncRouteMode;
  readonly expectedYieldedByGitTracked?: boolean;
}

export class SyncPolicyError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "SyncPolicyError";
  }
}

export class SyncPolicyParseError extends SyncPolicyError {
  readonly line: number;

  constructor(message: string, line: number, options?: ErrorOptions) {
    super(`Line ${line}: ${message}`, options);
    this.name = "SyncPolicyParseError";
    this.line = line;
  }
}

const MAX_BRACE_EXPANSIONS = 64;

export const SYNC_PRIORITY_TIP_ZH =
  "优先级固定为：默认双端同步 → 内置预设 → 框1 仅在服务器独立读写 → 框2 双端实时同步（例外捞回）→ 框3 本机私密（最高优）；已入 Git 的文件遇内置预设跳过会自动让路。";

export const SYNC_MODE_CATALOG: Readonly<Record<SyncRouteMode, SyncModeMeta>> = {
  sync: {
    mode: "sync",
    tag: ":sync",
    label: "双端实时同步",
    subtitle: "本机与服务器始终保持一致",
    summary: "全局默认；也可把已跳过目录里的少数文件单独同步回来，无需拆写父目录规则。",
    examplesTip: "例如：dist/**/*.md | docs/api.json",
  },
  serverOnly: {
    mode: "serverOnly",
    tag: ":server",
    label: "仅在服务器独立读写",
    subtitle: "跳过双端同步，两边各用各的本地磁盘",
    summary: "适合平台强绑定依赖、编译产物、运行日志及服务器本地临时文件。",
    examplesTip: "例如：node_modules/ | target/ | bin/ | *.log | my build/",
  },
  localPrivate: {
    mode: "localPrivate",
    tag: ":hide",
    label: "本机私密（对服务器隐藏）",
    subtitle: "仅留本机，服务器看不到也无法覆盖",
    summary: "最高优先级，适合私钥、生产环境密钥等敏感文件，即便在 Git 中也严格隐藏。",
    examplesTip: "例如：*.ppk | *.pem | *.key | .env.prod*",
  },
};

export const SYNC_PRESET_GROUPS: readonly SyncPresetGroup[] = [
  {
    id: "core",
    label: "核心安全与版本历史",
    description: "锁定 .git 目录双端同步，屏蔽私钥文件，跳过本地套接字与 PID。",
    defaultEnabled: true,
    defaultCollapsed: false,
    syncLocked: [".git/**"],
    serverOnly: ["*.sock", "*.pid"],
    localPrivate: ["*.ppk", "*.pem", "*.key"],
  },
  {
    id: "bun-node",
    label: "Bun / Node.js 前端与工具链",
    description: "跳过常见依赖目录、打包输出与测试覆盖率缓存。",
    defaultEnabled: true,
    defaultCollapsed: false,
    serverOnly: [
      "node_modules/",
      ".next/",
      ".nuxt/",
      ".svelte-kit/",
      ".astro/",
      ".turbo/",
      ".vite/",
      ".parcel-cache/",
      "dist/",
      "coverage/",
    ],
  },
  {
    id: "rust",
    label: "Rust",
    description: "跳过 Cargo 编译输出目录。",
    defaultEnabled: true,
    defaultCollapsed: false,
    serverOnly: ["target/"],
  },
  {
    id: "go",
    label: "Go",
    description: "跳过编译产物与性能分析文件；保留 vendor/ 源码双端同步以支持离线构建。",
    defaultEnabled: true,
    defaultCollapsed: false,
    serverOnly: ["bin/", "build/", "out/", "*.test", "coverage.out", "*.prof", ".air/"],
  },
  {
    id: "env-logs",
    label: "本地环境与日志",
    description: "跳过仅本机或服务器各自维护的 .env*.local 与运行日志。",
    defaultEnabled: true,
    defaultCollapsed: false,
    serverOnly: [".env.local", ".env.*.local", "logs/", "*.log"],
  },
  {
    id: "python",
    label: "Python",
    description: "按需启用：跳过虚拟环境与字节码/检查缓存。",
    defaultEnabled: false,
    defaultCollapsed: true,
    serverOnly: [
      ".venv/",
      "venv/",
      "__pycache__/",
      ".pytest_cache/",
      ".mypy_cache/",
      ".ruff_cache/",
      "*.pyc",
    ],
  },
  {
    id: "c-zig",
    label: "C / C++ / Zig",
    description: "按需启用：跳过 Zig/CMake 构建缓存与目标文件。",
    defaultEnabled: false,
    defaultCollapsed: true,
    serverOnly: [
      ".zig-cache/",
      "zig-out/",
      "CMakeFiles/",
      "cmake-build-*/",
      "*.o",
      "*.a",
      "*.so",
      "*.dll",
      "*.dylib",
    ],
  },
  {
    id: "jvm-gradle",
    label: "JVM / Gradle",
    description: "按需启用：跳过 Gradle 缓存与构建输出目录。",
    defaultEnabled: false,
    defaultCollapsed: true,
    serverOnly: [".gradle/", "build/"],
  },
  {
    id: "agent-roaming-auth",
    label: "漫游配置原位凭据保护",
    description: "仅用于个人配置漫游同步：保护目标机原位凭据与锁文件。",
    defaultEnabled: false,
    defaultCollapsed: true,
    roamingOnly: true,
    serverOnly: ["*.lock"],
    localPrivate: [".credentials.json", "auth.json", "statsig/"],
  },
];

const DIRECTIVE_MODE_MAP: Readonly<Record<string, SyncRouteMode>> = {
  ":server": "serverOnly",
  ":sync": "sync",
  ":hide": "localPrivate",
};

const MODE_TAG_MAP: Readonly<Record<SyncRouteMode, ":server" | ":sync" | ":hide">> = {
  serverOnly: ":server",
  sync: ":sync",
  localPrivate: ":hide",
};

function normalizeCandidatePath(
  rawPath: string,
  explicitIsDirectory?: boolean,
): { segments: string[]; normalized: string; isDirectory: boolean } {
  if (!rawPath || rawPath.startsWith("/")) {
    throw new SyncPolicyError(`Invalid candidate path: ${JSON.stringify(rawPath)}`);
  }
  if (rawPath.includes("\\") || rawPath.includes("\0")) {
    throw new SyncPolicyError(
      `Candidate path contains forbidden character: ${JSON.stringify(rawPath)}`,
    );
  }
  const hasTrailingSlash = rawPath.endsWith("/");
  const trimmed = hasTrailingSlash ? rawPath.slice(0, -1) : rawPath;
  if (!trimmed) {
    throw new SyncPolicyError(`Invalid candidate path: ${JSON.stringify(rawPath)}`);
  }
  const segments = trimmed.split("/");
  for (const seg of segments) {
    if (!seg || seg === "." || seg === "..") {
      throw new SyncPolicyError(`Invalid segment in candidate path: ${JSON.stringify(rawPath)}`);
    }
  }
  return {
    segments,
    normalized: segments.join("/"),
    isDirectory: explicitIsDirectory ?? hasTrailingSlash,
  };
}

export function validateRulePattern(rawPattern: string): string {
  const trimmed = rawPattern.trim();
  if (!trimmed) {
    throw new SyncPolicyError("Rule pattern must not be empty");
  }
  if (trimmed.includes("\\") || trimmed.includes("\0")) {
    throw new SyncPolicyError(
      `Rule pattern contains forbidden character: ${JSON.stringify(trimmed)}`,
    );
  }
  const withoutColonEscape = trimmed.startsWith("./:") ? trimmed.slice(2) : trimmed;
  const body = withoutColonEscape.replace(/^\/+|\/+$/gu, "");
  if (!body) {
    throw new SyncPolicyError(`Rule pattern has no target segment: ${JSON.stringify(trimmed)}`);
  }
  const segments = body.split("/");
  for (const seg of segments) {
    if (!seg || seg === "..") {
      throw new SyncPolicyError(
        `Rule pattern contains invalid segment: ${JSON.stringify(trimmed)}`,
      );
    }
  }
  return trimmed;
}

function expandBraces(pattern: string): string[] {
  const results: string[] = [pattern];
  const expanded: string[] = [];

  while (results.length > 0 && expanded.length < MAX_BRACE_EXPANSIONS) {
    const current = results.shift()!;
    const openIdx = current.indexOf("{");
    const closeIdx = openIdx === -1 ? -1 : current.indexOf("}", openIdx + 1);
    if (openIdx === -1 || closeIdx === -1) {
      expanded.push(current);
      continue;
    }
    const prefix = current.slice(0, openIdx);
    const suffix = current.slice(closeIdx + 1);
    const options = current.slice(openIdx + 1, closeIdx).split(",");
    for (const option of options) {
      if (results.length + expanded.length >= MAX_BRACE_EXPANSIONS) break;
      results.push(`${prefix}${option}${suffix}`);
    }
  }
  return expanded;
}

function matchSegmentGlob(pattern: string, segment: string): boolean {
  const patChars = Array.from(pattern);
  const segChars = Array.from(segment);
  let pIdx = 0;
  let sIdx = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (sIdx < segChars.length) {
    const pChar = patChars[pIdx];
    if (pIdx < patChars.length && (pChar === "?" || pChar === segChars[sIdx])) {
      pIdx += 1;
      sIdx += 1;
      continue;
    }
    if (pIdx < patChars.length && pChar === "*") {
      starIdx = pIdx;
      matchIdx = sIdx;
      pIdx += 1;
      continue;
    }
    if (starIdx !== -1) {
      pIdx = starIdx + 1;
      matchIdx += 1;
      sIdx = matchIdx;
      continue;
    }
    return false;
  }

  while (pIdx < patChars.length && patChars[pIdx] === "*") {
    pIdx += 1;
  }
  return pIdx === patChars.length;
}

function matchSegmentsWithGlobstar(
  patternSegs: readonly string[],
  pathSegs: readonly string[],
): boolean {
  const pLen = patternSegs.length;
  const sLen = pathSegs.length;
  const dp: boolean[][] = Array.from({ length: pLen + 1 }, () =>
    Array.from({ length: sLen + 1 }, () => false),
  );
  dp[pLen]![sLen] = true;

  for (let pi = pLen - 1; pi >= 0; pi -= 1) {
    const pat = patternSegs[pi]!;
    if (pat === "**") {
      dp[pi]![sLen] = dp[pi + 1]![sLen]!;
    }
    for (let si = sLen - 1; si >= 0; si -= 1) {
      if (pat === "**") {
        dp[pi]![si] = dp[pi + 1]![si]! || dp[pi]![si + 1]!;
      } else {
        dp[pi]![si] = matchSegmentGlob(pat, pathSegs[si]!) && dp[pi + 1]![si + 1]!;
      }
    }
  }
  return dp[0]![0]!;
}

function matchesSingleExpandedPattern(params: {
  pattern: string;
  pathSegs: readonly string[];
  isDirectory: boolean;
  caseInsensitive: boolean;
}): boolean {
  let pat = params.pattern.startsWith("./:") ? params.pattern.slice(2) : params.pattern;
  const dirOnly = pat.endsWith("/");
  if (dirOnly) {
    pat = pat.slice(0, -1);
  }
  const rootAnchored = pat.startsWith("/");
  if (rootAnchored) {
    pat = pat.slice(1);
  }
  if (!pat) {
    return false;
  }
  const foldedPat = params.caseInsensitive ? pat.toLowerCase() : pat;
  const patSegs = foldedPat.split("/").filter((s) => s.length > 0 && s !== ".");
  if (patSegs.length === 0) {
    return false;
  }
  const anchored = rootAnchored || patSegs.length > 1;

  if (dirOnly) {
    const maxDirCount = params.isDirectory ? params.pathSegs.length : params.pathSegs.length - 1;
    if (maxDirCount < patSegs.length) return false;
    if (anchored) {
      for (let len = patSegs.length; len <= maxDirCount; len += 1) {
        if (matchSegmentsWithGlobstar(patSegs, params.pathSegs.slice(0, len))) {
          return true;
        }
      }
      return false;
    }
    const targetDir = patSegs[0]!;
    for (let i = 0; i < maxDirCount; i += 1) {
      if (matchSegmentGlob(targetDir, params.pathSegs[i]!)) {
        return true;
      }
    }
    return false;
  }

  if (anchored) {
    for (let len = 1; len <= params.pathSegs.length; len += 1) {
      if (matchSegmentsWithGlobstar(patSegs, params.pathSegs.slice(0, len))) {
        return true;
      }
    }
    return false;
  }
  const leaf = patSegs[0]!;
  return params.pathSegs.some((seg) => matchSegmentGlob(leaf, seg));
}

function foldCandidateSegment(segment: string, caseInsensitive: boolean): string {
  if (!caseInsensitive) {
    return segment;
  }
  return segment.replace(/[. ]+$/u, "").toLowerCase();
}

function matchRulePattern(
  rawPattern: string,
  pathSegs: readonly string[],
  isDirectory: boolean,
  caseInsensitive: boolean,
): boolean {
  const valid = validateRulePattern(rawPattern);
  const foldedPathSegs = pathSegs.map((s) => foldCandidateSegment(s, caseInsensitive));
  for (const variant of expandBraces(valid)) {
    if (
      matchesSingleExpandedPattern({
        pattern: variant,
        pathSegs: foldedPathSegs,
        isDirectory,
        caseInsensitive,
      })
    ) {
      return true;
    }
  }
  return false;
}

interface EvalState {
  mode: SyncRouteMode;
  matchedSource: string;
  matchedPattern: string | null;
  trace: SyncRouteTraceStep[];
}

function collectEnabledPresets(options: SyncRouteEvalOptions): SyncPresetGroup[] {
  const explicitIds =
    options.enabledPresetIds ??
    options.patch?.enabledPresetIds ??
    options.patches?.find((p) => p.enabledPresetIds !== undefined)?.enabledPresetIds;
  if (explicitIds !== undefined) {
    const allow = new Set(explicitIds);
    return SYNC_PRESET_GROUPS.filter((g) => allow.has(g.id));
  }
  return SYNC_PRESET_GROUPS.filter((g) => g.defaultEnabled && !g.roamingOnly);
}

function collectAllPatches(options: SyncRouteEvalOptions): SyncRulePatch[] {
  const list: SyncRulePatch[] = [];
  if (options.patches) {
    list.push(...options.patches);
  }
  if (options.patch) {
    list.push(options.patch);
  }
  return list;
}

function applyPresetRulePass(params: {
  presets: readonly SyncPresetGroup[];
  field: "serverOnly" | "syncOverride" | "localPrivate";
  mode: SyncRouteMode;
  pathSegs: readonly string[];
  isDirectory: boolean;
  caseInsensitive: boolean;
  isGitTracked: boolean;
  state: EvalState;
}): void {
  for (const preset of params.presets) {
    const rules = preset[params.field];
    if (!rules) continue;
    for (const pattern of rules) {
      if (!matchRulePattern(pattern, params.pathSegs, params.isDirectory, params.caseInsensitive)) {
        continue;
      }
      if (params.field === "serverOnly" && params.isGitTracked) {
        params.state.trace.push({
          sourceKind: "preset",
          sourceId: `preset:${preset.id}`,
          pattern,
          mode: params.mode,
          applied: false,
          yieldedByGitTracked: true,
          reasonZh: `命中内置预设「${preset.label}」(${pattern})，但文件受 Git 跟踪，自动让路保持双端实时同步`,
        });
        continue;
      }
      params.state.mode = params.mode;
      params.state.matchedSource = `preset:${preset.id}`;
      params.state.matchedPattern = pattern;
      params.state.trace.push({
        sourceKind: "preset",
        sourceId: `preset:${preset.id}`,
        pattern,
        mode: params.mode,
        applied: true,
        reasonZh: `命中内置预设「${preset.label}」(${pattern}) → ${SYNC_MODE_CATALOG[params.mode].label}`,
      });
    }
  }
}

function applySingleCustomRule(params: {
  patchIdx: number;
  mode: SyncRouteMode;
  pattern: string;
  pathSegs: readonly string[];
  isDirectory: boolean;
  caseInsensitive: boolean;
  state: EvalState;
}): void {
  if (
    !matchRulePattern(params.pattern, params.pathSegs, params.isDirectory, params.caseInsensitive)
  ) {
    return;
  }
  const sourceId = `patch:${params.patchIdx}`;
  params.state.mode = params.mode;
  params.state.matchedSource = sourceId;
  params.state.matchedPattern = params.pattern;
  params.state.trace.push({
    sourceKind: "patch",
    sourceId,
    pattern: params.pattern,
    mode: params.mode,
    applied: true,
    reasonZh: `命中自定义规则 (${params.pattern}) → ${SYNC_MODE_CATALOG[params.mode].label}`,
  });
}

function applyCustomPatches(params: {
  patches: readonly SyncRulePatch[];
  pathSegs: readonly string[];
  isDirectory: boolean;
  caseInsensitive: boolean;
  state: EvalState;
}): void {
  for (let idx = 0; idx < params.patches.length; idx += 1) {
    const patch = params.patches[idx]!;
    if (patch.orderedRules && patch.orderedRules.length > 0) {
      for (const rule of patch.orderedRules) {
        if (rule.mode === "localPrivate") continue;
        applySingleCustomRule({
          patchIdx: idx,
          mode: rule.mode,
          pattern: rule.pattern,
          pathSegs: params.pathSegs,
          isDirectory: params.isDirectory,
          caseInsensitive: params.caseInsensitive,
          state: params.state,
        });
      }
      for (const rule of patch.orderedRules) {
        if (rule.mode !== "localPrivate") continue;
        applySingleCustomRule({
          patchIdx: idx,
          mode: rule.mode,
          pattern: rule.pattern,
          pathSegs: params.pathSegs,
          isDirectory: params.isDirectory,
          caseInsensitive: params.caseInsensitive,
          state: params.state,
        });
      }
      continue;
    }
    const groups: ReadonlyArray<readonly [SyncRouteMode, readonly string[] | undefined]> = [
      ["serverOnly", patch.serverOnly],
      ["sync", patch.syncOverride],
      ["localPrivate", patch.localPrivate],
    ];
    for (const [mode, patterns] of groups) {
      if (!patterns) continue;
      for (const pattern of patterns) {
        applySingleCustomRule({
          patchIdx: idx,
          mode,
          pattern,
          pathSegs: params.pathSegs,
          isDirectory: params.isDirectory,
          caseInsensitive: params.caseInsensitive,
          state: params.state,
        });
      }
    }
  }
}

export type NativeSyncRouteEvaluator = (
  rawPath: string,
  options: SyncRouteEvalOptions,
) =>
  | { readonly ok: true; readonly value: SyncRouteEvaluation }
  | { readonly ok: false; readonly error: string }
  | null;

let registeredNativeSyncEvaluator: NativeSyncRouteEvaluator | null = null;

export function registerNativeSyncRouteEvaluator(evaluator: NativeSyncRouteEvaluator | null): void {
  registeredNativeSyncEvaluator = evaluator;
}

export function evaluateSyncRouteWithTracePureTs(
  rawPath: string,
  options: SyncRouteEvalOptions = {},
): SyncRouteEvaluation {
  const { segments, normalized, isDirectory } = normalizeCandidatePath(
    rawPath,
    options.isDirectory,
  );
  const caseInsensitive = Boolean(options.caseInsensitive);
  const isGitTracked = Boolean(options.isGitTracked);
  const presets = collectEnabledPresets(options);

  const state: EvalState = {
    mode: "sync",
    matchedSource: "default",
    matchedPattern: null,
    trace: [
      {
        sourceKind: "default",
        sourceId: "default",
        pattern: "*",
        mode: "sync",
        applied: true,
        reasonZh: "默认：双端实时同步",
      },
    ],
  };

  for (const preset of presets) {
    if (!preset.syncLocked) continue;
    for (const pattern of preset.syncLocked) {
      const matched =
        matchRulePattern(pattern, segments, isDirectory, caseInsensitive) ||
        (pattern === ".git/**" && foldCandidateSegment(segments[0]!, caseInsensitive) === ".git");
      if (matched) {
        state.mode = "sync";
        state.matchedSource = `preset:${preset.id}:locked`;
        state.matchedPattern = pattern;
        state.trace.push({
          sourceKind: "preset",
          sourceId: `preset:${preset.id}:locked`,
          pattern,
          mode: "sync",
          applied: true,
          reasonZh: `命中核心保护 (${pattern})，锁定为双端实时同步`,
        });
        return {
          path: normalized,
          mode: "sync",
          yieldedByGitTracked: false,
          matchedSource: state.matchedSource,
          matchedPattern: state.matchedPattern,
          trace: state.trace,
        };
      }
    }
  }

  applyPresetRulePass({
    presets,
    field: "serverOnly",
    mode: "serverOnly",
    pathSegs: segments,
    isDirectory,
    caseInsensitive,
    isGitTracked,
    state,
  });
  applyPresetRulePass({
    presets,
    field: "syncOverride",
    mode: "sync",
    pathSegs: segments,
    isDirectory,
    caseInsensitive,
    isGitTracked,
    state,
  });
  applyPresetRulePass({
    presets,
    field: "localPrivate",
    mode: "localPrivate",
    pathSegs: segments,
    isDirectory,
    caseInsensitive,
    isGitTracked,
    state,
  });

  applyCustomPatches({
    patches: collectAllPatches(options),
    pathSegs: segments,
    isDirectory,
    caseInsensitive,
    state,
  });

  return {
    path: normalized,
    mode: state.mode,
    yieldedByGitTracked: state.mode === "sync" && state.trace.some((s) => s.yieldedByGitTracked),
    matchedSource: state.matchedSource,
    matchedPattern: state.matchedPattern,
    trace: state.trace,
  };
}

export function evaluateSyncRouteWithTrace(
  rawPath: string,
  options: SyncRouteEvalOptions = {},
): SyncRouteEvaluation {
  if (registeredNativeSyncEvaluator) {
    const nativeRes = registeredNativeSyncEvaluator(rawPath, options);
    if (nativeRes) {
      if (!nativeRes.ok) {
        throw new SyncPolicyError(nativeRes.error);
      }
      return nativeRes.value;
    }
  }
  return evaluateSyncRouteWithTracePureTs(rawPath, options);
}

export function evaluateSyncRoute(
  rawPath: string,
  options: SyncRouteEvalOptions = {},
): SyncRouteMode {
  return evaluateSyncRouteWithTrace(rawPath, options).mode;
}

export function splitChipInput(raw: string): string[] {
  const seen = new Set<string>();
  const chips: string[] = [];
  for (const rawLine of raw.split(/\r?\n/u)) {
    const trimmedLine = rawLine.trim();
    if (!trimmedLine || trimmedLine.startsWith("#")) continue;
    for (const part of trimmedLine.split("|")) {
      const chip = part.trim();
      if (!chip || seen.has(chip)) continue;
      seen.add(chip);
      chips.push(chip);
    }
  }
  return chips;
}

function parseBatchLineDirective(
  trimmedLine: string,
  lineNo: number,
): { mode: SyncRouteMode; rest: string } {
  if (!trimmedLine.startsWith(":")) {
    return { mode: "serverOnly", rest: trimmedLine };
  }
  const spaceIdx = trimmedLine.search(/\s/u);
  const tag = spaceIdx === -1 ? trimmedLine : trimmedLine.slice(0, spaceIdx);
  const mode = DIRECTIVE_MODE_MAP[tag];
  if (!mode) {
    throw new SyncPolicyParseError(`Unknown directive '${tag}'`, lineNo);
  }
  const rest = spaceIdx === -1 ? "" : trimmedLine.slice(spaceIdx).trim();
  if (!rest) {
    throw new SyncPolicyParseError(`Directive '${tag}' requires at least one pattern`, lineNo);
  }
  return { mode, rest };
}

function pushUniquePattern(list: string[], seen: Set<string>, pattern: string): void {
  if (seen.has(pattern)) return;
  seen.add(pattern);
  list.push(pattern);
}

export function parseSyncPatchBatchText(raw: string): ParsedSyncPatchBatch {
  const serverOnly: string[] = [];
  const syncOverride: string[] = [];
  const localPrivate: string[] = [];
  const seenServer = new Set<string>();
  const seenSync = new Set<string>();
  const seenPrivate = new Set<string>();
  const orderedRules: OrderedSyncRule[] = [];
  const lines = raw.split(/\r?\n/u);

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const trimmed = lines[i]!.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    const { mode, rest } = parseBatchLineDirective(trimmed, lineNo);
    const items = rest.split("|");
    for (const rawItem of items) {
      const item = rawItem.trim();
      if (!item) {
        throw new SyncPolicyParseError("Empty pattern segment around '|'", lineNo);
      }
      let valid: string;
      try {
        valid = validateRulePattern(item);
      } catch (error) {
        throw new SyncPolicyParseError(
          error instanceof Error ? error.message : String(error),
          lineNo,
          { cause: error },
        );
      }
      orderedRules.push({ mode, pattern: valid });
      if (mode === "serverOnly") pushUniquePattern(serverOnly, seenServer, valid);
      else if (mode === "sync") pushUniquePattern(syncOverride, seenSync, valid);
      else pushUniquePattern(localPrivate, seenPrivate, valid);
    }
  }

  return { serverOnly, syncOverride, localPrivate, orderedRules };
}

export function formatSyncPatchBatchText(patch: SyncRulePatch): string {
  const lines: string[] = [];
  if (patch.orderedRules && patch.orderedRules.length > 0) {
    let activeMode: SyncRouteMode | null = null;
    let bucket: string[] = [];
    const flush = () => {
      if (activeMode !== null && bucket.length > 0) {
        lines.push(`${MODE_TAG_MAP[activeMode]}  ${bucket.join(" | ")}`);
        bucket = [];
      }
    };
    for (const rule of patch.orderedRules) {
      if (rule.mode !== activeMode) {
        flush();
        activeMode = rule.mode;
      }
      bucket.push(rule.pattern);
    }
    flush();
    return lines.join("\n");
  }

  if (patch.serverOnly && patch.serverOnly.length > 0) {
    lines.push(`:server  ${patch.serverOnly.join(" | ")}`);
  }
  if (patch.syncOverride && patch.syncOverride.length > 0) {
    lines.push(`:sync  ${patch.syncOverride.join(" | ")}`);
  }
  if (patch.localPrivate && patch.localPrivate.length > 0) {
    lines.push(`:hide  ${patch.localPrivate.join(" | ")}`);
  }
  return lines.join("\n");
}

export const SYNC_POLICY_GOLDEN_VECTORS: readonly SyncPolicyGoldenVector[] = [
  { name: "default-source-file", path: "src/main.ts", expectedMode: "sync" },
  { name: "core-git-locked", path: ".git/index", expectedMode: "sync" },
  { name: "core-git-nested-tracked", path: ".git/hooks/pre-commit", expectedMode: "sync" },
  { name: "core-private-ppk", path: "keys/deploy.ppk", expectedMode: "localPrivate" },
  {
    name: "core-private-ppk-tracked-stays-hidden",
    path: "keys/deploy.ppk",
    options: { isGitTracked: true },
    expectedMode: "localPrivate",
    expectedYieldedByGitTracked: false,
  },
  { name: "core-private-pem", path: "certs/server.pem", expectedMode: "localPrivate" },
  { name: "core-socket-server-only", path: "run/ipc.sock", expectedMode: "serverOnly" },
  {
    name: "bun-node-modules",
    path: "apps/web/node_modules/react/index.js",
    expectedMode: "serverOnly",
  },
  { name: "rust-target", path: "crates/target/debug/app", expectedMode: "serverOnly" },
  { name: "go-bin-untracked", path: "bin/server", expectedMode: "serverOnly" },
  {
    name: "go-bin-tracked-yields-to-sync",
    path: "bin/cli.js",
    options: { isGitTracked: true },
    expectedMode: "sync",
    expectedYieldedByGitTracked: true,
  },
  {
    name: "go-vendor-stays-synced",
    path: "vendor/github.com/acme/lib/lib.go",
    expectedMode: "sync",
  },
  { name: "env-local-server-only", path: ".env.local", expectedMode: "serverOnly" },
  { name: "logs-dir-server-only", path: "logs/app.log", expectedMode: "serverOnly" },
  {
    name: "python-preset-off-by-default",
    path: ".venv/pyvenv.cfg",
    expectedMode: "sync",
  },
  {
    name: "python-preset-enabled",
    path: ".venv/pyvenv.cfg",
    options: { enabledPresetIds: ["core", "python"] },
    expectedMode: "serverOnly",
  },
  {
    name: "dist-md-rescued-by-sync-override",
    path: "dist/docs/guide.md",
    options: { patch: { syncOverride: ["dist/**/*.md"] } },
    expectedMode: "sync",
  },
  {
    name: "local-private-beats-sync-override",
    path: "dist/.env.prod.local",
    options: {
      patch: { syncOverride: ["dist/**"], localPrivate: [".env.prod*"] },
    },
    expectedMode: "localPrivate",
  },
  {
    name: "custom-server-only-overrides-git-tracked",
    path: "bin/tool",
    options: { isGitTracked: true, patch: { serverOnly: ["bin/"] } },
    expectedMode: "serverOnly",
  },
  {
    name: "root-anchored-bin-skips-nested",
    path: "pkg/bin/tool",
    options: { enabledPresetIds: [], patch: { serverOnly: ["/bin/"] } },
    expectedMode: "sync",
  },
  {
    name: "ordered-rules-hide-beats-later-sync-in-same-patch",
    path: "dist/.env.prod.local",
    options: {
      enabledPresetIds: [],
      patch: {
        orderedRules: [
          { mode: "localPrivate", pattern: ".env.prod*" },
          { mode: "sync", pattern: "dist/**" },
        ],
      },
    },
    expectedMode: "localPrivate",
  },
  {
    name: "case-insensitive-trailing-dot-space-still-hides-ppk",
    path: "keys/deploy.ppk.",
    options: { caseInsensitive: true },
    expectedMode: "localPrivate",
  },
  {
    name: "case-insensitive-uppercase-git-stays-sync-locked",
    path: ".GIT./HEAD",
    options: {
      caseInsensitive: true,
      patch: { localPrivate: [".git/**"] },
    },
    expectedMode: "sync",
  },
  {
    name: "anchored-no-slash-hides-descendants",
    path: "secrets/prod/api-token.txt",
    options: {
      enabledPresetIds: [],
      patch: { localPrivate: ["secrets/prod"] },
    },
    expectedMode: "localPrivate",
  },
  {
    name: "unicode-astral-question-mark-glob",
    path: "file🚀.txt",
    options: {
      enabledPresetIds: [],
      patch: { serverOnly: ["file?.txt"] },
    },
    expectedMode: "serverOnly",
  },
];
