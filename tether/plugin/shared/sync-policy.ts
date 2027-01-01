import { SYNC_POLICY_WASM_BASE64 } from "./sync-policy-wasm-bytes.js";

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

interface WasmMemoryLike {
  readonly buffer: ArrayBuffer;
}

interface SyncPolicyWasmExports {
  readonly memory: WasmMemoryLike;
  wasm_prepare_input(len: number): number;
  wasm_output_ptr(): number;
  wasm_output_len(): number;
  wasm_validate_rule_pattern(): number;
  wasm_evaluate_sync_route(): number;
}

interface WebAssemblyGlobalLike {
  Module: new (bytes: Uint8Array) => object;
  Instance: new (
    module: object,
    imports: Record<string, never>,
  ) => {
    readonly exports: SyncPolicyWasmExports;
  };
}

const BASE64_TABLE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const MAX_WASM_INPUT_BYTES = 256 * 1024;

let cachedWasmExports: SyncPolicyWasmExports | null = null;

function getWebAssemblyGlobal(): WebAssemblyGlobalLike | null {
  const candidate = (globalThis as { WebAssembly?: unknown }).WebAssembly;
  if (!candidate || typeof candidate !== "object") {
    return null;
  }
  const mod = (candidate as { Module?: unknown }).Module;
  const inst = (candidate as { Instance?: unknown }).Instance;
  if (typeof mod !== "function" || typeof inst !== "function") {
    return null;
  }
  return candidate as WebAssemblyGlobalLike;
}

export function isSyncPolicyWasmSupported(): boolean {
  return getWebAssemblyGlobal() !== null;
}

function decodeBase64ToBytes(encoded: string): Uint8Array {
  const clean = encoded.replace(/[\r\n\t ]+/gu, "");
  if (clean.length === 0) return new Uint8Array(0);
  if (clean.length % 4 !== 0) {
    throw new SyncPolicyError("Corrupt embedded sync-policy WASM payload");
  }
  let padding = 0;
  if (clean.endsWith("==")) padding = 2;
  else if (clean.endsWith("=")) padding = 1;
  const outLen = (clean.length / 4) * 3 - padding;
  const out = new Uint8Array(outLen);
  let outIdx = 0;
  for (let i = 0; i < clean.length; i += 4) {
    const c0 = BASE64_TABLE.indexOf(clean[i]!);
    const c1 = BASE64_TABLE.indexOf(clean[i + 1]!);
    const ch2 = clean[i + 2]!;
    const ch3 = clean[i + 3]!;
    const c2 = ch2 === "=" ? 0 : BASE64_TABLE.indexOf(ch2);
    const c3 = ch3 === "=" ? 0 : BASE64_TABLE.indexOf(ch3);
    if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) {
      throw new SyncPolicyError("Corrupt embedded sync-policy WASM base64");
    }
    const triple = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    if (outIdx < outLen) out[outIdx++] = (triple >> 16) & 0xff;
    if (outIdx < outLen) out[outIdx++] = (triple >> 8) & 0xff;
    if (outIdx < outLen) out[outIdx++] = triple & 0xff;
  }
  return out;
}

function encodeUtf8(text: string): Uint8Array {
  const encoderCtor = (globalThis as { TextEncoder?: new () => { encode(s: string): Uint8Array } })
    .TextEncoder;
  if (typeof encoderCtor === "function") {
    return new encoderCtor().encode(text);
  }
  const bytes: number[] = [];
  for (let i = 0; i < text.length; i += 1) {
    let code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        code = 0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00);
        i += 1;
      }
    }
    if (code < 0x80) {
      bytes.push(code);
    } else if (code < 0x800) {
      bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    } else if (code < 0x10000) {
      bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    } else {
      bytes.push(
        0xf0 | (code >> 18),
        0x80 | ((code >> 12) & 0x3f),
        0x80 | ((code >> 6) & 0x3f),
        0x80 | (code & 0x3f),
      );
    }
  }
  return new Uint8Array(bytes);
}

function decodeUtf8(bytes: Uint8Array): string {
  const decoderCtor = (
    globalThis as { TextDecoder?: new (label: string) => { decode(b: Uint8Array): string } }
  ).TextDecoder;
  if (typeof decoderCtor === "function") {
    return new decoderCtor("utf-8").decode(bytes);
  }
  let out = "";
  let i = 0;
  while (i < bytes.length) {
    const b0 = bytes[i++]!;
    if (b0 < 0x80) {
      out += String.fromCharCode(b0);
    } else if ((b0 & 0xe0) === 0xc0 && i < bytes.length) {
      const b1 = bytes[i++]!;
      out += String.fromCharCode(((b0 & 0x1f) << 6) | (b1 & 0x3f));
    } else if ((b0 & 0xf0) === 0xe0 && i + 1 < bytes.length) {
      const b1 = bytes[i++]!;
      const b2 = bytes[i++]!;
      out += String.fromCharCode(((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f));
    } else if ((b0 & 0xf8) === 0xf0 && i + 2 < bytes.length) {
      const b1 = bytes[i++]!;
      const b2 = bytes[i++]!;
      const b3 = bytes[i++]!;
      const cp =
        (((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f)) - 0x10000;
      out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
    } else {
      out += "\uFFFD";
    }
  }
  return out;
}

function getWasmExports(): SyncPolicyWasmExports {
  if (cachedWasmExports) {
    return cachedWasmExports;
  }
  const wasmApi = getWebAssemblyGlobal();
  if (!wasmApi) {
    throw new SyncPolicyError("WebAssembly runtime is unavailable in this environment");
  }
  const bytes = decodeBase64ToBytes(SYNC_POLICY_WASM_BASE64);
  const mod = new wasmApi.Module(bytes);
  const instance = new wasmApi.Instance(mod, {});
  cachedWasmExports = instance.exports;
  return cachedWasmExports;
}

function readOutputBytes(wasm: SyncPolicyWasmExports): Uint8Array {
  const ptr = wasm.wasm_output_ptr() >>> 0;
  const len = wasm.wasm_output_len() >>> 0;
  if (len === 0) {
    return new Uint8Array(0);
  }
  return new Uint8Array(wasm.memory.buffer, ptr, len).slice();
}

function invokeWasmText(
  fnName: "wasm_validate_rule_pattern" | "wasm_evaluate_sync_route",
  payload: string,
): { rc: number; output: string } {
  const wasm = getWasmExports();
  const inputBytes = encodeUtf8(payload);
  if (inputBytes.length > MAX_WASM_INPUT_BYTES) {
    throw new SyncPolicyError("Sync policy WASM input exceeds buffer capacity");
  }
  const inputPtr = wasm.wasm_prepare_input(inputBytes.length) >>> 0;
  if (inputPtr === 0) {
    throw new SyncPolicyError("Sync policy WASM rejected input buffer allocation");
  }
  if (inputBytes.length > 0) {
    new Uint8Array(wasm.memory.buffer, inputPtr, inputBytes.length).set(inputBytes);
  }
  const rc = wasm[fnName]();
  return { rc, output: decodeUtf8(readOutputBytes(wasm)) };
}

function validateRulePatternJs(rawPattern: string): string {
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
  for (const seg of body.split("/")) {
    if (!seg || seg === "..") {
      throw new SyncPolicyError(
        `Rule pattern contains invalid segment: ${JSON.stringify(trimmed)}`,
      );
    }
  }
  return trimmed;
}

export function validateRulePattern(rawPattern: string): string {
  if (!isSyncPolicyWasmSupported()) {
    return validateRulePatternJs(rawPattern);
  }
  const { rc, output } = invokeWasmText("wasm_validate_rule_pattern", rawPattern);
  if (rc !== 0) {
    throw new SyncPolicyError(output || `Sync policy WASM error (${rc})`);
  }
  return output;
}

export function evaluateSyncRouteWithTrace(
  rawPath: string,
  options: SyncRouteEvalOptions = {},
): SyncRouteEvaluation {
  const requestJson = JSON.stringify({ path: rawPath, options });
  const { rc, output } = invokeWasmText("wasm_evaluate_sync_route", requestJson);
  if (rc !== 0) {
    throw new SyncPolicyError(output || `Sync policy WASM error (${rc})`);
  }
  return JSON.parse(output) as SyncRouteEvaluation;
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
