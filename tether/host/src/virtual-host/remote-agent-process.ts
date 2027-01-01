import { EventEmitter } from "node:events";
import { PassThrough, type Readable, Writable } from "node:stream";
import type { ClientChannel } from "ssh2";
import { scrubOutboundEnv } from "../transport/mux-client.js";

const COMMON_REMOTE_PATH_PREFIX =
  "$HOME/.bun/bin:$HOME/.proto/shims:$HOME/.local/bin:$HOME/.cargo/bin:$HOME/.npm-global/bin";
const POSIX_ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/u;
const CONTROL_CHAR_RE = /\p{Cc}/u;

export interface RemoteExecStreamTransport {
  openExecStream(
    command: string,
    options?: { env?: Record<string, string> },
  ): Promise<ClientChannel>;
}

export interface RemoteStreamingProcessSpec {
  readonly command: string;
  readonly args?: readonly string[];
  readonly cwd?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly hydrateCommonPath?: boolean;
  readonly closeStdinOnStart?: boolean;
  readonly signal?: AbortSignal;
}

export interface RemoteProcessExitResult {
  readonly exitCode: number | null;
  readonly signal: string | null;
}

export interface RemoteStreamingProcessHandle extends EventEmitter {
  readonly stdin: Writable;
  readonly stdout: Readable;
  readonly stderr: Readable;
  readonly exitCode: number | null;
  readonly signalCode: string | null;
  readonly killed: boolean;
  readonly exited: Promise<RemoteProcessExitResult>;
  kill(signal?: NodeJS.Signals): boolean;
}

export interface ClaudeToolUseSummary {
  readonly id: string | null;
  readonly name: string;
  readonly inputSummary: string;
  readonly isSubagent: boolean;
}

export interface ClaudeStreamUsage {
  readonly inputTokens: number | null;
  readonly outputTokens: number | null;
  readonly cacheReadInputTokens: number | null;
  readonly cacheCreationInputTokens: number | null;
}

export interface ClaudeAssistantBlockSummary {
  readonly thinkingTexts: readonly string[];
  readonly texts: readonly string[];
  readonly toolUses: readonly ClaudeToolUseSummary[];
}

export type ClaudeStreamEvent =
  | {
      readonly kind: "init";
      readonly model: string | null;
      readonly claudeCodeVersion: string | null;
      readonly sessionId: string | null;
    }
  | {
      readonly kind: "assistant";
      readonly isSubagent: boolean;
      readonly thinkingTexts: readonly string[];
      readonly texts: readonly string[];
      readonly toolUses: readonly ClaudeToolUseSummary[];
    }
  | {
      readonly kind: "tool_result";
      readonly toolUseId: string | null;
      readonly isError: boolean;
    }
  | {
      readonly kind: "result";
      readonly subtype: string | null;
      readonly isError: boolean;
      readonly resultText: string | null;
      readonly durationMs: number | null;
      readonly durationApiMs: number | null;
      readonly numTurns: number | null;
      readonly totalCostUsd: number | null;
      readonly usage: ClaudeStreamUsage | null;
    }
  | {
      readonly kind: "stream_event";
      readonly eventType: string | null;
    }
  | {
      readonly kind: "other";
      readonly eventType: string | null;
    }
  | {
      readonly kind: "invalid";
      readonly rawLine: string;
    };

export interface ClaudeStreamSummary {
  readonly model: string | null;
  readonly claudeCodeVersion: string | null;
  readonly sessionId: string | null;
  readonly toolUses: readonly ClaudeToolUseSummary[];
  readonly thinkingTexts: readonly string[];
  readonly assistantTexts: readonly string[];
  readonly subagentTexts: readonly string[];
  readonly resultText: string | null;
  readonly finalText: string;
  readonly isError: boolean;
  readonly subtype: string | null;
  readonly durationMs: number | null;
  readonly durationApiMs: number | null;
  readonly numTurns: number | null;
  readonly totalCostUsd: number | null;
  readonly usage: ClaudeStreamUsage | null;
  readonly eventCount: number;
  readonly invalidLineCount: number;
}

export function posixSingleQuote(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

function validateExecutable(command: string): string {
  const trimmed = command.trim();
  if (!trimmed || trimmed !== command || CONTROL_CHAR_RE.test(command) || command.startsWith("-")) {
    throw new Error(`Invalid remote command executable: ${JSON.stringify(command)}`);
  }
  return trimmed;
}

function validateCwd(cwd: string): string {
  if (!cwd || CONTROL_CHAR_RE.test(cwd)) {
    throw new Error(`Invalid remote cwd: ${JSON.stringify(cwd)}`);
  }
  return cwd;
}

function validateArg(arg: string): string {
  if (arg.includes("\0")) {
    throw new Error("Remote command argument must not contain NUL bytes");
  }
  return arg;
}

function buildExportClauses(
  rawEnv: Readonly<Record<string, string | undefined>> | undefined,
): string[] {
  if (!rawEnv) return [];
  const scrubbed = scrubOutboundEnv(rawEnv);
  const clauses: string[] = [];
  for (const [key, value] of Object.entries(scrubbed)) {
    if (!POSIX_ENV_KEY_RE.test(key)) {
      throw new Error(`Invalid POSIX environment variable key: ${JSON.stringify(key)}`);
    }
    if (value.includes("\0")) {
      throw new Error(`Environment variable ${key} must not contain NUL bytes`);
    }
    clauses.push(`export ${key}=${posixSingleQuote(value)}`);
  }
  return clauses;
}

export function buildRemoteExecCommand(spec: RemoteStreamingProcessSpec): string {
  const executable = validateExecutable(spec.command);
  const safeArgs = (spec.args ?? []).map(validateArg);
  const clauses: string[] = [];

  if (spec.hydrateCommonPath !== false) {
    clauses.push(`PATH="${COMMON_REMOTE_PATH_PREFIX}:$PATH" && export PATH`);
  }
  clauses.push(...buildExportClauses(spec.env));
  if (spec.cwd !== undefined) {
    clauses.push(`cd -- ${posixSingleQuote(validateCwd(spec.cwd))}`);
  }
  const argvQuoted = [executable, ...safeArgs].map(posixSingleQuote).join(" ");
  const stdinRedirect = spec.closeStdinOnStart ? "</dev/null " : "";
  clauses.push(`exec ${stdinRedirect}${argvQuoted}`);
  return clauses.join(" && ");
}

function toAbortError(signal: AbortSignal): Error {
  return signal.reason instanceof Error ? signal.reason : new Error("Remote process aborted");
}

function normalizeSshSignal(signal: NodeJS.Signals): string {
  return signal.startsWith("SIG") ? signal.slice(3) : signal;
}

function createChannelStdinWritable(channel: ClientChannel, isKilled: () => boolean): Writable {
  return new Writable({
    write(chunk, encoding, callback) {
      if (isKilled()) {
        callback();
        return;
      }
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), encoding);
      const ok = channel.write(buf);
      if (ok) {
        callback();
        return;
      }
      const onDrain = () => {
        channel.off("close", onClose);
        channel.off("error", onError);
        callback();
      };
      const onClose = () => {
        channel.off("drain", onDrain);
        channel.off("error", onError);
        callback();
      };
      const onError = (err: Error) => {
        channel.off("drain", onDrain);
        channel.off("close", onClose);
        callback(err);
      };
      channel.once("drain", onDrain);
      channel.once("close", onClose);
      channel.once("error", onError);
    },
    final(callback) {
      if (!isKilled()) {
        try {
          channel.end();
        } catch {
          // Channel already ended.
        }
      }
      callback();
    },
  });
}

function teardownChannel(channel: ClientChannel, signal: NodeJS.Signals): void {
  const sshSig = normalizeSshSignal(signal);
  const sigFn = (channel as { signal?: (name: string) => unknown }).signal;
  if (typeof sigFn === "function") {
    try {
      sigFn.call(channel, sshSig);
    } catch {
      // Some SSH servers disallow channel signal requests.
    }
  }
  try {
    channel.end();
  } catch {
    // Ignore already-ended channel.
  }
  try {
    channel.close();
  } catch {
    // Ignore already-closed channel.
  }
  try {
    channel.destroy();
  } catch {
    // Ignore already-destroyed channel.
  }
}

export async function spawnRemoteStreamingProcess(
  ssh: RemoteExecStreamTransport,
  spec: RemoteStreamingProcessSpec,
): Promise<RemoteStreamingProcessHandle> {
  const remoteCommand = buildRemoteExecCommand(spec);
  if (spec.signal?.aborted) {
    throw toAbortError(spec.signal);
  }

  const channel = await ssh.openExecStream(remoteCommand);
  if (spec.signal?.aborted) {
    teardownChannel(channel, "SIGTERM");
    throw toAbortError(spec.signal);
  }

  const emitter = new EventEmitter();
  const stdout = new PassThrough();
  const stderr = new PassThrough();
  let exitCode: number | null = null;
  let signalCode: string | null = null;
  let killed = false;
  let closed = false;

  const stdin = createChannelStdinWritable(channel, () => killed);
  stdin.on("error", () => {
    // Prevent unhandled stream errors during teardown.
  });

  let resolveExited!: (result: RemoteProcessExitResult) => void;
  const exited = new Promise<RemoteProcessExitResult>((resolve) => {
    resolveExited = resolve;
  });

  const kill = (signal: NodeJS.Signals = "SIGTERM"): boolean => {
    if (killed || closed) return false;
    killed = true;
    teardownChannel(channel, signal);
    return true;
  };

  const onAbort = () => {
    kill("SIGTERM");
  };
  spec.signal?.addEventListener("abort", onAbort, { once: true });

  const finalizeClose = () => {
    if (closed) return;
    closed = true;
    spec.signal?.removeEventListener("abort", onAbort);
    stdout.end();
    stderr.end();
    emitter.emit("exit", exitCode, signalCode);
    emitter.emit("close", exitCode, signalCode);
    resolveExited({ exitCode, signal: signalCode });
  };

  channel.on("data", (chunk: Buffer | string) => {
    stdout.write(chunk);
  });
  channel.stderr?.on("data", (chunk: Buffer | string) => {
    stderr.write(chunk);
  });
  channel.on("exit", (code: number | null, sig: string | null) => {
    exitCode = typeof code === "number" ? code : null;
    signalCode = typeof sig === "string" ? sig : null;
  });
  channel.once("error", (err: Error) => {
    if (emitter.listenerCount("error") > 0) {
      emitter.emit("error", err);
    }
  });
  channel.once("close", finalizeClose);

  if (spec.closeStdinOnStart) {
    try {
      channel.end();
    } catch {
      // Ignore already-ended channel.
    }
    stdin.end();
  }

  return Object.defineProperties(emitter, {
    stdin: { value: stdin, enumerable: true },
    stdout: { value: stdout, enumerable: true },
    stderr: { value: stderr, enumerable: true },
    exitCode: { get: () => exitCode, enumerable: true },
    signalCode: { get: () => signalCode, enumerable: true },
    killed: { get: () => killed, enumerable: true },
    exited: { value: exited, enumerable: true },
    kill: { value: kill, enumerable: true },
  }) as RemoteStreamingProcessHandle;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function asStringOrNull(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

function asNumberOrNull(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function summarizeToolInput(name: string, input: unknown): string {
  const rec = asRecord(input);
  if (!rec) return name;
  for (const key of ["file_path", "path", "command", "pattern", "query", "description", "url"]) {
    const val = rec[key];
    if (typeof val === "string" && val.trim()) {
      const compact = val.replace(/\s+/gu, " ").trim();
      return compact.length > 100 ? `${compact.slice(0, 97)}...` : compact;
    }
  }
  const serialized = JSON.stringify(rec);
  return serialized.length > 100 ? `${serialized.slice(0, 97)}...` : serialized;
}

function extractAssistantBlocks(
  content: unknown,
  isSubagent: boolean,
): ClaudeAssistantBlockSummary {
  const thinkingTexts: string[] = [];
  const texts: string[] = [];
  const toolUses: ClaudeToolUseSummary[] = [];
  if (!Array.isArray(content)) {
    return { thinkingTexts, texts, toolUses };
  }
  for (const item of content) {
    const block = asRecord(item);
    if (!block) continue;
    const blockType = asStringOrNull(block.type);
    if (blockType === "thinking") {
      const thinking = asStringOrNull(block.thinking);
      if (thinking) thinkingTexts.push(thinking);
    } else if (blockType === "text") {
      const text = asStringOrNull(block.text);
      if (text) texts.push(text);
    } else if (blockType === "tool_use") {
      const name = asStringOrNull(block.name) ?? "unknown";
      toolUses.push({
        id: asStringOrNull(block.id),
        name,
        inputSummary: summarizeToolInput(name, block.input),
        isSubagent,
      });
    }
  }
  return { thinkingTexts, texts, toolUses };
}

function extractToolResultEvent(obj: Record<string, unknown>): ClaudeStreamEvent | null {
  const msg = asRecord(obj.message);
  const content = msg?.content;
  if (!Array.isArray(content)) return null;
  for (const item of content) {
    const block = asRecord(item);
    if (block?.type === "tool_result") {
      return {
        kind: "tool_result",
        toolUseId: asStringOrNull(block.tool_use_id),
        isError: block.is_error === true,
      };
    }
  }
  return null;
}

function extractUsage(raw: unknown): ClaudeStreamUsage | null {
  const rec = asRecord(raw);
  if (!rec) return null;
  return {
    inputTokens: asNumberOrNull(rec.input_tokens),
    outputTokens: asNumberOrNull(rec.output_tokens),
    cacheReadInputTokens: asNumberOrNull(rec.cache_read_input_tokens),
    cacheCreationInputTokens: asNumberOrNull(rec.cache_creation_input_tokens),
  };
}

export function parseClaudeStreamJsonLine(line: string): ClaudeStreamEvent | null {
  const trimmed = line.trim();
  if (!trimmed) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { kind: "invalid", rawLine: trimmed };
  }
  const obj = asRecord(parsed);
  if (!obj) {
    return { kind: "invalid", rawLine: trimmed };
  }

  const eventType = asStringOrNull(obj.type);
  const subtype = asStringOrNull(obj.subtype);

  if (eventType === "system" && subtype === "init") {
    return {
      kind: "init",
      model: asStringOrNull(obj.model),
      claudeCodeVersion: asStringOrNull(obj.claude_code_version),
      sessionId: asStringOrNull(obj.session_id),
    };
  }
  if (eventType === "assistant") {
    const isSubagent = Boolean(obj.parent_tool_use_id);
    const msg = asRecord(obj.message);
    const blocks = extractAssistantBlocks(msg?.content, isSubagent);
    return { kind: "assistant", isSubagent, ...blocks };
  }
  if (eventType === "user") {
    return extractToolResultEvent(obj) ?? { kind: "other", eventType };
  }
  if (eventType === "result") {
    return {
      kind: "result",
      subtype,
      isError: obj.is_error === true,
      resultText: asStringOrNull(obj.result),
      durationMs: asNumberOrNull(obj.duration_ms),
      durationApiMs: asNumberOrNull(obj.duration_api_ms),
      numTurns: asNumberOrNull(obj.num_turns),
      totalCostUsd: asNumberOrNull(obj.total_cost_usd),
      usage: extractUsage(obj.usage),
    };
  }
  if (eventType === "stream_event") {
    const nested = asRecord(obj.event);
    return { kind: "stream_event", eventType: asStringOrNull(nested?.type) };
  }
  return { kind: "other", eventType };
}

function shortenPreview(raw: string, maxLen = 140): string {
  const compact = raw.replace(/\s+/gu, " ").trim();
  return compact.length > maxLen ? `${compact.slice(0, maxLen - 3)}...` : compact;
}

export function formatClaudeStreamProgress(event: ClaudeStreamEvent): string | null {
  if (event.kind === "init") {
    return `init model=${event.model ?? "unknown"} version=${event.claudeCodeVersion ?? "unknown"}`;
  }
  if (event.kind === "assistant") {
    const prefix = event.isSubagent ? "subagent" : "assistant";
    if (event.toolUses.length > 0) {
      return event.toolUses
        .map((tool) => `${prefix}:tool ${tool.name}(${tool.inputSummary})`)
        .join(" | ");
    }
    if (event.thinkingTexts.length > 0) {
      return `${prefix}:thinking ${shortenPreview(event.thinkingTexts[0]!)}`;
    }
    if (event.texts.length > 0) {
      return `${prefix}:text ${shortenPreview(event.texts[0]!)}`;
    }
    return null;
  }
  if (event.kind === "result") {
    const cost = event.totalCostUsd !== null ? `$${event.totalCostUsd.toFixed(4)}` : "n/a";
    return `result subtype=${event.subtype ?? "unknown"} isError=${String(event.isError)} turns=${String(event.numTurns)} cost=${cost}`;
  }
  return null;
}

export class ClaudeStreamJsonAccumulator {
  private buffer = "";
  private model: string | null = null;
  private claudeCodeVersion: string | null = null;
  private sessionId: string | null = null;
  private readonly toolUses: ClaudeToolUseSummary[] = [];
  private readonly thinkingTexts: string[] = [];
  private readonly assistantTexts: string[] = [];
  private readonly subagentTexts: string[] = [];
  private resultText: string | null = null;
  private isError = false;
  private subtype: string | null = null;
  private durationMs: number | null = null;
  private durationApiMs: number | null = null;
  private numTurns: number | null = null;
  private totalCostUsd: number | null = null;
  private usage: ClaudeStreamUsage | null = null;
  private eventCount = 0;
  private invalidLineCount = 0;

  pushLine(line: string): ClaudeStreamEvent | null {
    const event = parseClaudeStreamJsonLine(line);
    if (!event) return null;
    this.eventCount += 1;
    if (event.kind === "invalid") {
      this.invalidLineCount += 1;
      return event;
    }
    if (event.kind === "init") {
      this.model = event.model ?? this.model;
      this.claudeCodeVersion = event.claudeCodeVersion ?? this.claudeCodeVersion;
      this.sessionId = event.sessionId ?? this.sessionId;
      return event;
    }
    if (event.kind === "assistant") {
      this.toolUses.push(...event.toolUses);
      this.thinkingTexts.push(...event.thinkingTexts);
      if (event.isSubagent) {
        this.subagentTexts.push(...event.texts);
      } else {
        this.assistantTexts.push(...event.texts);
      }
      return event;
    }
    if (event.kind === "result") {
      this.subtype = event.subtype;
      this.isError = event.isError;
      this.resultText = event.resultText;
      this.durationMs = event.durationMs;
      this.durationApiMs = event.durationApiMs;
      this.numTurns = event.numTurns;
      this.totalCostUsd = event.totalCostUsd;
      this.usage = event.usage;
    }
    return event;
  }

  pushChunk(chunk: string | Buffer): ClaudeStreamEvent[] {
    this.buffer += typeof chunk === "string" ? chunk : chunk.toString("utf8");
    const events: ClaudeStreamEvent[] = [];
    let nlIdx = this.buffer.indexOf("\n");
    while (nlIdx !== -1) {
      const line = this.buffer.slice(0, nlIdx);
      this.buffer = this.buffer.slice(nlIdx + 1);
      const ev = this.pushLine(line);
      if (ev) events.push(ev);
      nlIdx = this.buffer.indexOf("\n");
    }
    return events;
  }

  flush(): ClaudeStreamEvent[] {
    if (!this.buffer.trim()) {
      this.buffer = "";
      return [];
    }
    const tail = this.buffer;
    this.buffer = "";
    const ev = this.pushLine(tail);
    return ev ? [ev] : [];
  }

  getSummary(): ClaudeStreamSummary {
    const finalText = this.resultText ?? this.assistantTexts.join("\n\n");
    return {
      model: this.model,
      claudeCodeVersion: this.claudeCodeVersion,
      sessionId: this.sessionId,
      toolUses: [...this.toolUses],
      thinkingTexts: [...this.thinkingTexts],
      assistantTexts: [...this.assistantTexts],
      subagentTexts: [...this.subagentTexts],
      resultText: this.resultText,
      finalText,
      isError: this.isError,
      subtype: this.subtype,
      durationMs: this.durationMs,
      durationApiMs: this.durationApiMs,
      numTurns: this.numTurns,
      totalCostUsd: this.totalCostUsd,
      usage: this.usage,
      eventCount: this.eventCount,
      invalidLineCount: this.invalidLineCount,
    };
  }
}
