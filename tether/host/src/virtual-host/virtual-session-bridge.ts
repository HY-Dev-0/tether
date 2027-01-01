import { randomBytes } from "node:crypto";
import { StringDecoder } from "node:string_decoder";
import type { ClientChannel } from "ssh2";
import { scrubOutboundEnv } from "../transport/mux-client.js";
import { normalizeRemotePosixPath, type SshVirtualHostRuntime } from "./host-runtime.js";
import {
  inspectRemoteProviders,
  normalizeRemoteProviderSettingsMap,
  type RemoteProviderRuntimeSettings,
} from "./remote-cli-discovery.js";

export interface VirtualHostRouteInput {
  serverId: string;
  scopeId: string;
  sourceId: string;
  originSessionId: string;
  permissions: readonly string[];
  signal: AbortSignal;
  frame(data: string | Uint8Array): void | Promise<void>;
  ended(code: string, message: string): void;
}

export interface VirtualHostRouteHandle {
  send(data: string | Uint8Array): void;
  close(): void;
}

export interface VirtualSessionRouteOptions {
  readonly serverId?: string;
  readonly getProviderOverrides?: () =>
    | Promise<Readonly<Record<string, RemoteProviderRuntimeSettings>>>
    | Readonly<Record<string, RemoteProviderRuntimeSettings>>;
  readonly onClose?: () => void;
  readonly maxTerminals?: number;
  readonly maxInboundFrameBytes?: number;
}

export interface VirtualSessionRouteHandle extends VirtualHostRouteHandle {
  close(code?: string, message?: string): void;
}

interface ActiveTerminalEntry {
  readonly terminalId: string;
  readonly channel: ClientChannel;
  readonly hookViewRoot: string | null;
  exitCode: number | null;
  signal: string | null;
}

interface OpeningTerminalEntry {
  cancelled: boolean;
}

interface InboundEnvelope {
  readonly type?: unknown;
  readonly requestId?: unknown;
  readonly payload?: unknown;
}

const DEFAULT_MAX_TERMINALS = 32;
export const MAX_INBOUND_FRAME_BYTES = 48 * 1024 * 1024;
export const MAX_WRITE_FILE_BYTES = 32 * 1024 * 1024;
export const MAX_TERMINAL_WRITE_BYTES = 256 * 1024;
const MAX_READ_FILE_BYTES = 32 * 1024 * 1024;
const TERMINAL_ID_RE = /^[a-zA-Z0-9._:-]{1,128}$/u;
const CONTROL_CHAR_RE = /\p{Cc}/u;
const BRAND_TOKEN_RE = new RegExp(["pa", "seo"].join(""), "iu");
const BRAND_TOKEN_GLOBAL_RE = new RegExp(["pa", "seo"].join(""), "giu");
const CANONICAL_BASE64_RE =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}[AEIMQUYcgkosw048]=|[A-Za-z0-9+/][AQgw]==)?$/u;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function codedError(code: string, message: string): Error & { code: string } {
  return Object.assign(new Error(message), { code });
}

function shellQuote(value: string): string {
  return `'${value.replaceAll("'", `'\\''`)}'`;
}

function safeJsonFrame(input: VirtualHostRouteInput, value: unknown): void {
  try {
    const result: unknown = input.frame(JSON.stringify(value));
    if (
      result !== null &&
      (typeof result === "object" || typeof result === "function") &&
      "then" in result &&
      typeof (result as { then?: unknown }).then === "function"
    ) {
      void Promise.resolve(result).catch(() => {});
    }
  } catch {
    // Ignore sink errors when transport is tearing down.
  }
}

function errorCodeFrom(error: unknown, fallback = "rpc_error"): string {
  if (typeof error === "object" && error !== null && "code" in error) {
    const raw = (error as { code?: unknown }).code;
    if (typeof raw === "string" && raw.trim().length > 0) {
      return raw;
    }
  }
  return fallback;
}

function requireString(payload: Record<string, unknown>, key: string): string {
  const val = payload[key];
  if (typeof val !== "string") {
    throw codedError("invalid_params", `Missing or invalid string parameter '${key}'`);
  }
  return val;
}

function parseBoundedInt(
  value: unknown,
  fallback: number,
  min: number,
  max: number,
  label: string,
): number {
  if (value === undefined) {
    return fallback;
  }
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
    throw codedError(
      "invalid_params",
      `Parameter '${label}' must be an integer in [${min}, ${max}]`,
    );
  }
  return value;
}

function parseStringRecord(value: unknown): Record<string, string> | undefined {
  if (value === undefined) return undefined;
  if (!isPlainRecord(value)) {
    throw codedError("invalid_params", "Parameter 'env' must be an object");
  }
  const out: Record<string, string> = {};
  for (const [key, val] of Object.entries(value)) {
    if (typeof val === "string") {
      out[key] = val;
    }
  }
  return out;
}

function decodeStrictBase64(raw: string, label: string, maxDecodedBytes: number): Buffer {
  if (raw.length === 0) {
    return Buffer.alloc(0);
  }
  if (raw.length % 4 !== 0 || !CANONICAL_BASE64_RE.test(raw)) {
    throw codedError("invalid_params", `Parameter '${label}' must be valid canonical Base64`);
  }
  let padding = 0;
  if (raw.endsWith("==")) {
    padding = 2;
  } else if (raw.endsWith("=")) {
    padding = 1;
  }
  const decodedBytes = (raw.length / 4) * 3 - padding;
  if (decodedBytes > maxDecodedBytes) {
    throw codedError(
      "payload_too_large",
      `Parameter '${label}' exceeds ${maxDecodedBytes} byte limit`,
    );
  }
  return Buffer.from(raw, "base64");
}

function decodeUtf8Bounded(raw: string, label: string, maxBytes: number): Buffer {
  if (raw.length > maxBytes || Buffer.byteLength(raw, "utf8") > maxBytes) {
    throw codedError("payload_too_large", `Parameter '${label}' exceeds ${maxBytes} byte limit`);
  }
  return Buffer.from(raw, "utf8");
}

function validateTerminalId(raw: unknown): string {
  if (raw === undefined) {
    return `term-${randomBytes(6).toString("hex")}`;
  }
  if (typeof raw !== "string" || !TERMINAL_ID_RE.test(raw)) {
    throw codedError("invalid_params", "Invalid terminalId");
  }
  return raw;
}

function sanitizeInboundPayloadBytes(data: string | Uint8Array, limit: number): boolean {
  if (typeof data === "string") {
    return data.length <= limit && Buffer.byteLength(data, "utf8") <= limit;
  }
  return data.byteLength <= limit;
}

export function createVirtualSessionRouteHandle(
  runtime: SshVirtualHostRuntime,
  input: VirtualHostRouteInput,
  options: VirtualSessionRouteOptions = {},
): VirtualSessionRouteHandle {
  const serverId = options.serverId ?? input.serverId ?? runtime.serverId;
  const maxTerminals = options.maxTerminals ?? DEFAULT_MAX_TERMINALS;
  const maxInboundFrameBytes = options.maxInboundFrameBytes ?? MAX_INBOUND_FRAME_BYTES;
  const activeTerminals = new Map<string, ActiveTerminalEntry>();
  const openingTerminals = new Map<string, OpeningTerminalEntry>();
  let routeClosed = false;

  const sendResponse = (
    type: string,
    requestId: string | undefined,
    result: Record<string, unknown>,
  ) => {
    if (routeClosed) return;
    safeJsonFrame(input, {
      type: `${type}.response`,
      ...(requestId !== undefined ? { requestId } : {}),
      ok: true,
      result,
    });
  };

  const sendError = (
    type: string,
    requestId: string | undefined,
    code: string,
    message: string,
  ) => {
    if (routeClosed) return;
    const safeMessage = message.replace(BRAND_TOKEN_GLOBAL_RE, "host");
    safeJsonFrame(input, {
      type: `${type}.response`,
      ...(requestId !== undefined ? { requestId } : {}),
      ok: false,
      error: { code, message: safeMessage },
    });
  };

  const unsubscribeHook = runtime.onHookEvent((ev) => {
    if (routeClosed || !runtime.isTerminalAgentHooksEnabled() || !activeTerminals.has(ev.tid)) {
      return;
    }
    safeJsonFrame(input, {
      type: "extSsh.terminal.hook",
      payload: {
        terminalId: ev.tid,
        provider: ev.provider,
        event: ev.event,
        activity: ev.activity,
      },
    });
  });

  const safeCloseChannel = (channel: ClientChannel) => {
    try {
      channel.close();
      channel.destroy();
    } catch {
      // Ignore already-closed PTY channel.
    }
  };

  const closeRoute = (code = "host_offline", message = `Host ${serverId} disconnected`) => {
    if (routeClosed) return;
    routeClosed = true;
    input.signal.removeEventListener("abort", onAbort);
    unsubscribeDisconnect();
    unsubscribeHook();
    for (const opening of openingTerminals.values()) {
      opening.cancelled = true;
    }
    const entries = [...activeTerminals.values()];
    activeTerminals.clear();
    for (const entry of entries) {
      safeCloseChannel(entry.channel);
      if (entry.hookViewRoot) {
        void runtime.cleanupAgentHookView(entry.hookViewRoot).catch(() => {});
      }
    }
    options.onClose?.();
    input.ended(code, message);
  };

  const onAbort = () => {
    closeRoute("host_offline", "Origin session closed");
  };
  const unsubscribeDisconnect = runtime.onDisconnect(() => {
    closeRoute("host_offline", `Host ${serverId} disconnected`);
  });
  input.signal.addEventListener("abort", onAbort, { once: true });

  const handleSessionPing = async (payload: Record<string, unknown>) => {
    const nonce = typeof payload.nonce === "string" ? payload.nonce : "ok";
    const startMs = performance.now();
    const pong = await runtime.ping(nonce);
    return {
      pong,
      serverId,
      platform: "linux",
      connected: runtime.isConnected(),
      hooksEnabled: runtime.isTerminalAgentHooksEnabled(),
      latencyMs: Math.round((performance.now() - startMs) * 100) / 100,
    };
  };

  const handleProvidersInspect = async (payload: Record<string, unknown>) => {
    const configOverrides = (await options.getProviderOverrides?.()) ?? {};
    const requestOverrides = normalizeRemoteProviderSettingsMap(payload.overrides);
    const mergedSettings: Record<string, RemoteProviderRuntimeSettings> = {
      ...configOverrides,
      ...requestOverrides,
    };
    const providerIds = Array.isArray(payload.providerIds)
      ? payload.providerIds.filter((item): item is string => typeof item === "string")
      : undefined;
    const timeoutMs =
      payload.timeoutMs !== undefined
        ? parseBoundedInt(payload.timeoutMs, 2000, 100, 30_000, "timeoutMs")
        : undefined;
    const providers = await inspectRemoteProviders(runtime, {
      ...(providerIds ? { providerIds } : {}),
      providerSettings: mergedSettings,
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    });
    return {
      providers,
      hydratedPath: runtime.getHelloInfo()?.hydratedPath ?? null,
    };
  };

  const handleFsRpc = async (
    type: string,
    payload: Record<string, unknown>,
  ): Promise<Record<string, unknown>> => {
    const homeDir = runtime.getHelloInfo()?.homeDir;
    const rawPath = requireString(payload, "path");
    const normalizedPath = normalizeRemotePosixPath(rawPath, homeDir, {
      strictPosixAbsolute: true,
    });

    if (type === "extSsh.fs.readDir") {
      return { path: normalizedPath, entries: await runtime.listDir(normalizedPath) };
    }
    if (type === "extSsh.fs.stat") {
      return { path: normalizedPath, stat: await runtime.stat(normalizedPath) };
    }
    if (type === "extSsh.fs.readFile") {
      const maxBytes =
        payload.maxBytes !== undefined
          ? parseBoundedInt(
              payload.maxBytes,
              MAX_READ_FILE_BYTES,
              1,
              MAX_READ_FILE_BYTES,
              "maxBytes",
            )
          : undefined;
      const data = await runtime.readFile(normalizedPath, maxBytes);
      return {
        path: normalizedPath,
        contentBase64: data.toString("base64"),
        size: data.length,
      };
    }
    if (type === "extSsh.fs.writeFile") {
      let bytes: Buffer;
      if (typeof payload.contentBase64 === "string") {
        bytes = decodeStrictBase64(payload.contentBase64, "contentBase64", MAX_WRITE_FILE_BYTES);
      } else if (typeof payload.contentUtf8 === "string") {
        bytes = decodeUtf8Bounded(payload.contentUtf8, "contentUtf8", MAX_WRITE_FILE_BYTES);
      } else {
        throw codedError("invalid_params", "writeFile requires contentBase64 or contentUtf8");
      }
      const mode =
        payload.mode !== undefined
          ? parseBoundedInt(payload.mode, 0o644, 0, 0o7777, "mode")
          : undefined;
      const res = await runtime.writeFile(normalizedPath, bytes, mode);
      return { path: normalizedPath, size: bytes.length, xxh3Hex: res.xxh3Hex ?? null };
    }
    if (type === "extSsh.fs.mkdir") {
      const recursive = payload.recursive === undefined ? true : Boolean(payload.recursive);
      await runtime.mkdir(normalizedPath, { recursive });
      return { path: normalizedPath, created: true };
    }
    if (type === "extSsh.fs.rm") {
      const recursive = Boolean(payload.recursive);
      await runtime.remove(normalizedPath, { recursive });
      return { path: normalizedPath, removed: true };
    }
    throw codedError("unknown_method", `Unknown filesystem method: ${type}`);
  };

  const attachTerminalChannel = (entry: ActiveTerminalEntry) => {
    const stdoutDecoder = new StringDecoder("utf8");
    const stderrDecoder = new StringDecoder("utf8");
    const emitData = (chunk: Buffer, decoder: StringDecoder) => {
      if (routeClosed) return;
      safeJsonFrame(input, {
        type: "extSsh.terminal.data",
        payload: {
          terminalId: entry.terminalId,
          data: decoder.write(chunk),
          dataBase64: chunk.toString("base64"),
        },
      });
    };
    entry.channel.on("data", (chunk: Buffer) => emitData(chunk, stdoutDecoder));
    entry.channel.stderr.on("data", (chunk: Buffer) => emitData(chunk, stderrDecoder));
    entry.channel.on("exit", (exitCode: number | null, signalName: string | null) => {
      entry.exitCode = typeof exitCode === "number" ? exitCode : null;
      entry.signal = typeof signalName === "string" ? signalName : null;
    });
    entry.channel.once("close", () => {
      const wasActive = activeTerminals.get(entry.terminalId) === entry;
      if (wasActive) {
        activeTerminals.delete(entry.terminalId);
      }
      if (entry.hookViewRoot) {
        void runtime.cleanupAgentHookView(entry.hookViewRoot).catch(() => {});
      }
      if (wasActive && !routeClosed) {
        const tail = `${stdoutDecoder.end()}${stderrDecoder.end()}`;
        if (tail.length > 0) {
          safeJsonFrame(input, {
            type: "extSsh.terminal.data",
            payload: {
              terminalId: entry.terminalId,
              data: tail,
              dataBase64: "",
            },
          });
        }
        safeJsonFrame(input, {
          type: "extSsh.terminal.exit",
          payload: {
            terminalId: entry.terminalId,
            exitCode: entry.exitCode,
            signal: entry.signal,
          },
        });
      }
    });
  };

  const cleanupHookViewBestEffort = async (viewRoot: string | null) => {
    if (viewRoot) {
      await runtime.cleanupAgentHookView(viewRoot).catch(() => {});
    }
  };

  const parseTermOption = (raw: unknown): string => {
    if (raw === undefined) {
      return "xterm-256color";
    }
    if (typeof raw !== "string") {
      throw codedError("invalid_params", "Parameter 'term' must be a string");
    }
    if (CONTROL_CHAR_RE.test(raw)) {
      throw codedError("invalid_params", "Parameter 'term' must not contain control characters");
    }
    const trimmed = raw.trim();
    if (!trimmed || BRAND_TOKEN_RE.test(trimmed)) {
      return "xterm-256color";
    }
    return trimmed;
  };

  const parseCwdOption = (raw: unknown, homeDir: string | null | undefined): string | undefined => {
    if (raw === undefined) {
      return undefined;
    }
    if (typeof raw !== "string") {
      throw codedError("invalid_params", "Parameter 'cwd' must be a string");
    }
    if (CONTROL_CHAR_RE.test(raw)) {
      throw codedError("invalid_path", "Parameter 'cwd' must not contain control characters");
    }
    if (raw.length === 0) {
      return undefined;
    }
    return normalizeRemotePosixPath(raw, homeDir, { strictPosixAbsolute: true });
  };

  const parseTerminalOpenParams = (payload: Record<string, unknown>) => {
    const terminalId = validateTerminalId(payload.terminalId);
    if (activeTerminals.has(terminalId) || openingTerminals.has(terminalId)) {
      throw codedError("already_exists", `Terminal '${terminalId}' is already open`);
    }
    if (activeTerminals.size + openingTerminals.size >= maxTerminals) {
      throw codedError("resource_limit", `Terminal limit (${maxTerminals}) reached`);
    }
    const cols = parseBoundedInt(payload.cols, 80, 1, 1000, "cols");
    const rows = parseBoundedInt(payload.rows, 24, 1, 500, "rows");
    const term = parseTermOption(payload.term);
    const helloInfo = runtime.getHelloInfo();
    const normalizedCwd = parseCwdOption(payload.cwd, helloInfo?.homeDir);
    const callerEnv = scrubOutboundEnv(parseStringRecord(payload.env) ?? {});
    return { terminalId, cols, rows, term, helloInfo, normalizedCwd, callerEnv };
  };

  const prepareTerminalHookEnv = async (
    terminalId: string,
    callerEnv: Record<string, string>,
    helloInfo: ReturnType<SshVirtualHostRuntime["getHelloInfo"]>,
    opening: OpeningTerminalEntry,
  ): Promise<{ hookViewRoot: string | null; ptyEnv: Record<string, string> }> => {
    if (!runtime.isTerminalAgentHooksEnabled() || !helloInfo?.homeDir?.startsWith("/")) {
      return { hookViewRoot: null, ptyEnv: callerEnv };
    }
    const hookPlan = await runtime.prepareAgentHookViewIfEnabled({
      sessionId: `vsb-${randomBytes(6).toString("hex")}`,
      terminalId,
      uid: helloInfo.uid ?? 0,
      remoteHomeDir: helloInfo.homeDir,
      autoCleanupOnClose: true,
    });
    if (!hookPlan) {
      return { hookViewRoot: null, ptyEnv: callerEnv };
    }
    if (routeClosed || opening.cancelled) {
      await cleanupHookViewBestEffort(hookPlan.viewRoot);
      throw codedError(
        routeClosed ? "host_offline" : "cancelled",
        routeClosed
          ? "Route closed while preparing terminal hook view"
          : `Terminal '${terminalId}' open cancelled`,
      );
    }
    return {
      hookViewRoot: hookPlan.viewRoot,
      ptyEnv: { ...callerEnv, ...scrubOutboundEnv(hookPlan.env) },
    };
  };

  const handleTerminalOpen = async (
    payload: Record<string, unknown>,
  ): Promise<Record<string, unknown>> => {
    const { terminalId, cols, rows, term, helloInfo, normalizedCwd, callerEnv } =
      parseTerminalOpenParams(payload);
    const opening: OpeningTerminalEntry = { cancelled: false };
    openingTerminals.set(terminalId, opening);
    try {
      const { hookViewRoot, ptyEnv } = await prepareTerminalHookEnv(
        terminalId,
        callerEnv,
        helloInfo,
        opening,
      );

      let channel: ClientChannel;
      try {
        // ssh2 hangs after pty if shell() receives an empty env object {}.
        const hasEnv = Object.keys(ptyEnv).length > 0;
        channel = await runtime.openPtyShell({
          cols,
          rows,
          term,
          ...(hasEnv ? { env: ptyEnv } : {}),
        });
      } catch (error) {
        await cleanupHookViewBestEffort(hookViewRoot);
        throw error;
      }

      if (routeClosed || opening.cancelled || activeTerminals.has(terminalId)) {
        safeCloseChannel(channel);
        await cleanupHookViewBestEffort(hookViewRoot);
        if (routeClosed) {
          throw codedError("host_offline", "Route closed while opening terminal");
        }
        if (opening.cancelled) {
          throw codedError("cancelled", `Terminal '${terminalId}' open cancelled`);
        }
        throw codedError("already_exists", `Terminal '${terminalId}' is already open`);
      }

      const entry: ActiveTerminalEntry = {
        terminalId,
        channel,
        hookViewRoot,
        exitCode: null,
        signal: null,
      };
      activeTerminals.set(terminalId, entry);
      attachTerminalChannel(entry);

      if (normalizedCwd) {
        channel.write(`cd -- ${shellQuote(normalizedCwd)}\n`);
      }

      return {
        terminalId,
        cols,
        rows,
        hooksInjected: hookViewRoot !== null,
        hookViewRoot,
      };
    } finally {
      openingTerminals.delete(terminalId);
    }
  };

  const handleTerminalRpc = async (
    type: string,
    payload: Record<string, unknown>,
  ): Promise<Record<string, unknown>> => {
    if (type === "extSsh.terminal.open") {
      return handleTerminalOpen(payload);
    }
    const terminalId = requireString(payload, "terminalId");
    if (type === "extSsh.terminal.close") {
      const opening = openingTerminals.get(terminalId);
      if (opening) {
        opening.cancelled = true;
        return { terminalId, closed: true };
      }
      const entry = activeTerminals.get(terminalId);
      if (!entry) {
        return { terminalId, closed: false };
      }
      activeTerminals.delete(terminalId);
      safeCloseChannel(entry.channel);
      if (entry.hookViewRoot) {
        await runtime.cleanupAgentHookView(entry.hookViewRoot).catch(() => {});
      }
      return { terminalId, closed: true };
    }
    const entry = activeTerminals.get(terminalId);
    if (!entry) {
      throw codedError("not_found", `Unknown terminal '${terminalId}'`);
    }
    if (type === "extSsh.terminal.write") {
      let chunk: Buffer;
      if (typeof payload.dataBase64 === "string") {
        chunk = decodeStrictBase64(payload.dataBase64, "dataBase64", MAX_TERMINAL_WRITE_BYTES);
      } else if (typeof payload.data === "string") {
        chunk = decodeUtf8Bounded(payload.data, "data", MAX_TERMINAL_WRITE_BYTES);
      } else {
        throw codedError("invalid_params", "terminal.write requires data or dataBase64");
      }
      entry.channel.write(chunk);
      return { terminalId, writtenBytes: chunk.length };
    }
    if (type === "extSsh.terminal.resize") {
      const cols = parseBoundedInt(payload.cols, 80, 1, 1000, "cols");
      const rows = parseBoundedInt(payload.rows, 24, 1, 500, "rows");
      // ssh2 ClientChannel.setWindow takes (rows, cols, height, width).
      entry.channel.setWindow(rows, cols, 0, 0);
      return { terminalId, cols, rows };
    }
    throw codedError("unknown_method", `Unknown terminal method: ${type}`);
  };

  const dispatchExtSshRpc = async (
    type: string,
    requestId: string | undefined,
    payload: Record<string, unknown>,
  ): Promise<void> => {
    try {
      let result: Record<string, unknown>;
      if (type === "extSsh.session.ping") {
        result = await handleSessionPing(payload);
      } else if (type === "extSsh.providers.inspect") {
        result = await handleProvidersInspect(payload);
      } else if (type.startsWith("extSsh.fs.")) {
        result = await handleFsRpc(type, payload);
      } else if (type.startsWith("extSsh.terminal.")) {
        result = await handleTerminalRpc(type, payload);
      } else {
        sendError(type, requestId, "unknown_method", `Unknown virtual session method: ${type}`);
        return;
      }
      sendResponse(type, requestId, result);
    } catch (error) {
      const code = errorCodeFrom(error);
      const message = error instanceof Error ? error.message : String(error);
      sendError(type, requestId, code, message);
    }
  };

  if (input.signal.aborted) {
    closeRoute();
  }

  return {
    close: (code?: string, message?: string) => closeRoute(code, message),
    send: (data) => {
      if (routeClosed) {
        throw codedError("host_offline", `Host ${serverId} is offline`);
      }
      if (!sanitizeInboundPayloadBytes(data, maxInboundFrameBytes)) {
        sendError(
          "extSsh.frame",
          undefined,
          "payload_too_large",
          `Inbound frame exceeds ${maxInboundFrameBytes} byte limit`,
        );
        return;
      }
      if (typeof data !== "string") {
        return;
      }
      let parsed: InboundEnvelope;
      try {
        const raw: unknown = JSON.parse(data);
        if (!isPlainRecord(raw)) return;
        parsed = raw;
      } catch {
        return;
      }
      if (typeof parsed.type !== "string") {
        return;
      }
      if (parsed.type === "hello") {
        const daemonVersion = runtime.getHelloInfo()?.daemonVersion;
        safeJsonFrame(input, {
          type: "session",
          message: {
            type: "status",
            payload: {
              status: "server_info",
              serverId,
              platform: "linux",
              ...(daemonVersion ? { version: daemonVersion } : {}),
              features: { connectedHosts: true },
            },
          },
        });
        return;
      }
      if (parsed.type.startsWith("extSsh.")) {
        const requestId = typeof parsed.requestId === "string" ? parsed.requestId : undefined;
        const payload = isPlainRecord(parsed.payload) ? parsed.payload : {};
        void dispatchExtSshRpc(parsed.type, requestId, payload);
      }
    },
  };
}
