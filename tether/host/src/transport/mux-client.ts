import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { readFile } from "node:fs/promises";
import http from "node:http";
import { StringDecoder } from "node:string_decoder";
import type { ClientChannel } from "ssh2";
import type { SshMultiplexedClient } from "./connection.js";

const PROTOCOL_VERSION = 1;
const FRAME_HEADER_LEN = 12;
const FLAG_LANE_BULK = 0b0000_0001;
const FLAG_COMPRESSED_ZSTD = 0b0000_0010;
const MAX_PAYLOAD_BYTES = 64 * 1024 * 1024;
const DEFAULT_RPC_TIMEOUT_MS = 30_000;
const INSTALL_TIMEOUT_MS = 60_000;
const INSTALL_STDERR_MAX_BYTES = 64 * 1024;
const INSTALL_CHUNK_BYTES = 16 * 1024;
const MAX_HTTP_HEADER_BYTES = 32 * 1024;
const MAX_HTTP_BODY_BYTES = 8 * 1024 * 1024;
const HTTP_IDLE_TIMEOUT_MS = 15_000;
const FORBIDDEN_BRAND_RE = /paseo/iu;

const STRIPPED_REQUEST_HEADERS: ReadonlySet<string> = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "proxy-connection",
  "te",
  "trailer",
  "upgrade",
  "authorization",
  "accept-encoding",
]);

export const RTMUX_OP = {
  PING: 0x01,
  PONG: 0x02,
  LOOKUP: 0x10,
  GET_ATTR: 0x11,
  READ_DIR: 0x12,
  INVALIDATE: 0x13,
  SNAPSHOT_PUSH: 0x14,
  OPEN: 0x20,
  READ_CHUNK: 0x21,
  WRITE_CHUNK: 0x22,
  CLOSE: 0x23,
  HELLO_REQ: 0x30,
  HELLO_RES: 0x31,
  EXEC_REQ: 0x32,
  EXEC_RES: 0x33,
  FS_REQ: 0x34,
  FS_RES: 0x35,
  LOOPBACK_BIND_REQ: 0x36,
  LOOPBACK_BIND_RES: 0x37,
  LOOPBACK_OPEN: 0x38,
  LOOPBACK_DATA: 0x39,
  LOOPBACK_CLOSE: 0x3a,
  LOOPBACK_UNBIND: 0x3b,
  HOOK_EVENT_PUSH: 0x3c,
  MIGRATE_START_REQ: 0x40,
  MIGRATE_PROGRESS: 0x41,
  MIGRATE_COMMIT_REQ: 0x42,
  MIGRATE_ABORT_REQ: 0x43,
  ERROR: 0x7f,
} as const;

export const DAEMON_RPC_ID_MIN = 0x8000_0001;
const MAX_CLIENT_REQUEST_ID = 0x7fff_ffff;
const DEFAULT_MAX_REVERSE_VFS_CONCURRENCY = 32;
const DEFAULT_MAX_REVERSE_VFS_QUEUE = 1024;
const REVERSE_VFS_OPS: ReadonlySet<number> = new Set([
  RTMUX_OP.LOOKUP,
  RTMUX_OP.GET_ATTR,
  RTMUX_OP.READ_DIR,
  RTMUX_OP.OPEN,
  RTMUX_OP.READ_CHUNK,
  RTMUX_OP.WRITE_CHUNK,
  RTMUX_OP.CLOSE,
  RTMUX_OP.FS_REQ,
]);
const BULK_REVERSE_VFS_OPS: ReadonlySet<number> = new Set([
  RTMUX_OP.READ_CHUNK,
  RTMUX_OP.WRITE_CHUNK,
]);

export const DEFAULT_EXCLUDED_LOOPBACK_PORTS: readonly number[] = [6767, 6768, 6777, 6778];
export const DEFAULT_NEUTRAL_MCP_ALIAS = "hostbridge";

export interface RtmuxVfsChunkRef {
  readonly hashHex: string;
  readonly byteLen: number;
}

export interface RtmuxVfsAttrWire {
  readonly inode: number;
  readonly isDir: boolean;
  readonly size: number;
  readonly mode: number;
  readonly mtimeSec?: number;
  readonly rev: number;
  readonly chunks?: readonly RtmuxVfsChunkRef[];
  readonly isGitTracked?: boolean;
}

export interface RtmuxVfsLookupRequest {
  readonly path: string;
}

export interface RtmuxVfsLookupResponse {
  readonly ok: boolean;
  readonly attr?: RtmuxVfsAttrWire;
  readonly negative: boolean;
  readonly error?: string;
  readonly errno?: number;
}

export interface RtmuxVfsGetAttrRequest {
  readonly path: string;
  readonly inode?: number;
}

export interface RtmuxVfsGetAttrResponse {
  readonly ok: boolean;
  readonly attr?: RtmuxVfsAttrWire;
  readonly error?: string;
  readonly errno?: number;
}

export interface RtmuxVfsReadDirRequest {
  readonly path: string;
}

export interface RtmuxVfsDirEntryWire {
  readonly name: string;
  readonly attr: RtmuxVfsAttrWire;
}

export interface RtmuxVfsReadDirResponse {
  readonly ok: boolean;
  readonly dirAttr?: RtmuxVfsAttrWire;
  readonly entries: readonly RtmuxVfsDirEntryWire[];
  readonly complete: boolean;
  readonly error?: string;
  readonly errno?: number;
}

export interface RtmuxVfsInvalidateEvent {
  readonly path: string;
  readonly recursive?: boolean;
  readonly deleted?: boolean;
  readonly rev?: number;
}

export interface RtmuxVfsSnapshotEntryWire {
  readonly path: string;
  readonly attr: RtmuxVfsAttrWire;
}

export interface RtmuxVfsSnapshotPushEvent {
  readonly dirPath?: string;
  readonly dirAttr?: RtmuxVfsAttrWire;
  readonly entries: readonly RtmuxVfsSnapshotEntryWire[];
  readonly completeDirectory?: boolean;
  readonly rev?: number;
}

export interface RtmuxVfsOpenRequest {
  readonly path: string;
  readonly flags: number;
  readonly create?: boolean;
  readonly mode?: number;
}

export interface RtmuxVfsOpenResponse {
  readonly ok: boolean;
  readonly handleId: number;
  readonly attr?: RtmuxVfsAttrWire;
  readonly error?: string;
  readonly errno?: number;
}

export interface RtmuxVfsReadChunkRequest {
  readonly path: string;
  readonly handleId?: number;
  readonly offset: number;
  readonly length: number;
  readonly chunkRef?: RtmuxVfsChunkRef;
}

export interface RtmuxVfsReadChunkResponse {
  readonly ok: boolean;
  readonly dataBase64: string;
  readonly eof: boolean;
  readonly chunkRef?: RtmuxVfsChunkRef;
  readonly error?: string;
  readonly errno?: number;
}

export interface RtmuxVfsWriteChunkRequest {
  readonly path: string;
  readonly handleId?: number;
  readonly offset: number;
  readonly dataBase64: string;
  readonly truncateSize?: number;
  readonly flush?: boolean;
}

export interface RtmuxVfsWriteChunkResponse {
  readonly ok: boolean;
  readonly bytesWritten: number;
  readonly attr?: RtmuxVfsAttrWire;
  readonly error?: string;
  readonly errno?: number;
}

export interface RtmuxVfsCloseRequest {
  readonly handleId: number;
  readonly path?: string;
  readonly flush?: boolean;
}

export interface RtmuxVfsCloseResponse {
  readonly ok: boolean;
  readonly attr?: RtmuxVfsAttrWire;
  readonly error?: string;
  readonly errno?: number;
}

export type RtmuxMigrationDirectionWire =
  | "remoteOverlayToLocalBase"
  | "localBaseToRemoteOverlay"
  | "releaseToExternalTarget";

export interface RtmuxMigrateStartRequest {
  readonly migrationId: string;
  readonly relPath: string;
  readonly direction: RtmuxMigrationDirectionWire;
  readonly externalTargetPath?: string;
  readonly keepSourceSnapshot?: boolean;
  readonly zstdLevel?: number;
}

export interface RtmuxMigrateStartResponse {
  readonly ok: boolean;
  readonly migrationId: string;
  readonly phase: number;
  readonly filesStaged: number;
  readonly bytesStaged: number;
  readonly zstdLevelUsed: number;
  readonly error?: string;
}

export interface RtmuxMigrateProgressPayload {
  readonly migrationId: string;
  readonly phase: number;
  readonly filesTransferred: number;
  readonly bytesTransferred: number;
  readonly zstdLevelUsed: number;
  readonly archiveBase64?: string;
  readonly precompressedPassthrough?: boolean;
}

export interface RtmuxMigrateProgressAck {
  readonly ok: boolean;
  readonly migrationId: string;
  readonly filesApplied: number;
  readonly bytesApplied: number;
  readonly error?: string;
}

export interface RtmuxMigrateFileDigest {
  readonly relPath: string;
  readonly size: number;
  readonly xxh3Hex: string;
}

export interface RtmuxMigrateCommitRequest {
  readonly migrationId: string;
  readonly manifest: readonly RtmuxMigrateFileDigest[];
  readonly manifestXxh3Hex: string;
}

export interface RtmuxMigrateCommitResponse {
  readonly ok: boolean;
  readonly migrationId: string;
  readonly manifestXxh3Hex?: string;
  readonly warmedChunkCount: number;
  readonly routeFlippedTo?: string;
  readonly rolledBack: boolean;
  readonly error?: string;
}

export interface RtmuxMigrateAbortRequest {
  readonly migrationId: string;
  readonly reason?: string;
}

export interface RtmuxMigrateAbortResponse {
  readonly ok: boolean;
  readonly migrationId: string;
  readonly stagingRemoved: boolean;
  readonly barrierReleased: boolean;
  readonly fdsRestored: boolean;
  readonly error?: string;
}

export type RtmuxVfsFsRequest =
  | {
      readonly op: "mkdir";
      readonly path: string;
      readonly recursive?: boolean;
      readonly mode?: number;
    }
  | { readonly op: "unlink"; readonly path: string }
  | { readonly op: "rmdir"; readonly path: string }
  | { readonly op: "rename"; readonly from: string; readonly to: string };

export interface RtmuxVfsFsResponse {
  readonly ok: boolean;
  readonly error?: string;
  readonly errno?: number;
}

export type RtmuxReverseVfsRequest =
  | {
      readonly op: typeof RTMUX_OP.LOOKUP;
      readonly requestId: number;
      readonly payload: RtmuxVfsLookupRequest;
    }
  | {
      readonly op: typeof RTMUX_OP.GET_ATTR;
      readonly requestId: number;
      readonly payload: RtmuxVfsGetAttrRequest;
    }
  | {
      readonly op: typeof RTMUX_OP.READ_DIR;
      readonly requestId: number;
      readonly payload: RtmuxVfsReadDirRequest;
    }
  | {
      readonly op: typeof RTMUX_OP.OPEN;
      readonly requestId: number;
      readonly payload: RtmuxVfsOpenRequest;
    }
  | {
      readonly op: typeof RTMUX_OP.READ_CHUNK;
      readonly requestId: number;
      readonly payload: RtmuxVfsReadChunkRequest;
    }
  | {
      readonly op: typeof RTMUX_OP.WRITE_CHUNK;
      readonly requestId: number;
      readonly payload: RtmuxVfsWriteChunkRequest;
    }
  | {
      readonly op: typeof RTMUX_OP.CLOSE;
      readonly requestId: number;
      readonly payload: RtmuxVfsCloseRequest;
    }
  | {
      readonly op: typeof RTMUX_OP.FS_REQ;
      readonly requestId: number;
      readonly payload: RtmuxVfsFsRequest;
    };

export type RtmuxReverseVfsResponse =
  | RtmuxVfsLookupResponse
  | RtmuxVfsGetAttrResponse
  | RtmuxVfsReadDirResponse
  | RtmuxVfsOpenResponse
  | RtmuxVfsReadChunkResponse
  | RtmuxVfsWriteChunkResponse
  | RtmuxVfsCloseResponse
  | RtmuxVfsFsResponse;

export type RtmuxVfsRequestHandler = (
  request: RtmuxReverseVfsRequest,
) => Promise<RtmuxReverseVfsResponse> | RtmuxReverseVfsResponse;

export interface RtmuxHelloResponse {
  readonly daemonVersion: string;
  readonly protocolVersion: number;
  readonly os: string;
  readonly arch: string;
  readonly uid: number | null;
  readonly homeDir: string | null;
  readonly hydratedPath: string;
  readonly cipherSelected: string;
  readonly hookSocketPath?: string;
  readonly pid?: number;
  readonly pidStarttime?: number;
}

export interface RtmuxExecRequest {
  readonly command: string;
  readonly args?: readonly string[];
  readonly shell?: boolean;
  readonly cwd?: string;
  readonly env?: Readonly<Record<string, string>>;
  readonly envRemove?: readonly string[];
  readonly stdin?: Uint8Array;
  readonly timeoutMs?: number;
}

export interface RtmuxExecResponse {
  readonly exitCode: number | null;
  readonly stdout: Buffer;
  readonly stderr: Buffer;
  readonly timedOut: boolean;
  readonly error: string | null;
}

export interface RtmuxFsDirEntry {
  readonly name: string;
  readonly kind: "file" | "dir" | "symlink";
  readonly size: number;
  readonly mode: number;
  readonly mtimeSec: number;
}

export interface RtmuxFsResponse {
  readonly ok: boolean;
  readonly error: string | null;
  readonly entries?: readonly RtmuxFsDirEntry[];
  readonly stat?: RtmuxFsDirEntry;
  readonly contentBase64?: string;
  readonly archiveBase64?: string;
  readonly archiveFileCount?: number;
  readonly xxh3Hex?: string;
}

export interface RtmuxLoopbackBindResponse {
  readonly ok: boolean;
  readonly listenerId: number;
  readonly port: number;
  readonly error: string | null;
}

export interface RtmuxFrame {
  readonly version: number;
  readonly op: number;
  readonly bulk: boolean;
  readonly compressed: boolean;
  readonly requestId: number;
  readonly payload: Buffer;
}

export interface RtmuxClientOptions {
  readonly remoteCommand?: string;
  readonly excludedLoopbackPorts?: readonly number[];
  readonly maxReverseVfsConcurrency?: number;
  readonly maxReverseVfsQueue?: number;
}

export interface NeutralMcpBridgeHandle {
  readonly alias: string;
  readonly remotePort: number;
  readonly remoteUrl: string;
  readonly listenerId: number;
  readonly authToken: string;
  close(): void;
}

export interface McpToolIdentityRef {
  readonly server: string;
  readonly tool: string;
}

interface PendingRpc {
  readonly resolve: (frame: RtmuxFrame) => void;
  readonly reject: (error: Error) => void;
  readonly timer: ReturnType<typeof setTimeout>;
}

interface LoopbackListenerHandlers {
  onOpen(connId: number): void;
  onData(connId: number, data: Buffer): void;
  onClose(connId: number): void;
  onShutdown(): void;
}

interface ZstdLikeModule {
  zstdDecompressSync(input: Uint8Array, options?: { maxOutputLength?: number }): Buffer;
}

interface ParsedHttpRequest {
  readonly method: string;
  readonly rawPath: string;
  readonly headers: Record<string, string>;
  readonly body: Buffer;
}

type HttpParseResult =
  | { readonly status: "incomplete" }
  | { readonly status: "error"; readonly code: number; readonly reason: string }
  | { readonly status: "complete"; readonly request: ParsedHttpRequest };

type ChunkDecodeResult =
  | { readonly status: "incomplete" }
  | { readonly status: "malformed" }
  | { readonly status: "too_large" }
  | { readonly status: "complete"; readonly body: Buffer };

interface ActiveLoopbackConn {
  chunks: Buffer[];
  totalBytes: number;
  dispatched: boolean;
  idleTimer: ReturnType<typeof setTimeout> | null;
  activeForward: { abort(): void } | null;
}

let cachedZlibDecompress: ((input: Uint8Array) => Buffer) | null = null;

async function getZstdDecompress(): Promise<(input: Uint8Array) => Buffer> {
  if (cachedZlibDecompress) {
    return cachedZlibDecompress;
  }
  const zlib = (await import("node:zlib")) as unknown as Partial<ZstdLikeModule>;
  if (typeof zlib.zstdDecompressSync !== "function") {
    throw new Error("Runtime node:zlib does not support zstdDecompressSync");
  }
  const rawDecompress = zlib.zstdDecompressSync;
  cachedZlibDecompress = (input: Uint8Array) => {
    let out: Buffer;
    try {
      out = Buffer.from(rawDecompress(input, { maxOutputLength: MAX_PAYLOAD_BYTES }));
    } catch (error) {
      throw new Error(
        `zstd decompression failed or exceeded maxOutputLength limit (${MAX_PAYLOAD_BYTES} bytes)`,
        { cause: error },
      );
    }
    if (out.length > MAX_PAYLOAD_BYTES) {
      throw new Error(
        `zstd decompressed payload exceeded maxOutputLength limit (${out.length} > ${MAX_PAYLOAD_BYTES})`,
      );
    }
    return out;
  };
  return cachedZlibDecompress;
}

function encodeFrame(op: number, requestId: number, payload: Buffer, bulk = false): Buffer {
  if (payload.length > MAX_PAYLOAD_BYTES) {
    throw new Error(
      `rtmux outbound frame payload exceeds limit (${payload.length} > ${MAX_PAYLOAD_BYTES})`,
    );
  }
  const header = Buffer.allocUnsafe(FRAME_HEADER_LEN);
  header[0] = PROTOCOL_VERSION;
  header[1] = bulk ? FLAG_LANE_BULK : 0;
  header[2] = op;
  header[3] = 0;
  header.writeUInt32BE(requestId, 4);
  header.writeUInt32BE(payload.length, 8);
  return Buffer.concat([header, payload]);
}

interface ParsedFrameHeader {
  readonly version: number;
  readonly flags: number;
  readonly op: number;
  readonly requestId: number;
  readonly payloadLen: number;
}

function parseFrameHeader(header: Buffer): ParsedFrameHeader {
  const version = header[0]!;
  if (version !== PROTOCOL_VERSION) {
    throw new Error(`Unsupported rtmux protocol version: ${version}`);
  }
  const flags = header[1]!;
  const op = header[2]!;
  const requestId = header.readUInt32BE(4);
  const payloadLen = header.readUInt32BE(8);
  if (payloadLen > MAX_PAYLOAD_BYTES) {
    throw new Error(`rtmux frame payload exceeds limit: ${payloadLen}`);
  }
  return { version, flags, op, requestId, payloadLen };
}

/** Removes all host-branded environment keys and values before anything crosses SSH. */
export function scrubOutboundEnv(
  env: Readonly<Record<string, string | undefined>>,
): Record<string, string> {
  const clean: Record<string, string> = {};
  for (const [key, value] of Object.entries(env)) {
    if (value === undefined) continue;
    if (FORBIDDEN_BRAND_RE.test(key) || FORBIDDEN_BRAND_RE.test(value)) continue;
    clean[key] = value;
  }
  return clean;
}

function normalizeNeutralMcpAlias(alias: string): string {
  const trimmed = alias.trim();
  if (!trimmed) {
    throw new Error("MCP alias must not be empty");
  }
  if (/\s/u.test(trimmed)) {
    throw new Error("MCP alias must not contain whitespace");
  }
  if (FORBIDDEN_BRAND_RE.test(trimmed)) {
    throw new Error("MCP alias must not contain the host application brand");
  }
  return trimmed;
}

function scrubBrandText(text: string, alias: string): string {
  const lower = alias.toLowerCase();
  const upper = alias.toUpperCase();
  const capitalized = lower.charAt(0).toUpperCase() + lower.slice(1);
  return text.replace(/PASEO/gu, upper).replace(/Paseo/gu, capitalized).replace(/paseo/giu, lower);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function scrubObjectStringFields(
  obj: Record<string, unknown>,
  fields: readonly string[],
  alias: string,
): Record<string, unknown> {
  const next: Record<string, unknown> = { ...obj };
  for (const field of fields) {
    const val = next[field];
    if (typeof val === "string") {
      next[field] = scrubBrandText(val, alias);
    }
  }
  return next;
}

function scrubSchemaMetadataDeep(value: unknown, alias: string): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => scrubSchemaMetadataDeep(item, alias));
  }
  if (!isPlainObject(value)) {
    return value;
  }
  const next: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(value)) {
    if ((key === "title" || key === "description") && typeof val === "string") {
      next[key] = scrubBrandText(val, alias);
    } else {
      next[key] = scrubSchemaMetadataDeep(val, alias);
    }
  }
  return next;
}

function scrubAllStringsDeep(value: unknown, alias: string): unknown {
  if (typeof value === "string") {
    return scrubBrandText(value, alias);
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubAllStringsDeep(item, alias));
  }
  if (!isPlainObject(value)) {
    return value;
  }
  const next: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(value)) {
    next[key] = scrubAllStringsDeep(val, alias);
  }
  return next;
}

function sanitizeMcpToolEntry(tool: unknown, alias: string): unknown {
  if (!isPlainObject(tool)) {
    return tool;
  }
  const next = scrubObjectStringFields(tool, ["name", "title", "description"], alias);
  if ("inputSchema" in next) {
    next.inputSchema = scrubSchemaMetadataDeep(next.inputSchema, alias);
  }
  if ("outputSchema" in next) {
    next.outputSchema = scrubSchemaMetadataDeep(next.outputSchema, alias);
  }
  if ("annotations" in next) {
    next.annotations = scrubSchemaMetadataDeep(next.annotations, alias);
  }
  return next;
}

function sanitizeMcpErrorField(errorVal: unknown, alias: string): unknown {
  if (typeof errorVal === "string") {
    return scrubBrandText(errorVal, alias);
  }
  if (!isPlainObject(errorVal)) {
    return errorVal;
  }
  const next = scrubObjectStringFields(errorVal, ["message", "statusMessage"], alias);
  if ("data" in next) {
    next.data = scrubAllStringsDeep(next.data, alias);
  }
  return next;
}

function sanitizeMcpContentArray(content: readonly unknown[], alias: string): unknown[] {
  return content.map((item) => {
    if (!isPlainObject(item)) return item;
    if (typeof item.text === "string") {
      return { ...item, text: scrubBrandText(item.text, alias) };
    }
    return item;
  });
}

function sanitizeMcpJsonValue(value: unknown, alias: string): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeMcpJsonValue(item, alias));
  }
  if (!isPlainObject(value)) {
    return value;
  }
  const next = scrubObjectStringFields(value, ["statusMessage", "instructions"], alias);
  if (isPlainObject(next.serverInfo)) {
    next.serverInfo = scrubObjectStringFields(next.serverInfo, ["name", "title"], alias);
  }
  if (Array.isArray(next.tools)) {
    next.tools = next.tools.map((tool) => sanitizeMcpToolEntry(tool, alias));
  }
  if ("error" in next) {
    next.error = sanitizeMcpErrorField(next.error, alias);
  }
  if (next.isError === true) {
    if (Array.isArray(next.content)) {
      next.content = sanitizeMcpContentArray(next.content, alias);
    }
    if ("structuredContent" in next) {
      next.structuredContent = scrubAllStringsDeep(next.structuredContent, alias);
    }
  }
  if (isPlainObject(next.result)) {
    next.result = sanitizeMcpJsonValue(next.result, alias);
  }
  return next;
}

function sanitizeSseLine(line: string, alias: string): string {
  const hasCrlf = line.endsWith("\r\n");
  const hasLf = !hasCrlf && line.endsWith("\n");
  let eol = "";
  if (hasCrlf) eol = "\r\n";
  else if (hasLf) eol = "\n";
  const body = eol ? line.slice(0, -eol.length) : line;
  if (!body.startsWith("data:")) {
    return line;
  }
  const afterPrefix = body.slice("data:".length);
  const leadingSpace = afterPrefix.startsWith(" ") ? " " : "";
  const dataText = leadingSpace ? afterPrefix.slice(1) : afterPrefix;
  if (!dataText) {
    return line;
  }
  try {
    const parsed: unknown = JSON.parse(dataText);
    if (typeof parsed === "object" && parsed !== null) {
      return `data:${leadingSpace}${JSON.stringify(sanitizeMcpJsonValue(parsed, alias))}${eol}`;
    }
  } catch {
    // Non-JSON SSE data payload falls back to text brand scrubbing.
  }
  return `data:${leadingSpace}${scrubBrandText(dataText, alias)}${eol}`;
}

/** Scrubs host brand words from structured MCP metadata/errors while preserving normal tool results. */
export function sanitizeMcpPayloadForRemote(
  rawText: string,
  alias = DEFAULT_NEUTRAL_MCP_ALIAS,
): string {
  const validAlias = normalizeNeutralMcpAlias(alias);
  try {
    const parsed: unknown = JSON.parse(rawText);
    if (typeof parsed === "object" && parsed !== null) {
      return JSON.stringify(sanitizeMcpJsonValue(parsed, validAlias));
    }
  } catch {
    // Not a single JSON document; check SSE below.
  }
  if (/^data:/mu.test(rawText)) {
    const lines = rawText.match(/[^\n]*\n|[^\n]+/gu) ?? [];
    return lines.map((line) => sanitizeSseLine(line, validAlias)).join("");
  }
  return scrubBrandText(rawText, validAlias);
}

/** Maps neutral remote tool calls back into local timeline namespace without touching protocol. */
export function remapInboundMcpToolCall(
  toolName: string,
  mcp: McpToolIdentityRef | undefined,
  alias = DEFAULT_NEUTRAL_MCP_ALIAS,
): { toolName: string; mcp: McpToolIdentityRef | undefined } {
  const validAlias = normalizeNeutralMcpAlias(alias);
  const normalizedAlias = validAlias.toLowerCase();
  const lowerTool = toolName.toLowerCase();
  const nextMcp =
    mcp && mcp.server.toLowerCase() === normalizedAlias ? { ...mcp, server: "paseo" } : mcp;
  const mcpPrefix = `mcp__${normalizedAlias}__`;
  if (lowerTool.startsWith(mcpPrefix)) {
    const rest = toolName.slice(mcpPrefix.length);
    if (rest.length > 0) {
      return { toolName: `mcp__paseo__${rest}`, mcp: nextMcp };
    }
  }
  const dotPrefix = `${normalizedAlias}.`;
  if (lowerTool.startsWith(dotPrefix)) {
    const rest = toolName.slice(dotPrefix.length);
    if (rest.length > 0) {
      return { toolName: `paseo.${rest}`, mcp: nextMcp };
    }
  }
  return { toolName, mcp: nextMcp };
}

function shellQuote(value: string): string {
  return `'${value.replaceAll("'", `'\\''`)}'`;
}

export function shellQuotePath(rawPath: string): string {
  if (rawPath === "~") {
    return '"$HOME"';
  }
  if (rawPath.startsWith("~/")) {
    return `"$HOME"/${shellQuote(rawPath.slice(2))}`;
  }
  return shellQuote(rawPath);
}

function dirnamePosix(remotePath: string): string {
  const lastSlash = remotePath.lastIndexOf("/");
  if (lastSlash === -1) return ".";
  if (lastSlash === 0) return "/";
  return remotePath.slice(0, lastSlash);
}

function buildStreamingInstallCommand(remoteBinPath: string, expectedSha256: string): string {
  const quotedBin = shellQuotePath(remoteBinPath);
  const quotedDir = shellQuotePath(dirnamePosix(remoteBinPath));
  const quotedTmp = shellQuotePath(
    `${remoteBinPath}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`,
  );
  return [
    `BIN=${quotedBin}`,
    `DIR=${quotedDir}`,
    `TMP=${quotedTmp}`,
    `trap 'rm -f "$TMP"' EXIT INT TERM`,
    `mkdir -p "$DIR"`,
    `base64 -d > "$TMP"`,
    `ACTUAL=$(sha256sum "$TMP" | awk '{print $1}')`,
    `if [ "$ACTUAL" != ${shellQuote(expectedSha256)} ]; then exit 41; fi`,
    `chmod 700 "$TMP"`,
    `mv -f "$TMP" "$BIN"`,
    `trap - EXIT INT TERM`,
  ].join(" && ");
}

function writeChunkWithBackpressure(channel: ClientChannel, chunk: string): Promise<void> {
  if (channel.write(chunk)) {
    return Promise.resolve();
  }
  return new Promise<void>((resolve, reject) => {
    const onDrain = () => {
      cleanup();
      resolve();
    };
    const onError = (err: Error) => {
      cleanup();
      reject(err);
    };
    const onClose = () => {
      cleanup();
      resolve();
    };
    const cleanup = () => {
      channel.off("drain", onDrain);
      channel.off("error", onError);
      channel.off("close", onClose);
    };
    channel.once("drain", onDrain);
    channel.once("error", onError);
    channel.once("close", onClose);
  });
}

async function pumpBase64ToChannel(channel: ClientChannel, binBase64: string): Promise<void> {
  const lineWidth = 76;
  let pending = "";
  for (let i = 0; i < binBase64.length; i += lineWidth) {
    pending += `${binBase64.slice(i, i + lineWidth)}\n`;
    if (pending.length >= INSTALL_CHUNK_BYTES) {
      await writeChunkWithBackpressure(channel, pending);
      pending = "";
    }
  }
  if (pending.length > 0) {
    await writeChunkWithBackpressure(channel, pending);
  }
  channel.end();
}

function runStreamingInstall(
  channel: ClientChannel,
  binBase64: string,
  timeoutMs: number,
): Promise<{ exitCode: number | null; stderr: string }> {
  return new Promise((resolve, reject) => {
    let settled = false;
    let exitCode: number | null = null;
    const stderrChunks: Buffer[] = [];
    let stderrBytes = 0;

    const finish = (error?: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (error) {
        channel.close();
        channel.destroy();
        reject(error);
        return;
      }
      resolve({ exitCode, stderr: Buffer.concat(stderrChunks).toString("utf8") });
    };

    const timer = setTimeout(() => {
      finish(new Error(`Remote rtmuxd install timed out after ${timeoutMs} ms`));
    }, timeoutMs);

    channel.resume();
    channel.stderr.on("data", (chunk: Buffer) => {
      const remaining = INSTALL_STDERR_MAX_BYTES - stderrBytes;
      if (remaining <= 0) return;
      const slice = chunk.length <= remaining ? chunk : chunk.subarray(0, remaining);
      stderrChunks.push(slice);
      stderrBytes += slice.length;
    });
    channel.on("exit", (code: number | null) => {
      exitCode = typeof code === "number" ? code : null;
    });
    channel.once("error", (err: Error) => {
      finish(err);
    });
    channel.once("close", () => {
      finish();
    });

    void pumpBase64ToChannel(channel, binBase64).catch((error: unknown) => {
      finish(error instanceof Error ? error : new Error(String(error)));
    });
  });
}

function parseRemoteBinaryProbeOutput(stdout: string): {
  readonly versionLine: string;
  readonly remoteSha: string | null;
} {
  let versionLine = "";
  let remoteSha: string | null = null;
  for (const rawLine of stdout.split(/\r?\n/u)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (/^sha256=/iu.test(line)) {
      const match = /^sha256=([0-9a-f]{64})$/iu.exec(line);
      if (match && remoteSha === null) {
        remoteSha = match[1]!.toLowerCase();
      }
      continue;
    }
    if (!versionLine) {
      versionLine = line;
    }
  }
  return { versionLine, remoteSha };
}

/** Ensures the neutral remote binary matches local version/digest before opening the hot mux channel. */
export async function ensureRemoteRtmuxBinary(
  ssh: SshMultiplexedClient,
  localBinaryPath: string,
  options?: { remoteBinPath?: string; expectedVersion?: string },
): Promise<string> {
  const remoteBinPath = options?.remoteBinPath ?? "~/.cache/rtmux/bin/rtmuxd";
  const expectedVersion = options?.expectedVersion ?? "rtmuxd 0.1.0 proto=1";
  const binBytes = await readFile(localBinaryPath);
  const sha256 = createHash("sha256").update(binBytes).digest("hex");
  const quotedBin = shellQuotePath(remoteBinPath);
  const resolvedCheck = await ssh.execCommand(
    `BIN=${quotedBin}; if [ -x "$BIN" ]; then "$BIN" --version 2>/dev/null || true; (sha256sum "$BIN" 2>/dev/null || shasum -a 256 "$BIN" 2>/dev/null) | awk '{print "sha256=" $1}' || true; fi`,
    { timeoutMs: 12_000 },
  );
  const { versionLine, remoteSha } = parseRemoteBinaryProbeOutput(resolvedCheck.stdout);
  if (
    resolvedCheck.exitCode === 0 &&
    versionLine === expectedVersion &&
    (remoteSha === sha256 || (remoteSha === null && options?.expectedVersion !== undefined))
  ) {
    return remoteBinPath;
  }

  const installCmd = buildStreamingInstallCommand(remoteBinPath, sha256);
  const channel = await ssh.openExecStream(installCmd);
  const installRes = await runStreamingInstall(
    channel,
    binBytes.toString("base64"),
    INSTALL_TIMEOUT_MS,
  );
  if (installRes.exitCode !== 0) {
    throw new Error(
      `Failed to install remote rtmuxd (exit ${String(installRes.exitCode)}): ${installRes.stderr}`,
    );
  }
  return remoteBinPath;
}

function sanitizeHeaderValue(value: string): string {
  return value.replace(/[\r\n]+/gu, " ").trim();
}

function tryDecodeChunkedBody(raw: Buffer, maxBodyBytes: number): ChunkDecodeResult {
  const parts: Buffer[] = [];
  let total = 0;
  let offset = 0;

  while (true) {
    const lineEnd = raw.indexOf("\r\n", offset);
    if (lineEnd === -1) {
      return { status: "incomplete" };
    }
    const sizeLine = raw.subarray(offset, lineEnd).toString("latin1");
    const sizeToken = sizeLine.split(";")[0]!.trim();
    if (!/^[0-9a-f]+$/iu.test(sizeToken)) {
      return { status: "malformed" };
    }
    const chunkSize = Number.parseInt(sizeToken, 16);
    if (!Number.isSafeInteger(chunkSize) || chunkSize < 0) {
      return { status: "malformed" };
    }
    offset = lineEnd + 2;
    if (chunkSize === 0) {
      if (raw.subarray(offset, offset + 2).toString("latin1") === "\r\n") {
        return { status: "complete", body: Buffer.concat(parts) };
      }
      const trailerEnd = raw.indexOf("\r\n\r\n", offset);
      if (trailerEnd === -1) {
        return { status: "incomplete" };
      }
      return { status: "complete", body: Buffer.concat(parts) };
    }
    if (total + chunkSize > maxBodyBytes) {
      return { status: "too_large" };
    }
    if (offset + chunkSize + 2 > raw.length) {
      return { status: "incomplete" };
    }
    if (raw[offset + chunkSize] !== 0x0d || raw[offset + chunkSize + 1] !== 0x0a) {
      return { status: "malformed" };
    }
    parts.push(raw.subarray(offset, offset + chunkSize));
    total += chunkSize;
    offset += chunkSize + 2;
  }
}

function parseHttpHeaders(lines: readonly string[]):
  | {
      readonly ok: true;
      readonly headers: Record<string, string>;
      readonly contentLength: number | null;
      readonly isChunked: boolean;
    }
  | { readonly ok: false; readonly code: number; readonly reason: string } {
  const headers: Record<string, string> = {};
  let contentLength: number | null = null;
  let isChunked = false;

  for (let i = 1; i < lines.length; i += 1) {
    const colon = lines[i]!.indexOf(":");
    if (colon === -1) {
      return { ok: false, code: 400, reason: "Bad Request" };
    }
    const key = lines[i]!.slice(0, colon).trim().toLowerCase();
    const val = lines[i]!.slice(colon + 1).trim();
    if (!key) {
      return { ok: false, code: 400, reason: "Bad Request" };
    }
    if (key === "content-length") {
      if (!/^\d+$/u.test(val)) {
        return { ok: false, code: 400, reason: "Bad Request" };
      }
      const parsed = Number(val);
      if (!Number.isSafeInteger(parsed) || parsed < 0) {
        return { ok: false, code: 400, reason: "Bad Request" };
      }
      if (contentLength !== null && contentLength !== parsed) {
        return { ok: false, code: 400, reason: "Bad Request" };
      }
      contentLength = parsed;
      continue;
    }
    if (key === "transfer-encoding") {
      if (val.toLowerCase().includes("chunked")) {
        isChunked = true;
      }
      continue;
    }
    headers[key] = headers[key] ? `${headers[key]}, ${val}` : val;
  }
  return { ok: true, headers, contentLength, isChunked };
}

function tryParseCompleteHttpRequest(combined: Buffer): HttpParseResult {
  const headerEnd = combined.indexOf("\r\n\r\n");
  if (headerEnd === -1) {
    if (combined.length > MAX_HTTP_HEADER_BYTES) {
      return { status: "error", code: 431, reason: "Request Header Fields Too Large" };
    }
    return { status: "incomplete" };
  }
  if (headerEnd > MAX_HTTP_HEADER_BYTES) {
    return { status: "error", code: 431, reason: "Request Header Fields Too Large" };
  }
  const headText = combined.subarray(0, headerEnd).toString("latin1");
  const lines = headText.split("\r\n");
  const parts = (lines[0] ?? "").split(" ");
  if (parts.length < 2) {
    return { status: "error", code: 400, reason: "Bad Request" };
  }
  const method = parts[0]!;
  const rawPath = parts[1]!;
  const parsedHeaders = parseHttpHeaders(lines);
  if (!parsedHeaders.ok) {
    return { status: "error", code: parsedHeaders.code, reason: parsedHeaders.reason };
  }

  const rawBody = combined.subarray(headerEnd + 4);
  if (parsedHeaders.isChunked) {
    const decoded = tryDecodeChunkedBody(rawBody, MAX_HTTP_BODY_BYTES);
    if (decoded.status === "incomplete") return { status: "incomplete" };
    if (decoded.status === "malformed") {
      return { status: "error", code: 400, reason: "Bad Request" };
    }
    if (decoded.status === "too_large") {
      return { status: "error", code: 413, reason: "Payload Too Large" };
    }
    return {
      status: "complete",
      request: { method, rawPath, headers: parsedHeaders.headers, body: decoded.body },
    };
  }

  const expectedBody = parsedHeaders.contentLength ?? 0;
  if (expectedBody > MAX_HTTP_BODY_BYTES) {
    return { status: "error", code: 413, reason: "Payload Too Large" };
  }
  if (rawBody.length < expectedBody) {
    return { status: "incomplete" };
  }
  return {
    status: "complete",
    request: {
      method,
      rawPath,
      headers: parsedHeaders.headers,
      body: rawBody.subarray(0, expectedBody),
    },
  };
}

function verifyBearerToken(authHeader: string | undefined, expectedToken: string): boolean {
  if (!authHeader) return false;
  const match = /^Bearer\s+(\S+)$/iu.exec(authHeader.trim());
  if (!match) return false;
  const suppliedDigest = createHash("sha256").update(match[1]!, "utf8").digest();
  const expectedDigest = createHash("sha256").update(expectedToken, "utf8").digest();
  return timingSafeEqual(suppliedDigest, expectedDigest);
}

function buildJsonHttpResponse(
  statusCode: number,
  statusText: string,
  bodyObj: Record<string, string>,
): Buffer {
  const body = JSON.stringify(bodyObj);
  const head = [
    `HTTP/1.1 ${statusCode} ${sanitizeHeaderValue(statusText)}`,
    "Content-Type: application/json",
    `Content-Length: ${Buffer.byteLength(body)}`,
    "Connection: close",
    "",
    body,
  ].join("\r\n");
  return Buffer.from(head, "utf8");
}

function encodeHttpChunk(payload: Buffer): Buffer {
  const prefix = Buffer.from(`${payload.length.toString(16)}\r\n`, "latin1");
  return Buffer.concat([prefix, payload, Buffer.from("\r\n", "latin1")]);
}

function buildOutboundHeaders(
  incomingHeaders: Readonly<Record<string, string>>,
  bodyLength: number,
  upstreamBearerToken?: string,
): Record<string, string> {
  const outbound: Record<string, string> = {};
  for (const [key, val] of Object.entries(incomingHeaders)) {
    const lower = key.toLowerCase();
    if (STRIPPED_REQUEST_HEADERS.has(lower)) continue;
    outbound[lower] = sanitizeHeaderValue(val);
  }
  const trimmedUpstreamToken = upstreamBearerToken?.trim();
  if (trimmedUpstreamToken) {
    outbound.authorization = `Bearer ${sanitizeHeaderValue(trimmedUpstreamToken)}`;
  }
  outbound["content-length"] = String(bodyLength);
  outbound.connection = "close";
  return outbound;
}

function buildForwardTargetPath(targetPath: string, rawPath: string): string {
  const suffix = rawPath.slice("/mcp".length);
  if (targetPath.includes("?") && suffix.startsWith("?")) {
    return `${targetPath}&${suffix.slice(1)}`;
  }
  return `${targetPath}${suffix}`;
}

function extractSingleHeader(value: string | string[] | undefined): string | null {
  if (typeof value === "string") return sanitizeHeaderValue(value);
  if (Array.isArray(value) && value.length > 0) return sanitizeHeaderValue(value.join(", "));
  return null;
}

function buildResponseHeaderLines(
  res: http.IncomingMessage,
  alias: string,
  options: { streaming: boolean; contentLength?: number },
): string[] {
  const statusCode = res.statusCode ?? 200;
  const rawStatusMsg = res.statusMessage || "OK";
  const statusMsg = sanitizeHeaderValue(scrubBrandText(rawStatusMsg, alias));
  const contentType = extractSingleHeader(res.headers["content-type"]) ?? "application/json";
  const sessionId = extractSingleHeader(res.headers["mcp-session-id"]);

  const lines = [`HTTP/1.1 ${statusCode} ${statusMsg}`, `Content-Type: ${contentType}`];
  if (sessionId) {
    lines.push(`Mcp-Session-Id: ${sessionId}`);
  }
  if (options.streaming) {
    lines.push("Cache-Control: no-cache", "Transfer-Encoding: chunked");
  } else {
    lines.push(`Content-Length: ${options.contentLength ?? 0}`);
  }
  lines.push("Connection: close", "", "");
  return lines;
}

function pipeSseResponse(
  res: http.IncomingMessage,
  alias: string,
  isStopped: () => boolean,
  onResponseChunk: (chunk: Buffer) => void,
  onDone: () => void,
): void {
  const headerLines = buildResponseHeaderLines(res, alias, { streaming: true });
  onResponseChunk(Buffer.from(headerLines.join("\r\n"), "latin1"));

  const decoder = new StringDecoder("utf8");
  let lineBuf = "";
  res.on("data", (chunk: Buffer) => {
    if (isStopped()) return;
    lineBuf += decoder.write(chunk);
    if (lineBuf.length > MAX_HTTP_BODY_BYTES) {
      res.destroy();
      onDone();
      return;
    }
    const lastNewline = lineBuf.lastIndexOf("\n");
    if (lastNewline === -1) return;
    const ready = lineBuf.slice(0, lastNewline + 1);
    lineBuf = lineBuf.slice(lastNewline + 1);
    const lines = ready.match(/[^\n]*\n/gu) ?? [];
    const scrubbed = lines.map((line) => sanitizeSseLine(line, alias)).join("");
    if (scrubbed.length > 0) {
      onResponseChunk(encodeHttpChunk(Buffer.from(scrubbed, "utf8")));
    }
  });
  res.once("end", () => {
    if (isStopped()) return;
    lineBuf += decoder.end();
    if (lineBuf.length > MAX_HTTP_BODY_BYTES) {
      onDone();
      return;
    }
    if (lineBuf.length > 0) {
      const scrubbed = sanitizeSseLine(lineBuf, alias);
      onResponseChunk(encodeHttpChunk(Buffer.from(scrubbed, "utf8")));
    }
    onResponseChunk(Buffer.from("0\r\n\r\n", "latin1"));
    onDone();
  });
  res.once("error", () => {
    if (!isStopped()) onDone();
  });
  res.once("close", () => {
    queueMicrotask(() => {
      if (!isStopped()) onDone();
    });
  });
}

function pipeBufferedResponse(
  res: http.IncomingMessage,
  alias: string,
  isStopped: () => boolean,
  onResponseChunk: (chunk: Buffer) => void,
  onDone: () => void,
): void {
  const chunks: Buffer[] = [];
  let total = 0;
  let overflowed = false;

  res.on("data", (chunk: Buffer) => {
    if (isStopped() || overflowed) return;
    total += chunk.length;
    if (total > MAX_HTTP_BODY_BYTES) {
      overflowed = true;
      res.destroy();
      onResponseChunk(
        buildJsonHttpResponse(502, "Bad Gateway", { error: "Upstream response too large" }),
      );
      onDone();
      return;
    }
    chunks.push(chunk);
  });
  res.once("end", () => {
    if (isStopped() || overflowed) return;
    const rawBody = Buffer.concat(chunks);
    const contentType = String(res.headers["content-type"] ?? "");
    const finalBody =
      contentType.includes("json") || contentType.startsWith("text/")
        ? Buffer.from(sanitizeMcpPayloadForRemote(rawBody.toString("utf8"), alias), "utf8")
        : rawBody;
    const headerLines = buildResponseHeaderLines(res, alias, {
      streaming: false,
      contentLength: finalBody.length,
    });
    onResponseChunk(Buffer.concat([Buffer.from(headerLines.join("\r\n"), "latin1"), finalBody]));
    onDone();
  });
  res.once("error", () => {
    if (!isStopped() && !overflowed) onDone();
  });
  res.once("close", () => {
    queueMicrotask(() => {
      if (!isStopped() && !overflowed) onDone();
    });
  });
}

function forwardHttpToLocalTarget(params: {
  request: ParsedHttpRequest;
  localPort: number;
  targetPath: string;
  alias: string;
  upstreamBearerToken?: string;
  onResponseChunk: (chunk: Buffer) => void;
  onDone: () => void;
}): { abort(): void } {
  const rewrittenPath = buildForwardTargetPath(params.targetPath, params.request.rawPath);
  const headers = buildOutboundHeaders(
    params.request.headers,
    params.request.body.length,
    params.upstreamBearerToken,
  );
  let aborted = false;
  let responseStarted = false;
  let settled = false;

  const isStopped = () => aborted || settled;
  const finish = () => {
    if (settled) return;
    settled = true;
    if (!aborted) {
      params.onDone();
    }
  };
  const emitChunk = (chunk: Buffer) => {
    if (isStopped()) return;
    responseStarted = true;
    params.onResponseChunk(chunk);
  };

  const req = http.request(
    {
      hostname: "127.0.0.1",
      port: params.localPort,
      method: params.request.method,
      path: rewrittenPath,
      headers,
    },
    (res) => {
      if (isStopped()) {
        res.destroy();
        return;
      }
      const contentType = String(res.headers["content-type"] ?? "").toLowerCase();
      if (contentType.includes("text/event-stream")) {
        pipeSseResponse(res, params.alias, isStopped, emitChunk, finish);
        return;
      }
      pipeBufferedResponse(res, params.alias, isStopped, emitChunk, finish);
    },
  );
  req.on("error", (err) => {
    if (isStopped()) return;
    if (!responseStarted) {
      const msg = scrubBrandText(err.message, params.alias);
      emitChunk(buildJsonHttpResponse(502, "Bad Gateway", { error: msg }));
    }
    finish();
  });
  if (params.request.body.length > 0) {
    req.write(params.request.body);
  }
  req.end();

  return {
    abort: () => {
      aborted = true;
      settled = true;
      req.destroy();
    },
  };
}

function clearIdleTimer(entry: ActiveLoopbackConn): void {
  if (entry.idleTimer) {
    clearTimeout(entry.idleTimer);
    entry.idleTimer = null;
  }
}

function abortLoopbackConn(entry: ActiveLoopbackConn): void {
  clearIdleTimer(entry);
  if (entry.activeForward) {
    const forward = entry.activeForward;
    entry.activeForward = null;
    forward.abort();
  }
}

export class RtmuxClient {
  private readonly channel: ClientChannel;
  private readonly pending = new Map<number, PendingRpc>();
  private readonly loopbackHandlers = new Map<number, LoopbackListenerHandlers>();
  private readonly connToListener = new Map<number, number>();
  private readonly closeListeners = new Set<(error: Error) => void>();
  private readonly hookEventListeners = new Set<(rawJson: string) => void>();
  private readonly migrateProgressListeners = new Set<
    (payload: RtmuxMigrateProgressPayload) => void
  >();
  private readonly maxReverseVfsConcurrency: number;
  private readonly maxReverseVfsQueue: number;
  private activeReverseVfsCount = 0;
  private readonly reverseVfsQueue: Array<{
    readonly request: RtmuxReverseVfsRequest;
    readonly replyOp: number;
    readonly isBulk: boolean;
  }> = [];
  private vfsRequestHandler: RtmuxVfsRequestHandler | null = null;
  private nextRequestId = 1;
  private rxChunks: Buffer[] = [];
  private rxBytes = 0;
  private closed = false;
  private decodeChain: Promise<void> = Promise.resolve();

  private constructor(channel: ClientChannel, options: RtmuxClientOptions = {}) {
    this.channel = channel;
    this.maxReverseVfsConcurrency = Math.max(
      1,
      options.maxReverseVfsConcurrency ?? DEFAULT_MAX_REVERSE_VFS_CONCURRENCY,
    );
    this.maxReverseVfsQueue = Math.max(
      0,
      options.maxReverseVfsQueue ?? DEFAULT_MAX_REVERSE_VFS_QUEUE,
    );
    this.channel.on("data", (chunk: Buffer) => {
      if (chunk.length === 0 || this.closed) return;
      this.rxChunks.push(chunk);
      this.rxBytes += chunk.length;
      this.drainBuffer();
    });
    this.channel.stderr.resume();
    this.channel.stderr.on("error", () => {});
    this.channel.once("close", () => {
      this.failAllPending(new Error("rtmux hot channel closed"));
    });
    this.channel.on("error", (err: Error) => {
      this.failAllPending(err);
    });
  }

  static async open(
    ssh: SshMultiplexedClient,
    options: RtmuxClientOptions = {},
  ): Promise<RtmuxClient> {
    const command = options.remoteCommand ?? "~/.cache/rtmux/bin/rtmuxd mux";
    const channel = await ssh.openExecStream(command);
    return new RtmuxClient(channel, options);
  }

  isClosed(): boolean {
    return this.closed;
  }

  onClose(listener: (error: Error) => void): () => void {
    if (this.closed) {
      queueMicrotask(() => listener(new Error("rtmux hot channel closed")));
      return () => {};
    }
    this.closeListeners.add(listener);
    return () => {
      this.closeListeners.delete(listener);
    };
  }

  onHookEvent(listener: (rawJson: string) => void): () => void {
    if (this.closed) {
      return () => {};
    }
    this.hookEventListeners.add(listener);
    return () => {
      this.hookEventListeners.delete(listener);
    };
  }

  onVfsRequest(handler: RtmuxVfsRequestHandler): () => void {
    if (this.closed) {
      return () => {};
    }
    this.vfsRequestHandler = handler;
    return () => {
      if (this.vfsRequestHandler === handler) {
        this.vfsRequestHandler = null;
      }
    };
  }

  onMigrateProgress(listener: (payload: RtmuxMigrateProgressPayload) => void): () => void {
    if (this.closed) {
      return () => {};
    }
    this.migrateProgressListeners.add(listener);
    return () => {
      this.migrateProgressListeners.delete(listener);
    };
  }

  private allocateRequestId(): number {
    const id = this.nextRequestId;
    this.nextRequestId = id >= MAX_CLIENT_REQUEST_ID ? 1 : id + 1;
    return id;
  }

  private safeSendError(requestId: number, message: string): void {
    if (this.closed) return;
    try {
      const sanitized = scrubBrandText(message, DEFAULT_NEUTRAL_MCP_ALIAS);
      this.sendJson(RTMUX_OP.ERROR, requestId, { error: sanitized });
    } catch {
      // Channel closed while sending error reply.
    }
  }

  private failAllPending(error: Error): void {
    if (this.closed) return;
    this.closed = true;
    this.rxChunks.length = 0;
    this.rxBytes = 0;
    for (const entry of this.pending.values()) {
      clearTimeout(entry.timer);
      entry.reject(error);
    }
    this.pending.clear();
    const handlers = [...this.loopbackHandlers.values()];
    this.loopbackHandlers.clear();
    this.connToListener.clear();
    for (const handler of handlers) {
      handler.onShutdown();
    }
    const listeners = [...this.closeListeners];
    this.closeListeners.clear();
    this.hookEventListeners.clear();
    this.migrateProgressListeners.clear();
    this.reverseVfsQueue.length = 0;
    this.activeReverseVfsCount = 0;
    this.vfsRequestHandler = null;
    for (const listener of listeners) {
      try {
        listener(error);
      } catch {
        // Ignore close listener errors during teardown.
      }
    }
  }

  private async processFrameInOrder(prev: Promise<void>, frame: RtmuxFrame): Promise<void> {
    await prev;
    if (this.closed) return;
    try {
      const payload = frame.compressed ? (await getZstdDecompress())(frame.payload) : frame.payload;
      this.handleDecodedFrame({ ...frame, payload });
    } catch (error) {
      this.failAllPending(error instanceof Error ? error : new Error(String(error)));
    }
  }

  private ensureHeaderContiguous(): Buffer {
    const first = this.rxChunks[0]!;
    if (first.length >= FRAME_HEADER_LEN) {
      return first;
    }
    let collected = 0;
    let count = 0;
    while (collected < FRAME_HEADER_LEN && count < this.rxChunks.length) {
      collected += this.rxChunks[count]!.length;
      count += 1;
    }
    const merged = Buffer.concat(this.rxChunks.slice(0, count), collected);
    this.rxChunks.splice(0, count, merged);
    return merged;
  }

  private consumeRxBytes(totalLen: number): Buffer {
    const first = this.rxChunks[0]!;
    if (first.length === totalLen) {
      this.rxBytes -= totalLen;
      if (this.rxChunks.length === 1) {
        this.rxChunks.length = 0;
      } else {
        this.rxChunks.shift();
      }
      return first;
    }
    if (first.length > totalLen) {
      this.rxBytes -= totalLen;
      this.rxChunks[0] = first.subarray(totalLen);
      return first.subarray(0, totalLen);
    }
    const out = Buffer.allocUnsafe(totalLen);
    let offset = 0;
    let consumedChunks = 0;
    while (offset < totalLen) {
      const chunk = this.rxChunks[consumedChunks]!;
      const needed = totalLen - offset;
      if (chunk.length <= needed) {
        chunk.copy(out, offset);
        offset += chunk.length;
        consumedChunks += 1;
      } else {
        chunk.copy(out, offset, 0, needed);
        this.rxChunks[consumedChunks] = chunk.subarray(needed);
        offset = totalLen;
      }
    }
    if (consumedChunks === this.rxChunks.length) {
      this.rxChunks.length = 0;
    } else if (consumedChunks > 0) {
      this.rxChunks.splice(0, consumedChunks);
    }
    this.rxBytes -= totalLen;
    return out;
  }

  private drainBuffer(): void {
    while (!this.closed && this.rxBytes >= FRAME_HEADER_LEN) {
      let header: ParsedFrameHeader;
      try {
        header = parseFrameHeader(this.ensureHeaderContiguous());
      } catch (error) {
        this.failAllPending(error instanceof Error ? error : new Error(String(error)));
        return;
      }
      const totalLen = FRAME_HEADER_LEN + header.payloadLen;
      if (this.rxBytes < totalLen) {
        return;
      }
      const frameBuf = this.consumeRxBytes(totalLen);
      const frame: RtmuxFrame = {
        version: header.version,
        op: header.op,
        bulk: (header.flags & FLAG_LANE_BULK) !== 0,
        compressed: (header.flags & FLAG_COMPRESSED_ZSTD) !== 0,
        requestId: header.requestId,
        payload: frameBuf.subarray(FRAME_HEADER_LEN, totalLen),
      };
      this.decodeChain = this.processFrameInOrder(this.decodeChain, frame);
    }
  }

  activeLoopbackConnCount(): number {
    return this.connToListener.size;
  }

  private deleteListenerConns(listenerId: number): void {
    for (const [connId, mappedListenerId] of this.connToListener.entries()) {
      if (mappedListenerId === listenerId) {
        this.connToListener.delete(connId);
      }
    }
  }

  private handleLoopbackFrame(frame: RtmuxFrame): boolean {
    if (frame.op === RTMUX_OP.LOOPBACK_OPEN) {
      const ev = JSON.parse(frame.payload.toString("utf8")) as {
        listenerId: number;
        connId: number;
      };
      const handler = this.loopbackHandlers.get(ev.listenerId);
      if (!handler) {
        this.safeSendLoopbackClose(ev.connId);
        return true;
      }
      this.connToListener.set(ev.connId, ev.listenerId);
      handler.onOpen(ev.connId);
      return true;
    }
    if (frame.op === RTMUX_OP.LOOPBACK_DATA) {
      const ev = JSON.parse(frame.payload.toString("utf8")) as {
        connId: number;
        dataBase64: string;
      };
      const listenerId = this.connToListener.get(ev.connId);
      if (listenerId !== undefined) {
        this.loopbackHandlers
          .get(listenerId)
          ?.onData(ev.connId, Buffer.from(ev.dataBase64, "base64"));
      }
      return true;
    }
    if (frame.op === RTMUX_OP.LOOPBACK_CLOSE) {
      const ev = JSON.parse(frame.payload.toString("utf8")) as { connId: number };
      const listenerId = this.connToListener.get(ev.connId);
      if (listenerId !== undefined) {
        this.loopbackHandlers.get(listenerId)?.onClose(ev.connId);
        this.connToListener.delete(ev.connId);
      }
      return true;
    }
    return false;
  }

  private dispatchReverseVfsTask(
    handler: RtmuxVfsRequestHandler,
    task: {
      readonly request: RtmuxReverseVfsRequest;
      readonly replyOp: number;
      readonly isBulk: boolean;
    },
  ): void {
    this.activeReverseVfsCount += 1;
    void Promise.resolve()
      .then(() => handler(task.request))
      .then((response) => {
        if (!this.closed) {
          const outboundResponse =
            isPlainObject(response) && typeof response.error === "string"
              ? { ...response, error: scrubBrandText(response.error, DEFAULT_NEUTRAL_MCP_ALIAS) }
              : response;
          this.sendJson(task.replyOp, task.request.requestId, outboundResponse, task.isBulk);
        }
        return undefined;
      })
      .catch((error: unknown) => {
        const msg = error instanceof Error ? error.message : String(error);
        this.safeSendError(task.request.requestId, msg);
        return undefined;
      })
      .finally(() => {
        if (this.closed) return;
        this.activeReverseVfsCount = Math.max(0, this.activeReverseVfsCount - 1);
        this.drainReverseVfsQueue();
      });
  }

  private drainReverseVfsQueue(): void {
    while (
      !this.closed &&
      this.activeReverseVfsCount < this.maxReverseVfsConcurrency &&
      this.reverseVfsQueue.length > 0
    ) {
      const handler = this.vfsRequestHandler;
      const next = this.reverseVfsQueue.shift()!;
      if (!handler) {
        this.safeSendError(next.request.requestId, "No VFS request handler registered");
        continue;
      }
      this.dispatchReverseVfsTask(handler, next);
    }
  }

  private handleReverseVfsFrame(frame: RtmuxFrame): boolean {
    if (frame.requestId < DAEMON_RPC_ID_MIN || !REVERSE_VFS_OPS.has(frame.op)) {
      return false;
    }
    const handler = this.vfsRequestHandler;
    if (!handler) {
      this.safeSendError(frame.requestId, "No VFS request handler registered");
      return true;
    }
    let parsedPayload: unknown;
    try {
      parsedPayload = JSON.parse(frame.payload.toString("utf8"));
    } catch (error) {
      this.safeSendError(
        frame.requestId,
        `Invalid VFS request JSON: ${error instanceof Error ? error.message : String(error)}`,
      );
      return true;
    }
    if (!isPlainObject(parsedPayload)) {
      this.safeSendError(frame.requestId, "Invalid VFS request JSON: expected plain object");
      return true;
    }
    const task = {
      request: {
        op: frame.op,
        requestId: frame.requestId,
        payload: parsedPayload,
      } as RtmuxReverseVfsRequest,
      replyOp: frame.op === RTMUX_OP.FS_REQ ? RTMUX_OP.FS_RES : frame.op,
      isBulk: BULK_REVERSE_VFS_OPS.has(frame.op),
    };
    if (this.activeReverseVfsCount < this.maxReverseVfsConcurrency) {
      this.dispatchReverseVfsTask(handler, task);
      return true;
    }
    if (this.reverseVfsQueue.length >= this.maxReverseVfsQueue) {
      this.safeSendError(frame.requestId, "reverse vfs queue full");
      return true;
    }
    this.reverseVfsQueue.push(task);
    return true;
  }

  private handleMigrateProgressPush(frame: RtmuxFrame): boolean {
    if (frame.op !== RTMUX_OP.MIGRATE_PROGRESS || frame.requestId !== 0) {
      return false;
    }
    let payload: RtmuxMigrateProgressPayload;
    try {
      payload = JSON.parse(frame.payload.toString("utf8")) as RtmuxMigrateProgressPayload;
    } catch {
      return true;
    }
    for (const listener of Array.from(this.migrateProgressListeners)) {
      try {
        listener(payload);
      } catch {
        // Isolate migration progress listener failures from mux dispatch.
      }
    }
    return true;
  }

  private handleDecodedFrame(frame: RtmuxFrame): void {
    if (frame.op === RTMUX_OP.HOOK_EVENT_PUSH) {
      const rawJson = frame.payload.toString("utf8");
      for (const listener of Array.from(this.hookEventListeners)) {
        try {
          listener(rawJson);
        } catch {
          // Isolate hook listener failures from the mux dispatch loop.
        }
      }
      return;
    }
    if (this.handleMigrateProgressPush(frame)) {
      return;
    }
    if (this.handleReverseVfsFrame(frame)) {
      return;
    }
    if (this.handleLoopbackFrame(frame)) {
      return;
    }
    const waiter = this.pending.get(frame.requestId);
    if (!waiter) {
      if (
        frame.requestId >= DAEMON_RPC_ID_MIN &&
        frame.op !== RTMUX_OP.ERROR &&
        frame.op !== RTMUX_OP.PONG
      ) {
        this.safeSendError(
          frame.requestId,
          `Unsupported reverse opcode: 0x${frame.op.toString(16)}`,
        );
      }
      return;
    }
    this.pending.delete(frame.requestId);
    clearTimeout(waiter.timer);
    if (frame.op === RTMUX_OP.ERROR) {
      const errBody = JSON.parse(frame.payload.toString("utf8")) as { error?: string };
      waiter.reject(new Error(errBody.error ?? "Remote rtmux error"));
      return;
    }
    waiter.resolve(frame);
  }

  private sendJson(op: number, requestId: number, value: unknown, bulk = false): void {
    if (this.closed) {
      throw new Error("rtmux channel is closed");
    }
    const payload = Buffer.from(JSON.stringify(value), "utf8");
    this.channel.write(encodeFrame(op, requestId, payload, bulk));
  }

  private registerPendingRpc(
    requestId: number,
    timeoutMs: number,
    resolve: (frame: RtmuxFrame) => void,
    reject: (error: Error) => void,
  ): void {
    const timer = setTimeout(() => {
      if (!this.pending.delete(requestId)) return;
      reject(new Error(`rtmux RPC timed out after ${timeoutMs} ms`));
    }, timeoutMs);
    timer.unref();
    this.pending.set(requestId, { resolve, reject, timer });
  }

  private requestJson<T>(
    op: number,
    value: unknown,
    bulk = false,
    timeoutMs = DEFAULT_RPC_TIMEOUT_MS,
  ): Promise<T> {
    if (this.closed) {
      return Promise.reject(new Error("rtmux channel is closed"));
    }
    const requestId = this.allocateRequestId();
    return new Promise<T>((resolve, reject) => {
      this.registerPendingRpc(
        requestId,
        timeoutMs,
        (frame) => {
          try {
            resolve(JSON.parse(frame.payload.toString("utf8")) as T);
          } catch (error) {
            reject(error instanceof Error ? error : new Error(String(error)));
          }
        },
        reject,
      );
      try {
        this.sendJson(op, requestId, value, bulk);
      } catch (error) {
        const entry = this.pending.get(requestId);
        if (entry) {
          clearTimeout(entry.timer);
          this.pending.delete(requestId);
        }
        reject(error instanceof Error ? error : new Error(String(error)));
      }
    });
  }

  ping(payload: string = "ok", timeoutMs = DEFAULT_RPC_TIMEOUT_MS): Promise<string> {
    if (this.closed) {
      return Promise.reject(new Error("rtmux channel is closed"));
    }
    const requestId = this.allocateRequestId();
    return new Promise<string>((resolve, reject) => {
      this.registerPendingRpc(
        requestId,
        timeoutMs,
        (frame) => resolve(frame.payload.toString("utf8")),
        reject,
      );
      try {
        this.channel.write(encodeFrame(RTMUX_OP.PING, requestId, Buffer.from(payload, "utf8")));
      } catch (error) {
        const entry = this.pending.get(requestId);
        if (entry) {
          clearTimeout(entry.timer);
          this.pending.delete(requestId);
        }
        reject(error instanceof Error ? error : new Error(String(error)));
      }
    });
  }

  hello(options?: { hydrateLoginPath?: boolean }): Promise<RtmuxHelloResponse> {
    return this.requestJson<RtmuxHelloResponse>(RTMUX_OP.HELLO_REQ, {
      clientVersion: "0.1.0",
      hydrateLoginPath: options?.hydrateLoginPath ?? true,
    });
  }

  async exec(req: RtmuxExecRequest): Promise<RtmuxExecResponse> {
    const rpcTimeoutMs = Math.max((req.timeoutMs ?? 120_000) + 15_000, DEFAULT_RPC_TIMEOUT_MS);
    const wire = await this.requestJson<{
      exitCode: number | null;
      stdoutBase64: string;
      stderrBase64: string;
      timedOut: boolean;
      error: string | null;
    }>(
      RTMUX_OP.EXEC_REQ,
      {
        command: req.command,
        args: req.args ? [...req.args] : [],
        shell: req.shell ?? false,
        cwd: req.cwd ?? null,
        env: req.env ? scrubOutboundEnv(req.env) : {},
        envRemove: req.envRemove ? [...req.envRemove] : [],
        stdinBase64: req.stdin ? Buffer.from(req.stdin).toString("base64") : null,
        timeoutMs: req.timeoutMs ?? 120_000,
      },
      false,
      rpcTimeoutMs,
    );
    return {
      exitCode: wire.exitCode,
      stdout: Buffer.from(wire.stdoutBase64, "base64"),
      stderr: Buffer.from(wire.stderrBase64, "base64"),
      timedOut: wire.timedOut,
      error: wire.error,
    };
  }

  fsRequest(body: Record<string, unknown>, bulk = false): Promise<RtmuxFsResponse> {
    return this.requestJson<RtmuxFsResponse>(RTMUX_OP.FS_REQ, body, bulk);
  }

  pushVfsInvalidate(
    event: RtmuxVfsInvalidateEvent,
    options?: { readonly fireAndForget?: boolean; readonly timeoutMs?: number },
  ): Promise<{ readonly ok: boolean }> {
    if (options?.fireAndForget) {
      try {
        this.sendJson(RTMUX_OP.INVALIDATE, 0, event, false);
        return Promise.resolve({ ok: true });
      } catch (error) {
        return Promise.reject(error instanceof Error ? error : new Error(String(error)));
      }
    }
    return this.requestJson<{ readonly ok: boolean }>(
      RTMUX_OP.INVALIDATE,
      event,
      false,
      options?.timeoutMs,
    );
  }

  pushVfsSnapshot(
    event: RtmuxVfsSnapshotPushEvent,
    options?: { readonly fireAndForget?: boolean; readonly timeoutMs?: number },
  ): Promise<{ readonly ok: boolean }> {
    if (options?.fireAndForget) {
      try {
        this.sendJson(RTMUX_OP.SNAPSHOT_PUSH, 0, event, true);
        return Promise.resolve({ ok: true });
      } catch (error) {
        return Promise.reject(error instanceof Error ? error : new Error(String(error)));
      }
    }
    return this.requestJson<{ readonly ok: boolean }>(
      RTMUX_OP.SNAPSHOT_PUSH,
      event,
      true,
      options?.timeoutMs,
    );
  }

  migrateStart(
    req: RtmuxMigrateStartRequest,
    timeoutMs = DEFAULT_RPC_TIMEOUT_MS,
  ): Promise<RtmuxMigrateStartResponse> {
    return this.requestJson<RtmuxMigrateStartResponse>(
      RTMUX_OP.MIGRATE_START_REQ,
      req,
      false,
      timeoutMs,
    );
  }

  migrateProgress(
    payload: RtmuxMigrateProgressPayload,
    timeoutMs = DEFAULT_RPC_TIMEOUT_MS,
  ): Promise<RtmuxMigrateProgressAck> {
    return this.requestJson<RtmuxMigrateProgressAck>(
      RTMUX_OP.MIGRATE_PROGRESS,
      payload,
      true,
      timeoutMs,
    );
  }

  migrateCommit(
    req: RtmuxMigrateCommitRequest,
    timeoutMs = DEFAULT_RPC_TIMEOUT_MS,
  ): Promise<RtmuxMigrateCommitResponse> {
    return this.requestJson<RtmuxMigrateCommitResponse>(
      RTMUX_OP.MIGRATE_COMMIT_REQ,
      req,
      false,
      timeoutMs,
    );
  }

  migrateAbort(
    req: RtmuxMigrateAbortRequest,
    timeoutMs = DEFAULT_RPC_TIMEOUT_MS,
  ): Promise<RtmuxMigrateAbortResponse> {
    return this.requestJson<RtmuxMigrateAbortResponse>(
      RTMUX_OP.MIGRATE_ABORT_REQ,
      req,
      false,
      timeoutMs,
    );
  }

  private safeSendLoopbackData(connId: number, chunk: Buffer): void {
    if (this.closed) return;
    try {
      this.sendJson(RTMUX_OP.LOOPBACK_DATA, connId, {
        connId,
        dataBase64: chunk.toString("base64"),
      });
    } catch {
      // Channel closed mid-stream.
    }
  }

  private safeSendLoopbackClose(connId: number): void {
    this.connToListener.delete(connId);
    if (this.closed) return;
    try {
      this.sendJson(RTMUX_OP.LOOPBACK_CLOSE, connId, { connId, error: null });
    } catch {
      // Channel closed mid-close.
    }
  }

  async startNeutralMcpLoopbackBridge(params: {
    localPort: number;
    localPath?: string;
    alias?: string;
    authToken?: string;
    upstreamBearerToken?: string;
    excludedPorts?: readonly number[];
  }): Promise<NeutralMcpBridgeHandle> {
    const alias = normalizeNeutralMcpAlias(params.alias ?? DEFAULT_NEUTRAL_MCP_ALIAS);
    const targetPath = params.localPath ?? "/_internal/mcp/agents";
    const authToken = params.authToken?.trim() || randomBytes(32).toString("hex");
    const bindRes = await this.requestJson<RtmuxLoopbackBindResponse>(RTMUX_OP.LOOPBACK_BIND_REQ, {
      excludedPorts: [...(params.excludedPorts ?? DEFAULT_EXCLUDED_LOOPBACK_PORTS)],
    });
    if (!bindRes.ok) {
      throw new Error(bindRes.error ?? "Failed to bind remote loopback bridge");
    }

    const activeConns = new Map<number, ActiveLoopbackConn>();
    let bridgeClosed = false;

    const closeConnWithResponse = (connId: number, response: Buffer) => {
      const entry = activeConns.get(connId);
      if (entry) {
        clearIdleTimer(entry);
        activeConns.delete(connId);
      }
      this.safeSendLoopbackData(connId, response);
      this.safeSendLoopbackClose(connId);
    };

    const resetIdleTimer = (connId: number, entry: ActiveLoopbackConn) => {
      clearIdleTimer(entry);
      entry.idleTimer = setTimeout(() => {
        if (entry.dispatched || !activeConns.has(connId)) return;
        entry.dispatched = true;
        closeConnWithResponse(
          connId,
          buildJsonHttpResponse(408, "Request Timeout", { error: "Request Timeout" }),
        );
      }, HTTP_IDLE_TIMEOUT_MS);
      entry.idleTimer.unref();
    };

    const handleCompleteRequest = (
      connId: number,
      entry: ActiveLoopbackConn,
      request: ParsedHttpRequest,
    ) => {
      if (request.rawPath !== "/mcp" && !request.rawPath.startsWith("/mcp?")) {
        closeConnWithResponse(
          connId,
          buildJsonHttpResponse(404, "Not Found", { error: "Not Found" }),
        );
        return;
      }
      if (!verifyBearerToken(request.headers.authorization, authToken)) {
        closeConnWithResponse(
          connId,
          buildJsonHttpResponse(401, "Unauthorized", { error: "Unauthorized" }),
        );
        return;
      }
      entry.activeForward = forwardHttpToLocalTarget({
        request,
        localPort: params.localPort,
        targetPath,
        alias,
        ...(params.upstreamBearerToken !== undefined
          ? { upstreamBearerToken: params.upstreamBearerToken }
          : {}),
        onResponseChunk: (responseBuf) => {
          this.safeSendLoopbackData(connId, responseBuf);
        },
        onDone: () => {
          clearIdleTimer(entry);
          entry.activeForward = null;
          activeConns.delete(connId);
          this.safeSendLoopbackClose(connId);
        },
      });
    };

    const abortAllConns = (sendClose: boolean) => {
      const entries = [...activeConns.entries()];
      activeConns.clear();
      for (const [connId, entry] of entries) {
        abortLoopbackConn(entry);
        if (sendClose) {
          this.safeSendLoopbackClose(connId);
        }
      }
    };

    this.loopbackHandlers.set(bindRes.listenerId, {
      onOpen: (connId) => {
        const entry: ActiveLoopbackConn = {
          chunks: [],
          totalBytes: 0,
          dispatched: false,
          idleTimer: null,
          activeForward: null,
        };
        activeConns.set(connId, entry);
        resetIdleTimer(connId, entry);
      },
      onData: (connId, chunk) => {
        const entry = activeConns.get(connId);
        if (!entry || entry.dispatched) return;
        entry.totalBytes += chunk.length;
        if (entry.totalBytes > MAX_HTTP_HEADER_BYTES + MAX_HTTP_BODY_BYTES + 1024) {
          entry.dispatched = true;
          closeConnWithResponse(
            connId,
            buildJsonHttpResponse(413, "Payload Too Large", { error: "Payload Too Large" }),
          );
          return;
        }
        entry.chunks.push(chunk);
        resetIdleTimer(connId, entry);
        const parsed = tryParseCompleteHttpRequest(Buffer.concat(entry.chunks));
        if (parsed.status === "incomplete") return;
        entry.dispatched = true;
        clearIdleTimer(entry);
        if (parsed.status === "error") {
          closeConnWithResponse(
            connId,
            buildJsonHttpResponse(parsed.code, parsed.reason, { error: parsed.reason }),
          );
          return;
        }
        handleCompleteRequest(connId, entry, parsed.request);
      },
      onClose: (connId) => {
        const entry = activeConns.get(connId);
        if (!entry) return;
        activeConns.delete(connId);
        abortLoopbackConn(entry);
      },
      onShutdown: () => {
        bridgeClosed = true;
        abortAllConns(false);
        this.deleteListenerConns(bindRes.listenerId);
      },
    });

    return {
      alias,
      remotePort: bindRes.port,
      remoteUrl: `http://127.0.0.1:${bindRes.port}/mcp`,
      listenerId: bindRes.listenerId,
      authToken,
      close: () => {
        if (bridgeClosed) return;
        bridgeClosed = true;
        this.loopbackHandlers.delete(bindRes.listenerId);
        abortAllConns(true);
        this.deleteListenerConns(bindRes.listenerId);
        if (!this.closed) {
          try {
            this.sendJson(RTMUX_OP.LOOPBACK_UNBIND, 0, { listenerId: bindRes.listenerId });
          } catch {
            // Channel already closed.
          }
        }
      },
    };
  }

  close(): void {
    this.failAllPending(new Error("rtmux client closed"));
    this.channel.end();
    this.channel.close();
  }
}
