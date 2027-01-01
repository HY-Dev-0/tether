import { createHmac } from "node:crypto";
import {
  nativeComputeTotpAt,
  nativeDecodeBase32,
  nativeEncodeBase32,
  nativeParseOtpMigrationUri,
  nativeParseTotpInput,
  type NativeTotpConfig,
} from "../native/index.js";

export type TotpAlgorithm = "SHA1" | "SHA256" | "SHA512";

export interface TotpConfig {
  readonly secret: Uint8Array;
  readonly algorithm: TotpAlgorithm;
  readonly digits: 6 | 8;
  readonly periodSeconds: number;
  readonly issuer?: string;
  readonly label?: string;
}

export interface CanonicalTotpRecord {
  readonly secretBase32: string;
  readonly algorithm: TotpAlgorithm;
  readonly digits: 6 | 8;
  readonly periodSeconds: number;
  readonly issuer?: string;
  readonly label?: string;
}

export interface TotpSnapshot {
  readonly code: string;
  readonly counter: number;
  readonly periodSeconds: number;
  readonly expiresAtMs: number;
  readonly remainingMs: number;
}

export interface TotpPreConnectLease {
  readonly snapshot: TotpSnapshot;
  consume(signal?: AbortSignal): Promise<TotpSnapshot>;
  release(): void;
}

export interface TotpDispenserOptions {
  readonly now?: () => number;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly minRemainingMs?: number;
}

export class TotpError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TotpError";
  }
}

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const DEFAULT_PERIOD_SECONDS = 30;
const DEFAULT_MIN_REMAINING_MS = 1500;

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

export function decodeBase32PureTs(input: string): Uint8Array {
  const normalized = input.replace(/[\s=-]+/gu, "").toUpperCase();
  if (!normalized) {
    throw new TotpError("TOTP secret must not be empty");
  }

  let bits = 0;
  let value = 0;
  const output: number[] = [];

  for (let i = 0; i < normalized.length; i += 1) {
    const ch = normalized[i]!;
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new TotpError(`Invalid Base32 character in TOTP secret: '${ch}'`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      output.push((value >>> bits) & 0xff);
    }
  }

  if (output.length === 0) {
    throw new TotpError("Decoded TOTP secret must not be empty");
  }
  return Uint8Array.from(output);
}

export function decodeBase32(input: string): Uint8Array {
  const nativeRes = nativeDecodeBase32(input);
  if (nativeRes) {
    if (!nativeRes.ok) {
      throw new TotpError(nativeRes.error);
    }
    return Uint8Array.from(nativeRes.value);
  }
  return decodeBase32PureTs(input);
}

function fromNativeTotpConfig(cfg: NativeTotpConfig): TotpConfig {
  return {
    secret: Uint8Array.from(Buffer.from(cfg.secretBase64, "base64")),
    algorithm: cfg.algorithm,
    digits: cfg.digits,
    periodSeconds: cfg.periodSeconds,
    ...(cfg.issuer ? { issuer: cfg.issuer } : {}),
    ...(cfg.label ? { label: cfg.label } : {}),
  };
}

function parseAlgorithm(raw: string | null): TotpAlgorithm {
  if (!raw) {
    return "SHA1";
  }
  const normalized = raw.trim().toUpperCase().replaceAll("-", "");
  if (normalized === "SHA1" || normalized === "SHA256" || normalized === "SHA512") {
    return normalized;
  }
  throw new TotpError(`Unsupported TOTP algorithm: ${raw}`);
}

function parseDigits(raw: string | null): 6 | 8 {
  if (!raw) {
    return 6;
  }
  if (raw === "6") {
    return 6;
  }
  if (raw === "8") {
    return 8;
  }
  throw new TotpError(`Unsupported TOTP digit count: ${raw}`);
}

function parsePeriodSeconds(raw: string | null): number {
  if (!raw) {
    return DEFAULT_PERIOD_SECONDS;
  }
  if (!/^\d+$/u.test(raw)) {
    throw new TotpError(`Invalid TOTP period: ${raw}`);
  }
  const period = Number(raw);
  if (!Number.isInteger(period) || period < 1 || period > 300) {
    throw new TotpError(`TOTP period must be between 1 and 300 seconds: ${raw}`);
  }
  return period;
}

function parseOtpAuthUrl(rawUrl: string): TotpConfig {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new TotpError("Invalid otpauth URL syntax");
  }

  if (url.protocol !== "otpauth:") {
    throw new TotpError(`Unsupported OTP URI scheme: ${url.protocol}`);
  }
  const otpType = url.hostname.toLowerCase();
  if (otpType !== "totp") {
    throw new TotpError(`Unsupported OTP type '${otpType}'; only 'totp' is supported`);
  }

  const secretParam = url.searchParams.get("secret");
  if (!secretParam) {
    throw new TotpError("otpauth URL is missing required 'secret' parameter");
  }

  let rawLabel: string;
  try {
    rawLabel = decodeURIComponent(url.pathname.replace(/^\/+/u, "")).trim();
  } catch {
    throw new TotpError("Invalid percent-encoding in otpauth label");
  }
  const issuerParam = url.searchParams.get("issuer")?.trim();
  const labelColon = rawLabel.indexOf(":");
  const labelIssuer = labelColon > 0 ? rawLabel.slice(0, labelColon).trim() : undefined;
  const issuer = issuerParam || labelIssuer;
  const label = rawLabel || undefined;

  return {
    secret: decodeBase32PureTs(secretParam),
    algorithm: parseAlgorithm(url.searchParams.get("algorithm")),
    digits: parseDigits(url.searchParams.get("digits")),
    periodSeconds: parsePeriodSeconds(url.searchParams.get("period")),
    ...(issuer ? { issuer } : {}),
    ...(label ? { label } : {}),
  };
}

export interface ParseTotpInputOptions {
  readonly accountHint?: string;
}

export function encodeBase32PureTs(bytes: Uint8Array): string {
  if (bytes.length === 0) {
    throw new TotpError("Cannot Base32-encode an empty TOTP secret");
  }
  let bits = 0;
  let value = 0;
  let output = "";
  for (let i = 0; i < bytes.length; i += 1) {
    value = (value << 8) | bytes[i]!;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      output += BASE32_ALPHABET[(value >>> bits) & 0x1f]!;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 0x1f]!;
  }
  return output;
}

export function encodeBase32(bytes: Uint8Array): string {
  const nativeRes = nativeEncodeBase32(bytes);
  if (nativeRes) {
    if (!nativeRes.ok) {
      throw new TotpError(nativeRes.error);
    }
    return nativeRes.value;
  }
  return encodeBase32PureTs(bytes);
}

interface ProtoField {
  readonly fieldNo: number;
  readonly value?: number;
  readonly bytes?: Buffer;
}

function readVarint(buf: Buffer, offset: number): { value: number; next: number } {
  let result = 0n;
  let shift = 0n;
  let pos = offset;
  while (pos < buf.length) {
    const byte = buf[pos]!;
    pos += 1;
    result |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value: Number(result), next: pos };
    }
    shift += 7n;
    if (shift > 63n) {
      throw new TotpError("Invalid protobuf varint in otpauth-migration payload");
    }
  }
  throw new TotpError("Truncated protobuf varint in otpauth-migration payload");
}

function parseProtoFields(buf: Buffer): ProtoField[] {
  const fields: ProtoField[] = [];
  let pos = 0;
  while (pos < buf.length) {
    const tag = readVarint(buf, pos);
    pos = tag.next;
    const fieldNo = tag.value >>> 3;
    const wireType = tag.value & 0x07;
    if (wireType === 0) {
      const val = readVarint(buf, pos);
      pos = val.next;
      fields.push({ fieldNo, value: val.value });
      continue;
    }
    if (wireType === 2) {
      const len = readVarint(buf, pos);
      pos = len.next;
      if (pos + len.value > buf.length) {
        throw new TotpError("Truncated protobuf length-delimited field in otpauth-migration");
      }
      fields.push({ fieldNo, bytes: buf.subarray(pos, pos + len.value) });
      pos += len.value;
      continue;
    }
    if (wireType === 5) {
      if (pos + 4 > buf.length) {
        throw new TotpError("Truncated protobuf fixed32 field in otpauth-migration");
      }
      pos += 4;
      continue;
    }
    if (wireType === 1) {
      if (pos + 8 > buf.length) {
        throw new TotpError("Truncated protobuf fixed64 field in otpauth-migration");
      }
      pos += 8;
      continue;
    }
    throw new TotpError(`Unsupported protobuf wire type ${wireType} in otpauth-migration`);
  }
  return fields;
}

function decodeMigrationAlgorithm(value: number | undefined): TotpAlgorithm {
  if (value === undefined || value === 0 || value === 1) return "SHA1";
  if (value === 2) return "SHA256";
  if (value === 3) return "SHA512";
  if (value === 4) {
    throw new TotpError("MD5 OTP algorithm is not supported");
  }
  throw new TotpError(`Unsupported otpauth-migration algorithm enum: ${value}`);
}

function decodeMigrationDigits(value: number | undefined): 6 | 8 {
  if (value === undefined || value === 0 || value === 1) return 6;
  if (value === 2) return 8;
  throw new TotpError(`Unsupported otpauth-migration digit enum: ${value}`);
}

function assertMigrationTotpType(value: number | undefined): void {
  if (value === undefined || value === 0 || value === 2) return;
  if (value === 1) {
    throw new TotpError("Unsupported OTP type 'hotp'; only 'totp' is supported");
  }
  throw new TotpError(`Unsupported otpauth-migration OTP type enum: ${value}`);
}

function formatMigrationLabel(
  issuer: string | undefined,
  name: string | undefined,
): string | undefined {
  if (name && issuer && !name.includes(":")) {
    return `${issuer}:${name}`;
  }
  return name || issuer || undefined;
}

function decodeMigrationEntry(entryBytes: Buffer): TotpConfig {
  let secret: Uint8Array | undefined;
  let name: string | undefined;
  let issuer: string | undefined;
  let algorithmEnum: number | undefined;
  let digitsEnum: number | undefined;
  let typeEnum: number | undefined;

  for (const field of parseProtoFields(entryBytes)) {
    if (field.fieldNo === 1 && field.bytes) secret = Uint8Array.from(field.bytes);
    else if (field.fieldNo === 2 && field.bytes) name = field.bytes.toString("utf8").trim();
    else if (field.fieldNo === 3 && field.bytes) issuer = field.bytes.toString("utf8").trim();
    else if (field.fieldNo === 4) algorithmEnum = field.value;
    else if (field.fieldNo === 5) digitsEnum = field.value;
    else if (field.fieldNo === 6) typeEnum = field.value;
  }

  assertMigrationTotpType(typeEnum);
  const algorithm = decodeMigrationAlgorithm(algorithmEnum);
  const digits = decodeMigrationDigits(digitsEnum);
  if (!secret || secret.length === 0) {
    throw new TotpError("otpauth-migration entry is missing secret bytes");
  }
  const label = formatMigrationLabel(issuer, name);

  return {
    secret,
    algorithm,
    digits,
    periodSeconds: DEFAULT_PERIOD_SECONDS,
    ...(issuer ? { issuer } : {}),
    ...(label ? { label } : {}),
  };
}

function extractRawQueryParam(rawUrl: string, paramName: string): string | null {
  const queryStart = rawUrl.indexOf("?");
  if (queryStart === -1) {
    return null;
  }
  const hashStart = rawUrl.indexOf("#", queryStart + 1);
  const queryString =
    hashStart === -1 ? rawUrl.slice(queryStart + 1) : rawUrl.slice(queryStart + 1, hashStart);
  for (const part of queryString.split("&")) {
    if (!part) continue;
    const eq = part.indexOf("=");
    const rawKey = eq === -1 ? part : part.slice(0, eq);
    let key: string;
    try {
      key = decodeURIComponent(rawKey);
    } catch {
      continue;
    }
    if (key !== paramName) continue;
    const rawValue = eq === -1 ? "" : part.slice(eq + 1);
    try {
      return decodeURIComponent(rawValue);
    } catch {
      throw new TotpError(`Invalid percent-encoding in otpauth-migration '${paramName}' parameter`);
    }
  }
  return null;
}

function decodeStrictBase64(raw: string): Buffer {
  const normalized = raw.replaceAll("-", "+").replaceAll("_", "/");
  if (!normalized || !/^[A-Za-z0-9+/]+={0,2}$/u.test(normalized)) {
    throw new TotpError("otpauth-migration 'data' parameter is not valid Base64");
  }
  if (normalized.length % 4 === 1) {
    throw new TotpError("otpauth-migration 'data' parameter has invalid Base64 length");
  }
  if (normalized.includes("=") && normalized.length % 4 !== 0) {
    throw new TotpError("otpauth-migration 'data' parameter has invalid Base64 padding");
  }
  return Buffer.from(normalized, "base64");
}

export function parseOtpMigrationUriPureTs(rawUrl: string): TotpConfig[] {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new TotpError("Invalid otpauth-migration URL syntax");
  }
  if (url.protocol !== "otpauth-migration:") {
    throw new TotpError(`Unsupported OTP migration URI scheme: ${url.protocol}`);
  }
  const dataParam = extractRawQueryParam(rawUrl, "data");
  if (!dataParam) {
    throw new TotpError("otpauth-migration URL is missing required 'data' parameter");
  }
  const payloadBytes = decodeStrictBase64(dataParam);
  if (payloadBytes.length === 0) {
    throw new TotpError("otpauth-migration 'data' parameter decoded to empty payload");
  }

  const configs: TotpConfig[] = [];
  for (const field of parseProtoFields(payloadBytes)) {
    if (field.fieldNo === 1 && field.bytes) {
      configs.push(decodeMigrationEntry(field.bytes));
    }
  }
  if (configs.length === 0) {
    throw new TotpError("otpauth-migration payload contained no OTP entries");
  }
  return configs;
}

export function parseOtpMigrationUri(rawUrl: string): TotpConfig[] {
  const nativeRes = nativeParseOtpMigrationUri(rawUrl);
  if (nativeRes) {
    if (!nativeRes.ok) {
      throw new TotpError(nativeRes.error);
    }
    return nativeRes.value.map(fromNativeTotpConfig);
  }
  return parseOtpMigrationUriPureTs(rawUrl);
}

function selectMigrationConfig(configs: readonly TotpConfig[], accountHint?: string): TotpConfig {
  if (configs.length === 1) {
    return configs[0]!;
  }
  const hint = accountHint?.trim().toLowerCase();
  if (hint) {
    const exact = configs.filter(
      (c) => c.label?.toLowerCase() === hint || c.issuer?.toLowerCase() === hint,
    );
    if (exact.length === 1) return exact[0]!;
    const partial = configs.filter(
      (c) => c.label?.toLowerCase().includes(hint) || c.issuer?.toLowerCase().includes(hint),
    );
    if (partial.length === 1) return partial[0]!;
  }
  throw new TotpError(
    `otpauth-migration contains ${configs.length} entries; specify a unique accountHint to select one`,
  );
}

export function parseTotpInputPureTs(
  input: string,
  options: ParseTotpInputOptions = {},
): TotpConfig {
  const trimmed = input.trim();
  if (!trimmed) {
    throw new TotpError("TOTP input must not be empty");
  }
  if (/^otpauth-migration:\/\//iu.test(trimmed)) {
    return selectMigrationConfig(parseOtpMigrationUriPureTs(trimmed), options.accountHint);
  }
  if (/^otpauth:\/\//iu.test(trimmed)) {
    return parseOtpAuthUrl(trimmed);
  }
  return {
    secret: decodeBase32PureTs(trimmed),
    algorithm: "SHA1",
    digits: 6,
    periodSeconds: DEFAULT_PERIOD_SECONDS,
  };
}

export function parseTotpInput(input: string, options: ParseTotpInputOptions = {}): TotpConfig {
  const nativeRes = nativeParseTotpInput(input, options);
  if (nativeRes) {
    if (!nativeRes.ok) {
      throw new TotpError(nativeRes.error);
    }
    return fromNativeTotpConfig(nativeRes.value);
  }
  return parseTotpInputPureTs(input, options);
}

function nodeHashName(algorithm: TotpAlgorithm): "sha1" | "sha256" | "sha512" {
  if (algorithm === "SHA256") return "sha256";
  if (algorithm === "SHA512") return "sha512";
  return "sha1";
}

export function toCanonicalTotpRecord(config: TotpConfig): CanonicalTotpRecord {
  return {
    secretBase32: encodeBase32(config.secret),
    algorithm: config.algorithm,
    digits: config.digits,
    periodSeconds: config.periodSeconds,
    ...(config.issuer ? { issuer: config.issuer } : {}),
    ...(config.label ? { label: config.label } : {}),
  };
}

export function fromCanonicalTotpRecord(record: CanonicalTotpRecord): TotpConfig {
  return {
    secret: decodeBase32(record.secretBase32),
    algorithm: parseAlgorithm(record.algorithm),
    digits: parseDigits(String(record.digits)),
    periodSeconds: parsePeriodSeconds(String(record.periodSeconds)),
    ...(record.issuer?.trim() ? { issuer: record.issuer.trim() } : {}),
    ...(record.label?.trim() ? { label: record.label.trim() } : {}),
  };
}

export function formatOtpAuthUri(input: TotpConfig | CanonicalTotpRecord): string {
  const record = "secretBase32" in input ? input : toCanonicalTotpRecord(input);
  const rawLabel = record.label?.trim() || record.issuer?.trim() || "SSH";
  const encodedLabel = encodeURIComponent(rawLabel).replaceAll("%3A", ":");
  const params = new URLSearchParams();
  params.set("secret", record.secretBase32);
  if (record.issuer?.trim()) {
    params.set("issuer", record.issuer.trim());
  }
  params.set("algorithm", record.algorithm);
  params.set("digits", String(record.digits));
  params.set("period", String(record.periodSeconds));
  return `otpauth://totp/${encodedLabel}?${params.toString()}`;
}

export function computeTotpAtPureTs(config: TotpConfig, timestampMs: number): TotpSnapshot {
  if (!Number.isFinite(timestampMs) || timestampMs < 0) {
    throw new TotpError(`Invalid timestamp for TOTP calculation: ${timestampMs}`);
  }
  const periodMs = config.periodSeconds * 1000;
  const counter = Math.floor(timestampMs / periodMs);
  const expiresAtMs = (counter + 1) * periodMs;
  const remainingMs = expiresAtMs - timestampMs;

  const counterBuffer = Buffer.alloc(8);
  counterBuffer.writeBigUInt64BE(BigInt(counter), 0);

  const digest = createHmac(nodeHashName(config.algorithm), config.secret)
    .update(counterBuffer)
    .digest();

  const offset = digest[digest.length - 1]! & 0x0f;
  const binary =
    ((digest[offset]! & 0x7f) << 24) |
    ((digest[offset + 1]! & 0xff) << 16) |
    ((digest[offset + 2]! & 0xff) << 8) |
    (digest[offset + 3]! & 0xff);
  const modulus = 10 ** config.digits;
  const code = String(binary % modulus).padStart(config.digits, "0");

  return {
    code,
    counter,
    periodSeconds: config.periodSeconds,
    expiresAtMs,
    remainingMs,
  };
}

export function computeTotpAt(config: TotpConfig, timestampMs: number): TotpSnapshot {
  if (!Number.isFinite(timestampMs) || timestampMs < 0) {
    throw new TotpError(`Invalid timestamp for TOTP calculation: ${timestampMs}`);
  }
  const nativeRes = nativeComputeTotpAt(
    {
      secretBase64: Buffer.from(config.secret).toString("base64"),
      algorithm: config.algorithm,
      digits: config.digits,
      periodSeconds: config.periodSeconds,
    },
    timestampMs,
  );
  if (nativeRes) {
    if (!nativeRes.ok) {
      throw new TotpError(nativeRes.error);
    }
    return nativeRes.value;
  }
  return computeTotpAtPureTs(config, timestampMs);
}

function toAbortError(signal: AbortSignal): Error {
  return signal.reason instanceof Error ? signal.reason : new Error("TOTP wait aborted");
}

function defaultSleepWithSignal(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    return Promise.reject(toAbortError(signal));
  }
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(toAbortError(signal!));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function raceSleepWithSignal(
  sleepFn: (ms: number) => Promise<void>,
  ms: number,
  signal?: AbortSignal,
): Promise<void> {
  if (!signal) {
    return sleepFn(ms);
  }
  if (signal.aborted) {
    return Promise.reject(toAbortError(signal));
  }
  return new Promise((resolve, reject) => {
    let settled = false;
    const onAbort = () => {
      if (settled) return;
      settled = true;
      reject(toAbortError(signal));
    };
    signal.addEventListener("abort", onAbort, { once: true });
    sleepFn(ms).then(
      () => {
        if (settled) return;
        settled = true;
        signal.removeEventListener("abort", onAbort);
        resolve();
        return undefined;
      },
      (err: unknown) => {
        if (settled) return;
        settled = true;
        signal.removeEventListener("abort", onAbort);
        reject(err instanceof Error ? err : new Error(String(err)));
        return undefined;
      },
    );
  });
}

export class TotpDispenser {
  private readonly config: TotpConfig;
  private readonly now: () => number;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly usesDefaultSleep: boolean;
  private readonly minRemainingMs: number;
  private lastConsumedCounter: number | null = null;
  private queue: Promise<void> = Promise.resolve();

  constructor(config: TotpConfig, options: TotpDispenserOptions = {}) {
    this.config = config;
    this.now = options.now ?? Date.now;
    this.usesDefaultSleep = options.sleep === undefined;
    this.sleep = options.sleep ?? defaultSleep;
    const requestedMin = options.minRemainingMs ?? DEFAULT_MIN_REMAINING_MS;
    const periodMs = config.periodSeconds * 1000;
    if (requestedMin < 0 || requestedMin >= periodMs) {
      throw new TotpError(
        `minRemainingMs (${requestedMin}) must be >= 0 and < period (${periodMs} ms)`,
      );
    }
    this.minRemainingMs = requestedMin;
  }

  private enqueue<T>(fn: () => Promise<T>, signal?: AbortSignal): Promise<T> {
    if (signal?.aborted) {
      return Promise.reject(toAbortError(signal));
    }
    const run = async (): Promise<T> => {
      if (signal?.aborted) {
        throw toAbortError(signal);
      }
      return fn();
    };
    const next = this.queue.then(run, run);
    this.queue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  private sleepAbortable(ms: number, signal?: AbortSignal): Promise<void> {
    if (this.usesDefaultSleep) {
      return defaultSleepWithSignal(ms, signal);
    }
    return raceSleepWithSignal(this.sleep, ms, signal);
  }

  private async acquireSnapshotLocked(
    signal?: AbortSignal,
  ): Promise<{ readonly snapshot: TotpSnapshot; readonly previousCounter: number | null }> {
    while (true) {
      if (signal?.aborted) {
        throw toAbortError(signal);
      }
      const snapshot = computeTotpAt(this.config, this.now());
      const windowAlreadyUsed =
        this.lastConsumedCounter !== null && snapshot.counter <= this.lastConsumedCounter;
      const tooCloseToBoundary = snapshot.remainingMs < this.minRemainingMs;
      if (!windowAlreadyUsed && !tooCloseToBoundary) {
        const previousCounter = this.lastConsumedCounter;
        this.lastConsumedCounter = snapshot.counter;
        return { snapshot, previousCounter };
      }
      await this.sleepAbortable(Math.max(1, snapshot.remainingMs), signal);
    }
  }

  nextFreshCode(signal?: AbortSignal): Promise<TotpSnapshot> {
    return this.enqueue(async () => (await this.acquireSnapshotLocked(signal)).snapshot, signal);
  }

  async acquirePreConnectLease(signal?: AbortSignal): Promise<TotpPreConnectLease> {
    const { snapshot, previousCounter } = await this.enqueue(async () => {
      const reserved = await this.acquireSnapshotLocked(signal);
      if (signal?.aborted) {
        if (this.lastConsumedCounter === reserved.snapshot.counter) {
          this.lastConsumedCounter = reserved.previousCounter;
        }
        throw toAbortError(signal);
      }
      return reserved;
    }, signal);

    let consumed = false;
    let released = false;

    return {
      snapshot,
      consume: async (consumeSignal?: AbortSignal): Promise<TotpSnapshot> => {
        if (!consumed && !released) {
          consumed = true;
          if (this.now() < snapshot.expiresAtMs) {
            return snapshot;
          }
        }
        return this.nextFreshCode(consumeSignal ?? signal);
      },
      release: (): void => {
        if (consumed || released) return;
        released = true;
        if (this.lastConsumedCounter === snapshot.counter) {
          this.lastConsumedCounter = previousCounter;
        }
      },
    };
  }
}
