import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  registerNativeSyncRouteEvaluator,
  type SyncRouteEvalOptions,
  type SyncRouteEvaluation,
} from "../routing/sync-policy.js";

const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
const nodeRequire = createRequire(import.meta.url);

export type NativeCallResult<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: string };

export interface NativeRma1EntryInput {
  readonly relPath: string;
  readonly kind: "dir" | "file" | "symlink";
  readonly mode: number;
  readonly mtimeSec: string;
  readonly dataBase64: string;
}

export interface NativeRma1DecodedEntry {
  readonly relPath: string;
  readonly kind: "dir" | "file";
  readonly mode: number;
  readonly mtimeSec: string;
  readonly dataBase64: string;
}

export interface NativeBastionTarget {
  readonly host: string;
  readonly port: number;
  readonly username: string;
}

export interface NativeTotpConfig {
  readonly secretBase64: string;
  readonly algorithm: "SHA1" | "SHA256" | "SHA512";
  readonly digits: 6 | 8;
  readonly periodSeconds: number;
  readonly issuer?: string;
  readonly label?: string;
}

export interface NativeTotpSnapshot {
  readonly code: string;
  readonly counter: number;
  readonly periodSeconds: number;
  readonly expiresAtMs: number;
  readonly remainingMs: number;
}

export interface NativePpkInspection {
  readonly version: 2 | 3;
  readonly algorithm: string;
  readonly encryption: "none" | "aes256-cbc";
  readonly comment: string;
  readonly publicBlobBase64: string;
  readonly privateMacFormatValid: boolean;
  readonly unencryptedMacVerified: boolean | null;
}

export interface TetherNativeCoreBindings {
  xxh3_128_hex(bytes: Uint8Array): string;
  xxh3_128_bytes(bytes: Uint8Array): Buffer;
  aegis128l_seal(
    masterKey: Uint8Array,
    nonce: Uint8Array,
    chunkKeyBytes: Uint8Array,
    payload: Uint8Array,
  ): Buffer;
  aegis128l_open(masterKey: Uint8Array, chunkKeyBytes: Uint8Array, sealed: Uint8Array): Buffer;
  select_adaptive_zstd_level(queuedBytes: number, highWatermarkBytes: number): number;
  rma1_encode(inputJson: string): Buffer;
  rma1_decode(archiveBytes: Uint8Array, maxBytes?: number): string;
  evaluate_sync_route_json(relPath: string, optionsJson: string): string;
  parse_bastion_target_json(inputJson: string): string;
  decode_base32(input: string): Buffer;
  encode_base32(bytes: Uint8Array): string;
  parse_totp_input_json(rawInput: string, optionsJson?: string): string;
  parse_otp_migration_uri_json(rawUrl: string): string;
  compute_totp_at_json(configJson: string, timestampMs: number): string;
  inspect_ppk_json(content: string): string;
}

interface CachedCoreState {
  candidateKey: string;
  loadedPath: string | null;
  bindings: TetherNativeCoreBindings | null;
  loadError: string | null;
}

const REQUIRED_EXPORTS: ReadonlyArray<keyof TetherNativeCoreBindings> = [
  "xxh3_128_hex",
  "xxh3_128_bytes",
  "aegis128l_seal",
  "aegis128l_open",
  "select_adaptive_zstd_level",
  "rma1_encode",
  "rma1_decode",
  "evaluate_sync_route_json",
  "parse_bastion_target_json",
  "decode_base32",
  "encode_base32",
  "parse_totp_input_json",
  "parse_otp_migration_uri_json",
  "compute_totp_at_json",
  "inspect_ppk_json",
];

const GLOBAL_EMBEDDED_KEY = "__TETHER_EMBEDDED_NATIVE_CORE__";
const cachedByPath = new Map<string, TetherNativeCoreBindings>();
let embeddedState: { bindings: TetherNativeCoreBindings; sourceLabel: string } | null = null;
let cachedState: CachedCoreState | null = null;

function isDisabledByEnv(): boolean {
  return process.env.TETHER_DISABLE_NATIVE_CORE === "1";
}

function getAddonFileName(): string {
  return `tether-host-core.${process.platform}-${process.arch}.node`;
}

function readGlobalEmbeddedBindings(): TetherNativeCoreBindings | null {
  const candidate = (globalThis as Record<string, unknown>)[GLOBAL_EMBEDDED_KEY];
  return hasAllBindings(candidate) ? candidate : null;
}

export function registerNativeCoreBindings(
  bindings: unknown,
  sourceLabel = "embedded-aot",
): boolean {
  if (!hasAllBindings(bindings)) {
    return false;
  }
  const label = sourceLabel.trim() || "embedded-aot";
  embeddedState = { bindings, sourceLabel: label };
  cachedState = {
    candidateKey: `embedded:${label}`,
    loadedPath: label,
    bindings,
    loadError: null,
  };
  return true;
}

export function resetNativeCoreForTesting(): void {
  embeddedState = null;
  cachedState = null;
  cachedByPath.clear();
}

export function resolveNativeCoreCandidates(): string[] {
  const fileName = getAddonFileName();
  const envOverride = process.env.TETHER_NATIVE_CORE_PATH?.trim();
  if (envOverride) {
    return [path.resolve(envOverride)];
  }
  const candidates: string[] = [];
  const resourcesPath = (process as { resourcesPath?: string }).resourcesPath;
  if (resourcesPath) {
    candidates.push(path.join(resourcesPath, "tether", "native", fileName));
  }
  candidates.push(
    path.resolve(MODULE_DIR, "..", "..", "native", fileName),
    path.resolve(MODULE_DIR, "..", "..", "..", "dist", "native", fileName),
    path.resolve(MODULE_DIR, "..", "native", fileName),
    path.resolve(MODULE_DIR, "..", "..", "resources", "tether", "native", fileName),
    path.resolve(process.cwd(), "resources", "tether", "native", fileName),
    path.resolve(process.cwd(), "tether", "dist", "native", fileName),
    path.resolve(process.cwd(), "dist", "native", fileName),
  );
  return [...new Set(candidates)];
}

function hasAllBindings(raw: unknown): raw is TetherNativeCoreBindings {
  if (typeof raw !== "object" || raw === null) return false;
  const record = raw as Record<string, unknown>;
  for (const name of REQUIRED_EXPORTS) {
    if (typeof record[name] !== "function") return false;
  }
  return true;
}

function tryLoadAddonFile(filePath: string): NativeCallResult<TetherNativeCoreBindings> {
  const cached = cachedByPath.get(filePath);
  if (cached) {
    return { ok: true, value: cached };
  }
  let dlopenErr = "";
  try {
    const modObj: { exports: unknown } = { exports: {} };
    process.dlopen(modObj, filePath);
    if (hasAllBindings(modObj.exports)) {
      cachedByPath.set(filePath, modObj.exports);
      return { ok: true, value: modObj.exports };
    }
    dlopenErr = "process.dlopen returned incomplete export table";
  } catch (error) {
    dlopenErr = error instanceof Error ? error.message : String(error);
  }

  try {
    const loaded: unknown = nodeRequire(filePath);
    if (hasAllBindings(loaded)) {
      cachedByPath.set(filePath, loaded);
      return { ok: true, value: loaded };
    }
    return { ok: false, error: `createRequire returned incomplete export table (${dlopenErr})` };
  } catch (error) {
    const reqErr = error instanceof Error ? error.message : String(error);
    return { ok: false, error: `dlopen failed (${dlopenErr}); require failed (${reqErr})` };
  }
}

function resolveLoadedState(): CachedCoreState {
  const envOverride = process.env.TETHER_NATIVE_CORE_PATH?.trim();
  if (envOverride) {
    const resolved = path.resolve(envOverride);
    const candidateKey = `env:${resolved}`;
    if (cachedState && cachedState.candidateKey === candidateKey) {
      return cachedState;
    }
    if (!existsSync(resolved)) {
      cachedState = {
        candidateKey,
        loadedPath: null,
        bindings: null,
        loadError: `TETHER_NATIVE_CORE_PATH does not exist: ${resolved}`,
      };
      return cachedState;
    }
    const loaded = tryLoadAddonFile(resolved);
    if (loaded.ok) {
      cachedState = {
        candidateKey,
        loadedPath: resolved,
        bindings: loaded.value,
        loadError: null,
      };
      return cachedState;
    }
    cachedState = {
      candidateKey,
      loadedPath: null,
      bindings: null,
      loadError: `Failed to load TETHER_NATIVE_CORE_PATH (${resolved}): ${loaded.error}`,
    };
    return cachedState;
  }

  if (embeddedState) {
    const candidateKey = `embedded:${embeddedState.sourceLabel}`;
    if (!cachedState || cachedState.candidateKey !== candidateKey) {
      cachedState = {
        candidateKey,
        loadedPath: embeddedState.sourceLabel,
        bindings: embeddedState.bindings,
        loadError: null,
      };
    }
    return cachedState;
  }

  const globalEmbedded = readGlobalEmbeddedBindings();
  if (globalEmbedded) {
    registerNativeCoreBindings(globalEmbedded, "embedded-aot");
    return cachedState!;
  }

  const candidates = resolveNativeCoreCandidates();
  const candidateKey = candidates.join("\0");
  if (cachedState && cachedState.candidateKey === candidateKey) {
    return cachedState;
  }
  const errors: string[] = [];
  for (const candidate of candidates) {
    if (!existsSync(candidate)) continue;
    const loaded = tryLoadAddonFile(candidate);
    if (loaded.ok) {
      cachedState = {
        candidateKey,
        loadedPath: candidate,
        bindings: loaded.value,
        loadError: null,
      };
      return cachedState;
    }
    errors.push(`${candidate}: ${loaded.error}`);
  }
  cachedState = {
    candidateKey,
    loadedPath: null,
    bindings: null,
    loadError:
      errors.length > 0 ? errors.join(" | ") : `No native addon found (${getAddonFileName()})`,
  };
  return cachedState;
}

export function getNativeCoreBindings(): TetherNativeCoreBindings | null {
  if (isDisabledByEnv()) return null;
  return resolveLoadedState().bindings;
}

export function isNativeCoreLoaded(): boolean {
  return getNativeCoreBindings() !== null;
}

export function getNativeCorePath(): string | null {
  if (isDisabledByEnv()) return null;
  return resolveLoadedState().loadedPath;
}

export function getNativeCoreLoadError(): string | null {
  if (isDisabledByEnv()) return "Disabled by TETHER_DISABLE_NATIVE_CORE=1";
  return resolveLoadedState().loadError;
}

function callNative<T>(fn: (bindings: TetherNativeCoreBindings) => T): NativeCallResult<T> | null {
  const bindings = getNativeCoreBindings();
  if (!bindings) return null;
  try {
    return { ok: true, value: fn(bindings) };
  } catch (error) {
    return {
      ok: false,
      error: error instanceof Error ? error.message : String(error),
    };
  }
}

export function nativeXxh3_128Hex(data: Uint8Array): NativeCallResult<string> | null {
  return callNative((b) => b.xxh3_128_hex(data));
}

export function nativeXxh3_128Bytes(data: Uint8Array): NativeCallResult<Buffer> | null {
  return callNative((b) => b.xxh3_128_bytes(data));
}

export function makeCasChunkKeyBytes(payload: Uint8Array): Buffer {
  const hashRes = nativeXxh3_128Bytes(payload);
  if (!hashRes) {
    throw new Error("Native host core is not loaded");
  }
  if (!hashRes.ok) {
    throw new Error(hashRes.error);
  }
  const out = Buffer.allocUnsafe(20);
  hashRes.value.copy(out, 0, 0, 16);
  out.writeUInt32BE(payload.length, 16);
  return out;
}

export function nativeAegis128lSeal(
  masterKey: Uint8Array,
  nonce: Uint8Array,
  chunkKeyBytes: Uint8Array,
  payload: Uint8Array,
): NativeCallResult<Buffer> | null {
  return callNative((b) => b.aegis128l_seal(masterKey, nonce, chunkKeyBytes, payload));
}

export function nativeAegis128lOpen(
  masterKey: Uint8Array,
  chunkKeyBytes: Uint8Array,
  sealed: Uint8Array,
): NativeCallResult<Buffer> | null {
  return callNative((b) => b.aegis128l_open(masterKey, chunkKeyBytes, sealed));
}

export function nativeSelectAdaptiveZstdLevel(
  queuedBytes: number,
  highWatermarkBytes: number,
): NativeCallResult<number> | null {
  return callNative((b) => b.select_adaptive_zstd_level(queuedBytes, highWatermarkBytes));
}

export function nativeRma1Encode(inputJson: string): NativeCallResult<Buffer> | null {
  return callNative((b) => b.rma1_encode(inputJson));
}

export function nativeRma1Decode(
  archiveBytes: Uint8Array,
  maxBytes?: number,
): NativeCallResult<NativeRma1DecodedEntry[]> | null {
  return callNative((b) => {
    const raw =
      maxBytes === undefined ? b.rma1_decode(archiveBytes) : b.rma1_decode(archiveBytes, maxBytes);
    return JSON.parse(raw) as NativeRma1DecodedEntry[];
  });
}

export function nativeEvaluateSyncRoute(
  relPath: string,
  options?: SyncRouteEvalOptions,
): NativeCallResult<SyncRouteEvaluation> | null {
  return callNative((b) => {
    const raw = b.evaluate_sync_route_json(relPath, JSON.stringify(options ?? {}));
    return JSON.parse(raw) as SyncRouteEvaluation;
  });
}

export function nativeParseBastionTarget(input: {
  target: string;
  username?: string;
  port?: number | string;
}): NativeCallResult<NativeBastionTarget> | null {
  return callNative((b) => {
    const raw = b.parse_bastion_target_json(JSON.stringify(input));
    return JSON.parse(raw) as NativeBastionTarget;
  });
}

export function nativeDecodeBase32(input: string): NativeCallResult<Buffer> | null {
  return callNative((b) => b.decode_base32(input));
}

export function nativeEncodeBase32(bytes: Uint8Array): NativeCallResult<string> | null {
  return callNative((b) => b.encode_base32(bytes));
}

export function nativeParseTotpInput(
  rawInput: string,
  options?: { accountHint?: string },
): NativeCallResult<NativeTotpConfig> | null {
  return callNative((b) => {
    const raw = b.parse_totp_input_json(rawInput, JSON.stringify(options ?? {}));
    return JSON.parse(raw) as NativeTotpConfig;
  });
}

export function nativeParseOtpMigrationUri(
  rawUrl: string,
): NativeCallResult<NativeTotpConfig[]> | null {
  return callNative((b) => {
    const raw = b.parse_otp_migration_uri_json(rawUrl);
    return JSON.parse(raw) as NativeTotpConfig[];
  });
}

export function nativeComputeTotpAt(
  config: NativeTotpConfig,
  timestampMs: number,
): NativeCallResult<NativeTotpSnapshot> | null {
  return callNative((b) => {
    const raw = b.compute_totp_at_json(JSON.stringify(config), timestampMs);
    return JSON.parse(raw) as NativeTotpSnapshot;
  });
}

export function nativeInspectPpk(content: string): NativeCallResult<NativePpkInspection> | null {
  return callNative((b) => {
    const raw = b.inspect_ppk_json(content);
    return JSON.parse(raw) as NativePpkInspection;
  });
}

const initialEmbedded = readGlobalEmbeddedBindings();
if (initialEmbedded) {
  registerNativeCoreBindings(initialEmbedded, "embedded-aot");
}

registerNativeSyncRouteEvaluator((relPath, options) => nativeEvaluateSyncRoute(relPath, options));
