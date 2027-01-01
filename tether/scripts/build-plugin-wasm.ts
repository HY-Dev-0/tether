import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { readdir, readFile, stat, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { SYNC_POLICY_GOLDEN_VECTORS } from "../host/src/routing/sync-policy.js";
import {
  dedupeMappings,
  findBinaryLeakTokens,
  resolveProtoToolDirs,
  shouldUseCargoOffline,
} from "./rust-build-utils.js";

export { shouldUseCargoOffline };

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(SCRIPT_DIR, "..");
const REPO_ROOT = path.resolve(EXT_ROOT, "..");
const WASM_TARGET_DIR = path.join(EXT_ROOT, "crates", "target", "wasm-plugin");
const WASM_RELEASE_DIR = path.join(WASM_TARGET_DIR, "wasm32-unknown-unknown", "release");
const WASM_OUTPUT_FILE = path.join(WASM_RELEASE_DIR, "rtmux_core.wasm");
const OUTPUT_TS = path.join(EXT_ROOT, "plugin", "shared", "sync-policy-wasm-bytes.ts");

const WASM_MAGIC = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
const EXPORT_FN_NAMES = [
  "wasm_prepare_input",
  "wasm_output_ptr",
  "wasm_output_len",
  "wasm_validate_rule_pattern",
  "wasm_evaluate_sync_route",
] as const;
const REQUIRED_EXPORTS = ["memory", ...EXPORT_FN_NAMES] as const;
const MANGLED_ABI_RE =
  /define\s+[^@]*@(_(?:RN|ZN)[A-Za-z0-9_$]+10rtmux_core8wasm_abi\d+(wasm_(?:prepare_input|output_ptr|output_len|validate_rule_pattern|evaluate_sync_route)))\(/gu;

interface SyncPolicyWasmSmokeExports {
  readonly memory: { readonly buffer: ArrayBuffer };
  wasm_prepare_input(len: number): number;
  wasm_output_ptr(): number;
  wasm_output_len(): number;
  wasm_validate_rule_pattern(): number;
  wasm_evaluate_sync_route(): number;
}

function readUleb128(bytes: Uint8Array, offset: number): { value: number; nextOffset: number } {
  let result = 0;
  let shift = 0;
  let pos = offset;
  while (pos < bytes.length) {
    const byte = bytes[pos++]!;
    result += (byte & 0x7f) * 2 ** shift;
    if ((byte & 0x80) === 0) {
      if (!Number.isSafeInteger(result)) {
        throw new Error("WASM LEB128 section length overflow");
      }
      return { value: result, nextOffset: pos };
    }
    shift += 7;
    if (shift > 49) {
      throw new Error("WASM LEB128 integer exceeds supported width");
    }
  }
  throw new Error("Truncated WASM LEB128 integer");
}

function encodeUleb128(value: number): Buffer {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`Invalid ULEB128 value: ${String(value)}`);
  }
  const out: number[] = [];
  let remaining = value;
  do {
    let byte = remaining & 0x7f;
    remaining = Math.floor(remaining / 128);
    if (remaining > 0) {
      byte |= 0x80;
    }
    out.push(byte);
  } while (remaining > 0);
  return Buffer.from(out);
}

function rewriteExportSectionPayload(
  payload: Uint8Array,
  renameMap: ReadonlyMap<string, string>,
  matched: Set<string>,
): Buffer {
  let pos = 0;
  const countInfo = readUleb128(payload, pos);
  pos = countInfo.nextOffset;
  const chunks: Buffer[] = [encodeUleb128(countInfo.value)];
  for (let i = 0; i < countInfo.value; i += 1) {
    const nameLenInfo = readUleb128(payload, pos);
    pos = nameLenInfo.nextOffset;
    const nameEnd = pos + nameLenInfo.value;
    if (nameEnd > payload.length) {
      throw new Error("Truncated WASM export name");
    }
    const rawName = Buffer.from(payload.subarray(pos, nameEnd)).toString("utf8");
    pos = nameEnd;
    if (pos >= payload.length) {
      throw new Error("Truncated WASM export descriptor kind");
    }
    const kindByte = payload[pos++]!;
    const idxInfo = readUleb128(payload, pos);
    const idxBytes = payload.subarray(pos, idxInfo.nextOffset);
    pos = idxInfo.nextOffset;

    const renamed = renameMap.get(rawName);
    if (renamed !== undefined) {
      matched.add(rawName);
    }
    const nameBuf = Buffer.from(renamed ?? rawName, "utf8");
    chunks.push(
      encodeUleb128(nameBuf.length),
      nameBuf,
      Buffer.from([kindByte]),
      Buffer.from(idxBytes),
    );
  }
  return Buffer.concat(chunks);
}

export function rewriteWasmExportsAndStripCustomSections(
  wasmBytes: Uint8Array,
  renameMap: ReadonlyMap<string, string>,
): Uint8Array {
  if (wasmBytes.length < 8 || !Buffer.from(wasmBytes.subarray(0, 8)).equals(WASM_MAGIC)) {
    throw new Error("Cannot rewrite invalid WASM header");
  }
  const kept: Uint8Array[] = [wasmBytes.subarray(0, 8)];
  const matched = new Set<string>();
  let pos = 8;
  while (pos < wasmBytes.length) {
    const sectionStart = pos;
    const sectionId = wasmBytes[pos++]!;
    const { value: sectionLen, nextOffset } = readUleb128(wasmBytes, pos);
    const sectionEnd = nextOffset + sectionLen;
    if (sectionEnd > wasmBytes.length) {
      throw new Error(`Truncated WASM section (id=${String(sectionId)})`);
    }
    if (sectionId === 0) {
      pos = sectionEnd;
      continue;
    }
    if (sectionId === 7 && renameMap.size > 0) {
      const payload = rewriteExportSectionPayload(
        wasmBytes.subarray(nextOffset, sectionEnd),
        renameMap,
        matched,
      );
      kept.push(Buffer.from([7]), encodeUleb128(payload.length), payload);
    } else {
      kept.push(wasmBytes.subarray(sectionStart, sectionEnd));
    }
    pos = sectionEnd;
  }
  for (const key of renameMap.keys()) {
    if (!matched.has(key)) {
      throw new Error(`Expected WASM export symbol not found during rename: ${key}`);
    }
  }
  return new Uint8Array(Buffer.concat(kept));
}

export function countWasmCustomSections(wasmBytes: Uint8Array): number {
  if (wasmBytes.length < 8 || !Buffer.from(wasmBytes.subarray(0, 8)).equals(WASM_MAGIC)) {
    throw new Error("Cannot inspect invalid WASM header");
  }
  let customSections = 0;
  let pos = 8;
  while (pos < wasmBytes.length) {
    const sectionId = wasmBytes[pos++]!;
    const { value: sectionLen, nextOffset } = readUleb128(wasmBytes, pos);
    const sectionEnd = nextOffset + sectionLen;
    if (sectionEnd > wasmBytes.length) {
      throw new Error(`Truncated WASM section (id=${String(sectionId)})`);
    }
    if (sectionId === 0) {
      customSections += 1;
    }
    pos = sectionEnd;
  }
  return customSections;
}

function buildWasmRustFlags(rustDir?: string): string[] {
  const homeDir = os.homedir();
  const cargoHome = process.env.CARGO_HOME?.trim() || path.join(homeDir, ".cargo");
  const rustupHome = process.env.RUSTUP_HOME?.trim() || path.join(homeDir, ".rustup");
  const protoHome = process.env.PROTO_HOME?.trim() || path.join(homeDir, ".proto");
  const protoTools = path.join(protoHome, "tools");
  const entries: Array<[string, string]> = [
    [homeDir, "/home"],
    [REPO_ROOT, "/ws"],
    [cargoHome, "/cargo"],
    [rustupHome, "/rustup"],
    [protoTools, "/proto/tools"],
    [protoHome, "/proto"],
  ];
  if (rustDir) {
    entries.push([rustDir, "/rust"]);
  }
  const mappings = dedupeMappings(entries);
  return mappings.map(({ from, to }) => `--remap-path-prefix=${from}=${to}`);
}

export function scanWasmBytesForLeaks(wasmBytes: Uint8Array): string[] {
  return findBinaryLeakTokens(wasmBytes, { repoRoot: REPO_ROOT });
}

export function formatWasmBytesModule(wasmBytes: Uint8Array): string {
  const base64 = Buffer.from(wasmBytes).toString("base64");
  return [
    "// Generated by tether/scripts/build-plugin-wasm.ts. Do not edit manually.",
    "export const SYNC_POLICY_WASM_BASE64 =",
    `  "${base64}";`,
    "",
  ].join("\n");
}

interface WebAssemblyGlobalLike {
  Module: {
    new (bytes: Uint8Array): object;
    imports(mod: object): ReadonlyArray<{ module: string; name: string }>;
  };
  Instance: new (
    mod: object,
    imports: Record<string, never>,
  ) => {
    readonly exports: Record<string, unknown>;
  };
}

function getWebAssemblyGlobal(): WebAssemblyGlobalLike {
  const candidate = (globalThis as { WebAssembly?: unknown }).WebAssembly;
  if (!candidate || typeof candidate !== "object") {
    throw new Error("WebAssembly runtime is unavailable");
  }
  return candidate as WebAssemblyGlobalLike;
}

function callWasmSmoke(
  exports: SyncPolicyWasmSmokeExports,
  fnName: "wasm_validate_rule_pattern" | "wasm_evaluate_sync_route",
  inputText: string,
): { rc: number; output: string } {
  const inputBytes = Buffer.from(inputText, "utf8");
  const ptr = exports.wasm_prepare_input(inputBytes.length) >>> 0;
  if (ptr === 0) {
    throw new Error(`WASM smoke input rejected for ${fnName}`);
  }
  if (inputBytes.length > 0) {
    new Uint8Array(exports.memory.buffer, ptr, inputBytes.length).set(inputBytes);
  }
  const rc = exports[fnName]();
  const outPtr = exports.wasm_output_ptr() >>> 0;
  const outLen = exports.wasm_output_len() >>> 0;
  const output =
    outLen === 0 ? "" : Buffer.from(exports.memory.buffer, outPtr, outLen).toString("utf8");
  return { rc, output };
}

function verifyWasmSmoke(wasmBytes: Uint8Array, label = "compiled"): SyncPolicyWasmSmokeExports {
  if (wasmBytes.length < 8 || !Buffer.from(wasmBytes.subarray(0, 8)).equals(WASM_MAGIC)) {
    throw new Error(`${label} WASM output has invalid header magic`);
  }
  const customSections = countWasmCustomSections(wasmBytes);
  if (customSections !== 0) {
    throw new Error(`${label} WASM expected 0 custom sections, got ${String(customSections)}`);
  }
  const leaks = scanWasmBytesForLeaks(wasmBytes);
  if (leaks.length > 0) {
    throw new Error(`${label} WASM leaked forbidden tokens: ${leaks.join(", ")}`);
  }
  const wasmApi = getWebAssemblyGlobal();
  const mod = new wasmApi.Module(wasmBytes);
  const imports = wasmApi.Module.imports(mod);
  if (imports.length !== 0) {
    throw new Error(
      `${label} WASM expected zero imports, got: ${imports.map((i) => `${i.module}.${i.name}`).join(", ")}`,
    );
  }
  const instance = new wasmApi.Instance(mod, {});
  const exportKeys = Object.keys(instance.exports).sort();
  const expectedKeys = [...REQUIRED_EXPORTS].sort();
  if (JSON.stringify(exportKeys) !== JSON.stringify(expectedKeys)) {
    throw new Error(
      `${label} WASM unexpected export set: got ${JSON.stringify(exportKeys)}, expected ${JSON.stringify(expectedKeys)}`,
    );
  }
  const smokeExports = instance.exports as unknown as SyncPolicyWasmSmokeExports;

  const validPattern = callWasmSmoke(smokeExports, "wasm_validate_rule_pattern", "  dist/  ");
  if (validPattern.rc !== 0 || validPattern.output !== "dist/") {
    throw new Error(
      `${label} WASM smoke validate valid failed: rc=${String(validPattern.rc)} out=${JSON.stringify(validPattern.output)}`,
    );
  }
  const invalidPattern = callWasmSmoke(smokeExports, "wasm_validate_rule_pattern", "../escape");
  if (invalidPattern.rc === 0) {
    throw new Error(`${label} WASM smoke validate invalid pattern unexpectedly succeeded`);
  }
  const evalRes = callWasmSmoke(
    smokeExports,
    "wasm_evaluate_sync_route",
    JSON.stringify({ path: "bin/cli.js", options: { isGitTracked: true } }),
  );
  if (evalRes.rc !== 0) {
    throw new Error(
      `${label} WASM smoke evaluate failed: rc=${String(evalRes.rc)} out=${JSON.stringify(evalRes.output)}`,
    );
  }
  const parsed = JSON.parse(evalRes.output) as {
    mode?: string;
    yieldedByGitTracked?: boolean;
  };
  if (parsed.mode !== "sync" || parsed.yieldedByGitTracked !== true) {
    throw new Error(`${label} WASM smoke evaluate returned unexpected payload: ${evalRes.output}`);
  }
  return smokeExports;
}

function assertWasmParityCall(
  committed: SyncPolicyWasmSmokeExports,
  fresh: SyncPolicyWasmSmokeExports,
  fnName: "wasm_validate_rule_pattern" | "wasm_evaluate_sync_route",
  inputText: string,
  label: string,
): { rc: number; output: string } {
  const lhs = callWasmSmoke(committed, fnName, inputText);
  const rhs = callWasmSmoke(fresh, fnName, inputText);
  if (lhs.rc !== rhs.rc || lhs.output !== rhs.output) {
    throw new Error(
      `WASM differential parity mismatch (${label}): committed=${JSON.stringify(lhs)} fresh=${JSON.stringify(rhs)}`,
    );
  }
  return lhs;
}

function verifyWasmDifferentialParity(
  committed: SyncPolicyWasmSmokeExports,
  fresh: SyncPolicyWasmSmokeExports,
): void {
  for (const vector of SYNC_POLICY_GOLDEN_VECTORS) {
    const req = JSON.stringify({ path: vector.path, options: vector.options ?? {} });
    const res = assertWasmParityCall(
      committed,
      fresh,
      "wasm_evaluate_sync_route",
      req,
      `golden:${vector.name}`,
    );
    if (res.rc !== 0) {
      throw new Error(`WASM golden vector failed (${vector.name}): ${res.output}`);
    }
    const parsed = JSON.parse(res.output) as {
      mode?: string;
      yieldedByGitTracked?: boolean;
    };
    if (parsed.mode !== vector.expectedMode) {
      throw new Error(
        `WASM golden vector mode mismatch (${vector.name}): got ${String(parsed.mode)}, expected ${vector.expectedMode}`,
      );
    }
    if (
      vector.expectedYieldedByGitTracked !== undefined &&
      parsed.yieldedByGitTracked !== vector.expectedYieldedByGitTracked
    ) {
      throw new Error(`WASM golden vector yieldedByGitTracked mismatch (${vector.name})`);
    }
  }

  const paddedValidate = assertWasmParityCall(
    committed,
    fresh,
    "wasm_validate_rule_pattern",
    "  foo.txt  ",
    "validate:padded",
  );
  if (paddedValidate.rc !== 0 || paddedValidate.output !== "foo.txt") {
    throw new Error(`Unexpected padded rule validate result: ${JSON.stringify(paddedValidate)}`);
  }
  const paddedEval = assertWasmParityCall(
    committed,
    fresh,
    "wasm_evaluate_sync_route",
    JSON.stringify({
      path: "foo.txt",
      options: { enabledPresetIds: [], patch: { serverOnly: ["  foo.txt  "] } },
    }),
    "evaluate:padded",
  );
  const paddedJson = JSON.parse(paddedEval.output) as { mode?: string; matchedPattern?: string };
  if (
    paddedEval.rc !== 0 ||
    paddedJson.mode !== "serverOnly" ||
    paddedJson.matchedPattern !== "  foo.txt  "
  ) {
    throw new Error(`Unexpected padded rule evaluate result: ${JSON.stringify(paddedEval)}`);
  }

  const wsValidate = assertWasmParityCall(
    committed,
    fresh,
    "wasm_validate_rule_pattern",
    "\u2000",
    "validate:unicode-ws",
  );
  if (wsValidate.rc === 0) {
    throw new Error("Unicode whitespace pattern unexpectedly succeeded");
  }
  const wsEval = assertWasmParityCall(
    committed,
    fresh,
    "wasm_evaluate_sync_route",
    JSON.stringify({
      path: "foo.txt",
      options: { enabledPresetIds: [], patch: { serverOnly: ["\u2000"] } },
    }),
    "evaluate:unicode-ws",
  );
  if (wsEval.rc === 0) {
    throw new Error("Unicode whitespace evaluate rule unexpectedly succeeded");
  }

  const invalidValidate = assertWasmParityCall(
    committed,
    fresh,
    "wasm_validate_rule_pattern",
    "../escape",
    "validate:invalid",
  );
  if (invalidValidate.rc === 0) {
    throw new Error("Invalid pattern '../escape' unexpectedly succeeded");
  }
  const invalidEval = assertWasmParityCall(
    committed,
    fresh,
    "wasm_evaluate_sync_route",
    JSON.stringify({ path: "../escape", options: {} }),
    "evaluate:invalid",
  );
  if (invalidEval.rc === 0) {
    throw new Error("Invalid evaluate path '../escape' unexpectedly succeeded");
  }
}

function decodeCommittedWasmModule(existingSource: string): Uint8Array {
  const match = /export const SYNC_POLICY_WASM_BASE64 =\s*"([A-Za-z0-9+/=]+)";/u.exec(
    existingSource,
  );
  if (!match) {
    throw new Error(`Could not extract SYNC_POLICY_WASM_BASE64 from ${OUTPUT_TS}`);
  }
  return new Uint8Array(Buffer.from(match[1]!, "base64"));
}

async function collectMatchingLlFiles(
  dir: string,
  out: Array<{ fullPath: string; mtimeMs: number }>,
): Promise<void> {
  if (!existsSync(dir)) return;
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      await collectMatchingLlFiles(fullPath, out);
    } else if (entry.isFile() && /^rtmux_core.*\.ll$/u.test(entry.name)) {
      const info = await stat(fullPath);
      out.push({ fullPath, mtimeMs: info.mtimeMs });
    }
  }
}

async function findEmittedLlvmIrPath(): Promise<string> {
  const direct = path.join(WASM_RELEASE_DIR, "rtmux_core.ll");
  if (existsSync(direct)) {
    return direct;
  }
  const candidates: Array<{ fullPath: string; mtimeMs: number }> = [];
  await collectMatchingLlFiles(path.join(WASM_RELEASE_DIR, "deps"), candidates);
  await collectMatchingLlFiles(path.join(WASM_RELEASE_DIR, "build", "rtmux-core"), candidates);
  candidates.sort((a, b) => b.mtimeMs - a.mtimeMs);
  if (candidates[0]) {
    return candidates[0].fullPath;
  }
  throw new Error(`Could not locate emitted LLVM IR file for rtmux_core under ${WASM_RELEASE_DIR}`);
}

export function extractExportRenameMap(llText: string): Map<string, string> {
  const byPublic = new Map<string, string>();
  MANGLED_ABI_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = MANGLED_ABI_RE.exec(llText)) !== null) {
    const mangled = match[1]!;
    const pubName = match[2]!;
    const existing = byPublic.get(pubName);
    if (existing && existing !== mangled) {
      throw new Error(`Ambiguous mangled symbols for ${pubName}: ${existing} vs ${mangled}`);
    }
    byPublic.set(pubName, mangled);
  }
  const renameMap = new Map<string, string>();
  for (const pubName of EXPORT_FN_NAMES) {
    const mangled = byPublic.get(pubName);
    if (!mangled) {
      throw new Error(`Missing mangled WASM ABI symbol in LLVM IR for ${pubName}`);
    }
    renameMap.set(mangled, pubName);
  }
  return renameMap;
}

function runCargoRustcPass(
  cargoExe: string,
  env: NodeJS.ProcessEnv,
  cargoCrateType: "cdylib",
  rustcTailArgs: readonly string[],
  label: string,
): void {
  const args = [
    "rustc",
    ...(shouldUseCargoOffline(env) ? ["--offline"] : []),
    "--locked",
    "--config",
    "crates/.cargo/config.toml",
    "--manifest-path",
    "crates/Cargo.toml",
    "-p",
    "rtmux-core",
    "--target",
    "wasm32-unknown-unknown",
    "--release",
    "--lib",
    "--crate-type",
    cargoCrateType,
    "--",
    ...rustcTailArgs,
  ];
  const result = spawnSync(cargoExe, args, {
    cwd: EXT_ROOT,
    env,
    stdio: "inherit",
    shell: false,
  });
  if (result.error) {
    throw result.error;
  }
  if (result.status !== 0) {
    throw new Error(`cargo rustc wasm32 (${label}) exited with code ${String(result.status)}`);
  }
}

export async function buildPluginWasm(options: { check?: boolean } = {}): Promise<{
  bytes: number;
  base64Length: number;
  outputPath: string;
  leaks: string[];
  checked: boolean;
}> {
  const { rustDir } = resolveProtoToolDirs(EXT_ROOT);
  const rustBinDir = rustDir ? path.join(rustDir, "bin") : undefined;
  const cargoExe = rustBinDir
    ? path.join(rustBinDir, process.platform === "win32" ? "cargo.exe" : "cargo")
    : "cargo";
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ...(rustBinDir ? { PATH: `${rustBinDir}${path.delimiter}${process.env.PATH ?? ""}` } : {}),
    CARGO_TARGET_DIR: WASM_TARGET_DIR,
    CARGO_PROFILE_RELEASE_LTO: "false",
    CARGO_ENCODED_RUSTFLAGS: buildWasmRustFlags(rustDir).join("\x1f"),
  };
  delete env.RUSTFLAGS;

  runCargoRustcPass(cargoExe, env, "cdylib", ["-C", "link-dead-code", "--emit=llvm-ir"], "llvm-ir");
  const llPath = await findEmittedLlvmIrPath();
  const renameMap = extractExportRenameMap(await readFile(llPath, "utf8"));

  runCargoRustcPass(
    cargoExe,
    env,
    "cdylib",
    [
      "-C",
      "link-dead-code",
      "-C",
      "strip=symbols",
      "-C",
      "link-arg=--gc-sections",
      "-C",
      "link-arg=--strip-all",
      ...[...renameMap.keys()].flatMap((sym) => ["-C", `link-arg=--export=${sym}`]),
    ],
    "cdylib",
  );

  const rawWasmBytes = await readFile(WASM_OUTPUT_FILE);
  const wasmBytes = rewriteWasmExportsAndStripCustomSections(rawWasmBytes, renameMap);
  const freshExports = verifyWasmSmoke(wasmBytes, "fresh");
  const moduleSource = formatWasmBytesModule(wasmBytes);

  if (options.check) {
    if (!existsSync(OUTPUT_TS)) {
      throw new Error(`Missing generated WASM module: ${OUTPUT_TS}`);
    }
    const existing = await readFile(OUTPUT_TS, "utf8");
    const committedBytes = decodeCommittedWasmModule(existing);
    const committedExports = verifyWasmSmoke(committedBytes, "committed");
    verifyWasmDifferentialParity(committedExports, freshExports);
    if (process.platform === "win32" && existing !== moduleSource) {
      throw new Error(
        `WASM module drift detected at ${OUTPUT_TS}; run 'bun run build:wasm' inside tether/`,
      );
    }
  } else {
    await writeFile(OUTPUT_TS, moduleSource, "utf8");
  }

  return {
    bytes: wasmBytes.length,
    base64Length: Buffer.from(wasmBytes).toString("base64").length,
    outputPath: path.relative(REPO_ROOT, OUTPUT_TS).replaceAll("\\", "/"),
    leaks: [],
    checked: Boolean(options.check),
  };
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  let check = false;
  for (const arg of args) {
    if (arg === "--check") {
      check = true;
      continue;
    }
    throw new Error(`Unknown build-plugin-wasm option: ${arg}`);
  }
  const summary = await buildPluginWasm({ check });
  process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
}

const isMain =
  typeof process.argv[1] === "string" &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  await main();
}
