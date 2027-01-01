import { randomBytes } from "node:crypto";
import { existsSync, type Stats } from "node:fs";
import {
  chmod,
  copyFile,
  lstat,
  mkdir,
  readdir,
  readFile,
  realpath,
  rename,
  rmdir,
  unlink,
  writeFile,
} from "node:fs/promises";
import path from "node:path";
import * as nodeZlib from "node:zlib";
import {
  nativeRma1Decode,
  nativeRma1Encode,
  nativeSelectAdaptiveZstdLevel,
} from "../native/index.js";
import { computeAggregateManifestXxh3Hex, type ManifestDigestEntry, xxh3_128Hex } from "./xxh3.js";

export const RMA1_MAX_ARCHIVE_BYTES = 32 * 1024 * 1024;
export const RMA1_LDM_WINDOW_LOG = 27;
const RMA1_MAGIC = Buffer.from("RMA1", "ascii");
const RMA1_HEADER_BYTES = 8;
const RMA1_ENTRY_OVERHEAD_BYTES = 29;
const KIND_DIR = 1;
const KIND_FILE = 2;
const KIND_SYMLINK = 3;
const CONTROL_CHAR_RE = /\p{Cc}/u;
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

export interface Rma1ArchiveEntry {
  readonly relPath: string;
  readonly kind: "dir" | "file";
  readonly mode: number;
  readonly mtimeSec: bigint;
  readonly data: Buffer;
}

export interface DirectoryManifestResult {
  readonly manifest: ManifestDigestEntry[];
  readonly manifestXxh3Hex: string;
  readonly entries: Rma1ArchiveEntry[];
  readonly totalRawBytes: number;
}

export interface Rma1UnpackBudgetState {
  readonly maxBytes: number;
  usedBytes: number;
  readonly stagedDirs: Map<string, number>;
}

interface ZstdNodeLike {
  constants?: Record<string, number>;
  zstdCompressSync?(input: Uint8Array, options?: { params?: Record<number, number> }): Buffer;
  zstdDecompressSync?(
    input: Uint8Array,
    options?: { maxOutputLength?: number; params?: Record<number, number> },
  ): Buffer;
}

function getZstdLib(): Required<Pick<ZstdNodeLike, "zstdCompressSync" | "zstdDecompressSync">> & {
  constants: Record<string, number>;
} {
  const z = nodeZlib as unknown as ZstdNodeLike;
  if (typeof z.zstdCompressSync !== "function" || typeof z.zstdDecompressSync !== "function") {
    throw new Error("Runtime node:zlib does not support Zstd compression");
  }
  return {
    constants: z.constants ?? {},
    zstdCompressSync: z.zstdCompressSync,
    zstdDecompressSync: z.zstdDecompressSync,
  };
}

function isGitSegment(seg: string): boolean {
  return seg.replace(/[. ]+$/u, "").toLowerCase() === ".git";
}

function stripExtendedWinPrefix(value: string): string {
  if (value.startsWith("\\\\?\\UNC\\")) {
    return `\\\\${value.slice("\\\\?\\UNC\\".length)}`;
  }
  if (value.startsWith("\\\\?\\")) {
    return value.slice("\\\\?\\".length);
  }
  return value;
}

function isPathInsideRoot(rootRealPath: string, candidate: string): boolean {
  if (process.platform === "win32") {
    const root = path.win32.resolve(stripExtendedWinPrefix(rootRealPath)).toLowerCase();
    const cand = path.win32.resolve(stripExtendedWinPrefix(candidate)).toLowerCase();
    const rootPrefix = root.endsWith("\\") ? root : `${root}\\`;
    return cand === root || cand.startsWith(rootPrefix);
  }
  const root = path.posix.resolve(rootRealPath);
  const cand = path.posix.resolve(candidate);
  const rootPrefix = root.endsWith("/") ? root : `${root}/`;
  return cand === root || cand.startsWith(rootPrefix);
}

export function validateRma1RelPath(raw: string): string {
  if (
    !raw ||
    raw.startsWith("/") ||
    raw.endsWith("/") ||
    raw.includes("\\") ||
    raw.includes(":") ||
    raw.includes("\0") ||
    CONTROL_CHAR_RE.test(raw)
  ) {
    throw new Error(`Invalid archive entry path: ${JSON.stringify(raw)}`);
  }
  const segments = raw.split("/");
  for (const seg of segments) {
    if (!seg || seg === "." || seg === "..") {
      throw new Error(`Invalid archive entry path segment: ${JSON.stringify(raw)}`);
    }
    if (isGitSegment(seg)) {
      throw new Error("Refusing protected .git metadata in migration archive");
    }
  }
  return segments.join("/");
}

function modeBitsFromStats(fileStat: Stats, isDir: boolean): number {
  if (process.platform === "win32") {
    return isDir ? 0o755 : 0o644;
  }
  return fileStat.mode & 0o777;
}

async function applyModeBits(targetPath: string, mode: number): Promise<void> {
  if (process.platform === "win32") {
    return;
  }
  await chmod(targetPath, mode & 0o777);
}

async function ensureDirWritable(targetPath: string): Promise<void> {
  if (process.platform === "win32") {
    return;
  }
  try {
    const st = await lstat(targetPath);
    if (st.isDirectory() && !st.isSymbolicLink() && (st.mode & 0o700) !== 0o700) {
      await chmod(targetPath, (st.mode & 0o7777) | 0o700);
    }
  } catch {
    // Directory may not exist yet.
  }
}

export function serializeRma1Entries(
  entries: readonly Rma1ArchiveEntry[],
  maxBytes = RMA1_MAX_ARCHIVE_BYTES,
): Buffer {
  const cap = Math.min(maxBytes, RMA1_MAX_ARCHIVE_BYTES);
  const chunks: Buffer[] = [];
  const header = Buffer.allocUnsafe(RMA1_HEADER_BYTES);
  RMA1_MAGIC.copy(header, 0);
  header.writeUInt32BE(entries.length, 4);
  chunks.push(header);
  let totalBytes = RMA1_HEADER_BYTES;

  for (const entry of entries) {
    if ((entry.kind as string) === "symlink") {
      throw new Error("Symlink entries are rejected in RMA1 archive");
    }
    const relPath = validateRma1RelPath(entry.relPath);
    const pathBuf = Buffer.from(relPath, "utf8");
    const dataBuf = entry.kind === "dir" ? Buffer.alloc(0) : Buffer.from(entry.data);
    const entrySize = RMA1_ENTRY_OVERHEAD_BYTES + pathBuf.length + dataBuf.length;
    totalBytes += entrySize;
    if (totalBytes > cap) {
      throw new Error(`RMA1 archive exceeds size limit (${totalBytes} > ${cap} bytes)`);
    }

    const head = Buffer.allocUnsafe(17);
    head[0] = entry.kind === "dir" ? KIND_DIR : KIND_FILE;
    head.writeUInt32BE(entry.mode & 0o777, 1);
    head.writeBigInt64BE(entry.mtimeSec, 5);
    head.writeUInt32BE(pathBuf.length, 13);

    const midAndTail = Buffer.allocUnsafe(12);
    midAndTail.writeUInt32BE(0, 0); // extra_len = 0
    midAndTail.writeBigUInt64BE(BigInt(dataBuf.length), 4);

    chunks.push(head, pathBuf, midAndTail, dataBuf);
  }
  return Buffer.concat(chunks);
}

class BufferCursor {
  offset = 0;

  constructor(private readonly raw: Buffer) {}

  remaining(): number {
    return this.raw.length - this.offset;
  }

  readU8(): number {
    if (this.remaining() < 1) throw new Error("Truncated RMA1 archive entry kind");
    const val = this.raw[this.offset]!;
    this.offset += 1;
    return val;
  }

  readU32BE(): number {
    if (this.remaining() < 4) throw new Error("Truncated RMA1 archive u32");
    const val = this.raw.readUInt32BE(this.offset);
    this.offset += 4;
    return val;
  }

  readU64BE(): bigint {
    if (this.remaining() < 8) throw new Error("Truncated RMA1 archive u64");
    const val = this.raw.readBigUInt64BE(this.offset);
    this.offset += 8;
    return val;
  }

  readI64BE(): bigint {
    if (this.remaining() < 8) throw new Error("Truncated RMA1 archive i64");
    const val = this.raw.readBigInt64BE(this.offset);
    this.offset += 8;
    return val;
  }

  readSlice(length: number, budget: { remaining: number }): Buffer {
    if (length > budget.remaining) {
      throw new Error(`RMA1 archive payload exceeds budget (${length} > ${budget.remaining})`);
    }
    if (this.remaining() < length) {
      throw new Error("Truncated RMA1 archive segment");
    }
    const slice = Buffer.from(this.raw.subarray(this.offset, this.offset + length));
    this.offset += length;
    budget.remaining -= length;
    return slice;
  }
}

export function deserializeRma1Entries(
  raw: Buffer,
  maxTotalBytes = RMA1_MAX_ARCHIVE_BYTES,
): Rma1ArchiveEntry[] {
  const cap = Math.min(maxTotalBytes, RMA1_MAX_ARCHIVE_BYTES);
  const cursor = new BufferCursor(raw);
  if (cursor.remaining() < 4) {
    throw new Error("Truncated RMA1 archive magic");
  }
  const magic = raw.subarray(0, 4);
  cursor.offset = 4;
  if (!magic.equals(RMA1_MAGIC)) {
    throw new Error("Invalid RMA1 archive magic");
  }
  const count = cursor.readU32BE();
  const budget = { remaining: cap };
  const entries: Rma1ArchiveEntry[] = [];

  for (let i = 0; i < count; i += 1) {
    const tag = cursor.readU8();
    const mode = cursor.readU32BE() & 0o777;
    const mtimeSec = cursor.readI64BE();
    const pathLen = cursor.readU32BE();
    const pathBytes = cursor.readSlice(pathLen, budget);
    let rawRelPath: string;
    try {
      rawRelPath = UTF8_DECODER.decode(pathBytes);
    } catch (error) {
      throw new Error("Invalid UTF-8 path in RMA1 archive", { cause: error });
    }
    const relPath = validateRma1RelPath(rawRelPath);
    const extraLen = cursor.readU32BE();
    cursor.readSlice(extraLen, budget);
    const dataLenBig = cursor.readU64BE();
    if (dataLenBig > BigInt(budget.remaining)) {
      throw new Error(`RMA1 archive data exceeds budget (${dataLenBig} > ${budget.remaining})`);
    }
    const data = cursor.readSlice(Number(dataLenBig), budget);

    if (tag === KIND_SYMLINK) {
      throw new Error("Symlink entry rejected in RMA1 archive");
    }
    if (tag === KIND_DIR) {
      if (extraLen !== 0 || data.length !== 0) {
        throw new Error("RMA1 directory entry must have empty extra and data");
      }
      entries.push({ relPath, kind: "dir", mode, mtimeSec, data: Buffer.alloc(0) });
    } else if (tag === KIND_FILE) {
      if (extraLen !== 0) {
        throw new Error("RMA1 file entry must have empty extra");
      }
      entries.push({ relPath, kind: "file", mode, mtimeSec, data });
    } else {
      throw new Error(`Unknown RMA1 archive entry kind: ${tag}`);
    }
  }

  if (cursor.remaining() !== 0) {
    throw new Error("Trailing bytes in RMA1 archive");
  }
  return entries;
}

export function selectAdaptiveZstdLevelPureTs(
  queuedBytes: number,
  highWatermarkBytes: number,
): number {
  if (!Number.isFinite(highWatermarkBytes) || highWatermarkBytes <= 0) {
    return 3;
  }
  const queued = Number.isFinite(queuedBytes) && queuedBytes > 0 ? Math.floor(queuedBytes) : 0;
  const watermark = Math.floor(highWatermarkBytes);
  if (watermark <= 0) {
    return 3;
  }
  const ratio = Math.floor((queued * 100) / watermark);
  if (ratio < 25) return 3;
  if (ratio < 50) return 6;
  if (ratio < 80) return 9;
  return 12;
}

export function selectAdaptiveZstdLevel(queuedBytes: number, highWatermarkBytes: number): number {
  const nativeRes = nativeSelectAdaptiveZstdLevel(queuedBytes, highWatermarkBytes);
  if (nativeRes) {
    if (!nativeRes.ok) {
      throw new Error(nativeRes.error);
    }
    return nativeRes.value;
  }
  return selectAdaptiveZstdLevelPureTs(queuedBytes, highWatermarkBytes);
}

export function encodeRma1ZstdPureTs(
  entries: readonly Rma1ArchiveEntry[],
  level = 3,
  maxBytes = RMA1_MAX_ARCHIVE_BYTES,
): Buffer {
  const raw = serializeRma1Entries(entries, maxBytes);
  const clampedLevel = Math.max(1, Math.min(15, Math.trunc(level)));
  const zlib = getZstdLib();
  const params: Record<number, number> = {};
  if (zlib.constants.ZSTD_c_compressionLevel !== undefined) {
    params[zlib.constants.ZSTD_c_compressionLevel] = clampedLevel;
  }
  if (zlib.constants.ZSTD_c_enableLongDistanceMatching !== undefined) {
    params[zlib.constants.ZSTD_c_enableLongDistanceMatching] = 1;
  }
  if (zlib.constants.ZSTD_c_windowLog !== undefined) {
    params[zlib.constants.ZSTD_c_windowLog] = RMA1_LDM_WINDOW_LOG;
  }
  return Buffer.from(zlib.zstdCompressSync(raw, { params }));
}

function findSingleZstdFrameEnd(compressed: Uint8Array): number {
  const len = compressed.byteLength;
  if (len < 5) return -1;
  const magic =
    (compressed[0]! | (compressed[1]! << 8) | (compressed[2]! << 16) | (compressed[3]! << 24)) >>>
    0;
  if (magic !== 0xfd2fb528) return -1;
  let pos = 4;
  const fhd = compressed[pos++]!;
  const dictIdFlag = fhd & 0x03;
  const checksumFlag = (fhd >>> 2) & 0x01;
  const reservedBit = (fhd >>> 3) & 0x01;
  const singleSegment = (fhd >>> 5) & 0x01;
  const fcsFlag = (fhd >>> 6) & 0x03;
  if (reservedBit !== 0) return -1;
  if (singleSegment === 0) pos += 1;
  pos += [0, 1, 2, 4][dictIdFlag]!;
  if (fcsFlag === 0) {
    pos += singleSegment === 1 ? 1 : 0;
  } else {
    pos += [0, 2, 4, 8][fcsFlag]!;
  }
  if (pos > len) return -1;
  while (true) {
    if (pos + 3 > len) return -1;
    const bh = compressed[pos]! | (compressed[pos + 1]! << 8) | (compressed[pos + 2]! << 16);
    pos += 3;
    const lastBlock = bh & 0x01;
    const blockType = (bh >>> 1) & 0x03;
    const blockSize = bh >>> 3;
    if (blockType === 3) return -1;
    pos += blockType === 1 ? 1 : blockSize;
    if (pos > len) return -1;
    if (lastBlock === 1) break;
  }
  if (checksumFlag === 1) {
    pos += 4;
    if (pos > len) return -1;
  }
  return pos;
}

export function decodeRma1ZstdPureTs(
  compressed: Uint8Array,
  maxTotalBytes = RMA1_MAX_ARCHIVE_BYTES,
): Rma1ArchiveEntry[] {
  const cap = Math.min(maxTotalBytes, RMA1_MAX_ARCHIVE_BYTES);
  if (findSingleZstdFrameEnd(compressed) !== compressed.byteLength) {
    throw new Error(
      `Failed to decompress RMA1 Zstd archive within ${cap} byte limit: invalid or trailing Zstd frame bytes`,
    );
  }
  const zlib = getZstdLib();
  const params: Record<number, number> = {};
  if (zlib.constants.ZSTD_d_windowLogMax !== undefined) {
    params[zlib.constants.ZSTD_d_windowLogMax] = RMA1_LDM_WINDOW_LOG;
  }
  let raw: Buffer;
  try {
    raw = Buffer.from(zlib.zstdDecompressSync(compressed, { maxOutputLength: cap, params }));
  } catch (error) {
    throw new Error(`Failed to decompress RMA1 Zstd archive within ${cap} byte limit`, {
      cause: error,
    });
  }
  if (raw.length > cap) {
    throw new Error(`Decompressed RMA1 archive exceeds limit (${raw.length} > ${cap} bytes)`);
  }
  return deserializeRma1Entries(raw, cap);
}

export function encodeRma1Zstd(
  entries: readonly Rma1ArchiveEntry[],
  level = 3,
  maxBytes = RMA1_MAX_ARCHIVE_BYTES,
): Buffer {
  const payload = JSON.stringify({
    entries: entries.map((entry) => ({
      relPath: entry.relPath,
      kind: entry.kind,
      mode: entry.mode,
      mtimeSec: entry.mtimeSec.toString(),
      dataBase64: entry.kind === "dir" ? "" : entry.data.toString("base64"),
    })),
    level: Math.trunc(level),
    maxBytes: Math.min(maxBytes, RMA1_MAX_ARCHIVE_BYTES),
  });
  const nativeRes = nativeRma1Encode(payload);
  if (nativeRes) {
    if (!nativeRes.ok) {
      throw new Error(nativeRes.error);
    }
    return nativeRes.value;
  }
  return encodeRma1ZstdPureTs(entries, level, maxBytes);
}

export function decodeRma1Zstd(
  compressed: Uint8Array,
  maxTotalBytes = RMA1_MAX_ARCHIVE_BYTES,
): Rma1ArchiveEntry[] {
  const cap = Math.min(maxTotalBytes, RMA1_MAX_ARCHIVE_BYTES);
  const nativeRes = nativeRma1Decode(compressed, cap);
  if (nativeRes) {
    if (!nativeRes.ok) {
      throw new Error(nativeRes.error);
    }
    return nativeRes.value.map((entry) => ({
      relPath: entry.relPath,
      kind: entry.kind,
      mode: entry.mode,
      mtimeSec: BigInt(entry.mtimeSec),
      data: entry.kind === "dir" ? Buffer.alloc(0) : Buffer.from(entry.dataBase64, "base64"),
    }));
  }
  return decodeRma1ZstdPureTs(compressed, maxTotalBytes);
}

export async function verifyNoSymlinkEscape(
  rootRealPath: string,
  targetPath: string,
): Promise<void> {
  const rootClean = stripExtendedWinPrefix(rootRealPath);
  const targetClean = stripExtendedWinPrefix(targetPath);
  if (!isPathInsideRoot(rootClean, targetClean)) {
    throw new Error("Migration path escapes root directory");
  }
  const rel = path.relative(rootClean, targetClean);
  if (rel === ".." || rel.startsWith("../") || rel.startsWith("..\\") || path.isAbsolute(rel)) {
    throw new Error("Migration path escapes root directory");
  }
  const rootStat = await lstat(rootClean);
  if (rootStat.isSymbolicLink()) {
    throw new Error("Symlink or reparse point rejected in migration path");
  }
  const rootCanonical = stripExtendedWinPrefix(await realpath(rootClean));
  if (!rel) return;
  const parts = rel.split(/[\\/]+/u).filter((s) => s.length > 0 && s !== ".");
  let cursor = rootCanonical;
  for (const part of parts) {
    cursor = path.join(cursor, part);
    let st: Stats;
    try {
      st = await lstat(cursor);
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code === "ENOENT") break;
      throw error;
    }
    if (st.isSymbolicLink()) {
      throw new Error("Symlink or reparse point rejected in migration path");
    }
    const resolved = stripExtendedWinPrefix(await realpath(cursor));
    if (!isPathInsideRoot(rootCanonical, resolved)) {
      throw new Error("Migration path escapes root via symlink");
    }
  }
}

async function assertNotSymlinkIfPresent(targetPath: string, label: string): Promise<Stats | null> {
  let st: Stats;
  try {
    st = await lstat(targetPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code === "ENOENT") return null;
    throw error;
  }
  if (st.isSymbolicLink()) {
    throw new Error(`Symlink or reparse point rejected at ${label}`);
  }
  return st;
}

async function walkTreeForManifest(params: {
  rootRealPath: string;
  dirPath: string;
  prefix: string;
  maxBytes: number;
  state: {
    totalRawBytes: number;
    entries: Rma1ArchiveEntry[];
    manifest: ManifestDigestEntry[];
  };
}): Promise<void> {
  const { rootRealPath, dirPath, prefix, maxBytes, state } = params;
  const names = await readdir(dirPath);
  names.sort((a, b) => Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8")));

  for (const name of names) {
    if (isGitSegment(name)) {
      throw new Error("Refusing to migrate protected .git metadata");
    }
    const rel = prefix ? `${prefix}/${name}` : name;
    validateRma1RelPath(rel);
    const full = path.join(dirPath, name);
    await verifyNoSymlinkEscape(rootRealPath, full);
    const st = await lstat(full);
    if (st.isSymbolicLink()) {
      throw new Error("Symlink or reparse point rejected during migration scan");
    }
    const relByteLen = Buffer.byteLength(rel, "utf8");
    const mtimeSec = BigInt(Math.floor(st.mtimeMs / 1000));
    if (st.isDirectory()) {
      state.totalRawBytes += RMA1_ENTRY_OVERHEAD_BYTES + relByteLen;
      if (state.totalRawBytes > maxBytes) {
        throw new Error(`Migration archive exceeds budget (${maxBytes} bytes)`);
      }
      state.entries.push({
        relPath: rel,
        kind: "dir",
        mode: modeBitsFromStats(st, true),
        mtimeSec,
        data: Buffer.alloc(0),
      });
      await walkTreeForManifest({ rootRealPath, dirPath: full, prefix: rel, maxBytes, state });
    } else if (st.isFile()) {
      const overhead = RMA1_ENTRY_OVERHEAD_BYTES + relByteLen;
      if (state.totalRawBytes + overhead + st.size > maxBytes) {
        throw new Error(`Migration archive exceeds budget (${maxBytes} bytes)`);
      }
      const data = await readFile(full);
      state.totalRawBytes += overhead + data.length;
      if (state.totalRawBytes > maxBytes) {
        throw new Error(`Migration archive exceeds budget (${maxBytes} bytes)`);
      }
      state.entries.push({
        relPath: rel,
        kind: "file",
        mode: modeBitsFromStats(st, false),
        mtimeSec,
        data,
      });
      state.manifest.push({
        relPath: rel,
        size: data.length,
        xxh3Hex: xxh3_128Hex(data),
      });
    }
  }
}

export async function computeDirManifest(
  rootDir: string,
  options?: { readonly maxBytes?: number },
): Promise<DirectoryManifestResult> {
  const maxBytes = options?.maxBytes ?? RMA1_MAX_ARCHIVE_BYTES;
  const rootStat = await lstat(rootDir);
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new Error("Migration directory root must be a regular directory (not a symlink)");
  }
  const rootRealPath = stripExtendedWinPrefix(await realpath(rootDir));
  const state = {
    totalRawBytes: RMA1_HEADER_BYTES,
    entries: [] as Rma1ArchiveEntry[],
    manifest: [] as ManifestDigestEntry[],
  };
  await walkTreeForManifest({ rootRealPath, dirPath: rootRealPath, prefix: "", maxBytes, state });
  state.manifest.sort((a, b) =>
    Buffer.compare(Buffer.from(a.relPath, "utf8"), Buffer.from(b.relPath, "utf8")),
  );
  return {
    manifest: state.manifest,
    manifestXxh3Hex: computeAggregateManifestXxh3Hex(state.manifest),
    entries: state.entries,
    totalRawBytes: state.totalRawBytes,
  };
}

export async function unpackRma1EntriesToDir(
  stagingDir: string,
  entries: readonly Rma1ArchiveEntry[],
  budget: Rma1UnpackBudgetState,
): Promise<{ filesApplied: number; bytesApplied: number }> {
  await mkdir(stagingDir, { recursive: true });
  const stagingReal = stripExtendedWinPrefix(await realpath(stagingDir));
  let filesApplied = 0;
  let bytesApplied = 0;

  for (const entry of entries) {
    if ((entry.kind as string) === "symlink") {
      throw new Error("Symlink entry rejected during migration unpack");
    }
    const rel = validateRma1RelPath(entry.relPath);
    const entryCost =
      RMA1_ENTRY_OVERHEAD_BYTES + Buffer.byteLength(rel, "utf8") + entry.data.length;
    if (budget.usedBytes + entryCost > budget.maxBytes) {
      throw new Error(
        `Cumulative migration archive exceeds budget (${budget.usedBytes + entryCost} > ${budget.maxBytes} bytes)`,
      );
    }
    const target = path.join(stagingReal, ...rel.split("/"));
    await verifyNoSymlinkEscape(stagingReal, target);
    if (entry.kind === "dir") {
      await mkdir(target, { recursive: true });
      await ensureDirWritable(target);
      budget.stagedDirs.set(rel, entry.mode & 0o777);
    } else {
      const parent = path.dirname(target);
      await mkdir(parent, { recursive: true });
      await ensureDirWritable(parent);
      await writeFile(target, entry.data);
      await applyModeBits(target, entry.mode);
      filesApplied += 1;
      bytesApplied += entry.data.length;
    }
    budget.usedBytes += entryCost;
  }
  return { filesApplied, bytesApplied };
}

export async function applyDirModesBottomUp(
  stagingDir: string,
  stagedDirs: ReadonlyMap<string, number>,
): Promise<void> {
  if (process.platform === "win32" || stagedDirs.size === 0) {
    return;
  }
  const ordered = [...stagedDirs.entries()].sort((a, b) => b[0].length - a[0].length);
  for (const [rel, mode] of ordered) {
    const full = path.join(stagingDir, ...rel.split("/"));
    if (existsSync(full)) {
      await applyModeBits(full, mode);
    }
  }
}

export async function removeDirNoFollow(targetPath: string): Promise<void> {
  let st: Stats;
  try {
    st = await lstat(targetPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code === "ENOENT") return;
    throw error;
  }
  if (st.isSymbolicLink() || !st.isDirectory()) {
    await unlink(targetPath);
    return;
  }
  await ensureDirWritable(targetPath);
  const children = await readdir(targetPath);
  for (const name of children) {
    await removeDirNoFollow(path.join(targetPath, name));
  }
  await rmdir(targetPath);
}

async function copyTreeNoFollow(src: string, dst: string): Promise<void> {
  await mkdir(dst, { recursive: true });
  for (const name of await readdir(src)) {
    const full = path.join(src, name);
    const st = await lstat(full);
    if (st.isSymbolicLink()) {
      throw new Error("Symlink or reparse point rejected during migration swap");
    }
    const target = path.join(dst, name);
    if (st.isDirectory()) {
      await copyTreeNoFollow(full, target);
      await applyModeBits(target, modeBitsFromStats(st, true));
    } else if (st.isFile()) {
      await copyFile(full, target);
      await applyModeBits(target, modeBitsFromStats(st, false));
    }
  }
}

export async function swapDirAtomicLocal(stagingDir: string, destDir: string): Promise<void> {
  const destParent = path.dirname(destDir);
  await assertNotSymlinkIfPresent(destParent, "migration destination parent");
  await mkdir(destParent, { recursive: true });
  const parentStat = await assertNotSymlinkIfPresent(destParent, "migration destination parent");
  if (!parentStat || !parentStat.isDirectory()) {
    throw new Error("Migration destination parent must be a regular directory");
  }
  await assertNotSymlinkIfPresent(destDir, "migration destination");

  const sameParent =
    path.resolve(path.dirname(stagingDir)).toLowerCase() === path.resolve(destParent).toLowerCase();
  const suffix = `${process.pid}-${randomBytes(6).toString("hex")}`;
  let effectiveStage = stagingDir;
  let copiedStage: string | null = null;
  if (!sameParent) {
    copiedStage = path.join(destParent, `.mig-xchg-${suffix}`);
    try {
      await copyTreeNoFollow(stagingDir, copiedStage);
    } catch (error) {
      await removeDirNoFollow(copiedStage).catch(() => {});
      throw error;
    }
    effectiveStage = copiedStage;
  }

  let backupDir: string | null = null;
  let destStat: Stats | null;
  try {
    destStat = await assertNotSymlinkIfPresent(destDir, "migration destination");
  } catch (error) {
    if (copiedStage) await removeDirNoFollow(copiedStage).catch(() => {});
    throw error;
  }
  if (destStat !== null) {
    backupDir = path.join(destParent, `.mig-bak-${suffix}`);
    try {
      await rename(destDir, backupDir);
    } catch (error) {
      if (copiedStage) await removeDirNoFollow(copiedStage).catch(() => {});
      throw error;
    }
  }

  try {
    await rename(effectiveStage, destDir);
  } catch (error) {
    if (backupDir) {
      await rename(backupDir, destDir).catch(() => {});
    }
    if (copiedStage) {
      await removeDirNoFollow(copiedStage).catch(() => {});
    }
    throw error;
  }

  if (backupDir) {
    await removeDirNoFollow(backupDir).catch(() => {});
  }
  if (copiedStage) {
    await removeDirNoFollow(stagingDir).catch(() => {});
  }
}
