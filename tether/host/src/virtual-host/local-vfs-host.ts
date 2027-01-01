import { randomBytes } from "node:crypto";
import { existsSync, realpathSync, watch, type FSWatcher, type Stats } from "node:fs";
import {
  lstat,
  mkdir,
  open,
  readdir,
  realpath,
  rename,
  rm,
  rmdir,
  stat,
  unlink,
} from "node:fs/promises";
import path from "node:path";
import { evaluateSyncRoute, type SyncRulePatch } from "../routing/sync-policy.js";
import {
  RTMUX_OP,
  type RtmuxClient,
  type RtmuxReverseVfsRequest,
  type RtmuxReverseVfsResponse,
  type RtmuxVfsAttrWire,
  type RtmuxVfsCloseRequest,
  type RtmuxVfsCloseResponse,
  type RtmuxVfsDirEntryWire,
  type RtmuxVfsFsRequest,
  type RtmuxVfsFsResponse,
  type RtmuxVfsGetAttrRequest,
  type RtmuxVfsGetAttrResponse,
  type RtmuxVfsLookupRequest,
  type RtmuxVfsLookupResponse,
  type RtmuxVfsOpenRequest,
  type RtmuxVfsOpenResponse,
  type RtmuxVfsReadChunkRequest,
  type RtmuxVfsReadChunkResponse,
  type RtmuxVfsReadDirRequest,
  type RtmuxVfsReadDirResponse,
  type RtmuxVfsWriteChunkRequest,
  type RtmuxVfsWriteChunkResponse,
} from "../transport/mux-client.js";

export const DEFAULT_LOCAL_VFS_MAX_FILE_BYTES = 32 * 1024 * 1024;
const DEFAULT_MAX_READ_CHUNK_BYTES = 32 * 1024 * 1024;
const DEFAULT_MAX_OPEN_HANDLES = 4096;
const DEFAULT_WATCH_DEBOUNCE_MS = 40;
const TEMP_FILE_PREFIX = ".tmp-vfs-";
const U32_MAX = 0xffff_ffff;

const ERRNO_ENOENT = 2;
const ERRNO_EIO = 5;
const ERRNO_EBADF = 9;
const ERRNO_EACCES = 13;
const ERRNO_EEXIST = 17;
const ERRNO_EXDEV = 18;
const ERRNO_ENOTDIR = 20;
const ERRNO_EISDIR = 21;
const ERRNO_EINVAL = 22;
const ERRNO_EMFILE = 24;
const ERRNO_EFBIG = 27;
const ERRNO_EROFS = 30;
const ERRNO_ENOTEMPTY = 39;

const CONTROL_CHAR_RE = /\p{Cc}/u;
const RESERVED_WIN_NAMES = new Set([
  "CON",
  "PRN",
  "AUX",
  "NUL",
  "COM1",
  "COM2",
  "COM3",
  "COM4",
  "COM5",
  "COM6",
  "COM7",
  "COM8",
  "COM9",
  "LPT1",
  "LPT2",
  "LPT3",
  "LPT4",
  "LPT5",
  "LPT6",
  "LPT7",
  "LPT8",
  "LPT9",
]);

export type LocalVfsParentMode = "repo_only" | "virtual_parent" | "virtual_sandbox" | "real_parent";

export interface LocalVfsHostOptions {
  readonly mode: LocalVfsParentMode;
  readonly localRepoRoot: string;
  readonly localParentRoot?: string;
  readonly localSidecarRoot?: string;
  readonly repoName?: string;
  readonly siblingWhitelist?: readonly string[];
  readonly syncPolicy?: SyncRulePatch;
  readonly patches?: readonly SyncRulePatch[];
  readonly enabledPresetIds?: readonly string[];
  readonly caseInsensitive?: boolean;
  readonly maxFileBytes?: number;
  readonly maxReadChunkBytes?: number;
  readonly maxOpenHandles?: number;
  readonly watchDebounceMs?: number;
  readonly readOnly?: boolean;
}

type AuthorizedTarget =
  | { readonly kind: "virtual_root" }
  | { readonly kind: "not_exposed" }
  | {
      readonly kind: "sibling";
      readonly siblingName: string;
      readonly innerRel: string;
      readonly policyPaths: readonly string[];
      readonly relPath: string;
    }
  | {
      readonly kind: "mapped";
      readonly rootRealPath: string;
      readonly hostPath: string;
      readonly policyPaths: readonly string[];
      readonly relPath: string;
      readonly isSidecar?: boolean;
    };

type BoundaryResult =
  | { readonly status: "escape" }
  | { readonly status: "not_dir"; readonly realPath: string; readonly realRelPosix: string }
  | {
      readonly status: "ok";
      readonly exists: boolean;
      readonly stat: Stats | null;
      readonly realPath: string;
      readonly realRelPosix: string;
    };

interface OpenHandleRecord {
  readonly handleId: number;
  relPath: string;
}

interface WatchedRootSpec {
  readonly dir: string;
  readonly prefix: string;
  readonly recursive: boolean;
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

function normalizeComparablePath(value: string, caseInsensitive: boolean): string {
  const resolved =
    process.platform === "win32"
      ? path.win32.resolve(stripExtendedWinPrefix(value))
      : path.posix.resolve(value);
  return caseInsensitive || process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

function isSameCanonicalPath(a: string, b: string, caseInsensitive: boolean): boolean {
  return (
    normalizeComparablePath(a, caseInsensitive) === normalizeComparablePath(b, caseInsensitive)
  );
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

function relativePosixFromRoot(rootRealPath: string, candidate: string): string {
  const rel = path.relative(
    stripExtendedWinPrefix(rootRealPath),
    stripExtendedWinPrefix(candidate),
  );
  if (!rel) return "";
  return rel.replaceAll("\\", "/");
}

function isInvalidSegment(segment: string): boolean {
  if (
    !segment ||
    segment === "." ||
    segment === ".." ||
    segment.includes("/") ||
    segment.includes("\\") ||
    segment.includes(":") ||
    segment.includes("\0") ||
    CONTROL_CHAR_RE.test(segment)
  ) {
    return true;
  }
  if (segment.endsWith(".") || segment.endsWith(" ")) {
    return true;
  }
  const baseName = segment.split(".")[0]?.toUpperCase() ?? "";
  return RESERVED_WIN_NAMES.has(baseName);
}

function normalizeVfsRelPath(raw: string): string | null {
  if (raw === "") return "";
  if (
    raw.startsWith("/") ||
    raw.startsWith("\\") ||
    raw.includes("\\") ||
    raw.includes(":") ||
    raw.includes("\0") ||
    CONTROL_CHAR_RE.test(raw)
  ) {
    return null;
  }
  const trimmed = raw.endsWith("/") ? raw.slice(0, -1) : raw;
  if (!trimmed) return "";
  const segments = trimmed.split("/");
  for (const seg of segments) {
    if (isInvalidSegment(seg)) {
      return null;
    }
  }
  return segments.join("/");
}

function validateTopLevelName(raw: string, label: string): string {
  if (isInvalidSegment(raw)) {
    throw new Error(`Invalid ${label}: ${JSON.stringify(raw)}`);
  }
  return raw;
}

function isEnoent(error: unknown): boolean {
  return (error as NodeJS.ErrnoException)?.code === "ENOENT";
}

function fsErrorToErrno(error: unknown): number {
  const code = (error as NodeJS.ErrnoException)?.code;
  if (code === "ENOENT") return ERRNO_ENOENT;
  if (code === "EACCES" || code === "EPERM") return ERRNO_EACCES;
  if (code === "EEXIST") return ERRNO_EEXIST;
  if (code === "ENOTEMPTY") return ERRNO_ENOTEMPTY;
  if (code === "EMFILE") return ERRNO_EMFILE;
  if (code === "EISDIR") return ERRNO_EISDIR;
  if (code === "ENOTDIR") return ERRNO_ENOTDIR;
  if (code === "EINVAL") return ERRNO_EINVAL;
  if (code === "EFBIG") return ERRNO_EFBIG;
  return ERRNO_EIO;
}

function isBase64WithinByteLimit(raw: string, maxBytes: number): boolean {
  const maxChars = Math.ceil(maxBytes / 3) * 4;
  if (raw.length > maxChars) {
    let nonWs = 0;
    for (let i = 0; i < raw.length; i += 1) {
      const code = raw.charCodeAt(i);
      if (code === 0x20 || code === 0x0a || code === 0x0d || code === 0x09) continue;
      nonWs += 1;
      if (nonWs > maxChars) return false;
    }
  }
  return true;
}

function appendPosixSegments(root: string, relPosix: string): string {
  if (!relPosix) return root;
  return path.join(root, ...relPosix.split("/"));
}

function joinPosixRel(parent: string, child: string): string {
  return parent ? `${parent}/${child}` : child;
}

function canonicalExistingOrResolved(targetPath: string): string {
  let current = path.resolve(targetPath);
  const tail: string[] = [];
  while (true) {
    try {
      const canonicalBase = stripExtendedWinPrefix(realpathSync.native(current));
      return tail.length === 0 ? canonicalBase : path.join(canonicalBase, ...tail.toReversed());
    } catch {
      const parent = path.dirname(current);
      if (parent === current) {
        return stripExtendedWinPrefix(path.resolve(targetPath));
      }
      tail.push(path.basename(current));
      current = parent;
    }
  }
}

async function resolveExistingRealParent(
  rootRealPath: string,
  segments: readonly string[],
): Promise<string | null> {
  let cursor = rootRealPath;
  for (const seg of segments) {
    const next = path.join(cursor, seg);
    if (!existsSync(next)) {
      break;
    }
    try {
      const resolved = stripExtendedWinPrefix(await realpath(next));
      if (!isPathInsideRoot(rootRealPath, resolved)) {
        return null;
      }
      cursor = resolved;
    } catch {
      return null;
    }
  }
  return cursor;
}

async function verifyBoundaryAndResolveReal(
  rootRealPath: string,
  hostPath: string,
): Promise<BoundaryResult> {
  if (!isPathInsideRoot(rootRealPath, hostPath)) {
    return { status: "escape" };
  }
  const relRaw = path.relative(
    stripExtendedWinPrefix(rootRealPath),
    stripExtendedWinPrefix(hostPath),
  );
  if (!relRaw) {
    const rootStat = await lstat(rootRealPath);
    return {
      status: "ok",
      exists: true,
      stat: rootStat,
      realPath: rootRealPath,
      realRelPosix: "",
    };
  }
  const segments = relRaw.split(/[\\/]+/u).filter((s) => s.length > 0 && s !== ".");
  let cursor = rootRealPath;
  let lastStat: Stats | null = null;

  for (let i = 0; i < segments.length; i += 1) {
    if (lastStat !== null && !lastStat.isDirectory()) {
      return {
        status: "not_dir",
        realPath: cursor,
        realRelPosix: relativePosixFromRoot(rootRealPath, cursor),
      };
    }
    const seg = segments[i]!;
    const candidate = path.join(cursor, seg);
    let entryStat: Stats;
    try {
      entryStat = await lstat(candidate);
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code === "ENOTDIR") {
        return {
          status: "not_dir",
          realPath: cursor,
          realRelPosix: relativePosixFromRoot(rootRealPath, cursor),
        };
      }
      if (!isEnoent(error)) {
        return { status: "escape" };
      }
      const existingAncestor = await resolveExistingRealParent(rootRealPath, segments.slice(0, i));
      if (!existingAncestor) {
        return { status: "escape" };
      }
      const missingTail = segments.slice(i);
      const projected = path.join(existingAncestor, ...missingTail);
      return {
        status: "ok",
        exists: false,
        stat: null,
        realPath: projected,
        realRelPosix: relativePosixFromRoot(rootRealPath, projected),
      };
    }

    if (entryStat.isSymbolicLink()) {
      let targetReal: string;
      try {
        targetReal = stripExtendedWinPrefix(await realpath(candidate));
      } catch {
        return { status: "escape" };
      }
      if (!isPathInsideRoot(rootRealPath, targetReal)) {
        return { status: "escape" };
      }
      cursor = targetReal;
      lastStat = await stat(targetReal).catch(() => entryStat);
      continue;
    }
    cursor = candidate;
    lastStat = entryStat;
  }

  let finalReal: string;
  try {
    finalReal = stripExtendedWinPrefix(await realpath(cursor));
  } catch {
    return { status: "escape" };
  }
  if (!isPathInsideRoot(rootRealPath, finalReal)) {
    return { status: "escape" };
  }
  return {
    status: "ok",
    exists: true,
    stat: lastStat ?? (await stat(finalReal)),
    realPath: finalReal,
    realRelPosix: relativePosixFromRoot(rootRealPath, finalReal),
  };
}

function normalizeMode(mode: LocalVfsParentMode): "repo_only" | "virtual_parent" | "real_parent" {
  if (mode === "virtual_sandbox") return "virtual_parent";
  return mode;
}

export function readModeBits(
  fileStat: Stats,
  platform: NodeJS.Platform = process.platform,
): number {
  const raw = fileStat.mode & 0o777;
  if (platform === "win32" && fileStat.isDirectory()) {
    return raw | ((raw & 0o444) >>> 2);
  }
  return raw;
}

export class LocalVfsHost {
  private readonly mode: "repo_only" | "virtual_parent" | "real_parent";
  private readonly repoRootReal: string;
  private readonly parentRootReal: string;
  private readonly sidecarRootReal: string | null;
  private readonly repoName: string;
  private readonly repoNameFolded: string;
  private readonly repoDirNameFolded: string;
  private readonly repoAliasedInRealParent: boolean;
  private readonly siblingWhitelist: ReadonlySet<string>;
  private readonly siblingByKey: ReadonlyMap<string, string>;
  private readonly syncPolicy: SyncRulePatch | undefined;
  private readonly syncPatches: readonly SyncRulePatch[] | undefined;
  private readonly enabledPresetIds: readonly string[] | undefined;
  private readonly caseInsensitive: boolean;
  private readonly maxFileBytes: number;
  private readonly maxReadChunkBytes: number;
  private readonly maxOpenHandles: number;
  private readonly watchDebounceMs: number;
  private readonly readOnly: boolean;

  private readonly inodeByKey = new Map<string, number>();
  private readonly openHandles = new Map<number, OpenHandleRecord>();
  private readonly watchers: FSWatcher[] = [];
  private sidecarWatched = false;
  private readonly debounceTimers = new Map<string, ReturnType<typeof setTimeout>>();
  private nextInode = 2;
  private nextHandleId = 1;
  private revision = 1;
  private attachedClient: RtmuxClient | null = null;
  private detachVfsHandler: (() => void) | null = null;
  private detachCloseHandler: (() => void) | null = null;
  private closed = false;

  constructor(options: LocalVfsHostOptions) {
    this.mode = normalizeMode(options.mode);
    this.repoRootReal = canonicalExistingOrResolved(options.localRepoRoot);
    this.parentRootReal = canonicalExistingOrResolved(
      options.localParentRoot ?? path.dirname(this.repoRootReal),
    );
    this.sidecarRootReal = options.localSidecarRoot
      ? canonicalExistingOrResolved(options.localSidecarRoot)
      : null;
    this.caseInsensitive =
      options.caseInsensitive ?? (process.platform === "win32" || process.platform === "darwin");
    this.repoName = validateTopLevelName(
      options.repoName ?? path.basename(this.repoRootReal),
      "repoName",
    );
    this.repoNameFolded = this.foldKey(this.repoName);
    this.repoDirNameFolded = this.foldKey(path.basename(this.repoRootReal));
    this.repoAliasedInRealParent =
      this.mode === "real_parent" && this.repoNameFolded !== this.repoDirNameFolded;
    const whitelist = new Set<string>();
    const sibMap = new Map<string, string>();
    for (const item of options.siblingWhitelist ?? []) {
      const valid = validateTopLevelName(item, "siblingWhitelist entry");
      whitelist.add(valid);
      const folded = this.foldKey(valid);
      if (!sibMap.has(folded)) {
        sibMap.set(folded, valid);
      }
    }
    this.siblingWhitelist = whitelist;
    this.siblingByKey = sibMap;
    this.syncPolicy = options.syncPolicy;
    this.syncPatches = options.patches;
    this.enabledPresetIds = options.enabledPresetIds;
    this.maxFileBytes = options.maxFileBytes ?? DEFAULT_LOCAL_VFS_MAX_FILE_BYTES;
    this.maxReadChunkBytes = options.maxReadChunkBytes ?? DEFAULT_MAX_READ_CHUNK_BYTES;
    this.maxOpenHandles = Math.max(1, options.maxOpenHandles ?? DEFAULT_MAX_OPEN_HANDLES);
    this.watchDebounceMs = options.watchDebounceMs ?? DEFAULT_WATCH_DEBOUNCE_MS;
    this.readOnly = options.readOnly === true;
  }

  private foldKey(name: string): string {
    return this.caseInsensitive ? name.toLowerCase() : name;
  }

  isClosed(): boolean {
    return this.closed;
  }

  activeWatcherCount(): number {
    return this.watchers.length;
  }

  openHandleCount(): number {
    return this.openHandles.size;
  }

  attach(client: RtmuxClient): () => void {
    if (this.closed) {
      throw new Error("LocalVfsHost is closed");
    }
    this.detach();
    this.attachedClient = client;
    this.detachVfsHandler = client.onVfsRequest((req) => this.handleRequest(req));
    this.detachCloseHandler = client.onClose(() => {
      this.close();
    });
    this.startWatchers();
    return () => {
      if (this.attachedClient === client) {
        this.detach();
      }
    };
  }

  private detach(): void {
    this.detachVfsHandler?.();
    this.detachVfsHandler = null;
    this.detachCloseHandler?.();
    this.detachCloseHandler = null;
    this.attachedClient = null;
    this.stopWatchers();
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.detach();
    this.openHandles.clear();
  }

  private allocInode(key: string): number {
    if (key === "") return 1;
    const existing = this.inodeByKey.get(key);
    if (existing !== undefined) return existing;
    const next = this.nextInode;
    this.nextInode += 1;
    this.inodeByKey.set(key, next);
    return next;
  }

  private buildAttr(key: string, fileStat: Stats, rev?: number): RtmuxVfsAttrWire {
    const rawMode = readModeBits(fileStat);
    return {
      inode: this.allocInode(key),
      isDir: fileStat.isDirectory(),
      size: fileStat.isDirectory() ? 0 : fileStat.size,
      mode: this.readOnly ? rawMode & ~0o222 : rawMode,
      mtimeSec: Math.floor(fileStat.mtimeMs / 1000),
      rev: rev ?? this.revision,
    };
  }

  private buildSyntheticRootAttr(): RtmuxVfsAttrWire {
    return {
      inode: 1,
      isDir: true,
      size: 0,
      mode: this.readOnly ? 0o555 : 0o755,
      mtimeSec: 0,
      rev: this.revision,
    };
  }

  private isPathHidden(candidatePath: string, isDirectory: boolean): boolean {
    if (!candidatePath) return false;
    try {
      const mode = evaluateSyncRoute(candidatePath, {
        isDirectory,
        caseInsensitive: this.caseInsensitive,
        ...(this.enabledPresetIds !== undefined ? { enabledPresetIds: this.enabledPresetIds } : {}),
        ...(this.syncPatches !== undefined ? { patches: this.syncPatches } : {}),
        ...(this.syncPolicy !== undefined ? { patch: this.syncPolicy } : {}),
      });
      return mode === "localPrivate";
    } catch {
      return true;
    }
  }

  private isHiddenByPolicy(
    policyPaths: readonly string[],
    isDirectory: boolean,
    realRelPosix?: string,
  ): boolean {
    for (const candidate of policyPaths) {
      if (this.isPathHidden(candidate, isDirectory)) {
        return true;
      }
    }
    if (realRelPosix && this.isPathHidden(realRelPosix, isDirectory)) {
      return true;
    }
    return false;
  }

  private resolveRealParentTarget(relPath: string): AuthorizedTarget {
    const slashIdx = relPath.indexOf("/");
    const topName = slashIdx === -1 ? relPath : relPath.slice(0, slashIdx);
    const innerRel = slashIdx === -1 ? "" : relPath.slice(slashIdx + 1);
    const foldedTop = this.foldKey(topName);
    if (this.repoAliasedInRealParent && relPath) {
      if (foldedTop === this.repoNameFolded) {
        return {
          kind: "mapped",
          rootRealPath: this.repoRootReal,
          hostPath: appendPosixSegments(this.repoRootReal, innerRel),
          policyPaths: innerRel ? [relPath, innerRel] : [relPath],
          relPath,
        };
      }
      if (foldedTop === this.repoDirNameFolded) {
        return { kind: "not_exposed" };
      }
    }
    const policyPaths: string[] = [];
    if (relPath) policyPaths.push(relPath);
    if (slashIdx !== -1 && foldedTop === this.repoNameFolded) {
      policyPaths.push(innerRel);
    }
    return {
      kind: "mapped",
      rootRealPath: this.parentRootReal,
      hostPath: appendPosixSegments(this.parentRootReal, relPath),
      policyPaths,
      relPath,
    };
  }

  private resolveAuthorizedTarget(relPath: string): AuthorizedTarget {
    if (this.mode === "repo_only") {
      return {
        kind: "mapped",
        rootRealPath: this.repoRootReal,
        hostPath: appendPosixSegments(this.repoRootReal, relPath),
        policyPaths: relPath ? [relPath] : [],
        relPath,
      };
    }
    if (this.mode === "real_parent") {
      return this.resolveRealParentTarget(relPath);
    }
    if (!relPath) {
      return { kind: "virtual_root" };
    }
    const slashIdx = relPath.indexOf("/");
    const topName = slashIdx === -1 ? relPath : relPath.slice(0, slashIdx);
    const innerRel = slashIdx === -1 ? "" : relPath.slice(slashIdx + 1);
    const foldedTop = this.foldKey(topName);
    if (foldedTop === this.repoNameFolded) {
      return {
        kind: "mapped",
        rootRealPath: this.repoRootReal,
        hostPath: appendPosixSegments(this.repoRootReal, innerRel),
        policyPaths: innerRel ? [innerRel] : [],
        relPath,
      };
    }
    const canonicalSibling = this.siblingByKey.get(foldedTop);
    if (canonicalSibling !== undefined) {
      return {
        kind: "sibling",
        siblingName: canonicalSibling,
        innerRel,
        policyPaths: [relPath],
        relPath,
      };
    }
    if (this.sidecarRootReal) {
      return {
        kind: "mapped",
        rootRealPath: this.sidecarRootReal,
        hostPath: appendPosixSegments(this.sidecarRootReal, relPath),
        policyPaths: [relPath],
        relPath,
        isSidecar: true,
      };
    }
    return { kind: "not_exposed" };
  }

  private collectPolicyPaths(basePaths: readonly string[], candidatePath: string): string[] {
    if (!isPathInsideRoot(this.repoRootReal, candidatePath)) {
      return [...basePaths];
    }
    const repoRel = relativePosixFromRoot(this.repoRootReal, candidatePath);
    if (!repoRel || basePaths.includes(repoRel)) {
      return [...basePaths];
    }
    return [...basePaths, repoRel];
  }

  private async resolveMappedTarget(
    target: AuthorizedTarget,
  ): Promise<
    | { readonly kind: "virtual_root" }
    | { readonly kind: "not_found" }
    | { readonly kind: "escape" }
    | { readonly kind: "mapped"; readonly mapped: Extract<AuthorizedTarget, { kind: "mapped" }> }
  > {
    if (target.kind === "virtual_root") return { kind: "virtual_root" };
    if (target.kind === "not_exposed") return { kind: "not_found" };
    if (target.kind === "mapped") return { kind: "mapped", mapped: target };
    const siblingHostPath = path.join(this.parentRootReal, target.siblingName);
    try {
      await lstat(siblingHostPath);
    } catch (error) {
      return isEnoent(error) ? { kind: "not_found" } : { kind: "escape" };
    }
    let siblingReal: string;
    try {
      siblingReal = stripExtendedWinPrefix(await realpath(siblingHostPath));
    } catch {
      return { kind: "escape" };
    }
    if (!isPathInsideRoot(this.parentRootReal, siblingReal)) {
      return { kind: "escape" };
    }
    return {
      kind: "mapped",
      mapped: {
        kind: "mapped",
        rootRealPath: siblingReal,
        hostPath: appendPosixSegments(siblingReal, target.innerRel),
        policyPaths: target.policyPaths,
        relPath: target.relPath,
      },
    };
  }

  private async inspectTarget(rawPath: string): Promise<
    | { readonly kind: "virtual_root" }
    | { readonly kind: "invalid" }
    | { readonly kind: "not_found" }
    | { readonly kind: "not_dir" }
    | { readonly kind: "escape" }
    | {
        readonly kind: "ok";
        readonly target: Extract<AuthorizedTarget, { kind: "mapped" }>;
        readonly boundary: Extract<BoundaryResult, { status: "ok" }>;
      }
  > {
    const relPath = normalizeVfsRelPath(rawPath);
    if (relPath === null) {
      return { kind: "invalid" };
    }
    const resolved = await this.resolveMappedTarget(this.resolveAuthorizedTarget(relPath));
    if (resolved.kind !== "mapped") {
      return resolved;
    }
    const target = resolved.mapped;
    const prePaths = this.collectPolicyPaths(target.policyPaths, target.hostPath);
    if (this.isHiddenByPolicy(prePaths, false)) {
      return { kind: "not_found" };
    }
    const boundary = await verifyBoundaryAndResolveReal(target.rootRealPath, target.hostPath);
    if (boundary.status === "escape") {
      return { kind: "escape" };
    }
    const allPaths = this.collectPolicyPaths(prePaths, boundary.realPath);
    if (boundary.status === "not_dir") {
      if (
        this.isHiddenByPolicy(allPaths, false, boundary.realRelPosix) ||
        this.isHiddenByPolicy(allPaths, true, boundary.realRelPosix)
      ) {
        return { kind: "not_found" };
      }
      return { kind: "not_dir" };
    }
    if (!boundary.exists) {
      if (
        this.isHiddenByPolicy(allPaths, false, boundary.realRelPosix) ||
        this.isHiddenByPolicy(allPaths, true, boundary.realRelPosix)
      ) {
        return { kind: "not_found" };
      }
      return { kind: "ok", target, boundary };
    }
    const isDir = Boolean(boundary.stat?.isDirectory());
    if (this.isHiddenByPolicy(allPaths, isDir, boundary.realRelPosix)) {
      return { kind: "not_found" };
    }
    return { kind: "ok", target, boundary };
  }

  async handleRequest(request: RtmuxReverseVfsRequest): Promise<RtmuxReverseVfsResponse> {
    switch (request.op) {
      case RTMUX_OP.LOOKUP:
        return this.handleLookup(request.payload);
      case RTMUX_OP.GET_ATTR:
        return this.handleGetAttr(request.payload);
      case RTMUX_OP.READ_DIR:
        return this.handleReadDir(request.payload);
      case RTMUX_OP.OPEN:
        return this.handleOpen(request.payload);
      case RTMUX_OP.READ_CHUNK:
        return this.handleReadChunk(request.payload);
      case RTMUX_OP.WRITE_CHUNK:
        return this.handleWriteChunk(request.payload);
      case RTMUX_OP.CLOSE:
        return this.handleClose(request.payload);
      case RTMUX_OP.FS_REQ:
        return this.handleFsReq(request.payload);
    }
  }

  private async handleLookup(req: RtmuxVfsLookupRequest): Promise<RtmuxVfsLookupResponse> {
    const inspected = await this.inspectTarget(req.path);
    if (inspected.kind === "virtual_root") {
      return { ok: true, attr: this.buildSyntheticRootAttr(), negative: false };
    }
    if (inspected.kind === "invalid") {
      return { ok: false, negative: false, errno: ERRNO_EINVAL, error: "Invalid VFS path" };
    }
    if (inspected.kind === "not_dir") {
      return { ok: false, negative: false, errno: ERRNO_ENOTDIR };
    }
    if (inspected.kind === "escape") {
      return {
        ok: false,
        negative: false,
        errno: ERRNO_EACCES,
        error: "Path escapes authorized root",
      };
    }
    if (inspected.kind === "not_found" || !inspected.boundary.exists || !inspected.boundary.stat) {
      return { ok: false, negative: true, errno: ERRNO_ENOENT };
    }
    return {
      ok: true,
      attr: this.buildAttr(inspected.target.relPath, inspected.boundary.stat),
      negative: false,
    };
  }

  private async handleGetAttr(req: RtmuxVfsGetAttrRequest): Promise<RtmuxVfsGetAttrResponse> {
    const inspected = await this.inspectTarget(req.path);
    if (inspected.kind === "virtual_root") {
      return { ok: true, attr: this.buildSyntheticRootAttr() };
    }
    if (inspected.kind === "invalid") {
      return { ok: false, errno: ERRNO_EINVAL, error: "Invalid VFS path" };
    }
    if (inspected.kind === "not_dir") {
      return { ok: false, errno: ERRNO_ENOTDIR };
    }
    if (inspected.kind === "escape") {
      return { ok: false, errno: ERRNO_EACCES, error: "Path escapes authorized root" };
    }
    if (inspected.kind === "not_found" || !inspected.boundary.exists || !inspected.boundary.stat) {
      return { ok: false, errno: ERRNO_ENOENT };
    }
    return {
      ok: true,
      attr: this.buildAttr(inspected.target.relPath, inspected.boundary.stat),
    };
  }

  private async readVirtualRootEntries(): Promise<RtmuxVfsDirEntryWire[]> {
    const entries: RtmuxVfsDirEntryWire[] = [];
    const seen = new Set<string>();
    const pushIfPresent = async (name: string) => {
      const key = this.foldKey(name);
      if (seen.has(key)) return;
      const item = await this.inspectTarget(name);
      if (item.kind === "ok" && item.boundary.exists && item.boundary.stat) {
        seen.add(key);
        entries.push({ name, attr: this.buildAttr(name, item.boundary.stat) });
      }
    };
    await pushIfPresent(this.repoName);
    for (const sibling of this.siblingWhitelist) {
      await pushIfPresent(sibling);
    }
    if (this.sidecarRootReal && existsSync(this.sidecarRootReal)) {
      const sidecarNames = await readdir(this.sidecarRootReal).catch(() => [] as string[]);
      for (const name of sidecarNames) {
        if (name.startsWith(TEMP_FILE_PREFIX)) continue;
        await pushIfPresent(name);
      }
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    return entries;
  }

  private async handleReadDir(req: RtmuxVfsReadDirRequest): Promise<RtmuxVfsReadDirResponse> {
    const inspected = await this.inspectTarget(req.path);
    if (inspected.kind === "virtual_root") {
      return {
        ok: true,
        dirAttr: this.buildSyntheticRootAttr(),
        entries: await this.readVirtualRootEntries(),
        complete: true,
      };
    }
    if (inspected.kind === "invalid") {
      return {
        ok: false,
        entries: [],
        complete: false,
        errno: ERRNO_EINVAL,
        error: "Invalid path",
      };
    }
    if (inspected.kind === "not_dir") {
      return { ok: false, entries: [], complete: false, errno: ERRNO_ENOTDIR };
    }
    if (inspected.kind === "escape") {
      return {
        ok: false,
        entries: [],
        complete: false,
        errno: ERRNO_EACCES,
        error: "Path escapes authorized root",
      };
    }
    if (inspected.kind === "not_found" || !inspected.boundary.exists || !inspected.boundary.stat) {
      return { ok: false, entries: [], complete: false, errno: ERRNO_ENOENT };
    }
    if (!inspected.boundary.stat.isDirectory()) {
      return { ok: false, entries: [], complete: false, errno: ERRNO_ENOTDIR };
    }
    const dirents = await readdir(inspected.boundary.realPath);
    const entries: RtmuxVfsDirEntryWire[] = [];
    const seenNames = new Set<string>();
    const isAliasedRealRoot = this.repoAliasedInRealParent && inspected.target.relPath === "";
    for (const rawName of dirents) {
      if (rawName.startsWith(TEMP_FILE_PREFIX)) continue;
      const name =
        isAliasedRealRoot && this.foldKey(rawName) === this.repoDirNameFolded
          ? this.repoName
          : rawName;
      const folded = this.foldKey(name);
      if (seenNames.has(folded)) continue;
      const childRel = joinPosixRel(inspected.target.relPath, name);
      const childInspected = await this.inspectTarget(childRel);
      if (
        childInspected.kind !== "ok" ||
        !childInspected.boundary.exists ||
        !childInspected.boundary.stat
      ) {
        continue;
      }
      seenNames.add(folded);
      entries.push({
        name,
        attr: this.buildAttr(childRel, childInspected.boundary.stat),
      });
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    return {
      ok: true,
      dirAttr: this.buildAttr(inspected.target.relPath, inspected.boundary.stat),
      entries,
      complete: true,
    };
  }

  private async handleOpen(req: RtmuxVfsOpenRequest): Promise<RtmuxVfsOpenResponse> {
    const inspected = await this.inspectTarget(req.path);
    if (inspected.kind === "virtual_root") {
      return { ok: false, handleId: 0, errno: ERRNO_EISDIR };
    }
    if (inspected.kind === "invalid") {
      return { ok: false, handleId: 0, errno: ERRNO_EINVAL, error: "Invalid path" };
    }
    if (inspected.kind === "not_dir") {
      return { ok: false, handleId: 0, errno: ERRNO_ENOTDIR };
    }
    if (inspected.kind === "escape") {
      return { ok: false, handleId: 0, errno: ERRNO_EACCES, error: "Path escapes authorized root" };
    }
    if (inspected.kind === "not_found") {
      return { ok: false, handleId: 0, errno: ERRNO_ENOENT };
    }
    if (this.openHandles.size >= this.maxOpenHandles) {
      return { ok: false, handleId: 0, errno: ERRNO_EMFILE, error: "Too many open handles" };
    }
    let fileStat = inspected.boundary.stat;
    if (!inspected.boundary.exists) {
      if (!req.create) {
        return { ok: false, handleId: 0, errno: ERRNO_ENOENT };
      }
      if (this.readOnly) {
        return { ok: false, handleId: 0, errno: ERRNO_EROFS };
      }
      try {
        await mkdir(path.dirname(inspected.boundary.realPath), { recursive: true });
        if (inspected.target.isSidecar) this.ensureSidecarWatcher();
        const fh = await open(inspected.boundary.realPath, "wx", req.mode ?? 0o600);
        await fh.close();
        fileStat = await stat(inspected.boundary.realPath);
      } catch (error) {
        return { ok: false, handleId: 0, errno: fsErrorToErrno(error) };
      }
    }
    if (!fileStat || fileStat.isDirectory()) {
      return { ok: false, handleId: 0, errno: ERRNO_EISDIR };
    }
    const handleId = this.nextHandleId;
    this.nextHandleId += 1;
    this.openHandles.set(handleId, { handleId, relPath: inspected.target.relPath });
    return {
      ok: true,
      handleId,
      attr: this.buildAttr(inspected.target.relPath, fileStat),
    };
  }

  private async handleReadChunk(req: RtmuxVfsReadChunkRequest): Promise<RtmuxVfsReadChunkResponse> {
    if (
      !Number.isSafeInteger(req.offset) ||
      req.offset < 0 ||
      !Number.isInteger(req.length) ||
      req.length < 0 ||
      req.length > U32_MAX
    ) {
      return { ok: false, dataBase64: "", eof: false, errno: ERRNO_EINVAL };
    }
    if (req.length !== U32_MAX && req.length > this.maxReadChunkBytes) {
      return { ok: false, dataBase64: "", eof: false, errno: ERRNO_EFBIG };
    }
    const inspected = await this.inspectTarget(req.path);
    if (inspected.kind === "virtual_root") {
      return { ok: false, dataBase64: "", eof: false, errno: ERRNO_EISDIR };
    }
    if (inspected.kind === "invalid") {
      return { ok: false, dataBase64: "", eof: false, errno: ERRNO_EINVAL };
    }
    if (inspected.kind === "not_dir") {
      return { ok: false, dataBase64: "", eof: false, errno: ERRNO_ENOTDIR };
    }
    if (inspected.kind === "escape") {
      return {
        ok: false,
        dataBase64: "",
        eof: false,
        errno: ERRNO_EACCES,
        error: "Path escapes authorized root",
      };
    }
    if (inspected.kind === "not_found" || !inspected.boundary.exists || !inspected.boundary.stat) {
      return { ok: false, dataBase64: "", eof: false, errno: ERRNO_ENOENT };
    }
    if (inspected.boundary.stat.isDirectory()) {
      return { ok: false, dataBase64: "", eof: false, errno: ERRNO_EISDIR };
    }

    const fileSize = inspected.boundary.stat.size;
    if (req.offset >= fileSize) {
      return { ok: true, dataBase64: "", eof: true };
    }
    const remaining = fileSize - req.offset;
    const desired = Math.min(req.length, remaining);
    if (desired > this.maxReadChunkBytes) {
      return { ok: false, dataBase64: "", eof: false, errno: ERRNO_EFBIG };
    }
    if (desired === 0) {
      return { ok: true, dataBase64: "", eof: req.offset >= fileSize };
    }

    const fh = await open(inspected.boundary.realPath, "r");
    try {
      const buf = Buffer.allocUnsafe(desired);
      const { bytesRead } = await fh.read(buf, 0, desired, req.offset);
      const slice = buf.subarray(0, bytesRead);
      return {
        ok: true,
        dataBase64: slice.toString("base64"),
        eof: req.offset + bytesRead >= fileSize,
      };
    } catch (error) {
      return { ok: false, dataBase64: "", eof: false, errno: fsErrorToErrno(error) };
    } finally {
      await fh.close().catch(() => {});
    }
  }

  private validateWriteBounds(
    offset: number,
    dataLen: number,
    truncateSize?: number,
  ): number | null {
    if (!Number.isSafeInteger(offset) || offset < 0) return ERRNO_EINVAL;
    if (
      dataLen > this.maxFileBytes ||
      offset > this.maxFileBytes ||
      offset + dataLen > this.maxFileBytes
    ) {
      return ERRNO_EFBIG;
    }
    if (truncateSize !== undefined) {
      if (!Number.isSafeInteger(truncateSize) || truncateSize < 0) return ERRNO_EINVAL;
      if (truncateSize > this.maxFileBytes) return ERRNO_EFBIG;
    }
    return null;
  }

  private async writeFileAtomically(
    targetPath: string,
    data: Buffer,
    flush: boolean,
    truncateSize?: number,
  ): Promise<void> {
    const parentDir = path.dirname(targetPath);
    await mkdir(parentDir, { recursive: true });
    const tmpPath = path.join(
      parentDir,
      `${TEMP_FILE_PREFIX}${process.pid}-${randomBytes(6).toString("hex")}.tmp`,
    );
    let fh: Awaited<ReturnType<typeof open>> | null = null;
    try {
      fh = await open(tmpPath, "wx", 0o600);
      if (data.length > 0) {
        await fh.write(data, 0, data.length, 0);
      }
      if (truncateSize !== undefined) {
        await fh.truncate(truncateSize);
      }
      if (flush) {
        await fh.sync();
      }
      await fh.close();
      fh = null;
      await rename(tmpPath, targetPath);
    } catch (error) {
      if (fh) await fh.close().catch(() => {});
      await rm(tmpPath, { force: true }).catch(() => {});
      throw error;
    }
  }

  private decodeWritePayload(
    req: RtmuxVfsWriteChunkRequest,
  ): { ok: true; data: Buffer } | { ok: false; response: RtmuxVfsWriteChunkResponse } {
    if (typeof req.dataBase64 !== "string") {
      return {
        ok: false,
        response: { ok: false, bytesWritten: 0, errno: ERRNO_EINVAL, error: "Invalid dataBase64" },
      };
    }
    if (!isBase64WithinByteLimit(req.dataBase64, this.maxFileBytes)) {
      return {
        ok: false,
        response: {
          ok: false,
          bytesWritten: 0,
          errno: ERRNO_EFBIG,
          error: "Write exceeds 32 MiB file limit",
        },
      };
    }
    const data = Buffer.from(req.dataBase64, "base64");
    const boundErr = this.validateWriteBounds(req.offset, data.length, req.truncateSize);
    if (boundErr !== null) {
      return {
        ok: false,
        response: {
          ok: false,
          bytesWritten: 0,
          errno: boundErr,
          error:
            boundErr === ERRNO_EFBIG ? "Write exceeds 32 MiB file limit" : "Invalid write offset",
        },
      };
    }
    return { ok: true, data };
  }

  private async writeFileInPlace(
    targetPath: string,
    exists: boolean,
    data: Buffer,
    offset: number,
    flush: boolean,
    truncateSize?: number,
  ): Promise<void> {
    await mkdir(path.dirname(targetPath), { recursive: true });
    const fh = await open(targetPath, exists ? "r+" : "w+");
    try {
      if (data.length > 0) {
        await fh.write(data, 0, data.length, offset);
      }
      if (truncateSize !== undefined) {
        await fh.truncate(truncateSize);
      }
      if (flush) {
        await fh.sync();
      }
    } finally {
      await fh.close().catch(() => {});
    }
  }

  private async handleWriteChunk(
    req: RtmuxVfsWriteChunkRequest,
  ): Promise<RtmuxVfsWriteChunkResponse> {
    if (this.readOnly) {
      return { ok: false, bytesWritten: 0, errno: ERRNO_EROFS };
    }
    const decoded = this.decodeWritePayload(req);
    if (!decoded.ok) {
      return decoded.response;
    }
    const { data } = decoded;

    const inspected = await this.inspectTarget(req.path);
    if (inspected.kind !== "ok") {
      const err = this.inspectKindToFsError(inspected.kind);
      return { ok: false, bytesWritten: 0, errno: err.errno };
    }
    if (inspected.boundary.exists && inspected.boundary.stat?.isDirectory()) {
      return { ok: false, bytesWritten: 0, errno: ERRNO_EISDIR };
    }

    try {
      const canAtomic =
        req.offset === 0 && (!inspected.boundary.exists || req.truncateSize === data.length);
      if (canAtomic) {
        await this.writeFileAtomically(
          inspected.boundary.realPath,
          data,
          Boolean(req.flush),
          req.truncateSize,
        );
      } else {
        await this.writeFileInPlace(
          inspected.boundary.realPath,
          inspected.boundary.exists,
          data,
          req.offset,
          Boolean(req.flush),
          req.truncateSize,
        );
      }
      if (inspected.target.isSidecar) this.ensureSidecarWatcher();
      this.revision += 1;
      const updatedStat = await stat(inspected.boundary.realPath);
      return {
        ok: true,
        bytesWritten: data.length,
        attr: this.buildAttr(inspected.target.relPath, updatedStat, this.revision),
      };
    } catch (error) {
      return { ok: false, bytesWritten: 0, errno: fsErrorToErrno(error) };
    }
  }

  private async handleFsReq(req: RtmuxVfsFsRequest): Promise<RtmuxVfsFsResponse> {
    if (this.readOnly) {
      return { ok: false, errno: ERRNO_EROFS };
    }
    if (req.op === "mkdir") {
      return this.handleFsMkdir(req.path, Boolean(req.recursive), req.mode);
    }
    if (req.op === "unlink") {
      return this.handleFsUnlink(req.path);
    }
    if (req.op === "rmdir") {
      return this.handleFsRmdir(req.path);
    }
    if (req.op === "rename") {
      return this.handleFsRename(req.from, req.to);
    }
    return { ok: false, errno: ERRNO_EINVAL };
  }

  private isProtectedAnchorRoot(boundary: Extract<BoundaryResult, { status: "ok" }>): boolean {
    if (boundary.realRelPosix === "") {
      return true;
    }
    if (
      isSameCanonicalPath(boundary.realPath, this.repoRootReal, this.caseInsensitive) ||
      isSameCanonicalPath(boundary.realPath, this.parentRootReal, this.caseInsensitive)
    ) {
      return true;
    }
    return (
      this.sidecarRootReal !== null &&
      isSameCanonicalPath(boundary.realPath, this.sidecarRootReal, this.caseInsensitive)
    );
  }

  private inspectKindToFsError(
    kind: "virtual_root" | "invalid" | "not_found" | "not_dir" | "escape",
  ): RtmuxVfsFsResponse {
    if (kind === "virtual_root") return { ok: false, errno: ERRNO_EACCES };
    if (kind === "invalid") return { ok: false, errno: ERRNO_EINVAL };
    if (kind === "not_dir") return { ok: false, errno: ERRNO_ENOTDIR };
    if (kind === "escape") return { ok: false, errno: ERRNO_EACCES };
    return { ok: false, errno: ERRNO_ENOENT };
  }

  private async handleFsMkdir(
    rawPath: string,
    recursive: boolean,
    mode?: number,
  ): Promise<RtmuxVfsFsResponse> {
    if (typeof rawPath !== "string") return { ok: false, errno: ERRNO_EINVAL };
    const inspected = await this.inspectTarget(rawPath);
    if (inspected.kind !== "ok") {
      return this.inspectKindToFsError(inspected.kind);
    }
    if (this.isProtectedAnchorRoot(inspected.boundary)) {
      return { ok: false, errno: ERRNO_EACCES };
    }
    try {
      const opts = { recursive, ...(mode !== undefined ? { mode: mode & 0o777 } : {}) };
      await mkdir(inspected.boundary.realPath, opts);
      if (inspected.target.isSidecar) this.ensureSidecarWatcher();
      this.revision += 1;
      return { ok: true };
    } catch (error) {
      return { ok: false, errno: fsErrorToErrno(error) };
    }
  }

  private async handleFsUnlink(rawPath: string): Promise<RtmuxVfsFsResponse> {
    if (typeof rawPath !== "string") return { ok: false, errno: ERRNO_EINVAL };
    const inspected = await this.inspectTarget(rawPath);
    if (inspected.kind !== "ok") {
      return this.inspectKindToFsError(inspected.kind);
    }
    if (this.isProtectedAnchorRoot(inspected.boundary)) {
      return { ok: false, errno: ERRNO_EACCES };
    }
    if (!inspected.boundary.exists || !inspected.boundary.stat) {
      return { ok: false, errno: ERRNO_ENOENT };
    }
    if (inspected.boundary.stat.isDirectory()) {
      return { ok: false, errno: ERRNO_EISDIR };
    }
    try {
      await unlink(inspected.boundary.realPath);
      this.revision += 1;
      return { ok: true };
    } catch (error) {
      return { ok: false, errno: fsErrorToErrno(error) };
    }
  }

  private async handleFsRmdir(rawPath: string): Promise<RtmuxVfsFsResponse> {
    if (typeof rawPath !== "string") return { ok: false, errno: ERRNO_EINVAL };
    const inspected = await this.inspectTarget(rawPath);
    if (inspected.kind !== "ok") {
      return this.inspectKindToFsError(inspected.kind);
    }
    if (this.isProtectedAnchorRoot(inspected.boundary)) {
      return { ok: false, errno: ERRNO_EACCES };
    }
    if (!inspected.boundary.exists || !inspected.boundary.stat) {
      return { ok: false, errno: ERRNO_ENOENT };
    }
    if (!inspected.boundary.stat.isDirectory()) {
      return { ok: false, errno: ERRNO_ENOTDIR };
    }
    try {
      await rmdir(inspected.boundary.realPath);
      this.revision += 1;
      return { ok: true };
    } catch (error) {
      return { ok: false, errno: fsErrorToErrno(error) };
    }
  }

  private async handleFsRename(rawFrom: string, rawTo: string): Promise<RtmuxVfsFsResponse> {
    if (typeof rawFrom !== "string" || typeof rawTo !== "string") {
      return { ok: false, errno: ERRNO_EINVAL };
    }
    const fromInspected = await this.inspectTarget(rawFrom);
    if (fromInspected.kind !== "ok") {
      return this.inspectKindToFsError(fromInspected.kind);
    }
    const toInspected = await this.inspectTarget(rawTo);
    if (toInspected.kind !== "ok") {
      return this.inspectKindToFsError(toInspected.kind);
    }
    if (
      this.isProtectedAnchorRoot(fromInspected.boundary) ||
      this.isProtectedAnchorRoot(toInspected.boundary)
    ) {
      return { ok: false, errno: ERRNO_EACCES };
    }
    if (
      !isSameCanonicalPath(
        fromInspected.target.rootRealPath,
        toInspected.target.rootRealPath,
        this.caseInsensitive,
      )
    ) {
      return { ok: false, errno: ERRNO_EXDEV };
    }
    if (!fromInspected.boundary.exists) {
      return { ok: false, errno: ERRNO_ENOENT };
    }
    try {
      await mkdir(path.dirname(toInspected.boundary.realPath), { recursive: true });
      await rename(fromInspected.boundary.realPath, toInspected.boundary.realPath);
      const fromRel = fromInspected.target.relPath;
      const toRel = toInspected.target.relPath;
      for (const handle of this.openHandles.values()) {
        if (handle.relPath === fromRel) {
          handle.relPath = toRel;
        } else if (handle.relPath.startsWith(`${fromRel}/`)) {
          handle.relPath = `${toRel}${handle.relPath.slice(fromRel.length)}`;
        }
      }
      if (toInspected.target.isSidecar) this.ensureSidecarWatcher();
      this.revision += 1;
      return { ok: true };
    } catch (error) {
      return { ok: false, errno: fsErrorToErrno(error) };
    }
  }

  private async handleClose(req: RtmuxVfsCloseRequest): Promise<RtmuxVfsCloseResponse> {
    const existing = this.openHandles.get(req.handleId);
    if (!existing) {
      return { ok: false, errno: ERRNO_EBADF, error: `Unknown handleId: ${req.handleId}` };
    }
    this.openHandles.delete(req.handleId);
    const inspected = await this.inspectTarget(existing.relPath);
    if (inspected.kind === "ok" && inspected.boundary.exists && inspected.boundary.stat) {
      return { ok: true, attr: this.buildAttr(existing.relPath, inspected.boundary.stat) };
    }
    return { ok: true };
  }

  private buildWatchSpecs(): WatchedRootSpec[] {
    if (this.mode === "repo_only") {
      return [{ dir: this.repoRootReal, prefix: "", recursive: true }];
    }
    if (this.mode === "real_parent") {
      return [{ dir: this.parentRootReal, prefix: "", recursive: true }];
    }
    const specs: WatchedRootSpec[] = [
      { dir: this.repoRootReal, prefix: this.repoName, recursive: true },
    ];
    for (const sibling of this.siblingWhitelist) {
      const siblingDir = path.join(this.parentRootReal, sibling);
      if (!existsSync(siblingDir)) continue;
      const siblingReal = canonicalExistingOrResolved(siblingDir);
      if (isPathInsideRoot(this.parentRootReal, siblingReal)) {
        specs.push({ dir: siblingReal, prefix: sibling, recursive: true });
      }
    }
    if (this.sidecarRootReal && existsSync(this.sidecarRootReal)) {
      specs.push({ dir: this.sidecarRootReal, prefix: "", recursive: true });
      this.sidecarWatched = true;
    } else {
      this.sidecarWatched = false;
    }
    return specs;
  }

  private ensureSidecarWatcher(): void {
    if (
      this.closed ||
      !this.attachedClient ||
      this.mode !== "virtual_parent" ||
      !this.sidecarRootReal ||
      this.sidecarWatched ||
      !existsSync(this.sidecarRootReal)
    ) {
      return;
    }
    const spec: WatchedRootSpec = { dir: this.sidecarRootReal, prefix: "", recursive: true };
    if (this.attachSingleWatcher(spec)) {
      this.sidecarWatched = true;
    }
  }

  private handleWatchEvent(spec: WatchedRootSpec, filename: string | Buffer | null): void {
    if (this.closed || !this.attachedClient || !filename) return;
    let rawRel = String(filename).replaceAll("\\", "/");
    const baseName = path.posix.basename(rawRel);
    if (!rawRel || baseName.startsWith(TEMP_FILE_PREFIX)) return;
    if (this.repoAliasedInRealParent && spec.prefix === "") {
      const slashIdx = rawRel.indexOf("/");
      const topName = slashIdx === -1 ? rawRel : rawRel.slice(0, slashIdx);
      if (this.foldKey(topName) === this.repoDirNameFolded) {
        rawRel = slashIdx === -1 ? this.repoName : `${this.repoName}${rawRel.slice(slashIdx)}`;
      }
    }
    const fullRel = normalizeVfsRelPath(joinPosixRel(spec.prefix, rawRel));
    if (!fullRel) return;
    const target = this.resolveAuthorizedTarget(fullRel);
    if (target.kind !== "mapped" && target.kind !== "sibling") return;
    if (this.isHiddenByPolicy(target.policyPaths, false)) return;
    if (this.isHiddenByPolicy(target.policyPaths, true)) return;

    const existingTimer = this.debounceTimers.get(fullRel);
    if (existingTimer) {
      clearTimeout(existingTimer);
    }
    const timer = setTimeout(() => {
      this.debounceTimers.delete(fullRel);
      void this.emitInvalidation(fullRel);
    }, this.watchDebounceMs);
    timer.unref?.();
    this.debounceTimers.set(fullRel, timer);
  }

  private async emitInvalidation(relPath: string): Promise<void> {
    const client = this.attachedClient;
    if (this.closed || !client || client.isClosed()) return;
    const inspected = await this.inspectTarget(relPath);
    if (inspected.kind !== "ok") {
      return;
    }
    const deleted = !inspected.boundary.exists;
    this.revision += 1;
    void client
      .pushVfsInvalidate(
        { path: relPath, recursive: false, deleted, rev: this.revision },
        { fireAndForget: true },
      )
      .catch(() => {});
  }

  private attachSingleWatcher(spec: WatchedRootSpec): boolean {
    let watcher: FSWatcher;
    try {
      watcher = watch(spec.dir, { recursive: spec.recursive }, (_eventType, filename) => {
        this.handleWatchEvent(spec, filename);
      });
    } catch {
      try {
        watcher = watch(spec.dir, { recursive: false }, (_eventType, filename) => {
          this.handleWatchEvent(spec, filename);
        });
      } catch {
        return false;
      }
    }
    watcher.on("error", () => {});
    watcher.unref?.();
    this.watchers.push(watcher);
    return true;
  }

  private startWatchers(): void {
    this.stopWatchers();
    for (const spec of this.buildWatchSpecs()) {
      this.attachSingleWatcher(spec);
    }
  }

  private stopWatchers(): void {
    for (const timer of this.debounceTimers.values()) {
      clearTimeout(timer);
    }
    this.debounceTimers.clear();
    this.sidecarWatched = false;
    const list = this.watchers.splice(0);
    for (const watcher of list) {
      try {
        watcher.close();
      } catch {
        // Ignore already-closed watcher.
      }
    }
  }
}
