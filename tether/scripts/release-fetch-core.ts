import { createHash, randomBytes } from "node:crypto";
import { chmod, lstat, mkdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(SCRIPT_DIR, "..");
const DEFAULT_DEST_DIR = path.join(EXT_ROOT, "dist");
const DEFAULT_MAX_BYTES = 128 * 1024 * 1024;
const MAX_ALLOWED_BYTES = 512 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 60_000;
const MAX_ALLOWED_TIMEOUT_MS = 600_000;
const MAX_REDIRECTS = 5;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/u;
const VERSION_RE = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$/u;
const MODE_OCTAL_RE = /^[0-7]{3,4}$/u;

function assertPositiveSafeInteger(value: number, name: string, max: number): number {
  if (!Number.isSafeInteger(value) || value < 1 || value > max) {
    throw new Error(`Invalid ${name} (expected integer in 1..${max}): ${String(value)}`);
  }
  return value;
}

export interface ParsedTarEntry {
  tarPath: string;
  mode: number;
  data: Buffer;
}

export interface CoreManifestArtifact {
  tarPath: string;
  kind: "native-addon" | "remote-daemon";
  target?: string;
  sizeBytes: number;
  sha256: string;
  mode: string;
}

export interface CoreManifest {
  name: string;
  version: string;
  profile: string;
  cpuProfile: string;
  reproducible: boolean;
  artifacts: CoreManifestArtifact[];
}

export interface ReleaseFetchArgs {
  url?: string;
  localTarballPath?: string;
  sha256: string;
  destDir: string;
  saveCoreDir?: string;
  allowLoopbackHttp: boolean;
  maxBytes: number;
  timeoutMs: number;
}

export interface FetchCoreOptions {
  url?: string;
  localTarballPath?: string;
  sha256: string;
  destDir?: string;
  saveCoreDir?: string;
  allowLoopbackHttp?: boolean;
  maxBytes?: number;
  timeoutMs?: number;
}

export interface ValidatedCoreArchive {
  tarballSha256: string;
  manifest: CoreManifest;
  manifestBytes: Buffer;
  artifactEntries: ParsedTarEntry[];
}

export interface FetchCoreResult {
  tarballSha256: string;
  version: string;
  installedFiles: string[];
  savedCoreFiles: string[];
}

function sha256Hex(buf: Uint8Array): string {
  return createHash("sha256").update(buf).digest("hex");
}

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === "127.0.0.1" || lower === "localhost" || lower === "::1" || lower === "[::1]";
}

export function assertAllowedDownloadUrl(rawUrl: string, allowLoopbackHttp: boolean): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch (error) {
    throw new Error(`Invalid core tarball URL: ${rawUrl}`, { cause: error });
  }
  if (parsed.username || parsed.password) {
    throw new Error("Refusing core tarball URL with embedded credentials");
  }
  if (parsed.protocol === "https:") {
    return parsed;
  }
  if (parsed.protocol === "http:" && allowLoopbackHttp && isLoopbackHost(parsed.hostname)) {
    return parsed;
  }
  throw new Error(
    `Refusing non-HTTPS core tarball URL (${parsed.protocol}//${parsed.hostname}). Pass --allow-loopback-http only for local loopback tests.`,
  );
}

function normalizeSha256Hex(raw: string): string {
  const normalized = raw.trim().toLowerCase();
  if (!SHA256_HEX_RE.test(normalized)) {
    throw new Error(`Expected 64-character hex SHA-256 digest, got: ${raw}`);
  }
  return normalized;
}

function readOptionValue(
  argv: readonly string[],
  index: number,
  flag: string,
): { value: string; nextIndex: number } | null {
  const arg = argv[index]!;
  if (arg === flag) {
    const val = argv[index + 1]?.trim();
    if (!val) throw new Error(`Missing value for ${flag}`);
    return { value: val, nextIndex: index + 1 };
  }
  const prefix = `${flag}=`;
  if (arg.startsWith(prefix)) {
    const val = arg.slice(prefix.length).trim();
    if (!val) throw new Error(`Missing value for ${flag}`);
    return { value: val, nextIndex: index };
  }
  return null;
}

function validateOptionalPath(raw: string | undefined, label: string): string | undefined {
  if (raw === undefined) return undefined;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.includes("\0")) {
    throw new Error(`Invalid ${label}: ${JSON.stringify(raw)}`);
  }
  return path.resolve(trimmed);
}

function assertExclusiveSource(
  url: string | undefined,
  localTarballPath: string | undefined,
): void {
  if (url && localTarballPath) {
    throw new Error("Specify either --url or --local-tarball, not both");
  }
  if (!url && !localTarballPath) {
    throw new Error("Missing required --url <https-tarball-url> or --local-tarball <tarball-path>");
  }
}

export function parseReleaseFetchArgs(
  argv: readonly string[],
  env: NodeJS.ProcessEnv = process.env,
): ReleaseFetchArgs {
  let url = "";
  let localTarballPath: string | undefined;
  let sha256 = env.TETHER_CORE_SHA256?.trim() ?? "";
  let destDir = DEFAULT_DEST_DIR;
  let saveCoreDir: string | undefined;
  let allowLoopbackHttp = false;
  let maxBytes = DEFAULT_MAX_BYTES;
  let timeoutMs = DEFAULT_TIMEOUT_MS;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--allow-loopback-http") {
      allowLoopbackHttp = true;
      continue;
    }
    const urlOpt = readOptionValue(argv, i, "--url");
    if (urlOpt) {
      url = urlOpt.value;
      i = urlOpt.nextIndex;
      continue;
    }
    const localOpt = readOptionValue(argv, i, "--local-tarball");
    if (localOpt) {
      localTarballPath = validateOptionalPath(localOpt.value, "--local-tarball");
      i = localOpt.nextIndex;
      continue;
    }
    const shaOpt = readOptionValue(argv, i, "--sha256");
    if (shaOpt) {
      sha256 = shaOpt.value;
      i = shaOpt.nextIndex;
      continue;
    }
    const destOpt = readOptionValue(argv, i, "--dest");
    if (destOpt) {
      destDir = path.resolve(destOpt.value);
      i = destOpt.nextIndex;
      continue;
    }
    const saveOpt = readOptionValue(argv, i, "--save-core-dir");
    if (saveOpt) {
      saveCoreDir = validateOptionalPath(saveOpt.value, "--save-core-dir");
      i = saveOpt.nextIndex;
      continue;
    }
    const maxOpt = readOptionValue(argv, i, "--max-bytes");
    if (maxOpt) {
      maxBytes = assertPositiveSafeInteger(Number(maxOpt.value), "--max-bytes", MAX_ALLOWED_BYTES);
      i = maxOpt.nextIndex;
      continue;
    }
    const timeoutOpt = readOptionValue(argv, i, "--timeout-ms");
    if (timeoutOpt) {
      timeoutMs = assertPositiveSafeInteger(
        Number(timeoutOpt.value),
        "--timeout-ms",
        MAX_ALLOWED_TIMEOUT_MS,
      );
      i = timeoutOpt.nextIndex;
      continue;
    }
    throw new Error(`Unknown release-fetch-core option: ${arg}`);
  }

  assertPositiveSafeInteger(maxBytes, "--max-bytes", MAX_ALLOWED_BYTES);
  assertPositiveSafeInteger(timeoutMs, "--timeout-ms", MAX_ALLOWED_TIMEOUT_MS);
  const normalizedUrl = url || undefined;
  assertExclusiveSource(normalizedUrl, localTarballPath);
  if (normalizedUrl) {
    assertAllowedDownloadUrl(normalizedUrl, allowLoopbackHttp);
  }
  const normalizedSha = normalizeSha256Hex(sha256);
  return {
    ...(normalizedUrl ? { url: normalizedUrl } : {}),
    ...(localTarballPath ? { localTarballPath } : {}),
    sha256: normalizedSha,
    destDir,
    ...(saveCoreDir ? { saveCoreDir } : {}),
    allowLoopbackHttp,
    maxBytes,
    timeoutMs,
  };
}

function readCString(buf: Buffer, offset: number, length: number): string {
  const slice = buf.subarray(offset, offset + length);
  const nul = slice.indexOf(0);
  return (nul === -1 ? slice : slice.subarray(0, nul)).toString("utf8");
}

function parseOctal(raw: string, fieldName: string): number {
  const trimmed = raw.trim();
  if (!trimmed) return 0;
  if (!/^[0-7]+$/u.test(trimmed)) {
    throw new Error(`Invalid USTAR octal ${fieldName}: ${JSON.stringify(raw)}`);
  }
  return Number.parseInt(trimmed, 8);
}

function validateTarEntryPath(rawPath: string): string {
  if (!rawPath || rawPath.includes("\0") || rawPath.includes("\\")) {
    throw new Error(`Invalid tar path: ${JSON.stringify(rawPath)}`);
  }
  if (rawPath.startsWith("/") || /^[A-Za-z]:/u.test(rawPath)) {
    throw new Error(`Invalid tar path (absolute paths forbidden): ${rawPath}`);
  }
  const segments = rawPath.split("/");
  if (segments.some((seg) => seg === "" || seg === "." || seg === "..")) {
    throw new Error(`Invalid tar path (traversal or empty segment): ${rawPath}`);
  }
  return segments.join("/");
}

function verifyHeaderChecksum(header: Buffer): void {
  const recorded = parseOctal(readCString(header, 148, 8), "checksum");
  let sum = 0;
  for (let i = 0; i < 512; i += 1) {
    sum += i >= 148 && i < 156 ? 0x20 : header[i]!;
  }
  if (sum !== recorded) {
    throw new Error(`USTAR header checksum mismatch (expected ${recorded}, got ${sum})`);
  }
}

export function parseUstarArchive(
  tarBytes: Buffer,
  maxTotalBytes = DEFAULT_MAX_BYTES,
): ParsedTarEntry[] {
  const safeMaxBytes = assertPositiveSafeInteger(maxTotalBytes, "maxBytes", MAX_ALLOWED_BYTES);
  if (tarBytes.length < 1024 || tarBytes.length % 512 !== 0) {
    throw new Error(
      `Invalid USTAR archive length (${tarBytes.length}; expected >= 1024 and multiple of 512)`,
    );
  }
  const entries: ParsedTarEntry[] = [];
  const seen = new Set<string>();
  let offset = 0;
  let totalDataBytes = 0;
  let sawEndOfArchive = false;

  while (offset + 512 <= tarBytes.length) {
    const header = tarBytes.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) {
      if (tarBytes.length - offset < 1024) {
        throw new Error("Truncated USTAR end-of-archive zero trailer (expected 1024 zero bytes)");
      }
      for (let i = offset; i < tarBytes.length; i += 1) {
        if (tarBytes[i] !== 0) {
          throw new Error(
            `Unexpected non-zero trailing byte after USTAR zero block at offset ${i}`,
          );
        }
      }
      sawEndOfArchive = true;
      break;
    }
    const magic = header.subarray(257, 263).toString("ascii");
    if (magic !== "ustar\0" && magic !== "ustar ") {
      throw new Error(`Invalid USTAR header magic: ${JSON.stringify(magic)}`);
    }
    verifyHeaderChecksum(header);

    const typeflag = header[156]!;
    if (typeflag !== 0x30 && typeflag !== 0x00) {
      throw new Error(
        `Unsupported tar entry typeflag ${JSON.stringify(String.fromCharCode(typeflag))} (symlinks, hardlinks, and device nodes are forbidden)`,
      );
    }

    const name = readCString(header, 0, 100);
    const prefix = readCString(header, 345, 155);
    const combined = prefix ? `${prefix}/${name}` : name;
    const tarPath = validateTarEntryPath(combined);
    if (seen.has(tarPath)) {
      throw new Error(`Duplicate tar entry path: ${tarPath}`);
    }
    seen.add(tarPath);

    const mode = parseOctal(readCString(header, 100, 8), "mode") & 0o777;
    const size = parseOctal(readCString(header, 124, 12), "size");
    totalDataBytes += size;
    if (totalDataBytes > safeMaxBytes) {
      throw new Error(`Extracted archive exceeds max allowed bytes (${safeMaxBytes})`);
    }
    offset += 512;
    const paddedSize = Math.ceil(size / 512) * 512;
    if (offset + paddedSize > tarBytes.length) {
      throw new Error(`Truncated tar entry body for ${tarPath}`);
    }
    const data = Buffer.from(tarBytes.subarray(offset, offset + size));
    offset += paddedSize;
    entries.push({ tarPath, mode, data });
  }

  if (!sawEndOfArchive) {
    throw new Error("Truncated USTAR archive (missing 2x512 zero end-of-archive blocks)");
  }

  return entries;
}

function isAllowedCoreArtifactPath(tarPath: string): boolean {
  if (/^native\/tether-host-core\.[a-z0-9]+-[a-z0-9]+\.node$/u.test(tarPath)) {
    return true;
  }
  if (/^rtmuxd\/rtmuxd-[A-Za-z0-9._-]+$/u.test(tarPath)) {
    return true;
  }
  return false;
}

function parseManifestArtifact(item: unknown): CoreManifestArtifact {
  if (typeof item !== "object" || item === null || Array.isArray(item)) {
    throw new Error("Invalid manifest.json artifact entry (expected object)");
  }
  const art = item as Record<string, unknown>;
  if (typeof art.tarPath !== "string" || !art.tarPath) {
    throw new Error("Invalid manifest.json artifact tarPath");
  }
  if (art.kind !== "native-addon" && art.kind !== "remote-daemon") {
    throw new Error(`Invalid manifest.json artifact kind: ${String(art.kind)}`);
  }
  if (typeof art.sizeBytes !== "number") {
    throw new Error(`Invalid manifest.json artifact sizeBytes: ${String(art.sizeBytes)}`);
  }
  const sizeBytes = assertPositiveSafeInteger(
    art.sizeBytes,
    "manifest.json artifact sizeBytes",
    MAX_ALLOWED_BYTES,
  );
  if (typeof art.sha256 !== "string" || !SHA256_HEX_RE.test(art.sha256)) {
    throw new Error(`Invalid manifest.json artifact sha256: ${String(art.sha256)}`);
  }
  if (typeof art.mode !== "string" || !MODE_OCTAL_RE.test(art.mode)) {
    throw new Error(`Invalid manifest.json artifact mode: ${String(art.mode)}`);
  }
  return {
    tarPath: art.tarPath,
    kind: art.kind,
    ...(typeof art.target === "string" ? { target: art.target } : {}),
    sizeBytes,
    sha256: art.sha256,
    mode: art.mode,
  };
}

function parseManifest(raw: Buffer): CoreManifest {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw.toString("utf8"));
  } catch (error) {
    throw new Error("Invalid manifest.json inside core tarball", { cause: error });
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("Invalid manifest.json (expected object)");
  }
  const obj = parsed as Record<string, unknown>;
  if (
    obj.name !== "tether-core" ||
    typeof obj.version !== "string" ||
    !VERSION_RE.test(obj.version) ||
    obj.version.includes("..") ||
    !Array.isArray(obj.artifacts) ||
    obj.artifacts.length === 0
  ) {
    throw new Error("Invalid manifest.json schema in core tarball");
  }
  const artifacts = obj.artifacts.map(parseManifestArtifact);
  return {
    name: "tether-core",
    version: obj.version,
    profile: typeof obj.profile === "string" ? obj.profile : "",
    cpuProfile: typeof obj.cpuProfile === "string" ? obj.cpuProfile : "",
    reproducible: Boolean(obj.reproducible),
    artifacts,
  };
}

export function validateCoreArchiveBytes(
  gzipBytes: Uint8Array,
  expectedSha256: string,
  maxBytes = DEFAULT_MAX_BYTES,
): ValidatedCoreArchive {
  const safeMaxBytes = assertPositiveSafeInteger(maxBytes, "maxBytes", MAX_ALLOWED_BYTES);
  const normalizedExpected = normalizeSha256Hex(expectedSha256);
  const actualSha = sha256Hex(gzipBytes);
  if (actualSha !== normalizedExpected) {
    throw new Error(
      `Core tarball SHA-256 mismatch: expected ${normalizedExpected}, got ${actualSha}`,
    );
  }

  const tarBytes = gunzipSync(gzipBytes, { maxOutputLength: safeMaxBytes });
  const entries = parseUstarArchive(tarBytes, safeMaxBytes);
  const entryMap = new Map(entries.map((entry) => [entry.tarPath, entry]));
  const manifestEntry = entryMap.get("manifest.json");
  if (!manifestEntry) {
    throw new Error("Core tarball is missing manifest.json");
  }
  const manifest = parseManifest(manifestEntry.data);

  const declaredPaths = new Set<string>();
  const artifactEntries: ParsedTarEntry[] = [];
  for (const artifact of manifest.artifacts) {
    const safePath = validateTarEntryPath(artifact.tarPath);
    if (!isAllowedCoreArtifactPath(safePath)) {
      throw new Error(`Disallowed core artifact destination in manifest: ${safePath}`);
    }
    if (
      (artifact.kind === "native-addon" && !safePath.startsWith("native/")) ||
      (artifact.kind === "remote-daemon" && !safePath.startsWith("rtmuxd/"))
    ) {
      throw new Error(`Manifest kind ${artifact.kind} does not match path ${safePath}`);
    }
    if (declaredPaths.has(safePath)) {
      throw new Error(`Duplicate artifact entry in manifest.json: ${safePath}`);
    }
    declaredPaths.add(safePath);

    const entry = entryMap.get(safePath);
    if (!entry) {
      throw new Error(`Manifest artifact missing from tarball: ${safePath}`);
    }
    if (entry.data.length !== artifact.sizeBytes) {
      throw new Error(
        `Manifest size mismatch for ${safePath}: expected ${artifact.sizeBytes}, got ${entry.data.length}`,
      );
    }
    const entrySha = sha256Hex(entry.data);
    if (entrySha !== artifact.sha256) {
      throw new Error(
        `Manifest SHA-256 digest mismatch for ${safePath}: expected ${artifact.sha256}, got ${entrySha}`,
      );
    }
    artifactEntries.push(entry);
  }

  for (const entry of entries) {
    if (entry.tarPath !== "manifest.json" && !declaredPaths.has(entry.tarPath)) {
      throw new Error(`Undeclared extra file inside core tarball: ${entry.tarPath}`);
    }
  }

  return {
    tarballSha256: actualSha,
    manifest,
    manifestBytes: manifestEntry.data,
    artifactEntries,
  };
}

async function readBoundedResponseBody(response: Response, maxBytes: number): Promise<Buffer> {
  if (!response.body) {
    return Buffer.alloc(0);
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new Error(`Core tarball download exceeded max allowed bytes (${maxBytes})`);
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks);
}

export async function downloadBoundedUrl(options: {
  url: string;
  allowLoopbackHttp?: boolean;
  maxBytes?: number;
  timeoutMs?: number;
}): Promise<Buffer> {
  const allowLoopbackHttp = Boolean(options.allowLoopbackHttp);
  const maxBytes = assertPositiveSafeInteger(
    options.maxBytes ?? DEFAULT_MAX_BYTES,
    "maxBytes",
    MAX_ALLOWED_BYTES,
  );
  const timeoutMs = assertPositiveSafeInteger(
    options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    "timeoutMs",
    MAX_ALLOWED_TIMEOUT_MS,
  );

  let currentUrl = assertAllowedDownloadUrl(options.url, allowLoopbackHttp);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    for (let redirects = 0; redirects <= MAX_REDIRECTS; redirects += 1) {
      const response = await fetch(currentUrl, {
        redirect: "manual",
        signal: controller.signal,
      });
      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get("location");
        if (!location) {
          throw new Error(`Redirect response (${response.status}) missing Location header`);
        }
        const nextUrl = new URL(location, currentUrl);
        currentUrl = assertAllowedDownloadUrl(nextUrl.toString(), allowLoopbackHttp);
        continue;
      }
      if (!response.ok) {
        throw new Error(`Failed to fetch core tarball (${response.status} ${response.statusText})`);
      }
      return await readBoundedResponseBody(response, maxBytes);
    }
    throw new Error(`Exceeded maximum redirect count (${MAX_REDIRECTS})`);
  } finally {
    clearTimeout(timer);
  }
}

async function assertRegularFileOrMissing(targetPath: string): Promise<void> {
  try {
    const info = await lstat(targetPath);
    if (info.isSymbolicLink() || info.isDirectory() || !info.isFile()) {
      throw new Error(`Refusing to overwrite non-regular target path: ${targetPath}`);
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return;
    }
    throw error;
  }
}

async function writeTargetFileAtomic(
  targetPath: string,
  data: Buffer,
  mode = 0o755,
): Promise<void> {
  const dir = path.dirname(targetPath);
  const fileName = path.basename(targetPath);
  await mkdir(dir, { recursive: true });
  await assertRegularFileOrMissing(targetPath);
  const tmpPath = path.join(
    dir,
    `.tmp-${fileName}-${process.pid}-${randomBytes(6).toString("hex")}`,
  );
  try {
    await writeFile(tmpPath, data, { flag: "wx" });
    if (process.platform !== "win32") {
      await chmod(tmpPath, mode);
    }
    await rename(tmpPath, targetPath);
  } catch (error) {
    await rm(tmpPath, { force: true }).catch(() => undefined);
    throw error;
  }
}

async function readBoundedLocalTarball(rawPath: string, maxBytes: number): Promise<Buffer> {
  const resolvedPath = validateOptionalPath(rawPath, "localTarballPath");
  if (!resolvedPath) {
    throw new Error(`Invalid localTarballPath: ${JSON.stringify(rawPath)}`);
  }
  const info = await stat(resolvedPath);
  if (!info.isFile()) {
    throw new Error(`Local tarball path is not a regular file: ${resolvedPath}`);
  }
  if (info.size < 1 || info.size > maxBytes) {
    throw new Error(`Local tarball size (${info.size} bytes) must be within 1..${maxBytes} bytes`);
  }
  const data = await readFile(resolvedPath);
  if (data.length < 1 || data.length > maxBytes) {
    throw new Error(
      `Local tarball size (${data.length} bytes) must be within 1..${maxBytes} bytes`,
    );
  }
  return data;
}

async function loadCoreArchiveBytes(
  options: FetchCoreOptions,
  allowLoopbackHttp: boolean,
  maxBytes: number,
  timeoutMs: number,
): Promise<Buffer> {
  const url = options.url?.trim() || undefined;
  const localTarballPath = validateOptionalPath(options.localTarballPath, "localTarballPath");
  assertExclusiveSource(url, localTarballPath);
  if (localTarballPath) {
    return await readBoundedLocalTarball(localTarballPath, maxBytes);
  }
  return await downloadBoundedUrl({
    url: url!,
    allowLoopbackHttp,
    maxBytes,
    timeoutMs,
  });
}

export async function fetchAndVerifyCoreTarball(
  options: FetchCoreOptions,
): Promise<FetchCoreResult> {
  const destDir = path.resolve(options.destDir ?? DEFAULT_DEST_DIR);
  const saveCoreDir = validateOptionalPath(options.saveCoreDir, "saveCoreDir");
  const allowLoopbackHttp = Boolean(options.allowLoopbackHttp);
  const maxBytes = assertPositiveSafeInteger(
    options.maxBytes ?? DEFAULT_MAX_BYTES,
    "maxBytes",
    MAX_ALLOWED_BYTES,
  );
  const timeoutMs = assertPositiveSafeInteger(
    options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    "timeoutMs",
    MAX_ALLOWED_TIMEOUT_MS,
  );
  const expectedSha = normalizeSha256Hex(options.sha256);

  const gzBytes = await loadCoreArchiveBytes(options, allowLoopbackHttp, maxBytes, timeoutMs);
  const validated = validateCoreArchiveBytes(gzBytes, expectedSha, maxBytes);

  const plannedWrites: Array<{ relPath: string; targetPath: string; data: Buffer }> = [];
  for (const entry of validated.artifactEntries) {
    if (entry.tarPath.startsWith("native/")) {
      const fileName = path.basename(entry.tarPath);
      plannedWrites.push({
        relPath: `native/${fileName}`,
        targetPath: path.join(destDir, "native", fileName),
        data: entry.data,
      });
    } else if (entry.tarPath.startsWith("rtmuxd/")) {
      const fileName = path.basename(entry.tarPath);
      plannedWrites.push({
        relPath: fileName,
        targetPath: path.join(destDir, fileName),
        data: entry.data,
      });
    }
  }

  const plannedCoreSaves: Array<{ fileName: string; targetPath: string; data: Buffer }> = [];
  if (saveCoreDir) {
    const version = validated.manifest.version;
    const tarballName = `tether-core-${version}.tar.gz`;
    const shaName = `tether-core-${version}.sha256`;
    const manifestName = `tether-core-${version}.manifest.json`;
    plannedCoreSaves.push(
      {
        fileName: tarballName,
        targetPath: path.join(saveCoreDir, tarballName),
        data: Buffer.from(gzBytes),
      },
      {
        fileName: shaName,
        targetPath: path.join(saveCoreDir, shaName),
        data: Buffer.from(`${validated.tarballSha256}  ${tarballName}\n`, "utf8"),
      },
      {
        fileName: manifestName,
        targetPath: path.join(saveCoreDir, manifestName),
        data: validated.manifestBytes,
      },
    );
  }

  for (const item of plannedWrites) {
    await assertRegularFileOrMissing(item.targetPath);
  }
  for (const item of plannedCoreSaves) {
    await assertRegularFileOrMissing(item.targetPath);
  }

  const installedFiles: string[] = [];
  for (const item of plannedWrites) {
    await writeTargetFileAtomic(item.targetPath, item.data);
    installedFiles.push(item.relPath);
  }

  const savedCoreFiles: string[] = [];
  for (const item of plannedCoreSaves) {
    await writeTargetFileAtomic(item.targetPath, item.data, 0o644);
    savedCoreFiles.push(item.fileName);
  }

  return {
    tarballSha256: validated.tarballSha256,
    version: validated.manifest.version,
    installedFiles: installedFiles.sort(),
    savedCoreFiles: savedCoreFiles.sort(),
  };
}

async function main(): Promise<void> {
  const args = parseReleaseFetchArgs(process.argv.slice(2));
  const result = await fetchAndVerifyCoreTarball(args);
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
}

const isMain =
  typeof process.argv[1] === "string" &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  await main();
}
