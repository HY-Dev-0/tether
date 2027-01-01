import { spawnSync } from "node:child_process";
import { existsSync, lstatSync, readlinkSync, realpathSync } from "node:fs";
import { chmod, copyFile, mkdir, readdir, stat } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(SCRIPT_DIR, "..");
const DEFAULT_SOURCE_ROOT = path.resolve(EXT_ROOT, "..");

export const PUBLIC_REQUIRED_FILES = [
  "LICENSE",
  "NOTICE",
  "tether/LICENSE",
  "README.md",
  "README.zh-CN.md",
  "README.ja.md",
  "README.ko.md",
  "README.es.md",
  "README.fr.md",
  "README.pt-BR.md",
  "README.ru.md",
  "README.ar.md",
  "tether/guides/tether-exclusive-features.md",
  "tether/guides/tether-exclusive-features.zh-CN.md",
  ".github/workflows/release.yml",
  ".github/workflows/ci-smoke.yml",
  "tether/plugin/shared/sync-policy-wasm-bytes.ts",
  "packages/desktop/build/entitlements.mac.plist",
  "packages/desktop/build/entitlements.mac.inherit.plist",
  "packages/desktop/build/entitlements.mac.plugin.plist",
] as const;

const EXCLUDED_PREFIXES = [
  ".git/",
  ".github/workflows/",
  "tether/crates/",
  "tether/zig/",
  "tether/docs/",
  "tether/.beads/",
  "tether/spikes/",
  "tether/dist/",
  "tether/release/",
] as const;

const EXCLUDED_EXACT = new Set([
  ".git",
  ".cnb.yml",
  ".github/dependabot.yml",
  ".github/FUNDING.yml",
  "tether/targets/ci/Dockerfile.cnb",
  "tether/scripts/cnb-publish-core-release.ts",
  "tether/scripts/remote-blind-review.ts",
  "tether/host/src/guards/beads.test.ts",
  "tether/host/src/guards/isolation-and-stealth.test.ts",
  "tether/host/src/release/release-pipeline.test.ts",
]);
const EXCLUDED_DIR_NAMES = new Set(["node_modules", ".zig-cache", "zig-out"]);
const FORBIDDEN_FILE_EXT_RE = /(?:\.rs|\.zig|\.map|\.map\.js|\.pdb|\.ppk|\.key|\.enc\.json)$/iu;
const FORBIDDEN_DEC_DOC_RE = /^DEC-.*\.md$/u;
const WORKFLOW_TEMPLATE_RE = /^github-tether-([A-Za-z0-9._-]+)\.yml$/u;
const BRANCH_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/u;

export interface ExportArgs {
  sourceRoot: string;
  outDir?: string;
  initGit: boolean;
  branch: string;
  dryRun: boolean;
  allowDirty: boolean;
}

export interface ExportOptions {
  sourceRoot?: string;
  outDir?: string;
  initGit?: boolean;
  branch?: string;
  dryRun?: boolean;
  allowDirty?: boolean;
}

export interface WorkflowMapping {
  from: string;
  to: string;
}

export interface ExportResult {
  dryRun: boolean;
  sourceRoot: string;
  outDir: string | null;
  copiedCount: number;
  excludedCount: number;
  workflowMappings: WorkflowMapping[];
  missingRequiredFiles: string[];
  gitInitialized: boolean;
  branch: string;
}

function toPosix(relPath: string): string {
  return relPath.replaceAll("\\", "/").replace(/^\.\//u, "");
}

function validateBranchName(branch: string): string {
  if (!BRANCH_RE.test(branch) || branch.includes("..") || branch.endsWith("/")) {
    throw new Error(`Invalid git branch name: ${branch}`);
  }
  return branch;
}

export function isExcludedPublicPath(relPath: string): boolean {
  const posix = toPosix(relPath);
  if (!posix) return true;
  if (EXCLUDED_EXACT.has(posix)) return true;
  for (const prefix of EXCLUDED_PREFIXES) {
    if (posix.startsWith(prefix)) return true;
  }
  const parts = posix.split("/");
  for (const part of parts) {
    if (EXCLUDED_DIR_NAMES.has(part)) return true;
  }
  const baseName = parts[parts.length - 1] ?? "";
  if (FORBIDDEN_FILE_EXT_RE.test(baseName)) return true;
  if (FORBIDDEN_DEC_DOC_RE.test(baseName)) return true;
  return false;
}

export function mapWorkflowTemplateToPublicPath(fileName: string): string | null {
  if (fileName.includes("..") || fileName.includes("/") || fileName.includes("\\")) {
    return null;
  }
  const match = WORKFLOW_TEMPLATE_RE.exec(fileName);
  if (!match) return null;
  const stem = match[1]!;
  if (!stem || stem.startsWith(".") || stem.includes("..")) return null;
  return `.github/workflows/${stem}.yml`;
}

function readOptionValue(
  argv: readonly string[],
  index: number,
  flag: string,
): { value: string; nextIndex: number } | null {
  const arg = argv[index]!;
  if (arg === flag) {
    const val = argv[index + 1];
    if (!val) throw new Error(`Missing value for ${flag}`);
    return { value: val, nextIndex: index + 1 };
  }
  const prefix = `${flag}=`;
  if (arg.startsWith(prefix)) {
    const val = arg.slice(prefix.length);
    if (!val) throw new Error(`Missing value for ${flag}`);
    return { value: val, nextIndex: index };
  }
  return null;
}

export function parseExportArgs(argv: readonly string[]): ExportArgs {
  let sourceRoot = DEFAULT_SOURCE_ROOT;
  let outDir: string | undefined;
  let initGit = false;
  let branch = "main";
  let dryRun = false;
  let allowDirty = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--init-git") {
      initGit = true;
      continue;
    }
    if (arg === "--dry-run") {
      dryRun = true;
      continue;
    }
    if (arg === "--allow-dirty") {
      allowDirty = true;
      continue;
    }
    const outOpt = readOptionValue(argv, i, "--out");
    if (outOpt) {
      outDir = path.resolve(outOpt.value);
      i = outOpt.nextIndex;
      continue;
    }
    const branchOpt = readOptionValue(argv, i, "--branch");
    if (branchOpt) {
      branch = validateBranchName(branchOpt.value);
      i = branchOpt.nextIndex;
      continue;
    }
    const sourceOpt = readOptionValue(argv, i, "--source");
    if (sourceOpt) {
      sourceRoot = path.resolve(sourceOpt.value);
      i = sourceOpt.nextIndex;
      continue;
    }
    throw new Error(`Unknown export-public-release-repo option: ${arg}`);
  }

  if (!dryRun && !outDir) {
    throw new Error("Missing required --out <dir> (or pass --dry-run)");
  }
  return { sourceRoot, outDir, initGit, branch, dryRun, allowDirty };
}

function isExcludedPublicDirOrFile(relPath: string): boolean {
  const posix = toPosix(relPath);
  return isExcludedPublicPath(posix) || isExcludedPublicPath(`${posix}/`);
}

function isWorkflowRelPath(relPath: string): boolean {
  const posix = toPosix(relPath);
  return posix === ".github/workflows" || posix.startsWith(".github/workflows/");
}

function isSubPath(parent: string, child: string): boolean {
  const rel = path.relative(path.resolve(parent), path.resolve(child));
  return (
    rel === "" ||
    (rel !== ".." && !rel.startsWith("../") && !rel.startsWith("..\\") && !path.isAbsolute(rel))
  );
}

function canonicalizePathWithMissingTail(targetPath: string, depth = 0): string {
  if (depth > 32) {
    throw new Error(`Too many symlink indirections resolving path: ${targetPath}`);
  }
  let current = path.resolve(targetPath);
  const tail: string[] = [];
  while (true) {
    const info = lstatSync(current, { throwIfNoEntry: false });
    if (info) {
      break;
    }
    const parent = path.dirname(current);
    if (parent === current) {
      return path.resolve(targetPath);
    }
    tail.push(path.basename(current));
    current = parent;
  }
  let canonicalBase: string;
  try {
    canonicalBase = realpathSync.native(current);
  } catch (error) {
    const info = lstatSync(current, { throwIfNoEntry: false });
    if (!info?.isSymbolicLink()) {
      throw error;
    }
    const linkTarget = readlinkSync(current);
    const parentCanon = canonicalizePathWithMissingTail(path.dirname(current), depth + 1);
    const nextPath = path.isAbsolute(linkTarget)
      ? linkTarget
      : path.resolve(parentCanon, linkTarget);
    canonicalBase = canonicalizePathWithMissingTail(nextPath, depth + 1);
  }
  return tail.length === 0 ? canonicalBase : path.join(canonicalBase, ...tail.toReversed());
}

function assertCleanGitWorktree(sourceRoot: string): void {
  const statusRes = spawnSync(
    "git",
    ["-c", "core.quotepath=false", "status", "--porcelain", "-uall"],
    {
      cwd: sourceRoot,
      encoding: "utf8",
      maxBuffer: 64 * 1024 * 1024,
      shell: false,
    },
  );
  if (statusRes.error) throw statusRes.error;
  if (statusRes.status !== 0) {
    throw new Error(`git status exited with code ${String(statusRes.status)}`);
  }
  if (statusRes.stdout.trim().length > 0) {
    throw new Error(
      "Refusing public release export from dirty git worktree (commit/clean changes or pass --allow-dirty)",
    );
  }
}

function validateSourceSymlink(sourceRoot: string, canonSource: string, rel: string): string {
  const fullPath = path.join(sourceRoot, ...rel.split("/"));
  let resolvedTarget: string;
  try {
    resolvedTarget = realpathSync.native(fullPath);
  } catch (error) {
    throw new Error(`Tracked symlink target missing or unreadable: ${rel}`, { cause: error });
  }
  if (!isSubPath(canonSource, resolvedTarget)) {
    throw new Error(`Tracked symlink escapes source repository: ${rel}`);
  }
  const targetRel = toPosix(path.relative(canonSource, resolvedTarget));
  if (!targetRel || isWorkflowRelPath(targetRel) || isExcludedPublicDirOrFile(targetRel)) {
    throw new Error(`Tracked symlink targets excluded path: ${rel} -> ${targetRel}`);
  }
  return resolvedTarget;
}

async function walkFilesRecursive(rootDir: string, skipGit: boolean): Promise<string[]> {
  const out: string[] = [];
  async function walk(current: string): Promise<void> {
    const entries = await readdir(current, { withFileTypes: true });
    for (const entry of entries) {
      if (skipGit && entry.name === ".git") continue;
      const fullPath = path.join(current, entry.name);
      if (entry.isDirectory()) {
        await walk(fullPath);
      } else if (entry.isFile()) {
        out.push(toPosix(path.relative(rootDir, fullPath)));
      }
    }
  }
  await walk(rootDir);
  return out.sort();
}

function enumerateSourceFiles(
  sourceRoot: string,
  options: { dryRun: boolean; allowDirty: boolean },
): Promise<string[]> {
  if (existsSync(path.join(sourceRoot, ".git"))) {
    const useTrackedOnly = !options.dryRun && !options.allowDirty;
    if (useTrackedOnly) {
      assertCleanGitWorktree(sourceRoot);
    }
    const lsArgs = useTrackedOnly
      ? ["-c", "core.quotepath=false", "ls-files", "-z", "--cached"]
      : [
          "-c",
          "core.quotepath=false",
          "ls-files",
          "-z",
          "--cached",
          "--others",
          "--exclude-standard",
        ];
    const res = spawnSync("git", lsArgs, {
      cwd: sourceRoot,
      encoding: "buffer",
      maxBuffer: 64 * 1024 * 1024,
      shell: false,
    });
    if (res.error) throw res.error;
    if (res.status !== 0) {
      throw new Error(`git ls-files exited with code ${String(res.status)}`);
    }
    const canonSource = realpathSync.native(sourceRoot);
    const unique = new Set<string>();
    const raw = res.stdout.toString("utf8");
    for (const item of raw.split("\0")) {
      if (!item) continue;
      const posix = toPosix(item);
      const fullPath = path.join(sourceRoot, ...posix.split("/"));
      const info = lstatSync(fullPath, { throwIfNoEntry: false });
      if (!info) continue;
      if (info.isFile()) {
        unique.add(posix);
      } else if (info.isSymbolicLink()) {
        if (!isExcludedPublicDirOrFile(posix)) {
          validateSourceSymlink(sourceRoot, canonSource, posix);
        }
        unique.add(posix);
      }
    }
    return Promise.resolve([...unique].sort());
  }
  return walkFilesRecursive(sourceRoot, true);
}

function auditWorkflowFileEntry(outDir: string, rel: string, violations: string[]): void {
  const wfName = rel.slice(".github/workflows/".length);
  if (wfName.includes("/") || !wfName.endsWith(".yml")) {
    violations.push(`unexpected workflow path: ${rel}`);
    return;
  }
  const stem = wfName.slice(0, -".yml".length);
  const templateRel = `tether/targets/ci/github-tether-${stem}.yml`;
  if (!existsSync(path.join(outDir, ...templateRel.split("/")))) {
    violations.push(`unmapped upstream workflow leaked: ${rel}`);
  }
}

function auditSymlinkEntry(
  fullPath: string,
  rel: string,
  canonOut: string,
  violations: string[],
): void {
  if (rel === ".github/workflows" || rel.startsWith(".github/workflows/")) {
    violations.push(`forbidden workflow symlink: ${rel}`);
    return;
  }
  if (isExcludedPublicDirOrFile(rel)) {
    violations.push(`forbidden exported symlink: ${rel}`);
    return;
  }
  let resolved: string;
  try {
    resolved = realpathSync.native(fullPath);
  } catch {
    violations.push(`broken or unreadable symlink: ${rel}`);
    return;
  }
  if (!isSubPath(canonOut, resolved)) {
    violations.push(`symlink escapes export root: ${rel}`);
    return;
  }
  const targetRel = toPosix(path.relative(canonOut, resolved));
  if (!targetRel || isWorkflowRelPath(targetRel) || isExcludedPublicDirOrFile(targetRel)) {
    violations.push(`symlink targets forbidden path: ${rel} -> ${targetRel}`);
  }
}

async function auditTreeWalk(
  outDir: string,
  canonOut: string,
  currentDir: string,
  isRoot: boolean,
  violations: string[],
): Promise<number> {
  let fileCount = 0;
  const entries = await readdir(currentDir);
  for (const name of entries) {
    if (isRoot && name === ".git") continue;
    const fullPath = path.join(currentDir, name);
    const rel = toPosix(path.relative(outDir, fullPath));
    const info = lstatSync(fullPath);
    if (info.isSymbolicLink()) {
      fileCount += 1;
      auditSymlinkEntry(fullPath, rel, canonOut, violations);
      continue;
    }
    if (info.isDirectory()) {
      if (rel !== ".github/workflows" && isExcludedPublicDirOrFile(rel)) {
        violations.push(`forbidden exported directory: ${rel}`);
        continue;
      }
      fileCount += await auditTreeWalk(outDir, canonOut, fullPath, false, violations);
      continue;
    }
    if (info.isFile()) {
      fileCount += 1;
      if (rel.startsWith(".github/workflows/")) {
        auditWorkflowFileEntry(outDir, rel, violations);
      } else if (isExcludedPublicPath(rel)) {
        violations.push(`forbidden exported path: ${rel}`);
      }
      continue;
    }
    violations.push(`unsupported filesystem entry: ${rel}`);
  }
  return fileCount;
}

export async function auditExportedPublicTree(outDir: string): Promise<{ fileCount: number }> {
  const canonOut = realpathSync.native(outDir);
  const violations: string[] = [];
  const fileCount = await auditTreeWalk(outDir, canonOut, outDir, true, violations);

  for (const req of PUBLIC_REQUIRED_FILES) {
    if (!existsSync(path.join(outDir, ...req.split("/")))) {
      violations.push(`missing required file: ${req}`);
    }
  }

  const gitDir = path.join(outDir, ".git");
  if (existsSync(gitDir)) {
    const revList = spawnSync("git", ["rev-list", "--all", "--count"], {
      cwd: outDir,
      encoding: "utf8",
      shell: false,
    });
    if (revList.error) throw revList.error;
    if (revList.status !== 0 || revList.stdout.trim() !== "0") {
      violations.push(
        `exported .git must have 0 commits (got status=${String(revList.status)} count=${JSON.stringify(revList.stdout.trim())})`,
      );
    }
    const packDir = path.join(gitDir, "objects", "pack");
    if (existsSync(packDir)) {
      const packs = (await readdir(packDir)).filter((name) => name.endsWith(".pack"));
      if (packs.length > 0) {
        violations.push(`exported .git contains packfiles: ${packs.join(", ")}`);
      }
    }
  }

  if (violations.length > 0) {
    throw new Error(`Public release export audit failed:\n${violations.join("\n")}`);
  }
  return { fileCount };
}

async function validateExportOutputDir(sourceRoot: string, outDir: string | null): Promise<string> {
  if (!outDir) {
    throw new Error("outDir is required when dryRun is false");
  }
  const canonSource = canonicalizePathWithMissingTail(sourceRoot);
  const canonOut = canonicalizePathWithMissingTail(outDir);
  if (isSubPath(canonSource, canonOut) || isSubPath(canonOut, canonSource)) {
    throw new Error(`Refusing export overlapping source repository: ${outDir}`);
  }
  if (existsSync(outDir)) {
    const existing = await readdir(outDir);
    if (existing.length > 0) {
      throw new Error(`Refusing export into non-empty directory: ${outDir}`);
    }
  }
  return outDir;
}

function collectWorkflowMappings(allowedFiles: readonly string[]): WorkflowMapping[] {
  const workflowMappings: WorkflowMapping[] = [];
  for (const rel of allowedFiles) {
    if (!rel.startsWith("tether/targets/ci/")) continue;
    const baseName = rel.slice("tether/targets/ci/".length);
    if (baseName.includes("/")) continue;
    const mapped = mapWorkflowTemplateToPublicPath(baseName);
    if (mapped) {
      workflowMappings.push({ from: rel, to: mapped });
    }
  }
  return workflowMappings;
}

async function copySingleFile(src: string, dest: string): Promise<void> {
  await mkdir(path.dirname(dest), { recursive: true });
  await copyFile(src, dest);
  if (process.platform !== "win32") {
    const info = await stat(src);
    await chmod(dest, info.mode & 0o777);
  }
}

async function copyValidatedDirectory(
  srcDir: string,
  destDir: string,
  canonSource: string,
  relPrefix: string,
  visited: Set<string>,
): Promise<void> {
  const canonDir = realpathSync.native(srcDir);
  if (visited.has(canonDir)) {
    throw new Error(`Symlink cycle detected exporting directory: ${relPrefix}`);
  }
  visited.add(canonDir);
  try {
    await mkdir(destDir, { recursive: true });
    for (const name of await readdir(srcDir)) {
      const childRel = `${relPrefix}/${name}`;
      if (isWorkflowRelPath(childRel) || isExcludedPublicDirOrFile(childRel)) continue;
      const childSrc = path.join(srcDir, name);
      const childDest = path.join(destDir, name);
      const resolved = realpathSync.native(childSrc);
      if (!isSubPath(canonSource, resolved)) {
        throw new Error(`Symlinked directory entry escapes source repository: ${childRel}`);
      }
      const targetRel = toPosix(path.relative(canonSource, resolved));
      if (!targetRel || isWorkflowRelPath(targetRel) || isExcludedPublicDirOrFile(targetRel)) {
        throw new Error(`Symlinked directory entry targets excluded path: ${childRel}`);
      }
      const info = await stat(resolved);
      if (info.isDirectory()) {
        await copyValidatedDirectory(resolved, childDest, canonSource, childRel, visited);
      } else if (info.isFile()) {
        await copySingleFile(resolved, childDest);
      }
    }
  } finally {
    visited.delete(canonDir);
  }
}

async function copyExportTree(
  sourceRoot: string,
  targetDir: string,
  allowedFiles: readonly string[],
  workflowMappings: readonly WorkflowMapping[],
): Promise<void> {
  const canonSource = realpathSync.native(sourceRoot);
  await mkdir(targetDir, { recursive: true });
  for (const rel of allowedFiles) {
    const src = path.join(sourceRoot, ...rel.split("/"));
    const dest = path.join(targetDir, ...rel.split("/"));
    const linfo = lstatSync(src);
    if (linfo.isSymbolicLink()) {
      const resolved = validateSourceSymlink(sourceRoot, canonSource, rel);
      const targetInfo = await stat(resolved);
      if (targetInfo.isDirectory()) {
        await copyValidatedDirectory(resolved, dest, canonSource, rel, new Set());
      } else if (targetInfo.isFile()) {
        await copySingleFile(resolved, dest);
      }
      continue;
    }
    await copySingleFile(src, dest);
  }
  for (const mapping of workflowMappings) {
    const src = path.join(sourceRoot, ...mapping.from.split("/"));
    const dest = path.join(targetDir, ...mapping.to.split("/"));
    await copySingleFile(src, dest);
  }
}

function initializeHistoryFreeGitRepo(
  targetDir: string,
  branch: string,
  expectedFileCount: number,
): void {
  const initRes = spawnSync("git", ["init", "-b", branch], {
    cwd: targetDir,
    stdio: "pipe",
    encoding: "utf8",
    shell: false,
  });
  if (initRes.error) throw initRes.error;
  if (initRes.status !== 0) {
    throw new Error(`git init failed: ${initRes.stderr.trim() || String(initRes.status)}`);
  }
  const addRes = spawnSync("git", ["-c", "core.autocrlf=false", "add", "-f", "-A"], {
    cwd: targetDir,
    stdio: "pipe",
    encoding: "utf8",
    shell: false,
  });
  if (addRes.error) throw addRes.error;
  if (addRes.status !== 0) {
    throw new Error(`git add -f -A failed: ${addRes.stderr.trim() || String(addRes.status)}`);
  }
  const lsRes = spawnSync("git", ["-c", "core.quotepath=false", "ls-files", "-z", "--cached"], {
    cwd: targetDir,
    encoding: "buffer",
    maxBuffer: 64 * 1024 * 1024,
    shell: false,
  });
  if (lsRes.error) throw lsRes.error;
  if (lsRes.status !== 0) {
    throw new Error(`git ls-files failed with code ${String(lsRes.status)}`);
  }
  const stagedCount = lsRes.stdout
    .toString("utf8")
    .split("\0")
    .filter((entry) => entry.length > 0).length;
  if (stagedCount === 0 || stagedCount !== expectedFileCount) {
    throw new Error(
      `Expected ${String(expectedFileCount)} staged files in fresh export repo, got ${String(stagedCount)}`,
    );
  }
  const revCount = spawnSync("git", ["rev-list", "--all", "--count"], {
    cwd: targetDir,
    encoding: "utf8",
    shell: false,
  });
  if (revCount.error) throw revCount.error;
  if (revCount.status !== 0 || revCount.stdout.trim() !== "0") {
    throw new Error(`Expected 0 commits in fresh export repo, got ${revCount.stdout.trim()}`);
  }
  const headCheck = spawnSync("git", ["rev-parse", "--verify", "HEAD"], {
    cwd: targetDir,
    encoding: "utf8",
    shell: false,
  });
  if (headCheck.status === 0) {
    throw new Error("Expected no HEAD commit in fresh history-free export repo");
  }
}

export async function exportPublicReleaseRepo(options: ExportOptions): Promise<ExportResult> {
  const sourceRoot = path.resolve(options.sourceRoot ?? DEFAULT_SOURCE_ROOT);
  const dryRun = Boolean(options.dryRun);
  const allowDirty = Boolean(options.allowDirty);
  const initGit = Boolean(options.initGit);
  const branch = validateBranchName(options.branch ?? "main");
  const outDir = options.outDir ? path.resolve(options.outDir) : null;
  const targetDir = dryRun ? null : await validateExportOutputDir(sourceRoot, outDir);

  const allSourceFiles = await enumerateSourceFiles(sourceRoot, { dryRun, allowDirty });
  const allowedFiles = allSourceFiles.filter((rel) => !isExcludedPublicPath(rel));
  const excludedCount = allSourceFiles.length - allowedFiles.length;
  const workflowMappings = collectWorkflowMappings(allowedFiles);
  const projectedSet = new Set<string>([...allowedFiles, ...workflowMappings.map((m) => m.to)]);
  const missingRequiredFiles = PUBLIC_REQUIRED_FILES.filter((req) => !projectedSet.has(req));

  if (dryRun) {
    if (missingRequiredFiles.length > 0) {
      throw new Error(
        `Public export dry-run missing required files: ${missingRequiredFiles.join(", ")}`,
      );
    }
    return {
      dryRun: true,
      sourceRoot,
      outDir,
      copiedCount: allowedFiles.length + workflowMappings.length,
      excludedCount,
      workflowMappings,
      missingRequiredFiles,
      gitInitialized: false,
      branch,
    };
  }

  const copiedCount = allowedFiles.length + workflowMappings.length;
  await copyExportTree(sourceRoot, targetDir!, allowedFiles, workflowMappings);
  await auditExportedPublicTree(targetDir!);
  if (initGit) {
    initializeHistoryFreeGitRepo(targetDir!, branch, copiedCount);
  }

  return {
    dryRun: false,
    sourceRoot,
    outDir: targetDir,
    copiedCount,
    excludedCount,
    workflowMappings,
    missingRequiredFiles: [],
    gitInitialized: initGit,
    branch,
  };
}

async function main(): Promise<void> {
  const args = parseExportArgs(process.argv.slice(2));
  const result = await exportPublicReleaseRepo(args);
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
}

const isMain =
  typeof process.argv[1] === "string" &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  await main();
}
