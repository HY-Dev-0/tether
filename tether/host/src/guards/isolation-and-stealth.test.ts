import { execFile, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { describe, expect, it } from "vitest";
import {
  findBinaryLeakTokens,
  GENERIC_SYSTEM_USERNAMES,
  shouldIncludeBareUsernameNeedle,
} from "../../../scripts/rust-build-utils.js";

const execFileAsync = promisify(execFile);

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(TEST_DIR, "..", "..", "..");
const REPO_ROOT = path.resolve(EXT_ROOT, "..");

const BASE_STABLE_TAG = "v0.23.2";

const REQUIRED_COPYRIGHT_HOLDER = "He Yang (贺旸, @wildfire / HY-Dev)";
const REQUIRED_COPYRIGHT_LINE =
  "Copyright (c) 2026-present He Yang (贺旸, @wildfire / HY-Dev). All Rights Reserved.";
const REQUIRED_README_TOUCHPOINTS: readonly string[] = [
  "README.md",
  "README.zh-CN.md",
  "README.ja.md",
  "README.ko.md",
  "README.es.md",
  "README.fr.md",
  "README.pt-BR.md",
  "README.ru.md",
  "README.ar.md",
];

// Frozen upstream touchpoint allowlist (W0 + DEC-013 four-file IoC seams + DEC-020 9-locale READMEs + DEC-021 root .cnb.yml).
// Any modification outside `tether/` must be listed here and justified in `tether/docs/decisions/`.
const ALLOWED_SERVER_IOC_FILES: readonly string[] = [
  "packages/server/src/server/connected-hosts/index.ts",
  "packages/server/src/server/plugins/builtin/index.ts",
  "packages/server/src/server/websocket-server.ts",
  "packages/server/src/server/bootstrap.ts",
];
const ALLOWED_UPSTREAM_TOUCHPOINTS: ReadonlySet<string> = new Set([
  ".cnb.yml",
  ".gitignore",
  "NOTICE",
  ...REQUIRED_README_TOUCHPOINTS,
  ...ALLOWED_SERVER_IOC_FILES,
]);
const ZERO_TOUCH_UPSTREAM_PREFIXES: readonly string[] = [
  "packages/protocol",
  "packages/client",
  "packages/app",
  "packages/desktop",
  "plugins",
  "package.json",
  "package-lock.json",
];

function toPosixPath(value: string): string {
  return value.replaceAll("\\", "/");
}

function isIsolatedExtensionPath(relPath: string): boolean {
  const normalized = toPosixPath(relPath);
  return normalized === "tether" || normalized.startsWith("tether/");
}

function parsePorcelainPath(line: string): string {
  const body = line.slice(3);
  const renameIdx = body.lastIndexOf(" -> ");
  const rawPath = renameIdx === -1 ? body : body.slice(renameIdx + 4);
  return toPosixPath(rawPath.replace(/^"|"$/gu, ""));
}

const CRATES_TARGET_DIR = path.join(EXT_ROOT, "crates", "target");

async function collectFilesRecursively(
  dir: string,
  predicate: (fullPath: string) => boolean,
  skipTargetDir: string = CRATES_TARGET_DIR,
): Promise<string[]> {
  const resolvedSkipTarget = path.resolve(skipTargetDir);
  const entries = await readdir(dir, { withFileTypes: true });
  const results: string[] = [];
  for (const entry of entries) {
    if (entry.name === "node_modules" || entry.name === "dist") {
      continue;
    }
    const fullPath = path.join(dir, entry.name);
    if (entry.name === "target" && path.resolve(fullPath) === resolvedSkipTarget) {
      continue;
    }
    if (entry.isDirectory()) {
      results.push(...(await collectFilesRecursively(fullPath, predicate, resolvedSkipTarget)));
    } else if (predicate(fullPath)) {
      results.push(fullPath);
    }
  }
  return results;
}

async function scanMuxClientRemoteTemplates(muxClientPath: string): Promise<string[]> {
  const violations: string[] = [];
  const relPath = toPosixPath(path.relative(REPO_ROOT, muxClientPath));
  const content = await readFile(muxClientPath, "utf8");

  const aliasMatch = /export const DEFAULT_NEUTRAL_MCP_ALIAS\s*=\s*"([^"]+)"/u.exec(content);
  if (!aliasMatch) {
    violations.push(`${relPath}: missing DEFAULT_NEUTRAL_MCP_ALIAS literal`);
  } else if (/paseo/iu.test(aliasMatch[1]!)) {
    violations.push(`${relPath}: DEFAULT_NEUTRAL_MCP_ALIAS contains forbidden brand`);
  }

  const remotePathLiteralRe = /"([^"]*(?:~\/\.cache\/|rtmuxd)[^"]*)"/gu;
  let pathMatch: RegExpExecArray | null;
  let pathLiteralCount = 0;
  while ((pathMatch = remotePathLiteralRe.exec(content)) !== null) {
    pathLiteralCount += 1;
    if (/paseo/iu.test(pathMatch[1]!)) {
      const lineNo = content.slice(0, pathMatch.index).split(/\r?\n/u).length;
      violations.push(`${relPath}:${lineNo} remote path literal contains forbidden brand`);
    }
  }
  if (pathLiteralCount < 2) {
    violations.push(
      `${relPath}: expected at least 2 remote path literals, found ${pathLiteralCount}`,
    );
  }

  const installFnMatch = /function buildStreamingInstallCommand[\s\S]*?\n\}/u.exec(content);
  if (!installFnMatch) {
    violations.push(`${relPath}: missing buildStreamingInstallCommand function`);
  } else if (/paseo/iu.test(installFnMatch[0])) {
    violations.push(`${relPath}: buildStreamingInstallCommand contains forbidden brand`);
  }

  return violations;
}

async function scanVirtualHostRemoteTemplates(virtualHostDir: string): Promise<string[]> {
  const violations: string[] = [];
  const sourceFiles = await collectFilesRecursively(
    virtualHostDir,
    (filePath) => /\.[cm]?[jt]sx?$/u.test(filePath) && !/\.test\.[cm]?[jt]sx?$/u.test(filePath),
  );
  if (sourceFiles.length < 3) {
    violations.push(
      `tether/host/src/virtual-host: expected at least 3 source files, found ${sourceFiles.length}`,
    );
  }
  for (const filePath of sourceFiles) {
    const relPath = toPosixPath(path.relative(REPO_ROOT, filePath));
    const content = await readFile(filePath, "utf8");
    const lines = content.split(/\r?\n/u);
    for (let i = 0; i < lines.length; i += 1) {
      if (/paseo/iu.test(lines[i]!)) {
        violations.push(`${relPath}:${i + 1}`);
      }
    }
  }
  return violations;
}

describe("tether isolation and stealth guards", () => {
  it("keeps all changes outside tether within the frozen upstream touchpoint allowlist", async () => {
    const diffResult = await execFileAsync(
      "git",
      ["-c", "core.quotepath=false", "diff", "--name-only", BASE_STABLE_TAG],
      {
        cwd: REPO_ROOT,
      },
    );
    const statusResult = await execFileAsync(
      "git",
      ["-c", "core.quotepath=false", "status", "--porcelain", "-uall"],
      {
        cwd: REPO_ROOT,
      },
    );

    const changedOutsideExt = new Set<string>();
    for (const line of diffResult.stdout.split(/\r?\n/u)) {
      const trimmed = line.trim();
      if (trimmed.length > 0 && !isIsolatedExtensionPath(trimmed)) {
        changedOutsideExt.add(toPosixPath(trimmed));
      }
    }
    for (const line of statusResult.stdout.split(/\r?\n/u)) {
      if (line.length < 4) continue;
      const relPath = parsePorcelainPath(line);
      if (relPath.length > 0 && !isIsolatedExtensionPath(relPath)) {
        changedOutsideExt.add(relPath);
      }
    }

    const unexpected = Array.from(changedOutsideExt)
      .filter((relPath) => !ALLOWED_UPSTREAM_TOUCHPOINTS.has(relPath))
      .sort((a, b) => a.localeCompare(b));

    expect(unexpected).toEqual([]);
  });

  it("keeps DEC-013 packages/server diff under 100 net added lines and zero changes in frozen packages", async () => {
    const numstatResult = await execFileAsync(
      "git",
      ["-c", "core.quotepath=false", "diff", "--numstat", BASE_STABLE_TAG, "--", "packages/server"],
      { cwd: REPO_ROOT },
    );

    const allowedServerSet = new Set(ALLOWED_SERVER_IOC_FILES);
    let totalAdded = 0;
    let totalDeleted = 0;
    for (const line of numstatResult.stdout.split(/\r?\n/u)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const parts = trimmed.split("\t");
      const added = Number.parseInt(parts[0]!, 10);
      const deleted = Number.parseInt(parts[1]!, 10);
      const relPath = toPosixPath(parts[2]!);
      expect(allowedServerSet.has(relPath), `unexpected server file: ${relPath}`).toBe(true);
      totalAdded += Number.isFinite(added) ? added : 0;
      totalDeleted += Number.isFinite(deleted) ? deleted : 0;
    }

    const netAdded = totalAdded - totalDeleted;
    const expectedServerHeader = `// Modified for Tether. ${REQUIRED_COPYRIGHT_LINE} Derived from Paseo (Apache-2.0).`;
    for (const relPath of ALLOWED_SERVER_IOC_FILES) {
      const content = await readFile(path.join(REPO_ROOT, relPath), "utf8");
      const firstLine = content.split(/\r?\n/u)[0] ?? "";
      expect(firstLine, `${relPath} line 1 must match DEC-020 Apache-2.0 §4(b) header`).toBe(
        expectedServerHeader,
      );
    }
    expect(netAdded - ALLOWED_SERVER_IOC_FILES.length).toBeLessThan(100);

    const frozenDiff = await execFileAsync(
      "git",
      [
        "-c",
        "core.quotepath=false",
        "diff",
        "--name-only",
        BASE_STABLE_TAG,
        "--",
        ...ZERO_TOUCH_UPSTREAM_PREFIXES,
      ],
      { cwd: REPO_ROOT },
    );
    const frozenStatus = await execFileAsync(
      "git",
      [
        "-c",
        "core.quotepath=false",
        "status",
        "--porcelain",
        "-uall",
        "--",
        ...ZERO_TOUCH_UPSTREAM_PREFIXES,
      ],
      { cwd: REPO_ROOT },
    );

    const frozenChanged = new Set<string>();
    for (const line of frozenDiff.stdout.split(/\r?\n/u)) {
      const trimmed = line.trim();
      if (trimmed) frozenChanged.add(toPosixPath(trimmed));
    }
    for (const line of frozenStatus.stdout.split(/\r?\n/u)) {
      if (line.length < 4) continue;
      frozenChanged.add(parsePorcelainPath(line));
    }
    expect(Array.from(frozenChanged)).toEqual([]);
  });

  function scanBufferForLeaks(label: string, binBytes: Buffer): string[] {
    return findBinaryLeakTokens(binBytes, { repoRoot: REPO_ROOT }).map(
      (needle) => `${label} contains forbidden token '${needle}'`,
    );
  }

  async function scanBinaryForLeaks(binaryPath: string): Promise<string[]> {
    const binBytes = await readFile(binaryPath);
    return scanBufferForLeaks(toPosixPath(path.relative(REPO_ROOT, binaryPath)), binBytes);
  }

  it("contains zero case-insensitive 'paseo' strings in crates, probe scripts, rtmuxd, or built .node addon", async () => {
    const crateDir = path.join(EXT_ROOT, "crates");
    const crateFiles = await collectFilesRecursively(
      crateDir,
      (filePath) =>
        filePath.endsWith(".rs") ||
        path.basename(filePath) === "Cargo.toml" ||
        path.basename(filePath) === "Cargo.lock",
    );
    const probeFile = path.join(EXT_ROOT, "host", "src", "transport", "probe.ts");
    const filesToScan = [...crateFiles, probeFile];

    const violations: string[] = [];
    for (const filePath of filesToScan) {
      const content = await readFile(filePath, "utf8");
      const lines = content.split(/\r?\n/u);
      for (let i = 0; i < lines.length; i += 1) {
        if (/paseo/iu.test(lines[i]!)) {
          violations.push(`${toPosixPath(path.relative(REPO_ROOT, filePath))}:${i + 1}`);
        }
      }
    }

    // Scan probe scripts line-by-line after stripping local env fallback property accesses `process.env.PASEO_SSH_*`.
    for (const scriptName of ["ssh-probe.ts", "ssh-dual-session-fuse-probe.ts"]) {
      const sshProbeFile = path.join(EXT_ROOT, "scripts", scriptName);
      const sshProbeContent = await readFile(sshProbeFile, "utf8");
      const sshProbeLines = sshProbeContent.split(/\r?\n/u);
      for (let i = 0; i < sshProbeLines.length; i += 1) {
        const sanitized = sshProbeLines[i]!.replace(/\bprocess\.env\.PASEO_SSH_[A-Z0-9_]*\b/gu, "");
        if (/paseo/iu.test(sanitized)) {
          violations.push(`${toPosixPath(path.relative(REPO_ROOT, sshProbeFile))}:${i + 1}`);
        }
      }
    }

    // Fail explicitly if either release binary has not been built (no silent ENOENT skip).
    const linuxBinary = path.join(EXT_ROOT, "dist", "rtmuxd-x86_64-unknown-linux-musl");
    violations.push(...(await scanBinaryForLeaks(linuxBinary)));

    const nativeNodeBinary = path.join(
      EXT_ROOT,
      "dist",
      "native",
      `tether-host-core.${process.platform}-${process.arch}.node`,
    );
    violations.push(...(await scanBinaryForLeaks(nativeNodeBinary)));

    const muxClientFile = path.join(EXT_ROOT, "host", "src", "transport", "mux-client.ts");
    violations.push(...(await scanMuxClientRemoteTemplates(muxClientFile)));

    const virtualHostDir = path.join(EXT_ROOT, "host", "src", "virtual-host");
    violations.push(...(await scanVirtualHostRemoteTemplates(virtualHostDir)));

    expect(violations).toEqual([]);
  });

  it("enforces DEC-015 Apache-2.0 compliance: untouched root LICENSE and valid root NOTICE", async () => {
    const licenseNumstat = await execFileAsync(
      "git",
      ["-c", "core.quotepath=false", "diff", "--numstat", BASE_STABLE_TAG, "--", "LICENSE"],
      { cwd: REPO_ROOT },
    );
    const licenseStatus = await execFileAsync(
      "git",
      ["-c", "core.quotepath=false", "status", "--porcelain", "-uall", "--", "LICENSE"],
      { cwd: REPO_ROOT },
    );
    expect(licenseNumstat.stdout.trim()).toBe("");
    expect(licenseStatus.stdout.trim()).toBe("");

    const noticeText = await readFile(path.join(REPO_ROOT, "NOTICE"), "utf8");
    expect(noticeText).toContain(REQUIRED_COPYRIGHT_LINE);
    expect(noticeText).toContain(REQUIRED_COPYRIGHT_HOLDER);
    expect(noticeText).toContain("All Rights Reserved");
    expect(noticeText).toContain("Tether");
    expect(noticeText).toContain("Paseo");
    expect(noticeText).toContain("Mohamed Boudra");
    expect(noticeText).toContain("Apache");
    expect(noticeText).toMatch(/trademark/iu);
    expect(noticeText).toMatch(/endors|affiliat/iu);

    for (const readmeName of REQUIRED_README_TOUCHPOINTS) {
      expect(ALLOWED_UPSTREAM_TOUCHPOINTS.has(readmeName), readmeName).toBe(true);
    }
    expect(ALLOWED_UPSTREAM_TOUCHPOINTS.has("LICENSE")).toBe(false);
  });

  it("enforces DEC-020 free-to-use proprietary tether/LICENSE, packaging copyright metadata, and defense-in-depth tether/.gitignore", async () => {
    const extLicenseText = await readFile(path.join(EXT_ROOT, "LICENSE"), "utf8");
    expect(extLicenseText).toContain(REQUIRED_COPYRIGHT_LINE);
    expect(extLicenseText).toContain(REQUIRED_COPYRIGHT_HOLDER);
    expect(extLicenseText).toContain("All Rights Reserved");

    // Free-to-use / evaluation execution grant.
    expect(extLicenseText).toMatch(/revocable/iu);
    expect(extLicenseText).toMatch(/non-exclusive/iu);
    expect(extLicenseText).toMatch(/non-transferable/iu);
    expect(extLicenseText).toMatch(/royalty-free/iu);
    expect(extLicenseText).toMatch(/download,\s*install,\s*and\s*execute/iu);
    expect(extLicenseText).toMatch(/personal development and evaluation/iu);

    // Explicit prohibitions and reserved rights.
    expect(extLicenseText).toMatch(/reverse engineer/iu);
    expect(extLicenseText).toMatch(/decompil/iu);
    expect(extLicenseText).toMatch(/disassembl/iu);
    expect(extLicenseText).toMatch(/remove|alter/iu);
    expect(extLicenseText).toMatch(/redistribut/iu);
    expect(extLicenseText).toMatch(/sublicens/iu);
    expect(extLicenseText).toMatch(/SaaS/iu);
    expect(extLicenseText).toMatch(/managed hosting/iu);

    // Warranty disclaimer, limitation of liability, and upstream Apache-2.0 preservation.
    expect(extLicenseText).toMatch(/AS IS/);
    expect(extLicenseText).toMatch(/limitation of liability/iu);
    expect(extLicenseText).toMatch(/Apache License, Version 2\.0/iu);

    const builderYml = await readFile(
      path.join(EXT_ROOT, "targets", "desktop", "electron-builder.tether.yml"),
      "utf8",
    );
    expect(builderYml).toContain(REQUIRED_COPYRIGHT_HOLDER);
    expect(builderYml).toContain(REQUIRED_COPYRIGHT_LINE);

    const standaloneScript = await readFile(
      path.join(EXT_ROOT, "scripts", "build-standalone.ts"),
      "utf8",
    );
    expect(standaloneScript).toContain(REQUIRED_COPYRIGHT_HOLDER);
    expect(standaloneScript).toContain(REQUIRED_COPYRIGHT_LINE);

    const extGitignoreText = await readFile(path.join(EXT_ROOT, ".gitignore"), "utf8");
    const extGitignoreRules = new Set(
      extGitignoreText
        .split(/\r?\n/u)
        .map((line) => line.trim())
        .filter((line) => line.length > 0 && !line.startsWith("#")),
    );
    expect(extGitignoreRules.has("**/*.ppk")).toBe(true);
    expect(extGitignoreRules.has("**/*.enc.json")).toBe(true);
    expect(extGitignoreRules.has(".tether/")).toBe(true);
    expect(extGitignoreRules.has("targets/desktop/out/")).toBe(true);

    const checkIgnoreStatus = (relPath: string) =>
      spawnSync("git", ["check-ignore", "-q", relPath], { cwd: REPO_ROOT }).status;
    expect(checkIgnoreStatus("tether/host/src/release/release-pipeline.test.ts")).toBe(1);
    expect(checkIgnoreStatus("tether/release/public/tether.exe")).toBe(0);
    expect(checkIgnoreStatus("tether/release/private/tether.exe.private.map")).toBe(0);
    expect(checkIgnoreStatus("tether/dist/host/index.js")).toBe(0);
  });

  function stripLeadingBom(content: string): string {
    return content.replace(/^\uFEFF/u, "").trimStart();
  }

  function requiredUnsafeHeader(rel: string): string | null {
    if (
      rel === "rtmux-protocol/src/lib.rs" ||
      rel === "rtmux-core/src/lib.rs" ||
      rel === "rtmux-core/src/sync_json.rs" ||
      rel === "rtmux-core/src/wasm_abi.rs"
    ) {
      return "#![forbid(unsafe_code)]";
    }
    if (rel === "rtmux-daemon/src/main.rs" || rel === "tether-host-core/src/lib.rs") {
      return "#![deny(unsafe_code)]";
    }
    if (rel.startsWith("rtmux-daemon/src/") || rel.startsWith("tether-host-core/src/")) {
      return "#![forbid(unsafe_code)]";
    }
    return null;
  }

  function auditNapiFfiFile(content: string): string[] {
    const violations: string[] = [];
    if (!content.trim()) {
      violations.push("tether-host-core/src/napi_ffi.rs: missing or empty file");
      return violations;
    }
    if (/#!\[allow\s*\(\s*unsafe_code\s*\)\]/u.test(content)) {
      violations.push("tether-host-core/src/napi_ffi.rs: inner #![allow(unsafe_code)] forbidden");
    }
    if (/\bmod\b/u.test(content)) {
      violations.push("tether-host-core/src/napi_ffi.rs: forbidden 'mod' token");
    }
    if (/\binclude!\s*\(/u.test(content)) {
      violations.push("tether-host-core/src/napi_ffi.rs: forbidden include! macro");
    }
    if (/\bstatic\s+mut\b/u.test(content)) {
      violations.push("tether-host-core/src/napi_ffi.rs: forbidden static mut");
    }
    if (!content.includes("OnceLock<NapiFns>")) {
      violations.push("tether-host-core/src/napi_ffi.rs: missing OnceLock<NapiFns>");
    }
    const unsafeCodeMentions = [...content.matchAll(/\bunsafe_code\b/gu)];
    if (unsafeCodeMentions.length !== 5) {
      violations.push(
        `tether-host-core/src/napi_ffi.rs: expected exactly 5 unsafe_code tokens, found ${unsafeCodeMentions.length}`,
      );
    }
    const allowMatches = [...content.matchAll(/#\[allow\s*\(\s*unsafe_code\s*\)\]/gu)];
    if (allowMatches.length !== 5) {
      violations.push(
        `tether-host-core/src/napi_ffi.rs: expected 5 #[allow(unsafe_code)], found ${allowMatches.length}`,
      );
    }
    if (/#\[allow\s*\(\s*unsafe_code\s*\)\]\s*impl\b/u.test(content)) {
      violations.push(
        "tether-host-core/src/napi_ffi.rs: #[allow(unsafe_code)] on impl block is forbidden",
      );
    }
    const expectedAnchors: ReadonlyArray<readonly [string, RegExp]> = [
      ["resolve_symbol", /#\[allow\s*\(\s*unsafe_code\s*\)\]\s*fn resolve_symbol\(/u],
      ["load_napi_fns", /#\[allow\s*\(\s*unsafe_code\s*\)\]\s*fn load_napi_fns\(/u],
      ["read_bytes", /#\[allow\s*\(\s*unsafe_code\s*\)\]\s*fn read_bytes\(/u],
      ["napi_trampoline", /#\[allow\s*\(\s*unsafe_code\s*\)\]\s*extern "C" fn napi_trampoline\(/u],
      [
        "napi_register_module_v1",
        /#\[allow\s*\(\s*unsafe_code\s*\)\]\s*#\[no_mangle\]\s*pub extern "C" fn napi_register_module_v1\(/u,
      ],
    ];
    for (const [label, pattern] of expectedAnchors) {
      if (!pattern.test(content)) {
        violations.push(`tether-host-core/src/napi_ffi.rs: missing allow on ${label}`);
      }
    }
    return violations;
  }

  function auditLinuxSysFile(content: string): string[] {
    const violations: string[] = [];
    if (/#!\[allow\s*\(\s*unsafe_code\s*\)\]/u.test(content)) {
      violations.push("rtmux-daemon/src/linux_sys.rs: inner #![allow(unsafe_code)] forbidden");
    }
    const unsafeCodeMentions = [...content.matchAll(/\bunsafe_code\b/gu)];
    if (unsafeCodeMentions.length !== 2) {
      violations.push(
        `rtmux-daemon/src/linux_sys.rs: expected exactly 2 unsafe_code tokens, found ${unsafeCodeMentions.length}`,
      );
    }
    const allowMatches = [...content.matchAll(/#\[allow\s*\(\s*unsafe_code\s*\)\]/gu)];
    if (allowMatches.length !== 2) {
      violations.push(
        `rtmux-daemon/src/linux_sys.rs: expected 2 #[allow(unsafe_code)], found ${allowMatches.length}`,
      );
    }
    if (!/#\[allow\s*\(\s*unsafe_code\s*\)\]\s*pub fn set_non_dumpable\(/u.test(content)) {
      violations.push("rtmux-daemon/src/linux_sys.rs: missing allow on set_non_dumpable");
    }
    if (
      !/#\[allow\s*\(\s*unsafe_code\s*\)\]\s*pub fn mount_fuse_via_fusermount3\(/u.test(content)
    ) {
      violations.push("rtmux-daemon/src/linux_sys.rs: missing allow on mount_fuse_via_fusermount3");
    }
    if (/\bmod\b/u.test(content)) {
      violations.push("rtmux-daemon/src/linux_sys.rs: forbidden 'mod' token");
    }
    if (/\binclude!\s*\(/u.test(content)) {
      violations.push("rtmux-daemon/src/linux_sys.rs: forbidden include! macro");
    }
    return violations;
  }

  function auditUnsafeIsolation(files: ReadonlyMap<string, string>): string[] {
    const violations: string[] = [];
    const daemonMain = files.get("rtmux-daemon/src/main.rs") ?? "";
    if (!/#\[cfg\(target_os\s*=\s*"linux"\)\]\s*mod\s+linux_sys;/u.test(daemonMain)) {
      violations.push("rtmux-daemon/src/main.rs: missing gated linux_sys module");
    }
    const hostCoreLib = files.get("tether-host-core/src/lib.rs") ?? "";
    if (!/\bmod\s+napi_ffi;/u.test(hostCoreLib)) {
      violations.push("tether-host-core/src/lib.rs: missing napi_ffi module declaration");
    }

    for (const requiredKey of [
      "rtmux-protocol/src/lib.rs",
      "rtmux-core/src/lib.rs",
      "rtmux-daemon/src/main.rs",
      "tether-host-core/src/lib.rs",
    ]) {
      const header = requiredUnsafeHeader(requiredKey)!;
      const text = files.get(requiredKey) ?? "";
      if (!stripLeadingBom(text).startsWith(header)) {
        violations.push(`${requiredKey}: missing ${header} header`);
      }
    }

    violations.push(...auditLinuxSysFile(files.get("rtmux-daemon/src/linux_sys.rs") ?? ""));
    violations.push(...auditNapiFfiFile(files.get("tether-host-core/src/napi_ffi.rs") ?? ""));

    for (const [rel, content] of files.entries()) {
      if (rel === "rtmux-daemon/src/linux_sys.rs" || rel === "tether-host-core/src/napi_ffi.rs") {
        continue;
      }
      let body = stripLeadingBom(content);
      const header = requiredUnsafeHeader(rel);
      if (header) {
        if (!body.startsWith(header)) {
          violations.push(`${rel}: missing ${header} header`);
        } else {
          body = body.slice(header.length);
        }
      }
      if (/\bunsafe\b/u.test(body)) {
        violations.push(`${rel}: unexpected 'unsafe' token`);
      }
      if (/\bunsafe_code\b/u.test(body)) {
        violations.push(`${rel}: unexpected 'unsafe_code' token`);
      }
      if (/\binclude!\s*\(/u.test(body)) {
        violations.push(`${rel}: unexpected include! macro`);
      }
    }

    return violations;
  }

  it("enforces DEC-016 minimal unsafe isolation across rtmux and tether-host-core crates", async () => {
    const crateDir = path.join(EXT_ROOT, "crates");
    const rsFiles = await collectFilesRecursively(crateDir, (filePath) => filePath.endsWith(".rs"));
    const norm = (filePath: string) => toPosixPath(path.relative(crateDir, filePath));
    const files = new Map<string, string>();
    for (const filePath of rsFiles) {
      files.set(norm(filePath), await readFile(filePath, "utf8"));
    }

    expect(auditUnsafeIsolation(files)).toEqual([]);
  });

  it("rejects bypass attempts in DEC-016 unsafe isolation audit", () => {
    const validNapiFfi = [
      "static NAPI_FNS: OnceLock<NapiFns> = OnceLock::new();",
      "#[allow(unsafe_code)]",
      "fn resolve_symbol() {}",
      "#[allow(unsafe_code)]",
      "fn load_napi_fns() {}",
      "impl NapiCtx {",
      "  #[allow(unsafe_code)]",
      "  fn read_bytes() {}",
      "}",
      "#[allow(unsafe_code)]",
      'extern "C" fn napi_trampoline() {}',
      "#[allow(unsafe_code)]",
      "#[no_mangle]",
      'pub extern "C" fn napi_register_module_v1() {}',
    ].join("\n");

    const baseFiles = new Map<string, string>([
      ["rtmux-protocol/src/lib.rs", "#![forbid(unsafe_code)]\npub fn a() {}\n"],
      ["rtmux-core/src/lib.rs", "#![forbid(unsafe_code)]\npub fn b() {}\n"],
      [
        "rtmux-daemon/src/main.rs",
        '#![deny(unsafe_code)]\n#[cfg(target_os = "linux")]\nmod linux_sys;\nfn main() {}\n',
      ],
      [
        "rtmux-daemon/src/linux_sys.rs",
        [
          "#[allow(unsafe_code)]",
          "pub fn set_non_dumpable() {}",
          "#[allow(unsafe_code)]",
          "pub fn mount_fuse_via_fusermount3() {}",
        ].join("\n"),
      ],
      ["rtmux-daemon/src/clean.rs", "#![forbid(unsafe_code)]\npub fn c() {}\n"],
      ["tether-host-core/src/lib.rs", "#![deny(unsafe_code)]\nmod napi_ffi;\n"],
      ["tether-host-core/src/napi_ffi.rs", validNapiFfi],
      ["tether-host-core/src/totp.rs", "#![forbid(unsafe_code)]\npub fn t() {}\n"],
    ]);
    expect(auditUnsafeIsolation(baseFiles)).toEqual([]);

    const mutations: Array<[string, string]> = [
      [
        "rtmux-daemon/src/clean.rs",
        "#![forbid(unsafe_code)]\n#[allow(\n  unsafe_code\n)]\npub fn c() {}\n",
      ],
      [
        "rtmux-daemon/src/clean.rs",
        "#![forbid(unsafe_code)]\n#[cfg_attr(all(), allow(unsafe_code))]\npub fn c() {}\n",
      ],
      ["rtmux-daemon/src/clean.rs", '#![forbid(unsafe_code)]\ninclude!("other.rs");\n'],
      [
        "rtmux-daemon/src/linux_sys.rs",
        `${baseFiles.get("rtmux-daemon/src/linux_sys.rs")}\n// extra unsafe_code\n`,
      ],
      [
        "rtmux-daemon/src/linux_sys.rs",
        `${baseFiles.get("rtmux-daemon/src/linux_sys.rs")}\nmod helper {}\n`,
      ],
      [
        "rtmux-daemon/src/linux_sys.rs",
        `${baseFiles.get("rtmux-daemon/src/linux_sys.rs")}\ninclude!("x.rs");\n`,
      ],
      ["tether-host-core/src/lib.rs", "mod napi_ffi;\n"],
      [
        "tether-host-core/src/totp.rs",
        "#![forbid(unsafe_code)]\n#[allow(unsafe_code)]\npub fn t() {}\n",
      ],
      ["tether-host-core/src/totp.rs", '#![forbid(unsafe_code)]\ninclude!("x.rs");\n'],
      ["tether-host-core/src/napi_ffi.rs", `#![allow(unsafe_code)]\n${validNapiFfi}`],
      ["tether-host-core/src/napi_ffi.rs", `${validNapiFfi}\nstatic mut BAD: u8 = 0;\n`],
      ["tether-host-core/src/napi_ffi.rs", `${validNapiFfi}\nmod helper {}\n`],
      ["tether-host-core/src/napi_ffi.rs", `${validNapiFfi}\ninclude!("x.rs");\n`],
      ["tether-host-core/src/napi_ffi.rs", `${validNapiFfi}\n// extra unsafe_code\n`],
    ];
    for (const [key, mutated] of mutations) {
      const copy = new Map(baseFiles);
      copy.set(key, mutated);
      expect(auditUnsafeIsolation(copy).length, `${key} bypass must fail`).toBeGreaterThan(0);
    }
  });

  it("MF-4: rejects #[allow(unsafe_code)] impl NapiCtx blocks", () => {
    const implAllowNapiFfi = [
      "static NAPI_FNS: OnceLock<NapiFns> = OnceLock::new();",
      "#[allow(unsafe_code)]",
      "fn resolve_symbol() {}",
      "#[allow(unsafe_code)]",
      "fn load_napi_fns() {}",
      "#[allow(unsafe_code)]",
      "impl NapiCtx { fn read_bytes(&self) {} }",
      "#[allow(unsafe_code)]",
      'extern "C" fn napi_trampoline() {}',
      "#[allow(unsafe_code)]",
      "#[no_mangle]",
      'pub extern "C" fn napi_register_module_v1() {}',
    ].join("\n");
    const files = new Map<string, string>([
      ["rtmux-protocol/src/lib.rs", "#![forbid(unsafe_code)]\npub fn a() {}\n"],
      ["rtmux-core/src/lib.rs", "#![forbid(unsafe_code)]\npub fn b() {}\n"],
      [
        "rtmux-daemon/src/main.rs",
        '#![deny(unsafe_code)]\n#[cfg(target_os = "linux")]\nmod linux_sys;\nfn main() {}\n',
      ],
      [
        "rtmux-daemon/src/linux_sys.rs",
        [
          "#[allow(unsafe_code)]",
          "pub fn set_non_dumpable() {}",
          "#[allow(unsafe_code)]",
          "pub fn mount_fuse_via_fusermount3() {}",
        ].join("\n"),
      ],
      ["tether-host-core/src/lib.rs", "#![deny(unsafe_code)]\nmod napi_ffi;\n"],
      ["tether-host-core/src/napi_ffi.rs", implAllowNapiFfi],
    ]);
    const violations = auditUnsafeIsolation(files);
    expect(violations.some((v) => v.includes("impl"))).toBe(true);
  });

  it("MF-4: scans nested crates/tether-host-core/src/target/mod.rs while skipping crates/target", async () => {
    const tmpRoot = await mkdtemp(path.join(os.tmpdir(), "tether-mf4-target-"));
    try {
      const cratesDir = path.join(tmpRoot, "crates");
      const buildTargetDir = path.join(cratesDir, "target", "debug");
      const srcTargetDir = path.join(cratesDir, "tether-host-core", "src", "target");
      await mkdir(buildTargetDir, { recursive: true });
      await mkdir(srcTargetDir, { recursive: true });
      await writeFile(path.join(buildTargetDir, "ignored.rs"), "unsafe {}\n", "utf8");
      const nestedTargetMod = path.join(srcTargetDir, "mod.rs");
      await writeFile(nestedTargetMod, "#![forbid(unsafe_code)]\nunsafe {}\n", "utf8");

      const found = await collectFilesRecursively(
        cratesDir,
        (p) => p.endsWith(".rs"),
        path.join(cratesDir, "target"),
      );
      const normalized = found.map((p) => toPosixPath(path.relative(cratesDir, p)));
      expect(normalized).toContain("tether-host-core/src/target/mod.rs");
      expect(normalized.some((p) => p.startsWith("target/"))).toBe(false);
    } finally {
      await rm(tmpRoot, { recursive: true, force: true });
    }
  });

  it("W12B: removes tether/zig, keeps wasm_abi.rs safe and brand-clean, and has zero leaks in decoded sync-policy WASM bytes", async () => {
    expect(existsSync(path.join(EXT_ROOT, "zig"))).toBe(false);

    const syncJsonPath = path.join(EXT_ROOT, "crates", "rtmux-core", "src", "sync_json.rs");
    expect(existsSync(syncJsonPath)).toBe(true);
    const syncJsonContent = await readFile(syncJsonPath, "utf8");
    expect(stripLeadingBom(syncJsonContent).startsWith("#![forbid(unsafe_code)]")).toBe(true);
    expect(/paseo/iu.test(syncJsonContent)).toBe(false);

    const wasmAbiPath = path.join(EXT_ROOT, "crates", "rtmux-core", "src", "wasm_abi.rs");
    expect(existsSync(wasmAbiPath)).toBe(true);
    const wasmAbiContent = await readFile(wasmAbiPath, "utf8");
    expect(stripLeadingBom(wasmAbiContent).startsWith("#![forbid(unsafe_code)]")).toBe(true);
    expect(/paseo/iu.test(wasmAbiContent)).toBe(false);

    const wasmBytesMod = (await import("../../../plugin/shared/sync-policy-wasm-bytes.js")) as {
      SYNC_POLICY_WASM_BASE64: string;
    };
    const wasmBytes = Buffer.from(wasmBytesMod.SYNC_POLICY_WASM_BASE64, "base64");
    expect(
      wasmBytes
        .subarray(0, 8)
        .equals(Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])),
    ).toBe(true);
    const violations = scanBufferForLeaks(
      "tether/plugin/shared/sync-policy-wasm-bytes.ts",
      wasmBytes,
    );
    expect(violations).toEqual([]);
  });

  it("W12B-R3 MF-R2-2: ignores generic container usernames like root while still catching home path and personal username leaks", () => {
    expect(GENERIC_SYSTEM_USERNAMES.has("root")).toBe(true);
    expect(shouldIncludeBareUsernameNeedle("root")).toBe(false);
    expect(shouldIncludeBareUsernameNeedle("wildfire")).toBe(true);

    expect(
      findBinaryLeakTokens(Buffer.from("find session lineage roots: ", "utf8"), {
        repoRoot: "/workspace",
        homeDir: "/root",
        username: "root",
        env: {},
      }),
    ).toEqual([]);

    const rootPathLeaks = findBinaryLeakTokens(Buffer.from("/root/.cargo/registry", "utf8"), {
      repoRoot: "/workspace",
      homeDir: "/root",
      username: "root",
      env: {},
    });
    expect(rootPathLeaks).toContain("/root");

    const personalUserLeaks = findBinaryLeakTokens(
      Buffer.from("built by wildfire workstation", "utf8"),
      {
        repoRoot: "D:\\Project\\43\\paseo",
        homeDir: "C:\\Users\\wildfire",
        username: "wildfire",
        env: {},
      },
    );
    expect(personalUserLeaks).toContain("wildfire");
  });
});
