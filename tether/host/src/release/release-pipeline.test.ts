import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdtemp, mkdir, readdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";
import vm from "node:vm";
import { gzipSync } from "node:zlib";
import { afterEach, describe, expect, it } from "vitest";
import { splitTarPath, writeOctalField } from "../../../scripts/build-tether-core.js";

const execFileAsync = promisify(execFile);
const nodeRequire = createRequire(import.meta.url);

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(TEST_DIR, "..", "..", "..");
const REPO_ROOT = path.resolve(EXT_ROOT, "..");
const CORE_DIST_DIR = path.join(EXT_ROOT, "dist", "core");
const RELEASE_FETCH_SCRIPT = path.join(EXT_ROOT, "scripts", "release-fetch-core.ts");
const RELEASE_FERRY_SCRIPT = path.join(EXT_ROOT, "scripts", "release-ferry.ts");
const BENCH_LINUX_SPAWN_SCRIPT = path.join(EXT_ROOT, "scripts", "bench-linux-large-heap-spawn.ts");
const AOT_SHIMS_TS = path.join(EXT_ROOT, "targets", "standalone", "aot-shims.ts");
const BUN_TERMINAL_PTY_TS = path.join(EXT_ROOT, "targets", "standalone", "bun-terminal-pty.ts");
const CNB_YML = path.join(REPO_ROOT, ".cnb.yml");
const GH_RELEASE_YML = path.join(EXT_ROOT, "targets", "ci", "github-tether-release.yml");
const MAC_ENTITLEMENTS_PLIST = path.join(
  EXT_ROOT,
  "targets",
  "standalone",
  "entitlements.mac.plist",
);
const RELEASE_RUNBOOK_MD = path.join(EXT_ROOT, "docs", "双仓发布与签名手册.md");

interface ReleaseFetchModule {
  parseReleaseFetchArgs(argv: readonly string[]): {
    url: string;
    sha256: string;
    destDir: string;
    allowLoopbackHttp: boolean;
    maxBytes: number;
    timeoutMs: number;
  };
  parseUstarArchive(
    tarBytes: Buffer,
    maxTotalBytes?: number,
  ): Array<{ tarPath: string; mode: number; data: Buffer }>;
  validateCoreArchiveBytes(
    gzipBytes: Uint8Array,
    expectedSha256: string,
    maxBytes?: number,
  ): {
    tarballSha256: string;
    manifest: { version: string; artifacts: Array<{ tarPath: string; sha256: string }> };
    artifactEntries: Array<{ tarPath: string; mode: number; data: Buffer }>;
  };
  downloadBoundedUrl(options: {
    url: string;
    allowLoopbackHttp?: boolean;
    maxBytes?: number;
    timeoutMs?: number;
  }): Promise<Buffer>;
  fetchAndVerifyCoreTarball(options: {
    url: string;
    sha256: string;
    destDir: string;
    allowLoopbackHttp?: boolean;
    maxBytes?: number;
    timeoutMs?: number;
  }): Promise<{
    tarballSha256: string;
    version: string;
    installedFiles: string[];
  }>;
}

interface ReleaseFerrySpawnResult {
  status: number | null;
  error?: Error;
}

interface ReleaseFerryModule {
  parseReleaseFerryArgs(argv: readonly string[]): {
    version: string;
    sha256: string;
    sourceUrl?: string;
    localTarball?: string;
    githubRepo: string;
    tag: string;
    dryRun?: boolean;
    allowLoopbackHttp?: boolean;
  };
  runReleaseFerry(
    options: {
      version: string;
      sha256: string;
      sourceUrl?: string;
      localTarball?: string;
      githubRepo: string;
      tag: string;
      dryRun?: boolean;
      allowLoopbackHttp?: boolean;
    },
    deps?: {
      spawn?: (
        command: string,
        args: string[],
        options: { stdio?: "inherit"; shell?: false },
      ) => ReleaseFerrySpawnResult;
    },
  ): Promise<{
    dryRun: boolean;
    command: string;
    args: string[];
    downloadUrl: string;
    tarballSha256: string;
    artifacts: Array<{ tarPath: string; sha256: string }>;
  }>;
}

interface AotShimsModule {
  buildSherpaOnnxStubSource(): string;
  buildBakedPackageVersionSource(version: string): string;
  transformPluginCompilerSource(source: string, filePath?: string): string;
  transformPlatformPolicySource(source: string, filePath?: string): string;
  transformBootstrapSource(source: string, filePath?: string): string;
  transformBuiltinPluginsSource(source: string, filePath?: string): string;
  transformSupervisorEntrypointSource(source: string, filePath?: string): string;
  transformTerminalWorkerRuntimeSource(source: string, filePath?: string): string;
  transformTerminalWorkerProcessSource(source: string, filePath?: string): string;
  transformGhosttyVtIndexSource(source: string, filePath?: string): string;
  transformTerminalZshDirSource(source: string, filePath?: string): string;
  transformCliDaemonRunnerSource(source: string, filePath?: string): string;
}

interface MockTerminalOptions {
  cols: number;
  rows: number;
  data?: (terminal: unknown, chunk: Buffer) => void;
  exit?: (terminal: unknown, exitCode: number | null, signal: number | string | null) => void;
}

interface BunTerminalPtyModule {
  buildSpawnCommand(
    file: string,
    args: string | readonly string[],
    platform?: NodeJS.Platform,
    env?: Record<string, string | undefined>,
  ): { cmd: string[]; windowsVerbatimArguments: boolean };
  createBunTerminalPtySpawn(deps: {
    platform?: NodeJS.Platform;
    exitFlushDelayMs?: number;
    createTerminal: (options: MockTerminalOptions) => {
      write(data: string): void;
      resize(cols: number, rows: number): void;
      close(): void;
    };
    spawnProcess: (
      cmd: string[],
      options: {
        cwd?: string;
        env?: Record<string, string | undefined>;
        terminal: unknown;
        windowsVerbatimArguments?: boolean;
      },
    ) => {
      pid: number;
      exited: Promise<number>;
      signalCode?: string | null;
      kill(signal?: string | number): void;
    };
  }): (
    file: string,
    args: string | readonly string[],
    options?: {
      cols?: number;
      rows?: number;
      cwd?: string;
      env?: Record<string, string | undefined>;
      name?: string;
    },
  ) => {
    pid: number;
    cols: number;
    rows: number;
    process: string;
    write(data: string): void;
    resize(cols: number, rows: number): void;
    kill(signal?: string): void;
    onData(listener: (data: string) => void): { dispose(): void };
    onExit(listener: (event: { exitCode: number; signal?: number }) => void): { dispose(): void };
  };
}

async function discoverBuiltCoreTarball(coreDistDir = CORE_DIST_DIR): Promise<{
  version: string;
  tarballName: string;
  tarballPath: string;
  shaPath: string;
  hostAddonName: string;
}> {
  const entries = await readdir(coreDistDir);
  const re = /^tether-core-([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)\.tar\.gz$/u;
  const matches = entries
    .map((name) => {
      const m = re.exec(name);
      return m ? { name, version: m[1]! } : null;
    })
    .filter((item): item is { name: string; version: string } => item !== null)
    .sort((a, b) => a.name.localeCompare(b.name));
  if (matches.length === 0) {
    throw new Error(`No tether-core-*.tar.gz found in ${coreDistDir}`);
  }
  const preferred = matches.find((m) => m.name === "tether-core-0.1.0.tar.gz") ?? matches[0]!;
  return {
    version: preferred.version,
    tarballName: preferred.name,
    tarballPath: path.join(coreDistDir, preferred.name),
    shaPath: path.join(coreDistDir, `tether-core-${preferred.version}.sha256`),
    hostAddonName: `tether-host-core.${process.platform}-${process.arch}.node`,
  };
}

function sha256Hex(buf: Uint8Array): string {
  return createHash("sha256").update(buf).digest("hex");
}

function buildCustomUstarTarGz(
  entries: Array<{ tarPath: string; typeflag?: string; linkname?: string; data?: Buffer }>,
): Buffer {
  const blocks: Buffer[] = [];
  for (const entry of entries) {
    const data = entry.data ?? Buffer.alloc(0);
    const header = Buffer.alloc(512, 0);
    const { name, prefix } = splitTarPath(entry.tarPath);
    header.write(name, 0, 100, "utf8");
    writeOctalField(header, 100, 8, 0o755);
    writeOctalField(header, 108, 8, 0);
    writeOctalField(header, 116, 8, 0);
    writeOctalField(header, 124, 12, data.length);
    writeOctalField(header, 136, 12, 0);
    header.fill(0x20, 148, 156);
    header[156] = (entry.typeflag ?? "0").charCodeAt(0);
    if (entry.linkname) {
      header.write(entry.linkname, 157, 100, "utf8");
    }
    header.write("ustar\0", 257, 6, "ascii");
    header.write("00", 263, 2, "ascii");
    if (prefix) {
      header.write(prefix, 345, 155, "utf8");
    }
    let sum = 0;
    for (let i = 0; i < 512; i += 1) {
      sum += header[i]!;
    }
    header.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");
    blocks.push(header);
    if (data.length > 0) {
      blocks.push(data);
      const rem = data.length % 512;
      if (rem !== 0) {
        blocks.push(Buffer.alloc(512 - rem, 0));
      }
    }
  }
  blocks.push(Buffer.alloc(1024, 0));
  return gzipSync(Buffer.concat(blocks));
}

async function startLoopbackServer(
  handler: (req: IncomingMessage, res: ServerResponse) => void,
): Promise<{ url: string; close(): Promise<void> }> {
  const server = createServer(handler);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address();
  if (!addr || typeof addr === "string") {
    throw new Error("Expected TCP server address");
  }
  return {
    url: `http://127.0.0.1:${addr.port}`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => {
          if (err) {
            reject(err);
            return;
          }
          resolve();
        });
      }),
  };
}

async function findCliDaemonRunnerChunk(): Promise<{ filePath: string; content: string }> {
  const chunksDir = path.join(REPO_ROOT, "packages", "cli", "dist", "chunks");
  for (const name of await readdir(chunksDir)) {
    if (!name.endsWith(".js")) continue;
    const filePath = path.join(chunksDir, name);
    const content = await readFile(filePath, "utf8");
    if (content.includes("Unable to resolve @getpaseo/server package root for daemon runner")) {
      return { filePath, content };
    }
  }
  throw new Error("Unable to locate CLI daemon runner chunk under packages/cli/dist/chunks");
}

async function listAllPathsRelative(rootDir: string): Promise<string[]> {
  const out: string[] = [];
  async function walk(current: string): Promise<void> {
    const entries = await readdir(current, { withFileTypes: true });
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        await walk(full);
      } else {
        out.push(path.relative(rootDir, full).replaceAll("\\", "/"));
      }
    }
  }
  if (existsSync(rootDir)) {
    await walk(rootDir);
  }
  return out.sort();
}

function resolveGitBashPath(): string {
  if (process.platform !== "win32") {
    return "bash";
  }
  const candidates = [
    process.env.GIT_BASH,
    path.join(process.env.ProgramFiles ?? "C:\\Program Files", "Git", "bin", "bash.exe"),
    path.join(process.env.ProgramFiles ?? "C:\\Program Files", "Git", "usr", "bin", "bash.exe"),
    "C:\\Program Files (x86)\\Git\\bin\\bash.exe",
  ];
  for (const candidate of candidates) {
    if (candidate && existsSync(candidate)) {
      return candidate;
    }
  }
  return "bash";
}

function extractKeychainIdentitySnippet(runScript: string): string {
  const lines = runScript.split(/\r?\n/u);
  const startIdx = lines.findIndex((line) => line.includes("security find-identity"));
  const endIdx = lines.findIndex(
    (line, idx) => idx >= startIdx && line.includes('>> "$GITHUB_ENV"'),
  );
  if (startIdx === -1 || endIdx === -1) {
    throw new Error(
      "Unable to locate security find-identity -> $GITHUB_ENV block in keychain step",
    );
  }
  return lines.slice(startIdx, endIdx + 1).join("\n");
}

function parseGithubEnvLines(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of raw.split(/\r?\n/u)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf("=");
    if (eq > 0) {
      out[trimmed.slice(0, eq)] = trimmed.slice(eq + 1);
    }
  }
  return out;
}

function joinBashContinuations(script: string): string[] {
  return script
    .replace(/\\\r?\n[ \t]*/gu, " ")
    .split(/\r?\n/u)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

describe("W11B release pipeline, AOT shims, Bun.Terminal adapter, and dual-repo CI consistency", () => {
  const tempDirs: string[] = [];
  const servers: Array<{ close(): Promise<void> }> = [];

  async function makeTempDir(prefix: string): Promise<string> {
    const dir = await mkdtemp(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(async () => {
    while (servers.length > 0) {
      await servers.pop()!.close();
    }
    while (tempDirs.length > 0) {
      await rm(tempDirs.pop()!, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  it("downloads, verifies SHA-256 + manifest, and unpacks tether-core tarball over loopback HTTP", async () => {
    const fetchMod = (await import(pathToFileURL(RELEASE_FETCH_SCRIPT).href)) as ReleaseFetchModule;
    const core = await discoverBuiltCoreTarball();
    const tarballBytes = await readFile(core.tarballPath);
    const expectedSha = (await readFile(core.shaPath, "utf8")).trim().split(/\s+/u)[0]!;
    expect(sha256Hex(tarballBytes)).toBe(expectedSha);

    const server = await startLoopbackServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/gzip" });
      res.end(tarballBytes);
    });
    servers.push(server);

    const destDir = await makeTempDir("tether-fetch-ok-");
    const result = await fetchMod.fetchAndVerifyCoreTarball({
      url: `${server.url}/${core.tarballName}`,
      sha256: expectedSha,
      destDir,
      allowLoopbackHttp: true,
    });
    expect(result.tarballSha256).toBe(expectedSha);
    expect(result.version).toBe(core.version);
    expect(result.installedFiles).toContain(`native/${core.hostAddonName}`);
    expect(result.installedFiles).toContain("rtmuxd-x86_64-unknown-linux-musl");

    const extractedNode = await readFile(path.join(destDir, "native", core.hostAddonName));
    const originalNode = await readFile(path.join(EXT_ROOT, "dist", "native", core.hostAddonName));
    expect(extractedNode.equals(originalNode)).toBe(true);

    const extractedRtmuxd = await readFile(path.join(destDir, "rtmuxd-x86_64-unknown-linux-musl"));
    const originalRtmuxd = await readFile(
      path.join(EXT_ROOT, "dist", "rtmuxd-x86_64-unknown-linux-musl"),
    );
    expect(extractedRtmuxd.equals(originalRtmuxd)).toBe(true);

    // Reject HTTP when allowLoopbackHttp is not explicitly enabled.
    const rejectedDir = await makeTempDir("tether-fetch-http-deny-");
    await expect(
      fetchMod.fetchAndVerifyCoreTarball({
        url: `${server.url}/${core.tarballName}`,
        sha256: expectedSha,
        destDir: rejectedDir,
      }),
    ).rejects.toThrow(/https/iu);
    expect(await listAllPathsRelative(rejectedDir)).toEqual([]);
  });

  it("rejects wrong SHA-256, USTAR symlink/traversal, HTTP downgrade redirects, and corrupt manifest digests with zero target pollution", async () => {
    const fetchMod = (await import(pathToFileURL(RELEASE_FETCH_SCRIPT).href)) as ReleaseFetchModule;

    const fakeAddon = Buffer.from("MZ-fake-addon", "utf8");
    const validManifest = Buffer.from(
      JSON.stringify({
        name: "tether-core",
        version: "0.1.0",
        profile: "release",
        cpuProfile: "hw-aes-avx2",
        reproducible: true,
        artifacts: [
          {
            tarPath: "native/tether-host-core.win32-x64.node",
            kind: "native-addon",
            target: "x86_64-pc-windows-msvc",
            sizeBytes: fakeAddon.length,
            sha256: sha256Hex(fakeAddon),
            mode: "0755",
          },
        ],
      }),
      "utf8",
    );

    const symlinkTar = buildCustomUstarTarGz([
      { tarPath: "native/evil.node", typeflag: "2", linkname: "/etc/passwd" },
      { tarPath: "manifest.json", data: validManifest },
    ]);
    const traversalTar = buildCustomUstarTarGz([
      { tarPath: "../escape.node", data: fakeAddon },
      { tarPath: "manifest.json", data: validManifest },
    ]);
    const corruptManifestTar = buildCustomUstarTarGz([
      { tarPath: "native/tether-host-core.win32-x64.node", data: fakeAddon },
      {
        tarPath: "manifest.json",
        data: Buffer.from(
          JSON.stringify({
            name: "tether-core",
            version: "0.1.0",
            profile: "release",
            cpuProfile: "hw-aes-avx2",
            reproducible: true,
            artifacts: [
              {
                tarPath: "native/tether-host-core.win32-x64.node",
                kind: "native-addon",
                target: "x86_64-pc-windows-msvc",
                sizeBytes: fakeAddon.length,
                sha256: "0".repeat(64),
                mode: "0755",
              },
            ],
          }),
          "utf8",
        ),
      },
    ]);

    const server = await startLoopbackServer((req, res) => {
      if (req.url === "/redirect") {
        res.writeHead(302, { Location: "http://example.com/evil.tar.gz" });
        res.end();
        return;
      }
      if (req.url === "/symlink.tar.gz") {
        res.writeHead(200);
        res.end(symlinkTar);
        return;
      }
      if (req.url === "/traversal.tar.gz") {
        res.writeHead(200);
        res.end(traversalTar);
        return;
      }
      if (req.url === "/corrupt.tar.gz") {
        res.writeHead(200);
        res.end(corruptManifestTar);
        return;
      }
      res.writeHead(200);
      res.end(Buffer.from("plain", "utf8"));
    });
    servers.push(server);

    const cases = [
      {
        name: "wrong-sha",
        url: `${server.url}/plain.tar.gz`,
        sha: "f".repeat(64),
        match: /sha-?256|digest/iu,
      },
      {
        name: "symlink",
        url: `${server.url}/symlink.tar.gz`,
        sha: sha256Hex(symlinkTar),
        match: /symlink|typeflag|unsupported tar entry/iu,
      },
      {
        name: "traversal",
        url: `${server.url}/traversal.tar.gz`,
        sha: sha256Hex(traversalTar),
        match: /escape|traversal|invalid tar path/iu,
      },
      {
        name: "redirect-downgrade",
        url: `${server.url}/redirect`,
        sha: "a".repeat(64),
        match: /redirect|https|loopback/iu,
      },
      {
        name: "corrupt-manifest",
        url: `${server.url}/corrupt.tar.gz`,
        sha: sha256Hex(corruptManifestTar),
        match: /digest|sha-?256|manifest/iu,
      },
    ];

    for (const tc of cases) {
      const destDir = await makeTempDir(`tether-fetch-${tc.name}-`);
      await expect(
        fetchMod.fetchAndVerifyCoreTarball({
          url: tc.url,
          sha256: tc.sha,
          destDir,
          allowLoopbackHttp: true,
        }),
        tc.name,
      ).rejects.toThrow(tc.match);
      expect(await listAllPathsRelative(destDir), tc.name).toEqual([]);
    }
  });

  it("produces deterministic release-ferry --dry-run plan and bench-linux-large-heap-spawn --dry-check JSON", async () => {
    const ferryMod = (await import(pathToFileURL(RELEASE_FERRY_SCRIPT).href)) as ReleaseFerryModule;
    const core = await discoverBuiltCoreTarball();
    const expectedSha = (await readFile(core.shaPath, "utf8")).trim().split(/\s+/u)[0]!;
    const tag = `tether-core-v${core.version}`;

    const plan = await ferryMod.runReleaseFerry({
      version: core.version,
      sha256: expectedSha,
      localTarball: core.tarballPath,
      githubRepo: "HY-Dev-0/tether",
      tag,
      dryRun: true,
    });
    expect(plan.dryRun).toBe(true);
    expect(plan.command).toBe("gh");
    expect(plan.args).toEqual(
      expect.arrayContaining(["release", "upload", tag, "--repo", "HY-Dev-0/tether", "--clobber"]),
    );
    expect(plan.downloadUrl).toBe(
      `https://github.com/HY-Dev-0/tether/releases/download/${tag}/${core.tarballName}`,
    );
    expect(plan.tarballSha256).toBe(expectedSha);
    expect(plan.artifacts.length).toBeGreaterThanOrEqual(2);

    const cliBad = await execFileAsync(
      "bun",
      [
        RELEASE_FERRY_SCRIPT,
        "--version",
        core.version,
        "--sha256",
        "0".repeat(64),
        "--local-tarball",
        core.tarballPath,
        "--github-repo",
        "HY-Dev-0/tether",
        "--tag",
        tag,
        "--dry-run",
      ],
      { cwd: EXT_ROOT },
    ).then(
      () => ({ ok: true }),
      () => ({ ok: false }),
    );
    expect(cliBad.ok).toBe(false);

    const benchRes = await execFileAsync("bun", [BENCH_LINUX_SPAWN_SCRIPT, "--dry-check"], {
      cwd: EXT_ROOT,
    });
    const benchJson = JSON.parse(benchRes.stdout.trim()) as {
      isBun: boolean;
      versions: { bun?: string };
      aotPlatformPolicyDirectOnLinuxBun: boolean;
    };
    expect(benchJson.isBun).toBe(true);
    expect(typeof benchJson.versions.bun).toBe("string");
    expect(benchJson.versions.bun!.length).toBeGreaterThan(0);
    expect(benchJson.aotPlatformPolicyDirectOnLinuxBun).toBe(true);
  });

  it("applies every surgical aot-shims transform against real packages/server/dist and packages/cli/dist files and throws on drift", async () => {
    const shims = (await import(pathToFileURL(AOT_SHIMS_TS).href)) as AotShimsModule;

    const compilerSrc = await readFile(
      path.join(
        REPO_ROOT,
        "packages",
        "server",
        "dist",
        "server",
        "server",
        "plugins",
        "compiler.js",
      ),
      "utf8",
    );
    const compilerOut = shims.transformPluginCompilerSource(compilerSrc, "compiler.js");
    expect(compilerOut).toContain(".channel?.ref?.()");
    expect(compilerOut).toContain(".channel?.unref?.()");
    expect(() => shims.transformPluginCompilerSource("export {};\n", "compiler.js")).toThrow();

    const policySrc = await readFile(
      path.join(
        REPO_ROOT,
        "packages",
        "server",
        "dist",
        "server",
        "process-launcher",
        "internal",
        "platform-policy.js",
      ),
      "utf8",
    );
    const policyOut = shims.transformPlatformPolicySource(policySrc, "platform-policy.js");
    const evalPolicy = policyOut.replace(/export\s+function\s+/gu, "function ");
    const sandbox = { process: { platform: "linux", versions: { bun: "1.5.0", uv: "1.51.0" } } };
    const resolveFn = vm.runInNewContext(
      `${evalPolicy}\nresolveProcessLauncherMode;`,
      sandbox,
    ) as (opts?: { mode?: string; platform?: string; uvVersion?: string }) => string;
    expect(resolveFn({ mode: "auto", platform: "linux", uvVersion: "1.51.0" })).toBe("direct");
    expect(resolveFn({ mode: "proxy", platform: "linux", uvVersion: "1.51.0" })).toBe("proxy");
    expect(() =>
      shims.transformPlatformPolicySource("export {};\n", "platform-policy.js"),
    ).toThrow();

    const bootstrapSrc = await readFile(
      path.join(REPO_ROOT, "packages", "server", "dist", "server", "server", "bootstrap.js"),
      "utf8",
    );
    const bootstrapOut = shims.transformBootstrapSource(bootstrapSrc, "bootstrap.js");
    expect(bootstrapOut).toContain("__TETHER_EMBEDDED_HOST_MODULE__");
    expect(() => shims.transformBootstrapSource("export {};\n", "bootstrap.js")).toThrow();

    const builtinSrc = await readFile(
      path.join(
        REPO_ROOT,
        "packages",
        "server",
        "dist",
        "server",
        "server",
        "plugins",
        "builtin",
        "index.js",
      ),
      "utf8",
    );
    const builtinOut = shims.transformBuiltinPluginsSource(builtinSrc, "builtin/index.js");
    expect(builtinOut).toContain("process.env.TETHER_BUILTIN_PLUGINS_DIR");
    expect(() => shims.transformBuiltinPluginsSource("export {};\n", "builtin/index.js")).toThrow();

    const supSrc = await readFile(
      path.join(REPO_ROOT, "packages", "server", "dist", "scripts", "supervisor-entrypoint.js"),
      "utf8",
    );
    const supOut = shims.transformSupervisorEntrypointSource(supSrc, "supervisor-entrypoint.js");
    expect(supOut).toContain("TETHER_AOT_STANDALONE");
    expect(supOut).toContain("--tether-role=daemon-worker");
    expect(() => shims.transformSupervisorEntrypointSource("export {};\n", "sup.js")).toThrow();

    const termRuntimeSrc = await readFile(
      path.join(
        REPO_ROOT,
        "packages",
        "server",
        "dist",
        "server",
        "terminal",
        "terminal-worker-runtime.js",
      ),
      "utf8",
    );
    const termRuntimeOut = shims.transformTerminalWorkerRuntimeSource(
      termRuntimeSrc,
      "terminal-worker-runtime.js",
    );
    expect(termRuntimeOut).toContain("--tether-role=terminal-worker");
    expect(termRuntimeOut).toContain("TETHER_TERMINAL_WORKER_ASSETS_DIR");
    expect(() => shims.transformTerminalWorkerRuntimeSource("export {};\n", "twr.js")).toThrow();

    const termProcSrc = await readFile(
      path.join(
        REPO_ROOT,
        "packages",
        "server",
        "dist",
        "server",
        "terminal",
        "terminal-worker-process.js",
      ),
      "utf8",
    );
    const termProcOut = shims.transformTerminalWorkerProcessSource(
      termProcSrc,
      "terminal-worker-process.js",
    );
    expect(termProcOut).toContain("--tether-role=terminal-worker");
    expect(() => shims.transformTerminalWorkerProcessSource("export {};\n", "twp.js")).toThrow();

    const ghosttySrc = await readFile(
      path.join(
        REPO_ROOT,
        "packages",
        "server",
        "dist",
        "server",
        "terminal",
        "ghostty-vt",
        "index.js",
      ),
      "utf8",
    );
    const ghosttyOut = shims.transformGhosttyVtIndexSource(ghosttySrc, "ghostty-vt/index.js");
    expect(ghosttyOut).toContain("TETHER_TERMINAL_WORKER_ASSETS_DIR");
    expect(() => shims.transformGhosttyVtIndexSource("export {};\n", "ghostty.js")).toThrow();

    const terminalSrc = await readFile(
      path.join(REPO_ROOT, "packages", "server", "dist", "server", "terminal", "terminal.js"),
      "utf8",
    );
    const terminalOut = shims.transformTerminalZshDirSource(terminalSrc, "terminal.js");
    expect(terminalOut).toContain("TETHER_TERMINAL_WORKER_ASSETS_DIR");
    expect(() => shims.transformTerminalZshDirSource("export {};\n", "terminal.js")).toThrow();

    const cliChunk = await findCliDaemonRunnerChunk();
    const cliOut = shims.transformCliDaemonRunnerSource(cliChunk.content, cliChunk.filePath);
    expect(cliOut).toContain("--tether-role=supervisor");
    const synthCliOut = shims.transformCliDaemonRunnerSource(
      'function resolveDaemonRunnerEntry() { throw new Error("Unable to resolve @getpaseo/server package root for daemon runner"); }',
      "local-daemon.ts",
    );
    expect(synthCliOut).toContain("--tether-role=supervisor");
    expect(() => shims.transformCliDaemonRunnerSource("export {};\n", "cli.js")).toThrow();

    const sherpaStub = shims.buildSherpaOnnxStubSource();
    expect(sherpaStub).toContain("addons");
    expect(sherpaStub).toContain("process.dlopen");
    const bakedVer = shims.buildBakedPackageVersionSource("0.23.2");
    expect(bakedVer).toContain("0.23.2");
  });

  it("handles UTF-8 split chunks, ConPTY exit=0 override, listener isolation, post-exit replay, and real Bun.Terminal exit 42", async () => {
    const ptyMod = (await import(pathToFileURL(BUN_TERMINAL_PTY_TS).href)) as BunTerminalPtyModule;

    let capturedOpts: MockTerminalOptions | null = null;
    let capturedVerbatim = false;
    let resolveExited!: (code: number) => void;
    const exitedPromise = new Promise<number>((resolve) => {
      resolveExited = resolve;
    });
    const resizeCalls: Array<[number, number]> = [];
    const writes: string[] = [];
    let closed = false;
    const kills: Array<string | number | undefined> = [];

    const mockSpawn = ptyMod.createBunTerminalPtySpawn({
      platform: "win32",
      exitFlushDelayMs: 5,
      createTerminal(opts) {
        capturedOpts = opts;
        return {
          write: (d) => writes.push(d),
          resize: (c, r) => resizeCalls.push([c, r]),
          close: () => {
            closed = true;
          },
        };
      },
      spawnProcess(_cmd, opts) {
        capturedVerbatim = Boolean(opts.windowsVerbatimArguments);
        return {
          pid: 12345,
          exited: exitedPromise,
          kill: (sig) => kills.push(sig),
        };
      },
    });

    const term = mockSpawn("cmd.exe", '/d /s /c "echo hi"', { cols: 80, rows: 24 });
    expect(capturedVerbatim).toBe(true);
    expect(term.pid).toBe(12345);

    const received: string[] = [];
    term.onData(() => {
      throw new Error("boom listener");
    });
    term.onData((chunk) => {
      received.push(chunk);
    });

    capturedOpts!.data!({}, Buffer.from([0xe4, 0xb8]));
    capturedOpts!.data!({}, Buffer.from([0xad, 0xf0, 0x9f]));
    capturedOpts!.data!({}, Buffer.from([0x9a, 0x80]));
    expect(received.join("")).toBe("中🚀");
    expect(received.join("")).not.toContain("\uFFFD");

    term.write("ls\r");
    term.resize(120, 40);
    term.kill("SIGTERM");
    expect(writes).toEqual(["ls\r"]);
    expect(resizeCalls).toEqual([[120, 40]]);
    expect(kills).toEqual(["SIGTERM"]);

    const exitEvents: Array<{ exitCode: number; signal?: number }> = [];
    term.onExit(() => {
      throw new Error("exit listener boom");
    });
    term.onExit((ev) => {
      exitEvents.push(ev);
    });

    // Simulate Bun 1.5.0 Windows ConPTY bug where terminal.exit reports 0 while proc.exited is 42.
    capturedOpts!.exit!({}, 0, null);
    resolveExited(42);
    await new Promise((resolve) => setTimeout(resolve, 40));

    expect(exitEvents).toEqual([{ exitCode: 42 }]);
    expect(closed).toBe(true);

    const replayed: Array<{ exitCode: number; signal?: number }> = [];
    term.onExit((ev) => replayed.push(ev));
    await new Promise<void>((resolve) => queueMicrotask(resolve));
    expect(replayed).toEqual([{ exitCode: 42 }]);

    // Real Bun.Terminal smoke check
    const bunCheck = await execFileAsync(
      "bun",
      [
        "-e",
        [
          `import { spawn } from ${JSON.stringify(pathToFileURL(BUN_TERMINAL_PTY_TS).href)};`,
          `const p = spawn(process.execPath, ["-e", "console.log('中🚀'); process.exit(42);"], { cols: 80, rows: 24 });`,
          `let out = "";`,
          `p.onData((d) => { out += d; });`,
          `const ev = await new Promise((resolve) => p.onExit(resolve));`,
          `console.log(JSON.stringify({ exitCode: ev.exitCode, hasEmoji: out.includes("中🚀") }));`,
        ].join("\n"),
      ],
      { cwd: EXT_ROOT },
    );
    const bunResult = JSON.parse(bunCheck.stdout.trim().split(/\r?\n/u).at(-1)!) as {
      exitCode: number;
      hasEmoji: boolean;
    };
    expect(bunResult).toEqual({ exitCode: 42, hasEmoji: true });
  });

  it("keeps .cnb.yml, github-tether-release.yml, entitlements.mac.plist, and runbook strictly consistent with zero .github edits", async () => {
    const yaml = nodeRequire("js-yaml") as { load(text: string): unknown };
    const cnbRaw = await readFile(CNB_YML, "utf8");
    const ghRaw = await readFile(GH_RELEASE_YML, "utf8");
    const plistRaw = await readFile(MAC_ENTITLEMENTS_PLIST, "utf8");
    const runbookRaw = await readFile(RELEASE_RUNBOOK_MD, "utf8");

    expect(() => yaml.load(cnbRaw)).not.toThrow();
    expect(() => yaml.load(ghRaw)).not.toThrow();

    expect(cnbRaw).toContain("tether-v*");
    expect(cnbRaw).toContain("audit:i18n");
    expect(cnbRaw).toContain("cargo test --offline --locked");
    expect(cnbRaw).toContain("bun test");
    expect(cnbRaw).toContain("bench-linux-large-heap-spawn.ts --heap-mib=1536");
    expect(cnbRaw).toContain("build-tether-core.ts");
    expect(cnbRaw).toContain("CNB_CORE_DIST_REPO");
    expect(cnbRaw).toContain("CNB_CORE_DIST_TOKEN");
    expect(cnbRaw).not.toMatch(/\.map\b/u);

    expect(ghRaw).toContain("ubuntu-latest");
    expect(ghRaw).toContain("windows-latest");
    expect(ghRaw).toContain("macos-14");
    expect(ghRaw).toContain("release-fetch-core.ts");
    expect(ghRaw).toContain("--url");
    expect(ghRaw).toContain("--sha256");
    expect(ghRaw).toContain("build-standalone.ts");
    expect(ghRaw).toContain("--obfuscate");
    expect(ghRaw).toContain("build-desktop.ts");
    expect(ghRaw).toContain("entitlements.mac.plist");
    expect(ghRaw).toMatch(/codesign\s+.*--options runtime\s+--timestamp/u);
    expect(ghRaw).toMatch(/xcrun notarytool submit\s+[\s\S]*--wait/u);
    expect(ghRaw).toContain("xcrun stapler staple");
    expect(ghRaw).toContain("SHA256SUMS");
    expect(ghRaw).toContain("actions/attest-build-provenance@v2");
    expect(ghRaw).toContain("id-token: write");
    expect(ghRaw).toContain("attestations: write");

    const requiredGhVarsAndSecrets = [
      "TETHER_CORE_DIST_BASE_URL",
      "WINDOWS_SIGNING_ENABLED",
      "APPLE_SIGNING_ENABLED",
      "AZURE_TENANT_ID",
      "AZURE_CLIENT_ID",
      "AZURE_CLIENT_SECRET",
      "AZURE_SIGNING_ENDPOINT",
      "AZURE_SIGNING_ACCOUNT",
      "AZURE_CERT_PROFILE",
      "MACOS_CERT_P12_BASE64",
      "MACOS_CERT_PASSWORD",
      "APPLE_API_KEY_ID",
      "APPLE_API_ISSUER_ID",
      "APPLE_API_PRIVATE_KEY",
    ];
    for (const key of requiredGhVarsAndSecrets) {
      expect(ghRaw, `missing ${key} in github-tether-release.yml`).toContain(key);
      expect(runbookRaw, `missing ${key} in runbook`).toContain(key);
    }

    // Ensure release upload step never includes *.map files.
    const ghReleaseMatch = /softprops\/action-gh-release|gh release (?:create|upload)/u.exec(ghRaw);
    expect(ghReleaseMatch).not.toBeNull();
    const uploadSection = ghRaw.slice(ghReleaseMatch!.index);
    expect(uploadSection).not.toMatch(/\.private\.map|\*\.map/u);

    expect(plistRaw).toContain("<?xml version=");
    expect(plistRaw).toContain("com.apple.security.cs.allow-jit");
    expect(plistRaw).toContain("com.apple.security.cs.allow-unsigned-executable-memory");
    expect(plistRaw).toMatch(/<key>com\.apple\.security\.cs\.allow-jit<\/key>\s*<true\/>/u);
    expect(plistRaw).toMatch(
      /<key>com\.apple\.security\.cs\.allow-unsigned-executable-memory<\/key>\s*<true\/>/u,
    );

    const runbookLines = runbookRaw.replace(/\r?\n$/u, "").split(/\r?\n/u).length;
    expect(runbookLines).toBeGreaterThanOrEqual(80);
    expect(runbookLines).toBeLessThanOrEqual(120);

    const ghDiff = await execFileAsync(
      "git",
      ["-c", "core.quotepath=false", "diff", "--name-only", "HEAD", "--", ".github"],
      { cwd: REPO_ROOT },
    );
    const ghStatus = await execFileAsync(
      "git",
      ["-c", "core.quotepath=false", "status", "--porcelain", "--", ".github"],
      { cwd: REPO_ROOT },
    );
    expect(ghDiff.stdout.trim()).toBe("");
    expect(ghStatus.stdout.trim()).toBe("");
  });

  it("enforces workflow input validation, macOS keychain/signing/notarization/cleanup, Electron web UI rebuild, CNB stage ordering, and runbook contract (MF-1..MF-5)", async () => {
    interface WorkflowStep {
      name?: string;
      if?: string;
      shell?: string;
      env?: Record<string, string>;
      run?: string;
    }
    interface WorkflowJob {
      env?: Record<string, string>;
      strategy?: { matrix?: { include?: Array<Record<string, string>> } };
      steps?: WorkflowStep[];
    }
    interface WorkflowDoc {
      on?: {
        workflow_dispatch?: {
          inputs?: Record<string, { required?: boolean; default?: string; type?: string }>;
        };
      };
      jobs?: Record<string, WorkflowJob>;
    }
    interface CnbDoc {
      "tether-v*"?: {
        tag_push?: Array<{
          docker?: { build?: string };
          imports?: string[];
          stages?: Array<{ name?: string; script?: string; env?: Record<string, string> }>;
        }>;
      };
    }

    const assertNoInputsInRun = (jobs: Record<string, WorkflowJob>) => {
      for (const [jobName, job] of Object.entries(jobs)) {
        for (const step of job.steps ?? []) {
          if (typeof step.run === "string") {
            expect(step.run, `${jobName}/${step.name} must not interpolate inputs.*`).not.toMatch(
              /\$\{\{\s*inputs\./u,
            );
          }
        }
      }
    };

    const assertMacOsSigningSteps = (steps: WorkflowStep[], idxOf: (needle: string) => number) => {
      const keychainIdx = idxOf("Setup macOS signing keychain");
      const desktopIdx = idxOf("Build Desktop Electron Mode 4");
      const signMacIdx = idxOf("Sign and notarize macOS artifacts");
      const cleanupIdx = idxOf("Cleanup macOS signing keychain");

      expect(keychainIdx).toBeGreaterThan(-1);
      expect(keychainIdx).toBeLessThan(desktopIdx);
      const keychainStep = steps[keychainIdx]!;
      expect(keychainStep.if).toBe("runner.os == 'macOS' && vars.APPLE_SIGNING_ENABLED == 'true'");
      expect(keychainStep.run).toContain("chmod 600");
      expect(keychainStep.run).toContain("trap ");
      expect(keychainStep.run).toContain("tether-cert.p12");
      expect(keychainStep.run).toContain("security set-keychain-settings -lut 21600");
      expect(keychainStep.run).toContain("security unlock-keychain");
      expect(keychainStep.run).toContain("-T /usr/bin/codesign -T /usr/bin/security");
      expect(keychainStep.run).toContain(
        "security set-key-partition-list -S apple-tool:,apple:,codesign:",
      );
      expect(keychainStep.run).toContain("login.keychain-db");
      expect(keychainStep.run).toContain("CODESIGN_IDENTITY=");
      expect(keychainStep.run).toContain("CSC_NAME=");
      expect(keychainStep.run).toContain("$GITHUB_ENV");

      const desktopStep = steps[desktopIdx]!;
      expect(desktopStep.env?.CSC_IDENTITY_AUTO_DISCOVERY).toBe(
        "${{ vars.APPLE_SIGNING_ENABLED == 'true' && 'true' || 'false' }}",
      );
      expect(desktopStep.run).toContain("bun scripts/build-desktop.ts ${{ matrix.desktop_args }}");

      const signMacStep = steps[signMacIdx]!;
      expect(signMacStep.run).toContain("trap ");
      expect(signMacStep.run).toContain("AuthKey.p8");
      expect(signMacStep.run).toContain("standalone.zip");
      expect(signMacStep.run).toContain("codesign --verify --verbose=2");
      expect(signMacStep.run).toContain(
        'codesign --force --timestamp --keychain "$CSC_KEYCHAIN" --sign "$CODESIGN_IDENTITY" "$DMG"',
      );
      expect(signMacStep.run).toContain("ditto -x -k");
      expect(signMacStep.run).toContain("codesign --verify --deep --strict");
      expect(signMacStep.run).toContain("xcrun stapler staple");
      expect(signMacStep.run).toContain("ditto -c -k --sequesterRsrc --keepParent");

      expect(cleanupIdx).toBe(steps.length - 1);
      expect(steps[cleanupIdx]!.if).toBe(
        "always() && runner.os == 'macOS' && vars.APPLE_SIGNING_ENABLED == 'true'",
      );
      expect(steps[cleanupIdx]!.run).toContain("tether-cert.p12");
      expect(steps[cleanupIdx]!.run).toContain("AuthKey.p8");
      expect(steps[cleanupIdx]!.run).toContain("security delete-keychain");
    };

    const assertCnbAndRunbook = (cnbDoc: CnbDoc, runbookRaw: string) => {
      const stages = cnbDoc["tether-v*"]?.tag_push?.[0]?.stages ?? [];
      expect(stages).toHaveLength(3);
      expect(stages[0]!.script).toContain('"$VERSION" != *..*');
      expect(stages[0]!.script).toContain("npm ci");
      expect(stages[0]!.script).toContain("npm run build:server:clean");
      expect(stages[0]!.script).toContain("bun install --frozen-lockfile");
      expect(stages[0]!.script).toContain("build-tether-core.ts");
      expect(stages[0]!.script).toContain("bun run build:host");
      expect(stages[1]!.script).toContain("audit:i18n");
      expect(stages[1]!.script).toContain("cargo test --offline --locked");
      expect(stages[1]!.script).toContain("bun test");
      expect(stages[1]!.script).toContain("bench-linux-large-heap-spawn.ts --heap-mib=1536");
      expect(stages[2]!.script).toContain("CNB_CORE_DIST_REPO");
      expect(stages[2]!.script).toContain("CNB_CORE_DIST_TOKEN");
      expect(stages[2]!.script).toContain("404");
      expect(stages[2]!.script).toContain("200");
      expect(stages[2]!.script).toContain("/-/releases");
      expect(stages[2]!.script).toContain('\\"make_latest\\":\\"true\\"');

      expect(runbookRaw).toContain("--tag tether-core-v<ver>");
      expect(runbookRaw).toContain("Pre-release");
      expect(runbookRaw).toContain("downloadUrl");
      expect(runbookRaw).toContain("core_url");
      expect(runbookRaw).not.toContain("Draft Release");
      expect(runbookRaw).not.toContain("（或 GitHub API）");
      const runbookLines = runbookRaw.replace(/\r?\n$/u, "").split(/\r?\n/u).length;
      expect(runbookLines).toBeGreaterThanOrEqual(80);
      expect(runbookLines).toBeLessThanOrEqual(120);
    };

    const yaml = nodeRequire("js-yaml") as { load(text: string): unknown };
    const ghDoc = yaml.load(await readFile(GH_RELEASE_YML, "utf8")) as WorkflowDoc;
    const cnbDoc = yaml.load(await readFile(CNB_YML, "utf8")) as CnbDoc;
    const runbookRaw = await readFile(RELEASE_RUNBOOK_MD, "utf8");

    // MF-1: zero inputs.* interpolation inside any run: block; validation step first in both jobs.
    const buildJob = ghDoc.jobs!["build-and-sign"]!;
    const publishJob = ghDoc.jobs!["publish-release"]!;
    assertNoInputsInRun(ghDoc.jobs!);
    expect(buildJob.env?.VERSION).toBe("${{ inputs.version }}");
    expect(buildJob.env?.CORE_SHA256).toBe("${{ inputs.core_sha256 }}");
    expect(buildJob.env?.CORE_URL_OVERRIDE).toBe("${{ inputs.core_url }}");
    expect(publishJob.env?.VERSION).toBe("${{ inputs.version }}");
    expect(publishJob.env?.CORE_SHA256).toBe("${{ inputs.core_sha256 }}");

    const buildValidate = buildJob.steps![0]!;
    expect(buildValidate.name).toBe("Validate workflow dispatch inputs");
    expect(buildValidate.shell).toBe("bash");
    expect(buildValidate.run).toContain('"$VERSION" != *..*');
    expect(buildValidate.run).toContain("^[0-9a-f]{64}$");
    expect(buildValidate.run).toContain("CORE_URL_OVERRIDE");
    expect(buildValidate.run).toContain("TETHER_CORE_DIST_BASE_URL");
    expect(buildValidate.run).toContain("!= *@*");

    const publishValidate = publishJob.steps![0]!;
    expect(publishValidate.name).toBe("Validate workflow dispatch inputs");
    expect(publishValidate.shell).toBe("bash");
    expect(publishValidate.run).toContain('"$VERSION" != *..*');
    expect(publishValidate.run).toContain("^[0-9a-f]{64}$");

    // MF-2: matrix desktop_args + macOS keychain/signing/notarization/cleanup.
    const byOs = new Map((buildJob.strategy?.matrix?.include ?? []).map((row) => [row.os, row]));
    expect(byOs.get("ubuntu-latest")?.desktop_args).toBe("--linux --x64");
    expect(byOs.get("windows-latest")?.desktop_args).toBe("--win --x64");
    expect(byOs.get("macos-14")?.desktop_args).toBe("--mac --arm64");

    const steps = buildJob.steps ?? [];
    const idxOf = (needle: string) => steps.findIndex((s) => (s.name ?? "").includes(needle));
    assertMacOsSigningSteps(steps, idxOf);

    // MF-3: separate browser Web UI (before Standalone) and Electron Web UI + desktop main (before Desktop).
    const installIdx = idxOf("Install dependencies");
    const standaloneIdx = idxOf("Build Standalone");
    const privateMapIdx = idxOf("Upload private obfuscation");
    const electronUiIdx = idxOf("Electron Web UI");
    const desktopIdx = idxOf("Build Desktop Electron Mode 4");
    expect(steps[installIdx]!.run).toContain("npm run build:daemon-web-ui");
    expect(steps[installIdx]!.run).not.toContain("build:main --workspace=@getpaseo/desktop");
    expect(installIdx).toBeLessThan(standaloneIdx);
    expect(electronUiIdx).toBeGreaterThan(privateMapIdx);
    expect(electronUiIdx).toBeLessThan(desktopIdx);
    expect(steps[electronUiIdx]!.run).toContain("rm -rf packages/app/dist");
    expect(steps[electronUiIdx]!.run).toContain(
      "PASEO_WEB_PLATFORM=electron npx expo export --platform web",
    );
    expect(steps[electronUiIdx]!.run).toContain(
      "node scripts/precompress-assets.mjs packages/app/dist",
    );
    expect(steps[electronUiIdx]!.run).toContain("npm run build:main --workspace=@getpaseo/desktop");

    // MF-4 & MF-5: CNB stage order, optional core_url input, idempotent publish, runbook alignment.
    assertCnbAndRunbook(cnbDoc, runbookRaw);
    expect(ghDoc.on?.workflow_dispatch?.inputs?.core_url).toEqual({
      description: expect.any(String),
      required: false,
      default: "",
      type: "string",
    });
    const fetchStep = steps[idxOf("Fetch and verify")]!;
    expect(fetchStep.run).toContain("CORE_URL_OVERRIDE");
    expect(fetchStep.run).toContain('--url "$CORE_URL"');
    const publishStep = publishJob.steps!.find((s) =>
      (s.name ?? "").includes("Publish GitHub Release"),
    )!;
    expect(publishStep.run).toContain('gh release view "$TAG"');
    expect(publishStep.run).toContain(
      'gh release upload "$TAG" dist-public/* --repo "$GH_REPO" --clobber',
    );
    expect(publishStep.run).toContain("--draft=false --prerelease=false");
    expect(publishStep.run).toContain('gh release create "$TAG" dist-public/*');
  });

  it("enforces macOS keychain identity stripping, explicit --keychain/--repo/--target flags, and host build in release workflow (MF-R2-1..MF-R2-3)", async () => {
    interface R2WorkflowStep {
      name?: string;
      shell?: string;
      env?: Record<string, string>;
      run?: string;
    }
    interface R2WorkflowJob {
      steps?: R2WorkflowStep[];
    }
    interface R2WorkflowDoc {
      jobs?: Record<string, R2WorkflowJob>;
    }

    const runKeychainSnippet = async (
      snippet: string,
      mockIdentities: string,
      keychain: string,
    ): Promise<Record<string, string>> => {
      const tmp = await makeTempDir("tether-r2-keychain-");
      const scriptPath = path.join(tmp, "extract.sh");
      const envOutPath = path.join(tmp, "github.env");
      const scriptBody = [
        "set -euo pipefail",
        'KEYCHAIN="$1"',
        'GITHUB_ENV="$2"',
        'MOCK_IDENTITIES="$3"',
        "security() {",
        "  printf '%s\\n' \"$MOCK_IDENTITIES\"",
        "}",
        snippet,
        "",
      ].join("\n");
      await writeFile(scriptPath, scriptBody, "utf8");
      await execFileAsync(resolveGitBashPath(), [
        scriptPath,
        keychain,
        envOutPath.replaceAll("\\", "/"),
        mockIdentities,
      ]);
      const rawEnv = await readFile(envOutPath, "utf8");
      return parseGithubEnvLines(rawEnv);
    };

    const yaml = nodeRequire("js-yaml") as { load(text: string): unknown };
    const ghDoc = yaml.load(await readFile(GH_RELEASE_YML, "utf8")) as R2WorkflowDoc;
    const buildSteps = ghDoc.jobs!["build-and-sign"]!.steps ?? [];
    const publishSteps = ghDoc.jobs!["publish-release"]!.steps ?? [];
    const findBuildStep = (needle: string) => {
      const idx = buildSteps.findIndex((s) => (s.name ?? "").includes(needle));
      if (idx === -1) throw new Error(`Missing build-and-sign step matching: ${needle}`);
      return { idx, step: buildSteps[idx]! };
    };

    // MF-R2-1: keychain identity extraction & explicit --keychain in codesign calls.
    const keychainStep = findBuildStep("Setup macOS signing keychain").step;
    const keychainRun = keychainStep.run ?? "";
    expect(keychainRun).not.toMatch(/security\s+find-identity[^\n]*\|\s*head\b/u);
    for (const prefix of [
      "Developer ID Application",
      "Developer ID Installer",
      "3rd Party Mac Developer Application",
      "3rd Party Mac Developer Installer",
    ]) {
      expect(keychainRun, `missing prefix strip for ${prefix}`).toContain(prefix);
    }
    expect(keychainRun).toContain('echo "CSC_KEYCHAIN=$KEYCHAIN"');

    const snippet = extractKeychainIdentitySnippet(keychainRun);
    const keychainPath = "/tmp/tether-signing.keychain-db";
    const primaryEnv = await runKeychainSnippet(
      snippet,
      '  1) ABCD "Developer ID Application: He Yang (TEAM123456)"\n     1 valid identities found',
      keychainPath,
    );
    expect(primaryEnv.CODESIGN_IDENTITY).toBe("Developer ID Application: He Yang (TEAM123456)");
    expect(primaryEnv.CSC_NAME).toBe("He Yang (TEAM123456)");
    expect(primaryEnv.CSC_KEYCHAIN).toBe(keychainPath);

    for (const prefix of [
      "Developer ID Installer",
      "3rd Party Mac Developer Application",
      "3rd Party Mac Developer Installer",
    ]) {
      const fullIdentity = `${prefix}: He Yang (TEAM123456)`;
      const env = await runKeychainSnippet(
        snippet,
        `  1) ABCD "${fullIdentity}"\n     1 valid identities found`,
        keychainPath,
      );
      expect(env.CODESIGN_IDENTITY, prefix).toBe(fullIdentity);
      expect(env.CSC_NAME, prefix).toBe("He Yang (TEAM123456)");
      expect(env.CSC_KEYCHAIN, prefix).toBe(keychainPath);
    }

    const signMacStep = findBuildStep("Sign and notarize macOS artifacts").step;
    const signMacRun = signMacStep.run ?? "";
    expect(signMacRun).toContain('[ -n "${CSC_KEYCHAIN:-}" ]');
    const codesignForceLines = joinBashContinuations(signMacRun).filter((line) =>
      /\bcodesign\s+--force\b/u.test(line),
    );
    expect(codesignForceLines.length).toBeGreaterThanOrEqual(2);
    expect(codesignForceLines.some((line) => line.includes('"$STANDALONE"'))).toBe(true);
    expect(codesignForceLines.some((line) => line.includes('"$DMG"'))).toBe(true);
    for (const line of codesignForceLines) {
      expect(line, `codesign --force missing --keychain: ${line}`).toContain(
        '--keychain "$CSC_KEYCHAIN"',
      );
    }

    // MF-R2-2: Publish GitHub Release passes explicit --repo and --target.
    const publishStep = publishSteps.find((s) =>
      (s.name ?? "").includes("Publish GitHub Release"),
    )!;
    expect(publishStep.env?.GH_REPO).toBe("${{ github.repository }}");
    expect(publishStep.env?.GH_TOKEN).toBe("${{ github.token }}");
    const publishLines = joinBashContinuations(publishStep.run ?? "");
    for (const sub of ["view", "upload", "edit", "create"]) {
      const re = new RegExp(`\\bgh\\s+release\\s+${sub}\\b`, "u");
      const matched = publishLines.filter((line) => re.test(line));
      expect(matched.length, `expected gh release ${sub}`).toBeGreaterThanOrEqual(1);
      for (const line of matched) {
        expect(line, `gh release ${sub} missing --repo: ${line}`).toContain('--repo "$GH_REPO"');
      }
    }
    const createLines = publishLines.filter((line) => /\bgh\s+release\s+create\b/u.test(line));
    for (const line of createLines) {
      expect(line, `gh release create missing --target: ${line}`).toContain(
        '--target "$GITHUB_SHA"',
      );
    }

    // MF-R2-3: Install step declares bash + pipefail and builds tether host before packaging.
    const { idx: installIdx, step: installStep } = findBuildStep("Install dependencies");
    const { idx: standaloneIdx } = findBuildStep("Build Standalone");
    const { idx: desktopIdx } = findBuildStep("Build Desktop Electron Mode 4");
    const installRun = installStep.run ?? "";
    expect(installStep.shell).toBe("bash");
    expect(installRun).toContain("set -euo pipefail");
    expect(installRun).toContain(
      "(cd tether && bun install --frozen-lockfile && bun run build:host)",
    );
    expect(installIdx).toBeLessThan(standaloneIdx);
    expect(installIdx).toBeLessThan(desktopIdx);
  });

  it("hardens release-ferry against option injection, validates sha256 before I/O, returns downloadUrl, and ensures prerelease (MF-5)", async () => {
    const ferryMod = (await import(pathToFileURL(RELEASE_FERRY_SCRIPT).href)) as ReleaseFerryModule;
    const core = await discoverBuiltCoreTarball();
    const expectedSha = (await readFile(core.shaPath, "utf8")).trim().split(/\s+/u)[0]!;

    const badArgCases: Array<{ name: string; argv: string[] }> = [
      {
        name: "leading-dash-tag",
        argv: [
          "--version",
          "0.1.0",
          "--sha256",
          expectedSha,
          "--local-tarball",
          core.tarballPath,
          "--github-repo",
          "HY-Dev-0/tether",
          "--tag",
          "--delete-tag",
        ],
      },
      {
        name: "dotdot-tag",
        argv: [
          "--version",
          "0.1.0",
          "--sha256",
          expectedSha,
          "--local-tarball",
          core.tarballPath,
          "--github-repo",
          "HY-Dev-0/tether",
          "--tag",
          "tether..evil",
        ],
      },
      {
        name: "space-tag",
        argv: [
          "--version",
          "0.1.0",
          "--sha256",
          expectedSha,
          "--local-tarball",
          core.tarballPath,
          "--github-repo",
          "HY-Dev-0/tether",
          "--tag",
          "bad tag",
        ],
      },
      {
        name: "dotdot-repo",
        argv: [
          "--version",
          "0.1.0",
          "--sha256",
          expectedSha,
          "--local-tarball",
          core.tarballPath,
          "--github-repo",
          "HY-Dev/foo..bar",
          "--tag",
          "tether-core-v0.1.0",
        ],
      },
      {
        name: "leading-dot-repo",
        argv: [
          "--version",
          "0.1.0",
          "--sha256",
          expectedSha,
          "--local-tarball",
          core.tarballPath,
          "--github-repo",
          ".evil/repo",
          "--tag",
          "tether-core-v0.1.0",
        ],
      },
      {
        name: "dotdot-version",
        argv: [
          "--version",
          "0.1.0-alpha..1",
          "--sha256",
          expectedSha,
          "--local-tarball",
          core.tarballPath,
          "--github-repo",
          "HY-Dev-0/tether",
          "--tag",
          "tether-core-v0.1.0",
        ],
      },
      {
        name: "empty-sha",
        argv: [
          "--version",
          "0.1.0",
          "--sha256",
          "",
          "--local-tarball",
          core.tarballPath,
          "--github-repo",
          "HY-Dev-0/tether",
          "--tag",
          "tether-core-v0.1.0",
        ],
      },
      {
        name: "short-sha",
        argv: [
          "--version",
          "0.1.0",
          "--sha256",
          "deadbeef",
          "--local-tarball",
          core.tarballPath,
          "--github-repo",
          "HY-Dev-0/tether",
          "--tag",
          "tether-core-v0.1.0",
        ],
      },
    ];
    for (const tc of badArgCases) {
      expect(() => ferryMod.parseReleaseFerryArgs(tc.argv), tc.name).toThrow();
    }
    expect(() =>
      ferryMod.parseReleaseFerryArgs([
        "--version",
        core.version,
        "--sha256",
        expectedSha,
        "--source-url",
        "http://example.com/core.tar.gz",
        "--github-repo",
        "HY-Dev-0/tether",
        "--tag",
        `tether-core-v${core.version}`,
      ]),
    ).toThrow(/https/iu);

    // Invalid sha256 in runReleaseFerry must fail before hitting network.
    let requestCount = 0;
    const server = await startLoopbackServer((_req, res) => {
      requestCount += 1;
      res.writeHead(200);
      res.end("nope");
    });
    servers.push(server);
    await expect(
      ferryMod.runReleaseFerry({
        version: core.version,
        sha256: "not-a-sha256",
        sourceUrl: `${server.url}/${core.tarballName}`,
        githubRepo: "HY-Dev-0/tether",
        tag: `tether-core-v${core.version}`,
        allowLoopbackHttp: true,
        dryRun: true,
      }),
    ).rejects.toThrow(/sha-?256/iu);
    expect(requestCount).toBe(0);

    // Invalid tag/repo/version rejected in runReleaseFerry too.
    await expect(
      ferryMod.runReleaseFerry({
        version: core.version,
        sha256: expectedSha,
        localTarball: core.tarballPath,
        githubRepo: "HY-Dev-0/tether",
        tag: "-bad",
        dryRun: true,
      }),
    ).rejects.toThrow(/tag/iu);
    await expect(
      ferryMod.runReleaseFerry({
        version: core.version,
        sha256: expectedSha,
        localTarball: core.tarballPath,
        githubRepo: "HY-Dev-0/tether..release",
        tag: `tether-core-v${core.version}`,
        dryRun: true,
      }),
    ).rejects.toThrow(/repo/iu);
    await expect(
      ferryMod.runReleaseFerry({
        version: "0.1.0-beta..1",
        sha256: expectedSha,
        localTarball: core.tarballPath,
        githubRepo: "HY-Dev-0/tether",
        tag: `tether-core-v${core.version}`,
        dryRun: true,
      }),
    ).rejects.toThrow(/version/iu);

    // Non-dry-run creates prerelease when view returns non-zero, and skips create when view returns 0.
    const calls404: Array<{ command: string; args: string[]; shell?: false }> = [];
    const tag = `tether-core-v${core.version}`;
    const createdRes = await ferryMod.runReleaseFerry(
      {
        version: core.version,
        sha256: expectedSha,
        localTarball: core.tarballPath,
        githubRepo: "HY-Dev-0/tether",
        tag,
        dryRun: false,
      },
      {
        spawn(command, args, opts) {
          calls404.push({ command, args: [...args], shell: opts.shell });
          return { status: args[1] === "view" ? 1 : 0 };
        },
      },
    );
    expect(createdRes.downloadUrl).toBe(
      `https://github.com/HY-Dev-0/tether/releases/download/${tag}/${core.tarballName}`,
    );
    expect(calls404.map((c) => c.args.slice(0, 2))).toEqual([
      ["release", "view"],
      ["release", "create"],
      ["release", "upload"],
    ]);
    expect(calls404.every((c) => c.command === "gh" && c.shell === false)).toBe(true);
    expect(calls404[1]!.args).toEqual([
      "release",
      "create",
      tag,
      "--repo",
      "HY-Dev-0/tether",
      "--prerelease",
      "--title",
      `Tether Core Ferry ${tag}`,
      "--notes",
      "Binary-only core ferry cache",
    ]);

    const calls200: Array<{ args: string[]; shell?: false }> = [];
    await ferryMod.runReleaseFerry(
      {
        version: core.version,
        sha256: expectedSha,
        localTarball: core.tarballPath,
        githubRepo: "HY-Dev-0/tether",
        tag,
        dryRun: false,
      },
      {
        spawn(_command, args, opts) {
          calls200.push({ args: [...args], shell: opts.shell });
          return { status: 0 };
        },
      },
    );
    expect(calls200.map((c) => c.args.slice(0, 2))).toEqual([
      ["release", "view"],
      ["release", "upload"],
    ]);
    expect(calls200.every((c) => c.shell === false)).toBe(true);
  });

  it("escapes Windows .cmd/.bat array arguments safely and round-trips real arguments through Bun 1.5.0 (MF-6)", async () => {
    const ptyMod = (await import(pathToFileURL(BUN_TERMINAL_PTY_TS).href)) as BunTerminalPtyModule;

    const cmdSpec = ptyMod.buildSpawnCommand(
      "C:\\Tools Dir\\echo-args.cmd",
      ["hello world", 'a "quoted" b', "foo&bar", "line1\nline2"],
      "win32",
      { ComSpec: "C:\\Windows\\System32\\cmd.exe" },
    );
    expect(cmdSpec.windowsVerbatimArguments).toBe(true);
    expect(cmdSpec.cmd[0]).toBe("C:\\Windows\\System32\\cmd.exe");
    expect(cmdSpec.cmd[1]).toMatch(/^\/d \/s \/c "/u);
    expect(cmdSpec.cmd[1]).toContain('"C:\\Tools Dir\\echo-args.cmd"');
    expect(cmdSpec.cmd[1]).toContain("foo^&bar");
    expect(cmdSpec.cmd[1]).toContain("line1^ line2");

    expect(ptyMod.buildSpawnCommand("C:\\Tools\\app.exe", ["hello world", "a&b"], "win32")).toEqual(
      {
        cmd: ["C:\\Tools\\app.exe", "hello world", "a&b"],
        windowsVerbatimArguments: false,
      },
    );
    expect(ptyMod.buildSpawnCommand("/tmp/script.cmd", ["hello world"], "linux")).toEqual({
      cmd: ["/tmp/script.cmd", "hello world"],
      windowsVerbatimArguments: false,
    });
    expect(ptyMod.buildSpawnCommand("cmd.exe", '/d /s /c "echo hi"', "win32")).toEqual({
      cmd: ["cmd.exe", '/d /s /c "echo hi"'],
      windowsVerbatimArguments: true,
    });

    if (process.platform === "win32") {
      const tmp = await makeTempDir("tether-mf6-cmd-");
      const dumpJs = path.join(tmp, "dump.js");
      const outJson = path.join(tmp, "args.json");
      const cmdFile = path.join(tmp, "echo args.cmd");
      const bunExe = (
        await execFileAsync("bun", ["-e", "console.log(process.execPath)"])
      ).stdout.trim();
      await writeFile(
        dumpJs,
        'import { writeFileSync } from "node:fs"; writeFileSync(process.env.TETHER_CMD_ARGS_OUT, JSON.stringify(process.argv.slice(2)), "utf8");\n',
        "utf8",
      );
      await writeFile(cmdFile, `@echo off\r\n"${bunExe}" "${dumpJs}" %*\r\n`, "utf8");

      const expectedArgs = ["hello world", 'a "quoted" b', "foo&bar", "line1\nline2"];
      const res = await execFileAsync(
        "bun",
        [
          "-e",
          [
            `import { spawn } from ${JSON.stringify(pathToFileURL(BUN_TERMINAL_PTY_TS).href)};`,
            `const p = spawn(${JSON.stringify(cmdFile)}, ${JSON.stringify(expectedArgs)}, { cols: 120, rows: 24, env: { ...process.env, TETHER_CMD_ARGS_OUT: ${JSON.stringify(outJson)} } });`,
            `const ev = await new Promise((resolve) => p.onExit(resolve));`,
            `console.log(JSON.stringify({ exitCode: ev.exitCode }));`,
          ].join("\n"),
        ],
        { cwd: tmp },
      );
      const runMeta = JSON.parse(res.stdout.trim().split(/\r?\n/u).at(-1)!) as {
        exitCode: number;
      };
      expect(runMeta.exitCode).toBe(0);
      const receivedArgs = JSON.parse(await readFile(outJson, "utf8")) as string[];
      expect(receivedArgs).toEqual(["hello world", 'a "quoted" b', "foo&bar", "line1 line2"]);
    }
  });

  it("enforces numeric bounds, USTAR end-of-archive zero blocks, strict manifest schema, atomic target writes, and zero core.tar.gz temp copy (MF-7, SBD-1)", async () => {
    const fetchMod = (await import(pathToFileURL(RELEASE_FETCH_SCRIPT).href)) as ReleaseFetchModule;
    const core = await discoverBuiltCoreTarball();
    const expectedSha = (await readFile(core.shaPath, "utf8")).trim().split(/\s+/u)[0]!;

    // SBD-1: no mkdtemp / core.tar.gz temp write in release-fetch-core.ts.
    const fetchSource = await readFile(RELEASE_FETCH_SCRIPT, "utf8");
    expect(fetchSource).not.toContain("mkdtemp");
    expect(fetchSource).not.toContain("core.tar.gz");

    // Numeric bounds checks across all entrypoints.
    for (const bad of ["NaN", "0", "-1", "1.5", "Infinity", String(600 * 1024 * 1024)]) {
      expect(() =>
        fetchMod.parseReleaseFetchArgs([
          "--url",
          "https://example.com/core.tar.gz",
          "--sha256",
          expectedSha,
          "--max-bytes",
          bad,
        ]),
      ).toThrow(/max-?bytes/iu);
    }
    for (const bad of ["NaN", "0", "-5", "12.5", "Infinity", "700000"]) {
      expect(() =>
        fetchMod.parseReleaseFetchArgs([
          "--url",
          "https://example.com/core.tar.gz",
          "--sha256",
          expectedSha,
          "--timeout-ms",
          bad,
        ]),
      ).toThrow(/timeout/iu);
    }
    await expect(
      fetchMod.downloadBoundedUrl({
        url: "https://example.com/core.tar.gz",
        maxBytes: 0,
      }),
    ).rejects.toThrow(/max-?bytes/iu);
    await expect(
      fetchMod.downloadBoundedUrl({
        url: "https://example.com/core.tar.gz",
        timeoutMs: Number.NaN,
      }),
    ).rejects.toThrow(/timeout/iu);
    expect(() => fetchMod.parseUstarArchive(Buffer.alloc(1024, 0), -1)).toThrow(/max/iu);
    expect(() => fetchMod.validateCoreArchiveBytes(new Uint8Array(0), expectedSha, 0)).toThrow(
      /max/iu,
    );
    const destBounds = await makeTempDir("tether-fetch-bounds-");
    await expect(
      fetchMod.fetchAndVerifyCoreTarball({
        url: "https://example.com/core.tar.gz",
        sha256: expectedSha,
        destDir: destBounds,
        timeoutMs: 0,
      }),
    ).rejects.toThrow(/timeout/iu);

    // USTAR trailing zero block enforcement (0 blocks, 1 block, smuggled non-zero tail).
    const addon = Buffer.from("MZ-ok", "utf8");
    const makeValidTar = () => {
      const manifest = Buffer.from(
        JSON.stringify({
          name: "tether-core",
          version: "0.1.0",
          profile: "release",
          cpuProfile: "hw-aes-avx2",
          reproducible: true,
          artifacts: [
            {
              tarPath: `native/${core.hostAddonName}`,
              kind: "native-addon",
              sizeBytes: addon.length,
              sha256: sha256Hex(addon),
              mode: "0755",
            },
          ],
        }),
        "utf8",
      );
      const { gunzipSync } = nodeRequire("node:zlib") as {
        gunzipSync(buf: Buffer): Buffer;
      };
      return gunzipSync(
        buildCustomUstarTarGz([
          { tarPath: `native/${core.hostAddonName}`, data: addon },
          { tarPath: "manifest.json", data: manifest },
        ]),
      );
    };
    const validRawTar = makeValidTar();
    const withoutZeroTail = validRawTar.subarray(0, validRawTar.length - 1024);
    const withOneZeroBlock = validRawTar.subarray(0, validRawTar.length - 512);
    const withSmuggledTail = Buffer.concat([validRawTar, Buffer.from("x".repeat(512), "utf8")]);
    expect(() => fetchMod.parseUstarArchive(withoutZeroTail)).toThrow(/end|zero|truncat/iu);
    expect(() => fetchMod.parseUstarArchive(withOneZeroBlock)).toThrow(/end|zero|truncat/iu);
    expect(() => fetchMod.parseUstarArchive(withSmuggledTail)).toThrow(/zero|smuggl|trailing/iu);

    // Strict manifest schema validation.
    const badManifests: Array<{ name: string; manifest: unknown }> = [
      {
        name: "dotdot-version",
        manifest: { name: "tether-core", version: "0.1.0..1", artifacts: [] },
      },
      {
        name: "empty-artifacts",
        manifest: { name: "tether-core", version: "0.1.0", artifacts: [] },
      },
      {
        name: "bad-kind",
        manifest: {
          name: "tether-core",
          version: "0.1.0",
          artifacts: [
            {
              tarPath: `native/${core.hostAddonName}`,
              kind: "other",
              sizeBytes: addon.length,
              sha256: sha256Hex(addon),
              mode: "0755",
            },
          ],
        },
      },
      {
        name: "float-size",
        manifest: {
          name: "tether-core",
          version: "0.1.0",
          artifacts: [
            {
              tarPath: `native/${core.hostAddonName}`,
              kind: "native-addon",
              sizeBytes: 1.5,
              sha256: sha256Hex(addon),
              mode: "0755",
            },
          ],
        },
      },
      {
        name: "uppercase-sha",
        manifest: {
          name: "tether-core",
          version: "0.1.0",
          artifacts: [
            {
              tarPath: `native/${core.hostAddonName}`,
              kind: "native-addon",
              sizeBytes: addon.length,
              sha256: sha256Hex(addon).toUpperCase(),
              mode: "0755",
            },
          ],
        },
      },
      {
        name: "bad-mode",
        manifest: {
          name: "tether-core",
          version: "0.1.0",
          artifacts: [
            {
              tarPath: `native/${core.hostAddonName}`,
              kind: "native-addon",
              sizeBytes: addon.length,
              sha256: sha256Hex(addon),
              mode: "0999",
            },
          ],
        },
      },
    ];
    for (const tc of badManifests) {
      const gz = buildCustomUstarTarGz([
        { tarPath: `native/${core.hostAddonName}`, data: addon },
        { tarPath: "manifest.json", data: Buffer.from(JSON.stringify(tc.manifest), "utf8") },
      ]);
      expect(() => fetchMod.validateCoreArchiveBytes(gz, sha256Hex(gz)), tc.name).toThrow();
    }

    // Refuse overwriting a directory at target path and leave no .tmp-* files.
    const tarballBytes = await readFile(core.tarballPath);
    const server = await startLoopbackServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/gzip" });
      res.end(tarballBytes);
    });
    servers.push(server);
    const dirTarget = await makeTempDir("tether-fetch-dir-target-");
    await mkdir(path.join(dirTarget, "native", core.hostAddonName), { recursive: true });
    await expect(
      fetchMod.fetchAndVerifyCoreTarball({
        url: `${server.url}/${core.tarballName}`,
        sha256: expectedSha,
        destDir: dirTarget,
        allowLoopbackHttp: true,
      }),
    ).rejects.toThrow(/directory|symlink|refusing/iu);
    const leftOver = await listAllPathsRelative(dirTarget);
    expect(leftOver.some((rel) => rel.includes(".tmp-"))).toBe(false);
  });

  it("W12A: exports sanitized history-free public release repo and fails closed on adversarial leaks", async () => {
    const exportMod = (await import(
      pathToFileURL(path.join(EXT_ROOT, "scripts", "export-public-release-repo.ts")).href
    )) as {
      isExcludedPublicPath(relPath: string): boolean;
      mapWorkflowTemplateToPublicPath(fileName: string): string | null;
      parseExportArgs(argv: readonly string[]): {
        outDir?: string;
        initGit: boolean;
        branch: string;
        dryRun: boolean;
        sourceRoot: string;
      };
      auditExportedPublicTree(outDir: string): Promise<{ fileCount: number }>;
      exportPublicReleaseRepo(options: {
        sourceRoot: string;
        outDir?: string;
        initGit?: boolean;
        branch?: string;
        dryRun?: boolean;
      }): Promise<{
        dryRun: boolean;
        copiedCount: number;
        excludedCount: number;
        workflowMappings: Array<{ from: string; to: string }>;
        missingRequiredFiles: string[];
      }>;
    };

    expect(exportMod.isExcludedPublicPath(".cnb.yml")).toBe(true);
    expect(exportMod.isExcludedPublicPath(".github/workflows/ci.yml")).toBe(true);
    expect(exportMod.isExcludedPublicPath("tether/crates/a.rs")).toBe(true);
    expect(exportMod.isExcludedPublicPath("tether/zig/sync_policy_wasm.zig")).toBe(true);
    expect(exportMod.isExcludedPublicPath("tether/docs/decisions/DEC-022.md")).toBe(true);
    expect(exportMod.isExcludedPublicPath("tether/.beads/issues.jsonl")).toBe(true);
    expect(exportMod.isExcludedPublicPath("tether/spikes/s.ts")).toBe(true);
    expect(exportMod.isExcludedPublicPath("tether/dist/host/index.js")).toBe(true);
    expect(exportMod.isExcludedPublicPath("tether/release/tether.private.map")).toBe(true);
    expect(exportMod.isExcludedPublicPath("foo/bar.rs")).toBe(true);
    expect(exportMod.isExcludedPublicPath("foo/bar.zig")).toBe(true);
    expect(exportMod.isExcludedPublicPath("foo/a.ppk")).toBe(true);
    expect(exportMod.isExcludedPublicPath("foo/a.key")).toBe(true);
    expect(exportMod.isExcludedPublicPath("foo/vault.enc.json")).toBe(true);
    expect(exportMod.isExcludedPublicPath("foo/bar.pdb")).toBe(true);
    expect(exportMod.isExcludedPublicPath("foo/node_modules/pkg/index.js")).toBe(true);
    expect(exportMod.isExcludedPublicPath("tether/plugin/shared/sync-policy-wasm-bytes.ts")).toBe(
      false,
    );

    expect(exportMod.mapWorkflowTemplateToPublicPath("github-tether-release.yml")).toBe(
      ".github/workflows/release.yml",
    );
    expect(exportMod.mapWorkflowTemplateToPublicPath("github-tether-smoke.yml")).toBe(
      ".github/workflows/smoke.yml",
    );
    expect(exportMod.mapWorkflowTemplateToPublicPath("other.yml")).toBeNull();
    expect(() => exportMod.parseExportArgs(["--branch", "--bad"])).toThrow();
    expect(() => exportMod.parseExportArgs(["--branch", "a..b"])).toThrow();

    const synthSrc = await makeTempDir("tether-export-src-");
    const synthOut = path.join(await makeTempDir("tether-export-out-"), "public");
    const requiredSeedFiles = [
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
      "tether/plugin/shared/sync-policy-wasm-bytes.ts",
      "tether/targets/ci/github-tether-release.yml",
      "tether/targets/ci/github-tether-ci-smoke.yml",
    ];
    const forbiddenSeedFiles = [
      ".cnb.yml",
      ".github/workflows/ci.yml",
      "tether/crates/a.rs",
      "tether/zig/b.zig",
      "tether/docs/decisions/DEC-022.md",
      "tether/.beads/issues.jsonl",
      "tether/spikes/s.ts",
      "tether/dist/x.js",
      "tether/release/a.private.map",
      "k.ppk",
      "k.key",
      "vault.enc.json",
      "foo.pdb",
      "node_modules/pkg/a.js",
    ];
    for (const rel of [...requiredSeedFiles, ...forbiddenSeedFiles]) {
      const full = path.join(synthSrc, ...rel.split("/"));
      await mkdir(path.dirname(full), { recursive: true });
      await writeFile(full, `seed:${rel}\n`, "utf8");
    }

    const exported = await exportMod.exportPublicReleaseRepo({
      sourceRoot: synthSrc,
      outDir: synthOut,
      initGit: true,
      branch: "main",
    });
    expect(exported.dryRun).toBe(false);
    expect(exported.missingRequiredFiles).toEqual([]);
    expect(exported.excludedCount).toBeGreaterThanOrEqual(forbiddenSeedFiles.length);
    expect(existsSync(path.join(synthOut, ".github", "workflows", "release.yml"))).toBe(true);
    expect(existsSync(path.join(synthOut, ".github", "workflows", "ci-smoke.yml"))).toBe(true);
    for (const forbidden of forbiddenSeedFiles) {
      expect(existsSync(path.join(synthOut, ...forbidden.split("/"))), forbidden).toBe(false);
    }

    const revCount = await execFileAsync("git", ["rev-list", "--all", "--count"], {
      cwd: synthOut,
    });
    expect(revCount.stdout.trim()).toBe("0");
    await expect(
      execFileAsync("git", ["rev-parse", "--verify", "HEAD"], { cwd: synthOut }),
    ).rejects.toThrow();

    await expect(exportMod.auditExportedPublicTree(synthOut)).resolves.toBeDefined();

    // Adversarial leak injection must fail closed.
    for (const leakRel of [
      "leak.rs",
      "leak.zig",
      "tether.private.map",
      "DEC-999-secret.md",
      ".cnb.yml",
      ".github/workflows/upstream.yml",
    ]) {
      const leakPath = path.join(synthOut, ...leakRel.split("/"));
      await mkdir(path.dirname(leakPath), { recursive: true });
      await writeFile(leakPath, "leak\n", "utf8");
      try {
        await expect(exportMod.auditExportedPublicTree(synthOut), leakRel).rejects.toThrow();
      } finally {
        await rm(leakPath, { force: true });
      }
    }

    const dryRunRes = await execFileAsync(
      "bun",
      [path.join(EXT_ROOT, "scripts", "export-public-release-repo.ts"), "--dry-run"],
      { cwd: EXT_ROOT, maxBuffer: 8 * 1024 * 1024 },
    );
    const dryJson = JSON.parse(dryRunRes.stdout) as {
      dryRun: boolean;
      excludedCount: number;
      missingRequiredFiles: string[];
      workflowMappings: Array<{ from: string; to: string }>;
    };
    expect(dryJson.dryRun).toBe(true);
    expect(dryJson.excludedCount).toBeGreaterThan(0);
    expect(dryJson.missingRequiredFiles).toEqual([]);
    expect(dryJson.workflowMappings.some((m) => m.to === ".github/workflows/release.yml")).toBe(
      true,
    );
    expect(dryJson.workflowMappings.some((m) => m.to === ".github/workflows/ci-smoke.yml")).toBe(
      true,
    );
  });

  it("Bun 1.5.0 upstream bug canary: oven-sh/bun#51949, #51950, #51951", async () => {
    expect(existsSync(path.join(EXT_ROOT, "scripts", "bun-upstream-issues.ts"))).toBe(false);
    const extPkg = JSON.parse(await readFile(path.join(EXT_ROOT, "package.json"), "utf8")) as {
      scripts?: Record<string, string>;
    };
    expect(extPkg.scripts?.["bun:issues"]).toBeUndefined();

    const canaryScript = [
      'import { spawn } from "node:child_process";',
      "let issue51949 = true;",
      'if (process.platform === "win32") {',
      "  let terminalExitCode = null;",
      '  const proc = Bun.spawn([process.execPath, "-e", "process.exit(42)"], {',
      "    terminal: { cols: 80, rows: 24, data() {}, exit(_t, c) { terminalExitCode = c; } },",
      "  });",
      "  const procExitedCode = await proc.exited;",
      "  for (let i = 0; i < 25 && terminalExitCode === null; i += 1) {",
      "    await new Promise((r) => setTimeout(r, 25));",
      "  }",
      "  try { proc.terminal?.close(); } catch {}",
      "  issue51949 = terminalExitCode === 0 && procExitedCode === 42;",
      "}",
      'const child = spawn(process.execPath, ["-e", "process.exit(0)"], { stdio: ["ignore", "ignore", "ignore", "ipc"] });',
      "const issue51950 = child.channel !== undefined && child.channel.ref === undefined && child.channel.unref === undefined;",
      'await new Promise((r) => child.once("exit", r));',
      'const issue51951 = process.versions.uv === "1.51.0";',
      "console.log(JSON.stringify({ issue51949, issue51950, issue51951 }));",
    ].join("\n");
    const canaryRes = await execFileAsync("bun", ["-e", canaryScript], { cwd: EXT_ROOT });
    expect(JSON.parse(canaryRes.stdout.trim())).toEqual({
      issue51949: true,
      issue51950: true,
      issue51951: true,
    });
  });

  it("W12B: verifies CI E2E/UI smoke scripts, .cnb.yml imports/push CI, and GitHub release/ci-smoke workflows", async () => {
    interface CnbStage {
      script?: string;
      env?: Record<string, string>;
    }
    interface CnbPipeline {
      imports?: string[];
      stages?: CnbStage[];
    }
    interface CnbFullDoc {
      "tether-v*"?: { tag_push?: CnbPipeline[] };
      main?: { push?: CnbPipeline[] };
      "feat/ssh-agentless-daemon"?: { push?: CnbPipeline[] };
    }
    interface WfStep {
      name?: string;
      if?: string;
      run?: string;
    }
    interface WfDoc {
      on?: { workflow_dispatch?: { inputs?: Record<string, unknown> } };
      jobs?: Record<
        string,
        {
          env?: Record<string, string>;
          strategy?: { matrix?: { include?: Array<{ os?: string }> } };
          steps?: WfStep[];
        }
      >;
    }

    const assertCnbPushBranch = (
      branchKey: "main" | "feat/ssh-agentless-daemon",
      pushPipeline: CnbPipeline | undefined,
      requiredCmds: readonly string[],
    ) => {
      expect(pushPipeline, `missing push CI for ${branchKey}`).toBeDefined();
      expect(
        pushPipeline?.imports,
        `push CI for ${branchKey} must not require secrets`,
      ).toBeUndefined();
      const fullScript = (pushPipeline?.stages ?? []).map((s) => s.script ?? "").join("\n");
      for (const cmd of requiredCmds) {
        expect(fullScript, `${branchKey} push CI missing ${cmd}`).toContain(cmd);
      }
    };

    const assertCnbW12b = (cnbDoc: CnbFullDoc) => {
      const tagPipeline = cnbDoc["tether-v*"]?.tag_push?.[0];
      expect(tagPipeline?.imports).toContain(
        "https://cnb.cool/HY-Dev/tether-secrets/-/blob/main/env.yml",
      );
      expect(tagPipeline?.stages).toHaveLength(3);
      expect(tagPipeline?.stages?.[1]?.script).toContain(
        "bun scripts/build-plugin-wasm.ts --check",
      );
      expect(tagPipeline?.stages?.[1]?.script).toContain("bun scripts/ci-linux-sshd-fuse-e2e.ts");
      expect(tagPipeline?.stages?.[2]?.env?.CNB_CORE_DIST_REPO).toBe(
        "${CNB_CORE_DIST_REPO:-HY-Dev/tether-core-dist}",
      );
      const requiredCmds = [
        "bun scripts/build-plugin-wasm.ts --check",
        "bun run build:native",
        "bun run build:rtmuxd",
        "bun run build:host",
        "bun run audit:i18n",
        "cargo test --offline --locked",
        "bun test",
        "bun scripts/bench-linux-large-heap-spawn.ts --heap-mib=1536",
        "bun scripts/ci-linux-sshd-fuse-e2e.ts",
      ];
      assertCnbPushBranch("main", cnbDoc.main?.push?.[0], requiredCmds);
      assertCnbPushBranch(
        "feat/ssh-agentless-daemon",
        cnbDoc["feat/ssh-agentless-daemon"]?.push?.[0],
        requiredCmds,
      );
    };

    const assertReleaseW12b = (releaseDoc: WfDoc) => {
      const relBuildJob = releaseDoc.jobs?.["build-and-sign"];
      expect(relBuildJob?.env?.TETHER_CORE_DIST_BASE_URL).toContain(
        "https://cnb.cool/HY-Dev/tether-core-dist/-/releases/download",
      );
      const relSteps = relBuildJob?.steps ?? [];
      const relIdxOf = (needle: string) =>
        relSteps.findIndex((s) => (s.name ?? "").includes(needle));
      const mapIdx = relIdxOf("Upload private obfuscation source maps");
      const uiIdx = relIdxOf("Build Electron Web UI and desktop main bundle");
      const fuseStepIdx = relSteps.findIndex((s) =>
        (s.run ?? "").includes("ci-linux-sshd-fuse-e2e.ts --require-fuse"),
      );
      const uiSmokeStepIdx = relSteps.findIndex((s) =>
        (s.run ?? "").includes("ci-ui-smoke-e2e.ts --mode=standalone"),
      );
      expect(fuseStepIdx).toBeGreaterThan(mapIdx);
      expect(fuseStepIdx).toBeLessThan(uiIdx);
      expect(relSteps[fuseStepIdx]?.if).toBe("runner.os == 'Linux'");
      expect(uiSmokeStepIdx).toBeGreaterThan(mapIdx);
      expect(uiSmokeStepIdx).toBeLessThan(uiIdx);
    };

    const assertSmokeW12b = (smokeDoc: WfDoc) => {
      const smokeInputs = Object.keys(smokeDoc.on?.workflow_dispatch?.inputs ?? {}).sort();
      expect(smokeInputs).toEqual(["core_sha256", "core_url", "version"]);
      const smokeJob = smokeDoc.jobs?.smoke;
      const smokeOsList = (smokeJob?.strategy?.matrix?.include ?? []).map((r) => r.os).sort();
      expect(smokeOsList).toEqual(["macos-14", "ubuntu-latest", "windows-latest"]);
      const smokeSteps = smokeJob?.steps ?? [];
      for (const step of smokeSteps) {
        if (typeof step.run === "string") {
          expect(step.run, `smoke step ${step.name} must not interpolate inputs.*`).not.toMatch(
            /\$\{\{\s*inputs\./u,
          );
        }
      }
      const smokeCombined = smokeSteps.map((s) => s.run ?? "").join("\n");
      for (const needle of [
        "release-fetch-core.ts",
        "ci-linux-sshd-fuse-e2e.ts --require-fuse",
        "build-standalone.ts",
        "--obfuscate",
        "ci-ui-smoke-e2e.ts --mode=standalone",
        "build-desktop.ts --dir",
        "ci-ui-smoke-e2e.ts --mode=desktop",
        "xvfb-run -a",
      ]) {
        expect(smokeCombined).toContain(needle);
      }
    };

    const linuxFuseScript = path.join(EXT_ROOT, "scripts", "ci-linux-sshd-fuse-e2e.ts");
    const uiSmokeScript = path.join(EXT_ROOT, "scripts", "ci-ui-smoke-e2e.ts");
    const ghSmokeYml = path.join(EXT_ROOT, "targets", "ci", "github-tether-ci-smoke.yml");
    expect(existsSync(linuxFuseScript)).toBe(true);
    expect(existsSync(uiSmokeScript)).toBe(true);
    expect(existsSync(ghSmokeYml)).toBe(true);

    const extPkg = JSON.parse(await readFile(path.join(EXT_ROOT, "package.json"), "utf8")) as {
      scripts?: Record<string, string>;
    };
    expect(extPkg.scripts?.["test:ci-linux-fuse"]).toBe("bun scripts/ci-linux-sshd-fuse-e2e.ts");
    expect(extPkg.scripts?.["test:ci-ui-smoke"]).toBe("bun scripts/ci-ui-smoke-e2e.ts");

    const fuseDry = await execFileAsync("bun", [linuxFuseScript, "--dry-check"], { cwd: EXT_ROOT });
    expect(JSON.parse(fuseDry.stdout.trim())).toMatchObject({ ok: true, mode: "dry-check" });
    const uiDry = await execFileAsync("bun", [uiSmokeScript, "--dry-check"], { cwd: EXT_ROOT });
    expect(JSON.parse(uiDry.stdout.trim())).toMatchObject({ ok: true, mode: "dry-check" });

    const exportMod = (await import(
      pathToFileURL(path.join(EXT_ROOT, "scripts", "export-public-release-repo.ts")).href
    )) as { PUBLIC_REQUIRED_FILES: readonly string[] };
    expect(exportMod.PUBLIC_REQUIRED_FILES).toContain(".github/workflows/ci-smoke.yml");

    const yaml = nodeRequire("js-yaml") as { load(text: string): unknown };
    assertCnbW12b(yaml.load(await readFile(CNB_YML, "utf8")) as CnbFullDoc);
    assertReleaseW12b(yaml.load(await readFile(GH_RELEASE_YML, "utf8")) as WfDoc);
    assertSmokeW12b(yaml.load(await readFile(ghSmokeYml, "utf8")) as WfDoc);
  });

  it("W12A-R2 MF-4: enforces dirty-tree guard, tracked-only export, symlink audit, and canonical --out containment", async () => {
    const exportMod = (await import(
      pathToFileURL(path.join(EXT_ROOT, "scripts", "export-public-release-repo.ts")).href
    )) as {
      PUBLIC_REQUIRED_FILES: readonly string[];
      parseExportArgs(argv: readonly string[]): {
        outDir?: string;
        initGit: boolean;
        branch: string;
        dryRun: boolean;
        allowDirty: boolean;
        sourceRoot: string;
      };
      auditExportedPublicTree(outDir: string): Promise<{ fileCount: number }>;
      exportPublicReleaseRepo(options: {
        sourceRoot: string;
        outDir?: string;
        initGit?: boolean;
        branch?: string;
        dryRun?: boolean;
        allowDirty?: boolean;
      }): Promise<{
        dryRun: boolean;
        copiedCount: number;
      }>;
    };

    const gitSrc = await makeTempDir("tether-mf4-src-");
    const outRoot = await makeTempDir("tether-mf4-out-");
    const cleanOut = path.join(outRoot, "clean");
    const dirtyOut = path.join(outRoot, "dirty");
    const allowDirtyOut = path.join(outRoot, "allow-dirty");

    for (const req of exportMod.PUBLIC_REQUIRED_FILES) {
      if (req.startsWith(".github/workflows/")) continue;
      const full = path.join(gitSrc, ...req.split("/"));
      await mkdir(path.dirname(full), { recursive: true });
      await writeFile(full, `tracked:${req}\n`, "utf8");
    }
    const wfTemplate = path.join(gitSrc, "tether", "targets", "ci", "github-tether-release.yml");
    await mkdir(path.dirname(wfTemplate), { recursive: true });
    await writeFile(wfTemplate, "name: release\n", "utf8");
    await writeFile(
      path.join(gitSrc, "tether", "targets", "ci", "github-tether-ci-smoke.yml"),
      "name: ci-smoke\n",
      "utf8",
    );
    await writeFile(path.join(gitSrc, ".gitignore"), "id_ed25519\n", "utf8");

    await execFileAsync("git", ["init", "-b", "main"], { cwd: gitSrc });
    await execFileAsync("git", ["add", "-A"], { cwd: gitSrc });
    await execFileAsync(
      "git",
      [
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.com",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-m",
        "seed",
      ],
      { cwd: gitSrc },
    );

    expect(exportMod.parseExportArgs(["--out", cleanOut, "--allow-dirty"]).allowDirty).toBe(true);
    expect(exportMod.parseExportArgs(["--dry-run"]).allowDirty).toBe(false);

    // Clean tracked export ignores untracked gitignored secret file.
    await writeFile(path.join(gitSrc, "id_ed25519"), "SECRET_KEY\n", "utf8");
    await exportMod.exportPublicReleaseRepo({
      sourceRoot: gitSrc,
      outDir: cleanOut,
      initGit: true,
    });
    expect(existsSync(path.join(cleanOut, "id_ed25519"))).toBe(false);

    // Dirty tree (untracked non-ignored token.txt) fails closed unless --allow-dirty.
    await writeFile(path.join(gitSrc, "token.txt"), "TOKEN\n", "utf8");
    await expect(
      exportMod.exportPublicReleaseRepo({ sourceRoot: gitSrc, outDir: dirtyOut }),
    ).rejects.toThrow(/dirty/iu);
    await expect(
      exportMod.exportPublicReleaseRepo({
        sourceRoot: gitSrc,
        outDir: allowDirtyOut,
        allowDirty: true,
      }),
    ).resolves.toBeDefined();

    // Symlink audit catches forbidden file symlink, external dir junction/symlink,
    // forbidden internal dir symlink, and broken symlink.
    const extTarget = await makeTempDir("tether-mf4-ext-");
    await writeFile(path.join(extTarget, "secret.txt"), "outside\n", "utf8");
    const dirLinkType = process.platform === "win32" ? "junction" : "dir";
    const symlinkChecks: Array<{ name: string; linkPath: string; target: string; type?: string }> =
      [
        {
          name: "file-symlink-leak.rs",
          linkPath: path.join(cleanOut, "leak.rs"),
          target: path.join(cleanOut, "LICENSE"),
          type: "file",
        },
        {
          name: "dir-symlink-crates-outside",
          linkPath: path.join(cleanOut, "crates"),
          target: extTarget,
          type: dirLinkType,
        },
        {
          name: "dir-symlink-tether-crates-inside",
          linkPath: path.join(cleanOut, "tether", "crates"),
          target: path.join(cleanOut, ".github"),
          type: dirLinkType,
        },
        {
          name: "dangling-symlink",
          linkPath: path.join(cleanOut, "dangling.txt"),
          target: path.join(cleanOut, "does-not-exist"),
          type: "file",
        },
      ];
    for (const check of symlinkChecks) {
      await symlink(check.target, check.linkPath, check.type);
      try {
        await expect(exportMod.auditExportedPublicTree(cleanOut), check.name).rejects.toThrow();
      } finally {
        await rm(check.linkPath, { recursive: true, force: true });
      }
    }

    // Canonical containment rejects symlink/junction pointing into sourceRoot AND ancestor of sourceRoot.
    const linkParent = await makeTempDir("tether-mf4-link-");
    const linkIntoSrc = path.join(linkParent, "alias-tether");
    await symlink(path.join(gitSrc, "tether"), linkIntoSrc, dirLinkType);
    try {
      await expect(
        exportMod.exportPublicReleaseRepo({
          sourceRoot: gitSrc,
          outDir: path.join(linkIntoSrc, "nested-out"),
          allowDirty: true,
        }),
      ).rejects.toThrow(/source repository|overlap|inside/iu);
    } finally {
      await rm(linkIntoSrc, { recursive: true, force: true });
    }
    await expect(
      exportMod.exportPublicReleaseRepo({
        sourceRoot: gitSrc,
        outDir: path.dirname(gitSrc),
        allowDirty: true,
      }),
    ).rejects.toThrow(/source repository|overlap|ancestor/iu);
  });

  it("W12B-R2: enforces MF-1..MF-5 and SBD-1..SBD-3 remediations", async () => {
    const extractBuildStandaloneArgv = (wfRaw: string, label: string): string[] => {
      const lines = joinBashContinuations(wfRaw);
      const line = lines.find((entry) => entry.includes("bun scripts/build-standalone.ts"));
      expect(line, `${label} missing build-standalone.ts invocation`).toBeDefined();
      const idx = line!.indexOf("bun scripts/build-standalone.ts");
      const rawTail = line!
        .slice(idx + "bun scripts/build-standalone.ts".length)
        .replace(/\)\s*$/u, "")
        .replaceAll("${{ matrix.standalone_name }}", "tether-linux-x64")
        .replaceAll("$BIN", "/tmp/tether-linux-x64")
        .trim();
      const tokens: string[] = [];
      const tokenRe = /"([^"]*)"|'([^']*)'|(\S+)/gu;
      let match: RegExpExecArray | null;
      while ((match = tokenRe.exec(rawTail)) !== null) {
        tokens.push(match[1] ?? match[2] ?? match[3]!);
      }
      return tokens;
    };

    const assertW12bR2Mf1 = async () => {
      const ghSmokeYml = path.join(EXT_ROOT, "targets", "ci", "github-tether-ci-smoke.yml");
      const releaseRaw = await readFile(GH_RELEASE_YML, "utf8");
      const smokeRaw = await readFile(ghSmokeYml, "utf8");
      const standaloneMod = (await import(
        pathToFileURL(path.join(EXT_ROOT, "scripts", "build-standalone.ts")).href
      )) as {
        parseCliOptions?: (argv: readonly string[]) => {
          obfuscate: boolean;
          outOverride: string | null;
          privateMapOutOverride: string | null;
        };
      };
      expect(typeof standaloneMod.parseCliOptions).toBe("function");

      const releaseArgv = extractBuildStandaloneArgv(releaseRaw, "release.yml");
      const smokeArgv = extractBuildStandaloneArgv(smokeRaw, "ci-smoke.yml");
      expect(smokeArgv).not.toContain("--aot");

      for (const [label, argv] of [
        ["release.yml", releaseArgv],
        ["ci-smoke.yml", smokeArgv],
      ] as const) {
        const parsed = standaloneMod.parseCliOptions!(argv);
        expect(parsed.obfuscate, label).toBe(true);
        expect(parsed.outOverride, label).not.toBeNull();
        expect(parsed.privateMapOutOverride, label).not.toBeNull();
      }
    };

    const assertW12bR2Mf2Sbd1 = async () => {
      const wasmScriptPath = path.join(EXT_ROOT, "scripts", "build-plugin-wasm.ts");
      const wasmMod = (await import(pathToFileURL(wasmScriptPath).href)) as Record<string, unknown>;
      expect("stripWasmCustomSections" in wasmMod).toBe(false);

      const wasmSrc = await readFile(wasmScriptPath, "utf8");
      expect(wasmSrc).not.toContain("stripWasmCustomSections");
      expect(wasmSrc).not.toContain('"lib" | "cdylib"');
      expect(typeof wasmMod.shouldUseCargoOffline).toBe("function");
      expect(wasmSrc).toContain("shouldUseCargoOffline");
      const rustUtilsSrc = await readFile(
        path.join(EXT_ROOT, "scripts", "rust-build-utils.ts"),
        "utf8",
      );
      expect(rustUtilsSrc).toContain("TETHER_CARGO_OFFLINE");
      expect(wasmSrc).toContain("SYNC_POLICY_GOLDEN_VECTORS");
      expect(wasmSrc).toContain("  foo.txt  ");
      expect(wasmSrc).toContain("\\u2000");
      expect(wasmSrc).toContain("../escape");
      expect(wasmSrc).toContain("countWasmCustomSections");
      expect(wasmSrc).toContain('process.platform === "win32"');
    };

    const assertW12bR2DockerfileAndCnb = async () => {
      const dockerfilePath = path.join(EXT_ROOT, "targets", "ci", "Dockerfile.cnb");
      expect(existsSync(dockerfilePath)).toBe(true);
      const dockerfile = await readFile(dockerfilePath, "utf8");
      for (const needle of [
        "FROM cnbcool/default-build-env:latest",
        "openssh-server",
        "fuse3",
        "/run/sshd",
        "proto.sh",
        "1.5.0",
        "0.17.1",
        "1.101.0",
        "x86_64-unknown-linux-gnu",
        "x86_64-unknown-linux-musl",
        "wasm32-unknown-unknown",
        "x86_64-pc-windows-msvc",
        "x86_64-apple-darwin",
        "aarch64-apple-darwin",
        "cargo-xwin",
        "cargo-zigbuild",
        "/root/.proto/shims",
      ]) {
        expect(dockerfile, `Dockerfile.cnb missing ${needle}`).toContain(needle);
      }

      const exportMod = (await import(
        pathToFileURL(path.join(EXT_ROOT, "scripts", "export-public-release-repo.ts")).href
      )) as { isExcludedPublicPath(relPath: string): boolean };
      expect(exportMod.isExcludedPublicPath("tether/targets/ci/Dockerfile.cnb")).toBe(true);

      const cnbRaw = await readFile(CNB_YML, "utf8");
      expect(cnbRaw).toContain("&tether_push_ci");
      expect(cnbRaw).toContain("*tether_push_ci");
      expect(cnbRaw).not.toMatch(/^\$:\s*\r?\n\s+tag_push:/mu);

      interface CnbR2Pipeline {
        docker?: { build?: string };
        imports?: string[];
        stages?: Array<{ script?: string }>;
      }
      interface CnbR2Doc {
        "tether-v*"?: { tag_push?: CnbR2Pipeline[] };
        main?: { push?: CnbR2Pipeline[] };
        "feat/ssh-agentless-daemon"?: { push?: CnbR2Pipeline[] };
      }
      const yaml = nodeRequire("js-yaml") as { load(text: string): unknown };
      const cnbDoc = yaml.load(cnbRaw) as CnbR2Doc;
      const tagPipe = cnbDoc["tether-v*"]?.tag_push?.[0];
      expect(tagPipe?.docker?.build).toBe("tether/targets/ci/Dockerfile.cnb");
      expect(tagPipe?.imports).toContain(
        "https://cnb.cool/HY-Dev/tether-secrets/-/blob/main/env.yml",
      );
      expect(tagPipe?.stages).toHaveLength(3);
      const tagCombined = (tagPipe?.stages ?? []).map((s) => s.script ?? "").join("\n");
      const tagFetchIdx = tagCombined.indexOf(
        "cargo fetch --locked --manifest-path crates/Cargo.toml",
      );
      const tagOfflineIdx = tagCombined.indexOf("--offline");
      expect(tagFetchIdx).toBeGreaterThan(-1);
      expect(tagOfflineIdx).toBeGreaterThan(tagFetchIdx);

      for (const branch of ["main", "feat/ssh-agentless-daemon"] as const) {
        const pushPipe = cnbDoc[branch]?.push?.[0];
        expect(pushPipe?.docker?.build, branch).toBe("tether/targets/ci/Dockerfile.cnb");
        expect(pushPipe?.imports, branch).toBeUndefined();
        const combined = (pushPipe?.stages ?? []).map((s) => s.script ?? "").join("\n");
        const fetchIdx = combined.indexOf("cargo fetch --locked --manifest-path crates/Cargo.toml");
        const offlineIdx = combined.indexOf("--offline");
        expect(fetchIdx, `${branch} cargo fetch`).toBeGreaterThan(-1);
        expect(offlineIdx, `${branch} --offline after fetch`).toBeGreaterThan(fetchIdx);
      }
    };

    const assertW12bR2RtmuxdHelpers = async () => {
      const rtmuxdScriptPath = path.join(EXT_ROOT, "scripts", "build-rtmuxd-linux.ts");
      const rtmuxdSrc = await readFile(rtmuxdScriptPath, "utf8");
      expect(rtmuxdSrc).toContain("export function resolveToolchainPaths");
      expect(rtmuxdSrc).toContain("export function buildZigWrapperScripts");
      expect(rtmuxdSrc).toContain("isMain");

      const rtmuxdMod = (await import(pathToFileURL(rtmuxdScriptPath).href)) as {
        resolveToolchainPaths(deps?: {
          platform?: NodeJS.Platform;
          getProtoStatus?: () => { zigDir?: string; rustDir?: string };
          runCommand?: (command: string, args: readonly string[]) => string;
          findOnPath?: (name: string) => string | undefined;
        }): { cargoBin: string; rustBinDir?: string; rustLld: string; zigBin: string };
        buildZigWrapperScripts(options: {
          wrapDir: string;
          execPath: string;
          zigCcShim: string;
          zigBin: string;
          platform?: NodeJS.Platform;
        }): {
          zigCcWrapper: string;
          zigCcContent: string;
          zigArWrapper: string;
          zigArContent: string;
          executableMode: number | null;
        };
      };

      const resolved = rtmuxdMod.resolveToolchainPaths({
        platform: "linux",
        getProtoStatus: () => ({}),
        runCommand: (_cmd, args) =>
          args.includes("sysroot") ? "/opt/rust" : "host: x86_64-unknown-linux-gnu\n",
        findOnPath: (name) => (name === "zig" ? "/usr/local/bin/zig" : undefined),
      });
      expect(resolved.rustLld).toBe("/opt/rust/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld");
      expect(resolved.zigBin).toBe("/usr/local/bin/zig");

      const winWrappers = rtmuxdMod.buildZigWrapperScripts({
        wrapDir: "C:\\wrap",
        execPath: "C:\\node.exe",
        zigCcShim: "C:\\wrap\\zig-cc-shim.mjs",
        zigBin: "C:\\zig\\zig.exe",
        platform: "win32",
      });
      expect(winWrappers.zigCcWrapper.endsWith(".cmd")).toBe(true);
      expect(winWrappers.zigArWrapper.endsWith(".cmd")).toBe(true);
      expect(winWrappers.zigCcContent).toContain("@echo off\r\n");
      expect(winWrappers.zigCcContent).toContain("%*");
      expect(winWrappers.executableMode).toBeNull();

      const posixWrappers = rtmuxdMod.buildZigWrapperScripts({
        wrapDir: "/tmp/wrap",
        execPath: "/usr/bin/bun",
        zigCcShim: "/tmp/wrap/zig-cc-shim.mjs",
        zigBin: "/usr/local/bin/zig",
        platform: "linux",
      });
      expect(posixWrappers.zigCcWrapper.endsWith(".sh")).toBe(true);
      expect(posixWrappers.zigArWrapper.endsWith(".sh")).toBe(true);
      expect(posixWrappers.zigCcContent).toBe(
        '#!/usr/bin/env sh\nexec "/usr/bin/bun" "/tmp/wrap/zig-cc-shim.mjs" "$@"\n',
      );
      expect(posixWrappers.zigArContent).toBe(
        '#!/usr/bin/env sh\nexec "/usr/local/bin/zig" ar "$@"\n',
      );
      expect(posixWrappers.executableMode).toBe(0o755);
    };

    const assertW12bR2Mf4 = async () => {
      const expectedApt =
        "sudo apt-get update && sudo apt-get install -y --no-install-recommends openssh-server fuse3 && sudo mkdir -p -m 0755 /run/sshd";
      const ghSmokeYml = path.join(EXT_ROOT, "targets", "ci", "github-tether-ci-smoke.yml");
      expect(await readFile(GH_RELEASE_YML, "utf8")).toContain(expectedApt);
      expect(await readFile(ghSmokeYml, "utf8")).toContain(expectedApt);

      const fuseScriptPath = path.join(EXT_ROOT, "scripts", "ci-linux-sshd-fuse-e2e.ts");
      const fuseSrc = await readFile(fuseScriptPath, "utf8");
      expect(fuseSrc).toContain("Missing /run/sshd privilege separation directory");
      expect(fuseSrc).toContain("localBinaryPath: probe.rtmuxdPath");

      const probeSrc = await readFile(
        path.join(EXT_ROOT, "scripts", "ssh-dual-session-fuse-probe.ts"),
        "utf8",
      );
      expect(probeSrc).toContain("localBinaryPath?: string");

      const fuseMod = (await import(pathToFileURL(fuseScriptPath).href)) as {
        probeLinuxFuseEnvironment(): Promise<{ sshdPrivsepDirReady?: boolean }>;
        waitForTcpReady?: (
          host: string,
          port: number,
          timeoutMs: number,
          options?: {
            proc?: { exitCode: number | null; signalCode: NodeJS.Signals | null };
            getDiagnostic?: () => string;
          },
        ) => Promise<void>;
      };
      const probe = await fuseMod.probeLinuxFuseEnvironment();
      expect(typeof probe.sshdPrivsepDirReady).toBe("boolean");
      expect(typeof fuseMod.waitForTcpReady).toBe("function");

      const start = Date.now();
      await expect(
        fuseMod.waitForTcpReady!("127.0.0.1", 1, 8_000, {
          proc: { exitCode: 255, signalCode: null },
          getDiagnostic: () => "Missing privilege separation directory: /run/sshd",
        }),
      ).rejects.toThrow(/Missing privilege separation directory: \/run\/sshd/u);
      expect(Date.now() - start).toBeLessThan(1_000);
    };

    const assertW12bR2Mf5 = async () => {
      const uiScriptPath = path.join(EXT_ROOT, "scripts", "ci-ui-smoke-e2e.ts");
      const uiSrc = await readFile(uiScriptPath, "utf8");
      expect(uiSrc.match(/detached:\s*process\.platform\s*!==\s*"win32"/gu)?.length).toBe(2);

      const uiMod = (await import(pathToFileURL(uiScriptPath).href)) as {
        buildDesktopSmokeEnv?: (
          tmpRoot: string,
          homeDir: string,
          listenPort: number,
        ) => NodeJS.ProcessEnv;
        terminateProcessTree?: (
          pid: number | undefined,
          deps?: {
            platform?: NodeJS.Platform;
            graceMs?: number;
            killFn?: (targetPid: number, signal?: NodeJS.Signals | 0) => void;
            sleepFn?: (ms: number) => Promise<void>;
          },
        ) => Promise<void>;
        waitForDesktopPage?: (
          browser: {
            contexts(): Array<{
              pages(): Array<{
                on(event: "pageerror", listener: (err: Error) => void): void;
                goto(): Promise<unknown>;
                title(): Promise<string>;
              }>;
              newPage(): Promise<never>;
              on?(event: "page", listener: (page: unknown) => void): void;
            }>;
          },
          options:
            | number
            | {
                statusUrl?: string;
                timeoutMs: number;
                settleMs?: number;
                fetchImpl?: (url: string) => Promise<{ status: number }>;
              },
        ) => Promise<{ title: string; pageErrors: string[] }>;
      };

      expect(typeof uiMod.buildDesktopSmokeEnv).toBe("function");
      expect(typeof uiMod.terminateProcessTree).toBe("function");
      expect(typeof uiMod.waitForDesktopPage).toBe("function");

      const tmpRoot = path.join(os.tmpdir(), "tether-ui-env-test");
      const homeDir = path.join(tmpRoot, "home");
      const env = uiMod.buildDesktopSmokeEnv!(tmpRoot, homeDir, 45678);
      expect(env.PASEO_ELECTRON_USER_DATA_DIR).toBe(path.join(tmpRoot, "user-data"));
      expect(env.APPDATA?.startsWith(tmpRoot)).toBe(true);
      expect(env.XDG_CONFIG_HOME?.startsWith(tmpRoot)).toBe(true);

      const killCalls: Array<[number, NodeJS.Signals | 0 | undefined]> = [];
      await uiMod.terminateProcessTree!(4321, {
        platform: "linux",
        graceMs: 20,
        killFn: (targetPid, signal) => {
          killCalls.push([targetPid, signal]);
        },
        sleepFn: async () => undefined,
      });
      expect(killCalls).toContainEqual([-4321, "SIGTERM"]);
      expect(killCalls).toContainEqual([4321, "SIGTERM"]);
      expect(killCalls).toContainEqual([-4321, "SIGKILL"]);
      expect(killCalls).toContainEqual([4321, "SIGKILL"]);

      let pageErrListenerCount = 0;
      let ctxPageListenerCount = 0;
      let titleCalls = 0;
      let emitPageError: ((err: Error) => void) | null = null;
      const mockPage = {
        on(event: "pageerror", listener: (err: Error) => void) {
          if (event === "pageerror") {
            pageErrListenerCount += 1;
            emitPageError = listener;
          }
        },
        goto: async () => undefined,
        title: async () => {
          titleCalls += 1;
          return titleCalls < 3 ? "" : "Tether";
        },
      };
      const mockCtx = {
        pages: () => [mockPage],
        newPage: async () => {
          throw new Error("unused");
        },
        on(event: "page") {
          if (event === "page") ctxPageListenerCount += 1;
        },
      };
      const mockBrowser = { contexts: () => [mockCtx] };
      const okWin = await uiMod.waitForDesktopPage!(mockBrowser, {
        statusUrl: "http://127.0.0.1:1/api/status",
        timeoutMs: 2_000,
        settleMs: 10,
        fetchImpl: async () => ({ status: 200 }),
      });
      expect(okWin.title).toBe("Tether");
      expect(pageErrListenerCount).toBe(1);
      expect(ctxPageListenerCount).toBe(1);

      titleCalls = 2;
      const waitPromise = uiMod.waitForDesktopPage!(mockBrowser, {
        statusUrl: "http://127.0.0.1:1/api/status",
        timeoutMs: 2_000,
        settleMs: 25,
        fetchImpl: async () => ({ status: 200 }),
      });
      setTimeout(() => emitPageError?.(new Error("boom-page-error")), 5);
      await expect(waitPromise).rejects.toThrow(/boom-page-error/u);
    };

    const assertW12bR2Sbd3 = async () => {
      const syncJsonPath = path.join(EXT_ROOT, "crates", "rtmux-core", "src", "sync_json.rs");
      expect(existsSync(syncJsonPath)).toBe(true);
      const syncJsonSrc = await readFile(syncJsonPath, "utf8");
      expect(syncJsonSrc.trimStart().startsWith("#![forbid(unsafe_code)]")).toBe(true);

      const libSrc = await readFile(
        path.join(EXT_ROOT, "crates", "rtmux-core", "src", "lib.rs"),
        "utf8",
      );
      expect(libSrc).toContain("pub mod sync_json;");

      const wasmAbiSrc = await readFile(
        path.join(EXT_ROOT, "crates", "rtmux-core", "src", "wasm_abi.rs"),
        "utf8",
      );
      expect(wasmAbiSrc).toContain("crate::sync_json::evaluate_sync_route_json");
      expect(wasmAbiSrc).not.toContain("struct JsonTraceStep");
      expect(wasmAbiSrc).not.toContain("fn build_reason_zh");

      const hostSyncSrc = await readFile(
        path.join(EXT_ROOT, "crates", "tether-host-core", "src", "sync.rs"),
        "utf8",
      );
      expect(hostSyncSrc.trimStart().startsWith("#![forbid(unsafe_code)]")).toBe(true);
      expect(hostSyncSrc).toContain("rtmux_core::sync_json::evaluate_sync_route_json");
      expect(hostSyncSrc).not.toContain("struct JsonTraceStep");
      expect(hostSyncSrc).not.toContain("fn build_reason_zh");
    };

    await assertW12bR2Mf1();
    await assertW12bR2Mf2Sbd1();
    await assertW12bR2DockerfileAndCnb();
    await assertW12bR2RtmuxdHelpers();
    await assertW12bR2Mf4();
    await assertW12bR2Mf5();
    await assertW12bR2Sbd3();
  });

  it("W12B-R3 MF-R2-1 & MF-R2-3: pins all 5 .prototools versions globally and warms cargo-xwin Windows SDK cache in Dockerfile.cnb", async () => {
    const prototoolsRaw = await readFile(path.join(EXT_ROOT, ".prototools"), "utf8");
    const pinnedEntries: Array<[string, string]> = [];
    for (const line of prototoolsRaw.split(/\r?\n/u)) {
      const match = /^([a-z0-9_-]+)\s*=\s*"([^"]+)"$/u.exec(line.trim());
      if (match) {
        pinnedEntries.push([match[1]!, match[2]!]);
      }
    }
    expect(Object.fromEntries(pinnedEntries)).toEqual({
      bun: "1.5.0",
      node: "26.15.1",
      npm: "12.2.3",
      rust: "1.101.0",
      zig: "0.17.1",
    });

    const dockerfile = await readFile(
      path.join(EXT_ROOT, "targets", "ci", "Dockerfile.cnb"),
      "utf8",
    );
    for (const [tool, version] of pinnedEntries) {
      expect(dockerfile, `Dockerfile.cnb missing global pin for ${tool}@${version}`).toContain(
        `proto install ${tool} ${version} --pin global`,
      );
    }
    expect(dockerfile).toMatch(/^ENV\s+XWIN_ACCEPT_LICENSE=("1"|1)\s*$/mu);
    expect(dockerfile).toMatch(/^ENV\s+XWIN_ARCH=("x86_64"|x86_64)\s*$/mu);
    expect(dockerfile).toContain("cargo xwin cache xwin --xwin-arch x86_64");
  });

  it("W12B-R3 MF-R2-4, SBD-R2-1 & WFS-R2-2: shares rust-build-utils helpers, parses proto JSON/NDJSON, gates cargo --offline, and avoids stale rtmuxd reuse", async () => {
    const utilsMod = (await import(
      pathToFileURL(path.join(EXT_ROOT, "scripts", "rust-build-utils.ts")).href
    )) as {
      parseProtoStatusDirs(stdout: string): { rustDir?: string; zigDir?: string };
      shouldUseCargoOffline(env?: NodeJS.ProcessEnv): boolean;
    };

    const prettyJson = JSON.stringify(
      {
        bun: { product_dir: "/root/.proto/tools/bun/1.5.0" },
        rust: { product_dir: "/root/.proto/tools/rust/1.101.0" },
        zig: { product_dir: "/root/.proto/tools/zig/0.17.1" },
      },
      null,
      2,
    );
    expect(utilsMod.parseProtoStatusDirs(prettyJson)).toEqual({
      rustDir: "/root/.proto/tools/rust/1.101.0",
      zigDir: "/root/.proto/tools/zig/0.17.1",
    });

    const ndjsonLine =
      '{"type":"data","data":{"rust":{"product_dir":"/opt/rust"},"zig":{"product_dir":"/opt/zig"}}}';
    expect(utilsMod.parseProtoStatusDirs(ndjsonLine)).toEqual({
      rustDir: "/opt/rust",
      zigDir: "/opt/zig",
    });
    expect(
      utilsMod.parseProtoStatusDirs(`{"type":"trace","msg":"starting"}\n${ndjsonLine}`),
    ).toEqual({
      rustDir: "/opt/rust",
      zigDir: "/opt/zig",
    });

    const boxTable = "┌──────┬─────────┐\n│ Tool │ Version │\n└──────┴─────────┘\n";
    expect(utilsMod.parseProtoStatusDirs(boxTable)).toEqual({});

    const cargoTmp = await makeTempDir("tether-cargo-offline-");
    expect(utilsMod.shouldUseCargoOffline({ CARGO_HOME: cargoTmp })).toBe(false);
    await mkdir(path.join(cargoTmp, "registry"), { recursive: true });
    expect(utilsMod.shouldUseCargoOffline({ CARGO_HOME: cargoTmp })).toBe(true);
    expect(
      utilsMod.shouldUseCargoOffline({ CARGO_HOME: cargoTmp, TETHER_CARGO_OFFLINE: "0" }),
    ).toBe(false);

    for (const scriptName of [
      "build-tether-core.ts",
      "build-rtmuxd-linux.ts",
      "build-plugin-wasm.ts",
    ]) {
      const src = await readFile(path.join(EXT_ROOT, "scripts", scriptName), "utf8");
      expect(src, scriptName).toMatch(/from\s+"\.\/rust-build-utils(?:\.js|\.ts)?"/u);
      expect(src, scriptName).not.toMatch(/function\s+parseProtoStatusDirs\b/u);
      expect(src, scriptName).not.toMatch(/function\s+expandPathPrefixVariants\b/u);
      expect(src, scriptName).not.toMatch(/function\s+dedupeMappings\b/u);
    }

    const coreSrc = await readFile(path.join(EXT_ROOT, "scripts", "build-tether-core.ts"), "utf8");
    expect(coreSrc).toContain("resolveProtoToolDirs(EXT_ROOT)");
    expect(coreSrc).toContain("shouldUseCargoOffline(env)");
    expect(coreSrc).not.toContain("!existsSync(RTMUXD_LINUX_BIN)");
    expect(coreSrc).toContain("findBinaryLeakTokens(");
  });
});
