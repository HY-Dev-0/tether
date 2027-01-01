import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { constants, existsSync } from "node:fs";
import { access, chmod, mkdir, mkdtemp, open, readFile, rm, writeFile } from "node:fs/promises";
import { createServer, Socket } from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { shellQuotePath } from "../host/src/transport/mux-client.js";
import { SshVirtualHostRuntime } from "../host/src/virtual-host/host-runtime.js";
import { executeDualProbe as runDualSessionFuseIntrusionProbe } from "./ssh-dual-session-fuse-probe.js";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(SCRIPT_DIR, "..");
const DEFAULT_RTMUXD_BIN = path.join(EXT_ROOT, "dist", "rtmuxd-x86_64-unknown-linux-musl");
const ELF64_MAGIC = Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02]);
const FORBIDDEN_BRAND_RE = new RegExp(["pa", "seo"].join(""), "iu");

export interface CiLinuxFuseArgs {
  readonly dryCheck: boolean;
  readonly requireFuse: boolean;
  readonly localBinPath: string;
}

export interface EphemeralSshdConfigInput {
  readonly port: number;
  readonly hostKeyPath: string;
  readonly authorizedKeysPath: string;
  readonly pidFilePath: string;
}

export interface LinuxFuseProbeSummary {
  readonly platform: NodeJS.Platform;
  readonly isLinux: boolean;
  readonly sshdPath: string | null;
  readonly sshdPrivsepDirReady: boolean;
  readonly sshKeygenPath: string | null;
  readonly fusermount3Path: string | null;
  readonly devFuseAccessible: boolean;
  readonly rtmuxdPath: string;
  readonly rtmuxdElf64Valid: boolean;
  readonly ready: boolean;
  readonly missing: readonly string[];
}

export interface CiLinuxFuseRunResult {
  readonly ok: boolean;
  readonly mode: "dry-check" | "skipped" | "full";
  readonly sshdConfigValid: boolean;
  readonly probe: LinuxFuseProbeSummary;
  readonly reason?: string;
  readonly checks?: ReadonlyArray<{
    readonly name: string;
    readonly ok: boolean;
    readonly detail: string;
  }>;
}

function readValueOption(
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

export function parseCiLinuxFuseArgs(argv: readonly string[]): CiLinuxFuseArgs {
  let dryCheck = false;
  let requireFuse = false;
  let localBinPath = DEFAULT_RTMUXD_BIN;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--dry-check") {
      dryCheck = true;
      continue;
    }
    if (arg === "--require-fuse") {
      requireFuse = true;
      continue;
    }
    const binOpt = readValueOption(argv, i, "--bin");
    if (binOpt) {
      localBinPath = path.resolve(binOpt.value);
      i = binOpt.nextIndex;
      continue;
    }
    throw new Error(`Unknown ci-linux-sshd-fuse-e2e option: ${arg}`);
  }

  return { dryCheck, requireFuse, localBinPath };
}

function assertCleanConfigPath(value: string, label: string): void {
  if (
    !value ||
    value.includes("\r") ||
    value.includes("\n") ||
    value.includes("\0") ||
    FORBIDDEN_BRAND_RE.test(value)
  ) {
    throw new Error(`Invalid sshd config ${label}`);
  }
}

export function buildEphemeralSshdConfig(input: EphemeralSshdConfigInput): string {
  if (!Number.isInteger(input.port) || input.port < 1 || input.port > 65535) {
    throw new Error(`Invalid ephemeral sshd port: ${String(input.port)}`);
  }
  assertCleanConfigPath(input.hostKeyPath, "hostKeyPath");
  assertCleanConfigPath(input.authorizedKeysPath, "authorizedKeysPath");
  assertCleanConfigPath(input.pidFilePath, "pidFilePath");
  return [
    `Port ${input.port}`,
    "ListenAddress 127.0.0.1",
    `HostKey ${input.hostKeyPath}`,
    `PidFile ${input.pidFilePath}`,
    `AuthorizedKeysFile ${input.authorizedKeysPath}`,
    "PasswordAuthentication no",
    "KbdInteractiveAuthentication no",
    "PubkeyAuthentication yes",
    "UsePAM no",
    "AllowTcpForwarding yes",
    "StrictModes no",
    "Subsystem sftp internal-sftp",
    "",
  ].join("\n");
}

export function validateSshdConfigTemplate(config: string): boolean {
  const requiredDirectives = [
    /^Port \d+$/mu,
    /^ListenAddress 127\.0\.0\.1$/mu,
    /^PasswordAuthentication no$/mu,
    /^PubkeyAuthentication yes$/mu,
    /^AllowTcpForwarding yes$/mu,
    /^StrictModes no$/mu,
    /^HostKey /mu,
    /^AuthorizedKeysFile /mu,
  ];
  return (
    !FORBIDDEN_BRAND_RE.test(config) && requiredDirectives.every((pattern) => pattern.test(config))
  );
}

function findCommand(candidates: readonly string[]): string | null {
  for (const candidate of candidates) {
    if (path.isAbsolute(candidate) && existsSync(candidate)) {
      return candidate;
    }
    const probeCmd = process.platform === "win32" ? "where" : "which";
    const res = spawnSync(probeCmd, [candidate], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      shell: false,
    });
    if (res.status === 0 && res.stdout.trim()) {
      return res.stdout.trim().split(/\r?\n/u)[0]!.trim();
    }
  }
  return null;
}

export async function verifyElf64Magic(filePath: string): Promise<boolean> {
  if (!existsSync(filePath)) return false;
  const fh = await open(filePath, "r");
  try {
    const header = Buffer.alloc(5);
    const { bytesRead } = await fh.read(header, 0, 5, 0);
    return bytesRead === 5 && header.equals(ELF64_MAGIC);
  } finally {
    await fh.close();
  }
}

export async function probeLinuxFuseEnvironment(
  localBinPath: string = DEFAULT_RTMUXD_BIN,
): Promise<LinuxFuseProbeSummary> {
  const isLinux = process.platform === "linux";
  const sshdPath = isLinux ? findCommand(["/usr/sbin/sshd", "/sbin/sshd", "sshd"]) : null;
  let sshdPrivsepDirReady = false;
  if (isLinux) {
    sshdPrivsepDirReady = existsSync("/run/sshd");
    if (!sshdPrivsepDirReady && typeof process.getuid === "function" && process.getuid() === 0) {
      await mkdir("/run/sshd", { recursive: true, mode: 0o755 }).catch(() => undefined);
      await chmod("/run/sshd", 0o755).catch(() => undefined);
      sshdPrivsepDirReady = existsSync("/run/sshd");
    }
  }
  const sshKeygenPath = findCommand(["/usr/bin/ssh-keygen", "ssh-keygen"]);
  const fusermount3Path = isLinux
    ? findCommand(["/usr/bin/fusermount3", "/bin/fusermount3", "fusermount3"])
    : null;
  const devFuseAccessible = isLinux
    ? await access("/dev/fuse", constants.R_OK | constants.W_OK).then(
        () => true,
        () => false,
      )
    : false;
  const rtmuxdElf64Valid = await verifyElf64Magic(localBinPath);

  const missing: string[] = [];
  if (!isLinux) missing.push("linux-platform");
  if (!sshdPath) missing.push("sshd");
  if (isLinux && !sshdPrivsepDirReady) {
    missing.push("Missing /run/sshd privilege separation directory");
  }
  if (!sshKeygenPath) missing.push("ssh-keygen");
  if (!fusermount3Path) missing.push("fusermount3");
  if (!devFuseAccessible) missing.push("/dev/fuse");
  if (!rtmuxdElf64Valid) missing.push("rtmuxd-elf64");

  return {
    platform: process.platform,
    isLinux,
    sshdPath,
    sshdPrivsepDirReady,
    sshKeygenPath,
    fusermount3Path,
    devFuseAccessible,
    rtmuxdPath: localBinPath,
    rtmuxdElf64Valid,
    ready: missing.length === 0,
    missing,
  };
}

function reserveLoopbackPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      server.close((closeErr) => {
        if (closeErr) {
          reject(closeErr);
          return;
        }
        if (!addr || typeof addr === "string") {
          reject(new Error("Failed to reserve ephemeral loopback port"));
          return;
        }
        resolve(addr.port);
      });
    });
  });
}

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

const MAX_DIAGNOSTIC_BYTES = 16 * 1024;

function createBoundedDiagnosticBuffer(maxBytes = MAX_DIAGNOSTIC_BYTES): {
  append(chunk: Buffer | string): void;
  read(): string;
} {
  let buf = Buffer.alloc(0);
  return {
    append(chunk) {
      const incoming = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      if (incoming.length === 0) return;
      const merged = Buffer.concat([buf, incoming]);
      buf = merged.length > maxBytes ? merged.subarray(merged.length - maxBytes) : merged;
    },
    read() {
      return buf.toString("utf8").trim();
    },
  };
}

function attachDiagnosticDrain(
  proc: ChildProcess,
  diag: { append(chunk: Buffer | string): void },
): void {
  proc.stdout?.on("data", (chunk: Buffer | string) => {
    diag.append(chunk);
  });
  proc.stderr?.on("data", (chunk: Buffer | string) => {
    diag.append(chunk);
  });
}

function formatDiagnosticSuffix(getDiagnostic?: () => string): string {
  const detail = getDiagnostic?.().trim() ?? "";
  return detail ? `\nsshd output:\n${detail}` : "";
}

function assertProcStillRunning(
  proc: { exitCode: number | null; signalCode: NodeJS.Signals | null } | undefined,
  getDiagnostic?: () => string,
): void {
  if (!proc) return;
  if (proc.exitCode === null && proc.signalCode === null) return;
  const status =
    proc.signalCode !== null ? `signal ${proc.signalCode}` : `exit code ${String(proc.exitCode)}`;
  throw new Error(
    `Ephemeral sshd exited early with ${status}${formatDiagnosticSuffix(getDiagnostic)}`,
  );
}

export function waitForTcpReady(
  host: string,
  port: number,
  timeoutMs: number,
  options?: {
    proc?: { exitCode: number | null; signalCode: NodeJS.Signals | null };
    getDiagnostic?: () => string;
  },
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  const tryConnect = (): Promise<boolean> =>
    new Promise((resolve) => {
      const sock = new Socket();
      const done = (ok: boolean) => {
        sock.destroy();
        resolve(ok);
      };
      sock.setTimeout(500);
      sock.once("connect", () => done(true));
      sock.once("timeout", () => done(false));
      sock.once("error", () => done(false));
      sock.connect(port, host);
    });

  return (async () => {
    while (Date.now() < deadline) {
      assertProcStillRunning(options?.proc, options?.getDiagnostic);
      if (await tryConnect()) return;
      assertProcStillRunning(options?.proc, options?.getDiagnostic);
      await sleepMs(100);
    }
    throw new Error(
      `Timed out waiting for ephemeral sshd on ${host}:${String(port)}${formatDiagnosticSuffix(options?.getDiagnostic)}`,
    );
  })();
}

function generateEd25519Key(sshKeygenPath: string, keyPath: string): void {
  const res = spawnSync(sshKeygenPath, ["-t", "ed25519", "-N", "", "-f", keyPath], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    shell: false,
  });
  if (res.error) throw res.error;
  if (res.status !== 0) {
    throw new Error(`ssh-keygen failed (${String(res.status)}): ${res.stderr.trim()}`);
  }
}

async function runFullLinuxChecks(
  probe: LinuxFuseProbeSummary,
): Promise<Array<{ name: string; ok: boolean; detail: string }>> {
  const checks: Array<{ name: string; ok: boolean; detail: string }> = [];
  const tempRoot = await mkdtemp(path.join(os.tmpdir(), "rtmux-ci-sshd-"));
  const sshDir = path.join(tempRoot, "ssh");
  const localDir = path.join(tempRoot, "ws-local");
  const pushDir = path.join(localDir, "migrate-push");
  const hostKeyPath = path.join(sshDir, "host_ed25519");
  const clientKeyPath = path.join(sshDir, "client_ed25519");
  const authorizedKeysPath = path.join(sshDir, "authorized_keys");
  const pidFilePath = path.join(sshDir, "sshd.pid");
  const sshdConfigPath = path.join(sshDir, "sshd_config");
  const mountPath = path.join(tempRoot, "mnt-parent");
  const repoName = "ci-repo";
  let sshdProc: ChildProcess | null = null;
  let runtime: SshVirtualHostRuntime | null = null;

  try {
    await mkdir(sshDir, { recursive: true, mode: 0o700 });
    await mkdir(pushDir, { recursive: true });
    await mkdir(mountPath, { recursive: true, mode: 0o700 });
    await writeFile(path.join(localDir, "hello.txt"), "local-hello\n", "utf8");
    await writeFile(path.join(localDir, "secret.key"), "top-secret-material\n", "utf8");
    await writeFile(path.join(pushDir, "item.txt"), "push-payload\n", "utf8");

    generateEd25519Key(probe.sshKeygenPath!, hostKeyPath);
    generateEd25519Key(probe.sshKeygenPath!, clientKeyPath);
    const clientPub = await readFile(`${clientKeyPath}.pub`, "utf8");
    await writeFile(authorizedKeysPath, `${clientPub.trim()}\n`, { encoding: "utf8", mode: 0o600 });
    await chmod(hostKeyPath, 0o600);
    await chmod(clientKeyPath, 0o600);

    const port = await reserveLoopbackPort();
    const sshdConfig = buildEphemeralSshdConfig({
      port,
      hostKeyPath,
      authorizedKeysPath,
      pidFilePath,
    });
    if (!validateSshdConfigTemplate(sshdConfig)) {
      throw new Error("Generated sshd_config failed validation");
    }
    await writeFile(sshdConfigPath, sshdConfig, { encoding: "utf8", mode: 0o600 });

    const sshdDiag = createBoundedDiagnosticBuffer();
    sshdProc = spawn(probe.sshdPath!, ["-D", "-e", "-f", sshdConfigPath], {
      stdio: ["ignore", "pipe", "pipe"],
      shell: false,
    });
    attachDiagnosticDrain(sshdProc, sshdDiag);
    await waitForTcpReady("127.0.0.1", port, 8_000, {
      proc: sshdProc,
      getDiagnostic: () => sshdDiag.read(),
    });

    const username = os.userInfo().username;
    const targetStr = `${username}@127.0.0.1:${String(port)}`;
    const privateKey = await readFile(clientKeyPath);
    runtime = new SshVirtualHostRuntime({
      hostId: "ci-linux-fuse",
      target: { target: targetStr },
      privateKey,
      localBinaryPath: probe.rtmuxdPath,
      onVerifyHostKey: () => true,
    });
    await runtime.connect();

    const started = await runtime.startFuseWorkspace({
      mountPath,
      repoName,
      parentMode: "virtual_parent",
      denyErrno: "eacces",
      heartbeatSecs: 30,
      vfsOptions: {
        mode: "virtual_parent",
        localRepoRoot: localDir,
        repoName,
        syncPolicy: {
          localPrivate: ["secret.key"],
          serverOnly: ["migrate-pull/"],
        },
      },
    });
    if (!started.mounted) {
      throw new Error(`FUSE workspace failed to mount: ${started.detail ?? "unknown"}`);
    }

    const remoteRepo = `${mountPath}/${repoName}`;
    const readRes = await runtime.execSshCommand(
      `cat ${shellQuotePath(`${remoteRepo}/hello.txt`)}`,
    );
    checks.push({
      name: "fuse_read_through",
      ok: readRes.exitCode === 0 && readRes.stdout === "local-hello\n",
      detail: `exit=${String(readRes.exitCode)}`,
    });

    const writeRes = await runtime.execSshCommand(
      `printf '%s\\n' 'from-remote' > ${shellQuotePath(`${remoteRepo}/remote.txt`)}`,
    );
    const landed = await readFile(path.join(localDir, "remote.txt"), "utf8").catch(() => "");
    checks.push({
      name: "fuse_write_through",
      ok: writeRes.exitCode === 0 && landed === "from-remote\n",
      detail: `exit=${String(writeRes.exitCode)}`,
    });

    const hideRes = await runtime.execSshCommand(
      `cat ${shellQuotePath(`${remoteRepo}/secret.key`)}`,
    );
    checks.push({
      name: "fuse_hide_enoent",
      ok: hideRes.exitCode !== 0 && !hideRes.stdout.includes("top-secret-material"),
      detail: `exit=${String(hideRes.exitCode)}`,
    });

    const pushMig = await runtime.executeDirectoryMigration({
      relPath: "migrate-push",
      direction: "LocalBaseToRemoteOverlay",
      localBaseRoot: localDir,
      keepSourceSnapshot: true,
    });
    checks.push({
      name: "migration_local_to_remote",
      ok: pushMig.status === "completed",
      detail: pushMig.error ?? pushMig.status,
    });

    await runtime.execSshCommand(
      `mkdir -p ${shellQuotePath(`${remoteRepo}/migrate-pull`)} && printf '%s\\n' 'pull-payload' > ${shellQuotePath(`${remoteRepo}/migrate-pull/pulled.txt`)}`,
    );
    const pullMig = await runtime.executeDirectoryMigration({
      relPath: "migrate-pull",
      direction: "RemoteOverlayToLocalBase",
      localBaseRoot: localDir,
    });
    const pulledText = await readFile(
      path.join(localDir, "migrate-pull", "pulled.txt"),
      "utf8",
    ).catch(() => "");
    checks.push({
      name: "migration_remote_to_local",
      ok: pullMig.status === "completed" && pulledText === "pull-payload\n",
      detail: pullMig.error ?? pullMig.status,
    });

    const homeScan = await runtime.execSshCommand(
      'find "$HOME/.cache/rtmux" -maxdepth 3 2>/dev/null || true',
    );
    checks.push({
      name: "remote_home_zero_brand",
      ok: !FORBIDDEN_BRAND_RE.test(homeScan.stdout),
      detail: `exit=${String(homeScan.exitCode)}`,
    });

    runtime.stopFuseWorkspace();
    await runtime.close();
    runtime = null;

    const dualReport = await runDualSessionFuseIntrusionProbe({
      target: targetStr,
      keyPath: clientKeyPath,
      localBinaryPath: probe.rtmuxdPath,
      passwordAppendOtp: false,
      tofu: true,
      useAgent: false,
      json: true,
      keepMount: false,
    });
    checks.push({
      name: "dual_session_5_vector_eacces",
      ok: dualReport.ok,
      detail: `${String(dualReport.checks.filter((c) => c.ok).length)}/${String(dualReport.checks.length)} passed`,
    });
  } finally {
    if (runtime) {
      runtime.stopFuseWorkspace();
      await runtime.close().catch(() => {});
    }
    if (sshdProc && sshdProc.exitCode === null) {
      sshdProc.kill("SIGTERM");
      await sleepMs(150);
      if (sshdProc.exitCode === null) {
        sshdProc.kill("SIGKILL");
      }
    }
    await rm(tempRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
  return checks;
}

export async function runCiLinuxSshdFuseE2e(args: CiLinuxFuseArgs): Promise<CiLinuxFuseRunResult> {
  const sampleConfig = buildEphemeralSshdConfig({
    port: 22222,
    hostKeyPath: "/tmp/ci-sshd/host_ed25519",
    authorizedKeysPath: "/tmp/ci-sshd/authorized_keys",
    pidFilePath: "/tmp/ci-sshd/sshd.pid",
  });
  const sshdConfigValid = validateSshdConfigTemplate(sampleConfig);
  const probe = await probeLinuxFuseEnvironment(args.localBinPath);

  if (!sshdConfigValid) {
    throw new Error("Ephemeral sshd_config template validation failed");
  }
  if (!probe.rtmuxdElf64Valid) {
    throw new Error(`Invalid or missing Linux ELF64 rtmuxd binary: ${probe.rtmuxdPath}`);
  }
  if (args.dryCheck) {
    return {
      ok: true,
      mode: "dry-check",
      sshdConfigValid,
      probe,
    };
  }
  if (!probe.ready) {
    const reason = `Linux FUSE E2E prerequisites unavailable: ${probe.missing.join(", ")}`;
    if (args.requireFuse) {
      throw new Error(reason);
    }
    return {
      ok: true,
      mode: "skipped",
      sshdConfigValid,
      probe,
      reason,
    };
  }

  const checks = await runFullLinuxChecks(probe);
  return {
    ok: checks.every((check) => check.ok),
    mode: "full",
    sshdConfigValid,
    probe,
    checks,
  };
}

async function main(): Promise<void> {
  const args = parseCiLinuxFuseArgs(process.argv.slice(2));
  const result = await runCiLinuxSshdFuseE2e(args);
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  if (!result.ok) {
    process.exitCode = 1;
  }
}

const isMain =
  (import.meta as ImportMeta & { main?: boolean }).main === true ||
  (typeof process.argv[1] === "string" &&
    path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url)));

if (isMain) {
  await main();
}
