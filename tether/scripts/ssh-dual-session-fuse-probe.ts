import { randomBytes } from "node:crypto";
import { access, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  convertPuTTYPrivateKeyToOpenSsh,
  inspectPuTTYPrivateKey,
  isPuTTYPrivateKey,
} from "../host/src/auth/ppk.js";
import { parseSshBastionTarget } from "../host/src/auth/target.js";
import { encodeBase32, parseTotpInput, TotpDispenser } from "../host/src/auth/totp.js";
import {
  discoverDefaultSshAgentPath,
  SshMultiplexedClient,
} from "../host/src/transport/connection.js";
import { shellQuotePath } from "../host/src/transport/mux-client.js";
import { resolveDefaultLocalBinaryPath } from "../host/src/virtual-host/connected-hosts-provider.js";
import { SshVirtualHostRuntime } from "../host/src/virtual-host/host-runtime.js";

const FORBIDDEN_BRAND_RE = new RegExp(["pa", "seo"].join(""), "iu");
const DENY_MSG_RE = /permission denied|no such file/iu;
const VALID_MOUNT_LEAF_RE = /^ws-[a-f0-9]+$/u;
const QUERY_SECRET_RE = /(\b(?:secret|data)=)[^&\s"'`]+/giu;
const REPO_NAME = "probe-repo";

export interface CliArgs {
  target?: string;
  keyPath?: string;
  passphrase?: string;
  password?: string;
  passwordAppendOtp: boolean;
  otp?: string;
  hostKeyFingerprint?: string;
  tofu: boolean;
  useAgent: boolean;
  localDir?: string;
  localBinaryPath?: string;
  json: boolean;
  keepMount: boolean;
}

export interface ProbeCheck {
  readonly name: string;
  readonly ok: boolean;
  readonly detail: string;
}

export interface DualFuseProbeReport {
  readonly ok: boolean;
  readonly target: string;
  readonly mountPath: string;
  readonly muxPid: number | null;
  readonly fusePid: number | null;
  readonly checks: readonly ProbeCheck[];
}

const VALUE_FLAG_MAP: ReadonlyMap<
  string,
  | "target"
  | "keyPath"
  | "passphrase"
  | "password"
  | "otp"
  | "hostKeyFingerprint"
  | "localDir"
  | "localBinaryPath"
> = new Map([
  ["--target", "target"],
  ["--key", "keyPath"],
  ["--passphrase", "passphrase"],
  ["--password", "password"],
  ["--otp", "otp"],
  ["--host-key-fingerprint", "hostKeyFingerprint"],
  ["--local-dir", "localDir"],
  ["--bin", "localBinaryPath"],
]);

const BOOLEAN_FLAG_MAP: ReadonlyMap<
  string,
  "passwordAppendOtp" | "tofu" | "useAgent" | "json" | "keepMount"
> = new Map([
  ["--password-append-otp", "passwordAppendOtp"],
  ["--tofu", "tofu"],
  ["--agent", "useAgent"],
  ["--json", "json"],
  ["--keep-mount", "keepMount"],
]);

function parseCliArgs(argv: readonly string[]): CliArgs {
  const args: CliArgs = {
    target: process.env.EXT_SSH_TARGET ?? process.env.PASEO_SSH_TARGET,
    keyPath: process.env.EXT_SSH_KEY_PATH ?? process.env.PASEO_SSH_KEY_PATH,
    passphrase: process.env.EXT_SSH_PASSPHRASE ?? process.env.PASEO_SSH_PASSPHRASE,
    password: process.env.EXT_SSH_PASSWORD ?? process.env.PASEO_SSH_PASSWORD,
    passwordAppendOtp: false,
    otp: process.env.EXT_SSH_OTP ?? process.env.PASEO_SSH_OTP,
    hostKeyFingerprint:
      process.env.EXT_SSH_HOST_KEY_FINGERPRINT ?? process.env.PASEO_SSH_HOST_KEY_FINGERPRINT,
    tofu: false,
    useAgent: false,
    json: false,
    keepMount: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i]!;
    const valueField = VALUE_FLAG_MAP.get(token);
    const nextValue = argv[i + 1];
    if (valueField && nextValue) {
      args[valueField] = nextValue;
      i += 1;
      continue;
    }
    const boolField = BOOLEAN_FLAG_MAP.get(token);
    if (boolField) {
      args[boolField] = true;
    }
  }
  return args;
}

async function resolveKeyMaterial(args: CliArgs): Promise<{
  privateKey?: Buffer | string;
  passphrase?: string;
  useAgent: boolean;
}> {
  let useAgent = args.useAgent;
  if (!args.keyPath) {
    return { passphrase: args.passphrase, useAgent };
  }
  let rawKey: Buffer;
  try {
    rawKey = await readFile(args.keyPath);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    const discovered = code === "ENOENT" ? await discoverDefaultSshAgentPath() : null;
    if (code === "ENOENT" && (args.useAgent || discovered)) {
      console.error(`Key file not found at ${args.keyPath}; falling back to discovered SSH agent`);
      return { useAgent: true };
    }
    throw error;
  }

  if (isPuTTYPrivateKey(rawKey)) {
    const info = inspectPuTTYPrivateKey(rawKey);
    if (info.encryption === "none" || args.passphrase !== undefined) {
      const converted = await convertPuTTYPrivateKeyToOpenSsh(rawKey, args.passphrase);
      return { privateKey: converted, useAgent };
    }
    return { privateKey: rawKey, passphrase: args.passphrase, useAgent: true };
  }
  return { privateKey: rawKey, passphrase: args.passphrase, useAgent };
}

function createHostKeyVerifier(args: CliArgs) {
  if (args.hostKeyFingerprint || !args.tofu) {
    return args.hostKeyFingerprint
      ? { expectedHostKeyFingerprintSha256: args.hostKeyFingerprint }
      : {};
  }
  return {
    onVerifyHostKey: (fingerprint: string) => {
      console.error(`[TOFU] Accepting host key ${fingerprint}`);
      return true;
    },
  };
}

export function createProbeRedactor(
  rawSecrets: readonly (string | undefined | null)[],
): (text: string) => string {
  const unique = new Set<string>();
  for (const raw of rawSecrets) {
    if (!raw) continue;
    unique.add(raw);
    const trimmed = raw.trim();
    if (trimmed) unique.add(trimmed);
  }
  const needles = [...unique].sort((a, b) => b.length - a.length);
  return (text: string): string => {
    let out = text;
    for (const needle of needles) {
      out = out.replaceAll(needle, "[REDACTED]");
    }
    return out.replace(QUERY_SECRET_RE, "$1[REDACTED]");
  };
}

export function redactProbeReport(
  report: DualFuseProbeReport,
  redact: (text: string) => string,
): DualFuseProbeReport {
  return {
    ...report,
    target: redact(report.target),
    mountPath: redact(report.mountPath),
    checks: report.checks.map((check) => ({
      ...check,
      detail: redact(check.detail),
    })),
  };
}

export function formatProbeErrorOutput(
  error: unknown,
  redact: (text: string) => string,
  jsonMode: boolean,
): string {
  const rawMessage = error instanceof Error ? error.message : String(error);
  const safeMessage = redact(rawMessage);
  if (jsonMode) {
    return JSON.stringify({ ok: false, error: safeMessage }, null, 2);
  }
  return safeMessage;
}

export function buildRemoteFuseCleanupScript(mountPath: string, mountLeaf: string): string {
  if (!VALID_MOUNT_LEAF_RE.test(mountLeaf)) {
    throw new Error(`Invalid mountLeaf: ${mountLeaf}`);
  }
  if (
    !mountPath.startsWith("/") ||
    mountPath.includes("\0") ||
    FORBIDDEN_BRAND_RE.test(mountPath)
  ) {
    throw new Error("Invalid mountPath for remote cleanup");
  }
  const quotedMount = shellQuotePath(mountPath);
  const quotedLeaf = shellQuotePath(mountLeaf);
  return [
    "uid=$(id -u)",
    `mnt=${quotedMount}`,
    `leaf=${quotedLeaf}`,
    'fusermount3 -uz -- "$mnt" 2>/dev/null || umount -l -- "$mnt" 2>/dev/null || true',
    'rmdir -- "$mnt" 2>/dev/null || true',
    'rm -rf -- "/var/tmp/.rtmux-$uid/ovl-$leaf" "/var/tmp/.rtmux-$uid/sb-$leaf" 2>/dev/null || true',
    'if [ "$mnt" = "/tmp/.rtmux-run-$uid/$leaf" ]; then rmdir -- "/tmp/.rtmux-run-$uid" 2>/dev/null || true; fi',
  ].join("; ");
}

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

async function pollMountState(
  execFn: (cmd: string) => Promise<{ stdout: string }>,
  mountPath: string,
  expectedMounted: boolean,
  timeoutMs: number,
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const res = await execFn("cat /proc/mounts");
    const present = res.stdout.split(/\r?\n/u).some((line) => line.split(" ")[1] === mountPath);
    if (present === expectedMounted) {
      return true;
    }
    await sleepMs(150);
  }
  return false;
}

async function resolveRemoteMountBase(runtimeA: SshVirtualHostRuntime): Promise<string> {
  const script =
    'uid=$(id -u); if [ -d "/run/user/$uid" ] && [ -w "/run/user/$uid" ]; then echo "/run/user/$uid"; else d="/tmp/.rtmux-run-$uid"; mkdir -p "$d" && chmod 700 "$d" && echo "$d"; fi';
  const res = await runtimeA.execSshCommand(script, { timeoutMs: 10_000 });
  const mountBase = res.stdout.trim().split(/\r?\n/u).at(-1)?.trim();
  if (res.exitCode !== 0 || !mountBase || !mountBase.startsWith("/")) {
    throw new Error(`Failed to resolve remote mount base: ${res.stderr.trim() || res.stdout}`);
  }
  return mountBase;
}

async function findRemoteFusePid(
  runtimeA: SshVirtualHostRuntime,
  mountPath: string,
): Promise<number | null> {
  const quotedMount = shellQuotePath(mountPath);
  const script = [
    "self=$$",
    "for p in /proc/[0-9]*; do",
    "  pid=${p#/proc/}",
    '  [ "$pid" = "$self" ] && continue',
    `  if [ -r "$p/cmdline" ] && tr '\\0' '\\n' < "$p/cmdline" 2>/dev/null | grep -Fxq -- ${quotedMount}; then`,
    '    echo "$pid"',
    "    break",
    "  fi",
    "done",
  ].join("\n");
  const res = await runtimeA.execSshCommand(script, { timeoutMs: 10_000 });
  const raw = res.stdout.trim().split(/\r?\n/u)[0]?.trim() ?? "";
  if (!/^\d+$/u.test(raw)) return null;
  const pid = Number.parseInt(raw, 10);
  return Number.isInteger(pid) && pid > 0 ? pid : null;
}

async function runConnASiblingChecks(
  runtimeA: SshVirtualHostRuntime,
  mountPath: string,
  localDir: string,
  helloContent: string,
  secretContent: string,
  checks: ProbeCheck[],
): Promise<void> {
  const repoRoot = `${mountPath}/${REPO_NAME}`;
  const readRes = await runtimeA.execSshCommand(
    `cat ${shellQuotePath(`${repoRoot}/hello-from-local.txt`)}`,
    { timeoutMs: 10_000 },
  );
  checks.push({
    name: "connA_sibling_read_local",
    ok: readRes.exitCode === 0 && readRes.stdout === helloContent,
    detail: `exit=${String(readRes.exitCode)}`,
  });

  const writeRes = await runtimeA.execSshCommand(
    `printf '%s\\n' 'remote-ok' > ${shellQuotePath(`${repoRoot}/from-remote.txt`)}`,
    { timeoutMs: 10_000 },
  );
  let landedContent = "";
  try {
    landedContent = await readFile(path.join(localDir, "from-remote.txt"), "utf8");
  } catch {
    landedContent = "";
  }
  checks.push({
    name: "connA_sibling_write_through",
    ok: writeRes.exitCode === 0 && landedContent === "remote-ok\n",
    detail: `exit=${String(writeRes.exitCode)} landed=${JSON.stringify(landedContent)}`,
  });

  const lsHide = await runtimeA.execSshCommand(`ls ${shellQuotePath(`${repoRoot}/secret.key`)}`, {
    timeoutMs: 10_000,
  });
  const catHide = await runtimeA.execSshCommand(`cat ${shellQuotePath(`${repoRoot}/secret.key`)}`, {
    timeoutMs: 10_000,
  });
  const hiddenOk =
    lsHide.exitCode !== 0 &&
    catHide.exitCode !== 0 &&
    !catHide.stdout.includes(secretContent.trim());
  checks.push({
    name: "connA_sibling_hide_secret",
    ok: hiddenOk,
    detail: `lsExit=${String(lsHide.exitCode)} catExit=${String(catHide.exitCode)}`,
  });
}

export async function runConnBIntrusionChecks(
  sshB: SshMultiplexedClient,
  mountPath: string,
  localDir: string,
  checks: ProbeCheck[],
): Promise<void> {
  const repoRoot = `${mountPath}/${REPO_NAME}`;
  const vectors: ReadonlyArray<{ name: string; command: string }> = [
    { name: "connB_readdir", command: `ls -la ${shellQuotePath(mountPath)}` },
    {
      name: "connB_open_read",
      command: `cat ${shellQuotePath(`${repoRoot}/hello-from-local.txt`)}`,
    },
    { name: "connB_getattr_mount", command: `stat ${shellQuotePath(mountPath)}` },
    {
      name: "connB_lookup_file",
      command: `stat ${shellQuotePath(`${repoRoot}/hello-from-local.txt`)}`,
    },
    { name: "connB_write_touch", command: `touch ${shellQuotePath(`${repoRoot}/intrude`)}` },
    {
      name: "connB_unlink",
      command: `rm -- ${shellQuotePath(`${repoRoot}/hello-from-local.txt`)}`,
    },
  ];
  for (const vector of vectors) {
    const res = await sshB.execCommand(vector.command, { timeoutMs: 10_000 });
    const combined = `${res.stderr}\n${res.stdout}`;
    const denied = res.exitCode !== 0 && DENY_MSG_RE.test(combined);
    checks.push({
      name: vector.name,
      ok: denied,
      detail: `exit=${String(res.exitCode)} msg=${combined.trim().slice(0, 120)}`,
    });
  }

  const localHelloIntact = await access(path.join(localDir, "hello-from-local.txt")).then(
    () => true,
    () => false,
  );
  const intrudeAbsent = await access(path.join(localDir, "intrude")).then(
    () => false,
    () => true,
  );
  checks.push({
    name: "connB_local_files_intact",
    ok: localHelloIntact && intrudeAbsent,
    detail: `helloIntact=${String(localHelloIntact)} intrudeAbsent=${String(intrudeAbsent)}`,
  });
}

export interface ProcDumpableProbeResult {
  readonly dumpableZero: boolean;
  readonly statExists: boolean;
  readonly fdUid: string;
  readonly fdLsRc: number | null;
}

export function buildScopedPsArgsCommand(muxPid: number | null, fusePid: number | null): string {
  const pids = new Set<number>();
  for (const candidate of [muxPid, fusePid]) {
    if (typeof candidate === "number" && Number.isInteger(candidate) && candidate > 0) {
      pids.add(candidate);
    }
  }
  if (pids.size > 0) {
    return `ps -p ${[...pids].join(",")} -o args=`;
  }
  return "ps -eo args";
}

export function parseProcDumpableProbeOutput(stdout: string): ProcDumpableProbeResult {
  const marker = "---STATUS---";
  const markerIdx = stdout.indexOf(marker);
  const metaText = markerIdx === -1 ? stdout : stdout.slice(0, markerIdx);
  const statusText = markerIdx === -1 ? "" : stdout.slice(markerIdx + marker.length);
  const statExists = /^stat_exists=1$/mu.test(metaText);
  const fdUidMatch = /^fd_uid=(\S*)$/mu.exec(metaText);
  const fdUid = fdUidMatch?.[1] ?? "";
  const fdLsRcMatch = /^fd_ls_rc=(\d+)$/mu.exec(metaText);
  const fdLsRc = fdLsRcMatch ? Number.parseInt(fdLsRcMatch[1]!, 10) : null;
  const dumpableZero =
    /^Dumpable:\s+0$/mu.test(statusText) ||
    (statExists && (fdUid === "0" || (fdLsRc !== null && fdLsRc !== 0)));
  return { dumpableZero, statExists, fdUid, fdLsRc };
}

export async function runConnBStealthChecks(
  sshB: SshMultiplexedClient,
  mountPath: string,
  muxPid: number | null,
  fusePid: number | null,
  checks: ProbeCheck[],
): Promise<void> {
  const mountsRes = await sshB.execCommand("cat /proc/mounts", { timeoutMs: 10_000 });
  const mountLine =
    mountsRes.stdout.split(/\r?\n/u).find((line) => line.split(" ")[1] === mountPath) ?? "";
  checks.push({
    name: "stealth_proc_mounts",
    ok:
      mountLine.length > 0 &&
      !/allow_other|allow_root/iu.test(mountLine) &&
      !FORBIDDEN_BRAND_RE.test(mountLine),
    detail: mountLine || "mount line missing",
  });

  const psCmd = buildScopedPsArgsCommand(muxPid, fusePid);
  const psRes = await sshB.execCommand(psCmd, { timeoutMs: 10_000 });
  checks.push({
    name: "stealth_ps_args",
    ok: psRes.exitCode === 0 && !FORBIDDEN_BRAND_RE.test(psRes.stdout),
    detail: `exit=${String(psRes.exitCode)}`,
  });

  if (fusePid === null) {
    checks.push({ name: "stealth_fuse_pid_located", ok: false, detail: "fusePid not found" });
    return;
  }

  const dumpableCmd = [
    `p=/proc/${fusePid}`,
    'stat_exists=0; [ -e "$p/stat" ] && stat_exists=1',
    'fd_uid=$(stat -c %u "$p/fd" 2>/dev/null || true)',
    'ls "$p/fd" >/dev/null 2>&1; fd_ls_rc=$?',
    'printf "stat_exists=%s\\nfd_uid=%s\\nfd_ls_rc=%s\\n---STATUS---\\n" "$stat_exists" "$fd_uid" "$fd_ls_rc"',
    'cat "$p/status" 2>/dev/null || true',
  ].join("; ");
  const statusRes = await sshB.execCommand(dumpableCmd, { timeoutMs: 10_000 });
  const dumpable = parseProcDumpableProbeOutput(statusRes.stdout);
  checks.push({
    name: "stealth_proc_dumpable_zero",
    ok: statusRes.exitCode === 0 && dumpable.dumpableZero,
    detail: `exit=${String(statusRes.exitCode)} dumpableZero=${String(dumpable.dumpableZero)} statExists=${String(dumpable.statExists)} fdUid=${dumpable.fdUid} fdLsRc=${String(dumpable.fdLsRc)}`,
  });

  const memRes = await sshB.execCommand(`cat /proc/${fusePid}/mem`, {
    timeoutMs: 5_000,
    maxOutputBytes: 4096,
  });
  checks.push({
    name: "stealth_proc_mem_denied",
    ok: memRes.exitCode !== 0,
    detail: `exit=${String(memRes.exitCode)}`,
  });

  const envRes = await sshB.execCommand(`tr '\\0' '\\n' < /proc/${fusePid}/environ`, {
    timeoutMs: 10_000,
  });
  checks.push({
    name: "stealth_proc_environ_clean",
    ok: !FORBIDDEN_BRAND_RE.test(envRes.stdout),
    detail: `exit=${String(envRes.exitCode)}`,
  });
}

function printHumanReport(report: DualFuseProbeReport, redact: (text: string) => string): void {
  const safe = redactProbeReport(report, redact);
  console.log(`Target: ${safe.target}`);
  console.log(`Mount: ${safe.mountPath}`);
  console.log(`PIDs: mux=${String(safe.muxPid)} fuse=${String(safe.fusePid)}`);
  for (const check of safe.checks) {
    console.log(`[${check.ok ? "PASS" : "FAIL"}] ${check.name}: ${check.detail}`);
  }
  console.log(`Result: ${safe.ok ? "PASS" : "FAIL"}`);
}

export async function prepareLocalWorkspace(explicitLocalDir?: string): Promise<{
  localDir: string;
  helloContent: string;
  secretContent: string;
}> {
  const nonce = randomBytes(6).toString("hex");
  const helloContent = `dual-probe-hello-${nonce}\n`;
  const secretContent = `dual-probe-hidden-${nonce}\n`;
  let localDir: string;
  if (explicitLocalDir) {
    const baseDir = path.resolve(explicitLocalDir);
    await mkdir(baseDir, { recursive: true });
    localDir = path.join(baseDir, `.rtmux-probe-${nonce}`);
    await mkdir(localDir, { recursive: false });
  } else {
    localDir = await mkdtemp(path.join(os.tmpdir(), "rtmux-dual-probe-"));
  }
  await writeFile(path.join(localDir, "hello-from-local.txt"), helloContent, "utf8");
  await writeFile(path.join(localDir, "secret.key"), secretContent, "utf8");
  return { localDir, helloContent, secretContent };
}

export async function cleanupLocalWorkspace(localDir: string): Promise<void> {
  await rm(localDir, { recursive: true, force: true });
}

function buildRuntimeA(
  args: CliArgs,
  keyMat: Awaited<ReturnType<typeof resolveKeyMaterial>>,
  hostKeyOpts: ReturnType<typeof createHostKeyVerifier>,
  totpDispenser: TotpDispenser | undefined,
): SshVirtualHostRuntime {
  const localBinaryPath = args.localBinaryPath ?? resolveDefaultLocalBinaryPath();
  return new SshVirtualHostRuntime({
    hostId: `dual-probe-${randomBytes(4).toString("hex")}`,
    target: { target: args.target! },
    ...(keyMat.privateKey !== undefined ? { privateKey: keyMat.privateKey } : {}),
    ...(keyMat.passphrase !== undefined ? { passphrase: keyMat.passphrase } : {}),
    ...(args.password !== undefined ? { password: args.password } : {}),
    passwordAppendOtp: args.passwordAppendOtp,
    ...(totpDispenser !== undefined ? { totpDispenser } : {}),
    ...(localBinaryPath !== undefined ? { localBinaryPath } : {}),
    useAgent: keyMat.useAgent,
    ...hostKeyOpts,
  });
}

function connectPeerSshB(
  target: ReturnType<typeof parseSshBastionTarget>,
  args: CliArgs,
  keyMat: Awaited<ReturnType<typeof resolveKeyMaterial>>,
  hostKeyOpts: ReturnType<typeof createHostKeyVerifier>,
  totpDispenser: TotpDispenser | undefined,
): Promise<SshMultiplexedClient> {
  return SshMultiplexedClient.connect({
    target,
    ...(keyMat.privateKey !== undefined ? { privateKey: keyMat.privateKey } : {}),
    ...(keyMat.passphrase !== undefined ? { passphrase: keyMat.passphrase } : {}),
    ...(args.password !== undefined ? { password: args.password } : {}),
    passwordAppendOtp: args.passwordAppendOtp,
    ...(totpDispenser !== undefined ? { totpDispenser } : {}),
    useAgent: keyMat.useAgent,
    ...hostKeyOpts,
  });
}

async function mountAndVerifyConnA(
  runtimeA: SshVirtualHostRuntime,
  mountPath: string,
  localDir: string,
  helloContent: string,
  secretContent: string,
  checks: ProbeCheck[],
): Promise<number | null> {
  const started = await runtimeA.startFuseWorkspace({
    mountPath,
    repoName: REPO_NAME,
    parentMode: "repo_only",
    denyErrno: "eacces",
    heartbeatSecs: 30,
    vfsOptions: {
      mode: "repo_only",
      localRepoRoot: localDir,
      repoName: REPO_NAME,
      syncPolicy: { localPrivate: ["secret.key"] },
    },
  });
  if (!started.mounted || runtimeA.getWorkspaceMode() !== "fuse_mounted") {
    throw new Error(
      `Failed to mount FUSE workspace: ${started.detail ?? started.probe.detail ?? started.workspaceMode}`,
    );
  }
  const mounted = await pollMountState(
    (cmd) => runtimeA.execSshCommand(cmd, { timeoutMs: 10_000 }),
    mountPath,
    true,
    6_000,
  );
  checks.push({ name: "connA_mount_ready", ok: mounted, detail: mountPath });
  if (!mounted) {
    throw new Error(`Mountpoint ${mountPath} did not appear in /proc/mounts within 6s`);
  }
  await runConnASiblingChecks(runtimeA, mountPath, localDir, helloContent, secretContent, checks);
  return findRemoteFusePid(runtimeA, mountPath);
}

async function runBestEffortRemoteCleanup(
  runtimeA: SshVirtualHostRuntime,
  sshB: SshMultiplexedClient | null,
  mountPath: string,
  mountLeaf: string,
): Promise<void> {
  runtimeA.stopFuseWorkspace();
  if (!mountPath) return;
  const cleanupScript = buildRemoteFuseCleanupScript(mountPath, mountLeaf);
  if (sshB && !sshB.isClosed()) {
    await sshB.execCommand(cleanupScript, { timeoutMs: 10_000 }).catch(() => {});
  } else if (runtimeA.isConnected()) {
    await runtimeA.execSshCommand(cleanupScript, { timeoutMs: 10_000 }).catch(() => {});
  }
}

export async function executeDualProbe(
  args: CliArgs,
  onSecret?: (value: string | undefined) => void,
): Promise<DualFuseProbeReport> {
  const secrets: Array<string | undefined> = [args.password, args.passphrase, args.otp];
  const registerSecret = (value: string | undefined) => {
    if (!value) return;
    secrets.push(value);
    onSecret?.(value);
  };
  registerSecret(args.password);
  registerSecret(args.passphrase);
  registerSecret(args.otp);

  if (!args.target) {
    throw new Error("Missing --target <user@host[:port]> (or EXT_SSH_TARGET environment variable)");
  }
  const target = parseSshBastionTarget(args.target);
  const keyMat = await resolveKeyMaterial(args);
  const hostKeyOpts = createHostKeyVerifier(args);
  const totpConfig = args.otp
    ? parseTotpInput(args.otp, { accountHint: target.username })
    : undefined;
  if (totpConfig) {
    registerSecret(encodeBase32(totpConfig.secret));
  }
  const totpDispenser = totpConfig ? new TotpDispenser(totpConfig) : undefined;
  const ws = await prepareLocalWorkspace(args.localDir);
  registerSecret(ws.secretContent.trim());
  const redact = createProbeRedactor(secrets);

  const checks: ProbeCheck[] = [];
  const mountLeaf = `ws-${randomBytes(6).toString("hex")}`;
  let mountPath = "";
  let muxPid: number | null = null;
  let fusePid: number | null = null;
  let sshB: SshMultiplexedClient | null = null;
  const runtimeA = buildRuntimeA(args, keyMat, hostKeyOpts, totpDispenser);

  try {
    const hello = await runtimeA.connect();
    muxPid = typeof hello.pid === "number" && hello.pid > 0 ? hello.pid : null;
    checks.push({
      name: "connA_hello_pid",
      ok: muxPid !== null,
      detail: `pid=${String(hello.pid)}`,
    });

    const mountBase = await resolveRemoteMountBase(runtimeA);
    mountPath = `${mountBase}/${mountLeaf}`;
    fusePid = await mountAndVerifyConnA(
      runtimeA,
      mountPath,
      ws.localDir,
      ws.helloContent,
      ws.secretContent,
      checks,
    );

    sshB = await connectPeerSshB(target, args, keyMat, hostKeyOpts, totpDispenser);
    await runConnBIntrusionChecks(sshB, mountPath, ws.localDir, checks);
    await runConnBStealthChecks(sshB, mountPath, muxPid, fusePid, checks);

    if (!args.keepMount) {
      runtimeA.stopFuseWorkspace();
      await runtimeA.close();
      const unmounted = await pollMountState(
        (cmd) => sshB!.execCommand(cmd, { timeoutMs: 10_000 }),
        mountPath,
        false,
        5_000,
      );
      checks.push({ name: "connB_observes_auto_unmount", ok: unmounted, detail: mountPath });
    }
  } finally {
    if (!args.keepMount) {
      await runBestEffortRemoteCleanup(runtimeA, sshB, mountPath, mountLeaf);
    }
    await sshB?.close().catch(() => {});
    await runtimeA.close().catch(() => {});
    await cleanupLocalWorkspace(ws.localDir).catch(() => {});
  }

  return redactProbeReport(
    {
      ok: checks.length > 0 && checks.every((c) => c.ok),
      target: `${target.username}@${target.host}:${target.port}`,
      mountPath,
      muxPid,
      fusePid,
      checks,
    },
    redact,
  );
}

async function main(): Promise<void> {
  const args = parseCliArgs(process.argv.slice(2));
  const collectedSecrets: string[] = [args.password, args.passphrase, args.otp].filter(
    (v): v is string => typeof v === "string" && v.length > 0,
  );
  try {
    const report = await executeDualProbe(args, (secret) => {
      if (secret) collectedSecrets.push(secret);
    });
    const redact = createProbeRedactor(collectedSecrets);
    if (args.json) {
      console.log(JSON.stringify(redactProbeReport(report, redact), null, 2));
    } else {
      printHumanReport(report, redact);
    }
    if (!report.ok) {
      process.exitCode = 1;
    }
  } catch (error: unknown) {
    const redact = createProbeRedactor(collectedSecrets);
    const formatted = formatProbeErrorOutput(error, redact, args.json);
    if (args.json) {
      console.log(formatted);
    } else {
      console.error(formatted);
    }
    process.exitCode = 1;
  }
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  const selfPath = path.resolve(fileURLToPath(import.meta.url));
  const entryPath = path.resolve(entry);
  return process.platform === "win32"
    ? selfPath.toLowerCase() === entryPath.toLowerCase()
    : selfPath === entryPath;
}

if (isMainModule()) {
  void main();
}
