import { randomBytes } from "node:crypto";
import { SshMultiplexedClient, type SshAuthStep, type SshConnectOptions } from "./connection.js";

export interface SshExecProbeResult {
  readonly allowed: boolean;
  readonly binaryClean: boolean;
  readonly rttMs: { readonly min: number; readonly median: number; readonly max: number } | null;
  readonly error: string | null;
}

export interface SshConcurrencyProbeResult {
  readonly tested: number;
  readonly succeeded: number;
}

export interface SshShellPtyProbeResult {
  readonly allowed: boolean;
  readonly directShell: boolean;
  readonly bannerPreview: string | null;
  readonly error: string | null;
}

export interface SshSftpProbeResult {
  readonly allowed: boolean;
  readonly realpathHome: string | null;
  readonly error: string | null;
}

export interface SshPortForwardProbeResult {
  readonly localToRemote: {
    readonly allowed: boolean;
    readonly detail: string | null;
  };
  readonly remoteToLocal: {
    readonly allowed: boolean;
    readonly boundPort: number | null;
    readonly error: string | null;
  };
}

export interface SshRemoteSystemReport {
  readonly os: string | null;
  readonly arch: string | null;
  readonly kernel: string | null;
  readonly shell: string | null;
  readonly uid: string | null;
  readonly tools: Record<string, string | null>;
  readonly fuse: {
    readonly devFuseCharDevice: boolean;
    readonly devFuseReadWrite: boolean;
    readonly fusermountBinary: string | null;
    readonly tmpfsRunUserWritable: boolean;
    readonly devShmWritable: boolean;
    readonly unshareUserMountNs: boolean;
    readonly yamaPtraceScope: string | null;
  };
}

export interface SshBastionProbeReport {
  readonly target: {
    readonly host: string;
    readonly port: number;
    readonly username: string;
  };
  readonly auth: {
    readonly connectLatencyMs: number;
    readonly hostKeyFingerprintSha256: string | null;
    readonly steps: readonly SshAuthStep[];
  };
  readonly exec: SshExecProbeResult;
  readonly maxConcurrentChannels: SshConcurrencyProbeResult;
  readonly shellPty: SshShellPtyProbeResult;
  readonly sftp: SshSftpProbeResult;
  readonly portForwarding: SshPortForwardProbeResult;
  readonly remoteSystem: SshRemoteSystemReport | null;
}

export interface SshBastionProbeOptions extends SshConnectOptions {
  readonly concurrencyToTest?: number;
  readonly execRttSamples?: number;
  readonly forwardProbePort?: number;
}

const DEFAULT_CONCURRENCY_TO_TEST = 8;
const DEFAULT_EXEC_RTT_SAMPLES = 4;
const PROBE_TIMEOUT_MS = 12_000;
const MAX_PTY_BUFFER_BYTES = 128 * 1024;
export const PROBE_TOOLS: readonly string[] = [
  "git",
  "claude",
  "codex",
  "opencode",
  "agy",
  "bun",
  "node",
  "python3",
  "tar",
  "zstd",
];

const LOGIN_SHELL_INIT =
  '_SB="${SHELL:-}"; _SH=""; case "${_SB##*/}" in sh|bash|zsh|dash|ash|ksh) [ -x "$_SB" ] && _SH="$_SB" ;; esac; if [ -z "$_SH" ]; then if [ -x /bin/bash ]; then _SH=/bin/bash; else _SH=/bin/sh; fi; fi; _rtmux_lp() { case "$1" in *__rps__*__rpe__*) _v="${1#*__rps__}"; printf \'%s\' "${_v%%__rpe__*}" ;; esac; }; _LPO=$("$_SH" -lc \'printf "__rps__%s__rpe__" "$PATH"\' </dev/null 2>/dev/null || true); _LP=$(_rtmux_lp "$_LPO"); if [ -z "$_LP" ]; then _LPO=$("$_SH" -lic \'printf "__rps__%s__rpe__" "$PATH"\' </dev/null 2>/dev/null || true); _LP=$(_rtmux_lp "$_LPO"); fi; _rtmux_which() { _t="$1"; _oifs="$IFS"; _oo="$-"; set -f; IFS=:; _r=""; for _d in $_LP:$PATH; do case "$_d" in /*) _d="${_d%/}"; _p="$_d/$_t"; if [ -f "$_p" ] && [ -x "$_p" ]; then _r="$_p"; break; fi ;; esac; done; IFS="$_oifs"; case "$_oo" in *f*) ;; *) set +f ;; esac; printf \'%s\' "$_r"; }';

export const SYSTEM_PROBE_SCRIPT = [
  LOGIN_SHELL_INIT,
  'echo "OS=$(uname -s 2>/dev/null || true)"',
  'echo "ARCH=$(uname -m 2>/dev/null || true)"',
  'echo "KERNEL=$(uname -r 2>/dev/null || true)"',
  'echo "SHELL_PATH=${SHELL:-}"',
  'echo "UID_VAL=$(id -u 2>/dev/null || true)"',
  'if [ -c /dev/fuse ]; then echo "FUSE_CHAR=1"; else echo "FUSE_CHAR=0"; fi',
  'if [ -r /dev/fuse ] && [ -w /dev/fuse ]; then echo "FUSE_RW=1"; else echo "FUSE_RW=0"; fi',
  'echo "FUSERMOUNT=$(command -v fusermount3 2>/dev/null || command -v fusermount 2>/dev/null || true)"',
  'UID_NUM="$(id -u 2>/dev/null || echo 0)"',
  'if [ -d "/run/user/$UID_NUM" ] && [ -w "/run/user/$UID_NUM" ]; then echo "RUN_USER_OK=1"; else echo "RUN_USER_OK=0"; fi',
  'if [ -d /dev/shm ] && [ -w /dev/shm ]; then echo "DEV_SHM_OK=1"; else echo "DEV_SHM_OK=0"; fi',
  'if unshare -Umr true >/dev/null 2>&1; then echo "UNSHARE_NS=1"; else echo "UNSHARE_NS=0"; fi',
  'echo "YAMA_PTRACE=$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null || true)"',
  ...PROBE_TOOLS.map((tool) => `echo "TOOL_${tool.toUpperCase()}=$(_rtmux_which ${tool})"`),
].join("; ");

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function summarizeRtt(samples: number[]): { min: number; median: number; max: number } {
  const sorted = [...samples].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  const median = sorted.length % 2 === 0 ? (sorted[mid - 1]! + sorted[mid]!) / 2 : sorted[mid]!;
  return {
    min: Math.round(sorted[0]! * 100) / 100,
    median: Math.round(median * 100) / 100,
    max: Math.round(sorted[sorted.length - 1]! * 100) / 100,
  };
}

async function probeExec(
  client: SshMultiplexedClient,
  sampleCount: number,
): Promise<SshExecProbeResult> {
  const rttSamples: number[] = [];
  try {
    const marker = `__rx_${randomBytes(6).toString("hex")}`;
    const first = await client.execCommand(`printf '%s' '${marker}'`, {
      timeoutMs: PROBE_TIMEOUT_MS,
    });
    const binaryClean = first.exitCode === 0 && first.stdout === marker && first.stderr === "";
    if (!binaryClean) {
      return {
        allowed: first.exitCode !== null,
        binaryClean: false,
        rttMs: null,
        error: first.stderr.trim() || `Unexpected exec output (exit ${String(first.exitCode)})`,
      };
    }

    for (let i = 0; i < sampleCount; i += 1) {
      const t0 = performance.now();
      const res = await client.execCommand("printf 'ok'", { timeoutMs: PROBE_TIMEOUT_MS });
      if (res.exitCode === 0 && res.stdout === "ok") {
        rttSamples.push(performance.now() - t0);
      }
    }

    return {
      allowed: true,
      binaryClean: true,
      rttMs: rttSamples.length > 0 ? summarizeRtt(rttSamples) : null,
      error: null,
    };
  } catch (error) {
    return { allowed: false, binaryClean: false, rttMs: null, error: errorMessage(error) };
  }
}

async function probeConcurrency(
  client: SshMultiplexedClient,
  count: number,
): Promise<SshConcurrencyProbeResult> {
  const tasks = Array.from({ length: count }, (_, idx) =>
    client.execCommand(`printf 'c%d' ${idx}`, { timeoutMs: PROBE_TIMEOUT_MS }),
  );
  const results = await Promise.allSettled(tasks);
  let succeeded = 0;
  for (let i = 0; i < results.length; i += 1) {
    const item = results[i]!;
    if (item.status === "fulfilled" && item.value.exitCode === 0 && item.value.stdout === `c${i}`) {
      succeeded += 1;
    }
  }
  return { tested: count, succeeded };
}

function createOnceResolver<T>(): {
  readonly promise: Promise<T>;
  resolve(value: T): void;
} {
  let settle!: (value: T) => void;
  const promise = new Promise<T>((res) => {
    settle = res;
  });
  let done = false;
  return {
    promise,
    resolve(value: T) {
      if (done) return;
      done = true;
      settle(value);
    },
  };
}

function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  timeoutMessage: string,
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(timeoutMessage));
    }, timeoutMs);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
        return undefined;
      },
      (error: unknown) => {
        clearTimeout(timer);
        reject(error);
        return undefined;
      },
    );
  });
}

async function probeShellPty(client: SshMultiplexedClient): Promise<SshShellPtyProbeResult> {
  let channel;
  try {
    channel = await client.openShellPty({ cols: 80, rows: 24, term: "xterm-256color" });
  } catch (error) {
    return { allowed: false, directShell: false, bannerPreview: null, error: errorMessage(error) };
  }

  const partA = `__rp_${randomBytes(4).toString("hex")}`;
  const partB = `_${randomBytes(4).toString("hex")}__`;
  const marker = `${partA}${partB}`;
  const outcome = createOnceResolver<SshShellPtyProbeResult>();
  let output = "";
  const finish = (error: string | null) => {
    clearTimeout(timer);
    channel.close();
    channel.destroy();
    const preview = output.trim().slice(0, 300) || null;
    outcome.resolve({
      allowed: true,
      directShell: output.includes(marker),
      bannerPreview: preview,
      error,
    });
  };

  const timer = setTimeout(() => {
    finish("PTY shell probe timed out before marker echoed");
  }, PROBE_TIMEOUT_MS);

  channel.on("data", (chunk: Buffer) => {
    output += chunk.toString("utf8");
    if (output.length > MAX_PTY_BUFFER_BYTES) {
      output = output.slice(0, MAX_PTY_BUFFER_BYTES);
      finish("PTY output buffer limit exceeded");
      return;
    }
    if (output.includes(marker)) {
      finish(null);
    }
  });
  channel.once("close", () => {
    finish(null);
  });
  channel.once("error", (error: Error) => {
    finish(error.message);
  });

  channel.write(`printf '%s%s\\n' '${partA}' '${partB}'\nexit\n`);
  return outcome.promise;
}

async function probeSftp(client: SshMultiplexedClient): Promise<SshSftpProbeResult> {
  let sftp;
  try {
    sftp = await withTimeout(
      client.openSftp(),
      PROBE_TIMEOUT_MS,
      `SFTP open timed out after ${PROBE_TIMEOUT_MS} ms`,
    );
  } catch (error) {
    return { allowed: false, realpathHome: null, error: errorMessage(error) };
  }

  sftp.on("error", () => {});
  try {
    const home = await withTimeout(
      new Promise<string>((resolve, reject) => {
        sftp.realpath(".", (error, absPath) => {
          if (error) {
            reject(error);
            return;
          }
          resolve(absPath);
        });
      }),
      PROBE_TIMEOUT_MS,
      `SFTP realpath timed out after ${PROBE_TIMEOUT_MS} ms`,
    );
    return { allowed: true, realpathHome: home, error: null };
  } catch (error) {
    return { allowed: true, realpathHome: null, error: errorMessage(error) };
  } finally {
    sftp.end();
  }
}

function isTargetConnectRefused(error: unknown, message: string): boolean {
  const hasRefusedMsg = /connection refused|econnrefused/iu.test(message);
  if (typeof error === "object" && error !== null && "reason" in error) {
    const reason = (error as { readonly reason?: unknown }).reason;
    if (reason === 2) {
      return hasRefusedMsg || /connect failed/iu.test(message);
    }
    return false;
  }
  return hasRefusedMsg;
}

async function probePortForwarding(
  client: SshMultiplexedClient,
  forwardProbePort: number,
): Promise<SshPortForwardProbeResult> {
  let localAllowed = false;
  let localDetail: string | null = null;
  try {
    const channel = await client.forwardOut("127.0.0.1", forwardProbePort);
    localAllowed = true;
    localDetail = "direct-tcpip channel opened";
    channel.close();
  } catch (error) {
    const message = errorMessage(error);
    if (isTargetConnectRefused(error, message)) {
      // Only an explicit target-side connection refusal proves the bastion permitted direct-tcpip.
      localAllowed = true;
      localDetail = `permitted (target refused: ${message})`;
    } else {
      localAllowed = false;
      localDetail = message;
    }
  }

  let remoteAllowed = false;
  let boundPort: number | null = null;
  let remoteError: string | null = null;
  try {
    const handle = await client.forwardIn("127.0.0.1", 0);
    remoteAllowed = true;
    boundPort = handle.port;
    await handle.close();
  } catch (error) {
    remoteAllowed = false;
    remoteError = errorMessage(error);
  }

  return {
    localToRemote: { allowed: localAllowed, detail: localDetail },
    remoteToLocal: { allowed: remoteAllowed, boundPort, error: remoteError },
  };
}

function parseSystemProbeOutput(output: string): SshRemoteSystemReport {
  const fields = new Map<string, string>();
  for (const line of output.split(/\r?\n/u)) {
    const eq = line.indexOf("=");
    if (eq === -1) continue;
    fields.set(line.slice(0, eq).trim(), line.slice(eq + 1).trim());
  }

  const tools: Record<string, string | null> = {};
  for (const tool of PROBE_TOOLS) {
    const val = fields.get(`TOOL_${tool.toUpperCase()}`);
    tools[tool] = val && val.length > 0 ? val : null;
  }

  const nonEmpty = (key: string): string | null => {
    const val = fields.get(key);
    return val && val.length > 0 ? val : null;
  };

  return {
    os: nonEmpty("OS"),
    arch: nonEmpty("ARCH"),
    kernel: nonEmpty("KERNEL"),
    shell: nonEmpty("SHELL_PATH"),
    uid: nonEmpty("UID_VAL"),
    tools,
    fuse: {
      devFuseCharDevice: fields.get("FUSE_CHAR") === "1",
      devFuseReadWrite: fields.get("FUSE_RW") === "1",
      fusermountBinary: nonEmpty("FUSERMOUNT"),
      tmpfsRunUserWritable: fields.get("RUN_USER_OK") === "1",
      devShmWritable: fields.get("DEV_SHM_OK") === "1",
      unshareUserMountNs: fields.get("UNSHARE_NS") === "1",
      yamaPtraceScope: nonEmpty("YAMA_PTRACE"),
    },
  };
}

async function collectRemoteSystemViaPty(client: SshMultiplexedClient): Promise<string | null> {
  let channel;
  try {
    channel = await client.openShellPty({ cols: 200, rows: 40, term: "xterm" });
  } catch {
    return null;
  }
  const startA = `__rsb_${randomBytes(3).toString("hex")}`;
  const startB = `_${randomBytes(3).toString("hex")}__`;
  const endA = `__rse_${randomBytes(3).toString("hex")}`;
  const endB = `_${randomBytes(3).toString("hex")}__`;
  const startMarker = `${startA}${startB}`;
  const endMarker = `${endA}${endB}`;
  const outcome = createOnceResolver<string | null>();
  let raw = "";
  const finish = () => {
    clearTimeout(timer);
    channel.close();
    channel.destroy();
    const startIdx = raw.indexOf(startMarker);
    const endIdx = raw.indexOf(endMarker);
    if (startIdx === -1 || endIdx === -1 || endIdx <= startIdx) {
      outcome.resolve(null);
      return;
    }
    outcome.resolve(raw.slice(startIdx + startMarker.length, endIdx));
  };
  const timer = setTimeout(finish, PROBE_TIMEOUT_MS);
  channel.on("data", (chunk: Buffer) => {
    raw += chunk.toString("utf8");
    if (raw.length > MAX_PTY_BUFFER_BYTES) {
      raw = raw.slice(0, MAX_PTY_BUFFER_BYTES);
      finish();
      return;
    }
    if (raw.includes(endMarker)) finish();
  });
  channel.once("close", finish);
  channel.once("error", finish);
  channel.write(
    `printf '%s%s\\n' '${startA}' '${startB}'; ${SYSTEM_PROBE_SCRIPT}; printf '%s%s\\n' '${endA}' '${endB}'\nexit\n`,
  );
  return outcome.promise;
}

async function probeRemoteSystem(
  client: SshMultiplexedClient,
  execAllowed: boolean,
): Promise<SshRemoteSystemReport | null> {
  if (execAllowed) {
    try {
      const result = await client.execCommand(SYSTEM_PROBE_SCRIPT, {
        timeoutMs: PROBE_TIMEOUT_MS,
      });
      if (result.exitCode === 0 && result.stdout.includes("OS=")) {
        return parseSystemProbeOutput(result.stdout);
      }
    } catch {
      // Fall through to PTY fallback.
    }
  }
  const ptyOutput = await collectRemoteSystemViaPty(client);
  return ptyOutput ? parseSystemProbeOutput(ptyOutput) : null;
}

export async function probeSshBastionCapabilities(
  options: SshBastionProbeOptions,
): Promise<SshBastionProbeReport> {
  const client = await SshMultiplexedClient.connect(options);
  try {
    const exec = await probeExec(client, options.execRttSamples ?? DEFAULT_EXEC_RTT_SAMPLES);
    const maxConcurrentChannels = exec.allowed
      ? await probeConcurrency(client, options.concurrencyToTest ?? DEFAULT_CONCURRENCY_TO_TEST)
      : { tested: 0, succeeded: 0 };
    const shellPty = await probeShellPty(client);
    const sftp = await probeSftp(client);
    const portForwarding = await probePortForwarding(client, options.forwardProbePort ?? 65535);
    const remoteSystem = await probeRemoteSystem(client, exec.allowed);

    return {
      target: {
        host: client.target.host,
        port: client.target.port,
        username: client.target.username,
      },
      auth: {
        connectLatencyMs: client.connectLatencyMs,
        hostKeyFingerprintSha256: client.hostKeyFingerprintSha256,
        steps: client.authSteps,
      },
      exec,
      maxConcurrentChannels,
      shellPty,
      sftp,
      portForwarding,
      remoteSystem,
    };
  } finally {
    await client.close();
  }
}
