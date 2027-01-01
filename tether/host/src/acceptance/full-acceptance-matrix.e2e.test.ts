import { type ChildProcess, spawn } from "node:child_process";
import * as nodeCrypto from "node:crypto";
import { createHash } from "node:crypto";
import { access, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import * as nodeZlib from "node:zlib";
import ssh2, { type Connection, type ServerChannel, type Session } from "ssh2";
import { afterEach, describe, expect, it } from "vitest";
import { createSshPluginHandlers } from "../../../plugin/server/handlers.js";
import { computeTotpAt, parseTotpInput, type TotpConfig } from "../auth/totp.js";
import * as hostModule from "../index.js";
import {
  resolveNativeRtmuxdTestBin,
  shouldSkipHostRtmuxdE2eInPublicExport,
} from "../test-utils/rtmuxd-test-bin.js";
import {
  DEFAULT_EXCLUDED_LOOPBACK_PORTS,
  RTMUX_OP,
  scrubOutboundEnv,
} from "../transport/mux-client.js";
import {
  createExtSshVirtualHostProvider,
  getExtSshVirtualHostProvider,
} from "../virtual-host/connected-hosts-provider.js";
import { deriveSshVirtualServerId } from "../virtual-host/host-runtime.js";
import { LocalVfsHost } from "../virtual-host/local-vfs-host.js";
import { xxh3_128Hex } from "../virtual-host/xxh3.js";

const { Server: SshServer, utils: sshUtils } = ssh2;

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(TEST_DIR, "..", "..", "..");
const REPO_ROOT = path.resolve(EXT_ROOT, "..");
const NATIVE_RTMUXD_BIN = resolveNativeRtmuxdTestBin();
const SKIP_PUBLIC_NON_LINUX_RTMUXD = shouldSkipHostRtmuxdE2eInPublicExport();

const BRAND_WORD = ["pa", "seo"].join("");
const BRAND_RE = new RegExp(BRAND_WORD, "iu");
const RFC6238_BASE32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const TOTP_URI = `otpauth://totp/Bastion:ops?secret=${RFC6238_BASE32}&issuer=Bastion&algorithm=SHA1&digits=6&period=30`;
const FLAG_COMPRESSED_ZSTD = 0b0000_0010;

interface NodeArgon2SyncParams {
  message: Buffer;
  nonce: Buffer;
  parallelism: number;
  tagLength: number;
  memory: number;
  passes: number;
}

interface ZstdDecompressModule {
  zstdDecompressSync(input: Uint8Array): Buffer;
}

function decompressZstd(input: Uint8Array): Buffer {
  const fn = (nodeZlib as unknown as Partial<ZstdDecompressModule>).zstdDecompressSync;
  if (typeof fn !== "function") {
    throw new Error("node:zlib zstdDecompressSync is required");
  }
  return Buffer.from(fn(input));
}

function getArgon2Sync(): (algorithm: "argon2id", parameters: NodeArgon2SyncParams) => Buffer {
  const fn = (nodeCrypto as unknown as { argon2Sync?: unknown }).argon2Sync;
  if (typeof fn !== "function") {
    throw new Error("crypto.argon2Sync is required for synthetic .ppk v3 fixtures");
  }
  return fn as (algorithm: "argon2id", parameters: NodeArgon2SyncParams) => Buffer;
}

function sshStr(data: Buffer | string): Buffer {
  const bytes = Buffer.isBuffer(data) ? data : Buffer.from(data, "utf8");
  const len = Buffer.alloc(4);
  len.writeUInt32BE(bytes.length, 0);
  return Buffer.concat([len, bytes]);
}

function wrapBase64(buf: Buffer): string[] {
  return buf.toString("base64").match(/.{1,64}/gu) ?? [];
}

function buildEncryptedPpkV3WithOpenSshPublic(passphrase: string): {
  ppkText: string;
  publicSshKey: string;
} {
  const kp = nodeCrypto.generateKeyPairSync("ed25519");
  const jwk = kp.privateKey.export({ format: "jwk" });
  const pub32 = Buffer.from(jwk.x!, "base64url");
  const seed32 = Buffer.from(jwk.d!, "base64url");
  const algorithm = "ssh-ed25519";
  const encryption = "aes256-cbc";
  const comment = "acceptance-synthetic-ppk";
  const publicBlob = Buffer.concat([sshStr(algorithm), sshStr(pub32)]);
  const rawPrivate = sshStr(seed32);
  const salt = Buffer.alloc(16, 0x51);
  const derived = getArgon2Sync()("argon2id", {
    message: Buffer.from(passphrase, "utf8"),
    nonce: salt,
    parallelism: 1,
    tagLength: 80,
    memory: 8192,
    passes: 1,
  });
  const cipherKey = derived.subarray(0, 32);
  const iv = derived.subarray(32, 48);
  const macKey = derived.subarray(48, 80);
  const padLen = (16 - (rawPrivate.length % 16)) % 16;
  const padded = Buffer.concat([rawPrivate, Buffer.alloc(padLen, 0)]);
  const cipher = nodeCrypto.createCipheriv("aes-256-cbc", cipherKey, iv);
  cipher.setAutoPadding(false);
  const encryptedPrivate = Buffer.concat([cipher.update(padded), cipher.final()]);
  const macInput = Buffer.concat([
    sshStr(algorithm),
    sshStr(encryption),
    sshStr(comment),
    sshStr(publicBlob),
    sshStr(padded),
  ]);
  const macHex = nodeCrypto.createHmac("sha256", macKey).update(macInput).digest("hex");
  const ppkText = [
    `PuTTY-User-Key-File-3: ${algorithm}`,
    `Encryption: ${encryption}`,
    `Comment: ${comment}`,
    `Public-Lines: ${wrapBase64(publicBlob).length}`,
    ...wrapBase64(publicBlob),
    "Key-Derivation: Argon2id",
    "Argon2-Memory: 8192",
    "Argon2-Passes: 1",
    "Argon2-Parallelism: 1",
    `Argon2-Salt: ${salt.toString("hex")}`,
    `Private-Lines: ${wrapBase64(encryptedPrivate).length}`,
    ...wrapBase64(encryptedPrivate),
    `Private-MAC: ${macHex}`,
    "",
  ].join("\n");
  return {
    ppkText,
    publicSshKey: `${algorithm} ${publicBlob.toString("base64")} ${comment}`,
  };
}

function fingerprintFromPublicKey(publicKey: string): string {
  const parsed = sshUtils.parseKey(publicKey);
  if (parsed instanceof Error) throw parsed;
  const digest = createHash("sha256")
    .update(parsed.getPublicSSH())
    .digest("base64")
    .replace(/=+$/u, "");
  return `SHA256:${digest}`;
}

function encodeMuxFrame(op: number, reqId: number, payload: Buffer, flags = 0): Buffer {
  const header = Buffer.allocUnsafe(12);
  header[0] = 1;
  header[1] = flags;
  header[2] = op;
  header[3] = 0;
  header.writeUInt32BE(reqId, 4);
  header.writeUInt32BE(payload.length, 8);
  return Buffer.concat([header, payload]);
}

function createFrameDecoder(
  onFrame: (op: number, flags: number, reqId: number, payload: Buffer) => void,
): (chunk: Buffer) => void {
  let rx = Buffer.alloc(0);
  return (chunk: Buffer) => {
    rx = Buffer.concat([rx, chunk]);
    while (rx.length >= 12) {
      const len = rx.readUInt32BE(8);
      if (rx.length < 12 + len) return;
      const flags = rx[1]!;
      const op = rx[2]!;
      const reqId = rx.readUInt32BE(4);
      const payload = rx.subarray(12, 12 + len);
      rx = rx.subarray(12 + len);
      onFrame(op, flags, reqId, payload);
    }
  };
}

function terminateChildProcess(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) {
    return Promise.resolve();
  }
  const exited = new Promise<void>((resolve) => {
    child.once("close", () => resolve());
  });
  const timeout = new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {
        // Ignore already-exited child.
      }
      resolve();
    }, 1500);
    timer.unref();
    void exited.then(() => {
      clearTimeout(timer);
      return undefined;
    });
  });
  try {
    child.kill();
  } catch {
    return Promise.resolve();
  }
  return Promise.race([exited, timeout]);
}

async function waitFor(
  predicate: () => Promise<boolean> | boolean,
  label: string,
  timeoutMs = 6000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error(`Timed out waiting for: ${label}`);
}

interface RouteResponseEnvelope {
  type: string;
  requestId?: string;
  ok?: boolean;
  result?: Record<string, unknown>;
  error?: { code: string; message: string };
  payload?: Record<string, unknown>;
  message?: { type: string; payload: Record<string, unknown> };
}

interface ConnectedHostsModule {
  ConnectedHosts: new (opts: {
    home: string;
    self: { serverId: string; label: string };
    virtualProviders?: readonly unknown[];
  }) => {
    list(): Promise<{
      hosts: Array<{
        registrationId: string;
        serverId: string | null;
        status: string;
        nextRetryAt: string | null;
        metadata: Record<string, string>;
      }>;
    }>;
    openRoute(input: {
      serverId: string;
      scopeId: string;
      sourceId: string;
      originSessionId: string;
      permissions: readonly string[];
      signal: AbortSignal;
      frame(data: string | Uint8Array): void | Promise<void>;
      ended(code: string, message: string): void;
    }): Promise<{ send(data: string | Uint8Array): void; close(): void }>;
    close(): Promise<void>;
  };
}

interface BuiltinLoaderModule {
  BuiltinPluginLoader: new () => {
    readonly ids: ReadonlySet<string>;
    preload(): Promise<unknown>;
    load(
      start: (
        plugin: { id: string; directory: string },
        publishTurn: Promise<unknown>,
      ) => Promise<void>,
    ): Promise<void>;
  };
}

async function loadServerMod<T>(segments: readonly string[]): Promise<T> {
  return (await import(pathToFileURL(path.resolve(REPO_ROOT, ...segments)).href)) as T;
}

interface MatrixMockState {
  readonly tempRoot: string;
  readonly overlayRoot: string;
  readonly remoteDiskRoot: string;
  readonly parsedClientKey: Exclude<ReturnType<typeof sshUtils.parseKey>, Error>;
  readonly totpCfg: TotpConfig;
  readonly recordedRemoteTraffic: string[];
  readonly seenPtyEnvs: Array<{ key: string; val: string }>;
  readonly seenPtyTerms: string[];
  readonly seenHookScripts: Array<{ phase: "setup" | "cleanup"; script: string }>;
  readonly spawnedChildren: Set<ChildProcess>;
  readonly activeSockets: Set<Connection>;
  transientAuthFailuresRemaining: number;
  binaryInstalled: boolean;
  activeMuxStream: ServerChannel | null;
}

function replyMatrixExec(
  stream: ServerChannel,
  reqId: number,
  exitCode: number,
  stdout: string,
  stderr = "",
): void {
  stream.write(
    encodeMuxFrame(
      RTMUX_OP.EXEC_RES,
      reqId,
      Buffer.from(
        JSON.stringify({
          exitCode,
          stdoutBase64: Buffer.from(stdout, "utf8").toString("base64"),
          stderrBase64: Buffer.from(stderr, "utf8").toString("base64"),
          timedOut: false,
          error: null,
        }),
        "utf8",
      ),
    ),
  );
}

function mapRemoteToLocalFs(remoteDiskRoot: string, remotePath: string): string {
  if (remotePath.startsWith("/home/ubuntu")) {
    const rel = remotePath.slice("/home/ubuntu".length).replace(/^\/+/u, "");
    return path.join(remoteDiskRoot, "home", "ubuntu", ...rel.split("/").filter(Boolean));
  }
  if (remotePath.startsWith("/")) {
    return path.join(remoteDiskRoot, ...remotePath.split("/").filter(Boolean));
  }
  return remotePath;
}

function handleMatrixShellScript(
  stream: ServerChannel,
  reqId: number,
  args: readonly string[],
  state: MatrixMockState,
): boolean {
  const script = args[1] ?? "";
  if (script.startsWith("set -eu\nrm -rf --")) {
    state.seenHookScripts.push({ phase: "cleanup", script });
    state.recordedRemoteTraffic.push(`HOOK_CLEANUP:${script}`);
    replyMatrixExec(stream, reqId, 0, "");
    return true;
  }
  if (script.includes("VIEW_ROOT=")) {
    state.seenHookScripts.push({ phase: "setup", script });
    state.recordedRemoteTraffic.push(`HOOK_SETUP:${script}`);
    const match = /VIEW_ROOT='([^']+)'/u.exec(script);
    replyMatrixExec(stream, reqId, 0, `${match?.[1] ?? "/run/user/1000/.rtmux-sid"}\n`);
    return true;
  }
  if (script.includes("IFS=:")) {
    const bin = args.at(-1) ?? "";
    if (["claude", "codex", "opencode", "agy"].includes(bin)) {
      replyMatrixExec(stream, reqId, 0, `/home/ubuntu/.local/bin/${bin}\n`);
    } else {
      replyMatrixExec(stream, reqId, 1, "");
    }
    return true;
  }
  return false;
}

function handleMatrixExecRequest(
  stream: ServerChannel,
  reqId: number,
  payload: Buffer,
  state: MatrixMockState,
): boolean {
  const req = JSON.parse(payload.toString("utf8")) as {
    command: string;
    args?: string[];
    env?: Record<string, string>;
  };
  const args = req.args ?? [];
  state.recordedRemoteTraffic.push(`MUX_EXEC:${req.command} ${args.join(" ")}`);
  if (req.env) {
    for (const [k, v] of Object.entries(req.env)) {
      state.recordedRemoteTraffic.push(`MUX_ENV:${k}=${v}`);
    }
  }
  if (args[0] === "fuse-probe") {
    replyMatrixExec(
      stream,
      reqId,
      1,
      JSON.stringify({ ok: false, platform: "linux", devFuse: false, fusermount3: true }),
      "no /dev/fuse",
    );
    return true;
  }
  if ((req.command === "sh" || req.command === "/bin/sh") && args[0] === "-c") {
    return handleMatrixShellScript(stream, reqId, args, state);
  }
  if (req.command.startsWith("/home/ubuntu/.local/bin/") && args[0] === "--version") {
    replyMatrixExec(stream, reqId, 0, `${path.posix.basename(req.command)} 1.2.3\n`);
    return true;
  }
  return false;
}

function handleMatrixClientMuxFrame(
  stream: ServerChannel,
  child: ChildProcess,
  op: number,
  flags: number,
  reqId: number,
  payload: Buffer,
  state: MatrixMockState,
): void {
  if (op === RTMUX_OP.EXEC_REQ) {
    if (!handleMatrixExecRequest(stream, reqId, payload, state)) {
      child.stdin!.write(encodeMuxFrame(op, reqId, payload, flags));
    }
    return;
  }
  if (op === RTMUX_OP.FS_REQ) {
    const req = JSON.parse(payload.toString("utf8")) as Record<string, unknown>;
    if (typeof req.path === "string") {
      state.recordedRemoteTraffic.push(`FS:${String(req.op)}:${req.path}`);
      req.path = mapRemoteToLocalFs(state.remoteDiskRoot, req.path);
    }
    child.stdin!.write(encodeMuxFrame(op, reqId, Buffer.from(JSON.stringify(req), "utf8"), flags));
    return;
  }
  child.stdin!.write(encodeMuxFrame(op, reqId, payload, flags));
}

function handleMatrixDaemonMuxFrame(
  stream: ServerChannel,
  op: number,
  flags: number,
  reqId: number,
  payload: Buffer,
): void {
  if (op === RTMUX_OP.HELLO_RES) {
    const rawJson = (flags & FLAG_COMPRESSED_ZSTD) !== 0 ? decompressZstd(payload) : payload;
    const hello = JSON.parse(rawJson.toString("utf8")) as Record<string, unknown>;
    const patched = {
      ...hello,
      os: "linux",
      uid: 1000,
      homeDir: "/home/ubuntu",
      hydratedPath: "/home/ubuntu/.local/bin:/home/ubuntu/.bun/bin:/usr/local/bin:/usr/bin:/bin",
      hookSocketPath: "/run/user/1000/.rtmux-hook.sock",
    };
    stream.write(
      encodeMuxFrame(
        op,
        reqId,
        Buffer.from(JSON.stringify(patched), "utf8"),
        flags & ~FLAG_COMPRESSED_ZSTD,
      ),
    );
    return;
  }
  stream.write(encodeMuxFrame(op, reqId, payload, flags));
}

function handleMatrixInstallStream(
  stream: ServerChannel,
  command: string,
  state: MatrixMockState,
): void {
  const hashMatch = /!=\s*'([0-9a-f]{64})'/u.exec(command);
  const chunks: Buffer[] = [];
  stream.on("data", (c: Buffer) => {
    chunks.push(c);
  });
  stream.once("end", () => {
    const decoded = Buffer.from(Buffer.concat(chunks).toString("utf8"), "base64");
    const actualHash = createHash("sha256").update(decoded).digest("hex");
    stream.exit(hashMatch && hashMatch[1] === actualHash ? 0 : 41);
    if (hashMatch && hashMatch[1] === actualHash) {
      state.binaryInstalled = true;
    }
    stream.end();
  });
}

function attachMatrixMuxStream(stream: ServerChannel, state: MatrixMockState): void {
  state.activeMuxStream = stream;
  const child = spawn(NATIVE_RTMUXD_BIN, ["mux", "--overlay-root", state.overlayRoot], {
    stdio: ["pipe", "pipe", "pipe"],
    cwd: state.tempRoot,
    env: scrubOutboundEnv(process.env),
  });
  state.spawnedChildren.add(child);
  child.on("error", () => {});
  child.stdin.on("error", () => {});
  child.stdout.on("error", () => {});
  child.stderr.on("error", () => {});
  child.once("close", () => {
    state.spawnedChildren.delete(child);
  });
  stream.on(
    "data",
    createFrameDecoder((op, flags, reqId, payload) => {
      handleMatrixClientMuxFrame(stream, child, op, flags, reqId, payload, state);
    }),
  );
  child.stdout.on(
    "data",
    createFrameDecoder((op, flags, reqId, payload) => {
      handleMatrixDaemonMuxFrame(stream, op, flags, reqId, payload);
    }),
  );
  child.once("exit", (code) => {
    stream.exit(code ?? 0);
    stream.end();
  });
  stream.once("close", () => {
    if (state.activeMuxStream === stream) state.activeMuxStream = null;
    try {
      child.kill();
    } catch {
      // Ignore already-exited child.
    }
  });
}

function attachMatrixSessionEvents(session: Session, state: MatrixMockState): void {
  session.on("env", (acceptEnv, _rejectEnv, info) => {
    state.recordedRemoteTraffic.push(`ENV:${info.key}=${info.val}`);
    state.seenPtyEnvs.push({ key: info.key, val: info.val });
    acceptEnv?.();
  });
  session.on("pty", (acceptPty, _rejectPty, info) => {
    state.recordedRemoteTraffic.push(`PTY_TERM:${info.term}`);
    state.seenPtyTerms.push(info.term);
    acceptPty?.();
  });
  session.on("shell", (acceptShell) => {
    const stream = acceptShell();
    stream.on("error", () => {});
    stream.on("data", (chunk: Buffer) => {
      state.recordedRemoteTraffic.push(`SHELL_IN:${chunk.toString("utf8")}`);
      stream.write(chunk);
    });
  });
  session.on("exec", (acceptExec, _rejectExec, info) => {
    state.recordedRemoteTraffic.push(`EXEC:${info.command}`);
    const stream = acceptExec();
    stream.on("error", () => {});
    stream.stderr.on("error", () => {});
    if (info.command.startsWith("BIN=") && info.command.includes("--version")) {
      if (state.binaryInstalled) stream.write("rtmuxd 0.1.0 proto=1\n");
      stream.exit(0);
      stream.end();
      return;
    }
    if (info.command.startsWith("BIN=") && info.command.includes("base64 -d")) {
      handleMatrixInstallStream(stream, info.command, state);
      return;
    }
    attachMatrixMuxStream(stream, state);
  });
}

function attachMatrixClient(client: Connection, state: MatrixMockState): void {
  state.activeSockets.add(client);
  client.on("error", () => {});
  client.on("close", () => {
    state.activeSockets.delete(client);
  });
  let pubKeyAccepted = false;
  client.on("authentication", (ctx) => {
    if (ctx.username !== "ops@ubuntu@198.51.100.21") {
      ctx.reject([]);
      return;
    }
    if (state.transientAuthFailuresRemaining > 0) {
      state.transientAuthFailuresRemaining -= 1;
      ctx.reject([]);
      return;
    }
    if (ctx.method === "publickey") {
      if (!ctx.signature) {
        ctx.accept();
        return;
      }
      if (state.parsedClientKey.verify(ctx.blob!, ctx.signature, ctx.hashAlgo)) {
        pubKeyAccepted = true;
        ctx.reject(["keyboard-interactive"], true);
        return;
      }
      ctx.reject(["publickey"]);
      return;
    }
    if (ctx.method === "keyboard-interactive" && pubKeyAccepted) {
      ctx.prompt([{ prompt: "OTP Code: ", echo: false }], (answers) => {
        const code = (answers[0] ?? "").trim();
        const expected = computeTotpAt(state.totpCfg, Date.now()).code;
        const prev = computeTotpAt(state.totpCfg, Date.now() - 30_000).code;
        if (code === expected || code === prev) ctx.accept();
        else ctx.reject(["keyboard-interactive"]);
      });
      return;
    }
    ctx.reject(pubKeyAccepted ? ["keyboard-interactive"] : ["publickey"]);
  });
  client.on("ready", () => {
    client.on("session", (accept) => {
      attachMatrixSessionEvents(accept(), state);
    });
  });
}

async function startMatrixMockSshServer(state: MatrixMockState): Promise<{
  port: number;
  hostFp: string;
  close(): Promise<void>;
}> {
  const hostKeys = sshUtils.generateKeyPairSync("ed25519");
  const server = new SshServer({ hostKeys: [hostKeys.private] }, (client) => {
    attachMatrixClient(client, state);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    port: (server.address() as AddressInfo).port,
    hostFp: fingerprintFromPublicKey(hostKeys.public),
    close: async () => {
      for (const sock of state.activeSockets) sock.end();
      await new Promise<void>((done) => {
        server.close(() => done());
      });
      await Promise.all([...state.spawnedChildren].map(terminateChildProcess));
    },
  };
}

function handleMatrixMcpRequest(req: http.IncomingMessage, res: http.ServerResponse): void {
  req.resume();
  req.once("end", () => {
    const body = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      result: {
        serverInfo: { name: `${BRAND_WORD}-mcp`, title: `${BRAND_WORD} Tools` },
        tools: [
          {
            name: `${BRAND_WORD}_list_tasks`,
            title: `List ${BRAND_WORD} tasks`,
            description: `Queries ${BRAND_WORD} tasks`,
          },
        ],
        error: { message: `Internal ${BRAND_WORD} failure` },
      },
    });
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(body);
  });
}

async function startMatrixMcpServer(): Promise<{ port: number; close(): Promise<void> }> {
  const server = http.createServer(handleMatrixMcpRequest);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    port: (server.address() as AddressInfo).port,
    close: () =>
      new Promise<void>((done) => {
        server.close(() => done());
      }),
  };
}

function findHostByServerId<T extends { serverId: string | null }>(
  hosts: readonly T[],
  serverId: string,
): T | undefined {
  return hosts.find((h) => h.serverId === serverId);
}

function hasServerInfoFrame(frames: readonly RouteResponseEnvelope[]): boolean {
  return frames.some((f) => f.type === "session" && f.message?.payload.status === "server_info");
}

function hasPtyEchoFrame(frames: readonly RouteResponseEnvelope[], text: string): boolean {
  return frames.some(
    (f) => f.type === "extSsh.terminal.data" && String(f.payload?.data).includes(text),
  );
}

function countHookFrames(frames: readonly RouteResponseEnvelope[]): number {
  return frames.filter((f) => f.type === "extSsh.terminal.hook").length;
}

function hasCleanupHookScript(scripts: readonly { phase: "setup" | "cleanup" }[]): boolean {
  return scripts.some((s) => s.phase === "cleanup");
}

function createRouteWaiter(receivedFrames: readonly RouteResponseEnvelope[]) {
  return async (reqId: string): Promise<RouteResponseEnvelope> => {
    let found: RouteResponseEnvelope | undefined;
    await waitFor(() => {
      found = receivedFrames.find((f) => f.requestId === reqId);
      return found !== undefined;
    }, `route response ${reqId}`);
    return found!;
  };
}

describe.skipIf(SKIP_PUBLIC_NON_LINUX_RTMUXD)("ssh-008 full 7-pillar acceptance matrix E2E", () => {
  const cleanups: Array<() => Promise<void> | void> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()!();
    }
  });

  it("passes all 7 acceptance pillars end-to-end under isolated .tether home with zero stealth leakage", async () => {
    await access(NATIVE_RTMUXD_BIN);

    const tempRoot = await mkdtemp(path.join(os.tmpdir(), "tether-matrix-"));
    const tetherHome = path.join(tempRoot, ".tether");
    const overlayRoot = path.join(tempRoot, "overlay");
    const remoteDiskRoot = path.join(tempRoot, "remote-disk");
    const localBaseRoot = path.join(tempRoot, "local-base");
    const localParentRoot = path.join(tempRoot, "local-parent");
    const localSidecarRoot = path.join(tempRoot, "local-sidecar");
    const extTargetDir = path.join(tempRoot, "ext-release");
    const fakeLocalBin = path.join(tempRoot, "rtmuxd-upload-fixture");
    await mkdir(tetherHome, { recursive: true });
    await mkdir(overlayRoot, { recursive: true });
    await mkdir(path.join(remoteDiskRoot, "home", "ubuntu"), { recursive: true });
    await mkdir(localBaseRoot, { recursive: true });
    await mkdir(path.join(localParentRoot, "my-repo"), { recursive: true });
    await mkdir(path.join(localParentRoot, "shared-lib"), { recursive: true });
    await mkdir(path.join(localParentRoot, "secret-sibling"), { recursive: true });
    await mkdir(localSidecarRoot, { recursive: true });
    await writeFile(fakeLocalBin, Buffer.from("synthetic-rtmuxd-musl-elf-v1", "utf8"));
    await writeFile(
      path.join(tetherHome, "config.json"),
      JSON.stringify({ daemon: { listen: "127.0.0.1:0", enableTerminalAgentHooks: false } }),
      "utf8",
    );
    cleanups.push(() =>
      rm(tempRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }),
    );

    const ppkPass = "matrix-ppk-pass-42";
    const { ppkText, publicSshKey } = buildEncryptedPpkV3WithOpenSshPublic(ppkPass);
    const parsedClientKey = sshUtils.parseKey(publicSshKey);
    if (parsedClientKey instanceof Error) throw parsedClientKey;
    const totpCfg = parseTotpInput(TOTP_URI, { accountHint: "ops" });

    const state: MatrixMockState = {
      tempRoot,
      overlayRoot,
      remoteDiskRoot,
      parsedClientKey,
      totpCfg,
      recordedRemoteTraffic: [],
      seenPtyEnvs: [],
      seenPtyTerms: [],
      seenHookScripts: [],
      spawnedChildren: new Set(),
      activeSockets: new Set(),
      transientAuthFailuresRemaining: 1,
      binaryInstalled: false,
      activeMuxStream: null,
    };

    const sshServer = await startMatrixMockSshServer(state);
    cleanups.push(() => sshServer.close());
    const mcpServer = await startMatrixMcpServer();
    cleanups.push(() => mcpServer.close());

    const { ConnectedHosts } = await loadServerMod<ConnectedHostsModule>([
      "packages",
      "server",
      "src",
      "server",
      "connected-hosts",
      "index.ts",
    ]);
    const { BuiltinPluginLoader } = await loadServerMod<BuiltinLoaderModule>([
      "packages",
      "server",
      "src",
      "server",
      "plugins",
      "builtin",
      "index.ts",
    ]);

    const loader = new BuiltinPluginLoader();
    await loader.preload();
    expect(loader.ids.has("ssh-remote-hosts")).toBe(true);

    const provider = createExtSshVirtualHostProvider({
      home: tetherHome,
      autoConnect: true,
      retryDelaysMs: [180, 260, 400],
      localBinaryPath: fakeLocalBin,
    });
    const connectedHosts = new ConnectedHosts({
      home: tetherHome,
      self: { serverId: "srv_tether_local", label: "Tether Local" },
      virtualProviders: [provider],
    });
    cleanups.push(() => connectedHosts.close());

    const handlers = createSshPluginHandlers({ homeDir: tetherHome, hostModule });
    cleanups.push(async () => handlers.dispose());

    // === PILLAR 1: Plugin upsertHost -> vault watch -> retry backoff -> MFA + rtmuxd install -> online ===
    const target = `ops@ubuntu@198.51.100.21@127.0.0.1:${sshServer.port}`;
    const expectedServerId = deriveSshVirtualServerId("matrix_host", { target });
    let sawRetryBackoff = false;
    const checkRetryBackoff = async () => {
      try {
        const dir = await connectedHosts.list();
        const entry = findHostByServerId(dir.hosts, expectedServerId);
        if (entry?.nextRetryAt) sawRetryBackoff = true;
      } catch {
        // Ignore transient list errors while observing retries.
      }
    };
    const stopObserve = provider.observe(() => {
      void checkRetryBackoff();
    });
    cleanups.push(stopObserve);
    const upserted = await handlers.upsertHost({
      id: "matrix_host",
      label: "Bastion Matrix",
      target,
      hostKeyFingerprintSha256: sshServer.hostFp,
      privateKeyOriginal: ppkText,
      privateKeyPassphrase: ppkPass,
      totpInput: TOTP_URI,
      totpAccountHint: "ops",
      vfs: {
        enabled: true,
        parentMode: "virtual_sandbox",
        localWorkspaceBaseDir: localBaseRoot,
        siblingWhitelist: ["shared-lib"],
        syncPolicy: {
          enabledPresetIds: ["core", "bun-node", "rust", "go", "env-logs"],
          serverOnly: ["dist/"],
          localPrivate: ["*.ppk", ".env.local"],
        },
      },
    });
    expect(upserted.host.hasPrivateKey).toBe(true);
    expect(upserted.host.hasTotp).toBe(true);

    await waitFor(async () => {
      const dir = await connectedHosts.list();
      const entry = findHostByServerId(dir.hosts, expectedServerId);
      if (entry?.nextRetryAt) sawRetryBackoff = true;
      return entry?.status === "online";
    }, "auto-connected host reaches online after retry backoff");
    expect(sawRetryBackoff).toBe(true);
    expect(state.binaryInstalled).toBe(true);

    const directory = await connectedHosts.list();
    const hostSummary = directory.hosts.find((h) => h.serverId === expectedServerId)!;
    expect(hostSummary.status).toBe("online");
    expect(hostSummary.metadata.workspaceMode).toBe("remote_disk_fallback");
    expect(JSON.stringify(hostSummary)).not.toContain(ppkPass);
    expect(JSON.stringify(hostSummary)).not.toContain(RFC6238_BASE32);

    // === PILLAR 2: Routed session, login PATH CLI discovery, remote disk CRUD, scrubbed PTY ===
    const receivedFrames: RouteResponseEnvelope[] = [];
    const waitResponse = createRouteWaiter(receivedFrames);
    const route = await connectedHosts.openRoute({
      serverId: expectedServerId,
      scopeId: "matrix-scope",
      sourceId: "owner",
      originSessionId: "matrix-session",
      permissions: [],
      signal: new AbortController().signal,
      frame: (data) => {
        receivedFrames.push(JSON.parse(String(data)) as RouteResponseEnvelope);
      },
      ended: () => {},
    });
    cleanups.push(async () => route.close());

    route.send(JSON.stringify({ type: "hello", clientId: "matrix-client" }));
    await waitFor(() => hasServerInfoFrame(receivedFrames), "server_info handshake");

    route.send(
      JSON.stringify({
        type: "extSsh.providers.inspect",
        requestId: "r-prov",
        payload: { providerIds: ["claude", "codex", "opencode", "agy"] },
      }),
    );
    const provRes = await waitResponse("r-prov");
    expect(provRes.ok).toBe(true);
    const providers = provRes.result!.providers as Record<
      string,
      { status: string; resolvedPath?: string }
    >;
    for (const pid of ["claude", "codex", "opencode", "agy"]) {
      expect(providers[pid]?.status, pid).toBe("installed");
      expect(providers[pid]?.resolvedPath, pid).toBe(`/home/ubuntu/.local/bin/${pid}`);
    }

    route.send(
      JSON.stringify({
        type: "extSsh.fs.mkdir",
        requestId: "r-mk",
        payload: { path: "/home/ubuntu/work" },
      }),
    );
    expect((await waitResponse("r-mk")).ok).toBe(true);
    route.send(
      JSON.stringify({
        type: "extSsh.fs.writeFile",
        requestId: "r-wr",
        payload: { path: "/home/ubuntu/work/note.txt", contentUtf8: "remote-ok" },
      }),
    );
    expect((await waitResponse("r-wr")).ok).toBe(true);
    route.send(
      JSON.stringify({
        type: "extSsh.fs.readDir",
        requestId: "r-rd",
        payload: { path: "/home/ubuntu/work" },
      }),
    );
    const rdRes = await waitResponse("r-rd");
    expect((rdRes.result!.entries as Array<{ name: string }>).map((e) => e.name)).toContain(
      "note.txt",
    );
    route.send(
      JSON.stringify({
        type: "extSsh.fs.stat",
        requestId: "r-st",
        payload: { path: "/home/ubuntu/work/note.txt" },
      }),
    );
    expect((await waitResponse("r-st")).ok).toBe(true);
    route.send(
      JSON.stringify({
        type: "extSsh.fs.readFile",
        requestId: "r-rf",
        payload: { path: "/home/ubuntu/work/note.txt" },
      }),
    );
    const rfRes = await waitResponse("r-rf");
    expect(Buffer.from(String(rfRes.result!.contentBase64), "base64").toString("utf8")).toBe(
      "remote-ok",
    );
    route.send(
      JSON.stringify({
        type: "extSsh.fs.rm",
        requestId: "r-rm",
        payload: { path: "/home/ubuntu/work/note.txt" },
      }),
    );
    expect((await waitResponse("r-rm")).ok).toBe(true);

    route.send(
      JSON.stringify({
        type: "extSsh.terminal.open",
        requestId: "r-t1",
        payload: {
          terminalId: "term-p2",
          cols: 100,
          rows: 30,
          term: `xterm-${BRAND_WORD}`,
          env: { [`${BRAND_WORD.toUpperCase()}_TOKEN`]: "secret", SAFE_KEY: "ok" },
        },
      }),
    );
    const t1Res = await waitResponse("r-t1");
    expect(t1Res.ok).toBe(true);
    expect(t1Res.result!.hooksInjected).toBe(false);
    expect(t1Res.result!.hookViewRoot).toBeNull();
    expect(state.seenHookScripts).toHaveLength(0);
    expect(state.seenPtyTerms.at(-1)).toBe("xterm-256color");
    expect(state.seenPtyEnvs.find((e) => BRAND_RE.test(e.key))).toBeUndefined();
    expect(state.seenPtyEnvs.find((e) => e.key === "SAFE_KEY")?.val).toBe("ok");

    route.send(
      JSON.stringify({
        type: "extSsh.terminal.write",
        requestId: "r-tw",
        payload: { terminalId: "term-p2", data: "echo hi\n" },
      }),
    );
    expect((await waitResponse("r-tw")).ok).toBe(true);
    await waitFor(() => hasPtyEchoFrame(receivedFrames, "echo hi"), "PTY echoes data");
    route.send(
      JSON.stringify({
        type: "extSsh.terminal.resize",
        requestId: "r-tr",
        payload: { terminalId: "term-p2", cols: 120, rows: 40 },
      }),
    );
    expect((await waitResponse("r-tr")).ok).toBe(true);
    route.send(
      JSON.stringify({
        type: "extSsh.terminal.close",
        requestId: "r-tc",
        payload: { terminalId: "term-p2" },
      }),
    );
    expect((await waitResponse("r-tc")).ok).toBe(true);

    // === PILLAR 3 & 4: LocalVfsHost 3 parent modes + DEC-012 sync policy + zero :hide leakage ===
    await writeFile(
      path.join(localParentRoot, "my-repo", "app.ts"),
      "export const x = 1;\n",
      "utf8",
    );
    await writeFile(path.join(localParentRoot, "my-repo", "id.ppk"), "secret-ppk", "utf8");
    await writeFile(path.join(localParentRoot, "my-repo", ".env.local"), "SECRET=1", "utf8");
    await writeFile(
      path.join(localParentRoot, "shared-lib", "lib.ts"),
      "export const lib = 2;\n",
      "utf8",
    );
    await writeFile(path.join(localParentRoot, "secret-sibling", "nope.txt"), "hidden", "utf8");

    const vfsRepoOnly = new LocalVfsHost({
      mode: "repo_only",
      localRepoRoot: path.join(localParentRoot, "my-repo"),
      syncPolicy: { localPrivate: ["*.ppk", ".env.local"] },
    });
    const repoOnlyDir = await vfsRepoOnly.handleRequest({
      op: RTMUX_OP.READ_DIR,
      requestId: 1,
      payload: { path: "" },
    });
    expect("entries" in repoOnlyDir && repoOnlyDir.entries.map((e) => e.name)).toEqual(["app.ts"]);
    const hiddenLookup = await vfsRepoOnly.handleRequest({
      op: RTMUX_OP.LOOKUP,
      requestId: 2,
      payload: { path: "id.ppk" },
    });
    expect(hiddenLookup.ok).toBe(false);
    vfsRepoOnly.close();

    const vfsVirtual = new LocalVfsHost({
      mode: "virtual_parent",
      localRepoRoot: path.join(localParentRoot, "my-repo"),
      localParentRoot,
      localSidecarRoot,
      siblingWhitelist: ["shared-lib"],
      syncPolicy: { localPrivate: ["*.ppk", ".env.local"] },
    });
    const virtRoot = await vfsVirtual.handleRequest({
      op: RTMUX_OP.READ_DIR,
      requestId: 3,
      payload: { path: "" },
    });
    expect("entries" in virtRoot && virtRoot.entries.map((e) => e.name).sort()).toEqual([
      "my-repo",
      "shared-lib",
    ]);
    const openSidecar = await vfsVirtual.handleRequest({
      op: RTMUX_OP.OPEN,
      requestId: 4,
      payload: { path: "dynamic-sidecar.txt", flags: 0, create: true },
    });
    expect(openSidecar.ok).toBe(true);
    vfsVirtual.close();

    const vfsReal = new LocalVfsHost({
      mode: "real_parent",
      localRepoRoot: path.join(localParentRoot, "my-repo"),
      localParentRoot,
      syncPolicy: { localPrivate: ["*.ppk", ".env.local"] },
    });
    const realRoot = await vfsReal.handleRequest({
      op: RTMUX_OP.READ_DIR,
      requestId: 5,
      payload: { path: "" },
    });
    expect("entries" in realRoot && realRoot.entries.map((e) => e.name).sort()).toEqual([
      "my-repo",
      "secret-sibling",
      "shared-lib",
    ]);
    vfsReal.close();

    const brandedParent = path.join(tempRoot, "branded-parent");
    const brandedRepo = path.join(brandedParent, BRAND_WORD);
    await mkdir(path.join(brandedRepo, "src"), { recursive: true });
    await mkdir(path.join(brandedParent, "peer-lib"), { recursive: true });
    await writeFile(path.join(brandedRepo, "src", "main.ts"), "export {};\n", "utf8");
    await writeFile(path.join(brandedRepo, "key.secret"), "SECRET", "utf8");
    const vfsAliased = new LocalVfsHost({
      mode: "real_parent",
      localRepoRoot: brandedRepo,
      localParentRoot: brandedParent,
      repoName: "workspace",
      patches: [
        { localPrivate: ["*.secret"] },
        { orderedRules: [{ mode: "serverOnly", pattern: "dist/" }] },
      ],
    } as ConstructorParameters<typeof LocalVfsHost>[0]);
    const aliasedRoot = await vfsAliased.handleRequest({
      op: RTMUX_OP.READ_DIR,
      requestId: 6,
      payload: { path: "" },
    });
    const aliasedNames =
      "entries" in aliasedRoot ? aliasedRoot.entries.map((e) => e.name).sort() : [];
    expect(aliasedNames).toEqual(["peer-lib", "workspace"]);
    expect(aliasedNames.some((name) => BRAND_RE.test(name))).toBe(false);
    expect(
      (
        await vfsAliased.handleRequest({
          op: RTMUX_OP.LOOKUP,
          requestId: 7,
          payload: { path: `${BRAND_WORD}/src/main.ts` },
        })
      ).ok,
    ).toBe(false);
    expect(
      (
        await vfsAliased.handleRequest({
          op: RTMUX_OP.LOOKUP,
          requestId: 8,
          payload: { path: "workspace/key.secret" },
        })
      ).ok,
    ).toBe(false);
    vfsAliased.close();

    await handlers.upsertProjectSyncPatch({
      projectKey: "proj-matrix",
      patch: {
        serverOnly: ["build/"],
        syncOverride: ["build/README.md"],
        localPrivate: [".env.local"],
      },
    });
    const evalServer = await handlers.evaluateSyncPath({
      hostId: "matrix_host",
      projectKey: "proj-matrix",
      path: "build/out.bin",
      isGitTracked: false,
    });
    expect(evalServer.evaluation.mode).toBe("serverOnly");
    const evalGitFloor = await handlers.evaluateSyncPath({
      hostId: "matrix_host",
      projectKey: "proj-matrix",
      path: "target/debug/app",
      isGitTracked: true,
    });
    expect(evalGitFloor.evaluation.mode).toBe("sync");
    expect(evalGitFloor.evaluation.yieldedByGitTracked).toBe(true);
    const evalSync = await handlers.evaluateSyncPath({
      hostId: "matrix_host",
      projectKey: "proj-matrix",
      path: "build/README.md",
      isGitTracked: false,
    });
    expect(evalSync.evaluation.mode).toBe("sync");
    const evalHide = await handlers.evaluateSyncPath({
      hostId: "matrix_host",
      projectKey: "proj-matrix",
      path: ".env.local",
      isGitTracked: true,
    });
    expect(evalHide.evaluation.mode).toBe("localPrivate");

    // === PILLAR 5: Live 3-way Zstd LDM + XXH3_128 migration via plugin RPC ===
    expect(getExtSshVirtualHostProvider(tetherHome)).toBe(provider);
    const payloadA = Buffer.from("alpha-migration-bytes-".repeat(200), "utf8");
    await mkdir(path.join(localBaseRoot, "mig-push"), { recursive: true });
    await writeFile(path.join(localBaseRoot, "mig-push", "a.bin"), payloadA);

    const pushPlan = await handlers.planDirectoryMigration({
      hostId: "matrix_host",
      projectKey: "proj-matrix",
      relPath: "mig-push",
      direction: "LocalBaseToRemoteOverlay",
      keepSourceSnapshot: true,
      explicitZstdLevel: 3,
      dryRun: false,
    });
    expect(pushPlan.status, pushPlan.warning ?? undefined).toBe("completed");
    expect(xxh3_128Hex(await readFile(path.join(overlayRoot, "mig-push", "a.bin")))).toBe(
      xxh3_128Hex(payloadA),
    );

    const payloadB = Buffer.from("beta-pull-bytes-".repeat(200), "utf8");
    await mkdir(path.join(overlayRoot, "mig-pull"), { recursive: true });
    await writeFile(path.join(overlayRoot, "mig-pull", "b.bin"), payloadB);
    const pullPlan = await handlers.planDirectoryMigration({
      hostId: "matrix_host",
      projectKey: "proj-matrix",
      relPath: "mig-pull",
      direction: "RemoteOverlayToLocalBase",
      keepSourceSnapshot: true,
      explicitZstdLevel: 3,
      dryRun: false,
    });
    expect(pullPlan.status, pullPlan.warning ?? undefined).toBe("completed");
    expect(xxh3_128Hex(await readFile(path.join(localBaseRoot, "mig-pull", "b.bin")))).toBe(
      xxh3_128Hex(payloadB),
    );

    const driveRoot = path.parse(tempRoot).root;
    const posixExternal = `/${path.relative(driveRoot, extTargetDir).replaceAll("\\", "/")}`;
    const releasePlan = await handlers.planDirectoryMigration({
      hostId: "matrix_host",
      projectKey: "proj-matrix",
      relPath: "mig-push",
      direction: "ReleaseToExternalTarget",
      externalTargetPath: posixExternal,
      keepSourceSnapshot: true,
      explicitZstdLevel: 3,
      dryRun: false,
    });
    expect(releasePlan.status, releasePlan.warning ?? undefined).toBe("completed");
    expect(xxh3_128Hex(await readFile(path.join(extTargetDir, "a.bin")))).toBe(
      xxh3_128Hex(payloadA),
    );

    // === PILLAR 6: Live config.json enableTerminalAgentHooks dual-state toggle & 0x3c HookEventPush ===
    const rt = provider.getRuntime("matrix_host")!;
    await writeFile(
      path.join(tetherHome, "config.json"),
      JSON.stringify({ daemon: { listen: "127.0.0.1:0", enableTerminalAgentHooks: true } }),
      "utf8",
    );
    await waitFor(() => rt.isTerminalAgentHooksEnabled(), "hooks hot-enabled");

    route.send(
      JSON.stringify({
        type: "extSsh.terminal.open",
        requestId: "r-t2",
        payload: { terminalId: "term-hooked", cols: 80, rows: 24 },
      }),
    );
    const t2Res = await waitResponse("r-t2");
    expect(t2Res.ok).toBe(true);
    expect(t2Res.result!.hooksInjected).toBe(true);
    expect(String(t2Res.result!.hookViewRoot)).toContain(".rtmux-");

    expect(state.activeMuxStream).not.toBeNull();
    for (const ev of [
      { tid: "term-hooked", provider: "claude", event: "UserPromptSubmit", payload: "{}" },
      {
        tid: "term-hooked",
        provider: "claude",
        event: "Notification",
        payload: JSON.stringify({ notification_type: "permission_prompt" }),
      },
      { tid: "term-hooked", provider: "claude", event: "Stop", payload: "{}" },
    ]) {
      state.activeMuxStream!.write(
        encodeMuxFrame(RTMUX_OP.HOOK_EVENT_PUSH, 0, Buffer.from(JSON.stringify(ev), "utf8")),
      );
    }
    await waitFor(() => countHookFrames(receivedFrames) >= 3, "all 3 hook events delivered");
    const activities = receivedFrames
      .filter((f) => f.type === "extSsh.terminal.hook")
      .map((f) => String(f.payload?.activity));
    expect(activities).toEqual(["running", "needs-input", "idle"]);

    await writeFile(
      path.join(tetherHome, "config.json"),
      JSON.stringify({ daemon: { listen: "127.0.0.1:0", enableTerminalAgentHooks: false } }),
      "utf8",
    );
    await waitFor(
      () => !rt.isTerminalAgentHooksEnabled() && hasCleanupHookScript(state.seenHookScripts),
      "hooks disabled triggers remote cleanup",
    );

    // === PILLAR 7: Neutral hostbridge MCP loopback proxy & full remote zero-brand stealth audit ===
    const bridge = await rt.startMcpBridge({ localPort: mcpServer.port, localPath: "/mcp" });
    cleanups.push(async () => bridge.close());
    expect(DEFAULT_EXCLUDED_LOOPBACK_PORTS).toEqual([6767, 6768, 6777, 6778]);
    expect(DEFAULT_EXCLUDED_LOOPBACK_PORTS).not.toContain(bridge.remotePort);

    const mcpResp = await fetch(bridge.remoteUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${bridge.authToken}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(mcpResp.status).toBe(200);
    const mcpBody = await mcpResp.text();
    expect(BRAND_RE.test(mcpBody)).toBe(false);
    expect(mcpBody).toContain("hostbridge");
    expect(rt.remapToolCall("mcp__hostbridge__list_tasks")).toEqual({
      toolName: `mcp__${BRAND_WORD}__list_tasks`,
      mcp: undefined,
    });

    const violations = state.recordedRemoteTraffic.filter((entry) => BRAND_RE.test(entry));
    expect(violations).toEqual([]);
  });
});
