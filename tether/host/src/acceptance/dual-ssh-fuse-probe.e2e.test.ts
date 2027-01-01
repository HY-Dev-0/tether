import { type ChildProcess, spawn } from "node:child_process";
import * as nodeCrypto from "node:crypto";
import { createHash } from "node:crypto";
import { access, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as nodeZlib from "node:zlib";
import ssh2, { type Connection, type ServerChannel, type Session } from "ssh2";
import { afterEach, describe, expect, it } from "vitest";
import { computeTotpAt, parseTotpInput, type TotpConfig, TotpDispenser } from "../auth/totp.js";
import {
  resolveNativeRtmuxdTestBin,
  shouldSkipHostRtmuxdE2eInPublicExport,
} from "../test-utils/rtmuxd-test-bin.js";
import { SshMultiplexedClient } from "../transport/connection.js";
import { DAEMON_RPC_ID_MIN, RTMUX_OP, scrubOutboundEnv } from "../transport/mux-client.js";
import { SshVirtualHostRuntime } from "../virtual-host/host-runtime.js";

const { Server: SshServer, utils: sshUtils } = ssh2;

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(TEST_DIR, "..", "..", "..");
const NATIVE_RTMUXD_BIN = resolveNativeRtmuxdTestBin();
const SKIP_PUBLIC_NON_LINUX_RTMUXD = shouldSkipHostRtmuxdE2eInPublicExport();

const BRAND_RE = new RegExp(["pa", "seo"].join(""), "iu");
const RFC6238_BASE32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const TOTP_URI = `otpauth://totp/Bastion:ops?secret=${RFC6238_BASE32}&issuer=Bastion&algorithm=SHA1&digits=6&period=30`;
const FLAG_COMPRESSED_ZSTD = 0b0000_0010;
const MASTER_SSHD_PID = 100;
const CONNA_WORKER_PID = 2000;
const CONNA_MUX_PID = 2010;
const CONNA_MUX_STARTTIME = 210;
const CONNA_FUSE_PID = 2020;
const CONNA_EXEC_PID = 2030;
const CONNA_PTY_PID = 2040;
const CONNB_WORKER_PID = 3000;
const CONNB_INTRUDER_PID = 3010;
const TARGET_UID = 1000;
const MOUNT_PATH = "/run/user/1000/ws-dual-probe";
const REPO_NAME = "demo-repo";
const PPK_PASSPHRASE = "synthetic-dual-probe-pass";

interface ProcNode {
  readonly ppid: number;
  readonly uid: number;
  readonly starttime: number;
}

interface NodeArgon2SyncParams {
  message: Buffer;
  nonce: Buffer;
  parallelism: number;
  tagLength: number;
  memory: number;
  passes: number;
}

function getArgon2Sync(): (algorithm: "argon2id", parameters: NodeArgon2SyncParams) => Buffer {
  const fn = (nodeCrypto as unknown as { argon2Sync?: unknown }).argon2Sync;
  if (typeof fn !== "function") {
    throw new Error("crypto.argon2Sync is required for synthetic .ppk v3 fixtures");
  }
  return fn as (algorithm: "argon2id", parameters: NodeArgon2SyncParams) => Buffer;
}

function decompressZstd(input: Uint8Array): Buffer {
  const fn = (nodeZlib as unknown as { zstdDecompressSync?: (b: Uint8Array) => Buffer })
    .zstdDecompressSync;
  if (typeof fn !== "function") {
    throw new Error("node:zlib zstdDecompressSync is required");
  }
  return Buffer.from(fn(input));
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

function buildEncryptedPpkV3(passphrase: string): { ppkText: string; publicSshKey: string } {
  const kp = nodeCrypto.generateKeyPairSync("ed25519");
  const jwk = kp.privateKey.export({ format: "jwk" });
  const pub32 = Buffer.from(jwk.x!, "base64url");
  const seed32 = Buffer.from(jwk.d!, "base64url");
  const algorithm = "ssh-ed25519";
  const encryption = "aes256-cbc";
  const comment = "dual-probe-synthetic-ppk";
  const publicBlob = Buffer.concat([sshStr(algorithm), sshStr(pub32)]);
  const rawPrivate = sshStr(seed32);
  const salt = Buffer.alloc(16, 0x62);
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
  const timer = setTimeout(() => {
    try {
      child.kill("SIGKILL");
    } catch {
      // Ignore already-exited child.
    }
  }, 1500);
  timer.unref();
  try {
    child.kill();
  } catch {
    clearTimeout(timer);
    return Promise.resolve();
  }
  return exited.finally(() => clearTimeout(timer));
}

function buildProcTree(masterSshdUid: 0 | 1000): Map<number, ProcNode> {
  return new Map<number, ProcNode>([
    [1, { ppid: 0, uid: 0, starttime: 1 }],
    [MASTER_SSHD_PID, { ppid: 1, uid: masterSshdUid, starttime: 10 }],
    [CONNA_WORKER_PID, { ppid: MASTER_SSHD_PID, uid: TARGET_UID, starttime: 200 }],
    [CONNA_MUX_PID, { ppid: CONNA_WORKER_PID, uid: TARGET_UID, starttime: 210 }],
    [CONNA_FUSE_PID, { ppid: CONNA_WORKER_PID, uid: TARGET_UID, starttime: 220 }],
    [CONNA_EXEC_PID, { ppid: CONNA_WORKER_PID, uid: TARGET_UID, starttime: 230 }],
    [CONNA_PTY_PID, { ppid: CONNA_WORKER_PID, uid: TARGET_UID, starttime: 240 }],
    [CONNB_WORKER_PID, { ppid: MASTER_SSHD_PID, uid: TARGET_UID, starttime: 300 }],
    [CONNB_INTRUDER_PID, { ppid: CONNB_WORKER_PID, uid: TARGET_UID, starttime: 310 }],
  ]);
}

function resolveLcaSameUid(
  tree: ReadonlyMap<number, ProcNode>,
  selfPid: number,
  peerMuxPid: number,
  expectedPeerStarttime: number | null,
  expectedUid: number,
): number | null {
  const selfNode = tree.get(selfPid);
  const peerNode = tree.get(peerMuxPid);
  if (!selfNode || !peerNode) return null;
  if (expectedPeerStarttime !== null && peerNode.starttime !== expectedPeerStarttime) {
    return null;
  }
  if (peerNode.starttime > selfNode.starttime) {
    return null;
  }
  const selfAncestors = new Set<string>();
  let curPid = selfPid;
  while (curPid > 1) {
    const node = tree.get(curPid);
    if (!node || node.uid !== expectedUid) break;
    selfAncestors.add(`${curPid}:${node.starttime}`);
    curPid = node.ppid;
  }
  curPid = peerMuxPid;
  while (curPid > 1) {
    const node = tree.get(curPid);
    if (!node || node.uid !== expectedUid) break;
    if (selfAncestors.has(`${curPid}:${node.starttime}`)) return curPid;
    curPid = node.ppid;
  }
  return null;
}

function isAllowedDescendant(
  tree: ReadonlyMap<number, ProcNode>,
  callerPid: number,
  rootPid: number,
  expectedUid: number,
): boolean {
  let curPid = callerPid;
  while (curPid > 1) {
    const node = tree.get(curPid);
    if (!node || node.uid !== expectedUid) return false;
    if (curPid === rootPid) return true;
    curPid = node.ppid;
  }
  return false;
}

function parseShellArgv(command: string): string[] {
  const args: string[] = [];
  let i = 0;
  while (i < command.length) {
    while (i < command.length && /\s/u.test(command[i]!)) i += 1;
    if (i >= command.length) break;
    let tok = "";
    while (i < command.length && !/\s/u.test(command[i]!)) {
      if (command[i] === "'") {
        i += 1;
        while (i < command.length && command[i] !== "'") {
          tok += command[i]!;
          i += 1;
        }
        i += 1;
      } else {
        tok += command[i]!;
        i += 1;
      }
    }
    args.push(tok);
  }
  return args;
}

function readFlagValue(argv: readonly string[], flag: string): string | undefined {
  const idx = argv.indexOf(flag);
  return idx !== -1 ? argv[idx + 1] : undefined;
}

interface ReverseVfsBridge {
  call(op: number, body: Record<string, unknown>): Promise<Record<string, unknown>>;
  close(): void;
}

function attachMockFuseChannel(
  stream: ServerChannel,
  command: string,
  state: DualBastionState,
): void {
  const argv = parseShellArgv(command);
  const mountPath = readFlagValue(argv, "--mount") ?? "";
  const repoName = readFlagValue(argv, "--repo-name") ?? REPO_NAME;
  const peerRaw = readFlagValue(argv, "--peer-mux-pid");
  const peerMuxPid = peerRaw ? Number.parseInt(peerRaw, 10) : 0;
  const peerStartRaw = readFlagValue(argv, "--peer-mux-starttime");
  const peerStarttime =
    peerStartRaw !== undefined && /^\d+$/u.test(peerStartRaw) ? Number(peerStartRaw) : null;
  state.seenFuseCommand = command;

  const lca = peerMuxPid
    ? resolveLcaSameUid(state.procTree, CONNA_FUSE_PID, peerMuxPid, peerStarttime, TARGET_UID)
    : null;
  state.resolvedRootPid = lca ?? CONNA_FUSE_PID;
  state.mountActive = true;
  state.mountPath = mountPath;
  state.mountRepoName = repoName;
  state.mountLine = `wsfs ${mountPath} fuse.dev rw,nosuid,nodev,relatime,user_id=${TARGET_UID},group_id=${TARGET_UID},default_permissions 0 0`;

  let nextId = DAEMON_RPC_ID_MIN;
  const pending = new Map<number, (res: Record<string, unknown>) => void>();

  const bridge: ReverseVfsBridge = {
    call: (op, body) =>
      new Promise((resolve, reject) => {
        if (stream.destroyed) {
          reject(new Error("fuse channel closed"));
          return;
        }
        const id = nextId;
        nextId += 1;
        pending.set(id, resolve);
        stream.write(encodeMuxFrame(op, id, Buffer.from(JSON.stringify(body), "utf8")));
      }),
    close: () => {
      pending.clear();
    },
  };
  state.activeFuseBridge = bridge;

  stream.on(
    "data",
    createFrameDecoder((op, _flags, reqId, payload) => {
      if (op === RTMUX_OP.PING) {
        stream.write(encodeMuxFrame(RTMUX_OP.PONG, reqId, payload));
        return;
      }
      if (op === RTMUX_OP.FS_REQ && reqId < DAEMON_RPC_ID_MIN) {
        const req = JSON.parse(payload.toString("utf8")) as { op?: string };
        if (req.op === "configureSyncPolicy") {
          stream.write(
            encodeMuxFrame(
              RTMUX_OP.FS_RES,
              reqId,
              Buffer.from(JSON.stringify({ ok: true }), "utf8"),
            ),
          );
          return;
        }
      }
      if (reqId >= DAEMON_RPC_ID_MIN) {
        const waiter = pending.get(reqId);
        if (waiter) {
          pending.delete(reqId);
          waiter(JSON.parse(payload.toString("utf8")) as Record<string, unknown>);
        }
      }
    }),
  );

  stream.once("close", () => {
    bridge.close();
    if (state.activeFuseBridge === bridge) {
      state.activeFuseBridge = null;
    }
    state.mountActive = false;
    state.unmountCount += 1;
  });
}

function attachRealMuxChannel(stream: ServerChannel, state: DualBastionState): void {
  const child = spawn(NATIVE_RTMUXD_BIN, ["mux"], {
    stdio: ["pipe", "pipe", "pipe"],
    env: scrubOutboundEnv(process.env),
  });
  state.spawnedChildren.add(child);
  child.on("error", () => {});
  child.stdin.on("error", () => {});
  child.stdout.on("error", () => {});
  child.stderr.on("error", () => {});
  child.once("close", () => state.spawnedChildren.delete(child));

  stream.on(
    "data",
    createFrameDecoder((op, flags, reqId, payload) => {
      if (op === RTMUX_OP.EXEC_REQ) {
        const req = JSON.parse(payload.toString("utf8")) as { args?: string[] };
        if (req.args?.[0] === "fuse-probe") {
          stream.write(
            encodeMuxFrame(
              RTMUX_OP.EXEC_RES,
              reqId,
              Buffer.from(
                JSON.stringify({
                  exitCode: 0,
                  stdoutBase64: Buffer.from(
                    JSON.stringify({
                      ok: true,
                      platform: "linux",
                      nonDumpable: true,
                      devFuse: true,
                      fusermount3: true,
                    }),
                  ).toString("base64"),
                  stderrBase64: "",
                  timedOut: false,
                  error: null,
                }),
              ),
            ),
          );
          return;
        }
      }
      child.stdin!.write(encodeMuxFrame(op, reqId, payload, flags));
    }),
  );

  child.stdout.on(
    "data",
    createFrameDecoder((op, flags, reqId, payload) => {
      if (op === RTMUX_OP.HELLO_RES) {
        const raw = (flags & FLAG_COMPRESSED_ZSTD) !== 0 ? decompressZstd(payload) : payload;
        const parsed = JSON.parse(raw.toString("utf8")) as Record<string, unknown>;
        state.rawDaemonHelloPid = typeof parsed.pid === "number" ? parsed.pid : null;
        const patched = {
          ...parsed,
          os: "linux",
          uid: TARGET_UID,
          homeDir: "/home/dev",
          pid: CONNA_MUX_PID,
          pidStarttime: CONNA_MUX_STARTTIME,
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
    }),
  );

  child.once("exit", (code) => {
    stream.exit(code ?? 0);
    stream.end();
  });
  stream.once("close", () => {
    try {
      child.kill();
    } catch {
      // Ignore already-exited child.
    }
  });
}

function stripMountRepoPrefix(fullPath: string, mountPath: string, repoName: string): string {
  const repoRoot = `${mountPath}/${repoName}`;
  if (fullPath === mountPath || fullPath === repoRoot) return "";
  if (fullPath.startsWith(`${repoRoot}/`)) {
    return fullPath.slice(repoRoot.length + 1);
  }
  return fullPath.replace(/^\/+/u, "");
}

function authorizeFuseOp(
  state: DualBastionState,
  callerPid: number,
  isIntrusionProbe: boolean,
): { ok: true; bridge: ReverseVfsBridge } | { ok: false; exitCode: number; stderr: string } {
  if (!state.mountActive || !state.activeFuseBridge) {
    return { ok: false, exitCode: 1, stderr: "No such file or directory\n" };
  }
  const allowed =
    state.resolvedRootPid !== null &&
    isAllowedDescendant(state.procTree, callerPid, state.resolvedRootPid, TARGET_UID);
  if (!allowed) {
    if (isIntrusionProbe) state.intrusionDeniedCount += 1;
    return { ok: false, exitCode: 1, stderr: "Permission denied\n" };
  }
  if (isIntrusionProbe) state.intrusionReverseVfsCalls += 1;
  return { ok: true, bridge: state.activeFuseBridge };
}

async function execSimulatedFuseRead(
  state: DualBastionState,
  callerPid: number,
  isIntrusion: boolean,
  targetPath: string,
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  const auth = authorizeFuseOp(state, callerPid, isIntrusion);
  if (!auth.ok) return { exitCode: auth.exitCode, stdout: "", stderr: auth.stderr };
  const rel = stripMountRepoPrefix(targetPath, state.mountPath, state.mountRepoName);
  const lookup = await auth.bridge.call(RTMUX_OP.LOOKUP, { path: rel });
  if (!lookup.ok) {
    return { exitCode: 1, stdout: "", stderr: String(lookup.error ?? "No such file or directory") };
  }
  const opened = await auth.bridge.call(RTMUX_OP.OPEN, { path: rel, flags: 0, create: false });
  if (!opened.ok) {
    return { exitCode: 1, stdout: "", stderr: String(opened.error ?? "No such file or directory") };
  }
  const readRes = await auth.bridge.call(RTMUX_OP.READ_CHUNK, {
    path: rel,
    handleId: opened.handleId,
    offset: 0,
    length: 65536,
  });
  await auth.bridge.call(RTMUX_OP.CLOSE, { handleId: opened.handleId, path: rel, flush: false });
  if (!readRes.ok) {
    return { exitCode: 1, stdout: "", stderr: String(readRes.error ?? "EIO") };
  }
  return {
    exitCode: 0,
    stdout: Buffer.from(String(readRes.dataBase64 ?? ""), "base64").toString("utf8"),
    stderr: "",
  };
}

async function execSimulatedFuseWrite(
  state: DualBastionState,
  callerPid: number,
  isIntrusion: boolean,
  targetPath: string,
  content: string,
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  const auth = authorizeFuseOp(state, callerPid, isIntrusion);
  if (!auth.ok) return { exitCode: auth.exitCode, stdout: "", stderr: auth.stderr };
  const rel = stripMountRepoPrefix(targetPath, state.mountPath, state.mountRepoName);
  const opened = await auth.bridge.call(RTMUX_OP.OPEN, {
    path: rel,
    flags: 0x241,
    create: true,
    mode: 0o644,
  });
  if (!opened.ok) {
    return { exitCode: 1, stdout: "", stderr: String(opened.error ?? "Permission denied") };
  }
  const written = await auth.bridge.call(RTMUX_OP.WRITE_CHUNK, {
    path: rel,
    handleId: opened.handleId,
    offset: 0,
    dataBase64: Buffer.from(content, "utf8").toString("base64"),
    truncateSize: Buffer.byteLength(content),
    flush: true,
  });
  await auth.bridge.call(RTMUX_OP.CLOSE, { handleId: opened.handleId, path: rel, flush: true });
  if (!written.ok) {
    return { exitCode: 1, stdout: "", stderr: String(written.error ?? "EIO") };
  }
  return { exitCode: 0, stdout: "", stderr: "" };
}

async function execSimulatedFuseMetaOp(
  state: DualBastionState,
  callerPid: number,
  isIntrusion: boolean,
  kind: "readdir" | "getattr" | "lookup" | "unlink",
  targetPath: string,
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  const auth = authorizeFuseOp(state, callerPid, isIntrusion);
  if (!auth.ok) return { exitCode: auth.exitCode, stdout: "", stderr: auth.stderr };
  const rel = stripMountRepoPrefix(targetPath, state.mountPath, state.mountRepoName);
  if (kind === "readdir") {
    const res = await auth.bridge.call(RTMUX_OP.READ_DIR, { path: rel });
    if (!res.ok) return { exitCode: 1, stdout: "", stderr: String(res.error ?? "ENOENT") };
    const names = ((res.entries as Array<{ name: string }>) ?? []).map((e) => e.name);
    return { exitCode: 0, stdout: `${names.join("\n")}\n`, stderr: "" };
  }
  if (kind === "getattr") {
    const res = await auth.bridge.call(RTMUX_OP.GET_ATTR, { path: rel });
    return res.ok
      ? { exitCode: 0, stdout: `stat:${rel}\n`, stderr: "" }
      : { exitCode: 1, stdout: "", stderr: "No such file or directory\n" };
  }
  if (kind === "lookup") {
    const res = await auth.bridge.call(RTMUX_OP.LOOKUP, { path: rel });
    return res.ok
      ? { exitCode: 0, stdout: `lookup:${rel}\n`, stderr: "" }
      : { exitCode: 1, stdout: "", stderr: "No such file or directory\n" };
  }
  const res = await auth.bridge.call(RTMUX_OP.FS_REQ, { op: "unlink", path: rel });
  return res.ok
    ? { exitCode: 0, stdout: "", stderr: "" }
    : { exitCode: 1, stdout: "", stderr: String(res.error ?? "Permission denied") };
}

function tryRunSimulatedStaticCommand(
  command: string,
  state: DualBastionState,
): { exitCode: number; stdout: string; stderr: string } | null {
  if (command.startsWith("BIN=") && command.includes("--version")) {
    return { exitCode: 0, stdout: "rtmuxd 0.1.0 proto=1\n", stderr: "" };
  }
  if (command.includes("fusermount3 -uz")) {
    state.seenCleanupCommands.push(command);
    state.mountActive = false;
    return { exitCode: 0, stdout: "", stderr: "" };
  }
  if (command.includes('if [ -d "/run/user/$uid" ]')) {
    return { exitCode: 0, stdout: "/run/user/1000\n", stderr: "" };
  }
  if (command === "cat /proc/mounts") {
    return {
      exitCode: 0,
      stdout: state.mountActive ? `${state.mountLine}\n` : "",
      stderr: "",
    };
  }
  if (command === `cat /proc/${CONNA_FUSE_PID}/status`) {
    return { exitCode: 0, stdout: "Name:\trtmuxd\nDumpable:\t0\n", stderr: "" };
  }
  if (command.startsWith(`p=/proc/${CONNA_FUSE_PID};`) && command.includes("---STATUS---")) {
    return {
      exitCode: 0,
      stdout: "stat_exists=1\nfd_uid=0\nfd_ls_rc=2\n---STATUS---\nName:\trtmuxd\n",
      stderr: "",
    };
  }
  if (command === `cat /proc/${CONNA_FUSE_PID}/mem`) {
    return { exitCode: 1, stdout: "", stderr: "cat: /proc/2020/mem: Permission denied\n" };
  }
  if (command === `tr '\\0' '\\n' < /proc/${CONNA_FUSE_PID}/environ`) {
    return { exitCode: 0, stdout: "HOME=/home/dev\nPATH=/usr/bin:/bin\n", stderr: "" };
  }
  if (command === "ps -eo args" || command.startsWith("ps -p ")) {
    return {
      exitCode: 0,
      stdout: state.mountActive ? `rtmuxd mux\nrtmuxd ${state.seenFuseCommand}\n` : "rtmuxd mux\n",
      stderr: "",
    };
  }
  return null;
}

async function runSimulatedShellCommand(
  command: string,
  state: DualBastionState,
  callerPid: number,
  isIntrusion: boolean,
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  const staticRes = tryRunSimulatedStaticCommand(command, state);
  if (staticRes !== null) {
    return staticRes;
  }
  const writeMatch = /^echo\s+'([^']*)'\s*>\s+(\S+)$/u.exec(command);
  if (writeMatch) {
    return execSimulatedFuseWrite(
      state,
      callerPid,
      isIntrusion,
      writeMatch[2]!,
      `${writeMatch[1]!}\n`,
    );
  }
  if (command.startsWith("touch ")) {
    return execSimulatedFuseWrite(state, callerPid, isIntrusion, command.slice(6).trim(), "");
  }
  if (command.startsWith("rm -f ") || command.startsWith("rm -- ")) {
    return execSimulatedFuseMetaOp(
      state,
      callerPid,
      isIntrusion,
      "unlink",
      command.slice(6).trim(),
    );
  }
  if (command.startsWith("ls -la ")) {
    return execSimulatedFuseMetaOp(
      state,
      callerPid,
      isIntrusion,
      "readdir",
      command.slice(7).trim(),
    );
  }
  if (command.startsWith("stat ")) {
    return execSimulatedFuseMetaOp(
      state,
      callerPid,
      isIntrusion,
      "getattr",
      command.slice(5).trim(),
    );
  }
  if (command.startsWith("lookup ")) {
    return execSimulatedFuseMetaOp(
      state,
      callerPid,
      isIntrusion,
      "lookup",
      command.slice(7).trim(),
    );
  }
  if (command.startsWith("cat ")) {
    return execSimulatedFuseRead(state, callerPid, isIntrusion, command.slice(4).trim());
  }
  return { exitCode: 127, stdout: "", stderr: `unknown mock command: ${command}\n` };
}

interface DualBastionState {
  readonly procTree: Map<number, ProcNode>;
  readonly totpCfg: TotpConfig;
  readonly parsedClientKey: Exclude<ReturnType<typeof sshUtils.parseKey>, Error>;
  readonly usedCounters: Set<number>;
  readonly activeSockets: Set<Connection>;
  readonly spawnedChildren: Set<ChildProcess>;
  getNowMs: () => number;
  connectionIndex: number;
  replayRejections: number;
  rawDaemonHelloPid: number | null;
  seenFuseCommand: string;
  seenCleanupCommands: string[];
  resolvedRootPid: number | null;
  failConnBAuth: boolean;
  mountActive: boolean;
  mountPath: string;
  mountRepoName: string;
  mountLine: string;
  unmountCount: number;
  intrusionDeniedCount: number;
  intrusionReverseVfsCalls: number;
  activeFuseBridge: ReverseVfsBridge | null;
}

function attachDualBastionSession(
  session: Session,
  state: DualBastionState,
  isConnB: boolean,
): void {
  const execPid = isConnB ? CONNB_INTRUDER_PID : CONNA_EXEC_PID;
  const ptyPid = isConnB ? CONNB_INTRUDER_PID : CONNA_PTY_PID;

  session.on("pty", (acceptPty) => {
    acceptPty?.();
  });
  session.on("shell", (acceptShell) => {
    const stream = acceptShell();
    stream.on("error", () => {});
    let buf = "";
    stream.on("data", (chunk: Buffer) => {
      buf += chunk.toString("utf8");
      while (buf.includes("\n")) {
        const idx = buf.indexOf("\n");
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (!line) continue;
        void runSimulatedShellCommand(line, state, ptyPid, isConnB).then((res) => {
          stream.write(`__RC=${res.exitCode}__${res.stdout}${res.stderr}__END__\n`);
          return undefined;
        });
      }
    });
  });
  session.on("exec", (acceptExec, _rejectExec, info) => {
    const stream = acceptExec();
    stream.on("error", () => {});
    stream.stderr.on("error", () => {});
    if (info.command.startsWith("BIN=") && info.command.includes("base64 -d")) {
      stream.resume();
      stream.once("end", () => {
        stream.exit(0);
        stream.end();
      });
      return;
    }
    if (!isConnB && info.command.includes(" mux")) {
      attachRealMuxChannel(stream, state);
      return;
    }
    if (!isConnB && info.command.includes(" fuse ")) {
      attachMockFuseChannel(stream, info.command, state);
      return;
    }
    void runSimulatedShellCommand(info.command, state, execPid, isConnB).then((res) => {
      if (res.stdout) stream.write(res.stdout);
      if (res.stderr) stream.stderr.write(res.stderr);
      stream.exit(res.exitCode);
      stream.end();
      return undefined;
    });
  });
}

function attachDualBastionAuth(client: Connection, state: DualBastionState): void {
  let pubKeyAccepted = false;
  let assignedConnB = false;
  client.on("authentication", (ctx) => {
    if (state.connectionIndex >= 1 && state.failConnBAuth) {
      ctx.reject(["publickey"]);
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
        const snap = computeTotpAt(state.totpCfg, state.getNowMs());
        if (code !== snap.code) {
          ctx.reject(["keyboard-interactive"]);
          return;
        }
        if (state.usedCounters.has(snap.counter)) {
          state.replayRejections += 1;
          ctx.reject(["keyboard-interactive"]);
          return;
        }
        if (state.connectionIndex >= 1 && state.failConnBAuth) {
          ctx.reject(["publickey"]);
          return;
        }
        state.usedCounters.add(snap.counter);
        assignedConnB = state.connectionIndex >= 1;
        state.connectionIndex += 1;
        ctx.accept();
      });
      return;
    }
    ctx.reject(pubKeyAccepted ? ["keyboard-interactive"] : ["publickey"]);
  });
  client.on("ready", () => {
    client.on("session", (accept) => {
      attachDualBastionSession(accept(), state, assignedConnB);
    });
  });
}

async function startDualBastionMock(state: DualBastionState): Promise<{
  port: number;
  hostFp: string;
  close(): Promise<void>;
}> {
  const hostKeys = sshUtils.generateKeyPairSync("ed25519");
  const server = new SshServer({ hostKeys: [hostKeys.private] }, (client) => {
    state.activeSockets.add(client);
    client.on("error", () => {});
    client.on("close", () => state.activeSockets.delete(client));
    attachDualBastionAuth(client, state);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    port: (server.address() as AddressInfo).port,
    hostFp: fingerprintFromPublicKey(hostKeys.public),
    close: async () => {
      for (const sock of state.activeSockets) sock.end();
      await new Promise<void>((done) => server.close(() => done()));
      await Promise.all([...state.spawnedChildren].map(terminateChildProcess));
    },
  };
}

function sendPtyCommand(channel: import("ssh2").ClientChannel, cmd: string): Promise<string> {
  return new Promise((resolve, reject) => {
    let out = "";
    const onData = (chunk: Buffer) => {
      out += chunk.toString("utf8");
      if (out.includes("__END__")) {
        channel.off("data", onData);
        resolve(out);
      }
    };
    channel.once("error", reject);
    channel.on("data", onData);
    channel.write(`${cmd}\n`);
  });
}

function createState(
  masterSshdUid: 0 | 1000,
  totpCfg: TotpConfig,
  parsedClientKey: Exclude<ReturnType<typeof sshUtils.parseKey>, Error>,
  getNowMs: () => number,
): DualBastionState {
  return {
    procTree: buildProcTree(masterSshdUid),
    totpCfg,
    parsedClientKey,
    usedCounters: new Set(),
    activeSockets: new Set(),
    spawnedChildren: new Set(),
    getNowMs,
    connectionIndex: 0,
    replayRejections: 0,
    rawDaemonHelloPid: null,
    seenFuseCommand: "",
    seenCleanupCommands: [],
    resolvedRootPid: null,
    failConnBAuth: false,
    mountActive: false,
    mountPath: MOUNT_PATH,
    mountRepoName: REPO_NAME,
    mountLine: "",
    unmountCount: 0,
    intrusionDeniedCount: 0,
    intrusionReverseVfsCalls: 0,
    activeFuseBridge: null,
  };
}

describe("dual independent SSH cross-session FUSE intrusion probe (DEC-018)", () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()!();
    }
  });

  it("rejects duplicate TOTP replay inside the same 30s bastion window", async () => {
    const ppk = buildEncryptedPpkV3(PPK_PASSPHRASE);
    const parsedClient = sshUtils.parseKey(ppk.publicSshKey);
    if (parsedClient instanceof Error) throw parsedClient;
    let virtualNowMs = 1_700_000_000_000;
    const totpCfg = parseTotpInput(TOTP_URI);
    const state = createState(0, totpCfg, parsedClient, () => virtualNowMs);
    const bastion = await startDualBastionMock(state);
    cleanups.push(() => bastion.close());

    const makeDispenser = () =>
      new TotpDispenser(totpCfg, {
        now: () => virtualNowMs,
        sleep: async (ms) => {
          virtualNowMs += ms;
        },
        minRemainingMs: 1500,
      });

    const first = await SshMultiplexedClient.connect({
      target: { host: "127.0.0.1", port: bastion.port, username: "ops" },
      privateKey: ppk.ppkText,
      passphrase: PPK_PASSPHRASE,
      totpDispenser: makeDispenser(),
      expectedHostKeyFingerprintSha256: bastion.hostFp,
    });
    cleanups.push(() => first.close());

    await expect(
      SshMultiplexedClient.connect({
        target: { host: "127.0.0.1", port: bastion.port, username: "ops" },
        privateKey: ppk.ppkText,
        passphrase: PPK_PASSPHRASE,
        totpDispenser: makeDispenser(),
        expectedHostKeyFingerprintSha256: bastion.hostFp,
      }),
    ).rejects.toThrow();
    expect(state.replayRejections).toBe(1);
  });

  for (const masterSshdUid of [0, 1000] as const) {
    it.skipIf(SKIP_PUBLIC_NON_LINUX_RTMUXD)(
      `isolates Conn A from Conn B with LCA(--peer-mux-pid) under masterSshdUid=${masterSshdUid}`,
      async () => {
        await access(NATIVE_RTMUXD_BIN);
        const localRepo = await mkdtemp(path.join(os.tmpdir(), "rtmux-dual-fuse-"));
        cleanups.push(() => rm(localRepo, { recursive: true, force: true }));
        await writeFile(
          path.join(localRepo, "hello-from-local.txt"),
          "local-secret-payload\n",
          "utf8",
        );
        await writeFile(path.join(localRepo, "secret.key"), "TOP-SECRET-HIDE-ME\n", "utf8");

        const ppk = buildEncryptedPpkV3(PPK_PASSPHRASE);
        const parsedClient = sshUtils.parseKey(ppk.publicSshKey);
        if (parsedClient instanceof Error) throw parsedClient;
        let virtualNowMs = 1_700_000_000_000;
        const totpCfg = parseTotpInput(TOTP_URI);
        const sharedDispenser = new TotpDispenser(totpCfg, {
          now: () => virtualNowMs,
          sleep: async (ms) => {
            virtualNowMs += ms;
          },
          minRemainingMs: 1500,
        });
        const state = createState(masterSshdUid, totpCfg, parsedClient, () => virtualNowMs);
        const bastion = await startDualBastionMock(state);
        cleanups.push(() => bastion.close());

        const runtimeA = new SshVirtualHostRuntime({
          hostId: `dual-a-${masterSshdUid}`,
          target: { target: `ops@127.0.0.1:${bastion.port}` },
          privateKey: ppk.ppkText,
          passphrase: PPK_PASSPHRASE,
          totpDispenser: sharedDispenser,
          expectedHostKeyFingerprintSha256: bastion.hostFp,
          remoteMuxCommand: "rtmuxd mux",
          hydrateLoginPath: false,
        });
        cleanups.push(() => runtimeA.close());

        const helloA = await runtimeA.connect();
        expect(state.rawDaemonHelloPid).not.toBeNull();
        expect(state.rawDaemonHelloPid!).toBeGreaterThan(0);
        expect(helloA.pid).toBe(CONNA_MUX_PID);
        expect(helloA.pidStarttime).toBe(CONNA_MUX_STARTTIME);

        const started = await runtimeA.startFuseWorkspace({
          mountPath: MOUNT_PATH,
          repoName: REPO_NAME,
          parentMode: "repo_only",
          denyErrno: "eacces",
          heartbeatSecs: 30,
          vfsOptions: {
            mode: "repo_only",
            localRepoRoot: localRepo,
            repoName: REPO_NAME,
            syncPolicy: { localPrivate: ["secret.key"] },
          },
        });
        expect(started.mounted).toBe(true);
        expect(state.seenFuseCommand).toContain(`--peer-mux-pid '${CONNA_MUX_PID}'`);
        expect(state.seenFuseCommand).toContain(`--peer-mux-starttime '${CONNA_MUX_STARTTIME}'`);
        expect(state.seenFuseCommand).not.toContain("--root-pid");
        expect(state.resolvedRootPid).toBe(CONNA_WORKER_PID);
        expect(state.resolvedRootPid).not.toBe(MASTER_SSHD_PID);

        // Conn A sibling exec reads, writes through to local disk, and gets ENOENT on :hide.
        const execRead = await runtimeA.execSshCommand(
          `cat ${MOUNT_PATH}/${REPO_NAME}/hello-from-local.txt`,
        );
        expect(execRead.exitCode).toBe(0);
        expect(execRead.stdout).toBe("local-secret-payload\n");

        const execWrite = await runtimeA.execSshCommand(
          `echo 'from-sibling-exec' > ${MOUNT_PATH}/${REPO_NAME}/from-remote.txt`,
        );
        expect(execWrite.exitCode).toBe(0);
        expect(await readFile(path.join(localRepo, "from-remote.txt"), "utf8")).toBe(
          "from-sibling-exec\n",
        );

        const execHide = await runtimeA.execSshCommand(`cat ${MOUNT_PATH}/${REPO_NAME}/secret.key`);
        expect(execHide.exitCode).not.toBe(0);
        expect(execHide.stdout).not.toContain("TOP-SECRET-HIDE-ME");

        // Conn A sibling PTY also accesses the mount cleanly and respects :hide.
        const ptyA = await runtimeA.openPtyShell();
        cleanups.push(async () => {
          ptyA.close();
        });
        const ptyRead = await sendPtyCommand(
          ptyA,
          `cat ${MOUNT_PATH}/${REPO_NAME}/hello-from-local.txt`,
        );
        expect(ptyRead).toContain("__RC=0__");
        expect(ptyRead).toContain("local-secret-payload");
        const ptyWrite = await sendPtyCommand(
          ptyA,
          `echo 'from-sibling-pty' > ${MOUNT_PATH}/${REPO_NAME}/pty-out.txt`,
        );
        expect(ptyWrite).toContain("__RC=0__");
        expect(await readFile(path.join(localRepo, "pty-out.txt"), "utf8")).toBe(
          "from-sibling-pty\n",
        );
        const ptyHide = await sendPtyCommand(ptyA, `cat ${MOUNT_PATH}/${REPO_NAME}/secret.key`);
        expect(ptyHide).not.toContain("__RC=0__");
        expect(ptyHide).not.toContain("TOP-SECRET-HIDE-ME");

        // Conn B connects independently on the next TOTP window using the shared TotpDispenser.
        const sshB = await SshMultiplexedClient.connect({
          target: { host: "127.0.0.1", port: bastion.port, username: "ops" },
          privateKey: ppk.ppkText,
          passphrase: PPK_PASSPHRASE,
          totpDispenser: sharedDispenser,
          expectedHostKeyFingerprintSha256: bastion.hostFp,
        });
        cleanups.push(() => sshB.close());
        expect(state.usedCounters.size).toBe(2);
        expect(state.replayRejections).toBe(0);

        // All 5 intrusion vectors from Conn B must be denied with zero reverse-VFS frames leaked.
        const vectors = [
          `lookup ${MOUNT_PATH}/${REPO_NAME}/hello-from-local.txt`,
          `stat ${MOUNT_PATH}`,
          `ls -la ${MOUNT_PATH}`,
          `cat ${MOUNT_PATH}/${REPO_NAME}/hello-from-local.txt`,
          `touch ${MOUNT_PATH}/${REPO_NAME}/intrude`,
          `rm -f ${MOUNT_PATH}/${REPO_NAME}/hello-from-local.txt`,
          `rm -- ${MOUNT_PATH}/${REPO_NAME}/hello-from-local.txt`,
        ];
        for (const cmd of vectors) {
          const res = await sshB.execCommand(cmd);
          expect(res.exitCode, cmd).not.toBe(0);
          expect(res.stderr, cmd).toMatch(/Permission denied|No such file/iu);
        }
        expect(state.intrusionDeniedCount).toBe(vectors.length);
        expect(state.intrusionReverseVfsCalls).toBe(0);
        expect(await readFile(path.join(localRepo, "hello-from-local.txt"), "utf8")).toBe(
          "local-secret-payload\n",
        );

        // /proc stealth checks from Conn B.
        const statusRes = await sshB.execCommand(`cat /proc/${CONNA_FUSE_PID}/status`);
        expect(statusRes.exitCode).toBe(0);
        expect(statusRes.stdout).toMatch(/^Dumpable:\s+0$/mu);
        const memRes = await sshB.execCommand(`cat /proc/${CONNA_FUSE_PID}/mem`);
        expect(memRes.exitCode).not.toBe(0);
        const mountsRes = await sshB.execCommand("cat /proc/mounts");
        expect(mountsRes.stdout).toContain(MOUNT_PATH);
        expect(mountsRes.stdout).not.toMatch(/allow_other|allow_root/iu);
        expect(BRAND_RE.test(mountsRes.stdout)).toBe(false);
        const envRes = await sshB.execCommand(`tr '\\0' '\\n' < /proc/${CONNA_FUSE_PID}/environ`);
        expect(BRAND_RE.test(envRes.stdout)).toBe(false);
        const psRes = await sshB.execCommand("ps -eo args");
        expect(BRAND_RE.test(psRes.stdout)).toBe(false);

        // Closing Conn A triggers automatic lazy unmount / cleanup verified from Conn B.
        await runtimeA.close();
        await new Promise((r) => setTimeout(r, 40));
        const postMounts = await sshB.execCommand("cat /proc/mounts");
        expect(postMounts.stdout).not.toContain(MOUNT_PATH);
        expect(state.unmountCount).toBeGreaterThanOrEqual(1);
      },
    );
  }

  it.skipIf(SKIP_PUBLIC_NON_LINUX_RTMUXD)(
    "isolates --local-dir, runs remote cleanup on partial failure, redacts secrets, and deletes manual window tracking (MF-4, MF-5, SBD-1)",
    async () => {
      await access(NATIVE_RTMUXD_BIN);
      const probeMod = await import("../../../scripts/ssh-dual-session-fuse-probe.js");
      const scriptText = await readFile(
        path.join(EXT_ROOT, "scripts", "ssh-dual-session-fuse-probe.ts"),
        "utf8",
      );
      expect(scriptText).not.toContain("waitForNextTotpWindow");
      expect(scriptText).not.toContain("connACounter");

      // 1. --local-dir isolation preserves pre-existing files and deletes only .rtmux-probe-<nonce>.
      const userDir = await mkdtemp(path.join(os.tmpdir(), "rtmux-user-dir-"));
      cleanups.push(() => rm(userDir, { recursive: true, force: true }));
      await writeFile(path.join(userDir, "hello-from-local.txt"), "USER-DATA", "utf8");
      await writeFile(path.join(userDir, "secret.key"), "USER-KEY", "utf8");
      await writeFile(path.join(userDir, "notes.txt"), "KEEP-ME", "utf8");
      const ws = await probeMod.prepareLocalWorkspace(userDir);
      expect(path.dirname(ws.localDir)).toBe(path.resolve(userDir));
      expect(path.basename(ws.localDir)).toMatch(/^\.rtmux-probe-[a-f0-9]+$/u);
      expect(await readFile(path.join(userDir, "hello-from-local.txt"), "utf8")).toBe("USER-DATA");
      await probeMod.cleanupLocalWorkspace(ws.localDir);
      await expect(access(ws.localDir)).rejects.toThrow();
      expect(await readFile(path.join(userDir, "hello-from-local.txt"), "utf8")).toBe("USER-DATA");
      expect(await readFile(path.join(userDir, "secret.key"), "utf8")).toBe("USER-KEY");
      expect(await readFile(path.join(userDir, "notes.txt"), "utf8")).toBe("KEEP-ME");

      // 2. Remote cleanup script quotes mount/leaf, cleans ovl-/sb-, rejects invalid leaf, and is brand-free.
      const cleanupScript = probeMod.buildRemoteFuseCleanupScript(
        "/run/user/1000/ws-a1b2c3d4e5f6",
        "ws-a1b2c3d4e5f6",
      );
      expect(cleanupScript).toContain("fusermount3 -uz --");
      expect(cleanupScript).toContain("umount -l --");
      expect(cleanupScript).toContain("/var/tmp/.rtmux-$uid/ovl-$leaf");
      expect(cleanupScript).toContain("/var/tmp/.rtmux-$uid/sb-$leaf");
      expect(BRAND_RE.test(cleanupScript)).toBe(false);
      expect(() => probeMod.buildRemoteFuseCleanupScript("/run/user/1000/bad", "../bad")).toThrow();

      // 3. Secret redaction covers password, passphrase, otp URI, base32 seed, secretContent, and query params.
      const redactor = probeMod.createProbeRedactor([
        "pw-super-secret",
        "pp-super-secret",
        TOTP_URI,
        RFC6238_BASE32,
        "dual-probe-hidden-deadbeef",
      ]);
      const rawReport = {
        ok: false,
        target: "ops@198.51.100.10:22",
        mountPath: "/run/user/1000/ws-a1b2c3d4e5f6",
        muxPid: 2010,
        fusePid: 2020,
        checks: [
          {
            name: "leak_check",
            ok: false,
            detail: `pw=pw-super-secret pp=pp-super-secret uri=${TOTP_URI} b32=${RFC6238_BASE32} local=dual-probe-hidden-deadbeef mig=otpauth-migration://offline?data=ABCD1234&foo=1 other=otpauth://totp/x?secret=ZZZ999`,
          },
        ],
      };
      const redactedReport = probeMod.redactProbeReport(rawReport, redactor);
      const serialized = JSON.stringify(redactedReport);
      for (const needle of [
        "pw-super-secret",
        "pp-super-secret",
        TOTP_URI,
        RFC6238_BASE32,
        "dual-probe-hidden-deadbeef",
        "ABCD1234",
        "ZZZ999",
      ]) {
        expect(serialized).not.toContain(needle);
      }
      const errJson = probeMod.formatProbeErrorOutput(
        new Error("auth failed with pw-super-secret and secret=MYQUERYSECRET"),
        redactor,
        true,
      );
      const parsedErr = JSON.parse(errJson) as { ok: boolean; error: string };
      expect(parsedErr.ok).toBe(false);
      expect(parsedErr.error).not.toContain("pw-super-secret");
      expect(parsedErr.error).not.toContain("MYQUERYSECRET");

      // 4. executeDualProbe cleans up remote mount over still-open runtimeA when Conn B fails auth.
      const ppk = buildEncryptedPpkV3(PPK_PASSPHRASE);
      const ppkPath = path.join(userDir, "synthetic.ppk");
      await writeFile(ppkPath, ppk.ppkText, "utf8");
      const parsedClient = sshUtils.parseKey(ppk.publicSshKey);
      if (parsedClient instanceof Error) throw parsedClient;
      const fastTotpUri = `otpauth://totp/Bastion:ops?secret=${RFC6238_BASE32}&issuer=Bastion&algorithm=SHA1&digits=6&period=2`;
      const totpCfg = parseTotpInput(fastTotpUri);
      const state = createState(0, totpCfg, parsedClient, () => Date.now());
      state.failConnBAuth = true;
      const bastion = await startDualBastionMock(state);
      cleanups.push(() => bastion.close());

      await expect(
        probeMod.executeDualProbe({
          target: `ops@127.0.0.1:${bastion.port}`,
          keyPath: ppkPath,
          passphrase: PPK_PASSPHRASE,
          passwordAppendOtp: false,
          otp: fastTotpUri,
          hostKeyFingerprint: bastion.hostFp,
          tofu: false,
          useAgent: false,
          localDir: userDir,
          json: true,
          keepMount: false,
        }),
      ).rejects.toThrow();
      expect(state.seenCleanupCommands).toHaveLength(1);
      expect(state.seenCleanupCommands[0]).toContain("fusermount3 -uz --");
      expect(state.seenCleanupCommands[0]).toContain("/var/tmp/.rtmux-$uid/ovl-$leaf");
    },
  );

  it("W13B: scopes stealth_ps_args to muxPid/fusePid and supports Linux 7.0 proc dumpable detection", async () => {
    const probeMod = await import("../../../scripts/ssh-dual-session-fuse-probe.js");
    expect(probeMod.buildScopedPsArgsCommand(2010, 2020)).toBe("ps -p 2010,2020 -o args=");
    expect(probeMod.buildScopedPsArgsCommand(null, 2020)).toBe("ps -p 2020 -o args=");
    expect(probeMod.buildScopedPsArgsCommand(null, null)).toBe("ps -eo args");

    expect(
      probeMod.parseProcDumpableProbeOutput(
        "stat_exists=1\nfd_uid=0\nfd_ls_rc=2\n---STATUS---\nName:\trtmuxd\nUid:\t1000\t1000\t1000\t1000\n",
      ).dumpableZero,
    ).toBe(true);
    expect(
      probeMod.parseProcDumpableProbeOutput(
        "stat_exists=1\nfd_uid=1000\nfd_ls_rc=1\n---STATUS---\nName:\trtmuxd\n",
      ).dumpableZero,
    ).toBe(true);
    expect(
      probeMod.parseProcDumpableProbeOutput(
        "stat_exists=1\nfd_uid=1000\nfd_ls_rc=0\n---STATUS---\nName:\trtmuxd\nDumpable:\t0\n",
      ).dumpableZero,
    ).toBe(true);
    expect(
      probeMod.parseProcDumpableProbeOutput(
        "stat_exists=1\nfd_uid=1000\nfd_ls_rc=0\n---STATUS---\nName:\trtmuxd\n",
      ).dumpableZero,
    ).toBe(false);
    expect(
      probeMod.parseProcDumpableProbeOutput("stat_exists=0\nfd_uid=\nfd_ls_rc=2\n---STATUS---\n")
        .dumpableZero,
    ).toBe(false);
    expect(probeMod.parseProcDumpableProbeOutput("").dumpableZero).toBe(false);
    expect(probeMod.parseProcDumpableProbeOutput("stat_exists=1\n").dumpableZero).toBe(false);

    const brandWord = ["pa", "seo"].join("");
    const recordedCmds: string[] = [];
    const mockSshB = {
      execCommand: async (command: string) => {
        recordedCmds.push(command);
        if (command === "cat /proc/mounts") {
          return {
            exitCode: 0,
            stdout: `wsfs ${MOUNT_PATH} fuse.dev rw,nosuid,nodev,default_permissions 0 0\n`,
            stderr: "",
          };
        }
        if (command === "ps -eo args") {
          return { exitCode: 0, stdout: `unrelated --app=${brandWord}\n`, stderr: "" };
        }
        if (command === "ps -p 2010,2020 -o args=") {
          return {
            exitCode: 0,
            stdout: `rtmuxd mux\nrtmuxd fuse --mount ${MOUNT_PATH}\n`,
            stderr: "",
          };
        }
        if (command.includes("---STATUS---")) {
          return {
            exitCode: 0,
            stdout:
              "stat_exists=1\nfd_uid=0\nfd_ls_rc=2\n---STATUS---\nName:\trtmuxd\nUid:\t1000\t1000\t1000\t1000\n",
            stderr: "",
          };
        }
        if (command === "cat /proc/2020/mem") {
          return { exitCode: 1, stdout: "", stderr: "Permission denied\n" };
        }
        if (command === "tr '\\0' '\\n' < /proc/2020/environ") {
          return { exitCode: 0, stdout: "HOME=/home/dev\nPATH=/usr/bin:/bin\n", stderr: "" };
        }
        return { exitCode: 127, stdout: "", stderr: `unexpected: ${command}` };
      },
    } as unknown as SshMultiplexedClient;

    const checks: Array<{ name: string; ok: boolean; detail: string }> = [];
    await probeMod.runConnBStealthChecks(mockSshB, MOUNT_PATH, 2010, 2020, checks);
    expect(recordedCmds).toContain("ps -p 2010,2020 -o args=");
    expect(recordedCmds).not.toContain("ps -eo args");
    expect(checks.map((c) => c.name)).toEqual([
      "stealth_proc_mounts",
      "stealth_ps_args",
      "stealth_proc_dumpable_zero",
      "stealth_proc_mem_denied",
      "stealth_proc_environ_clean",
    ]);
    for (const check of checks) {
      expect(check.ok, `${check.name}: ${check.detail}`).toBe(true);
    }
  });

  it("W13D: uses rm -- for connB_unlink so GNU coreutils 9.7 emits deterministic stderr", async () => {
    const probeMod = await import("../../../scripts/ssh-dual-session-fuse-probe.js");
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "rtmux-w13d-unlink-"));
    cleanups.push(() => rm(tmpDir, { recursive: true, force: true }));
    await writeFile(path.join(tmpDir, "hello-from-local.txt"), "hello\n", "utf8");

    const recordedCmds: string[] = [];
    const mockSshB = {
      execCommand: async (command: string) => {
        recordedCmds.push(command);
        if (command.startsWith("rm -f ")) {
          return { exitCode: 1, stdout: "", stderr: "" };
        }
        if (command.startsWith("rm -- ")) {
          return {
            exitCode: 1,
            stdout: "",
            stderr: "rm: cannot remove: Permission denied\n",
          };
        }
        return { exitCode: 1, stdout: "", stderr: "Permission denied\n" };
      },
    } as unknown as SshMultiplexedClient;

    const checks: Array<{ name: string; ok: boolean; detail: string }> = [];
    await probeMod.runConnBIntrusionChecks(mockSshB, MOUNT_PATH, tmpDir, checks);
    expect(recordedCmds.some((c) => c.startsWith("rm -- "))).toBe(true);
    expect(recordedCmds.some((c) => c.startsWith("rm -f "))).toBe(false);
    expect(checks.find((c) => c.name === "connB_unlink")?.ok).toBe(true);
    for (const check of checks) {
      expect(check.ok, `${check.name}: ${check.detail}`).toBe(true);
    }
  });
});
