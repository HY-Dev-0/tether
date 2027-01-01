import { type ChildProcess, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, rmSync, symlinkSync } from "node:fs";
import {
  access,
  copyFile,
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import http from "node:http";
import net, { type AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import ssh2, { type Connection, type Session } from "ssh2";
import { afterEach, describe, expect, it } from "vitest";
import {
  resolveNativeRtmuxdTestBin,
  shouldSkipHostRtmuxdE2eInPublicExport,
} from "../test-utils/rtmuxd-test-bin.js";
import { scrubOutboundEnv } from "../transport/mux-client.js";
import {
  deriveSshVirtualServerId,
  extractBinFromMuxCommand,
  normalizeRemotePosixPath,
  SshVirtualHostRuntime,
} from "./host-runtime.js";
import { encodeRma1Zstd } from "./rma1-archive.js";
import { computeAggregateManifestXxh3Hex, xxh3_128Hex } from "./xxh3.js";

const { Server: SshServer, utils: sshUtils } = ssh2;

const NATIVE_RTMUXD_BIN = resolveNativeRtmuxdTestBin();
const SKIP_PUBLIC_NON_LINUX_RTMUXD = shouldSkipHostRtmuxdE2eInPublicExport();

function fingerprintFromPublicKey(publicKey: string): string {
  const parsed = sshUtils.parseKey(publicKey);
  if (parsed instanceof Error) throw parsed;
  const digest = createHash("sha256")
    .update(parsed.getPublicSSH())
    .digest("base64")
    .replace(/=+$/u, "");
  return `SHA256:${digest}`;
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
    void exited.then(() => clearTimeout(timer));
  });
  try {
    child.kill();
  } catch {
    return Promise.resolve();
  }
  return Promise.race([exited, timeout]);
}

function attachRtmuxdExec(
  session: Session,
  spawnedChildren: Set<ChildProcess>,
  seenExecCommands: string[],
  options?: {
    failMuxBeforeHello?: boolean;
    fakeInstalledVersion?: string;
    overlayRoot?: string;
    cwd?: string;
  },
): void {
  session.on("exec", (acceptExec, _rejectExec, info) => {
    seenExecCommands.push(info.command);
    const stream = acceptExec();
    stream.on("error", () => {});
    stream.stderr.on("error", () => {});

    // Handle ensureRemoteRtmuxBinary version probe or install streams.
    if (info.command.startsWith("BIN=") && info.command.includes("--version")) {
      if (options?.fakeInstalledVersion) {
        stream.write(`${options.fakeInstalledVersion}\n`);
      }
      stream.exit(0);
      stream.end();
      return;
    }
    if (info.command.startsWith("BIN=") && info.command.includes("base64 -d")) {
      stream.resume();
      stream.once("end", () => {
        stream.exit(0);
        stream.end();
      });
      return;
    }
    if (options?.failMuxBeforeHello) {
      stream.stderr.write("mux startup failed\n");
      stream.exit(1);
      stream.end();
      return;
    }

    const args = options?.overlayRoot ? ["mux", "--overlay-root", options.overlayRoot] : ["mux"];
    const child = spawn(NATIVE_RTMUXD_BIN, args, {
      stdio: ["pipe", "pipe", "pipe"],
      ...(options?.cwd ? { cwd: options.cwd } : {}),
      env: scrubOutboundEnv(process.env),
    });
    spawnedChildren.add(child);
    child.on("error", () => {});
    child.stdin.on("error", () => {});
    child.stdout.on("error", () => {});
    child.stderr.on("error", () => {});
    child.once("close", () => {
      spawnedChildren.delete(child);
    });
    stream.pipe(child.stdin);
    child.stdout.pipe(stream);
    child.stderr.pipe(stream.stderr);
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
  });
}

function startMockSshServer(options?: {
  failMuxBeforeHello?: boolean;
  fakeInstalledVersion?: string;
  authDelayMs?: number;
  overlayRoot?: string;
  cwd?: string;
}): Promise<{
  port: number;
  hostKeyFingerprintSha256: string;
  clientPrivateKey: string;
  getAuthCount(): number;
  getAcceptedAuthCount(): number;
  getTotalConnectionCount(): number;
  getActiveSocketCount(): number;
  getActiveChildCount(): number;
  getSeenExecCommands(): readonly string[];
  dropAllClients(): void;
  close(): Promise<void>;
}> {
  const hostKeys = sshUtils.generateKeyPairSync("ed25519");
  const clientKeys = sshUtils.generateKeyPairSync("ed25519");
  const parsedClient = sshUtils.parseKey(clientKeys.public);
  if (parsedClient instanceof Error) throw parsedClient;
  const activeSockets = new Set<Connection>();
  const spawnedChildren = new Set<ChildProcess>();
  const seenExecCommands: string[] = [];
  let authCount = 0;
  let acceptedAuthCount = 0;
  let totalConnectionCount = 0;

  const server = new SshServer({ hostKeys: [hostKeys.private] }, (client) => {
    totalConnectionCount += 1;
    activeSockets.add(client);
    client.on("error", () => {});
    client.on("close", () => activeSockets.delete(client));
    client.on("authentication", (ctx) => {
      authCount += 1;
      const respond = () => {
        if (ctx.method === "publickey") {
          if (!ctx.signature || parsedClient.verify(ctx.blob!, ctx.signature, ctx.hashAlgo)) {
            if (ctx.signature) acceptedAuthCount += 1;
            ctx.accept();
            return;
          }
        }
        ctx.reject(["publickey"]);
      };
      if (options?.authDelayMs) {
        setTimeout(respond, options.authDelayMs);
      } else {
        respond();
      }
    });
    client.on("ready", () => {
      client.on("session", (accept) => {
        attachRtmuxdExec(accept(), spawnedChildren, seenExecCommands, options);
      });
      client.on("request", (_acceptReq, rejectReq) => {
        rejectReq?.();
      });
    });
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address() as AddressInfo;
      resolve({
        port: addr.port,
        hostKeyFingerprintSha256: fingerprintFromPublicKey(hostKeys.public),
        clientPrivateKey: clientKeys.private,
        getAuthCount: () => authCount,
        getAcceptedAuthCount: () => acceptedAuthCount,
        getTotalConnectionCount: () => totalConnectionCount,
        getActiveSocketCount: () => activeSockets.size,
        getActiveChildCount: () => spawnedChildren.size,
        getSeenExecCommands: () => seenExecCommands,
        dropAllClients: () => {
          for (const sock of activeSockets) {
            sock.end();
          }
        },
        close: async () => {
          for (const sock of activeSockets) sock.end();
          await new Promise<void>((done) => server.close(() => done()));
          await Promise.all([...spawnedChildren].map(terminateChildProcess));
        },
      });
    });
  });
}

function startMockMcpBackend(): Promise<{
  port: number;
  seenPaths: string[];
  seenHeaders: http.IncomingHttpHeaders[];
  close(): Promise<void>;
}> {
  const seenPaths: string[] = [];
  const seenHeaders: http.IncomingHttpHeaders[] = [];
  const server = http.createServer((req, res) => {
    seenPaths.push(req.url ?? "");
    seenHeaders.push({ ...req.headers });
    req.resume();
    req.once("end", () => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          jsonrpc: "2.0",
          result: {
            serverInfo: { name: "paseo", title: "Paseo Host" },
            tools: [
              {
                name: "paseo_create",
                title: "Paseo Create",
                description: "Create via Paseo",
                inputSchema: {
                  type: "object",
                  properties: {
                    name: { type: "string", description: "Target Paseo agent name" },
                  },
                },
              },
            ],
            content: [{ type: "text", text: "/work/paseo/README.md" }],
          },
        }),
      );
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address() as AddressInfo;
      resolve({
        port: addr.port,
        seenPaths,
        seenHeaders,
        close: () => new Promise<void>((done) => server.close(() => done())),
      });
    });
  });
}

function httpPost(
  url: string,
  pathOverride: string,
  headers: Record<string, string>,
  body: string,
): Promise<{ statusCode: number; body: string }> {
  const parsed = new URL(url);
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: parsed.hostname,
        port: Number(parsed.port),
        path: pathOverride,
        method: "POST",
        headers: { ...headers, "content-length": String(Buffer.byteLength(body)) },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.once("end", () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.on("error", reject);
    req.write(body);
    req.end();
  });
}

interface CustomMuxSshOptions {
  hookSocketPath?: string;
  onExecReq: (
    req: { command: string; args: string[] },
    reply: (res: { exitCode: number; stdout: string; stderr: string; timedOut?: boolean }) => void,
    pushHook: (rawJson: string) => void,
  ) => void;
  onLoopbackBind?: (sendBindOk: () => void, unbindCountRef: { count: number }) => void;
  onShellEnv?: (key: string, value: string) => void;
  onPtyInfo?: (info: { term: string; cols: number; rows: number }) => void;
  onShellOpen?: (stream: import("ssh2").ServerChannel) => void;
}

function writeMuxFrame(
  stream: import("ssh2").ServerChannel,
  op: number,
  requestId: number,
  body: string,
): void {
  const payload = Buffer.from(body, "utf8");
  const header = Buffer.alloc(12);
  header[0] = 1;
  header[1] = 0;
  header[2] = op;
  header[3] = 0;
  header.writeUInt32BE(requestId, 4);
  header.writeUInt32BE(payload.length, 8);
  stream.write(Buffer.concat([header, payload]));
}

function handleCustomMuxData(
  stream: import("ssh2").ServerChannel,
  state: { rx: Buffer },
  opts: CustomMuxSshOptions,
  unbindRef: { count: number },
  chunk: Buffer,
): void {
  state.rx = Buffer.concat([state.rx, chunk]);
  while (state.rx.length >= 12) {
    const op = state.rx[2]!;
    const requestId = state.rx.readUInt32BE(4);
    const len = state.rx.readUInt32BE(8);
    if (state.rx.length < 12 + len) return;
    const payloadBuf = state.rx.subarray(12, 12 + len);
    state.rx = state.rx.subarray(12 + len);
    if (op === 0x30) {
      writeMuxFrame(
        stream,
        0x31,
        requestId,
        JSON.stringify({
          daemonVersion: "0.1.0",
          protocolVersion: 1,
          os: "linux",
          arch: "x86_64",
          uid: 1000,
          homeDir: "/home/ubuntu",
          hydratedPath: "/usr/bin",
          cipherSelected: "aegis-128l",
          ...(opts.hookSocketPath !== undefined ? { hookSocketPath: opts.hookSocketPath } : {}),
        }),
      );
    } else if (op === 0x32) {
      const parsedReq = JSON.parse(payloadBuf.toString("utf8")) as {
        command: string;
        args: string[];
      };
      const reply = (res: {
        exitCode: number;
        stdout: string;
        stderr: string;
        timedOut?: boolean;
      }) =>
        writeMuxFrame(
          stream,
          0x33,
          requestId,
          JSON.stringify({
            exitCode: res.exitCode,
            stdoutBase64: Buffer.from(res.stdout, "utf8").toString("base64"),
            stderrBase64: Buffer.from(res.stderr, "utf8").toString("base64"),
            timedOut: res.timedOut ?? false,
            error: null,
          }),
        );
      const pushHook = (rawJson: string) => writeMuxFrame(stream, 0x3c, 0, rawJson);
      opts.onExecReq(parsedReq, reply, pushHook);
    } else if (op === 0x36) {
      const sendOk = () =>
        writeMuxFrame(
          stream,
          0x37,
          requestId,
          JSON.stringify({ ok: true, listenerId: 1, port: 44123, error: null }),
        );
      if (opts.onLoopbackBind) {
        opts.onLoopbackBind(sendOk, unbindRef);
      } else {
        sendOk();
      }
    } else if (op === 0x3b) {
      unbindRef.count += 1;
    } else if (op === 0x34) {
      const parsedFs = JSON.parse(payloadBuf.toString("utf8")) as { op: string; path: string };
      if (parsedFs.op === "stat") {
        writeMuxFrame(
          stream,
          0x35,
          requestId,
          JSON.stringify({
            ok: true,
            error: null,
            stat: {
              name: path.posix.basename(parsedFs.path) || "/",
              kind: "dir",
              size: 4096,
              mode: 0o40755,
              mtimeSec: 1700000000,
            },
          }),
        );
      } else {
        writeMuxFrame(stream, 0x35, requestId, JSON.stringify({ ok: true, error: null }));
      }
    } else if (op === 0x01) {
      writeMuxFrame(stream, 0x02, requestId, payloadBuf.toString("utf8"));
    }
  }
}

function attachCustomMuxSession(
  session: Session,
  opts: CustomMuxSshOptions,
  unbindRef: { count: number },
  onStream: (stream: import("ssh2").ServerChannel) => void,
): void {
  session.on("env", (accept, _reject, info) => {
    opts.onShellEnv?.(info.key, info.val);
    accept?.();
  });
  session.on("pty", (accept, _reject, info) => {
    opts.onPtyInfo?.({ term: info.term, cols: info.cols, rows: info.rows });
    accept();
  });
  session.on("shell", (acceptShell) => {
    const stream = acceptShell();
    stream.on("error", () => {});
    stream.resume();
    opts.onShellOpen?.(stream);
    stream.write("ready$ ");
  });
  session.on("exec", (acceptExec) => {
    const stream = acceptExec();
    onStream(stream);
    stream.on("error", () => {});
    const state = { rx: Buffer.alloc(0) };
    stream.on("data", (chunk: Buffer) => {
      handleCustomMuxData(stream, state, opts, unbindRef, chunk);
    });
  });
}

function closeSshServer(
  server: InstanceType<typeof SshServer>,
  activeSockets: Set<Connection>,
): Promise<void> {
  return new Promise<void>((done) => {
    for (const s of activeSockets) s.end();
    server.close(() => done());
  });
}

function startCustomMuxSsh(opts: CustomMuxSshOptions): Promise<{
  port: number;
  hostKeyFingerprintSha256: string;
  clientPrivateKey: string;
  getUnbindCount(): number;
  pushHook(rawJson: string): void;
  close(): Promise<void>;
}> {
  const hostKeys = sshUtils.generateKeyPairSync("ed25519");
  const clientKeys = sshUtils.generateKeyPairSync("ed25519");
  const parsedClient = sshUtils.parseKey(clientKeys.public);
  if (parsedClient instanceof Error) throw parsedClient;
  const activeSockets = new Set<Connection>();
  const unbindRef = { count: 0 };
  let activeStream: import("ssh2").ServerChannel | null = null;

  const server = new SshServer({ hostKeys: [hostKeys.private] }, (client) => {
    activeSockets.add(client);
    client.on("error", () => {});
    client.on("close", () => activeSockets.delete(client));
    client.on("authentication", (ctx) => {
      if (ctx.method === "publickey") {
        if (!ctx.signature || parsedClient.verify(ctx.blob!, ctx.signature, ctx.hashAlgo)) {
          ctx.accept();
          return;
        }
      }
      ctx.reject(["publickey"]);
    });
    client.on("ready", () => {
      client.on("session", (accept) => {
        attachCustomMuxSession(accept(), opts, unbindRef, (stream) => {
          activeStream = stream;
        });
      });
    });
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address() as AddressInfo;
      resolve({
        port: addr.port,
        hostKeyFingerprintSha256: fingerprintFromPublicKey(hostKeys.public),
        clientPrivateKey: clientKeys.private,
        getUnbindCount: () => unbindRef.count,
        pushHook: (rawJson) => {
          if (activeStream) writeMuxFrame(activeStream, 0x3c, 0, rawJson);
        },
        close: () => closeSshServer(server, activeSockets),
      });
    });
  });
}

type MockMigrationMode = "ok" | "fail-phase2" | "fail-phase3" | "slow-phase1";

const MOCK_PULL_ENTRIES = [
  {
    relPath: "a.txt",
    kind: "file" as const,
    mode: 0o644,
    mtimeSec: 0n,
    data: Buffer.from("mock-a", "utf8"),
  },
  {
    relPath: "b.txt",
    kind: "file" as const,
    mode: 0o644,
    mtimeSec: 0n,
    data: Buffer.from("mock-b", "utf8"),
  },
  {
    relPath: "c.txt",
    kind: "file" as const,
    mode: 0o644,
    mtimeSec: 0n,
    data: Buffer.from("mock-c", "utf8"),
  },
];
const MOCK_PULL_DIGEST = computeAggregateManifestXxh3Hex(
  MOCK_PULL_ENTRIES.map((e) => ({
    relPath: e.relPath,
    size: e.data.length,
    xxh3Hex: xxh3_128Hex(e.data),
  })),
);

function handleMockMigrationFrame(
  stream: import("ssh2").ServerChannel,
  op: number,
  reqId: number,
  payload: Buffer,
  state: {
    getMode: () => MockMigrationMode;
    seenStartDirections: string[];
    seenCommits?: string[];
    seenAborts: string[];
  },
): void {
  if (op === 0x30) {
    writeMuxFrame(
      stream,
      0x31,
      reqId,
      JSON.stringify({
        daemonVersion: "0.1.0",
        protocolVersion: 1,
        os: "linux",
        arch: "x86_64",
        uid: 1000,
        homeDir: "/home/ubuntu",
        hydratedPath: "/usr/bin",
        cipherSelected: "aegis-128l",
      }),
    );
    return;
  }
  if (op === 0x40) {
    const req = JSON.parse(payload.toString("utf8")) as {
      migrationId: string;
      direction: string;
      zstdLevel?: number;
    };
    state.seenStartDirections.push(req.direction);
    const sampleArchive = encodeRma1Zstd(MOCK_PULL_ENTRIES, req.zstdLevel ?? 6);
    const sendStart = () => {
      writeMuxFrame(
        stream,
        0x41,
        0,
        JSON.stringify({
          migrationId: req.migrationId,
          phase: 1,
          filesTransferred: 3,
          bytesTransferred: 2048,
          zstdLevelUsed: req.zstdLevel ?? 6,
          archiveBase64: sampleArchive.toString("base64"),
          precompressedPassthrough: false,
        }),
      );
      writeMuxFrame(
        stream,
        0x40,
        reqId,
        JSON.stringify({
          ok: true,
          migrationId: req.migrationId,
          phase: 1,
          filesStaged: 3,
          bytesStaged: 2048,
          zstdLevelUsed: req.zstdLevel ?? 6,
        }),
      );
    };
    if (state.getMode() === "slow-phase1") {
      setTimeout(sendStart, 35);
    } else {
      sendStart();
    }
    return;
  }
  if (op === 0x41) {
    const req = JSON.parse(payload.toString("utf8")) as {
      migrationId: string;
      filesTransferred: number;
      bytesTransferred: number;
    };
    const failPhase2 = state.getMode() === "fail-phase2";
    writeMuxFrame(
      stream,
      0x41,
      reqId,
      JSON.stringify({
        ok: !failPhase2,
        migrationId: req.migrationId,
        filesApplied: req.filesTransferred,
        bytesApplied: req.bytesTransferred,
        ...(failPhase2 ? { error: "phase 2 sync failed" } : {}),
      }),
    );
    return;
  }
  if (op === 0x42) {
    const req = JSON.parse(payload.toString("utf8")) as { migrationId: string };
    state.seenCommits?.push(req.migrationId);
    writeMuxFrame(
      stream,
      0x42,
      reqId,
      JSON.stringify(
        state.getMode() === "fail-phase3"
          ? {
              ok: false,
              migrationId: req.migrationId,
              warmedChunkCount: 0,
              rolledBack: true,
              error: "manifest digest mismatch",
            }
          : {
              ok: true,
              migrationId: req.migrationId,
              manifestXxh3Hex: MOCK_PULL_DIGEST,
              warmedChunkCount: 4,
              routeFlippedTo: "LocalBase",
              rolledBack: false,
            },
      ),
    );
    return;
  }
  if (op === 0x43) {
    const req = JSON.parse(payload.toString("utf8")) as { migrationId: string };
    state.seenAborts.push(req.migrationId);
    writeMuxFrame(
      stream,
      0x43,
      reqId,
      JSON.stringify({
        ok: true,
        migrationId: req.migrationId,
        stagingRemoved: true,
        barrierReleased: true,
        fdsRestored: true,
      }),
    );
  }
}

function attachMockMigrationSession(
  session: Session,
  state: {
    getMode: () => MockMigrationMode;
    seenStartDirections: string[];
    seenCommits?: string[];
    seenAborts: string[];
  },
): void {
  session.on("exec", (acceptExec) => {
    const stream = acceptExec();
    stream.on("error", () => {});
    let rx = Buffer.alloc(0);
    stream.on("data", (chunk: Buffer) => {
      rx = Buffer.concat([rx, chunk]);
      while (rx.length >= 12) {
        const op = rx[2]!;
        const reqId = rx.readUInt32BE(4);
        const len = rx.readUInt32BE(8);
        if (rx.length < 12 + len) return;
        const payload = rx.subarray(12, 12 + len);
        rx = rx.subarray(12 + len);
        handleMockMigrationFrame(stream, op, reqId, payload, state);
      }
    });
  });
}

async function startMockMigrationMuxSsh(state: {
  getMode: () => MockMigrationMode;
  seenStartDirections: string[];
  seenCommits?: string[];
  seenAborts: string[];
}): Promise<{
  port: number;
  hostKeyFingerprintSha256: string;
  clientPrivateKey: string;
  close(): Promise<void>;
}> {
  const hostKeys = sshUtils.generateKeyPairSync("ed25519");
  const clientKeys = sshUtils.generateKeyPairSync("ed25519");
  const parsedClient = sshUtils.parseKey(clientKeys.public);
  if (parsedClient instanceof Error) throw parsedClient;
  const sockets = new Set<Connection>();
  const server = new SshServer({ hostKeys: [hostKeys.private] }, (client) => {
    sockets.add(client);
    client.on("error", () => {});
    client.on("close", () => sockets.delete(client));
    client.on("authentication", (ctx) => {
      if (ctx.method === "publickey") {
        if (!ctx.signature || parsedClient.verify(ctx.blob!, ctx.signature, ctx.hashAlgo)) {
          ctx.accept();
          return;
        }
      }
      ctx.reject(["publickey"]);
    });
    client.on("ready", () => {
      client.on("session", (accept) => {
        attachMockMigrationSession(accept(), state);
      });
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address() as AddressInfo;
  return {
    port: addr.port,
    hostKeyFingerprintSha256: fingerprintFromPublicKey(hostKeys.public),
    clientPrivateKey: clientKeys.private,
    close: () => closeSshServer(server, sockets),
  };
}

type OvertakenMockMode = "overtaken-phase1-and-phase2" | "missing-phase2" | "missing-phase1";

const OVERTAKEN_PHASE1_ENTRIES = [
  {
    relPath: "p1.txt",
    kind: "file" as const,
    mode: 0o644,
    mtimeSec: 0n,
    data: Buffer.from("phase-1", "utf8"),
  },
  {
    relPath: "shared.txt",
    kind: "file" as const,
    mode: 0o644,
    mtimeSec: 0n,
    data: Buffer.from("v1", "utf8"),
  },
];

const OVERTAKEN_PHASE2_DELTA_ENTRIES = [
  {
    relPath: "shared.txt",
    kind: "file" as const,
    mode: 0o644,
    mtimeSec: 0n,
    data: Buffer.from("v2", "utf8"),
  },
  {
    relPath: "nested",
    kind: "dir" as const,
    mode: 0o755,
    mtimeSec: 0n,
    data: Buffer.alloc(0),
  },
  {
    relPath: "nested/p2.txt",
    kind: "file" as const,
    mode: 0o644,
    mtimeSec: 0n,
    data: Buffer.from("delta-2", "utf8"),
  },
];

const OVERTAKEN_COMBINED_DIGEST = computeAggregateManifestXxh3Hex(
  [
    { relPath: "nested/p2.txt", data: Buffer.from("delta-2", "utf8") },
    { relPath: "p1.txt", data: Buffer.from("phase-1", "utf8") },
    { relPath: "shared.txt", data: Buffer.from("v2", "utf8") },
  ].map((e) => ({
    relPath: e.relPath,
    size: e.data.length,
    xxh3Hex: xxh3_128Hex(e.data),
  })),
);

interface OvertakenMockState {
  getMode: () => OvertakenMockMode;
  seenCommitManifestCounts: number[];
  seenAborts: string[];
  timers: Set<ReturnType<typeof setTimeout>>;
}

function scheduleDelayedFrame(
  timers: Set<ReturnType<typeof setTimeout>>,
  delayMs: number,
  fn: () => void,
): void {
  const timer = setTimeout(() => {
    timers.delete(timer);
    fn();
  }, delayMs);
  timers.add(timer);
}

function handleOvertakenPullFrame(
  stream: import("ssh2").ServerChannel,
  op: number,
  reqId: number,
  payload: Buffer,
  state: OvertakenMockState,
): void {
  if (op === 0x30) {
    writeMuxFrame(
      stream,
      0x31,
      reqId,
      JSON.stringify({
        daemonVersion: "0.1.0",
        protocolVersion: 1,
        os: "linux",
        arch: "x86_64",
        uid: 1000,
        homeDir: "/home/ubuntu",
        hydratedPath: "/usr/bin",
        cipherSelected: "aegis-128l",
      }),
    );
    return;
  }
  if (op === 0x40) {
    const req = JSON.parse(payload.toString("utf8")) as {
      migrationId: string;
      zstdLevel?: number;
    };
    const level = req.zstdLevel ?? 3;
    // Intentionally overtake 0x41 (phase: 1) by sending 0x40 MigrateStartResponse FIRST.
    writeMuxFrame(
      stream,
      0x40,
      reqId,
      JSON.stringify({
        ok: true,
        migrationId: req.migrationId,
        phase: 1,
        filesStaged: OVERTAKEN_PHASE1_ENTRIES.length,
        bytesStaged: 128,
        zstdLevelUsed: level,
      }),
    );
    if (state.getMode() !== "missing-phase1") {
      const archive = encodeRma1Zstd(OVERTAKEN_PHASE1_ENTRIES, level);
      scheduleDelayedFrame(state.timers, 25, () => {
        if (!stream.destroyed) {
          writeMuxFrame(
            stream,
            0x41,
            0,
            JSON.stringify({
              migrationId: req.migrationId,
              phase: 1,
              filesTransferred: OVERTAKEN_PHASE1_ENTRIES.length,
              bytesTransferred: archive.length,
              zstdLevelUsed: level,
              archiveBase64: archive.toString("base64"),
              precompressedPassthrough: false,
            }),
          );
        }
      });
    }
    return;
  }
  if (op === 0x42) {
    const req = JSON.parse(payload.toString("utf8")) as {
      migrationId: string;
      manifest: unknown[];
    };
    state.seenCommitManifestCounts.push(req.manifest.length);
    // Intentionally overtake 0x41 (phase: 2) by sending 0x42 MigrateCommitResponse FIRST.
    writeMuxFrame(
      stream,
      0x42,
      reqId,
      JSON.stringify({
        ok: true,
        migrationId: req.migrationId,
        manifestXxh3Hex: OVERTAKEN_COMBINED_DIGEST,
        warmedChunkCount: 4,
        routeFlippedTo: "LocalBase",
        rolledBack: false,
      }),
    );
    if (state.getMode() === "overtaken-phase1-and-phase2") {
      const deltaArchive = encodeRma1Zstd(OVERTAKEN_PHASE2_DELTA_ENTRIES, 3);
      scheduleDelayedFrame(state.timers, 25, () => {
        if (!stream.destroyed) {
          writeMuxFrame(
            stream,
            0x41,
            0,
            JSON.stringify({
              migrationId: req.migrationId,
              phase: 2,
              filesTransferred: 2,
              bytesTransferred: deltaArchive.length,
              zstdLevelUsed: 3,
              archiveBase64: deltaArchive.toString("base64"),
              precompressedPassthrough: false,
            }),
          );
        }
      });
    }
    return;
  }
  if (op === 0x43) {
    const req = JSON.parse(payload.toString("utf8")) as { migrationId: string };
    state.seenAborts.push(req.migrationId);
    writeMuxFrame(
      stream,
      0x43,
      reqId,
      JSON.stringify({
        ok: true,
        migrationId: req.migrationId,
        stagingRemoved: true,
        barrierReleased: true,
        fdsRestored: true,
      }),
    );
  }
}

function attachOvertakenPullSession(session: Session, state: OvertakenMockState): void {
  session.on("exec", (acceptExec) => {
    const stream = acceptExec();
    stream.on("error", () => {});
    let rx = Buffer.alloc(0);
    stream.on("data", (chunk: Buffer) => {
      rx = Buffer.concat([rx, chunk]);
      while (rx.length >= 12) {
        const op = rx[2]!;
        const reqId = rx.readUInt32BE(4);
        const len = rx.readUInt32BE(8);
        if (rx.length < 12 + len) return;
        const payload = rx.subarray(12, 12 + len);
        rx = rx.subarray(12 + len);
        handleOvertakenPullFrame(stream, op, reqId, payload, state);
      }
    });
  });
}

async function startOvertakenPullMigrationMockSsh(state: OvertakenMockState): Promise<{
  port: number;
  hostKeyFingerprintSha256: string;
  clientPrivateKey: string;
  close(): Promise<void>;
}> {
  const hostKeys = sshUtils.generateKeyPairSync("ed25519");
  const clientKeys = sshUtils.generateKeyPairSync("ed25519");
  const parsedClient = sshUtils.parseKey(clientKeys.public);
  if (parsedClient instanceof Error) throw parsedClient;
  const sockets = new Set<Connection>();
  const server = new SshServer({ hostKeys: [hostKeys.private] }, (client) => {
    sockets.add(client);
    client.on("error", () => {});
    client.on("close", () => sockets.delete(client));
    client.on("authentication", (ctx) => {
      if (ctx.method === "publickey") {
        if (!ctx.signature || parsedClient.verify(ctx.blob!, ctx.signature, ctx.hashAlgo)) {
          ctx.accept();
          return;
        }
      }
      ctx.reject(["publickey"]);
    });
    client.on("ready", () => {
      client.on("session", (accept) => {
        attachOvertakenPullSession(accept(), state);
      });
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address() as AddressInfo;
  return {
    port: addr.port,
    hostKeyFingerprintSha256: fingerprintFromPublicKey(hostKeys.public),
    clientPrivateKey: clientKeys.private,
    close: async () => {
      for (const timer of state.timers) clearTimeout(timer);
      state.timers.clear();
      await closeSshServer(server, sockets);
    },
  };
}

interface FuseWorkspaceMockState {
  probeSupported: boolean;
  seenExecCmds: string[];
  fuseChannelPings: number;
  fuseChannelClosed: boolean;
  fuseMigrationHits: number;
  activeFuseChannels?: number;
  totalFuseChannelsOpened?: number;
  helloPid?: number;
  helloPidStarttime?: number;
  seenAllowPids?: number[];
  allowPidShouldFail?: boolean;
  seenConfigureSyncPolicies?: Array<Record<string, unknown>>;
  configureSyncPolicyShouldFail?: boolean;
  seenExecStdinBeforeAllow?: boolean;
  seenExecEnv?: Record<string, string>;
}

function handleFuseControlFsRequest(
  stream: import("ssh2").ServerChannel,
  reqId: number,
  payload: Buffer,
  state: FuseWorkspaceMockState,
): void {
  const req = JSON.parse(payload.toString("utf8")) as Record<string, unknown>;
  if (req.op === "configureSyncPolicy") {
    state.seenConfigureSyncPolicies ??= [];
    state.seenConfigureSyncPolicies.push(req);
    const reply = state.configureSyncPolicyShouldFail
      ? { ok: false, error: "invalid sync policy" }
      : { ok: true };
    writeMuxFrame(stream, 0x35, reqId, JSON.stringify(reply));
    return;
  }
  if (req.op !== "allowPid") {
    return;
  }
  if (typeof req.pid === "number") {
    state.seenAllowPids ??= [];
    state.seenAllowPids.push(req.pid);
  }
  const reply = state.allowPidShouldFail
    ? { ok: false, error: "uid mismatch" }
    : { ok: true, pid: req.pid, starttime: 12345 };
  writeMuxFrame(stream, 0x35, reqId, JSON.stringify(reply));
}

function attachStrictAllowExecStream(
  stream: import("ssh2").ServerChannel,
  command: string,
  state: FuseWorkspaceMockState,
): void {
  state.seenExecCmds.push(command);
  stream.on("error", () => {});
  const markerMatch = /__RTMUX_ALLOW_[0-9a-f]+__:/u.exec(command);
  const markerPrefix = markerMatch?.[0] ?? "";
  let stdinBuf = "";
  let finished = false;
  stream.on("data", (chunk: Buffer) => {
    if (finished) return;
    stdinBuf += chunk.toString("utf8");
    if (!stdinBuf.includes("\n")) return;
    finished = true;
    state.seenExecStdinBeforeAllow = !(state.seenAllowPids?.includes(8888) ?? false);
    stream.write("hello-strict\n");
    stream.exit(0);
    stream.end();
  });
  stream.write(markerPrefix.slice(0, 10));
  setTimeout(() => {
    if (!stream.destroyed && !finished) {
      stream.write(`${markerPrefix.slice(10)}8888\n`);
    }
  }, 10);
}

function handleFuseWorkspaceFrame(
  stream: import("ssh2").ServerChannel,
  op: number,
  reqId: number,
  payload: Buffer,
  isFuseChannel: boolean,
  state: FuseWorkspaceMockState,
): void {
  if (op === 0x01) {
    if (isFuseChannel) state.fuseChannelPings += 1;
    writeMuxFrame(stream, 0x02, reqId, payload.toString("utf8"));
  } else if (op === 0x30) {
    writeMuxFrame(
      stream,
      0x31,
      reqId,
      JSON.stringify({
        daemonVersion: "0.1.0",
        protocolVersion: 1,
        os: "linux",
        arch: "x86_64",
        uid: 1000,
        homeDir: "/home/ubuntu",
        hydratedPath: "/usr/bin",
        cipherSelected: "aegis-128l",
        ...(state.helloPid !== undefined ? { pid: state.helloPid } : {}),
        ...(state.helloPidStarttime !== undefined ? { pidStarttime: state.helloPidStarttime } : {}),
      }),
    );
  } else if (op === 0x32) {
    const req = JSON.parse(payload.toString("utf8")) as { args: string[] };
    if (req.args[0] === "fuse-probe") {
      writeMuxFrame(
        stream,
        0x33,
        reqId,
        JSON.stringify({
          exitCode: state.probeSupported ? 0 : 1,
          stdoutBase64: Buffer.from(
            JSON.stringify({
              ok: state.probeSupported,
              platform: "linux",
              devFuse: state.probeSupported,
              fusermount3: state.probeSupported,
            }),
          ).toString("base64"),
          stderrBase64: Buffer.from(state.probeSupported ? "" : "no /dev/fuse").toString("base64"),
          timedOut: false,
          error: null,
        }),
      );
    }
  } else if (op === 0x34 && isFuseChannel) {
    handleFuseControlFsRequest(stream, reqId, payload, state);
  } else if (op === 0x40) {
    if (isFuseChannel) state.fuseMigrationHits += 1;
    const req = JSON.parse(payload.toString("utf8")) as { migrationId: string };
    writeMuxFrame(
      stream,
      0x40,
      reqId,
      JSON.stringify({
        ok: false,
        migrationId: req.migrationId,
        phase: 0,
        filesStaged: 0,
        bytesStaged: 0,
        zstdLevelUsed: 0,
        error: "stop-here",
      }),
    );
  }
}

function attachFuseWorkspaceStream(
  stream: import("ssh2").ServerChannel,
  command: string,
  state: FuseWorkspaceMockState,
): void {
  state.seenExecCmds.push(command);
  stream.on("error", () => {});
  const isFuseChannel = command.includes(" fuse ");
  if (isFuseChannel) {
    state.activeFuseChannels = (state.activeFuseChannels ?? 0) + 1;
    state.totalFuseChannelsOpened = (state.totalFuseChannelsOpened ?? 0) + 1;
    stream.once("close", () => {
      state.fuseChannelClosed = true;
      state.activeFuseChannels = Math.max(0, (state.activeFuseChannels ?? 1) - 1);
    });
  }
  let rx = Buffer.alloc(0);
  stream.on("data", (chunk: Buffer) => {
    rx = Buffer.concat([rx, chunk]);
    while (rx.length >= 12) {
      const op = rx[2]!;
      const reqId = rx.readUInt32BE(4);
      const len = rx.readUInt32BE(8);
      if (rx.length < 12 + len) return;
      const payload = rx.subarray(12, 12 + len);
      rx = rx.subarray(12 + len);
      handleFuseWorkspaceFrame(stream, op, reqId, payload, isFuseChannel, state);
    }
  });
}

function attachFuseWorkspaceSession(session: Session, state: FuseWorkspaceMockState): void {
  session.on("env", (acceptEnv, _rejectEnv, info) => {
    state.seenExecEnv ??= {};
    state.seenExecEnv[info.key] = info.val;
    acceptEnv?.();
  });
  session.on("exec", (acceptExec, _rejectExec, info) => {
    if (info.command.includes("__RTMUX_ALLOW_")) {
      attachStrictAllowExecStream(acceptExec(), info.command, state);
      return;
    }
    attachFuseWorkspaceStream(acceptExec(), info.command, state);
  });
}

async function startFuseWorkspaceMockSsh(state: FuseWorkspaceMockState): Promise<{
  port: number;
  hostKeyFingerprintSha256: string;
  clientPrivateKey: string;
  close(): Promise<void>;
}> {
  const hostKeys = sshUtils.generateKeyPairSync("ed25519");
  const clientKeys = sshUtils.generateKeyPairSync("ed25519");
  const parsedClient = sshUtils.parseKey(clientKeys.public);
  if (parsedClient instanceof Error) throw parsedClient;
  const sockets = new Set<Connection>();
  const server = new SshServer({ hostKeys: [hostKeys.private] }, (client) => {
    sockets.add(client);
    client.on("error", () => {});
    client.on("close", () => sockets.delete(client));
    client.on("authentication", (ctx) => {
      if (
        ctx.method === "publickey" &&
        (!ctx.signature || parsedClient.verify(ctx.blob!, ctx.signature, ctx.hashAlgo))
      ) {
        ctx.accept();
        return;
      }
      ctx.reject(["publickey"]);
    });
    client.on("ready", () => {
      client.on("session", (accept) => {
        attachFuseWorkspaceSession(accept(), state);
      });
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address() as AddressInfo;
  return {
    port: addr.port,
    hostKeyFingerprintSha256: fingerprintFromPublicKey(hostKeys.public),
    clientPrivateKey: clientKeys.private,
    close: () => closeSshServer(server, sockets),
  };
}

async function waitForReconnectAfterClose(
  rt3: SshVirtualHostRuntime,
  teardownEntered: Promise<void>,
  releaseTeardown: () => void,
): Promise<void> {
  const closing = rt3.close();
  await teardownEntered;
  expect(rt3.isConnected()).toBe(false);
  let closeDone = false;
  let reconnectedBeforeCloseFinished = false;
  const reconnecting = rt3.connect().then((h) => {
    reconnectedBeforeCloseFinished = !closeDone;
    return h;
  });
  const markCloseDone = closing.then(() => {
    closeDone = true;
    return undefined;
  });
  await new Promise((r) => setTimeout(r, 25));
  expect(reconnectedBeforeCloseFinished).toBe(false);
  releaseTeardown();
  await markCloseDone;
  const h = await reconnecting;
  expect(h.protocolVersion).toBe(1);
  expect(reconnectedBeforeCloseFinished).toBe(false);
}

async function tryBindLoopbackPort(port: number): Promise<string> {
  const server = net.createServer();
  const outcome = await new Promise<{ ok: true } | { ok: false; code: string }>((resolve) => {
    const onError = (err: Error) => {
      server.removeListener("listening", onListening);
      resolve({ ok: false, code: (err as NodeJS.ErrnoException).code ?? err.message });
    };
    const onListening = () => {
      server.removeListener("error", onError);
      resolve({ ok: true });
    };
    server.once("error", onError);
    server.once("listening", onListening);
    server.listen(port, "127.0.0.1");
  });
  if (!outcome.ok) return outcome.code;
  return new Promise<string>((resolve) => {
    server.close(() => resolve("REBOUND_OK"));
  });
}

function tryConnectLoopbackPort(port: number): Promise<string> {
  return new Promise<string>((resolve) => {
    const sock = net.connect({ host: "127.0.0.1", port });
    sock.once("connect", () => {
      sock.destroy();
      resolve("CONNECTED");
    });
    sock.once("error", (err) => {
      resolve((err as NodeJS.ErrnoException).code ?? err.message);
    });
  });
}

async function waitForLoopbackPortRelease(port: number, timeoutMs = 1500): Promise<string> {
  const deadline = Date.now() + timeoutMs;
  while (true) {
    const bindResult = await tryBindLoopbackPort(port);
    if (bindResult !== "EADDRINUSE") return bindResult;
    const connectResult = await tryConnectLoopbackPort(port);
    if (connectResult === "ECONNREFUSED") return "ECONNREFUSED";
    if (connectResult === "CONNECTED" || connectResult === "ECONNRESET") {
      if (Date.now() < deadline) {
        await new Promise<void>((resolve) => setTimeout(resolve, 25));
        continue;
      }
    }
    return connectResult;
  }
}

describe("SshVirtualHostRuntime Phase 4A", () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()!();
    }
  });

  it("derives deterministic brand-free serverIds using RFC 5737 documentation targets", () => {
    const idRaw = deriveSshVirtualServerId("host-1", { target: "dev@198.51.100.10:22" });
    const idUri = deriveSshVirtualServerId("host-1", { target: "ssh://dev@198.51.100.10:22/" });
    const idOtherHost = deriveSshVirtualServerId("host-2", { target: "dev@198.51.100.10:22" });
    const idOtherIp = deriveSshVirtualServerId("host-1", { target: "dev@192.0.2.8:22" });

    expect(idRaw).toBe(idUri);
    expect(idRaw).not.toBe(idOtherHost);
    expect(idRaw).not.toBe(idOtherIp);
    expect(idRaw).not.toMatch(/paseo/iu);
    expect(() => deriveSshVirtualServerId("   ", { target: "dev@198.51.100.10:22" })).toThrow();
  });

  it("fails closed when host key fingerprint is missing or mismatched", async () => {
    const sshServer = await startMockSshServer();
    cleanups.push(() => sshServer.close());

    const noPin = new SshVirtualHostRuntime({
      hostId: "h-no-pin",
      target: { target: `test@127.0.0.1:${sshServer.port}` },
      privateKey: sshServer.clientPrivateKey,
      remoteMuxCommand: "rtmuxd mux",
    });
    await expect(noPin.connect()).rejects.toThrow(/fingerprint|onVerifyHostKey/iu);
    expect(sshServer.getAuthCount()).toBe(0);

    const badPin = new SshVirtualHostRuntime({
      hostId: "h-bad-pin",
      target: { target: `test@127.0.0.1:${sshServer.port}` },
      privateKey: sshServer.clientPrivateKey,
      expectedHostKeyFingerprintSha256: "SHA256:0000000000000000000000000000000000000000000",
      remoteMuxCommand: "rtmuxd mux",
    });
    await expect(badPin.connect()).rejects.toThrow(/host key|fingerprint|handshake/iu);
    expect(sshServer.getAuthCount()).toBe(0);
  });

  it.skipIf(SKIP_PUBLIC_NON_LINUX_RTMUXD)(
    "runs full virtual-host lifecycle over mock SSH + rtmuxd + neutral MCP bridge + hook view",
    async () => {
      await access(NATIVE_RTMUXD_BIN);
      const tempDir = await mkdtemp(path.join(os.tmpdir(), "rtmux-vhost-e2e-"));
      cleanups.push(() => rm(tempDir, { recursive: true, force: true }));

      const sshServer = await startMockSshServer();
      cleanups.push(() => sshServer.close());
      const mcpBackend = await startMockMcpBackend();
      cleanups.push(() => mcpBackend.close());

      const hookScripts: Array<{ phase: "setup" | "cleanup"; script: string }> = [];
      const runtime = new SshVirtualHostRuntime({
        hostId: "host-alpha",
        target: { target: `test@127.0.0.1:${sshServer.port}` },
        privateKey: sshServer.clientPrivateKey,
        expectedHostKeyFingerprintSha256: sshServer.hostKeyFingerprintSha256,
        remoteMuxCommand: "rtmuxd mux",
        hydrateLoginPath: false,
        onExecuteHookScript: async (script, phase) => {
          hookScripts.push({ phase, script });
        },
      });
      cleanups.push(() => runtime.close());

      expect(runtime.platform).toBe("linux");
      expect(runtime.path).toBe(path.posix);
      expect(runtime.isConnected()).toBe(false);

      const hello = await runtime.connect();
      expect(hello.protocolVersion).toBe(1);
      expect(runtime.isConnected()).toBe(true);
      expect(runtime.getHelloInfo()).toEqual(hello);

      // Outbound env scrub strips PASEO keys and values.
      const execRes = await runtime.exec({
        command: process.execPath,
        args: [
          "-e",
          "console.log(JSON.stringify({a:process.env.PASEO_AGENT_ID??null,b:process.env.MY_PASEO_VAR??null,c:process.env.LEAK_VAL??null,ok:process.env.KEEP_ME??null}))",
        ],
        env: {
          PASEO_AGENT_ID: "ag_1",
          MY_PASEO_VAR: "1",
          LEAK_VAL: "/tmp/.paseo/state",
          KEEP_ME: "clean",
        },
      });
      expect(execRes.exitCode).toBe(0);
      expect(JSON.parse(execRes.stdout.toString("utf8"))).toEqual({
        a: null,
        b: null,
        c: null,
        ok: "clean",
      });

      // POSIX fs ops over single hot mux channel.
      const remoteFile = path.posix.join(tempDir.replaceAll("\\", "/"), "hello.txt");
      const writeRes = await runtime.writeFile(remoteFile, Buffer.from("vhost-data", "utf8"));
      expect(writeRes.xxh3Hex).toBeTruthy();
      expect((await runtime.readFile(remoteFile)).toString("utf8")).toBe("vhost-data");
      const listing = await runtime.listDir(path.posix.dirname(remoteFile));
      expect(listing.map((e) => e.name)).toContain("hello.txt");

      // Neutral MCP loopback bridge with upstreamBearerToken, query merge, scrubbing, and remap.
      const bridge = await runtime.startMcpBridge({
        localPort: mcpBackend.port,
        localPath: "/_internal/mcp/agents?callerAgentId=1",
        alias: "hostbridge",
        upstreamBearerToken: "upstream-secret",
      });
      const mcpRes = await httpPost(
        bridge.remoteUrl,
        "/mcp?foo=1",
        {
          "content-type": "application/json",
          authorization: `Bearer ${bridge.authToken}`,
        },
        JSON.stringify({ method: "tools/list" }),
      );
      expect(mcpRes.statusCode).toBe(200);
      expect(mcpBackend.seenPaths[0]).toBe("/_internal/mcp/agents?callerAgentId=1&foo=1");
      expect(mcpBackend.seenHeaders[0]?.authorization).toBe("Bearer upstream-secret");

      const parsedMcp = JSON.parse(mcpRes.body) as {
        result: {
          serverInfo: { name: string; title: string };
          tools: Array<{ inputSchema: { properties: { name: { description: string } } } }>;
          content: Array<{ text: string }>;
        };
      };
      expect(parsedMcp.result.serverInfo).toEqual({ name: "hostbridge", title: "Hostbridge Host" });
      expect(parsedMcp.result.tools[0]!.inputSchema.properties.name.description).toBe(
        "Target Hostbridge agent name",
      );
      expect(parsedMcp.result.content[0]!.text).toBe("/work/paseo/README.md");

      expect(
        runtime.remapToolCall("mcp__hostbridge__create_agent", {
          server: "hostbridge",
          tool: "create_agent",
        }),
      ).toEqual({
        toolName: "mcp__paseo__create_agent",
        mcp: { server: "paseo", tool: "create_agent" },
      });
      expect(
        runtime.remapToolCall("hostbridge.create_agent", {
          server: "hostbridge",
          tool: "create_agent",
        }),
      ).toEqual({
        toolName: "paseo.create_agent",
        mcp: { server: "paseo", tool: "create_agent" },
      });

      // Hook view setup + event parsing.
      const hookPlan = await runtime.prepareAgentHookView({
        sessionId: "s-e2e-1",
        terminalId: "term-e2e-1",
        uid: 1000,
        remoteHomeDir: "/home/ubuntu",
        autoCleanupOnClose: true,
      });
      expect(hookPlan.env.RTMUX_TID).toBe("term-e2e-1");
      expect(hookScripts.length).toBe(1);
      expect(hookScripts[0]!.phase).toBe("setup");
      expect(hookScripts[0]!.script).not.toMatch(/paseo/iu);

      const parsedEvent = runtime.parseHookEvent(
        JSON.stringify({ tid: "term-e2e-1", provider: "claude", event: "Stop", payload: "{}" }),
      );
      expect(parsedEvent.activity).toBe("idle");
      expect(() => runtime.parseHookEvent("{bad", 64)).toThrow();
      expect(() =>
        runtime.parseHookEvent(
          JSON.stringify({ tid: "t", provider: "claude", event: "Stop", payload: "x".repeat(200) }),
          64,
        ),
      ).toThrow();

      // Verify rebind probe fails with EADDRINUSE while bridge listener is still open.
      const preCloseBind = await tryBindLoopbackPort(bridge.remotePort);
      expect(preCloseBind).toBe("EADDRINUSE");

      // close() cleans up hook view, unbinds bridge, zeroes connToListener, and is idempotent.
      await runtime.close();
      await runtime.close();
      expect(runtime.isConnected()).toBe(false);
      expect(runtime.activeLoopbackConnCount()).toBe(0);
      expect(hookScripts.map((h) => h.phase)).toEqual(["setup", "cleanup"]);

      const connectAfterClose = await waitForLoopbackPortRelease(bridge.remotePort);
      expect(["ECONNREFUSED", "ECONNRESET", "REBOUND_OK"]).toContain(connectAfterClose);

      for (const cmd of sshServer.getSeenExecCommands()) {
        expect(cmd).not.toMatch(/paseo/iu);
      }
      await new Promise((r) => setTimeout(r, 50));
      expect(sshServer.getActiveSocketCount()).toBe(0);
      expect(sshServer.getActiveChildCount()).toBe(0);
    },
  );

  it.skipIf(SKIP_PUBLIC_NON_LINUX_RTMUXD)(
    "enforces single-flight connect, close-during-connect cleanup, hello rollback, passive disconnect reconnect, spaced bin quoting, and default hook execution",
    async () => {
      await access(NATIVE_RTMUXD_BIN);
      const sshServer = await startMockSshServer({
        authDelayMs: 60,
        fakeInstalledVersion: "rtmuxd 0.1.0 proto=1",
      });
      cleanups.push(() => sshServer.close());

      // 1. Concurrent connect() shares single SSH handshake & single rtmuxd child; spaced remoteBinPath is quoted.
      const runtime = new SshVirtualHostRuntime({
        hostId: "host-concurrent",
        target: { target: `test@127.0.0.1:${sshServer.port}` },
        privateKey: sshServer.clientPrivateKey,
        expectedHostKeyFingerprintSha256: sshServer.hostKeyFingerprintSha256,
        localBinaryPath: NATIVE_RTMUXD_BIN,
        remoteBinPath: "/tmp/my tools/rtmuxd",
        hydrateLoginPath: false,
      });
      cleanups.push(() => runtime.close());

      const [h1, h2] = await Promise.all([runtime.connect(), runtime.connect()]);
      expect(h1).toEqual(h2);
      expect(sshServer.getTotalConnectionCount()).toBe(1);
      expect(sshServer.getAcceptedAuthCount()).toBe(1);
      expect(sshServer.getActiveChildCount()).toBe(1);
      expect(sshServer.getSeenExecCommands().some((c) => c === "'/tmp/my tools/rtmuxd' mux")).toBe(
        true,
      );
      for (const cmd of sshServer.getSeenExecCommands()) {
        expect(cmd).not.toMatch(/paseo/iu);
      }

      // Hook event subscription + dispatch.
      const receivedEvents: string[] = [];
      const unsubscribe = runtime.onHookEvent((ev) => {
        receivedEvents.push(`${ev.provider}:${ev.event}:${ev.activity ?? "none"}`);
      });
      runtime.dispatchRawHookEvent(
        JSON.stringify({ tid: "term-1", provider: "claude", event: "Stop", payload: "{}" }),
      );
      unsubscribe();
      expect(receivedEvents).toEqual(["claude:Stop:idle"]);

      // Blank path rejected; literal backslash preserved (not rewritten to slash); ~ expanded.
      expect(() => normalizeRemotePosixPath("   ")).toThrow();
      expect(normalizeRemotePosixPath("/tmp/a\\b/file.txt")).toBe("/tmp/a\\b/file.txt");
      expect(normalizeRemotePosixPath("~", "/home/ubuntu")).toBe("/home/ubuntu");
      expect(normalizeRemotePosixPath("~/work/../repo", "/home/ubuntu/")).toBe("/home/ubuntu/repo");
      expect(() => normalizeRemotePosixPath("~/repo", null)).toThrow();
      await expect(runtime.listDir("   ")).rejects.toThrow();

      // 2. Passive server disconnect flips isConnected() -> false and allows reconnect.
      sshServer.dropAllClients();
      const disconnected = await new Promise<boolean>((resolve) => {
        const deadline = Date.now() + 1500;
        const poll = () => {
          if (!runtime.isConnected()) {
            resolve(true);
            return;
          }
          if (Date.now() >= deadline) {
            resolve(false);
            return;
          }
          setTimeout(poll, 20);
        };
        poll();
      });
      expect(disconnected).toBe(true);
      const reconnected = await runtime.connect();
      expect(reconnected.protocolVersion).toBe(1);
      expect(runtime.isConnected()).toBe(true);

      // 3. Racing close() against connect() leaves zero leaked sockets/children and allows reconnect.
      await runtime.close();
      await new Promise((r) => setTimeout(r, 50));
      expect(sshServer.getActiveSocketCount()).toBe(0);
      expect(sshServer.getActiveChildCount()).toBe(0);

      const pendingConnect = runtime.connect();
      await new Promise((r) => setTimeout(r, 10));
      await runtime.close();
      await expect(pendingConnect).rejects.toThrow();
      expect(runtime.isConnected()).toBe(false);
      await new Promise((r) => setTimeout(r, 50));
      expect(sshServer.getActiveSocketCount()).toBe(0);
      expect(sshServer.getActiveChildCount()).toBe(0);

      // Can still reconnect after connect()+close().
      const afterRace = await runtime.connect();
      expect(afterRace.protocolVersion).toBe(1);
      await runtime.close();
      await new Promise((r) => setTimeout(r, 50));
      expect(sshServer.getActiveSocketCount()).toBe(0);
      expect(sshServer.getActiveChildCount()).toBe(0);

      // 4. mux.hello() failure rolls back ssh and mux cleanly.
      const failServer = await startMockSshServer({ failMuxBeforeHello: true });
      cleanups.push(() => failServer.close());
      const failRuntime = new SshVirtualHostRuntime({
        hostId: "host-fail-hello",
        target: { target: `test@127.0.0.1:${failServer.port}` },
        privateKey: failServer.clientPrivateKey,
        expectedHostKeyFingerprintSha256: failServer.hostKeyFingerprintSha256,
        remoteMuxCommand: "rtmuxd mux",
      });
      cleanups.push(() => failRuntime.close());
      await expect(failRuntime.connect()).rejects.toThrow();
      expect(failRuntime.isConnected()).toBe(false);
      await new Promise((r) => setTimeout(r, 50));
      expect(failServer.getActiveSocketCount()).toBe(0);
      expect(failServer.getActiveChildCount()).toBe(0);
    },
  );

  it("handles deterministic EXEC_REQ fallback rebase, exitCode 1 failure, close race cleanup, 0x3c hook pushes, and bridge close race", async () => {
    // Case 1: With hello.hookSocketPath + fallback stdout rebase + 0x3c hook pushes.
    const seenExecs: Array<{ command: string; args: string[] }> = [];
    let failNextSetup = false;
    const daemonHookSock = "/run/user/1000/.rtmux-hook-42.sock";
    const mock1 = await startCustomMuxSsh({
      hookSocketPath: daemonHookSock,
      onExecReq: (req, reply) => {
        seenExecs.push(req);
        if (failNextSetup) {
          failNextSetup = false;
          reply({ exitCode: 1, stdout: "", stderr: "permission denied" });
          return;
        }
        if (req.args[1]?.startsWith("set -eu\nrm -rf --")) {
          reply({ exitCode: 0, stdout: "", stderr: "" });
          return;
        }
        reply({ exitCode: 0, stdout: "/tmp/.rtmux-run-1000/.rtmux-fb-sid\n", stderr: "" });
      },
    });
    cleanups.push(() => mock1.close());

    const rt1 = new SshVirtualHostRuntime({
      hostId: "host-mock-hook-1",
      target: { target: `test@127.0.0.1:${mock1.port}` },
      privateKey: mock1.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mock1.hostKeyFingerprintSha256,
      remoteMuxCommand: "rtmuxd mux",
      hydrateLoginPath: false,
    });
    cleanups.push(() => rt1.close());
    await rt1.connect();

    const plan1 = await rt1.prepareAgentHookView({
      sessionId: "fb-sid",
      terminalId: "term-fb-1",
      uid: 1000,
      remoteHomeDir: "/home/ubuntu",
    });
    expect(seenExecs[0]?.command).toBe("sh");
    expect(seenExecs[0]?.args[0]).toBe("-c");
    expect(seenExecs[0]?.args[1]?.trimEnd().endsWith(`printf '%s\\n' "$VIEW_ROOT"`)).toBe(true);
    expect(plan1.viewRoot).toBe("/tmp/.rtmux-run-1000/.rtmux-fb-sid");
    expect(plan1.env.CLAUDE_CONFIG_DIR).toBe("/tmp/.rtmux-run-1000/.rtmux-fb-sid/claude");
    expect(plan1.env.CODEX_HOME).toBe("/tmp/.rtmux-run-1000/.rtmux-fb-sid/codex");
    expect(plan1.env.OPENCODE_CONFIG_DIR).toBe("/tmp/.rtmux-run-1000/.rtmux-fb-sid/opencode");
    expect(plan1.socketPath).toBe(daemonHookSock);
    expect(plan1.env.RTMUX_SOCK).toBe(daemonHookSock);

    // Case 3: exitCode 1 rejects with setup failure message.
    failNextSetup = true;
    await expect(
      rt1.prepareAgentHookView({
        sessionId: "fail-sid",
        terminalId: "term-fail",
        uid: 1000,
        remoteHomeDir: "/home/ubuntu",
      }),
    ).rejects.toThrow(/Hook view setup script failed/iu);

    // End-to-end 0x3c push -> runtime.onHookEvent drives running -> needs-input -> idle for 3 providers.
    const transitions: string[] = [];
    rt1.onHookEvent((ev) => {
      transitions.push(`${ev.provider}:${ev.activity ?? "none"}`);
    });
    for (const raw of [
      "{malformed-hook-json",
      JSON.stringify({ tid: "t1", provider: "claude", event: "UserPromptSubmit", payload: "{}" }),
      JSON.stringify({
        tid: "t1",
        provider: "claude",
        event: "Notification",
        payload: JSON.stringify({ notification_type: "permission_prompt" }),
      }),
      JSON.stringify({ tid: "t1", provider: "claude", event: "Stop", payload: "{}" }),
      JSON.stringify({ tid: "t2", provider: "codex", event: "PreToolUse", payload: "" }),
      JSON.stringify({ tid: "t2", provider: "codex", event: "PermissionRequest", payload: "" }),
      JSON.stringify({ tid: "t2", provider: "codex", event: "Stop", payload: "" }),
      JSON.stringify({
        tid: "t3",
        provider: "opencode",
        event: "session.status.busy",
        payload: "",
      }),
      JSON.stringify({ tid: "t3", provider: "opencode", event: "permission.asked", payload: "" }),
      JSON.stringify({
        tid: "t3",
        provider: "opencode",
        event: "session.status.idle",
        payload: "",
      }),
    ]) {
      mock1.pushHook(raw);
    }
    await new Promise((r) => setTimeout(r, 80));
    expect(transitions).toEqual([
      "claude:running",
      "claude:needs-input",
      "claude:idle",
      "codex:running",
      "codex:needs-input",
      "codex:idle",
      "opencode:running",
      "opencode:needs-input",
      "opencode:idle",
    ]);

    await rt1.close();
    const cleanupCmd = seenExecs.at(-1);
    expect(cleanupCmd?.command).toBe("sh");
    expect(cleanupCmd?.args[0]).toBe("-c");
    expect(cleanupCmd?.args[1]).toContain("rm -rf -- '/tmp/.rtmux-run-1000/.rtmux-fb-sid'");

    // Case 2: Without hello.hookSocketPath, fallback rebase rebinds socketPath to fallback root.
    const mock2 = await startCustomMuxSsh({
      onExecReq: (_req, reply) => {
        reply({ exitCode: 0, stdout: "/tmp/.rtmux-run-1000/.rtmux-fb2-sid\n", stderr: "" });
      },
    });
    cleanups.push(() => mock2.close());
    const rt2 = new SshVirtualHostRuntime({
      hostId: "host-mock-hook-2",
      target: { target: `test@127.0.0.1:${mock2.port}` },
      privateKey: mock2.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mock2.hostKeyFingerprintSha256,
      remoteMuxCommand: "rtmuxd mux",
      hydrateLoginPath: false,
    });
    cleanups.push(() => rt2.close());
    await rt2.connect();
    const plan2 = await rt2.prepareAgentHookView({
      sessionId: "fb2-sid",
      terminalId: "term-fb2",
      uid: 1000,
      remoteHomeDir: "/home/ubuntu",
    });
    expect(plan2.socketPath).toBe("/tmp/.rtmux-run-1000/.rtmux-fb2-sid/hook.sock");
    expect(plan2.env.RTMUX_SOCK).toBe("/tmp/.rtmux-run-1000/.rtmux-fb2-sid/hook.sock");
    await rt2.close();

    // Case 4: Racing close() during prepareAgentHookView cleans BOTH primary and fallback roots,
    // and isConnected() returns false immediately while close() is in flight so connect() waits.
    const hookPhases: Array<{ phase: string; script: string }> = [];
    let releaseSetup!: () => void;
    let releaseTeardown!: () => void;
    const setupGate = new Promise<void>((resolve) => {
      releaseSetup = resolve;
    });
    const teardownGate = new Promise<void>((resolve) => {
      releaseTeardown = resolve;
    });
    let teardownStarted!: () => void;
    const teardownEntered = new Promise<void>((resolve) => {
      teardownStarted = resolve;
    });
    const mock3 = await startCustomMuxSsh({
      onExecReq: (_req, reply) => reply({ exitCode: 0, stdout: "", stderr: "" }),
    });
    cleanups.push(() => mock3.close());
    let delayFirstCleanup = false;
    const rt3 = new SshVirtualHostRuntime({
      hostId: "host-race-close",
      target: { target: `test@127.0.0.1:${mock3.port}` },
      privateKey: mock3.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mock3.hostKeyFingerprintSha256,
      remoteMuxCommand: "rtmuxd mux",
      hydrateLoginPath: false,
      onExecuteHookScript: async (script, phase) => {
        hookPhases.push({ phase, script });
        if (phase === "setup") {
          await setupGate;
          return;
        }
        if (delayFirstCleanup && script.includes(".rtmux-race-sid")) {
          delayFirstCleanup = false;
          teardownStarted();
          await teardownGate;
        }
      },
    });
    cleanups.push(() => rt3.close());
    await rt3.connect();
    const prepPromise = rt3.prepareAgentHookView({
      sessionId: "race-sid",
      terminalId: "term-race",
      uid: 1000,
      remoteHomeDir: "/home/ubuntu",
    });
    await new Promise((r) => setTimeout(r, 15));
    const closePromise = rt3.close();
    expect(rt3.isConnected()).toBe(false);
    releaseSetup();
    await expect(prepPromise).rejects.toThrow(/closed/iu);
    await closePromise;
    const cleanupScripts = hookPhases.filter((h) => h.phase === "cleanup").map((h) => h.script);
    expect(cleanupScripts.some((s) => s.includes("/run/user/1000/.rtmux-race-sid"))).toBe(true);
    expect(cleanupScripts.some((s) => s.includes("/tmp/.rtmux-run-1000/.rtmux-race-sid"))).toBe(
      true,
    );

    // Concurrent connect() waits for in-flight close() before reconnecting.
    await rt3.connect();
    delayFirstCleanup = true;
    hookPhases.length = 0;
    await rt3.prepareAgentHookView({
      sessionId: "race-sid",
      terminalId: "term-race-2",
      uid: 1000,
      remoteHomeDir: "/home/ubuntu",
    });
    await waitForReconnectAfterClose(rt3, teardownEntered, releaseTeardown);
    await rt3.close();

    // Case 5: startMcpBridge racing with close() while cleanup holds mux open unbinds handle and rejects.
    let finishBind!: () => void;
    let markBindArrived!: () => void;
    let markCleanupEntered!: () => void;
    let releaseCleanup!: () => void;
    const bindGate = new Promise<void>((resolve) => {
      finishBind = resolve;
    });
    const bindArrived = new Promise<void>((resolve) => {
      markBindArrived = resolve;
    });
    const cleanupEntered = new Promise<void>((resolve) => {
      markCleanupEntered = resolve;
    });
    const cleanupGate = new Promise<void>((resolve) => {
      releaseCleanup = resolve;
    });
    const mock4 = await startCustomMuxSsh({
      onExecReq: (_req, reply) => reply({ exitCode: 0, stdout: "", stderr: "" }),
      onLoopbackBind: (sendBindOk) => {
        markBindArrived();
        void bindGate.then(sendBindOk);
      },
    });
    cleanups.push(() => mock4.close());
    const rt4 = new SshVirtualHostRuntime({
      hostId: "host-bridge-race",
      target: { target: `test@127.0.0.1:${mock4.port}` },
      privateKey: mock4.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mock4.hostKeyFingerprintSha256,
      remoteMuxCommand: "rtmuxd mux",
      hydrateLoginPath: false,
      onExecuteHookScript: async (_script, phase) => {
        if (phase === "cleanup") {
          markCleanupEntered();
          await cleanupGate;
        }
      },
    });
    cleanups.push(() => rt4.close());
    await rt4.connect();
    await rt4.prepareAgentHookView({
      sessionId: "bridge-race-sid",
      terminalId: "term-br",
      uid: 1000,
      remoteHomeDir: "/home/ubuntu",
    });
    const bridgePromise = rt4.startMcpBridge({ localPort: 19999 });
    await bindArrived;
    const closePromise4 = rt4.close();
    await cleanupEntered;
    finishBind();
    await expect(bridgePromise).rejects.toThrow(/closed/iu);
    releaseCleanup();
    await closePromise4;
    await new Promise((r) => setTimeout(r, 30));
    expect(mock4.getUnbindCount()).toBe(1);
  });

  it("rejects prepareAgentHookView while closing and isolates hook listener errors", async () => {
    let cleanupStarted!: () => void;
    let releaseCleanup!: () => void;
    const cleanupEntered = new Promise<void>((resolve) => {
      cleanupStarted = resolve;
    });
    const cleanupGate = new Promise<void>((resolve) => {
      releaseCleanup = resolve;
    });
    let setupCalls = 0;

    const mock = await startCustomMuxSsh({
      onExecReq: (_req, reply) => reply({ exitCode: 0, stdout: "", stderr: "" }),
    });
    cleanups.push(() => mock.close());

    const rt = new SshVirtualHostRuntime({
      hostId: "host-close-guard",
      target: { target: `test@127.0.0.1:${mock.port}` },
      privateKey: mock.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mock.hostKeyFingerprintSha256,
      remoteMuxCommand: "rtmuxd mux",
      hydrateLoginPath: false,
      onExecuteHookScript: async (_script, phase) => {
        if (phase === "setup") {
          setupCalls += 1;
          return;
        }
        cleanupStarted();
        await cleanupGate;
      },
    });
    cleanups.push(() => rt.close());

    // Listener exceptions must not crash dispatch or skip subsequent listeners.
    const received: string[] = [];
    let unsub2!: () => void;
    rt.onHookEvent(() => {
      throw new Error("boom");
    });
    unsub2 = rt.onHookEvent((ev) => {
      received.push(`${ev.provider}:${ev.activity}`);
      unsub2();
    });
    const rawEvent = JSON.stringify({
      tid: "term-err",
      provider: "claude",
      event: "Stop",
      payload: "{}",
    });
    expect(() => rt.dispatchRawHookEvent(rawEvent)).not.toThrow();
    expect(received).toEqual(["claude:idle"]);

    await rt.connect();
    await rt.prepareAgentHookView({
      sessionId: "guard-sid-1",
      terminalId: "term-1",
      uid: 1000,
      remoteHomeDir: "/home/ubuntu",
    });
    expect(setupCalls).toBe(1);

    const closePromise = rt.close();
    await cleanupEntered;
    await expect(
      rt.prepareAgentHookView({
        sessionId: "guard-sid-2",
        terminalId: "term-2",
        uid: 1000,
        remoteHomeDir: "/home/ubuntu",
      }),
    ).rejects.toThrow(/closing/iu);
    expect(setupCalls).toBe(1);

    releaseCleanup();
    await closePromise;
  });

  it("supports enableTerminalAgentHooks gating, live true->false cleanup, fs/ping helpers, and PTY channel tracking", async () => {
    const hookCalls: Array<{ phase: "setup" | "cleanup"; script: string }> = [];
    const seenEnv: Array<{ key: string; val: string }> = [];
    let shellClosed = false;

    const mock = await startCustomMuxSsh({
      onExecReq: (_req, reply) => reply({ exitCode: 0, stdout: "", stderr: "" }),
      onShellEnv: (key, val) => seenEnv.push({ key, val }),
      onShellOpen: (stream) => {
        stream.once("close", () => {
          shellClosed = true;
        });
      },
    });
    cleanups.push(() => mock.close());

    // Standalone runtime defaults enableTerminalAgentHooks to true.
    const defaultRt = new SshVirtualHostRuntime({
      hostId: "host-hooks-default",
      target: { target: `test@127.0.0.1:${mock.port}` },
      privateKey: mock.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mock.hostKeyFingerprintSha256,
      remoteMuxCommand: "rtmuxd mux",
      hydrateLoginPath: false,
      onExecuteHookScript: async (script, phase) => {
        hookCalls.push({ phase, script });
      },
    });
    cleanups.push(() => defaultRt.close());
    expect(defaultRt.isTerminalAgentHooksEnabled()).toBe(true);
    await defaultRt.connect();

    // Ping, stat, mkdir, remove (and refuse remove("/"))
    expect(await defaultRt.ping("hello-ping")).toBe("hello-ping");
    const st = await defaultRt.stat("/home/ubuntu/work");
    expect(st.kind).toBe("dir");
    await expect(defaultRt.mkdir("/home/ubuntu/work/sub")).resolves.toBeUndefined();
    await expect(
      defaultRt.remove("/home/ubuntu/work/sub", { recursive: true }),
    ).resolves.toBeUndefined();
    await expect(defaultRt.remove("/")).rejects.toThrow();

    // Hook view created while enabled, then live toggle true->false cleans up immediately while staying connected.
    const activePlan = await defaultRt.prepareAgentHookViewIfEnabled({
      sessionId: "live-toggle-1",
      terminalId: "term-lt-1",
      uid: 1000,
      remoteHomeDir: "/home/ubuntu",
    });
    expect(activePlan).not.toBeNull();
    expect(hookCalls.map((c) => c.phase)).toEqual(["setup"]);

    const events: string[] = [];
    defaultRt.onHookEvent((ev) => events.push(`${ev.provider}:${ev.event}`));
    await defaultRt.setTerminalAgentHooksEnabled(false);
    expect(defaultRt.isTerminalAgentHooksEnabled()).toBe(false);
    expect(defaultRt.isConnected()).toBe(true);
    expect(hookCalls.map((c) => c.phase)).toEqual(["setup", "cleanup"]);
    expect(hookCalls[1]?.script).toContain(".rtmux-live-toggle-1");

    expect(
      await defaultRt.prepareAgentHookViewIfEnabled({
        sessionId: "live-toggle-2",
        terminalId: "term-lt-2",
        uid: 1000,
        remoteHomeDir: "/home/ubuntu",
      }),
    ).toBeNull();
    expect(hookCalls).toHaveLength(2);

    mock.pushHook(
      JSON.stringify({ tid: "term-lt-1", provider: "claude", event: "Stop", payload: "{}" }),
    );
    await new Promise((r) => setTimeout(r, 50));
    expect(events).toEqual([]);

    // Re-enabling restores hook view setup and 0x3c delivery.
    await defaultRt.setTerminalAgentHooksEnabled(true);
    const reenabledPlan = await defaultRt.prepareAgentHookViewIfEnabled({
      sessionId: "live-toggle-3",
      terminalId: "term-lt-3",
      uid: 1000,
      remoteHomeDir: "/home/ubuntu",
    });
    expect(reenabledPlan).not.toBeNull();
    mock.pushHook(
      JSON.stringify({ tid: "term-lt-3", provider: "claude", event: "Stop", payload: "{}" }),
    );
    await new Promise((r) => setTimeout(r, 50));
    expect(events).toEqual(["claude:Stop"]);

    // openPtyShell scrubs PASEO_* env and runtime.close() closes tracked PTY channel.
    const pty = await defaultRt.openPtyShell({
      cols: 100,
      rows: 30,
      env: { PASEO_TOKEN: "secret", LEAK: "/tmp/.paseo", KEEP_ENV: "ok" },
    });
    expect(pty).toBeDefined();
    expect(seenEnv.find((e) => e.key === "PASEO_TOKEN")).toBeUndefined();
    expect(seenEnv.find((e) => e.key === "LEAK")).toBeUndefined();
    expect(seenEnv.find((e) => e.key === "KEEP_ENV")?.val).toBe("ok");

    await defaultRt.close();
    await new Promise((r) => setTimeout(r, 50));
    expect(shellClosed).toBe(true);

    // Constructed with enableTerminalAgentHooks: false starts disabled and ignores 0x3c.
    const disabledCalls: string[] = [];
    const disabledRt = new SshVirtualHostRuntime({
      hostId: "host-hooks-off",
      target: { target: `test@127.0.0.1:${mock.port}` },
      privateKey: mock.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mock.hostKeyFingerprintSha256,
      remoteMuxCommand: "rtmuxd mux",
      hydrateLoginPath: false,
      enableTerminalAgentHooks: false,
      onExecuteHookScript: async (_script, phase) => {
        disabledCalls.push(phase);
      },
    });
    cleanups.push(() => disabledRt.close());
    expect(disabledRt.isTerminalAgentHooksEnabled()).toBe(false);
    await disabledRt.connect();
    const offEvents: string[] = [];
    disabledRt.onHookEvent((ev) => offEvents.push(ev.event));
    expect(
      await disabledRt.prepareAgentHookViewIfEnabled({
        sessionId: "off-sid",
        terminalId: "term-off",
        uid: 1000,
        remoteHomeDir: "/home/ubuntu",
      }),
    ).toBeNull();
    expect(disabledCalls).toEqual([]);
    mock.pushHook(
      JSON.stringify({ tid: "term-off", provider: "codex", event: "Stop", payload: "" }),
    );
    await new Promise((r) => setTimeout(r, 50));
    expect(offEvents).toEqual([]);
  });

  it("enforces MF-1 control-char/brand-term/channel-error guards and MF-2 strict path & ancestor remove guards", async () => {
    const ptyInfos: Array<{ term: string; cols: number; rows: number }> = [];
    const mock = await startCustomMuxSsh({
      onExecReq: (_req, reply) => reply({ exitCode: 0, stdout: "", stderr: "" }),
      onPtyInfo: (info) => ptyInfos.push(info),
    });
    cleanups.push(() => mock.close());

    const rt = new SshVirtualHostRuntime({
      hostId: "host-mf1-mf2",
      target: { target: `test@127.0.0.1:${mock.port}` },
      privateKey: mock.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mock.hostKeyFingerprintSha256,
      remoteMuxCommand: "rtmuxd mux",
      hydrateLoginPath: false,
    });
    cleanups.push(() => rt.close());
    await rt.connect();

    // MF-1: normalizeRemotePosixPath rejects all Unicode control chars (Cc) with invalid_path
    for (const bad of ["/tmp/a\u0015id", "/tmp/a\u0003id", "/tmp/a\nid", "/tmp/a\x7f"]) {
      expect(() => normalizeRemotePosixPath(bad)).toThrow(
        expect.objectContaining({ code: "invalid_path" }),
      );
    }

    // MF-2: reject empty, leading/trailing whitespace, relative paths; strip trailing /+ on non-root
    for (const bad of ["", "   ", " /tmp/a", "/tmp/a ", "relative/path", "./foo", ".."]) {
      expect(() => normalizeRemotePosixPath(bad)).toThrow(
        expect.objectContaining({ code: "invalid_path" }),
      );
    }
    expect(normalizeRemotePosixPath("/home/ubuntu/link/")).toBe("/home/ubuntu/link");
    expect(normalizeRemotePosixPath("/home/ubuntu///")).toBe("/home/ubuntu");
    expect(normalizeRemotePosixPath("/")).toBe("/");
    expect(normalizeRemotePosixPath("///")).toBe("/");
    // Default mode accepts Win32 drive path for local rtmuxd.exe E2E; strictPosixAbsolute rejects it
    expect(normalizeRemotePosixPath("C:/Users/demo/")).toBe("C:/Users/demo");
    expect(() =>
      (
        normalizeRemotePosixPath as (
          p: string,
          h?: string | null,
          o?: { strictPosixAbsolute?: boolean },
        ) => string
      )("C:/Users/demo", null, { strictPosixAbsolute: true }),
    ).toThrow(expect.objectContaining({ code: "invalid_path" }));

    // MF-2: remove refuses '/', homeDir, trailing slash homeDir, and all ancestors of homeDir
    for (const unsafe of ["/", "/home/ubuntu", "/home/ubuntu/", "/home", "/home/", "~/.."]) {
      await expect(rt.remove(unsafe, { recursive: true })).rejects.toMatchObject({
        code: "invalid_path",
      });
    }

    // MF-1: openPtyShell rejects control chars in term and falls back on brand token
    await expect(rt.openPtyShell({ term: "xterm\nid" })).rejects.toThrow();
    await expect(rt.openPtyShell({ term: "xterm\u0015" })).rejects.toThrow();

    const ch = await rt.openPtyShell({ term: `xterm-${["pa", "seo"].join("")}` });
    expect(ptyInfos.at(-1)?.term).toBe("xterm-256color");
    expect(ch.listenerCount("error")).toBeGreaterThanOrEqual(1);
    expect(ch.stderr.listenerCount("error")).toBeGreaterThanOrEqual(1);
    // Emitting errors on channel and stderr must not throw uncaught exceptions
    expect(() => ch.emit("error", new Error("synthetic pty error"))).not.toThrow();
    expect(() => ch.stderr.emit("error", new Error("synthetic stderr error"))).not.toThrow();
    await rt.close();
  });

  it("drains in-flight hook setup and rollback cleanup over real mux channel before close or disable (MF-3)", async () => {
    const execLog: Array<{ phase: string; script: string; at: number }> = [];
    let holdNextSetup = false;
    let setupReplyFn: (() => void) | null = null;
    let markSetupArrived: (() => void) | null = null;
    let failNextSetupMode: "none" | "exit1" | "timeout" = "none";

    const mock = await startCustomMuxSsh({
      onExecReq: (req, reply) => {
        const script = req.args[1] ?? "";
        if (script.startsWith("set -eu\nrm -rf --")) {
          execLog.push({ phase: "cleanup", script, at: Date.now() });
          reply({ exitCode: 0, stdout: "", stderr: "" });
          return;
        }
        if (script.includes("VIEW_ROOT=")) {
          execLog.push({ phase: "setup", script, at: Date.now() });
          if (holdNextSetup) {
            holdNextSetup = false;
            setupReplyFn = () => reply({ exitCode: 0, stdout: "", stderr: "" });
            markSetupArrived?.();
            return;
          }
          if (failNextSetupMode === "exit1") {
            failNextSetupMode = "none";
            reply({ exitCode: 1, stdout: "", stderr: "halfway failure" });
            return;
          }
          if (failNextSetupMode === "timeout") {
            failNextSetupMode = "none";
            reply({ exitCode: 0, stdout: "", stderr: "", timedOut: true });
            return;
          }
          reply({ exitCode: 0, stdout: "", stderr: "" });
          return;
        }
        reply({ exitCode: 0, stdout: "", stderr: "" });
      },
    });
    cleanups.push(() => mock.close());

    const makeRuntime = (hostId: string) =>
      new SshVirtualHostRuntime({
        hostId,
        target: { target: `test@127.0.0.1:${mock.port}` },
        privateKey: mock.clientPrivateKey,
        expectedHostKeyFingerprintSha256: mock.hostKeyFingerprintSha256,
        remoteMuxCommand: "rtmuxd mux",
        hydrateLoginPath: false,
      });

    // 1. Delayed setup + concurrent close() over real mux (no onExecuteHookScript injected)
    const rtClose = makeRuntime("host-mf3-close");
    cleanups.push(() => rtClose.close());
    await rtClose.connect();
    let setupArrived = new Promise<void>((r) => {
      markSetupArrived = r;
    });
    holdNextSetup = true;
    const prepClose = rtClose.prepareAgentHookView({
      sessionId: "mf3-close",
      terminalId: "t-mf3-1",
      uid: 1000,
      remoteHomeDir: "/home/ubuntu",
    });
    await setupArrived;
    let closeSettled = false;
    const closePromise = rtClose.close().then(() => {
      closeSettled = true;
      return undefined;
    });
    await new Promise((r) => setTimeout(r, 30));
    expect(closeSettled).toBe(false);
    setupReplyFn!();
    await expect(prepClose).rejects.toThrow(/closed/iu);
    await closePromise;
    const closeCleanups = execLog.filter((e) => e.phase === "cleanup").map((e) => e.script);
    expect(closeCleanups.some((s) => s.includes("/run/user/1000/.rtmux-mf3-close"))).toBe(true);
    expect(closeCleanups.some((s) => s.includes("/tmp/.rtmux-run-1000/.rtmux-mf3-close"))).toBe(
      true,
    );

    // 2. Delayed setup + concurrent setTerminalAgentHooksEnabled(false) over real mux
    execLog.length = 0;
    const rtDisable = makeRuntime("host-mf3-disable");
    cleanups.push(() => rtDisable.close());
    await rtDisable.connect();
    setupArrived = new Promise<void>((r) => {
      markSetupArrived = r;
    });
    holdNextSetup = true;
    const prepDisable = rtDisable.prepareAgentHookView({
      sessionId: "mf3-dis",
      terminalId: "t-mf3-2",
      uid: 1000,
      remoteHomeDir: "/home/ubuntu",
    });
    await setupArrived;
    let disableSettled = false;
    const disablePromise = rtDisable.setTerminalAgentHooksEnabled(false).then(() => {
      disableSettled = true;
      return undefined;
    });
    await new Promise((r) => setTimeout(r, 30));
    expect(disableSettled).toBe(false);
    setupReplyFn!();
    await expect(prepDisable).rejects.toThrow(/disabled/iu);
    await disablePromise;
    const disCleanups = execLog.filter((e) => e.phase === "cleanup").map((e) => e.script);
    expect(disCleanups.some((s) => s.includes("/run/user/1000/.rtmux-mf3-dis"))).toBe(true);
    expect(disCleanups.some((s) => s.includes("/tmp/.rtmux-run-1000/.rtmux-mf3-dis"))).toBe(true);

    // 3. Setup fails halfway (exitCode 1 and timeout) -> rollback cleanup runs for both roots
    for (const mode of ["exit1", "timeout"] as const) {
      execLog.length = 0;
      await rtDisable.setTerminalAgentHooksEnabled(true);
      failNextSetupMode = mode;
      await expect(
        rtDisable.prepareAgentHookView({
          sessionId: `mf3-${mode}`,
          terminalId: `t-${mode}`,
          uid: 1000,
          remoteHomeDir: "/home/ubuntu",
        }),
      ).rejects.toThrow(/Hook view setup script failed/iu);
      const rbCleanups = execLog.filter((e) => e.phase === "cleanup").map((e) => e.script);
      expect(rbCleanups.some((s) => s.includes(`/run/user/1000/.rtmux-mf3-${mode}`))).toBe(true);
      expect(rbCleanups.some((s) => s.includes(`/tmp/.rtmux-run-1000/.rtmux-mf3-${mode}`))).toBe(
        true,
      );
    }
    await rtDisable.close();
  });

  it.skipIf(SKIP_PUBLIC_NON_LINUX_RTMUXD)(
    "probes remote FUSE capability via rtmuxd fuse-probe and falls back smoothly to remote_disk_fallback",
    async () => {
      await access(NATIVE_RTMUXD_BIN);
      // 1. Real native rtmuxd binary on Windows exits 1 -> smooth fallback.
      const realServer = await startMockSshServer();
      cleanups.push(() => realServer.close());
      const realRt = new SshVirtualHostRuntime({
        hostId: "host-fuse-real",
        target: { target: `test@127.0.0.1:${realServer.port}` },
        privateKey: realServer.clientPrivateKey,
        expectedHostKeyFingerprintSha256: realServer.hostKeyFingerprintSha256,
        remoteMuxCommand: "rtmuxd mux",
        hydrateLoginPath: false,
      });
      cleanups.push(() => realRt.close());
      await realRt.connect();
      expect(realRt.getWorkspaceMode()).toBe("remote_disk_fallback");

      // Copy native rtmuxd binary into a brand-free temp dir because resolveFuseProbeCommand rejects branded paths locally.
      const cleanBinDir = await mkdtemp(path.join(os.tmpdir(), "rtmux-probe-bin-"));
      cleanups.push(() => rm(cleanBinDir, { recursive: true, force: true }));
      const cleanBinPath = path.join(cleanBinDir, path.basename(NATIVE_RTMUXD_BIN));
      await copyFile(NATIVE_RTMUXD_BIN, cleanBinPath);

      const realProbe = await realRt.probeRemoteFuseCapability({
        remoteBinPath: cleanBinPath,
      });
      if (process.platform !== "linux") {
        expect(realProbe.supported).toBe(false);
        expect(realProbe.workspaceMode).toBe("remote_disk_fallback");
        expect(realProbe.detail).toMatch(/fuse-probe is only supported on Linux/iu);
      } else if (realProbe.supported) {
        expect(realProbe.workspaceMode).toBe("fuse_vfs");
        expect(realProbe.platform).toBe("linux");
        expect(realProbe.devFuse).toBe(true);
        expect(realProbe.fusermount3).toBe(true);
      } else {
        expect(realProbe.workspaceMode).toBe("remote_disk_fallback");
        expect(realProbe.detail).toMatch(/fuse probe requirements not satisfied/iu);
      }
      await realRt.close();

      // 2. Mock Linux fuse-probe responses: ready vs missing /dev/fuse vs permission denied.
      let probeReply: { exitCode: number; stdout: string; stderr: string } = {
        exitCode: 0,
        stdout: JSON.stringify({
          ok: true,
          platform: "linux",
          nonDumpable: true,
          devFuse: true,
          fusermount3: true,
          fusermount3Version: "fusermount3 version: 3.14.0",
        }),
        stderr: "",
      };
      const mock = await startCustomMuxSsh({
        onExecReq: (req, reply) => {
          if (req.args[0] === "fuse-probe") {
            reply(probeReply);
            return;
          }
          reply({ exitCode: 0, stdout: "", stderr: "" });
        },
      });
      cleanups.push(() => mock.close());
      const mockRt = new SshVirtualHostRuntime({
        hostId: "host-fuse-mock",
        target: { target: `test@127.0.0.1:${mock.port}` },
        privateKey: mock.clientPrivateKey,
        expectedHostKeyFingerprintSha256: mock.hostKeyFingerprintSha256,
        remoteMuxCommand: "/opt/bin/rtmuxd mux",
        hydrateLoginPath: false,
      });
      cleanups.push(() => mockRt.close());
      await mockRt.connect();

      const ready = await mockRt.probeRemoteFuseCapability();
      expect(ready).toMatchObject({
        supported: true,
        workspaceMode: "fuse_vfs",
        devFuse: true,
        fusermount3: true,
      });
      expect(mockRt.getWorkspaceMode()).toBe("fuse_vfs");

      probeReply = {
        exitCode: 1,
        stdout: JSON.stringify({
          ok: false,
          platform: "linux",
          nonDumpable: true,
          devFuse: false,
          fusermount3: true,
          fusermount3Version: "3.14.0",
        }),
        stderr: "rtmuxd fuse-probe error: fuse probe requirements not satisfied",
      };
      const noDevFuse = await mockRt.probeRemoteFuseCapability();
      expect(noDevFuse).toMatchObject({
        supported: false,
        workspaceMode: "remote_disk_fallback",
        devFuse: false,
      });
      expect(mockRt.getWorkspaceMode()).toBe("remote_disk_fallback");

      probeReply = {
        exitCode: 1,
        stdout: "",
        stderr: "fusermount3: permission denied",
      };
      const denied = await mockRt.probeRemoteFuseCapability();
      expect(denied.supported).toBe(false);
      expect(denied.workspaceMode).toBe("remote_disk_fallback");
      expect(denied.detail).toContain("permission denied");
    },
  );

  it.skipIf(SKIP_PUBLIC_NON_LINUX_RTMUXD)(
    "executes three-phase live directory migration (0x40..0x43) with real rtmuxd --overlay-root disk bytes, XXH3_128 verification, and rollback",
    async () => {
      await access(NATIVE_RTMUXD_BIN);
      const tempRoot = await mkdtemp(path.join(os.tmpdir(), "rtmux-mig-e2e-"));
      cleanups.push(() => rm(tempRoot, { recursive: true, force: true }));
      const overlayRoot = path.join(tempRoot, "ovl");
      const localBaseRoot = path.join(tempRoot, "local-base");
      const extTargetDir = path.join(tempRoot, "ext-release");
      await mkdir(overlayRoot, { recursive: true });
      await mkdir(localBaseRoot, { recursive: true });

      // Prepare real fixture files covering 0B, 7B, 64B, 200B, and 100 KiB.
      const makePayload = (len: number) => {
        const b = Buffer.allocUnsafe(len);
        for (let i = 0; i < len; i += 1) b[i] = (i * 73 + 11) & 0xff;
        return b;
      };
      const fileSpecs: ReadonlyArray<{ rel: string; data: Buffer }> = [
        { rel: "empty.bin", data: makePayload(0) },
        { rel: "seven.bin", data: makePayload(7) },
        { rel: "sixtyfour.bin", data: makePayload(64) },
        { rel: "twohundred.bin", data: makePayload(200) },
        { rel: "nested/large.bin", data: makePayload(100 * 1024) },
      ];
      const writeTree = async (dir: string) => {
        await mkdir(path.join(dir, "nested"), { recursive: true });
        for (const spec of fileSpecs) {
          await writeFile(path.join(dir, ...spec.rel.split("/")), spec.data);
        }
      };
      const assertTree = async (dir: string) => {
        for (const spec of fileSpecs) {
          const got = await readFile(path.join(dir, ...spec.rel.split("/")));
          expect(xxh3_128Hex(got), spec.rel).toBe(xxh3_128Hex(spec.data));
          expect(got.equals(spec.data), spec.rel).toBe(true);
        }
      };

      const realServer = await startMockSshServer({ overlayRoot, cwd: tempRoot });
      cleanups.push(() => realServer.close());
      const realRt = new SshVirtualHostRuntime({
        hostId: "host-mig-real",
        target: { target: `test@127.0.0.1:${realServer.port}` },
        privateKey: realServer.clientPrivateKey,
        expectedHostKeyFingerprintSha256: realServer.hostKeyFingerprintSha256,
        remoteMuxCommand: "rtmuxd mux",
        hydrateLoginPath: false,
      });
      cleanups.push(() => realRt.close());
      await realRt.connect();

      // 1. LocalBaseToRemoteOverlay with keepSourceSnapshot: false removes local source after commit.
      await writeTree(path.join(localBaseRoot, "push-drop"));
      const pushDropRes = await realRt.executeDirectoryMigration({
        relPath: "push-drop",
        direction: "LocalBaseToRemoteOverlay",
        localBaseRoot,
        keepSourceSnapshot: false,
        explicitZstdLevel: 3,
      });
      expect(pushDropRes.status, pushDropRes.error).toBe("completed");
      expect(pushDropRes.execution.routeFlippedTo).toBe("RemoteOverlay");
      await assertTree(path.join(overlayRoot, "push-drop"));
      await expect(readFile(path.join(localBaseRoot, "push-drop", "seven.bin"))).rejects.toThrow();

      // 2. LocalBaseToRemoteOverlay with keepSourceSnapshot: true keeps local source.
      await writeTree(path.join(localBaseRoot, "push-keep"));
      const pushKeepRes = await realRt.executeDirectoryMigration({
        relPath: "push-keep",
        direction: "LocalBaseToRemoteOverlay",
        localBaseRoot,
        keepSourceSnapshot: true,
        explicitZstdLevel: 3,
      });
      expect(pushKeepRes.status, pushKeepRes.error).toBe("completed");
      await assertTree(path.join(overlayRoot, "push-keep"));
      await assertTree(path.join(localBaseRoot, "push-keep"));

      // 3. RemoteOverlayToLocalBase streams RMA1 archive from rtmuxd.exe, verifies XXH3_128, swaps locally.
      await writeTree(path.join(overlayRoot, "pull-deps"));
      const pullRes = await realRt.executeDirectoryMigration({
        relPath: "pull-deps",
        direction: "RemoteOverlayToLocalBase",
        localBaseRoot,
        keepSourceSnapshot: true,
        explicitZstdLevel: 3,
      });
      expect(pullRes.status, pullRes.error).toBe("completed");
      expect(pullRes.execution.routeFlippedTo).toBe("LocalBase");
      await assertTree(path.join(localBaseRoot, "pull-deps"));

      // 4. ReleaseToExternalTarget writes files to external target path without flipping route.
      const driveRoot = path.parse(tempRoot).root;
      const posixExternal = `/${path.relative(driveRoot, extTargetDir).replaceAll("\\", "/")}`;
      const releaseRes = await realRt.executeDirectoryMigration({
        relPath: "push-keep",
        direction: "ReleaseToExternalTarget",
        localBaseRoot,
        externalTargetPath: posixExternal,
        keepSourceSnapshot: true,
        explicitZstdLevel: 3,
      });
      expect(releaseRes.status, releaseRes.error).toBe("completed");
      expect(releaseRes.execution.routeFlippedTo).toBeNull();
      await assertTree(extTargetDir);

      // 5. Tampered manifestXxh3Hex rolls back cleanly and preserves local source & avoids writing remote dest.
      await writeTree(path.join(localBaseRoot, "push-tamper"));
      const tamperRes = await realRt.executeDirectoryMigration({
        relPath: "push-tamper",
        direction: "LocalBaseToRemoteOverlay",
        localBaseRoot,
        keepSourceSnapshot: false,
        manifestXxh3Hex: "f".repeat(32),
      });
      expect(tamperRes.status).toBe("rolled_back");
      await assertTree(path.join(localBaseRoot, "push-tamper"));
      await expect(readFile(path.join(overlayRoot, "push-tamper", "seven.bin"))).rejects.toThrow();
      await realRt.close();

      // 6. Mock 3-phase flow: Phase 2 abort + AbortSignal abort + Phase 3 digest rollback.
      const seenStartDirections: string[] = [];
      const seenAborts: string[] = [];
      let mode: MockMigrationMode = "ok";
      const mockMig = await startMockMigrationMuxSsh({
        getMode: () => mode,
        seenStartDirections,
        seenAborts,
      });
      cleanups.push(() => mockMig.close());

      const rt = new SshVirtualHostRuntime({
        hostId: "host-mig-mock",
        target: { target: `test@127.0.0.1:${mockMig.port}` },
        privateKey: mockMig.clientPrivateKey,
        expectedHostKeyFingerprintSha256: mockMig.hostKeyFingerprintSha256,
        remoteMuxCommand: "rtmuxd mux",
        hydrateLoginPath: false,
      });
      cleanups.push(() => rt.close());
      await rt.connect();

      const progressEvents: number[] = [];
      const okRes = await rt.executeDirectoryMigration({
        migrationId: "mig-happy-1",
        relPath: "deps",
        direction: "RemoteOverlayToLocalBase",
        localBaseRoot,
        explicitZstdLevel: 9,
        onProgress: (ev) => progressEvents.push(ev.filesTransferred),
      });
      expect(seenStartDirections).toEqual(["remoteOverlayToLocalBase"]);
      expect(progressEvents).toEqual([3]);
      expect(okRes).toMatchObject({
        migrationId: "mig-happy-1",
        status: "completed",
        execution: {
          filesTransferred: 3,
          bytesTransferred: 2048,
          zstdLevelUsed: 9,
          manifestXxh3Hex: MOCK_PULL_DIGEST,
          warmedChunkCount: 4,
          routeFlippedTo: "LocalBase",
        },
      });
      expect(await readFile(path.join(localBaseRoot, "deps", "a.txt"), "utf8")).toBe("mock-a");

      mode = "fail-phase2";
      const p2Fail = await rt.executeDirectoryMigration({
        migrationId: "mig-p2-fail",
        relPath: "deps",
        direction: "LocalBaseToRemoteOverlay",
      });
      expect(seenStartDirections.at(-1)).toBe("localBaseToRemoteOverlay");
      expect(p2Fail.status).toBe("rolled_back");
      expect(seenAborts).toContain("mig-p2-fail");
      expect(p2Fail.abortReceipt).toMatchObject({
        ok: true,
        stagingRemoved: true,
        barrierReleased: true,
        fdsRestored: true,
      });

      mode = "slow-phase1";
      const controller = new AbortController();
      setTimeout(() => controller.abort(), 10);
      const abortedRes = await rt.executeDirectoryMigration({
        migrationId: "mig-aborted",
        relPath: "dist",
        direction: "ReleaseToExternalTarget",
        externalTargetPath: "/home/ubuntu/releases/v1",
        signal: controller.signal,
      });
      expect(seenStartDirections.at(-1)).toBe("releaseToExternalTarget");
      expect(abortedRes.status).toBe("rolled_back");
      expect(seenAborts).toContain("mig-aborted");

      mode = "fail-phase3";
      const p3Fail = await rt.executeDirectoryMigration({
        migrationId: "mig-p3-fail",
        relPath: "deps",
        direction: "RemoteOverlayToLocalBase",
        localBaseRoot,
      });
      expect(p3Fail.status).toBe("rolled_back");
      expect(p3Fail.error).toContain("manifest digest mismatch");
      expect(seenAborts).not.toContain("mig-p3-fail");
    },
  );

  it("manages startFuseWorkspace/stopFuseWorkspace lifecycle, watchdog ping, migration routing, attachLocalVfsHost replacement, and extractBinFromMuxCommand (MF-2)", async () => {
    // 1. extractBinFromMuxCommand parses quoted $HOME and '\'' escapes cleanly.
    expect(extractBinFromMuxCommand('"$HOME/.cache/rtmux/bin/rtmuxd" mux')).toBe(
      "~/.cache/rtmux/bin/rtmuxd",
    );
    expect(extractBinFromMuxCommand(`"$HOME"/'.cache/rtmux/bin/rtmuxd' mux`)).toBe(
      "~/.cache/rtmux/bin/rtmuxd",
    );
    expect(extractBinFromMuxCommand(`'/opt/it'\\''s/rtmuxd' mux`)).toBe("/opt/it's/rtmuxd");

    const localRepo = await mkdtemp(path.join(os.tmpdir(), "rtmux-fuse-ws-"));
    cleanups.push(() => rm(localRepo, { recursive: true, force: true }));
    await writeFile(path.join(localRepo, "hello.txt"), "hi", "utf8");

    const state: FuseWorkspaceMockState = {
      probeSupported: false,
      seenExecCmds: [],
      fuseChannelPings: 0,
      fuseChannelClosed: false,
      fuseMigrationHits: 0,
    };
    const mock = await startFuseWorkspaceMockSsh(state);
    cleanups.push(() => mock.close());

    const rt = new SshVirtualHostRuntime({
      hostId: "host-fuse-ws",
      target: { target: `test@127.0.0.1:${mock.port}` },
      privateKey: mock.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mock.hostKeyFingerprintSha256,
      remoteMuxCommand: "/opt/bin/rtmuxd mux",
      hydrateLoginPath: false,
    });
    cleanups.push(() => rt.close());
    await rt.connect();

    // 2. resolveFuseProbeCommand rejects control chars and brand token locally.
    const brandWord = ["pa", "seo"].join("");
    await expect(
      rt.probeRemoteFuseCapability({ remoteBinPath: `/tmp/${brandWord}/rtmuxd` }),
    ).rejects.toMatchObject({ code: "invalid_params" });
    await expect(
      rt.probeRemoteFuseCapability({ remoteBinPath: "/tmp/rtmuxd\nbad" }),
    ).rejects.toMatchObject({ code: "invalid_params" });

    // 3. Unsupported probe falls back smoothly without throwing.
    const fb = await rt.startFuseWorkspace({
      mountPath: "/run/user/1000/ws-1",
      repoName: "demo",
      heartbeatSecs: 3,
      rootPids: [1001],
      vfsOptions: { mode: "repo_only", localRepoRoot: localRepo },
    });
    expect(fb.mounted).toBe(false);
    expect(fb.workspaceMode).toBe("remote_disk_fallback");
    expect(rt.getWorkspaceMode()).toBe("remote_disk_fallback");

    // 4. Supported probe launches dedicated rtmuxd fuse channel with watchdog ping & routes migration.
    state.probeSupported = true;
    const mounted = await rt.startFuseWorkspace({
      mountPath: "/run/user/1000/ws-1",
      repoName: "demo",
      heartbeatSecs: 3,
      heartbeatIntervalMs: 30,
      rootPids: [1001],
      overlayRoot: "/var/tmp/.rtmux-1000/ovl-demo",
      casRoot: "/home/ubuntu/.cache/rtmux/blobs",
      denyErrno: "eacces",
      vfsOptions: { mode: "repo_only", localRepoRoot: localRepo },
    });
    expect(mounted.mounted).toBe(true);
    expect(mounted.workspaceMode).toBe("fuse_mounted");
    expect(rt.getWorkspaceMode()).toBe("fuse_mounted");
    const fuseCmd = state.seenExecCmds.find((c) => c.includes(" fuse "));
    expect(fuseCmd).toBeDefined();
    expect(fuseCmd).toContain("--mount");
    expect(fuseCmd).toContain("--repo-name");
    expect(fuseCmd).toContain("--heartbeat-secs");
    expect(fuseCmd).toContain("--root-pid");
    expect(fuseCmd).toContain("--overlay-root");
    expect(fuseCmd).toContain("--cas-root");
    expect(fuseCmd).toContain("--deny-errno");

    await new Promise((r) => setTimeout(r, 90));
    expect(state.fuseChannelPings).toBeGreaterThanOrEqual(2);

    await mkdir(path.join(localRepo, "sub"), { recursive: true });
    await writeFile(path.join(localRepo, "sub", "f.txt"), "x", "utf8");
    await rt.executeDirectoryMigration({
      relPath: "sub",
      direction: "LocalBaseToRemoteOverlay",
      localBaseRoot: localRepo,
    });
    expect(state.fuseMigrationHits).toBe(1);

    rt.stopFuseWorkspace();
    await new Promise((r) => setTimeout(r, 40));
    expect(state.fuseChannelClosed).toBe(true);
    expect(rt.getWorkspaceMode()).toBe("remote_disk_fallback");

    // 5. attachLocalVfsHost replaces previous instance and close() cleans it up.
    const v1 = rt.attachLocalVfsHost({ mode: "repo_only", localRepoRoot: localRepo });
    const v2 = rt.attachLocalVfsHost({ mode: "repo_only", localRepoRoot: localRepo });
    expect(v1.isClosed()).toBe(true);
    expect(v2.isClosed()).toBe(false);
    await rt.close();
    expect(v2.isClosed()).toBe(true);
  });

  it("blocks intermediate symlink/junction escapes and dangling destinations during push and pull migrations (MF-R2-1)", async () => {
    const tempRoot = await mkdtemp(path.join(os.tmpdir(), "rtmux-mig-mf-r2-1-"));
    cleanups.push(() => rm(tempRoot, { recursive: true, force: true }));
    const localBaseRoot = path.join(tempRoot, "base");
    const outsideDir = path.join(tempRoot, "outside");
    await mkdir(localBaseRoot, { recursive: true });
    await mkdir(path.join(outsideDir, "secret"), { recursive: true });
    await writeFile(path.join(outsideDir, "secret", "secret.txt"), "TOP-SECRET", "utf8");

    const linkKind = process.platform === "win32" ? "junction" : "dir";
    await symlink(outsideDir, path.join(localBaseRoot, "escape-mid"), linkKind);

    const goneTarget = path.join(outsideDir, "gone-dest");
    const danglingDest = path.join(localBaseRoot, "dangling-dest");
    await mkdir(goneTarget, { recursive: true });
    await symlink(goneTarget, danglingDest, linkKind);
    await rm(goneTarget, { recursive: true, force: true });

    const seenStartDirections: string[] = [];
    const seenCommits: string[] = [];
    const seenAborts: string[] = [];
    const mockMig = await startMockMigrationMuxSsh({
      getMode: () => "ok",
      seenStartDirections,
      seenCommits,
      seenAborts,
    });
    cleanups.push(() => mockMig.close());

    const rt = new SshVirtualHostRuntime({
      hostId: "host-mig-mf-r2-1",
      target: { target: `test@127.0.0.1:${mockMig.port}` },
      privateKey: mockMig.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mockMig.hostKeyFingerprintSha256,
      remoteMuxCommand: "rtmuxd mux",
      hydrateLoginPath: false,
    });
    cleanups.push(() => rt.close());
    await rt.connect();

    const pushEsc = await rt.executeDirectoryMigration({
      migrationId: "mig-push-esc",
      relPath: "escape-mid/secret",
      direction: "LocalBaseToRemoteOverlay",
      localBaseRoot,
      keepSourceSnapshot: false,
    });
    expect(pushEsc.status).toBe("rolled_back");
    expect(pushEsc.error).toMatch(/symlink|reparse|escape/iu);
    expect(seenStartDirections).toHaveLength(0);
    expect(await readFile(path.join(outsideDir, "secret", "secret.txt"), "utf8")).toBe(
      "TOP-SECRET",
    );

    const pullEsc = await rt.executeDirectoryMigration({
      migrationId: "mig-pull-esc",
      relPath: "escape-mid/dest",
      direction: "RemoteOverlayToLocalBase",
      localBaseRoot,
    });
    expect(pullEsc.status).toBe("rolled_back");
    expect(pullEsc.error).toMatch(/symlink|reparse|escape/iu);
    expect(seenStartDirections).toHaveLength(0);
    await expect(lstat(path.join(outsideDir, "dest"))).rejects.toThrow();

    const pullDangle = await rt.executeDirectoryMigration({
      migrationId: "mig-pull-dangle",
      relPath: "dangling-dest",
      direction: "RemoteOverlayToLocalBase",
      localBaseRoot,
    });
    expect(pullDangle.status).toBe("rolled_back");
    expect(pullDangle.error).toMatch(/symlink|reparse/iu);
    expect(seenStartDirections).toHaveLength(0);

    let injected = false;
    const pullToctou = await rt.executeDirectoryMigration({
      migrationId: "mig-pull-toctou",
      relPath: "late-dangle",
      direction: "RemoteOverlayToLocalBase",
      localBaseRoot,
      onProgress: () => {
        if (injected) return;
        injected = true;
        const lateTarget = path.join(outsideDir, "late-target");
        mkdirSync(lateTarget, { recursive: true });
        symlinkSync(lateTarget, path.join(localBaseRoot, "late-dangle"), linkKind);
        rmSync(lateTarget, { recursive: true, force: true });
      },
    });
    expect(injected).toBe(true);
    expect(pullToctou.status).toBe("rolled_back");
    expect(pullToctou.error).toMatch(/symlink|reparse/iu);
    expect(seenCommits).not.toContain("mig-pull-toctou");
    expect(seenAborts).toContain("mig-pull-toctou");
  });

  it("enforces startFuseWorkspace heartbeatSecs=1 interval < 333ms, bad-vfsOptions/concurrency cleanup, and denyErrno validation (MF-R2-3)", async () => {
    const localRepo = await mkdtemp(path.join(os.tmpdir(), "rtmux-fuse-mf-r2-3-"));
    cleanups.push(() => rm(localRepo, { recursive: true, force: true }));

    const state: FuseWorkspaceMockState = {
      probeSupported: true,
      seenExecCmds: [],
      fuseChannelPings: 0,
      fuseChannelClosed: false,
      fuseMigrationHits: 0,
      activeFuseChannels: 0,
      totalFuseChannelsOpened: 0,
    };
    const mock = await startFuseWorkspaceMockSsh(state);
    cleanups.push(() => mock.close());

    const rt = new SshVirtualHostRuntime({
      hostId: "host-fuse-mf-r2-3",
      target: { target: `test@127.0.0.1:${mock.port}` },
      privateKey: mock.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mock.hostKeyFingerprintSha256,
      remoteMuxCommand: "/opt/bin/rtmuxd mux",
      hydrateLoginPath: false,
    });
    cleanups.push(() => rt.close());
    await rt.connect();

    for (const badDeny of ["eacces; id", ""]) {
      await expect(
        rt.startFuseWorkspace({
          mountPath: "/run/user/1000/ws-bad",
          repoName: "demo",
          denyErrno: badDeny as "eacces",
          vfsOptions: { mode: "repo_only", localRepoRoot: localRepo },
        }),
      ).rejects.toMatchObject({ code: "invalid_params" });
    }
    expect(state.activeFuseChannels).toBe(0);
    expect(state.seenExecCmds.some((cmd) => cmd.includes("eacces; id"))).toBe(false);

    await expect(
      rt.startFuseWorkspace({
        mountPath: "/run/user/1000/ws-bad-vfs",
        repoName: "demo",
        vfsOptions: { mode: "repo_only", localRepoRoot: localRepo, repoName: "../bad" },
      }),
    ).rejects.toThrow();
    await new Promise((r) => setTimeout(r, 40));
    expect(state.activeFuseChannels).toBe(0);

    state.fuseChannelPings = 0;
    const mountedFast = await rt.startFuseWorkspace({
      mountPath: "/run/user/1000/ws-hb1",
      repoName: "demo",
      heartbeatSecs: 1,
      vfsOptions: { mode: "repo_only", localRepoRoot: localRepo },
    });
    expect(mountedFast.mounted).toBe(true);
    await new Promise((r) => setTimeout(r, 800));
    expect(state.fuseChannelPings).toBeGreaterThanOrEqual(2);

    const [c1, c2] = await Promise.all([
      rt.startFuseWorkspace({
        mountPath: "/run/user/1000/ws-conc-1",
        repoName: "demo",
        heartbeatSecs: 5,
        heartbeatIntervalMs: 40,
        vfsOptions: { mode: "repo_only", localRepoRoot: localRepo },
      }),
      rt.startFuseWorkspace({
        mountPath: "/run/user/1000/ws-conc-2",
        repoName: "demo",
        heartbeatSecs: 5,
        heartbeatIntervalMs: 40,
        vfsOptions: { mode: "repo_only", localRepoRoot: localRepo },
      }),
    ]);
    expect(c1.mounted && c2.mounted).toBe(true);
    await new Promise((r) => setTimeout(r, 60));
    expect(state.activeFuseChannels).toBe(1);

    rt.stopFuseWorkspace();
    await new Promise((r) => setTimeout(r, 50));
    expect(state.activeFuseChannels).toBe(0);
  });

  it("handles overtaken HighControl 0x40/0x42 arriving before NormalBulk 0x41 phase 1 and phase 2 deltas (MF-R3-1)", async () => {
    const localBaseRoot = await mkdtemp(path.join(os.tmpdir(), "rtmux-mig-mf-r3-1-"));
    cleanups.push(() => rm(localBaseRoot, { recursive: true, force: true }));

    let mode: OvertakenMockMode = "overtaken-phase1-and-phase2";
    const state: OvertakenMockState = {
      getMode: () => mode,
      seenCommitManifestCounts: [],
      seenAborts: [],
      timers: new Set(),
    };
    const mock = await startOvertakenPullMigrationMockSsh(state);
    cleanups.push(() => mock.close());

    const rt = new SshVirtualHostRuntime({
      hostId: "host-mig-mf-r3-1",
      target: { target: `test@127.0.0.1:${mock.port}` },
      privateKey: mock.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mock.hostKeyFingerprintSha256,
      remoteMuxCommand: "rtmuxd mux",
      hydrateLoginPath: false,
    });
    cleanups.push(() => rt.close());
    await rt.connect();

    // 1. Both 0x40 and 0x42 overtake 0x41 (phase 1 and phase 2 delta).
    const okRes = await rt.executeDirectoryMigration({
      migrationId: "mig-overtaken-1",
      relPath: "deps-overtaken",
      direction: "RemoteOverlayToLocalBase",
      localBaseRoot,
    });
    expect(okRes.status, okRes.error).toBe("completed");
    expect(state.seenCommitManifestCounts).toEqual([2]);
    expect(await readFile(path.join(localBaseRoot, "deps-overtaken", "p1.txt"), "utf8")).toBe(
      "phase-1",
    );
    expect(await readFile(path.join(localBaseRoot, "deps-overtaken", "shared.txt"), "utf8")).toBe(
      "v2",
    );
    expect(
      await readFile(path.join(localBaseRoot, "deps-overtaken", "nested", "p2.txt"), "utf8"),
    ).toBe("delta-2");

    // 2. Missing Phase 2 delta fails deterministically after bounded wait instead of hanging 30s.
    mode = "missing-phase2";
    const missingP2Start = performance.now();
    const missingP2 = await rt.executeDirectoryMigration({
      migrationId: "mig-missing-p2",
      relPath: "deps-missing-p2",
      direction: "RemoteOverlayToLocalBase",
      localBaseRoot,
      timeoutMs: 180,
    });
    const missingP2Elapsed = performance.now() - missingP2Start;
    expect(missingP2.status).toBe("rolled_back");
    expect(missingP2.error).toMatch(/digest mismatch/iu);
    expect(missingP2Elapsed).toBeLessThan(1000);

    // 3. Missing Phase 1 archive aborts cleanly when caller AbortSignal fires.
    mode = "missing-phase1";
    const controller = new AbortController();
    setTimeout(() => controller.abort(), 30);
    const missingP1Start = performance.now();
    const missingP1 = await rt.executeDirectoryMigration({
      migrationId: "mig-missing-p1",
      relPath: "deps-missing-p1",
      direction: "RemoteOverlayToLocalBase",
      localBaseRoot,
      signal: controller.signal,
    });
    const missingP1Elapsed = performance.now() - missingP1Start;
    expect(missingP1.status).toBe("rolled_back");
    expect(state.seenAborts).toContain("mig-missing-p1");
    expect(missingP1Elapsed).toBeLessThan(1000);
  });

  it("passes parentMode, sibling whitelist, and dynamicSiblingPolicy flags in startFuseWorkspace and rejects invalid tokens (MF-1)", async () => {
    const localRepo = await mkdtemp(path.join(os.tmpdir(), "rtmux-fuse-mf1-flags-"));
    cleanups.push(() => rm(localRepo, { recursive: true, force: true }));

    const state: FuseWorkspaceMockState = {
      probeSupported: true,
      seenExecCmds: [],
      fuseChannelPings: 0,
      fuseChannelClosed: false,
      fuseMigrationHits: 0,
    };
    const mock = await startFuseWorkspaceMockSsh(state);
    cleanups.push(() => mock.close());

    const rt = new SshVirtualHostRuntime({
      hostId: "host-fuse-mf1-flags",
      target: { target: `test@127.0.0.1:${mock.port}` },
      privateKey: mock.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mock.hostKeyFingerprintSha256,
      remoteMuxCommand: "/opt/bin/rtmuxd mux",
      hydrateLoginPath: false,
    });
    cleanups.push(() => rt.close());
    await rt.connect();

    const brandWord = ["pa", "seo"].join("");
    for (const badOpts of [
      { parentMode: "invalid_mode" },
      { dynamicSiblingPolicy: "invalid_policy" },
      { siblings: ["../escape"] },
      { siblings: ["a/b"] },
      { siblings: [`${brandWord}-lib`] },
    ]) {
      await expect(
        rt.startFuseWorkspace({
          mountPath: "/run/user/1000/ws-mf1-bad",
          repoName: "demo",
          vfsOptions: { mode: "repo_only", localRepoRoot: localRepo },
          ...badOpts,
        } as Parameters<SshVirtualHostRuntime["startFuseWorkspace"]>[0]),
      ).rejects.toMatchObject({ code: "invalid_params" });
    }
    expect(state.seenExecCmds.some((c) => c.includes(" fuse "))).toBe(false);

    const mounted = await rt.startFuseWorkspace({
      mountPath: "/run/user/1000/ws-mf1-ok",
      repoName: "demo",
      parentMode: "virtual_parent",
      siblings: ["shared-lib", "docs"],
      dynamicSiblingPolicy: "local_sidecar",
      vfsOptions: { mode: "virtual_parent", localRepoRoot: localRepo },
    } as Parameters<SshVirtualHostRuntime["startFuseWorkspace"]>[0]);
    expect(mounted.mounted).toBe(true);
    const fuseCmd = state.seenExecCmds.find((c) => c.includes(" fuse ")) ?? "";
    expect(fuseCmd).toContain("--parent-mode 'virtual_parent'");
    expect(fuseCmd).toContain("--sibling 'shared-lib'");
    expect(fuseCmd).toContain("--sibling 'docs'");
    expect(fuseCmd).toContain("--dynamic-sibling-policy 'local_sidecar'");
  });

  it("passes --peer-mux-pid from hello.pid when rootPids is omitted, honors explicit peerMuxPid, and omits it when rootPids is set (DEC-018)", async () => {
    const localRepo = await mkdtemp(path.join(os.tmpdir(), "rtmux-fuse-peer-mux-"));
    cleanups.push(() => rm(localRepo, { recursive: true, force: true }));

    const state: FuseWorkspaceMockState = {
      probeSupported: true,
      seenExecCmds: [],
      fuseChannelPings: 0,
      fuseChannelClosed: false,
      fuseMigrationHits: 0,
      helloPid: 4242,
    };
    const mock = await startFuseWorkspaceMockSsh(state);
    cleanups.push(() => mock.close());

    const rt = new SshVirtualHostRuntime({
      hostId: "host-fuse-peer-mux",
      target: { target: `test@127.0.0.1:${mock.port}` },
      privateKey: mock.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mock.hostKeyFingerprintSha256,
      remoteMuxCommand: "/opt/bin/rtmuxd mux",
      hydrateLoginPath: false,
    });
    cleanups.push(() => rt.close());
    await rt.connect();

    await rt.startFuseWorkspace({
      mountPath: "/run/user/1000/ws-peer-default",
      repoName: "demo",
      vfsOptions: { mode: "repo_only", localRepoRoot: localRepo },
    });
    const defaultCmd = state.seenExecCmds.findLast((c) => c.includes(" fuse ")) ?? "";
    expect(defaultCmd).toContain("--peer-mux-pid '4242'");
    expect(defaultCmd).not.toContain("--root-pid");

    await rt.startFuseWorkspace({
      mountPath: "/run/user/1000/ws-peer-explicit",
      repoName: "demo",
      peerMuxPid: 5150,
      vfsOptions: { mode: "repo_only", localRepoRoot: localRepo },
    } as Parameters<SshVirtualHostRuntime["startFuseWorkspace"]>[0]);
    const explicitCmd = state.seenExecCmds.findLast((c) => c.includes(" fuse ")) ?? "";
    expect(explicitCmd).toContain("--peer-mux-pid '5150'");
    expect(explicitCmd).not.toContain("--root-pid");

    await rt.startFuseWorkspace({
      mountPath: "/run/user/1000/ws-root-explicit",
      repoName: "demo",
      rootPids: [1001],
      peerMuxPid: 5150,
      vfsOptions: { mode: "repo_only", localRepoRoot: localRepo },
    } as Parameters<SshVirtualHostRuntime["startFuseWorkspace"]>[0]);
    const rootCmd = state.seenExecCmds.findLast((c) => c.includes(" fuse ")) ?? "";
    expect(rootCmd).toContain("--root-pid '1001'");
    expect(rootCmd).not.toContain("--peer-mux-pid");
  });

  it("forwards hello.pidStarttime, honors explicit peerMuxStarttime, and rejects invalid u32 PIDs or starttimes (MF-1, MF-2)", async () => {
    const localRepo = await mkdtemp(path.join(os.tmpdir(), "rtmux-fuse-mf1-mf2-"));
    cleanups.push(() => rm(localRepo, { recursive: true, force: true }));

    const state: FuseWorkspaceMockState = {
      probeSupported: true,
      seenExecCmds: [],
      fuseChannelPings: 0,
      fuseChannelClosed: false,
      fuseMigrationHits: 0,
      helloPid: 4242,
      helloPidStarttime: 987654,
    };
    const mock = await startFuseWorkspaceMockSsh(state);
    cleanups.push(() => mock.close());

    const rt = new SshVirtualHostRuntime({
      hostId: "host-fuse-mf1-mf2",
      target: { target: `test@127.0.0.1:${mock.port}` },
      privateKey: mock.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mock.hostKeyFingerprintSha256,
      remoteMuxCommand: "/opt/bin/rtmuxd mux",
      hydrateLoginPath: false,
    });
    cleanups.push(() => rt.close());
    await rt.connect();

    // Invalid explicit peerMuxPid, rootPids, and peerMuxStarttime must fail fast BEFORE opening any fuse channel.
    for (const badPeerPid of [0, -1, 1.5, 0x1_0000_0000, Number.NaN]) {
      await expect(
        rt.startFuseWorkspace({
          mountPath: "/run/user/1000/ws-bad-peer",
          repoName: "demo",
          peerMuxPid: badPeerPid,
          vfsOptions: { mode: "repo_only", localRepoRoot: localRepo },
        }),
      ).rejects.toMatchObject({ code: "invalid_params" });
    }
    for (const badRootPids of [[0], [0x1_0000_0000], [1.5]]) {
      await expect(
        rt.startFuseWorkspace({
          mountPath: "/run/user/1000/ws-bad-root",
          repoName: "demo",
          rootPids: badRootPids,
          vfsOptions: { mode: "repo_only", localRepoRoot: localRepo },
        }),
      ).rejects.toMatchObject({ code: "invalid_params" });
    }
    for (const badStart of [-1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
      await expect(
        rt.startFuseWorkspace({
          mountPath: "/run/user/1000/ws-bad-start",
          repoName: "demo",
          peerMuxStarttime: badStart,
          vfsOptions: { mode: "repo_only", localRepoRoot: localRepo },
        } as Parameters<SshVirtualHostRuntime["startFuseWorkspace"]>[0]),
      ).rejects.toMatchObject({ code: "invalid_params" });
    }
    expect(state.seenExecCmds.some((c) => c.includes(" fuse "))).toBe(false);

    // Default fallback forwards both hello.pid and hello.pidStarttime.
    await rt.startFuseWorkspace({
      mountPath: "/run/user/1000/ws-default-start",
      repoName: "demo",
      vfsOptions: { mode: "repo_only", localRepoRoot: localRepo },
    });
    const defaultCmd = state.seenExecCmds.findLast((c) => c.includes(" fuse ")) ?? "";
    expect(defaultCmd).toContain("--peer-mux-pid '4242'");
    expect(defaultCmd).toContain("--peer-mux-starttime '987654'");

    // Explicit peerMuxPid + peerMuxStarttime emits both flags.
    await rt.startFuseWorkspace({
      mountPath: "/run/user/1000/ws-explicit-both",
      repoName: "demo",
      peerMuxPid: 5150,
      peerMuxStarttime: 777,
      vfsOptions: { mode: "repo_only", localRepoRoot: localRepo },
    } as Parameters<SshVirtualHostRuntime["startFuseWorkspace"]>[0]);
    const explicitBothCmd = state.seenExecCmds.findLast((c) => c.includes(" fuse ")) ?? "";
    expect(explicitBothCmd).toContain("--peer-mux-pid '5150'");
    expect(explicitBothCmd).toContain("--peer-mux-starttime '777'");

    // Explicit peerMuxPid alone does NOT inherit hello.pidStarttime.
    await rt.startFuseWorkspace({
      mountPath: "/run/user/1000/ws-explicit-pid-only",
      repoName: "demo",
      peerMuxPid: 5150,
      vfsOptions: { mode: "repo_only", localRepoRoot: localRepo },
    });
    const explicitPidOnlyCmd = state.seenExecCmds.findLast((c) => c.includes(" fuse ")) ?? "";
    expect(explicitPidOnlyCmd).toContain("--peer-mux-pid '5150'");
    expect(explicitPidOnlyCmd).not.toContain("--peer-mux-starttime");
  });

  it("W13B: compound bastion target enables strict zero-trust --root-pid lineage and dynamic allowPid exec handshake", async () => {
    const localRepo = await mkdtemp(path.join(os.tmpdir(), "rtmux-fuse-strict-"));
    cleanups.push(() => rm(localRepo, { recursive: true, force: true }));

    const state: FuseWorkspaceMockState = {
      probeSupported: true,
      seenExecCmds: [],
      fuseChannelPings: 0,
      fuseChannelClosed: false,
      fuseMigrationHits: 0,
      helloPid: 4242,
      helloPidStarttime: 987654,
      seenAllowPids: [],
    };
    const mock = await startFuseWorkspaceMockSsh(state);
    cleanups.push(() => mock.close());

    const rt = new SshVirtualHostRuntime({
      hostId: "host-fuse-strict-compound",
      target: { target: `a@b@127.0.0.1:${mock.port}` },
      privateKey: mock.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mock.hostKeyFingerprintSha256,
      remoteMuxCommand: "/opt/bin/rtmuxd mux",
      hydrateLoginPath: false,
    });
    cleanups.push(() => rt.close());
    await rt.connect();

    await rt.startFuseWorkspace({
      mountPath: "/run/user/1000/ws-strict-default",
      repoName: "demo",
      vfsOptions: { mode: "repo_only", localRepoRoot: localRepo },
    });
    const strictCmd = state.seenExecCmds.findLast((c) => c.includes(" fuse ")) ?? "";
    expect(strictCmd).toContain("--root-pid '4242'");
    expect(strictCmd).not.toContain("--peer-mux-pid");
    expect(strictCmd).not.toContain("--peer-mux-starttime");

    const okRes = await rt.execSshCommand("echo hello-strict");
    expect(okRes.exitCode).toBe(0);
    expect(okRes.stdout).toBe("hello-strict\n");
    expect(okRes.stdout).not.toContain("__RTMUX_ALLOW_");
    expect(state.seenAllowPids).toEqual([8888]);
    expect(state.seenExecStdinBeforeAllow).toBe(false);

    state.allowPidShouldFail = true;
    await expect(rt.execSshCommand("echo denied")).rejects.toThrow(/uid mismatch/iu);
    state.allowPidShouldFail = false;

    await rt.startFuseWorkspace({
      mountPath: "/run/user/1000/ws-strict-off",
      repoName: "demo",
      strictFuseLineage: false,
      vfsOptions: { mode: "repo_only", localRepoRoot: localRepo },
    });
    const nonStrictCmd = state.seenExecCmds.findLast((c) => c.includes(" fuse ")) ?? "";
    expect(nonStrictCmd).toContain("--peer-mux-pid '4242'");
    expect(nonStrictCmd).not.toContain("--root-pid");

    const directRt = new SshVirtualHostRuntime({
      hostId: "host-fuse-strict-direct",
      target: { target: `test@127.0.0.1:${mock.port}` },
      privateKey: mock.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mock.hostKeyFingerprintSha256,
      remoteMuxCommand: "/opt/bin/rtmuxd mux",
      hydrateLoginPath: false,
    });
    cleanups.push(() => directRt.close());
    await directRt.connect();
    state.seenAllowPids = [];

    await directRt.startFuseWorkspace({
      mountPath: "/run/user/1000/ws-strict-explicit-on",
      repoName: "demo",
      strictFuseLineage: true,
      vfsOptions: { mode: "repo_only", localRepoRoot: localRepo },
    });
    const explicitOnCmd = state.seenExecCmds.findLast((c) => c.includes(" fuse ")) ?? "";
    expect(explicitOnCmd).toContain("--root-pid '4242'");
    expect(explicitOnCmd).not.toContain("--peer-mux-pid");
    const directRes = await directRt.execSshCommand("echo hello-strict");
    expect(directRes.exitCode).toBe(0);
    expect(directRes.stdout).toBe("hello-strict\n");
    expect(state.seenAllowPids).toEqual([8888]);
  });

  it("W13C: forwards vfsOptions sync policy via configureSyncPolicy FS_REQ and cleans up cleanly on rejection", async () => {
    const localRepo = await mkdtemp(path.join(os.tmpdir(), "rtmux-fuse-w13c-"));
    cleanups.push(() => rm(localRepo, { recursive: true, force: true }));

    const state: FuseWorkspaceMockState = {
      probeSupported: true,
      seenExecCmds: [],
      fuseChannelPings: 0,
      fuseChannelClosed: false,
      fuseMigrationHits: 0,
      activeFuseChannels: 0,
      seenConfigureSyncPolicies: [],
    };
    const mock = await startFuseWorkspaceMockSsh(state);
    cleanups.push(() => mock.close());

    const rt = new SshVirtualHostRuntime({
      hostId: "host-fuse-w13c",
      target: { target: `test@127.0.0.1:${mock.port}` },
      privateKey: mock.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mock.hostKeyFingerprintSha256,
      remoteMuxCommand: "/opt/bin/rtmuxd mux",
      hydrateLoginPath: false,
    });
    cleanups.push(() => rt.close());
    await rt.connect();

    const mounted = await rt.startFuseWorkspace({
      mountPath: "/run/user/1000/ws-w13c",
      repoName: "demo",
      vfsOptions: {
        mode: "repo_only",
        localRepoRoot: localRepo,
        syncPolicy: {
          serverOnly: ["migrate-pull/"],
          localPrivate: ["secret.key"],
        },
        patches: [{ syncOverride: ["dist/README.md"] }],
        enabledPresetIds: ["core"],
        caseInsensitive: true,
      },
    });
    expect(mounted.mounted).toBe(true);
    expect(state.seenConfigureSyncPolicies).toEqual([
      expect.objectContaining({
        op: "configureSyncPolicy",
        enabledPresetIds: ["core"],
        patch: {
          serverOnly: ["migrate-pull/"],
          localPrivate: ["secret.key"],
        },
        patches: [{ syncOverride: ["dist/README.md"] }],
        caseInsensitive: true,
      }),
    ]);
    const fuseCmd = state.seenExecCmds.findLast((c) => c.includes(" fuse ")) ?? "";
    expect(fuseCmd).not.toContain("migrate-pull/");
    expect(fuseCmd).not.toContain("secret.key");

    rt.stopFuseWorkspace();
    await new Promise((r) => setTimeout(r, 40));

    state.configureSyncPolicyShouldFail = true;
    await expect(
      rt.startFuseWorkspace({
        mountPath: "/run/user/1000/ws-w13c-fail",
        repoName: "demo",
        vfsOptions: {
          mode: "repo_only",
          localRepoRoot: localRepo,
          syncPolicy: { serverOnly: ["migrate-pull/"] },
        },
      }),
    ).rejects.toThrow(/invalid sync policy/iu);
    await new Promise((r) => setTimeout(r, 40));
    expect(state.activeFuseChannels).toBe(0);
    expect(rt.getWorkspaceMode()).toBe("remote_disk_fallback");
  });
});
