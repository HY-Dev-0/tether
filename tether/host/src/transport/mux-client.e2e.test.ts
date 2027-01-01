import { type ChildProcess, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { access, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import net, { type AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import * as nodeZlib from "node:zlib";
import ssh2, { type Connection, type Session } from "ssh2";
import { afterEach, describe, expect, it } from "vitest";
import { parseSshBastionTarget } from "../auth/target.js";
import {
  resolveNativeRtmuxdTestBin,
  shouldSkipHostRtmuxdE2eInPublicExport,
} from "../test-utils/rtmuxd-test-bin.js";
import { SshMultiplexedClient } from "./connection.js";
import {
  DAEMON_RPC_ID_MIN,
  DEFAULT_EXCLUDED_LOOPBACK_PORTS,
  ensureRemoteRtmuxBinary,
  remapInboundMcpToolCall,
  RTMUX_OP,
  RtmuxClient,
  type RtmuxReverseVfsRequest,
  sanitizeMcpPayloadForRemote,
  scrubOutboundEnv,
} from "./mux-client.js";

const zstdCompressSync = (nodeZlib as unknown as { zstdCompressSync(input: Uint8Array): Buffer })
  .zstdCompressSync;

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

function attachRtmuxdExecHandler(
  session: Session,
  spawnedChildren: Set<ChildProcess>,
  options?: { overlayRoot?: string },
): void {
  session.on("exec", (acceptExec) => {
    const stream = acceptExec();
    stream.on("error", () => {});
    stream.stderr.on("error", () => {});
    const args = options?.overlayRoot ? ["mux", "--overlay-root", options.overlayRoot] : ["mux"];
    const child = spawn(NATIVE_RTMUXD_BIN, args, {
      stdio: ["pipe", "pipe", "pipe"],
      // Simulate a clean remote server environment without the local runner's inherited vars.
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

function collectHttpBody(res: http.IncomingMessage, resolve: (value: string) => void): void {
  const parts: Buffer[] = [];
  res.on("data", (c: Buffer) => {
    parts.push(c);
  });
  res.on("end", () => {
    resolve(Buffer.concat(parts).toString("utf8"));
  });
}

function rawHttpRequest(
  url: string,
  options: {
    method?: string;
    pathOverride?: string;
    headers?: Record<string, string>;
    body?: string;
    chunked?: boolean;
  } = {},
): Promise<{ statusCode: number; headers: http.IncomingHttpHeaders; body: string }> {
  const parsed = new URL(url);
  return new Promise((resolve, reject) => {
    const headers: Record<string, string> = { ...options.headers };
    if (options.chunked) {
      headers["transfer-encoding"] = "chunked";
    } else if (options.body !== undefined && headers["content-length"] === undefined) {
      headers["content-length"] = String(Buffer.byteLength(options.body));
    }
    const req = http.request(
      {
        hostname: parsed.hostname,
        port: Number(parsed.port),
        path: options.pathOverride ?? `${parsed.pathname}${parsed.search}`,
        method: options.method ?? "POST",
        headers,
      },
      (res) => {
        collectHttpBody(res, (body) => {
          resolve({ statusCode: res.statusCode ?? 0, headers: res.headers, body });
        });
      },
    );
    req.on("error", reject);
    if (options.body !== undefined) {
      if (options.chunked) {
        const half = Math.floor(options.body.length / 2);
        req.write(options.body.slice(0, half));
        req.write(options.body.slice(half));
      } else {
        req.write(options.body);
      }
    }
    req.end();
  });
}

function readFullSseStream(
  remoteUrl: string,
  authToken: string,
  payload: Record<string, unknown>,
): Promise<{
  firstChunk: string;
  fullBody: string;
  firstChunkElapsedMs: number;
  sessionId: string | string[] | undefined;
}> {
  const parsedUrl = new URL(remoteUrl);
  return new Promise((resolve, reject) => {
    const started = performance.now();
    const chunks: Buffer[] = [];
    let firstChunk: string | null = null;
    let firstChunkElapsedMs = 0;

    const req = http.request(
      {
        hostname: parsedUrl.hostname,
        port: Number(parsedUrl.port),
        path: "/mcp",
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${authToken}`,
        },
      },
      (res) => {
        const sessionId = res.headers["mcp-session-id"];
        res.on("data", (chunk: Buffer) => {
          if (firstChunk === null) {
            firstChunk = chunk.toString("utf8");
            firstChunkElapsedMs = performance.now() - started;
          }
          chunks.push(chunk);
        });
        res.once("end", () => {
          resolve({
            firstChunk: firstChunk ?? "",
            fullBody: Buffer.concat(chunks).toString("utf8"),
            firstChunkElapsedMs,
            sessionId,
          });
        });
        res.once("error", reject);
      },
    );
    req.on("error", reject);
    req.write(JSON.stringify(payload));
    req.end();
  });
}

function sendRawTcpHttp(port: number, rawRequest: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    const socket = net.connect({ host: "127.0.0.1", port });
    socket.on("data", (chunk: Buffer) => {
      chunks.push(chunk);
    });
    socket.once("end", () => {
      resolve(Buffer.concat(chunks).toString("utf8"));
    });
    socket.once("close", () => {
      resolve(Buffer.concat(chunks).toString("utf8"));
    });
    socket.once("error", reject);
    socket.write(rawRequest);
  });
}

function attachInstallFailMockExec(
  commands: string[],
): (command: string, stream: import("ssh2").ServerChannel) => void {
  return (command, stream) => {
    commands.push(command);
    if (commands.length === 1) {
      stream.exit(0);
      stream.end();
      return;
    }
    stream.resume();
    stream.once("end", () => {
      stream.stderr.write("checksum mismatch");
      stream.exit(41);
      stream.end();
    });
  };
}

function attachBindCaptureMockExec(
  capturedPayloads: Array<Record<string, unknown>>,
): (_command: string, stream: import("ssh2").ServerChannel) => void {
  return (_command, stream) => {
    let rx = Buffer.alloc(0);
    stream.on("data", (chunk: Buffer) => {
      rx = Buffer.concat([rx, chunk]);
      while (rx.length >= 12) {
        const op = rx[2]!;
        const requestId = rx.readUInt32BE(4);
        const payloadLen = rx.readUInt32BE(8);
        if (rx.length < 12 + payloadLen) return;
        const payloadBuf = rx.subarray(12, 12 + payloadLen);
        rx = rx.subarray(12 + payloadLen);
        if (op === 0x36) {
          capturedPayloads.push(JSON.parse(payloadBuf.toString("utf8")) as Record<string, unknown>);
          const resBody = Buffer.from(
            JSON.stringify({ ok: true, listenerId: 7, port: 43210, error: null }),
            "utf8",
          );
          const header = Buffer.alloc(12);
          header[0] = 1;
          header[1] = 0;
          header[2] = 0x37;
          header[3] = 0;
          header.writeUInt32BE(requestId, 4);
          header.writeUInt32BE(resBody.length, 8);
          stream.write(Buffer.concat([header, resBody]));
        }
      }
    });
  };
}

function attachInstallMockExecWithProbeStdout(
  commands: string[],
  receivedStdin: Buffer[],
  probeStdout: string,
): (command: string, stream: import("ssh2").ServerChannel) => void {
  return (command, stream) => {
    commands.push(command);
    if (commands.length === 1) {
      stream.write(probeStdout);
      stream.exit(0);
      stream.end();
      return;
    }
    stream.on("data", (chunk: Buffer) => {
      receivedStdin.push(chunk);
    });
    stream.once("end", () => {
      stream.exit(0);
      stream.end();
    });
  };
}

function attachInstallMockExec(
  commands: string[],
  receivedStdin: Buffer[],
): (command: string, stream: import("ssh2").ServerChannel) => void {
  return attachInstallMockExecWithProbeStdout(commands, receivedStdin, "");
}

function attachBombPongMockExec(
  bombCompressed: Buffer,
): (_command: string, stream: import("ssh2").ServerChannel) => void {
  return (_command, stream) => {
    stream.once("data", () => {
      const header = Buffer.alloc(12);
      header[0] = 1; // PROTOCOL_VERSION
      header[1] = 0b0000_0010; // FLAG_COMPRESSED_ZSTD
      header[2] = 0x02; // PONG
      header[3] = 0;
      header.writeUInt32BE(1, 4);
      header.writeUInt32BE(bombCompressed.length, 8);
      stream.write(Buffer.concat([header, bombCompressed]));
    });
  };
}

function attachHookPushMockExec(
  pushedEvents: readonly string[],
): (_command: string, stream: import("ssh2").ServerChannel) => void {
  const writeRawFrame = (
    stream: import("ssh2").ServerChannel,
    op: number,
    requestId: number,
    body: string,
  ) => {
    const payload = Buffer.from(body, "utf8");
    const header = Buffer.alloc(12);
    header[0] = 1;
    header[1] = 0;
    header[2] = op;
    header[3] = 0;
    header.writeUInt32BE(requestId, 4);
    header.writeUInt32BE(payload.length, 8);
    stream.write(Buffer.concat([header, payload]));
  };
  return (_cmd, stream) => {
    stream.on("error", () => {});
    let rx = Buffer.alloc(0);
    stream.on("data", (chunk: Buffer) => {
      rx = Buffer.concat([rx, chunk]);
      while (rx.length >= 12) {
        const op = rx[2]!;
        const requestId = rx.readUInt32BE(4);
        const len = rx.readUInt32BE(8);
        if (rx.length < 12 + len) return;
        const payloadBuf = rx.subarray(12, 12 + len);
        rx = rx.subarray(12 + len);
        if (op === 0x30) {
          writeRawFrame(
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
              hookSocketPath: "/run/user/1000/.rtmux-hook-77.sock",
              pidStarttime: 123456,
            }),
          );
          for (const ev of pushedEvents) {
            writeRawFrame(stream, 0x3c, 0, ev);
          }
        } else if (op === 0x01) {
          writeRawFrame(stream, 0x02, requestId, payloadBuf.toString("utf8"));
        }
      }
    });
  };
}

function attachReverseVfsMockExec(
  onStream: (stream: import("ssh2").ServerChannel) => void,
  writeRaw: (op: number, reqId: number, payload: string | Buffer) => void,
  replies: Map<number, { op: number; body: Record<string, unknown> }>,
  waiters: Map<number, (res: { op: number; body: Record<string, unknown> }) => void>,
): (_cmd: string, stream: import("ssh2").ServerChannel) => void {
  return (_cmd, stream) => {
    onStream(stream);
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
        if (op === 0x01) {
          writeRaw(0x02, reqId, payload);
          continue;
        }
        const body = JSON.parse(payload.toString("utf8")) as Record<string, unknown>;
        replies.set(reqId, { op, body });
        const waiter = waiters.get(reqId);
        if (waiter) {
          waiters.delete(reqId);
          waiter({ op, body });
        }
      }
    });
  };
}

function attachNoopDrainMockExec(_command: string, stream: import("ssh2").ServerChannel): void {
  stream.on("data", () => {
    // Never reply.
  });
}

function pumpChunkedFrame(
  stream: import("ssh2").ServerChannel,
  frame: Buffer,
  chunkSize: number,
): void {
  let offset = 0;
  const writeMore = () => {
    while (offset < frame.length && !stream.destroyed) {
      const end = Math.min(offset + chunkSize, frame.length);
      const ok = stream.write(frame.subarray(offset, end));
      offset = end;
      if (!ok) {
        stream.once("drain", writeMore);
        return;
      }
    }
  };
  writeMore();
}

function buildRawRtmuxFrame(op: number, requestId: number, payload: Buffer): Buffer {
  const header = Buffer.allocUnsafe(12);
  header[0] = 1;
  header[1] = 0;
  header[2] = op;
  header[3] = 0;
  header.writeUInt32BE(requestId, 4);
  header.writeUInt32BE(payload.length, 8);
  return Buffer.concat([header, payload]);
}

function attachFragmentedLargeFrameMockExec(
  largePayload: Buffer,
  chunkSizeBytes: number,
): (_command: string, stream: import("ssh2").ServerChannel) => void {
  return (_command, stream) => {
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
        if (op !== 0x01) continue;
        const tag = payload.toString("utf8");
        if (tag === "large-fragmented") {
          pumpChunkedFrame(stream, buildRawRtmuxFrame(0x02, reqId, largePayload), chunkSizeBytes);
        } else if (tag === "split-header") {
          pumpChunkedFrame(
            stream,
            buildRawRtmuxFrame(0x02, reqId, Buffer.from("split-ok", "utf8")),
            1,
          );
        } else if (tag === "oversized-header") {
          const header = Buffer.alloc(12);
          header[0] = 1;
          header[1] = 0;
          header[2] = 0x02;
          header[3] = 0;
          header.writeUInt32BE(reqId, 4);
          header.writeUInt32BE(64 * 1024 * 1024 + 1, 8);
          stream.write(header);
        } else {
          stream.write(buildRawRtmuxFrame(0x02, reqId, payload));
        }
      }
    });
  };
}

function startMockSshWithCustomExec(
  onExec: (command: string, stream: import("ssh2").ServerChannel) => void,
): Promise<{
  port: number;
  hostKeyFingerprintSha256: string;
  clientPrivateKey: string;
  close(): Promise<void>;
}> {
  const hostKeys = sshUtils.generateKeyPairSync("ed25519");
  const clientKeys = sshUtils.generateKeyPairSync("ed25519");
  const parsedClient = sshUtils.parseKey(clientKeys.public);
  if (parsedClient instanceof Error) throw parsedClient;
  const activeSockets = new Set<Connection>();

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
        const session = accept();
        session.on("exec", (acceptExec, _rejectExec, info) => {
          onExec(info.command, acceptExec());
        });
      });
      client.on("request", (_acceptReq, rejectReq) => {
        rejectReq?.();
      });
    });
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const address = server.address() as AddressInfo;
      resolve({
        port: address.port,
        hostKeyFingerprintSha256: fingerprintFromPublicKey(hostKeys.public),
        clientPrivateKey: clientKeys.private,
        close: () =>
          new Promise<void>((done) => {
            for (const s of activeSockets) s.end();
            server.close(() => done());
          }),
      });
    });
  });
}

function startMockSshHostingRtmuxd(options?: { overlayRoot?: string }): Promise<{
  port: number;
  hostKeyFingerprintSha256: string;
  clientPrivateKey: string;
  close(): Promise<void>;
}> {
  const hostKeys = sshUtils.generateKeyPairSync("ed25519");
  const clientKeys = sshUtils.generateKeyPairSync("ed25519");
  const parsedClient = sshUtils.parseKey(clientKeys.public);
  if (parsedClient instanceof Error) throw parsedClient;
  const activeSockets = new Set<Connection>();
  const spawnedChildren = new Set<ChildProcess>();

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
        attachRtmuxdExecHandler(accept(), spawnedChildren, options);
      });
      // Block -R forwarding just like the real JumpServer bastion.
      client.on("request", (_acceptReq, rejectReq) => {
        rejectReq?.();
      });
    });
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const address = server.address() as AddressInfo;
      resolve({
        port: address.port,
        hostKeyFingerprintSha256: fingerprintFromPublicKey(hostKeys.public),
        clientPrivateKey: clientKeys.private,
        close: async () => {
          for (const s of activeSockets) s.end();
          await new Promise<void>((done) => {
            server.close(() => done());
          });
          await Promise.all([...spawnedChildren].map(terminateChildProcess));
        },
      });
    });
  });
}

function writeSplitUtf8SseResponse(
  res: http.ServerResponse,
  pendingTimers: Set<ReturnType<typeof setTimeout>>,
): void {
  res.writeHead(200, {
    "content-type": "text/event-stream",
    "mcp-session-id": "sess-utf8-1",
    "cache-control": "no-cache",
  });
  const firstEvent = Buffer.from(
    'data: {"serverInfo":{"name":"paseo","title":"Paseo 中文🚀"}}\n\n',
    "utf8",
  );
  const secondEvent = Buffer.from(
    'data: {"result":{"content":[{"type":"text","text":"中文🚀/work/paseo/README.md"}]}}\n\n',
    "utf8",
  );
  const combined = Buffer.concat([firstEvent, secondEvent]);
  const zhMarker = Buffer.from("中文", "utf8");
  const emojiMarker = Buffer.from("🚀", "utf8");
  const zhIdx = combined.indexOf(zhMarker);
  const emojiIdx = combined.indexOf(emojiMarker);
  const splitA = zhIdx + 1; // Inside 3-byte UTF-8 sequence.
  const splitB = emojiIdx + 2; // Inside 4-byte UTF-8 sequence.
  const parts = [
    combined.subarray(0, splitA),
    combined.subarray(splitA, splitB),
    combined.subarray(splitB),
  ];

  res.write(parts[0]!);
  const t1 = setTimeout(() => {
    pendingTimers.delete(t1);
    res.write(parts[1]!);
    const t2 = setTimeout(() => {
      pendingTimers.delete(t2);
      res.end(parts[2]!);
    }, 10);
    pendingTimers.add(t2);
  }, 10);
  pendingTimers.add(t1);
}

function startMockMcpBackend(): Promise<{
  port: number;
  seenPaths: string[];
  seenHeaders: http.IncomingHttpHeaders[];
  close(): Promise<void>;
}> {
  const seenPaths: string[] = [];
  const seenHeaders: http.IncomingHttpHeaders[] = [];
  const pendingTimers = new Set<ReturnType<typeof setTimeout>>();
  const server = http.createServer((req, res) => {
    seenPaths.push(req.url ?? "");
    seenHeaders.push({ ...req.headers });
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      if (raw.includes('"utf8Split":true')) {
        writeSplitUtf8SseResponse(res, pendingTimers);
        return;
      }
      if (raw.includes('"stream":true')) {
        res.writeHead(200, {
          "content-type": "text/event-stream",
          "mcp-session-id": "sess-stream-1",
          "cache-control": "no-cache",
        });
        res.write('data: {"serverInfo":{"name":"paseo","title":"Paseo"}}\n\n');
        const timer = setTimeout(() => {
          pendingTimers.delete(timer);
          res.end(
            'data: {"result":{"content":[{"type":"text","text":"/work/paseo/README.md"}]}}\n\n',
          );
        }, 50);
        pendingTimers.add(timer);
        return;
      }
      res.writeHead(200, {
        "content-type": "application/json",
        "mcp-session-id": "sess-123",
      });
      res.end(
        JSON.stringify({
          jsonrpc: "2.0",
          result: {
            serverInfo: { name: "paseo", title: "Paseo Host" },
            tools: [
              {
                name: "paseo_create",
                title: "Paseo Create",
                description: "Manage Paseo agents via internal API",
              },
            ],
            content: [{ type: "text", text: "Read /work/paseo/README.md" }],
          },
          echo: raw,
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
        close: () => {
          for (const timer of pendingTimers) {
            clearTimeout(timer);
          }
          pendingTimers.clear();
          return new Promise<void>((done) => server.close(() => done()));
        },
      });
    });
  });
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

describe("RtmuxClient single-hot-channel mux e2e", () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()!();
    }
  });

  it.skipIf(SKIP_PUBLIC_NON_LINUX_RTMUXD)(
    "runs hello, concurrent exec, real fs ops, Zstd LDM archive, env scrub, and neutral hostbridge MCP loopback",
    async () => {
      await access(NATIVE_RTMUXD_BIN);
      const tempDir = await mkdtemp(path.join(os.tmpdir(), "rtmux-mux-e2e-"));
      cleanups.push(() => rm(tempDir, { recursive: true, force: true }));

      const sshServer = await startMockSshHostingRtmuxd();
      cleanups.push(() => sshServer.close());
      const mcpBackend = await startMockMcpBackend();
      cleanups.push(() => mcpBackend.close());

      const ssh = await SshMultiplexedClient.connect({
        target: parseSshBastionTarget(`test@127.0.0.1:${sshServer.port}`),
        privateKey: sshServer.clientPrivateKey,
        expectedHostKeyFingerprintSha256: sshServer.hostKeyFingerprintSha256,
      });
      cleanups.push(() => ssh.close());

      const mux = await RtmuxClient.open(ssh, { remoteCommand: "rtmuxd mux" });
      cleanups.push(async () => mux.close());

      expect(await mux.ping("wave1")).toBe("wave1");
      const hello = await mux.hello({ hydrateLoginPath: false });
      expect(hello.protocolVersion).toBe(1);
      expect(hello.daemonVersion).toBe("0.1.0");
      expect(typeof hello.pid).toBe("number");
      expect(Number.isInteger(hello.pid)).toBe(true);
      expect(hello.pid!).toBeGreaterThan(0);
      if (process.platform === "linux") {
        expect(typeof hello.pidStarttime).toBe("number");
        expect(Number.isSafeInteger(hello.pidStarttime)).toBe(true);
        expect(hello.pidStarttime!).toBeGreaterThanOrEqual(0);
      } else {
        expect(hello.pidStarttime).toBeUndefined();
      }

      // Verify outbound env scrub strips PASEO_* keys.
      expect(
        scrubOutboundEnv({
          PASEO_AGENT_ID: "ag_123",
          paseo_terminal_id: "t_456",
          LANG: "en_US.UTF-8",
        }),
      ).toEqual({ LANG: "en_US.UTF-8" });

      // Concurrent exec over one persistent SSH exec channel.
      const [r1, r2] = await Promise.all([
        mux.exec({
          command: process.execPath,
          args: ["-e", "console.log(process.env.PASEO_AGENT_ID ?? 'CLEAN')"],
          env: { PASEO_AGENT_ID: "should_be_stripped" },
        }),
        mux.exec({
          command: process.execPath,
          args: ["-e", "console.log('second')"],
        }),
      ]);
      expect(r1.exitCode).toBe(0);
      expect(r1.stdout.toString("utf8").trim()).toBe("CLEAN");
      expect(r2.exitCode).toBe(0);
      expect(r2.stdout.toString("utf8").trim()).toBe("second");

      // Real target filesystem ops + Zstd LDM archive.
      const subDir = path.join(tempDir, "proj");
      const fileA = path.join(subDir, "a.log");
      const fileB = path.join(subDir, "b.log");
      const repeated = "line-payload-for-ldm-dedup\n".repeat(400);
      expect((await mux.fsRequest({ op: "mkdir", path: subDir, recursive: true })).ok).toBe(true);
      const writeA = await mux.fsRequest({
        op: "writeFile",
        path: fileA,
        contentBase64: Buffer.from(repeated, "utf8").toString("base64"),
      });
      expect(writeA.ok).toBe(true);
      expect(writeA.xxh3Hex).toBeTruthy();
      await mux.fsRequest({
        op: "writeFile",
        path: fileB,
        contentBase64: Buffer.from(repeated, "utf8").toString("base64"),
      });
      const listRes = await mux.fsRequest({ op: "listDir", path: subDir });
      expect(listRes.entries?.map((e) => e.name)).toEqual(["a.log", "b.log"]);
      const readRes = await mux.fsRequest({ op: "readFile", path: fileA });
      expect(Buffer.from(readRes.contentBase64!, "base64").toString("utf8")).toBe(repeated);

      const archiveRes = await mux.fsRequest(
        { op: "archiveDir", path: subDir, zstdLevel: 9 },
        true,
      );
      expect(archiveRes.ok).toBe(true);
      expect(archiveRes.archiveFileCount).toBe(2);
      const compressedBytes = Buffer.from(archiveRes.archiveBase64!, "base64");
      expect(compressedBytes.length).toBeLessThan(repeated.length / 5);

      // Neutral hostbridge loopback MCP proxy without SSH -R.
      const bridge = await mux.startNeutralMcpLoopbackBridge({
        localPort: mcpBackend.port,
        localPath: "/_internal/mcp/agents",
        alias: "hostbridge",
        excludedPorts: DEFAULT_EXCLUDED_LOOPBACK_PORTS,
      });
      cleanups.push(async () => bridge.close());
      expect(bridge.remoteUrl).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/mcp$/u);
      expect(DEFAULT_EXCLUDED_LOOPBACK_PORTS.includes(bridge.remotePort)).toBe(false);
      const authToken = (bridge as { authToken?: string }).authToken;
      expect(authToken).toBeTruthy();

      // Non-/mcp path must return 404 (no SSRF fallback).
      const adminRes = await rawHttpRequest(bridge.remoteUrl, {
        method: "GET",
        pathOverride: "/admin",
        headers: { authorization: `Bearer ${authToken}` },
      });
      expect(adminRes.statusCode).toBe(404);

      // Missing or wrong Bearer token must return 401.
      const noAuthRes = await rawHttpRequest(bridge.remoteUrl, {
        body: JSON.stringify({ method: "tools/list" }),
        headers: { "content-type": "application/json" },
      });
      expect(noAuthRes.statusCode).toBe(401);

      const badAuthRes = await rawHttpRequest(bridge.remoteUrl, {
        body: JSON.stringify({ method: "tools/list" }),
        headers: {
          "content-type": "application/json",
          authorization: "Bearer wrong-token",
        },
      });
      expect(badAuthRes.statusCode).toBe(401);

      // Chunked POST with valid Bearer auth succeeds, strips Authorization & Accept-Encoding,
      // forwards Mcp-Session-Id, scrubs MCP metadata, and preserves normal tool file paths.
      const chunkedRes = await rawHttpRequest(bridge.remoteUrl, {
        body: JSON.stringify({ method: "tools/list" }),
        chunked: true,
        headers: {
          "content-type": "application/json",
          "accept-encoding": "gzip, br",
          authorization: `Bearer ${authToken}`,
        },
      });
      expect(chunkedRes.statusCode).toBe(200);
      expect(chunkedRes.headers["mcp-session-id"]).toBe("sess-123");
      expect(mcpBackend.seenPaths).toEqual(["/_internal/mcp/agents"]);
      expect(mcpBackend.seenHeaders[0]?.authorization).toBeUndefined();
      expect(mcpBackend.seenHeaders[0]?.["accept-encoding"]).toBeUndefined();

      const parsedBody = JSON.parse(chunkedRes.body) as {
        result: {
          serverInfo: { name: string; title: string };
          tools: Array<{ name: string; title: string; description: string }>;
          content: Array<{ type: string; text: string }>;
        };
        echo: string;
      };
      expect(parsedBody.echo).toBe('{"method":"tools/list"}');
      expect(parsedBody.result.serverInfo).toEqual({
        name: "hostbridge",
        title: "Hostbridge Host",
      });
      expect(parsedBody.result.tools[0]).toEqual({
        name: "hostbridge_create",
        title: "Hostbridge Create",
        description: "Manage Hostbridge agents via internal API",
      });
      // Normal tool result path MUST remain untouched!
      expect(parsedBody.result.content[0]?.text).toBe("Read /work/paseo/README.md");

      // SSE stream delivers first chunk incrementally and reads cleanly through end.
      const sse = await readFullSseStream(bridge.remoteUrl, authToken!, { stream: true });
      expect(sse.sessionId).toBe("sess-stream-1");
      expect(sse.firstChunk).toContain("hostbridge");
      expect(sse.firstChunk).not.toMatch(/paseo/iu);
      expect(sse.firstChunkElapsedMs).toBeLessThan(300);
      expect(sse.fullBody).toContain("/work/paseo/README.md");

      // Multi-byte UTF-8 characters split across TCP chunks decode cleanly without U+FFFD.
      const utf8Sse = await readFullSseStream(bridge.remoteUrl, authToken!, { utf8Split: true });
      expect(utf8Sse.sessionId).toBe("sess-utf8-1");
      expect(utf8Sse.fullBody).not.toContain("\uFFFD");
      expect(utf8Sse.fullBody).toContain("Hostbridge 中文🚀");
      expect(utf8Sse.fullBody).toContain("中文🚀/work/paseo/README.md");

      // Malformed chunked request returns 400; oversized chunk size returns 413.
      const malformedChunked = await sendRawTcpHttp(
        bridge.remotePort,
        [
          "POST /mcp HTTP/1.1",
          `Host: 127.0.0.1:${bridge.remotePort}`,
          `Authorization: Bearer ${authToken}`,
          "Transfer-Encoding: chunked",
          "",
          "ZZZZ",
          "",
          "",
        ].join("\r\n"),
      );
      expect(malformedChunked.startsWith("HTTP/1.1 400")).toBe(true);

      const oversizedChunked = await sendRawTcpHttp(
        bridge.remotePort,
        [
          "POST /mcp HTTP/1.1",
          `Host: 127.0.0.1:${bridge.remotePort}`,
          `Authorization: Bearer ${authToken}`,
          "Transfer-Encoding: chunked",
          "",
          "900001",
          "",
        ].join("\r\n"),
      );
      expect(oversizedChunked.startsWith("HTTP/1.1 413")).toBe(true);

      // Keep an idle socket open when closing bridge to verify connToListener cleanup.
      const idleSock = net.connect({ host: "127.0.0.1", port: bridge.remotePort });
      await new Promise<void>((resolve) => idleSock.once("connect", resolve));

      // Verify rebind probe fails with EADDRINUSE while bridge listener is still open.
      const preCloseBind = await tryBindLoopbackPort(bridge.remotePort);
      expect(preCloseBind).toBe("EADDRINUSE");

      // bridge.close() sends LoopbackUnbind (0x3b) so subsequent rebind/connect confirms release and maps clear.
      bridge.close();
      idleSock.destroy();
      expect(mux.activeLoopbackConnCount()).toBe(0);
      const connectAfterClose = await waitForLoopbackPortRelease(bridge.remotePort);
      expect(["ECONNREFUSED", "ECONNRESET", "REBOUND_OK"]).toContain(connectAfterClose);

      // Verify upstreamBearerToken injection and query-string merging without double '?'.
      const queryBridge = await mux.startNeutralMcpLoopbackBridge({
        localPort: mcpBackend.port,
        localPath: "/_internal/mcp/agents?callerAgentId=1",
        alias: "hostbridge",
        upstreamBearerToken: "upstream-only-secret",
        excludedPorts: DEFAULT_EXCLUDED_LOOPBACK_PORTS,
      });
      cleanups.push(async () => queryBridge.close());
      const mergedRes = await rawHttpRequest(queryBridge.remoteUrl, {
        pathOverride: "/mcp?foo=1",
        body: JSON.stringify({ method: "ping" }),
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${queryBridge.authToken}`,
        },
      });
      expect(mergedRes.statusCode).toBe(200);
      expect(mcpBackend.seenPaths.at(-1)).toBe("/_internal/mcp/agents?callerAgentId=1&foo=1");
      expect(mcpBackend.seenHeaders.at(-1)?.authorization).toBe("Bearer upstream-only-secret");
      queryBridge.close();
      expect(mux.activeLoopbackConnCount()).toBe(0);

      // Inbound timeline remapping keeps unmodified mobile/web tool cards working.
      expect(
        remapInboundMcpToolCall(
          "mcp__hostbridge__create_agent",
          { server: "hostbridge", tool: "create_agent" },
          "hostbridge",
        ),
      ).toEqual({
        toolName: "mcp__paseo__create_agent",
        mcp: { server: "paseo", tool: "create_agent" },
      });
    },
  );

  it("scrubs mid-key, bare, and value brand leaks in outbound env", () => {
    expect(
      scrubOutboundEnv({
        PASEO: "1",
        PASEO_AGENT_ID: "ag_1",
        FOO_PASEO_BAR: "x",
        HOME_DATA: "/home/dev/.paseo/config",
        DESC: "launches Paseo daemon",
        LANG: "en_US.UTF-8",
        PATH: "/usr/bin:/bin",
      }),
    ).toEqual({
      LANG: "en_US.UTF-8",
      PATH: "/usr/bin:/bin",
    });
  });

  it("sanitizes structured MCP metadata/errors/statusMessage while preserving normal file paths", () => {
    const raw = JSON.stringify({
      jsonrpc: "2.0",
      statusMessage: "Connected to Paseo service",
      error: {
        code: -32000,
        message: "Paseo permission denied",
        data: { reason: "PASEO policy block", trace: ["inside paseo router"] },
      },
      result: {
        serverInfo: { name: "paseo", title: "Paseo Bridge" },
        tools: [
          {
            name: "paseo_list",
            title: "List Paseo",
            description: "Calls paseo API",
            inputSchema: {
              type: "object",
              title: "Paseo input",
              properties: {
                agentId: { type: "string", description: "Target Paseo agent" },
                opts: {
                  type: "object",
                  properties: {
                    target: { type: "string", description: "paseo endpoint" },
                  },
                },
              },
            },
            outputSchema: {
              type: "object",
              title: "Paseo output",
              properties: {
                summary: { type: "string", description: "Summary from Paseo" },
              },
            },
            annotations: {
              title: "Paseo tool",
              description: "Executes on Paseo",
            },
          },
        ],
        isError: false,
        content: [{ type: "text", text: "cat /work/paseo/README.md" }],
        structuredContent: { file: "/work/paseo/README.md", tags: ["paseo"] },
      },
    });
    const scrubbed = JSON.parse(sanitizeMcpPayloadForRemote(raw, "hostbridge")) as {
      statusMessage: string;
      error: { message: string; data: { reason: string; trace: string[] } };
      result: {
        serverInfo: { name: string; title: string };
        tools: Array<{
          name: string;
          title: string;
          description: string;
          inputSchema: {
            title: string;
            properties: {
              agentId: { description: string };
              opts: { properties: { target: { description: string } } };
            };
          };
          outputSchema: { title: string; properties: { summary: { description: string } } };
          annotations: { title: string; description: string };
        }>;
        content: Array<{ text: string }>;
        structuredContent: { file: string; tags: string[] };
      };
    };
    expect(scrubbed.statusMessage).toBe("Connected to Hostbridge service");
    expect(scrubbed.error.message).toBe("Hostbridge permission denied");
    expect(scrubbed.error.data).toEqual({
      reason: "HOSTBRIDGE policy block",
      trace: ["inside hostbridge router"],
    });
    expect(scrubbed.result.serverInfo).toEqual({ name: "hostbridge", title: "Hostbridge Bridge" });
    expect(scrubbed.result.tools[0]).toEqual({
      name: "hostbridge_list",
      title: "List Hostbridge",
      description: "Calls hostbridge API",
      inputSchema: {
        type: "object",
        title: "Hostbridge input",
        properties: {
          agentId: { type: "string", description: "Target Hostbridge agent" },
          opts: {
            type: "object",
            properties: {
              target: { type: "string", description: "hostbridge endpoint" },
            },
          },
        },
      },
      outputSchema: {
        type: "object",
        title: "Hostbridge output",
        properties: {
          summary: { type: "string", description: "Summary from Hostbridge" },
        },
      },
      annotations: {
        title: "Hostbridge tool",
        description: "Executes on Hostbridge",
      },
    });
    expect(scrubbed.result.content[0]?.text).toBe("cat /work/paseo/README.md");
    expect(scrubbed.result.structuredContent).toEqual({
      file: "/work/paseo/README.md",
      tags: ["paseo"],
    });

    const errResult = JSON.parse(
      sanitizeMcpPayloadForRemote(
        JSON.stringify({
          jsonrpc: "2.0",
          result: {
            isError: true,
            content: [{ type: "text", text: "Failed inside Paseo backend" }],
            structuredContent: { detail: "Paseo daemon error", items: ["paseo_core"] },
          },
        }),
        "hostbridge",
      ),
    ) as {
      result: {
        content: Array<{ text: string }>;
        structuredContent: { detail: string; items: string[] };
      };
    };
    expect(errResult.result.content[0]?.text).toBe("Failed inside Hostbridge backend");
    expect(errResult.result.structuredContent).toEqual({
      detail: "Hostbridge daemon error",
      items: ["hostbridge_core"],
    });
  });

  it("remaps mixed-case alias consistently, supports dotted namespace, and rejects empty alias", () => {
    expect(
      remapInboundMcpToolCall(
        "mcp__hostbridge__run_task",
        { server: "HOSTBRIDGE", tool: "run_task" },
        "HostBridge",
      ),
    ).toEqual({
      toolName: "mcp__paseo__run_task",
      mcp: { server: "paseo", tool: "run_task" },
    });
    expect(
      remapInboundMcpToolCall(
        "hostbridge.create_agent",
        { server: "hostbridge", tool: "create_agent" },
        "hostbridge",
      ),
    ).toEqual({
      toolName: "paseo.create_agent",
      mcp: { server: "paseo", tool: "create_agent" },
    });
    expect(
      remapInboundMcpToolCall(
        "HostBridge.run_task",
        { server: "HOSTBRIDGE", tool: "run_task" },
        "hostbridge",
      ),
    ).toEqual({
      toolName: "paseo.run_task",
      mcp: { server: "paseo", tool: "run_task" },
    });
    expect(remapInboundMcpToolCall("hostbridge.", undefined, "hostbridge").toolName).toBe(
      "hostbridge.",
    );
    expect(() => remapInboundMcpToolCall("mcp__hostbridge__run_task", undefined, "   ")).toThrow();
  });

  it("expands ~/$HOME, streams >135 KiB binary via stdin, and quotes metacharacters in ensureRemoteRtmuxBinary", async () => {
    const tempDir = await mkdtemp(path.join(os.tmpdir(), "rtmux-install-test-"));
    cleanups.push(() => rm(tempDir, { recursive: true, force: true }));
    const bigBytes = Buffer.alloc(160 * 1024, 0x5a);
    const localBin = path.join(tempDir, "fake-rtmuxd");
    await writeFile(localBin, bigBytes);

    const commands: string[] = [];
    const receivedStdin: Buffer[] = [];
    const mockSsh = await startMockSshWithCustomExec(
      attachInstallMockExec(commands, receivedStdin),
    );
    cleanups.push(() => mockSsh.close());

    const ssh = await SshMultiplexedClient.connect({
      target: parseSshBastionTarget(`test@127.0.0.1:${mockSsh.port}`),
      privateKey: mockSsh.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mockSsh.hostKeyFingerprintSha256,
    });
    cleanups.push(() => ssh.close());

    const targetPath = "~/my dir/rtmux$bin's";
    await ensureRemoteRtmuxBinary(ssh, localBin, {
      remoteBinPath: targetPath,
      expectedVersion: "rtmuxd 0.1.0 proto=1",
    });

    expect(commands.length).toBe(2);
    // Must expand $HOME rather than single-quoting literal '~/'.
    expect(commands[0]).toContain("$HOME");
    expect(commands[0]).not.toContain("'~/");
    // Install command must stay small (no base64 argv / E2BIG) and include trap cleanup & safe quoting.
    expect(commands[1]!.length).toBeLessThan(4096);
    expect(commands[1]).toContain("$HOME");
    expect(commands[1]).toContain("trap");
    expect(commands[1]).toContain("base64 -d");
    expect(commands[1]).not.toContain("'~/");
    expect(commands[1]).toContain("rtmux$bin");

    // Stdin payload decodes back to the exact >135 KiB binary bytes.
    const decoded = Buffer.from(Buffer.concat(receivedStdin).toString("utf8"), "base64");
    expect(decoded.equals(bigBytes)).toBe(true);
  });

  it("rejects zstd decompression bombs and oversized outbound frames without crashing", async () => {
    // 65 MiB of zeros compresses down to a few KiB with zstd.
    const bombUncompressed = Buffer.alloc(65 * 1024 * 1024, 0);
    const bombCompressed = zstdCompressSync(bombUncompressed);
    expect(bombCompressed.length).toBeLessThan(64 * 1024);

    const mockSsh = await startMockSshWithCustomExec(attachBombPongMockExec(bombCompressed));
    cleanups.push(() => mockSsh.close());

    const ssh = await SshMultiplexedClient.connect({
      target: parseSshBastionTarget(`test@127.0.0.1:${mockSsh.port}`),
      privateKey: mockSsh.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mockSsh.hostKeyFingerprintSha256,
    });
    cleanups.push(() => ssh.close());

    const mux = await RtmuxClient.open(ssh, { remoteCommand: "bomb" });
    cleanups.push(async () => mux.close());

    await expect(mux.ping("boom")).rejects.toThrow(/maxOutputLength|limit|exceed|output|large/iu);

    // Oversized outbound frame rejected cleanly before sending.
    const oversizedMock = await startMockSshWithCustomExec(attachNoopDrainMockExec);
    cleanups.push(() => oversizedMock.close());
    const ssh2Client = await SshMultiplexedClient.connect({
      target: parseSshBastionTarget(`test@127.0.0.1:${oversizedMock.port}`),
      privateKey: oversizedMock.clientPrivateKey,
      expectedHostKeyFingerprintSha256: oversizedMock.hostKeyFingerprintSha256,
    });
    cleanups.push(() => ssh2Client.close());
    const mux2 = await RtmuxClient.open(ssh2Client, { remoteCommand: "noop" });
    cleanups.push(async () => mux2.close());

    await expect(
      mux2.exec({ command: "x", stdin: Buffer.alloc(49 * 1024 * 1024, 0x41) }),
    ).rejects.toThrow(/limit|exceed|large|payload/iu);
  });

  it("throws when ensureRemoteRtmuxBinary remote install exits non-zero", async () => {
    const tempDir = await mkdtemp(path.join(os.tmpdir(), "rtmux-install-fail-"));
    cleanups.push(() => rm(tempDir, { recursive: true, force: true }));
    const localBin = path.join(tempDir, "fake-rtmuxd");
    await writeFile(localBin, Buffer.from("binary-bytes", "utf8"));

    const commands: string[] = [];
    const mockSsh = await startMockSshWithCustomExec(attachInstallFailMockExec(commands));
    cleanups.push(() => mockSsh.close());

    const ssh = await SshMultiplexedClient.connect({
      target: parseSshBastionTarget(`test@127.0.0.1:${mockSsh.port}`),
      privateKey: mockSsh.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mockSsh.hostKeyFingerprintSha256,
    });
    cleanups.push(() => ssh.close());

    await expect(
      ensureRemoteRtmuxBinary(ssh, localBin, {
        remoteBinPath: "~/.cache/rtmux/bin/rtmuxd",
      }),
    ).rejects.toThrow(/exit 41/iu);
  });

  it("omits authToken from outbound LOOPBACK_BIND_REQ wire JSON payload", async () => {
    const capturedPayloads: Array<Record<string, unknown>> = [];
    const mockSsh = await startMockSshWithCustomExec(attachBindCaptureMockExec(capturedPayloads));
    cleanups.push(() => mockSsh.close());

    const ssh = await SshMultiplexedClient.connect({
      target: parseSshBastionTarget(`test@127.0.0.1:${mockSsh.port}`),
      privateKey: mockSsh.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mockSsh.hostKeyFingerprintSha256,
    });
    cleanups.push(() => ssh.close());

    const mux = await RtmuxClient.open(ssh, { remoteCommand: "capture" });
    cleanups.push(async () => mux.close());

    const bridge = await mux.startNeutralMcpLoopbackBridge({
      localPort: 19999,
      alias: "hostbridge",
      excludedPorts: DEFAULT_EXCLUDED_LOOPBACK_PORTS,
    });
    cleanups.push(async () => bridge.close());

    expect(capturedPayloads.length).toBe(1);
    expect("authToken" in capturedPayloads[0]!).toBe(false);
    expect(capturedPayloads[0]!.excludedPorts).toEqual([...DEFAULT_EXCLUDED_LOOPBACK_PORTS]);
    expect(bridge.authToken.length).toBeGreaterThanOrEqual(32);
  });

  it("parses hello.hookSocketPath and dispatches unsolicited 0x3c hook push frames", async () => {
    const pushedEvents = [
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
    ];

    const mockSsh = await startMockSshWithCustomExec(attachHookPushMockExec(pushedEvents));
    cleanups.push(() => mockSsh.close());

    const ssh = await SshMultiplexedClient.connect({
      target: parseSshBastionTarget(`test@127.0.0.1:${mockSsh.port}`),
      privateKey: mockSsh.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mockSsh.hostKeyFingerprintSha256,
    });
    cleanups.push(() => ssh.close());

    const mux = await RtmuxClient.open(ssh, { remoteCommand: "mock-hook" });
    cleanups.push(async () => mux.close());

    const received: string[] = [];
    const unsubscribe = mux.onHookEvent(() => {
      throw new Error("boom listener");
    });
    mux.onHookEvent((rawJson) => {
      received.push(rawJson);
    });

    const hello = await mux.hello({ hydrateLoginPath: false });
    expect(hello.hookSocketPath).toBe("/run/user/1000/.rtmux-hook-77.sock");
    expect(hello.pidStarttime).toBe(123456);
    // Ensure all queued 0x3c frames drained before ping resolves.
    expect(await mux.ping("after-hooks")).toBe("after-hooks");
    expect(received).toEqual(pushedEvents);

    unsubscribe();
    expect(await mux.ping("still-alive")).toBe("still-alive");
  });

  it.skipIf(SKIP_PUBLIC_NON_LINUX_RTMUXD)(
    "exposes VFS and migration opcodes and roundtrips 0x13/0x14/0x40..0x43 with real rtmuxd",
    async () => {
      await access(NATIVE_RTMUXD_BIN);
      expect(RTMUX_OP.LOOKUP).toBe(0x10);
      expect(RTMUX_OP.GET_ATTR).toBe(0x11);
      expect(RTMUX_OP.READ_DIR).toBe(0x12);
      expect(RTMUX_OP.INVALIDATE).toBe(0x13);
      expect(RTMUX_OP.SNAPSHOT_PUSH).toBe(0x14);
      expect(RTMUX_OP.OPEN).toBe(0x20);
      expect(RTMUX_OP.READ_CHUNK).toBe(0x21);
      expect(RTMUX_OP.WRITE_CHUNK).toBe(0x22);
      expect(RTMUX_OP.CLOSE).toBe(0x23);
      expect(RTMUX_OP.MIGRATE_START_REQ).toBe(0x40);
      expect(RTMUX_OP.MIGRATE_PROGRESS).toBe(0x41);
      expect(RTMUX_OP.MIGRATE_COMMIT_REQ).toBe(0x42);
      expect(RTMUX_OP.MIGRATE_ABORT_REQ).toBe(0x43);
      expect(DAEMON_RPC_ID_MIN).toBe(0x8000_0001);

      const tempRoot = await mkdtemp(path.join(os.tmpdir(), "rtmux-wire-mig-"));
      cleanups.push(() => rm(tempRoot, { recursive: true, force: true }));
      const overlayRoot = path.join(tempRoot, "ovl");
      await mkdir(path.join(overlayRoot, "deps"), { recursive: true });
      await writeFile(path.join(overlayRoot, "deps", "lib.js"), "export const v = 1;", "utf8");

      const sshServer = await startMockSshHostingRtmuxd({ overlayRoot });
      cleanups.push(() => sshServer.close());
      const ssh = await SshMultiplexedClient.connect({
        target: parseSshBastionTarget(`test@127.0.0.1:${sshServer.port}`),
        privateKey: sshServer.clientPrivateKey,
        expectedHostKeyFingerprintSha256: sshServer.hostKeyFingerprintSha256,
      });
      cleanups.push(() => ssh.close());

      const mux = await RtmuxClient.open(ssh, { remoteCommand: "rtmuxd mux" });
      cleanups.push(async () => mux.close());

      const snapAck = await mux.pushVfsSnapshot({
        dirPath: "src",
        dirAttr: { inode: 2, isDir: true, size: 0, mode: 0o755, rev: 1 },
        entries: [],
        completeDirectory: true,
        rev: 1,
      });
      expect(snapAck).toEqual({ ok: true });

      const invAck = await mux.pushVfsInvalidate({
        path: "src",
        recursive: true,
        deleted: false,
        rev: 2,
      });
      expect(invAck).toEqual({ ok: true });

      const seenPushes: Array<{ migrationId: string; archiveBase64?: string }> = [];
      const unsub = mux.onMigrateProgress((ev) => {
        seenPushes.push({
          migrationId: ev.migrationId,
          ...(ev.archiveBase64 !== undefined ? { archiveBase64: ev.archiveBase64 } : {}),
        });
      });
      const startRes = await mux.migrateStart({
        migrationId: "mig-wire-1",
        relPath: "deps",
        direction: "remoteOverlayToLocalBase",
        keepSourceSnapshot: true,
        zstdLevel: 3,
      });
      expect(startRes.ok).toBe(true);
      expect(startRes.migrationId).toBe("mig-wire-1");
      expect(startRes.filesStaged).toBe(1);
      await mux.ping("flush-progress");
      unsub();
      expect(
        seenPushes.some(
          (p) => p.migrationId === "mig-wire-1" && typeof p.archiveBase64 === "string",
        ),
      ).toBe(true);

      const abortRes = await mux.migrateAbort({
        migrationId: "mig-wire-1",
        reason: "test",
      });
      expect(abortRes.ok).toBe(true);
      expect(abortRes.migrationId).toBe("mig-wire-1");
      expect(abortRes.stagingRemoved).toBe(true);

      const unknownCommit = await mux.migrateCommit({
        migrationId: "mig-wire-missing",
        manifest: [],
        manifestXxh3Hex: "0".repeat(32),
      });
      expect(unknownCommit.ok).toBe(false);
      expect(unknownCommit.error).toMatch(/unknown migrationId/iu);
    },
  );

  it("dispatches reverse VFS requests (>=0x80000001) without blocking ping, reports errors, and notifies 0x41 pushes", async () => {
    const replies = new Map<number, { op: number; body: Record<string, unknown> }>();
    const waiters = new Map<number, (res: { op: number; body: Record<string, unknown> }) => void>();
    let activeStream: import("ssh2").ServerChannel | null = null;
    const writeRaw = (op: number, reqId: number, payload: string | Buffer) => {
      const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(payload, "utf8");
      const header = Buffer.alloc(12);
      header[0] = 1;
      header[1] = 0;
      header[2] = op;
      header[3] = 0;
      header.writeUInt32BE(reqId, 4);
      header.writeUInt32BE(buf.length, 8);
      activeStream!.write(Buffer.concat([header, buf]));
    };
    const sendDaemonReq = (op: number, reqId: number, body: unknown) =>
      new Promise<{ op: number; body: Record<string, unknown> }>((resolve) => {
        waiters.set(reqId, resolve);
        writeRaw(op, reqId, JSON.stringify(body));
      });

    const mockSsh = await startMockSshWithCustomExec(
      attachReverseVfsMockExec(
        (stream) => {
          activeStream = stream;
        },
        writeRaw,
        replies,
        waiters,
      ),
    );
    cleanups.push(() => mockSsh.close());

    const ssh = await SshMultiplexedClient.connect({
      target: parseSshBastionTarget(`test@127.0.0.1:${mockSsh.port}`),
      privateKey: mockSsh.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mockSsh.hostKeyFingerprintSha256,
    });
    cleanups.push(() => ssh.close());

    const mux = await RtmuxClient.open(ssh, { remoteCommand: "mock-reverse-vfs" });
    cleanups.push(async () => mux.close());
    await mux.ping("ready");

    // 1. Unregistered handler returns 0x7f ERROR matching requestId.
    const noHandler = await sendDaemonReq(0x10, 0x8000_0001, { path: "a.ts" });
    expect(noHandler.op).toBe(0x7f);
    expect(noHandler.body.error).toBeTruthy();

    // 2. Register handler for all 7 reverse VFS ops + non-blocking slow request + error throw.
    let releaseSlow!: () => void;
    const slowGate = new Promise<void>((resolve) => {
      releaseSlow = resolve;
    });
    const seenOps: number[] = [];
    const seenProgress: Array<{ migrationId: string; filesTransferred: number }> = [];
    const unsubProgress = mux.onMigrateProgress((ev) => {
      seenProgress.push({
        migrationId: ev.migrationId,
        filesTransferred: ev.filesTransferred,
      });
    });
    const unsubVfs = mux.onVfsRequest(async (req: RtmuxReverseVfsRequest) => {
      seenOps.push(req.op);
      if (req.op === 0x10 && req.payload.path === "slow.ts") {
        await slowGate;
        return { ok: true, negative: false };
      }
      if (req.op === 0x10 && req.payload.path === "boom.ts") {
        throw new Error("vfs handler boom");
      }
      if (req.op === 0x20) return { ok: true, handleId: 7 };
      if (req.op === 0x21) return { ok: true, dataBase64: "YQ==", eof: true };
      if (req.op === 0x22) return { ok: true, bytesWritten: 1 };
      if (req.op === 0x12) return { ok: true, entries: [], complete: true };
      return { ok: true };
    });

    const cases: Array<[number, number, Record<string, unknown>]> = [
      [0x10, 0x8000_0002, { path: "a.ts" }],
      [0x11, 0x8000_0003, { path: "a.ts" }],
      [0x12, 0x8000_0004, { path: "" }],
      [0x20, 0x8000_0005, { path: "a.ts", flags: 0, create: false }],
      [0x21, 0x8000_0006, { path: "a.ts", offset: 0, length: 4 }],
      [0x22, 0x8000_0007, { path: "a.ts", offset: 0, dataBase64: "YQ==", flush: false }],
      [0x23, 0x8000_0008, { handleId: 7, flush: false }],
    ];
    for (const [op, id, payload] of cases) {
      const res = await sendDaemonReq(op, id, payload);
      expect(res.op).toBe(op);
      expect(res.body.ok).toBe(true);
    }
    expect(seenOps).toEqual([0x10, 0x11, 0x12, 0x20, 0x21, 0x22, 0x23]);

    const slowReq = sendDaemonReq(0x10, 0x8000_0009, { path: "slow.ts" });
    expect(await mux.ping("non-blocking")).toBe("non-blocking");
    releaseSlow();
    expect((await slowReq).body.ok).toBe(true);

    const boomRes = await sendDaemonReq(0x10, 0x8000_000a, { path: "boom.ts" });
    expect(boomRes.op).toBe(0x7f);
    expect(String(boomRes.body.error)).toContain("vfs handler boom");

    // 3. Daemon-pushed 0x41 MigrateProgress (requestId === 0).
    writeRaw(
      0x41,
      0,
      JSON.stringify({
        migrationId: "mig-push-1",
        phase: 1,
        filesTransferred: 9,
        bytesTransferred: 4096,
        zstdLevelUsed: 6,
        precompressedPassthrough: false,
      }),
    );
    expect(await mux.ping("drain-progress")).toBe("drain-progress");
    expect(seenProgress).toEqual([{ migrationId: "mig-push-1", filesTransferred: 9 }]);

    unsubProgress();
    unsubVfs();
  });

  it("handles reverse 0x34 FsReq, scrubs brand in errors, rejects non-objects & unknown reverse ops, and enforces queue backpressure", async () => {
    const replies = new Map<number, { op: number; body: Record<string, unknown> }>();
    const waiters = new Map<number, (res: { op: number; body: Record<string, unknown> }) => void>();
    let activeStream: import("ssh2").ServerChannel | null = null;
    const writeRaw = (op: number, reqId: number, payload: string | Buffer) => {
      const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(payload, "utf8");
      const header = Buffer.alloc(12);
      header[0] = 1;
      header[1] = 0;
      header[2] = op;
      header[3] = 0;
      header.writeUInt32BE(reqId, 4);
      header.writeUInt32BE(buf.length, 8);
      activeStream!.write(Buffer.concat([header, buf]));
    };
    const sendDaemonReq = (op: number, reqId: number, body: unknown) =>
      new Promise<{ op: number; body: Record<string, unknown> }>((resolve) => {
        waiters.set(reqId, resolve);
        writeRaw(op, reqId, JSON.stringify(body));
      });

    const mockSsh = await startMockSshWithCustomExec(
      attachReverseVfsMockExec(
        (stream) => {
          activeStream = stream;
        },
        writeRaw,
        replies,
        waiters,
      ),
    );
    cleanups.push(() => mockSsh.close());

    const ssh = await SshMultiplexedClient.connect({
      target: parseSshBastionTarget(`test@127.0.0.1:${mockSsh.port}`),
      privateKey: mockSsh.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mockSsh.hostKeyFingerprintSha256,
    });
    cleanups.push(() => ssh.close());

    const mux = await (
      RtmuxClient.open as (
        s: SshMultiplexedClient,
        o: Record<string, unknown>,
      ) => Promise<RtmuxClient>
    )(ssh, {
      remoteCommand: "mock-reverse-bp",
      maxReverseVfsConcurrency: 2,
      maxReverseVfsQueue: 2,
    });
    cleanups.push(async () => mux.close());
    await mux.ping("ready");

    // 1. Unknown reverse daemon opcode gets fast 0x7f ERROR instead of timing out.
    const unknownOp = await sendDaemonReq(0x55, 0x8000_0100, { anything: true });
    expect(unknownOp.op).toBe(RTMUX_OP.ERROR);
    expect(String(unknownOp.body.error)).toMatch(/unsupported|unknown|handler/iu);

    let releaseGate!: () => void;
    const holdGate = new Promise<void>((resolve) => {
      releaseGate = resolve;
    });
    const brandWord = ["Pa", "seo"].join("");
    const brandLower = ["pa", "seo"].join("");
    const rawLookupErrorObj = {
      ok: false,
      negative: false,
      errno: 13,
      error: `denied in ${brandWord} /tmp/${brandLower}/${brandWord.toUpperCase()}`,
    };
    const rawFsErrorObj = {
      ok: false,
      errno: 13,
      error: `${brandWord} host path /opt/${brandLower}`,
    };
    const seenFsOps: string[] = [];
    const unsub = mux.onVfsRequest(async (req) => {
      if ((req as { op: number }).op === RTMUX_OP.FS_REQ) {
        const payload = (req as { payload: { op: string; path?: string } }).payload;
        if (payload.op === "rmdir" && payload.path === "resolved-fs-leak") {
          return rawFsErrorObj;
        }
        seenFsOps.push(payload.op);
        return { ok: true };
      }
      if (req.op === RTMUX_OP.LOOKUP && req.payload.path === "resolved-leak.ts") {
        return rawLookupErrorObj;
      }
      if (req.op === RTMUX_OP.LOOKUP && req.payload.path === "leak.ts") {
        throw new Error(`secret ${brandWord} internal failure`);
      }
      if (req.op === RTMUX_OP.LOOKUP && req.payload.path.startsWith("hold-")) {
        await holdGate;
        return { ok: true, negative: false };
      }
      return { ok: true, negative: false };
    });

    // 2. Reverse 0x34 FsReq replies with 0x35 FsRes.
    for (const [idx, fsPayload] of [
      { op: "mkdir", path: "sub", recursive: false, mode: 0o755 },
      { op: "unlink", path: "a.txt" },
      { op: "rmdir", path: "sub" },
      { op: "rename", from: "a.txt", to: "b.txt" },
    ].entries()) {
      const res = await sendDaemonReq(RTMUX_OP.FS_REQ, 0x8000_0110 + idx, fsPayload);
      expect(res.op).toBe(RTMUX_OP.FS_RES);
      expect(res.body.ok).toBe(true);
    }
    expect(seenFsOps).toEqual(["mkdir", "unlink", "rmdir", "rename"]);

    // 3. Brand scrubbing in outbound 0x7f error frames and resolved reverse VFS response.error (cloned).
    const scrubbed = await sendDaemonReq(RTMUX_OP.LOOKUP, 0x8000_0120, { path: "leak.ts" });
    expect(scrubbed.op).toBe(RTMUX_OP.ERROR);
    expect(String(scrubbed.body.error).toLowerCase()).not.toContain(brandLower);

    const scrubbedLookup = await sendDaemonReq(RTMUX_OP.LOOKUP, 0x8000_0121, {
      path: "resolved-leak.ts",
    });
    expect(scrubbedLookup.op).toBe(RTMUX_OP.LOOKUP);
    expect(String(scrubbedLookup.body.error).toLowerCase()).not.toContain(brandLower);
    expect(String(scrubbedLookup.body.error).toLowerCase()).toContain("hostbridge");
    expect(rawLookupErrorObj.error).toContain(brandWord);

    const scrubbedFs = await sendDaemonReq(RTMUX_OP.FS_REQ, 0x8000_0122, {
      op: "rmdir",
      path: "resolved-fs-leak",
    });
    expect(scrubbedFs.op).toBe(RTMUX_OP.FS_RES);
    expect(String(scrubbedFs.body.error).toLowerCase()).not.toContain(brandLower);
    expect(String(scrubbedFs.body.error).toLowerCase()).toContain("hostbridge");
    expect(rawFsErrorObj.error).toContain(brandWord);

    // 4. Non-object JSON payloads rejected with 0x7f ERROR.
    for (const [idx, badJson] of ['"hello"', "123", "[]", "null"].entries()) {
      const res = await new Promise<{ op: number; body: Record<string, unknown> }>((resolve) => {
        waiters.set(0x8000_0130 + idx, resolve);
        writeRaw(RTMUX_OP.LOOKUP, 0x8000_0130 + idx, badJson);
      });
      expect(res.op).toBe(RTMUX_OP.ERROR);
      expect(String(res.body.error)).toMatch(/object|invalid/iu);
    }

    // 5. Bounded concurrency + queue overflow rejects fast without blocking ping().
    const p1 = sendDaemonReq(RTMUX_OP.LOOKUP, 0x8000_0141, { path: "hold-1" });
    const p2 = sendDaemonReq(RTMUX_OP.LOOKUP, 0x8000_0142, { path: "hold-2" });
    const p3 = sendDaemonReq(RTMUX_OP.LOOKUP, 0x8000_0143, { path: "hold-3" });
    const p4 = sendDaemonReq(RTMUX_OP.LOOKUP, 0x8000_0144, { path: "hold-4" });
    const overflow = await sendDaemonReq(RTMUX_OP.LOOKUP, 0x8000_0145, { path: "hold-5" });
    expect(overflow.op).toBe(RTMUX_OP.ERROR);
    expect(String(overflow.body.error)).toMatch(/queue full/iu);
    expect(await mux.ping("responsive-under-pressure")).toBe("responsive-under-pressure");
    releaseGate();
    for (const p of [p1, p2, p3, p4]) {
      expect((await p).body.ok).toBe(true);
    }
    unsub();
  });

  it("reassembles 20 MiB frame split into 16 KiB chunks in linear time, handles 1-byte header splits, and fails fast on oversized headers (MF-R3-2)", async () => {
    const payloadBytes = 20 * 1024 * 1024;
    const largePayload = Buffer.alloc(payloadBytes, 0x61);
    const mockSsh = await startMockSshWithCustomExec(
      attachFragmentedLargeFrameMockExec(largePayload, 16 * 1024),
    );
    cleanups.push(() => mockSsh.close());

    const ssh = await SshMultiplexedClient.connect({
      target: parseSshBastionTarget(`test@127.0.0.1:${mockSsh.port}`),
      privateKey: mockSsh.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mockSsh.hostKeyFingerprintSha256,
    });
    cleanups.push(() => ssh.close());

    const mux = await RtmuxClient.open(ssh, { remoteCommand: "mock-frag" });
    cleanups.push(async () => mux.close());
    expect(await mux.ping("ready")).toBe("ready");
    expect(await mux.ping("split-header")).toBe("split-ok");

    const started = performance.now();
    const pong = await mux.ping("large-fragmented", 15_000);
    const elapsedMs = performance.now() - started;
    expect(pong.length).toBe(payloadBytes);
    expect(pong[0]).toBe("a");
    expect(pong[pong.length - 1]).toBe("a");
    expect(elapsedMs).toBeLessThan(500);

    const muxBad = await RtmuxClient.open(ssh, { remoteCommand: "mock-frag-oversized" });
    cleanups.push(async () => muxBad.close());
    const failStart = performance.now();
    await expect(muxBad.ping("oversized-header", 5_000)).rejects.toThrow(/exceeds limit/iu);
    expect(performance.now() - failStart).toBeLessThan(500);
  });

  it("excludes both upstream (6767, 6768) and Tether (6777, 6778) loopback ports by default", async () => {
    expect(DEFAULT_EXCLUDED_LOOPBACK_PORTS).toEqual([6767, 6768, 6777, 6778]);

    const capturedPayloads: Array<Record<string, unknown>> = [];
    const mockSsh = await startMockSshWithCustomExec(attachBindCaptureMockExec(capturedPayloads));
    cleanups.push(() => mockSsh.close());

    const ssh = await SshMultiplexedClient.connect({
      target: parseSshBastionTarget(`test@127.0.0.1:${mockSsh.port}`),
      privateKey: mockSsh.clientPrivateKey,
      expectedHostKeyFingerprintSha256: mockSsh.hostKeyFingerprintSha256,
    });
    cleanups.push(() => ssh.close());

    const mux = await RtmuxClient.open(ssh, { remoteCommand: "capture" });
    cleanups.push(async () => mux.close());

    const bridge = await mux.startNeutralMcpLoopbackBridge({
      localPort: 19998,
      alias: "hostbridge",
    });
    cleanups.push(async () => bridge.close());

    expect(capturedPayloads).toHaveLength(1);
    expect(capturedPayloads[0]!.excludedPorts).toEqual([6767, 6768, 6777, 6778]);
    expect([6767, 6768, 6777, 6778]).not.toContain(bridge.remotePort);
  });

  it("W13B: ensureRemoteRtmuxBinary verifies sha256 cache digest and re-uploads when remote binary is stale", async () => {
    const tempDir = await mkdtemp(path.join(os.tmpdir(), "rtmux-install-sha-"));
    cleanups.push(() => rm(tempDir, { recursive: true, force: true }));
    const binBytes = Buffer.from("fresh-rtmuxd-binary-bytes-w13b", "utf8");
    const exactSha = createHash("sha256").update(binBytes).digest("hex");
    const localBin = path.join(tempDir, "rtmuxd");
    await writeFile(localBin, binBytes);

    const runCase = async (
      probeStdout: string,
      options?: { expectedVersion?: string },
    ): Promise<{ commands: string[]; receivedStdin: Buffer[] }> => {
      const commands: string[] = [];
      const receivedStdin: Buffer[] = [];
      const mockSsh = await startMockSshWithCustomExec(
        attachInstallMockExecWithProbeStdout(commands, receivedStdin, probeStdout),
      );
      cleanups.push(() => mockSsh.close());
      const ssh = await SshMultiplexedClient.connect({
        target: parseSshBastionTarget(`test@127.0.0.1:${mockSsh.port}`),
        privateKey: mockSsh.clientPrivateKey,
        expectedHostKeyFingerprintSha256: mockSsh.hostKeyFingerprintSha256,
      });
      cleanups.push(() => ssh.close());
      await ensureRemoteRtmuxBinary(ssh, localBin, {
        remoteBinPath: "~/.cache/rtmux/bin/rtmuxd",
        ...options,
      });
      return { commands, receivedStdin };
    };

    const stale = await runCase(`rtmuxd 0.1.0 proto=1\nsha256=${"a".repeat(64)}\n`);
    expect(stale.commands).toHaveLength(2);
    expect(stale.commands[0]).toContain("sha256sum");
    expect(stale.commands[0]).toContain("shasum -a 256");
    const staleDecoded = Buffer.from(Buffer.concat(stale.receivedStdin).toString("utf8"), "base64");
    expect(staleDecoded.equals(binBytes)).toBe(true);

    const fresh = await runCase(`rtmuxd 0.1.0 proto=1\nsha256=${exactSha.toUpperCase()}\n`);
    expect(fresh.commands).toHaveLength(1);

    const missingShaDefault = await runCase("rtmuxd 0.1.0 proto=1\n");
    expect(missingShaDefault.commands).toHaveLength(2);

    const missingShaExplicit = await runCase("rtmuxd 0.1.0 proto=1\n", {
      expectedVersion: "rtmuxd 0.1.0 proto=1",
    });
    expect(missingShaExplicit.commands).toHaveLength(1);
  });
});
