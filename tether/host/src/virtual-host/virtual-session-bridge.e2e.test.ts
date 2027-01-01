import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import ssh2, { type Connection, type ServerChannel, type Session } from "ssh2";
import { afterEach, describe, expect, it } from "vitest";
import { SshCredentialStore } from "../auth/credential-store.js";
import { SshConnectedHostsProvider } from "./connected-hosts-provider.js";
import { deriveSshVirtualServerId } from "./host-runtime.js";
import {
  createVirtualSessionRouteHandle,
  type VirtualHostRouteHandle,
} from "./virtual-session-bridge.js";

const { Server: SshServer, utils: sshUtils } = ssh2;

interface MockFsState {
  rootDir: string;
  remoteHome: string;
}

interface BridgeMockOptions {
  fsRoot: string;
  remoteHome?: string;
  hydratedPath?: string;
  onHookScript?: (phase: "setup" | "cleanup", script: string) => void;
  onHookSetupDelay?: () => Promise<void>;
  onPtyEnv?: (key: string, val: string) => void;
  onPtyInfo?: (info: { term: string; cols: number; rows: number }) => void;
  onPtyOpenDelay?: () => Promise<void>;
  onPtyResize?: (cols: number, rows: number) => void;
  onPtyClose?: () => void;
  onShellStream?: (stream: ServerChannel) => void;
  onExecProbe?: (req: { command: string; args: string[]; env: Record<string, string> }) => void;
}

interface BridgeMockHandle {
  port: number;
  hostKeyFingerprintSha256: string;
  clientPrivateKey: string;
  pushHook(rawJson: string): void;
  dropAllClients(): void;
  close(): Promise<void>;
}

interface RouteResponseEnvelope {
  type: string;
  requestId: string;
  ok: boolean;
  result?: Record<string, unknown>;
  error?: { code: string; message: string };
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

function writeMuxFrame(stream: ServerChannel, op: number, requestId: number, body: string): void {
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

function mapRemotePathToLocal(state: MockFsState, remotePath: string): string {
  const normalized = path.posix.normalize(remotePath);
  const rel = normalized.replace(/^\/+/u, "");
  return path.join(state.rootDir, ...rel.split("/").filter(Boolean));
}

async function handleMockFsOp(
  state: MockFsState,
  req: { op: string; path: string; contentBase64?: string; recursive?: boolean; maxBytes?: number },
): Promise<Record<string, unknown>> {
  const localPath = mapRemotePathToLocal(state, req.path);
  try {
    if (req.op === "mkdir") {
      await mkdir(localPath, { recursive: req.recursive !== false });
      return { ok: true, error: null };
    }
    if (req.op === "writeFile") {
      await mkdir(path.dirname(localPath), { recursive: true });
      const data = Buffer.from(req.contentBase64 ?? "", "base64");
      await writeFile(localPath, data);
      const xxh3Hex = createHash("sha256").update(data).digest("hex").slice(0, 32);
      return { ok: true, error: null, xxh3Hex };
    }
    if (req.op === "readFile") {
      const data = await readFile(localPath);
      if (req.maxBytes !== undefined && data.length > req.maxBytes) {
        return { ok: false, error: "file exceeds maxBytes" };
      }
      return { ok: true, error: null, contentBase64: data.toString("base64") };
    }
    if (req.op === "stat") {
      const st = await stat(localPath);
      return {
        ok: true,
        error: null,
        stat: {
          name: path.posix.basename(req.path) || "/",
          kind: st.isDirectory() ? "dir" : "file",
          size: st.size,
          mode: st.isDirectory() ? 0o40755 : 0o100644,
          mtimeSec: Math.floor(st.mtimeMs / 1000),
        },
      };
    }
    if (req.op === "listDir") {
      const items = await readdir(localPath, { withFileTypes: true });
      const entries = await Promise.all(
        items.map(async (item) => {
          const st = await stat(path.join(localPath, item.name));
          return {
            name: item.name,
            kind: item.isDirectory() ? "dir" : "file",
            size: st.size,
            mode: item.isDirectory() ? 0o40755 : 0o100644,
            mtimeSec: Math.floor(st.mtimeMs / 1000),
          };
        }),
      );
      return { ok: true, error: null, entries };
    }
    if (req.op === "remove") {
      await rm(localPath, { recursive: Boolean(req.recursive), force: false });
      return { ok: true, error: null };
    }
    return { ok: false, error: `Unsupported fs op: ${req.op}` };
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : String(error) };
  }
}

function replyExec(
  stream: ServerChannel,
  requestId: number,
  exitCode: number,
  stdout: string,
  stderr = "",
): void {
  writeMuxFrame(
    stream,
    0x33,
    requestId,
    JSON.stringify({
      exitCode,
      stdoutBase64: Buffer.from(stdout, "utf8").toString("base64"),
      stderrBase64: Buffer.from(stderr, "utf8").toString("base64"),
      timedOut: false,
      error: null,
    }),
  );
}

function handleMockShellScript(
  stream: ServerChannel,
  requestId: number,
  req: { command: string; args: string[] },
  env: Record<string, string>,
  opts: BridgeMockOptions,
): boolean {
  const script = req.args[1] ?? "";
  if (script.startsWith("set -eu\nrm -rf --")) {
    opts.onHookScript?.("cleanup", script);
    replyExec(stream, requestId, 0, "");
    return true;
  }
  if (script.includes("VIEW_ROOT=")) {
    opts.onHookScript?.("setup", script);
    const match = /VIEW_ROOT='([^']+)'/u.exec(script);
    const out = `${match?.[1] ?? "/run/user/1000/.rtmux-test"}\n`;
    if (opts.onHookSetupDelay) {
      void opts.onHookSetupDelay().then(() => {
        replyExec(stream, requestId, 0, out);
        return undefined;
      });
      return true;
    }
    replyExec(stream, requestId, 0, out);
    return true;
  }
  if (script.includes("IFS=:") || script.includes("command -v")) {
    opts.onExecProbe?.({ command: req.command, args: req.args, env });
    const bin = req.args.at(-1) ?? "";
    if (bin === "claude" || bin === "codex") {
      replyExec(stream, requestId, 0, `/home/ubuntu/.bun/bin/${bin}\n`);
    } else {
      replyExec(stream, requestId, 1, "");
    }
    return true;
  }
  return false;
}

function handleMockVersionExec(
  stream: ServerChannel,
  requestId: number,
  req: { command: string; args: string[] },
  env: Record<string, string>,
  opts: BridgeMockOptions,
): boolean {
  opts.onExecProbe?.({ command: req.command, args: req.args, env });
  if (req.command === "/opt/bin/claude") {
    replyExec(stream, requestId, 0, "claude-override 9.9.9\n");
    return true;
  }
  if (req.command.endsWith("/claude")) {
    replyExec(stream, requestId, 0, "claude 2.1.0\n");
    return true;
  }
  if (req.command.endsWith("/codex")) {
    replyExec(stream, requestId, 0, "codex 0.8.0\n");
    return true;
  }
  return false;
}

function handleMockExecReq(
  stream: ServerChannel,
  requestId: number,
  req: { command: string; args: string[]; env?: Record<string, string> },
  opts: BridgeMockOptions,
): void {
  const env = req.env ?? {};
  if ((req.command === "sh" || req.command === "/bin/sh") && req.args[0] === "-c") {
    if (handleMockShellScript(stream, requestId, req, env, opts)) {
      return;
    }
  }
  if (req.args.includes("--version")) {
    if (handleMockVersionExec(stream, requestId, req, env, opts)) {
      return;
    }
  }
  replyExec(stream, requestId, 127, "", "not found");
}

function attachBridgeMuxSession(
  session: Session,
  opts: BridgeMockOptions,
  fsState: MockFsState,
  onStream: (stream: ServerChannel) => void,
): void {
  session.on("env", (accept, _reject, info) => {
    opts.onPtyEnv?.(info.key, info.val);
    accept?.();
  });
  session.on("pty", (accept, _reject, info) => {
    opts.onPtyInfo?.({ term: info.term, cols: info.cols, rows: info.rows });
    accept();
  });
  session.on("window-change", (accept, _reject, info) => {
    opts.onPtyResize?.(info.cols, info.rows);
    accept?.();
  });
  session.on("shell", (acceptShell) => {
    const finishOpen = () => {
      const stream = acceptShell();
      stream.on("error", () => {});
      opts.onShellStream?.(stream);
      stream.once("close", () => {
        opts.onPtyClose?.();
      });
      stream.on("data", (chunk: Buffer) => {
        stream.write(`echo:${chunk.toString("utf8")}`);
      });
    };
    if (opts.onPtyOpenDelay) {
      void opts.onPtyOpenDelay().then(() => {
        finishOpen();
        return undefined;
      });
      return;
    }
    finishOpen();
  });
  session.on("exec", (acceptExec) => {
    const stream = acceptExec();
    onStream(stream);
    stream.on("error", () => {});
    let rx: Buffer = Buffer.alloc(0);
    stream.on("data", (chunk: Buffer) => {
      rx = Buffer.concat([rx, chunk]);
      while (rx.length >= 12) {
        const op = rx[2]!;
        const requestId = rx.readUInt32BE(4);
        const len = rx.readUInt32BE(8);
        if (rx.length < 12 + len) return;
        const payloadBuf = rx.subarray(12, 12 + len);
        rx = rx.subarray(12 + len);
        if (op === 0x01) {
          writeMuxFrame(stream, 0x02, requestId, payloadBuf.toString("utf8"));
        } else if (op === 0x30) {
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
              homeDir: fsState.remoteHome,
              hydratedPath: opts.hydratedPath ?? "/home/ubuntu/.bun/bin:/usr/local/bin:/usr/bin",
              cipherSelected: "aegis-128l",
            }),
          );
        } else if (op === 0x32) {
          const parsedReq = JSON.parse(payloadBuf.toString("utf8")) as {
            command: string;
            args: string[];
            env?: Record<string, string>;
          };
          handleMockExecReq(stream, requestId, parsedReq, opts);
        } else if (op === 0x34) {
          const fsReq = JSON.parse(payloadBuf.toString("utf8")) as {
            op: string;
            path: string;
            contentBase64?: string;
            recursive?: boolean;
            maxBytes?: number;
          };
          void handleMockFsOp(fsState, fsReq).then((res) => {
            writeMuxFrame(stream, 0x35, requestId, JSON.stringify(res));
            return undefined;
          });
        }
      }
    });
  });
}

function startBridgeMockSsh(opts: BridgeMockOptions): Promise<BridgeMockHandle> {
  const hostKeys = sshUtils.generateKeyPairSync("ed25519");
  const clientKeys = sshUtils.generateKeyPairSync("ed25519");
  const parsedClient = sshUtils.parseKey(clientKeys.public);
  if (parsedClient instanceof Error) throw parsedClient;
  const activeSockets = new Set<Connection>();
  const fsState: MockFsState = {
    rootDir: opts.fsRoot,
    remoteHome: opts.remoteHome ?? "/home/ubuntu",
  };
  let activeStream: ServerChannel | null = null;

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
        attachBridgeMuxSession(accept(), opts, fsState, (stream) => {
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
        pushHook: (rawJson) => {
          if (activeStream) writeMuxFrame(activeStream, 0x3c, 0, rawJson);
        },
        dropAllClients: () => {
          for (const sock of activeSockets) sock.end();
        },
        close: () =>
          new Promise<void>((done) => {
            for (const sock of activeSockets) sock.end();
            server.close(() => done());
          }),
      });
    });
  });
}

function createFrameCollector() {
  const frames: Array<Record<string, unknown>> = [];
  const ended: Array<{ code: string; message: string }> = [];
  const waitForFrame = async <T extends object>(
    predicate: (frame: Record<string, unknown>) => boolean,
    label: string,
  ): Promise<T> => {
    const deadline = Date.now() + 2500;
    while (Date.now() < deadline) {
      const found = frames.find(predicate);
      if (found) return found as unknown as T;
      await new Promise((r) => setTimeout(r, 15));
    }
    throw new Error(`Timed out waiting for frame: ${label}; got ${JSON.stringify(frames)}`);
  };
  return {
    frames,
    ended,
    pushFrame: (raw: string | Uint8Array) => {
      frames.push(JSON.parse(String(raw)) as Record<string, unknown>);
    },
    pushEnded: (code: string, message: string) => {
      ended.push({ code, message });
    },
    waitForFrame,
  };
}

describe("virtual-session-bridge e2e", () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()!();
    }
  });

  it("handles hello, session.ping, providers.inspect with config overrides, fs CRUD/safety, unknown rpc, and PTY without hooks (default false)", async () => {
    const home = await mkdtemp(path.join(os.tmpdir(), "rtmux-vsb-home-"));
    const fsRoot = await mkdtemp(path.join(os.tmpdir(), "rtmux-vsb-fs-"));
    cleanups.push(() => rm(home, { recursive: true, force: true }));
    cleanups.push(() => rm(fsRoot, { recursive: true, force: true }));

    const hookScripts: Array<{ phase: string; script: string }> = [];
    const seenPtyEnv: Array<{ key: string; val: string }> = [];
    const seenResizes: Array<{ cols: number; rows: number }> = [];
    const seenExecProbes: Array<{ command: string; args: string[]; env: Record<string, string> }> =
      [];
    let ptyCloses = 0;

    const sshServer = await startBridgeMockSsh({
      fsRoot,
      onHookScript: (phase, script) => hookScripts.push({ phase, script }),
      onPtyEnv: (key, val) => seenPtyEnv.push({ key, val }),
      onPtyResize: (cols, rows) => seenResizes.push({ cols, rows }),
      onPtyClose: () => {
        ptyCloses += 1;
      },
      onExecProbe: (req) => seenExecProbes.push(req),
    });
    cleanups.push(() => sshServer.close());

    // Host config omits enableTerminalAgentHooks (defaults false) and sets custom claude override.
    await writeFile(
      path.join(home, "config.json"),
      JSON.stringify({
        agents: {
          providers: {
            claude: {
              command: ["/opt/bin/claude", "--fast"],
              env: { CUSTOM_ENV: "yes", PASEO_LEAK: "strip-me" },
            },
          },
        },
      }),
      "utf8",
    );

    const store = new SshCredentialStore(path.join(home, "ssh-hosts"));
    const target = `test@127.0.0.1:${sshServer.port}`;
    await store.upsertHost({
      id: "vsb1",
      label: "VSB Host",
      target,
      hostKeyFingerprintSha256: sshServer.hostKeyFingerprintSha256,
      privateKeyOriginal: sshServer.clientPrivateKey,
    });
    const serverId = deriveSshVirtualServerId("vsb1", { target });

    const provider = new SshConnectedHostsProvider({
      home,
      store,
      remoteMuxCommand: "rtmuxd mux",
    });
    cleanups.push(() => provider.close());
    await provider.connectHost("vsb1");

    const collector = createFrameCollector();
    const controller = new AbortController();
    const route = await provider.openRoute({
      serverId,
      scopeId: "sc1",
      sourceId: "owner",
      originSessionId: "os1",
      permissions: [],
      signal: controller.signal,
      frame: collector.pushFrame,
      ended: collector.pushEnded,
    });
    expect(route).not.toBeNull();

    // 1. Synchronous hello -> server_info
    route!.send(JSON.stringify({ type: "hello", clientId: "c1" }));
    expect(collector.frames).toHaveLength(1);
    expect(collector.frames[0]).toMatchObject({
      type: "session",
      message: {
        type: "status",
        payload: {
          status: "server_info",
          serverId,
          platform: "linux",
          features: { connectedHosts: true },
        },
      },
    });

    // 2. extSsh.session.ping
    route!.send(
      JSON.stringify({
        type: "extSsh.session.ping",
        requestId: "req-ping",
        payload: { nonce: "p1" },
      }),
    );
    const pingRes = await collector.waitForFrame<RouteResponseEnvelope>(
      (f) => f.requestId === "req-ping",
      "session.ping",
    );
    expect(pingRes.ok).toBe(true);
    expect(pingRes.result).toMatchObject({
      pong: "p1",
      serverId,
      platform: "linux",
      connected: true,
      hooksEnabled: false,
    });

    // 3. extSsh.providers.inspect applies config.json overrides and scrubs PASEO_* env
    route!.send(
      JSON.stringify({
        type: "extSsh.providers.inspect",
        requestId: "req-prov",
        payload: { providerIds: ["claude", "codex", "opencode"] },
      }),
    );
    const provRes = await collector.waitForFrame<RouteResponseEnvelope>(
      (f) => f.requestId === "req-prov",
      "providers.inspect",
    );
    expect(provRes.ok).toBe(true);
    const providers = provRes.result?.providers as Record<string, Record<string, unknown>>;
    expect(providers.claude).toEqual({
      status: "installed",
      resolvedPath: "/opt/bin/claude",
      version: "claude-override 9.9.9",
    });
    expect(providers.codex).toEqual({
      status: "installed",
      resolvedPath: "/home/ubuntu/.bun/bin/codex",
      version: "codex 0.8.0",
    });
    expect(providers.opencode?.status).toBe("not_installed");
    const claudeProbe = seenExecProbes.find((p) => p.command === "/opt/bin/claude");
    expect(claudeProbe?.args).toEqual(["--fast", "--version"]);
    expect(claudeProbe?.env.CUSTOM_ENV).toBe("yes");
    expect(claudeProbe?.env.PASEO_LEAK).toBeUndefined();

    // 4. extSsh.fs CRUD + path normalization + safe rm guards
    route!.send(
      JSON.stringify({
        type: "extSsh.fs.mkdir",
        requestId: "fs-mkdir",
        payload: { path: "~/project" },
      }),
    );
    expect(
      (
        await collector.waitForFrame<RouteResponseEnvelope>(
          (f) => f.requestId === "fs-mkdir",
          "mkdir",
        )
      ).ok,
    ).toBe(true);

    route!.send(
      JSON.stringify({
        type: "extSsh.fs.writeFile",
        requestId: "fs-write",
        payload: {
          path: "/home/ubuntu/project/note.txt",
          contentBase64: Buffer.from("bridge-ok", "utf8").toString("base64"),
        },
      }),
    );
    const writeRes = await collector.waitForFrame<RouteResponseEnvelope>(
      (f) => f.requestId === "fs-write",
      "writeFile",
    );
    expect(writeRes.ok).toBe(true);
    expect(writeRes.result?.size).toBe(9);

    route!.send(
      JSON.stringify({
        type: "extSsh.fs.stat",
        requestId: "fs-stat",
        payload: { path: "~/project/note.txt" },
      }),
    );
    const statRes = await collector.waitForFrame<RouteResponseEnvelope>(
      (f) => f.requestId === "fs-stat",
      "stat",
    );
    expect(statRes.ok).toBe(true);
    expect((statRes.result?.stat as { kind?: string } | undefined)?.kind).toBe("file");

    route!.send(
      JSON.stringify({
        type: "extSsh.fs.readFile",
        requestId: "fs-read",
        payload: { path: "~/project/note.txt" },
      }),
    );
    const readRes = await collector.waitForFrame<RouteResponseEnvelope>(
      (f) => f.requestId === "fs-read",
      "readFile",
    );
    expect(readRes.ok).toBe(true);
    expect(Buffer.from(String(readRes.result?.contentBase64), "base64").toString("utf8")).toBe(
      "bridge-ok",
    );

    route!.send(
      JSON.stringify({
        type: "extSsh.fs.readDir",
        requestId: "fs-dir",
        payload: { path: "~/project" },
      }),
    );
    const dirRes = await collector.waitForFrame<RouteResponseEnvelope>(
      (f) => f.requestId === "fs-dir",
      "readDir",
    );
    expect(dirRes.ok).toBe(true);
    expect(
      ((dirRes.result?.entries as Array<{ name: string }>) ?? []).map((e) => e.name),
    ).toContain("note.txt");

    // Refuse dangerous rm targets and NUL paths
    for (const [reqId, badPath] of [
      ["fs-rm-root", "/"],
      ["fs-rm-home", "/home/ubuntu"],
      ["fs-rm-nul", "/tmp/a\0b"],
    ] as const) {
      route!.send(
        JSON.stringify({
          type: "extSsh.fs.rm",
          requestId: reqId,
          payload: { path: badPath, recursive: true },
        }),
      );
      const errRes = await collector.waitForFrame<RouteResponseEnvelope>(
        (f) => f.requestId === reqId,
        reqId,
      );
      expect(errRes.ok).toBe(false);
    }

    route!.send(
      JSON.stringify({
        type: "extSsh.fs.rm",
        requestId: "fs-rm-ok",
        payload: { path: "~/project/note.txt" },
      }),
    );
    expect(
      (
        await collector.waitForFrame<RouteResponseEnvelope>(
          (f) => f.requestId === "fs-rm-ok",
          "rm-ok",
        )
      ).ok,
    ).toBe(true);

    // 5. Unknown extSsh.* method returns clean error without closing route
    route!.send(
      JSON.stringify({
        type: "extSsh.unknown.op",
        requestId: "req-unk",
        payload: {},
      }),
    );
    const unkRes = await collector.waitForFrame<RouteResponseEnvelope>(
      (f) => f.requestId === "req-unk",
      "unknown.op",
    );
    expect(unkRes.ok).toBe(false);
    expect(unkRes.error?.code).toBe("unknown_method");

    // 6. PTY open/write/resize/close with hooks disabled (default false)
    route!.send(
      JSON.stringify({
        type: "extSsh.terminal.open",
        requestId: "term-open-1",
        payload: {
          terminalId: "t-off-1",
          cols: 90,
          rows: 28,
          env: {
            PASEO_AGENT_ID: "ag_1",
            BAD_VAL: "/tmp/.paseo",
            GOOD_ENV: "clean",
          },
        },
      }),
    );
    const openRes = await collector.waitForFrame<RouteResponseEnvelope>(
      (f) => f.requestId === "term-open-1",
      "terminal.open",
    );
    expect(openRes.ok).toBe(true);
    expect(openRes.result).toMatchObject({
      terminalId: "t-off-1",
      cols: 90,
      rows: 28,
      hooksInjected: false,
      hookViewRoot: null,
    });
    expect(hookScripts).toHaveLength(0);

    const envMap = new Map(seenPtyEnv.map((e) => [e.key, e.val]));
    expect(envMap.get("GOOD_ENV")).toBe("clean");
    for (const forbiddenKey of [
      "PASEO_AGENT_ID",
      "BAD_VAL",
      "CLAUDE_CONFIG_DIR",
      "CODEX_HOME",
      "OPENCODE_CONFIG_DIR",
      "RTMUX_SOCK",
      "RTMUX_TID",
    ]) {
      expect(envMap.has(forbiddenKey)).toBe(false);
    }

    route!.send(
      JSON.stringify({
        type: "extSsh.terminal.write",
        requestId: "term-write-1",
        payload: { terminalId: "t-off-1", data: "hi-pty" },
      }),
    );
    const dataFrame = await collector.waitForFrame<{
      type: string;
      payload: { terminalId: string; data: string };
    }>((f) => f.type === "extSsh.terminal.data", "terminal.data");
    expect(dataFrame.payload.terminalId).toBe("t-off-1");
    expect(dataFrame.payload.data).toContain("echo:hi-pty");

    route!.send(
      JSON.stringify({
        type: "extSsh.terminal.resize",
        requestId: "term-resize-1",
        payload: { terminalId: "t-off-1", cols: 120, rows: 40 },
      }),
    );
    const resizeRes = await collector.waitForFrame<RouteResponseEnvelope>(
      (f) => f.requestId === "term-resize-1",
      "terminal.resize",
    );
    expect(resizeRes.ok).toBe(true);
    await new Promise((r) => setTimeout(r, 40));
    expect(seenResizes).toContainEqual({ cols: 120, rows: 40 });

    route!.send(
      JSON.stringify({
        type: "extSsh.terminal.close",
        requestId: "term-close-1",
        payload: { terminalId: "t-off-1" },
      }),
    );
    const closeRes = await collector.waitForFrame<RouteResponseEnvelope>(
      (f) => f.requestId === "term-close-1",
      "terminal.close",
    );
    expect(closeRes.ok).toBe(true);
    await new Promise((r) => setTimeout(r, 40));
    expect(ptyCloses).toBe(1);

    controller.abort();
    expect(collector.ended).toHaveLength(1);
  });

  it("injects neutral hook view when enabled, forwards 0x3c hooks, cleans up on live toggle, AbortSignal, and SSH disconnect", async () => {
    const home = await mkdtemp(path.join(os.tmpdir(), "rtmux-vsb-hooks-"));
    const fsRoot = await mkdtemp(path.join(os.tmpdir(), "rtmux-vsb-hfs-"));
    cleanups.push(() => rm(home, { recursive: true, force: true }));
    cleanups.push(() => rm(fsRoot, { recursive: true, force: true }));

    const configPath = path.join(home, "config.json");
    await writeFile(
      configPath,
      JSON.stringify({ daemon: { enableTerminalAgentHooks: true } }),
      "utf8",
    );

    const hookScripts: Array<{ phase: "setup" | "cleanup"; script: string }> = [];
    const seenPtyEnv: Array<{ key: string; val: string }> = [];
    let ptyCloses = 0;

    const sshServer = await startBridgeMockSsh({
      fsRoot,
      onHookScript: (phase, script) => hookScripts.push({ phase, script }),
      onPtyEnv: (key, val) => seenPtyEnv.push({ key, val }),
      onPtyClose: () => {
        ptyCloses += 1;
      },
    });
    cleanups.push(() => sshServer.close());

    const store = new SshCredentialStore(path.join(home, "ssh-hosts"));
    const target = `test@127.0.0.1:${sshServer.port}`;
    await store.upsertHost({
      id: "vsb2",
      label: "VSB Hooks",
      target,
      hostKeyFingerprintSha256: sshServer.hostKeyFingerprintSha256,
      privateKeyOriginal: sshServer.clientPrivateKey,
    });
    const serverId = deriveSshVirtualServerId("vsb2", { target });

    const provider = new SshConnectedHostsProvider({
      home,
      store,
      remoteMuxCommand: "rtmuxd mux",
    });
    cleanups.push(() => provider.close());
    await provider.connectHost("vsb2");

    // 1. Hook-enabled open + 0x3c push + live true->false cleanup
    const c1 = createFrameCollector();
    const ac1 = new AbortController();
    const r1 = await provider.openRoute({
      serverId,
      scopeId: "sc-h1",
      sourceId: "owner",
      originSessionId: "os-h1",
      permissions: [],
      signal: ac1.signal,
      frame: c1.pushFrame,
      ended: c1.pushEnded,
    });
    r1!.send(
      JSON.stringify({
        type: "extSsh.terminal.open",
        requestId: "h-open-1",
        payload: { terminalId: "t-on-1", env: { PASEO_SECRET: "no" } },
      }),
    );
    const openRes1 = await c1.waitForFrame<RouteResponseEnvelope>(
      (f) => f.requestId === "h-open-1",
      "h-open-1",
    );
    expect(openRes1.ok).toBe(true);
    expect(openRes1.result?.hooksInjected).toBe(true);
    expect(hookScripts.map((s) => s.phase)).toEqual(["setup"]);

    const envMap = new Map(seenPtyEnv.map((e) => [e.key, e.val]));
    expect(envMap.has("PASEO_SECRET")).toBe(false);
    expect(envMap.get("RTMUX_TID")).toBe("t-on-1");
    expect(envMap.get("CLAUDE_CONFIG_DIR")).toContain("/.rtmux-");
    expect(envMap.get("CODEX_HOME")).toContain("/.rtmux-");
    expect(envMap.get("OPENCODE_CONFIG_DIR")).toContain("/.rtmux-");
    expect(envMap.get("RTMUX_SOCK")).toContain("/hook.sock");

    sshServer.pushHook(
      JSON.stringify({
        tid: "t-on-1",
        provider: "claude",
        event: "UserPromptSubmit",
        payload: "{}",
      }),
    );
    const hookFrame = await c1.waitForFrame<{
      type: string;
      payload: { terminalId: string; provider: string; activity: string };
    }>((f) => f.type === "extSsh.terminal.hook", "terminal.hook");
    expect(hookFrame.payload).toEqual({
      terminalId: "t-on-1",
      provider: "claude",
      event: "UserPromptSubmit",
      activity: "running",
    });

    // Live config.json toggle true -> false cleans up active hook view and blocks subsequent 0x3c.
    await writeFile(
      configPath,
      JSON.stringify({ daemon: { enableTerminalAgentHooks: false } }),
      "utf8",
    );
    await provider.notifyHostConfigChanged();
    expect(hookScripts.map((s) => s.phase)).toEqual(["setup", "cleanup"]);

    const hookFramesBefore = c1.frames.filter((f) => f.type === "extSsh.terminal.hook").length;
    sshServer.pushHook(
      JSON.stringify({ tid: "t-on-1", provider: "claude", event: "Stop", payload: "{}" }),
    );
    await new Promise((r) => setTimeout(r, 50));
    expect(c1.frames.filter((f) => f.type === "extSsh.terminal.hook").length).toBe(
      hookFramesBefore,
    );

    // AbortSignal closes open PTY and invokes ended
    ac1.abort();
    expect(c1.ended).toHaveLength(1);
    await new Promise((r) => setTimeout(r, 40));
    expect(ptyCloses).toBe(1);

    // 2. Passive SSH disconnect closes PTY and invokes ended
    const c2 = createFrameCollector();
    const ac2 = new AbortController();
    const r2 = await provider.openRoute({
      serverId,
      scopeId: "sc-h2",
      sourceId: "owner",
      originSessionId: "os-h2",
      permissions: [],
      signal: ac2.signal,
      frame: c2.pushFrame,
      ended: c2.pushEnded,
    });
    r2!.send(
      JSON.stringify({
        type: "extSsh.terminal.open",
        requestId: "h-open-2",
        payload: { terminalId: "t-disc-1" },
      }),
    );
    await c2.waitForFrame<RouteResponseEnvelope>((f) => f.requestId === "h-open-2", "h-open-2");
    sshServer.dropAllClients();
    await new Promise((r) => setTimeout(r, 120));
    expect(c2.ended.length).toBeGreaterThanOrEqual(1);
    expect(ptyCloses).toBe(2);
  });

  it("handles async frame rejections, oversized frame limits, error scrubbing, and openingTerminals races (MF-6)", async () => {
    const home = await mkdtemp(path.join(os.tmpdir(), "rtmux-vsb-lim-"));
    const fsRoot = await mkdtemp(path.join(os.tmpdir(), "rtmux-vsb-lfs-"));
    cleanups.push(() => rm(home, { recursive: true, force: true }));
    cleanups.push(() => rm(fsRoot, { recursive: true, force: true }));

    const ptyGate = { release: null as (() => void) | null, hold: false };
    const sshServer = await startBridgeMockSsh({
      fsRoot,
      onPtyOpenDelay: () => {
        if (!ptyGate.hold) return Promise.resolve();
        ptyGate.hold = false;
        return new Promise<void>((resolve) => {
          ptyGate.release = resolve;
        });
      },
    });
    cleanups.push(() => sshServer.close());

    const store = new SshCredentialStore(path.join(home, "ssh-hosts"));
    const target = `test@127.0.0.1:${sshServer.port}`;
    await store.upsertHost({
      id: "vsb-lim",
      label: "VSB Lim",
      target,
      hostKeyFingerprintSha256: sshServer.hostKeyFingerprintSha256,
      privateKeyOriginal: sshServer.clientPrivateKey,
    });
    const serverId = deriveSshVirtualServerId("vsb-lim", { target });

    const provider = new SshConnectedHostsProvider({
      home,
      store,
      remoteMuxCommand: "rtmuxd mux",
    });
    cleanups.push(() => provider.close());
    const rt = await provider.connectHost("vsb-lim");

    // 1. Async frame() rejection causes zero unhandledRejection
    const unhandled: unknown[] = [];
    const onUnhandled = (err: unknown) => unhandled.push(err);
    process.on("unhandledRejection", onUnhandled);
    const rejectingRoute = createVirtualSessionRouteHandle(rt, {
      serverId,
      scopeId: "sc-rej",
      sourceId: "owner",
      originSessionId: "os-rej",
      permissions: [],
      signal: new AbortController().signal,
      frame: async () => {
        throw new Error("sink down");
      },
      ended: () => {},
    });
    rejectingRoute.send(JSON.stringify({ type: "hello" }));
    await new Promise((r) => setTimeout(r, 30));
    rejectingRoute.close();
    process.off("unhandledRejection", onUnhandled);
    expect(unhandled).toHaveLength(0);

    // 2. Oversized inbound frame rejected BEFORE JSON.parse, plus brand scrubbing in sendError
    const cBytes = createFrameCollector();
    const rBytes: VirtualHostRouteHandle = createVirtualSessionRouteHandle(
      rt,
      {
        serverId,
        scopeId: "sc-bytes",
        sourceId: "owner",
        originSessionId: "os-bytes",
        permissions: [],
        signal: new AbortController().signal,
        frame: cBytes.pushFrame,
        ended: cBytes.pushEnded,
      },
      { maxInboundFrameBytes: 64 },
    );
    rBytes.send("{invalid-json-exceeding-limit-" + "x".repeat(80));
    const tooLargeFrame = await cBytes.waitForFrame<RouteResponseEnvelope>(
      (f) => f.ok === false,
      "payload_too_large frame",
    );
    expect(tooLargeFrame.error?.code).toBe("payload_too_large");

    rBytes.send(JSON.stringify({ type: "extSsh.paseo", requestId: "err-brand" }));
    const brandErr = await cBytes.waitForFrame<RouteResponseEnvelope>(
      (f) => f.requestId === "err-brand",
      "brand scrubbed error",
    );
    expect(brandErr.ok).toBe(false);
    expect(brandErr.error?.message).not.toMatch(/paseo/iu);
    rBytes.close();

    // 3. openingTerminals: already_exists, resource_limit, and cancel-while-opening
    const cLim = createFrameCollector();
    const rLim: VirtualHostRouteHandle = createVirtualSessionRouteHandle(
      rt,
      {
        serverId,
        scopeId: "sc-lim",
        sourceId: "owner",
        originSessionId: "os-lim",
        permissions: [],
        signal: new AbortController().signal,
        frame: cLim.pushFrame,
        ended: cLim.pushEnded,
      },
      { maxTerminals: 1 },
    );
    ptyGate.hold = true;
    rLim.send(
      JSON.stringify({
        type: "extSsh.terminal.open",
        requestId: "op-1",
        payload: { terminalId: "t-op-1" },
      }),
    );
    await new Promise((r) => setTimeout(r, 30));
    rLim.send(
      JSON.stringify({
        type: "extSsh.terminal.open",
        requestId: "op-dup",
        payload: { terminalId: "t-op-1" },
      }),
    );
    const dupRes = await cLim.waitForFrame<RouteResponseEnvelope>(
      (f) => f.requestId === "op-dup",
      "op-dup",
    );
    expect(dupRes.ok).toBe(false);
    expect(dupRes.error?.code).toBe("already_exists");

    rLim.send(
      JSON.stringify({
        type: "extSsh.terminal.open",
        requestId: "op-2",
        payload: { terminalId: "t-op-2" },
      }),
    );
    const limRes = await cLim.waitForFrame<RouteResponseEnvelope>(
      (f) => f.requestId === "op-2",
      "op-2",
    );
    expect(limRes.ok).toBe(false);
    expect(limRes.error?.code).toBe("resource_limit");

    rLim.send(
      JSON.stringify({
        type: "extSsh.terminal.close",
        requestId: "op-cancel",
        payload: { terminalId: "t-op-1" },
      }),
    );
    const cancelRes = await cLim.waitForFrame<RouteResponseEnvelope>(
      (f) => f.requestId === "op-cancel",
      "op-cancel",
    );
    expect(cancelRes.ok).toBe(true);
    expect(cancelRes.result?.closed).toBe(true);
    ptyGate.release?.();
    await new Promise((r) => setTimeout(r, 60));
    rLim.close();
  });

  it("enforces cwd/term/fs/Base64/write-limits, StringDecoder EOF flush, 0x3c isolation, and disconnectHost real-mux hook drain", async () => {
    const home = await mkdtemp(path.join(os.tmpdir(), "rtmux-vsb-adv-"));
    const fsRoot = await mkdtemp(path.join(os.tmpdir(), "rtmux-vsb-afs-"));
    cleanups.push(() => rm(home, { recursive: true, force: true }));
    cleanups.push(() => rm(fsRoot, { recursive: true, force: true }));

    await writeFile(
      path.join(home, "config.json"),
      JSON.stringify({ daemon: { enableTerminalAgentHooks: true } }),
      "utf8",
    );

    const hookScripts: Array<{ phase: "setup" | "cleanup"; script: string }> = [];
    const seenPtyInfos: Array<{ term: string; cols: number; rows: number }> = [];
    const shellStreams: ServerChannel[] = [];
    const setupGate = {
      hold: false,
      release: null as (() => void) | null,
      arrived: null as (() => void) | null,
    };
    let ptyCloses = 0;

    const sshServer = await startBridgeMockSsh({
      fsRoot,
      onHookScript: (phase, script) => hookScripts.push({ phase, script }),
      onHookSetupDelay: () => {
        if (!setupGate.hold) return Promise.resolve();
        setupGate.hold = false;
        setupGate.arrived?.();
        return new Promise<void>((resolve) => {
          setupGate.release = resolve;
        });
      },
      onPtyInfo: (info) => seenPtyInfos.push(info),
      onShellStream: (stream) => shellStreams.push(stream),
      onPtyClose: () => {
        ptyCloses += 1;
      },
    });
    cleanups.push(() => sshServer.close());

    const store = new SshCredentialStore(path.join(home, "ssh-hosts"));
    const target = `test@127.0.0.1:${sshServer.port}`;
    await store.upsertHost({
      id: "vsb-adv",
      label: "VSB Adv",
      target,
      hostKeyFingerprintSha256: sshServer.hostKeyFingerprintSha256,
      privateKeyOriginal: sshServer.clientPrivateKey,
    });
    const serverId = deriveSshVirtualServerId("vsb-adv", { target });

    const provider = new SshConnectedHostsProvider({
      home,
      store,
      remoteMuxCommand: "rtmuxd mux",
    });
    cleanups.push(() => provider.close());
    await provider.connectHost("vsb-adv");

    const c1 = createFrameCollector();
    const c2 = createFrameCollector();
    const r1 = await provider.openRoute({
      serverId,
      scopeId: "sc-a1",
      sourceId: "owner",
      originSessionId: "os-a1",
      permissions: [],
      signal: new AbortController().signal,
      frame: c1.pushFrame,
      ended: c1.pushEnded,
    });
    const r2 = await provider.openRoute({
      serverId,
      scopeId: "sc-a2",
      sourceId: "owner",
      originSessionId: "os-a2",
      permissions: [],
      signal: new AbortController().signal,
      frame: c2.pushFrame,
      ended: c2.pushEnded,
    });

    const expectErrorCode = async (
      collector: ReturnType<typeof createFrameCollector>,
      route: VirtualHostRouteHandle,
      frame: Record<string, unknown>,
      reqId: string,
      code: string,
    ) => {
      route.send(JSON.stringify({ ...frame, requestId: reqId }));
      const res = await collector.waitForFrame<RouteResponseEnvelope>(
        (f) => f.requestId === reqId,
        reqId,
      );
      expect(res.ok).toBe(false);
      expect(res.error?.code).toBe(code);
    };

    for (const [id, cwd] of [
      ["cwd-1", "/tmp/a\u0015id"],
      ["cwd-2", "/tmp/a\u0003id"],
      ["cwd-3", "/tmp/a\nid"],
      ["cwd-4", "rel/dir"],
      ["cwd-5", "C:/win"],
    ] as const) {
      await expectErrorCode(
        c1,
        r1!,
        { type: "extSsh.terminal.open", payload: { terminalId: `bad-${id}`, cwd } },
        id,
        "invalid_path",
      );
    }
    for (const [id, term] of [
      ["term-1", "xterm\nid"],
      ["term-2", "xterm\u0015"],
    ] as const) {
      await expectErrorCode(
        c1,
        r1!,
        { type: "extSsh.terminal.open", payload: { terminalId: `bad-${id}`, term } },
        id,
        "invalid_params",
      );
    }
    for (const [id, method, p] of [
      ["rm-anc", "extSsh.fs.rm", "/home"],
      ["rm-home-slash", "extSsh.fs.rm", "/home/ubuntu/"],
      ["stat-rel", "extSsh.fs.stat", "rel/file"],
      ["stat-win", "extSsh.fs.stat", "C:/win"],
    ] as const) {
      await expectErrorCode(c1, r1!, { type: method, payload: { path: p } }, id, "invalid_path");
    }
    for (const badB64 of ["not-base64!!!", "SGVsbG8", "AB==", "SGVs bG8="]) {
      await expectErrorCode(
        c1,
        r1!,
        {
          type: "extSsh.fs.writeFile",
          payload: { path: "/home/ubuntu/x.bin", contentBase64: badB64 },
        },
        `b64-wf-${badB64.length}-${badB64[0]}`,
        "invalid_params",
      );
    }
    await expectErrorCode(
      c1,
      r1!,
      {
        type: "extSsh.fs.writeFile",
        payload: { path: "/home/ubuntu/big.bin", contentUtf8: "a".repeat(32 * 1024 * 1024 + 1) },
      },
      "wf-big",
      "payload_too_large",
    );

    // Open two real terminals across r1 and r2; verify branded term fallback
    seenPtyInfos.length = 0;
    shellStreams.length = 0;
    r1!.send(
      JSON.stringify({
        type: "extSsh.terminal.open",
        requestId: "open-r1",
        payload: { terminalId: "t1", term: `xterm-${["pa", "seo"].join("")}` },
      }),
    );
    r2!.send(
      JSON.stringify({
        type: "extSsh.terminal.open",
        requestId: "open-r2",
        payload: { terminalId: "t2" },
      }),
    );
    await c1.waitForFrame<RouteResponseEnvelope>((f) => f.requestId === "open-r1", "open-r1");
    await c2.waitForFrame<RouteResponseEnvelope>((f) => f.requestId === "open-r2", "open-r2");
    expect(seenPtyInfos[0]?.term).toBe("xterm-256color");

    for (const badB64 of ["not-base64!!!", "SGVsbG8", "AB==", "SGVs bG8="]) {
      await expectErrorCode(
        c1,
        r1!,
        { type: "extSsh.terminal.write", payload: { terminalId: "t1", dataBase64: badB64 } },
        `b64-tw-${badB64.length}-${badB64[0]}`,
        "invalid_params",
      );
    }
    await expectErrorCode(
      c1,
      r1!,
      {
        type: "extSsh.terminal.write",
        payload: { terminalId: "t1", data: "z".repeat(256 * 1024 + 1) },
      },
      "tw-big",
      "payload_too_large",
    );

    // 0x3c hook isolation: t1 -> only r1, t-unknown -> neither
    sshServer.pushHook(
      JSON.stringify({ tid: "t1", provider: "claude", event: "UserPromptSubmit", payload: "{}" }),
    );
    sshServer.pushHook(
      JSON.stringify({ tid: "t-unknown", provider: "claude", event: "Stop", payload: "{}" }),
    );
    await c1.waitForFrame((f) => f.type === "extSsh.terminal.hook", "hook on r1");
    await new Promise((r) => setTimeout(r, 40));
    expect(
      c1.frames
        .filter((f) => f.type === "extSsh.terminal.hook")
        .map((f) => (f.payload as { terminalId: string }).terminalId),
    ).toEqual(["t1"]);
    expect(c2.frames.filter((f) => f.type === "extSsh.terminal.hook")).toEqual([]);

    // Split multi-byte UTF-8 ("你好") and dangling incomplete UTF-8 flushed before exit
    const utf8Stream = shellStreams[0]!;
    const fullBytes = Buffer.from("你好", "utf8");
    utf8Stream.write(fullBytes.subarray(0, 2));
    await new Promise((r) => setTimeout(r, 20));
    utf8Stream.write(fullBytes.subarray(2));
    await new Promise((r) => setTimeout(r, 20));
    const joinedBeforeClose = c1.frames
      .filter((f) => f.type === "extSsh.terminal.data")
      .map((f) => (f.payload as { data: string }).data)
      .join("");
    expect(joinedBeforeClose).toContain("你好");
    expect(joinedBeforeClose).not.toContain("\uFFFD");

    utf8Stream.write(Buffer.from([0xe4, 0xbd]));
    utf8Stream.exit(0);
    utf8Stream.end();
    await c1.waitForFrame((f) => f.type === "extSsh.terminal.exit", "terminal.exit");
    const lastDataIdx = c1.frames.findLastIndex((f) => f.type === "extSsh.terminal.data");
    const exitIdx = c1.frames.findIndex((f) => f.type === "extSsh.terminal.exit");
    expect(lastDataIdx).toBeGreaterThan(-1);
    expect(lastDataIdx).toBeLessThan(exitIdx);
    const tailData = (c1.frames[lastDataIdx]!.payload as { data: string }).data;
    expect(tailData).toContain("\uFFFD");

    // MF-3 real-mux disconnectHost waits for cleanup of already-open terminal (t2) AND mid-setup rollback
    hookScripts.length = 0;
    const setupStarted = new Promise<void>((r) => {
      setupGate.arrived = r;
    });
    setupGate.hold = true;
    r2!.send(
      JSON.stringify({
        type: "extSsh.terminal.open",
        requestId: "open-mid",
        payload: { terminalId: "t-mid" },
      }),
    );
    await setupStarted;
    let disconnectDone = false;
    const discPromise = provider.disconnectHost("vsb-adv").then(() => {
      disconnectDone = true;
      return undefined;
    });
    await new Promise((r) => setTimeout(r, 30));
    expect(disconnectDone).toBe(false);
    setupGate.release?.();
    await discPromise;
    const cleanupsAfterDisc = hookScripts.filter((s) => s.phase === "cleanup").map((s) => s.script);
    expect(cleanupsAfterDisc.length).toBeGreaterThanOrEqual(2);
    expect(ptyCloses).toBeGreaterThanOrEqual(1);
  });
});
