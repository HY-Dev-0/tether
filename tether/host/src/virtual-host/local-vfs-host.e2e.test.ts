import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import type { Stats } from "node:fs";
import { mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from "node:fs/promises";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import ssh2, { type Connection, type ServerChannel } from "ssh2";
import { afterEach, describe, expect, it } from "vitest";
import { parseSshBastionTarget } from "../auth/target.js";
import { SshMultiplexedClient } from "../transport/connection.js";
import {
  DAEMON_RPC_ID_MIN,
  RTMUX_OP,
  RtmuxClient,
  type RtmuxVfsInvalidateEvent,
} from "../transport/mux-client.js";
import { LocalVfsHost, readModeBits } from "./local-vfs-host.js";

const { Server: SshServer, utils: sshUtils } = ssh2;

function fingerprintFromPublicKey(publicKey: string): string {
  const parsed = sshUtils.parseKey(publicKey);
  if (parsed instanceof Error) throw parsed;
  const digest = createHash("sha256")
    .update(parsed.getPublicSSH())
    .digest("base64")
    .replace(/=+$/u, "");
  return `SHA256:${digest}`;
}

function writeFrame(stream: ServerChannel, op: number, requestId: number, body: unknown): void {
  const payload = Buffer.from(JSON.stringify(body), "utf8");
  const header = Buffer.alloc(12);
  header[0] = 1;
  header[1] = 0;
  header[2] = op;
  header[3] = 0;
  header.writeUInt32BE(requestId, 4);
  header.writeUInt32BE(payload.length, 8);
  stream.write(Buffer.concat([header, payload]));
}

interface DaemonRpcController {
  callVfs<T>(op: number, req: unknown): Promise<{ op: number; requestId: number; body: T }>;
  getInvalidations(): readonly RtmuxVfsInvalidateEvent[];
  clearInvalidations(): void;
  close(): Promise<void>;
}

function ensureHeaderInQueue(chunks: Buffer[]): Buffer {
  const first = chunks[0]!;
  if (first.length >= 12) {
    return first;
  }
  let collected = 0;
  let count = 0;
  while (collected < 12 && count < chunks.length) {
    collected += chunks[count]!.length;
    count += 1;
  }
  const merged = Buffer.concat(chunks.slice(0, count), collected);
  chunks.splice(0, count, merged);
  return merged;
}

function consumeChunkQueue(chunks: Buffer[], totalLen: number): Buffer {
  const first = chunks[0]!;
  if (first.length === totalLen) {
    if (chunks.length === 1) {
      chunks.length = 0;
    } else {
      chunks.shift();
    }
    return first;
  }
  if (first.length > totalLen) {
    chunks[0] = first.subarray(totalLen);
    return first.subarray(0, totalLen);
  }
  const out = Buffer.allocUnsafe(totalLen);
  let offset = 0;
  let consumedChunks = 0;
  while (offset < totalLen) {
    const chunk = chunks[consumedChunks]!;
    const needed = totalLen - offset;
    if (chunk.length <= needed) {
      chunk.copy(out, offset);
      offset += chunk.length;
      consumedChunks += 1;
    } else {
      chunk.copy(out, offset, 0, needed);
      chunks[consumedChunks] = chunk.subarray(needed);
      offset = totalLen;
    }
  }
  if (consumedChunks === chunks.length) {
    chunks.length = 0;
  } else if (consumedChunks > 0) {
    chunks.splice(0, consumedChunks);
  }
  return out;
}

function attachVfsExecStream(
  stream: ServerChannel,
  handleFrame: (s: ServerChannel, op: number, requestId: number, payload: Buffer) => void,
): void {
  stream.on("error", () => {});
  const rxChunks: Buffer[] = [];
  let rxBytes = 0;
  stream.on("data", (chunk: Buffer) => {
    if (chunk.length === 0) return;
    rxChunks.push(chunk);
    rxBytes += chunk.length;
    while (rxBytes >= 12) {
      const header = ensureHeaderInQueue(rxChunks);
      const op = header[2]!;
      const requestId = header.readUInt32BE(4);
      const len = header.readUInt32BE(8);
      const totalLen = 12 + len;
      if (rxBytes < totalLen) return;
      const frameBuf = consumeChunkQueue(rxChunks, totalLen);
      rxBytes -= totalLen;
      handleFrame(stream, op, requestId, frameBuf.subarray(12, totalLen));
    }
  });
}

function findInvalidation(
  daemon: DaemonRpcController,
  targetPath: string,
  deleted: boolean,
): RtmuxVfsInvalidateEvent | undefined {
  return daemon
    .getInvalidations()
    .find((ev) => ev.path === targetPath && Boolean(ev.deleted) === deleted);
}

function startVfsMockSsh(): Promise<{
  port: number;
  hostKeyFingerprintSha256: string;
  clientPrivateKey: string;
  daemon: DaemonRpcController;
}> {
  const hostKeys = sshUtils.generateKeyPairSync("ed25519");
  const clientKeys = sshUtils.generateKeyPairSync("ed25519");
  const parsedClient = sshUtils.parseKey(clientKeys.public);
  if (parsedClient instanceof Error) throw parsedClient;
  const activeSockets = new Set<Connection>();
  let activeStream: ServerChannel | null = null;
  let nextDaemonId = DAEMON_RPC_ID_MIN;
  const pending = new Map<
    number,
    {
      resolve: (val: { op: number; requestId: number; body: unknown }) => void;
      reject: (err: Error) => void;
    }
  >();
  const invalidations: RtmuxVfsInvalidateEvent[] = [];

  const handleFrame = (stream: ServerChannel, op: number, requestId: number, payload: Buffer) => {
    if (op === RTMUX_OP.PING) {
      const header = Buffer.alloc(12);
      header[0] = 1;
      header[1] = 0;
      header[2] = RTMUX_OP.PONG;
      header[3] = 0;
      header.writeUInt32BE(requestId, 4);
      header.writeUInt32BE(payload.length, 8);
      stream.write(Buffer.concat([header, payload]));
      return;
    }
    if (op === RTMUX_OP.INVALIDATE) {
      const ev = JSON.parse(payload.toString("utf8")) as RtmuxVfsInvalidateEvent;
      invalidations.push(ev);
      if (requestId !== 0) {
        writeFrame(stream, RTMUX_OP.INVALIDATE, requestId, { ok: true });
      }
      return;
    }
    const waiter = pending.get(requestId);
    if (!waiter) return;
    pending.delete(requestId);
    waiter.resolve({ op, requestId, body: JSON.parse(payload.toString("utf8")) });
  };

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
        session.on("exec", (acceptExec) => {
          const stream = acceptExec();
          activeStream = stream;
          attachVfsExecStream(stream, handleFrame);
        });
      });
    });
  });

  const daemon: DaemonRpcController = {
    callVfs<T>(op: number, req: unknown): Promise<{ op: number; requestId: number; body: T }> {
      if (!activeStream) {
        return Promise.reject(new Error("mock daemon stream not open"));
      }
      const reqId = nextDaemonId;
      nextDaemonId += 1;
      return new Promise((resolve, reject) => {
        pending.set(reqId, {
          resolve: (val) => resolve(val as { op: number; requestId: number; body: T }),
          reject,
        });
        writeFrame(activeStream!, op, reqId, req);
      });
    },
    getInvalidations: () => invalidations,
    clearInvalidations: () => {
      invalidations.length = 0;
    },
    close: () =>
      new Promise<void>((done) => {
        for (const waiter of pending.values()) {
          waiter.reject(new Error("mock daemon closed"));
        }
        pending.clear();
        for (const sock of activeSockets) sock.end();
        server.close(() => done());
      }),
  };

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address() as AddressInfo;
      resolve({
        port: addr.port,
        hostKeyFingerprintSha256: fingerprintFromPublicKey(hostKeys.public),
        clientPrivateKey: clientKeys.private,
        daemon,
      });
    });
  });
}

async function waitFor<T>(predicate: () => T | undefined, timeoutMs = 2500): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const val = predicate();
    if (val !== undefined) return val;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`Timed out after ${timeoutMs} ms waiting for condition`);
}

async function connectMux(mock: {
  port: number;
  hostKeyFingerprintSha256: string;
  clientPrivateKey: string;
}): Promise<{ ssh: SshMultiplexedClient; mux: RtmuxClient }> {
  const ssh = await SshMultiplexedClient.connect({
    target: parseSshBastionTarget(`test@127.0.0.1:${mock.port}`),
    privateKey: mock.clientPrivateKey,
    expectedHostKeyFingerprintSha256: mock.hostKeyFingerprintSha256,
  });
  const mux = await RtmuxClient.open(ssh, { remoteCommand: "mock-vfs" });
  return { ssh, mux };
}

describe("LocalVfsHost reverse VFS block server e2e", () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()!();
    }
  });

  it("serves repo_only VFS ops, clamps u32::MAX reads, writes atomically/offset, and enforces 32 MiB limit", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "rtmux-lvfs-repo-"));
    cleanups.push(() => rm(root, { recursive: true, force: true }));
    await mkdir(path.join(root, "src"), { recursive: true });
    await writeFile(path.join(root, "src", "app.ts"), "export const x = 1;\n", "utf8");

    const mock = await startVfsMockSsh();
    cleanups.push(() => mock.daemon.close());
    const { ssh, mux } = await connectMux(mock);
    cleanups.push(() => ssh.close());
    cleanups.push(async () => mux.close());

    const vfs = new LocalVfsHost({ mode: "repo_only", localRepoRoot: root });
    vfs.attach(mux);
    cleanups.push(async () => vfs.close());

    const lookup = await mock.daemon.callVfs<{
      ok: boolean;
      negative: boolean;
      attr?: { isDir: boolean; size: number };
    }>(RTMUX_OP.LOOKUP, { path: "src/app.ts" });
    expect(lookup.op).toBe(RTMUX_OP.LOOKUP);
    expect(lookup.body.ok).toBe(true);
    expect(lookup.body.negative).toBe(false);
    expect(lookup.body.attr?.isDir).toBe(false);
    expect(lookup.body.attr?.size).toBe(20);

    const getattr = await mock.daemon.callVfs<{ ok: boolean; attr?: { size: number } }>(
      RTMUX_OP.GET_ATTR,
      { path: "src/app.ts" },
    );
    expect(getattr.body.ok).toBe(true);
    expect(getattr.body.attr?.size).toBe(20);

    const readdir = await mock.daemon.callVfs<{
      ok: boolean;
      entries: Array<{ name: string }>;
      complete: boolean;
    }>(RTMUX_OP.READ_DIR, { path: "src" });
    expect(readdir.body.ok).toBe(true);
    expect(readdir.body.complete).toBe(true);
    expect(readdir.body.entries.map((e) => e.name)).toEqual(["app.ts"]);

    const opened = await mock.daemon.callVfs<{ ok: boolean; handleId: number }>(RTMUX_OP.OPEN, {
      path: "src/app.ts",
      flags: 0,
      create: false,
    });
    expect(opened.body.ok).toBe(true);
    expect(opened.body.handleId).toBeGreaterThan(0);

    // Rust fuse_loop sends length = u32::MAX; host must clamp without OOM.
    const readAll = await mock.daemon.callVfs<{
      ok: boolean;
      dataBase64: string;
      eof: boolean;
    }>(RTMUX_OP.READ_CHUNK, {
      path: "src/app.ts",
      handleId: opened.body.handleId,
      offset: 0,
      length: 0xffff_ffff,
    });
    expect(readAll.body.ok).toBe(true);
    expect(readAll.body.eof).toBe(true);
    expect(Buffer.from(readAll.body.dataBase64, "base64").toString("utf8")).toBe(
      "export const x = 1;\n",
    );

    // Atomic create + offset overwrite + truncate + flush.
    const writeNew = await mock.daemon.callVfs<{ ok: boolean; bytesWritten: number }>(
      RTMUX_OP.WRITE_CHUNK,
      {
        path: "src/out.txt",
        offset: 0,
        dataBase64: Buffer.from("hello world!", "utf8").toString("base64"),
        flush: true,
      },
    );
    expect(writeNew.body.ok).toBe(true);
    expect(writeNew.body.bytesWritten).toBe(12);

    const writePatch = await mock.daemon.callVfs<{ ok: boolean; bytesWritten: number }>(
      RTMUX_OP.WRITE_CHUNK,
      {
        path: "src/out.txt",
        offset: 6,
        dataBase64: Buffer.from("VFS!", "utf8").toString("base64"),
        truncateSize: 10,
        flush: true,
      },
    );
    expect(writePatch.body.ok).toBe(true);
    expect(await readFile(path.join(root, "src", "out.txt"), "utf8")).toBe("hello VFS!");

    // Enforce 32 MiB ceiling on both write offset+length and truncateSize.
    const tooBigOffset = await mock.daemon.callVfs<{ ok: boolean; errno?: number }>(
      RTMUX_OP.WRITE_CHUNK,
      {
        path: "src/out.txt",
        offset: 32 * 1024 * 1024,
        dataBase64: Buffer.from("x", "utf8").toString("base64"),
        flush: false,
      },
    );
    expect(tooBigOffset.body.ok).toBe(false);
    expect(tooBigOffset.body.errno).toBe(27);

    const tooBigTruncate = await mock.daemon.callVfs<{ ok: boolean; errno?: number }>(
      RTMUX_OP.WRITE_CHUNK,
      {
        path: "src/out.txt",
        offset: 0,
        dataBase64: "",
        truncateSize: 32 * 1024 * 1024 + 1,
        flush: false,
      },
    );
    expect(tooBigTruncate.body.ok).toBe(false);
    expect(tooBigTruncate.body.errno).toBe(27);
    expect(await readFile(path.join(root, "src", "out.txt"), "utf8")).toBe("hello VFS!");

    const closed = await mock.daemon.callVfs<{ ok: boolean }>(RTMUX_OP.CLOSE, {
      handleId: opened.body.handleId,
      path: "src/app.ts",
      flush: false,
    });
    expect(closed.body.ok).toBe(true);
  });

  it("enforces DEC-012 :hide (localPrivate) on default keys and custom rules across all VFS ops", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "rtmux-lvfs-hide-"));
    cleanups.push(() => rm(root, { recursive: true, force: true }));
    await mkdir(path.join(root, "src"), { recursive: true });
    await mkdir(path.join(root, "secrets"), { recursive: true });
    await writeFile(path.join(root, "src", "app.ts"), "ok\n", "utf8");
    await writeFile(path.join(root, "deploy.ppk"), "SECRET-PPK", "utf8");
    await writeFile(path.join(root, "tls.pem"), "SECRET-PEM", "utf8");
    await writeFile(path.join(root, "id.key"), "SECRET-KEY", "utf8");
    await writeFile(path.join(root, ".env.prod.local"), "TOKEN=1", "utf8");
    await writeFile(path.join(root, "secrets", "token.txt"), "SECRET-TOK", "utf8");

    const mock = await startVfsMockSsh();
    cleanups.push(() => mock.daemon.close());
    const { ssh, mux } = await connectMux(mock);
    cleanups.push(() => ssh.close());
    cleanups.push(async () => mux.close());

    const vfs = new LocalVfsHost({
      mode: "repo_only",
      localRepoRoot: root,
      syncPolicy: { localPrivate: [".env.prod*", "secrets/"] },
    });
    vfs.attach(mux);
    cleanups.push(async () => vfs.close());

    const rootDir = await mock.daemon.callVfs<{ ok: boolean; entries: Array<{ name: string }> }>(
      RTMUX_OP.READ_DIR,
      { path: "" },
    );
    expect(rootDir.body.ok).toBe(true);
    expect(rootDir.body.entries.map((e) => e.name)).toEqual(["src"]);

    for (const hidden of [
      "deploy.ppk",
      "tls.pem",
      "id.key",
      ".env.prod.local",
      "secrets/token.txt",
    ]) {
      const lu = await mock.daemon.callVfs<{ ok: boolean; negative: boolean; errno?: number }>(
        RTMUX_OP.LOOKUP,
        { path: hidden },
      );
      expect(lu.body, hidden).toMatchObject({ ok: false, negative: true, errno: 2 });

      const ga = await mock.daemon.callVfs<{ ok: boolean; errno?: number }>(RTMUX_OP.GET_ATTR, {
        path: hidden,
      });
      expect(ga.body, hidden).toMatchObject({ ok: false, errno: 2 });

      const op = await mock.daemon.callVfs<{ ok: boolean; handleId: number; errno?: number }>(
        RTMUX_OP.OPEN,
        { path: hidden, flags: 0, create: false },
      );
      expect(op.body, hidden).toMatchObject({ ok: false, handleId: 0, errno: 2 });

      const rc = await mock.daemon.callVfs<{
        ok: boolean;
        dataBase64: string;
        eof: boolean;
        errno?: number;
      }>(RTMUX_OP.READ_CHUNK, { path: hidden, offset: 0, length: 128 });
      expect(rc.body, hidden).toMatchObject({ ok: false, dataBase64: "", eof: false, errno: 2 });

      const wc = await mock.daemon.callVfs<{ ok: boolean; bytesWritten: number; errno?: number }>(
        RTMUX_OP.WRITE_CHUNK,
        {
          path: hidden,
          offset: 0,
          dataBase64: Buffer.from("OVERWRITE", "utf8").toString("base64"),
          flush: true,
        },
      );
      expect(wc.body, hidden).toMatchObject({ ok: false, bytesWritten: 0, errno: 2 });
    }
    expect(await readFile(path.join(root, "deploy.ppk"), "utf8")).toBe("SECRET-PPK");
  });

  it("blocks path traversal, directory junctions/symlinks escaping root, and symlinks to hidden files", async () => {
    const base = await mkdtemp(path.join(os.tmpdir(), "rtmux-lvfs-escape-"));
    cleanups.push(() => rm(base, { recursive: true, force: true }));
    const repo = path.join(base, "repo");
    const outside = path.join(base, "outside");
    await mkdir(repo, { recursive: true });
    await mkdir(outside, { recursive: true });
    await writeFile(path.join(outside, "secret.txt"), "OUTSIDE-SECRET", "utf8");
    await writeFile(path.join(repo, "deploy.ppk"), "HIDDEN-KEY", "utf8");

    const escapeLink = path.join(repo, "escape-dir");
    await symlink(outside, escapeLink, process.platform === "win32" ? "junction" : "dir");

    let fileSymlinkCreated = false;
    try {
      await symlink(path.join(repo, "deploy.ppk"), path.join(repo, "public-alias.txt"), "file");
      fileSymlinkCreated = true;
    } catch {
      // Non-elevated Windows may deny file symlinks; junction test above always runs.
    }

    const mock = await startVfsMockSsh();
    cleanups.push(() => mock.daemon.close());
    const { ssh, mux } = await connectMux(mock);
    cleanups.push(() => ssh.close());
    cleanups.push(async () => mux.close());

    const vfs = new LocalVfsHost({ mode: "repo_only", localRepoRoot: repo });
    vfs.attach(mux);
    cleanups.push(async () => vfs.close());

    for (const badPath of [
      "../outside/secret.txt",
      "/etc/passwd",
      "a\\b",
      "escape-dir/secret.txt",
    ]) {
      const lu = await mock.daemon.callVfs<{ ok: boolean }>(RTMUX_OP.LOOKUP, { path: badPath });
      expect(lu.body.ok, badPath).toBe(false);
      const rc = await mock.daemon.callVfs<{ ok: boolean }>(RTMUX_OP.READ_CHUNK, {
        path: badPath,
        offset: 0,
        length: 64,
      });
      expect(rc.body.ok, badPath).toBe(false);
      const wc = await mock.daemon.callVfs<{ ok: boolean }>(RTMUX_OP.WRITE_CHUNK, {
        path: badPath === "escape-dir/secret.txt" ? "escape-dir/pwn.txt" : badPath,
        offset: 0,
        dataBase64: Buffer.from("pwn", "utf8").toString("base64"),
        flush: true,
      });
      expect(wc.body.ok, badPath).toBe(false);
    }

    const rootList = await mock.daemon.callVfs<{ ok: boolean; entries: Array<{ name: string }> }>(
      RTMUX_OP.READ_DIR,
      { path: "" },
    );
    expect(rootList.body.entries.map((e) => e.name)).not.toContain("escape-dir");

    if (fileSymlinkCreated) {
      const aliasLookup = await mock.daemon.callVfs<{ ok: boolean; errno?: number }>(
        RTMUX_OP.LOOKUP,
        { path: "public-alias.txt" },
      );
      expect(aliasLookup.body.ok).toBe(false);
      expect(aliasLookup.body.errno).toBe(2);
    }
  });

  it("supports virtual_parent whitelist isolation and real_parent mode with :hide filtering", async () => {
    const parent = await mkdtemp(path.join(os.tmpdir(), "rtmux-lvfs-parent-"));
    cleanups.push(() => rm(parent, { recursive: true, force: true }));
    const repo = path.join(parent, "my-repo");
    const shared = path.join(parent, "shared-lib");
    const privateSibling = path.join(parent, "private-sibling");
    await mkdir(path.join(repo, "src"), { recursive: true });
    await mkdir(shared, { recursive: true });
    await mkdir(privateSibling, { recursive: true });
    await writeFile(path.join(repo, "src", "app.ts"), "app", "utf8");
    await writeFile(path.join(repo, "deploy.ppk"), "key", "utf8");
    await writeFile(path.join(shared, "util.ts"), "util", "utf8");
    await writeFile(path.join(privateSibling, "note.txt"), "private", "utf8");

    const mock = await startVfsMockSsh();
    cleanups.push(() => mock.daemon.close());
    const { ssh, mux } = await connectMux(mock);
    cleanups.push(() => ssh.close());
    cleanups.push(async () => mux.close());

    const virtualVfs = new LocalVfsHost({
      mode: "virtual_parent",
      localParentRoot: parent,
      localRepoRoot: repo,
      repoName: "my-repo",
      siblingWhitelist: ["shared-lib"],
    });
    const detachVirtual = virtualVfs.attach(mux);

    const vRoot = await mock.daemon.callVfs<{ ok: boolean; entries: Array<{ name: string }> }>(
      RTMUX_OP.READ_DIR,
      { path: "" },
    );
    expect(vRoot.body.entries.map((e) => e.name)).toEqual(["my-repo", "shared-lib"]);
    expect(
      (
        await mock.daemon.callVfs<{ ok: boolean; negative: boolean; errno?: number }>(
          RTMUX_OP.LOOKUP,
          { path: "private-sibling" },
        )
      ).body,
    ).toMatchObject({ ok: false, negative: true, errno: 2 });
    expect(
      (await mock.daemon.callVfs<{ ok: boolean }>(RTMUX_OP.LOOKUP, { path: "my-repo/src/app.ts" }))
        .body.ok,
    ).toBe(true);
    expect(
      (await mock.daemon.callVfs<{ ok: boolean }>(RTMUX_OP.LOOKUP, { path: "shared-lib/util.ts" }))
        .body.ok,
    ).toBe(true);
    expect(
      (
        await mock.daemon.callVfs<{ ok: boolean; negative: boolean; errno?: number }>(
          RTMUX_OP.LOOKUP,
          { path: "my-repo/deploy.ppk" },
        )
      ).body,
    ).toMatchObject({ ok: false, negative: true, errno: 2 });
    detachVirtual();
    virtualVfs.close();

    const realVfs = new LocalVfsHost({
      mode: "real_parent",
      localParentRoot: parent,
      localRepoRoot: repo,
      repoName: "my-repo",
    });
    realVfs.attach(mux);
    cleanups.push(async () => realVfs.close());

    const rRoot = await mock.daemon.callVfs<{ ok: boolean; entries: Array<{ name: string }> }>(
      RTMUX_OP.READ_DIR,
      { path: "" },
    );
    expect(rRoot.body.entries.map((e) => e.name)).toEqual([
      "my-repo",
      "private-sibling",
      "shared-lib",
    ]);
    expect(
      (
        await mock.daemon.callVfs<{ ok: boolean; errno?: number }>(RTMUX_OP.LOOKUP, {
          path: "my-repo/deploy.ppk",
        })
      ).body.ok,
    ).toBe(false);
    expect(
      (await mock.daemon.callVfs<{ ok: boolean }>(RTMUX_OP.LOOKUP, { path: "../escape" })).body.ok,
    ).toBe(false);
  });

  it("pushes debounced VfsInvalidateEvent (0x13) on edits/deletes, suppresses :hide files, and cleans up watchers on close()", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "rtmux-lvfs-watch-"));
    cleanups.push(() => rm(root, { recursive: true, force: true }));
    await mkdir(path.join(root, "src"), { recursive: true });
    await writeFile(path.join(root, "src", "app.ts"), "v1", "utf8");
    await writeFile(path.join(root, "src", "temp.txt"), "tmp", "utf8");
    await writeFile(path.join(root, "deploy.ppk"), "k1", "utf8");

    const mock = await startVfsMockSsh();
    cleanups.push(() => mock.daemon.close());
    const { ssh, mux } = await connectMux(mock);
    cleanups.push(() => ssh.close());
    cleanups.push(async () => mux.close());

    const vfs = new LocalVfsHost({
      mode: "repo_only",
      localRepoRoot: root,
      watchDebounceMs: 40,
    });
    vfs.attach(mux);
    expect(vfs.activeWatcherCount()).toBeGreaterThan(0);

    await writeFile(path.join(root, "deploy.ppk"), "k2", "utf8");
    await writeFile(path.join(root, "src", "app.ts"), "v2", "utf8");
    const editEv = await waitFor(() => findInvalidation(mock.daemon, "src/app.ts", false));
    expect(editEv.path).toBe("src/app.ts");
    expect(mock.daemon.getInvalidations().some((ev) => ev.path.includes("deploy.ppk"))).toBe(false);

    mock.daemon.clearInvalidations();
    await rm(path.join(root, "src", "temp.txt"));
    const delEv = await waitFor(() => findInvalidation(mock.daemon, "src/temp.txt", true));
    expect(delEv.deleted).toBe(true);

    vfs.close();
    vfs.close();
    expect(vfs.isClosed()).toBe(true);
    expect(vfs.activeWatcherCount()).toBe(0);
    expect(vfs.openHandleCount()).toBe(0);

    mock.daemon.clearInvalidations();
    await writeFile(path.join(root, "src", "app.ts"), "v3", "utf8");
    await new Promise((r) => setTimeout(r, 120));
    expect(mock.daemon.getInvalidations()).toEqual([]);
  });

  it("enforces dir-only :hide on non-existent paths, repoRelPosix for symlinks into repo, caseInsensitive virtual_parent, sibling isolation, and localSidecarRoot (MF-3)", async () => {
    const parent = await mkdtemp(path.join(os.tmpdir(), "rtmux-lvfs-mf3-"));
    cleanups.push(() => rm(parent, { recursive: true, force: true }));
    const repo = path.join(parent, "my-repo");
    const shared = path.join(parent, "shared-lib");
    const privateSib = path.join(parent, "private-sibling");
    const sidecar = path.join(parent, "sidecar-ws");
    const outside = await mkdtemp(path.join(os.tmpdir(), "rtmux-lvfs-mf3-out-"));
    cleanups.push(() => rm(outside, { recursive: true, force: true }));
    await mkdir(path.join(repo, "src"), { recursive: true });
    await mkdir(shared, { recursive: true });
    await mkdir(privateSib, { recursive: true });
    await writeFile(path.join(repo, "src", "app.ts"), "app", "utf8");
    await writeFile(path.join(repo, "deploy.ppk"), "SECRET-KEY", "utf8");
    await writeFile(path.join(shared, "util.ts"), "util", "utf8");
    await writeFile(path.join(privateSib, "priv.txt"), "PRIV", "utf8");
    await writeFile(path.join(outside, "ext.txt"), "EXT", "utf8");

    // Sibling symlink into privateSib and into outside.
    await symlink(
      privateSib,
      path.join(shared, "link-priv"),
      process.platform === "win32" ? "junction" : "dir",
    );
    await symlink(
      outside,
      path.join(shared, "link-outside"),
      process.platform === "win32" ? "junction" : "dir",
    );
    // Sibling symlink into repo (for real_parent :hide repoRelPosix check).
    await symlink(
      repo,
      path.join(shared, "link-repo"),
      process.platform === "win32" ? "junction" : "dir",
    );
    // Whitelisted sibling that is itself a symlink escaping parentRootReal.
    await symlink(
      outside,
      path.join(parent, "escaped-sib"),
      process.platform === "win32" ? "junction" : "dir",
    );

    const mock = await startVfsMockSsh();
    cleanups.push(() => mock.daemon.close());
    const { ssh, mux } = await connectMux(mock);
    cleanups.push(() => ssh.close());
    cleanups.push(async () => mux.close());

    // 1. Directory-only :hide blocks create/write/mkdir even before directory exists.
    const repoVfs = new LocalVfsHost({
      mode: "repo_only",
      localRepoRoot: repo,
      syncPolicy: { localPrivate: [".secret-dir/"] },
    });
    const detachRepo = repoVfs.attach(mux);
    expect(
      (
        await mock.daemon.callVfs<{ ok: boolean; errno?: number }>(RTMUX_OP.OPEN, {
          path: ".secret-dir",
          flags: 0,
          create: true,
        })
      ).body,
    ).toMatchObject({ ok: false, errno: 2 });
    expect(
      (
        await mock.daemon.callVfs<{ ok: boolean; errno?: number }>(RTMUX_OP.WRITE_CHUNK, {
          path: ".secret-dir",
          offset: 0,
          dataBase64: Buffer.from("x").toString("base64"),
          flush: true,
        })
      ).body,
    ).toMatchObject({ ok: false, errno: 2 });
    expect(
      (
        await mock.daemon.callVfs<{ ok: boolean; errno?: number }>(RTMUX_OP.FS_REQ, {
          op: "mkdir",
          path: ".secret-dir",
          recursive: false,
        })
      ).body,
    ).toMatchObject({ ok: false, errno: 2 });
    detachRepo();
    repoVfs.close();

    // 2. real_parent checks repoRelPosix when symlink in sibling targets repo :hide file.
    const realVfs = new LocalVfsHost({
      mode: "real_parent",
      localParentRoot: parent,
      localRepoRoot: repo,
      repoName: "my-repo",
    });
    const detachReal = realVfs.attach(mux);
    expect(
      (
        await mock.daemon.callVfs<{ ok: boolean; errno?: number }>(RTMUX_OP.LOOKUP, {
          path: "shared-lib/link-repo/deploy.ppk",
        })
      ).body,
    ).toMatchObject({ ok: false, errno: 2 });
    detachReal();
    realVfs.close();

    // 3. virtual_parent case-insensitive match, sibling isolation, and localSidecarRoot.
    const vVfs = new LocalVfsHost({
      mode: "virtual_parent",
      localParentRoot: parent,
      localRepoRoot: repo,
      localSidecarRoot: sidecar,
      repoName: "my-repo",
      siblingWhitelist: ["shared-lib", "escaped-sib"],
      caseInsensitive: true,
      watchDebounceMs: 40,
    });
    const detachV = vVfs.attach(mux);
    cleanups.push(async () => {
      detachV();
      vVfs.close();
    });

    expect(
      (
        await mock.daemon.callVfs<{ ok: boolean }>(RTMUX_OP.LOOKUP, {
          path: "MY-REPO/src/app.ts",
        })
      ).body.ok,
    ).toBe(true);
    expect(
      (
        await mock.daemon.callVfs<{ ok: boolean }>(RTMUX_OP.LOOKUP, {
          path: "SHARED-LIB/util.ts",
        })
      ).body.ok,
    ).toBe(true);
    // Sibling symlink into private-sibling or repo or outside must be blocked (EACCES = 13).
    for (const badSibPath of [
      "shared-lib/link-priv/priv.txt",
      "shared-lib/link-outside/ext.txt",
      "shared-lib/link-repo/src/app.ts",
      "escaped-sib/ext.txt",
    ]) {
      const res = await mock.daemon.callVfs<{ ok: boolean; errno?: number }>(RTMUX_OP.LOOKUP, {
        path: badSibPath,
      });
      expect(res.body.ok, badSibPath).toBe(false);
      expect(res.body.errno, badSibPath).toBe(13);
    }

    // Dynamic sibling created in localSidecarRoot appears in READ_DIR "" and pushes invalidation.
    const createDyn = await mock.daemon.callVfs<{ ok: boolean }>(RTMUX_OP.WRITE_CHUNK, {
      path: "dyn-tool/cache.txt",
      offset: 0,
      dataBase64: Buffer.from("dyn-1", "utf8").toString("base64"),
      flush: true,
    });
    expect(createDyn.body.ok).toBe(true);
    expect(await readFile(path.join(sidecar, "dyn-tool", "cache.txt"), "utf8")).toBe("dyn-1");

    const vRoot = await mock.daemon.callVfs<{ ok: boolean; entries: Array<{ name: string }> }>(
      RTMUX_OP.READ_DIR,
      { path: "" },
    );
    expect(vRoot.body.entries.map((e) => e.name)).toContain("dyn-tool");

    mock.daemon.clearInvalidations();
    await writeFile(path.join(sidecar, "dyn-tool", "cache.txt"), "dyn-2", "utf8");
    const dynEv = await waitFor(() => findInvalidation(mock.daemon, "dyn-tool/cache.txt", false));
    expect(dynEv.path).toBe("dyn-tool/cache.txt");
  });

  it("enforces 32 MiB read chunk limit, truncateSize on new files, maxOpenHandles, ENOTDIR, and reverse 0x34 FsReq (MF-4)", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "rtmux-lvfs-mf4-"));
    cleanups.push(() => rm(root, { recursive: true, force: true }));
    await writeFile(path.join(root, "plain.txt"), "hello", "utf8");
    const fiveMib = Buffer.alloc(5 * 1024 * 1024, 0x5a);
    await writeFile(path.join(root, "five-mib.bin"), fiveMib);

    const mock = await startVfsMockSsh();
    cleanups.push(() => mock.daemon.close());
    const { ssh, mux } = await connectMux(mock);
    cleanups.push(() => ssh.close());
    cleanups.push(async () => mux.close());

    const vfs = new LocalVfsHost({
      mode: "repo_only",
      localRepoRoot: root,
      maxOpenHandles: 2,
    });
    vfs.attach(mux);
    cleanups.push(async () => vfs.close());

    // 1. Read chunk validation & 5 MiB un-truncated single read.
    for (const badLen of [-1, 1.5, 0xffff_ffff + 1]) {
      const res = await mock.daemon.callVfs<{ ok: boolean; errno?: number }>(RTMUX_OP.READ_CHUNK, {
        path: "plain.txt",
        offset: 0,
        length: badLen,
      });
      expect(res.body.ok, `badLen=${badLen}`).toBe(false);
      expect(res.body.errno, `badLen=${badLen}`).toBe(22);
    }
    const tooBigRead = await mock.daemon.callVfs<{ ok: boolean; errno?: number }>(
      RTMUX_OP.READ_CHUNK,
      {
        path: "plain.txt",
        offset: 0,
        length: 32 * 1024 * 1024 + 1,
      },
    );
    expect(tooBigRead.body).toMatchObject({ ok: false, errno: 27 });

    const bigRead = await mock.daemon.callVfs<{ ok: boolean; dataBase64: string; eof: boolean }>(
      RTMUX_OP.READ_CHUNK,
      {
        path: "five-mib.bin",
        offset: 0,
        length: 5 * 1024 * 1024,
      },
    );
    expect(bigRead.body.ok).toBe(true);
    expect(bigRead.body.eof).toBe(true);
    expect(Buffer.from(bigRead.body.dataBase64, "base64").length).toBe(5 * 1024 * 1024);

    // 2. Write validation (non-string & oversized base64) + truncateSize on new file.
    const nonStrWrite = await mock.daemon.callVfs<{ ok: boolean; errno?: number }>(
      RTMUX_OP.WRITE_CHUNK,
      {
        path: "bad.txt",
        offset: 0,
        dataBase64: 12345,
      },
    );
    expect(nonStrWrite.body).toMatchObject({ ok: false, errno: 22 });

    const hugeB64 = "A".repeat(Math.ceil((32 * 1024 * 1024 + 3) / 3) * 4);
    const hugeWrite = await mock.daemon.callVfs<{ ok: boolean; errno?: number }>(
      RTMUX_OP.WRITE_CHUNK,
      {
        path: "huge.txt",
        offset: 0,
        dataBase64: hugeB64,
      },
    );
    expect(hugeWrite.body).toMatchObject({ ok: false, errno: 27 });

    const sparseNew = await mock.daemon.callVfs<{ ok: boolean; attr?: { size: number } }>(
      RTMUX_OP.WRITE_CHUNK,
      {
        path: "sparse.bin",
        offset: 0,
        dataBase64: Buffer.from("hi", "utf8").toString("base64"),
        truncateSize: 10,
        flush: true,
      },
    );
    expect(sparseNew.body.ok).toBe(true);
    expect(sparseNew.body.attr?.size).toBe(10);
    expect((await readFile(path.join(root, "sparse.bin"))).length).toBe(10);

    const shrinkNew = await mock.daemon.callVfs<{ ok: boolean; attr?: { size: number } }>(
      RTMUX_OP.WRITE_CHUNK,
      {
        path: "shrunk.bin",
        offset: 0,
        dataBase64: Buffer.from("hello", "utf8").toString("base64"),
        truncateSize: 2,
        flush: true,
      },
    );
    expect(shrinkNew.body.ok).toBe(true);
    expect(await readFile(path.join(root, "shrunk.bin"), "utf8")).toBe("he");

    // 3. ENOTDIR (20) when an intermediate prefix is an existing regular file.
    for (const [op, payload] of [
      [RTMUX_OP.LOOKUP, { path: "plain.txt/child" }],
      [RTMUX_OP.GET_ATTR, { path: "plain.txt/child" }],
      [RTMUX_OP.OPEN, { path: "plain.txt/child", flags: 0, create: true }],
      [
        RTMUX_OP.WRITE_CHUNK,
        { path: "plain.txt/child", offset: 0, dataBase64: Buffer.from("x").toString("base64") },
      ],
      [RTMUX_OP.FS_REQ, { op: "mkdir", path: "plain.txt/child", recursive: false }],
    ] as const) {
      const res = await mock.daemon.callVfs<{ ok: boolean; errno?: number }>(op, payload);
      expect(res.body.ok, `op=${op}`).toBe(false);
      expect(res.body.errno, `op=${op}`).toBe(20);
    }

    // 4. Reverse 0x34 FsReq (mkdir, rename, unlink, rmdir) honoring :hide & updating open handles.
    const mk = await mock.daemon.callVfs<{ ok: boolean }>(RTMUX_OP.FS_REQ, {
      op: "mkdir",
      path: "dir-a",
      recursive: false,
      mode: 0o755,
    });
    expect(mk.op).toBe(RTMUX_OP.FS_RES);
    expect(mk.body.ok).toBe(true);

    const mkDup = await mock.daemon.callVfs<{ ok: boolean; errno?: number }>(RTMUX_OP.FS_REQ, {
      op: "mkdir",
      path: "dir-a",
      recursive: false,
    });
    expect(mkDup.body).toMatchObject({ ok: false, errno: 17 });

    const hideRename = await mock.daemon.callVfs<{ ok: boolean; errno?: number }>(RTMUX_OP.FS_REQ, {
      op: "rename",
      from: "plain.txt",
      to: "secret.ppk",
    });
    expect(hideRename.body).toMatchObject({ ok: false, errno: 2 });

    // 5. Open handle cap returns ERRNO_EMFILE (24) and updates handle path on rename.
    const h1 = await mock.daemon.callVfs<{ ok: boolean; handleId: number }>(RTMUX_OP.OPEN, {
      path: "plain.txt",
      flags: 0,
      create: false,
    });
    const h2 = await mock.daemon.callVfs<{ ok: boolean; handleId: number }>(RTMUX_OP.OPEN, {
      path: "shrunk.bin",
      flags: 0,
      create: false,
    });
    expect(h1.body.ok && h2.body.ok).toBe(true);
    const h3 = await mock.daemon.callVfs<{ ok: boolean; errno?: number }>(RTMUX_OP.OPEN, {
      path: "should-not-create.txt",
      flags: 0,
      create: true,
    });
    expect(h3.body).toMatchObject({ ok: false, errno: 24 });

    const renamed = await mock.daemon.callVfs<{ ok: boolean }>(RTMUX_OP.FS_REQ, {
      op: "rename",
      from: "plain.txt",
      to: "dir-a/moved.txt",
    });
    expect(renamed.body.ok).toBe(true);
    expect(await readFile(path.join(root, "dir-a", "moved.txt"), "utf8")).toBe("hello");

    const rmdirNonEmpty = await mock.daemon.callVfs<{ ok: boolean; errno?: number }>(
      RTMUX_OP.FS_REQ,
      { op: "rmdir", path: "dir-a" },
    );
    expect(rmdirNonEmpty.body).toMatchObject({ ok: false, errno: 39 });

    const unlinked = await mock.daemon.callVfs<{ ok: boolean }>(RTMUX_OP.FS_REQ, {
      op: "unlink",
      path: "dir-a/moved.txt",
    });
    expect(unlinked.body.ok).toBe(true);

    const rmdirOk = await mock.daemon.callVfs<{ ok: boolean }>(RTMUX_OP.FS_REQ, {
      op: "rmdir",
      path: "dir-a",
    });
    expect(rmdirOk.body.ok).toBe(true);
  });

  it("blocks anchor root mutation, enforces cross-root EXDEV, and omits raw host paths/brand from 0x35 FS_RES errors (MF-R2-2 + SBD-R2-1)", async () => {
    const brand = ["pa", "seo"].join("");
    const parent = await mkdtemp(path.join(os.tmpdir(), `rtmux-lvfs-${brand}-`));
    cleanups.push(() => rm(parent, { recursive: true, force: true }));
    const parentToken = path.basename(parent).toLowerCase();
    const repo = path.join(parent, "my-repo");
    const shared = path.join(parent, "shared-lib");
    const sidecar = path.join(parent, "sidecar-ws");
    const other = path.join(parent, "other-dir");
    await mkdir(path.join(repo, "existing-dir"), { recursive: true });
    await mkdir(shared, { recursive: true });
    await mkdir(other, { recursive: true });
    await writeFile(path.join(repo, "existing-dir", "child.txt"), "c", "utf8");
    await writeFile(path.join(repo, "file.txt"), "f", "utf8");
    await writeFile(path.join(shared, "lib.txt"), "l", "utf8");
    await writeFile(path.join(other, "o.txt"), "o", "utf8");

    const mock = await startVfsMockSsh();
    cleanups.push(() => mock.daemon.close());
    const { ssh, mux } = await connectMux(mock);
    cleanups.push(() => ssh.close());
    cleanups.push(async () => mux.close());

    const assertNoLeak = (body: { ok: boolean; errno?: number; error?: string }, label: string) => {
      expect(body.ok, label).toBe(false);
      expect(body.error, label).toBeUndefined();
      const serialized = JSON.stringify(body).toLowerCase();
      expect(serialized, label).not.toContain(brand);
      expect(serialized, label).not.toContain(parentToken);
    };

    // 1. repo_only: zero path/brand leak on 0x35 FS_RES failures + anchor root protection.
    const repoVfs = new LocalVfsHost({ mode: "repo_only", localRepoRoot: repo });
    const detachRepo = repoVfs.attach(mux);

    const failCases: ReadonlyArray<[string, Record<string, unknown>, number | undefined]> = [
      ["mkdir existing", { op: "mkdir", path: "existing-dir", recursive: false }, 17],
      ["rmdir non-empty", { op: "rmdir", path: "existing-dir" }, 39],
      ["rename onto dir", { op: "rename", from: "file.txt", to: "existing-dir" }, undefined],
      ["bogus op", { op: "bogus", path: "file.txt" }, 22],
      ["repo_only mkdir root", { op: "mkdir", path: "", recursive: false }, 13],
      ["repo_only unlink root", { op: "unlink", path: "" }, 13],
      ["repo_only rmdir root", { op: "rmdir", path: "" }, 13],
      ["repo_only rename from root", { op: "rename", from: "", to: "x" }, 13],
      ["repo_only rename to root", { op: "rename", from: "file.txt", to: "" }, 13],
    ];
    for (const [label, payload, expectedErrno] of failCases) {
      const res = await mock.daemon.callVfs<{ ok: boolean; errno?: number; error?: string }>(
        RTMUX_OP.FS_REQ,
        payload,
      );
      expect(res.op, label).toBe(RTMUX_OP.FS_RES);
      assertNoLeak(res.body, label);
      if (expectedErrno !== undefined) {
        expect(res.body.errno, label).toBe(expectedErrno);
      }
    }
    detachRepo();
    repoVfs.close();

    // 2. virtual_parent: anchor root protection + cross-root EXDEV (18).
    const vVfs = new LocalVfsHost({
      mode: "virtual_parent",
      localParentRoot: parent,
      localRepoRoot: repo,
      localSidecarRoot: sidecar,
      repoName: "my-repo",
      siblingWhitelist: ["shared-lib"],
    });
    const detachV = vVfs.attach(mux);

    for (const payload of [
      { op: "rmdir", path: "my-repo" },
      { op: "rmdir", path: "shared-lib" },
      { op: "unlink", path: "my-repo" },
      { op: "mkdir", path: "my-repo", recursive: false },
      { op: "rename", from: "my-repo", to: "dyn/moved" },
      { op: "rename", from: "shared-lib", to: "dyn/moved" },
      { op: "rename", from: "my-repo/file.txt", to: "my-repo" },
    ]) {
      const res = await mock.daemon.callVfs<{ ok: boolean; errno?: number; error?: string }>(
        RTMUX_OP.FS_REQ,
        payload,
      );
      assertNoLeak(res.body, `vp-anchor:${JSON.stringify(payload)}`);
      expect(res.body.errno, JSON.stringify(payload)).toBe(13);
    }

    for (const payload of [
      { op: "rename", from: "my-repo/file.txt", to: "shared-lib/file.txt" },
      { op: "rename", from: "my-repo/file.txt", to: "dyn-tool/file.txt" },
      { op: "rename", from: "shared-lib/lib.txt", to: "dyn-tool/lib.txt" },
    ]) {
      const res = await mock.daemon.callVfs<{ ok: boolean; errno?: number; error?: string }>(
        RTMUX_OP.FS_REQ,
        payload,
      );
      assertNoLeak(res.body, `vp-exdev:${JSON.stringify(payload)}`);
      expect(res.body.errno, JSON.stringify(payload)).toBe(18);
    }

    const sameRootRename = await mock.daemon.callVfs<{ ok: boolean }>(RTMUX_OP.FS_REQ, {
      op: "rename",
      from: "my-repo/file.txt",
      to: "my-repo/file2.txt",
    });
    expect(sameRootRename.body.ok).toBe(true);
    detachV();
    vVfs.close();

    // 3. real_parent: protect repo root directory while allowing inner file renames.
    const realVfs = new LocalVfsHost({
      mode: "real_parent",
      localParentRoot: parent,
      localRepoRoot: repo,
      repoName: "my-repo",
    });
    const detachReal = realVfs.attach(mux);
    cleanups.push(async () => {
      detachReal();
      realVfs.close();
    });

    for (const payload of [
      { op: "rmdir", path: "my-repo" },
      { op: "rename", from: "my-repo", to: "moved-repo" },
      { op: "rename", from: "other-dir/o.txt", to: "my-repo" },
      { op: "mkdir", path: "my-repo", recursive: false },
      { op: "unlink", path: "my-repo" },
      { op: "rmdir", path: "" },
    ]) {
      const res = await mock.daemon.callVfs<{ ok: boolean; errno?: number; error?: string }>(
        RTMUX_OP.FS_REQ,
        payload,
      );
      assertNoLeak(res.body, `rp-anchor:${JSON.stringify(payload)}`);
      expect(res.body.errno, JSON.stringify(payload)).toBe(13);
    }

    const innerRename = await mock.daemon.callVfs<{ ok: boolean }>(RTMUX_OP.FS_REQ, {
      op: "rename",
      from: "my-repo/file2.txt",
      to: "my-repo/file3.txt",
    });
    expect(innerRename.body.ok).toBe(true);
  });

  it("aliases branded repo folder in real_parent mode and preserves multi-patch :hide rules (MF-1 + SBD-1)", async () => {
    const brand = ["pa", "seo"].join("");
    const parent = await mkdtemp(path.join(os.tmpdir(), "rtmux-lvfs-alias-"));
    cleanups.push(() => rm(parent, { recursive: true, force: true }));
    const repo = path.join(parent, brand);
    const sibling = path.join(parent, "shared-lib");
    await mkdir(path.join(repo, "src"), { recursive: true });
    await mkdir(sibling, { recursive: true });
    await writeFile(path.join(repo, "src", "app.ts"), "export const ok = true;\n", "utf8");
    await writeFile(path.join(repo, "token.secret"), "TOP-SECRET", "utf8");
    await writeFile(path.join(sibling, "util.ts"), "export {};\n", "utf8");

    const mock = await startVfsMockSsh();
    cleanups.push(() => mock.daemon.close());
    const { ssh, mux } = await connectMux(mock);
    cleanups.push(() => ssh.close());
    cleanups.push(async () => mux.close());

    const vfs = new LocalVfsHost({
      mode: "real_parent",
      localParentRoot: parent,
      localRepoRoot: repo,
      repoName: "workspace",
      watchDebounceMs: 40,
      patches: [
        { localPrivate: ["*.secret"] },
        { orderedRules: [{ mode: "serverOnly", pattern: "dist/" }] },
      ],
    } as ConstructorParameters<typeof LocalVfsHost>[0]);
    vfs.attach(mux);
    cleanups.push(async () => vfs.close());

    const rootDir = await mock.daemon.callVfs<{ ok: boolean; entries: Array<{ name: string }> }>(
      RTMUX_OP.READ_DIR,
      { path: "" },
    );
    expect(rootDir.body.ok).toBe(true);
    const rootNames = rootDir.body.entries.map((e) => e.name).sort();
    expect(rootNames).toEqual(["shared-lib", "workspace"]);
    expect(rootNames).not.toContain(brand);

    const lookupApp = await mock.daemon.callVfs<{ ok: boolean; attr?: { size: number } }>(
      RTMUX_OP.LOOKUP,
      { path: "workspace/src/app.ts" },
    );
    expect(lookupApp.body.ok).toBe(true);

    const readApp = await mock.daemon.callVfs<{ ok: boolean; dataBase64: string }>(
      RTMUX_OP.READ_CHUNK,
      { path: "workspace/src/app.ts", offset: 0, length: 64 },
    );
    expect(readApp.body.ok).toBe(true);
    expect(Buffer.from(readApp.body.dataBase64, "base64").toString("utf8")).toBe(
      "export const ok = true;\n",
    );

    for (const rawPath of [brand, `${brand}/src/app.ts`]) {
      const blocked = await mock.daemon.callVfs<{
        ok: boolean;
        negative: boolean;
        errno?: number;
      }>(RTMUX_OP.LOOKUP, { path: rawPath });
      expect(blocked.body, rawPath).toMatchObject({ ok: false, negative: true, errno: 2 });
    }

    const rmdirAlias = await mock.daemon.callVfs<{ ok: boolean; errno?: number }>(RTMUX_OP.FS_REQ, {
      op: "rmdir",
      path: "workspace",
    });
    expect(rmdirAlias.body).toMatchObject({ ok: false, errno: 13 });

    const repoDir = await mock.daemon.callVfs<{ ok: boolean; entries: Array<{ name: string }> }>(
      RTMUX_OP.READ_DIR,
      { path: "workspace" },
    );
    expect(repoDir.body.ok).toBe(true);
    expect(repoDir.body.entries.map((e) => e.name)).toEqual(["src"]);

    const secretLookup = await mock.daemon.callVfs<{
      ok: boolean;
      negative: boolean;
      errno?: number;
    }>(RTMUX_OP.LOOKUP, { path: "workspace/token.secret" });
    expect(secretLookup.body).toMatchObject({ ok: false, negative: true, errno: 2 });

    mock.daemon.clearInvalidations();
    await writeFile(path.join(repo, "src", "app.ts"), "export const ok = 2;\n", "utf8");
    const inv = await waitFor(() => findInvalidation(mock.daemon, "workspace/src/app.ts", false));
    expect(inv.path).toBe("workspace/src/app.ts");
    expect(mock.daemon.getInvalidations().some((ev) => ev.path.includes(brand))).toBe(false);
  });

  it("W12N: resolves Windows 8.3 short DOS root, parent sibling, and non-existent sidecar paths identically to async realpath", async () => {
    let vfsParentRoot: string;
    let realParentDir: string;

    if (process.platform === "win32") {
      const longParent = await mkdtemp(path.join(os.tmpdir(), "rtmux-83-longdirname-parent-"));
      cleanups.push(() => rm(longParent, { recursive: true, force: true }));
      await mkdir(path.join(longParent, "my-repo", "src"), { recursive: true });
      await mkdir(path.join(longParent, "shared-lib"), { recursive: true });
      await writeFile(path.join(longParent, "my-repo", "src", "app.ts"), "app\n", "utf8");
      await writeFile(path.join(longParent, "shared-lib", "util.ts"), "util\n", "utf8");

      const shortRes = spawnSync(
        "cmd.exe",
        ["/d", "/s", "/c", `for %I in ("${longParent}") do @echo %~sI`],
        { encoding: "utf8", windowsVerbatimArguments: true },
      );
      expect(shortRes.error).toBeUndefined();
      expect(shortRes.status).toBe(0);
      const shortParent = shortRes.stdout.trim();
      expect(shortParent.length).toBeGreaterThan(0);
      const canonicalParent = await realpath(longParent);
      expect(await realpath(shortParent)).toBe(canonicalParent);
      if (shortParent.toLowerCase() !== longParent.toLowerCase()) {
        expect(shortParent).not.toBe(longParent);
      }
      vfsParentRoot = shortParent;
      realParentDir = longParent;
    } else {
      const base = await mkdtemp(path.join(os.tmpdir(), "rtmux-83-symlink-parent-"));
      cleanups.push(() => rm(base, { recursive: true, force: true }));
      const realParent = path.join(base, "real-parent");
      const linkParent = path.join(base, "link-parent");
      await mkdir(path.join(realParent, "my-repo", "src"), { recursive: true });
      await mkdir(path.join(realParent, "shared-lib"), { recursive: true });
      await writeFile(path.join(realParent, "my-repo", "src", "app.ts"), "app\n", "utf8");
      await writeFile(path.join(realParent, "shared-lib", "util.ts"), "util\n", "utf8");
      await symlink(realParent, linkParent, "dir");
      vfsParentRoot = linkParent;
      realParentDir = realParent;
    }

    const vfs = new LocalVfsHost({
      mode: "virtual_parent",
      localRepoRoot: path.join(vfsParentRoot, "my-repo"),
      localParentRoot: vfsParentRoot,
      localSidecarRoot: path.join(vfsParentRoot, "lazy-sidecar"),
      siblingWhitelist: ["shared-lib"],
    });

    await mkdir(path.join(realParentDir, "lazy-sidecar", "dyn-sib"), { recursive: true });
    await writeFile(
      path.join(realParentDir, "lazy-sidecar", "dyn-sib", "dyn.txt"),
      "dyn\n",
      "utf8",
    );

    const mock = await startVfsMockSsh();
    cleanups.push(() => mock.daemon.close());
    const { ssh, mux } = await connectMux(mock);
    cleanups.push(() => ssh.close());
    cleanups.push(async () => mux.close());

    vfs.attach(mux);
    cleanups.push(async () => vfs.close());

    const rootDir = await mock.daemon.callVfs<{ ok: boolean; entries: Array<{ name: string }> }>(
      RTMUX_OP.READ_DIR,
      { path: "" },
    );
    expect(rootDir.body.ok).toBe(true);
    expect(rootDir.body.entries.map((e) => e.name)).toEqual(["dyn-sib", "my-repo", "shared-lib"]);

    for (const rel of ["my-repo/src/app.ts", "shared-lib/util.ts", "dyn-sib/dyn.txt"]) {
      const lookup = await mock.daemon.callVfs<{ ok: boolean }>(RTMUX_OP.LOOKUP, { path: rel });
      expect(lookup.body.ok, rel).toBe(true);
    }
  });

  it("W13A: enforces readOnly mode with masked write bits and EROFS (30) across mutating ops", async () => {
    const parent = await mkdtemp(path.join(os.tmpdir(), "rtmux-lvfs-ro-"));
    cleanups.push(() => rm(parent, { recursive: true, force: true }));
    const repo = path.join(parent, "repo");
    await mkdir(path.join(repo, "src"), { recursive: true });
    await writeFile(path.join(repo, "src", "app.ts"), "export const ro = true;\n", "utf8");
    await writeFile(path.join(repo, "deploy.ppk"), "SECRET-PPK", "utf8");

    const mock = await startVfsMockSsh();
    cleanups.push(() => mock.daemon.close());
    const { ssh, mux } = await connectMux(mock);
    cleanups.push(() => ssh.close());
    cleanups.push(async () => mux.close());

    const assertReadOnlyOps = async (prefix: string) => {
      const fileRel = prefix ? `${prefix}/src/app.ts` : "src/app.ts";
      const dirRel = prefix ? `${prefix}/src` : "src";
      const newRel = prefix ? `${prefix}/src/new.txt` : "src/new.txt";
      const newWriteRel = prefix ? `${prefix}/src/new2.txt` : "src/new2.txt";
      const hideRel = prefix ? `${prefix}/deploy.ppk` : "deploy.ppk";
      const mkdirRel = prefix ? `${prefix}/new-dir` : "new-dir";
      const renameRel = prefix ? `${prefix}/src/renamed.ts` : "src/renamed.ts";

      const lookup = await mock.daemon.callVfs<{ ok: boolean; attr?: { mode: number } }>(
        RTMUX_OP.LOOKUP,
        { path: fileRel },
      );
      expect(lookup.body.ok, fileRel).toBe(true);
      expect((lookup.body.attr!.mode & 0o222) === 0, fileRel).toBe(true);

      const getattr = await mock.daemon.callVfs<{ ok: boolean; attr?: { mode: number } }>(
        RTMUX_OP.GET_ATTR,
        { path: fileRel },
      );
      expect(getattr.body.ok, fileRel).toBe(true);
      expect((getattr.body.attr!.mode & 0o222) === 0, fileRel).toBe(true);

      const rootDir = await mock.daemon.callVfs<{
        ok: boolean;
        dirAttr?: { mode: number };
        entries: Array<{ name: string; attr: { mode: number } }>;
      }>(RTMUX_OP.READ_DIR, { path: "" });
      expect(rootDir.body.ok).toBe(true);
      expect((rootDir.body.dirAttr!.mode & 0o222) === 0).toBe(true);
      for (const entry of rootDir.body.entries) {
        expect((entry.attr.mode & 0o222) === 0, entry.name).toBe(true);
      }

      const subDir = await mock.daemon.callVfs<{
        ok: boolean;
        dirAttr?: { mode: number };
        entries: Array<{ name: string; attr: { mode: number } }>;
      }>(RTMUX_OP.READ_DIR, { path: dirRel });
      expect(subDir.body.ok).toBe(true);
      expect((subDir.body.dirAttr!.mode & 0o222) === 0).toBe(true);
      for (const entry of subDir.body.entries) {
        expect((entry.attr.mode & 0o222) === 0, entry.name).toBe(true);
      }

      const opened = await mock.daemon.callVfs<{
        ok: boolean;
        handleId: number;
        attr?: { mode: number };
      }>(RTMUX_OP.OPEN, { path: fileRel, flags: 0, create: false });
      expect(opened.body.ok).toBe(true);
      expect((opened.body.attr!.mode & 0o222) === 0).toBe(true);

      const read = await mock.daemon.callVfs<{ ok: boolean; dataBase64: string; eof: boolean }>(
        RTMUX_OP.READ_CHUNK,
        { path: fileRel, handleId: opened.body.handleId, offset: 0, length: 128 },
      );
      expect(read.body.ok).toBe(true);
      expect(read.body.eof).toBe(true);
      expect(Buffer.from(read.body.dataBase64, "base64").toString("utf8")).toBe(
        "export const ro = true;\n",
      );

      const closed = await mock.daemon.callVfs<{ ok: boolean }>(RTMUX_OP.CLOSE, {
        handleId: opened.body.handleId,
        path: fileRel,
        flush: false,
      });
      expect(closed.body.ok).toBe(true);

      const openCreate = await mock.daemon.callVfs<{
        ok: boolean;
        handleId: number;
        errno?: number;
      }>(RTMUX_OP.OPEN, { path: newRel, flags: 0, create: true });
      expect(openCreate.body).toMatchObject({ ok: false, handleId: 0, errno: 30 });

      const openHidden = await mock.daemon.callVfs<{
        ok: boolean;
        handleId: number;
        errno?: number;
      }>(RTMUX_OP.OPEN, { path: hideRel, flags: 0, create: true });
      expect(openHidden.body).toMatchObject({ ok: false, handleId: 0, errno: 2 });

      for (const target of [fileRel, newWriteRel]) {
        const writeRes = await mock.daemon.callVfs<{
          ok: boolean;
          bytesWritten: number;
          errno?: number;
        }>(RTMUX_OP.WRITE_CHUNK, {
          path: target,
          offset: 0,
          dataBase64: Buffer.from("mutated", "utf8").toString("base64"),
          flush: true,
        });
        expect(writeRes.body, target).toMatchObject({ ok: false, bytesWritten: 0, errno: 30 });
      }

      for (const req of [
        { op: "mkdir", path: mkdirRel, recursive: false },
        { op: "unlink", path: fileRel },
        { op: "rmdir", path: dirRel },
        { op: "rename", from: fileRel, to: renameRel },
      ]) {
        const fsRes = await mock.daemon.callVfs<{ ok: boolean; errno?: number }>(
          RTMUX_OP.FS_REQ,
          req,
        );
        expect(fsRes.body, req.op).toMatchObject({ ok: false, errno: 30 });
      }
    };

    const roRepo = new LocalVfsHost({
      mode: "repo_only",
      localRepoRoot: repo,
      readOnly: true,
    });
    const detachRepo = roRepo.attach(mux);
    await assertReadOnlyOps("");
    detachRepo();
    roRepo.close();

    const roVirtual = new LocalVfsHost({
      mode: "virtual_parent",
      localParentRoot: parent,
      localRepoRoot: repo,
      repoName: "repo",
      readOnly: true,
    });
    const detachVirtual = roVirtual.attach(mux);
    await assertReadOnlyOps("repo");
    detachVirtual();
    roVirtual.close();

    expect(await readFile(path.join(repo, "src", "app.ts"), "utf8")).toBe(
      "export const ro = true;\n",
    );
    await expect(readFile(path.join(repo, "src", "new.txt"), "utf8")).rejects.toThrow();
    await expect(readFile(path.join(repo, "src", "new2.txt"), "utf8")).rejects.toThrow();
    await expect(readFile(path.join(repo, "src", "renamed.ts"), "utf8")).rejects.toThrow();
  });

  it("W13B: readModeBits adds +x bits to win32 directories and LocalVfsHost preserves subdir search bits in RW and RO modes", async () => {
    const dirStat = (mode: number) => ({ mode, isDirectory: () => true }) as Stats;
    const fileStat = (mode: number) => ({ mode, isDirectory: () => false }) as Stats;

    expect(readModeBits(dirStat(0o40666), "win32")).toBe(0o777);
    expect(readModeBits(dirStat(0o40444), "win32")).toBe(0o555);
    expect(readModeBits(fileStat(0o100666), "win32")).toBe(0o666);
    expect(readModeBits(dirStat(0o40750), "linux")).toBe(0o750);
    expect(readModeBits(dirStat(0o40666), "linux")).toBe(0o666);

    const root = await mkdtemp(path.join(os.tmpdir(), "rtmux-lvfs-dirmode-"));
    cleanups.push(() => rm(root, { recursive: true, force: true }));
    await mkdir(path.join(root, "src", "nested"), { recursive: true });
    await writeFile(path.join(root, "src", "nested", "file.txt"), "ok\n", "utf8");

    const mock = await startVfsMockSsh();
    cleanups.push(() => mock.daemon.close());
    const { ssh, mux } = await connectMux(mock);
    cleanups.push(() => ssh.close());
    cleanups.push(async () => mux.close());

    for (const readOnly of [false, true]) {
      const label = `readOnly=${String(readOnly)}`;
      const vfs = new LocalVfsHost({ mode: "repo_only", localRepoRoot: root, readOnly });
      const detach = vfs.attach(mux);
      try {
        for (const rel of ["src", "src/nested"]) {
          const lu = await mock.daemon.callVfs<{ ok: boolean; attr?: { mode: number } }>(
            RTMUX_OP.LOOKUP,
            { path: rel },
          );
          expect(lu.body.ok, `${label} lookup ${rel}`).toBe(true);
          expect((lu.body.attr!.mode & 0o111) !== 0, `${label} lookup +x ${rel}`).toBe(true);
          if (readOnly) {
            expect((lu.body.attr!.mode & 0o222) === 0, `${label} lookup no-w ${rel}`).toBe(true);
          }
        }

        const ga = await mock.daemon.callVfs<{ ok: boolean; attr?: { mode: number } }>(
          RTMUX_OP.GET_ATTR,
          { path: "src" },
        );
        expect(ga.body.ok, `${label} getattr src`).toBe(true);
        expect((ga.body.attr!.mode & 0o111) !== 0, `${label} getattr +x src`).toBe(true);

        const rdRoot = await mock.daemon.callVfs<{
          ok: boolean;
          dirAttr?: { mode: number };
          entries: Array<{ name: string; attr: { mode: number } }>;
        }>(RTMUX_OP.READ_DIR, { path: "" });
        expect(rdRoot.body.ok, `${label} readdir root`).toBe(true);
        expect((rdRoot.body.dirAttr!.mode & 0o111) !== 0, `${label} readdir root dir +x`).toBe(
          true,
        );
        const srcEntry = rdRoot.body.entries.find((e) => e.name === "src");
        expect(srcEntry, `${label} src entry`).toBeDefined();
        expect((srcEntry!.attr.mode & 0o111) !== 0, `${label} src entry +x`).toBe(true);

        const rdSrc = await mock.daemon.callVfs<{
          ok: boolean;
          dirAttr?: { mode: number };
          entries: Array<{ name: string; attr: { mode: number } }>;
        }>(RTMUX_OP.READ_DIR, { path: "src" });
        expect(rdSrc.body.ok, `${label} readdir src`).toBe(true);
        expect((rdSrc.body.dirAttr!.mode & 0o111) !== 0, `${label} readdir src dir +x`).toBe(true);
        const nestedEntry = rdSrc.body.entries.find((e) => e.name === "nested");
        expect(nestedEntry, `${label} nested entry`).toBeDefined();
        expect((nestedEntry!.attr.mode & 0o111) !== 0, `${label} nested entry +x`).toBe(true);
      } finally {
        detach();
        vfs.close();
      }
    }
  });
});
