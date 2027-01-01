import { type ChildProcess, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { access, mkdtemp, rm } from "node:fs/promises";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import ssh2, { type Connection } from "ssh2";
import { afterEach, describe, expect, it } from "vitest";
import { parseSshBastionTarget } from "../auth/target.js";
import {
  resolveNativeRtmuxdTestBin,
  shouldSkipHostRtmuxdE2eInPublicExport,
} from "../test-utils/rtmuxd-test-bin.js";
import { SshMultiplexedClient } from "../transport/connection.js";
import { RtmuxClient, scrubOutboundEnv } from "../transport/mux-client.js";
import { computeAggregateManifestXxh3Hex, xxh3_128, xxh3_128Hex } from "./xxh3.js";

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

function deterministicBytes(length: number): Buffer {
  const buf = Buffer.allocUnsafe(length);
  for (let i = 0; i < length; i += 1) {
    buf[i] = (i * 131 + 17) & 0xff;
  }
  return buf;
}

function attachRtmuxdStream(
  stream: import("ssh2").ServerChannel,
  children: Set<ChildProcess>,
): void {
  stream.on("error", () => {});
  stream.stderr.on("error", () => {});
  const child = spawn(NATIVE_RTMUXD_BIN, ["mux"], {
    stdio: ["pipe", "pipe", "pipe"],
    env: scrubOutboundEnv(process.env),
  });
  children.add(child);
  child.once("close", () => children.delete(child));
  stream.pipe(child.stdin);
  child.stdout.pipe(stream);
  child.stderr.pipe(stream.stderr);
  stream.once("close", () => {
    try {
      child.kill();
    } catch {
      // Ignore already-exited child.
    }
  });
}

function attachRtmuxdSession(session: import("ssh2").Session, children: Set<ChildProcess>): void {
  session.on("exec", (acceptExec) => {
    attachRtmuxdStream(acceptExec(), children);
  });
}

function startRtmuxdSsh(): Promise<{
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
  const children = new Set<ChildProcess>();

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
        attachRtmuxdSession(accept(), children);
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
        close: async () => {
          for (const s of sockets) s.end();
          await new Promise<void>((done) => server.close(() => done()));
          for (const child of children) {
            try {
              child.kill();
            } catch {
              // Ignore already-exited child.
            }
          }
        },
      });
    });
  });
}

describe("pure-TS xxh3_128", () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()!();
    }
  });

  it("matches known empty vector and all length branches deterministically", () => {
    const emptyBytes = xxh3_128(new Uint8Array(0));
    expect(emptyBytes).toBeInstanceOf(Uint8Array);
    expect(emptyBytes.byteLength).toBe(16);
    expect(xxh3_128Hex(new Uint8Array(0))).toBe("99aa06d3014798d86001c324468d497f");

    const lengths = [
      0,
      1,
      2,
      3,
      4,
      7,
      8,
      9,
      16,
      17,
      32,
      33,
      64,
      65,
      96,
      97,
      128,
      129,
      200,
      240,
      241,
      1024,
      1025,
      2048,
      100 * 1024,
    ];
    const seen = new Set<string>();
    for (const len of lengths) {
      const sample = deterministicBytes(len);
      const h1 = xxh3_128Hex(sample);
      const h2 = xxh3_128Hex(sample);
      expect(h1, `len=${len}`).toMatch(/^[0-9a-f]{32}$/u);
      expect(h1, `len=${len}`).toBe(h2);
      expect(seen.has(h1), `duplicate digest for len=${len}`).toBe(false);
      seen.add(h1);
    }
  });

  it.skipIf(SKIP_PUBLIC_NON_LINUX_RTMUXD)(
    "matches real rtmuxd.exe xxh3_128Hex byte-for-byte across 0B, 7B, 64B, 200B, and 100 KiB",
    async () => {
      await access(NATIVE_RTMUXD_BIN);
      const tmp = await mkdtemp(path.join(os.tmpdir(), "rtmux-xxh3-"));
      cleanups.push(() => rm(tmp, { recursive: true, force: true }));

      const sshServer = await startRtmuxdSsh();
      cleanups.push(() => sshServer.close());
      const ssh = await SshMultiplexedClient.connect({
        target: parseSshBastionTarget(`test@127.0.0.1:${sshServer.port}`),
        privateKey: sshServer.clientPrivateKey,
        expectedHostKeyFingerprintSha256: sshServer.hostKeyFingerprintSha256,
      });
      cleanups.push(() => ssh.close());
      const mux = await RtmuxClient.open(ssh, { remoteCommand: "rtmuxd mux" });
      cleanups.push(async () => mux.close());

      for (const len of [0, 1, 3, 7, 16, 64, 128, 200, 240, 241, 1024, 1025, 100 * 1024]) {
        const payload = deterministicBytes(len);
        const remotePath = path.join(tmp, `sample-${len}.bin`);
        const res = await mux.fsRequest(
          {
            op: "writeFile",
            path: remotePath,
            contentBase64: payload.toString("base64"),
          },
          true,
        );
        expect(res.ok, `len=${len}: ${res.error}`).toBe(true);
        expect(`${xxh3_128Hex(payload)}-${len}`, `len=${len}`).toBe(res.xxh3Hex);
      }
    },
  );

  it("computes aggregate manifest digest sorted by UTF-8 byte order", () => {
    const aBytes = Buffer.from("alpha", "utf8");
    const bBytes = Buffer.from("beta", "utf8");
    const d1 = { relPath: "z.txt", size: bBytes.length, xxh3Hex: xxh3_128Hex(bBytes) };
    const d2 = { relPath: "a.txt", size: aBytes.length, xxh3Hex: xxh3_128Hex(aBytes) };
    const agg1 = computeAggregateManifestXxh3Hex([d1, d2]);
    const agg2 = computeAggregateManifestXxh3Hex([d2, d1]);
    expect(agg1).toBe(agg2);

    const sizeA = Buffer.alloc(8);
    sizeA.writeBigUInt64BE(BigInt(aBytes.length), 0);
    const sizeB = Buffer.alloc(8);
    sizeB.writeBigUInt64BE(BigInt(bBytes.length), 0);
    const expectedConcat = Buffer.concat([
      Buffer.from("a.txt", "utf8"),
      Buffer.from([0]),
      sizeA,
      Buffer.from(d2.xxh3Hex, "hex"),
      Buffer.from("z.txt", "utf8"),
      Buffer.from([0]),
      sizeB,
      Buffer.from(d1.xxh3Hex, "hex"),
    ]);
    expect(agg1).toBe(xxh3_128Hex(expectedConcat));
  });
});
