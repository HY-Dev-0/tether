import { createHash, timingSafeEqual } from "node:crypto";
import type { AddressInfo } from "node:net";
import ssh2, {
  type Connection,
  type IdentityCallback,
  type ParsedKey,
  type Session,
  type SignCallback,
  type SigningRequestOptions,
} from "ssh2";
import { afterEach, describe, expect, it } from "vitest";
import { SshMultiplexedClient } from "./connection.js";
import { PuTTYKeyError } from "../auth/ppk.js";
import { PROBE_TOOLS, probeSshBastionCapabilities, SYSTEM_PROBE_SCRIPT } from "./probe.js";
import { parseSshBastionTarget } from "../auth/target.js";
import { computeTotpAt, parseTotpInput, TotpDispenser } from "../auth/totp.js";

const { BaseAgent, Server: SshServer, utils: sshUtils } = ssh2;

const TEST_OTP_URI =
  "otpauth://totp/Bastion:heyang%40ubuntu?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Bastion&algorithm=SHA1&digits=6&period=30";
const EXPECTED_USER = "heyang@ubuntu";

interface MockBastionPolicy {
  readonly allowSftp: boolean;
  readonly allowTcpForwardIn: boolean;
  readonly allowTcpForwardOut: boolean;
  readonly tcpForwardOutFailure?: { readonly reason: number; readonly description: string };
  readonly otpPrompt?: string;
  readonly echoOnlyPty?: boolean;
  readonly hangSftpRealpath?: boolean;
  readonly infinitePartialSuccess?: boolean;
  readonly combinedPasswordOtp?: { readonly password: string; readonly prompt: string };
  readonly emptyAgyTool?: boolean;
  readonly nowMs: () => number;
}

interface MockBastionHandle {
  readonly port: number;
  readonly hostKeyFingerprintSha256: string;
  readonly clientPrivateKey: string;
  readonly acceptedAuthSequences: string[][];
  readonly cancelForwardRequests: Array<{ bindAddr: string; bindPort: number }>;
  getAuthAttemptCount(): number;
  getHungExecClosedCount(): number;
  getSeenExecCommands(): readonly string[];
  close(): Promise<void>;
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

function generateKeyPair(): { privateKey: string; publicKey: string } {
  const pair = sshUtils.generateKeyPairSync("ed25519");
  return { privateKey: pair.private, publicKey: pair.public };
}

function evaluateMockExec(command: string, seenExecCommands?: string[]): string {
  seenExecCommands?.push(command);
  const printfMatch = /^printf\s+'%s'\s+'([^']*)'$/u.exec(command);
  if (printfMatch) return printfMatch[1]!;
  if (command === "printf 'ok'") return "ok";
  if (command === "printf 'repeat-200'") return "X".repeat(200);
  const concMatch = /^printf\s+'c%d'\s+(\d+)$/u.exec(command);
  if (concMatch) return `c${concMatch[1]!}`;
  if (command.includes("OS=$(uname -s")) {
    return [
      "OS=Linux",
      "ARCH=x86_64",
      "KERNEL=6.8.0-generic",
      "SHELL_PATH=/bin/bash",
      "UID_VAL=1000",
      "FUSE_CHAR=1",
      "FUSE_RW=1",
      "FUSERMOUNT=/usr/bin/fusermount3",
      "RUN_USER_OK=1",
      "DEV_SHM_OK=1",
      "UNSHARE_NS=1",
      "YAMA_PTRACE=1",
      "TOOL_GIT=/usr/bin/git",
      "TOOL_CLAUDE=/usr/local/bin/claude",
      "TOOL_CODEX=",
      "TOOL_OPENCODE=",
      "TOOL_AGY=/home/ubuntu/.local/bin/agy",
      "TOOL_BUN=/home/ubuntu/.bun/bin/bun",
      "TOOL_NODE=/usr/bin/node",
      "TOOL_PYTHON3=/usr/bin/python3",
      "TOOL_TAR=/usr/bin/tar",
      "TOOL_ZSTD=/usr/bin/zstd",
      "",
    ].join("\n");
  }
  return "";
}

function attachMockShellHandler(session: Session, policy: MockBastionPolicy): void {
  session.on("shell", (acceptShell) => {
    const stream = acceptShell();
    let input = "";
    stream.write("ubuntu@bastion:~$ ");
    stream.on("data", (chunk: Buffer) => {
      const text = chunk.toString("utf8");
      if (policy.echoOnlyPty) {
        // Echo verbatim without executing any command, then close after exit line.
        stream.write(text);
        input += text;
        if (input.includes("\nexit\n")) {
          stream.exit(0);
          stream.end();
        }
        return;
      }
      input += text;
      const splitMatch = /printf '%s%s\\n' '([^']+)' '([^']+)'/u.exec(input);
      if (splitMatch) {
        stream.write(`${splitMatch[1]!}${splitMatch[2]!}\r\n`);
        stream.exit(0);
        stream.end();
        return;
      }
      const match = /printf '%s\\n' '([^']+)'/u.exec(input);
      if (match) {
        stream.write(`${match[1]!}\r\n`);
        stream.exit(0);
        stream.end();
      }
    });
  });
}

function attachMockSftpHandler(session: Session, allowSftp: boolean, hangRealpath: boolean): void {
  session.on("sftp", (acceptSftp, rejectSftp) => {
    if (!allowSftp) {
      rejectSftp();
      return;
    }
    const sftpStream = acceptSftp();
    sftpStream.on("REALPATH", (reqId) => {
      if (hangRealpath) {
        // Intentionally hang without replying.
        return;
      }
      sftpStream.name(reqId, [
        {
          filename: "/home/ubuntu",
          longname: "drwx------",
          attrs: { mode: 0o40700, uid: 1000, gid: 1000, size: 4096, atime: 0, mtime: 0 },
        },
      ]);
    });
  });
}

function attachMockSessionHandlers(
  session: Session,
  policy: MockBastionPolicy,
  onHungExecClosed: () => void,
  seenExecCommands: string[],
): void {
  session.on("exec", (acceptExec, _rejectExec, info) => {
    const stream = acceptExec();
    if (info.command === "sleep 60") {
      stream.resume();
      stream.once("close", onHungExecClosed);
      return;
    }
    if (policy.echoOnlyPty && info.command.includes("OS=$(uname -s")) {
      stream.exit(1);
      stream.end();
      return;
    }
    let out = evaluateMockExec(info.command, seenExecCommands);
    if (policy.emptyAgyTool && out.includes("TOOL_AGY=")) {
      out = out.replace("TOOL_AGY=/home/ubuntu/.local/bin/agy", "TOOL_AGY=");
    }
    stream.write(out);
    stream.exit(0);
    stream.end();
  });
  session.on("pty", (acceptPty) => {
    acceptPty();
  });
  attachMockShellHandler(session, policy);
  attachMockSftpHandler(session, policy.allowSftp, Boolean(policy.hangSftpRealpath));
}

function attachMockReadyHandlers(
  client: Connection,
  policy: MockBastionPolicy,
  cancelForwardRequests: Array<{ bindAddr: string; bindPort: number }>,
  onHungExecClosed: () => void,
  seenExecCommands: string[],
): void {
  client.on("session", (accept) => {
    attachMockSessionHandlers(accept(), policy, onHungExecClosed, seenExecCommands);
  });

  if (policy.allowTcpForwardOut) {
    client.on("tcpip", (acceptTcp) => {
      const ch = acceptTcp();
      ch.end();
    });
  } else if (policy.tcpForwardOutFailure) {
    const failure = policy.tcpForwardOutFailure;
    const proto = (
      client as unknown as {
        _protocol: {
          channelOpenFail(recipient: number, reason: number, description?: string): void;
        };
      }
    )._protocol;
    const origFail = proto.channelOpenFail.bind(proto);
    proto.channelOpenFail = (recipient: number) => {
      origFail(recipient, failure.reason, failure.description);
    };
    client.on("tcpip", (_acceptTcp, rejectTcp) => {
      rejectTcp();
    });
  }

  client.on("request", (acceptReq, rejectReq, name, info) => {
    if (name === "tcpip-forward") {
      if (!policy.allowTcpForwardIn) {
        rejectReq?.();
        return;
      }
      const assignedPort = "bindPort" in info && info.bindPort > 0 ? info.bindPort : 41234;
      acceptReq?.(assignedPort);
      return;
    }
    if (name === "cancel-tcpip-forward") {
      if ("bindAddr" in info && "bindPort" in info) {
        cancelForwardRequests.push({ bindAddr: info.bindAddr, bindPort: info.bindPort });
      }
      acceptReq?.();
      return;
    }
    rejectReq?.();
  });
}

function startMockBastion(policy: MockBastionPolicy): Promise<MockBastionHandle> {
  const hostKeys = generateKeyPair();
  const hostKeyFingerprintSha256 = fingerprintFromPublicKey(hostKeys.publicKey);
  const clientKeys = generateKeyPair();
  const parsedClientKey = sshUtils.parseKey(clientKeys.publicKey);
  if (parsedClientKey instanceof Error) {
    throw parsedClientKey;
  }
  const clientPublicSsh = parsedClientKey.getPublicSSH();
  const totpConfig = parseTotpInput(TEST_OTP_URI);
  const usedCounters = new Set<number>();
  const acceptedAuthSequences: string[][] = [];
  const cancelForwardRequests: Array<{ bindAddr: string; bindPort: number }> = [];
  const activeSockets = new Set<Connection>();
  const seenExecCommands: string[] = [];
  let authAttemptCount = 0;
  let hungExecClosedCount = 0;

  const server = new SshServer({ hostKeys: [hostKeys.privateKey] }, (client: Connection) => {
    activeSockets.add(client);
    client.on("error", () => {});
    let pubKeyOk = false;
    const sequence: string[] = [];

    client.on("close", () => {
      activeSockets.delete(client);
    });

    client.on("authentication", (ctx) => {
      authAttemptCount += 1;
      if (ctx.username !== EXPECTED_USER) {
        ctx.reject(["publickey"]);
        return;
      }
      if (policy.infinitePartialSuccess) {
        ctx.reject(["keyboard-interactive", "password"], true);
        return;
      }
      if (policy.combinedPasswordOtp) {
        const combo = policy.combinedPasswordOtp;
        if (ctx.method === "keyboard-interactive") {
          ctx.prompt([combo.prompt], "Auth", "Enter Password + OTP", (answers) => {
            const snapshot = computeTotpAt(totpConfig, policy.nowMs());
            const supplied = answers[0] ?? "";
            if (supplied === `${combo.password}${snapshot.code}`) {
              sequence.push("keyboard-interactive:combined-accepted");
              acceptedAuthSequences.push(sequence);
              ctx.accept();
              return;
            }
            ctx.reject(["keyboard-interactive"]);
          });
          return;
        }
        ctx.reject(["keyboard-interactive"]);
        return;
      }
      if (ctx.method === "publickey") {
        const matchesKey =
          ctx.key.data.length === clientPublicSsh.length &&
          timingSafeEqual(ctx.key.data, clientPublicSsh);
        if (!matchesKey) {
          ctx.reject(["publickey"]);
          return;
        }
        if (!ctx.signature) {
          ctx.accept();
          return;
        }
        const verified = parsedClientKey.verify(ctx.blob!, ctx.signature, ctx.hashAlgo);
        if (!verified) {
          ctx.reject(["publickey"]);
          return;
        }
        pubKeyOk = true;
        sequence.push("publickey:partial");
        ctx.reject(["keyboard-interactive"], true);
        return;
      }

      if (ctx.method === "keyboard-interactive" && pubKeyOk) {
        ctx.prompt([policy.otpPrompt ?? "OTP Code:"], "2FA", "Enter TOTP", (answers) => {
          const snapshot = computeTotpAt(totpConfig, policy.nowMs());
          const supplied = answers[0]?.trim() ?? "";
          if (supplied !== snapshot.code || usedCounters.has(snapshot.counter)) {
            ctx.reject(["keyboard-interactive"]);
            return;
          }
          usedCounters.add(snapshot.counter);
          sequence.push("keyboard-interactive:accepted");
          acceptedAuthSequences.push(sequence);
          ctx.accept();
        });
        return;
      }

      ctx.reject(pubKeyOk ? ["keyboard-interactive"] : ["publickey"]);
    });

    client.on("ready", () => {
      attachMockReadyHandlers(
        client,
        policy,
        cancelForwardRequests,
        () => {
          hungExecClosedCount += 1;
        },
        seenExecCommands,
      );
    });
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const address = server.address() as AddressInfo;
      resolve({
        port: address.port,
        hostKeyFingerprintSha256,
        clientPrivateKey: clientKeys.privateKey,
        acceptedAuthSequences,
        cancelForwardRequests,
        getAuthAttemptCount: () => authAttemptCount,
        getHungExecClosedCount: () => hungExecClosedCount,
        getSeenExecCommands: () => seenExecCommands,
        close: () =>
          new Promise<void>((done) => {
            for (const sock of activeSockets) {
              sock.end();
            }
            server.close(() => {
              done();
            });
          }),
      });
    });
  });
}

describe("SshMultiplexedClient and bastion capability probe", () => {
  const handles: MockBastionHandle[] = [];

  afterEach(async () => {
    while (handles.length > 0) {
      await handles.pop()!.close();
    }
  });

  it("authenticates compound bastion user via publickey -> partialSuccess -> OTP and avoids OTP replay", async () => {
    let clockMs = 10_000;
    const bastion = await startMockBastion({
      allowSftp: true,
      allowTcpForwardIn: true,
      allowTcpForwardOut: true,
      nowMs: () => clockMs,
    });
    handles.push(bastion);

    const dispenser = new TotpDispenser(parseTotpInput(TEST_OTP_URI), {
      now: () => clockMs,
      sleep: async (ms) => {
        clockMs += ms;
      },
      minRemainingMs: 1500,
    });
    const target = parseSshBastionTarget(`${EXPECTED_USER}@127.0.0.1:${bastion.port}`);

    const first = await SshMultiplexedClient.connect({
      target,
      privateKey: bastion.clientPrivateKey,
      totpDispenser: dispenser,
      expectedHostKeyFingerprintSha256: bastion.hostKeyFingerprintSha256,
    });
    expect(first.hostKeyFingerprintSha256).toMatch(/^SHA256:/u);
    expect(first.authSteps).toEqual([
      { method: "publickey", outcome: "attempted" },
      { method: "publickey", outcome: "partial_success" },
      {
        method: "keyboard-interactive",
        outcome: "prompted",
        detail: 'otp(prompt="OTP Code:")',
      },
      { method: "keyboard-interactive", outcome: "accepted" },
    ]);
    await first.close();

    // Advance only 500ms: replay guard must jump to counter 1 so the mock bastion accepts it.
    clockMs = 10_500;
    const second = await SshMultiplexedClient.connect({
      target,
      privateKey: bastion.clientPrivateKey,
      totpDispenser: dispenser,
      expectedHostKeyFingerprintSha256: bastion.hostKeyFingerprintSha256,
    });
    expect(clockMs).toBe(30_000);
    await second.close();

    expect(bastion.acceptedAuthSequences).toEqual([
      ["publickey:partial", "keyboard-interactive:accepted"],
      ["publickey:partial", "keyboard-interactive:accepted"],
    ]);
  });

  it("reports positive capabilities against a permissive mock bastion", async () => {
    const clockMs = 60_000;
    const bastion = await startMockBastion({
      allowSftp: true,
      allowTcpForwardIn: true,
      allowTcpForwardOut: true,
      nowMs: () => clockMs,
    });
    handles.push(bastion);

    const report = await probeSshBastionCapabilities({
      target: parseSshBastionTarget(`${EXPECTED_USER}@127.0.0.1:${bastion.port}`),
      privateKey: bastion.clientPrivateKey,
      expectedHostKeyFingerprintSha256: bastion.hostKeyFingerprintSha256,
      totpDispenser: new TotpDispenser(parseTotpInput(TEST_OTP_URI), {
        now: () => clockMs,
        minRemainingMs: 1500,
      }),
    });

    expect(report.exec.allowed).toBe(true);
    expect(report.exec.binaryClean).toBe(true);
    expect(report.exec.rttMs).not.toBeNull();
    expect(report.maxConcurrentChannels).toEqual({ tested: 8, succeeded: 8 });
    expect(report.shellPty.allowed).toBe(true);
    expect(report.shellPty.directShell).toBe(true);
    expect(report.sftp).toEqual({
      allowed: true,
      realpathHome: "/home/ubuntu",
      error: null,
    });
    expect(report.portForwarding.localToRemote.allowed).toBe(true);
    expect(report.portForwarding.remoteToLocal).toEqual({
      allowed: true,
      boundPort: 41234,
      error: null,
    });
    expect(report.remoteSystem?.os).toBe("Linux");
    expect(report.remoteSystem?.fuse.devFuseReadWrite).toBe(true);
    expect(report.remoteSystem?.fuse.unshareUserMountNs).toBe(true);
    expect(report.remoteSystem?.fuse.yamaPtraceScope).toBe("1");
    expect(report.remoteSystem?.tools.claude).toBe("/usr/local/bin/claude");
    expect(report.remoteSystem?.tools.codex).toBeNull();
    expect(report.remoteSystem?.tools.agy).toBe("/home/ubuntu/.local/bin/agy");
    expect(report.remoteSystem?.tools.bun).toBe("/home/ubuntu/.bun/bin/bun");
    const sysProbeCmd = bastion.getSeenExecCommands().find((cmd) => cmd.includes("OS=$(uname -s"));
    expect(sysProbeCmd).toBeDefined();
    expect(sysProbeCmd).toContain("sh|bash|zsh|dash|ash|ksh");
    expect(sysProbeCmd).toContain("__rps__");
    expect(sysProbeCmd).toContain("__rpe__");
    expect(sysProbeCmd?.match(/-lic\b/gu)).toHaveLength(1);
    expect(sysProbeCmd).toContain("IFS=:");
  });

  it("includes agy and bun in PROBE_TOOLS, validates POSIX SHELL whitelist with single-shot sentinel login PATH capture, and maps empty TOOL_AGY to null", async () => {
    expect(PROBE_TOOLS).toContain("agy");
    expect(PROBE_TOOLS).toContain("bun");
    expect(SYSTEM_PROBE_SCRIPT).toContain("${_SB##*/}");
    expect(SYSTEM_PROBE_SCRIPT).toContain("sh|bash|zsh|dash|ash|ksh");
    expect(SYSTEM_PROBE_SCRIPT).toContain("/bin/bash");
    expect(SYSTEM_PROBE_SCRIPT).toContain("/bin/sh");
    expect(SYSTEM_PROBE_SCRIPT).toContain("__rps__");
    expect(SYSTEM_PROBE_SCRIPT).toContain("__rpe__");
    expect(SYSTEM_PROBE_SCRIPT).toContain("-lc");
    expect(SYSTEM_PROBE_SCRIPT.match(/-lic\b/gu)).toHaveLength(1);
    expect(SYSTEM_PROBE_SCRIPT).toContain("</dev/null");
    expect(SYSTEM_PROBE_SCRIPT).toContain("IFS=:");
    expect(SYSTEM_PROBE_SCRIPT).toContain("$_LP:$PATH");
    expect(SYSTEM_PROBE_SCRIPT).toContain('/*) _d="${_d%/}"');
    expect(SYSTEM_PROBE_SCRIPT).toContain('[ -f "$_p" ] && [ -x "$_p" ]');
    expect(SYSTEM_PROBE_SCRIPT).not.toMatch(/paseo/iu);

    const clockMs = 1_880_000_000_000;
    const bastion = await startMockBastion({
      allowSftp: false,
      allowTcpForwardIn: false,
      allowTcpForwardOut: false,
      emptyAgyTool: true,
      nowMs: () => clockMs,
    });
    handles.push(bastion);

    const report = await probeSshBastionCapabilities({
      target: parseSshBastionTarget(`${EXPECTED_USER}@127.0.0.1:${bastion.port}`),
      privateKey: bastion.clientPrivateKey,
      expectedHostKeyFingerprintSha256: bastion.hostKeyFingerprintSha256,
      totpDispenser: new TotpDispenser(parseTotpInput(TEST_OTP_URI), {
        now: () => clockMs,
        minRemainingMs: 1500,
      }),
    });
    expect(report.remoteSystem?.tools.agy).toBeNull();
    expect(report.remoteSystem?.tools.bun).toBe("/home/ubuntu/.bun/bin/bun");
  });

  it("detects restricted bastion policies (no SFTP, no -L/-R forwarding) without hanging", async () => {
    const clockMs = 90_000;
    const bastion = await startMockBastion({
      allowSftp: false,
      allowTcpForwardIn: false,
      allowTcpForwardOut: false,
      nowMs: () => clockMs,
    });
    handles.push(bastion);

    const report = await probeSshBastionCapabilities({
      target: parseSshBastionTarget(`${EXPECTED_USER}@127.0.0.1:${bastion.port}`),
      privateKey: bastion.clientPrivateKey,
      expectedHostKeyFingerprintSha256: bastion.hostKeyFingerprintSha256,
      totpDispenser: new TotpDispenser(parseTotpInput(TEST_OTP_URI), {
        now: () => clockMs,
        minRemainingMs: 1500,
      }),
    });

    expect(report.exec.allowed).toBe(true);
    expect(report.shellPty.allowed).toBe(true);
    expect(report.shellPty.directShell).toBe(true);
    expect(report.sftp.allowed).toBe(false);
    expect(report.portForwarding.localToRemote.allowed).toBe(false);
    expect(report.portForwarding.remoteToLocal.allowed).toBe(false);
    expect(report.portForwarding.remoteToLocal.boundPort).toBeNull();
  });

  it("authenticates via multi-key SSH agent -> partialSuccess -> bare 'Code:' OTP prompt", async () => {
    const clockMs = 120_000;
    const bastion = await startMockBastion({
      allowSftp: true,
      allowTcpForwardIn: true,
      allowTcpForwardOut: true,
      otpPrompt: "Code: ",
      nowMs: () => clockMs,
    });
    handles.push(bastion);

    const wrongKey = sshUtils.parseKey(generateKeyPair().privateKey);
    const validKey = sshUtils.parseKey(bastion.clientPrivateKey);
    const extraKey = sshUtils.parseKey(generateKeyPair().privateKey);
    if (wrongKey instanceof Error) throw wrongKey;
    if (validKey instanceof Error) throw validKey;
    if (extraKey instanceof Error) throw extraKey;

    const triedSigns: string[] = [];
    const keyedEntries: Array<{ label: string; key: ParsedKey }> = [
      { label: "wrong", key: wrongKey },
      { label: "valid", key: validKey },
      { label: "extra", key: extraKey },
    ];

    class InMemoryMultiKeyAgent extends BaseAgent<ParsedKey> {
      override getIdentities(cb: IdentityCallback<ParsedKey>): void {
        cb(
          undefined,
          keyedEntries.map((entry) => entry.key),
        );
      }

      override sign(
        pubKey: ParsedKey,
        data: Buffer,
        optionsOrCb: SigningRequestOptions | SignCallback,
        maybeCb?: SignCallback,
      ): void {
        const cb = typeof optionsOrCb === "function" ? optionsOrCb : maybeCb!;
        const match = keyedEntries.find((entry) => entry.key === pubKey);
        triedSigns.push(match?.label ?? "unknown");
        const sig = pubKey.sign(data);
        if (sig instanceof Error) {
          cb(sig);
          return;
        }
        cb(undefined, sig);
      }
    }

    const client = await SshMultiplexedClient.connect({
      target: parseSshBastionTarget(`${EXPECTED_USER}@127.0.0.1:${bastion.port}`),
      agent: new InMemoryMultiKeyAgent(),
      expectedHostKeyFingerprintSha256: bastion.hostKeyFingerprintSha256,
      totpDispenser: new TotpDispenser(parseTotpInput(TEST_OTP_URI), {
        now: () => clockMs,
        minRemainingMs: 1500,
      }),
    });

    expect(triedSigns).toEqual(["valid"]);
    expect(client.authSteps).toEqual([
      { method: "agent", outcome: "attempted", detail: "key#1" },
      { method: "agent", outcome: "failed", detail: "key#1:rejected" },
      { method: "agent", outcome: "attempted", detail: "key#2" },
      { method: "agent", outcome: "partial_success", detail: "key#2:pk_ok" },
      {
        method: "keyboard-interactive",
        outcome: "prompted",
        detail: 'otp(prompt="Code:")',
      },
      { method: "keyboard-interactive", outcome: "accepted" },
    ]);
    await client.close();
  });

  it("matches encrypted PPK publicBlob strictly against agent identities and errors when absent", async () => {
    const clockMs = 150_000;
    const bastion = await startMockBastion({
      allowSftp: true,
      allowTcpForwardIn: true,
      allowTcpForwardOut: true,
      nowMs: () => clockMs,
    });
    handles.push(bastion);

    const wrongKey = sshUtils.parseKey(generateKeyPair().privateKey);
    const validKey = sshUtils.parseKey(bastion.clientPrivateKey);
    if (wrongKey instanceof Error) throw wrongKey;
    if (validKey instanceof Error) throw validKey;

    const buildStubEncryptedPpk = (pubBlob: Buffer): string => {
      const pubB64 = pubBlob.toString("base64");
      return [
        "PuTTY-User-Key-File-3: ssh-ed25519",
        "Encryption: aes256-cbc",
        "Comment: stub",
        "Public-Lines: 1",
        pubB64,
        "Key-Derivation: Argon2id",
        "Argon2-Memory: 8192",
        "Argon2-Passes: 1",
        "Argon2-Parallelism: 1",
        "Argon2-Salt: 00000000000000000000000000000000",
        "Private-Lines: 1",
        Buffer.alloc(32, 0).toString("base64"),
        "Private-MAC: 00",
        "",
      ].join("\n");
    };

    const makeAgent = (keys: ParsedKey[], triedSigns: string[]) => {
      class StubAgent extends BaseAgent<ParsedKey> {
        override getIdentities(cb: IdentityCallback<ParsedKey>): void {
          cb(undefined, keys);
        }
        override sign(
          pubKey: ParsedKey,
          data: Buffer,
          optionsOrCb: SigningRequestOptions | SignCallback,
          maybeCb?: SignCallback,
        ): void {
          const cb = typeof optionsOrCb === "function" ? optionsOrCb : maybeCb!;
          triedSigns.push(pubKey === validKey ? "valid" : "wrong");
          const sig = pubKey.sign(data);
          if (sig instanceof Error) {
            cb(sig);
            return;
          }
          cb(undefined, sig);
        }
      }
      return new StubAgent();
    };

    const target = parseSshBastionTarget(`${EXPECTED_USER}@127.0.0.1:${bastion.port}`);
    const ppk = buildStubEncryptedPpk(validKey.getPublicSSH());
    const triedSigns: string[] = [];

    const client = await SshMultiplexedClient.connect({
      target,
      privateKey: ppk,
      agent: makeAgent([wrongKey, validKey], triedSigns),
      expectedHostKeyFingerprintSha256: bastion.hostKeyFingerprintSha256,
      totpDispenser: new TotpDispenser(parseTotpInput(TEST_OTP_URI), {
        now: () => clockMs,
        minRemainingMs: 1500,
      }),
    });
    // Must jump straight to matching key without trying unrelated wrongKey.
    expect(triedSigns).toEqual(["valid"]);
    expect(client.authSteps[0]).toEqual({
      method: "agent",
      outcome: "attempted",
      detail: "key#1",
    });
    await client.close();

    await expect(
      SshMultiplexedClient.connect({
        target,
        privateKey: ppk,
        agent: makeAgent([wrongKey], []),
        expectedHostKeyFingerprintSha256: bastion.hostKeyFingerprintSha256,
      }),
    ).rejects.toThrow(PuTTYKeyError);
  });

  it("distinguishes forwardOut CONNECT_FAILED Connection refused from administratively prohibited", async () => {
    const clockMs = 1_760_000_000_000;
    const refusedBastion = await startMockBastion({
      allowSftp: false,
      allowTcpForwardIn: false,
      allowTcpForwardOut: false,
      tcpForwardOutFailure: {
        reason: 2,
        description: "ssh: rejected: connect failed (Connection refused)",
      },
      nowMs: () => clockMs,
    });
    const prohibitedBastion = await startMockBastion({
      allowSftp: false,
      allowTcpForwardIn: false,
      allowTcpForwardOut: false,
      tcpForwardOutFailure: {
        reason: 1,
        description: "administratively prohibited",
      },
      nowMs: () => clockMs,
    });
    handles.push(refusedBastion, prohibitedBastion);

    const refusedReport = await probeSshBastionCapabilities({
      target: parseSshBastionTarget(`${EXPECTED_USER}@127.0.0.1:${refusedBastion.port}`),
      privateKey: refusedBastion.clientPrivateKey,
      expectedHostKeyFingerprintSha256: refusedBastion.hostKeyFingerprintSha256,
      totpDispenser: new TotpDispenser(parseTotpInput(TEST_OTP_URI), {
        now: () => clockMs,
        minRemainingMs: 1500,
      }),
    });
    expect(refusedReport.portForwarding.localToRemote.allowed).toBe(true);
    expect(refusedReport.portForwarding.localToRemote.detail).toContain("Connection refused");

    const prohibitedReport = await probeSshBastionCapabilities({
      target: parseSshBastionTarget(`${EXPECTED_USER}@127.0.0.1:${prohibitedBastion.port}`),
      privateKey: prohibitedBastion.clientPrivateKey,
      expectedHostKeyFingerprintSha256: prohibitedBastion.hostKeyFingerprintSha256,
      totpDispenser: new TotpDispenser(parseTotpInput(TEST_OTP_URI), {
        now: () => clockMs,
        minRemainingMs: 1500,
      }),
    });
    expect(prohibitedReport.portForwarding.localToRemote.allowed).toBe(false);
  });

  it("fails closed on missing, empty, or mismatched host key fingerprint before sending credentials", async () => {
    const clockMs = 1_800_000_000_000;
    const bastion = await startMockBastion({
      allowSftp: false,
      allowTcpForwardIn: false,
      allowTcpForwardOut: false,
      nowMs: () => clockMs,
    });
    handles.push(bastion);
    const target = parseSshBastionTarget(`${EXPECTED_USER}@127.0.0.1:${bastion.port}`);

    await expect(
      SshMultiplexedClient.connect({
        target,
        privateKey: bastion.clientPrivateKey,
      }),
    ).rejects.toThrow(/host key/iu);

    await expect(
      SshMultiplexedClient.connect({
        target,
        privateKey: bastion.clientPrivateKey,
        expectedHostKeyFingerprintSha256: "   ",
      }),
    ).rejects.toThrow(/host key/iu);

    await expect(
      SshMultiplexedClient.connect({
        target,
        privateKey: bastion.clientPrivateKey,
        expectedHostKeyFingerprintSha256: "SHA256:wrongfingerprintvalue00000000000000000000",
      }),
    ).rejects.toThrow(/host key|handshake/iu);

    await expect(
      SshMultiplexedClient.connect({
        target,
        privateKey: bastion.clientPrivateKey,
        onVerifyHostKey: () => false,
      }),
    ).rejects.toThrow(/host key|handshake/iu);

    expect(bastion.getAuthAttemptCount()).toBe(0);
  });

  it("sends password + otp rather than OTP alone for combined 'Password + OTP:' prompt", async () => {
    const clockMs = 1_810_000_000_000;
    const bastion = await startMockBastion({
      allowSftp: false,
      allowTcpForwardIn: false,
      allowTcpForwardOut: false,
      combinedPasswordOtp: { password: "pw-value", prompt: "Password + OTP:" },
      nowMs: () => clockMs,
    });
    handles.push(bastion);

    const client = await SshMultiplexedClient.connect({
      target: parseSshBastionTarget(`${EXPECTED_USER}@127.0.0.1:${bastion.port}`),
      expectedHostKeyFingerprintSha256: bastion.hostKeyFingerprintSha256,
      password: "pw-value",
      totpDispenser: new TotpDispenser(parseTotpInput(TEST_OTP_URI), {
        now: () => clockMs,
        minRemainingMs: 1500,
      }),
    });
    expect(bastion.acceptedAuthSequences).toEqual([["keyboard-interactive:combined-accepted"]]);
    await client.close();
  });

  it("aborts infinite partial_success server at retry cap without looping", async () => {
    let clockMs = 1_820_000_000_000;
    const bastion = await startMockBastion({
      allowSftp: false,
      allowTcpForwardIn: false,
      allowTcpForwardOut: false,
      infinitePartialSuccess: true,
      nowMs: () => clockMs,
    });
    handles.push(bastion);

    await expect(
      SshMultiplexedClient.connect({
        target: parseSshBastionTarget(`${EXPECTED_USER}@127.0.0.1:${bastion.port}`),
        expectedHostKeyFingerprintSha256: bastion.hostKeyFingerprintSha256,
        password: "secret",
        totpDispenser: new TotpDispenser(parseTotpInput(TEST_OTP_URI), {
          now: () => clockMs,
          sleep: async (ms) => {
            clockMs += ms;
          },
          minRemainingMs: 1500,
        }),
        readyTimeoutMs: 4000,
      }),
    ).rejects.toThrow(/auth|retry|remaining|partial/iu);

    expect(bastion.getAuthAttemptCount()).toBeLessThanOrEqual(16);
  });

  it("sends cancel-tcpip-forward (unforwardIn) during client.close() before marking closed", async () => {
    const clockMs = 1_830_000_000_000;
    const bastion = await startMockBastion({
      allowSftp: false,
      allowTcpForwardIn: true,
      allowTcpForwardOut: false,
      nowMs: () => clockMs,
    });
    handles.push(bastion);

    const client = await SshMultiplexedClient.connect({
      target: parseSshBastionTarget(`${EXPECTED_USER}@127.0.0.1:${bastion.port}`),
      privateKey: bastion.clientPrivateKey,
      expectedHostKeyFingerprintSha256: bastion.hostKeyFingerprintSha256,
      totpDispenser: new TotpDispenser(parseTotpInput(TEST_OTP_URI), {
        now: () => clockMs,
        minRemainingMs: 1500,
      }),
    });
    const fwd = await client.forwardIn("127.0.0.1", 0);
    expect(fwd.port).toBe(41234);

    // Intentionally do NOT call fwd.close() first.
    await client.close();
    expect(bastion.cancelForwardRequests).toEqual([{ bindAddr: "127.0.0.1", bindPort: 41234 }]);
  });

  it("does not false-pass probeShellPty or collectRemoteSystemViaPty on an echo-only PTY", async () => {
    const clockMs = 1_840_000_000_000;
    const bastion = await startMockBastion({
      allowSftp: false,
      allowTcpForwardIn: false,
      allowTcpForwardOut: false,
      echoOnlyPty: true,
      nowMs: () => clockMs,
    });
    handles.push(bastion);

    const report = await probeSshBastionCapabilities({
      target: parseSshBastionTarget(`${EXPECTED_USER}@127.0.0.1:${bastion.port}`),
      privateKey: bastion.clientPrivateKey,
      expectedHostKeyFingerprintSha256: bastion.hostKeyFingerprintSha256,
      totpDispenser: new TotpDispenser(parseTotpInput(TEST_OTP_URI), {
        now: () => clockMs,
        minRemainingMs: 1500,
      }),
    });

    expect(report.shellPty.directShell).toBe(false);
    expect(report.remoteSystem).toBeNull();
  });

  it("classifies forwardOut reason=4 (RESOURCE_SHORTAGE) and unexpected failures as allowed=false", async () => {
    const clockMs = 1_850_000_000_000;
    const shortageBastion = await startMockBastion({
      allowSftp: false,
      allowTcpForwardIn: false,
      allowTcpForwardOut: false,
      tcpForwardOutFailure: {
        reason: 4,
        description: "resource shortage",
      },
      nowMs: () => clockMs,
    });
    const unexpectedBastion = await startMockBastion({
      allowSftp: false,
      allowTcpForwardIn: false,
      allowTcpForwardOut: false,
      tcpForwardOutFailure: {
        reason: 99,
        description: "unexpected internal failure",
      },
      nowMs: () => clockMs,
    });
    handles.push(shortageBastion, unexpectedBastion);

    const shortageReport = await probeSshBastionCapabilities({
      target: parseSshBastionTarget(`${EXPECTED_USER}@127.0.0.1:${shortageBastion.port}`),
      privateKey: shortageBastion.clientPrivateKey,
      expectedHostKeyFingerprintSha256: shortageBastion.hostKeyFingerprintSha256,
      totpDispenser: new TotpDispenser(parseTotpInput(TEST_OTP_URI), {
        now: () => clockMs,
        minRemainingMs: 1500,
      }),
    });
    expect(shortageReport.portForwarding.localToRemote.allowed).toBe(false);

    const unexpectedReport = await probeSshBastionCapabilities({
      target: parseSshBastionTarget(`${EXPECTED_USER}@127.0.0.1:${unexpectedBastion.port}`),
      privateKey: unexpectedBastion.clientPrivateKey,
      expectedHostKeyFingerprintSha256: unexpectedBastion.hostKeyFingerprintSha256,
      totpDispenser: new TotpDispenser(parseTotpInput(TEST_OTP_URI), {
        now: () => clockMs,
        minRemainingMs: 1500,
      }),
    });
    expect(unexpectedReport.portForwarding.localToRemote.allowed).toBe(false);
  });

  it("times out cleanly when SFTP realpath hangs", { timeout: 18_000 }, async () => {
    const clockMs = 1_860_000_000_000;
    const bastion = await startMockBastion({
      allowSftp: true,
      hangSftpRealpath: true,
      allowTcpForwardIn: false,
      allowTcpForwardOut: false,
      nowMs: () => clockMs,
    });
    handles.push(bastion);

    const report = await probeSshBastionCapabilities({
      target: parseSshBastionTarget(`${EXPECTED_USER}@127.0.0.1:${bastion.port}`),
      privateKey: bastion.clientPrivateKey,
      expectedHostKeyFingerprintSha256: bastion.hostKeyFingerprintSha256,
      totpDispenser: new TotpDispenser(parseTotpInput(TEST_OTP_URI), {
        now: () => clockMs,
        minRemainingMs: 1500,
      }),
    });

    expect(report.sftp.allowed).toBe(true);
    expect(report.sftp.realpathHome).toBeNull();
    expect(report.sftp.error).toMatch(/timed out/iu);
  });

  it("truncates execCommand output at maxOutputBytes and closes hung channel on timeoutMs", async () => {
    const clockMs = 1_870_000_000_000;
    const bastion = await startMockBastion({
      allowSftp: false,
      allowTcpForwardIn: false,
      allowTcpForwardOut: false,
      nowMs: () => clockMs,
    });
    handles.push(bastion);

    const client = await SshMultiplexedClient.connect({
      target: parseSshBastionTarget(`${EXPECTED_USER}@127.0.0.1:${bastion.port}`),
      privateKey: bastion.clientPrivateKey,
      expectedHostKeyFingerprintSha256: bastion.hostKeyFingerprintSha256,
      totpDispenser: new TotpDispenser(parseTotpInput(TEST_OTP_URI), {
        now: () => clockMs,
        minRemainingMs: 1500,
      }),
    });

    const capped = await client.execCommand("printf 'repeat-200'", { maxOutputBytes: 64 });
    expect(capped.truncated).toBe(true);
    expect(capped.stdoutBytes.length).toBe(64);
    expect(capped.stdout).toBe("X".repeat(64));
    expect(capped.exitCode).toBe(0);

    await expect(client.execCommand("sleep 60", { timeoutMs: 120 })).rejects.toThrow(/timed out/iu);
    await new Promise<void>((resolve) => setTimeout(resolve, 60));
    expect(bastion.getHungExecClosedCount()).toBe(1);

    const after = await client.execCommand("printf 'ok'");
    expect(after.stdout).toBe("ok");
    await client.close();
  });

  it("waits for next TOTP window before TCP readyTimeout and aborts cleanly via signal (MF-3)", async () => {
    let clockMs = 10_000;
    const bastion = await startMockBastion({
      allowSftp: false,
      allowTcpForwardIn: false,
      allowTcpForwardOut: false,
      nowMs: () => clockMs,
    });
    handles.push(bastion);

    const dispenser = new TotpDispenser(parseTotpInput(TEST_OTP_URI), {
      now: () => clockMs,
      sleep: async (ms) => {
        await new Promise<void>((resolve) => setTimeout(resolve, 400));
        clockMs += ms;
      },
      minRemainingMs: 1500,
    });
    const target = parseSshBastionTarget(`${EXPECTED_USER}@127.0.0.1:${bastion.port}`);

    const first = await SshMultiplexedClient.connect({
      target,
      privateKey: bastion.clientPrivateKey,
      totpDispenser: dispenser,
      expectedHostKeyFingerprintSha256: bastion.hostKeyFingerprintSha256,
      readyTimeoutMs: 250,
    });
    await first.close();

    // Window 0 is already used; 400ms wait exceeds readyTimeoutMs=250ms, so it MUST happen pre-TCP.
    clockMs = 10_500;
    const second = await SshMultiplexedClient.connect({
      target,
      privateKey: bastion.clientPrivateKey,
      totpDispenser: dispenser,
      expectedHostKeyFingerprintSha256: bastion.hostKeyFingerprintSha256,
      readyTimeoutMs: 250,
    });
    expect(clockMs).toBe(30_000);
    await second.close();

    // Aborting during pre-TCP wait rejects promptly with zero extra auth attempts.
    const authAttemptsBeforeAbort = bastion.getAuthAttemptCount();
    const ac = new AbortController();
    setTimeout(() => ac.abort(), 30);
    await expect(
      SshMultiplexedClient.connect({
        target,
        privateKey: bastion.clientPrivateKey,
        totpDispenser: dispenser,
        expectedHostKeyFingerprintSha256: bastion.hostKeyFingerprintSha256,
        readyTimeoutMs: 250,
        signal: ac.signal,
      } as Parameters<typeof SshMultiplexedClient.connect>[0]),
    ).rejects.toThrow();
    expect(bastion.getAuthAttemptCount()).toBe(authAttemptsBeforeAbort);
  });
});
