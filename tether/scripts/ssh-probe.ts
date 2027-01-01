import { readFile } from "node:fs/promises";
import { discoverDefaultSshAgentPath } from "../host/src/transport/connection.js";
import { probeSshBastionCapabilities } from "../host/src/transport/probe.js";
import { parseSshBastionTarget } from "../host/src/auth/target.js";
import { parseTotpInput, TotpDispenser } from "../host/src/auth/totp.js";

interface CliArgs {
  target?: string;
  keyPath?: string;
  passphrase?: string;
  password?: string;
  passwordAppendOtp: boolean;
  otp?: string;
  hostKeyFingerprint?: string;
  tofu: boolean;
  useAgent: boolean;
  json: boolean;
}

const VALUE_FLAG_MAP: ReadonlyMap<
  string,
  "target" | "keyPath" | "passphrase" | "password" | "otp" | "hostKeyFingerprint"
> = new Map([
  ["--target", "target"],
  ["--key", "keyPath"],
  ["--passphrase", "passphrase"],
  ["--password", "password"],
  ["--otp", "otp"],
  ["--host-key-fingerprint", "hostKeyFingerprint"],
]);

const BOOLEAN_FLAG_MAP: ReadonlyMap<string, "passwordAppendOtp" | "tofu" | "useAgent" | "json"> =
  new Map([
    ["--password-append-otp", "passwordAppendOtp"],
    ["--tofu", "tofu"],
    ["--agent", "useAgent"],
    ["--json", "json"],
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

function printHumanSummary(report: Awaited<ReturnType<typeof probeSshBastionCapabilities>>): void {
  console.log(`Target: ${report.target.username}@${report.target.host}:${report.target.port}`);
  console.log(
    `Auth: connected in ${report.auth.connectLatencyMs}ms, hostKey=${report.auth.hostKeyFingerprintSha256 ?? "none"}`,
  );
  console.log(
    `Auth steps: ${report.auth.steps.map((s) => `${s.method}:${s.outcome}${s.detail ? `(${s.detail})` : ""}`).join(" -> ")}`,
  );
  console.log(
    `Exec: allowed=${report.exec.allowed}, binaryClean=${report.exec.binaryClean}, rttMs=${JSON.stringify(report.exec.rttMs)}${report.exec.error ? `, error=${report.exec.error}` : ""}`,
  );
  console.log(
    `Concurrent exec channels: ${report.maxConcurrentChannels.succeeded}/${report.maxConcurrentChannels.tested}`,
  );
  console.log(
    `Shell PTY: allowed=${report.shellPty.allowed}, directShell=${report.shellPty.directShell}${report.shellPty.error ? `, error=${report.shellPty.error}` : ""}`,
  );
  console.log(
    `SFTP: allowed=${report.sftp.allowed}, home=${report.sftp.realpathHome ?? "none"}${report.sftp.error ? `, error=${report.sftp.error}` : ""}`,
  );
  console.log(
    `Forward -L (direct-tcpip): allowed=${report.portForwarding.localToRemote.allowed} (${report.portForwarding.localToRemote.detail ?? ""})`,
  );
  console.log(
    `Forward -R (tcpip-forward): allowed=${report.portForwarding.remoteToLocal.allowed}${report.portForwarding.remoteToLocal.error ? ` (${report.portForwarding.remoteToLocal.error})` : ""}`,
  );
  if (report.remoteSystem) {
    console.log(
      `Remote OS: ${report.remoteSystem.os ?? "?"} ${report.remoteSystem.arch ?? "?"} (${report.remoteSystem.kernel ?? "?"}), shell=${report.remoteSystem.shell ?? "?"}`,
    );
    console.log(`FUSE readiness: ${JSON.stringify(report.remoteSystem.fuse)}`);
    console.log(`Tools: ${JSON.stringify(report.remoteSystem.tools)}`);
  }
}

async function main(): Promise<void> {
  const args = parseCliArgs(process.argv.slice(2));
  if (!args.target) {
    throw new Error("Missing --target <user@host[:port]> (or EXT_SSH_TARGET environment variable)");
  }
  const target = parseSshBastionTarget(args.target);
  let privateKey: Buffer | undefined;
  let useAgent = args.useAgent;
  if (args.keyPath) {
    try {
      privateKey = await readFile(args.keyPath);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "ENOENT") {
        const discoveredAgent = await discoverDefaultSshAgentPath();
        if (args.useAgent || discoveredAgent) {
          console.error(
            `Key file not found at ${args.keyPath}; falling back to discovered SSH agent`,
          );
          useAgent = true;
        } else {
          throw error;
        }
      } else {
        throw error;
      }
    }
  }
  const totpDispenser = args.otp
    ? new TotpDispenser(parseTotpInput(args.otp, { accountHint: target.username }))
    : undefined;

  const report = await probeSshBastionCapabilities({
    target,
    privateKey,
    passphrase: args.passphrase,
    password: args.password,
    passwordAppendOtp: args.passwordAppendOtp,
    totpDispenser,
    expectedHostKeyFingerprintSha256: args.hostKeyFingerprint,
    ...(args.tofu && !args.hostKeyFingerprint
      ? {
          onVerifyHostKey: (fingerprint: string) => {
            console.error(`[TOFU] Accepting host key ${fingerprint}`);
            return true;
          },
        }
      : {}),
    useAgent,
  });

  if (args.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    printHumanSummary(report);
  }
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
});
