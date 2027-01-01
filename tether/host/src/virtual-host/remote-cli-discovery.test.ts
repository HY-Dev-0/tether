import { describe, expect, it } from "vitest";
import type {
  RtmuxExecRequest,
  RtmuxExecResponse,
  RtmuxHelloResponse,
} from "../transport/mux-client.js";
import {
  DEFAULT_REMOTE_CLI_PROBE_TIMEOUT_MS,
  DEFAULT_REMOTE_PROVIDER_BINARIES,
  inspectRemoteCli,
  inspectRemoteProviders,
  MAX_REMOTE_CLI_VERSION_OUTPUT_BYTES,
  normalizeRemoteProviderEntry,
  normalizeRemoteProviderSettingsMap,
  type RemoteCliExecRuntime,
} from "./remote-cli-discovery.js";

interface MockExecCall {
  readonly req: RtmuxExecRequest;
}

function makeExecResponse(overrides: Partial<RtmuxExecResponse> = {}): RtmuxExecResponse {
  return {
    exitCode: 0,
    stdout: Buffer.alloc(0),
    stderr: Buffer.alloc(0),
    timedOut: false,
    error: null,
    ...overrides,
  };
}

function createMockRuntime(
  handler: (req: RtmuxExecRequest) => RtmuxExecResponse | Promise<RtmuxExecResponse>,
  helloOverrides: Partial<RtmuxHelloResponse> | null = {},
): {
  runtime: RemoteCliExecRuntime;
  calls: MockExecCall[];
} {
  const calls: MockExecCall[] = [];
  const defaultHello: RtmuxHelloResponse = {
    daemonVersion: "0.1.0",
    protocolVersion: 1,
    os: "linux",
    arch: "x86_64",
    uid: 1000,
    homeDir: "/home/ubuntu",
    hydratedPath: "/home/ubuntu/.bun/bin:/home/ubuntu/.local/bin:/usr/local/bin:/usr/bin",
    cipherSelected: "aegis-128l",
  };
  const helloInfo = helloOverrides === null ? null : { ...defaultHello, ...helloOverrides };
  return {
    calls,
    runtime: {
      getHelloInfo: () => helloInfo,
      exec: async (req) => {
        calls.push({ req });
        return handler(req);
      },
    },
  };
}

describe("remote-cli-discovery", () => {
  it("resolves bare binary via hydrated login PATH, runs --version with 2000ms timeout, strips ANSI, and handles empty output", async () => {
    expect(DEFAULT_REMOTE_CLI_PROBE_TIMEOUT_MS).toBe(2000);
    expect(MAX_REMOTE_CLI_VERSION_OUTPUT_BYTES).toBe(64 * 1024);

    // 1. stdout with ANSI escapes and trailing lines -> picks first non-empty stripped line
    const mock1 = createMockRuntime((req) => {
      if (req.command === "/bin/sh") {
        return makeExecResponse({ stdout: Buffer.from("/home/ubuntu/.bun/bin/claude\n") });
      }
      return makeExecResponse({
        stdout: Buffer.from("\n\u001b[32mclaude 2.1.4\u001b[0m\nextra line\n"),
      });
    });
    const res1 = await inspectRemoteCli(mock1.runtime, { defaultBinary: "claude" });
    expect(res1).toEqual({
      status: "installed",
      resolvedPath: "/home/ubuntu/.bun/bin/claude",
      version: "claude 2.1.4",
    });
    expect(mock1.calls).toHaveLength(2);
    expect(mock1.calls[0]?.req.command).toBe("/bin/sh");
    expect(mock1.calls[0]?.req.args?.[0]).toBe("-c");
    expect(mock1.calls[0]?.req.args?.[1]).toContain("IFS=:");
    expect(mock1.calls[0]?.req.args?.[1]).toContain("$PATH");
    expect(mock1.calls[0]?.req.args?.[1]).toContain("/*");
    expect(mock1.calls[0]?.req.args?.[1]).toContain('[ -f "$p" ] && [ -x "$p" ]');
    expect(mock1.calls[0]?.req.args?.at(-1)).toBe("claude");
    expect(mock1.calls[0]?.req.env?.PATH).toBe(
      "/home/ubuntu/.bun/bin:/home/ubuntu/.local/bin:/usr/local/bin:/usr/bin",
    );
    expect(mock1.calls[0]?.req.timeoutMs).toBe(2000);
    expect(mock1.calls[1]?.req.command).toBe("/home/ubuntu/.bun/bin/claude");
    expect(mock1.calls[1]?.req.args).toEqual(["--version"]);
    expect(mock1.calls[1]?.req.timeoutMs).toBe(2000);

    // 2. Empty stdout falls back to stderr
    const mock2 = createMockRuntime((req) => {
      if (req.command === "/bin/sh") {
        return makeExecResponse({ stdout: Buffer.from("/usr/local/bin/codex\n") });
      }
      return makeExecResponse({
        stdout: Buffer.from("   \n"),
        stderr: Buffer.from("\u001b[33mcodex-cli 0.9.1\u001b[0m\nbuild info\n"),
      });
    });
    expect(await inspectRemoteCli(mock2.runtime, { defaultBinary: "codex" })).toEqual({
      status: "installed",
      resolvedPath: "/usr/local/bin/codex",
      version: "codex-cli 0.9.1",
    });

    // 3. Exit 0 with empty stdout and stderr omits version field
    const mock3 = createMockRuntime((req) => {
      if (req.command === "/bin/sh") {
        return makeExecResponse({ stdout: Buffer.from("/usr/bin/pi\n") });
      }
      return makeExecResponse({ exitCode: 0, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0) });
    });
    const res3 = await inspectRemoteCli(mock3.runtime, { defaultBinary: "pi" });
    expect(res3).toEqual({ status: "installed", resolvedPath: "/usr/bin/pi" });
    expect("version" in res3).toBe(false);
  });

  it("supports string, string[], replace, append command overrides, env/unsetEnv, PASEO scrubbing, and ~ expansion", async () => {
    // string command + extra args + env/unsetEnv + PASEO_* scrubbing
    const mockStr = createMockRuntime(() =>
      makeExecResponse({ stdout: Buffer.from("custom 1.0.0\n") }),
    );
    const resStr = await inspectRemoteCli(mockStr.runtime, {
      defaultBinary: "claude",
      runtimeSettings: {
        command: "/opt/bin/claude",
        args: ["--extra"],
        env: {
          PATH: "/opt/bin:/usr/bin",
          CUSTOM_FLAG: "1",
          PASEO_AGENT_ID: "ag_secret",
          LEAK_VAL: "/tmp/.paseo/data",
        },
        unsetEnv: ["OLD_VAR"],
      },
    });
    expect(resStr).toEqual({
      status: "installed",
      resolvedPath: "/opt/bin/claude",
      version: "custom 1.0.0",
    });
    expect(mockStr.calls).toHaveLength(1);
    expect(mockStr.calls[0]?.req.command).toBe("/opt/bin/claude");
    expect(mockStr.calls[0]?.req.args).toEqual(["--extra", "--version"]);
    expect(mockStr.calls[0]?.req.env).toEqual({
      PATH: "/opt/bin:/usr/bin",
      CUSTOM_FLAG: "1",
    });
    expect(mockStr.calls[0]?.req.envRemove).toEqual(["OLD_VAR"]);

    // string[] command override
    const mockArr = createMockRuntime(() => makeExecResponse({ stdout: Buffer.from("arr 2.0\n") }));
    const resArr = await inspectRemoteCli(mockArr.runtime, {
      defaultBinary: "claude",
      runtimeSettings: { command: ["/opt/bin/claude", "--flag"] },
    });
    expect(resArr).toEqual({
      status: "installed",
      resolvedPath: "/opt/bin/claude",
      version: "arr 2.0",
    });
    expect(mockArr.calls[0]?.req.args).toEqual(["--flag", "--version"]);

    // { mode: "replace", argv }
    const mockReplace = createMockRuntime(() =>
      makeExecResponse({ stdout: Buffer.from("codex-custom 3.0\n") }),
    );
    const resReplace = await inspectRemoteCli(mockReplace.runtime, {
      defaultBinary: "codex",
      runtimeSettings: { command: { mode: "replace", argv: ["/opt/codex", "--x"] } },
    });
    expect(resReplace).toEqual({
      status: "installed",
      resolvedPath: "/opt/codex",
      version: "codex-custom 3.0",
    });
    expect(mockReplace.calls[0]?.req.command).toBe("/opt/codex");
    expect(mockReplace.calls[0]?.req.args).toEqual(["--x", "--version"]);

    // { mode: "append", args }
    const mockAppend = createMockRuntime((req) => {
      if (req.command === "/bin/sh") {
        return makeExecResponse({ stdout: Buffer.from("/usr/local/bin/codex\n") });
      }
      return makeExecResponse({ stdout: Buffer.from("codex 3.1\n") });
    });
    const resAppend = await inspectRemoteCli(mockAppend.runtime, {
      defaultBinary: "codex",
      runtimeSettings: { command: { mode: "append", args: ["--y"] } },
    });
    expect(resAppend).toEqual({
      status: "installed",
      resolvedPath: "/usr/local/bin/codex",
      version: "codex 3.1",
    });
    expect(mockAppend.calls[1]?.req.args).toEqual(["--y", "--version"]);

    // unsetEnv: ["PATH"] prevents hydratedPath from being re-injected
    const mockUnsetPath = createMockRuntime((req) => {
      if (req.command === "/bin/sh") {
        return makeExecResponse({ stdout: Buffer.from("/usr/bin/opencode\n") });
      }
      return makeExecResponse({ stdout: Buffer.from("opencode 1.0\n") });
    });
    await inspectRemoteCli(mockUnsetPath.runtime, {
      defaultBinary: "opencode",
      runtimeSettings: { unsetEnv: ["PATH"] },
    });
    expect(mockUnsetPath.calls[0]?.req.env?.PATH).toBeUndefined();
    expect(mockUnsetPath.calls[0]?.req.envRemove).toEqual(["PATH"]);

    // ~/ expansion succeeds with homeDir and fails cleanly without homeDir
    const mockTilde = createMockRuntime(() => makeExecResponse({ stdout: Buffer.from("1.2.3\n") }));
    const resTilde = await inspectRemoteCli(mockTilde.runtime, {
      defaultBinary: "claude",
      runtimeSettings: { command: "~/bin/claude" },
    });
    expect(resTilde).toEqual({
      status: "installed",
      resolvedPath: "/home/ubuntu/bin/claude",
      version: "1.2.3",
    });

    const mockNoHome = createMockRuntime(
      () => makeExecResponse({ stdout: Buffer.from("1.2.3\n") }),
      { homeDir: null },
    );
    const resNoHome = await inspectRemoteCli(mockNoHome.runtime, {
      defaultBinary: "claude",
      runtimeSettings: { command: "~/bin/claude" },
    });
    expect(resNoHome.status).toBe("not_installed");
    expect(mockNoHome.calls).toHaveLength(0);
  });

  it("handles missing binaries, broken shims, spawn errors, timeouts, >64KiB output, unsafe commands, and disabled providers", async () => {
    // Missing binary
    const mockMissing = createMockRuntime(() => makeExecResponse({ exitCode: 1 }));
    const missing = await inspectRemoteCli(mockMissing.runtime, { defaultBinary: "claude" });
    expect(missing.status).toBe("not_installed");
    expect(missing.status === "not_installed" ? missing.reason : undefined).toBeTruthy();

    // Broken shim (--version exit 127)
    const mockBroken = createMockRuntime((req) => {
      if (req.command === "/bin/sh") {
        return makeExecResponse({ stdout: Buffer.from("/usr/local/bin/claude\n") });
      }
      return makeExecResponse({ exitCode: 127, stderr: Buffer.from("not found\n") });
    });
    const broken = await inspectRemoteCli(mockBroken.runtime, { defaultBinary: "claude" });
    expect(broken.status).toBe("not_installed");
    expect(broken.status === "not_installed" ? broken.reason : undefined).toContain("not found");

    // Spawn error
    const mockSpawnErr = createMockRuntime(() =>
      makeExecResponse({ exitCode: null, error: "No such file or directory" }),
    );
    const spawnErr = await inspectRemoteCli(mockSpawnErr.runtime, {
      defaultBinary: "claude",
      runtimeSettings: { command: "/missing/claude" },
    });
    expect(spawnErr).toEqual({
      status: "not_installed",
      reason: "No such file or directory",
    });

    // Timeout
    const mockTimeout = createMockRuntime((req) => {
      if (req.command === "/bin/sh") {
        return makeExecResponse({ stdout: Buffer.from("/usr/local/bin/codex\n") });
      }
      return makeExecResponse({ exitCode: null, timedOut: true });
    });
    const timedOut = await inspectRemoteCli(mockTimeout.runtime, {
      defaultBinary: "codex",
      timeoutMs: 2000,
    });
    expect(timedOut.status).toBe("not_installed");
    expect(timedOut.status === "not_installed" ? timedOut.reason : "").toMatch(/timed out/iu);

    // Oversized >64 KiB output capped while still returning first non-empty line
    const bigStdout = Buffer.from(`v9.9.9-big\n${"x".repeat(128 * 1024)}`);
    const mockBig = createMockRuntime(() => makeExecResponse({ stdout: bigStdout }));
    const bigRes = await inspectRemoteCli(mockBig.runtime, {
      defaultBinary: "claude",
      runtimeSettings: { command: "/opt/claude" },
    });
    expect(bigRes).toEqual({
      status: "installed",
      resolvedPath: "/opt/claude",
      version: "v9.9.9-big",
    });

    // Unsafe / invalid commands never execute remote commands
    const mockUnsafe = createMockRuntime(() => makeExecResponse({ stdout: Buffer.from("bad\n") }));
    const invalidCommands = [
      "",
      "   ",
      [],
      "claude; id",
      "-v",
      "claude\0evil",
      "claude\nwhoami",
    ] as const;
    for (const cmd of invalidCommands) {
      const res = await inspectRemoteCli(mockUnsafe.runtime, {
        defaultBinary: "claude",
        runtimeSettings: { command: cmd },
      });
      expect(res.status).toBe("not_installed");
    }
    expect(mockUnsafe.calls).toHaveLength(0);

    // Disabled provider skips probing
    const disabled = await inspectRemoteCli(mockUnsafe.runtime, {
      defaultBinary: "claude",
      runtimeSettings: { enabled: false },
    });
    expect(disabled.status).toBe("not_installed");
    expect(mockUnsafe.calls).toHaveLength(0);
  });

  it("inspectRemoteProviders probes default + custom providers without package-manager blind scans", async () => {
    expect(Object.keys(DEFAULT_REMOTE_PROVIDER_BINARIES)).toEqual([
      "claude",
      "codex",
      "opencode",
      "copilot",
      "pi",
      "omp",
    ]);

    const mockDefault = createMockRuntime((req) => {
      if (req.command === "/bin/sh") {
        const bin = req.args?.at(-1) ?? "";
        if (bin === "claude" || bin === "codex" || bin === "agy") {
          return makeExecResponse({ stdout: Buffer.from(`/usr/local/bin/${bin}\n`) });
        }
        return makeExecResponse({ exitCode: 1 });
      }
      return makeExecResponse({ stdout: Buffer.from(`${req.command} 1.0.0\n`) });
    });

    const results = await inspectRemoteProviders(mockDefault.runtime, {
      providerSettings: {
        agy: { command: "agy" },
      },
    });
    expect(Object.keys(results)).toEqual([
      "claude",
      "codex",
      "opencode",
      "copilot",
      "pi",
      "omp",
      "agy",
    ]);
    expect(results.claude).toEqual({
      status: "installed",
      resolvedPath: "/usr/local/bin/claude",
      version: "/usr/local/bin/claude 1.0.0",
    });
    expect(results.opencode?.status).toBe("not_installed");
    expect(results.agy).toEqual({
      status: "installed",
      resolvedPath: "/usr/local/bin/agy",
      version: "/usr/local/bin/agy 1.0.0",
    });

    const explicitMock = createMockRuntime((req) => {
      if (req.command === "/bin/sh") {
        const bin = req.args?.at(-1) ?? "";
        return makeExecResponse({ stdout: Buffer.from(`/home/ubuntu/.local/bin/${bin}\n`) });
      }
      return makeExecResponse({ stdout: Buffer.from("0.1.0\n") });
    });
    const explicit = await inspectRemoteProviders(explicitMock.runtime, {
      providerIds: ["claude", "agy"],
    });
    expect(Object.keys(explicit)).toEqual(["claude", "agy"]);

    const forbiddenBlindScanTokens = [
      ".nvm",
      ".volta",
      ".fnm",
      ".asdf",
      ".mise",
      "homebrew",
      ".proto",
      "npm install",
      "brew",
    ];
    for (const call of [...mockDefault.calls, ...explicitMock.calls]) {
      const rendered = `${call.req.command} ${(call.req.args ?? []).join(" ")}`.toLowerCase();
      for (const token of forbiddenBlindScanTokens) {
        expect(rendered).not.toContain(token);
      }
    }
  });

  it("skips broken shims with dedup, rejects control/brand/relative/malformed inputs locally, filters envRemove, and supports extends fallback (MF-4 + SBD-1)", async () => {
    // 1. Multi-candidate broken shim skip + deduplication in PATH order
    const triedCandidates: string[] = [];
    const mockShim = createMockRuntime((req) => {
      if (req.command === "/bin/sh") {
        return makeExecResponse({
          stdout: Buffer.from("/bad/shim/claude\n/good/bin/claude\n/good/bin/claude\n"),
        });
      }
      triedCandidates.push(req.command);
      if (req.command === "/bad/shim/claude") {
        return makeExecResponse({ exitCode: 127, stderr: Buffer.from("broken shim\n") });
      }
      return makeExecResponse({ stdout: Buffer.from("claude 2.2.0\n") });
    });
    expect(await inspectRemoteCli(mockShim.runtime, { defaultBinary: "claude" })).toEqual({
      status: "installed",
      resolvedPath: "/good/bin/claude",
      version: "claude 2.2.0",
    });
    expect(triedCandidates).toEqual(["/bad/shim/claude", "/good/bin/claude"]);

    // 2. Local fail-closed rejection (0 remote exec calls)
    const mockNever = createMockRuntime(() =>
      makeExecResponse({ stdout: Buffer.from("should-not-run\n") }),
    );
    const localRejectCases = [
      { command: "./claude" },
      { command: "bin/claude" },
      { command: "C:/bin/claude" },
      { command: "/opt/bin/claude\u0015" },
      { command: "/opt/bin/claude\u0003" },
      { command: "/opt/bin/claude\t" },
      { command: "/opt/bin/claude\u001b" },
      { command: `/opt/${["pa", "seo"].join("")}/bin/claude` },
      { command: "/opt/bin/claude", args: ["--home", "/tmp/PASEO"] },
      { command: "/opt/bin/claude", args: ["--bad\narg"] },
      { command: ["/opt/claude", 123] as unknown as readonly string[] },
      { command: { mode: "replace" as const, argv: [123] as unknown as readonly string[] } },
      { command: { mode: "append" as const, args: [123] as unknown as readonly string[] } },
      { command: "/opt/claude", args: ["--ok", 42] as unknown as readonly string[] },
    ];
    for (const settings of localRejectCases) {
      const res = await inspectRemoteCli(mockNever.runtime, {
        defaultBinary: "claude",
        runtimeSettings: settings,
      });
      expect(res.status).toBe("not_installed");
    }
    expect(mockNever.calls).toHaveLength(0);

    // 3. unsetEnv filters branded keys before crossing SSH
    const mockEnvRemove = createMockRuntime(() =>
      makeExecResponse({ stdout: Buffer.from("1.0.0\n") }),
    );
    await inspectRemoteCli(mockEnvRemove.runtime, {
      defaultBinary: "claude",
      runtimeSettings: {
        command: "/opt/bin/claude",
        unsetEnv: ["PASEO_AGENT_ID", "KEEP_UNSET"],
      },
    });
    expect(mockEnvRemove.calls[0]?.req.envRemove).toEqual(["KEEP_UNSET"]);

    // 4. extends fallback resolves base default binary
    const mockExtends = createMockRuntime((req) => {
      if (req.command === "/bin/sh") {
        const bin = req.args?.at(-1) ?? "";
        return bin === "claude"
          ? makeExecResponse({ stdout: Buffer.from("/usr/local/bin/claude\n") })
          : makeExecResponse({ exitCode: 1 });
      }
      return makeExecResponse({ stdout: Buffer.from("claude-ext 1.0.0\n") });
    });
    const extRes = await inspectRemoteProviders(mockExtends.runtime, {
      providerIds: ["claude-custom"],
      providerSettings: {
        "claude-custom": { extends: "claude" } as Record<string, unknown>,
      },
    });
    expect(extRes["claude-custom"]).toEqual({
      status: "installed",
      resolvedPath: "/usr/local/bin/claude",
      version: "claude-ext 1.0.0",
    });

    // 5. Unified exported normalizers (SBD-1)
    expect(
      normalizeRemoteProviderEntry({
        command: ["/opt/bin/claude", "--fast"],
        args: ["--extra"],
        env: { FOO: "bar", IGNORED: 123 },
        unsetEnv: ["OLD"],
        extends: "claude",
        enabled: true,
      }),
    ).toEqual({
      command: ["/opt/bin/claude", "--fast"],
      args: ["--extra"],
      env: { FOO: "bar" },
      unsetEnv: ["OLD"],
      extends: "claude",
      enabled: true,
    });
    expect(normalizeRemoteProviderEntry({ command: ["/opt/claude", 123] })).toBeNull();
    expect(normalizeRemoteProviderEntry({ args: ["--ok", 42] })).toBeNull();
    expect(normalizeRemoteProviderEntry({ command: { mode: "append", args: [1] } })).toBeNull();
    expect(normalizeRemoteProviderEntry({ command: { mode: "replace", argv: [1] } })).toBeNull();
    expect(
      normalizeRemoteProviderSettingsMap({
        ok: { command: "codex" },
        bad: { command: [123] },
        nonObj: "nope",
      }),
    ).toEqual({
      ok: { command: "codex" },
    });
  });
});
