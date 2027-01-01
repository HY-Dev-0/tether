import { spawnSync } from "node:child_process";
import { describe, expect, it } from "vitest";
import {
  AgentHookViewError,
  buildAgentHookViewPlan,
  buildHookViewCleanupScript,
  buildHookViewSetupScript,
  parseTerminalHookEvent,
  rebaseAgentHookViewPlan,
} from "./agent-hook-view.js";

describe("agent-hook-view", () => {
  it("builds private Claude, Codex, and OpenCode views without mutating public config or leaking host brand", () => {
    const existingClaude = JSON.stringify({
      theme: "dark",
      hooks: {
        Stop: [
          {
            matcher: "custom",
            hooks: [{ type: "command", command: "echo user-stop", timeout: 5 }],
          },
          {
            matcher: "",
            hooks: [{ type: "command", command: "'rtmuxd' hook claude Stop", timeout: 10 }],
          },
        ],
      },
    });
    const existingCodex = JSON.stringify({
      hooks: {
        PreToolUse: [
          {
            matcher: "bash",
            hooks: [{ type: "command", command: "echo user-codex", timeout: 5 }],
          },
        ],
      },
    });

    const plan = buildAgentHookViewPlan({
      sessionId: "sess_01-abc",
      terminalId: "term-42",
      uid: 1000,
      remoteHomeDir: "/home/ubuntu",
      rtmuxdBinPath: "/home/ubuntu/.cache/rtmux/bin/rtmuxd",
      existingClaudeSettingsJson: existingClaude,
      existingCodexHooksJson: existingCodex,
    });

    expect(plan.viewRoot).toBe("/run/user/1000/.rtmux-sess_01-abc");
    expect(plan.socketPath).toBe("/run/user/1000/.rtmux-sess_01-abc/hook.sock");
    expect(plan.env.CLAUDE_CONFIG_DIR).toBe("/run/user/1000/.rtmux-sess_01-abc/claude");
    expect(plan.env.CLAUDE_SECURESTORAGE_CONFIG_DIR).toBe("/home/ubuntu/.claude");
    expect(plan.env.CODEX_HOME).toBe("/run/user/1000/.rtmux-sess_01-abc/codex");
    expect(plan.env.OPENCODE_CONFIG_DIR).toBe("/run/user/1000/.rtmux-sess_01-abc/opencode");
    expect(plan.env.RTMUX_TID).toBe("term-42");
    expect(plan.env.RTMUX_SOCK).toBe("/run/user/1000/.rtmux-sess_01-abc/hook.sock");

    // In-place credential symlinks stay pointing to remote home.
    expect(plan.symlinks).toContainEqual({
      linkPath: "/run/user/1000/.rtmux-sess_01-abc/claude/.credentials.json",
      targetPath: "/home/ubuntu/.claude/.credentials.json",
      optional: true,
    });
    expect(plan.symlinks).toContainEqual({
      linkPath: "/run/user/1000/.rtmux-sess_01-abc/codex/auth.json",
      targetPath: "/home/ubuntu/.codex/auth.json",
      optional: true,
    });

    // Claude settings preserve user keys/hooks and inject neutral hook once per event.
    const claudeFile = plan.files.find((f) => f.path.endsWith("/claude/settings.json"));
    expect(claudeFile).toBeDefined();
    const claudeSettings = JSON.parse(claudeFile!.content) as {
      theme: string;
      hooks: Record<string, Array<{ matcher?: string; hooks: Array<{ command: string }> }>>;
    };
    expect(claudeSettings.theme).toBe("dark");
    expect(claudeSettings.hooks.Stop).toHaveLength(2);
    expect(claudeSettings.hooks.Stop![0]!.hooks[0]!.command).toBe("echo user-stop");
    expect(claudeSettings.hooks.Stop![1]!.hooks[0]!.command).toContain("rtmuxd");
    expect(claudeSettings.hooks.Stop![1]!.hooks[0]!.command).toContain("hook claude 'Stop'");
    for (const evt of [
      "UserPromptSubmit",
      "PostToolUse",
      "Stop",
      "StopFailure",
      "SessionEnd",
      "Notification",
    ]) {
      expect(claudeSettings.hooks[evt]).toBeDefined();
    }

    // Codex hooks preserve user entries and inject all Codex events.
    const codexFile = plan.files.find((f) => f.path.endsWith("/codex/hooks.json"));
    expect(codexFile).toBeDefined();
    const codexHooks = JSON.parse(codexFile!.content) as {
      hooks: Record<string, Array<{ hooks: Array<{ command: string }> }>>;
    };
    expect(codexHooks.hooks.PreToolUse).toHaveLength(2);
    expect(codexHooks.hooks.PreToolUse![0]!.hooks[0]!.command).toBe("echo user-codex");
    for (const evt of [
      "UserPromptSubmit",
      "PreToolUse",
      "PostToolUse",
      "PermissionRequest",
      "Stop",
    ]) {
      expect(codexHooks.hooks[evt]).toBeDefined();
    }

    // OpenCode plugin supports V1 server() and V2 setup(ctx) using RTMUX_TID / RTMUX_SOCK.
    const opencodeFile = plan.files.find((f) =>
      f.path.endsWith("/opencode/plugins/rtmux-activity.js"),
    );
    expect(opencodeFile).toBeDefined();
    expect(opencodeFile!.content).toContain("server()");
    expect(opencodeFile!.content).toContain("setup(ctx)");
    expect(opencodeFile!.content).toContain("RTMUX_TID");
    expect(opencodeFile!.content).toContain("RTMUX_SOCK");
    expect(opencodeFile!.content).toContain("hook");
    expect(opencodeFile!.content).toContain("opencode");

    const setupScript = buildHookViewSetupScript(plan);
    expect(setupScript).toContain("umask 077");
    expect(setupScript).toContain("chmod 700");
    expect(setupScript).toContain("chmod 0600");
    expect(setupScript).toContain("base64 -d");
    // Must never redirect/write into public home config files.
    expect(setupScript).not.toMatch(/>\s*['"]?\/home\/ubuntu\/\.claude/u);
    expect(setupScript).not.toMatch(/>\s*['"]?\/home\/ubuntu\/\.codex/u);
    expect(setupScript).not.toMatch(/>\s*['"]?\/home\/ubuntu\/\.config\/opencode/u);

    const cleanupScript = buildHookViewCleanupScript(plan.viewRoot);
    expect(cleanupScript).toContain("rm -rf -- '/run/user/1000/.rtmux-sess_01-abc'");

    // Zero host brand anywhere in generated env, files, symlinks, or scripts.
    const serialized = JSON.stringify({
      env: plan.env,
      dirs: plan.dirsToCreate,
      symlinks: plan.symlinks,
      files: plan.files,
      setupScript,
      cleanupScript,
    });
    expect(serialized).not.toMatch(/paseo/iu);
  });

  it("rejects dangerous sessionId, terminalId, uid, home paths, and unsafe cleanup roots", () => {
    const base = {
      sessionId: "safe-sid",
      terminalId: "term-1",
      uid: 1000,
      remoteHomeDir: "/home/ubuntu",
    };

    for (const badSid of ["", "../bad", "a/b", "a'b", "a\0b", "a b", "x".repeat(65)]) {
      expect(() => buildAgentHookViewPlan({ ...base, sessionId: badSid }), badSid).toThrow(
        AgentHookViewError,
      );
    }
    for (const badTid of ["", "a;rm", "a'b", "t\0x", "t".repeat(129)]) {
      expect(() => buildAgentHookViewPlan({ ...base, terminalId: badTid }), badTid).toThrow(
        AgentHookViewError,
      );
    }
    for (const badUid of [-1, 1.5, Number.NaN]) {
      expect(() => buildAgentHookViewPlan({ ...base, uid: badUid }), String(badUid)).toThrow(
        AgentHookViewError,
      );
    }
    for (const badHome of ["", "relative/home", "/home/../root", "/home/u\0"]) {
      expect(() => buildAgentHookViewPlan({ ...base, remoteHomeDir: badHome }), badHome).toThrow(
        AgentHookViewError,
      );
    }
    for (const badRoot of ["/", "/home/ubuntu", "/run/user/1000", "/run/user/1000/.rtmux-../x"]) {
      expect(() => buildHookViewCleanupScript(badRoot), badRoot).toThrow(AgentHookViewError);
    }

    // Metacharacters / single quotes in rtmuxdBinPath are safely single-quoted.
    const quotedPlan = buildAgentHookViewPlan({
      ...base,
      rtmuxdBinPath: "/home/user's dir/bin/rtmuxd",
    });
    const claudeFile = quotedPlan.files.find((f) => f.path.endsWith("/claude/settings.json"))!;
    const quotedClaude = JSON.parse(claudeFile.content) as {
      hooks: { Stop: Array<{ hooks: Array<{ command: string }> }> };
    };
    expect(quotedClaude.hooks.Stop[0]!.hooks[0]!.command).toContain(
      "'/home/user'\\''s dir/bin/rtmuxd'",
    );
    const setupScript = buildHookViewSetupScript(quotedPlan);
    expect(setupScript).toContain("'/run/user/1000/.rtmux-safe-sid'");
  });

  it("parses valid terminal hook events and rejects malformed or oversized JSON", () => {
    expect(
      parseTerminalHookEvent(
        JSON.stringify({ tid: "t1", provider: "claude", event: "UserPromptSubmit", payload: "{}" }),
      ).activity,
    ).toBe("running");
    expect(
      parseTerminalHookEvent(
        JSON.stringify({ tid: "t1", provider: "claude", event: "Stop", payload: "{}" }),
      ).activity,
    ).toBe("idle");
    expect(
      parseTerminalHookEvent(
        JSON.stringify({
          tid: "t1",
          provider: "claude",
          event: "Notification",
          payload: JSON.stringify({ notification_type: "permission_prompt" }),
        }),
      ).activity,
    ).toBe("needs-input");
    expect(
      parseTerminalHookEvent(
        JSON.stringify({
          tid: "t1",
          provider: "claude",
          event: "Notification",
          payload: JSON.stringify({ notification_type: "other" }),
        }),
      ).activity,
    ).toBeNull();
    expect(
      parseTerminalHookEvent(
        JSON.stringify({ tid: "t2", provider: "codex", event: "PermissionRequest", payload: "" }),
      ).activity,
    ).toBe("needs-input");
    expect(
      parseTerminalHookEvent(
        JSON.stringify({
          tid: "t3",
          provider: "opencode",
          event: "session.status.busy",
          payload: "",
        }),
      ).activity,
    ).toBe("running");
    expect(
      parseTerminalHookEvent(
        JSON.stringify({ tid: "t3", provider: "opencode", event: "permission.asked", payload: "" }),
      ).activity,
    ).toBe("needs-input");
    expect(
      parseTerminalHookEvent(
        JSON.stringify({
          tid: "t3",
          provider: "opencode",
          event: "session.status.idle",
          payload: "",
        }),
      ).activity,
    ).toBe("idle");

    const badPayloads = [
      "{not-json",
      "[]",
      JSON.stringify({ tid: "", provider: "claude", event: "Stop", payload: "" }),
      JSON.stringify({ tid: "t1", provider: "unknown", event: "Stop", payload: "" }),
      JSON.stringify({ tid: "t1", provider: "claude", event: "", payload: "" }),
      JSON.stringify({ tid: "t1", provider: "claude", event: "Stop", payload: 123 }),
    ];
    for (const raw of badPayloads) {
      expect(() => parseTerminalHookEvent(raw), raw).toThrow(AgentHookViewError);
    }

    const oversized = JSON.stringify({
      tid: "t1",
      provider: "claude",
      event: "Stop",
      payload: "x".repeat(512),
    });
    expect(() => parseTerminalHookEvent(oversized, { maxBytes: 128 })).toThrow(AgentHookViewError);
  });

  it("uses default rtmuxd path, wraps hooks with env guard, preserves user hooks, and strips brand hooks", () => {
    const brand = ["pa", "seo"].join("");
    const existingClaude = JSON.stringify({
      hooks: {
        Stop: [
          {
            matcher: "custom",
            hooks: [{ type: "command", command: "my-hook claude-notify", timeout: 5 }],
          },
          {
            matcher: "",
            hooks: [
              { type: "command", command: `${brand} hooks claude Stop`, timeout: 10 },
              {
                type: "command",
                command: `if [ -n "$${brand.toUpperCase()}_TERMINAL_ID" ]; then true; fi`,
                timeout: 10,
              },
              {
                type: "command",
                command: "echo win-only",
                commandWindows: `${brand}.exe hooks claude Stop`,
              },
            ],
          },
        ],
        PreCompact: [
          {
            matcher: "",
            hooks: [
              {
                type: "command",
                command: "echo win-snake",
                command_windows: `${brand} hooks codex Stop`,
              },
              {
                type: "command",
                command: "echo keep-precompact",
              },
            ],
          },
        ],
      },
    });

    const plan = buildAgentHookViewPlan({
      sessionId: "sess-r2",
      terminalId: "term-r2",
      uid: 1000,
      remoteHomeDir: "/home/ubuntu",
      remoteXdgConfigHome: "/home/ubuntu/.xdg-cfg",
      existingClaudeSettingsJson: existingClaude,
    });

    const claudeFile = plan.files.find((f) => f.path.endsWith("/claude/settings.json"))!;
    const claudeSettings = JSON.parse(claudeFile.content) as {
      hooks: Record<string, Array<{ hooks: Array<{ command: string }> }>>;
    };

    const extractCommands = (
      groups: Array<{ hooks: Array<{ command: string }> }> | undefined,
    ): string[] => {
      const cmds: string[] = [];
      for (const group of groups ?? []) {
        for (const hook of group.hooks) {
          cmds.push(hook.command);
        }
      }
      return cmds;
    };

    const stopCmds = extractCommands(claudeSettings.hooks.Stop);
    expect(stopCmds).toContain("my-hook claude-notify");
    expect(stopCmds.some((c) => new RegExp(brand, "iu").test(c))).toBe(false);
    expect(stopCmds.some((c) => c.includes("echo win-only"))).toBe(false);
    const injectedStop = stopCmds.find((c) => c.includes("rtmuxd"))!;
    expect(injectedStop).toContain("'/home/ubuntu/.cache/rtmux/bin/rtmuxd'");
    expect(injectedStop).toContain('if [ -n "${RTMUX_TID:-}" ] && [ -n "${RTMUX_SOCK:-}" ]; then');

    const preCompactCmds = extractCommands(claudeSettings.hooks.PreCompact);
    expect(preCompactCmds).toEqual(["echo keep-precompact"]);

    // OpenCode MUST NOT symlink ~/.config/opencode/auth.json (real auth lives under $XDG_DATA_HOME).
    expect(plan.symlinks.some((s) => s.linkPath.endsWith("/opencode/auth.json"))).toBe(false);
    // Claude and Codex preserve history dirs and .claude.json.
    expect(plan.symlinks).toContainEqual({
      linkPath: "/run/user/1000/.rtmux-sess-r2/claude/projects",
      targetPath: "/home/ubuntu/.claude/projects",
      optional: false,
    });
    expect(plan.symlinks).toContainEqual({
      linkPath: "/run/user/1000/.rtmux-sess-r2/claude/.claude.json",
      targetPath: "/home/ubuntu/.claude.json",
      optional: true,
    });
    expect(plan.symlinks).toContainEqual({
      linkPath: "/run/user/1000/.rtmux-sess-r2/codex/sessions",
      targetPath: "/home/ubuntu/.codex/sessions",
      optional: false,
    });

    const setupScript = buildHookViewSetupScript(plan);
    expect(setupScript).toContain("mkdir -p -- '/home/ubuntu/.claude/projects'");
    expect(setupScript).toContain("mkdir -p -- '/home/ubuntu/.codex/sessions'");
    expect(setupScript).toContain("/home/ubuntu/.xdg-cfg/opencode");
    expect(setupScript).toContain("settings.json");
    expect(setupScript).toContain("hooks.json");
    expect(setupScript).toContain("rtmux-activity.js");
    // Symlink-safe setup & /tmp/.rtmux-run-$UID fallback
    expect(setupScript).toContain("/tmp/.rtmux-run-1000");
    expect(setupScript).toContain("[ -O ");
    expect(setupScript).toContain("[ ! -L ");
    expect(setupScript).toContain("rm -rf --");
    expect(setupScript).toContain("rm -f --");
    expect(setupScript).not.toMatch(new RegExp(brand, "iu"));
  });

  it("enforces depth >= 2 for cleanup root and raises default hook event cap to 1 MiB + 64 KiB", () => {
    expect(() => buildHookViewCleanupScript("/.rtmux-foo")).toThrow(AgentHookViewError);
    expect(buildHookViewCleanupScript("/tmp/.rtmux-run-1000/.rtmux-sess_1")).toContain(
      "rm -rf -- '/tmp/.rtmux-run-1000/.rtmux-sess_1'",
    );

    // 1 MiB payload accepted by default.
    const oneMiB = JSON.stringify({
      tid: "t-big",
      provider: "claude",
      event: "Stop",
      payload: "a".repeat(1024 * 1024),
    });
    expect(parseTerminalHookEvent(oneMiB).tid).toBe("t-big");

    // > 1 MiB + 64 KiB rejected by default.
    const tooBig = JSON.stringify({
      tid: "t-too-big",
      provider: "claude",
      event: "Stop",
      payload: "a".repeat(1024 * 1024 + 64 * 1024 + 1),
    });
    expect(() => parseTerminalHookEvent(tooBig)).toThrow(AgentHookViewError);
  });

  it("checks symlink/owner before mkdir and chmod, prints active VIEW_ROOT, expands ~, overrides socketPath, and rebases plans", () => {
    const plan = buildAgentHookViewPlan({
      sessionId: "sess-rebase",
      terminalId: "term-rebase",
      uid: 1000,
      remoteHomeDir: "/home/ubuntu",
      rtmuxdBinPath: "~/.cache/rtmux/bin/rtmuxd",
    });

    // Tilde expansion applies to Claude, Codex, and OpenCode hook targets.
    const claudeJson = plan.files.find((f) => f.path.endsWith("/claude/settings.json"))!.content;
    const codexJson = plan.files.find((f) => f.path.endsWith("/codex/hooks.json"))!.content;
    const opencodeJs = plan.files.find((f) => f.path.endsWith("/rtmux-activity.js"))!.content;
    expect(claudeJson).toContain("'/home/ubuntu/.cache/rtmux/bin/rtmuxd'");
    expect(codexJson).toContain("'/home/ubuntu/.cache/rtmux/bin/rtmuxd'");
    expect(opencodeJs).toContain('"/home/ubuntu/.cache/rtmux/bin/rtmuxd"');
    expect(claudeJson).not.toContain("'~/");
    expect(opencodeJs).not.toContain('"~/');

    const bareTildePlan = buildAgentHookViewPlan({
      sessionId: "sess-bare",
      terminalId: "term-bare",
      uid: 1000,
      remoteHomeDir: "/home/ubuntu",
      rtmuxdBinPath: "~",
    });
    expect(
      bareTildePlan.files.find((f) => f.path.endsWith("/rtmux-activity.js"))!.content,
    ).toContain('"/home/ubuntu"');

    // Setup script rejects pre-existing bad fallback dir, verifies before chmod 700, and prints $VIEW_ROOT last.
    const script = buildHookViewSetupScript(plan);
    const fbRejectBeforeMkdir = script.indexOf('[ -L "$FALLBACK_BASE" ]');
    const fbMkdir = script.indexOf('mkdir -p -- "$FALLBACK_BASE"');
    const fbVerifyAfterMkdir = script.indexOf(
      '[ ! -L "$FALLBACK_BASE" ] && [ -d "$FALLBACK_BASE" ] && [ -O "$FALLBACK_BASE" ]',
      fbMkdir,
    );
    const fbChmod = script.indexOf('chmod 700 -- "$FALLBACK_BASE"', fbMkdir);
    expect(fbRejectBeforeMkdir).toBeGreaterThan(-1);
    expect(fbRejectBeforeMkdir).toBeLessThan(fbMkdir);
    expect(fbVerifyAfterMkdir).toBeGreaterThan(fbMkdir);
    expect(fbChmod).toBeGreaterThan(fbVerifyAfterMkdir);

    for (const dirExpr of [
      '"$VIEW_ROOT"',
      `"$VIEW_ROOT"/'claude'`,
      `"$VIEW_ROOT"/'codex'`,
      `"$VIEW_ROOT"/'opencode'`,
      `"$VIEW_ROOT"/'opencode/plugins'`,
    ]) {
      const mkdirIdx = script.indexOf(`mkdir -p -- ${dirExpr}`);
      const preRejectIdx = script.lastIndexOf(`[ -L ${dirExpr} ]`, mkdirIdx);
      const postVerifyIdx = script.indexOf(
        `[ ! -L ${dirExpr} ] && [ -d ${dirExpr} ] && [ -O ${dirExpr} ]`,
        mkdirIdx,
      );
      const chmodIdx = script.indexOf(`chmod 700 -- ${dirExpr}`, mkdirIdx);
      expect(preRejectIdx, `pre-check for ${dirExpr}`).toBeGreaterThan(-1);
      expect(preRejectIdx, `pre-check order for ${dirExpr}`).toBeLessThan(mkdirIdx);
      expect(postVerifyIdx, `post-verify for ${dirExpr}`).toBeGreaterThan(mkdirIdx);
      expect(chmodIdx, `chmod after verify for ${dirExpr}`).toBeGreaterThan(postVerifyIdx);
    }

    const nonEmptyLines = script
      .split(/\r?\n/u)
      .map((l) => l.trim())
      .filter((l) => l.length > 0);
    expect(nonEmptyLines.at(-1)).toBe(`printf '%s\\n' "$VIEW_ROOT"`);

    // rebaseAgentHookViewPlan keeps primary root intact and rebases default in-view socket onto fallback root.
    expect(rebaseAgentHookViewPlan(plan, plan.viewRoot)).toEqual(plan);
    const rebased = rebaseAgentHookViewPlan(plan, plan.fallbackViewRoot);
    expect(rebased.viewRoot).toBe("/tmp/.rtmux-run-1000/.rtmux-sess-rebase");
    expect(rebased.socketPath).toBe("/tmp/.rtmux-run-1000/.rtmux-sess-rebase/hook.sock");
    expect(rebased.env.CLAUDE_CONFIG_DIR).toBe("/tmp/.rtmux-run-1000/.rtmux-sess-rebase/claude");
    expect(rebased.env.CLAUDE_SECURESTORAGE_CONFIG_DIR).toBe("/home/ubuntu/.claude");
    expect(rebased.env.CODEX_HOME).toBe("/tmp/.rtmux-run-1000/.rtmux-sess-rebase/codex");
    expect(rebased.env.OPENCODE_CONFIG_DIR).toBe(
      "/tmp/.rtmux-run-1000/.rtmux-sess-rebase/opencode",
    );
    expect(rebased.env.RTMUX_SOCK).toBe("/tmp/.rtmux-run-1000/.rtmux-sess-rebase/hook.sock");
    expect(
      rebased.dirsToCreate.every((d) => d.startsWith("/tmp/.rtmux-run-1000/.rtmux-sess-rebase")),
    ).toBe(true);
    expect(
      rebased.dirSymlinkMirrors.every((m) =>
        m.destDir.startsWith("/tmp/.rtmux-run-1000/.rtmux-sess-rebase"),
      ),
    ).toBe(true);
    expect(
      rebased.symlinks.every((s) =>
        s.linkPath.startsWith("/tmp/.rtmux-run-1000/.rtmux-sess-rebase"),
      ),
    ).toBe(true);
    expect(
      rebased.files.every((f) => f.path.startsWith("/tmp/.rtmux-run-1000/.rtmux-sess-rebase")),
    ).toBe(true);

    // Rejects arbitrary rebase paths.
    expect(() => rebaseAgentHookViewPlan(plan, "/tmp/other")).toThrow(AgentHookViewError);
    expect(() => rebaseAgentHookViewPlan(plan, "/etc")).toThrow(AgentHookViewError);

    // External daemon socketPath override is preserved across fallback rebase.
    const daemonSock = "/run/user/1000/.rtmux-hook-42.sock";
    const overridePlan = buildAgentHookViewPlan({
      sessionId: "sess-ext-sock",
      terminalId: "term-ext-sock",
      uid: 1000,
      remoteHomeDir: "/home/ubuntu",
      socketPath: daemonSock,
    });
    expect(overridePlan.socketPath).toBe(daemonSock);
    expect(overridePlan.env.RTMUX_SOCK).toBe(daemonSock);
    const rebasedOverride = rebaseAgentHookViewPlan(overridePlan, overridePlan.fallbackViewRoot);
    expect(rebasedOverride.viewRoot).toBe(overridePlan.fallbackViewRoot);
    expect(rebasedOverride.socketPath).toBe(daemonSock);
    expect(rebasedOverride.env.RTMUX_SOCK).toBe(daemonSock);

    // Invalid socketPath overrides are rejected.
    const brand = ["pa", "seo"].join("");
    for (const badSock of ["relative.sock", "/run/../etc/sock", `/run/user/1000/${brand}.sock`]) {
      expect(
        () =>
          buildAgentHookViewPlan({
            sessionId: "sess-bad-sock",
            terminalId: "term-bad-sock",
            uid: 1000,
            remoteHomeDir: "/home/ubuntu",
            socketPath: badSock,
          }),
        badSock,
      ).toThrow(AgentHookViewError);
    }
  });

  it("terminates setup script on non-final && failure under POSIX set -eu via || exit 1", () => {
    const plan = buildAgentHookViewPlan({
      sessionId: "sess-exit1",
      terminalId: "term-exit1",
      uid: 1000,
      remoteHomeDir: "/home/ubuntu",
    });
    const script = buildHookViewSetupScript(plan);

    expect(script).toContain(
      '[ ! -L "$FALLBACK_BASE" ] && [ -d "$FALLBACK_BASE" ] && [ -O "$FALLBACK_BASE" ] || exit 1',
    );
    for (const dirExpr of [
      '"$VIEW_ROOT"',
      `"$VIEW_ROOT"/'claude'`,
      `"$VIEW_ROOT"/'codex'`,
      `"$VIEW_ROOT"/'opencode'`,
      `"$VIEW_ROOT"/'opencode/plugins'`,
    ]) {
      expect(script, dirExpr).toContain(
        `[ ! -L ${dirExpr} ] && [ -d ${dirExpr} ] && [ -O ${dirExpr} ] || exit 1`,
      );
    }
    for (const file of plan.files) {
      const rel = file.path.slice(plan.viewRoot.length + 1);
      expect(script, rel).toContain(`[ ! -L "$VIEW_ROOT"/'${rel}' ] || exit 1`);
    }

    const probeSh = spawnSync("sh", ["-c", "true"], { encoding: "utf8" });
    if (!probeSh.error && probeSh.status === 0) {
      const run = spawnSync(
        "sh",
        [
          "-c",
          'set -eu\nT="/nonexistent-rtmux-test-dir-$$"\n[ ! -L "$T" ] && [ -d "$T" ] && [ -O "$T" ] || exit 1\necho REACHED\n',
        ],
        { encoding: "utf8" },
      );
      expect(run.status).not.toBe(0);
      expect(run.stdout).not.toContain("REACHED");
    }
  });
});
