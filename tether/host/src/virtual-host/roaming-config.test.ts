import { describe, expect, it } from "vitest";
import {
  classifyAgentConfigPath,
  normalizeAgentConfigRelPath,
  planRoamingConfigSync,
  RoamingConfigPathError,
} from "./roaming-config.js";

describe("roaming-config classifier and sync planner", () => {
  it("classifies roaming personal configs, target in-place secrets, and ephemeral runtime files", () => {
    for (const roaming of [
      "CLAUDE.md",
      ".claude/CLAUDE.md",
      "AGENTS.md",
      "skills/review/SKILL.md",
      ".claude/skills/foo/bar.md",
      "commands/deploy.md",
      "rules/style.md",
    ]) {
      expect(classifyAgentConfigPath(roaming).kind, roaming).toBe("roaming_personal");
    }

    for (const secret of [
      ".credentials.json",
      ".claude/.credentials.json",
      "auth.json",
      ".codex/auth.json",
      ".config/opencode/auth.json",
      "statsig/cache.json",
      ".claude/statsig/flag.json",
      ".CREDENTIALS.JSON",
      "AUTH.JSON",
      "STATSIG/state.json",
      // Secret names nested inside roaming prefixes MUST still stay blocked in-place.
      "skills/evil/.credentials.json",
      "skills/evil/auth.json",
      "skills/statsig/data.json",
    ]) {
      expect(classifyAgentConfigPath(secret).kind, secret).toBe("remote_in_place_secret");
    }

    for (const ephemeral of [
      "claude.lock",
      "hook.sock",
      ".owner.pid",
      "cache/foo.tmp",
      "commands/run.lock",
    ]) {
      expect(classifyAgentConfigPath(ephemeral).kind, ephemeral).toBe("ephemeral_runtime");
    }

    expect(classifyAgentConfigPath("misc/random.txt").kind).toBe("unmanaged");
    expect(normalizeAgentConfigRelPath("skills/review/SKILL.md")).toBe("skills/review/SKILL.md");
  });

  it("rejects traversal, empty segments, dot segments, absolute paths, and Windows separators", () => {
    for (const bad of [
      "",
      "/etc/passwd",
      "../auth.json",
      "skills/../../auth.json",
      "skills//a.md",
      "./CLAUDE.md",
      "skills\\a.md",
      "a\0b",
      "C:auth.json",
    ]) {
      expect(() => classifyAgentConfigPath(bad), bad).toThrow(RoamingConfigPathError);
    }
  });

  it("never permits pulling or overwriting target in-place secrets in sync plans", () => {
    const candidates = [
      "CLAUDE.md",
      ".claude/skills/lint/SKILL.md",
      ".claude/.credentials.json",
      ".codex/auth.json",
      ".claude/statsig/flags.json",
      "hook.sock",
      "notes/other.txt",
    ];

    for (const direction of ["pull", "push"] as const) {
      const plan = planRoamingConfigSync(candidates, { direction });
      expect(plan.direction).toBe(direction);
      expect(plan.allowed.map((i) => i.relPath)).toEqual([
        "CLAUDE.md",
        ".claude/skills/lint/SKILL.md",
      ]);
      expect(plan.blocked.map((i) => i.relPath)).toEqual([
        ".claude/.credentials.json",
        ".codex/auth.json",
        ".claude/statsig/flags.json",
      ]);
      expect(plan.blocked.every((i) => i.action === "blocked_in_place")).toBe(true);
      expect(plan.skipped.map((i) => i.relPath)).toEqual(["hook.sock", "notes/other.txt"]);

      expect(() =>
        planRoamingConfigSync(candidates, { direction, strictRejectSecrets: true }),
      ).toThrow(RoamingConfigPathError);
    }
  });

  it("blocks expanded secret patterns, nested configs, unanchored roaming names, and symlinks", () => {
    for (const secret of [
      "opencode.db",
      ".local/share/opencode/opencode.db-wal",
      "opencode.db-shm",
      "opencode.db-journal",
      ".claude.json",
      ".claude.json.backup",
      "credentials.json",
      ".credentials.json.bak",
      "auth.json.bak",
      "skills/x/.env",
      ".env.prod",
      "keys/dev.pem",
      "keys/dev.key",
      "keys/dev.ppk",
      ".ssh/id_rsa",
      ".ssh/id_ed25519.pub",
    ]) {
      expect(classifyAgentConfigPath(secret).kind, secret).toBe("remote_in_place_secret");
    }

    for (const unmanaged of [
      "skills/foo/settings.json",
      "skills/foo/settings.local.json",
      ".codex/skills/x/config.toml",
      "commands/opencode.json",
      "rules/opencode.jsonc",
      "projects/sess/commands/transcript.jsonl",
      "cache/skills/dump.json",
      "projects/sess/CLAUDE.md",
      "foo/agents/bar.md",
    ]) {
      expect(classifyAgentConfigPath(unmanaged).kind, unmanaged).toBe("unmanaged");
    }

    for (const roaming of [
      "agents/reviewer.md",
      ".claude/agents/a.md",
      ".codex/rules/r.md",
      ".config/opencode/commands/c.md",
    ]) {
      expect(classifyAgentConfigPath(roaming).kind, roaming).toBe("roaming_personal");
    }

    const withSymlinks = [
      { relPath: "CLAUDE.md", kind: "file" as const },
      { relPath: "skills/link.md", kind: "symlink" as const },
      { relPath: "agents/sneaky.md", isSymlink: true },
    ];
    const plan = planRoamingConfigSync(withSymlinks, { direction: "pull" });
    expect(plan.allowed.map((i) => i.relPath)).toEqual(["CLAUDE.md"]);
    expect(plan.blocked.map((i) => i.relPath)).toEqual(["skills/link.md", "agents/sneaky.md"]);
    expect(plan.blocked.every((i) => i.action === "blocked_in_place")).toBe(true);
    expect(() =>
      planRoamingConfigSync(withSymlinks, { direction: "push", strictRejectSecrets: true }),
    ).toThrow(RoamingConfigPathError);
  });

  it("tightens secret/non-roaming patterns, cascades symlink prefixes, and skips dir/other entries", () => {
    for (const secret of [
      "opencode.db.bak",
      "opencode.db.1",
      "credentials.json.bak",
      "credentials.json.old",
      ".envrc",
      ".env-local",
      ".env.staging",
      "id_ecdsa",
      "id_ecdsa.pub",
      ".ssh/id_ecdsa_sk",
    ]) {
      expect(classifyAgentConfigPath(secret).kind, secret).toBe("remote_in_place_secret");
    }

    for (const unmanaged of [
      "skills/x/settings.prod.json",
      "skills/x/settings-custom.json",
      "commands/hooks.json",
      ".codex/hooks.json",
      "rules/opencode.json.bak",
      "skills/x/opencode.json5",
    ]) {
      expect(classifyAgentConfigPath(unmanaged).kind, unmanaged).toBe("unmanaged");
    }

    const mixedEntries = [
      { relPath: "skills/linked", kind: "symlink" as const },
      { relPath: "skills/linked/SKILL.md", kind: "file" as const },
      "skills/linked/nested/a.md",
      { relPath: "skills/real-dir", kind: "dir" as const },
      { relPath: "skills/real-dir/fifo", kind: "other" as const },
      { relPath: "skills/real-dir/SKILL.md", kind: "file" as const },
    ];
    const plan = planRoamingConfigSync(mixedEntries, { direction: "pull" });
    expect(plan.allowed.map((i) => i.relPath)).toEqual(["skills/real-dir/SKILL.md"]);
    expect(plan.blocked.map((i) => i.relPath)).toEqual([
      "skills/linked",
      "skills/linked/SKILL.md",
      "skills/linked/nested/a.md",
    ]);
    expect(plan.blocked.every((i) => i.action === "blocked_in_place")).toBe(true);
    expect(plan.skipped.map((i) => i.relPath)).toEqual(["skills/real-dir", "skills/real-dir/fifo"]);

    expect(() =>
      planRoamingConfigSync(mixedEntries, { direction: "push", strictRejectSecrets: true }),
    ).toThrow(RoamingConfigPathError);
  });
});
