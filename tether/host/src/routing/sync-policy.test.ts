import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  evaluateSyncRoute,
  evaluateSyncRouteWithTrace,
  formatSyncPatchBatchText,
  parseSyncPatchBatchText,
  splitChipInput,
  SYNC_MODE_CATALOG,
  SYNC_POLICY_GOLDEN_VECTORS,
  SYNC_PRESET_GROUPS,
  SYNC_PRIORITY_TIP_ZH,
  SyncPolicyError,
  SyncPolicyParseError,
  validateRulePattern,
} from "./sync-policy.js";

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const BRAND_RE = new RegExp(["pa", "seo"].join(""), "iu");
const JARGON_RE = /\b(?:FUSE|inode|CAS|OverlayRouter)\b/iu;

describe("DEC-012 cross-platform sync routing policy", () => {
  it("provides plain-Chinese metadata for all three modes without brand terms or jargon", () => {
    expect(SYNC_MODE_CATALOG.sync.label).toBe("双端实时同步");
    expect(SYNC_MODE_CATALOG.sync.tag).toBe(":sync");
    expect(SYNC_MODE_CATALOG.serverOnly.label).toBe("仅在服务器独立读写");
    expect(SYNC_MODE_CATALOG.serverOnly.tag).toBe(":server");
    expect(SYNC_MODE_CATALOG.localPrivate.label).toBe("本机私密（对服务器隐藏）");
    expect(SYNC_MODE_CATALOG.localPrivate.tag).toBe(":hide");
    expect(SYNC_PRIORITY_TIP_ZH.length).toBeGreaterThan(8);

    for (const meta of Object.values(SYNC_MODE_CATALOG)) {
      expect(meta.subtitle.length).toBeGreaterThan(0);
      expect(meta.summary.length).toBeGreaterThan(0);
      expect(meta.examplesTip.length).toBeGreaterThan(0);
      const joined = `${meta.label} ${meta.subtitle} ${meta.summary} ${meta.examplesTip}`;
      expect(joined).not.toMatch(BRAND_RE);
      expect(joined).not.toMatch(JARGON_RE);
    }
    expect(SYNC_PRIORITY_TIP_ZH).not.toMatch(BRAND_RE);
    expect(SYNC_PRIORITY_TIP_ZH).not.toMatch(JARGON_RE);
  });

  it("defines the exact DEC-012 preset groups and preserves Go vendor/ by default", () => {
    const byId = new Map(SYNC_PRESET_GROUPS.map((g) => [g.id, g]));

    const defaultOn = ["core", "bun-node", "rust", "go", "env-logs"];
    for (const id of defaultOn) {
      const group = byId.get(id);
      expect(group, id).toBeDefined();
      expect(group!.defaultEnabled, id).toBe(true);
      expect(group!.defaultCollapsed, id).toBe(false);
    }

    const defaultOff = ["python", "c-zig", "jvm-gradle"];
    for (const id of defaultOff) {
      const group = byId.get(id);
      expect(group, id).toBeDefined();
      expect(group!.defaultEnabled, id).toBe(false);
      expect(group!.defaultCollapsed, id).toBe(true);
    }

    const core = byId.get("core")!;
    expect(core.syncLocked).toContain(".git/**");
    expect(core.serverOnly).toContain("*.sock");
    expect(core.serverOnly).toContain("*.pid");
    expect(core.localPrivate).toContain("*.ppk");
    expect(core.localPrivate).toContain("*.pem");
    expect(core.localPrivate).toContain("*.key");

    const go = byId.get("go")!;
    for (const item of ["bin/", "build/", "out/", "*.test", "coverage.out", "*.prof", ".air/"]) {
      expect(go.serverOnly).toContain(item);
    }
    expect(go.serverOnly?.some((p) => p.includes("vendor"))).toBe(false);

    const roaming = byId.get("agent-roaming-auth")!;
    expect(roaming.roamingOnly).toBe(true);
    expect(roaming.defaultEnabled).toBe(false);
    expect(roaming.localPrivate ?? []).toEqual(
      expect.arrayContaining([".credentials.json", "auth.json", "statsig/"]),
    );
    expect(roaming.serverOnly ?? []).toContain("*.lock");
  });

  it("evaluates globs, three-box priority, anchoring, spaces, braces, literal colons, and rejects bad paths", () => {
    // Box 2 rescues dist/**/*.md without parent directory short-circuit.
    const rescuePatch = {
      serverOnly: ["dist/"],
      syncOverride: ["dist/**/*.md"],
    };
    expect(evaluateSyncRoute("dist/guide.md", { patch: rescuePatch })).toBe("sync");
    expect(evaluateSyncRoute("dist/sub/deep.md", { patch: rescuePatch })).toBe("sync");
    expect(evaluateSyncRoute("dist/app.js", { patch: rescuePatch })).toBe("serverOnly");

    // Box 3 localPrivate overrides Box 2 syncOverride.
    const threeBox = {
      serverOnly: [".env*"],
      syncOverride: [".env*"],
      localPrivate: [".env.prod*"],
    };
    expect(evaluateSyncRoute(".env.dev", { patch: threeBox })).toBe("sync");
    expect(evaluateSyncRoute(".env.prod.local", { patch: threeBox })).toBe("localPrivate");

    // Spaces, brace expansion, ?, and caseInsensitive.
    const customPatch = {
      serverOnly: ["my build/", "*.{js,ts}", "dist/{a,b}/", "file?.tmp"],
    };
    expect(evaluateSyncRoute("my build/app", { enabledPresetIds: [], patch: customPatch })).toBe(
      "serverOnly",
    );
    expect(evaluateSyncRoute("src/index.ts", { enabledPresetIds: [], patch: customPatch })).toBe(
      "serverOnly",
    );
    expect(evaluateSyncRoute("src/index.py", { enabledPresetIds: [], patch: customPatch })).toBe(
      "sync",
    );
    expect(evaluateSyncRoute("dist/a/x.txt", { enabledPresetIds: [], patch: customPatch })).toBe(
      "serverOnly",
    );
    expect(evaluateSyncRoute("dist/b/x.txt", { enabledPresetIds: [], patch: customPatch })).toBe(
      "serverOnly",
    );
    expect(evaluateSyncRoute("dist/c/x.txt", { enabledPresetIds: [], patch: customPatch })).toBe(
      "sync",
    );
    expect(evaluateSyncRoute("file1.tmp", { enabledPresetIds: [], patch: customPatch })).toBe(
      "serverOnly",
    );
    expect(evaluateSyncRoute("file12.tmp", { enabledPresetIds: [], patch: customPatch })).toBe(
      "sync",
    );
    expect(
      evaluateSyncRoute("MY BUILD/APP", {
        enabledPresetIds: [],
        patch: { serverOnly: ["my build/"] },
        caseInsensitive: true,
      }),
    ).toBe("serverOnly");

    // Root-anchored /bin/ vs unanchored bin/.
    expect(
      evaluateSyncRoute("bin/app", {
        enabledPresetIds: [],
        patch: { serverOnly: ["/bin/"] },
      }),
    ).toBe("serverOnly");
    expect(
      evaluateSyncRoute("pkg/bin/app", {
        enabledPresetIds: [],
        patch: { serverOnly: ["/bin/"] },
      }),
    ).toBe("sync");
    expect(
      evaluateSyncRoute("pkg/bin/app", {
        enabledPresetIds: [],
        patch: { serverOnly: ["bin/"] },
      }),
    ).toBe("serverOnly");

    // Literal colon-prefixed path written as ./:weird.
    expect(
      evaluateSyncRoute(":weird", {
        enabledPresetIds: [],
        patch: { serverOnly: ["./:weird"] },
      }),
    ).toBe("serverOnly");
    expect(
      evaluateSyncRoute("sub/:weird", {
        enabledPresetIds: [],
        patch: { serverOnly: ["./:weird"] },
      }),
    ).toBe("serverOnly");

    // Invalid candidate paths rejected (anchored rule "/bin/" above remains valid).
    for (const badPath of ["", "../escape", "a/../b", "/etc/passwd", "a\\b", "a\0b"]) {
      expect(() => evaluateSyncRoute(badPath), badPath).toThrow(SyncPolicyError);
    }

    // Anchored rules without trailing slash must hide descendants as well as the directory itself.
    const hideNoSlash = parseSyncPatchBatchText(":hide secrets/prod\n:hide /secrets");
    expect(
      evaluateSyncRoute("secrets/prod/api-token.txt", {
        enabledPresetIds: [],
        patch: hideNoSlash,
      }),
    ).toBe("localPrivate");
    expect(
      evaluateSyncRoute("secrets/top.txt", {
        enabledPresetIds: [],
        patch: hideNoSlash,
      }),
    ).toBe("localPrivate");
    expect(
      evaluateSyncRoute("nested/secrets/api-token.txt", {
        enabledPresetIds: [],
        patch: { localPrivate: ["/secrets"] },
      }),
    ).toBe("sync");
    expect(
      evaluateSyncRoute("secrets/prod/public.md", {
        enabledPresetIds: [],
        patch: parseSyncPatchBatchText(":server secrets/prod\n:sync secrets/prod/public.md"),
      }),
    ).toBe("sync");

    // Astral Unicode codepoint matches a single '?' wildcard.
    expect(
      evaluateSyncRoute("file🚀.txt", {
        enabledPresetIds: [],
        patch: { serverOnly: ["file?.txt"] },
      }),
    ).toBe("serverOnly");
    expect(
      evaluateSyncRoute("file🚀🚀.txt", {
        enabledPresetIds: [],
        patch: { serverOnly: ["file?.txt"] },
      }),
    ).toBe("sync");
  });

  it("yields built-in preset serverOnly for Git-tracked files while keeping private keys and custom rules strict", () => {
    const trackedBin = evaluateSyncRouteWithTrace("bin/cli.js", { isGitTracked: true });
    expect(trackedBin.mode).toBe("sync");
    expect(trackedBin.yieldedByGitTracked).toBe(true);
    expect(trackedBin.trace.some((s) => s.yieldedByGitTracked && s.reasonZh.includes("让路"))).toBe(
      true,
    );
    expect(trackedBin.trace.some((s) => s.reasonZh.includes("Git"))).toBe(true);

    // Untracked binary stays serverOnly.
    expect(evaluateSyncRoute("bin/server", { isGitTracked: false })).toBe("serverOnly");

    // Tracked Go vendor file stays sync.
    expect(
      evaluateSyncRoute("vendor/github.com/pkg/errors/errors.go", { isGitTracked: true }),
    ).toBe("sync");

    // Tracked private key still stays strictly localPrivate!
    const trackedKey = evaluateSyncRouteWithTrace("secrets/dev.ppk", { isGitTracked: true });
    expect(trackedKey.mode).toBe("localPrivate");
    expect(trackedKey.yieldedByGitTracked).toBe(false);

    // bin/dev.ppk hits both go serverOnly and core localPrivate -> localPrivate wins.
    expect(evaluateSyncRoute("bin/dev.ppk", { isGitTracked: false })).toBe("localPrivate");

    // Custom Box 1 rule overrides Git-tracked yield unconditionally.
    expect(
      evaluateSyncRoute("bin/cli.js", {
        isGitTracked: true,
        patch: { serverOnly: ["bin/"] },
      }),
    ).toBe("serverOnly");
  });

  it("splits chip input, roundtrips batch text, preserves interleaved order, and rejects malformed lines", () => {
    expect(splitChipInput("my build/ | *.{js,ts}\n# comment\ndist/ | my build/")).toEqual([
      "my build/",
      "*.{js,ts}",
      "dist/",
    ]);

    const parsed = parseSyncPatchBatchText(
      [
        "# project patch",
        ":server  bin/ | build/ | *.log",
        ":sync  dist/**/*.md",
        ":hide  *.ppk | .env.prod*",
        "temp-out/",
        "./:colon",
      ].join("\n"),
    );
    expect(parsed.serverOnly).toEqual(["bin/", "build/", "*.log", "temp-out/", "./:colon"]);
    expect(parsed.syncOverride).toEqual(["dist/**/*.md"]);
    expect(parsed.localPrivate).toEqual(["*.ppk", ".env.prod*"]);

    const formatted = formatSyncPatchBatchText({
      serverOnly: ["bin/", "build/", "*.log"],
      syncOverride: ["dist/**/*.md"],
      localPrivate: ["*.ppk", ".env.prod*"],
    });
    expect(formatted).toContain(":server  bin/ | build/ | *.log");
    expect(formatted).toContain(":sync  dist/**/*.md");
    expect(formatted).toContain(":hide  *.ppk | .env.prod*");
    expect(parseSyncPatchBatchText(formatted)).toMatchObject({
      serverOnly: ["bin/", "build/", "*.log"],
      syncOverride: ["dist/**/*.md"],
      localPrivate: ["*.ppk", ".env.prod*"],
    });

    // Interleaved order preserved in orderedRules and honored during evaluation.
    const interleaved = parseSyncPatchBatchText(
      [":server dist/", ":sync dist/**/*.md", ":server dist/secret.md"].join("\n"),
    );
    expect(interleaved.orderedRules).toEqual([
      { mode: "serverOnly", pattern: "dist/" },
      { mode: "sync", pattern: "dist/**/*.md" },
      { mode: "serverOnly", pattern: "dist/secret.md" },
    ]);
    expect(evaluateSyncRoute("dist/public.md", { enabledPresetIds: [], patch: interleaved })).toBe(
      "sync",
    );
    expect(evaluateSyncRoute("dist/secret.md", { enabledPresetIds: [], patch: interleaved })).toBe(
      "serverOnly",
    );

    // Within a single patch layer, :hide (localPrivate) is always forced after :server/:sync.
    const hideFirstBatch = parseSyncPatchBatchText(
      [":hide .env.prod*", ":sync dist/**"].join("\n"),
    );
    expect(
      evaluateSyncRoute("dist/.env.prod.local", { enabledPresetIds: [], patch: hideFirstBatch }),
    ).toBe("localPrivate");
    expect(
      evaluateSyncRoute("dist/public.js", { enabledPresetIds: [], patch: hideFirstBatch }),
    ).toBe("sync");
    expect(
      evaluateSyncRoute("dist/.env.prod.local", {
        enabledPresetIds: [],
        patch: {
          orderedRules: [
            { mode: "localPrivate", pattern: ".env.prod*" },
            { mode: "serverOnly", pattern: "dist/" },
            { mode: "sync", pattern: "dist/**" },
          ],
        },
      }),
    ).toBe("localPrivate");

    // Malformed lines report 1-based line numbers.
    const badInputs: Array<{ text: string; line: number }> = [
      { text: "ok/\n:foo bad/", line: 2 },
      { text: ":server   ", line: 1 },
      { text: ":server a | | b", line: 1 },
      { text: "good/\n\n:hide ../escape", line: 3 },
    ];
    for (const bad of badInputs) {
      let caught: unknown;
      try {
        parseSyncPatchBatchText(bad.text);
      } catch (error) {
        caught = error;
      }
      expect(caught, bad.text).toBeInstanceOf(SyncPolicyParseError);
      expect((caught as SyncPolicyParseError).line, bad.text).toBe(bad.line);
    }
  });

  it("normalizes Windows trailing dots/spaces and locks uppercase .GIT when caseInsensitive", () => {
    for (const candidate of ["keys/deploy.ppk.", "keys/deploy.ppk ", "keys/deploy.ppk. "]) {
      expect(evaluateSyncRoute(candidate, { caseInsensitive: true }), candidate).toBe(
        "localPrivate",
      );
    }

    const attackPatch = { localPrivate: [".git/**", ".git"] };
    expect(evaluateSyncRoute(".GIT/config", { caseInsensitive: true, patch: attackPatch })).toBe(
      "sync",
    );
    expect(evaluateSyncRoute(".GIT./HEAD", { caseInsensitive: true, patch: attackPatch })).toBe(
      "sync",
    );
    expect(
      evaluateSyncRoute(".GIT", {
        isDirectory: true,
        caseInsensitive: true,
        patch: attackPatch,
      }),
    ).toBe("sync");
  });

  it("validates every exported golden vector for future Rust OverlayRouter parity", () => {
    expect(SYNC_POLICY_GOLDEN_VECTORS.length).toBe(25);
    const names = new Set(SYNC_POLICY_GOLDEN_VECTORS.map((v) => v.name));
    expect(names.has("ordered-rules-hide-beats-later-sync-in-same-patch")).toBe(true);
    expect(names.has("case-insensitive-trailing-dot-space-still-hides-ppk")).toBe(true);
    expect(names.has("case-insensitive-uppercase-git-stays-sync-locked")).toBe(true);
    expect(names.has("anchored-no-slash-hides-descendants")).toBe(true);
    expect(names.has("unicode-astral-question-mark-glob")).toBe(true);
    for (const vector of SYNC_POLICY_GOLDEN_VECTORS) {
      const actual = evaluateSyncRouteWithTrace(vector.path, vector.options);
      expect(actual.mode, vector.name).toBe(vector.expectedMode);
      if (vector.expectedYieldedByGitTracked !== undefined) {
        expect(actual.yieldedByGitTracked, vector.name).toBe(vector.expectedYieldedByGitTracked);
      }
    }
  });

  it("exports validateRulePattern and deduplicates grouped batch arrays while preserving orderedRules", () => {
    for (const valid of ["dist/**/*.md", "my build/", "./:weird", "/bin/"]) {
      expect(validateRulePattern(valid), valid).toBe(valid);
    }
    for (const invalid of ["../escape", "a\\b", "/", "", "a\0b"]) {
      expect(() => validateRulePattern(invalid), invalid).toThrow(SyncPolicyError);
    }

    const deduped = parseSyncPatchBatchText(
      ":server dist/ | bin/\n:server dist/ | logs/\n:sync dist/**/*.md | dist/**/*.md\n:hide *.ppk\n:hide *.ppk | .env.prod*",
    );
    expect(deduped.serverOnly).toEqual(["dist/", "bin/", "logs/"]);
    expect(deduped.syncOverride).toEqual(["dist/**/*.md"]);
    expect(deduped.localPrivate).toEqual(["*.ppk", ".env.prod*"]);
    expect(deduped.orderedRules).toEqual([
      { mode: "serverOnly", pattern: "dist/" },
      { mode: "serverOnly", pattern: "bin/" },
      { mode: "serverOnly", pattern: "dist/" },
      { mode: "serverOnly", pattern: "logs/" },
      { mode: "sync", pattern: "dist/**/*.md" },
      { mode: "sync", pattern: "dist/**/*.md" },
      { mode: "localPrivate", pattern: "*.ppk" },
      { mode: "localPrivate", pattern: "*.ppk" },
      { mode: "localPrivate", pattern: ".env.prod*" },
    ]);
  });

  it("keeps routing engine pure cross-platform TypeScript with zero node: imports or brand terms", async () => {
    for (const fileName of ["sync-policy.ts", "index.ts"]) {
      const content = await readFile(path.join(TEST_DIR, fileName), "utf8");
      expect(content, fileName).not.toMatch(/from\s+["']node:/u);
      expect(content, fileName).not.toMatch(/require\(["']node:/u);
      expect(content, fileName).not.toMatch(BRAND_RE);
    }
  });
});
