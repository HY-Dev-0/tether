import { execFile } from "node:child_process";
import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { afterEach, describe, expect, it } from "vitest";
import { validateDecisionsDir } from "../../../scripts/beads.js";

const execFileAsync = promisify(execFile);

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(TEST_DIR, "..", "..", "..");
const BEADS_SCRIPT = path.join(EXT_ROOT, "scripts", "beads.ts");

interface RunResult {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
}

async function runBeads(
  args: readonly string[],
  envOverrides: Readonly<Record<string, string>> = {},
): Promise<RunResult> {
  try {
    const res = await execFileAsync("bun", [BEADS_SCRIPT, ...args], {
      cwd: EXT_ROOT,
      env: { ...process.env, ...envOverrides },
    });
    return { exitCode: 0, stdout: res.stdout, stderr: res.stderr };
  } catch (error) {
    const err = error as { code?: number | string; stdout?: string; stderr?: string };
    return {
      exitCode: typeof err.code === "number" ? err.code : 1,
      stdout: err.stdout ?? "",
      stderr: err.stderr ?? "",
    };
  }
}

function makeIssue(overrides: Readonly<Record<string, unknown>> = {}): Record<string, unknown> {
  return {
    id: "ssh-100",
    titleZh: "示例节点",
    wave: "W1",
    pillar: "transport",
    priority: "P0",
    status: "open",
    dependsOn: [],
    acceptanceCriteria: ["验证通过"],
    evidence: [],
    owner: null,
    verifiedBy: null,
    updatedAt: "2026-12-31T12:00:00+08:00",
    ...overrides,
  };
}

function makeValidDecision(): string {
  return [
    "# DEC-001：示例决策标题",
    "",
    "- **状态**：`人已拍板（生效推进）`",
    "- **日期**：2026-12-31",
    "",
    "## 一、结论",
    "",
    "采纳最小可逆方案推进。",
    "",
    "## 二、实证依据",
    "",
    "本地压测与单测均已复现问题。",
    "",
    "## 三、被否决备选与显性代价",
    "",
    "否决绕过校验方案；代价是多一步预检。",
    "",
    "## 四、返工 / 调整成本",
    "",
    "仅限单一目录调整，成本极低。",
    "",
  ].join("\n");
}

describe("beads.ts validation guards", () => {
  const tempDirs: string[] = [];

  async function makeTempDir(): Promise<string> {
    const dir = await mkdtemp(path.join(os.tmpdir(), "rtmux-beads-test-"));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(async () => {
    while (tempDirs.length > 0) {
      await rm(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  it("validates real repository issues.jsonl and docs/decisions cleanly", async () => {
    const tree = await runBeads(["tree"]);
    expect(tree.exitCode).toBe(0);
    expect(tree.stdout).toContain("ssh-001h");

    const decisions = await runBeads(["decisions"]);
    expect(decisions.exitCode).toBe(0);
    expect(decisions.stdout).toMatch(
      /\[OK\]|\(no active decisions; all converged into living docs\)/u,
    );
    expect(decisions.stdout).not.toContain("[INVALID");
  });

  it("accepts valid custom issues.jsonl and 4-section decision fixture", async () => {
    const issuesDir = await makeTempDir();
    const decisionsDir = await makeTempDir();
    const issuesPath = path.join(issuesDir, "issues.jsonl");
    await writeFile(issuesPath, `${JSON.stringify(makeIssue({ id: "custom-999" }))}\n`, "utf8");
    await writeFile(path.join(decisionsDir, "DEC-001-sample.md"), makeValidDecision(), "utf8");

    const tree = await runBeads(["tree"], { EXT_SSH_ISSUES_PATH: issuesPath });
    expect(tree.exitCode).toBe(0);
    expect(tree.stdout).toContain("custom-999");

    const dec = await runBeads(["decisions"], { EXT_SSH_DECISIONS_DIR: decisionsDir });
    expect(dec.exitCode).toBe(0);
    expect(dec.stdout).toContain("[OK]");
    expect(dec.stdout).toContain("DEC-001：示例决策标题");
  });

  it("rejects malformed issues.jsonl fields, enums, duplicates, missing deps, and cycles", async () => {
    const dir = await makeTempDir();
    const issuesPath = path.join(dir, "issues.jsonl");

    const invalidCases: Array<{ name: string; content: string; pattern: RegExp }> = [
      {
        name: "bad-json-line",
        content: `${JSON.stringify(makeIssue())}\n{not-json\n`,
        pattern: /line\s*2/iu,
      },
      {
        name: "missing-title",
        content: `${JSON.stringify(makeIssue({ titleZh: "" }))}\n`,
        pattern: /titleZh|required|empty/iu,
      },
      {
        name: "bad-status",
        content: `${JSON.stringify(makeIssue({ status: "done" }))}\n`,
        pattern: /status/iu,
      },
      {
        name: "bad-priority",
        content: `${JSON.stringify(makeIssue({ priority: "P9" }))}\n`,
        pattern: /priority/iu,
      },
      {
        name: "non-array-depends",
        content: `${JSON.stringify(makeIssue({ dependsOn: "ssh-001" }))}\n`,
        pattern: /dependsOn|array/iu,
      },
      {
        name: "duplicate-id",
        content: `${JSON.stringify(makeIssue({ id: "dup-1" }))}\n${JSON.stringify(makeIssue({ id: "dup-1" }))}\n`,
        pattern: /duplicate/iu,
      },
      {
        name: "missing-dep",
        content: `${JSON.stringify(makeIssue({ dependsOn: ["ssh-missing"] }))}\n`,
        pattern: /ssh-missing|missing|unknown/iu,
      },
      {
        name: "two-node-cycle",
        content: `${JSON.stringify(makeIssue({ id: "a", dependsOn: ["b"] }))}\n${JSON.stringify(makeIssue({ id: "b", dependsOn: ["a"] }))}\n`,
        pattern: /cycle/iu,
      },
      {
        name: "self-cycle",
        content: `${JSON.stringify(makeIssue({ id: "self", dependsOn: ["self"] }))}\n`,
        pattern: /cycle/iu,
      },
    ];

    for (const testCase of invalidCases) {
      await writeFile(issuesPath, testCase.content, "utf8");
      const res = await runBeads(["tree"], { EXT_SSH_ISSUES_PATH: issuesPath });
      expect(res.exitCode, testCase.name).not.toBe(0);
      expect(res.stderr, testCase.name).toMatch(testCase.pattern);
    }
  });

  it("accepts missing (ENOENT) or empty decisions dir as converged while still rejecting invalid files", async () => {
    const missingDir = path.join(await makeTempDir(), "no-decisions-dir");
    const missingRes = await runBeads(["decisions"], { EXT_SSH_DECISIONS_DIR: missingDir });
    expect(missingRes.exitCode).toBe(0);
    expect(missingRes.stdout).toContain("(no active decisions; all converged into living docs)");
    expect(await validateDecisionsDir(missingDir)).toEqual([]);

    const emptyDir = await makeTempDir();
    const emptyRes = await runBeads(["decisions"], { EXT_SSH_DECISIONS_DIR: emptyDir });
    expect(emptyRes.exitCode).toBe(0);
    expect(emptyRes.stdout).toContain("(no active decisions; all converged into living docs)");
    expect(await validateDecisionsDir(emptyDir)).toEqual([]);

    const invalidFileDir = await makeTempDir();
    await writeFile(path.join(invalidFileDir, "stray.md"), makeValidDecision(), "utf8");
    const invalidRes = await runBeads(["decisions"], { EXT_SSH_DECISIONS_DIR: invalidFileDir });
    expect(invalidRes.exitCode).not.toBe(0);
    await expect(validateDecisionsDir(invalidFileDir)).rejects.toThrow();
  });

  it("rejects dangling symlinks, directory symlinks, and regular files as decisions dir", async () => {
    const baseDir = await makeTempDir();

    const regularFile = path.join(baseDir, "not-a-dir.md");
    await writeFile(regularFile, makeValidDecision(), "utf8");
    const fileRes = await runBeads(["decisions"], { EXT_SSH_DECISIONS_DIR: regularFile });
    expect(fileRes.exitCode).not.toBe(0);
    await expect(validateDecisionsDir(regularFile)).rejects.toThrow();

    const realTarget = path.join(baseDir, "real-target");
    await mkdir(realTarget);
    const linkToDir = path.join(baseDir, "link-to-dir");
    await symlink(realTarget, linkToDir, process.platform === "win32" ? "junction" : "dir");
    const linkRes = await runBeads(["decisions"], { EXT_SSH_DECISIONS_DIR: linkToDir });
    expect(linkRes.exitCode).not.toBe(0);
    await expect(validateDecisionsDir(linkToDir)).rejects.toThrow();

    const danglingTarget = path.join(baseDir, "dangling-target");
    await mkdir(danglingTarget);
    const danglingLink = path.join(baseDir, "dangling-link");
    await symlink(danglingTarget, danglingLink, process.platform === "win32" ? "junction" : "dir");
    await rm(danglingTarget, { recursive: true, force: true });
    const danglingRes = await runBeads(["decisions"], { EXT_SSH_DECISIONS_DIR: danglingLink });
    expect(danglingRes.exitCode).not.toBe(0);
    await expect(validateDecisionsDir(danglingLink)).rejects.toThrow();
  });

  it("rejects bad filenames and duplicate DEC numbers", async () => {
    const badNameDir = await makeTempDir();
    await writeFile(path.join(badNameDir, "notes.md"), makeValidDecision(), "utf8");
    const badNameRes = await runBeads(["decisions"], { EXT_SSH_DECISIONS_DIR: badNameDir });
    expect(badNameRes.exitCode).not.toBe(0);

    const subDir = await makeTempDir();
    await mkdir(path.join(subDir, "DEC-001-nested.md"));
    const subDirRes = await runBeads(["decisions"], { EXT_SSH_DECISIONS_DIR: subDir });
    expect(subDirRes.exitCode).not.toBe(0);

    const shortNameDir = await makeTempDir();
    await writeFile(path.join(shortNameDir, "DEC-001.md"), makeValidDecision(), "utf8");
    const shortNameRes = await runBeads(["decisions"], { EXT_SSH_DECISIONS_DIR: shortNameDir });
    expect(shortNameRes.exitCode).not.toBe(0);

    const dupDir = await makeTempDir();
    await writeFile(path.join(dupDir, "DEC-001-alpha.md"), makeValidDecision(), "utf8");
    await writeFile(path.join(dupDir, "DEC-001-beta.md"), makeValidDecision(), "utf8");
    const dupRes = await runBeads(["decisions"], { EXT_SSH_DECISIONS_DIR: dupDir });
    expect(dupRes.exitCode).not.toBe(0);
    expect(dupRes.stderr).toMatch(/duplicate/iu);
  });

  it("rejects malformed decision structure, fenced fake headings, empty sections, and placeholders", async () => {
    const base = makeValidDecision();
    const invalidDocs: Array<{ name: string; content: string }> = [
      { name: "missing-title", content: base.replace("# DEC-001：示例决策标题\n", "") },
      { name: "missing-status", content: base.replace("- **状态**：`人已拍板（生效推进）`\n", "") },
      {
        name: "missing-evidence",
        content: base.replace("## 二、实证依据\n\n本地压测与单测均已复现问题。\n\n", ""),
      },
      {
        name: "missing-tradeoff-only-rework",
        content: base.replace(
          "## 三、被否决备选与显性代价\n\n否决绕过校验方案；代价是多一步预检。\n\n",
          "",
        ),
      },
      {
        name: "empty-conclusion-body",
        content: base.replace("## 一、结论\n\n采纳最小可逆方案推进。\n", "## 一、结论\n"),
      },
      {
        name: "fenced-fake-headings",
        content: [
          "```markdown",
          "# DEC-001：假标题",
          "- **状态**：`假状态`",
          "## 一、结论",
          "假结论",
          "## 二、实证依据",
          "假实证",
          "## 三、被否决备选与显性代价",
          "假代价",
          "## 四、返工 / 调整成本",
          "假返工",
          "```",
          "",
        ].join("\n"),
      },
      { name: "placeholder-fixme", content: `${base}\nfixme: check later\n` },
      { name: "placeholder-xxx", content: `${base}\nXXX need verify\n` },
      { name: "placeholder-zh", content: `${base}\n方案细节待定。\n` },
    ];

    for (const doc of invalidDocs) {
      const dir = await makeTempDir();
      await writeFile(path.join(dir, "DEC-001-check.md"), doc.content, "utf8");
      const res = await runBeads(["decisions"], { EXT_SSH_DECISIONS_DIR: dir });
      expect(res.exitCode, doc.name).not.toBe(0);
    }
  });
});
