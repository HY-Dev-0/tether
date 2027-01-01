import type { Dirent } from "node:fs";
import { lstat, readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

export type BeadStatus = "open" | "in_progress" | "blocked" | "closed";
export type BeadPriority = "P0" | "P1" | "P2";

export interface BeadIssue {
  readonly id: string;
  readonly titleZh: string;
  readonly wave: string;
  readonly pillar: string;
  readonly priority: BeadPriority;
  readonly status: BeadStatus;
  readonly dependsOn: readonly string[];
  readonly acceptanceCriteria: readonly string[];
  readonly evidence: readonly string[];
  readonly owner: string | null;
  readonly verifiedBy: string | null;
  readonly updatedAt: string;
}

export interface DecisionSummary {
  readonly fileName: string;
  readonly title: string;
  readonly status: string;
  readonly hasConclusion: boolean;
  readonly conclusionHasBody: boolean;
  readonly hasEvidence: boolean;
  readonly evidenceHasBody: boolean;
  readonly hasTradeoff: boolean;
  readonly tradeoffHasBody: boolean;
  readonly hasRework: boolean;
  readonly reworkHasBody: boolean;
  readonly hasPlaceholder: boolean;
}

type DecisionSectionKey = "conclusion" | "evidence" | "tradeoff" | "rework";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(SCRIPT_DIR, "..");
const DEFAULT_ISSUES_PATH = path.join(EXT_ROOT, ".beads", "issues.jsonl");
const DEFAULT_DECISIONS_DIR = path.join(EXT_ROOT, "docs", "decisions");

const VALID_STATUSES: ReadonlySet<string> = new Set(["open", "in_progress", "blocked", "closed"]);
const VALID_PRIORITIES: ReadonlySet<string> = new Set(["P0", "P1", "P2"]);
const DECISION_FILE_RE = /^DEC-(\d+)-[a-z0-9][a-z0-9-]*\.md$/u;
const FENCE_RE = /^\s*(`{3,}|~{3,})/u;
const TITLE_RE = /^#\s+(.+?)\s*$/u;
const STATUS_RE = /^\s*(?:[-*]\s+)?(?:\*\*状态\*\*|状态)\s*[：:]\s*(.+?)\s*$/u;
const ANY_H2_RE = /^##\s+/u;
const CONCLUSION_RE = /^##\s+(?:一[、.\s]|.*结论)/u;
const EVIDENCE_RE = /^##\s+(?:二[、.\s]|.*实证|.*依据)/u;
const TRADEOFF_RE = /^##\s+(?:三[、.\s]|.*被否决|.*显性代价|.*备选|.*代价)/u;
const REWORK_RE = /^##\s+(?:四[、.\s]|.*返工|.*调整成本)/u;
const PLACEHOLDER_RE = /(?:\b(?:todo|tbd|fixme|xxx)\b|待补充|待完善|待填写|待定)/iu;

function requireNonEmptyString(
  record: Record<string, unknown>,
  field: string,
  lineNo: number,
): string {
  const val = record[field];
  if (typeof val !== "string" || val.trim().length === 0) {
    throw new Error(`issues.jsonl line ${lineNo}: field '${field}' must be a non-empty string`);
  }
  return val;
}

function requireNullableString(
  record: Record<string, unknown>,
  field: string,
  lineNo: number,
): string | null {
  const val = record[field];
  if (val === null) return null;
  if (typeof val !== "string" || val.trim().length === 0) {
    throw new Error(
      `issues.jsonl line ${lineNo}: field '${field}' must be null or a non-empty string`,
    );
  }
  return val;
}

function requireStringArray(
  record: Record<string, unknown>,
  field: string,
  lineNo: number,
): string[] {
  const val = record[field];
  if (!Array.isArray(val)) {
    throw new Error(`issues.jsonl line ${lineNo}: field '${field}' must be an array of strings`);
  }
  for (let i = 0; i < val.length; i += 1) {
    if (typeof val[i] !== "string" || (val[i] as string).trim().length === 0) {
      throw new Error(
        `issues.jsonl line ${lineNo}: field '${field}[${i}]' must be a non-empty string`,
      );
    }
  }
  return val as string[];
}

function parseIssueLine(rawLine: string, lineNo: number): BeadIssue {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawLine);
  } catch (error) {
    throw new Error(
      `issues.jsonl line ${lineNo}: invalid JSON (${error instanceof Error ? error.message : String(error)})`,
      { cause: error },
    );
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error(`issues.jsonl line ${lineNo}: entry must be a JSON object`);
  }
  const rec = parsed as Record<string, unknown>;
  const status = requireNonEmptyString(rec, "status", lineNo);
  if (!VALID_STATUSES.has(status)) {
    throw new Error(`issues.jsonl line ${lineNo}: invalid status '${status}'`);
  }
  const priority = requireNonEmptyString(rec, "priority", lineNo);
  if (!VALID_PRIORITIES.has(priority)) {
    throw new Error(`issues.jsonl line ${lineNo}: invalid priority '${priority}'`);
  }

  return {
    id: requireNonEmptyString(rec, "id", lineNo),
    titleZh: requireNonEmptyString(rec, "titleZh", lineNo),
    wave: requireNonEmptyString(rec, "wave", lineNo),
    pillar: requireNonEmptyString(rec, "pillar", lineNo),
    priority: priority as BeadPriority,
    status: status as BeadStatus,
    dependsOn: requireStringArray(rec, "dependsOn", lineNo),
    acceptanceCriteria: requireStringArray(rec, "acceptanceCriteria", lineNo),
    evidence: requireStringArray(rec, "evidence", lineNo),
    owner: requireNullableString(rec, "owner", lineNo),
    verifiedBy: requireNullableString(rec, "verifiedBy", lineNo),
    updatedAt: requireNonEmptyString(rec, "updatedAt", lineNo),
  };
}

function validateIssueGraph(issues: readonly BeadIssue[], idLines: Map<string, number>): void {
  const byId = new Map(issues.map((item) => [item.id, item]));
  for (const item of issues) {
    const lineNo = idLines.get(item.id) ?? 0;
    for (const depId of item.dependsOn) {
      if (!byId.has(depId)) {
        throw new Error(
          `issues.jsonl line ${lineNo}: issue '${item.id}' depends on unknown id '${depId}'`,
        );
      }
    }
  }

  // 3-color DFS: 0=unvisited, 1=visiting, 2=visited.
  const color = new Map<string, 0 | 1 | 2>();
  const visit = (id: string, stack: string[]): void => {
    color.set(id, 1);
    const node = byId.get(id)!;
    for (const depId of node.dependsOn) {
      const state = color.get(depId) ?? 0;
      if (state === 1) {
        throw new Error(
          `issues.jsonl: dependency cycle detected (${[...stack, id, depId].join(" -> ")})`,
        );
      }
      if (state === 0) {
        visit(depId, [...stack, id]);
      }
    }
    color.set(id, 2);
  };

  for (const item of issues) {
    if ((color.get(item.id) ?? 0) === 0) {
      visit(item.id, []);
    }
  }
}

export async function loadIssues(
  issuesPath = process.env.EXT_SSH_ISSUES_PATH || DEFAULT_ISSUES_PATH,
): Promise<BeadIssue[]> {
  const raw = await readFile(issuesPath, "utf8");
  const rawLines = raw.replace(/^\uFEFF/u, "").split(/\r?\n/u);
  const issues: BeadIssue[] = [];
  const idLines = new Map<string, number>();

  for (let i = 0; i < rawLines.length; i += 1) {
    const trimmed = rawLines[i]!.trim();
    if (!trimmed) continue;
    const lineNo = i + 1;
    const issue = parseIssueLine(trimmed, lineNo);
    const prevLine = idLines.get(issue.id);
    if (prevLine !== undefined) {
      throw new Error(
        `issues.jsonl line ${lineNo}: duplicate bead id '${issue.id}' (first seen at line ${prevLine})`,
      );
    }
    idLines.set(issue.id, lineNo);
    issues.push(issue);
  }

  validateIssueGraph(issues, idLines);
  return issues;
}

function isReady(issue: BeadIssue, byId: ReadonlyMap<string, BeadIssue>): boolean {
  if (issue.status !== "open") {
    return false;
  }
  return issue.dependsOn.every((depId) => byId.get(depId)?.status === "closed");
}

function formatIssueRow(issue: BeadIssue, byId: ReadonlyMap<string, BeadIssue>): string {
  const readyTag = isReady(issue, byId) ? " [READY]" : "";
  const deps = issue.dependsOn.length > 0 ? ` <- ${issue.dependsOn.join(", ")}` : "";
  return `  ${issue.id} [${issue.status}] (${issue.priority}/${issue.pillar})${readyTag} ${issue.titleZh}${deps}`;
}

function printTree(issues: readonly BeadIssue[]): void {
  const byId = new Map(issues.map((item) => [item.id, item]));
  const waves = new Map<string, BeadIssue[]>();
  for (const item of issues) {
    const bucket = waves.get(item.wave) ?? [];
    bucket.push(item);
    waves.set(item.wave, bucket);
  }
  const sortedWaves = Array.from(waves.keys()).sort((a, b) => a.localeCompare(b));
  for (const wave of sortedWaves) {
    process.stdout.write(`${wave}\n`);
    for (const item of waves.get(wave) ?? []) {
      process.stdout.write(`${formatIssueRow(item, byId)}\n`);
    }
  }
}

function printReady(issues: readonly BeadIssue[]): void {
  const byId = new Map(issues.map((item) => [item.id, item]));
  const ready = issues.filter((item) => isReady(item, byId));
  if (ready.length === 0) {
    process.stdout.write("(no ready issues)\n");
    return;
  }
  for (const item of ready) {
    process.stdout.write(`${item.id} (${item.wave}/${item.priority}) ${item.titleZh}\n`);
  }
}

function printIssueDetail(issues: readonly BeadIssue[], id: string | undefined): void {
  if (!id) {
    throw new Error("Usage: beads show <id>");
  }
  const item = issues.find((entry) => entry.id === id);
  if (!item) {
    throw new Error(`Unknown bead id: ${id}`);
  }
  process.stdout.write(`${JSON.stringify(item, null, 2)}\n`);
}

function classifyDecisionHeading(line: string): DecisionSectionKey | "other" | null {
  if (!ANY_H2_RE.test(line)) return null;
  if (CONCLUSION_RE.test(line)) return "conclusion";
  if (EVIDENCE_RE.test(line)) return "evidence";
  if (TRADEOFF_RE.test(line)) return "tradeoff";
  if (REWORK_RE.test(line)) return "rework";
  return "other";
}

function updateFenceMarker(
  currentFence: string | null,
  line: string,
): {
  nextFence: string | null;
  toggled: boolean;
} {
  const match = line.match(FENCE_RE);
  if (!match) return { nextFence: currentFence, toggled: false };
  const marker = match[1]!;
  if (currentFence === null) {
    return { nextFence: marker, toggled: true };
  }
  const sameChar = marker[0] === currentFence[0];
  if (sameChar && marker.length >= currentFence.length) {
    return { nextFence: null, toggled: true };
  }
  return { nextFence: currentFence, toggled: false };
}

export function parseDecision(fileName: string, content: string): DecisionSummary {
  const lines = content.replace(/^\uFEFF/u, "").split(/\r?\n/u);
  let title = "";
  let status = "";
  let activeFence: string | null = null;
  let currentSection: DecisionSectionKey | null = null;
  const seen = { conclusion: false, evidence: false, tradeoff: false, rework: false };
  const hasBody = { conclusion: false, evidence: false, tradeoff: false, rework: false };

  for (const line of lines) {
    const fence = updateFenceMarker(activeFence, line);
    activeFence = fence.nextFence;
    if (fence.toggled || activeFence !== null) {
      continue;
    }

    if (!title) {
      const titleMatch = line.match(TITLE_RE);
      if (titleMatch?.[1]?.trim()) {
        title = titleMatch[1].trim();
        continue;
      }
    }
    if (!status) {
      const statusMatch = line.match(STATUS_RE);
      const rawStatus = statusMatch?.[1]?.trim() ?? "";
      if (rawStatus.replace(/^[`\s]+|[`\s]+$/gu, "").length > 0) {
        status = rawStatus;
        continue;
      }
    }

    const heading = classifyDecisionHeading(line);
    if (heading !== null) {
      if (heading === "other") {
        currentSection = null;
      } else {
        seen[heading] = true;
        currentSection = heading;
      }
      continue;
    }

    if (currentSection !== null && line.trim().length > 0) {
      hasBody[currentSection] = true;
    }
  }

  return {
    fileName,
    title,
    status,
    hasConclusion: seen.conclusion,
    conclusionHasBody: hasBody.conclusion,
    hasEvidence: seen.evidence,
    evidenceHasBody: hasBody.evidence,
    hasTradeoff: seen.tradeoff,
    tradeoffHasBody: hasBody.tradeoff,
    hasRework: seen.rework,
    reworkHasBody: hasBody.rework,
    hasPlaceholder: PLACEHOLDER_RE.test(content),
  };
}

function collectDecisionIssues(summary: DecisionSummary): string[] {
  const issues: string[] = [];
  if (!summary.title) issues.push("missing-title");
  if (!summary.status) issues.push("missing-status");
  if (!summary.hasConclusion) issues.push("missing-conclusion");
  else if (!summary.conclusionHasBody) issues.push("empty-conclusion");
  if (!summary.hasEvidence) issues.push("missing-evidence");
  else if (!summary.evidenceHasBody) issues.push("empty-evidence");
  if (!summary.hasTradeoff) issues.push("missing-tradeoff");
  else if (!summary.tradeoffHasBody) issues.push("empty-tradeoff");
  if (!summary.hasRework) issues.push("missing-rework");
  else if (!summary.reworkHasBody) issues.push("empty-rework");
  if (summary.hasPlaceholder) issues.push("contains-placeholder");
  return issues;
}

const CONVERGED_DECISIONS_MESSAGE = "(no active decisions; all converged into living docs)\n";

async function readDecisionsDirents(decisionsDir: string): Promise<Dirent[] | null> {
  try {
    const stats = await lstat(decisionsDir);
    if (stats.isSymbolicLink() || !stats.isDirectory()) {
      throw new Error(
        `Decisions path must be a real directory (not a symlink or file): ${decisionsDir}`,
      );
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return null;
    }
    throw error;
  }
  return await readdir(decisionsDir, { withFileTypes: true });
}

export async function validateDecisionsDir(
  decisionsDir = process.env.EXT_SSH_DECISIONS_DIR || DEFAULT_DECISIONS_DIR,
): Promise<DecisionSummary[]> {
  const dirents = await readDecisionsDirents(decisionsDir);
  if (dirents === null) {
    process.stdout.write(CONVERGED_DECISIONS_MESSAGE);
    return [];
  }
  const badEntries = dirents
    .filter((entry) => !entry.isFile() || !DECISION_FILE_RE.test(entry.name))
    .map((entry) => entry.name)
    .sort((a, b) => a.localeCompare(b));
  if (badEntries.length > 0) {
    throw new Error(`Invalid entries in decisions directory: ${badEntries.join(", ")}`);
  }

  const fileNames = dirents.map((entry) => entry.name).sort((a, b) => a.localeCompare(b));
  if (fileNames.length === 0) {
    process.stdout.write(CONVERGED_DECISIONS_MESSAGE);
    return [];
  }

  const seenNumbers = new Map<number, string>();
  const summaries: DecisionSummary[] = [];
  let invalidCount = 0;

  for (const fileName of fileNames) {
    const match = fileName.match(DECISION_FILE_RE)!;
    const decNumber = Number(match[1]);
    const prev = seenNumbers.get(decNumber);
    if (prev !== undefined) {
      throw new Error(`Duplicate decision number DEC-${match[1]}: ${prev} and ${fileName}`);
    }
    seenNumbers.set(decNumber, fileName);

    const content = await readFile(path.join(decisionsDir, fileName), "utf8");
    const summary = parseDecision(fileName, content);
    summaries.push(summary);
    const issues = collectDecisionIssues(summary);
    if (issues.length > 0) invalidCount += 1;
    const tag = issues.length > 0 ? ` [INVALID: ${issues.join(",")}]` : " [OK]";
    process.stdout.write(
      `${summary.fileName}${tag} | ${summary.status || "(missing status)"} | ${summary.title || "(untitled)"}\n`,
    );
  }

  if (invalidCount > 0) {
    throw new Error(`${invalidCount} decision file(s) failed structural validation`);
  }
  return summaries;
}

async function main(): Promise<void> {
  const [command = "tree", arg] = process.argv.slice(2);
  if (command === "decisions") {
    await validateDecisionsDir();
    return;
  }
  const issues = await loadIssues();
  if (command === "tree") {
    printTree(issues);
    return;
  }
  if (command === "ready") {
    printReady(issues);
    return;
  }
  if (command === "show") {
    printIssueDetail(issues, arg);
    return;
  }
  throw new Error(`Unknown command: ${command} (expected: tree | ready | show <id> | decisions)`);
}

const isMain =
  typeof process.argv[1] === "string" &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  main().catch((error: unknown) => {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  });
}
