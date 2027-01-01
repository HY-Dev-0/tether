import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(SCRIPT_DIR, "..");
const REPO_ROOT = path.resolve(EXT_ROOT, "..");

export const SUPPORTED_LOCALES = [
  "en",
  "zh-CN",
  "ja",
  "ko",
  "es",
  "fr",
  "pt-BR",
  "ru",
  "ar",
] as const;

export type SupportedLocale = (typeof SUPPORTED_LOCALES)[number];

export const DEFAULT_I18N_PATCHES_DIR = path.join(EXT_ROOT, "targets", "brand", "i18n-patches");

const LOCALE_EXPORT_NAME: Readonly<Record<SupportedLocale, string>> = {
  en: "en",
  "zh-CN": "zhCN",
  ja: "ja",
  ko: "ko",
  es: "es",
  fr: "fr",
  "pt-BR": "ptBR",
  ru: "ru",
  ar: "ar",
};

const FORBIDDEN_SEGMENTS = new Set(["__proto__", "constructor", "prototype"]);
const INTERPOLATION_RE = /\{\{[^}]+\}\}/gu;
const ASCII_LETTER_RE = /[A-Za-z]/u;
const PASEO_RE = /paseo/iu;

const UNIVERSAL_PASSTHROUGH_VALUES = new Set([
  "App Store",
  "Google Play",
  "Discord",
  "Buy Me a Coffee",
  "OpenAI",
  "Claude",
  "Claude Code",
  "Ghostty",
  "Nikus",
  "Zinc",
  "Midnight",
  "Nightly",
  "Tailscale",
  "Hub",
  "Git",
  "Shell",
  "Worktree",
  "SSH",
  "ACP",
  "URI",
  "OAuth",
  "MCP URL",
  "Web",
  "iOS",
  "Android",
  "Markdown",
  "HTML",
  "Diff",
  "Enter",
  "Tab",
  "English",
  "Tether",
  "claude",
  "--dangerously-skip-permissions",
  "my-workspace",
  "sk-...",
  "https://mcp.example.com",
  "PID {{pid}}",
  "{{modifier}}+Enter",
]);

const LATIN_COGNATE_ALLOWLIST: Partial<Record<SupportedLocale, ReadonlySet<string>>> = {
  es: new Set([
    "Auto",
    "Avatar",
    "Base",
    "base",
    "Chat",
    "Color",
    "Color, {{value}}",
    "Commits",
    "Daemon",
    "Editor",
    "Error",
    "General",
    "Host",
    "Hosts",
    "Local",
    "Localhost",
    "Manual",
    "Merge request",
    "Merge requests",
    "Mini",
    "Monitor",
    "Pipeline",
    "Plan",
    "Plugin",
    "Plugins",
    "Prompt",
    "Pull request",
    "Pull requests",
    "Relay",
    "Scripts",
    "Skill",
    "Terminal",
    "URLs",
    "{{count}} host",
    "{{count}} hosts",
    "{{count}} plugins",
  ]),
  fr: new Set([
    "Actions",
    "Active",
    "Adoption",
    "Agent",
    "Agents",
    "Arguments",
    "Auto",
    "Auto ({{icon}})",
    "Avatar",
    "Base",
    "base",
    "Branches",
    "Chat",
    "Client",
    "Cloud",
    "Commits",
    "Daemon",
    "Diagnostic",
    "diagnostic",
    "Direct",
    "Docs",
    "Fetch",
    "Guide",
    "Image",
    "Images",
    "Indigo",
    "Installation",
    "Instructions",
    "Isolation",
    "Local",
    "Localhost",
    "Maintenance",
    "Merge request",
    "Merge requests",
    "Message",
    "Microphone",
    "Mini",
    "Mobile",
    "Mode",
    "Notifications",
    "Orange",
    "Orchestration",
    "Pipeline",
    "Plan",
    "Plugin",
    "Plugins",
    "Port",
    "port {{port}}",
    "Prompt",
    "Pull",
    "Pull request",
    "Pull requests",
    "Pull request #{{number}}",
    "Push",
    "Scripts",
    "Services",
    "Session",
    "Skill",
    "Skills",
    "Source",
    "Sources",
    "Stable",
    "Terminal",
    "Tunnel",
    "Version",
    "Via",
    "Via {{host}}",
    "Via {{origin}}",
    "Violet",
    "{{count}} agent",
    "{{count}} agents",
    "{{count}} image",
    "{{count}} images",
    "{{count}} plugins",
    "{{used}} / {{max}} tokens",
  ]),
  "pt-BR": new Set([
    "Auto",
    "Avatar",
    "Base",
    "base",
    "Branch",
    "Branches",
    "Chat",
    "Commit",
    "Commits",
    "Daemon",
    "Desktop",
    "Docs",
    "Editor",
    "Fetch",
    "Host",
    "Hosts",
    "Layout",
    "Link",
    "Local",
    "Localhost",
    "Log",
    "Manual",
    "Merge request",
    "Merge requests",
    "Merge request !{{number}}",
    "Mini",
    "Monitor",
    "MRs",
    "Offline",
    "Online",
    "Pipeline",
    "Plugin",
    "Plugins",
    "Prompt",
    "PRs",
    "Pull",
    "Pull request",
    "Pull requests",
    "Pull request #{{number}}",
    "Push",
    "Relay",
    "Scripts",
    "Skill",
    "Skills",
    "Status",
    "Terminal",
    "Timeout",
    "URLs",
    "Via",
    "Via {{host}}",
    "Via {{origin}}",
    "Workspace",
    "Workspaces",
    "{{count}} host",
    "{{count}} hosts",
    "{{count}} plugins",
    "{{count}} workspace",
    "{{count}} workspaces",
    "{{used}} / {{max}} tokens",
  ]),
};

const PRESERVED_TECHNICAL_PATTERNS: readonly RegExp[] = [
  /`paseo[^`]*`/gu,
  /\$?PASEO_[A-Z0-9_]+/gu,
  /relay\.paseo\.sh/gu,
  /paseo\.json/gu,
  /\bhermes mcp login paseo\b/gu,
  /\b(?:choose|elige|choisissez|escolha)\s+paseo\b/gu,
  /(?:选择\s*paseo|paseo\s*を選んで|paseo를\s*선택|выберите\s+paseo|واختر\s+paseo)/gu,
  /\b(?:sign in to|inicia sesión en|connectez-vous à|faça login em)\s+paseo\b/gu,
  /(?:登录\s*paseo|paseo\s*にサインイン|paseo에\s*로그인|войдите в\s+paseo|سجّل الدخول إلى\s+paseo)/gu,
  /\b(?:Kept a|a)\s+paseo\s+command\b/gu,
  /(?:paseo\s*命令|paseo\s*コマンド|paseo\s*명령|comando\s+paseo|commande\s+paseo|Команда\s+paseo|أمر\s+paseo)/gu,
];

export interface LocaleAuditStats {
  locale: SupportedLocale;
  totalKeys: number;
  patchEntries: number;
  classAGapsFixed: number;
  classBBrandRewrites: number;
  preservedTechnicalTokens: number;
  remainingClassAGaps: number;
  remainingClassBBrandLeaks: number;
  missingTechnicalTokens: number;
  interpolationMismatches: number;
  schemaViolations: number;
}

export interface AuditReport {
  ok: boolean;
  locales: Record<SupportedLocale, LocaleAuditStats>;
  violations: string[];
}

function compareUtf16(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function flattenStrings(
  value: unknown,
  prefix = "",
  out: Record<string, string> = {},
): Record<string, string> {
  if (typeof value === "string") {
    out[prefix] = value;
    return out;
  }
  if (!isPlainObject(value)) {
    return out;
  }
  for (const [key, child] of Object.entries(value)) {
    flattenStrings(child, prefix ? `${prefix}.${key}` : key, out);
  }
  return out;
}

function getPlaceholdersSignature(text: string): string {
  const matches = text.match(INTERPOLATION_RE);
  if (!matches || matches.length === 0) return "";
  return matches.sort(compareUtf16).join("|");
}

function isAllowedSameAsEnglish(locale: SupportedLocale, value: string): boolean {
  if (UNIVERSAL_PASSTHROUGH_VALUES.has(value)) {
    return true;
  }
  const withoutPlaceholders = value.replace(INTERPOLATION_RE, "");
  if (!ASCII_LETTER_RE.test(withoutPlaceholders)) {
    return true;
  }
  const cognates = LATIN_COGNATE_ALLOWLIST[locale];
  return cognates ? cognates.has(value) : false;
}

export function stripPreservedTechnicalPaseoTokens(text: string): string {
  let result = text;
  for (const pattern of PRESERVED_TECHNICAL_PATTERNS) {
    result = result.replace(pattern, "");
  }
  return result;
}

export function extractPreservedTechnicalPaseoTokens(text: string): string[] {
  const tokens: string[] = [];
  let remaining = text;
  for (const pattern of PRESERVED_TECHNICAL_PATTERNS) {
    const matches = remaining.match(pattern);
    if (matches) {
      tokens.push(...matches);
      remaining = remaining.replace(pattern, " ");
    }
  }
  return tokens.sort(compareUtf16);
}

function validatePatchKey(dotPath: string): string[] {
  const segments = dotPath.split(".");
  if (segments.length === 0 || segments.some((seg) => seg.length === 0)) {
    throw new Error(`Invalid empty segment in i18n patch key: ${JSON.stringify(dotPath)}`);
  }
  for (const seg of segments) {
    if (FORBIDDEN_SEGMENTS.has(seg)) {
      throw new Error(`Forbidden prototype segment "${seg}" in i18n patch key: ${dotPath}`);
    }
  }
  return segments;
}

export function applyFlatPatchToNestedResource<T extends Record<string, unknown>>(
  resource: T,
  flatPatch: Readonly<Record<string, string>>,
): T {
  const ownedNodes = new WeakSet<object>([resource]);
  for (const [dotPath, value] of Object.entries(flatPatch)) {
    const segments = validatePatchKey(dotPath);
    let cursor: Record<string, unknown> = resource;
    for (let i = 0; i < segments.length - 1; i += 1) {
      const seg = segments[i]!;
      const existing = Object.prototype.hasOwnProperty.call(cursor, seg) ? cursor[seg] : undefined;
      if (isPlainObject(existing)) {
        if (!ownedNodes.has(existing)) {
          const clone: Record<string, unknown> = { ...existing };
          ownedNodes.add(clone);
          cursor[seg] = clone;
          cursor = clone;
        } else {
          cursor = existing;
        }
      } else {
        const created: Record<string, unknown> = {};
        ownedNodes.add(created);
        cursor[seg] = created;
        cursor = created;
      }
    }
    const lastSeg = segments[segments.length - 1]!;
    cursor[lastSeg] = value;
  }
  return resource;
}

export async function loadUpstreamResources(
  repoRoot: string = REPO_ROOT,
): Promise<Record<SupportedLocale, Record<string, unknown>>> {
  const resourcesDir = path.join(repoRoot, "packages", "app", "src", "i18n", "resources");
  const out = {} as Record<SupportedLocale, Record<string, unknown>>;

  if (typeof process.versions.bun === "string") {
    for (const locale of SUPPORTED_LOCALES) {
      const filePath = path.join(resourcesDir, `${locale}.ts`);
      const mod = (await import(pathToFileURL(filePath).href)) as Record<string, unknown>;
      const exportName = LOCALE_EXPORT_NAME[locale];
      const resource = mod[exportName];
      if (!isPlainObject(resource)) {
        throw new Error(`Missing export "${exportName}" in ${filePath}`);
      }
      out[locale] = resource;
    }
    return structuredClone(out);
  }

  // Node / Vitest fallback: upstream resources use extensionless TS imports.
  const rootRequire = createRequire(path.join(repoRoot, "package.json"));
  const esbuild = rootRequire("esbuild") as {
    buildSync(options: {
      stdin: { contents: string; resolveDir: string; loader: "ts" };
      bundle: boolean;
      write: boolean;
      format: "cjs";
      platform: "node";
    }): { outputFiles: Array<{ text: string }> };
  };
  const virtualEntry = SUPPORTED_LOCALES.map(
    (locale) => `export { ${LOCALE_EXPORT_NAME[locale]} } from "./${locale}";`,
  ).join("\n");
  const built = esbuild.buildSync({
    stdin: { contents: virtualEntry, resolveDir: resourcesDir, loader: "ts" },
    bundle: true,
    write: false,
    format: "cjs",
    platform: "node",
  });
  const mod = { exports: {} as Record<string, unknown> };
  const evaluator = new Function("exports", "module", built.outputFiles[0]!.text);
  evaluator(mod.exports, mod);

  for (const locale of SUPPORTED_LOCALES) {
    const exportName = LOCALE_EXPORT_NAME[locale];
    const resource = mod.exports[exportName];
    if (!isPlainObject(resource)) {
      throw new Error(`Missing bundled export "${exportName}" for locale ${locale}`);
    }
    out[locale] = resource;
  }
  return structuredClone(out);
}

export async function loadUpstreamFlattenedResources(
  repoRoot: string = REPO_ROOT,
): Promise<Record<SupportedLocale, Record<string, string>>> {
  const nested = await loadUpstreamResources(repoRoot);
  const out = {} as Record<SupportedLocale, Record<string, string>>;
  for (const locale of SUPPORTED_LOCALES) {
    out[locale] = flattenStrings(nested[locale]);
  }
  return out;
}

export function loadBrandI18nPatches(
  patchesDir: string = DEFAULT_I18N_PATCHES_DIR,
): Record<SupportedLocale, Record<string, string>> {
  const out = {} as Record<SupportedLocale, Record<string, string>>;
  for (const locale of SUPPORTED_LOCALES) {
    const filePath = path.join(patchesDir, `${locale}.json`);
    const raw = readFileSync(filePath, "utf8");
    const parsed: unknown = JSON.parse(raw);
    if (!isPlainObject(parsed)) {
      throw new Error(`Patch file ${filePath} must contain a JSON object`);
    }
    out[locale] = parsed as Record<string, string>;
  }
  return out;
}

function checkPatchSchema(
  locale: SupportedLocale,
  patch: Record<string, string>,
  upstreamMap: Record<string, string>,
  violations: string[],
): number {
  let count = 0;
  const keys = Object.keys(patch);
  const sorted = [...keys].sort(compareUtf16);
  for (let i = 0; i < keys.length; i += 1) {
    if (keys[i] !== sorted[i]) {
      count += 1;
      violations.push(
        `[${locale}] schema: keys are not sorted lexicographically (at index ${i}: "${keys[i]}" vs "${sorted[i]}")`,
      );
      break;
    }
  }

  for (const [key, value] of Object.entries(patch)) {
    const segments = key.split(".");
    if (segments.length === 0 || segments.some((s) => s.length === 0)) {
      count += 1;
      violations.push(`[${locale}] schema: invalid empty segment in key "${key}"`);
      continue;
    }
    const badSeg = segments.find((s) => FORBIDDEN_SEGMENTS.has(s));
    if (badSeg) {
      count += 1;
      violations.push(`[${locale}] schema: forbidden prototype segment "${badSeg}" in "${key}"`);
      continue;
    }
    if (!Object.prototype.hasOwnProperty.call(upstreamMap, key)) {
      count += 1;
      violations.push(`[${locale}] schema: unknown key "${key}"`);
      continue;
    }
    if (typeof value !== "string" || value.trim().length === 0) {
      count += 1;
      violations.push(`[${locale}] schema: empty or non-string value for "${key}"`);
      continue;
    }
    if (value === upstreamMap[key]) {
      count += 1;
      violations.push(`[${locale}] schema: redundant no-op patch for "${key}"`);
    }
  }
  return count;
}

function auditSingleLocale(
  locale: SupportedLocale,
  upstreamMap: Record<string, string>,
  patchMap: Record<string, string>,
  enUpstream: Record<string, string>,
  violations: string[],
): LocaleAuditStats {
  const schemaViolations = checkPatchSchema(locale, patchMap, upstreamMap, violations);
  const stats: LocaleAuditStats = {
    locale,
    totalKeys: Object.keys(upstreamMap).length,
    patchEntries: Object.keys(patchMap).length,
    classAGapsFixed: 0,
    classBBrandRewrites: 0,
    preservedTechnicalTokens: 0,
    remainingClassAGaps: 0,
    remainingClassBBrandLeaks: 0,
    missingTechnicalTokens: 0,
    interpolationMismatches: 0,
    schemaViolations,
  };

  for (const [key, upstreamVal] of Object.entries(upstreamMap)) {
    const hasPatch = Object.prototype.hasOwnProperty.call(patchMap, key);
    const effectiveVal =
      hasPatch && typeof patchMap[key] === "string" ? patchMap[key]! : upstreamVal;
    auditSingleEntry(
      locale,
      key,
      upstreamVal,
      effectiveVal,
      hasPatch,
      enUpstream,
      stats,
      violations,
    );
  }
  return stats;
}

function auditSingleEntry(
  locale: SupportedLocale,
  key: string,
  upstreamVal: string,
  effectiveVal: string,
  hasPatch: boolean,
  enUpstream: Record<string, string>,
  stats: LocaleAuditStats,
  violations: string[],
): void {
  const hasEnKey = Object.prototype.hasOwnProperty.call(enUpstream, key);
  if (hasEnKey || hasPatch) {
    const refVal = hasEnKey ? enUpstream[key]! : upstreamVal;
    const expectedSig = getPlaceholdersSignature(refVal);
    const actualSig = getPlaceholdersSignature(effectiveVal);
    if (expectedSig !== actualSig) {
      stats.interpolationMismatches += 1;
      violations.push(
        `[${locale}] interpolation: "${key}" expected [${expectedSig}] got [${actualSig}]`,
      );
    }
  }

  if (locale !== "en" && hasEnKey) {
    const enVal = enUpstream[key]!;
    const wasGap = upstreamVal === enVal && !isAllowedSameAsEnglish(locale, enVal);
    const isStillGap = effectiveVal === enVal && !isAllowedSameAsEnglish(locale, enVal);
    if (wasGap && !isStillGap) {
      stats.classAGapsFixed += 1;
    }
    if (isStillGap) {
      stats.remainingClassAGaps += 1;
      violations.push(`[${locale}] class-a: untranslated "${key}": ${JSON.stringify(enVal)}`);
    }
  }

  const hadDisplayPaseo = PASEO_RE.test(stripPreservedTechnicalPaseoTokens(upstreamVal));
  const hasDisplayPaseo = PASEO_RE.test(stripPreservedTechnicalPaseoTokens(effectiveVal));
  if (hadDisplayPaseo && !hasDisplayPaseo) {
    stats.classBBrandRewrites += 1;
  }
  if (hasDisplayPaseo) {
    stats.remainingClassBBrandLeaks += 1;
    violations.push(
      `[${locale}] class-b: display brand leak in "${key}": ${JSON.stringify(effectiveVal)}`,
    );
  }

  const expectedTech = extractPreservedTechnicalPaseoTokens(upstreamVal);
  if (expectedTech.length === 0) return;
  const actualTech = extractPreservedTechnicalPaseoTokens(effectiveVal);
  if (expectedTech.join("\0") !== actualTech.join("\0")) {
    stats.missingTechnicalTokens += 1;
    violations.push(
      `[${locale}] tech-token: "${key}" expected ${JSON.stringify(expectedTech)} got ${JSON.stringify(actualTech)}`,
    );
  } else {
    stats.preservedTechnicalTokens += expectedTech.length;
  }
}

export async function auditUpstreamI18nWithPatches(input?: {
  upstream?: Record<SupportedLocale, Record<string, string>>;
  patches?: Record<SupportedLocale, Record<string, string>>;
  repoRoot?: string;
  patchesDir?: string;
}): Promise<AuditReport> {
  const upstream = input?.upstream ?? (await loadUpstreamFlattenedResources(input?.repoRoot));
  const patches = input?.patches ?? loadBrandI18nPatches(input?.patchesDir);
  const violations: string[] = [];
  const locales = {} as Record<SupportedLocale, LocaleAuditStats>;

  for (const locale of SUPPORTED_LOCALES) {
    locales[locale] = auditSingleLocale(
      locale,
      upstream[locale],
      patches[locale],
      upstream.en,
      violations,
    );
  }

  return {
    ok: violations.length === 0,
    locales,
    violations,
  };
}

function printReport(report: AuditReport): void {
  const lines = [
    "Upstream 9-locale i18n audit (W10I-B / DEC-020)",
    "locale  | keys | patches | classA_fixed | classB_rewritten | tech_kept | violations",
    "--------|------|---------|--------------|------------------|-----------|-----------",
  ];
  for (const locale of SUPPORTED_LOCALES) {
    const s = report.locales[locale];
    const errs =
      s.remainingClassAGaps +
      s.remainingClassBBrandLeaks +
      s.missingTechnicalTokens +
      s.interpolationMismatches +
      s.schemaViolations;
    lines.push(
      `${locale.padEnd(7)} | ${String(s.totalKeys).padStart(4)} | ${String(s.patchEntries).padStart(7)} | ${String(s.classAGapsFixed).padStart(12)} | ${String(s.classBBrandRewrites).padStart(16)} | ${String(s.preservedTechnicalTokens).padStart(9)} | ${String(errs).padStart(10)}`,
    );
  }
  process.stdout.write(`${lines.join("\n")}\n`);
  if (!report.ok) {
    const preview = report.violations.slice(0, 60).join("\n");
    const extra =
      report.violations.length > 60
        ? `\n... and ${report.violations.length - 60} more violation(s)`
        : "";
    process.stderr.write(
      `Audit failed (${report.violations.length} violation(s)):\n${preview}${extra}\n`,
    );
  }
}

const isMain =
  (import.meta as ImportMeta & { main?: boolean }).main ??
  (typeof process.argv[1] === "string" &&
    path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url)));

if (isMain) {
  const report = await auditUpstreamI18nWithPatches();
  printReport(report);
  process.exit(report.ok ? 0 : 1);
}
