import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import vm from "node:vm";
import { promisify } from "node:util";
import { describe, expect, it } from "vitest";
import { SYNC_PRESET_GROUPS } from "../../../plugin/shared/sync-policy.js";

const execFileAsync = promisify(execFile);
const nodeRequire = createRequire(import.meta.url);

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(TEST_DIR, "..", "..", "..");
const REPO_ROOT = path.resolve(EXT_ROOT, "..");
const AUDIT_SCRIPT_PATH = path.join(EXT_ROOT, "scripts", "audit-i18n.ts");
const BRAND_SCRIPT_CJS = path.join(EXT_ROOT, "targets", "brand", "brand-web-ui.cjs");
const GUIDES_DIR = path.join(EXT_ROOT, "guides");

const EXPECTED_LOCALES = ["en", "zh-CN", "ja", "ko", "es", "fr", "pt-BR", "ru", "ar"] as const;
type ExpectedLocale = (typeof EXPECTED_LOCALES)[number];

const README_FILES = [
  "README.md",
  "README.zh-CN.md",
  "README.ja.md",
  "README.ko.md",
  "README.es.md",
  "README.fr.md",
  "README.pt-BR.md",
  "README.ru.md",
  "README.ar.md",
] as const;

const FORBIDDEN_README_TOKENS = [
  "hoplite.sh",
  "encore.dev",
  "logits.com",
  "my.host",
  "coreload.com",
  "paseo.sh/sponsor",
  "github.com/sponsors/boudra",
  "x.com/moboudra",
  "discord.gg/jz8T2uahpH",
  "reddit.com/r/PaseoAI",
  "npm install -g @getpaseo/cli",
  "ghcr.io/getpaseo/paseo",
  "cnb.cool",
  "Gemini CLI",
  "(agy)",
  "（agy）",
  "项目规范与主线合并手册",
  "tether/docs/",
  "无代理",
  "远端免预装 SSH",
  "sin agente",
  "sans agent",
  "sem agente",
  "بلا وكيل",
  "에이전트리스",
  "エージェントレス",
  "безагентный",
] as const;

const EXTERNAL_SCHEME_RE = /^(?:https?:|mailto:|tel:|data:|#)/iu;

function stripMarkdownCode(markdown: string): string {
  const out: string[] = [];
  let inFence = false;
  for (const line of markdown.split(/\r?\n/u)) {
    const trimmed = line.trimStart();
    if (trimmed.startsWith("```") || trimmed.startsWith("~~~")) {
      inFence = !inFence;
      continue;
    }
    if (!inFence) {
      out.push(line.replace(/`[^`]*`/gu, ""));
    }
  }
  return out.join("\n");
}

function normalizeRelativeTarget(rawTarget: string): string | null {
  const firstToken = rawTarget.trim().split(/\s+/u)[0] ?? "";
  const unwrapped =
    firstToken.startsWith("<") && firstToken.endsWith(">") ? firstToken.slice(1, -1) : firstToken;
  if (!unwrapped || EXTERNAL_SCHEME_RE.test(unwrapped)) {
    return null;
  }
  const clean = unwrapped.split("#")[0]?.split("?")[0] ?? "";
  return clean || null;
}

function extractRelativeTargets(markdown: string): string[] {
  const scrubbed = stripMarkdownCode(markdown);
  const targets: string[] = [];
  const mdLinkRe = /!?\[[^\]]*\]\(([^)\n]+)\)/gu;
  for (const match of scrubbed.matchAll(mdLinkRe)) {
    const normalized = normalizeRelativeTarget(match[1] ?? "");
    if (normalized) targets.push(normalized);
  }
  const htmlAttrRe = /\b(?:href|src)\s*=\s*(?:"([^"]+)"|'([^']+)')/giu;
  for (const match of scrubbed.matchAll(htmlAttrRe)) {
    const normalized = normalizeRelativeTarget(match[1] ?? match[2] ?? "");
    if (normalized) targets.push(normalized);
  }
  return targets;
}

async function loadIsExcludedPublicPath(): Promise<(repoRel: string) => boolean> {
  try {
    const mod = (await import("../../../scripts/export-public-release-repo.js")) as {
      isExcludedPublicPath?: (repoRel: string) => boolean;
    };
    if (typeof mod.isExcludedPublicPath === "function") {
      return mod.isExcludedPublicPath;
    }
  } catch {
    // Fallback when the public export helper is unavailable.
  }
  return (repoRel: string) => repoRel.startsWith("tether/docs/");
}

interface LocaleAuditStats {
  locale: ExpectedLocale;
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

interface AuditReport {
  ok: boolean;
  locales: Record<ExpectedLocale, LocaleAuditStats>;
  violations: string[];
}

interface AuditI18nModule {
  SUPPORTED_LOCALES: readonly ExpectedLocale[];
  loadUpstreamResources(
    repoRoot?: string,
  ): Promise<Record<ExpectedLocale, Record<string, unknown>>>;
  loadUpstreamFlattenedResources(
    repoRoot?: string,
  ): Promise<Record<ExpectedLocale, Record<string, string>>>;
  loadBrandI18nPatches(patchesDir?: string): Record<ExpectedLocale, Record<string, string>>;
  applyFlatPatchToNestedResource<T extends Record<string, unknown>>(
    resource: T,
    flatPatch: Readonly<Record<string, string>>,
  ): T;
  stripPreservedTechnicalPaseoTokens(text: string): string;
  auditUpstreamI18nWithPatches(input?: {
    upstream?: Record<ExpectedLocale, Record<string, string>>;
    patches?: Record<ExpectedLocale, Record<string, string>>;
    repoRoot?: string;
    patchesDir?: string;
  }): Promise<AuditReport>;
}

interface BrandWebUiModule {
  DEFAULT_I18N_PATCHES_DIR: string;
  loadI18nPatches(patchesDir?: string): Record<ExpectedLocale, Record<string, string>>;
  buildI18nPatchRuntimeScript(patchesByLocale: Record<string, Record<string, string>>): string;
}

interface I18nextInstance {
  init(options: Record<string, unknown>): Promise<unknown>;
  addResourceBundle(
    lng: string,
    ns: string,
    resources: Record<string, unknown>,
    deep?: boolean,
    overwrite?: boolean,
  ): void;
  getFixedT(lng: string): (key: string, options?: Record<string, unknown>) => string;
}

function createI18nextInstance(): I18nextInstance {
  const rootReq = createRequire(path.join(REPO_ROOT, "package.json"));
  const i18next = rootReq("i18next") as { createInstance(): I18nextInstance };
  return i18next.createInstance();
}

function cloneJson<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function readNestedString(obj: Record<string, unknown>, dotPath: string): unknown {
  let cursor: unknown = obj;
  for (const seg of dotPath.split(".")) {
    if (!cursor || typeof cursor !== "object") return undefined;
    cursor = (cursor as Record<string, unknown>)[seg];
  }
  return cursor;
}

function createMetroVmHarness(patchScript: string) {
  const modules = new Map<
    number,
    { factory: MetroFactory; initialized: boolean; exports: Record<string, unknown> }
  >();
  type MetroFactory = (
    g: unknown,
    r: (id: number) => unknown,
    iD: unknown,
    iA: unknown,
    moduleObj: { exports: Record<string, unknown> },
    exportsObj: Record<string, unknown>,
    depMap: readonly number[],
  ) => void;

  const sandbox: Record<string, unknown> = {
    console,
    Object,
    WeakMap,
    WeakSet,
    Map,
    Set,
    Array,
    String,
    Error,
    TypeError,
  };
  sandbox.globalThis = sandbox;
  sandbox.window = sandbox;
  const context = vm.createContext(sandbox);

  // Execute the generated runtime patch script FIRST, before Metro sets globalThis.__d.
  vm.runInContext(patchScript, context, { filename: "tether-i18n-patch.js" });

  // Simulate Metro entry bundle installing globalThis.__d = define.
  sandbox.__d = function define(factory: MetroFactory, moduleId: number) {
    modules.set(moduleId, { factory, initialized: false, exports: {} });
  };

  function metroRequire(moduleId: number): Record<string, unknown> {
    const rec = modules.get(moduleId);
    if (!rec) throw new Error(`Missing Metro module ${moduleId}`);
    if (!rec.initialized) {
      rec.initialized = true;
      const moduleObj = { exports: rec.exports };
      rec.factory(sandbox, metroRequire, undefined, undefined, moduleObj, rec.exports, []);
      rec.exports = moduleObj.exports;
    }
    return rec.exports;
  }

  return { sandbox, metroRequire };
}

describe("W10I-B upstream 9-locale i18n patches, READMEs, and exclusive guides", () => {
  it("passes strict audit across all 9 locales with zero Class A gaps, zero Class B leaks, and 100% technical token preservation", async () => {
    const auditMod = (await import(pathToFileURL(AUDIT_SCRIPT_PATH).href)) as AuditI18nModule;
    expect([...auditMod.SUPPORTED_LOCALES]).toEqual([...EXPECTED_LOCALES]);

    const patches = auditMod.loadBrandI18nPatches();
    const upstream = await auditMod.loadUpstreamFlattenedResources(REPO_ROOT);
    const report = await auditMod.auditUpstreamI18nWithPatches({ upstream, patches });

    expect(report.violations).toEqual([]);
    expect(report.ok).toBe(true);

    for (const locale of EXPECTED_LOCALES) {
      const stats = report.locales[locale];
      expect(stats.remainingClassAGaps, `${locale} Class A gaps`).toBe(0);
      expect(stats.remainingClassBBrandLeaks, `${locale} Class B brand leaks`).toBe(0);
      expect(stats.missingTechnicalTokens, `${locale} missing technical tokens`).toBe(0);
      expect(stats.interpolationMismatches, `${locale} interpolation mismatches`).toBe(0);
      expect(stats.schemaViolations, `${locale} schema violations`).toBe(0);
      expect(stats.classBBrandRewrites, `${locale} expected brand rewrites`).toBeGreaterThan(80);
    }

    const effective = (locale: ExpectedLocale, key: string): string =>
      patches[locale][key] ?? upstream[locale][key] ?? "";

    // Previously untranslated plugin logs fixed in all 5 locales.
    for (const locale of ["ar", "es", "ja", "pt-BR", "ru"] as const) {
      expect(effective(locale, "settings.plugins.logs.action"), locale).not.toBe("Logs");
    }

    // Display brand aligned to Tether across all 9 locales.
    for (const locale of EXPECTED_LOCALES) {
      const title = effective(locale, "onboarding.title");
      expect(title, locale).toContain("Tether");
      expect(title, locale).not.toMatch(/paseo/iu);
    }

    // Technical tokens preserved verbatim while display brand becomes Tether.
    for (const locale of EXPECTED_LOCALES) {
      expect(effective(locale, "settings.project.readFailures.failedTitle"), locale).toContain(
        "paseo.json",
      );
      const relayHint = effective(locale, "devices.relay.server.defaultHint");
      expect(relayHint, locale).toContain("relay.paseo.sh");
      expect(auditMod.stripPreservedTechnicalPaseoTokens(relayHint), locale).not.toMatch(/paseo/iu);
      const serviceHint = effective(locale, "settings.project.scripts.serviceHint");
      expect(serviceHint, locale).toContain("Tether");
      expect(serviceHint, locale).toContain("$PASEO_PORT");
      const hermes = effective(locale, "mcpServer.connect.signInSteps.hermes");
      expect(hermes, locale).toContain("Tether");
      expect(hermes, locale).toContain("hermes mcp login paseo");
      const keptForeign = effective(locale, "desktop.integrations.cli.keptForeign");
      expect(keptForeign, locale).toContain("Tether");
      expect(keptForeign, locale).toMatch(/paseo/u);
    }
  });

  it("rejects schema errors, interpolation drift, Class A gaps, Class B leaks, and corrupted technical tokens", async () => {
    const auditMod = (await import(pathToFileURL(AUDIT_SCRIPT_PATH).href)) as AuditI18nModule;
    const baseUpstream = await auditMod.loadUpstreamFlattenedResources(REPO_ROOT);
    const basePatches = auditMod.loadBrandI18nPatches();

    // Unknown key
    const unknownKeyPatches = cloneJson(basePatches);
    unknownKeyPatches.en["does.not.exist"] = "Nope";
    const rUnknown = await auditMod.auditUpstreamI18nWithPatches({
      upstream: baseUpstream,
      patches: unknownKeyPatches,
    });
    expect(rUnknown.ok).toBe(false);
    expect(rUnknown.locales.en.schemaViolations).toBeGreaterThan(0);

    // Empty value
    const emptyValPatches = cloneJson(basePatches);
    emptyValPatches.en["onboarding.title"] = "";
    const rEmpty = await auditMod.auditUpstreamI18nWithPatches({
      upstream: baseUpstream,
      patches: emptyValPatches,
    });
    expect(rEmpty.ok).toBe(false);
    expect(rEmpty.locales.en.schemaViolations).toBeGreaterThan(0);

    // Redundant no-op entry equal to upstream
    const noopPatches = cloneJson(basePatches);
    noopPatches.en["common.actions.back"] = baseUpstream.en["common.actions.back"]!;
    const rNoop = await auditMod.auditUpstreamI18nWithPatches({
      upstream: baseUpstream,
      patches: noopPatches,
    });
    expect(rNoop.ok).toBe(false);
    expect(rNoop.locales.en.schemaViolations).toBeGreaterThan(0);

    // Unsorted keys
    const unsortedEn: Record<string, string> = {};
    const enKeys = Object.keys(basePatches.en);
    unsortedEn[enKeys[enKeys.length - 1]!] = basePatches.en[enKeys[enKeys.length - 1]!]!;
    for (const k of enKeys.slice(0, -1)) unsortedEn[k] = basePatches.en[k]!;
    const unsortedPatches = { ...cloneJson(basePatches), en: unsortedEn };
    const rUnsorted = await auditMod.auditUpstreamI18nWithPatches({
      upstream: baseUpstream,
      patches: unsortedPatches,
    });
    expect(rUnsorted.ok).toBe(false);
    expect(rUnsorted.locales.en.schemaViolations).toBeGreaterThan(0);

    // Prototype pollution segments rejected in both audit and applier
    for (const badKey of ["__proto__.polluted", "constructor.prototype.polluted", "prototype.x"]) {
      expect(() =>
        auditMod.applyFlatPatchToNestedResource(
          { onboarding: { title: "Welcome" } },
          { [badKey]: "boom" },
        ),
      ).toThrow(/forbidden|prototype/iu);
      const badPatches = cloneJson(basePatches);
      badPatches.en[badKey] = "boom";
      const rBad = await auditMod.auditUpstreamI18nWithPatches({
        upstream: baseUpstream,
        patches: badPatches,
      });
      expect(rBad.ok).toBe(false);
      expect(rBad.locales.en.schemaViolations).toBeGreaterThan(0);
    }

    // Interpolation placeholder mismatch
    const badInterp = cloneJson(basePatches);
    badInterp["zh-CN"]["settings.plugins.logs.title"] = "日志（缺少占位符）";
    const rInterp = await auditMod.auditUpstreamI18nWithPatches({
      upstream: baseUpstream,
      patches: badInterp,
    });
    expect(rInterp.ok).toBe(false);
    expect(rInterp.locales["zh-CN"].interpolationMismatches).toBeGreaterThan(0);

    // Remaining Class A untranslated English gap
    const dropLogs = cloneJson(basePatches);
    delete dropLogs.ja["settings.plugins.logs.action"];
    const rClassA = await auditMod.auditUpstreamI18nWithPatches({
      upstream: baseUpstream,
      patches: dropLogs,
    });
    expect(rClassA.ok).toBe(false);
    expect(rClassA.locales.ja.remainingClassAGaps).toBeGreaterThan(0);

    // Remaining Class B display Paseo leak
    const dropBrand = cloneJson(basePatches);
    delete dropBrand.en["onboarding.title"];
    const rClassB = await auditMod.auditUpstreamI18nWithPatches({
      upstream: baseUpstream,
      patches: dropBrand,
    });
    expect(rClassB.ok).toBe(false);
    expect(rClassB.locales.en.remainingClassBBrandLeaks).toBeGreaterThan(0);

    // Corrupted technical token (paseo.json -> tether.json, $PASEO_PORT -> $TETHER_PORT)
    const corruptTech = cloneJson(basePatches);
    corruptTech.en["settings.project.readFailures.failedTitle"] = "Couldn't load tether.json";
    corruptTech.en["settings.project.scripts.serviceHint"] =
      "Tether supervises the process and assigns a port via $TETHER_PORT";
    const rTech = await auditMod.auditUpstreamI18nWithPatches({
      upstream: baseUpstream,
      patches: corruptTech,
    });
    expect(rTech.ok).toBe(false);
    expect(rTech.locales.en.missingTechnicalTokens).toBeGreaterThanOrEqual(2);
  });

  it("applies patches with copy-on-write isolation so shared upstream sub-objects never bleed across locales", async () => {
    const auditMod = (await import(pathToFileURL(AUDIT_SCRIPT_PATH).href)) as AuditI18nModule;
    const raw = await auditMod.loadUpstreamResources(REPO_ROOT);
    const patches = auditMod.loadBrandI18nPatches();

    // Confirm upstream really shares references for these sub-trees.
    const enLayoutBefore = raw.en.settings as Record<string, unknown>;
    const jaLayoutBefore = raw.ja.settings as Record<string, unknown>;
    expect(enLayoutBefore.layout).toBe(jaLayoutBefore.layout);
    const jaPluginsBefore = jaLayoutBefore.plugins as Record<string, unknown>;
    const esPluginsBefore = (raw.es.settings as Record<string, unknown>).plugins as Record<
      string,
      unknown
    >;
    expect(jaPluginsBefore.logs).toBe(esPluginsBefore.logs);

    auditMod.applyFlatPatchToNestedResource(raw.ja, patches.ja);
    auditMod.applyFlatPatchToNestedResource(raw.ar, patches.ar);
    auditMod.applyFlatPatchToNestedResource(raw.es, patches.es);

    expect(readNestedString(raw.en, "settings.layout.openInSidePane.title")).toBe("Open location");
    expect(readNestedString(raw.ja, "settings.layout.openInSidePane.title")).not.toBe(
      "Open location",
    );
    expect(readNestedString(raw.ar, "settings.layout.openInSidePane.title")).not.toBe(
      readNestedString(raw.ja, "settings.layout.openInSidePane.title"),
    );
    expect(readNestedString(raw.ja, "settings.plugins.logs.action")).not.toBe(
      readNestedString(raw.ar, "settings.plugins.logs.action"),
    );
    expect(readNestedString(raw.es, "settings.plugins.logs.action")).not.toBe(
      readNestedString(raw.ja, "settings.plugins.logs.action"),
    );
    expect(readNestedString(raw.en, "settings.host.workspaces.archiveAfterMerge.label")).toBe(
      "Archive merged PR workspaces",
    );
    const enSettings = raw.en.settings as Record<string, Record<string, Record<string, unknown>>>;
    enSettings.layout!.openInSidePane!.title = "MUTATED_BY_CALLER";
    const fresh = await auditMod.loadUpstreamResources(REPO_ROOT);
    expect(readNestedString(fresh.en, "settings.layout.openInSidePane.title")).toBe(
      "Open location",
    );
    expect((fresh.en.settings as Record<string, unknown>).layout).toBe(
      (fresh.ja.settings as Record<string, unknown>).layout,
    );
  });

  it("exits 0 from bun scripts/audit-i18n.ts and prints all 9 locale codes", async () => {
    const res = await execFileAsync("bun", ["scripts/audit-i18n.ts"], { cwd: EXT_ROOT });
    for (const locale of EXPECTED_LOCALES) {
      expect(res.stdout).toContain(locale);
    }
  });

  it("patches Metro __d sync & lazy locale chunks cleanly inside node:vm and initializes real i18next", async () => {
    const auditMod = (await import(pathToFileURL(AUDIT_SCRIPT_PATH).href)) as AuditI18nModule;
    const brandMod = nodeRequire(BRAND_SCRIPT_CJS) as BrandWebUiModule;
    const patches = brandMod.loadI18nPatches();
    const script = brandMod.buildI18nPatchRuntimeScript(patches);

    expect(script).toContain('"use strict"');
    expect(script.toLowerCase()).not.toContain("</script");

    const raw = await auditMod.loadUpstreamResources(REPO_ROOT);
    const { sandbox, metroRequire } = createMetroVmHarness(script);
    const define = sandbox.__d as (
      factory: (
        g: unknown,
        r: (id: number) => unknown,
        iD: unknown,
        iA: unknown,
        m: { exports: Record<string, unknown> },
        e: Record<string, unknown>,
      ) => void,
      id: number,
    ) => void;

    // Register synchronous en module, unrelated non-locale module, lazy chunks, and an i18next exporter.
    define((_g, _r, _iD, _iA, _m, exports) => {
      exports.en = raw.en;
    }, 101);
    define((_g, _r, _iD, _iA, _m, exports) => {
      exports.en = { notALocale: true, onboarding: { title: "Keep untouched" } };
    }, 102);
    define((_g, _r, _iD, _iA, _m, exports) => {
      exports.ja = raw.ja;
    }, 201);
    define((_g, _r, _iD, _iA, _m, exports) => {
      exports.ar = raw.ar;
    }, 202);
    define((_g, _r, _iD, _iA, _m, exports) => {
      exports.es = raw.es;
    }, 203);
    define((_g, _r, _iD, _iA, _m, exports) => {
      exports.zhCN = raw["zh-CN"];
    }, 204);
    define((_g, _r, _iD, _iA, _m, exports) => {
      exports.ptBR = raw["pt-BR"];
    }, 205);

    const directI18n = createI18nextInstance();
    await directI18n.init({ compatibilityJSON: "v4", fallbackLng: "en", resources: {} });
    define((_g, _r, _iD, _iA, _m, exports) => {
      exports.i18n = directI18n;
    }, 301);

    const enMod = metroRequire(101);
    const unrelatedMod = metroRequire(102);
    expect((unrelatedMod.en as { onboarding: { title: string } }).onboarding.title).toBe(
      "Keep untouched",
    );

    const i18n = createI18nextInstance();
    await i18n.init({
      compatibilityJSON: "v4",
      fallbackLng: "en",
      lng: "en",
      resources: { en: { translation: enMod.en } },
      interpolation: { escapeValue: false },
    });

    const jaMod = metroRequire(201);
    const arMod = metroRequire(202);
    const esMod = metroRequire(203);
    const zhMod = metroRequire(204);
    const ptMod = metroRequire(205);
    i18n.addResourceBundle("ja", "translation", jaMod.ja as Record<string, unknown>, true, true);
    i18n.addResourceBundle("ar", "translation", arMod.ar as Record<string, unknown>, true, true);
    i18n.addResourceBundle("es", "translation", esMod.es as Record<string, unknown>, true, true);
    i18n.addResourceBundle(
      "zh-CN",
      "translation",
      zhMod.zhCN as Record<string, unknown>,
      true,
      true,
    );
    i18n.addResourceBundle(
      "pt-BR",
      "translation",
      ptMod.ptBR as Record<string, unknown>,
      true,
      true,
    );

    expect(i18n.getFixedT("en")("onboarding.title")).toBe("Welcome to Tether");
    expect(i18n.getFixedT("zh-CN")("onboarding.title")).toContain("Tether");
    expect(i18n.getFixedT("zh-CN")("onboarding.title")).not.toMatch(/paseo/iu);
    expect(i18n.getFixedT("ja")("settings.plugins.logs.action")).not.toBe("Logs");
    expect(i18n.getFixedT("ar")("settings.plugins.logs.action")).not.toBe("Logs");
    expect(i18n.getFixedT("es")("settings.plugins.logs.action")).not.toBe("Logs");
    expect(i18n.getFixedT("pt-BR")("devices.transport.viaHost")).not.toBe("Via host");

    // Cross-locale shared-object isolation inside VM runtime!
    expect(i18n.getFixedT("en")("settings.plugins.logs.action")).toBe("Logs");
    expect(i18n.getFixedT("en")("settings.layout.openInSidePane.title")).toBe("Open location");
    expect(i18n.getFixedT("ja")("settings.layout.openInSidePane.title")).not.toBe("Open location");

    // Direct i18next export wrapping patches bundles passed to addResourceBundle.
    metroRequire(301);
    directI18n.addResourceBundle(
      "en",
      "translation",
      { onboarding: { title: "Welcome to Paseo" }, schedules: {}, settings: {}, sidebar: {} },
      true,
      true,
    );
    expect(directI18n.getFixedT("en")("onboarding.title")).toBe("Welcome to Tether");

    // Prototype pollution safety on global helper.
    const applyFn = sandbox.__TETHER_APPLY_I18N_PATCHES__ as (
      locale: string,
      resource: Record<string, unknown>,
    ) => void;
    applyFn("en", { __proto__: { polluted: "yes" } });
    expect(({} as { polluted?: string }).polluted).toBeUndefined();
  });

  it("blocks prototype-pollution keys without blocking a.toString or a.valueOf (MF-2)", async () => {
    const auditMod = (await import(pathToFileURL(AUDIT_SCRIPT_PATH).href)) as AuditI18nModule;
    const brandMod = nodeRequire(BRAND_SCRIPT_CJS) as BrandWebUiModule;
    const script = brandMod.buildI18nPatchRuntimeScript({
      en: {
        "a.toString": "patchedToString",
        "a.valueOf": "patchedValueOf",
        "__proto__.polluted": "p1",
        "a.constructor.polluted": "p2",
        "a.prototype.polluted": "p3",
      },
    });
    const { sandbox } = createMetroVmHarness(script);
    const applyFn = sandbox.__TETHER_APPLY_I18N_PATCHES__ as (
      locale: string,
      resource: Record<string, unknown>,
    ) => void;
    const target: Record<string, unknown> = {
      a: {},
      schedules: {},
      settings: {},
      sidebar: {},
    };
    applyFn("en", target);

    const aObj = target.a as Record<string, unknown>;
    expect(Object.prototype.hasOwnProperty.call(aObj, "toString")).toBe(true);
    expect(aObj.toString).toBe("patchedToString");
    expect(Object.prototype.hasOwnProperty.call(aObj, "valueOf")).toBe(true);
    expect(aObj.valueOf).toBe("patchedValueOf");
    expect(({} as { polluted?: string }).polluted).toBeUndefined();
    expect((aObj.constructor as { polluted?: string }).polluted).toBeUndefined();
    expect(Object.prototype.hasOwnProperty.call(aObj, "prototype")).toBe(false);

    const auditTarget = auditMod.applyFlatPatchToNestedResource(
      { a: {} as Record<string, unknown> },
      { "a.toString": "okStr", "a.valueOf": "okVal" },
    );
    expect(auditTarget.a.toString).toBe("okStr");
    expect(auditTarget.a.valueOf).toBe("okVal");
  });

  it("inspects Metro __d exports via own data descriptors without invoking lazy/throwing getters or crashing on throwing Proxies (MF-3)", async () => {
    const auditMod = (await import(pathToFileURL(AUDIT_SCRIPT_PATH).href)) as AuditI18nModule;
    const brandMod = nodeRequire(BRAND_SCRIPT_CJS) as BrandWebUiModule;
    const script = brandMod.buildI18nPatchRuntimeScript(brandMod.loadI18nPatches());
    const raw = await auditMod.loadUpstreamResources(REPO_ROOT);
    const { sandbox, metroRequire } = createMetroVmHarness(script);
    const define = sandbox.__d as (
      factory: (
        g: unknown,
        r: (id: number) => unknown,
        iD: unknown,
        iA: unknown,
        m: { exports: Record<string, unknown> },
        e: Record<string, unknown>,
      ) => void,
      id: number,
    ) => void;

    let enGetterCalls = 0;
    let i18nGetterCalls = 0;
    let proxyTrapCalls = 0;
    const jaClone = cloneJson(raw.ja);

    define((_g, _r, _iD, _iA, _m, exports) => {
      Object.defineProperty(exports, "en", {
        enumerable: true,
        get() {
          enGetterCalls += 1;
          throw new ReferenceError("TDZ en");
        },
      });
      exports.ja = jaClone;
    }, 401);

    define((_g, _r, _iD, _iA, _m, exports) => {
      Object.defineProperty(exports, "i18n", {
        enumerable: true,
        get() {
          i18nGetterCalls += 1;
          throw new Error("lazy i18n");
        },
      });
    }, 402);

    define((_g, _r, _iD, _iA, moduleObj) => {
      moduleObj.exports = new Proxy(
        {},
        {
          getOwnPropertyDescriptor() {
            proxyTrapCalls += 1;
            throw new Error("proxy trap");
          },
        },
      );
    }, 403);

    expect(() => metroRequire(401)).not.toThrow();
    expect(enGetterCalls).toBe(0);
    expect(
      readNestedString(
        metroRequire(401).ja as Record<string, unknown>,
        "settings.plugins.logs.action",
      ),
    ).not.toBe("Logs");

    expect(() => metroRequire(402)).not.toThrow();
    expect(i18nGetterCalls).toBe(0);

    expect(() => metroRequire(403)).not.toThrow();
    expect(proxyTrapCalls).toBeGreaterThan(0);
  });

  it("rewrites all 9 root README*.md files cleanly and provides en/zh-CN exclusive feature guides", async () => {
    const kebabPresetIds = SYNC_PRESET_GROUPS.filter(
      (group) => !group.roamingOnly && group.id.includes("-"),
    ).map((group) => group.id);
    const roamingPresetId = SYNC_PRESET_GROUPS.find((group) => group.roamingOnly)?.id;
    expect(kebabPresetIds).toEqual(["bun-node", "env-logs", "c-zig", "jvm-gradle"]);
    expect(roamingPresetId).toBe("agent-roaming-auth");
    const forbiddenCamelPresetIds = [
      "bunNode",
      "envLogs",
      "cZig",
      "jvmGradle",
      "agentRoamingAuth",
    ] as const;

    for (const fileName of README_FILES) {
      const content = await readFile(path.join(REPO_ROOT, fileName), "utf8");
      expect(content.trim().length, fileName).toBeGreaterThan(500);
      for (const peer of README_FILES) {
        expect(content, `${fileName} must link ${peer}`).toContain(peer);
      }
      for (const required of [
        "Tether",
        "He Yang (贺旸, @wildfire / HY-Dev)",
        "Mohamed Boudra",
        "Apache",
        "tether/LICENSE",
        "NOTICE",
        "Claude Code",
        "Codex",
        "Antigravity",
        "https://github.com/HY-Dev-0/tether/releases",
        "https://github.com/HY-Dev-0/tether/issues",
        "tether/guides/tether-exclusive-features.md",
        "tether/guides/tether-exclusive-features.zh-CN.md",
      ]) {
        expect(content, `${fileName} missing ${required}`).toContain(required);
      }
      for (const forbidden of [...FORBIDDEN_README_TOKENS, ...forbiddenCamelPresetIds]) {
        expect(content, `${fileName} contains forbidden ${forbidden}`).not.toContain(forbidden);
      }
      expect(content.toLowerCase(), `${fileName} contains forbidden agentless`).not.toContain(
        "agentless",
      );
    }

    expect(existsSync(path.join(EXT_ROOT, "docs", "guides"))).toBe(false);

    for (const guideName of [
      "tether-exclusive-features.md",
      "tether-exclusive-features.zh-CN.md",
    ]) {
      const text = await readFile(path.join(GUIDES_DIR, guideName), "utf8");
      expect(text.trim().length, guideName).toBeGreaterThan(400);
      for (const required of [
        ".ppk",
        "TOTP",
        ":sync",
        ":server",
        ":hide",
        "TETHER_DISABLE_BUILTIN_BROWSER_TOOLS=1",
        "probe:dual-fuse",
        "https://github.com/HY-Dev-0/tether/issues",
        ...kebabPresetIds,
        roamingPresetId!,
      ]) {
        expect(text, `${guideName} missing ${required}`).toContain(required);
      }
      for (const forbidden of [
        ...forbiddenCamelPresetIds,
        "cnb.cool",
        "无代理",
        "远端免预装 SSH",
      ]) {
        expect(text, `${guideName} contains forbidden ${forbidden}`).not.toContain(forbidden);
      }
      expect(text.toLowerCase(), `${guideName} contains forbidden agentless`).not.toContain(
        "agentless",
      );
    }
  });

  it("verifies every relative link and asset in README*.md and tether/guides/*.md exists and is publicly exported", async () => {
    const isExcluded = await loadIsExcludedPublicPath();
    const docPaths = [
      ...README_FILES.map((name) => path.join(REPO_ROOT, name)),
      path.join(GUIDES_DIR, "tether-exclusive-features.md"),
      path.join(GUIDES_DIR, "tether-exclusive-features.zh-CN.md"),
    ];

    for (const docPath of docPaths) {
      const docRel = path.relative(REPO_ROOT, docPath).replaceAll("\\", "/");
      const content = await readFile(docPath, "utf8");
      const targets = extractRelativeTargets(content);
      expect(targets.length, `${docRel} must contain relative links`).toBeGreaterThan(0);

      for (const target of targets) {
        const absPath = path.resolve(path.dirname(docPath), target);
        const repoRel = path.relative(REPO_ROOT, absPath).replaceAll("\\", "/");
        expect(
          !repoRel.startsWith("..") && !path.isAbsolute(repoRel),
          `${docRel} link escapes repo: ${target}`,
        ).toBe(true);
        expect(
          existsSync(absPath),
          `${docRel} missing relative target: ${target} (${repoRel})`,
        ).toBe(true);
        expect(isExcluded(repoRel), `${docRel} links excluded private path: ${repoRel}`).toBe(
          false,
        );
      }
    }
  });
});
