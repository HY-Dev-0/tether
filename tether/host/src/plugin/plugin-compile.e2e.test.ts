import * as nodeCrypto from "node:crypto";
import { existsSync } from "node:fs";
import { readdir, readFile, mkdtemp, rm, stat, writeFile } from "node:fs/promises";
import { isBuiltin, createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import vm from "node:vm";
import { afterEach, describe, expect, it } from "vitest";
import * as zod from "zod";
import { clearExtSshHostModuleCache } from "../../../plugin/server/host-bridge.js";
import * as hostModule from "../index.js";
import { isNativeCoreLoaded, nativeEvaluateSyncRoute } from "../native/index.js";
import * as hostSyncPolicy from "../routing/sync-policy.js";

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(TEST_DIR, "..", "..", "..");
const PLUGIN_DIR = path.join(EXT_ROOT, "plugin");
const REPO_ROOT = path.resolve(EXT_ROOT, "..");
const nodeRequire = createRequire(import.meta.url);

const EXPECTED_RPC_NAMES = [
  "ssh.hosts.list",
  "ssh.hosts.upsert",
  "ssh.hosts.delete",
  "ssh.totp.preview",
  "ssh.totp.export-uri",
  "ssh.backup.export",
  "ssh.backup.import",
  "ssh.sync.get-project-patch",
  "ssh.sync.upsert-project-patch",
  "ssh.sync.evaluate-path",
  "ssh.migration.plan",
] as const;

const FORBIDDEN_SECRET_KEYS = new Set([
  "privateKeyOriginal",
  "privateKeyPassphrase",
  "password",
  "totp",
  "secretBase32",
]);

const RFC6238_BASE32_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const RFC6238_SHA1_URI =
  `otpauth://totp/Bastion:ops?secret=${RFC6238_BASE32_SECRET}` +
  "&issuer=Bastion&algorithm=SHA1&digits=8&period=30";

const BACKUP_AAD = Buffer.from("rtmux-ssh-credential-backup-v1", "utf8");
const BRAND_RE = new RegExp(["pa", "seo"].join(""), "iu");
const BARE_NODE_BUILTINS = new Set(["fs", "path", "os", "crypto", "url", "child_process", "vm"]);
const DOM_TAG_RE = /<(?:div|span|button|input|form|textarea|select|a|p|h[1-6]|ul|li|table)\b/iu;
const CANONICAL_LOCALES = ["en", "zh-CN", "ja", "ko", "es", "fr", "pt-BR", "ru", "ar"] as const;
const CJK_LITERAL_RE = /[\p{Script=Han}\u3000-\u303F\uFF00-\uFFEF]/u;
const CJK_OR_KANA_RE = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}]/u;
const KANA_RE = /\p{Script=Hiragana}|\p{Script=Katakana}/u;
const ARABIC_RE = /\p{Script=Arabic}/u;

interface PluginClientI18nModule {
  defineTranslations(def: { resources: Record<string, Record<string, unknown>> }): {
    resources: Record<string, Record<string, unknown>>;
    message(key: string, options?: Record<string, unknown>): unknown;
  };
  useTranslation: unknown;
}

interface PluginClientHostI18nModule {
  PluginTranslationProvider: unknown;
  PluginTranslationRuntime: new (source: {
    getLocale(): string;
    subscribe(listener: () => void): () => void;
  }) => {
    readonly locale: string;
    t(messages: unknown, key: string, options?: Record<string, unknown>): string;
    resolve(text: unknown, locale?: string): string;
    dispose(): void;
  };
  isPluginMessage(value: unknown): boolean;
}

function getPluginClientI18n(): PluginClientI18nModule {
  return nodeRequire("@getpaseo/plugin/client") as PluginClientI18nModule;
}

function getPluginClientHostI18n(): PluginClientHostI18nModule {
  return nodeRequire("@getpaseo/plugin/client/host") as PluginClientHostI18nModule;
}

function createTestLocaleRuntime(initialLocale: string) {
  let locale = initialLocale;
  const listeners = new Set<() => void>();
  const { PluginTranslationRuntime } = getPluginClientHostI18n();
  const runtime = new PluginTranslationRuntime({
    getLocale: () => locale,
    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
  });
  return {
    runtime,
    setLocale(next: string) {
      locale = next;
      for (const listener of listeners) listener();
    },
  };
}

function flattenLocaleObject(
  value: unknown,
  prefix = "",
  out = new Map<string, string>(),
): Map<string, string> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`Locale node at '${prefix || "<root>"}' must be a plain object`);
  }
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    const keyPath = prefix ? `${prefix}.${k}` : k;
    if (typeof v === "string") {
      out.set(keyPath, v);
    } else {
      flattenLocaleObject(v, keyPath, out);
    }
  }
  return out;
}

function extractPlaceholders(value: string): string[] {
  return [
    ...new Set([...value.matchAll(/\{\{-?\s*([^},\s]+)(?:[^}]*)\}\}/gu)].map((match) => match[1]!)),
  ].sort();
}

function pluralBaseKey(key: string): string | null {
  const match = /^(.+)_(zero|one|two|few|many|other)$/u.exec(key);
  return match ? match[1]! : null;
}

// Acronym-only label whose wording intentionally matches across Latin/non-Latin scripts except colon spacing.
const ACRONYM_ONLY_KEYS = new Set(["hosts.card.totpLabel"]);

interface PluginManifestI18nShape {
  name?: string;
  description?: string;
  translations?: Record<string, { name?: string; description?: string }>;
}

function partitionLocaleKeys(flat: ReadonlyMap<string, string>) {
  const nonPluralKeys = new Set<string>();
  const pluralBaseKeys = new Set<string>();
  for (const key of flat.keys()) {
    const base = pluralBaseKey(key);
    if (base) pluralBaseKeys.add(base);
    else nonPluralKeys.add(key);
  }
  return { nonPluralKeys, pluralBaseKeys };
}

function assertLocaleParity(
  locale: (typeof CANONICAL_LOCALES)[number],
  flat: ReadonlyMap<string, string>,
  enFlat: ReadonlyMap<string, string>,
  nonPluralKeys: ReadonlySet<string>,
  pluralBaseKeys: ReadonlySet<string>,
) {
  const localeNonPlural: string[] = [];
  const localePluralKeys: string[] = [];
  for (const key of flat.keys()) {
    if (pluralBaseKey(key)) localePluralKeys.push(key);
    else localeNonPlural.push(key);
  }

  expect(localeNonPlural.sort(), `${locale} non-plural keys`).toEqual([...nonPluralKeys].sort());

  const cldrCategories = new Intl.PluralRules(locale).resolvedOptions().pluralCategories;
  const expectedPluralKeys: string[] = [];
  for (const base of pluralBaseKeys) {
    for (const cat of cldrCategories) {
      expectedPluralKeys.push(`${base}_${cat}`);
    }
  }
  expect(localePluralKeys.sort(), `${locale} CLDR plural keys`).toEqual(expectedPluralKeys.sort());

  for (const [key, value] of flat.entries()) {
    const base = pluralBaseKey(key);
    const enSource = enFlat.get(key) ?? enFlat.get(`${base}_other`);
    expect(enSource, `missing en source for ${locale}:${key}`).toBeDefined();
    expect(extractPlaceholders(value), `${locale}:${key} placeholders`).toEqual(
      extractPlaceholders(enSource!),
    );
    if (locale !== "en" && !ACRONYM_ONLY_KEYS.has(key)) {
      expect(value.trim(), `${locale}:${key} appears untranslated from English`).not.toBe(
        enSource!.trim(),
      );
    }
  }
}

function assertManifestTranslations(manifest: PluginManifestI18nShape) {
  expect(manifest.name).toBe("SSH Remote Hosts");
  expect(manifest.description && !CJK_OR_KANA_RE.test(manifest.description)).toBe(true);
  for (const locale of CANONICAL_LOCALES) {
    if (locale === "en") continue;
    const entry = manifest.translations?.[locale];
    expect(entry?.name?.trim(), `manifest translation name for ${locale}`).toBeTruthy();
    expect(
      entry?.description?.trim(),
      `manifest translation description for ${locale}`,
    ).toBeTruthy();
    expect(entry!.name!.trim()).not.toBe(manifest.name);
    expect(entry!.description!.trim()).not.toBe(manifest.description);
  }
}

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  clearExtSshHostModuleCache();
  const toRemove = tempDirs.splice(0);
  await Promise.all(
    toRemove.map((dir) =>
      rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }),
    ),
  );
});

interface NodeArgon2SyncParams {
  message: Buffer;
  nonce: Buffer;
  parallelism: number;
  tagLength: number;
  memory: number;
  passes: number;
}

type NodeArgon2SyncFn = (algorithm: "argon2id", parameters: NodeArgon2SyncParams) => Buffer;

function getArgon2Sync(): NodeArgon2SyncFn {
  const fn = (nodeCrypto as unknown as { argon2Sync?: unknown }).argon2Sync;
  if (typeof fn !== "function") {
    throw new Error("Runtime crypto.argon2Sync is required for synthetic test fixtures");
  }
  return fn as NodeArgon2SyncFn;
}

function sshStr(data: Buffer | string): Buffer {
  const bytes = Buffer.isBuffer(data) ? data : Buffer.from(data, "utf8");
  const len = Buffer.alloc(4);
  len.writeUInt32BE(bytes.length, 0);
  return Buffer.concat([len, bytes]);
}

function wrapBase64(buf: Buffer): string[] {
  return buf.toString("base64").match(/.{1,64}/gu) ?? [];
}

function buildSyntheticEncryptedPpkV3(passphrase: string): string {
  const kp = nodeCrypto.generateKeyPairSync("ed25519");
  const jwk = kp.privateKey.export({ format: "jwk" });
  const pub32 = Buffer.from(jwk.x!, "base64url");
  const seed32 = Buffer.from(jwk.d!, "base64url");
  const algorithm = "ssh-ed25519";
  const encryption = "aes256-cbc";
  const comment = "synthetic-ssh-005-key";
  const publicBlob = Buffer.concat([sshStr(algorithm), sshStr(pub32)]);
  const rawPrivate = sshStr(seed32);
  const salt = Buffer.alloc(16, 0x35);
  const derived = getArgon2Sync()("argon2id", {
    message: Buffer.from(passphrase, "utf8"),
    nonce: salt,
    parallelism: 1,
    tagLength: 80,
    memory: 8192,
    passes: 1,
  });
  const cipherKey = derived.subarray(0, 32);
  const iv = derived.subarray(32, 48);
  const macKey = derived.subarray(48, 80);
  const padLen = (16 - (rawPrivate.length % 16)) % 16;
  const padded = Buffer.concat([rawPrivate, Buffer.alloc(padLen, 0)]);
  const cipher = nodeCrypto.createCipheriv("aes-256-cbc", cipherKey, iv);
  cipher.setAutoPadding(false);
  const encryptedPrivate = Buffer.concat([cipher.update(padded), cipher.final()]);
  const macInput = Buffer.concat([
    sshStr(algorithm),
    sshStr(encryption),
    sshStr(comment),
    sshStr(publicBlob),
    sshStr(padded),
  ]);
  const macHex = nodeCrypto.createHmac("sha256", macKey).update(macInput).digest("hex");

  return [
    `PuTTY-User-Key-File-3: ${algorithm}`,
    `Encryption: ${encryption}`,
    `Comment: ${comment}`,
    `Public-Lines: ${wrapBase64(publicBlob).length}`,
    ...wrapBase64(publicBlob),
    "Key-Derivation: Argon2id",
    "Argon2-Memory: 8192",
    "Argon2-Passes: 1",
    "Argon2-Parallelism: 1",
    `Argon2-Salt: ${salt.toString("hex")}`,
    `Private-Lines: ${wrapBase64(encryptedPrivate).length}`,
    ...wrapBase64(encryptedPrivate),
    `Private-MAC: ${macHex}`,
    "",
  ].join("\n");
}

function buildEncryptedBackupEnvelope(payload: unknown, password: string) {
  const salt = Buffer.alloc(16, 0x42);
  const key = getArgon2Sync()("argon2id", {
    message: Buffer.from(password, "utf8"),
    nonce: salt,
    parallelism: 1,
    tagLength: 32,
    memory: 8192,
    passes: 1,
  });
  const iv = nodeCrypto.randomBytes(12);
  const cipher = nodeCrypto.createCipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
  cipher.setAAD(BACKUP_AAD);
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(JSON.stringify(payload), "utf8")),
    cipher.final(),
  ]);
  return {
    version: 1 as const,
    kdf: "argon2id" as const,
    argon2: {
      memoryKiB: 8192,
      passes: 1,
      parallelism: 1,
      saltBase64: salt.toString("base64"),
    },
    ivBase64: iv.toString("base64"),
    tagBase64: cipher.getAuthTag().toString("base64"),
    ciphertextBase64: ciphertext.toString("base64"),
  };
}

function assertNoSecretKeysOrValues(value: unknown, forbiddenStrings: readonly string[]): void {
  const serialized = JSON.stringify(value);
  for (const needle of forbiddenStrings) {
    expect(serialized).not.toContain(needle);
  }
  const visit = (node: unknown): void => {
    if (Array.isArray(node)) {
      for (const item of node) visit(item);
      return;
    }
    if (typeof node !== "object" || node === null) return;
    for (const [k, v] of Object.entries(node)) {
      expect(FORBIDDEN_SECRET_KEYS.has(k), `forbidden secret key leaked: ${k}`).toBe(false);
      visit(v);
    }
  };
  visit(value);
}

async function listFilesRecursive(dir: string): Promise<string[]> {
  const entries = await readdir(dir, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await listFilesRecursive(full)));
    } else if (entry.isFile()) {
      files.push(full);
    }
  }
  return files;
}

function extractStaticSpecifiers(source: string): string[] {
  const specs: string[] = [];
  const patterns = [
    /\b(?:import|export)\s+(?:type\s+)?(?:[\s\S]*?\s+from\s+)?["']([^"']+)["']/gu,
    /\bimport\s*\(\s*["']([^"']+)["']\s*\)/gu,
    /\brequire\s*\(\s*["']([^"']+)["']\s*\)/gu,
  ];
  for (const re of patterns) {
    let match: RegExpExecArray | null;
    while ((match = re.exec(source)) !== null) {
      specs.push(match[1]!);
    }
  }
  return specs;
}

function createServerStubRequire() {
  const pluginSdk = nodeRequire("@getpaseo/plugin") as Record<string, unknown>;
  return (specifier: string): unknown => {
    if (specifier === "@getpaseo/plugin") return pluginSdk;
    if (specifier === "@getpaseo/plugin/server") return {};
    if (specifier === "zod") return zod;
    if (specifier.startsWith("node:") || isBuiltin(specifier)) {
      return nodeRequire(specifier);
    }
    throw new Error(`Unexpected server bundle external require: ${specifier}`);
  };
}

function createClientStubRequire() {
  const noop = () => null;
  const noopHook = () => ({});
  const pluginSdk = nodeRequire("@getpaseo/plugin") as Record<string, unknown>;
  const { defineTranslations, useTranslation } = getPluginClientI18n();
  return (specifier: string): unknown => {
    if (specifier === "@getpaseo/plugin") return pluginSdk;
    if (specifier === "@getpaseo/plugin/client") {
      return { useRpc: noopHook, useWorkspace: noopHook, defineTranslations, useTranslation };
    }
    if (specifier === "@getpaseo/plugin/client/ui") {
      return { Icon: noop, ScrollView: noop, TextInput: noop, Modal: noop };
    }
    if (specifier === "react") {
      return {
        useCallback: (fn: unknown) => fn,
        useEffect: noop,
        useMemo: (fn: () => unknown) => fn(),
        useRef: (initial: unknown) => ({ current: initial }),
        useState: (initial: unknown) => [initial, noop],
      };
    }
    if (specifier === "react/jsx-runtime") {
      return { jsx: noop, jsxs: noop, Fragment: "Fragment" };
    }
    if (specifier === "react-native") {
      return {
        Pressable: "Pressable",
        ScrollView: "ScrollView",
        Switch: "Switch",
        Text: "Text",
        TextInput: "TextInput",
        View: "View",
      };
    }
    if (specifier === "@tanstack/react-query") {
      return { useMutation: noopHook, useQuery: noopHook };
    }
    if (specifier === "zod") return zod;
    throw new Error(`Unexpected client bundle external require: ${specifier}`);
  };
}

interface TestElement {
  type: string;
  props: Record<string, unknown>;
  children: Array<TestElement | string>;
  findAll(predicate: (el: TestElement) => boolean): TestElement[];
  findAllByType(type: string): TestElement[];
}

interface TestRendererInstance {
  root: TestElement;
  unmount(): void;
}

interface TestRendererModule {
  act(fn: () => void | Promise<void>): Promise<void>;
  create(element: unknown): TestRendererInstance;
}

interface CompiledBundleFactory {
  (req: (specifier: string) => unknown): { default?: (ctx: unknown) => () => void };
}

interface CompilerBuildModule {
  compileDirectoryPlugin(
    directory: string,
    version: string,
    builtinId?: string,
  ): Promise<{
    manifest: { id: string; name?: string; requirements?: { paseo?: string; app?: string } };
    serverBundle: string | null;
    clientBundle: string | null;
  }>;
}

interface BuiltinPluginEntry {
  id: string;
  directory: string;
}

interface BuiltinLoaderModule {
  BuiltinPluginLoader: new () => {
    readonly ids: ReadonlySet<string>;
    load(
      start: (plugin: BuiltinPluginEntry, publishTurn: Promise<unknown>) => Promise<void>,
    ): Promise<void>;
  };
}

async function loadBundleFactory(bundle: string): Promise<CompiledBundleFactory> {
  const dir = await makeTempDir("ssh-005-bundle-");
  const bundlePath = path.join(dir, "bundle.cjs");
  await writeFile(bundlePath, `module.exports = ${bundle};\n`, "utf8");
  return nodeRequire(bundlePath) as CompiledBundleFactory;
}

function flattenStyle(style: unknown): Record<string, unknown> {
  if (Array.isArray(style)) {
    const merged: Record<string, unknown> = {};
    for (const item of style) {
      Object.assign(merged, flattenStyle(item));
    }
    return merged;
  }
  if (typeof style === "object" && style !== null) {
    return style as Record<string, unknown>;
  }
  return {};
}

function collectText(node: TestElement | string): string {
  if (typeof node === "string") return node;
  return node.children.map((child) => collectText(child)).join("");
}

function findButtonByText(root: TestElement, label: string): TestElement {
  const matches = root.findAll((el) => el.type === "Pressable" && collectText(el).trim() === label);
  if (matches.length === 0) {
    throw new Error(`Button not found: ${label}`);
  }
  return matches[0]!;
}

function findByAccessibilityLabel(root: TestElement, type: string, label: string): TestElement {
  const matches = root.findAll((el) => el.type === type && el.props.accessibilityLabel === label);
  if (matches.length === 0) {
    throw new Error(`Element <${type} accessibilityLabel="${label}"> not found`);
  }
  return matches[0]!;
}

function createInteractiveClientStubRequire(options: {
  rpcHandlers: Record<string, (input: unknown) => Promise<unknown>>;
  workspace?: { name: string; projectId: string; projectDisplayName: string };
}) {
  const reactMod = nodeRequire("react") as Record<string, unknown>;
  const jsxRuntimeMod = nodeRequire("react/jsx-runtime") as Record<string, unknown>;
  const pluginSdk = nodeRequire("@getpaseo/plugin") as Record<string, unknown>;
  const { defineTranslations, useTranslation } = getPluginClientI18n();
  const rpcCache = new Map<string, (input: unknown) => Promise<unknown>>();
  return (specifier: string): unknown => {
    if (specifier === "@getpaseo/plugin") return pluginSdk;
    if (specifier === "@getpaseo/plugin/client") {
      return {
        defineTranslations,
        useTranslation,
        useRpc: (contract: { name: string }) => {
          let cached = rpcCache.get(contract.name);
          if (!cached) {
            cached = async (input: unknown) => {
              const handler = options.rpcHandlers[contract.name];
              if (!handler) {
                throw new Error(`Unhandled mock RPC: ${contract.name}`);
              }
              return handler(input);
            };
            rpcCache.set(contract.name, cached);
          }
          return cached;
        },
        useWorkspace: (_workspaceId: string, selector?: (ws: unknown) => unknown) => {
          if (!options.workspace) return null;
          return selector ? selector(options.workspace) : options.workspace;
        },
      };
    }
    if (specifier === "@getpaseo/plugin/client/ui") {
      const noop = () => null;
      return { Icon: noop, ScrollView: "ScrollView", TextInput: "TextInput", Modal: noop };
    }
    if (specifier === "react") return reactMod;
    if (specifier === "react/jsx-runtime") return jsxRuntimeMod;
    if (specifier === "react-native") {
      return {
        Pressable: "Pressable",
        ScrollView: "ScrollView",
        Switch: "Switch",
        Text: "Text",
        TextInput: "TextInput",
        View: "View",
      };
    }
    if (specifier === "@tanstack/react-query") {
      const noopHook = () => ({});
      return { useMutation: noopHook, useQuery: noopHook };
    }
    if (specifier === "zod") return zod;
    throw new Error(`Unexpected client bundle external require: ${specifier}`);
  };
}

const DEFAULT_TEST_THEME = {
  colors: {
    surface0: "#111111",
    surface1: "#181818",
    surface2: "#222222",
    border: "#333333",
    foreground: "#eeeeee",
    foregroundMuted: "#999999",
    accent: "#3b82f6",
    accentForeground: "#ffffff",
    statusSuccess: "#22c55e",
    statusWarning: "#eab308",
    statusDanger: "#ef4444",
  },
  fontSize: { base: 14, sm: 12, lg: 16 },
};

async function loadServerModule<T>(segments: readonly string[]): Promise<T> {
  return (await import(pathToFileURL(path.resolve(REPO_ROOT, ...segments)).href)) as T;
}

describe("ssh-005 Paseo directory plugin E2E", () => {
  it("compiles via real compileDirectoryPlugin and executes real CJS serverBundle RPCs under temp PASEO_HOME cwd", async () => {
    const compiler = await loadServerModule<CompilerBuildModule>([
      "packages",
      "server",
      "src",
      "server",
      "plugins",
      "compiler-build.ts",
    ]);
    const compiled = await compiler.compileDirectoryPlugin(
      PLUGIN_DIR,
      "0.23.2",
      "ssh-remote-hosts",
    );

    expect(compiled.manifest.id).toBe("ssh-remote-hosts");
    expect(compiled.manifest.name).toBe("SSH Remote Hosts");
    expect(compiled.manifest.requirements?.app).toBe(">=0.13.0");
    expect(typeof compiled.serverBundle).toBe("string");
    expect(typeof compiled.clientBundle).toBe("string");
    expect(compiled.serverBundle!.length).toBeGreaterThan(500);
    expect(compiled.clientBundle!.length).toBeGreaterThan(1000);

    const serverFactory = await loadBundleFactory(compiled.serverBundle!);
    const serverExports = serverFactory(createServerStubRequire());
    expect(typeof serverExports.default).toBe("function");

    const rpcHandlers = new Map<string, (input: unknown) => Promise<unknown>>();
    const serverCleanup = serverExports.default!({
      handle(contract: { name: string }, handler: (input: unknown) => Promise<unknown>) {
        rpcHandlers.set(contract.name, handler);
      },
    });
    expect([...rpcHandlers.keys()].sort()).toEqual(EXPECTED_RPC_NAMES.slice().sort());

    const tempHome = await makeTempDir("ssh-005-cjs-home-");
    const prevCwd = process.cwd();
    const prevHome = process.env.PASEO_HOME;
    const prevEntry = process.env.PASEO_EXT_SSH_ENTRY;
    const prevArgv1 = process.argv[1];
    try {
      process.chdir(tempHome);
      process.env.PASEO_HOME = tempHome;
      delete process.env.PASEO_EXT_SSH_ENTRY;
      process.argv[1] = path.join(
        REPO_ROOT,
        "packages",
        "server",
        "dist",
        "server",
        "plugins",
        "plugin-process.js",
      );

      const initialList = (await rpcHandlers.get("ssh.hosts.list")!({})) as { hosts: unknown[] };
      expect(initialList.hosts).toEqual([]);

      const created = (await rpcHandlers.get("ssh.hosts.upsert")!({
        id: "cjs_host_1",
        label: "CJS Runtime Host",
        target: "ops@198.51.100.40:22",
      })) as { host: { id: string; label: string } };
      expect(created.host.id).toBe("cjs_host_1");
      expect(created.host.label).toBe("CJS Runtime Host");
      expect((await stat(path.join(tempHome, "ssh-hosts", "vault.enc.json"))).isFile()).toBe(true);

      const afterCreate = (await rpcHandlers.get("ssh.hosts.list")!({})) as {
        hosts: Array<{ id: string }>;
      };
      expect(afterCreate.hosts.map((h) => h.id)).toEqual(["cjs_host_1"]);

      const deleted = await rpcHandlers.get("ssh.hosts.delete")!({ hostId: "cjs_host_1" });
      expect(deleted).toEqual({ deleted: true, hostId: "cjs_host_1" });

      const afterDelete = (await rpcHandlers.get("ssh.hosts.list")!({})) as { hosts: unknown[] };
      expect(afterDelete.hosts).toEqual([]);
    } finally {
      process.chdir(prevCwd);
      if (prevHome === undefined) delete process.env.PASEO_HOME;
      else process.env.PASEO_HOME = prevHome;
      if (prevEntry === undefined) delete process.env.PASEO_EXT_SSH_ENTRY;
      else process.env.PASEO_EXT_SSH_ENTRY = prevEntry;
      process.argv[1] = prevArgv1!;
      expect(() => serverCleanup()).not.toThrow();
    }

    const clientFactory = await loadBundleFactory(compiled.clientBundle!);
    const clientExports = clientFactory(createClientStubRequire());
    expect(typeof clientExports.default).toBe("function");

    const settingsScreens: Array<{ id: string }> = [];
    const workspacePanels: Array<{ id: string; locations?: readonly string[] }> = [];
    const commandItems: Array<{ id: string; context: string }> = [];
    const clientCleanup = clientExports.default!({
      addSettingsScreen(contrib: { id: string }) {
        settingsScreens.push(contrib);
        return () => {};
      },
      addWorkspacePanel(contrib: { id: string; locations?: readonly string[] }) {
        workspacePanels.push(contrib);
        return () => {};
      },
      addCommandCenterItem(contrib: { id: string; context: string }) {
        commandItems.push(contrib);
        return () => {};
      },
    });

    expect(settingsScreens.map((s) => s.id)).toContain("ssh-hosts");
    expect(workspacePanels).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          id: "ssh-sandbox",
          locations: expect.arrayContaining(["workspace", "explorer"]),
        }),
      ]),
    );
    expect(commandItems.map((c) => c.context)).toEqual(
      expect.arrayContaining(["global", "workspace"]),
    );
    expect(() => clientCleanup()).not.toThrow();
    console.info(
      `[ssh-005] compiled bundles server=${compiled.serverBundle!.length}B client=${compiled.clientBundle!.length}B`,
    );
  });

  it("is automatically discovered by BuiltinPluginLoader", async () => {
    const builtinMod = await loadServerModule<BuiltinLoaderModule>([
      "packages",
      "server",
      "src",
      "server",
      "plugins",
      "builtin",
      "index.ts",
    ]);
    const loader = new builtinMod.BuiltinPluginLoader();
    const discovered: BuiltinPluginEntry[] = [];
    await loader.load(async (plugin) => {
      discovered.push(plugin);
    });

    const found = discovered.find((p) => p.id === "ssh-remote-hosts");
    expect(found).toBeDefined();
    expect(path.resolve(found!.directory)).toBe(path.resolve(PLUGIN_DIR));
    expect(loader.ids.has("ssh-remote-hosts")).toBe(true);
  });

  it("keeps plugin shared/sync-policy.ts 100% aligned with host on all 25 DEC-012 golden vectors without duplicate fixtures", async () => {
    const pluginPolicy = await import("../../../plugin/shared/sync-policy.js");

    expect("SYNC_POLICY_GOLDEN_VECTORS" in pluginPolicy).toBe(false);
    expect("SYNC_PRIORITY_TIP_ZH" in pluginPolicy).toBe(false);
    expect(hostSyncPolicy.SYNC_POLICY_GOLDEN_VECTORS).toHaveLength(25);

    for (const vector of hostSyncPolicy.SYNC_POLICY_GOLDEN_VECTORS) {
      const hostEval = hostSyncPolicy.evaluateSyncRouteWithTrace(vector.path, vector.options);
      const pluginEval = pluginPolicy.evaluateSyncRouteWithTrace(vector.path, vector.options);
      expect(pluginEval, vector.name).toEqual(hostEval);
      expect(pluginEval.mode, vector.name).toBe(vector.expectedMode);
      if (vector.expectedYieldedByGitTracked !== undefined) {
        expect(pluginEval.yieldedByGitTracked, vector.name).toBe(
          vector.expectedYieldedByGitTracked,
        );
      }
    }

    const pluginValidate = (pluginPolicy as Record<string, unknown>).validateRulePattern as
      | ((raw: string) => string)
      | undefined;
    expect(typeof pluginValidate).toBe("function");
    for (const badPattern of ["../escape", "a\\b", "/"]) {
      expect(() => pluginValidate!(badPattern), badPattern).toThrow(pluginPolicy.SyncPolicyError);
    }

    const deduped = pluginPolicy.parseSyncPatchBatchText(
      ":server dist/ | bin/\n:server dist/ | logs/\n:sync dist/**/*.md | dist/**/*.md\n:hide *.ppk | *.ppk",
    );
    expect(deduped.serverOnly).toEqual(["dist/", "bin/", "logs/"]);
    expect(deduped.syncOverride).toEqual(["dist/**/*.md"]);
    expect(deduped.localPrivate).toEqual(["*.ppk"]);

    expect(pluginPolicy.splitChipInput("my build/ | *.{js,ts}\n# comment\ndist/")).toEqual([
      "my build/",
      "*.{js,ts}",
      "dist/",
    ]);

    expect(() => pluginPolicy.parseSyncPatchBatchText("dist/\n:invalid foo/")).toThrow(
      pluginPolicy.SyncPolicyParseError,
    );
    try {
      pluginPolicy.parseSyncPatchBatchText("dist/\n:invalid foo/");
    } catch (err) {
      expect((err as { line: number }).line).toBe(2);
    }
  });

  it("handles dynamic host loading, CRUD, TOTP, Argon2id backups, DEC-012 rules, and migration plans", async () => {
    const bridge = await import("../../../plugin/server/host-bridge.js");
    const handlersMod = await import("../../../plugin/server/handlers.js");

    const stubDir = await makeTempDir("ssh-005-stub-");
    const stubEntry = path.join(stubDir, "host-stub.mjs");
    await writeFile(
      stubEntry,
      [
        "export class SshCredentialStore {}",
        "export function computeTotpAt() { return { code: '000000', counter: 0, periodSeconds: 30, expiresAtMs: 0, remainingMs: 0 }; }",
        "export function parseTotpInput() { return { secret: new Uint8Array([1]), algorithm: 'SHA1', digits: 6, periodSeconds: 30 }; }",
        "export function formatOtpAuthUri() { return 'otpauth://totp/stub?secret=AA'; }",
      ].join("\n"),
      "utf8",
    );

    const candidates = bridge.resolveExtSshHostEntryCandidates({ explicitEntry: stubEntry });
    expect(candidates[0]).toBe(path.resolve(stubEntry));
    expect(candidates.some((c) => c.endsWith(path.join("host", "dist", "index.js")))).toBe(true);
    expect(candidates.some((c) => c.endsWith(path.join("host", "src", "index.ts")))).toBe(true);

    const probeHome = await makeTempDir("ssh-005-probe-home-");
    const argvCandidates = (
      bridge.resolveExtSshHostEntryCandidates as (opts: Record<string, unknown>) => string[]
    )({
      cwd: probeHome,
      argv1: path.join(
        REPO_ROOT,
        "packages",
        "server",
        "dist",
        "server",
        "plugins",
        "plugin-process.js",
      ),
    });
    const distHostEntry = path.join(EXT_ROOT, "dist", "host", "index.js");
    const hostDistEntry = path.join(EXT_ROOT, "host", "dist", "index.js");
    const hostSrcEntry = path.join(EXT_ROOT, "host", "src", "index.ts");
    const distHostIdx = argvCandidates.indexOf(distHostEntry);
    const hostDistIdx = argvCandidates.indexOf(hostDistEntry);
    const hostSrcIdx = argvCandidates.indexOf(hostSrcEntry);
    expect(distHostIdx).toBeGreaterThanOrEqual(0);
    expect(hostDistIdx).toBeGreaterThan(distHostIdx);
    expect(hostSrcIdx).toBeGreaterThan(hostDistIdx);

    const stubLoaded = await bridge.loadExtSshHostModule({
      explicitEntry: stubEntry,
      bypassCache: true,
    });
    expect(typeof stubLoaded.SshCredentialStore).toBe("function");
    expect(typeof stubLoaded.computeTotpAt).toBe("function");
    expect(typeof stubLoaded.parseTotpInput).toBe("function");
    expect(typeof stubLoaded.formatOtpAuthUri).toBe("function");

    const realLoaded = await bridge.loadExtSshHostModule({ bypassCache: true });
    expect(typeof realLoaded.SshCredentialStore).toBe("function");
    expect(typeof realLoaded.computeTotpAt).toBe("function");

    bridge.clearExtSshHostModuleCache();

    const homeA = await makeTempDir("ssh-005-home-a-");
    const homeB = await makeTempDir("ssh-005-home-b-");
    const ppkPass = "syn-ppk-pass-01";
    const loginPw = "syn-login-pw-01";
    const syntheticPpk = buildSyntheticEncryptedPpkV3(ppkPass);
    const handlersA = handlersMod.createSshPluginHandlers({
      homeDir: homeA,
      hostModule,
    });

    const created = await handlersA.upsertHost({
      id: "host_alpha",
      label: "Bastion Alpha",
      target: "ops@ubuntu@198.51.100.21@198.51.100.10:22",
      hostKeyFingerprintSha256: "SHA256:syntheticFingerprintForTestOnly0000000000",
      privateKeyOriginal: syntheticPpk,
      privateKeyPassphrase: ppkPass,
      password: loginPw,
      passwordAppendOtp: true,
      totpInput: RFC6238_SHA1_URI,
      totpAccountHint: "ops",
      vfs: {
        enabled: true,
        parentMode: "virtual_sandbox",
        dynamicSiblingPolicy: "local_sidecar",
        syncPolicy: {
          enabledPresetIds: ["core", "bun-node", "rust", "go", "env-logs"],
          serverOnly: ["dist/"],
        },
        roamingConfig: { enabled: true, localConfigBaseDir: "/home/ops/.roam" },
      },
    });

    const secretNeedles = [syntheticPpk.slice(0, 32), ppkPass, loginPw, RFC6238_BASE32_SECRET];
    expect(created.host.hasPrivateKey).toBe(true);
    expect(created.host.privateKeyFormat).toBe("ppk");
    expect(created.host.hasPassphrase).toBe(true);
    expect(created.host.hasPassword).toBe(true);
    expect(created.host.passwordAppendOtp).toBe(true);
    expect(created.host.hasTotp).toBe(true);
    expect(created.host.totpIssuer).toBe("Bastion");
    assertNoSecretKeysOrValues(created, secretNeedles);

    const listed = await handlersA.listHosts({});
    expect(listed.hosts).toHaveLength(1);
    assertNoSecretKeysOrValues(listed, secretNeedles);

    // Updating label + syncPolicy while omitting secret fields preserves stored credentials.
    const updated = await handlersA.upsertHost({
      id: "host_alpha",
      label: "Bastion Alpha Renamed",
      target: "ops@ubuntu@198.51.100.21@198.51.100.10:22",
      vfs: {
        enabled: true,
        parentMode: "virtual_sandbox",
        syncPolicy: {
          enabledPresetIds: ["core", "bun-node", "rust", "go", "env-logs"],
          serverOnly: ["dist/", "artifacts/"],
        },
      },
    });
    expect(updated.host.label).toBe("Bastion Alpha Renamed");
    expect(updated.host.hasPrivateKey).toBe(true);
    expect(updated.host.hasPassphrase).toBe(true);
    expect(updated.host.hasPassword).toBe(true);
    expect(updated.host.hasTotp).toBe(true);
    assertNoSecretKeysOrValues(updated, secretNeedles);

    // TOTP live preview (RFC 6238) and explicit otpauth:// export.
    const previewFromHost = await handlersA.previewTotp({
      hostId: "host_alpha",
      timestampMs: 59_000,
    });
    expect(previewFromHost.code).toBe("94287082");
    expect(previewFromHost.digits).toBe(8);
    expect(previewFromHost.algorithm).toBe("SHA1");
    assertNoSecretKeysOrValues(previewFromHost, [RFC6238_BASE32_SECRET]);

    const previewFromInput = await handlersA.previewTotp({
      totpInput: RFC6238_SHA1_URI,
      timestampMs: 1_111_111_109_000,
    });
    expect(previewFromInput.code).toBe("07081804");

    const exportedUri = await handlersA.exportTotpUri({ hostId: "host_alpha" });
    expect(exportedUri.otpAuthUri.startsWith("otpauth://totp/")).toBe(true);
    expect(exportedUri.otpAuthUri).toContain(`secret=${RFC6238_BASE32_SECRET}`);

    // Project-level DEC-012 patch CRUD and layered path evaluation.
    await handlersA.upsertProjectSyncPatch({
      projectKey: "proj-alpha",
      patch: {
        syncOverride: ["dist/**/*.md"],
        localPrivate: [".env.prod*", "dist/secret.md"],
      },
    });

    const handlersAReloaded = handlersMod.createSshPluginHandlers({
      homeDir: homeA,
      hostModule,
    });
    const reloadedPatch = await handlersAReloaded.getProjectSyncPatch({
      projectKey: "proj-alpha",
    });
    expect(reloadedPatch.patch).toEqual({
      syncOverride: ["dist/**/*.md"],
      localPrivate: [".env.prod*", "dist/secret.md"],
    });

    const rescued = await handlersAReloaded.evaluateSyncPath({
      hostId: "host_alpha",
      projectKey: "proj-alpha",
      path: "dist/guide.md",
    });
    expect(rescued.evaluation.mode).toBe("sync");
    expect(rescued.evaluation.trace.some((step) => step.pattern === "dist/**/*.md")).toBe(true);

    const hidden = await handlersAReloaded.evaluateSyncPath({
      hostId: "host_alpha",
      projectKey: "proj-alpha",
      path: "dist/secret.md",
    });
    expect(hidden.evaluation.mode).toBe("localPrivate");

    const gitYield = await handlersAReloaded.evaluateSyncPath({
      hostId: "host_alpha",
      projectKey: "proj-alpha",
      path: "bin/cli.js",
      isGitTracked: true,
    });
    expect(gitYield.evaluation.mode).toBe("sync");
    expect(gitYield.evaluation.yieldedByGitTracked).toBe(true);
    expect(gitYield.evaluation.trace.some((step) => step.yieldedByGitTracked === true)).toBe(true);

    // Argon2id + AES-256-GCM backup export, wrong-password rejection, merge/replace, atomic rollback.
    const backupPass = "pack-pass-2026";
    const exported = await handlersAReloaded.exportBackup({
      backupPassword: backupPass,
      kdfOverrides: { memoryKiB: 8192, passes: 1, parallelism: 1 },
    });
    expect(exported.envelope.kdf).toBe("argon2id");
    expect(exported.hostCount).toBe(1);
    expect(exported.projectPatchCount).toBe(1);

    const handlersB = handlersMod.createSshPluginHandlers({
      homeDir: homeB,
      hostModule,
    });
    await handlersB.upsertHost({
      id: "host_local",
      label: "Local Seed",
      target: "dev@198.51.100.30",
    });

    await expect(
      handlersB.importBackup({
        envelope: exported.envelope,
        backupPassword: "wrong-password",
        mode: "merge",
      }),
    ).rejects.toThrow();

    const merged = await handlersB.importBackup({
      envelope: exported.envelope,
      backupPassword: backupPass,
      mode: "merge",
    });
    expect(merged.totalHosts).toBe(2);
    expect(merged.projectPatchCount).toBe(1);
    assertNoSecretKeysOrValues(merged, secretNeedles);

    const replaced = await handlersB.importBackup({
      envelope: exported.envelope,
      backupPassword: backupPass,
      mode: "replace",
    });
    expect(replaced.totalHosts).toBe(1);
    expect(replaced.importedHosts[0]?.id).toBe("host_alpha");
    assertNoSecretKeysOrValues(replaced, secretNeedles);
    expect((await handlersB.getProjectSyncPatch({ projectKey: "proj-alpha" })).patch).toEqual({
      syncOverride: ["dist/**/*.md"],
      localPrivate: [".env.prod*", "dist/secret.md"],
    });

    const badBackup = buildEncryptedBackupEnvelope(
      {
        version: 1,
        exportedAt: new Date().toISOString(),
        hosts: [],
        projectSyncPatches: { "proj-bad": { serverOnly: ["../escape"] } },
      },
      "atomic-pw-2026",
    );
    await expect(
      handlersB.importBackup({
        envelope: badBackup,
        backupPassword: "atomic-pw-2026",
        mode: "replace",
      }),
    ).rejects.toThrow();
    expect((await handlersB.listHosts({})).hosts.map((h) => h.id)).toEqual(["host_alpha"]);
    expect((await handlersB.getProjectSyncPatch({ projectKey: "proj-alpha" })).patch).toEqual({
      syncOverride: ["dist/**/*.md"],
      localPrivate: [".env.prod*", "dist/secret.md"],
    });

    // Three-way live migration plans (positive + negative security checks).
    const planPull = await handlersAReloaded.planDirectoryMigration({
      hostId: "host_alpha",
      projectKey: "proj-alpha",
      relPath: "build-cache",
      direction: "RemoteOverlayToLocalBase",
      dryRun: true,
    });
    expect(planPull.status).toBe("planned");
    expect(planPull.sourceBackend).toBe("RemoteOverlay");
    expect(planPull.targetBackend).toBe("LocalBase");
    expect(planPull.phases).toHaveLength(3);
    expect(JSON.stringify(planPull)).not.toMatch(BRAND_RE);

    const planPush = await handlersAReloaded.planDirectoryMigration({
      hostId: "host_alpha",
      relPath: "artifacts",
      direction: "LocalBaseToRemoteOverlay",
      keepSourceSnapshot: true,
      explicitZstdLevel: 9,
      dryRun: true,
    });
    expect(planPush.status).toBe("planned");
    expect(planPush.execution).toBeUndefined();
    expect(planPush.sourceBackend).toBe("LocalBase");
    expect(planPush.targetBackend).toBe("RemoteOverlay");
    expect(JSON.stringify(planPush)).not.toMatch(BRAND_RE);

    // Real execution (dryRun: false) rejects missing hostId, missing localRootPath, or offline host with Chinese errors.
    const localMigRoot = await makeTempDir("ssh-005-mig-root-");
    await expect(
      handlersAReloaded.planDirectoryMigration({
        relPath: "artifacts",
        direction: "LocalBaseToRemoteOverlay",
        localRootPath: localMigRoot,
        dryRun: false,
      }),
    ).rejects.toThrow(/hostId|主机/iu);
    await expect(
      handlersAReloaded.planDirectoryMigration({
        hostId: "host_alpha",
        relPath: "artifacts",
        direction: "LocalBaseToRemoteOverlay",
        dryRun: false,
      }),
    ).rejects.toThrow(/localRootPath|localWorkspaceBaseDir|本机/iu);
    await expect(
      handlersAReloaded.planDirectoryMigration({
        hostId: "host_alpha",
        relPath: "artifacts",
        direction: "LocalBaseToRemoteOverlay",
        localRootPath: localMigRoot,
        dryRun: false,
      }),
    ).rejects.toThrow(/未在线/iu);

    // Real execution via injected migrationExecutor returns completed and rolled_back summaries
    // and passes localRootPath (falling back to hostRecord.vfs.localWorkspaceBaseDir).
    let capturedLocalBaseRoot: string | undefined;
    const completedHandlers = handlersMod.createSshPluginHandlers({
      homeDir: homeA,
      hostModule,
      migrationExecutor: async (req) => {
        capturedLocalBaseRoot = (req as { localBaseRoot?: string }).localBaseRoot;
        return {
          status: "completed",
          execution: {
            filesTransferred: 5,
            bytesTransferred: 10240,
            zstdLevelUsed: 9,
            manifestXxh3Hex: "deadbeef0123456789abcdef01234567",
            warmedChunkCount: 3,
            routeFlippedTo: "RemoteOverlay",
          },
          warning: null,
        };
      },
    });
    const executedOk = await completedHandlers.planDirectoryMigration({
      hostId: "host_alpha",
      relPath: "artifacts",
      direction: "LocalBaseToRemoteOverlay",
      localRootPath: localMigRoot,
      keepSourceSnapshot: true,
      explicitZstdLevel: 9,
      dryRun: false,
    });
    expect(capturedLocalBaseRoot).toBe(localMigRoot);
    expect(executedOk.status).toBe("completed");
    expect(executedOk.dryRun).toBe(false);
    expect(executedOk.execution).toEqual({
      filesTransferred: 5,
      bytesTransferred: 10240,
      zstdLevelUsed: 9,
      manifestXxh3Hex: "deadbeef0123456789abcdef01234567",
      warmedChunkCount: 3,
      routeFlippedTo: "RemoteOverlay",
    });
    expect(JSON.stringify(executedOk)).not.toMatch(BRAND_RE);

    // Fallback to hostRecord.vfs.localWorkspaceBaseDir when localRootPath is omitted.
    const fallbackRoot = await makeTempDir("ssh-005-mig-fb-");
    await completedHandlers.upsertHost({
      id: "host_with_local_base",
      label: "Local Base Host",
      target: "ops@198.51.100.44:22",
      vfs: { enabled: true, parentMode: "virtual_sandbox", localWorkspaceBaseDir: fallbackRoot },
    });
    capturedLocalBaseRoot = undefined;
    await completedHandlers.planDirectoryMigration({
      hostId: "host_with_local_base",
      relPath: "artifacts",
      direction: "LocalBaseToRemoteOverlay",
      dryRun: false,
    });
    expect(capturedLocalBaseRoot).toBe(fallbackRoot);
    await completedHandlers.deleteHost({ hostId: "host_with_local_base" });
    completedHandlers.dispose();

    const rolledBackHandlers = handlersMod.createSshPluginHandlers({
      homeDir: homeA,
      hostModule,
      migrationExecutor: async () => ({
        status: "rolled_back",
        execution: {
          filesTransferred: 1,
          bytesTransferred: 512,
          zstdLevelUsed: 3,
          manifestXxh3Hex: null,
          warmedChunkCount: 0,
          routeFlippedTo: null,
        },
        warning: "迁移摘要校验失败，已自动回滚。",
      }),
    });
    const executedRollback = await rolledBackHandlers.planDirectoryMigration({
      hostId: "host_alpha",
      relPath: "artifacts",
      direction: "LocalBaseToRemoteOverlay",
      localRootPath: localMigRoot,
      dryRun: false,
    });
    expect(executedRollback.status).toBe("rolled_back");
    expect(executedRollback.warning).toContain("回滚");
    rolledBackHandlers.dispose();

    // Real execution resolves online runtime from hostModule.getExtSshVirtualHostProvider(home).
    const fakeProvider = {
      getRuntime(id: string) {
        if (id !== "host_alpha") return undefined;
        return {
          isConnected: () => true,
          async executeDirectoryMigration() {
            return {
              migrationId: "mig_live_provider",
              status: "completed" as const,
              execution: {
                filesTransferred: 2,
                bytesTransferred: 4096,
                zstdLevelUsed: 6,
                manifestXxh3Hex: "00112233445566778899aabbccddeeff",
                warmedChunkCount: 2,
                routeFlippedTo: "LocalBase",
              },
            };
          },
        };
      },
    };
    const providerHostModule = {
      ...hostModule,
      getExtSshVirtualHostProvider: (h: string) =>
        path.resolve(h) === path.resolve(homeA) ? fakeProvider : undefined,
    };
    const providerHandlers = handlersMod.createSshPluginHandlers({
      homeDir: homeA,
      hostModule: providerHostModule,
    });
    const executedViaProvider = await providerHandlers.planDirectoryMigration({
      hostId: "host_alpha",
      relPath: "artifacts",
      direction: "RemoteOverlayToLocalBase",
      localRootPath: localMigRoot,
      dryRun: false,
    });
    expect(executedViaProvider.status).toBe("completed");
    expect(executedViaProvider.execution?.routeFlippedTo).toBe("LocalBase");
    providerHandlers.dispose();

    const planRelease = await handlersAReloaded.planDirectoryMigration({
      hostId: "host_alpha",
      relPath: "dist",
      direction: "ReleaseToExternalTarget",
      externalTargetPath: "/home/ubuntu/releases/v1",
      dryRun: true,
    });
    expect(planRelease.targetBackend).toBe("ExternalRemotePath");
    expect(planRelease.externalTargetPath).toBe("/home/ubuntu/releases/v1");
    expect(JSON.stringify(planRelease)).not.toMatch(BRAND_RE);

    // Wait: remove proj-alpha's dist/secret.md only after asserting dist is blocked by descendant localPrivate.
    await expect(
      handlersAReloaded.planDirectoryMigration({
        hostId: "host_alpha",
        projectKey: "proj-alpha",
        relPath: "dist",
        direction: "LocalBaseToRemoteOverlay",
      }),
    ).rejects.toThrow();

    const badMigrationCases: Array<Record<string, unknown>> = [
      { relPath: "../escape", direction: "LocalBaseToRemoteOverlay" },
      { relPath: "/abs/path", direction: "LocalBaseToRemoteOverlay" },
      { relPath: ".git", direction: "RemoteOverlayToLocalBase" },
      { relPath: ".git/objects", direction: "RemoteOverlayToLocalBase" },
      { relPath: ".GIT.", direction: "LocalBaseToRemoteOverlay" },
      { relPath: ".git /config", direction: "LocalBaseToRemoteOverlay" },
      {
        relPath: ".GIT./HEAD",
        direction: "ReleaseToExternalTarget",
        externalTargetPath: "/home/ubuntu/releases/v1",
      },
      { relPath: "dist\nfoo", direction: "LocalBaseToRemoteOverlay" },
      { relPath: "dist\x07", direction: "LocalBaseToRemoteOverlay" },
      { relPath: "dist\r", direction: "LocalBaseToRemoteOverlay" },
      { relPath: "keys/deploy.ppk", direction: "LocalBaseToRemoteOverlay" },
      {
        relPath: "secrets",
        direction: "LocalBaseToRemoteOverlay",
        overridePatch: { localPrivate: ["secrets/"] },
      },
      {
        relPath: "dist",
        direction: "LocalBaseToRemoteOverlay",
        overridePatch: { localPrivate: ["dist/secret.md"] },
      },
      { relPath: "dist", direction: "ReleaseToExternalTarget" },
      {
        relPath: "dist",
        direction: "ReleaseToExternalTarget",
        externalTargetPath: "/home/ubuntu/../etc",
      },
      {
        relPath: "dist",
        direction: "ReleaseToExternalTarget",
        externalTargetPath: "/home/ubuntu/rel\nv1",
      },
      {
        relPath: "dist",
        direction: "ReleaseToExternalTarget",
        externalTargetPath: "/home/ubuntu/\trel",
      },
      {
        relPath: "dist",
        direction: "ReleaseToExternalTarget",
        externalTargetPath: "/etc/custom",
      },
      {
        relPath: "dist",
        direction: "ReleaseToExternalTarget",
        externalTargetPath: "/home/ubuntu/" + ["pa", "seo"].join("") + "-release",
      },
      {
        relPath: "dist",
        direction: "LocalBaseToRemoteOverlay",
        externalTargetPath: "/home/ubuntu/releases/v1",
      },
    ];
    for (const badCase of badMigrationCases) {
      await expect(
        handlersAReloaded.planDirectoryMigration(
          badCase as Parameters<typeof handlersAReloaded.planDirectoryMigration>[0],
        ),
        JSON.stringify(badCase),
      ).rejects.toThrow();
    }

    // Replacing encrypted PPK with unencrypted OpenSSH key while omitting passphrase clears stored passphrase.
    const unencryptedKp = nodeCrypto.generateKeyPairSync("ed25519");
    const unencryptedPem = unencryptedKp.privateKey.export({
      format: "pem",
      type: "pkcs8",
    }) as string;
    const replacedKey = await handlersAReloaded.upsertHost({
      id: "host_alpha",
      label: "Bastion Alpha Unencrypted Key",
      target: "ops@ubuntu@198.51.100.21@198.51.100.10:22",
      privateKeyOriginal: unencryptedPem,
    });
    expect(replacedKey.host.hasPrivateKey).toBe(true);
    expect(replacedKey.host.privateKeyFormat).toBe("openssh");
    expect(replacedKey.host.hasPassphrase).toBe(false);
    const verifyStore = new hostModule.SshCredentialStore(path.join(homeA, "ssh-hosts"));
    const credsAfterReplace = await verifyStore.getHostRuntimeCredentials("host_alpha");
    expect(credsAfterReplace.record.privateKeyPassphrase).toBeNull();

    // Delete host removes it cleanly.
    const deleted = await handlersAReloaded.deleteHost({ hostId: "host_alpha" });
    expect(deleted).toEqual({ deleted: true, hostId: "host_alpha" });
    expect((await handlersAReloaded.listHosts({})).hosts).toEqual([]);

    handlersA.dispose();
    handlersAReloaded.dispose();
    handlersB.dispose();
  });

  it("enforces static purity, cross-platform UI, and compiler directory boundaries", async () => {
    const rootEntries = await readdir(PLUGIN_DIR, { withFileTypes: true });
    const rootFiles = rootEntries
      .filter((e) => e.isFile())
      .map((e) => e.name)
      .sort();
    const rootDirs = rootEntries
      .filter((e) => e.isDirectory())
      .map((e) => e.name)
      .sort();

    expect(rootFiles).toEqual(["index.client.tsx", "index.server.ts", "paseo-plugin.json"]);
    expect(rootDirs).toEqual(["client", "server", "shared"]);

    const allFiles = await listFilesRecursive(PLUGIN_DIR);
    const codeFiles = allFiles.filter((f) => /\.[cm]?[jt]sx?$/u.test(f));
    const violations: string[] = [];

    for (const file of codeFiles) {
      const rel = path.relative(PLUGIN_DIR, file).replaceAll("\\", "/");
      const content = await readFile(file, "utf8");
      const specifiers = extractStaticSpecifiers(content);
      const isClientOrShared =
        rel === "index.client.tsx" || rel.startsWith("client/") || rel.startsWith("shared/");

      for (const spec of specifiers) {
        if (spec.startsWith(".") || path.isAbsolute(spec)) {
          const resolved = path.resolve(path.dirname(file), spec);
          const relToPlugin = path.relative(PLUGIN_DIR, resolved);
          if (relToPlugin.startsWith("..") || path.isAbsolute(relToPlugin)) {
            violations.push(`${rel}: static import escapes plugin dir: ${spec}`);
          }
        }
        if (isClientOrShared && (spec.startsWith("node:") || BARE_NODE_BUILTINS.has(spec))) {
          violations.push(`${rel}: forbidden node import in client/shared: ${spec}`);
        }
      }

      if (isClientOrShared && /\bPlatform\.OS\b/u.test(content)) {
        violations.push(`${rel}: forbidden Platform.OS check`);
      }
      if (isClientOrShared && DOM_TAG_RE.test(content)) {
        violations.push(`${rel}: forbidden DOM HTML tag`);
      }
      if (rel === "shared/sync-policy.ts" && BRAND_RE.test(content)) {
        violations.push(`${rel}: forbidden brand term in shared/sync-policy.ts`);
      }
    }

    expect(violations).toEqual([]);
    expect(path.relative(REPO_ROOT, PLUGIN_DIR).replaceAll("\\", "/")).toBe("tether/plugin");
  });

  it("renders HostSettingsScreen, SyncPolicyEditor, and SandboxPanel with interactive state sync and validation", async () => {
    (globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT = true;
    const React = nodeRequire("react") as {
      createElement: (
        type: unknown,
        props: Record<string, unknown>,
        ...children: unknown[]
      ) => unknown;
    };
    const RTR = nodeRequire("react-test-renderer") as TestRendererModule;

    const compiler = await loadServerModule<CompilerBuildModule>([
      "packages",
      "server",
      "src",
      "server",
      "plugins",
      "compiler-build.ts",
    ]);
    const compiled = await compiler.compileDirectoryPlugin(
      PLUGIN_DIR,
      "0.23.2",
      "ssh-remote-hosts",
    );
    const clientFactory = await loadBundleFactory(compiled.clientBundle!);

    const existingHost = {
      id: "host_ui_1",
      label: "UI Host",
      target: "ops@198.51.100.88:22",
      hostKeyFingerprintSha256: "SHA256:pin123",
      hasPrivateKey: true,
      privateKeyFormat: "openssh",
      hasPassphrase: true,
      hasPassword: true,
      passwordAppendOtp: false,
      hasTotp: true,
      totpLabel: "UI:ops",
      totpIssuer: "UI",
      vfs: {
        enabled: true,
        parentMode: "virtual_sandbox",
        syncPolicy: {},
      },
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
    };

    const upsertCalls: Array<Record<string, unknown>> = [];
    const patchCalls: Array<Record<string, unknown>> = [];
    const migrationCalls: Array<Record<string, unknown>> = [];

    let settingsComponent: unknown = null;
    let panelComponent: unknown = null;
    let currentProjectPatch: Record<string, unknown> = {
      orderedRules: [
        { mode: "serverOnly", pattern: "dist/" },
        { mode: "sync", pattern: "dist/**/*.md" },
        { mode: "serverOnly", pattern: "dist/secret.md" },
      ],
    };

    const clientExports = clientFactory(
      createInteractiveClientStubRequire({
        workspace: {
          name: "Workspace One",
          projectId: "proj-ui",
          projectDisplayName: "Project UI",
        },
        rpcHandlers: {
          "ssh.hosts.list": async () => ({ hosts: [existingHost] }),
          "ssh.hosts.upsert": async (input) => {
            upsertCalls.push(input as Record<string, unknown>);
            return { host: existingHost };
          },
          "ssh.hosts.delete": async () => ({ deleted: true, hostId: existingHost.id }),
          "ssh.totp.preview": async () => ({
            code: "123456",
            counter: 1,
            periodSeconds: 30,
            expiresAtMs: 30_000,
            remainingMs: 15_000,
            digits: 6,
            algorithm: "SHA1",
          }),
          "ssh.totp.export-uri": async () => ({
            hostId: existingHost.id,
            otpAuthUri: "otpauth://totp/UI:ops?secret=AAAA",
          }),
          "ssh.sync.get-project-patch": async () => ({
            projectKey: "proj-ui",
            patch: currentProjectPatch,
          }),
          "ssh.sync.upsert-project-patch": async (input) => {
            const payload = input as { projectKey: string; patch: Record<string, unknown> | null };
            patchCalls.push(payload);
            currentProjectPatch = payload.patch ?? {};
            return { projectKey: payload.projectKey, patch: payload.patch };
          },
          "ssh.migration.plan": async (input) => {
            const req = input as Record<string, unknown>;
            migrationCalls.push(req);
            const isDryRun = Boolean(req.dryRun ?? true);
            return {
              migrationId: "mig_ui_test01",
              status: isDryRun ? "planned" : "completed",
              dryRun: isDryRun,
              relPath: String(req.relPath),
              direction: String(req.direction),
              sourceBackend: "RemoteOverlay",
              targetBackend: "LocalBase",
              externalTargetPath: null,
              keepSourceSnapshot: Boolean(req.keepSourceSnapshot ?? false),
              zstdStrategy: "zstd --long (128 MiB LDM, 固定 L9)",
              phases: [
                { phase: 1, name: "后台流式预传", description: "p1" },
                { phase: 2, name: "写屏障追平", description: "p2" },
                { phase: 3, name: "校验并原子切换", description: "p3" },
              ],
              ...(isDryRun
                ? {}
                : {
                    execution: {
                      filesTransferred: 4,
                      bytesTransferred: 8192,
                      zstdLevelUsed: 9,
                      manifestXxh3Hex: "abcdef0123456789abcdef0123456789",
                      warmedChunkCount: 2,
                      routeFlippedTo: "LocalBase",
                    },
                  }),
              warning: null,
            };
          },
        },
      }),
    );

    const cleanupClient = clientExports.default!({
      addSettingsScreen(contrib: { id: string; Component: unknown }) {
        if (contrib.id === "ssh-hosts") settingsComponent = contrib.Component;
        return () => {};
      },
      addWorkspacePanel(contrib: { id: string; Component: unknown }) {
        if (contrib.id === "ssh-sandbox") panelComponent = contrib.Component;
        return () => {};
      },
      addCommandCenterItem() {
        return () => {};
      },
    });

    const surfaceProps = {
      theme: DEFAULT_TEST_THEME,
      host: { id: "h1", label: "Local" },
      layout: { compact: true, platform: "ios" as const },
    };

    // 1. HostSettingsScreen: no nested ScrollView, flex:1 in row TextInput, explicit null clear semantics.
    const { PluginTranslationProvider } = getPluginClientHostI18n();
    const zhRuntime = createTestLocaleRuntime("zh-CN");
    const withZh = (el: unknown) =>
      React.createElement(PluginTranslationProvider, { runtime: zhRuntime.runtime }, el);
    let settingsRenderer!: TestRendererInstance;
    try {
      await RTR.act(async () => {
        settingsRenderer = RTR.create(withZh(React.createElement(settingsComponent, surfaceProps)));
      });
      await RTR.act(async () => {
        await Promise.resolve();
      });

      const root = settingsRenderer.root;
      const settingsHostRoot = (root.children[0] as TestElement).children[0] as TestElement;
      expect(settingsHostRoot && settingsHostRoot.type).toBe("View");
      expect(root.findAllByType("ScrollView")).toHaveLength(0);

      await RTR.act(async () => {
        (findButtonByText(root, "编辑").props.onPress as () => void)();
      });

      const hintInput = root.findAll(
        (el) => el.type === "TextInput" && el.props.placeholder === "多账号迁移提示词（可选）",
      )[0]!;
      expect(flattenStyle(hintInput.props.style).flex).toBe(1);

      const fpInput = root.findAll(
        (el) => el.type === "TextInput" && el.props.placeholder === "SHA256:...",
      )[0]!;
      await RTR.act(async () => {
        (fpInput.props.onChangeText as (v: string) => void)("");
      });

      for (const label of [
        "清除已存私钥",
        "清除已存私钥口令",
        "清除已存登录密码",
        "清除已存 TOTP",
      ]) {
        const sw = findByAccessibilityLabel(root, "Switch", label);
        await RTR.act(async () => {
          (sw.props.onValueChange as (v: boolean) => void)(true);
        });
      }

      await RTR.act(async () => {
        await (findButtonByText(root, "保存主机").props.onPress as () => Promise<void>)();
      });

      expect(upsertCalls).toHaveLength(1);
      expect(upsertCalls[0]).toMatchObject({
        id: "host_ui_1",
        hostKeyFingerprintSha256: null,
        privateKeyOriginal: null,
        privateKeyPassphrase: null,
        password: null,
        totpInput: null,
      });
    } finally {
      if (settingsRenderer) {
        await RTR.act(async () => {
          settingsRenderer.unmount();
        });
      }
    }

    // 2. SandboxPanel & SyncPolicyEditor: orderedRules derivation, chip validation, batch sync, migration overridePatch & zstdLevelText validation.
    let panelRenderer!: TestRendererInstance;
    try {
      await RTR.act(async () => {
        panelRenderer = RTR.create(
          withZh(
            React.createElement(panelComponent, {
              ...surfaceProps,
              workspaceId: "ws-1",
              params: {},
              revision: 1,
              tab: {
                id: "tab-1",
                state: undefined,
                setModified() {},
                setTitle() {},
                setState() {},
              },
              openScreen() {},
            }),
          ),
        );
      });
      await RTR.act(async () => {
        await Promise.resolve();
      });

      const root = panelRenderer.root;
      const panelHostRoot = (root.children[0] as TestElement).children[0] as TestElement;
      expect(panelHostRoot && panelHostRoot.type).toBe("ScrollView");

      // orderedRules-only initial patch derives 3-box chips and shows Chinese normalization notice.
      const initialTreeText = collectText(root);
      expect(initialTreeText).toContain("dist/");
      expect(initialTreeText).toContain("dist/secret.md");
      expect(initialTreeText).toContain("dist/**/*.md");
      expect(initialTreeText).toContain("归一");

      const box1Input = findByAccessibilityLabel(root, "TextInput", "框 1：仅在服务器独立读写");
      expect(flattenStyle(box1Input.props.style).flex).toBe(1);

      // '|' split and Enter submit in Box 1.
      await RTR.act(async () => {
        (box1Input.props.onChangeText as (v: string) => void)("my build/ | *.{js,ts}|");
      });
      await RTR.act(async () => {
        (box1Input.props.onChangeText as (v: string) => void)("cache/");
      });
      await RTR.act(async () => {
        (box1Input.props.onSubmitEditing as () => void)();
      });
      expect(collectText(root)).toContain("my build/");
      expect(collectText(root)).toContain("*.{js,ts}");
      expect(collectText(root)).toContain("cache/");

      // Invalid chip patterns intercepted in place.
      for (const badChip of ["../escape", "a\\b", "/", "../escape|"]) {
        await RTR.act(async () => {
          (box1Input.props.onChangeText as (v: string) => void)(badChip);
        });
        if (!badChip.includes("|")) {
          await RTR.act(async () => {
            (box1Input.props.onSubmitEditing as () => void)();
          });
        }
        const alerts = root.findAll(
          (el) => el.type === "Text" && el.props.accessibilityRole === "alert",
        );
        expect(alerts.length, badChip).toBeGreaterThan(0);
      }
      expect(collectText(root)).not.toContain("删除规则 ../escape");

      // Add chip in Box 3 and save -> normalized grouped patch without orderedRules.
      const box3Input = findByAccessibilityLabel(
        root,
        "TextInput",
        "框 3：本机私密（对服务器隐藏，最高优）",
      );
      await RTR.act(async () => {
        (box3Input.props.onChangeText as (v: string) => void)(".env.prod*");
      });
      await RTR.act(async () => {
        (box3Input.props.onSubmitEditing as () => void)();
      });
      await RTR.act(async () => {
        await (findButtonByText(root, "保存补丁").props.onPress as () => Promise<void>)();
      });
      expect(patchCalls).toHaveLength(1);
      const savedPatch = patchCalls[0]!.patch as Record<string, unknown>;
      expect(savedPatch.orderedRules).toBeUndefined();
      expect(savedPatch.localPrivate).toEqual([".env.prod*"]);
      expect(savedPatch.syncOverride).toEqual(["dist/**/*.md"]);

      // Invalid zstdLevelText blocks RPC call and shows alert.
      const zstdInput = findByAccessibilityLabel(root, "TextInput", "Zstd 压缩等级");
      for (const badLevel of ["0", "20", "9abc", "3.5", "abc"]) {
        await RTR.act(async () => {
          (zstdInput.props.onChangeText as (v: string) => void)(badLevel);
        });
        await RTR.act(async () => {
          (findButtonByText(root, "预检迁移计划 (Dry Run)").props.onPress as () => void)();
        });
        expect(migrationCalls, badLevel).toHaveLength(0);
      }

      // Valid zstdLevelText sends dryRun: true overridePatch and renders planned state without stale placeholder.
      await RTR.act(async () => {
        (zstdInput.props.onChangeText as (v: string) => void)("9");
      });
      await RTR.act(async () => {
        (findButtonByText(root, "预检迁移计划 (Dry Run)").props.onPress as () => void)();
      });
      await RTR.act(async () => {
        await Promise.resolve();
      });
      expect(migrationCalls).toHaveLength(1);
      expect(migrationCalls[0]).toMatchObject({
        dryRun: true,
        explicitZstdLevel: 9,
        overridePatch: expect.objectContaining({
          localPrivate: [".env.prod*"],
        }),
      });
      const afterPlanText = collectText(root);
      expect(afterPlanText).not.toContain("后台执行器待联调");
      expect(afterPlanText).not.toContain("已加入热迁移队列");

      // Execute real migration button sends dryRun: false and renders execution summary.
      await RTR.act(async () => {
        (findButtonByText(root, "立即执行热迁移").props.onPress as () => void)();
      });
      await RTR.act(async () => {
        await Promise.resolve();
      });
      expect(migrationCalls).toHaveLength(2);
      expect(migrationCalls[1]).toMatchObject({
        dryRun: false,
        explicitZstdLevel: 9,
      });
      const afterExecText = collectText(root);
      expect(afterExecText).toContain("4");
      expect(afterExecText).toContain("8192");
      expect(afterExecText).toContain("L9");
      expect(afterExecText).toContain("LocalBase");
      expect(afterExecText).toContain("abcdef0123456789abcdef0123456789");

      // Batch view syncs externally when cleared.
      await RTR.act(async () => {
        (findButtonByText(root, "批量纯文本视图").props.onPress as () => void)();
      });
      const batchInput = findByAccessibilityLabel(root, "TextInput", "批量同步规则文本");
      expect(String(batchInput.props.value)).toContain(".env.prod*");
      await RTR.act(async () => {
        (batchInput.props.onChangeText as (v: string) => void)(":bad foo/");
      });
      expect(
        root.findAll((el) => el.type === "Text" && el.props.accessibilityRole === "alert").length,
      ).toBeGreaterThan(0);

      await RTR.act(async () => {
        await (findButtonByText(root, "清空").props.onPress as () => Promise<void>)();
      });
      await RTR.act(async () => {
        await Promise.resolve();
      });
      const batchInputAfterClear = findByAccessibilityLabel(root, "TextInput", "批量同步规则文本");
      expect(batchInputAfterClear.props.value).toBe("");
      expect(
        root.findAll((el) => el.type === "Text" && el.props.accessibilityRole === "alert"),
      ).toHaveLength(0);
    } finally {
      if (panelRenderer) {
        await RTR.act(async () => {
          panelRenderer.unmount();
        });
      }
      zhRuntime.runtime.dispose();
      cleanupClient();
    }
  });

  it("derives homeDir from server.dataDir in index.server.ts and guards SandboxPanel re-entrancy, project switches, stable key, and rollback copy (MF-1/MF-6)", async () => {
    const serverEntry = await import("../../../plugin/index.server.js");
    const envHome = await makeTempDir("ssh-007-env-home-");
    const dataHome1 = await makeTempDir("ssh-007-data-home1-");
    const dataHome2 = await makeTempDir("ssh-007-data-home2-");
    const prevHome = process.env.PASEO_HOME;
    try {
      process.env.PASEO_HOME = envHome;
      for (const [dataDir, expectedHome, hostId] of [
        [path.join(dataHome1, "plugin-data", "ssh-remote-hosts"), dataHome1, "h_data1"],
        [path.join(dataHome2, "plugin-data"), dataHome2, "h_data2"],
      ] as const) {
        const reg = new Map<string, (input: unknown) => Promise<unknown>>();
        const cleanup = serverEntry.default({
          dataDir,
          handle(contract: { name: string }, handler: (input: unknown) => Promise<unknown>) {
            reg.set(contract.name, handler);
          },
        } as Parameters<typeof serverEntry.default>[0]);
        await reg.get("ssh.hosts.upsert")!({
          id: hostId,
          label: hostId,
          target: "ops@198.51.100.55:22",
        });
        expect((await stat(path.join(expectedHome, "ssh-hosts", "vault.enc.json"))).isFile()).toBe(
          true,
        );
        cleanup();
      }
    } finally {
      if (prevHome === undefined) delete process.env.PASEO_HOME;
      else process.env.PASEO_HOME = prevHome;
    }

    // MF-6 SandboxPanel behavior tests.
    (globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT = true;
    const React = nodeRequire("react") as {
      createElement: (
        type: unknown,
        props: Record<string, unknown>,
        ...children: unknown[]
      ) => unknown;
    };
    const RTR = nodeRequire("react-test-renderer") as TestRendererModule;
    const compiler = await loadServerModule<CompilerBuildModule>([
      "packages",
      "server",
      "src",
      "server",
      "plugins",
      "compiler-build.ts",
    ]);
    const compiled = await compiler.compileDirectoryPlugin(
      PLUGIN_DIR,
      "0.23.2",
      "ssh-remote-hosts",
    );
    const clientFactory = await loadBundleFactory(compiled.clientBundle!);

    let activeProjectId = "proj-a";
    let migCallCount = 0;
    let resolvePendingMig: ((v: unknown) => void) | null = null;
    let rejectPendingMig: ((e: Error) => void) | null = null;
    let nextMigMode: "hold" | "fail" | "rolled_back" = "hold";
    const hostA = {
      id: "host_a",
      label: "Host A",
      target: "ops@198.51.100.1",
      hostKeyFingerprintSha256: null,
      hasPrivateKey: false,
      privateKeyFormat: null,
      hasPassphrase: false,
      hasPassword: false,
      passwordAppendOtp: false,
      hasTotp: false,
      totpLabel: null,
      totpIssuer: null,
      vfs: { enabled: true, parentMode: "virtual_sandbox", syncPolicy: {} },
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
    };
    const hostB = { ...hostA, id: "host_b", label: "Host B" };

    let panelComponent: unknown = null;
    const pluginSdk = nodeRequire("@getpaseo/plugin") as Record<string, unknown>;
    const { defineTranslations, useTranslation } = getPluginClientI18n();
    const { PluginTranslationProvider } = getPluginClientHostI18n();
    const reactMod = nodeRequire("react") as Record<string, unknown>;
    const jsxRuntimeMod = nodeRequire("react/jsx-runtime") as Record<string, unknown>;
    const rpcCache = new Map<string, (input: unknown) => Promise<unknown>>();
    const clientExports = clientFactory((specifier: string) => {
      if (specifier === "@getpaseo/plugin") return pluginSdk;
      if (specifier === "@getpaseo/plugin/client") {
        return {
          defineTranslations,
          useTranslation,
          useRpc: (contract: { name: string }) => {
            let fn = rpcCache.get(contract.name);
            if (!fn) {
              fn = async (input: unknown) => {
                if (contract.name === "ssh.hosts.list") return { hosts: [hostA, hostB] };
                if (contract.name === "ssh.sync.get-project-patch") {
                  return { projectKey: activeProjectId, patch: {} };
                }
                if (contract.name === "ssh.sync.upsert-project-patch") {
                  const p = input as { projectKey: string; patch: unknown };
                  return { projectKey: p.projectKey, patch: p.patch };
                }
                if (contract.name === "ssh.migration.plan") {
                  migCallCount += 1;
                  if (nextMigMode === "fail") {
                    throw new Error("migration rejected");
                  }
                  if (nextMigMode === "rolled_back") {
                    return {
                      migrationId: "mig_rb_1",
                      status: "rolled_back",
                      dryRun: false,
                      relPath: "dist",
                      direction: "RemoteOverlayToLocalBase",
                      sourceBackend: "RemoteOverlay",
                      targetBackend: "LocalBase",
                      externalTargetPath: null,
                      keepSourceSnapshot: false,
                      zstdStrategy: "zstd",
                      phases: [],
                      execution: {
                        filesTransferred: 0,
                        bytesTransferred: 0,
                        zstdLevelUsed: 3,
                        manifestXxh3Hex: null,
                        warmedChunkCount: 0,
                        routeFlippedTo: null,
                      },
                      warning: "rolled back",
                    };
                  }
                  return new Promise((resolve, reject) => {
                    resolvePendingMig = resolve;
                    rejectPendingMig = reject;
                  });
                }
                return {};
              };
              rpcCache.set(contract.name, fn);
            }
            return fn;
          },
          useWorkspace: (_wsId: string, sel?: (ws: unknown) => unknown) => {
            const ws = {
              name: activeProjectId,
              projectId: activeProjectId,
              projectDisplayName: activeProjectId,
            };
            return sel ? sel(ws) : ws;
          },
        };
      }
      if (specifier === "react") return reactMod;
      if (specifier === "react/jsx-runtime") return jsxRuntimeMod;
      if (specifier === "react-native") {
        return {
          Pressable: "Pressable",
          ScrollView: "ScrollView",
          Switch: "Switch",
          Text: "Text",
          TextInput: "TextInput",
          View: "View",
        };
      }
      if (specifier === "zod") return zod;
      throw new Error(`Unexpected specifier: ${specifier}`);
    });
    const cleanupClient = clientExports.default!({
      addSettingsScreen: () => () => {},
      addWorkspacePanel(c: { id: string; Component: unknown }) {
        if (c.id === "ssh-sandbox") panelComponent = c.Component;
        return () => {};
      },
      addCommandCenterItem: () => () => {},
    });

    const mkProps = (workspaceId: string) => ({
      theme: DEFAULT_TEST_THEME,
      host: { id: "h1", label: "Local" },
      layout: { compact: true, platform: "ios" as const },
      workspaceId,
      params: {},
      revision: 1,
      tab: { id: "t1", state: undefined, setModified() {}, setTitle() {}, setState() {} },
      openScreen() {},
    });

    const zhRuntime = createTestLocaleRuntime("zh-CN");
    const withZh = (el: unknown) =>
      React.createElement(PluginTranslationProvider, { runtime: zhRuntime.runtime }, el);
    let renderer!: TestRendererInstance;
    try {
      await RTR.act(async () => {
        renderer = RTR.create(withZh(React.createElement(panelComponent, mkProps("ws-a"))));
      });
      await RTR.act(async () => {
        await Promise.resolve();
      });

      // Stable SyncPolicyEditor key across host switch and save.
      const previewInput = findByAccessibilityLabel(renderer.root, "TextInput", "试算相对路径");
      await RTR.act(async () => {
        (previewInput.props.onChangeText as (v: string) => void)("src/keep-me.ts");
      });
      await RTR.act(async () => {
        (findButtonByText(renderer.root, "Host B").props.onPress as () => void)();
      });
      expect(findByAccessibilityLabel(renderer.root, "TextInput", "试算相对路径").props.value).toBe(
        "src/keep-me.ts",
      );

      // Re-entrancy guard while migration RPC is in flight.
      await RTR.act(async () => {
        (findButtonByText(renderer.root, "立即执行热迁移").props.onPress as () => void)();
        (findButtonByText(renderer.root, "立即执行热迁移").props.onPress as () => void)();
        (findButtonByText(renderer.root, "预检迁移计划 (Dry Run)").props.onPress as () => void)();
      });
      expect(migCallCount).toBe(1);

      // Switch project while old migration is in flight -> stale resolve must not leak.
      const staleResolve = resolvePendingMig!;
      activeProjectId = "proj-b";
      await RTR.act(async () => {
        (renderer as unknown as { update(el: unknown): void }).update(
          withZh(React.createElement(panelComponent, mkProps("ws-b"))),
        );
      });
      await RTR.act(async () => {
        staleResolve({
          migrationId: "mig_stale_leak",
          status: "completed",
          dryRun: false,
          relPath: "dist",
          direction: "RemoteOverlayToLocalBase",
          sourceBackend: "RemoteOverlay",
          targetBackend: "LocalBase",
          externalTargetPath: null,
          keepSourceSnapshot: false,
          zstdStrategy: "zstd",
          phases: [],
          warning: null,
        });
        await Promise.resolve();
      });
      expect(collectText(renderer.root)).not.toContain("mig_stale_leak");
      void rejectPendingMig;

      // Rolled back status displays "未变更（已回滚）".
      nextMigMode = "rolled_back";
      await RTR.act(async () => {
        (findButtonByText(renderer.root, "立即执行热迁移").props.onPress as () => void)();
      });
      await RTR.act(async () => {
        await Promise.resolve();
      });
      expect(collectText(renderer.root)).toContain("未变更（已回滚）");
      expect(collectText(renderer.root)).toContain("mig_rb_1");

      // Failed migration clears stale migrationPlan.
      nextMigMode = "fail";
      await RTR.act(async () => {
        (findButtonByText(renderer.root, "立即执行热迁移").props.onPress as () => void)();
      });
      await RTR.act(async () => {
        await Promise.resolve();
      });
      expect(collectText(renderer.root)).not.toContain("mig_rb_1");
      expect(collectText(renderer.root)).toContain("migration rejected");
    } finally {
      if (renderer) {
        await RTR.act(async () => {
          renderer.unmount();
        });
      }
      zhRuntime.runtime.dispose();
      cleanupClient();
    }
  });

  it("ships complete 9-locale JSON resources with CLDR plural parity, identical placeholders, and zero untranslated leftovers", async () => {
    const localesDir = path.join(PLUGIN_DIR, "client", "locales");
    const resources: Record<string, Record<string, unknown>> = {};
    const flattenedByLocale = new Map<string, Map<string, string>>();

    for (const locale of CANONICAL_LOCALES) {
      const parsed = JSON.parse(
        await readFile(path.join(localesDir, `${locale}.json`), "utf8"),
      ) as Record<string, unknown>;
      resources[locale] = parsed;
      const flat = flattenLocaleObject(parsed);
      expect(flat.size, `${locale} must not be empty`).toBeGreaterThan(0);
      for (const [k, v] of flat.entries()) {
        expect(v.trim().length, `${locale}:${k} must be non-empty`).toBeGreaterThan(0);
      }
      flattenedByLocale.set(locale, flat);
    }

    const enFlat = flattenedByLocale.get("en")!;
    const { nonPluralKeys, pluralBaseKeys } = partitionLocaleKeys(enFlat);
    expect(pluralBaseKeys.size).toBeGreaterThan(0);

    for (const locale of CANONICAL_LOCALES) {
      assertLocaleParity(
        locale,
        flattenedByLocale.get(locale)!,
        enFlat,
        nonPluralKeys,
        pluralBaseKeys,
      );
    }

    const { defineTranslations } = getPluginClientI18n();
    const compiledMessages = defineTranslations({ resources });
    const ar = createTestLocaleRuntime("ar");
    try {
      const pluralKey = [...pluralBaseKeys][0]!;
      const arForms = [0, 1, 2, 3, 11, 100].map((count) =>
        ar.runtime.t(compiledMessages, pluralKey, { count }),
      );
      expect(
        new Set(arForms).size,
        `Arabic plural forms for ${pluralKey}: ${arForms.join(" | ")}`,
      ).toBe(6);
    } finally {
      ar.runtime.dispose();
    }

    const manifest = JSON.parse(
      await readFile(path.join(PLUGIN_DIR, "paseo-plugin.json"), "utf8"),
    ) as PluginManifestI18nShape;
    assertManifestTranslations(manifest);
  });

  it("contains zero hardcoded CJK literals in plugin client TypeScript/TSX modules", async () => {
    const files = [
      path.join(PLUGIN_DIR, "index.client.tsx"),
      ...(await listFilesRecursive(path.join(PLUGIN_DIR, "client"))).filter((f) =>
        /\.[cm]?[jt]sx?$/u.test(f),
      ),
    ];
    const violations: string[] = [];
    for (const filePath of files) {
      const rel = path.relative(PLUGIN_DIR, filePath).replaceAll("\\", "/");
      const lines = (await readFile(filePath, "utf8")).split(/\r?\n/u);
      for (let i = 0; i < lines.length; i += 1) {
        if (CJK_LITERAL_RE.test(lines[i]!)) {
          violations.push(`${rel}:${i + 1}: ${lines[i]!.trim()}`);
        }
      }
    }
    expect(violations).toEqual([]);
  });

  it("compiles all 9 locales with zero warnings and registers localized PluginMessage contribution titles", async () => {
    const warnCalls: unknown[][] = [];
    const origWarn = console.warn;
    console.warn = (...args: unknown[]) => {
      warnCalls.push(args);
    };
    let compiled: Awaited<ReturnType<CompilerBuildModule["compileDirectoryPlugin"]>>;
    try {
      const compiler = await loadServerModule<CompilerBuildModule>([
        "packages",
        "server",
        "src",
        "server",
        "plugins",
        "compiler-build.ts",
      ]);
      compiled = await compiler.compileDirectoryPlugin(PLUGIN_DIR, "0.23.2", "ssh-remote-hosts");
    } finally {
      console.warn = origWarn;
    }
    expect(warnCalls).toEqual([]);

    const { loadEsbuild, SERVER_HOST_MODULES } = await loadServerModule<{
      loadEsbuild(): typeof import("esbuild");
      SERVER_HOST_MODULES: readonly string[];
    }>(["packages", "server", "src", "server", "plugins", "compiler-esbuild.ts"]);
    const { PLUGIN_SDK_SPECIFIERS } = await loadServerModule<{
      PLUGIN_SDK_SPECIFIERS: readonly string[];
    }>(["packages", "server", "src", "server", "plugins", "plugin-sdk-specifiers.ts"]);
    const esbuild = loadEsbuild();
    const clientCheck = await esbuild.build({
      absWorkingDir: PLUGIN_DIR,
      entryPoints: [path.join(PLUGIN_DIR, "index.client.tsx")],
      bundle: true,
      format: "cjs",
      jsx: "automatic",
      loader: { ".svg": "text" },
      platform: "neutral",
      target: "es2020",
      mainFields: ["module", "main"],
      external: [
        ...PLUGIN_SDK_SPECIFIERS,
        "@tanstack/react-query",
        "react",
        "react/jsx-runtime",
        "react-native",
        "zod",
      ],
      logLevel: "silent",
      write: false,
    });
    const serverCheck = await esbuild.build({
      absWorkingDir: PLUGIN_DIR,
      entryPoints: [path.join(PLUGIN_DIR, "index.server.ts")],
      bundle: true,
      format: "cjs",
      platform: "node",
      target: "node20",
      external: [...SERVER_HOST_MODULES],
      logLevel: "silent",
      write: false,
    });
    expect(clientCheck.errors).toEqual([]);
    expect(clientCheck.warnings).toEqual([]);
    expect(serverCheck.errors).toEqual([]);
    expect(serverCheck.warnings).toEqual([]);

    const clientFactory = await loadBundleFactory(compiled.clientBundle!);
    const clientExports = clientFactory(createClientStubRequire());
    const titles: Array<{ kind: string; title: unknown }> = [];
    const cleanup = clientExports.default!({
      addSettingsScreen(contrib: { id: string; title: unknown }) {
        titles.push({ kind: `settings:${contrib.id}`, title: contrib.title });
        return () => {};
      },
      addWorkspacePanel(contrib: { id: string; title: unknown }) {
        titles.push({ kind: `panel:${contrib.id}`, title: contrib.title });
        return () => {};
      },
      addCommandCenterItem(contrib: { id: string; title: unknown }) {
        titles.push({ kind: `cmd:${contrib.id}`, title: contrib.title });
        return () => {};
      },
    });
    const { isPluginMessage } = getPluginClientHostI18n();
    const { runtime, setLocale } = createTestLocaleRuntime("en");
    try {
      expect(titles).toHaveLength(4);
      for (const entry of titles) {
        expect(isPluginMessage(entry.title), entry.kind).toBe(true);
        const byLocale: Record<string, string> = {};
        for (const locale of CANONICAL_LOCALES) {
          setLocale(locale);
          byLocale[locale] = runtime.resolve(entry.title, locale);
          expect(byLocale[locale]!.trim().length, `${entry.kind}:${locale}`).toBeGreaterThan(0);
        }
        expect(byLocale.en, `${entry.kind}:en must not contain CJK/kana`).not.toMatch(
          CJK_OR_KANA_RE,
        );
        expect(byLocale["zh-CN"], `${entry.kind}:zh-CN`).toMatch(/\p{Script=Han}/u);
        expect(byLocale.ja, `${entry.kind}:ja`).not.toBe(byLocale.en);
        expect(byLocale.ar, `${entry.kind}:ar`).toMatch(ARABIC_RE);
        expect(
          new Set([byLocale.en, byLocale["zh-CN"], byLocale.ja, byLocale.ar]).size,
          entry.kind,
        ).toBe(4);
      }
    } finally {
      runtime.dispose();
      cleanup();
    }
  });

  it("renders HostSettingsScreen, SyncPolicyEditor, and SandboxPanel localized across en, zh-CN, ja, and ar with live switching", async () => {
    (globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT = true;
    const React = nodeRequire("react") as {
      createElement: (
        type: unknown,
        props: Record<string, unknown>,
        ...children: unknown[]
      ) => unknown;
    };
    const RTR = nodeRequire("react-test-renderer") as TestRendererModule;
    const { PluginTranslationProvider } = getPluginClientHostI18n();

    const compiler = await loadServerModule<CompilerBuildModule>([
      "packages",
      "server",
      "src",
      "server",
      "plugins",
      "compiler-build.ts",
    ]);
    const compiled = await compiler.compileDirectoryPlugin(
      PLUGIN_DIR,
      "0.23.2",
      "ssh-remote-hosts",
    );
    const clientFactory = await loadBundleFactory(compiled.clientBundle!);
    const sampleHost = {
      id: "host_i18n_1",
      label: "Alpha",
      target: "ops@198.51.100.77:22",
      hostKeyFingerprintSha256: null,
      hasPrivateKey: true,
      privateKeyFormat: "openssh",
      hasPassphrase: false,
      hasPassword: true,
      passwordAppendOtp: false,
      hasTotp: true,
      totpLabel: "Alpha:ops",
      totpIssuer: "Alpha",
      vfs: { enabled: true, parentMode: "virtual_sandbox", syncPolicy: {} },
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
    };

    let settingsComponent: unknown = null;
    let panelComponent: unknown = null;
    const clientExports = clientFactory(
      createInteractiveClientStubRequire({
        workspace: {
          name: "Workspace",
          projectId: "proj-i18n",
          projectDisplayName: "Project",
        },
        rpcHandlers: {
          "ssh.hosts.list": async () => ({ hosts: [sampleHost] }),
          "ssh.sync.get-project-patch": async () => ({
            projectKey: "proj-i18n",
            patch: { serverOnly: ["dist/"], syncOverride: ["dist/**/*.md"] },
          }),
          "ssh.migration.plan": async (input) => {
            const req = input as Record<string, unknown>;
            return {
              migrationId: "mig_i18n_01",
              status: "planned",
              dryRun: true,
              relPath: String(req.relPath),
              direction: String(req.direction),
              sourceBackend: "RemoteOverlay",
              targetBackend: "LocalBase",
              externalTargetPath: null,
              keepSourceSnapshot: false,
              zstdStrategy: "zstd --long (128 MiB LDM, adaptive L3-L15)",
              phases: [
                { phase: 1, name: "p1", description: "d1" },
                { phase: 2, name: "p2", description: "d2" },
                { phase: 3, name: "p3", description: "d3" },
              ],
              warning: null,
            };
          },
        },
      }),
    );

    const cleanup = clientExports.default!({
      addSettingsScreen(c: { id: string; Component: unknown }) {
        if (c.id === "ssh-hosts") settingsComponent = c.Component;
        return () => {};
      },
      addWorkspacePanel(c: { id: string; Component: unknown }) {
        if (c.id === "ssh-sandbox") panelComponent = c.Component;
        return () => {};
      },
      addCommandCenterItem: () => () => {},
    });

    const surfaceProps = {
      theme: DEFAULT_TEST_THEME,
      host: { id: "h1", label: "Local" },
      layout: { compact: true, platform: "ios" as const },
    };

    const { runtime, setLocale } = createTestLocaleRuntime("en");
    let settingsRenderer!: TestRendererInstance;
    let panelRenderer!: TestRendererInstance;
    try {
      await RTR.act(async () => {
        settingsRenderer = RTR.create(
          React.createElement(
            PluginTranslationProvider,
            { runtime },
            React.createElement(settingsComponent, surfaceProps),
          ),
        );
        panelRenderer = RTR.create(
          React.createElement(
            PluginTranslationProvider,
            { runtime },
            React.createElement(panelComponent, {
              ...surfaceProps,
              workspaceId: "ws-i18n",
              params: {},
              revision: 1,
              tab: {
                id: "tab-i18n",
                state: undefined,
                setModified() {},
                setTitle() {},
                setState() {},
              },
              openScreen() {},
            }),
          ),
        );
      });
      await RTR.act(async () => {
        await Promise.resolve();
      });

      // Open HostEditorForm and run a dry-run migration so all sub-views render.
      await RTR.act(async () => {
        (findButtonByText(settingsRenderer.root, "Edit").props.onPress as () => void)();
        (
          findButtonByText(panelRenderer.root, "Preflight plan (Dry Run)").props
            .onPress as () => void
        )();
      });
      await RTR.act(async () => {
        await Promise.resolve();
      });

      const enSettings = collectText(settingsRenderer.root);
      const enPanel = collectText(panelRenderer.root);
      expect(enSettings).toContain("SSH Remote Hosts");
      expect(enSettings).toContain("Three-State Sync Guide");
      expect(enPanel).toContain("SSH Sandbox & Sync Routing");
      expect(enPanel).toContain("Preflight plan (Dry Run)");
      expect(enPanel).toContain("mig_i18n_01");
      expect(enSettings).not.toMatch(CJK_OR_KANA_RE);
      expect(enPanel).not.toMatch(CJK_OR_KANA_RE);

      // Live switch to zh-CN.
      await RTR.act(async () => {
        setLocale("zh-CN");
      });
      expect(collectText(settingsRenderer.root)).toContain("SSH 远端主机");
      expect(collectText(settingsRenderer.root)).toContain("三态同步说明");
      expect(collectText(panelRenderer.root)).toContain("SSH 沙箱与同步路由");
      expect(collectText(panelRenderer.root)).toContain("预检迁移计划 (Dry Run)");

      // Live switch to ja.
      await RTR.act(async () => {
        setLocale("ja");
      });
      const jaSettings = collectText(settingsRenderer.root);
      const jaPanel = collectText(panelRenderer.root);
      expect(jaSettings).toMatch(KANA_RE);
      expect(jaPanel).toMatch(KANA_RE);
      expect(jaSettings).not.toContain("SSH Remote Hosts");
      expect(jaPanel).not.toContain("SSH Sandbox & Sync Routing");

      // Live switch to ar.
      await RTR.act(async () => {
        setLocale("ar");
      });
      const arSettings = collectText(settingsRenderer.root);
      const arPanel = collectText(panelRenderer.root);
      expect(arSettings).toMatch(ARABIC_RE);
      expect(arPanel).toMatch(ARABIC_RE);
      expect(arSettings).not.toContain("SSH Remote Hosts");
      expect(arPanel).not.toContain("SSH Sandbox & Sync Routing");
    } finally {
      if (settingsRenderer) {
        await RTR.act(async () => {
          settingsRenderer.unmount();
        });
      }
      if (panelRenderer) {
        await RTR.act(async () => {
          panelRenderer.unmount();
        });
      }
      runtime.dispose();
      cleanup();
    }
  });

  it("matches only exact server phrases in formatPluginError and per-segment formatMigrationWarning without HAN_CHAR_RE (MF-6)", async () => {
    const i18nSource = await readFile(path.join(PLUGIN_DIR, "client", "i18n.ts"), "utf8");
    expect(i18nSource).not.toContain("HAN_CHAR_RE");

    (globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT = true;
    const React = nodeRequire("react") as {
      createElement: (
        type: unknown,
        props: Record<string, unknown>,
        ...children: unknown[]
      ) => unknown;
    };
    const RTR = nodeRequire("react-test-renderer") as TestRendererModule;
    const { PluginTranslationProvider } = getPluginClientHostI18n();
    const compiler = await loadServerModule<CompilerBuildModule>([
      "packages",
      "server",
      "src",
      "server",
      "plugins",
      "compiler-build.ts",
    ]);
    const compiled = await compiler.compileDirectoryPlugin(
      PLUGIN_DIR,
      "0.23.2",
      "ssh-remote-hosts",
    );
    const clientFactory = await loadBundleFactory(compiled.clientBundle!);

    const sampleHost = {
      id: "prod_1",
      label: "Prod",
      target: "ops@198.51.100.88:22",
      hostKeyFingerprintSha256: null,
      hasPrivateKey: false,
      privateKeyFormat: null,
      hasPassphrase: false,
      hasPassword: false,
      passwordAppendOtp: false,
      hasTotp: false,
      totpLabel: null,
      totpIssuer: null,
      vfs: { enabled: true, parentMode: "virtual_sandbox", syncPolicy: {} },
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
    };

    let nextHandler: () => Promise<unknown> = async () => {
      throw new Error("unconfigured");
    };
    let panelComponent: unknown = null;
    const clientExports = clientFactory(
      createInteractiveClientStubRequire({
        workspace: { name: "ws-mf6", projectId: "proj-mf6", projectDisplayName: "Proj MF6" },
        rpcHandlers: {
          "ssh.hosts.list": async () => ({ hosts: [sampleHost] }),
          "ssh.sync.get-project-patch": async () => ({ projectKey: "proj-mf6", patch: {} }),
          "ssh.migration.plan": async () => nextHandler(),
        },
      }),
    );
    const cleanup = clientExports.default!({
      addSettingsScreen: () => () => {},
      addWorkspacePanel(c: { id: string; Component: unknown }) {
        if (c.id === "ssh-sandbox") panelComponent = c.Component;
        return () => {};
      },
      addCommandCenterItem: () => () => {},
    });

    const { runtime } = createTestLocaleRuntime("en");
    let renderer!: TestRendererInstance;
    const triggerAndRead = async (handler: () => Promise<unknown>): Promise<string> => {
      nextHandler = handler;
      const runBtn = findButtonByText(renderer.root, "Run Live Migration");
      await RTR.act(async () => {
        (runBtn.props.onPress as () => void)();
      });
      await RTR.act(async () => {
        await Promise.resolve();
      });
      return collectText(renderer.root);
    };

    try {
      await RTR.act(async () => {
        renderer = RTR.create(
          React.createElement(
            PluginTranslationProvider,
            { runtime },
            React.createElement(panelComponent, {
              theme: DEFAULT_TEST_THEME,
              host: { id: "h1", label: "Local" },
              layout: { compact: true, platform: "ios" as const },
              workspaceId: "ws-mf6",
              params: {},
              revision: 1,
              tab: {
                id: "t-mf6",
                state: undefined,
                setModified() {},
                setTitle() {},
                setState() {},
              },
              openScreen() {},
            }),
          ),
        );
      });
      await RTR.act(async () => {
        await Promise.resolve();
      });

      const authText = await triggerAndRead(async () => {
        throw new Error("SSH auth failed for 生产堡垒机");
      });
      expect(authText).toContain("SSH auth failed for 生产堡垒机");
      expect(authText).not.toContain("Target SSH host is offline");

      const targetText = await triggerAndRead(async () => {
        throw new Error("Invalid SSH target: 内网开发机");
      });
      expect(targetText).toContain("Invalid SSH target: 内网开发机");
      expect(targetText).not.toContain("Target SSH host is offline");

      const missingHostText = await triggerAndRead(async () => {
        throw new Error("执行实时热迁移前请先选择目标 SSH 主机（缺少 hostId）。");
      });
      expect(missingHostText).toContain(
        "Select a target SSH host before running live migration (missing hostId).",
      );

      const missingRootText = await triggerAndRead(async () => {
        throw new Error(
          "执行实时热迁移前请配置本机工作区根目录（缺少 localRootPath 或 hostRecord.vfs.localWorkspaceBaseDir）。",
        );
      });
      expect(missingRootText).toContain(
        "Configure a local workspace root before running live migration",
      );

      const offlineText = await triggerAndRead(async () => {
        throw new Error("SSH 主机 prod_1 当前未在线，无法执行实时热迁移，请先建立连接。");
      });
      expect(offlineText).toContain(
        "Target SSH host is offline and cannot run live migration. Connect first.",
      );

      const basePlan = {
        migrationId: "mig_mf6_1",
        dryRun: false,
        relPath: "dist",
        direction: "RemoteOverlayToLocalBase",
        sourceBackend: "RemoteOverlay",
        targetBackend: "LocalBase",
        externalTargetPath: null,
        keepSourceSnapshot: false,
        zstdStrategy: "zstd",
        phases: [],
      };

      const diskFullText = await triggerAndRead(async () => ({
        ...basePlan,
        status: "rolled_back",
        warning: "路径当前因受 Git 跟踪保留双端同步，迁移后请确认工作区状态。；Remote disk full",
      }));
      expect(diskFullText).toContain(
        "This path currently stays synced because it is Git-tracked; verify working tree status after migration.; Remote disk full",
      );
      expect(diskFullText).not.toContain("Migration digest verification failed");

      const bothKnownText = await triggerAndRead(async () => ({
        ...basePlan,
        status: "rolled_back",
        warning:
          "路径当前因受 Git 跟踪保留双端同步，迁移后请确认工作区状态。；迁移摘要校验失败，已自动回滚。",
      }));
      expect(bothKnownText).toContain(
        "This path currently stays synced because it is Git-tracked; verify working tree status after migration.; Migration digest verification failed; changes were automatically rolled back.",
      );

      const customCjkWarnText = await triggerAndRead(async () => ({
        ...basePlan,
        status: "completed",
        warning: "自定义路径警告：/data/中文目录",
      }));
      expect(customCjkWarnText).toContain("自定义路径警告：/data/中文目录");
    } finally {
      if (renderer) {
        await RTR.act(async () => {
          renderer.unmount();
        });
      }
      runtime.dispose();
      cleanup();
    }
  });

  it("W12B: runs sync routing via pure safe Rust wasm32-unknown-unknown with 3-way parity, hardened clientBundle, and Hermes RPC fallback", async () => {
    expect(existsSync(path.join(EXT_ROOT, "zig"))).toBe(false);

    const wasmBytesMod = (await import("../../../plugin/shared/sync-policy-wasm-bytes.js")) as {
      SYNC_POLICY_WASM_BASE64: string;
    };
    const wasmBytes = Buffer.from(wasmBytesMod.SYNC_POLICY_WASM_BASE64, "base64");
    expect(
      wasmBytes
        .subarray(0, 8)
        .equals(Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])),
    ).toBe(true);
    const wasmApi = (
      globalThis as unknown as {
        WebAssembly: {
          Module: {
            new (bytes: Uint8Array): object;
            imports(mod: object): ReadonlyArray<{ module: string; name: string }>;
          };
          Instance: new (
            mod: object,
            imports: Record<string, never>,
          ) => { readonly exports: Record<string, unknown> };
        };
      }
    ).WebAssembly;
    const wasmMod = new wasmApi.Module(wasmBytes);
    expect(wasmApi.Module.imports(wasmMod)).toEqual([]);
    const wasmInst = new wasmApi.Instance(wasmMod, {});
    for (const exportName of [
      "memory",
      "wasm_prepare_input",
      "wasm_validate_rule_pattern",
      "wasm_evaluate_sync_route",
      "wasm_output_ptr",
      "wasm_output_len",
    ]) {
      expect(exportName in wasmInst.exports, `missing WASM export: ${exportName}`).toBe(true);
    }
    expect("get_input_ptr" in wasmInst.exports).toBe(false);
    expect("get_output_ptr" in wasmInst.exports).toBe(false);

    const pluginPolicy =
      (await import("../../../plugin/shared/sync-policy.js")) as typeof import("../../../plugin/shared/sync-policy.js") & {
        isSyncPolicyWasmSupported?: () => boolean;
      };

    expect(isNativeCoreLoaded()).toBe(true);
    expect(typeof pluginPolicy.isSyncPolicyWasmSupported).toBe("function");
    expect(pluginPolicy.isSyncPolicyWasmSupported!()).toBe(true);

    const extraParityCases: Array<{
      name: string;
      path: string;
      options?: hostSyncPolicy.SyncRouteEvalOptions;
    }> = [
      {
        name: "utf8-cjk-emoji-three-question-marks",
        path: "中文🚀.txt",
        options: { enabledPresetIds: [], patch: { serverOnly: ["???.txt"] } },
      },
      {
        name: "utf8-cjk-star",
        path: "中文🚀.txt",
        options: { enabledPresetIds: [], patch: { serverOnly: ["中*.txt"] } },
      },
      {
        name: "utf8-nested-cjk-question-mark",
        path: "目录/文件甲.md",
        options: { enabledPresetIds: [], patch: { serverOnly: ["目录/文件?.md"] } },
      },
      {
        name: "utf8-file-emoji-question-mark",
        path: "file🚀.txt",
        options: { enabledPresetIds: [], patch: { serverOnly: ["file?.txt"] } },
      },
      {
        name: "brace-cap-64-early-included",
        path: "a1wp",
        options: {
          enabledPresetIds: [],
          patch: { serverOnly: ["{a,b,c,d}{1,2,3,4}{w,x,y,z}{p,q}"] },
        },
      },
      {
        name: "brace-cap-64-late-truncated",
        path: "d4zq",
        options: {
          enabledPresetIds: [],
          patch: { serverOnly: ["{a,b,c,d}{1,2,3,4}{w,x,y,z}{p,q}"] },
        },
      },
      {
        name: "multi-patch-ordered-rules",
        path: "dist/docs/secret.md",
        options: {
          enabledPresetIds: ["core", "bun-node"],
          patches: [
            {
              orderedRules: [
                { mode: "localPrivate", pattern: "dist/docs/secret.md" },
                { mode: "sync", pattern: "dist/**/*.md" },
              ],
            },
          ],
          patch: {
            orderedRules: [
              { mode: "serverOnly", pattern: "dist/docs/*" },
              { mode: "sync", pattern: "*.md" },
            ],
          },
        },
      },
      {
        name: "ci-trailing-dot-git",
        path: ".GIT./HEAD",
        options: { caseInsensitive: true, patch: { localPrivate: [".git/**"] } },
      },
      {
        name: "ci-trailing-dot-space-ppk",
        path: "keys/deploy.ppk. ",
        options: { caseInsensitive: true },
      },
      {
        name: "ci-uppercase-dist-log",
        path: "DIST/App.LOG",
        options: { caseInsensitive: true },
      },
      {
        name: "ci-unicode-case-fold",
        path: "ÜBER/File.txt",
        options: {
          caseInsensitive: true,
          enabledPresetIds: [],
          patch: { serverOnly: ["über/file.txt"] },
        },
      },
    ];

    const allVectors = [
      ...hostSyncPolicy.SYNC_POLICY_GOLDEN_VECTORS.map((v) => ({
        name: v.name,
        path: v.path,
        options: v.options,
      })),
      ...extraParityCases,
    ];

    for (const vec of allVectors) {
      const pureTs = hostSyncPolicy.evaluateSyncRouteWithTracePureTs(vec.path, vec.options);
      const nativeRes = nativeEvaluateSyncRoute(vec.path, vec.options);
      expect(nativeRes, `native missing for ${vec.name}`).not.toBeNull();
      expect(nativeRes!.ok, `native failed for ${vec.name}`).toBe(true);
      if (!nativeRes!.ok) throw new Error(nativeRes!.error);
      const wasmEval = pluginPolicy.evaluateSyncRouteWithTrace(vec.path, vec.options);
      expect(wasmEval, `wasm vs pureTs for ${vec.name}`).toEqual(pureTs);
      expect(wasmEval, `wasm vs native for ${vec.name}`).toEqual(nativeRes!.value);
    }

    for (const badPath of ["", "/abs", "a\\b", "a\0b", "a//b", "./a", "../escape", "/"]) {
      expect(() => pluginPolicy.evaluateSyncRouteWithTrace(badPath), badPath).toThrow(
        pluginPolicy.SyncPolicyError,
      );
    }
    for (const badPattern of [
      "",
      "   ",
      "a\\b",
      "a\0b",
      "/",
      "///",
      "a//b",
      "../escape",
      "foo/../bar",
    ]) {
      expect(() => pluginPolicy.validateRulePattern(badPattern), badPattern).toThrow(
        pluginPolicy.SyncPolicyError,
      );
    }

    const compiler = await loadServerModule<CompilerBuildModule>([
      "packages",
      "server",
      "src",
      "server",
      "plugins",
      "compiler-build.ts",
    ]);
    const compiled = await compiler.compileDirectoryPlugin(
      PLUGIN_DIR,
      "0.23.2",
      "ssh-remote-hosts",
    );
    const clientBundle = compiled.clientBundle!;
    expect(clientBundle).toContain("AGFzbQE");
    for (const leakedIdent of [
      "matchSegmentsWithGlobstar",
      "matchesSingleExpandedPattern",
      "expandBraces",
      "matchSegmentGlob",
      "applyPresetRulePass",
      "applyCustomPatches",
    ]) {
      expect(clientBundle, `clientBundle leaked ${leakedIdent}`).not.toContain(leakedIdent);
    }

    // Evaluate clientBundle in a VM context without WebAssembly.
    const vmFactory = vm.runInNewContext(clientBundle, {
      WebAssembly: undefined,
      globalThis: undefined,
      console,
    }) as CompiledBundleFactory;
    expect(typeof vmFactory).toBe("function");
    const vmExports = vmFactory(createClientStubRequire());
    expect(typeof vmExports.default).toBe("function");
    const vmCleanup = vmExports.default!({
      addSettingsScreen: () => () => {},
      addWorkspacePanel: () => () => {},
      addCommandCenterItem: () => () => {},
    });
    expect(() => vmCleanup()).not.toThrow();

    // Render SandboxPanel with globalThis.WebAssembly = undefined (Hermes fallback).
    (globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT = true;
    const React = nodeRequire("react") as {
      createElement: (
        type: unknown,
        props: Record<string, unknown>,
        ...children: unknown[]
      ) => unknown;
    };
    const RTR = nodeRequire("react-test-renderer") as TestRendererModule;
    const { PluginTranslationProvider } = getPluginClientHostI18n();
    const g = globalThis as Record<string, unknown>;
    const savedWebAssembly = g.WebAssembly;
    let renderer: TestRendererInstance | undefined;
    let evalRpcCalls = 0;
    let cleanupHermes: (() => void) | undefined;
    const zhRuntime = createTestLocaleRuntime("zh-CN");
    try {
      g.WebAssembly = undefined;
      const clientFactory = await loadBundleFactory(clientBundle);
      let panelComponent: unknown = null;
      const hermesExports = clientFactory(
        createInteractiveClientStubRequire({
          workspace: { name: "ws-h", projectId: "proj-h", projectDisplayName: "Proj H" },
          rpcHandlers: {
            "ssh.hosts.list": async () => ({ hosts: [] }),
            "ssh.sync.get-project-patch": async () => ({ projectKey: "proj-h", patch: {} }),
            "ssh.sync.evaluate-path": async (input) => {
              evalRpcCalls += 1;
              const req = input as { path: string };
              return {
                evaluation: {
                  path: req.path,
                  mode: "sync",
                  yieldedByGitTracked: false,
                  matchedSource: "patch:0",
                  matchedPattern: "dist/**/*.md",
                  trace: [
                    {
                      sourceKind: "patch",
                      sourceId: "patch:0",
                      pattern: "dist/**/*.md",
                      mode: "sync",
                      applied: true,
                      reasonZh: "RPC_FALLBACK_OK",
                    },
                  ],
                },
                effectiveEnabledPresetIds: ["core"],
              };
            },
          },
        }),
      );
      cleanupHermes = hermesExports.default!({
        addSettingsScreen: () => () => {},
        addWorkspacePanel(c: { id: string; Component: unknown }) {
          if (c.id === "ssh-sandbox") panelComponent = c.Component;
          return () => {};
        },
        addCommandCenterItem: () => () => {},
      });

      await RTR.act(async () => {
        renderer = RTR.create(
          React.createElement(
            PluginTranslationProvider,
            { runtime: zhRuntime.runtime },
            React.createElement(panelComponent, {
              theme: DEFAULT_TEST_THEME,
              host: { id: "h1", label: "Local" },
              layout: { compact: true, platform: "ios" as const },
              workspaceId: "ws-h",
              params: {},
              revision: 1,
              tab: {
                id: "t-h",
                state: undefined,
                setModified() {},
                setTitle() {},
                setState() {},
              },
              openScreen() {},
            }),
          ),
        );
      });
      await RTR.act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });

      expect(evalRpcCalls).toBeGreaterThan(0);
      expect(collectText(renderer!.root)).toContain("patch:0 (dist/**/*.md)");

      // Structural chip validation still blocks bad patterns and accepts valid ones without WebAssembly.
      const box1Input = findByAccessibilityLabel(
        renderer!.root,
        "TextInput",
        "框 1：仅在服务器独立读写",
      );
      for (const badChip of ["../escape", "a\\b"]) {
        await RTR.act(async () => {
          (box1Input.props.onChangeText as (v: string) => void)(badChip);
        });
        await RTR.act(async () => {
          (box1Input.props.onSubmitEditing as () => void)();
        });
        expect(
          renderer!.root.findAll(
            (el) => el.type === "Text" && el.props.accessibilityRole === "alert",
          ).length,
          badChip,
        ).toBeGreaterThan(0);
      }
      await RTR.act(async () => {
        (box1Input.props.onChangeText as (v: string) => void)("cache/");
      });
      await RTR.act(async () => {
        (box1Input.props.onSubmitEditing as () => void)();
      });
      expect(collectText(renderer!.root)).toContain("cache/");
    } finally {
      g.WebAssembly = savedWebAssembly;
      if (renderer) {
        await RTR.act(async () => {
          renderer!.unmount();
        });
      }
      zhRuntime.runtime.dispose();
      cleanupHermes?.();
    }
  });

  it("W12A-R2 MF-1/SBD-1: supports Hermes batch text editing and validateRulePattern without WebAssembly", async () => {
    const pluginPolicy = await import("../../../plugin/shared/sync-policy.js");
    const editorSrc = await readFile(
      path.join(PLUGIN_DIR, "client", "sync-policy-editor.tsx"),
      "utf8",
    );
    expect(editorSrc).not.toContain("validateRulePatternStructural");

    const compiler = await loadServerModule<CompilerBuildModule>([
      "packages",
      "server",
      "src",
      "server",
      "plugins",
      "compiler-build.ts",
    ]);
    const compiled = await compiler.compileDirectoryPlugin(
      PLUGIN_DIR,
      "0.23.2",
      "ssh-remote-hosts",
    );

    (globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT = true;
    const React = nodeRequire("react") as {
      createElement: (
        type: unknown,
        props: Record<string, unknown>,
        ...children: unknown[]
      ) => unknown;
    };
    const RTR = nodeRequire("react-test-renderer") as TestRendererModule;
    const { PluginTranslationProvider } = getPluginClientHostI18n();
    const g = globalThis as Record<string, unknown>;
    const savedWebAssembly = g.WebAssembly;
    let renderer: TestRendererInstance | undefined;
    let cleanupHermes: (() => void) | undefined;
    let savedPatch: unknown = null;
    const zhRuntime = createTestLocaleRuntime("zh-CN");

    try {
      g.WebAssembly = undefined;
      const clientFactory = await loadBundleFactory(compiled.clientBundle!);
      let panelComponent: unknown = null;
      const hermesExports = clientFactory(
        createInteractiveClientStubRequire({
          workspace: { name: "ws-mf1", projectId: "proj-mf1", projectDisplayName: "Proj MF1" },
          rpcHandlers: {
            "ssh.hosts.list": async () => ({ hosts: [] }),
            "ssh.sync.get-project-patch": async () => ({ projectKey: "proj-mf1", patch: {} }),
            "ssh.sync.upsert-project-patch": async (input) => {
              const req = input as { projectKey: string; patch: unknown };
              savedPatch = req.patch;
              return { projectKey: req.projectKey, patch: req.patch };
            },
            "ssh.sync.evaluate-path": async (input) => {
              const req = input as { path: string };
              return {
                evaluation: {
                  path: req.path,
                  mode: "sync",
                  yieldedByGitTracked: false,
                  matchedSource: "default",
                  matchedPattern: null,
                  trace: [],
                },
                effectiveEnabledPresetIds: ["core"],
              };
            },
          },
        }),
      );
      cleanupHermes = hermesExports.default!({
        addSettingsScreen: () => () => {},
        addWorkspacePanel(c: { id: string; Component: unknown }) {
          if (c.id === "ssh-sandbox") panelComponent = c.Component;
          return () => {};
        },
        addCommandCenterItem: () => () => {},
      });

      await RTR.act(async () => {
        renderer = RTR.create(
          React.createElement(
            PluginTranslationProvider,
            { runtime: zhRuntime.runtime },
            React.createElement(panelComponent, {
              theme: DEFAULT_TEST_THEME,
              host: { id: "h1", label: "Local" },
              layout: { compact: true, platform: "ios" as const },
              workspaceId: "ws-mf1",
              params: {},
              revision: 1,
              tab: {
                id: "t-mf1",
                state: undefined,
                setModified() {},
                setTitle() {},
                setState() {},
              },
              openScreen() {},
            }),
          ),
        );
      });
      await RTR.act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });

      await RTR.act(async () => {
        (findButtonByText(renderer!.root, "批量纯文本视图").props.onPress as () => void)();
      });
      const batchInput = findByAccessibilityLabel(renderer!.root, "TextInput", "批量同步规则文本");
      await RTR.act(async () => {
        (batchInput.props.onChangeText as (v: string) => void)(
          ":server  cache/ | build/\n:sync  dist/**/*.md\n:hide  *.secret",
        );
      });
      const alertsAfterValid = renderer!.root.findAll(
        (el) => el.type === "Text" && el.props.accessibilityRole === "alert",
      );
      expect(alertsAfterValid).toHaveLength(0);

      await RTR.act(async () => {
        (findButtonByText(renderer!.root, "保存补丁").props.onPress as () => void)();
      });
      await RTR.act(async () => {
        await Promise.resolve();
      });
      expect(savedPatch).toEqual({
        serverOnly: ["cache/", "build/"],
        syncOverride: ["dist/**/*.md"],
        localPrivate: ["*.secret"],
        orderedRules: [
          { mode: "serverOnly", pattern: "cache/" },
          { mode: "serverOnly", pattern: "build/" },
          { mode: "sync", pattern: "dist/**/*.md" },
          { mode: "localPrivate", pattern: "*.secret" },
        ],
      });

      for (const badBatch of [":server  ../escape", ":server  \u2000"]) {
        await RTR.act(async () => {
          (batchInput.props.onChangeText as (v: string) => void)(badBatch);
        });
        expect(
          renderer!.root.findAll(
            (el) => el.type === "Text" && el.props.accessibilityRole === "alert",
          ).length,
          badBatch,
        ).toBeGreaterThan(0);
      }

      expect(pluginPolicy.validateRulePattern("  dist/  ")).toBe("dist/");
      expect(pluginPolicy.validateRulePattern("./:foo")).toBe("./:foo");
      for (const badPat of ["", "   ", "\u2000", "a\\b", "a\0b", "/", "a//b", "../x"]) {
        expect(() => pluginPolicy.validateRulePattern(badPat), badPat).toThrow(
          pluginPolicy.SyncPolicyError,
        );
      }
      expect(pluginPolicy.parseSyncPatchBatchText(":server  foo/\n:sync  bar.md")).toEqual({
        serverOnly: ["foo/"],
        syncOverride: ["bar.md"],
        localPrivate: [],
        orderedRules: [
          { mode: "serverOnly", pattern: "foo/" },
          { mode: "sync", pattern: "bar.md" },
        ],
      });
    } finally {
      g.WebAssembly = savedWebAssembly;
      if (renderer) {
        await RTR.act(async () => {
          renderer!.unmount();
        });
      }
      zhRuntime.runtime.dispose();
      cleanupHermes?.();
    }
  });

  it("W12A-R2 MF-2/SBD-2: preserves multi-patch orderedRules and 3-box chip precedence on Hermes RPC fallback", async () => {
    const editorSrc = await readFile(
      path.join(PLUGIN_DIR, "client", "sync-policy-editor.tsx"),
      "utf8",
    );
    expect(editorSrc).not.toContain("appendPatchOrderedRules");
    expect(editorSrc).not.toContain("mergePatchesForRpcFallback");

    const handlersMod = await import("../../../plugin/server/handlers.js");
    const contractsMod = await import("../../../plugin/shared/contracts.js");
    const pluginPolicy = await import("../../../plugin/shared/sync-policy.js");
    const homeDir = await makeTempDir("ssh-w12a-r2-mf2-");
    const serverHandlers = handlersMod.createSshPluginHandlers({ homeDir, hostModule });

    const compiler = await loadServerModule<CompilerBuildModule>([
      "packages",
      "server",
      "src",
      "server",
      "plugins",
      "compiler-build.ts",
    ]);
    const compiled = await compiler.compileDirectoryPlugin(
      PLUGIN_DIR,
      "0.23.2",
      "ssh-remote-hosts",
    );

    const scenarios = [
      {
        name: "multi-patch-ordered-rules",
        hostPatch: {
          enabledPresetIds: ["core", "bun-node"],
          orderedRules: [
            { mode: "localPrivate" as const, pattern: "dist/docs/secret.md" },
            { mode: "sync" as const, pattern: "dist/**/*.md" },
          ],
        },
        projectPatch: {
          orderedRules: [
            { mode: "serverOnly" as const, pattern: "dist/docs/*" },
            { mode: "sync" as const, pattern: "*.md" },
          ],
        },
        expectedPattern: "*.md",
      },
      {
        name: "multi-patch-three-box-chips",
        hostPatch: {
          enabledPresetIds: ["core", "bun-node"],
          localPrivate: ["dist/docs/secret.md"],
        },
        projectPatch: {
          syncOverride: ["dist/docs/secret.md"],
        },
        expectedPattern: "dist/docs/secret.md",
      },
    ];

    (globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT = true;
    const React = nodeRequire("react") as {
      createElement: (
        type: unknown,
        props: Record<string, unknown>,
        ...children: unknown[]
      ) => unknown;
    };
    const RTR = nodeRequire("react-test-renderer") as TestRendererModule;
    const { PluginTranslationProvider } = getPluginClientHostI18n();
    const g = globalThis as Record<string, unknown>;
    const savedWebAssembly = g.WebAssembly;

    for (const scenario of scenarios) {
      const targetPath = "dist/docs/secret.md";
      const evalOpts = {
        isDirectory: false,
        isGitTracked: false,
        enabledPresetIds: ["core", "bun-node"],
        patches: [scenario.hostPatch, scenario.projectPatch],
      };
      const wasmEval = pluginPolicy.evaluateSyncRouteWithTrace(targetPath, evalOpts);
      const hostTsEval = hostSyncPolicy.evaluateSyncRouteWithTracePureTs(targetPath, evalOpts);
      const nativeRes = nativeEvaluateSyncRoute(targetPath, evalOpts);
      expect(nativeRes?.ok, scenario.name).toBe(true);
      if (!nativeRes || !nativeRes.ok) throw new Error(nativeRes?.error ?? "missing native");

      let latestEval: unknown = null;
      let renderer: TestRendererInstance | undefined;
      let cleanupHermes: (() => void) | undefined;
      const zhRuntime = createTestLocaleRuntime("zh-CN");
      try {
        g.WebAssembly = undefined;
        const clientFactory = await loadBundleFactory(compiled.clientBundle!);
        let panelComponent: unknown = null;
        const hostRecord = {
          id: "host_mf2",
          label: "MF2 Host",
          target: "ops@198.51.100.12:22",
          hostKeyFingerprintSha256: null,
          hasPrivateKey: false,
          privateKeyFormat: null,
          hasPassphrase: false,
          hasPassword: false,
          passwordAppendOtp: false,
          hasTotp: false,
          totpLabel: null,
          totpIssuer: null,
          vfs: {
            enabled: true,
            parentMode: "virtual_sandbox",
            syncPolicy: scenario.hostPatch,
          },
          createdAt: "2026-01-01T00:00:00.000Z",
          updatedAt: "2026-01-01T00:00:00.000Z",
        };
        const hermesExports = clientFactory(
          createInteractiveClientStubRequire({
            workspace: { name: "ws-mf2", projectId: "proj-mf2", projectDisplayName: "Proj MF2" },
            rpcHandlers: {
              "ssh.hosts.list": async () => ({ hosts: [hostRecord] }),
              "ssh.sync.get-project-patch": async () => ({
                projectKey: "proj-mf2",
                patch: scenario.projectPatch,
              }),
              "ssh.sync.evaluate-path": async (input) => {
                const parsed = contractsMod.evaluateSyncPath.input.parse(input);
                const prev = g.WebAssembly;
                try {
                  g.WebAssembly = savedWebAssembly;
                  const res = await serverHandlers.evaluateSyncPath(parsed);
                  latestEval = res.evaluation;
                  return res;
                } finally {
                  g.WebAssembly = prev;
                }
              },
            },
          }),
        );
        cleanupHermes = hermesExports.default!({
          addSettingsScreen: () => () => {},
          addWorkspacePanel(c: { id: string; Component: unknown }) {
            if (c.id === "ssh-sandbox") panelComponent = c.Component;
            return () => {};
          },
          addCommandCenterItem: () => () => {},
        });

        await RTR.act(async () => {
          renderer = RTR.create(
            React.createElement(
              PluginTranslationProvider,
              { runtime: zhRuntime.runtime },
              React.createElement(panelComponent, {
                theme: DEFAULT_TEST_THEME,
                host: { id: "h1", label: "Local" },
                layout: { compact: true, platform: "ios" as const },
                workspaceId: "ws-mf2",
                params: {},
                revision: 1,
                tab: {
                  id: "t-mf2",
                  state: undefined,
                  setModified() {},
                  setTitle() {},
                  setState() {},
                },
                openScreen() {},
              }),
            ),
          );
        });
        for (let i = 0; i < 4; i += 1) {
          await RTR.act(async () => {
            await Promise.resolve();
          });
        }
        const evalInput = findByAccessibilityLabel(renderer!.root, "TextInput", "试算相对路径");
        await RTR.act(async () => {
          (evalInput.props.onChangeText as (v: string) => void)(targetPath);
        });
        for (let i = 0; i < 4; i += 1) {
          await RTR.act(async () => {
            await Promise.resolve();
          });
        }

        expect(latestEval, scenario.name).toMatchObject({
          mode: "sync",
          matchedSource: "patch:1",
          matchedPattern: scenario.expectedPattern,
        });
        expect(latestEval, `hermes vs wasm ${scenario.name}`).toEqual(wasmEval);
        expect(latestEval, `hermes vs host ${scenario.name}`).toEqual(hostTsEval);
        expect(latestEval, `hermes vs native ${scenario.name}`).toEqual(nativeRes.value);
      } finally {
        g.WebAssembly = savedWebAssembly;
        if (renderer) {
          await RTR.act(async () => {
            renderer!.unmount();
          });
        }
        zhRuntime.runtime.dispose();
        cleanupHermes?.();
      }
    }
  });

  it("W12A-R2 MF-3: maintains 3-way parity for padded custom rules and Unicode White_Space trimming", async () => {
    const pluginPolicy = await import("../../../plugin/shared/sync-policy.js");

    // Vector A: ASCII-padded custom rule preserves raw pattern string in matchedPattern and trace.
    const paddedOpts = { enabledPresetIds: [] as string[], patch: { serverOnly: ["  foo.txt  "] } };
    const paddedPure = hostSyncPolicy.evaluateSyncRouteWithTracePureTs("foo.txt", paddedOpts);
    const paddedNative = nativeEvaluateSyncRoute("foo.txt", paddedOpts);
    const paddedWasm = pluginPolicy.evaluateSyncRouteWithTrace("foo.txt", paddedOpts);
    expect(paddedNative?.ok).toBe(true);
    if (!paddedNative || !paddedNative.ok) throw new Error(paddedNative?.error ?? "missing native");
    expect(paddedWasm.mode).toBe("serverOnly");
    expect(paddedWasm.matchedPattern).toBe("  foo.txt  ");
    expect(paddedWasm.trace[1]!.pattern).toBe("  foo.txt  ");
    expect(paddedWasm).toEqual(paddedPure);
    expect(paddedWasm).toEqual(paddedNative.value);

    // Vector B: Unicode White_Space-only patterns fail in all 3 engines.
    for (const ws of ["\u2000", "\u2028", "\u202F", "\u205F", "\u1680"]) {
      expect(() => pluginPolicy.validateRulePattern(ws), JSON.stringify(ws)).toThrow(
        pluginPolicy.SyncPolicyError,
      );
      const wsOpts = { enabledPresetIds: [] as string[], patch: { serverOnly: [ws] } };
      expect(
        () => pluginPolicy.evaluateSyncRouteWithTrace("foo.txt", wsOpts),
        `wasm ${JSON.stringify(ws)}`,
      ).toThrow(pluginPolicy.SyncPolicyError);
      expect(
        () => hostSyncPolicy.evaluateSyncRouteWithTracePureTs("foo.txt", wsOpts),
        `host ${JSON.stringify(ws)}`,
      ).toThrow(hostSyncPolicy.SyncPolicyError);
      expect(nativeEvaluateSyncRoute("foo.txt", wsOpts)?.ok, `native ${JSON.stringify(ws)}`).toBe(
        false,
      );
    }

    // Vector C: Unicode White_Space-padded pattern trims for validation and preserves raw on trace.
    expect(pluginPolicy.validateRulePattern("\u2000foo.txt\u2000")).toBe("foo.txt");
    const unicodePaddedOpts = {
      enabledPresetIds: [] as string[],
      patch: { serverOnly: ["\u2000foo.txt\u2000"] },
    };
    const uPure = hostSyncPolicy.evaluateSyncRouteWithTracePureTs("foo.txt", unicodePaddedOpts);
    const uNative = nativeEvaluateSyncRoute("foo.txt", unicodePaddedOpts);
    const uWasm = pluginPolicy.evaluateSyncRouteWithTrace("foo.txt", unicodePaddedOpts);
    expect(uNative?.ok).toBe(true);
    if (!uNative || !uNative.ok) throw new Error(uNative?.error ?? "missing native");
    expect(uWasm.mode).toBe("serverOnly");
    expect(uWasm.matchedPattern).toBe("\u2000foo.txt\u2000");
    expect(uWasm).toEqual(uPure);
    expect(uWasm).toEqual(uNative.value);
  });
});
