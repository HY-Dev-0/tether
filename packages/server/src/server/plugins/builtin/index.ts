// Modified for Tether. Copyright (c) 2026-present He Yang (贺旸, @wildfire / HY-Dev). All Rights Reserved. Derived from Paseo (Apache-2.0).
import { existsSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";

import { compileDirectoryPlugin } from "../compiler.js";
import { readDaemonPluginManifest } from "../manifest.js";
import { startInPublishOrder } from "../publish-order.js";

export const builtinPlugins = [
  "antigravity-provider",
  "claude-usage-source",
  "cloudflared-tunnel",
  "codex-usage-source",
  "copilot-usage-source",
  "cursor-usage-source",
  "fx-provider",
  "goose-provider",
  "grok-usage-source",
  "hermes-provider",
  "hoplite-provider",
  "kimi-usage-source",
  "minimax-usage-source",
  "mistral-vibe-provider",
  "muse-provider",
  "omp-usage-source",
  "opencode-go-usage-source",
  "openrouter-host-usage-source",
  "tailscale-funnel",
  "worktree-include",
  "zai-usage-source",
] as const;

export function resolveBuiltinPluginsRoot(moduleUrl: string | URL = import.meta.url): string {
  const moduleDir = path.dirname(fileURLToPath(moduleUrl));
  const archiveSegment = `${path.sep}app.asar${path.sep}`;
  const archiveIndex = moduleDir.indexOf(archiveSegment);
  if (archiveIndex !== -1) {
    // esbuild runs outside Electron's filesystem shim and cannot read archive entries.
    return path.join(moduleDir.slice(0, archiveIndex), "builtin-plugins");
  }
  const candidates = [
    path.resolve(moduleDir, "..", "..", "..", "builtin-plugins"),
    path.resolve(moduleDir, "..", "..", "..", "..", "..", "..", "plugins"),
  ];
  return candidates.find((candidate) => existsSync(candidate)) ?? candidates[0]!;
}

export interface BuiltinPlugin {
  id: string;
  directory: string;
}

export class BuiltinPluginLoader {
  readonly ids: ReadonlySet<string>;
  private readonly plugins: BuiltinPlugin[];
  private readonly discover: boolean;
  private preloaded: Promise<this> | null = null;

  constructor(root?: string, list: readonly string[] = builtinPlugins) {
    const dir = root ?? resolveBuiltinPluginsRoot();
    this.discover = root === undefined && list === builtinPlugins;
    this.plugins = list.map((id) => ({ id, directory: path.join(dir, id) }));
    this.ids = new Set(list);
  }

  preload(): Promise<this> {
    if (!this.preloaded) this.preloaded = this.loadExternal();
    return this.preloaded;
  }

  private async loadExternal(): Promise<this> {
    if (!this.discover) return this;
    const base = path.dirname(fileURLToPath(import.meta.url));
    const isDist = base.includes(`${path.sep}dist${path.sep}`);
    const repo = path.resolve(base, isDist ? "../../../../../../.." : "../../../../../..");
    const dirs = [...(process.env.PASEO_EXT_PLUGIN_DIRS?.split(path.delimiter) ?? [])];
    if (existsSync(path.join(repo, "packages/server/package.json")))
      dirs.push(path.join(repo, "tether/plugin"));
    for (const raw of dirs) {
      const directory = raw.trim();
      const file = directory && path.join(directory, "paseo-plugin.json");
      if (!file || !existsSync(file)) continue;
      try {
        const id = JSON.parse(await readFile(file, "utf8")).id;
        if (typeof id === "string" && id && !this.ids.has(id)) {
          (this.ids as Set<string>).add(id);
          this.plugins.push({ id, directory });
        }
      } catch {
        continue;
      }
    }
    return this;
  }

  async load(
    start: (plugin: BuiltinPlugin, publishTurn: Promise<unknown>) => Promise<void>,
  ): Promise<void> {
    await this.preload();
    await startInPublishOrder({ items: this.plugins, start });
  }
}

const PREBUILT_BUNDLES_FILENAME = "paseo-plugin.bundles.json";
const PrebuiltBundlesSchema = z.strictObject({
  serverBundle: z.string().min(1),
  clientBundle: z.string().nullable(),
});

/** Compiles a built-in ahead of time, so a daemon running this output never has to. */
export async function prebuildBuiltinPlugin(plugin: BuiltinPlugin, version: string): Promise<void> {
  const { serverBundle, clientBundle } = await compileBuiltin({
    plugin,
    version,
    compileSource: compileDirectoryPlugin,
  });
  await writeFile(
    path.join(plugin.directory, PREBUILT_BUNDLES_FILENAME),
    JSON.stringify({ serverBundle, clientBundle }),
  );
}

interface BuiltinSource {
  plugin: BuiltinPlugin;
  version: string;
  compileSource: typeof compileDirectoryPlugin;
}

/** A directory plugin may be client-only. A built-in always has a server entry. */
async function compileBuiltin({ plugin, version, compileSource }: BuiltinSource) {
  const compiled = await compileSource(plugin.directory, version, plugin.id);
  const { serverBundle } = compiled;
  if (!serverBundle) throw new Error(`Built-in plugin ${plugin.id} needs a server entry`);
  return { ...compiled, serverBundle };
}

/** Built output carries prebuilt bundles. A source checkout does not, so it compiles. */
export async function loadBuiltinPlugin(input: BuiltinSource) {
  const { plugin, version } = input;
  const bundles = await readPrebuiltBundles(plugin.directory);
  if (!bundles) return compileBuiltin(input);
  const manifest = await readDaemonPluginManifest({
    directory: plugin.directory,
    version,
    builtinId: plugin.id,
  });
  return { ...bundles, manifest };
}

async function readPrebuiltBundles(
  directory: string,
): Promise<z.infer<typeof PrebuiltBundlesSchema> | null> {
  const file = path.join(directory, PREBUILT_BUNDLES_FILENAME);
  let contents: string;
  try {
    contents = await readFile(file, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
  try {
    return PrebuiltBundlesSchema.parse(JSON.parse(contents));
  } catch (cause) {
    throw new Error(`Invalid prebuilt plugin bundle: ${file}`, { cause });
  }
}
