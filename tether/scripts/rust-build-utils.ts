import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import os from "node:os";
import path from "node:path";

export interface ProtoStatusDirs {
  rustDir?: string;
  zigDir?: string;
}

export interface PathPrefixMapping {
  from: string;
  to: string;
}

export interface BinaryStealthOptions {
  repoRoot: string;
  homeDir?: string;
  username?: string;
  env?: NodeJS.ProcessEnv;
}

export const GENERIC_SYSTEM_USERNAMES: ReadonlySet<string> = new Set([
  "root",
  "runner",
  "ubuntu",
  "admin",
  "administrator",
  "user",
  "default",
  "docker",
  "cnb",
  "git",
  "daemon",
  "nobody",
  "builder",
  "build",
]);

function asNonEmptyString(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function readProductDir(container: Record<string, unknown>, key: string): string | undefined {
  const entry = container[key];
  if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
    return undefined;
  }
  return asNonEmptyString((entry as Record<string, unknown>).product_dir);
}

function extractProtoDirsFromObject(parsed: unknown): ProtoStatusDirs | null {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return null;
  }
  const record = parsed as Record<string, unknown>;
  if (
    record.type === "data" &&
    record.data &&
    typeof record.data === "object" &&
    !Array.isArray(record.data)
  ) {
    const data = record.data as Record<string, unknown>;
    return {
      rustDir: readProductDir(data, "rust"),
      zigDir: readProductDir(data, "zig"),
    };
  }
  if ("rust" in record || "zig" in record) {
    return {
      rustDir: readProductDir(record, "rust"),
      zigDir: readProductDir(record, "zig"),
    };
  }
  return null;
}

export function parseProtoStatusDirs(stdout: string): ProtoStatusDirs {
  const trimmed = stdout.trim();
  if (trimmed.startsWith("{")) {
    try {
      const extracted = extractProtoDirsFromObject(JSON.parse(trimmed));
      if (extracted) {
        return extracted;
      }
    } catch {
      // Fall through to NDJSON line scanning.
    }
  }
  for (const line of stdout.split(/\r?\n/u)) {
    if (!line.trim().startsWith("{")) continue;
    try {
      const extracted = extractProtoDirsFromObject(JSON.parse(line));
      if (extracted) {
        return extracted;
      }
    } catch {
      // Ignore non-JSON trace lines from proto status.
    }
  }
  return {};
}

export function resolveProtoToolDirs(cwd?: string): ProtoStatusDirs {
  const result = spawnSync("proto", ["status", "--json"], {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    shell: false,
  });
  if (result.error || result.status !== 0) {
    return {};
  }
  return parseProtoStatusDirs(result.stdout);
}

export function shouldUseCargoOffline(env: NodeJS.ProcessEnv = process.env): boolean {
  if (env.TETHER_CARGO_OFFLINE === "0") {
    return false;
  }
  const cargoHome = env.CARGO_HOME?.trim() || path.join(os.homedir(), ".cargo");
  return existsSync(path.join(cargoHome, "registry"));
}

export function expandPathPrefixVariants(rawDir: string, replacement: string): PathPrefixMapping[] {
  const trimmed = rawDir.replace(/[\\/]+$/u, "");
  if (!trimmed) {
    return [];
  }
  const candidates = new Set<string>([
    trimmed,
    trimmed.replaceAll("\\", "/"),
    trimmed.replaceAll("/", "\\"),
  ]);
  if (/^[A-Z]:/u.test(trimmed)) {
    const lowerDrive = `${trimmed[0]!.toLowerCase()}${trimmed.slice(1)}`;
    candidates.add(lowerDrive);
    candidates.add(lowerDrive.replaceAll("\\", "/"));
    candidates.add(lowerDrive.replaceAll("/", "\\"));
  }
  return [...candidates].map((from) => ({ from, to: replacement }));
}

export function dedupeMappings(rawEntries: ReadonlyArray<[string, string]>): PathPrefixMapping[] {
  const seen = new Set<string>();
  const mappings: PathPrefixMapping[] = [];
  for (const [dir, replacement] of rawEntries) {
    for (const pair of expandPathPrefixVariants(dir, replacement)) {
      const key = `${pair.from}\0${pair.to}`;
      if (seen.has(key)) continue;
      seen.add(key);
      mappings.push(pair);
    }
  }
  return mappings;
}

export function shouldIncludeBareUsernameNeedle(username: string): boolean {
  const trimmed = username.trim().toLowerCase();
  return trimmed.length >= 3 && !GENERIC_SYSTEM_USERNAMES.has(trimmed);
}

function addLowerPathVariants(target: Set<string>, raw: string): void {
  const trimmed = raw.replace(/[\\/]+$/u, "");
  if (!trimmed) return;
  target.add(trimmed.toLowerCase());
  target.add(trimmed.replaceAll("\\", "/").toLowerCase());
  target.add(trimmed.replaceAll("/", "\\").toLowerCase());
}

function resolveUsername(options: BinaryStealthOptions, env: NodeJS.ProcessEnv): string {
  if (options.username !== undefined) {
    return options.username;
  }
  try {
    return os.userInfo().username;
  } catch {
    return env.USER ?? env.USERNAME ?? "";
  }
}

export function collectBinaryStealthNeedles(options: BinaryStealthOptions): Set<string> {
  const env = options.env ?? process.env;
  const homeDir = options.homeDir ?? os.homedir();
  const needles = new Set<string>(["paseo", ".proto"]);
  addLowerPathVariants(needles, options.repoRoot);
  addLowerPathVariants(needles, homeDir);
  addLowerPathVariants(needles, env.PROTO_HOME?.trim() || path.join(homeDir, ".proto"));
  addLowerPathVariants(needles, env.CARGO_HOME?.trim() || path.join(homeDir, ".cargo"));
  addLowerPathVariants(needles, env.RUSTUP_HOME?.trim() || path.join(homeDir, ".rustup"));
  const username = resolveUsername(options, env).trim();
  if (shouldIncludeBareUsernameNeedle(username)) {
    needles.add(username.toLowerCase());
  }
  return needles;
}

export function findBinaryLeakTokens(bytes: Uint8Array, options: BinaryStealthOptions): string[] {
  const lower = Buffer.allocUnsafe(bytes.length);
  for (let i = 0; i < bytes.length; i += 1) {
    const b = bytes[i]!;
    lower[i] = b >= 0x41 && b <= 0x5a ? b + 32 : b;
  }
  const hits: string[] = [];
  for (const needle of collectBinaryStealthNeedles(options)) {
    if (lower.includes(Buffer.from(needle, "utf8"))) {
      hits.push(needle);
    }
  }
  return hits;
}
