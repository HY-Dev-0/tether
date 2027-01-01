export type AgentConfigPathClass =
  | "roaming_personal"
  | "remote_in_place_secret"
  | "ephemeral_runtime"
  | "unmanaged";

export type RoamingSyncAction = "sync" | "blocked_in_place" | "skipped";

export type RoamingConfigEntryKind = "file" | "dir" | "symlink" | "other";

export type RoamingConfigSyncInput =
  | string
  | {
      readonly relPath: string;
      readonly kind?: RoamingConfigEntryKind;
      readonly isSymlink?: boolean;
    };

export class RoamingConfigPathError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "RoamingConfigPathError";
  }
}

export interface ClassifiedAgentConfigPath {
  readonly relPath: string;
  readonly kind: AgentConfigPathClass;
  readonly reason: string;
}

export interface RoamingConfigSyncItem {
  readonly relPath: string;
  readonly kind: AgentConfigPathClass;
  readonly action: RoamingSyncAction;
  readonly reason: string;
}

export interface RoamingConfigSyncPlan {
  readonly direction: "pull" | "push";
  readonly allowed: readonly RoamingConfigSyncItem[];
  readonly blocked: readonly RoamingConfigSyncItem[];
  readonly skipped: readonly RoamingConfigSyncItem[];
}

const SECRET_DIR_NAMES: ReadonlySet<string> = new Set(["statsig"]);
const EPHEMERAL_FILENAMES: ReadonlySet<string> = new Set([".owner.pid"]);
const EPHEMERAL_EXTENSIONS: readonly string[] = [".lock", ".sock", ".pid", ".tmp"];
const ROAMING_FILENAMES: ReadonlySet<string> = new Set(["claude.md", "agents.md"]);
const ROAMING_DIR_NAMES: ReadonlySet<string> = new Set(["skills", "commands", "rules", "agents"]);

function isNonRoamingConfigFileName(lowerFileName: string): boolean {
  return (
    (lowerFileName.startsWith("settings") && lowerFileName.endsWith(".json")) ||
    lowerFileName === "config.toml" ||
    lowerFileName === "hooks.json" ||
    lowerFileName.startsWith("opencode.json")
  );
}

function isSecretFileName(lowerFileName: string): boolean {
  if (lowerFileName.startsWith("opencode.db")) {
    return true;
  }
  if (lowerFileName.startsWith(".claude.json")) {
    return true;
  }
  if (
    lowerFileName.startsWith("credentials.json") ||
    lowerFileName.startsWith(".credentials.json")
  ) {
    return true;
  }
  if (lowerFileName.startsWith("auth.json")) {
    return true;
  }
  if (lowerFileName.startsWith(".env")) {
    return true;
  }
  if (
    lowerFileName.endsWith(".pem") ||
    lowerFileName.endsWith(".key") ||
    lowerFileName.endsWith(".ppk")
  ) {
    return true;
  }
  if (
    lowerFileName.startsWith("id_rsa") ||
    lowerFileName.startsWith("id_ed25519") ||
    lowerFileName.startsWith("id_ecdsa")
  ) {
    return true;
  }
  return false;
}

function stripRoamingRootPrefix(lowerSegments: readonly string[]): readonly string[] {
  if (
    lowerSegments.length >= 2 &&
    lowerSegments[0] === ".config" &&
    lowerSegments[1] === "opencode"
  ) {
    return lowerSegments.slice(2);
  }
  if (
    lowerSegments.length >= 1 &&
    (lowerSegments[0] === ".claude" || lowerSegments[0] === ".codex")
  ) {
    return lowerSegments.slice(1);
  }
  return lowerSegments;
}

export function normalizeAgentConfigRelPath(rawPath: string): string {
  if (!rawPath || rawPath.startsWith("/") || rawPath.startsWith("\\")) {
    throw new RoamingConfigPathError(
      `Invalid agent config path: ${JSON.stringify(rawPath)} (must be relative)`,
    );
  }
  if (rawPath.includes("\\") || rawPath.includes("\0") || rawPath.includes(":")) {
    throw new RoamingConfigPathError(
      `Invalid agent config path: ${JSON.stringify(rawPath)} (forbidden character)`,
    );
  }
  const segments = rawPath.split("/");
  for (const seg of segments) {
    if (!seg || seg === "." || seg === "..") {
      throw new RoamingConfigPathError(
        `Invalid agent config path: ${JSON.stringify(rawPath)} (empty, '.', or '..' segment)`,
      );
    }
  }
  return segments.join("/");
}

function hasEphemeralExtension(lowerFileName: string): boolean {
  return EPHEMERAL_EXTENSIONS.some((ext) => lowerFileName.endsWith(ext));
}

export function classifyAgentConfigPath(rawPath: string): ClassifiedAgentConfigPath {
  const relPath = normalizeAgentConfigRelPath(rawPath);
  const lowerSegments = relPath.split("/").map((seg) => seg.toLowerCase());
  const fileName = lowerSegments.at(-1)!;

  // Secret & ephemeral checks ALWAYS run before roaming prefixes so nested secrets never roam.
  if (isSecretFileName(fileName) || lowerSegments.some((seg) => SECRET_DIR_NAMES.has(seg))) {
    return {
      relPath,
      kind: "remote_in_place_secret",
      reason: "Target in-place credential, key, or local state must never leave the remote host",
    };
  }
  if (EPHEMERAL_FILENAMES.has(fileName) || hasEphemeralExtension(fileName)) {
    return {
      relPath,
      kind: "ephemeral_runtime",
      reason: "Runtime lock, socket, pid, or temp file is host-local and ephemeral",
    };
  }
  if (isNonRoamingConfigFileName(fileName)) {
    return {
      relPath,
      kind: "unmanaged",
      reason: "Host-specific settings file does not roam with personal prompt/skill assets",
    };
  }

  const innerSegments = stripRoamingRootPrefix(lowerSegments);
  if (
    (innerSegments.length === 1 && ROAMING_FILENAMES.has(innerSegments[0]!)) ||
    (innerSegments.length >= 2 && ROAMING_DIR_NAMES.has(innerSegments[0]!))
  ) {
    return {
      relPath,
      kind: "roaming_personal",
      reason: "Personal instructions, skills, commands, agents, or rules may roam safely",
    };
  }
  return {
    relPath,
    kind: "unmanaged",
    reason: "Path does not match roaming personal config allowlist",
  };
}

export function planRoamingConfigSync(
  entries: readonly RoamingConfigSyncInput[],
  options: { readonly direction: "pull" | "push"; readonly strictRejectSecrets?: boolean },
): RoamingConfigSyncPlan {
  const allowed: RoamingConfigSyncItem[] = [];
  const blocked: RoamingConfigSyncItem[] = [];
  const skipped: RoamingConfigSyncItem[] = [];

  const normalizedEntries = entries.map((entry) => {
    const rawPath = typeof entry === "string" ? entry : entry.relPath;
    const entryKind = typeof entry === "string" ? undefined : entry.kind;
    const isSymlink =
      typeof entry !== "string" && (entry.kind === "symlink" || entry.isSymlink === true);
    return { classified: classifyAgentConfigPath(rawPath), entryKind, isSymlink };
  });

  const symlinkPrefixes = new Set<string>();
  for (const item of normalizedEntries) {
    if (item.isSymlink) {
      symlinkPrefixes.add(item.classified.relPath);
    }
  }

  const hitsSymlinkPrefix = (relPath: string): boolean => {
    for (const prefix of symlinkPrefixes) {
      if (relPath === prefix || relPath.startsWith(`${prefix}/`)) {
        return true;
      }
    }
    return false;
  };

  for (const { classified, entryKind, isSymlink } of normalizedEntries) {
    if (isSymlink || hitsSymlinkPrefix(classified.relPath)) {
      const reason = "Symlink entries are blocked in-place to prevent escaping roaming scope";
      if (options.strictRejectSecrets) {
        throw new RoamingConfigPathError(
          `Refusing to ${options.direction} symlink entry: ${classified.relPath}`,
        );
      }
      blocked.push({
        relPath: classified.relPath,
        kind: "remote_in_place_secret",
        action: "blocked_in_place",
        reason,
      });
      continue;
    }

    if (classified.kind === "remote_in_place_secret") {
      if (options.strictRejectSecrets) {
        throw new RoamingConfigPathError(
          `Refusing to ${options.direction} target in-place secret: ${classified.relPath}`,
        );
      }
      blocked.push({
        relPath: classified.relPath,
        kind: classified.kind,
        action: "blocked_in_place",
        reason: classified.reason,
      });
      continue;
    }
    if (entryKind === "dir" || entryKind === "other") {
      skipped.push({
        relPath: classified.relPath,
        kind: classified.kind,
        action: "skipped",
        reason: "Non-regular directory or special entry is skipped during roaming sync",
      });
      continue;
    }
    if (classified.kind === "roaming_personal") {
      allowed.push({
        relPath: classified.relPath,
        kind: classified.kind,
        action: "sync",
        reason: classified.reason,
      });
      continue;
    }
    skipped.push({
      relPath: classified.relPath,
      kind: classified.kind,
      action: "skipped",
      reason: classified.reason,
    });
  }

  return {
    direction: options.direction,
    allowed,
    blocked,
    skipped,
  };
}
