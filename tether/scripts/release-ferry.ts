import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  assertAllowedDownloadUrl,
  downloadBoundedUrl,
  validateCoreArchiveBytes,
} from "./release-fetch-core.js";

export interface ReleaseFerryOptions {
  version: string;
  sha256: string;
  sourceUrl?: string;
  localTarball?: string;
  githubRepo: string;
  tag: string;
  dryRun?: boolean;
  allowLoopbackHttp?: boolean;
}

export interface ReleaseFerrySpawnResult {
  status: number | null;
  error?: Error;
}

export interface ReleaseFerryDeps {
  spawn?: (
    command: string,
    args: string[],
    options: { stdio: "inherit"; shell: false },
  ) => ReleaseFerrySpawnResult;
}

export interface ReleaseFerryResult {
  dryRun: boolean;
  command: string;
  args: string[];
  downloadUrl: string;
  version: string;
  githubRepo: string;
  tag: string;
  tarballSha256: string;
  artifacts: Array<{ tarPath: string; sha256: string; sizeBytes: number }>;
}

const VERSION_RE = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$/u;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/u;
const GITHUB_REPO_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/u;
const TAG_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u;

function validateFerryOptions(options: ReleaseFerryOptions): string {
  if (!VERSION_RE.test(options.version) || options.version.includes("..")) {
    throw new Error(`Invalid version: ${options.version}`);
  }
  const normalizedSha = options.sha256.trim().toLowerCase();
  if (!SHA256_HEX_RE.test(normalizedSha)) {
    throw new Error(`Invalid sha256 (expected 64-character hex digest): ${options.sha256}`);
  }
  if (!GITHUB_REPO_RE.test(options.githubRepo) || options.githubRepo.includes("..")) {
    throw new Error(`Invalid githubRepo (expected owner/repo): ${options.githubRepo}`);
  }
  if (!TAG_RE.test(options.tag) || options.tag.includes("..")) {
    throw new Error(`Invalid tag: ${options.tag}`);
  }
  if (Boolean(options.sourceUrl) === Boolean(options.localTarball)) {
    throw new Error("Specify exactly one of sourceUrl or localTarball");
  }
  if (options.sourceUrl !== undefined) {
    assertAllowedDownloadUrl(options.sourceUrl, Boolean(options.allowLoopbackHttp));
  }
  return normalizedSha;
}

function readOptionValue(
  argv: readonly string[],
  index: number,
  flag: string,
): { value: string; nextIndex: number } | null {
  const arg = argv[index]!;
  if (arg === flag) {
    const val = argv[index + 1]?.trim();
    if (!val) throw new Error(`Missing value for ${flag}`);
    return { value: val, nextIndex: index + 1 };
  }
  const prefix = `${flag}=`;
  if (arg.startsWith(prefix)) {
    const val = arg.slice(prefix.length).trim();
    if (!val) throw new Error(`Missing value for ${flag}`);
    return { value: val, nextIndex: index };
  }
  return null;
}

export function parseReleaseFerryArgs(argv: readonly string[]): ReleaseFerryOptions {
  let version = "";
  let sha256 = "";
  let sourceUrl: string | undefined;
  let localTarball: string | undefined;
  let githubRepo = "";
  let tag = "";
  let dryRun = false;
  let allowLoopbackHttp = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--dry-run") {
      dryRun = true;
      continue;
    }
    if (arg === "--allow-loopback-http") {
      allowLoopbackHttp = true;
      continue;
    }
    const verOpt = readOptionValue(argv, i, "--version");
    if (verOpt) {
      version = verOpt.value;
      i = verOpt.nextIndex;
      continue;
    }
    const shaOpt = readOptionValue(argv, i, "--sha256");
    if (shaOpt) {
      sha256 = shaOpt.value;
      i = shaOpt.nextIndex;
      continue;
    }
    const urlOpt = readOptionValue(argv, i, "--source-url");
    if (urlOpt) {
      sourceUrl = urlOpt.value;
      i = urlOpt.nextIndex;
      continue;
    }
    const localOpt = readOptionValue(argv, i, "--local-tarball");
    if (localOpt) {
      localTarball = path.resolve(localOpt.value);
      i = localOpt.nextIndex;
      continue;
    }
    const repoOpt = readOptionValue(argv, i, "--github-repo");
    if (repoOpt) {
      githubRepo = repoOpt.value;
      i = repoOpt.nextIndex;
      continue;
    }
    const tagOpt = readOptionValue(argv, i, "--tag");
    if (tagOpt) {
      tag = tagOpt.value;
      i = tagOpt.nextIndex;
      continue;
    }
    throw new Error(`Unknown release-ferry option: ${arg}`);
  }

  const normalizedSha = validateFerryOptions({
    version,
    sha256,
    sourceUrl,
    localTarball,
    githubRepo,
    tag,
    dryRun,
    allowLoopbackHttp,
  });
  return {
    version,
    sha256: normalizedSha,
    sourceUrl,
    localTarball,
    githubRepo,
    tag,
    dryRun,
    allowLoopbackHttp,
  };
}

export async function runReleaseFerry(
  options: ReleaseFerryOptions,
  deps: ReleaseFerryDeps = {},
): Promise<ReleaseFerryResult> {
  const normalizedSha = validateFerryOptions(options);
  const runSpawn = deps.spawn ?? spawnSync;

  const tempDir = await mkdtemp(path.join(os.tmpdir(), "tether-ferry-"));
  try {
    const gzBytes = options.localTarball
      ? await readFile(options.localTarball)
      : await downloadBoundedUrl({
          url: options.sourceUrl!,
          allowLoopbackHttp: options.allowLoopbackHttp,
        });

    const validated = validateCoreArchiveBytes(gzBytes, normalizedSha);
    if (validated.manifest.version !== options.version) {
      throw new Error(
        `Manifest version mismatch: expected ${options.version}, got ${validated.manifest.version}`,
      );
    }

    const tarballName = `tether-core-${options.version}.tar.gz`;
    const shaName = `tether-core-${options.version}.sha256`;
    const manifestName = `tether-core-${options.version}.manifest.json`;
    const downloadUrl = `https://github.com/${options.githubRepo}/releases/download/${options.tag}/${tarballName}`;

    const tarballOut = path.join(tempDir, tarballName);
    const shaOut = path.join(tempDir, shaName);
    const manifestOut = path.join(tempDir, manifestName);

    await writeFile(tarballOut, gzBytes);
    await writeFile(shaOut, `${validated.tarballSha256}  ${tarballName}\n`, "utf8");
    await writeFile(manifestOut, `${JSON.stringify(validated.manifest, null, 2)}\n`, "utf8");

    const displayArgs = [
      "release",
      "upload",
      options.tag,
      "--repo",
      options.githubRepo,
      "--clobber",
      tarballName,
      shaName,
      manifestName,
    ];
    const execArgs = [
      "release",
      "upload",
      options.tag,
      "--repo",
      options.githubRepo,
      "--clobber",
      tarballOut,
      shaOut,
      manifestOut,
    ];

    if (!options.dryRun) {
      const view = runSpawn("gh", ["release", "view", options.tag, "--repo", options.githubRepo], {
        stdio: "inherit",
        shell: false,
      });
      if (view.error) {
        throw view.error;
      }
      if (view.status !== 0) {
        const create = runSpawn(
          "gh",
          [
            "release",
            "create",
            options.tag,
            "--repo",
            options.githubRepo,
            "--prerelease",
            "--title",
            `Tether Core Ferry ${options.tag}`,
            "--notes",
            "Binary-only core ferry cache",
          ],
          { stdio: "inherit", shell: false },
        );
        if (create.error) {
          throw create.error;
        }
        if (create.status !== 0) {
          throw new Error(`gh release create exited with code ${String(create.status)}`);
        }
      }
      const upload = runSpawn("gh", execArgs, { stdio: "inherit", shell: false });
      if (upload.error) {
        throw upload.error;
      }
      if (upload.status !== 0) {
        throw new Error(`gh release upload exited with code ${String(upload.status)}`);
      }
    }

    return {
      dryRun: Boolean(options.dryRun),
      command: "gh",
      args: displayArgs,
      downloadUrl,
      version: options.version,
      githubRepo: options.githubRepo,
      tag: options.tag,
      tarballSha256: validated.tarballSha256,
      artifacts: validated.manifest.artifacts.map((art) => ({
        tarPath: art.tarPath,
        sha256: art.sha256,
        sizeBytes: art.sizeBytes,
      })),
    };
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
}

async function main(): Promise<void> {
  const options = parseReleaseFerryArgs(process.argv.slice(2));
  const result = await runReleaseFerry(options);
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
}

const isMain =
  typeof process.argv[1] === "string" &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  await main();
}
