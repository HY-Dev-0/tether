import {
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  applyDirModesBottomUp,
  computeDirManifest,
  decodeRma1Zstd,
  deserializeRma1Entries,
  encodeRma1Zstd,
  serializeRma1Entries,
  swapDirAtomicLocal,
  unpackRma1EntriesToDir,
  verifyNoSymlinkEscape,
} from "./rma1-archive.js";
import { xxh3_128Hex } from "./xxh3.js";

describe("RMA1 Zstd archive codec and directory manifest", () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()!();
    }
  });

  it("roundtrips empty and nested archives with modes, negative/positive mtimeSec, and binary data", () => {
    const emptyEncoded = encodeRma1Zstd([], 3);
    expect(decodeRma1Zstd(emptyEncoded)).toEqual([]);

    const binary = Buffer.from([0x00, 0x01, 0xfe, 0xff, 0x42, 0x7f]);
    const entries = [
      {
        relPath: "sub",
        kind: "dir" as const,
        mode: 0o755,
        mtimeSec: -120n,
        data: Buffer.alloc(0),
      },
      {
        relPath: "sub/run.sh",
        kind: "file" as const,
        mode: 0o751,
        mtimeSec: 1700000123n,
        data: Buffer.from("#!/bin/sh\necho ok\n", "utf8"),
      },
      {
        relPath: "sub/data.bin",
        kind: "file" as const,
        mode: 0o644,
        mtimeSec: 0n,
        data: binary,
      },
    ];
    const encoded = encodeRma1Zstd(entries, 6);
    const decoded = decodeRma1Zstd(encoded);
    expect(decoded).toEqual(entries);
  });

  it("rejects malformed magic, truncation, trailing bytes, symlinks, bad paths, .git, and maxBytes overflow", () => {
    expect(() => deserializeRma1Entries(Buffer.from("BAD!\0\0\0\0"))).toThrow(/magic/iu);
    expect(() => deserializeRma1Entries(Buffer.from("RMA1\0\0"))).toThrow(/truncat/iu);

    const validRaw = serializeRma1Entries([]);
    expect(() => deserializeRma1Entries(Buffer.concat([validRaw, Buffer.from([1])]))).toThrow(
      /trailing/iu,
    );

    const symlinkRaw = Buffer.alloc(8 + 1 + 4 + 8 + 4 + 1 + 4 + 3 + 8);
    symlinkRaw.write("RMA1", 0, "ascii");
    symlinkRaw.writeUInt32BE(1, 4);
    symlinkRaw[8] = 3; // KIND_SYMLINK
    symlinkRaw.writeUInt32BE(0o777, 9);
    symlinkRaw.writeBigInt64BE(0n, 13);
    symlinkRaw.writeUInt32BE(1, 21);
    symlinkRaw.write("l", 25, "utf8");
    symlinkRaw.writeUInt32BE(3, 26);
    symlinkRaw.write("dst", 30, "utf8");
    symlinkRaw.writeBigUInt64BE(0n, 33);
    expect(() => deserializeRma1Entries(symlinkRaw)).toThrow(/symlink/iu);

    for (const badPath of [
      "",
      "../escape",
      "/abs",
      "a\\b",
      "a:b",
      "a\0b",
      ".git",
      ".GIT.",
      "sub/.git/config",
    ]) {
      expect(
        () =>
          serializeRma1Entries([
            {
              relPath: badPath,
              kind: "file",
              mode: 0o644,
              mtimeSec: 0n,
              data: Buffer.from("x"),
            },
          ]),
        badPath,
      ).toThrow();
    }

    const bigEntry = {
      relPath: "big.bin",
      kind: "file" as const,
      mode: 0o644,
      mtimeSec: 0n,
      data: Buffer.alloc(1024, 0x41),
    };
    const compressed = encodeRma1Zstd([bigEntry], 3);
    expect(() => decodeRma1Zstd(compressed, 256)).toThrow(/limit|budget|large|max/iu);
  });

  it("computes deterministic UTF-8 sorted manifest, unpacks within cumulative budget, and rejects symlinks/.git", async () => {
    const base = await mkdtemp(path.join(os.tmpdir(), "rtmux-rma1-"));
    cleanups.push(() => rm(base, { recursive: true, force: true }));
    const src = path.join(base, "src");
    const dst = path.join(base, "dst");
    await mkdir(path.join(src, "nested"), { recursive: true });
    await writeFile(path.join(src, "z.txt"), "zzz", "utf8");
    await writeFile(path.join(src, "a.txt"), "aaa", "utf8");
    await writeFile(path.join(src, "nested", "b.bin"), Buffer.from([1, 2, 3, 4]));

    const scanned = await computeDirManifest(src);
    expect(scanned.manifest.map((m) => m.relPath)).toEqual(["a.txt", "nested/b.bin", "z.txt"]);
    expect(scanned.manifest[0]?.xxh3Hex).toBe(xxh3_128Hex(Buffer.from("aaa", "utf8")));

    const packed = encodeRma1Zstd(scanned.entries, 3);
    const decoded = decodeRma1Zstd(packed);
    const budget = {
      maxBytes: 32 * 1024 * 1024,
      usedBytes: 0,
      stagedDirs: new Map<string, number>(),
    };
    await unpackRma1EntriesToDir(dst, decoded, budget);
    await applyDirModesBottomUp(dst, budget.stagedDirs);

    const unpacked = await computeDirManifest(dst);
    expect(unpacked.manifestXxh3Hex).toBe(scanned.manifestXxh3Hex);
    expect(await readFile(path.join(dst, "nested", "b.bin"))).toEqual(Buffer.from([1, 2, 3, 4]));

    // Cumulative budget overflow across calls.
    const smallBudget = {
      maxBytes: 64,
      usedBytes: 0,
      stagedDirs: new Map<string, number>(),
    };
    await expect(
      unpackRma1EntriesToDir(
        path.join(base, "dst2"),
        [
          {
            relPath: "f1.bin",
            kind: "file",
            mode: 0o644,
            mtimeSec: 0n,
            data: Buffer.alloc(40, 1),
          },
        ],
        smallBudget,
      ),
    ).rejects.toThrow(/budget|limit/iu);

    // Reject .git in scanned tree.
    const gitTree = path.join(base, "git-tree");
    await mkdir(path.join(gitTree, "sub", ".git"), { recursive: true });
    await writeFile(path.join(gitTree, "sub", ".git", "config"), "x", "utf8");
    await expect(computeDirManifest(gitTree)).rejects.toThrow(/\.git/iu);

    // Reject symlink/junction in scanned tree.
    const outside = path.join(base, "outside");
    const symTree = path.join(base, "sym-tree");
    await mkdir(outside, { recursive: true });
    await mkdir(symTree, { recursive: true });
    await symlink(
      outside,
      path.join(symTree, "link"),
      process.platform === "win32" ? "junction" : "dir",
    );
    await expect(computeDirManifest(symTree)).rejects.toThrow(/symlink|reparse/iu);
  });

  it("rejects intermediate/dangling symlinks in verifyNoSymlinkEscape and symlink/dangling targets in swapDirAtomicLocal (MF-R2-1)", async () => {
    const base = await mkdtemp(path.join(os.tmpdir(), "rtmux-rma1-mf-r2-1-"));
    cleanups.push(() => rm(base, { recursive: true, force: true }));
    const baseReal = await realpath(base);
    const outside = await mkdtemp(path.join(os.tmpdir(), "rtmux-rma1-out-"));
    cleanups.push(() => rm(outside, { recursive: true, force: true }));

    const staging = path.join(baseReal, "staging");
    await mkdir(staging, { recursive: true });
    await writeFile(path.join(staging, "ok.txt"), "safe", "utf8");

    const linkKind = process.platform === "win32" ? "junction" : "dir";
    const escapeMid = path.join(baseReal, "escape-mid");
    await symlink(outside, escapeMid, linkKind);
    await expect(verifyNoSymlinkEscape(baseReal, path.join(escapeMid, "nested"))).rejects.toThrow(
      /symlink|reparse|escape/iu,
    );

    const tmpTarget = path.join(outside, "gone-target");
    const dangling = path.join(baseReal, "dangling");
    await mkdir(tmpTarget, { recursive: true });
    await symlink(tmpTarget, dangling, linkKind);
    await rm(tmpTarget, { recursive: true, force: true });

    await expect(verifyNoSymlinkEscape(baseReal, dangling)).rejects.toThrow(/symlink|reparse/iu);
    await expect(verifyNoSymlinkEscape(baseReal, path.join(dangling, "child"))).rejects.toThrow(
      /symlink|reparse/iu,
    );

    await expect(swapDirAtomicLocal(staging, dangling)).rejects.toThrow(/symlink|reparse/iu);
    expect((await lstat(dangling)).isSymbolicLink()).toBe(true);
    expect(await readFile(path.join(staging, "ok.txt"), "utf8")).toBe("safe");

    await expect(swapDirAtomicLocal(staging, path.join(escapeMid, "dest"))).rejects.toThrow(
      /symlink|reparse/iu,
    );
    await expect(lstat(path.join(outside, "dest"))).rejects.toThrow();
  });

  it("allows in-root names starting with '..' such as '..cache' while rejecting real escapes (WFS-R3-1)", async () => {
    const base = await mkdtemp(path.join(os.tmpdir(), "rtmux-rma1-dotdot-"));
    cleanups.push(() => rm(base, { recursive: true, force: true }));
    const baseReal = await realpath(base);
    const cacheDir = path.join(baseReal, "..cache");
    const cacheFile = path.join(cacheDir, "item.txt");
    await mkdir(cacheDir, { recursive: true });
    await writeFile(cacheFile, "cached-value", "utf8");

    await expect(verifyNoSymlinkEscape(baseReal, cacheDir)).resolves.toBeUndefined();
    await expect(verifyNoSymlinkEscape(baseReal, cacheFile)).resolves.toBeUndefined();

    const scanned = await computeDirManifest(baseReal);
    expect(scanned.manifest.map((m) => m.relPath)).toEqual(["..cache/item.txt"]);
    const dst = await mkdtemp(path.join(os.tmpdir(), "rtmux-rma1-dotdot-dst-"));
    cleanups.push(() => rm(dst, { recursive: true, force: true }));
    await unpackRma1EntriesToDir(dst, decodeRma1Zstd(encodeRma1Zstd(scanned.entries, 3)), {
      maxBytes: 32 * 1024 * 1024,
      usedBytes: 0,
      stagedDirs: new Map<string, number>(),
    });
    expect(await readFile(path.join(dst, "..cache", "item.txt"), "utf8")).toBe("cached-value");

    await expect(verifyNoSymlinkEscape(baseReal, path.join(baseReal, ".."))).rejects.toThrow(
      /escape/iu,
    );
    await expect(
      verifyNoSymlinkEscape(baseReal, path.join(baseReal, "..", "escape")),
    ).rejects.toThrow(/escape/iu);
  });
});
