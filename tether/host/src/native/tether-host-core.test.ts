import * as nodeCrypto from "node:crypto";
import { readFile, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  inspectPuTTYPrivateKey,
  inspectPuTTYPrivateKeyPureTs,
  PuTTYKeyError,
} from "../auth/ppk.js";
import {
  parseSshBastionTarget,
  parseSshBastionTargetPureTs,
  SshTargetParseError,
} from "../auth/target.js";
import {
  computeTotpAt,
  computeTotpAtPureTs,
  decodeBase32,
  decodeBase32PureTs,
  encodeBase32,
  encodeBase32PureTs,
  parseOtpMigrationUri,
  parseOtpMigrationUriPureTs,
  parseTotpInput,
  parseTotpInputPureTs,
  TotpError,
} from "../auth/totp.js";
import {
  evaluateSyncRouteWithTrace,
  evaluateSyncRouteWithTracePureTs,
  SYNC_POLICY_GOLDEN_VECTORS,
  SyncPolicyError,
} from "../routing/sync-policy.js";
import {
  decodeRma1Zstd,
  decodeRma1ZstdPureTs,
  encodeRma1Zstd,
  encodeRma1ZstdPureTs,
  type Rma1ArchiveEntry,
  selectAdaptiveZstdLevel,
  selectAdaptiveZstdLevelPureTs,
} from "../virtual-host/rma1-archive.js";
import { xxh3_128, xxh3_128Hex, xxh3_128HexPureTs, xxh3_128PureTs } from "../virtual-host/xxh3.js";
import {
  buildTargetCFlags,
  buildTargetRustFlags,
  parseCliArgs,
  resolveTargetSpec,
  selectCargoSubcommand,
  splitTarPath,
  writeOctalField,
} from "../../../scripts/build-tether-core.js";
import {
  getNativeCoreBindings,
  getNativeCoreLoadError,
  getNativeCorePath,
  isNativeCoreLoaded,
  makeCasChunkKeyBytes,
  nativeAegis128lOpen,
  nativeAegis128lSeal,
  nativeInspectPpk,
  nativeRma1Decode,
  nativeRma1Encode,
  registerNativeCoreBindings,
  resetNativeCoreForTesting,
  type TetherNativeCoreBindings,
} from "./index.js";

const nodeRequire = createRequire(import.meta.url);

const EXPECTED_EXPORTS = [
  "xxh3_128_hex",
  "xxh3_128_bytes",
  "aegis128l_seal",
  "aegis128l_open",
  "select_adaptive_zstd_level",
  "rma1_encode",
  "rma1_decode",
  "evaluate_sync_route_json",
  "parse_bastion_target_json",
  "decode_base32",
  "encode_base32",
  "parse_totp_input_json",
  "parse_otp_migration_uri_json",
  "compute_totp_at_json",
  "inspect_ppk_json",
] as const;

const RFC6238_SHA1_SECRET = Buffer.from("12345678901234567890", "ascii");
const RFC6238_SHA256_SECRET = Buffer.from("12345678901234567890123456789012", "ascii");
const RFC6238_SHA512_SECRET = Buffer.from(
  "1234567890123456789012345678901234567890123456789012345678901234",
  "ascii",
);

function deterministicBytes(length: number): Buffer {
  const buf = Buffer.allocUnsafe(length);
  for (let i = 0; i < length; i += 1) {
    buf[i] = (i * 131 + 17) & 0xff;
  }
  return buf;
}

function encodeVarint(value: number): Buffer {
  const bytes: number[] = [];
  let v = value;
  while (v >= 0x80) {
    bytes.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  bytes.push(v);
  return Buffer.from(bytes);
}

function encodeBytesField(fieldNo: number, data: Buffer): Buffer {
  return Buffer.concat([encodeVarint((fieldNo << 3) | 2), encodeVarint(data.length), data]);
}

function encodeVarintField(fieldNo: number, value: number): Buffer {
  return Buffer.concat([encodeVarint((fieldNo << 3) | 0), encodeVarint(value)]);
}

function buildMigrationUri(
  entries: Array<{
    secret: Buffer;
    name: string;
    issuer: string;
    algorithm?: number;
    digits?: number;
    type?: number;
  }>,
  options?: { rawBase64?: boolean },
): string {
  const parts = entries.map((entry) => {
    const inner = Buffer.concat([
      encodeBytesField(1, entry.secret),
      encodeBytesField(2, Buffer.from(entry.name, "utf8")),
      encodeBytesField(3, Buffer.from(entry.issuer, "utf8")),
      encodeVarintField(4, entry.algorithm ?? 1),
      encodeVarintField(5, entry.digits ?? 1),
      encodeVarintField(6, entry.type ?? 2),
    ]);
    return encodeBytesField(1, inner);
  });
  const b64 = Buffer.concat(parts).toString("base64");
  const data = options?.rawBase64 ? b64 : encodeURIComponent(b64);
  return `otpauth-migration://offline?data=${data}`;
}

function sshStr(data: Buffer | string): Buffer {
  const bytes = Buffer.isBuffer(data) ? data : Buffer.from(data, "utf8");
  const len = Buffer.alloc(4);
  len.writeUInt32BE(bytes.length, 0);
  return Buffer.concat([len, bytes]);
}

function wrapBase64Lines(buf: Buffer): string[] {
  return buf.toString("base64").match(/.{1,64}/gu) ?? [];
}

function buildSyntheticPpkV2(comment: string, passphrase?: string): string {
  const kp = nodeCrypto.generateKeyPairSync("ed25519");
  const jwk = kp.privateKey.export({ format: "jwk" });
  const pub32 = Buffer.from(jwk.x!, "base64url");
  const seed32 = Buffer.from(jwk.d!, "base64url");
  const algorithm = "ssh-ed25519";
  const encryption = passphrase ? "aes256-cbc" : "none";
  const publicBlob = Buffer.concat([sshStr(algorithm), sshStr(pub32)]);
  const rawPrivate = sshStr(seed32);
  const macPrefix = Buffer.from("putty-private-key-file-mac-key", "ascii");

  let storedPrivate = rawPrivate;
  let macPrivate = rawPrivate;
  let macKey = nodeCrypto.createHash("sha1").update(macPrefix).digest();
  if (passphrase) {
    const passBuf = Buffer.from(passphrase, "utf8");
    const part1 = nodeCrypto
      .createHash("sha1")
      .update(Buffer.from([0, 0, 0, 0]))
      .update(passBuf)
      .digest();
    const part2 = nodeCrypto
      .createHash("sha1")
      .update(Buffer.from([0, 0, 0, 1]))
      .update(passBuf)
      .digest();
    const cipherKey = Buffer.concat([part1, part2.subarray(0, 12)]);
    macKey = nodeCrypto.createHash("sha1").update(macPrefix).update(passBuf).digest();
    const padLen = (16 - (rawPrivate.length % 16)) % 16;
    macPrivate = Buffer.concat([rawPrivate, Buffer.alloc(padLen, 0)]);
    const cipher = nodeCrypto.createCipheriv("aes-256-cbc", cipherKey, Buffer.alloc(16, 0));
    cipher.setAutoPadding(false);
    storedPrivate = Buffer.concat([cipher.update(macPrivate), cipher.final()]);
  }

  const macInput = Buffer.concat([
    sshStr(algorithm),
    sshStr(encryption),
    sshStr(comment),
    sshStr(publicBlob),
    sshStr(macPrivate),
  ]);
  const macHex = nodeCrypto.createHmac("sha1", macKey).update(macInput).digest("hex");
  const pubLines = wrapBase64Lines(publicBlob);
  const privLines = wrapBase64Lines(storedPrivate);

  return [
    `PuTTY-User-Key-File-2: ${algorithm}`,
    `Encryption: ${encryption}`,
    `Comment: ${comment}`,
    `Public-Lines: ${pubLines.length}`,
    ...pubLines,
    `Private-Lines: ${privLines.length}`,
    ...privLines,
    `Private-MAC: ${macHex}`,
    "",
  ].join("\n");
}

function buildSyntheticPpkV3(
  comment: string,
  options?: { kdf?: "Argon2id" | "Argon2i" | "Argon2d"; encrypted?: boolean },
): string {
  const kp = nodeCrypto.generateKeyPairSync("ed25519");
  const jwk = kp.privateKey.export({ format: "jwk" });
  const pub32 = Buffer.from(jwk.x!, "base64url");
  const seed32 = Buffer.from(jwk.d!, "base64url");
  const algorithm = "ssh-ed25519";
  const encrypted = Boolean(options?.encrypted);
  const encryption = encrypted ? "aes256-cbc" : "none";
  const publicBlob = Buffer.concat([sshStr(algorithm), sshStr(pub32)]);
  const rawPrivate = sshStr(seed32);
  const pubLines = wrapBase64Lines(publicBlob);

  if (encrypted) {
    const salt = Buffer.alloc(16, 0x42);
    const privBuf = Buffer.concat([rawPrivate, Buffer.alloc((16 - (rawPrivate.length % 16)) % 16)]);
    const privLines = wrapBase64Lines(privBuf);
    const macHex = "ab".repeat(32);
    return [
      `PuTTY-User-Key-File-3: ${algorithm}`,
      `Encryption: ${encryption}`,
      `Comment: ${comment}`,
      `Public-Lines: ${pubLines.length}`,
      ...pubLines,
      `Key-Derivation: ${options?.kdf ?? "Argon2id"}`,
      "Argon2-Memory: 8192",
      "Argon2-Passes: 2",
      "Argon2-Parallelism: 1",
      `Argon2-Salt: ${salt.toString("hex")}`,
      `Private-Lines: ${privLines.length}`,
      ...privLines,
      `Private-MAC: ${macHex}`,
      "",
    ].join("\n");
  }

  const macInput = Buffer.concat([
    sshStr(algorithm),
    sshStr(encryption),
    sshStr(comment),
    sshStr(publicBlob),
    sshStr(rawPrivate),
  ]);
  const macHex = nodeCrypto.createHmac("sha256", Buffer.alloc(0)).update(macInput).digest("hex");
  const privLines = wrapBase64Lines(rawPrivate);
  return [
    `PuTTY-User-Key-File-3: ${algorithm}`,
    `Encryption: ${encryption}`,
    `Comment: ${comment}`,
    `Public-Lines: ${pubLines.length}`,
    ...pubLines,
    `Private-Lines: ${privLines.length}`,
    ...privLines,
    `Private-MAC: ${macHex}`,
    "",
  ].join("\n");
}

function captureThrown(fn: () => unknown): Error {
  try {
    fn();
  } catch (error) {
    if (error instanceof Error) {
      return error;
    }
    throw new Error(`Expected Error instance, got ${typeof error}`, { cause: error });
  }
  throw new Error("Expected function to throw");
}

afterEach(() => {
  delete process.env.TETHER_DISABLE_NATIVE_CORE;
  delete process.env.TETHER_NATIVE_CORE_PATH;
  delete (globalThis as Record<string, unknown>).__TETHER_EMBEDDED_NATIVE_CORE__;
  resetNativeCoreForTesting();
});

describe("tether-host-core native N-API differential parity", () => {
  it("loads the .node addon cleanly via both process.dlopen and createRequire with idempotent ABI exports", () => {
    expect(isNativeCoreLoaded()).toBe(true);
    const corePath = getNativeCorePath();
    expect(corePath).not.toBeNull();
    expect(corePath!.endsWith(`tether-host-core.${process.platform}-${process.arch}.node`)).toBe(
      true,
    );

    const viaRequire = nodeRequire(corePath!) as Record<string, unknown>;
    const dlopenModule: { exports: Record<string, unknown> } = { exports: {} };
    process.dlopen(dlopenModule, corePath!);
    const viaDlopen = dlopenModule.exports;

    for (const exportName of EXPECTED_EXPORTS) {
      expect(typeof viaRequire[exportName], `createRequire missing ${exportName}`).toBe("function");
      expect(typeof viaDlopen[exportName], `process.dlopen missing ${exportName}`).toBe("function");
    }

    const reqBindings = viaRequire as unknown as TetherNativeCoreBindings;
    const dlBindings = viaDlopen as unknown as TetherNativeCoreBindings;
    const sample = Buffer.from("abi-parity-check", "utf8");
    expect(dlBindings.xxh3_128_hex(sample)).toBe(reqBindings.xxh3_128_hex(sample));
    expect(dlBindings.select_adaptive_zstd_level(75, 100)).toBe(
      reqBindings.select_adaptive_zstd_level(75, 100),
    );
  });

  it("supports TETHER_DISABLE_NATIVE_CORE=1 opt-out while keeping identical fallback outputs", () => {
    expect(isNativeCoreLoaded()).toBe(true);
    const sample = deterministicBytes(1024);
    const nativeDigest = xxh3_128Hex(sample);
    const nativeRoute = evaluateSyncRouteWithTrace("bin/cli.js", { isGitTracked: true });

    process.env.TETHER_DISABLE_NATIVE_CORE = "1";
    expect(isNativeCoreLoaded()).toBe(false);
    expect(xxh3_128Hex(sample)).toBe(nativeDigest);
    expect(evaluateSyncRouteWithTrace("bin/cli.js", { isGitTracked: true })).toEqual(nativeRoute);
    expect(parseSshBastionTarget("heyang@ubuntu@[::1]:2222")).toEqual(
      parseSshBastionTargetPureTs("heyang@ubuntu@[::1]:2222"),
    );

    delete process.env.TETHER_DISABLE_NATIVE_CORE;
    expect(isNativeCoreLoaded()).toBe(true);
  });

  it("matches pure-TS xxh3_128 byte-for-byte from 0B to 4MiB and handles subarray byteOffset", () => {
    const lengths = [
      0,
      1,
      2,
      3,
      4,
      7,
      8,
      9,
      16,
      17,
      32,
      64,
      128,
      129,
      200,
      240,
      241,
      1024,
      65536,
      262144,
      4 * 1024 * 1024,
    ];
    for (const len of lengths) {
      const payload = deterministicBytes(len);
      expect(Buffer.from(xxh3_128(payload)), `bytes len=${len}`).toEqual(
        Buffer.from(xxh3_128PureTs(payload)),
      );
      expect(xxh3_128Hex(payload), `hex len=${len}`).toBe(xxh3_128HexPureTs(payload));
    }

    const padded = deterministicBytes(512);
    const sub = padded.subarray(17, 250);
    expect(sub.byteOffset).toBe(padded.byteOffset + 17);
    expect(xxh3_128Hex(sub)).toBe(xxh3_128HexPureTs(sub));
    expect(Buffer.from(xxh3_128(sub))).toEqual(Buffer.from(xxh3_128PureTs(sub)));
  });

  it("roundtrips AEGIS-128L seal/open and rejects tampered tag, ciphertext, nonce, key, AAD, and bad lengths", () => {
    const masterKey = deterministicBytes(32);
    const nonce = deterministicBytes(16);

    for (const len of [0, 17, 4096, 262144]) {
      const plaintext = deterministicBytes(len);
      const chunkKey = makeCasChunkKeyBytes(plaintext);
      const sealedRes = nativeAegis128lSeal(masterKey, nonce, chunkKey, plaintext);
      expect(sealedRes, `seal len=${len}`).not.toBeNull();
      expect(sealedRes!.ok, `seal ok len=${len}`).toBe(true);
      if (!sealedRes!.ok) throw new Error(sealedRes!.error);

      const sealed = sealedRes!.value;
      if (len > 0) {
        expect(sealed.subarray(17, 17 + len)).not.toEqual(plaintext);
      }

      const openRes = nativeAegis128lOpen(masterKey, chunkKey, sealed);
      expect(openRes?.ok, `open ok len=${len}`).toBe(true);
      if (!openRes?.ok) throw new Error(openRes?.error ?? "missing open result");
      expect(openRes.value).toEqual(plaintext);
    }

    const sample = deterministicBytes(512);
    const chunkKey = makeCasChunkKeyBytes(sample);
    const sealed = nativeAegis128lSeal(masterKey, nonce, chunkKey, sample);
    if (!sealed?.ok) throw new Error("expected seal success");
    const envelope = sealed.value;

    // Flip last tag byte
    const badTag = Buffer.from(envelope);
    badTag[badTag.length - 1] = badTag[badTag.length - 1]! ^ 0x01;
    expect(nativeAegis128lOpen(masterKey, chunkKey, badTag)?.ok).toBe(false);

    // Flip ciphertext byte
    const badCt = Buffer.from(envelope);
    badCt[20] = badCt[20]! ^ 0x04;
    expect(nativeAegis128lOpen(masterKey, chunkKey, badCt)?.ok).toBe(false);

    // Flip header/nonce byte
    const badNonce = Buffer.from(envelope);
    badNonce[5] = badNonce[5]! ^ 0x80;
    expect(nativeAegis128lOpen(masterKey, chunkKey, badNonce)?.ok).toBe(false);

    // Wrong masterKey (second half)
    const wrongMaster = Buffer.from(masterKey);
    wrongMaster[24] = wrongMaster[24]! ^ 0x01;
    expect(nativeAegis128lOpen(wrongMaster, chunkKey, envelope)?.ok).toBe(false);

    // Wrong chunkKey (AAD)
    const wrongChunkKey = makeCasChunkKeyBytes(Buffer.from("different-chunk", "utf8"));
    expect(nativeAegis128lOpen(masterKey, wrongChunkKey, envelope)?.ok).toBe(false);

    // Invalid lengths
    expect(nativeAegis128lSeal(Buffer.alloc(16), nonce, chunkKey, sample)?.ok).toBe(false);
    expect(nativeAegis128lSeal(masterKey, Buffer.alloc(8), chunkKey, sample)?.ok).toBe(false);
    expect(nativeAegis128lSeal(masterKey, nonce, Buffer.alloc(10), sample)?.ok).toBe(false);
    expect(nativeAegis128lOpen(Buffer.alloc(16), chunkKey, envelope)?.ok).toBe(false);
  });

  it("matches RMA1 Zstd LDM archive cross-codec and adaptive Zstd level parity", () => {
    const levelCases: ReadonlyArray<readonly [number, number]> = [
      [0, 0],
      [0, 100],
      [24, 100],
      [25, 100],
      [49, 100],
      [50, 100],
      [79, 100],
      [80, 100],
      [150, 100],
    ];
    for (const [queued, watermark] of levelCases) {
      expect(selectAdaptiveZstdLevel(queued, watermark), `${queued}/${watermark}`).toBe(
        selectAdaptiveZstdLevelPureTs(queued, watermark),
      );
    }

    const emptyNative = encodeRma1Zstd([], 3);
    expect(decodeRma1Zstd(emptyNative)).toEqual([]);
    expect(decodeRma1ZstdPureTs(emptyNative)).toEqual([]);
    expect(decodeRma1Zstd(encodeRma1ZstdPureTs([], 3))).toEqual([]);

    const entries: Rma1ArchiveEntry[] = [
      { relPath: "sub", kind: "dir", mode: 0o755, mtimeSec: -120n, data: Buffer.alloc(0) },
      {
        relPath: "sub/run.sh",
        kind: "file",
        mode: 0o751,
        mtimeSec: 1700000123n,
        data: Buffer.from("#!/bin/sh\necho ok\n", "utf8"),
      },
      {
        relPath: "sub/data.bin",
        kind: "file",
        mode: 0o644,
        mtimeSec: 0n,
        data: Buffer.from([0x00, 0x01, 0xfe, 0xff, 0x42, 0x7f]),
      },
    ];

    const nativePacked = encodeRma1Zstd(entries, 6);
    const pureTsPacked = encodeRma1ZstdPureTs(entries, 6);
    expect(decodeRma1Zstd(nativePacked)).toEqual(entries);
    expect(decodeRma1ZstdPureTs(nativePacked)).toEqual(entries);
    expect(decodeRma1Zstd(pureTsPacked)).toEqual(entries);

    // Invalid magic, truncation, trailing bytes, symlink
    expect(nativeRma1Decode(Buffer.from("BAD!"), 1024)?.ok).toBe(false);
    expect(() => decodeRma1Zstd(Buffer.from([0x28, 0xb5, 0x2f, 0xfd]))).toThrow();
    const rawSymlink = Buffer.from(
      JSON.stringify({
        entries: [{ relPath: "lnk", kind: "symlink", mode: 0o777, mtimeSec: "0", dataBase64: "" }],
        level: 3,
        maxBytes: 1024,
      }),
    );
    expect(nativeRma1Encode(rawSymlink.toString("utf8"))?.ok).toBe(false);

    // Rejected paths
    for (const badPath of [
      ".git",
      ".GIT.",
      "sub/.git/config",
      "bad\x07name",
      "../escape",
      "/abs",
      "a\\b",
      "a:b",
    ]) {
      const badEntry: Rma1ArchiveEntry[] = [
        { relPath: badPath, kind: "file", mode: 0o644, mtimeSec: 0n, data: Buffer.from("x") },
      ];
      expect(() => encodeRma1Zstd(badEntry, 3), badPath).toThrow();
    }

    // maxBytes overflow on encode & decode
    const bigEntry: Rma1ArchiveEntry[] = [
      { relPath: "big.bin", kind: "file", mode: 0o644, mtimeSec: 0n, data: Buffer.alloc(1024, 65) },
    ];
    expect(() => encodeRma1Zstd(bigEntry, 3, 256)).toThrow();
    expect(() => decodeRma1Zstd(encodeRma1Zstd(bigEntry, 3), 256)).toThrow();
  });

  it("matches pure-TS SyncPolicyRouter across all 25 DEC-012 golden vectors and extra options", () => {
    expect(SYNC_POLICY_GOLDEN_VECTORS).toHaveLength(25);
    for (const vector of SYNC_POLICY_GOLDEN_VECTORS) {
      const nativeEval = evaluateSyncRouteWithTrace(vector.path, vector.options);
      const pureEval = evaluateSyncRouteWithTracePureTs(vector.path, vector.options);
      expect(nativeEval, vector.name).toEqual(pureEval);
    }

    const extraCases = [
      {
        path: "dist/docs/a.md",
        options: {
          isDirectory: false,
          isGitTracked: true,
          caseInsensitive: false,
          enabledPresetIds: ["core", "bun-node"],
          patches: [{ serverOnly: ["dist/"] }, { syncOverride: ["dist/**/*.md"] }],
          patch: { localPrivate: ["dist/docs/a.md"] },
        },
      },
      {
        path: "sub/:weird",
        options: {
          enabledPresetIds: [],
          patch: { serverOnly: ["./:weird"] },
        },
      },
      {
        path: "src/app.ts",
        options: {
          enabledPresetIds: [],
          patch: { serverOnly: ["*.{js,ts}"] },
        },
      },
      {
        path: "dist/secret.md",
        options: {
          enabledPresetIds: [],
          patch: {
            orderedRules: [
              { mode: "serverOnly" as const, pattern: "dist/" },
              { mode: "sync" as const, pattern: "dist/**/*.md" },
              { mode: "serverOnly" as const, pattern: "dist/secret.md" },
            ],
          },
        },
      },
    ];
    for (const item of extraCases) {
      expect(evaluateSyncRouteWithTrace(item.path, item.options), item.path).toEqual(
        evaluateSyncRouteWithTracePureTs(item.path, item.options),
      );
    }

    for (const badPath of ["", "../escape", "/etc/passwd", "a\\b", "a\0b"]) {
      expect(() => evaluateSyncRouteWithTrace(badPath), badPath).toThrow(SyncPolicyError);
      expect(() => evaluateSyncRouteWithTracePureTs(badPath), badPath).toThrow(SyncPolicyError);
    }
  });

  it("matches pure-TS parseSshBastionTarget across JumpServer, IPv6, URIs, and error cases", () => {
    const validInputs = [
      "jms_user@target_user@target_host#bastion_host:2222",
      "jms_user@target_user@192.0.2.8@198.51.100.10:2222",
      "heyang@ubuntu@[::1]:2222",
      "heyang@ubuntu@[::1]",
      "heyang@ubuntu@::1",
      "ssh://heyang@ubuntu@198.51.100.10:2222",
      "ssh://heyang%40ubuntu@198.51.100.10:2222/",
      { target: "198.51.100.10", username: "heyang@ubuntu", port: 1 },
      { target: "198.51.100.10", username: "heyang@ubuntu", port: 22 },
      { target: "198.51.100.10", username: "heyang@ubuntu", port: 65535 },
    ] as const;

    for (const input of validInputs) {
      expect(parseSshBastionTarget(input)).toEqual(parseSshBastionTargetPureTs(input));
    }

    const invalidInputs = [
      "",
      "198.51.100.10",
      "@host",
      "user@",
      "user@host:0",
      "user@host:65536",
      "user@host:abc",
      { target: "user@host", port: 0 },
      { target: "user@host", port: 65536 },
      { target: "user@host", port: 22.5 },
      { target: "user@host", port: Number.NaN },
      "-oProxyCommand=evil@host",
      "user@-oProxyCommand=evil",
      "user@host extra",
      "user@h\tost",
      "user@host\x01",
      "http://u@h",
      "ssh://u@h/extra",
      "ssh://u@h#frag",
      "ssh://u@h?a=b",
      "ssh://bad%ZZ@h",
    ] as const;

    for (const invalid of invalidInputs) {
      const nativeErr = captureThrown(() => parseSshBastionTarget(invalid));
      const pureErr = captureThrown(() => parseSshBastionTargetPureTs(invalid));
      expect(nativeErr).toBeInstanceOf(SshTargetParseError);
      expect(pureErr).toBeInstanceOf(SshTargetParseError);
      expect(nativeErr.message).toBe(pureErr.message);
    }
  });

  it("matches pure-TS TOTP codecs, RFC 6238 vectors, migration protobuf, and W5-R2 redaction", () => {
    expect(Buffer.from(decodeBase32("gezd-gnbv gy3t qojq==="))).toEqual(
      Buffer.from(decodeBase32PureTs("gezd-gnbv gy3t qojq===")),
    );
    expect(encodeBase32(RFC6238_SHA1_SECRET)).toBe(encodeBase32PureTs(RFC6238_SHA1_SECRET));
    expect(() => decodeBase32("NOT!BASE32")).toThrow(TotpError);
    expect(() => decodeBase32("   ")).toThrow(TotpError);
    expect(() => encodeBase32(new Uint8Array(0))).toThrow(TotpError);

    const uriInputs = [
      "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
      "otpauth://totp/Bastion:ops%40host?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Bastion&algorithm=SHA1&digits=6&period=30",
      "otpauth://totp/Bastion:ops?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=60",
      "otpauth://totp/Bastion:ops?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA512&digits=8&period=30",
    ];
    for (const raw of uriInputs) {
      expect(parseTotpInput(raw)).toEqual(parseTotpInputPureTs(raw));
    }

    const plusSecret = Buffer.from([
      0x01, 0x02, 0xfb, 0xef, 0xbe, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
      0x0d,
    ]);
    const singleMig = buildMigrationUri(
      [{ secret: plusSecret, name: "user+plus", issuer: "Issuer?" }],
      { rawBase64: true },
    );
    expect(parseOtpMigrationUri(singleMig)).toEqual(parseOtpMigrationUriPureTs(singleMig));

    const multiMig = buildMigrationUri([
      { secret: RFC6238_SHA1_SECRET, name: "alice-secret-acct", issuer: "PrivateBank" },
      {
        secret: RFC6238_SHA256_SECRET,
        name: "bob-other-acct",
        issuer: "SecretCorp",
        algorithm: 2,
        digits: 2,
      },
    ]);
    expect(parseOtpMigrationUri(multiMig)).toEqual(parseOtpMigrationUriPureTs(multiMig));
    expect(parseTotpInput(multiMig, { accountHint: "alice-secret-acct" })).toEqual(
      parseTotpInputPureTs(multiMig, { accountHint: "alice-secret-acct" }),
    );
    expect(parseTotpInput(multiMig, { accountHint: "SecretCorp" })).toEqual(
      parseTotpInputPureTs(multiMig, { accountHint: "SecretCorp" }),
    );

    const multiErr = captureThrown(() => parseTotpInput(multiMig));
    expect(multiErr).toBeInstanceOf(TotpError);
    expect(multiErr.message).not.toContain("alice-secret-acct");
    expect(multiErr.message).not.toContain("PrivateBank");
    expect(multiErr.message).not.toContain("bob-other-acct");
    expect(multiErr.message).not.toContain("SecretCorp");

    const redactedCases = [
      {
        fn: () => parseTotpInput("otpauth://[::1/Test?secret=SYNTHETICTESTSEED999999"),
        expected: "Invalid otpauth URL syntax",
        needles: ["SYNTHETICTESTSEED999999", "secret="],
      },
      {
        fn: () =>
          parseOtpMigrationUri("otpauth-migration://[::1?data=U1lOVEhFVElDR0FURVNFREQ5OTk="),
        expected: "Invalid otpauth-migration URL syntax",
        needles: ["U1lOVEhFVElDR0FURVNFREQ5OTk=", "data="],
      },
      {
        fn: () => parseTotpInput("otpauth-migration://[::1?data=U1lOVEhFVElDR0FURVNFREQ5OTk="),
        expected: "Invalid otpauth-migration URL syntax",
        needles: ["U1lOVEhFVElDR0FURVNFREQ5OTk=", "data="],
      },
    ];
    for (const item of redactedCases) {
      const err = captureThrown(item.fn) as TotpError & { cause?: unknown };
      expect(err).toBeInstanceOf(TotpError);
      expect(err.message).toBe(item.expected);
      expect(err.cause).toBeUndefined();
      for (const needle of item.needles) {
        expect(err.message).not.toContain(needle);
      }
    }

    expect(() =>
      parseTotpInput("otpauth://totp/Broken%ZZLabel?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
    ).toThrow(TotpError);
    expect(() => parseTotpInput("otpauth-migration://offline?data=abc%ZZ")).toThrow(TotpError);
    expect(() =>
      parseTotpInput(
        buildMigrationUri([
          { secret: RFC6238_SHA1_SECRET, name: "old", issuer: "Legacy", type: 1 },
        ]),
      ),
    ).toThrow(TotpError);
    expect(() =>
      parseTotpInput(
        buildMigrationUri([
          { secret: RFC6238_SHA1_SECRET, name: "bad", issuer: "Legacy", algorithm: 4 },
        ]),
      ),
    ).toThrow(TotpError);

    const rfc6238Vectors = [
      {
        algorithm: "SHA1" as const,
        secret: RFC6238_SHA1_SECRET,
        tMs: 59_000,
        digits: 8 as const,
        code: "94287082",
      },
      {
        algorithm: "SHA256" as const,
        secret: RFC6238_SHA256_SECRET,
        tMs: 59_000,
        digits: 8 as const,
        code: "46119246",
      },
      {
        algorithm: "SHA512" as const,
        secret: RFC6238_SHA512_SECRET,
        tMs: 59_000,
        digits: 8 as const,
        code: "90693936",
      },
      {
        algorithm: "SHA1" as const,
        secret: RFC6238_SHA1_SECRET,
        tMs: 1_111_111_109_000,
        digits: 8 as const,
        code: "07081804",
      },
      {
        algorithm: "SHA256" as const,
        secret: RFC6238_SHA256_SECRET,
        tMs: 1_111_111_109_000,
        digits: 8 as const,
        code: "68084774",
      },
      {
        algorithm: "SHA512" as const,
        secret: RFC6238_SHA512_SECRET,
        tMs: 1_111_111_109_000,
        digits: 8 as const,
        code: "25091201",
      },
      {
        algorithm: "SHA1" as const,
        secret: RFC6238_SHA1_SECRET,
        tMs: 2_000_000_000_000,
        digits: 8 as const,
        code: "69279037",
      },
      {
        algorithm: "SHA256" as const,
        secret: RFC6238_SHA256_SECRET,
        tMs: 2_000_000_000_000,
        digits: 8 as const,
        code: "90698825",
      },
      {
        algorithm: "SHA512" as const,
        secret: RFC6238_SHA512_SECRET,
        tMs: 2_000_000_000_000,
        digits: 8 as const,
        code: "38618901",
      },
      {
        algorithm: "SHA1" as const,
        secret: RFC6238_SHA1_SECRET,
        tMs: 59_000,
        digits: 6 as const,
        code: "287082",
      },
    ];
    for (const v of rfc6238Vectors) {
      const cfg = { secret: v.secret, algorithm: v.algorithm, digits: v.digits, periodSeconds: 30 };
      const nativeSnap = computeTotpAt(cfg, v.tMs);
      const pureSnap = computeTotpAtPureTs(cfg, v.tMs);
      expect(nativeSnap, `${v.algorithm}@${v.tMs}`).toEqual(pureSnap);
      expect(nativeSnap.code).toBe(v.code);
    }

    const badCfg = {
      secret: RFC6238_SHA1_SECRET,
      algorithm: "SHA1" as const,
      digits: 6 as const,
      periodSeconds: 30,
    };
    expect(() => computeTotpAt(badCfg, -1)).toThrow(TotpError);
    expect(() => computeTotpAt(badCfg, Number.NaN)).toThrow(TotpError);
  });

  it("matches pure-TS inspectPuTTYPrivateKey across v2/v3 keys, MAC verification, and Argon2 bounds", () => {
    const validKeys = [
      { label: "v2-plain", text: buildSyntheticPpkV2("  v2-plain  "), encrypted: false },
      { label: "v2-enc", text: buildSyntheticPpkV2("v2-enc", "secret"), encrypted: true },
      { label: "v3-plain", text: buildSyntheticPpkV3("  v3-plain  "), encrypted: false },
      {
        label: "v3-argon2id",
        text: buildSyntheticPpkV3("v3-id", { kdf: "Argon2id", encrypted: true }),
        encrypted: true,
      },
      {
        label: "v3-argon2i",
        text: buildSyntheticPpkV3("v3-i", { kdf: "Argon2i", encrypted: true }),
        encrypted: true,
      },
      {
        label: "v3-argon2d",
        text: buildSyntheticPpkV3("v3-d", { kdf: "Argon2d", encrypted: true }),
        encrypted: true,
      },
    ];

    for (const item of validKeys) {
      expect(inspectPuTTYPrivateKey(item.text), item.label).toEqual(
        inspectPuTTYPrivateKeyPureTs(item.text),
      );
      const nativeDetail = nativeInspectPpk(item.text);
      expect(nativeDetail?.ok, item.label).toBe(true);
      if (!nativeDetail?.ok) throw new Error(nativeDetail?.error ?? "missing detail");
      expect(nativeDetail.value.privateMacFormatValid, item.label).toBe(true);
      if (!item.encrypted) {
        expect(nativeDetail.value.unencryptedMacVerified, item.label).toBe(true);
      } else {
        expect(nativeDetail.value.unencryptedMacVerified, item.label).toBeNull();
      }
    }

    // Tampered unencrypted MAC -> format valid but unencryptedMacVerified === false
    const plainV3 = buildSyntheticPpkV3("tamper-check");
    const macMatch = /^Private-MAC: ([0-9a-f]+)$/mu.exec(plainV3);
    if (!macMatch) throw new Error("missing Private-MAC");
    const flippedMac = (macMatch[1]!.startsWith("a") ? "b" : "a") + macMatch[1]!.slice(1);
    const tampered = plainV3.replace(`Private-MAC: ${macMatch[1]}`, `Private-MAC: ${flippedMac}`);
    const tamperedRes = nativeInspectPpk(tampered);
    expect(tamperedRes?.ok).toBe(true);
    if (tamperedRes?.ok) {
      expect(tamperedRes.value.privateMacFormatValid).toBe(true);
      expect(tamperedRes.value.unencryptedMacVerified).toBe(false);
    }

    // Malformed MAC format -> privateMacFormatValid === false (still inspects cleanly for stub keys)
    for (const badMac of [
      `${macMatch[1]}zz`,
      macMatch[1]!.slice(0, -1),
      macMatch[1]!.slice(0, 32),
    ]) {
      const mutated = plainV3.replace(`Private-MAC: ${macMatch[1]}`, `Private-MAC: ${badMac}`);
      const res = nativeInspectPpk(mutated);
      expect(res?.ok, badMac).toBe(true);
      if (res?.ok) {
        expect(res.value.privateMacFormatValid, badMac).toBe(false);
      }
    }

    // Invalid PPK documents & Argon2 DoS bounds
    const encBase = buildSyntheticPpkV3("dos-check", { encrypted: true });
    const badDocs = [
      "NOT A PPK",
      encBase.replace("Encryption: aes256-cbc", "Encryption: des-cbc"),
      encBase.replace("Private-Lines: 1", "Private-Lines: 99"),
      encBase.replace(/^Private-MAC:.*$/mu, ""),
      encBase.replace("Key-Derivation: Argon2id", "Key-Derivation: Scrypt"),
      encBase.replace("Argon2-Memory: 8192", "Argon2-Memory: 0"),
      encBase.replace("Argon2-Memory: 8192", "Argon2-Memory: 999999999"),
      encBase.replace("Argon2-Passes: 2", "Argon2-Passes: 0"),
      encBase.replace("Argon2-Passes: 2", "Argon2-Passes: 999"),
      encBase.replace("Argon2-Parallelism: 1", "Argon2-Parallelism: 0"),
      encBase.replace("Argon2-Parallelism: 1", "Argon2-Parallelism: 999"),
      encBase.replace(/^Argon2-Salt:.*$/mu, "Argon2-Salt: xyz"),
    ];
    for (const doc of badDocs) {
      expect(() => inspectPuTTYPrivateKey(doc)).toThrow(PuTTYKeyError);
      expect(() => inspectPuTTYPrivateKeyPureTs(doc)).toThrow(PuTTYKeyError);
    }
  });

  it("MF-1: rejects non-Uint8 TypedArrays and DataView and treats explicit undefined optional args as omitted", () => {
    const bindings = getNativeCoreBindings();
    expect(bindings).not.toBeNull();

    // Valid byte views must still succeed.
    const expectedHex = xxh3_128HexPureTs(Buffer.from([1, 2, 3]));
    expect(bindings!.xxh3_128_hex(Buffer.from([1, 2, 3]))).toBe(expectedHex);
    expect(bindings!.xxh3_128_hex(new Uint8Array([1, 2, 3]))).toBe(expectedHex);
    expect(bindings!.xxh3_128_hex(new Uint8ClampedArray([1, 2, 3]) as unknown as Uint8Array)).toBe(
      expectedHex,
    );
    const emptyHex = xxh3_128HexPureTs(Buffer.alloc(0));
    expect(bindings!.xxh3_128_hex(Buffer.alloc(0))).toBe(emptyHex);
    expect(bindings!.xxh3_128_hex(new Uint8Array(0))).toBe(emptyHex);

    // Non-Uint8 ArrayBufferViews must be rejected.
    const badViews: unknown[] = [
      new Int8Array([1, 2, 3]),
      new Uint16Array([1, 2, 3]),
      new Float32Array([1, 2, 3]),
      new DataView(new ArrayBuffer(8)),
    ];
    for (const badView of badViews) {
      expect(
        () => bindings!.xxh3_128_hex(badView as Uint8Array),
        badView?.constructor?.name ?? typeof badView,
      ).toThrow();
    }

    // Explicit undefined optional args must behave identically to omitted args.
    const emptyArchive = encodeRma1Zstd([], 3);
    expect(JSON.parse(bindings!.rma1_decode(emptyArchive, undefined))).toEqual([]);
    expect(JSON.parse(bindings!.parse_totp_input_json("GEZDGNBVGY3TQOJQ", undefined))).toEqual(
      JSON.parse(bindings!.parse_totp_input_json("GEZDGNBVGY3TQOJQ")),
    );
  });

  it("MF-2: supports embedded AOT registerNativeCoreBindings seam and enforces authoritative TETHER_NATIVE_CORE_PATH", async () => {
    expect(registerNativeCoreBindings({})).toBe(false);
    expect(registerNativeCoreBindings(null)).toBe(false);

    const stubBindings: TetherNativeCoreBindings = {
      xxh3_128_hex: () => "deadbeef",
      xxh3_128_bytes: () => Buffer.alloc(16, 0xaa),
      aegis128l_seal: () => Buffer.alloc(0),
      aegis128l_open: () => Buffer.alloc(0),
      select_adaptive_zstd_level: () => 3,
      rma1_encode: () => Buffer.alloc(0),
      rma1_decode: () => "[]",
      evaluate_sync_route_json: () => "{}",
      parse_bastion_target_json: () => "{}",
      decode_base32: () => Buffer.alloc(0),
      encode_base32: () => "",
      parse_totp_input_json: () => "{}",
      parse_otp_migration_uri_json: () => "[]",
      compute_totp_at_json: () => "{}",
      inspect_ppk_json: () => "{}",
    };

    resetNativeCoreForTesting();
    expect(registerNativeCoreBindings(stubBindings, "embedded-aot-test")).toBe(true);
    expect(isNativeCoreLoaded()).toBe(true);
    expect(getNativeCorePath()).toBe("embedded-aot-test");
    expect(xxh3_128Hex(Buffer.from("x"))).toBe("deadbeef");

    process.env.TETHER_DISABLE_NATIVE_CORE = "1";
    expect(isNativeCoreLoaded()).toBe(false);
    expect(getNativeCoreBindings()).toBeNull();
    expect(getNativeCorePath()).toBeNull();
    expect(getNativeCoreLoadError()).toContain("TETHER_DISABLE_NATIVE_CORE=1");

    delete process.env.TETHER_DISABLE_NATIVE_CORE;
    expect(isNativeCoreLoaded()).toBe(true);
    expect(getNativeCoreBindings()).toBe(stubBindings);

    resetNativeCoreForTesting();
    (globalThis as Record<string, unknown>).__TETHER_EMBEDDED_NATIVE_CORE__ = stubBindings;
    expect(isNativeCoreLoaded()).toBe(true);
    expect(getNativeCorePath()).toBe("embedded-aot");
    expect(getNativeCoreBindings()).toBe(stubBindings);

    // Authoritative missing TETHER_NATIVE_CORE_PATH must NOT fall back to dist/native/ or embedded.
    const missingPath = path.join(os.tmpdir(), "definitely-missing-tether-core-w11a-r2.node");
    process.env.TETHER_NATIVE_CORE_PATH = missingPath;
    expect(isNativeCoreLoaded()).toBe(false);
    expect(getNativeCoreBindings()).toBeNull();
    expect(getNativeCorePath()).toBeNull();
    expect(getNativeCoreLoadError()).toContain("TETHER_NATIVE_CORE_PATH");

    // Authoritative corrupt/non-binary TETHER_NATIVE_CORE_PATH must NOT fall back either.
    const corruptPath = path.join(os.tmpdir(), `corrupt-tether-core-w11a-r2-${process.pid}.node`);
    await writeFile(corruptPath, "not a native addon", "utf8");
    try {
      process.env.TETHER_NATIVE_CORE_PATH = corruptPath;
      expect(isNativeCoreLoaded()).toBe(false);
      expect(getNativeCoreBindings()).toBeNull();
      expect(getNativeCorePath()).toBeNull();
      expect(getNativeCoreLoadError()).toContain("TETHER_NATIVE_CORE_PATH");
    } finally {
      await rm(corruptPath, { force: true });
    }
  });

  it("MF-3: validates build-tether-core.ts cross-build flags, USTAR helpers, and CLI arg parsing", async () => {
    const scriptPath = path.resolve(
      path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/u, "$1")),
      "..",
      "..",
      "..",
      "scripts",
      "build-tether-core.ts",
    );
    const scriptSrc = await readFile(scriptPath, "utf8");
    expect(
      scriptSrc,
      "build-tether-core.ts must guard CLI execution with import.meta.main",
    ).toMatch(/import\.meta\b[\s\S]*\.main/u);

    // resolveTargetSpec
    expect(resolveTargetSpec("aarch64-apple-darwin").nodeFileName).toBe(
      "tether-host-core.darwin-arm64.node",
    );
    expect(() => resolveTargetSpec("x86_64-apple-darwin")).toThrow(/Unsupported/iu);

    // buildTargetCFlags
    const winCrossFlags = buildTargetCFlags(
      { triple: "x86_64-pc-windows-msvc", isWindowsMsvc: true },
      [{ from: "/src", to: "/ws" }],
      false,
      "linux",
    );
    expect(winCrossFlags).toContain("/clang:-ffile-prefix-map=/src=/ws");
    expect(winCrossFlags).not.toContain("/d1trimfile:");

    const winNativeFlags = buildTargetCFlags(
      { triple: "x86_64-pc-windows-msvc", isWindowsMsvc: true },
      [{ from: "C:\\src", to: "/ws" }],
      false,
      "win32",
    );
    expect(winNativeFlags).toContain("/d1trimfile:C:\\src");
    expect(winNativeFlags).not.toContain("/clang:-ffile-prefix-map=");

    const unixFlags = buildTargetCFlags(
      { triple: "x86_64-unknown-linux-gnu", isWindowsMsvc: false },
      [{ from: "/src", to: "/ws" }],
      false,
      "linux",
    );
    expect(unixFlags).toContain("-ffile-prefix-map=/src=/ws");
    expect(unixFlags).toContain("-march=x86-64-v3");
    expect(unixFlags).not.toContain("-march=x86_64_v3");

    const zigCrossFlags = buildTargetCFlags(
      { triple: "x86_64-unknown-linux-gnu", isWindowsMsvc: false },
      [{ from: "/src", to: "/ws" }],
      false,
      "linux",
      true,
    );
    expect(zigCrossFlags).toContain("-ffile-prefix-map=/src=/ws");
    expect(zigCrossFlags).toContain("-march=x86_64_v3");
    expect(zigCrossFlags).not.toContain("-march=x86-64-v3");

    // buildTargetRustFlags
    const darwinArm64RustFlags = buildTargetRustFlags(
      {
        triple: "aarch64-apple-darwin",
        isWindowsMsvc: false,
        nodeFileName: "tether-host-core.darwin-arm64.node",
      },
      [{ from: "/workspace", to: "/ws" }],
      false,
    );
    expect(darwinArm64RustFlags).toContain(
      "link-arg=-Wl,-install_name,@rpath/tether-host-core.darwin-arm64.node",
    );
    expect(darwinArm64RustFlags).toContain("link-arg=-Wl,-S");
    expect(
      darwinArm64RustFlags[
        darwinArm64RustFlags.indexOf(
          "link-arg=-Wl,-install_name,@rpath/tether-host-core.darwin-arm64.node",
        ) - 1
      ],
    ).toBe("-C");
    expect(darwinArm64RustFlags[darwinArm64RustFlags.indexOf("link-arg=-Wl,-S") - 1]).toBe("-C");

    const linuxRustFlags = buildTargetRustFlags(
      {
        triple: "x86_64-unknown-linux-gnu",
        isWindowsMsvc: false,
        nodeFileName: "tether-host-core.linux-x64.node",
      },
      [{ from: "/workspace", to: "/ws" }],
      false,
    );
    expect(linuxRustFlags.join(" ")).not.toContain("-install_name");

    const winRustFlags = buildTargetRustFlags(
      {
        triple: "x86_64-pc-windows-msvc",
        isWindowsMsvc: true,
        nodeFileName: "tether-host-core.win32-x64.node",
      },
      [{ from: "/workspace", to: "/ws" }],
      false,
    );
    expect(winRustFlags.join(" ")).not.toContain("-install_name");

    // selectCargoSubcommand
    expect(
      selectCargoSubcommand(
        { triple: "aarch64-apple-darwin", isWindowsMsvc: false, isLinux: false },
        "x86_64-unknown-linux-gnu",
        "linux",
      ),
    ).toEqual(["zigbuild"]);
    expect(
      selectCargoSubcommand(
        { triple: "x86_64-pc-windows-msvc", isWindowsMsvc: true, isLinux: false },
        "x86_64-unknown-linux-gnu",
        "linux",
      ),
    ).toEqual(["xwin", "build"]);
    expect(
      selectCargoSubcommand(
        { triple: "x86_64-unknown-linux-gnu", isWindowsMsvc: false, isLinux: true },
        "x86_64-unknown-linux-gnu",
        "linux",
      ),
    ).toEqual(["build"]);

    // splitTarPath: valid >100-byte path with parent directory >155 bytes
    const longValid = `${"d".repeat(40)}/${"d".repeat(40)}/${"d".repeat(40)}/${"d".repeat(40)}/file.bin`;
    expect(Buffer.byteLength(longValid, "utf8")).toBeGreaterThan(100);
    expect(Buffer.byteLength(path.posix.dirname(longValid), "utf8")).toBeGreaterThan(155);
    const split = splitTarPath(longValid);
    expect(Buffer.byteLength(split.prefix, "utf8")).toBeLessThanOrEqual(155);
    expect(Buffer.byteLength(split.name, "utf8")).toBeLessThanOrEqual(100);
    expect(`${split.prefix}/${split.name}`).toBe(longValid);
    expect(() => splitTarPath("a".repeat(101))).toThrow();
    expect(() => splitTarPath(`${"a".repeat(160)}/${"b".repeat(101)}`)).toThrow();

    // writeOctalField
    const hdr = Buffer.alloc(16, 0);
    writeOctalField(hdr, 0, 8, 0o755);
    expect(hdr.subarray(0, 8).toString("ascii")).toBe("0000755\0");
    expect(() => writeOctalField(hdr, 0, 8, 0o10000000)).toThrow();
    expect(() => writeOctalField(hdr, 0, 8, -1)).toThrow();
    expect(() => writeOctalField(hdr, 0, 8, 1.5)).toThrow();
    expect(() => writeOctalField(hdr, 0, 8, Number.NaN)).toThrow();

    // parseCliArgs
    const parsedSpace = parseCliArgs(
      [
        "--target",
        "x86_64-unknown-linux-gnu",
        "--targets",
        "aarch64-apple-darwin,x86_64-pc-windows-msvc",
        "--version",
        "1.2.3-beta.1",
      ],
      "0.1.0",
      {},
    );
    const parsedEq = parseCliArgs(
      [
        "--target=x86_64-unknown-linux-gnu",
        "--targets=aarch64-apple-darwin,x86_64-pc-windows-msvc",
        "--version=1.2.3-beta.1",
      ],
      "0.1.0",
      {},
    );
    expect(parsedSpace).toEqual(parsedEq);
    expect(parsedSpace.version).toBe("1.2.3-beta.1");
    expect(() => parseCliArgs(["--version=../evil"], "0.1.0", {})).toThrow();
    expect(() => parseCliArgs(["--version", "../evil"], "0.1.0", {})).toThrow();
    expect(() => parseCliArgs(["--version="], "0.1.0", {})).toThrow();
    expect(() => parseCliArgs(["--version=1.2"], "0.1.0", {})).toThrow();
  });

  it("MF-5: enforces differential parity across BOM, protobuf fixed32/64, Zstd watermark/trailing garbage, otpauth URL quirks, and PPK base64 padding", () => {
    // 1. \uFEFF BOM parity across PPK, TOTP, migration, target.
    const bomPpk = `\uFEFF${buildSyntheticPpkV3("bom-ppk")}`;
    expect(inspectPuTTYPrivateKey(bomPpk)).toEqual(inspectPuTTYPrivateKeyPureTs(bomPpk));

    const bomOtpAuth = "\uFEFFotpauth://totp/Ops?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    expect(parseTotpInput(bomOtpAuth)).toEqual(parseTotpInputPureTs(bomOtpAuth));

    const bomMig = buildMigrationUri([
      { secret: RFC6238_SHA1_SECRET, name: "\uFEFFalice\uFEFF", issuer: "\uFEFFCorp\uFEFF" },
    ]);
    expect(parseTotpInput(`\uFEFF${bomMig}`)).toEqual(parseTotpInputPureTs(`\uFEFF${bomMig}`));
    const directBomMigNativeErr = captureThrown(() => parseOtpMigrationUri(`\uFEFF${bomMig}`));
    const directBomMigPureErr = captureThrown(() => parseOtpMigrationUriPureTs(`\uFEFF${bomMig}`));
    expect(directBomMigNativeErr).toBeInstanceOf(TotpError);
    expect(directBomMigPureErr).toBeInstanceOf(TotpError);
    expect(directBomMigNativeErr.message).toBe(directBomMigPureErr.message);

    expect(parseSshBastionTarget("\uFEFFuser@host:2222\uFEFF")).toEqual(
      parseSshBastionTargetPureTs("\uFEFFuser@host:2222\uFEFF"),
    );
    expect(
      parseSshBastionTarget({ target: "host", username: "\uFEFFuser\uFEFF", port: 22 }),
    ).toEqual(
      parseSshBastionTargetPureTs({ target: "host", username: "\uFEFFuser\uFEFF", port: 22 }),
    );

    // 2. Truncated protobuf fixed32/fixed64 parity.
    const validInner = Buffer.concat([
      encodeBytesField(1, RFC6238_SHA1_SECRET),
      encodeBytesField(2, Buffer.from("alice", "utf8")),
      encodeBytesField(3, Buffer.from("Corp", "utf8")),
      encodeVarintField(4, 1),
      encodeVarintField(5, 1),
      encodeVarintField(6, 2),
    ]);
    const truncFixed32Uri = `otpauth-migration://offline?data=${encodeURIComponent(
      Buffer.concat([
        encodeBytesField(1, validInner),
        Buffer.from([(9 << 3) | 5, 0x01, 0x02]),
      ]).toString("base64"),
    )}`;
    const truncFixed64Uri = `otpauth-migration://offline?data=${encodeURIComponent(
      Buffer.concat([
        encodeBytesField(1, validInner),
        Buffer.from([(9 << 3) | 1, 1, 2, 3, 4]),
      ]).toString("base64"),
    )}`;
    for (const badUri of [truncFixed32Uri, truncFixed64Uri]) {
      const nativeErr = captureThrown(() => parseOtpMigrationUri(badUri));
      const pureErr = captureThrown(() => parseOtpMigrationUriPureTs(badUri));
      expect(nativeErr).toBeInstanceOf(TotpError);
      expect(pureErr).toBeInstanceOf(TotpError);
      expect(nativeErr.message).toBe(pureErr.message);
    }

    // 3. selectAdaptiveZstdLevel(0, 0.5) === 3 parity.
    expect(selectAdaptiveZstdLevel(0, 0.5)).toBe(3);
    expect(selectAdaptiveZstdLevelPureTs(0, 0.5)).toBe(3);
    expect(selectAdaptiveZstdLevel(10, 0.5)).toBe(3);
    expect(selectAdaptiveZstdLevelPureTs(10, 0.5)).toBe(3);

    // 4. Single-frame Zstd trailing garbage & concatenated frame rejection in both Pure-TS and native.
    const packed = encodeRma1Zstd(
      [
        {
          relPath: "a.txt",
          kind: "file",
          mode: 0o644,
          mtimeSec: 0n,
          data: Buffer.from("hello", "utf8"),
        },
      ],
      3,
    );
    const trailingGarbage = Buffer.concat([packed, Buffer.from([0xde, 0xad, 0xbe, 0xef])]);
    const twoFrames = Buffer.concat([packed, encodeRma1ZstdPureTs([], 3)]);
    for (const badFrame of [trailingGarbage, twoFrames]) {
      expect(() => decodeRma1ZstdPureTs(badFrame)).toThrow(
        /Failed to decompress RMA1 Zstd archive/u,
      );
      expect(() => decodeRma1Zstd(badFrame)).toThrow(/Failed to decompress RMA1 Zstd archive/u);
    }

    // 5. otpauth:// invalid %ZZ non-secret param & tab/newline/userinfo parity.
    const weirdOtpUrls = [
      "otpauth://totp/Ops:user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Corp%ZZ&extra=%ZZ",
      "otpauth://user:pass@totp/Ops:user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
      "otpauth://to\ttp/Ops\n:user?sec\rret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Ops",
    ];
    for (const url of weirdOtpUrls) {
      expect(parseTotpInput(url), url).toEqual(parseTotpInputPureTs(url));
    }
    expect(
      parseTotpInput(
        "otpauth://totp/Ops:user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Corp%ZZ&extra=%ZZ",
      ).issuer,
    ).toBe("Corp%ZZ");
    const badAlgoUrl = "otpauth://totp/Ops?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=%ZZ";
    expect(captureThrown(() => parseTotpInput(badAlgoUrl)).message).toBe(
      captureThrown(() => parseTotpInputPureTs(badAlgoUrl)).message,
    );

    // 6. PPK "AAAA=AAAA" padding parity.
    const paddedPpk = [
      "PuTTY-User-Key-File-3: ssh-ed25519",
      "Encryption: none",
      "Comment: pad-check",
      "Public-Lines: 1",
      "AAAA=AAAA",
      "Private-Lines: 1",
      Buffer.from([0x11, 0x22, 0x33, 0x44]).toString("base64"),
      `Private-MAC: ${"ab".repeat(32)}`,
      "",
    ].join("\n");
    const nativePpk = inspectPuTTYPrivateKey(paddedPpk);
    const purePpk = inspectPuTTYPrivateKeyPureTs(paddedPpk);
    expect(nativePpk).toEqual(purePpk);
    expect(nativePpk.publicBlob).toEqual(Buffer.from([0, 0, 0]));
  });
});
