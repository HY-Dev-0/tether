import * as nodeCrypto from "node:crypto";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { evaluateSyncRoute, type SyncRulePatch } from "../routing/sync-policy.js";
import {
  CredentialStoreError,
  type EncryptedEnvelope,
  SshCredentialStore,
} from "./credential-store.js";
import { parseTotpInput } from "./totp.js";

function sshStr(data: Buffer | string): Buffer {
  const bytes = Buffer.isBuffer(data) ? data : Buffer.from(data, "utf8");
  const len = Buffer.alloc(4);
  len.writeUInt32BE(bytes.length, 0);
  return Buffer.concat([len, bytes]);
}

function wrapBase64(buf: Buffer): string[] {
  return buf.toString("base64").match(/.{1,64}/gu) ?? [];
}

function buildEncryptedPpkV3(passphrase: string): string {
  const kp = nodeCrypto.generateKeyPairSync("ed25519");
  const jwk = kp.privateKey.export({ format: "jwk" });
  const pub32 = Buffer.from(jwk.x!, "base64url");
  const seed32 = Buffer.from(jwk.d!, "base64url");
  const algorithm = "ssh-ed25519";
  const encryption = "aes256-cbc";
  const comment = "test-managed-key";
  const publicBlob = Buffer.concat([sshStr(algorithm), sshStr(pub32)]);
  const rawPrivate = sshStr(seed32);
  const salt = Buffer.alloc(16, 0x24);
  const argon2Sync = (
    nodeCrypto as unknown as {
      argon2Sync(
        algo: "argon2id",
        params: {
          message: Buffer;
          nonce: Buffer;
          parallelism: number;
          tagLength: number;
          memory: number;
          passes: number;
        },
      ): Buffer;
    }
  ).argon2Sync;
  const derived = argon2Sync("argon2id", {
    message: Buffer.from(passphrase, "utf8"),
    nonce: salt,
    parallelism: 1,
    tagLength: 80,
    memory: 8192,
    passes: 2,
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
    "Argon2-Passes: 2",
    "Argon2-Parallelism: 1",
    `Argon2-Salt: ${salt.toString("hex")}`,
    `Private-Lines: ${wrapBase64(encryptedPrivate).length}`,
    ...wrapBase64(encryptedPrivate),
    `Private-MAC: ${macHex}`,
    "",
  ].join("\n");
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

function bytesField(fieldNo: number, data: Buffer): Buffer {
  return Buffer.concat([encodeVarint((fieldNo << 3) | 2), encodeVarint(data.length), data]);
}

function varintField(fieldNo: number, value: number): Buffer {
  return Buffer.concat([encodeVarint((fieldNo << 3) | 0), encodeVarint(value)]);
}

function buildMultiAccountMigrationUri(): string {
  const entry = (secretAscii: string, name: string, issuer: string) =>
    bytesField(
      1,
      Buffer.concat([
        bytesField(1, Buffer.from(secretAscii, "ascii")),
        bytesField(2, Buffer.from(name, "utf8")),
        bytesField(3, Buffer.from(issuer, "utf8")),
        varintField(4, 1),
        varintField(5, 1),
        varintField(6, 2),
      ]),
    );
  const raw = Buffer.concat([
    entry("UNRELATED_SECRET_001", "alice", "PersonalBank"),
    entry("12345678901234567890", "heyang", "JumpServer"),
  ]);
  return `otpauth-migration://offline?data=${encodeURIComponent(raw.toString("base64"))}`;
}

function buildRawEncryptedBackupEnvelope(
  payload: Record<string, unknown>,
  password: string,
): EncryptedEnvelope {
  const salt = Buffer.alloc(16, 0x33);
  const argon2Sync = (
    nodeCrypto as unknown as {
      argon2Sync(
        algo: "argon2id",
        params: {
          message: Buffer;
          nonce: Buffer;
          parallelism: number;
          tagLength: number;
          memory: number;
          passes: number;
        },
      ): Buffer;
    }
  ).argon2Sync;
  const key = argon2Sync("argon2id", {
    message: Buffer.from(password, "utf8"),
    nonce: salt,
    parallelism: 1,
    tagLength: 32,
    memory: 8192,
    passes: 1,
  });
  const iv = nodeCrypto.randomBytes(12);
  const cipher = nodeCrypto.createCipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
  cipher.setAAD(Buffer.from("rtmux-ssh-credential-backup-v1", "utf8"));
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(JSON.stringify(payload), "utf8")),
    cipher.final(),
  ]);
  return {
    version: 1,
    kdf: "argon2id",
    argon2: { memoryKiB: 8192, passes: 1, parallelism: 1, saltBase64: salt.toString("base64") },
    ivBase64: iv.toString("base64"),
    tagBase64: cipher.getAuthTag().toString("base64"),
    ciphertextBase64: ciphertext.toString("base64"),
  };
}

async function writeRawLegacyVault(dir: string, payload: Record<string, unknown>): Promise<void> {
  const masterKeyHex = (await readFile(path.join(dir, "master.key"), "utf8")).trim();
  const key = Buffer.from(masterKeyHex, "hex");
  const iv = nodeCrypto.randomBytes(12);
  const cipher = nodeCrypto.createCipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
  cipher.setAAD(Buffer.from("rtmux-ssh-credential-vault-v1", "utf8"));
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(JSON.stringify(payload), "utf8")),
    cipher.final(),
  ]);
  const envelope: EncryptedEnvelope = {
    version: 1,
    kdf: "local-master-key",
    ivBase64: iv.toString("base64"),
    tagBase64: cipher.getAuthTag().toString("base64"),
    ciphertextBase64: ciphertext.toString("base64"),
  };
  await writeFile(path.join(dir, "vault.enc.json"), JSON.stringify(envelope, null, 2), "utf8");
}

describe("SshCredentialStore", () => {
  const tempDirs: string[] = [];

  async function makeTempDir(): Promise<string> {
    const dir = await mkdtemp(path.join(os.tmpdir(), "rtmux-cred-test-"));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(async () => {
    while (tempDirs.length > 0) {
      await rm(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  it("verifies encrypted PPK offline, keeps only target canonical TOTP, and exports otpauth URI", async () => {
    const dir = await makeTempDir();
    const store = new SshCredentialStore(dir);
    const ppk = buildEncryptedPpkV3("key-pass-123");
    const migrationUri = buildMultiAccountMigrationUri();

    await expect(
      store.upsertHost({
        label: "Jump target",
        target: "heyang@ubuntu@192.0.2.10@jump.example",
        privateKeyOriginal: ppk,
        privateKeyPassphrase: "wrong-password",
        totpInput: migrationUri,
        totpAccountHint: "JumpServer",
      }),
    ).rejects.toThrow(CredentialStoreError);

    const summary = await store.upsertHost({
      label: "Jump target",
      target: "heyang@ubuntu@192.0.2.10@jump.example",
      privateKeyOriginal: ppk,
      privateKeyPassphrase: "key-pass-123",
      totpInput: migrationUri,
      totpAccountHint: "JumpServer",
      vfs: { enabled: true, parentMode: "virtual_sandbox", mcpAlias: "hostbridge" },
    });

    expect(summary.hasPrivateKey).toBe(true);
    expect(summary.privateKeyFormat).toBe("ppk");
    expect(summary.hasPassphrase).toBe(true);
    expect(summary.hasTotp).toBe(true);
    expect(summary.totpIssuer).toBe("JumpServer");
    expect(summary.totpLabel).toBe("JumpServer:heyang");

    // Verify encrypted vault on disk does not leak unrelated migration entry or plaintext secrets.
    const vaultRaw = await readFile(path.join(dir, "vault.enc.json"), "utf8");
    expect(vaultRaw.includes("UNRELATED_SECRET_001")).toBe(false);
    expect(vaultRaw.includes("PersonalBank")).toBe(false);
    expect(vaultRaw.includes("key-pass-123")).toBe(false);
    expect(vaultRaw.includes("otpauth-migration")).toBe(false);

    const fileStat = await stat(path.join(dir, "vault.enc.json"));
    expect(fileStat.isFile()).toBe(true);

    const exportedUri = await store.exportHostOtpAuthUri(summary.id);
    expect(exportedUri.startsWith("otpauth://totp/")).toBe(true);
    expect(exportedUri.includes("otpauth-migration")).toBe(false);
    const reparsed = parseTotpInput(exportedUri);
    expect(Buffer.from(reparsed.secret).toString("ascii")).toBe("12345678901234567890");
    expect(reparsed.issuer).toBe("JumpServer");

    const exportedOpenSsh = await store.exportHostPrivateKey(summary.id, "openssh");
    expect(exportedOpenSsh.content).toContain("-----BEGIN OPENSSH PRIVATE KEY-----");
  });

  it("roundtrips full Argon2id + AES-256-GCM encrypted backup across stores and rejects wrong password", async () => {
    const srcDir = await makeTempDir();
    const dstDir = await makeTempDir();
    const srcStore = new SshCredentialStore(srcDir);
    const ppk = buildEncryptedPpkV3("ppk-secret");

    const saved = await srcStore.upsertHost({
      label: "Prod Box",
      target: "heyang@ubuntu@198.51.100.5@jump.example",
      privateKeyOriginal: ppk,
      privateKeyPassphrase: "ppk-secret",
      password: "login-pw",
      totpInput:
        "otpauth://totp/JumpServer:heyang?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=JumpServer&algorithm=SHA1&digits=6&period=30",
      vfs: {
        enabled: true,
        parentMode: "virtual_sandbox",
        overlayPrefixes: ["build-out"],
        mcpAlias: "hostbridge",
      },
    });
    expect(await srcStore.verifyHostKeyPin(saved.id, "SHA256:abc123")).toBe(true);
    expect(await srcStore.verifyHostKeyPin(saved.id, "SHA256:wrong")).toBe(false);

    const backup = await srcStore.exportEncryptedBackup("backup-pw-999", undefined, {
      memoryKiB: 8192,
      passes: 2,
      parallelism: 1,
    });
    expect(backup.kdf).toBe("argon2id");
    expect(JSON.stringify(backup).includes("login-pw")).toBe(false);
    expect(JSON.stringify(backup).includes("ppk-secret")).toBe(false);

    const dstStore = new SshCredentialStore(dstDir);
    await expect(dstStore.importEncryptedBackup(backup, "bad-password")).rejects.toThrow(
      CredentialStoreError,
    );

    const imported = await dstStore.importEncryptedBackup(backup, "backup-pw-999");
    expect(imported).toHaveLength(1);
    expect(imported[0]!.id).toBe(saved.id);
    expect(imported[0]!.hostKeyFingerprintSha256).toBe("SHA256:abc123");

    const runtime = await dstStore.getHostRuntimeCredentials(saved.id);
    expect(runtime.record.password).toBe("login-pw");
    expect(runtime.openSshPrivateKeyPem).toContain("-----BEGIN OPENSSH PRIVATE KEY-----");
    expect(runtime.record.vfs.overlayPrefixes).toEqual(["build-out"]);
    expect(runtime.totpConfig).not.toBeNull();
  });

  it("rejects truncated GCM auth tag and bad IV length on local vault and backup", async () => {
    const dir = await makeTempDir();
    const store = new SshCredentialStore(dir);
    await store.upsertHost({
      label: "Alpha",
      target: "u@192.0.2.1",
      password: "secret",
    });

    const vaultPath = path.join(dir, "vault.enc.json");
    const validVault = JSON.parse(await readFile(vaultPath, "utf8")) as EncryptedEnvelope;
    const truncatedTag = Buffer.from(validVault.tagBase64, "base64").subarray(0, 12);
    const shortIv = Buffer.from(validVault.ivBase64, "base64").subarray(0, 8);

    await writeFile(
      vaultPath,
      JSON.stringify({ ...validVault, tagBase64: truncatedTag.toString("base64") }),
      "utf8",
    );
    await expect(new SshCredentialStore(dir).load()).rejects.toThrow(CredentialStoreError);

    await writeFile(
      vaultPath,
      JSON.stringify({ ...validVault, ivBase64: shortIv.toString("base64") }),
      "utf8",
    );
    await expect(new SshCredentialStore(dir).load()).rejects.toThrow(CredentialStoreError);

    // Restore valid vault and check backup envelope IV/tag lengths.
    await writeFile(vaultPath, JSON.stringify(validVault), "utf8");
    const backup = await store.exportEncryptedBackup("backup-pw-123", undefined, {
      memoryKiB: 8192,
      passes: 1,
      parallelism: 1,
    });
    const badBackupTag: EncryptedEnvelope = {
      ...backup,
      tagBase64: Buffer.from(backup.tagBase64, "base64").subarray(0, 12).toString("base64"),
    };
    const badBackupIv: EncryptedEnvelope = {
      ...backup,
      ivBase64: Buffer.from(backup.ivBase64, "base64").subarray(0, 8).toString("base64"),
    };
    await expect(store.importEncryptedBackup(badBackupTag, "backup-pw-123")).rejects.toThrow(
      CredentialStoreError,
    );
    await expect(store.importEncryptedBackup(badBackupIv, "backup-pw-123")).rejects.toThrow(
      CredentialStoreError,
    );
  });

  it("rejects out-of-bounds backup Argon2id parameters and short salts", async () => {
    const dir = await makeTempDir();
    const store = new SshCredentialStore(dir);
    const base = await store.exportEncryptedBackup("backup-pw-123", undefined, {
      memoryKiB: 8192,
      passes: 1,
      parallelism: 1,
    });

    const cases: EncryptedEnvelope[] = [
      { ...base, argon2: { ...base.argon2!, memoryKiB: 1024 } },
      { ...base, argon2: { ...base.argon2!, memoryKiB: 99_999_999 } },
      { ...base, argon2: { ...base.argon2!, passes: 0 } },
      { ...base, argon2: { ...base.argon2!, passes: 100 } },
      { ...base, argon2: { ...base.argon2!, parallelism: 0 } },
      { ...base, argon2: { ...base.argon2!, parallelism: 100 } },
      { ...base, argon2: { ...base.argon2!, saltBase64: Buffer.alloc(8, 1).toString("base64") } },
    ];

    for (const badEnvelope of cases) {
      await expect(store.importEncryptedBackup(badEnvelope, "backup-pw-123")).rejects.toThrow(
        CredentialStoreError,
      );
    }
  });

  it("rolls back importEncryptedBackup(..., 'replace') atomically when entry #2 is invalid", async () => {
    const dir = await makeTempDir();
    const store = new SshCredentialStore(dir);
    const ppk = buildEncryptedPpkV3("orig-ppk-pw");
    const orig = await store.upsertHost({
      id: "h_orig",
      label: "Original",
      target: "orig@192.0.2.10",
      privateKeyOriginal: ppk,
      privateKeyPassphrase: "orig-ppk-pw",
      vfs: { enabled: true, mcpAlias: "hostbridge" },
    });

    const makeBackupWithHosts = (hosts: readonly Record<string, unknown>[]): EncryptedEnvelope => {
      const salt = Buffer.alloc(16, 0x33);
      const argon2Sync = (
        nodeCrypto as unknown as {
          argon2Sync(
            algo: "argon2id",
            params: {
              message: Buffer;
              nonce: Buffer;
              parallelism: number;
              tagLength: number;
              memory: number;
              passes: number;
            },
          ): Buffer;
        }
      ).argon2Sync;
      const key = argon2Sync("argon2id", {
        message: Buffer.from("backup-pw-atomic", "utf8"),
        nonce: salt,
        parallelism: 1,
        tagLength: 32,
        memory: 8192,
        passes: 1,
      });
      const iv = nodeCrypto.randomBytes(12);
      const cipher = nodeCrypto.createCipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
      cipher.setAAD(Buffer.from("rtmux-ssh-credential-backup-v1", "utf8"));
      const ciphertext = Buffer.concat([
        cipher.update(
          Buffer.from(
            JSON.stringify({ version: 1, exportedAt: new Date().toISOString(), hosts }),
            "utf8",
          ),
        ),
        cipher.final(),
      ]);
      return {
        version: 1,
        kdf: "argon2id",
        argon2: { memoryKiB: 8192, passes: 1, parallelism: 1, saltBase64: salt.toString("base64") },
        ivBase64: iv.toString("base64"),
        tagBase64: cipher.getAuthTag().toString("base64"),
        ciphertextBase64: ciphertext.toString("base64"),
      };
    };

    const validEntry = {
      id: "h_new_1",
      label: "New One",
      target: "u1@192.0.2.20",
      hostKeyFingerprintSha256: null,
      privateKeyOriginal: null,
      privateKeyFormat: null,
      privateKeyPassphrase: null,
      password: "pw1",
      passwordAppendOtp: false,
      totp: null,
      vfs: { enabled: false, parentMode: "virtual_sandbox", mcpAlias: "hostbridge" },
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };

    const badTargetBackup = makeBackupWithHosts([
      validEntry,
      { ...validEntry, id: "h_bad_target", target: "not a valid target!!!" },
    ]);
    await expect(
      store.importEncryptedBackup(badTargetBackup, "backup-pw-atomic", "replace"),
    ).rejects.toThrow();

    const forbiddenAliasBackup = makeBackupWithHosts([
      validEntry,
      {
        ...validEntry,
        id: "h_bad_alias",
        vfs: { enabled: true, parentMode: "virtual_sandbox", mcpAlias: "paseo" },
      },
    ]);
    await expect(
      store.importEncryptedBackup(forbiddenAliasBackup, "backup-pw-atomic", "replace"),
    ).rejects.toThrow(CredentialStoreError);

    const remaining = await store.listHosts();
    expect(remaining.map((h) => h.id)).toEqual([orig.id]);
    const exported = await store.exportHostPrivateKey(orig.id, "openssh");
    expect(exported.content).toContain("-----BEGIN OPENSSH PRIVATE KEY-----");
  });

  it("serializes concurrent upsertHost calls without losing updates", async () => {
    const dir = await makeTempDir();
    const store = new SshCredentialStore(dir);
    const count = 8;
    await Promise.all(
      Array.from({ length: count }, (_, idx) =>
        store.upsertHost({
          id: `h_conc_${idx}`,
          label: `Host ${idx}`,
          target: `user${idx}@192.0.2.${idx + 1}`,
          password: `pw-${idx}`,
        }),
      ),
    );

    const listed = await store.listHosts();
    expect(listed.map((h) => h.id).sort()).toEqual(
      Array.from({ length: count }, (_, idx) => `h_conc_${idx}`).sort(),
    );

    const reloaded = new SshCredentialStore(dir);
    const persisted = await reloaded.listHosts();
    expect(persisted.map((h) => h.id).sort()).toEqual(
      Array.from({ length: count }, (_, idx) => `h_conc_${idx}`).sort(),
    );
  });

  it("wraps malformed PPK errors as CredentialStoreError instead of raw PuTTYKeyError", async () => {
    const dir = await makeTempDir();
    const store = new SshCredentialStore(dir);
    const malformedPpk = [
      "PuTTY-User-Key-File-3: ssh-ed25519",
      "Encryption: none",
      "Comment: broken",
      "Public-Lines: 1",
      "AAAA",
      "Private-Lines: 1",
      "AAAA",
      // Missing Private-MAC header
      "",
    ].join("\n");

    let caught: unknown;
    try {
      await store.upsertHost({
        label: "Broken PPK",
        target: "u@192.0.2.99",
        privateKeyOriginal: malformedPpk,
      });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(CredentialStoreError);
  });

  it("clears pinned hostKeyFingerprintSha256 on null/blank and drops stale fingerprint on target change", async () => {
    const dir = await makeTempDir();
    const store = new SshCredentialStore(dir);

    const created = await store.upsertHost({
      id: "h_fp",
      label: "FP Host",
      target: "u@192.0.2.50",
      hostKeyFingerprintSha256: "SHA256:hostA",
      password: "pw",
    });
    expect(created.hostKeyFingerprintSha256).toBe("SHA256:hostA");

    // Same target with undefined preserves existing fingerprint.
    const preserved = await store.upsertHost({
      id: "h_fp",
      label: "FP Host Updated",
      target: "u@192.0.2.50",
      password: "pw",
    });
    expect(preserved.hostKeyFingerprintSha256).toBe("SHA256:hostA");

    // Explicit null clears existing fingerprint.
    const clearedByNull = await store.upsertHost({
      id: "h_fp",
      label: "FP Host",
      target: "u@192.0.2.50",
      hostKeyFingerprintSha256: null,
      password: "pw",
    });
    expect(clearedByNull.hostKeyFingerprintSha256).toBeNull();

    // Re-pin then clear via whitespace-only string.
    await store.upsertHost({
      id: "h_fp",
      label: "FP Host",
      target: "u@192.0.2.50",
      hostKeyFingerprintSha256: "SHA256:hostA2",
      password: "pw",
    });
    const clearedByBlank = await store.upsertHost({
      id: "h_fp",
      label: "FP Host",
      target: "u@192.0.2.50",
      hostKeyFingerprintSha256: "   ",
      password: "pw",
    });
    expect(clearedByBlank.hostKeyFingerprintSha256).toBeNull();

    // Re-pin then change target without supplying fingerprint -> must not inherit old host's pin.
    await store.upsertHost({
      id: "h_fp",
      label: "FP Host",
      target: "u@192.0.2.50",
      hostKeyFingerprintSha256: "SHA256:hostA3",
      password: "pw",
    });
    const changedTarget = await store.upsertHost({
      id: "h_fp",
      label: "FP Host",
      target: "u@192.0.2.51",
      password: "pw",
    });
    expect(changedTarget.hostKeyFingerprintSha256).toBeNull();
  });

  it("persists and validates host vfs.syncPolicy, dynamicSiblingPolicy, and roamingConfig with deep-copy isolation", async () => {
    const dir = await makeTempDir();
    const store = new SshCredentialStore(dir);

    const serverOnly = ["dist/"];
    const syncOverride = ["dist/**/*.md"];
    const localPrivate = [".env.prod*"];
    const orderedRules: Array<{ mode: "serverOnly" | "sync" | "localPrivate"; pattern: string }> = [
      { mode: "serverOnly", pattern: "build/" },
      { mode: "sync", pattern: "build/keep.txt" },
    ];
    const enabledPresetIds = ["core", "rust"];
    const syncPolicyInput: SyncRulePatch = {
      enabledPresetIds,
      serverOnly,
      syncOverride,
      localPrivate,
      orderedRules,
    };

    const created = await store.upsertHost({
      id: "h_dec012",
      label: "DEC-012 Host",
      target: "dev@192.0.2.77",
      vfs: {
        enabled: true,
        parentMode: "virtual_sandbox",
        dynamicSiblingPolicy: "remote_overlay",
        syncPolicy: syncPolicyInput,
        roamingConfig: {
          enabled: true,
          localConfigBaseDir: "  /home/dev/.agent-roam  ",
        },
      },
    });

    // Mutate caller input arrays/objects after save.
    serverOnly.push("mutated/");
    syncOverride.push("mutated.md");
    localPrivate.push("mutated.key");
    orderedRules.push({ mode: "localPrivate", pattern: "mutated/**" });
    enabledPresetIds.push("python");

    expect(created.vfs.dynamicSiblingPolicy).toBe("remote_overlay");
    expect(created.vfs.roamingConfig).toEqual({
      enabled: true,
      localConfigBaseDir: "/home/dev/.agent-roam",
    });
    expect(created.vfs.syncPolicy).toEqual({
      enabledPresetIds: ["core", "rust"],
      serverOnly: ["dist/"],
      syncOverride: ["dist/**/*.md"],
      localPrivate: [".env.prod*"],
      orderedRules: [
        { mode: "serverOnly", pattern: "build/" },
        { mode: "sync", pattern: "build/keep.txt" },
      ],
    });

    // Mutate returned summary arrays and verify internal state is untouched.
    (created.vfs.syncPolicy!.serverOnly as string[]).push("summary-mutated/");

    const listed = await store.listHosts();
    expect(listed[0]!.vfs.syncPolicy?.serverOnly).toEqual(["dist/"]);

    const reloaded = new SshCredentialStore(dir);
    const persisted = await reloaded.listHosts();
    expect(persisted[0]!.vfs).toEqual({
      enabled: true,
      parentMode: "virtual_sandbox",
      dynamicSiblingPolicy: "remote_overlay",
      syncPolicy: {
        enabledPresetIds: ["core", "rust"],
        serverOnly: ["dist/"],
        syncOverride: ["dist/**/*.md"],
        localPrivate: [".env.prod*"],
        orderedRules: [
          { mode: "serverOnly", pattern: "build/" },
          { mode: "sync", pattern: "build/keep.txt" },
        ],
      },
      roamingConfig: {
        enabled: true,
        localConfigBaseDir: "/home/dev/.agent-roam",
      },
      cipherPolicy: "auto",
      mcpAlias: "hostbridge",
    });

    // Reject invalid dynamicSiblingPolicy.
    await expect(
      store.upsertHost({
        label: "Bad Sibling Policy",
        target: "dev@192.0.2.78",
        vfs: {
          enabled: true,
          parentMode: "virtual_sandbox",
          dynamicSiblingPolicy: "invalid_mode" as never,
        },
      }),
    ).rejects.toThrow(CredentialStoreError);

    // Reject unknown preset ID.
    await expect(
      store.upsertHost({
        label: "Bad Preset",
        target: "dev@192.0.2.78",
        vfs: {
          enabled: true,
          parentMode: "virtual_sandbox",
          syncPolicy: { enabledPresetIds: ["core", "unknown-preset"] },
        },
      }),
    ).rejects.toThrow(CredentialStoreError);

    // Reject invalid rule patterns across all patch fields.
    const badPatterns = ["", "   ", "dist\\out", "dist\0out", "../escape", "a/../b", "{..}/escape"];
    for (const bad of badPatterns) {
      await expect(
        store.upsertHost({
          label: "Bad serverOnly",
          target: "dev@192.0.2.78",
          vfs: { enabled: true, syncPolicy: { serverOnly: [bad] } },
        }),
      ).rejects.toThrow(CredentialStoreError);
      await expect(
        store.upsertHost({
          label: "Bad syncOverride",
          target: "dev@192.0.2.78",
          vfs: { enabled: true, syncPolicy: { syncOverride: [bad] } },
        }),
      ).rejects.toThrow(CredentialStoreError);
      await expect(
        store.upsertHost({
          label: "Bad localPrivate",
          target: "dev@192.0.2.78",
          vfs: { enabled: true, syncPolicy: { localPrivate: [bad] } },
        }),
      ).rejects.toThrow(CredentialStoreError);
      await expect(
        store.upsertHost({
          label: "Bad orderedRules",
          target: "dev@192.0.2.78",
          vfs: { enabled: true, syncPolicy: { orderedRules: [{ mode: "sync", pattern: bad }] } },
        }),
      ).rejects.toThrow(CredentialStoreError);
    }

    // Reject invalid orderedRules[].mode.
    await expect(
      store.upsertHost({
        label: "Bad orderedRules mode",
        target: "dev@192.0.2.78",
        vfs: {
          enabled: true,
          syncPolicy: { orderedRules: [{ mode: "bogus" as never, pattern: "dist/" }] },
        },
      }),
    ).rejects.toThrow(CredentialStoreError);

    // Reject blank or NUL-containing roamingConfig.localConfigBaseDir.
    for (const badDir of ["", "   ", "/tmp/a\0b"]) {
      await expect(
        store.upsertHost({
          label: "Bad roaming dir",
          target: "dev@192.0.2.78",
          vfs: { enabled: true, roamingConfig: { enabled: true, localConfigBaseDir: badDir } },
        }),
      ).rejects.toThrow(CredentialStoreError);
    }
  });

  it("supports projectSyncPatches CRUD and Host -> Project sync evaluation with legacy overlayPrefixes fallback", async () => {
    const dir = await makeTempDir();
    const store = new SshCredentialStore(dir);

    expect(await store.getProjectSyncPatch("proj-a")).toBeNull();
    expect(await store.listProjectSyncPatches()).toEqual({});

    const patchInput: SyncRulePatch = {
      serverOnly: ["tmp-cache/"],
      syncOverride: ["tmp-cache/keep.txt"],
    };
    const savedPatch = await store.upsertProjectSyncPatch("  proj-a  ", patchInput);
    expect(savedPatch).toEqual(patchInput);
    (patchInput.serverOnly as string[]).push("mutated/");
    (savedPatch!.serverOnly as string[]).push("returned-mutated/");

    const reloaded = new SshCredentialStore(dir);
    expect(await reloaded.getProjectSyncPatch("proj-a")).toEqual({
      serverOnly: ["tmp-cache/"],
      syncOverride: ["tmp-cache/keep.txt"],
    });
    const allPatches = await reloaded.listProjectSyncPatches();
    expect(allPatches).toEqual({
      "proj-a": {
        serverOnly: ["tmp-cache/"],
        syncOverride: ["tmp-cache/keep.txt"],
      },
    });
    (allPatches["proj-a"]!.serverOnly as string[]).push("list-mutated/");
    expect((await reloaded.getProjectSyncPatch("proj-a"))?.serverOnly).toEqual(["tmp-cache/"]);

    expect(await reloaded.upsertProjectSyncPatch("proj-a", null)).toBeNull();
    expect(await reloaded.getProjectSyncPatch("proj-a")).toBeNull();
    expect(await reloaded.listProjectSyncPatches()).toEqual({});

    // Reject invalid project keys.
    for (const badKey of ["", "   ", "a\0b", "__proto__", "constructor"]) {
      await expect(store.upsertProjectSyncPatch(badKey, { serverOnly: ["x/"] })).rejects.toThrow(
        CredentialStoreError,
      );
      await expect(store.getProjectSyncPatch(badKey)).rejects.toThrow(CredentialStoreError);
    }

    // Host H1 + Project P1 layering and preset precedence (project > host > undefined).
    const host1 = await store.upsertHost({
      id: "h_layer_1",
      label: "Layer Host",
      target: "u@192.0.2.81",
      vfs: {
        enabled: true,
        parentMode: "virtual_sandbox",
        syncPolicy: {
          enabledPresetIds: ["core", "rust"],
          serverOnly: ["dist/", "artifacts/"],
        },
      },
    });
    await store.upsertProjectSyncPatch("P1", {
      enabledPresetIds: ["core", "python"],
      syncOverride: ["dist/**/*.md"],
      localPrivate: [".env.prod*", "dist/secret.md"],
    });

    const optsWithProject = await store.resolveEffectiveSyncEvalOptions({
      hostId: host1.id,
      projectKey: "P1",
      caseInsensitive: false,
    });
    expect(evaluateSyncRoute("dist/bundle.js", optsWithProject)).toBe("serverOnly");
    expect(evaluateSyncRoute("dist/README.md", optsWithProject)).toBe("sync");
    expect(evaluateSyncRoute("dist/secret.md", optsWithProject)).toBe("localPrivate");
    expect(evaluateSyncRoute("__pycache__/x.pyc", optsWithProject)).toBe("serverOnly");
    expect(evaluateSyncRoute("target/debug/app", optsWithProject)).toBe("sync");

    // Without projectKey or when project omits enabledPresetIds, fall back to Host presets.
    const optsHostOnly = await store.resolveEffectiveSyncEvalOptions({
      hostId: host1.id,
      caseInsensitive: false,
    });
    expect(evaluateSyncRoute("target/debug/app", optsHostOnly)).toBe("serverOnly");

    await store.upsertProjectSyncPatch("P_NO_PRESETS", {
      syncOverride: ["artifacts/keep.bin"],
    });
    const optsInheritedPreset = await store.resolveEffectiveSyncEvalOptions({
      hostId: host1.id,
      projectKey: "P_NO_PRESETS",
      caseInsensitive: false,
    });
    expect(evaluateSyncRoute("target/debug/app", optsInheritedPreset)).toBe("serverOnly");
    expect(evaluateSyncRoute("artifacts/keep.bin", optsInheritedPreset)).toBe("sync");

    // Neither host nor project sets enabledPresetIds -> undefined.
    const hostNoPresets = await store.upsertHost({
      id: "h_no_presets",
      label: "No Presets Host",
      target: "u@192.0.2.82",
      vfs: { enabled: true, parentMode: "virtual_sandbox" },
    });
    const optsNoPresets = await store.resolveEffectiveSyncEvalOptions({
      hostId: hostNoPresets.id,
    });
    expect(optsNoPresets.enabledPresetIds).toBeUndefined();

    // Legacy host with only overlayPrefixes keeps field intact and maps to fallback serverOnly rules.
    const legacyHost = await store.upsertHost({
      id: "h_legacy",
      label: "Legacy Host",
      target: "u@192.0.2.83",
      vfs: {
        enabled: true,
        parentMode: "virtual_sandbox",
        overlayPrefixes: ["build-out", "/gen/tmp/"],
      },
    });
    expect(legacyHost.vfs.overlayPrefixes).toEqual(["build-out", "/gen/tmp/"]);
    const legacyOpts = await store.resolveEffectiveSyncEvalOptions({ hostId: legacyHost.id });
    expect(evaluateSyncRoute("build-out/app.bin", legacyOpts)).toBe("serverOnly");
    expect(evaluateSyncRoute("gen/tmp/x.o", legacyOpts)).toBe("serverOnly");
    expect(evaluateSyncRoute("nested/build-out/app.bin", legacyOpts)).toBe("sync");

    await store.upsertProjectSyncPatch("P_LEGACY_OVERRIDE", {
      syncOverride: ["build-out/README.md"],
    });
    const legacyOverrideOpts = await store.resolveEffectiveSyncEvalOptions({
      hostId: legacyHost.id,
      projectKey: "P_LEGACY_OVERRIDE",
    });
    expect(evaluateSyncRoute("build-out/README.md", legacyOverrideOpts)).toBe("sync");

    await expect(store.resolveEffectiveSyncEvalOptions({ hostId: "nonexistent" })).rejects.toThrow(
      CredentialStoreError,
    );
  });

  it("roundtrips projectSyncPatches across encrypted backups (merge & replace) and rolls back invalid replace atomically", async () => {
    const srcDir = await makeTempDir();
    const dstDir = await makeTempDir();
    const srcStore = new SshCredentialStore(srcDir);

    await srcStore.upsertHost({
      id: "h_exp_1",
      label: "Exported Host",
      target: "u@198.51.100.12",
      vfs: {
        enabled: true,
        parentMode: "virtual_sandbox",
        dynamicSiblingPolicy: "local_sidecar",
        syncPolicy: { enabledPresetIds: ["core"], serverOnly: ["out/"] },
        roamingConfig: { enabled: true, localConfigBaseDir: "/home/u/.roam" },
      },
    });
    await srcStore.upsertProjectSyncPatch("proj-1", { localPrivate: [".env.src*"] });
    await srcStore.upsertProjectSyncPatch("proj-2", { syncOverride: ["out/docs/**"] });

    const backup = await srcStore.exportEncryptedBackup("backup-pw-dec012", undefined, {
      memoryKiB: 8192,
      passes: 1,
      parallelism: 1,
    });

    const dstStore = new SshCredentialStore(dstDir);
    await dstStore.upsertHost({
      id: "h_local",
      label: "Local Host",
      target: "local@192.0.2.90",
      vfs: { enabled: true, parentMode: "virtual_sandbox" },
    });
    await dstStore.upsertProjectSyncPatch("proj-local", { serverOnly: ["local-cache/"] });
    await dstStore.upsertProjectSyncPatch("proj-1", { serverOnly: ["old-proj-1/"] });

    // Merge preserves proj-local, overwrites proj-1, adds proj-2.
    await dstStore.importEncryptedBackup(backup, "backup-pw-dec012", "merge");
    expect(await dstStore.listProjectSyncPatches()).toEqual({
      "proj-local": { serverOnly: ["local-cache/"] },
      "proj-1": { localPrivate: [".env.src*"] },
      "proj-2": { syncOverride: ["out/docs/**"] },
    });

    // Replace swaps both hosts and projectSyncPatches cleanly and persists across reload.
    await dstStore.importEncryptedBackup(backup, "backup-pw-dec012", "replace");
    const reloadedDst = new SshCredentialStore(dstDir);
    expect((await reloadedDst.listHosts()).map((h) => h.id)).toEqual(["h_exp_1"]);
    expect((await reloadedDst.listHosts())[0]!.vfs.dynamicSiblingPolicy).toBe("local_sidecar");
    expect((await reloadedDst.listHosts())[0]!.vfs.syncPolicy).toEqual({
      enabledPresetIds: ["core"],
      serverOnly: ["out/"],
    });
    expect((await reloadedDst.listHosts())[0]!.vfs.roamingConfig).toEqual({
      enabled: true,
      localConfigBaseDir: "/home/u/.roam",
    });
    expect(await reloadedDst.listProjectSyncPatches()).toEqual({
      "proj-1": { localPrivate: [".env.src*"] },
      "proj-2": { syncOverride: ["out/docs/**"] },
    });

    const validHost = {
      id: "h_should_rollback",
      label: "Rollback Host",
      target: "u@192.0.2.91",
      hostKeyFingerprintSha256: null,
      privateKeyOriginal: null,
      privateKeyFormat: null,
      privateKeyPassphrase: null,
      password: "pw",
      passwordAppendOtp: false,
      totp: null,
      vfs: { enabled: true, parentMode: "virtual_sandbox", mcpAlias: "hostbridge" },
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };

    const corruptedCases: EncryptedEnvelope[] = [
      buildRawEncryptedBackupEnvelope(
        {
          version: 1,
          exportedAt: new Date().toISOString(),
          hosts: [validHost],
          projectSyncPatches: { "proj-bad": { serverOnly: ["../escape"] } },
        },
        "backup-pw-atomic",
      ),
      buildRawEncryptedBackupEnvelope(
        {
          version: 1,
          exportedAt: new Date().toISOString(),
          hosts: [validHost],
          projectSyncPatches: { "proj-bad": { enabledPresetIds: ["no-such-preset"] } },
        },
        "backup-pw-atomic",
      ),
      buildRawEncryptedBackupEnvelope(
        {
          version: 1,
          exportedAt: new Date().toISOString(),
          hosts: [
            {
              ...validHost,
              vfs: {
                enabled: true,
                parentMode: "virtual_sandbox",
                mcpAlias: "hostbridge",
                syncPolicy: { serverOnly: ["../escape"] },
              },
            },
          ],
          projectSyncPatches: { "proj-ok": { serverOnly: ["ok/"] } },
        },
        "backup-pw-atomic",
      ),
      buildRawEncryptedBackupEnvelope(
        {
          version: 1,
          exportedAt: new Date().toISOString(),
          hosts: [
            {
              ...validHost,
              vfs: {
                enabled: true,
                parentMode: "virtual_sandbox",
                mcpAlias: "hostbridge",
                syncPolicy: { enabledPresetIds: ["no-such-preset"] },
              },
            },
          ],
        },
        "backup-pw-atomic",
      ),
    ];

    for (const badBackup of corruptedCases) {
      await expect(
        reloadedDst.importEncryptedBackup(badBackup, "backup-pw-atomic", "replace"),
      ).rejects.toThrow(CredentialStoreError);
    }

    // Both in-memory state and persisted vault on disk must remain untouched.
    expect((await reloadedDst.listHosts()).map((h) => h.id)).toEqual(["h_exp_1"]);
    expect(await reloadedDst.listProjectSyncPatches()).toEqual({
      "proj-1": { localPrivate: [".env.src*"] },
      "proj-2": { syncOverride: ["out/docs/**"] },
    });
    const afterReload = new SshCredentialStore(dstDir);
    expect((await afterReload.listHosts()).map((h) => h.id)).toEqual(["h_exp_1"]);
    expect(await afterReload.listProjectSyncPatches()).toEqual({
      "proj-1": { localPrivate: [".env.src*"] },
      "proj-2": { syncOverride: ["out/docs/**"] },
    });
  });

  it("loads legacy v1 vault and imports legacy v1 backup without projectSyncPatches", async () => {
    const dir = await makeTempDir();
    const bootstrapStore = new SshCredentialStore(dir);
    await bootstrapStore.upsertHost({
      id: "h_seed",
      label: "Seed",
      target: "u@192.0.2.60",
    });

    const legacyHostRecord = {
      id: "h_legacy_v1",
      label: "Legacy V1 Host",
      target: "u@192.0.2.61",
      hostKeyFingerprintSha256: null,
      privateKeyOriginal: null,
      privateKeyFormat: null,
      privateKeyPassphrase: null,
      password: null,
      passwordAppendOtp: false,
      totp: null,
      vfs: {
        enabled: true,
        parentMode: "virtual_sandbox",
        overlayPrefixes: ["legacy-out"],
        cipherPolicy: "auto",
        mcpAlias: "hostbridge",
      },
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    await writeRawLegacyVault(dir, { version: 1, hosts: [legacyHostRecord] });

    const store = new SshCredentialStore(dir);
    expect(await store.listProjectSyncPatches()).toEqual({});
    const legacyOpts = await store.resolveEffectiveSyncEvalOptions({ hostId: "h_legacy_v1" });
    expect(evaluateSyncRoute("legacy-out/app.o", legacyOpts)).toBe("serverOnly");

    await store.upsertProjectSyncPatch("proj-keep", { localPrivate: ["*.secret"] });

    const legacyBackup = buildRawEncryptedBackupEnvelope(
      {
        version: 1,
        exportedAt: new Date().toISOString(),
        hosts: [
          {
            ...legacyHostRecord,
            id: "h_legacy_backup",
          },
        ],
      },
      "backup-pw-legacy",
    );

    // Merge keeps existing local projectSyncPatches intact.
    await store.importEncryptedBackup(legacyBackup, "backup-pw-legacy", "merge");
    expect(await store.listProjectSyncPatches()).toEqual({
      "proj-keep": { localPrivate: ["*.secret"] },
    });

    // Replace clears projectSyncPatches cleanly when legacy backup omits the field.
    await store.importEncryptedBackup(legacyBackup, "backup-pw-legacy", "replace");
    expect(await store.listProjectSyncPatches()).toEqual({});
    expect((await store.listHosts()).map((h) => h.id)).toEqual(["h_legacy_backup"]);
  });
});
