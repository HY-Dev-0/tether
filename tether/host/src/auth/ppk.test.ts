import * as nodeCrypto from "node:crypto";
import ssh2 from "ssh2";
import { describe, expect, it } from "vitest";
import {
  convertPuTTYPrivateKeyToOpenSsh,
  inspectPuTTYPrivateKey,
  isPuTTYPrivateKey,
  PuTTYKeyError,
} from "./ppk.js";

const { utils: sshUtils } = ssh2;

function sshStr(data: Buffer | string): Buffer {
  const bytes = Buffer.isBuffer(data) ? data : Buffer.from(data, "utf8");
  const len = Buffer.alloc(4);
  len.writeUInt32BE(bytes.length, 0);
  return Buffer.concat([len, bytes]);
}

function wrapBase64Lines(buf: Buffer): string[] {
  return buf.toString("base64").match(/.{1,64}/gu) ?? [];
}

function buildSyntheticPpkV2Ed25519(options: { comment: string; passphrase?: string }): string {
  const kp = nodeCrypto.generateKeyPairSync("ed25519");
  const jwk = kp.privateKey.export({ format: "jwk" });
  const pub32 = Buffer.from(jwk.x!, "base64url");
  const seed32 = Buffer.from(jwk.d!, "base64url");

  const algorithm = "ssh-ed25519";
  const encryption = options.passphrase ? "aes256-cbc" : "none";
  const publicBlob = Buffer.concat([sshStr(algorithm), sshStr(pub32)]);
  const rawPrivate = sshStr(seed32);
  const macPrefix = Buffer.from("putty-private-key-file-mac-key", "ascii");

  let storedPrivate = rawPrivate;
  let macPrivate = rawPrivate;
  let macKey = nodeCrypto.createHash("sha1").update(macPrefix).digest();

  if (options.passphrase) {
    const passBuf = Buffer.from(options.passphrase, "utf8");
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
    const iv = Buffer.alloc(16, 0);
    macKey = nodeCrypto.createHash("sha1").update(macPrefix).update(passBuf).digest();

    const padLen = (16 - (rawPrivate.length % 16)) % 16;
    macPrivate = Buffer.concat([rawPrivate, Buffer.alloc(padLen, 0)]);
    const cipher = nodeCrypto.createCipheriv("aes-256-cbc", cipherKey, iv);
    cipher.setAutoPadding(false);
    storedPrivate = Buffer.concat([cipher.update(macPrivate), cipher.final()]);
  }

  const macInput = Buffer.concat([
    sshStr(algorithm),
    sshStr(encryption),
    sshStr(options.comment),
    sshStr(publicBlob),
    sshStr(macPrivate),
  ]);
  const macHex = nodeCrypto.createHmac("sha1", macKey).update(macInput).digest("hex");
  const pubLines = wrapBase64Lines(publicBlob);
  const privLines = wrapBase64Lines(storedPrivate);

  return [
    `PuTTY-User-Key-File-2: ${algorithm}`,
    `Encryption: ${encryption}`,
    `Comment: ${options.comment}`,
    `Public-Lines: ${pubLines.length}`,
    ...pubLines,
    `Private-Lines: ${privLines.length}`,
    ...privLines,
    `Private-MAC: ${macHex}`,
    "",
  ].join("\n");
}

function buildSyntheticPpkV3Ed25519(options: { comment: string; passphrase?: string }): string {
  const kp = nodeCrypto.generateKeyPairSync("ed25519");
  const jwk = kp.privateKey.export({ format: "jwk" });
  const pub32 = Buffer.from(jwk.x!, "base64url");
  const seed32 = Buffer.from(jwk.d!, "base64url");

  const algorithm = "ssh-ed25519";
  const encryption = options.passphrase ? "aes256-cbc" : "none";
  const publicBlob = Buffer.concat([sshStr(algorithm), sshStr(pub32)]);
  const rawPrivate = sshStr(seed32);

  let macKey: Buffer = Buffer.alloc(0);
  let storedPrivate = rawPrivate;
  const kdfHeaders: string[] = [];

  if (options.passphrase) {
    const salt = Buffer.alloc(16, 0x42);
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
      message: Buffer.from(options.passphrase, "utf8"),
      nonce: salt,
      parallelism: 1,
      tagLength: 80,
      memory: 8192,
      passes: 2,
    });
    const cipherKey = derived.subarray(0, 32);
    const iv = derived.subarray(32, 48);
    macKey = derived.subarray(48, 80);

    const padLen = (16 - (rawPrivate.length % 16)) % 16;
    const padded = Buffer.concat([rawPrivate, Buffer.alloc(padLen, 0)]);
    const cipher = nodeCrypto.createCipheriv("aes-256-cbc", cipherKey, iv);
    cipher.setAutoPadding(false);
    storedPrivate = Buffer.concat([cipher.update(padded), cipher.final()]);
    const macInput = Buffer.concat([
      sshStr(algorithm),
      sshStr(encryption),
      sshStr(options.comment),
      sshStr(publicBlob),
      sshStr(padded),
    ]);
    const macHex = nodeCrypto.createHmac("sha256", macKey).update(macInput).digest("hex");

    kdfHeaders.push(
      "Key-Derivation: Argon2id",
      "Argon2-Memory: 8192",
      "Argon2-Passes: 2",
      "Argon2-Parallelism: 1",
      `Argon2-Salt: ${salt.toString("hex")}`,
    );

    const pubLines = wrapBase64Lines(publicBlob);
    const privLines = wrapBase64Lines(storedPrivate);
    return [
      `PuTTY-User-Key-File-3: ${algorithm}`,
      `Encryption: ${encryption}`,
      `Comment: ${options.comment}`,
      `Public-Lines: ${pubLines.length}`,
      ...pubLines,
      ...kdfHeaders,
      `Private-Lines: ${privLines.length}`,
      ...privLines,
      `Private-MAC: ${macHex}`,
      "",
    ].join("\n");
  }

  const macInput = Buffer.concat([
    sshStr(algorithm),
    sshStr(encryption),
    sshStr(options.comment),
    sshStr(publicBlob),
    sshStr(rawPrivate),
  ]);
  const macHex = nodeCrypto.createHmac("sha256", macKey).update(macInput).digest("hex");
  const pubLines = wrapBase64Lines(publicBlob);
  const privLines = wrapBase64Lines(storedPrivate);

  return [
    `PuTTY-User-Key-File-3: ${algorithm}`,
    `Encryption: ${encryption}`,
    `Comment: ${options.comment}`,
    `Public-Lines: ${pubLines.length}`,
    ...pubLines,
    `Private-Lines: ${privLines.length}`,
    ...privLines,
    `Private-MAC: ${macHex}`,
    "",
  ].join("\n");
}

describe("ppk converter", () => {
  it("inspects and converts unencrypted PPK v3 ssh-ed25519 keys into usable OpenSSH PEM", async () => {
    const ppk = buildSyntheticPpkV3Ed25519({ comment: "test-unencrypted" });
    expect(isPuTTYPrivateKey(ppk)).toBe(true);
    expect(isPuTTYPrivateKey("-----BEGIN OPENSSH PRIVATE KEY-----")).toBe(false);

    const info = inspectPuTTYPrivateKey(ppk);
    expect(info.version).toBe(3);
    expect(info.algorithm).toBe("ssh-ed25519");
    expect(info.encryption).toBe("none");
    expect(info.comment).toBe("test-unencrypted");

    const openSsh = await convertPuTTYPrivateKeyToOpenSsh(ppk);
    const parsed = sshUtils.parseKey(openSsh);
    if (parsed instanceof Error) throw parsed;
    expect(parsed.type).toBe("ssh-ed25519");
    expect(parsed.comment).toBe("test-unencrypted");
    const sig = parsed.sign(Buffer.from("verify-me"));
    if (sig instanceof Error) throw sig;
    expect(parsed.verify(Buffer.from("verify-me"), sig)).toBe(true);
  });

  it("decrypts Argon2id-encrypted PPK v3 ssh-ed25519 keys and rejects wrong passphrases", async () => {
    const ppk = buildSyntheticPpkV3Ed25519({
      comment: "test-encrypted",
      passphrase: "correct horse battery staple",
    });

    await expect(convertPuTTYPrivateKeyToOpenSsh(ppk)).rejects.toThrow(PuTTYKeyError);
    await expect(convertPuTTYPrivateKeyToOpenSsh(ppk, "wrong-passphrase")).rejects.toThrow(
      PuTTYKeyError,
    );

    const openSsh = await convertPuTTYPrivateKeyToOpenSsh(ppk, "correct horse battery staple");
    const parsed = sshUtils.parseKey(openSsh);
    if (parsed instanceof Error) throw parsed;
    expect(parsed.type).toBe("ssh-ed25519");
    const sig = parsed.sign(Buffer.from("roundtrip"));
    if (sig instanceof Error) throw sig;
    expect(parsed.verify(Buffer.from("roundtrip"), sig)).toBe(true);
  });

  it("rejects out-of-bounds Argon2id DoS parameters as PuTTYKeyError", async () => {
    const base = buildSyntheticPpkV3Ed25519({
      comment: "dos-check",
      passphrase: "pw",
    });

    const cases = [
      base.replace("Argon2-Memory: 8192", "Argon2-Memory: 0"),
      base.replace("Argon2-Memory: 8192", "Argon2-Memory: 999999999"),
      base.replace("Argon2-Passes: 2", "Argon2-Passes: 0"),
      base.replace("Argon2-Passes: 2", "Argon2-Passes: 999"),
      base.replace("Argon2-Parallelism: 1", "Argon2-Parallelism: 0"),
      base.replace("Argon2-Parallelism: 1", "Argon2-Parallelism: 999"),
    ];

    for (const mutated of cases) {
      await expect(convertPuTTYPrivateKeyToOpenSsh(mutated, "pw")).rejects.toThrow(PuTTYKeyError);
    }
  });

  it("preserves intentional leading and trailing spaces in Comment for MAC validity", async () => {
    const comment = "  leading-and-trailing  ";
    const ppk = buildSyntheticPpkV3Ed25519({ comment });
    const info = inspectPuTTYPrivateKey(ppk);
    expect(info.comment).toBe(comment);

    const openSsh = await convertPuTTYPrivateKeyToOpenSsh(ppk);
    const parsed = sshUtils.parseKey(openSsh);
    if (parsed instanceof Error) throw parsed;
    expect(parsed.comment).toBe(comment);
  });

  it("rejects trailing non-hex garbage, odd-length, or wrong-length Private-MAC values", async () => {
    const ppk = buildSyntheticPpkV3Ed25519({ comment: "mac-check" });
    const macMatch = /^Private-MAC: ([0-9a-f]+)$/mu.exec(ppk);
    if (!macMatch) throw new Error("Missing Private-MAC in synthetic PPK");
    const macHex = macMatch[1]!;

    const cases = [
      ppk.replace(`Private-MAC: ${macHex}`, `Private-MAC: ${macHex}zz`),
      ppk.replace(`Private-MAC: ${macHex}`, `Private-MAC: ${macHex.slice(0, -1)}`),
      ppk.replace(`Private-MAC: ${macHex}`, `Private-MAC: ${macHex.slice(0, 32)}`),
    ];

    for (const mutated of cases) {
      await expect(convertPuTTYPrivateKeyToOpenSsh(mutated)).rejects.toThrow(PuTTYKeyError);
    }
  });

  it("inspects and converts unencrypted PPK v2 ssh-ed25519 keys into usable OpenSSH PEM", async () => {
    const ppk = buildSyntheticPpkV2Ed25519({ comment: "v2-plain" });
    expect(isPuTTYPrivateKey(ppk)).toBe(true);

    const info = inspectPuTTYPrivateKey(ppk);
    expect(info.version).toBe(2);
    expect(info.algorithm).toBe("ssh-ed25519");
    expect(info.encryption).toBe("none");
    expect(info.comment).toBe("v2-plain");

    const openSsh = await convertPuTTYPrivateKeyToOpenSsh(ppk);
    const parsed = sshUtils.parseKey(openSsh);
    if (parsed instanceof Error) throw parsed;
    expect(parsed.type).toBe("ssh-ed25519");
    expect(parsed.comment).toBe("v2-plain");
    const sig = parsed.sign(Buffer.from("v2-plain-msg"));
    if (sig instanceof Error) throw sig;
    expect(parsed.verify(Buffer.from("v2-plain-msg"), sig)).toBe(true);
  });

  it("decrypts encrypted PPK v2 ssh-ed25519 keys and rejects missing or wrong passphrases", async () => {
    const ppk = buildSyntheticPpkV2Ed25519({
      comment: "v2-encrypted",
      passphrase: "v2-strong-passphrase",
    });

    await expect(convertPuTTYPrivateKeyToOpenSsh(ppk)).rejects.toThrow(PuTTYKeyError);
    await expect(convertPuTTYPrivateKeyToOpenSsh(ppk, "wrong-v2")).rejects.toThrow(PuTTYKeyError);

    const openSsh = await convertPuTTYPrivateKeyToOpenSsh(ppk, "v2-strong-passphrase");
    const parsed = sshUtils.parseKey(openSsh);
    if (parsed instanceof Error) throw parsed;
    expect(parsed.type).toBe("ssh-ed25519");
    const sig = parsed.sign(Buffer.from("v2-enc-msg"));
    if (sig instanceof Error) throw sig;
    expect(parsed.verify(Buffer.from("v2-enc-msg"), sig)).toBe(true);
  });
});
