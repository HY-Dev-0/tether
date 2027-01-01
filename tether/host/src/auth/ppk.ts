import * as nodeCrypto from "node:crypto";
import { nativeInspectPpk } from "../native/index.js";

export class PuTTYKeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PuTTYKeyError";
  }
}

export interface PuTTYKeyInfo {
  readonly version: 2 | 3;
  readonly algorithm: string;
  readonly encryption: "none" | "aes256-cbc";
  readonly comment: string;
  readonly publicBlob: Buffer;
}

interface ParsedPuTTYDocument {
  readonly info: PuTTYKeyInfo;
  readonly headers: Map<string, string>;
  readonly privateBlob: Buffer;
  readonly privateMacHex: string;
}

interface NodeArgon2Params {
  readonly message: Buffer;
  readonly nonce: Buffer;
  readonly parallelism: number;
  readonly tagLength: number;
  readonly memory: number;
  readonly passes: number;
}

type NodeArgon2Fn = (
  algorithm: "argon2d" | "argon2i" | "argon2id",
  parameters: NodeArgon2Params,
  callback: (err: Error | null, derivedKey: Buffer) => void,
) => void;

const HEADER_VERSION_RE = /^PuTTY-User-Key-File-([23]):\s*(.+)$/u;
const ZERO_IV = Buffer.alloc(16, 0);
const PPK_V2_MAC_PREFIX = Buffer.from("putty-private-key-file-mac-key", "ascii");
const MIN_ARGON2_MEMORY_KIB = 8192;
const MAX_ARGON2_MEMORY_KIB = 1_048_576;
const MIN_ARGON2_PASSES = 1;
const MAX_ARGON2_PASSES = 64;
const MIN_ARGON2_PARALLELISM = 1;
const MAX_ARGON2_PARALLELISM = 16;

function getNodeArgon2(): NodeArgon2Fn | null {
  const candidate = (nodeCrypto as unknown as { argon2?: unknown }).argon2;
  return typeof candidate === "function" ? (candidate as NodeArgon2Fn) : null;
}

function runArgon2(
  algorithm: "argon2d" | "argon2i" | "argon2id",
  params: NodeArgon2Params,
): Promise<Buffer> {
  const argon2Fn = getNodeArgon2();
  if (!argon2Fn) {
    return Promise.reject(
      new PuTTYKeyError(
        "This Node.js runtime does not support native crypto.argon2 required for encrypted PPK v3 keys; unlock the key in Pageant/ssh-agent or convert it to OpenSSH format",
      ),
    );
  }
  return new Promise((resolve, reject) => {
    try {
      argon2Fn(algorithm, params, (error, derived) => {
        if (error) {
          reject(
            error instanceof PuTTYKeyError
              ? error
              : new PuTTYKeyError(`PPK v3 Argon2 key derivation failed: ${error.message}`),
          );
          return;
        }
        resolve(derived);
      });
    } catch (error) {
      reject(
        error instanceof PuTTYKeyError
          ? error
          : new PuTTYKeyError(
              `PPK v3 Argon2 key derivation failed: ${error instanceof Error ? error.message : String(error)}`,
            ),
      );
    }
  });
}

function sshString(data: Buffer | string): Buffer {
  const bytes = Buffer.isBuffer(data) ? data : Buffer.from(data, "utf8");
  const len = Buffer.alloc(4);
  len.writeUInt32BE(bytes.length, 0);
  return Buffer.concat([len, bytes]);
}

class SshWireReader {
  private offset = 0;

  constructor(private readonly buf: Buffer) {}

  readString(): Buffer {
    if (this.offset + 4 > this.buf.length) {
      throw new PuTTYKeyError("Malformed PuTTY key blob: truncated length prefix");
    }
    const len = this.buf.readUInt32BE(this.offset);
    this.offset += 4;
    if (this.offset + len > this.buf.length) {
      throw new PuTTYKeyError("Malformed PuTTY key blob: truncated field payload");
    }
    const slice = this.buf.subarray(this.offset, this.offset + len);
    this.offset += len;
    return slice;
  }
}

export function isPuTTYPrivateKey(input: string | Buffer): boolean {
  const head = (
    typeof input === "string" ? input : input.subarray(0, 64).toString("utf8")
  ).trimStart();
  return head.startsWith("PuTTY-User-Key-File-2:") || head.startsWith("PuTTY-User-Key-File-3:");
}

function parseIntegerHeader(headers: Map<string, string>, name: string): number {
  const raw = headers.get(name);
  if (!raw || !/^\d+$/u.test(raw)) {
    throw new PuTTYKeyError(`Invalid or missing PPK header '${name}'`);
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value)) {
    throw new PuTTYKeyError(`PPK header '${name}' is out of safe integer range`);
  }
  return value;
}

function assertHeaderBounds(name: string, value: number, min: number, max: number): number {
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new PuTTYKeyError(`PPK header '${name}' (${value}) must be between ${min} and ${max}`);
  }
  return value;
}

function parseHeaderLine(line: string): { key: string; value: string } | null {
  const colon = line.indexOf(":");
  if (colon === -1) {
    return null;
  }
  const key = line.slice(0, colon).trim();
  const afterColon = line.slice(colon + 1);
  // PPK specifies a single delimiter space after ':'; preserve any intentional Comment whitespace.
  const withoutDelimiter = afterColon.startsWith(" ") ? afterColon.slice(1) : afterColon;
  const value = key === "Comment" ? withoutDelimiter : withoutDelimiter.trim();
  return { key, value };
}

function readBlockLines(
  lines: readonly string[],
  startIdx: number,
  count: number,
): {
  bytes: Buffer;
  nextIdx: number;
} {
  if (startIdx + count > lines.length) {
    throw new PuTTYKeyError("Truncated base64 section in PPK file");
  }
  const joined = lines.slice(startIdx, startIdx + count).join("");
  return { bytes: Buffer.from(joined, "base64"), nextIdx: startIdx + count };
}

function consumeHeaders(
  lines: readonly string[],
  startIdx: number,
  headers: Map<string, string>,
  stopKey: string,
): number {
  let idx = startIdx;
  while (idx < lines.length) {
    const parsed = parseHeaderLine(lines[idx]!);
    if (!parsed) break;
    headers.set(parsed.key, parsed.value);
    idx += 1;
    if (parsed.key === stopKey) break;
  }
  return idx;
}

function parsePuTTYDocument(input: string | Buffer): ParsedPuTTYDocument {
  const text = typeof input === "string" ? input : input.toString("utf8");
  const lines = text.split(/\r?\n/u);
  const firstLine = lines[0]?.trim() ?? "";
  const versionMatch = HEADER_VERSION_RE.exec(firstLine);
  if (!versionMatch) {
    throw new PuTTYKeyError("Not a supported PuTTY v2/v3 private key file");
  }
  const version: 2 | 3 = versionMatch[1] === "3" ? 3 : 2;
  const algorithm = versionMatch[2]!.trim();

  const headers = new Map<string, string>();
  let idx = consumeHeaders(lines, 1, headers, "Public-Lines");

  const encryptionRaw = headers.get("Encryption");
  if (encryptionRaw !== "none" && encryptionRaw !== "aes256-cbc") {
    throw new PuTTYKeyError(`Unsupported PPK encryption cipher: ${String(encryptionRaw)}`);
  }
  const comment = headers.get("Comment") ?? "";
  const publicLineCount = parseIntegerHeader(headers, "Public-Lines");
  const pubBlock = readBlockLines(lines, idx, publicLineCount);
  idx = consumeHeaders(lines, pubBlock.nextIdx, headers, "Private-Lines");

  const privateLineCount = parseIntegerHeader(headers, "Private-Lines");
  const privBlock = readBlockLines(lines, idx, privateLineCount);
  idx = privBlock.nextIdx;

  while (idx < lines.length) {
    const line = lines[idx]!;
    if (line.trim()) {
      const parsed = parseHeaderLine(line);
      if (parsed) {
        headers.set(parsed.key, parsed.value);
      }
    }
    idx += 1;
  }

  const privateMacHex = headers.get("Private-MAC") ?? "";
  if (!privateMacHex) {
    throw new PuTTYKeyError("PPK file is missing Private-MAC integrity tag");
  }

  validateV3KdfHeadersIfNeeded(version, encryptionRaw, headers);

  return {
    info: {
      version,
      algorithm,
      encryption: encryptionRaw,
      comment,
      publicBlob: pubBlock.bytes,
    },
    headers,
    privateBlob: privBlock.bytes,
    privateMacHex: privateMacHex.toLowerCase(),
  };
}

function validateV3KdfHeadersIfNeeded(
  version: 2 | 3,
  encryption: "none" | "aes256-cbc",
  headers: Map<string, string>,
): void {
  if (version !== 3 || encryption !== "aes256-cbc") {
    return;
  }
  const kdfRaw = headers.get("Key-Derivation");
  if (kdfRaw !== "Argon2id" && kdfRaw !== "Argon2i" && kdfRaw !== "Argon2d") {
    throw new PuTTYKeyError(`Unsupported PPK v3 key derivation: ${String(kdfRaw)}`);
  }
  assertHeaderBounds(
    "Argon2-Memory",
    parseIntegerHeader(headers, "Argon2-Memory"),
    MIN_ARGON2_MEMORY_KIB,
    MAX_ARGON2_MEMORY_KIB,
  );
  assertHeaderBounds(
    "Argon2-Passes",
    parseIntegerHeader(headers, "Argon2-Passes"),
    MIN_ARGON2_PASSES,
    MAX_ARGON2_PASSES,
  );
  assertHeaderBounds(
    "Argon2-Parallelism",
    parseIntegerHeader(headers, "Argon2-Parallelism"),
    MIN_ARGON2_PARALLELISM,
    MAX_ARGON2_PARALLELISM,
  );
  const saltHex = headers.get("Argon2-Salt") ?? "";
  if (!/^[0-9a-f]+$/iu.test(saltHex) || saltHex.length % 2 !== 0) {
    throw new PuTTYKeyError("Invalid or missing PPK v3 Argon2-Salt");
  }
}

export function inspectPuTTYPrivateKeyPureTs(input: string | Buffer): PuTTYKeyInfo {
  return parsePuTTYDocument(input).info;
}

export function inspectPuTTYPrivateKey(input: string | Buffer): PuTTYKeyInfo {
  const text = typeof input === "string" ? input : input.toString("utf8");
  const nativeRes = nativeInspectPpk(text);
  if (nativeRes) {
    if (!nativeRes.ok) {
      throw new PuTTYKeyError(nativeRes.error);
    }
    return {
      version: nativeRes.value.version,
      algorithm: nativeRes.value.algorithm,
      encryption: nativeRes.value.encryption,
      comment: nativeRes.value.comment,
      publicBlob: Buffer.from(nativeRes.value.publicBlobBase64, "base64"),
    };
  }
  return inspectPuTTYPrivateKeyPureTs(text);
}

interface DerivedKeys {
  readonly cipherKey: Buffer | null;
  readonly iv: Buffer | null;
  readonly macKey: Buffer;
}

async function deriveKeysV3(
  headers: Map<string, string>,
  encryption: "none" | "aes256-cbc",
  passphrase: string | undefined,
): Promise<DerivedKeys> {
  if (encryption === "none") {
    return { cipherKey: null, iv: null, macKey: Buffer.alloc(0) };
  }
  if (!passphrase) {
    throw new PuTTYKeyError("Encrypted PuTTY (.ppk) private key requires a passphrase");
  }
  const kdfRaw = headers.get("Key-Derivation");
  let kdf: "argon2id" | "argon2i" | "argon2d";
  if (kdfRaw === "Argon2id") kdf = "argon2id";
  else if (kdfRaw === "Argon2i") kdf = "argon2i";
  else if (kdfRaw === "Argon2d") kdf = "argon2d";
  else throw new PuTTYKeyError(`Unsupported PPK v3 key derivation: ${String(kdfRaw)}`);

  const memory = assertHeaderBounds(
    "Argon2-Memory",
    parseIntegerHeader(headers, "Argon2-Memory"),
    MIN_ARGON2_MEMORY_KIB,
    MAX_ARGON2_MEMORY_KIB,
  );
  const passes = assertHeaderBounds(
    "Argon2-Passes",
    parseIntegerHeader(headers, "Argon2-Passes"),
    MIN_ARGON2_PASSES,
    MAX_ARGON2_PASSES,
  );
  const parallelism = assertHeaderBounds(
    "Argon2-Parallelism",
    parseIntegerHeader(headers, "Argon2-Parallelism"),
    MIN_ARGON2_PARALLELISM,
    MAX_ARGON2_PARALLELISM,
  );
  const saltHex = headers.get("Argon2-Salt") ?? "";
  if (!/^[0-9a-f]+$/iu.test(saltHex) || saltHex.length % 2 !== 0) {
    throw new PuTTYKeyError("Invalid or missing PPK v3 Argon2-Salt");
  }

  const derived = await runArgon2(kdf, {
    message: Buffer.from(passphrase, "utf8"),
    nonce: Buffer.from(saltHex, "hex"),
    parallelism,
    tagLength: 80,
    memory,
    passes,
  });

  return {
    cipherKey: derived.subarray(0, 32),
    iv: derived.subarray(32, 48),
    macKey: derived.subarray(48, 80),
  };
}

function deriveKeysV2(
  encryption: "none" | "aes256-cbc",
  passphrase: string | undefined,
): DerivedKeys {
  if (encryption === "none") {
    return {
      cipherKey: null,
      iv: null,
      macKey: nodeCrypto.createHash("sha1").update(PPK_V2_MAC_PREFIX).digest(),
    };
  }
  if (!passphrase) {
    throw new PuTTYKeyError("Encrypted PuTTY (.ppk) private key requires a passphrase");
  }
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
  const macKey = nodeCrypto.createHash("sha1").update(PPK_V2_MAC_PREFIX).update(passBuf).digest();

  return {
    cipherKey: Buffer.concat([part1, part2.subarray(0, 12)]),
    iv: ZERO_IV,
    macKey,
  };
}

function decryptPrivateBlob(
  privateBlob: Buffer,
  cipherKey: Buffer | null,
  iv: Buffer | null,
): Buffer {
  if (!cipherKey || !iv) {
    return privateBlob;
  }
  if (privateBlob.length % 16 !== 0) {
    throw new PuTTYKeyError("Encrypted PPK private blob length is not a multiple of 16 bytes");
  }
  const decipher = nodeCrypto.createDecipheriv("aes-256-cbc", cipherKey, iv);
  decipher.setAutoPadding(false);
  return Buffer.concat([decipher.update(privateBlob), decipher.final()]);
}

function verifyPrivateMac(
  doc: ParsedPuTTYDocument,
  decryptedPrivate: Buffer,
  macKey: Buffer,
): void {
  const macInput = Buffer.concat([
    sshString(doc.info.algorithm),
    sshString(doc.info.encryption),
    sshString(doc.info.comment),
    sshString(doc.info.publicBlob),
    sshString(decryptedPrivate),
  ]);
  const hashAlgo = doc.info.version === 3 ? "sha256" : "sha1";
  const expectedHexLen = hashAlgo === "sha256" ? 64 : 40;
  if (!/^[0-9a-f]+$/iu.test(doc.privateMacHex) || doc.privateMacHex.length !== expectedHexLen) {
    throw new PuTTYKeyError("PPK file contains malformed Private-MAC integrity tag");
  }
  const expectedMac = nodeCrypto.createHmac(hashAlgo, macKey).update(macInput).digest();
  const actualMac = Buffer.from(doc.privateMacHex, "hex");
  if (
    expectedMac.length !== actualMac.length ||
    !nodeCrypto.timingSafeEqual(expectedMac, actualMac)
  ) {
    throw new PuTTYKeyError("PPK integrity check failed (wrong passphrase or corrupted key)");
  }
}

function buildOpenSshPrivateSection(
  algorithm: string,
  publicBlob: Buffer,
  decryptedPrivate: Buffer,
): Buffer {
  const pubReader = new SshWireReader(publicBlob);
  const privReader = new SshWireReader(decryptedPrivate);
  const pubAlgo = pubReader.readString().toString("utf8");
  if (pubAlgo !== algorithm) {
    throw new PuTTYKeyError(`PPK algorithm mismatch: header=${algorithm}, publicBlob=${pubAlgo}`);
  }

  if (algorithm === "ssh-ed25519") {
    const pubKey = pubReader.readString();
    const privSeed = privReader.readString();
    return Buffer.concat([
      sshString(algorithm),
      sshString(pubKey),
      sshString(Buffer.concat([privSeed, pubKey])),
    ]);
  }

  if (algorithm === "ssh-rsa") {
    const e = pubReader.readString();
    const n = pubReader.readString();
    const d = privReader.readString();
    const p = privReader.readString();
    const q = privReader.readString();
    const iqmp = privReader.readString();
    return Buffer.concat([
      sshString(algorithm),
      sshString(n),
      sshString(e),
      sshString(d),
      sshString(iqmp),
      sshString(p),
      sshString(q),
    ]);
  }

  if (
    algorithm === "ecdsa-sha2-nistp256" ||
    algorithm === "ecdsa-sha2-nistp384" ||
    algorithm === "ecdsa-sha2-nistp521"
  ) {
    const curveName = pubReader.readString();
    const qPoint = pubReader.readString();
    const d = privReader.readString();
    return Buffer.concat([
      sshString(algorithm),
      sshString(curveName),
      sshString(qPoint),
      sshString(d),
    ]);
  }

  throw new PuTTYKeyError(`Unsupported PPK key algorithm for OpenSSH conversion: ${algorithm}`);
}

function wrapOpenSshPem(publicBlob: Buffer, privateKeySection: Buffer, comment: string): string {
  const check = nodeCrypto.randomBytes(4);
  let inner = Buffer.concat([check, check, privateKeySection, sshString(comment)]);
  const padLen = (8 - (inner.length % 8)) % 8;
  const pad = Buffer.alloc(padLen);
  for (let i = 0; i < padLen; i += 1) {
    pad[i] = i + 1;
  }
  inner = Buffer.concat([inner, pad]);

  const keyCount = Buffer.alloc(4);
  keyCount.writeUInt32BE(1, 0);
  const full = Buffer.concat([
    Buffer.from("openssh-key-v1\0", "ascii"),
    sshString("none"),
    sshString("none"),
    sshString(Buffer.alloc(0)),
    keyCount,
    sshString(publicBlob),
    sshString(inner),
  ]);
  const b64Lines = full.toString("base64").match(/.{1,70}/gu) ?? [];
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${b64Lines.join("\n")}\n-----END OPENSSH PRIVATE KEY-----\n`;
}

export async function convertPuTTYPrivateKeyToOpenSsh(
  input: string | Buffer,
  passphrase?: string,
): Promise<string> {
  const doc = parsePuTTYDocument(input);
  const keys =
    doc.info.version === 3
      ? await deriveKeysV3(doc.headers, doc.info.encryption, passphrase)
      : deriveKeysV2(doc.info.encryption, passphrase);
  const decryptedPrivate = decryptPrivateBlob(doc.privateBlob, keys.cipherKey, keys.iv);
  verifyPrivateMac(doc, decryptedPrivate, keys.macKey);
  const privateSection = buildOpenSshPrivateSection(
    doc.info.algorithm,
    doc.info.publicBlob,
    decryptedPrivate,
  );
  return wrapOpenSshPem(doc.info.publicBlob, privateSection, doc.info.comment);
}
