import { describe, expect, it } from "vitest";
import {
  computeTotpAt,
  decodeBase32,
  encodeBase32,
  formatOtpAuthUri,
  fromCanonicalTotpRecord,
  parseOtpMigrationUri,
  parseTotpInput,
  toCanonicalTotpRecord,
  TotpDispenser,
  TotpError,
} from "./totp.js";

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
  const encoded = encodeURIComponent(Buffer.concat(parts).toString("base64"));
  return `otpauth-migration://offline?data=${encoded}`;
}

const RFC6238_SHA1_SECRET = Buffer.from("12345678901234567890", "ascii");
const RFC6238_SHA256_SECRET = Buffer.from("12345678901234567890123456789012", "ascii");
const RFC6238_SHA512_SECRET = Buffer.from(
  "1234567890123456789012345678901234567890123456789012345678901234",
  "ascii",
);

describe("totp", () => {
  it("matches official RFC 6238 Appendix B test vectors", () => {
    const cases = [
      { algorithm: "SHA1" as const, secret: RFC6238_SHA1_SECRET, tMs: 59_000, code: "94287082" },
      {
        algorithm: "SHA256" as const,
        secret: RFC6238_SHA256_SECRET,
        tMs: 59_000,
        code: "46119246",
      },
      {
        algorithm: "SHA512" as const,
        secret: RFC6238_SHA512_SECRET,
        tMs: 59_000,
        code: "90693936",
      },
      {
        algorithm: "SHA1" as const,
        secret: RFC6238_SHA1_SECRET,
        tMs: 1_111_111_109_000,
        code: "07081804",
      },
      {
        algorithm: "SHA256" as const,
        secret: RFC6238_SHA256_SECRET,
        tMs: 1_111_111_109_000,
        code: "68084774",
      },
      {
        algorithm: "SHA512" as const,
        secret: RFC6238_SHA512_SECRET,
        tMs: 1_111_111_109_000,
        code: "25091201",
      },
      {
        algorithm: "SHA1" as const,
        secret: RFC6238_SHA1_SECRET,
        tMs: 2_000_000_000_000,
        code: "69279037",
      },
      {
        algorithm: "SHA256" as const,
        secret: RFC6238_SHA256_SECRET,
        tMs: 2_000_000_000_000,
        code: "90698825",
      },
      {
        algorithm: "SHA512" as const,
        secret: RFC6238_SHA512_SECRET,
        tMs: 2_000_000_000_000,
        code: "38618901",
      },
    ];

    for (const vector of cases) {
      const result = computeTotpAt(
        {
          secret: vector.secret,
          algorithm: vector.algorithm,
          digits: 8,
          periodSeconds: 30,
        },
        vector.tMs,
      );
      expect(result.code, `${vector.algorithm}@${vector.tMs}`).toBe(vector.code);
    }
  });

  it("decodes Base32 secrets ignoring spaces, hyphens, case, and padding", () => {
    expect(Buffer.from(decodeBase32("gezd-gnbv gy3t qojq===")).toString("ascii")).toBe(
      "1234567890",
    );
    expect(() => decodeBase32("NOT!BASE32")).toThrow(TotpError);
    expect(() => decodeBase32("   ")).toThrow(TotpError);
  });

  it("parses otpauth://totp URLs and bare Base32 secrets while rejecting hotp", () => {
    const parsedUrl = parseTotpInput(
      "otpauth://totp/Bastion:heyang%40ubuntu?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Bastion&algorithm=SHA256&digits=8&period=30",
    );
    expect(parsedUrl.algorithm).toBe("SHA256");
    expect(parsedUrl.digits).toBe(8);
    expect(parsedUrl.periodSeconds).toBe(30);
    expect(parsedUrl.issuer).toBe("Bastion");
    expect(parsedUrl.label).toBe("Bastion:heyang@ubuntu");
    expect(Buffer.from(parsedUrl.secret).toString("ascii")).toBe("12345678901234567890");

    const parsedBare = parseTotpInput("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    expect(parsedBare.algorithm).toBe("SHA1");
    expect(parsedBare.digits).toBe(6);
    expect(parsedBare.periodSeconds).toBe(30);

    expect(() => parseTotpInput("otpauth://hotp/Test?secret=GEZDGNBVGY3TQOJQ&counter=1")).toThrow(
      TotpError,
    );
  });

  it("decodes Google Authenticator otpauth-migration URIs and supports accountHint", () => {
    const singleUri = buildMigrationUri([
      { secret: RFC6238_SHA1_SECRET, name: "testuser", issuer: "JumpServer" },
    ]);
    const parsed = parseTotpInput(singleUri);
    expect(parsed.algorithm).toBe("SHA1");
    expect(parsed.digits).toBe(6);
    expect(parsed.periodSeconds).toBe(30);
    expect(parsed.issuer).toBe("JumpServer");
    expect(parsed.label).toBe("JumpServer:testuser");
    expect(encodeBase32(parsed.secret)).toBe("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    expect(computeTotpAt(parsed, 59_000).code).toBe("287082");

    const multiUri = buildMigrationUri([
      { secret: RFC6238_SHA1_SECRET, name: "alice", issuer: "CorpBastion" },
      { secret: RFC6238_SHA256_SECRET, name: "bob", issuer: "OtherApp", algorithm: 2, digits: 2 },
    ]);
    expect(parseOtpMigrationUri(multiUri)).toHaveLength(2);
    expect(parseTotpInput(multiUri, { accountHint: "alice" }).issuer).toBe("CorpBastion");
    expect(parseTotpInput(multiUri, { accountHint: "OtherApp" }).algorithm).toBe("SHA256");
    expect(() => parseTotpInput(multiUri)).toThrow(TotpError);

    const hotpUri = buildMigrationUri([
      { secret: RFC6238_SHA1_SECRET, name: "old", issuer: "Legacy", type: 1 },
    ]);
    expect(() => parseTotpInput(hotpUri)).toThrow(TotpError);

    const md5Uri = buildMigrationUri([
      { secret: RFC6238_SHA1_SECRET, name: "bad", issuer: "Legacy", algorithm: 4 },
    ]);
    expect(() => parseTotpInput(md5Uri)).toThrow(TotpError);
  });

  it("waits past window boundaries and prevents replaying the same counter", async () => {
    const config = {
      secret: RFC6238_SHA1_SECRET,
      algorithm: "SHA1" as const,
      digits: 6 as const,
      periodSeconds: 30,
    };

    let clockMs = 29_100;
    const sleeps: number[] = [];
    const boundaryDispenser = new TotpDispenser(config, {
      now: () => clockMs,
      sleep: async (ms) => {
        sleeps.push(ms);
        clockMs += ms;
      },
      minRemainingMs: 1500,
    });

    const first = await boundaryDispenser.nextFreshCode();
    expect(sleeps).toEqual([900]);
    expect(first.counter).toBe(1);
    expect(first.remainingMs).toBe(30_000);

    let replayClockMs = 10_000;
    const replaySleeps: number[] = [];
    const replayDispenser = new TotpDispenser(config, {
      now: () => replayClockMs,
      sleep: async (ms) => {
        replaySleeps.push(ms);
        replayClockMs += ms;
      },
      minRemainingMs: 1500,
    });

    const code1 = await replayDispenser.nextFreshCode();
    replayClockMs = 10_500;
    const code2 = await replayDispenser.nextFreshCode();
    expect(code1.counter).toBe(0);
    expect(code2.counter).toBe(1);
    expect(replaySleeps).toEqual([19_500]);
  });

  it("roundtrips canonical TOTP records and formats standard otpauth:// URIs", () => {
    const migrationUri = buildMigrationUri([
      { secret: Buffer.from("OTHER_SECRET_9999999", "ascii"), name: "other", issuer: "OtherApp" },
      {
        secret: RFC6238_SHA256_SECRET,
        name: "heyang",
        issuer: "JumpServer",
        algorithm: 2,
        digits: 2,
      },
    ]);
    const picked = parseTotpInput(migrationUri, { accountHint: "JumpServer" });
    const canonical = toCanonicalTotpRecord(picked);
    expect(canonical.algorithm).toBe("SHA256");
    expect(canonical.digits).toBe(8);
    expect(canonical.issuer).toBe("JumpServer");
    expect(canonical.label).toBe("JumpServer:heyang");

    const uri = formatOtpAuthUri(canonical);
    expect(uri.startsWith("otpauth://totp/JumpServer:heyang?")).toBe(true);
    expect(uri.includes("otpauth-migration")).toBe(false);
    expect(uri.includes("OTHER_SECRET")).toBe(false);

    const restored = fromCanonicalTotpRecord(canonical);
    const reparsed = parseTotpInput(uri);
    expect(computeTotpAt(reparsed, 2_000_000_000_000)).toEqual(
      computeTotpAt(restored, 2_000_000_000_000),
    );
  });

  it("decodes unencoded '+' in otpauth-migration data query parameter", () => {
    // Pick deterministic payload bytes whose standard Base64 includes '+'.
    const secret = Buffer.from([
      0x01, 0x02, 0xfb, 0xef, 0xbe, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
      0x0d,
    ]);
    const inner = Buffer.concat([
      encodeBytesField(1, secret),
      encodeBytesField(2, Buffer.from("user+plus", "utf8")),
      encodeBytesField(3, Buffer.from("Issuer?", "utf8")),
      encodeVarintField(4, 1),
      encodeVarintField(5, 1),
      encodeVarintField(6, 2),
    ]);
    const rawBase64 = encodeBytesField(1, inner).toString("base64");
    expect(rawBase64).toContain("+");

    const unencodedUri = `otpauth-migration://offline?data=${rawBase64}`;
    const parsed = parseOtpMigrationUri(unencodedUri);
    expect(parsed).toHaveLength(1);
    expect(Buffer.from(parsed[0]!.secret)).toEqual(secret);
    expect(parsed[0]!.issuer).toBe("Issuer?");
    expect(parsed[0]!.label).toBe("Issuer?:user+plus");
  });

  it("does not leak other accounts' labels or issuers in multi-account migration errors", () => {
    const multiUri = buildMigrationUri([
      { secret: RFC6238_SHA1_SECRET, name: "alice-secret-acct", issuer: "PrivateBank" },
      { secret: RFC6238_SHA256_SECRET, name: "bob-other-acct", issuer: "SecretCorp", algorithm: 2 },
    ]);

    let caught: unknown;
    try {
      parseTotpInput(multiUri);
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(TotpError);
    const message = (caught as Error).message;
    expect(message).not.toContain("alice-secret-acct");
    expect(message).not.toContain("PrivateBank");
    expect(message).not.toContain("bob-other-acct");
    expect(message).not.toContain("SecretCorp");
  });

  it("throws TotpError rather than raw URIError on malformed percent-escape in otpauth pathname", () => {
    expect(() =>
      parseTotpInput("otpauth://totp/Broken%ZZLabel?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
    ).toThrow(TotpError);
    expect(() => parseTotpInput("otpauth-migration://offline?data=abc%ZZ")).toThrow(TotpError);
  });

  it("does not echo secret or migration data in URL parse errors", () => {
    const cases: Array<{ fn: () => unknown; expected: string; needles: string[] }> = [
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
    for (const item of cases) {
      let caught: unknown;
      try {
        item.fn();
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(TotpError);
      const err = caught as TotpError & { cause?: unknown };
      expect(err.message).toBe(item.expected);
      expect(err.cause).toBeUndefined();
      for (const needle of item.needles) {
        expect(err.message).not.toContain(needle);
      }
    }
  });

  it("serializes concurrent nextFreshCode calls into distinct sequential counters (MF-3)", async () => {
    let clockMs = 10_000;
    const config = {
      secret: RFC6238_SHA1_SECRET,
      algorithm: "SHA1" as const,
      digits: 6 as const,
      periodSeconds: 30,
    };
    const dispenser = new TotpDispenser(config, {
      now: () => clockMs,
      sleep: async (ms) => {
        await new Promise((r) => setTimeout(r, 5));
        clockMs += ms;
      },
      minRemainingMs: 1500,
    });

    const results = await Promise.all([
      dispenser.nextFreshCode(),
      dispenser.nextFreshCode(),
      dispenser.nextFreshCode(),
    ]);
    expect(results.map((r) => r.counter)).toEqual([0, 1, 2]);
  });

  it("supports acquirePreConnectLease with consume, release rollback, multi-prompt advance, and AbortSignal (MF-3)", async () => {
    let clockMs = 10_000;
    const sleeps: number[] = [];
    const config = {
      secret: RFC6238_SHA1_SECRET,
      algorithm: "SHA1" as const,
      digits: 6 as const,
      periodSeconds: 30,
    };
    const dispenser = new TotpDispenser(config, {
      now: () => clockMs,
      sleep: async (ms) => {
        sleeps.push(ms);
        clockMs += ms;
      },
      minRemainingMs: 1500,
    });

    const lease1 = await dispenser.acquirePreConnectLease();
    expect(lease1.snapshot.counter).toBe(0);
    // Releasing before consume rolls back the counter so the next caller reuses window 0.
    lease1.release();

    const lease2 = await dispenser.acquirePreConnectLease();
    expect(lease2.snapshot.counter).toBe(0);
    expect(sleeps).toEqual([]);
    const used = await lease2.consume();
    expect(used.counter).toBe(0);
    expect(used.code).toBe(lease2.snapshot.code);
    // Second consume on same lease advances to window 1.
    const nextPrompt = await lease2.consume();
    expect(nextPrompt.counter).toBe(1);
    // Release after consume keeps counters consumed.
    lease2.release();

    // Aborting while sleeping rejects promptly.
    const ac = new AbortController();
    const slowDispenser = new TotpDispenser(config, {
      now: () => 10_000,
      sleep: () => new Promise<void>(() => {}),
      minRemainingMs: 1500,
    });
    await slowDispenser.nextFreshCode();
    const pending = slowDispenser.acquirePreConnectLease(ac.signal);
    setTimeout(() => ac.abort(new Error("cancelled")), 15);
    await expect(pending).rejects.toThrow();
  });
});
