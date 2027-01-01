import { describe, expect, it } from "vitest";
import { formatSshBastionTarget, parseSshBastionTarget, SshTargetParseError } from "./target.js";

describe("parseSshBastionTarget", () => {
  it("parses raw compound bastion username targets", () => {
    expect(parseSshBastionTarget("heyang@ubuntu@198.51.100.10")).toEqual({
      username: "heyang@ubuntu",
      host: "198.51.100.10",
      port: 22,
    });
    expect(parseSshBastionTarget("heyang@ubuntu@198.51.100.10:2222")).toEqual({
      username: "heyang@ubuntu",
      host: "198.51.100.10",
      port: 2222,
    });
    expect(parseSshBastionTarget("heyang@ubuntu@192.0.2.8@198.51.100.10:2222")).toEqual({
      username: "heyang@ubuntu@192.0.2.8",
      host: "198.51.100.10",
      port: 2222,
    });
  });

  it("parses bracketed IPv6 hosts with compound usernames", () => {
    expect(parseSshBastionTarget("heyang@ubuntu@[::1]:2222")).toEqual({
      username: "heyang@ubuntu",
      host: "::1",
      port: 2222,
    });
    expect(parseSshBastionTarget("heyang@ubuntu@[::1]")).toEqual({
      username: "heyang@ubuntu",
      host: "::1",
      port: 22,
    });
  });

  it("parses ssh:// URIs with raw @ and percent-encoded %40 usernames", () => {
    expect(parseSshBastionTarget("ssh://heyang@ubuntu@198.51.100.10:2222")).toEqual({
      username: "heyang@ubuntu",
      host: "198.51.100.10",
      port: 2222,
    });
    expect(parseSshBastionTarget("ssh://heyang%40ubuntu@198.51.100.10:2222/")).toEqual({
      username: "heyang@ubuntu",
      host: "198.51.100.10",
      port: 2222,
    });
  });

  it("accepts structured object input with host-only target", () => {
    expect(
      parseSshBastionTarget({
        target: "198.51.100.10",
        username: "heyang@ubuntu",
        port: 2222,
      }),
    ).toEqual({
      username: "heyang@ubuntu",
      host: "198.51.100.10",
      port: 2222,
    });
  });

  it("rejects invalid targets, ports, schemes, and option injection", () => {
    const invalidInputs = [
      "",
      "198.51.100.10",
      "@198.51.100.10",
      "heyang@ubuntu@",
      "heyang@ubuntu@198.51.100.10:0",
      "heyang@ubuntu@198.51.100.10:70000",
      "heyang@ubuntu@198.51.100.10:abc",
      "-oProxyCommand=evil@198.51.100.10",
      "heyang@-oProxyCommand=evil",
      "http://heyang@ubuntu@198.51.100.10",
      "ssh://heyang@ubuntu@198.51.100.10/extra",
      "ssh://heyang@ubuntu@198.51.100.10#frag",
      "ssh://heyang@ubuntu@198.51.100.10?foo=bar",
      "heyang@ubuntu@198.51.100.10 extra",
    ];
    for (const invalid of invalidInputs) {
      expect(() => parseSshBastionTarget(invalid), invalid).toThrow(SshTargetParseError);
    }
  });

  it("formats targets back to canonical strings", () => {
    expect(
      formatSshBastionTarget({
        username: "heyang@ubuntu",
        host: "198.51.100.10",
        port: 22,
      }),
    ).toBe("heyang@ubuntu@198.51.100.10");
    expect(
      formatSshBastionTarget({
        username: "heyang@ubuntu",
        host: "::1",
        port: 2222,
      }),
    ).toBe("heyang@ubuntu@[::1]:2222");
  });
});
