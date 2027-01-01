import { nativeParseBastionTarget } from "../native/index.js";

export const DEFAULT_SSH_PORT = 22;

export interface SshBastionTarget {
  readonly host: string;
  readonly port: number;
  readonly username: string;
}

export interface SshBastionTargetInput {
  readonly target: string;
  readonly username?: string;
  readonly port?: number;
}

export class SshTargetParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SshTargetParseError";
  }
}

function hasControlOrSpace(value: string): boolean {
  if (/\s/u.test(value)) return true;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function validatePort(value: string | number): number {
  const port = typeof value === "number" ? value : Number(value);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new SshTargetParseError(`SSH port must be an integer between 1 and 65535: ${value}`);
  }
  return port;
}

function validateUsername(username: string): string {
  const trimmed = username.trim();
  if (!trimmed) {
    throw new SshTargetParseError("SSH username is required");
  }
  if (hasControlOrSpace(trimmed) || trimmed.startsWith("-")) {
    throw new SshTargetParseError(`SSH username is invalid: ${trimmed}`);
  }
  return trimmed;
}

function validateHost(host: string): string {
  const trimmed = host.trim();
  if (!trimmed) {
    throw new SshTargetParseError("SSH host is required");
  }
  if (hasControlOrSpace(trimmed) || trimmed.startsWith("-")) {
    throw new SshTargetParseError(`SSH host is invalid: ${trimmed}`);
  }
  return trimmed;
}

function splitHostAndPort(authorityHost: string): { host: string; port?: number } {
  const trimmed = authorityHost.trim();
  if (!trimmed) {
    throw new SshTargetParseError("SSH host is required");
  }

  if (trimmed.startsWith("[")) {
    const closeBracket = trimmed.indexOf("]");
    if (closeBracket === -1) {
      throw new SshTargetParseError(`Unclosed IPv6 host literal: ${trimmed}`);
    }
    const host = validateHost(trimmed.slice(1, closeBracket));
    const remainder = trimmed.slice(closeBracket + 1);
    if (!remainder) {
      return { host };
    }
    if (!remainder.startsWith(":")) {
      throw new SshTargetParseError(`Invalid suffix after IPv6 host: ${trimmed}`);
    }
    const rawPort = remainder.slice(1);
    if (!/^\d+$/u.test(rawPort)) {
      throw new SshTargetParseError(`Invalid SSH port: ${rawPort}`);
    }
    return { host, port: validatePort(rawPort) };
  }

  const firstColon = trimmed.indexOf(":");
  const lastColon = trimmed.lastIndexOf(":");
  if (firstColon !== -1 && firstColon !== lastColon) {
    // Raw unbracketed IPv6 literal without port.
    return { host: validateHost(trimmed) };
  }
  if (firstColon !== -1) {
    const host = validateHost(trimmed.slice(0, firstColon));
    const rawPort = trimmed.slice(firstColon + 1);
    if (!/^\d+$/u.test(rawPort)) {
      throw new SshTargetParseError(`Invalid SSH port: ${rawPort}`);
    }
    return { host, port: validatePort(rawPort) };
  }

  return { host: validateHost(trimmed) };
}

function stripSshScheme(raw: string): { authority: string; isUri: boolean } {
  const schemeMatch = /^([a-z][a-z0-9+.-]*):\/\//iu.exec(raw);
  if (!schemeMatch) {
    return { authority: raw, isUri: false };
  }
  const scheme = schemeMatch[1]!.toLowerCase();
  if (scheme !== "ssh") {
    throw new SshTargetParseError(`Unsupported SSH URI scheme: ${scheme}://`);
  }
  const withoutScheme = raw.slice(schemeMatch[0].length);
  if (withoutScheme.includes("#")) {
    throw new SshTargetParseError("SSH URI does not support fragments");
  }
  const queryIndex = withoutScheme.indexOf("?");
  if (queryIndex !== -1) {
    throw new SshTargetParseError("SSH bastion target URI does not support query parameters");
  }
  const slashIndex = withoutScheme.indexOf("/");
  if (slashIndex !== -1) {
    const pathPart = withoutScheme.slice(slashIndex);
    if (pathPart !== "/") {
      throw new SshTargetParseError(`SSH URI must not include a path: ${pathPart}`);
    }
    return { authority: withoutScheme.slice(0, slashIndex), isUri: true };
  }
  return { authority: withoutScheme, isUri: true };
}

function decodeUriUsername(rawUser: string): string {
  try {
    return decodeURIComponent(rawUser);
  } catch {
    throw new SshTargetParseError("Invalid percent-encoding in SSH username: URI malformed");
  }
}

export function parseSshBastionTargetPureTs(
  input: string | SshBastionTargetInput,
): SshBastionTarget {
  const rawTarget = (typeof input === "string" ? input : input.target).trim();
  const explicitUsername = typeof input === "string" ? undefined : input.username;
  const explicitPort = typeof input === "string" ? undefined : input.port;

  if (!rawTarget) {
    throw new SshTargetParseError("SSH target is required");
  }
  if (hasControlOrSpace(rawTarget)) {
    throw new SshTargetParseError("SSH target must not contain whitespace or control characters");
  }

  const { authority, isUri } = stripSshScheme(rawTarget);
  if (!authority) {
    throw new SshTargetParseError("SSH target is required");
  }

  const lastAt = authority.lastIndexOf("@");
  let rawUser: string | undefined;
  let hostPart: string;
  if (lastAt === -1) {
    rawUser = explicitUsername;
    hostPart = authority;
  } else {
    const parsedUser = authority.slice(0, lastAt);
    rawUser = isUri ? decodeUriUsername(parsedUser) : parsedUser;
    hostPart = authority.slice(lastAt + 1);
  }

  if (rawUser === undefined) {
    throw new SshTargetParseError("SSH username is required");
  }

  const username = validateUsername(rawUser);
  const { host, port: targetPort } = splitHostAndPort(hostPart);
  const port =
    explicitPort !== undefined ? validatePort(explicitPort) : (targetPort ?? DEFAULT_SSH_PORT);

  return { host, port, username };
}

export function parseSshBastionTarget(input: string | SshBastionTargetInput): SshBastionTarget {
  const reqTarget = typeof input === "string" ? input : input.target;
  const reqUsername = typeof input === "string" ? undefined : input.username;
  const rawPort = typeof input === "string" ? undefined : input.port;
  const serializedPort =
    rawPort !== undefined && !Number.isFinite(rawPort) ? String(rawPort) : rawPort;
  const nativeRes = nativeParseBastionTarget({
    target: reqTarget,
    ...(reqUsername !== undefined ? { username: reqUsername } : {}),
    ...(serializedPort !== undefined ? { port: serializedPort } : {}),
  });
  if (nativeRes) {
    if (!nativeRes.ok) {
      throw new SshTargetParseError(nativeRes.error);
    }
    return nativeRes.value;
  }
  return parseSshBastionTargetPureTs(input);
}

export function formatSshBastionTarget(target: SshBastionTarget): string {
  const username = validateUsername(target.username);
  const host = validateHost(target.host);
  const port = validatePort(target.port);
  const formattedHost = host.includes(":") ? `[${host}]` : host;
  return port === DEFAULT_SSH_PORT
    ? `${username}@${formattedHost}`
    : `${username}@${formattedHost}:${port}`;
}
