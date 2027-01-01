import { createHash, timingSafeEqual } from "node:crypto";
import { readFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import ssh2, {
  type AgentAuthMethod,
  type AnyAuthMethod,
  type AuthenticationType,
  type BaseAgent as SshBaseAgent,
  type Client as SshClient,
  type ClientChannel,
  type IdentityCallback,
  type KeyboardInteractiveAuthMethod,
  type KeyboardInteractiveCallback,
  type ParsedKey,
  type PasswordAuthMethod,
  type Prompt,
  type PublicKeyAuthMethod,
  type PublicKeyEntry,
  type SFTPWrapper,
  type SignCallback,
  type SigningRequestOptions,
} from "ssh2";
import {
  convertPuTTYPrivateKeyToOpenSsh,
  inspectPuTTYPrivateKey,
  isPuTTYPrivateKey,
  PuTTYKeyError,
} from "../auth/ppk.js";
import type { SshBastionTarget } from "../auth/target.js";
import type { TotpDispenser, TotpPreConnectLease, TotpSnapshot } from "../auth/totp.js";

const { BaseAgent, Client, createAgent, utils: sshUtils } = ssh2;

export type SshAuthMethodName = "publickey" | "agent" | "password" | "keyboard-interactive";

export interface SshAuthStep {
  readonly method: SshAuthMethodName;
  readonly outcome: "attempted" | "partial_success" | "prompted" | "failed" | "accepted";
  readonly detail?: string;
}

export interface SshConnectOptions {
  readonly target: SshBastionTarget;
  readonly privateKey?: Buffer | string;
  readonly passphrase?: string;
  readonly useAgent?: boolean;
  readonly agent?: SshBaseAgent | string;
  readonly agentPath?: string;
  readonly password?: string;
  readonly passwordAppendOtp?: boolean;
  readonly totpDispenser?: TotpDispenser;
  readonly expectedHostKeyFingerprintSha256?: string;
  readonly onVerifyHostKey?: (fingerprintSha256: string, hostKeyBlob: Buffer) => boolean;
  readonly keepaliveIntervalMs?: number;
  readonly keepaliveCountMax?: number;
  readonly readyTimeoutMs?: number;
  readonly disableCompression?: boolean;
  readonly signal?: AbortSignal;
}

export interface SshExecOptions {
  readonly env?: Record<string, string>;
  readonly maxOutputBytes?: number;
  readonly timeoutMs?: number;
}

export interface SshExecResult {
  readonly stdout: string;
  readonly stdoutBytes: Buffer;
  readonly stderr: string;
  readonly exitCode: number | null;
  readonly signal: string | null;
  readonly truncated: boolean;
}

export interface SshShellPtyOptions {
  readonly cols?: number;
  readonly rows?: number;
  readonly term?: string;
  readonly env?: Record<string, string>;
}

export interface SshReverseForwardHandle {
  readonly bindHost: string;
  readonly port: number;
  close(): Promise<void>;
}

const DEFAULT_KEEPALIVE_INTERVAL_MS = 15_000;
const DEFAULT_KEEPALIVE_COUNT_MAX = 3;
const DEFAULT_READY_TIMEOUT_MS = 20_000;
const DEFAULT_MAX_OUTPUT_BYTES = 1024 * 1024;
const MAX_PARTIAL_SUCCESS_ROUNDS = 4;
const MAX_TOTAL_AUTH_ATTEMPTS = 16;
const UNFORWARD_TIMEOUT_MS = 1500;

const OTP_PROMPT_RE =
  /otp|totp|mfa|2fa|one[- ]?time|verification|google\s*auth|auth(?:enticator)?\s*code|two[- ]?factor|passcode|token|\bcode\b|\bpin\b|动态|口令|验证码|二次/iu;
const PASSWORD_PROMPT_RE = /password|passphrase|passwd|密码/iu;

function computeHostKeyFingerprintSha256(hostKeyBlob: Buffer): string {
  const digest = createHash("sha256").update(hostKeyBlob).digest("base64").replace(/=+$/u, "");
  return `SHA256:${digest}`;
}

function normalizeWindowsIdentityAgent(raw: string): string {
  const unquoted = raw.trim().replace(/^"(.*)"$/u, "$1");
  if (!unquoted) return "";
  if (unquoted.startsWith("//./pipe/")) {
    return unquoted.replaceAll("/", "\\");
  }
  return unquoted;
}

async function readIdentityAgentFromConfig(filePath: string): Promise<string | null> {
  let content: string;
  try {
    content = await readFile(filePath, "utf8");
  } catch {
    return null;
  }
  for (const line of content.split(/\r?\n/u)) {
    const match = /^\s*IdentityAgent\s+(.+?)\s*$/iu.exec(line);
    if (!match) continue;
    const rawValue = match[1]!;
    if (rawValue.toLowerCase() === "none") continue;
    const normalized =
      process.platform === "win32" ? normalizeWindowsIdentityAgent(rawValue) : rawValue.trim();
    if (normalized) return normalized;
  }
  return null;
}

export async function discoverDefaultSshAgentPath(): Promise<string | null> {
  const envSock = process.env.SSH_AUTH_SOCK?.trim();
  if (envSock) return envSock;

  if (process.platform === "win32") {
    const sshDir = path.join(os.homedir(), ".ssh");
    const fromPageant = await readIdentityAgentFromConfig(path.join(sshDir, "pageant.conf"));
    if (fromPageant) return fromPageant;
    const fromConfig = await readIdentityAgentFromConfig(path.join(sshDir, "config"));
    if (fromConfig) return fromConfig;
    return "\\\\.\\pipe\\openssh-ssh-agent";
  }

  return null;
}

type AgentIdentity = string | Buffer | ParsedKey | PublicKeyEntry;

class SingleKeyAgent extends BaseAgent {
  constructor(
    private readonly backingAgent: SshBaseAgent,
    private readonly identity: AgentIdentity,
  ) {
    super();
  }

  override getIdentities(cb: IdentityCallback): void {
    cb(undefined, [this.identity]);
  }

  override sign(
    pubKey: string | Buffer | ParsedKey,
    data: Buffer,
    options: SigningRequestOptions,
    cb?: SignCallback,
  ): void;
  override sign(pubKey: string | Buffer | ParsedKey, data: Buffer, cb: SignCallback): void;
  override sign(
    pubKey: string | Buffer | ParsedKey,
    data: Buffer,
    optionsOrCb: SigningRequestOptions | SignCallback,
    maybeCb?: SignCallback,
  ): void {
    if (typeof optionsOrCb === "function") {
      this.backingAgent.sign(pubKey, data, optionsOrCb);
      return;
    }
    this.backingAgent.sign(pubKey, data, optionsOrCb, maybeCb);
  }
}

interface ResolvedAuthInputs {
  readonly options: SshConnectOptions;
  readonly agent: SshBaseAgent | null;
  readonly agentIdentities: AgentIdentity[];
}

function loadAgentIdentities(agent: SshBaseAgent): Promise<AgentIdentity[]> {
  return new Promise((resolve, reject) => {
    agent.getIdentities((error, keys) => {
      if (error) {
        reject(error);
        return;
      }
      resolve(Array.isArray(keys) ? keys : []);
    });
  });
}

function formatAuthSteps(steps: readonly SshAuthStep[]): string {
  if (steps.length === 0) return "none";
  return steps
    .map((step) => `${step.method}:${step.outcome}${step.detail ? `(${step.detail})` : ""}`)
    .join(" -> ");
}

function extractAgentIdentityPublicBlob(identity: AgentIdentity): Buffer | null {
  if (Buffer.isBuffer(identity)) {
    return identity;
  }
  if (typeof identity === "string") {
    const parsed = sshUtils.parseKey(identity);
    return parsed instanceof Error ? null : parsed.getPublicSSH();
  }
  if ("getPublicSSH" in identity && typeof identity.getPublicSSH === "function") {
    return identity.getPublicSSH();
  }
  if ("pubKey" in identity) {
    const entryKey = identity.pubKey;
    if ("getPublicSSH" in entryKey && typeof entryKey.getPublicSSH === "function") {
      return entryKey.getPublicSSH();
    }
    if ("pubKey" in entryKey && Buffer.isBuffer(entryKey.pubKey)) {
      return entryKey.pubKey;
    }
  }
  return null;
}

function filterAgentIdentitiesByPublicBlob(
  identities: AgentIdentity[],
  expectedPublicBlob: Buffer,
): AgentIdentity[] {
  const matched = identities.filter((identity) => {
    const blob = extractAgentIdentityPublicBlob(identity);
    return (
      blob !== null &&
      blob.length === expectedPublicBlob.length &&
      timingSafeEqual(blob, expectedPublicBlob)
    );
  });
  if (matched.length === 0) {
    throw new PuTTYKeyError(
      "Encrypted PuTTY (.ppk) private key requires a passphrase (matching key is not unlocked in Pageant/ssh-agent)",
    );
  }
  return matched;
}

async function resolvePuTTYPrivateKeyOrAgent(input: {
  privateKey: Buffer | string;
  passphrase: string | undefined;
  resolvedAgent: SshBaseAgent | null;
  agentPath: string | undefined;
  stringAgent: string | undefined;
  useAgent: boolean | undefined;
}): Promise<{
  privateKey: Buffer | string | undefined;
  passphrase: string | undefined;
  agentPath: string | undefined;
  useAgent: boolean | undefined;
  expectedPublicBlob: Buffer | null;
}> {
  const info = inspectPuTTYPrivateKey(input.privateKey);
  if (info.encryption === "none" || input.passphrase !== undefined) {
    return {
      privateKey: await convertPuTTYPrivateKeyToOpenSsh(input.privateKey, input.passphrase),
      passphrase: undefined,
      agentPath: input.agentPath,
      useAgent: input.useAgent,
      expectedPublicBlob: null,
    };
  }
  if (input.resolvedAgent) {
    return {
      privateKey: undefined,
      passphrase: input.passphrase,
      agentPath: input.agentPath,
      useAgent: true,
      expectedPublicBlob: info.publicBlob,
    };
  }
  const discovered = input.agentPath ?? input.stringAgent ?? (await discoverDefaultSshAgentPath());
  if (!discovered) {
    throw new PuTTYKeyError(
      "Encrypted PuTTY (.ppk) private key requires a passphrase or a running Pageant/ssh-agent",
    );
  }
  return {
    privateKey: undefined,
    passphrase: input.passphrase,
    agentPath: discovered,
    useAgent: true,
    expectedPublicBlob: info.publicBlob,
  };
}

async function resolveConnectionAuthOptions(
  options: SshConnectOptions,
): Promise<ResolvedAuthInputs> {
  let privateKey = options.privateKey;
  let passphrase = options.passphrase;
  let agentPath = options.agentPath;
  let useAgent = options.useAgent;
  let expectedPublicBlob: Buffer | null = null;
  let resolvedAgent: SshBaseAgent | null =
    options.agent instanceof BaseAgent ? options.agent : null;
  const stringAgent = typeof options.agent === "string" ? options.agent : undefined;

  if (privateKey !== undefined && isPuTTYPrivateKey(privateKey)) {
    const resolved = await resolvePuTTYPrivateKeyOrAgent({
      privateKey,
      passphrase,
      resolvedAgent,
      agentPath,
      stringAgent,
      useAgent,
    });
    privateKey = resolved.privateKey;
    passphrase = resolved.passphrase;
    agentPath = resolved.agentPath;
    useAgent = resolved.useAgent;
    expectedPublicBlob = resolved.expectedPublicBlob;
  } else if (!resolvedAgent && (useAgent || agentPath || stringAgent)) {
    agentPath = agentPath ?? stringAgent ?? (await discoverDefaultSshAgentPath()) ?? undefined;
  }

  if (!resolvedAgent && agentPath) {
    resolvedAgent = createAgent(agentPath);
  }

  let agentIdentities: AgentIdentity[] = [];
  if (resolvedAgent) {
    try {
      agentIdentities = await loadAgentIdentities(resolvedAgent);
    } catch {
      agentIdentities = [];
    }
    if (expectedPublicBlob !== null) {
      agentIdentities = filterAgentIdentitiesByPublicBlob(agentIdentities, expectedPublicBlob);
    }
  }

  return {
    options: { ...options, privateKey, passphrase, agentPath, useAgent },
    agent: resolvedAgent,
    agentIdentities,
  };
}

function methodAllowed(
  methodsLeft: readonly AuthenticationType[] | null,
  method: AuthenticationType,
): boolean {
  if (methodsLeft === null) return true;
  const wireMethod: AuthenticationType = method === "agent" ? "publickey" : method;
  return methodsLeft.includes(wireMethod);
}

interface AuthMachineState {
  tried: Set<SshAuthMethodName>;
  lastAttempt: SshAuthMethodName | null;
  lastPartialSuccess: boolean;
  partialSuccessCount: number;
  totalAuthAttempts: number;
  steps: SshAuthStep[];
  agent: SshBaseAgent | null;
  agentIdentities: AgentIdentity[];
  nextAgentKeyIndex: number;
  wireMethodsLeft: AuthenticationType[] | null;
  wirePartialSuccess: boolean;
  sawPkOk: boolean;
  totpLease: TotpPreConnectLease | null;
}

function recordAuthTransition(
  state: AuthMachineState,
  methodsLeft: readonly AuthenticationType[] | null,
  partialSuccess: boolean,
): void {
  if (state.lastAttempt === null) return;

  if (state.lastAttempt === "agent") {
    const pkDetail = state.sawPkOk
      ? `key#${state.nextAgentKeyIndex}:pk_ok`
      : `key#${state.nextAgentKeyIndex}`;
    if (partialSuccess) {
      state.partialSuccessCount += 1;
      state.steps.push({ method: "agent", outcome: "partial_success", detail: pkDetail });
      state.lastPartialSuccess = true;
      state.tried.add("agent");
      if (state.partialSuccessCount < MAX_PARTIAL_SUCCESS_ROUNDS) {
        state.tried.delete("keyboard-interactive");
      }
    } else if (methodsLeft !== null) {
      const failDetail = state.sawPkOk
        ? `key#${state.nextAgentKeyIndex}:pk_ok`
        : `key#${state.nextAgentKeyIndex}:rejected`;
      state.steps.push({ method: "agent", outcome: "failed", detail: failDetail });
      if (state.nextAgentKeyIndex >= state.agentIdentities.length) {
        state.tried.add("agent");
      }
    }
    return;
  }

  if (partialSuccess) {
    state.partialSuccessCount += 1;
    state.steps.push({ method: state.lastAttempt, outcome: "partial_success" });
    state.lastPartialSuccess = true;
    // Allow interactive OTP challenge after a partial success without endlessly re-trying password.
    if (state.partialSuccessCount < MAX_PARTIAL_SUCCESS_ROUNDS) {
      state.tried.delete("keyboard-interactive");
    }
  } else if (methodsLeft !== null) {
    state.steps.push({ method: state.lastAttempt, outcome: "failed" });
  }
}

function sanitizePromptLabel(text: string): string {
  return text.replace(/\s+/gu, " ").trim().slice(0, 60);
}

function createAbortError(signal: AbortSignal): Error {
  return signal.reason instanceof Error ? signal.reason : new Error("SSH connection aborted");
}

function consumeOtpCode(
  options: SshConnectOptions,
  state: AuthMachineState,
): Promise<TotpSnapshot> {
  if (state.totpLease) {
    return state.totpLease.consume(options.signal);
  }
  return options.totpDispenser!.nextFreshCode(options.signal);
}

async function resolvePromptAnswers(
  prompts: readonly Prompt[],
  options: SshConnectOptions,
  state: AuthMachineState,
): Promise<{ answers: string[]; detail: string }> {
  const answers: string[] = [];
  const tags: string[] = [];

  for (const prompt of prompts) {
    const text = prompt.prompt ?? "";
    const safePrompt = sanitizePromptLabel(text);
    const looksLikeOtp = OTP_PROMPT_RE.test(text);
    const looksLikePassword = PASSWORD_PROMPT_RE.test(text);
    const assumeSingleOtpPrompt =
      prompts.length === 1 &&
      !looksLikePassword &&
      options.totpDispenser !== undefined &&
      (state.lastPartialSuccess || options.password === undefined);

    const wantsCombinedPasswordOtp =
      looksLikePassword &&
      options.password !== undefined &&
      options.totpDispenser !== undefined &&
      (looksLikeOtp || Boolean(options.passwordAppendOtp));
    if (wantsCombinedPasswordOtp) {
      const snapshot = await consumeOtpCode(options, state);
      answers.push(`${options.password!}${snapshot.code}`);
      tags.push(`password+otp(prompt="${safePrompt}")`);
      continue;
    }

    if ((looksLikeOtp || assumeSingleOtpPrompt) && options.totpDispenser !== undefined) {
      const snapshot = await consumeOtpCode(options, state);
      answers.push(snapshot.code);
      tags.push(`otp(prompt="${safePrompt}")`);
      continue;
    }

    if (looksLikePassword && options.password !== undefined) {
      answers.push(options.password);
      tags.push(`password(prompt="${safePrompt}")`);
      continue;
    }

    answers.push("");
    tags.push(`unmatched(prompt="${safePrompt}")`);
  }

  return { answers, detail: tags.join(",") };
}

function buildKeyboardInteractiveMethod(
  username: string,
  options: SshConnectOptions,
  state: AuthMachineState,
  onFatalAuthError: (error: Error) => void,
): KeyboardInteractiveAuthMethod {
  return {
    type: "keyboard-interactive",
    username,
    prompt(
      _name: string,
      _instructions: string,
      _lang: string,
      prompts: Prompt[],
      finish: KeyboardInteractiveCallback,
    ): void {
      void (async () => {
        const { answers, detail } = await resolvePromptAnswers(prompts, options, state);
        state.steps.push({
          method: "keyboard-interactive",
          outcome: "prompted",
          detail: detail || "empty",
        });
        finish(answers);
      })().catch((error: unknown) => {
        const err = error instanceof Error ? error : new Error(String(error));
        finish([]);
        onFatalAuthError(err);
      });
    },
  };
}

function buildPasswordMethod(
  username: string,
  options: SshConnectOptions,
  state: AuthMachineState,
): Promise<PasswordAuthMethod> {
  return (async () => {
    const basePassword = options.password ?? "";
    if (options.passwordAppendOtp && options.totpDispenser !== undefined) {
      const snapshot = await consumeOtpCode(options, state);
      state.steps.push({ method: "password", outcome: "attempted", detail: "password+otp" });
      return { type: "password", username, password: `${basePassword}${snapshot.code}` };
    }
    state.steps.push({ method: "password", outcome: "attempted" });
    return { type: "password", username, password: basePassword };
  })();
}

function pickNextAuthMethod(
  methodsLeft: readonly AuthenticationType[] | null,
  options: SshConnectOptions,
  state: AuthMachineState,
): SshAuthMethodName | null {
  const hasMoreAgentKeys =
    state.agent !== null && state.nextAgentKeyIndex < state.agentIdentities.length;
  const candidates: Array<{ name: SshAuthMethodName; available: boolean }> = [
    { name: "publickey", available: options.privateKey !== undefined },
    { name: "agent", available: hasMoreAgentKeys },
    { name: "password", available: options.password !== undefined },
    {
      name: "keyboard-interactive",
      available: options.totpDispenser !== undefined || options.password !== undefined,
    },
  ];

  // After partial success, prioritize keyboard-interactive so OTP answers immediately.
  if (state.lastPartialSuccess && options.totpDispenser !== undefined) {
    if (
      !state.tried.has("keyboard-interactive") &&
      methodAllowed(methodsLeft, "keyboard-interactive")
    ) {
      return "keyboard-interactive";
    }
  }

  for (const candidate of candidates) {
    if (!candidate.available) continue;
    if (state.tried.has(candidate.name)) continue;
    if (!methodAllowed(methodsLeft, candidate.name)) continue;
    return candidate.name;
  }
  return null;
}

function buildAuthStrategy(
  method: SshAuthMethodName,
  options: SshConnectOptions,
  state: AuthMachineState,
  onFatalAuthError: (error: Error) => void,
): AnyAuthMethod | Promise<AnyAuthMethod> {
  const { username } = options.target;
  if (method === "publickey") {
    state.sawPkOk = false;
    state.steps.push({ method: "publickey", outcome: "attempted" });
    const strategy: PublicKeyAuthMethod = {
      type: "publickey",
      username,
      key: options.privateKey!,
      ...(options.passphrase !== undefined ? { passphrase: options.passphrase } : {}),
    };
    return strategy;
  }
  if (method === "agent") {
    state.sawPkOk = false;
    const identity = state.agentIdentities[state.nextAgentKeyIndex]!;
    state.nextAgentKeyIndex += 1;
    state.steps.push({
      method: "agent",
      outcome: "attempted",
      detail: `key#${state.nextAgentKeyIndex}`,
    });
    // Wrap one key at a time because ssh2's agent handler drops partialSuccess on USERAUTH_FAILURE.
    const strategy: AgentAuthMethod = {
      type: "agent",
      username,
      agent: new SingleKeyAgent(state.agent!, identity),
    };
    return strategy;
  }
  if (method === "password") {
    return buildPasswordMethod(username, options, state);
  }
  return buildKeyboardInteractiveMethod(username, options, state, onFatalAuthError);
}

function installWireAuthHooks(client: SshClient, state: AuthMachineState): void {
  const internal = client as unknown as {
    _protocol?: {
      _handlers?: Record<string, (...args: unknown[]) => void>;
    };
  };
  const handlers = internal._protocol?._handlers;
  if (!handlers) return;

  const origPkOk = handlers.USERAUTH_PK_OK;
  if (typeof origPkOk === "function") {
    handlers.USERAUTH_PK_OK = (...args: unknown[]) => {
      state.sawPkOk = true;
      origPkOk.apply(handlers, args);
    };
  }

  const origFailure = handlers.USERAUTH_FAILURE;
  if (typeof origFailure === "function") {
    handlers.USERAUTH_FAILURE = (...args: unknown[]) => {
      state.wireMethodsLeft = Array.isArray(args[1]) ? (args[1] as AuthenticationType[]) : null;
      state.wirePartialSuccess = args[2] === true;
      origFailure.apply(handlers, args);
    };
  }
}

async function dispatchAsyncAuthStrategy(
  strategyPromise: Promise<AnyAuthMethod>,
  isSettled: () => boolean,
  submitAuth: (strategy: AnyAuthMethod) => void,
  onError: (error: Error) => void,
): Promise<void> {
  try {
    const strategy = await strategyPromise;
    if (!isSettled()) submitAuth(strategy);
  } catch (error) {
    onError(error instanceof Error ? error : new Error(String(error)));
  }
}

function verifyHostKey(
  hostFingerprint: string,
  hostKeyBlob: Buffer,
  expectedFingerprint: string | undefined,
  onVerifyHostKey: SshConnectOptions["onVerifyHostKey"],
): boolean {
  if (expectedFingerprint) {
    const expectedBuf = Buffer.from(expectedFingerprint, "utf8");
    const actualBuf = Buffer.from(hostFingerprint, "utf8");
    if (expectedBuf.length !== actualBuf.length || !timingSafeEqual(expectedBuf, actualBuf)) {
      return false;
    }
  }
  if (typeof onVerifyHostKey === "function") {
    try {
      return onVerifyHostKey(hostFingerprint, hostKeyBlob) === true;
    } catch {
      return false;
    }
  }
  return Boolean(expectedFingerprint);
}

function appendBounded(
  chunks: Buffer[],
  currentBytes: number,
  chunk: Buffer,
  max: number,
): { bytes: number; truncated: boolean } {
  const remaining = max - currentBytes;
  if (remaining <= 0) {
    return { bytes: currentBytes, truncated: chunk.byteLength > 0 };
  }
  if (chunk.byteLength <= remaining) {
    chunks.push(chunk);
    return { bytes: currentBytes + chunk.byteLength, truncated: false };
  }
  chunks.push(chunk.subarray(0, remaining));
  return { bytes: max, truncated: true };
}

function closeAndDestroyChannel(channel: ClientChannel | null): void {
  if (!channel) return;
  channel.close();
  channel.destroy();
}

function createOnceVoid(): { readonly promise: Promise<void>; resolve(): void } {
  let settle!: () => void;
  const promise = new Promise<void>((res) => {
    settle = res;
  });
  let done = false;
  return {
    promise,
    resolve() {
      if (done) return;
      done = true;
      settle();
    },
  };
}

export class SshMultiplexedClient {
  readonly target: SshBastionTarget;
  readonly hostKeyFingerprintSha256: string | null;
  readonly authSteps: readonly SshAuthStep[];
  readonly connectLatencyMs: number;
  private readonly client: SshClient;
  private readonly activeForwards = new Set<SshReverseForwardHandle>();
  private readonly pendingAbortHandlers = new Set<(error: Error) => void>();
  private readonly closeListeners = new Set<(error: Error) => void>();
  private closing = false;
  private closed = false;
  private closeNotified = false;
  private transportEnded = false;
  private closePromise: Promise<void> | null = null;

  private constructor(params: {
    client: SshClient;
    target: SshBastionTarget;
    hostKeyFingerprintSha256: string | null;
    authSteps: readonly SshAuthStep[];
    connectLatencyMs: number;
  }) {
    this.client = params.client;
    this.target = params.target;
    this.hostKeyFingerprintSha256 = params.hostKeyFingerprintSha256;
    this.authSteps = params.authSteps;
    this.connectLatencyMs = params.connectLatencyMs;
    this.client.on("error", (error: Error) => {
      this.handleTransportClosed(error);
    });
    this.client.once("close", () => {
      this.handleTransportClosed(new Error("SSH transport closed"));
    });
  }

  isClosed(): boolean {
    return this.closed || this.transportEnded;
  }

  onClose(listener: (error: Error) => void): () => void {
    if (this.closed || this.transportEnded) {
      queueMicrotask(() => listener(new Error("SSH transport closed")));
      return () => {};
    }
    this.closeListeners.add(listener);
    return () => {
      this.closeListeners.delete(listener);
    };
  }

  private notifyCloseListeners(error: Error): void {
    if (this.closeNotified) return;
    this.closeNotified = true;
    const listeners = [...this.closeListeners];
    this.closeListeners.clear();
    for (const listener of listeners) {
      try {
        listener(error);
      } catch {
        // Ignore close listener errors during teardown.
      }
    }
  }

  private handleTransportClosed(error: Error): void {
    this.transportEnded = true;
    this.closed = true;
    this.activeForwards.clear();
    this.failAllPendingOps(error);
    this.notifyCloseListeners(error);
  }

  private failAllPendingOps(error: Error): void {
    const handlers = [...this.pendingAbortHandlers];
    this.pendingAbortHandlers.clear();
    for (const handler of handlers) {
      handler(error);
    }
  }

  private registerPendingAbort(onAbort: (error: Error) => void): () => void {
    this.pendingAbortHandlers.add(onAbort);
    return () => {
      this.pendingAbortHandlers.delete(onAbort);
    };
  }

  private assertOpen(): Error | null {
    if (this.closed || this.closing) {
      return new Error("SSH client is closed");
    }
    return null;
  }

  static async connect(options: SshConnectOptions): Promise<SshMultiplexedClient> {
    if (options.signal?.aborted) {
      throw createAbortError(options.signal);
    }
    const resolved = await resolveConnectionAuthOptions(options);
    const resolvedOptions = resolved.options;
    const expectedFingerprint = resolvedOptions.expectedHostKeyFingerprintSha256?.trim();
    const hasExplicitVerifier = typeof resolvedOptions.onVerifyHostKey === "function";
    if (!expectedFingerprint && !hasExplicitVerifier) {
      throw new Error(
        "SSH host key verification failed: expectedHostKeyFingerprintSha256 or onVerifyHostKey is required",
      );
    }

    // Reserve a fresh TOTP window BEFORE opening TCP or starting ssh2's readyTimeout timer.
    const totpLease = resolvedOptions.totpDispenser
      ? await resolvedOptions.totpDispenser.acquirePreConnectLease(resolvedOptions.signal)
      : null;
    if (resolvedOptions.signal?.aborted) {
      totpLease?.release();
      throw createAbortError(resolvedOptions.signal);
    }

    const startMs = performance.now();
    const client = new Client();
    const state: AuthMachineState = {
      tried: new Set(),
      lastAttempt: null,
      lastPartialSuccess: false,
      partialSuccessCount: 0,
      totalAuthAttempts: 0,
      steps: [],
      agent: resolved.agent,
      agentIdentities: resolved.agentIdentities,
      nextAgentKeyIndex: 0,
      wireMethodsLeft: null,
      wirePartialSuccess: false,
      sawPkOk: false,
      totpLease,
    };
    let hostFingerprint: string | null = null;
    let hostKeyRejected = false;
    let settled = false;

    return new Promise((resolve, reject) => {
      const onAbort = () => {
        if (resolvedOptions.signal) {
          fail(createAbortError(resolvedOptions.signal));
        }
      };
      const fail = (error: Error) => {
        if (settled) return;
        settled = true;
        resolvedOptions.signal?.removeEventListener("abort", onAbort);
        totpLease?.release();
        client.destroy();
        const finalError =
          hostKeyRejected && !/host key/iu.test(error.message)
            ? new Error(`SSH host key verification failed: ${error.message}`, { cause: error })
            : error;
        reject(finalError);
      };

      const onPreReadyError = (error: Error) => {
        fail(error);
      };
      const onPreReadyClose = () => {
        if (!settled) {
          fail(
            new Error(
              `SSH connection closed before authentication completed (steps: ${formatAuthSteps(state.steps)})`,
            ),
          );
        }
      };

      client.once("ready", () => {
        if (settled) return;
        settled = true;
        resolvedOptions.signal?.removeEventListener("abort", onAbort);
        totpLease?.release();
        client.off("error", onPreReadyError);
        client.off("close", onPreReadyClose);
        if (state.lastAttempt !== null) {
          state.steps.push({ method: state.lastAttempt, outcome: "accepted" });
        }
        resolve(
          new SshMultiplexedClient({
            client,
            target: resolvedOptions.target,
            hostKeyFingerprintSha256: hostFingerprint,
            authSteps: [...state.steps],
            connectLatencyMs: Math.round((performance.now() - startMs) * 100) / 100,
          }),
        );
      });

      client.on("error", onPreReadyError);
      client.once("close", onPreReadyClose);
      resolvedOptions.signal?.addEventListener("abort", onAbort, { once: true });

      const handleAuth = (
        methodsLeft: readonly AuthenticationType[] | boolean | undefined,
        partialSuccess: boolean | undefined,
        submitAuth: (strategy: AnyAuthMethod) => void,
      ) => {
        if (settled) return;
        const normalizedLeft = Array.isArray(methodsLeft) ? methodsLeft : null;
        const effectiveLeft = normalizedLeft ?? state.wireMethodsLeft;
        state.wireMethodsLeft = null;
        const effectivePartial = Boolean(partialSuccess) || state.wirePartialSuccess;
        state.wirePartialSuccess = false;
        recordAuthTransition(state, effectiveLeft, effectivePartial);

        if (state.partialSuccessCount >= MAX_PARTIAL_SUCCESS_ROUNDS) {
          fail(
            new Error(
              `SSH authentication exceeded partial_success retry limit (${MAX_PARTIAL_SUCCESS_ROUNDS}) (steps: ${formatAuthSteps(state.steps)})`,
            ),
          );
          return;
        }
        if (state.totalAuthAttempts >= MAX_TOTAL_AUTH_ATTEMPTS) {
          fail(
            new Error(
              `SSH authentication exceeded maximum auth attempts (${MAX_TOTAL_AUTH_ATTEMPTS}) (steps: ${formatAuthSteps(state.steps)})`,
            ),
          );
          return;
        }

        const chosen = pickNextAuthMethod(effectiveLeft, resolvedOptions, state);
        if (!chosen) {
          const triedList = [...state.tried].join(", ") || "none";
          const leftList = effectiveLeft?.join(", ") || "unknown";
          fail(
            new Error(
              `No remaining SSH authentication methods (tried: ${triedList}; server accepts: ${leftList}; steps: ${formatAuthSteps(state.steps)})`,
            ),
          );
          return;
        }

        if (chosen !== "agent") {
          state.tried.add(chosen);
        }
        state.lastAttempt = chosen;
        state.totalAuthAttempts += 1;
        const strategyOrPromise = buildAuthStrategy(chosen, resolvedOptions, state, fail);
        if (strategyOrPromise instanceof Promise) {
          void dispatchAsyncAuthStrategy(strategyOrPromise, () => settled, submitAuth, fail);
          return;
        }
        submitAuth(strategyOrPromise);
      };

      client.connect({
        host: resolvedOptions.target.host,
        port: resolvedOptions.target.port,
        username: resolvedOptions.target.username,
        tryKeyboard: true,
        keepaliveInterval: resolvedOptions.keepaliveIntervalMs ?? DEFAULT_KEEPALIVE_INTERVAL_MS,
        keepaliveCountMax: resolvedOptions.keepaliveCountMax ?? DEFAULT_KEEPALIVE_COUNT_MAX,
        readyTimeout: resolvedOptions.readyTimeoutMs ?? DEFAULT_READY_TIMEOUT_MS,
        ...(resolvedOptions.disableCompression === false
          ? {}
          : { algorithms: { compress: ["none"] } }),
        hostVerifier: (key: Buffer, verify: (valid: boolean) => void) => {
          hostFingerprint = computeHostKeyFingerprintSha256(key);
          const ok = verifyHostKey(
            hostFingerprint,
            key,
            expectedFingerprint,
            resolvedOptions.onVerifyHostKey,
          );
          if (!ok) {
            hostKeyRejected = true;
          }
          verify(ok);
        },
        authHandler: handleAuth,
      });
      installWireAuthHooks(client, state);
    });
  }

  openExecStream(
    command: string,
    options: { env?: Record<string, string> } = {},
  ): Promise<ClientChannel> {
    const closedErr = this.assertOpen();
    if (closedErr) return Promise.reject(closedErr);
    return new Promise((resolve, reject) => {
      let done = false;
      const unregister = this.registerPendingAbort((err) => {
        if (done) return;
        done = true;
        reject(err);
      });
      const execOptions = options.env ? { env: options.env } : {};
      this.client.exec(command, execOptions, (error, channel) => {
        unregister();
        if (done) {
          if (!error) closeAndDestroyChannel(channel);
          return;
        }
        done = true;
        if (error) {
          reject(error);
          return;
        }
        resolve(channel);
      });
    });
  }

  execCommand(command: string, options: SshExecOptions = {}): Promise<SshExecResult> {
    const closedErr = this.assertOpen();
    if (closedErr) return Promise.reject(closedErr);
    const maxBytes = options.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES;
    const execOptions = options.env ? { env: options.env } : {};

    return new Promise((resolve, reject) => {
      let timer: ReturnType<typeof setTimeout> | undefined;
      let done = false;
      let activeChannel: ClientChannel | null = null;
      const stdoutChunks: Buffer[] = [];
      const stderrChunks: Buffer[] = [];
      let stdoutBytesCount = 0;
      let stderrBytesCount = 0;
      let truncated = false;
      let exitCode: number | null = null;
      let signal: string | null = null;
      let unregister = () => {};

      const finish = (err?: Error) => {
        if (done) return;
        done = true;
        unregister();
        if (timer) clearTimeout(timer);
        if (err) {
          closeAndDestroyChannel(activeChannel);
          reject(err);
          return;
        }
        const stdoutBytes = Buffer.concat(stdoutChunks);
        resolve({
          stdout: stdoutBytes.toString("utf8"),
          stdoutBytes,
          stderr: Buffer.concat(stderrChunks).toString("utf8"),
          exitCode,
          signal,
          truncated,
        });
      };

      unregister = this.registerPendingAbort((err) => {
        finish(err);
      });

      if (options.timeoutMs && options.timeoutMs > 0) {
        timer = setTimeout(() => {
          finish(new Error(`SSH exec timed out after ${options.timeoutMs} ms`));
        }, options.timeoutMs);
      }

      // Attach listeners synchronously inside the exec callback so fast servers cannot emit exit/data before listeners exist.
      this.client.exec(command, execOptions, (error, channel) => {
        if (error) {
          finish(error);
          return;
        }
        activeChannel = channel;
        if (done) {
          closeAndDestroyChannel(channel);
          return;
        }
        channel.on("data", (chunk: Buffer) => {
          const next = appendBounded(stdoutChunks, stdoutBytesCount, chunk, maxBytes);
          stdoutBytesCount = next.bytes;
          if (next.truncated) truncated = true;
        });
        channel.stderr.on("data", (chunk: Buffer) => {
          const next = appendBounded(stderrChunks, stderrBytesCount, chunk, maxBytes);
          stderrBytesCount = next.bytes;
          if (next.truncated) truncated = true;
        });
        channel.on("exit", (code: number | null, sig: string | null) => {
          exitCode = typeof code === "number" ? code : null;
          signal = typeof sig === "string" ? sig : null;
        });
        channel.once("error", (channelError: Error) => {
          finish(channelError);
        });
        channel.once("close", () => {
          finish();
        });
      });
    });
  }

  openShellPty(options: SshShellPtyOptions = {}): Promise<ClientChannel> {
    const closedErr = this.assertOpen();
    if (closedErr) return Promise.reject(closedErr);
    return new Promise((resolve, reject) => {
      let done = false;
      const unregister = this.registerPendingAbort((err) => {
        if (done) return;
        done = true;
        reject(err);
      });
      const windowOptions = {
        cols: options.cols ?? 80,
        rows: options.rows ?? 24,
        term: options.term ?? "xterm-256color",
      };
      const shellOptions = options.env ? { env: options.env } : {};
      this.client.shell(windowOptions, shellOptions, (error, channel) => {
        unregister();
        if (done) {
          if (!error) closeAndDestroyChannel(channel);
          return;
        }
        done = true;
        if (error) {
          reject(error);
          return;
        }
        resolve(channel);
      });
    });
  }

  openSftp(): Promise<SFTPWrapper> {
    const closedErr = this.assertOpen();
    if (closedErr) return Promise.reject(closedErr);
    return new Promise((resolve, reject) => {
      let done = false;
      const unregister = this.registerPendingAbort((err) => {
        if (done) return;
        done = true;
        reject(err);
      });
      this.client.sftp((error, sftp) => {
        unregister();
        if (done) {
          if (!error) sftp.end();
          return;
        }
        done = true;
        if (error) {
          reject(error);
          return;
        }
        resolve(sftp);
      });
    });
  }

  forwardOut(
    dstHost: string,
    dstPort: number,
    srcHost = "127.0.0.1",
    srcPort = 0,
  ): Promise<ClientChannel> {
    const closedErr = this.assertOpen();
    if (closedErr) return Promise.reject(closedErr);
    return new Promise((resolve, reject) => {
      let done = false;
      const unregister = this.registerPendingAbort((err) => {
        if (done) return;
        done = true;
        reject(err);
      });
      this.client.forwardOut(srcHost, srcPort, dstHost, dstPort, (error, channel) => {
        unregister();
        if (done) {
          if (!error) closeAndDestroyChannel(channel);
          return;
        }
        done = true;
        if (error) {
          reject(error);
          return;
        }
        resolve(channel);
      });
    });
  }

  forwardIn(bindHost: string, bindPort: number): Promise<SshReverseForwardHandle> {
    const closedErr = this.assertOpen();
    if (closedErr) return Promise.reject(closedErr);
    return new Promise((resolve, reject) => {
      let done = false;
      const unregister = this.registerPendingAbort((err) => {
        if (done) return;
        done = true;
        reject(err);
      });
      this.client.forwardIn(bindHost, bindPort, (error, port) => {
        unregister();
        if (done) {
          if (!error && !this.transportEnded) {
            this.client.unforwardIn(bindHost, port, () => {});
          }
          return;
        }
        done = true;
        if (error) {
          reject(error);
          return;
        }
        const handle = this.createReverseForwardHandle(bindHost, port);
        this.activeForwards.add(handle);
        resolve(handle);
      });
    });
  }

  private createReverseForwardHandle(bindHost: string, port: number): SshReverseForwardHandle {
    let released = false;
    const handle: SshReverseForwardHandle = {
      bindHost,
      port,
      close: () => {
        if (released) return Promise.resolve();
        released = true;
        this.activeForwards.delete(handle);
        if (this.closed || this.transportEnded) return Promise.resolve();
        const outcome = createOnceVoid();
        let timer: ReturnType<typeof setTimeout> | undefined;
        const unregisterAbort = this.registerPendingAbort(() => {
          finish();
        });
        const finish = () => {
          if (timer) clearTimeout(timer);
          unregisterAbort();
          outcome.resolve();
        };
        timer = setTimeout(finish, UNFORWARD_TIMEOUT_MS);
        timer.unref();
        this.client.unforwardIn(bindHost, port, finish);
        return outcome.promise;
      },
    };
    return handle;
  }

  close(): Promise<void> {
    if (this.closePromise) {
      return this.closePromise;
    }
    if (this.closed) {
      return Promise.resolve();
    }
    this.closing = true;
    this.closePromise = (async () => {
      const forwards = [...this.activeForwards];
      this.activeForwards.clear();
      await Promise.all(forwards.map((forward) => forward.close().catch(() => undefined)));
      this.closed = true;
      const closeError = new Error("SSH client closed");
      this.failAllPendingOps(closeError);
      this.notifyCloseListeners(closeError);
      if (this.transportEnded) {
        return;
      }
      const outcome = createOnceVoid();
      const timer = setTimeout(() => {
        this.client.destroy();
        outcome.resolve();
      }, 1500);
      timer.unref();
      const done = () => {
        clearTimeout(timer);
        outcome.resolve();
      };
      this.client.once("close", done);
      this.client.end();
      await outcome.promise;
    })();
    return this.closePromise;
  }
}
