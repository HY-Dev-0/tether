import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import type { ClientChannel } from "ssh2";
import { describe, expect, it } from "vitest";
import {
  buildRemoteExecCommand,
  ClaudeStreamJsonAccumulator,
  parseClaudeStreamJsonLine,
  posixSingleQuote,
  type RemoteExecStreamTransport,
  spawnRemoteStreamingProcess,
} from "./remote-agent-process.js";

interface FakeChannelBundle {
  readonly channel: ClientChannel;
  readonly stdinChunks: Buffer[];
  readonly signals: string[];
  readonly ended: () => boolean;
  readonly closed: () => boolean;
  readonly destroyed: () => boolean;
  readonly stderr: PassThrough;
  emitExit(code: number | null, signal?: string | null): void;
  emitClose(): void;
}

function createFakeClientChannel(): FakeChannelBundle {
  const emitter = new EventEmitter();
  const stderr = new PassThrough();
  const stdinChunks: Buffer[] = [];
  const signals: string[] = [];
  let isEnded = false;
  let isClosed = false;
  let isDestroyed = false;

  const channel = Object.assign(emitter, {
    stderr,
    write(chunk: string | Buffer): boolean {
      stdinChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8"));
      return true;
    },
    end(chunk?: string | Buffer): unknown {
      if (chunk !== undefined) {
        stdinChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8"));
      }
      isEnded = true;
      return channel;
    },
    signal(sig: string): boolean {
      signals.push(sig);
      return true;
    },
    close(): unknown {
      isClosed = true;
      return channel;
    },
    destroy(): unknown {
      isDestroyed = true;
      return channel;
    },
  }) as unknown as ClientChannel;

  return {
    channel,
    stdinChunks,
    signals,
    ended: () => isEnded,
    closed: () => isClosed,
    destroyed: () => isDestroyed,
    stderr,
    emitExit(code: number | null, signal: string | null = null) {
      emitter.emit("exit", code, signal);
    },
    emitClose() {
      emitter.emit("close");
    },
  };
}

function createMockTransport(bundle: FakeChannelBundle): {
  readonly transport: RemoteExecStreamTransport;
  readonly commands: string[];
} {
  const commands: string[] = [];
  const transport: RemoteExecStreamTransport = {
    async openExecStream(command: string): Promise<ClientChannel> {
      commands.push(command);
      return bundle.channel;
    },
  };
  return { transport, commands };
}

describe("remote-agent-process", () => {
  it("quotes POSIX argv safely, scrubs branded env vars, prepends common PATH, and validates inputs", () => {
    const brandedKey = ["PA", "SEO", "_SECRET"].join("");
    const brandedValKey = "SAFE_VAR";
    const brandedVal = ["my-", "pa", "seo", "-value"].join("");

    expect(posixSingleQuote("a'b")).toBe("'a'\\''b'");

    const cmd = buildRemoteExecCommand({
      command: "claude",
      cwd: "/tmp/my repo/it's here",
      args: ["-p", "hello $USER `id`; rm -rf / | cat\nline2"],
      env: {
        GIT_OPTIONAL_LOCKS: "0",
        [brandedKey]: "must-drop",
        [brandedValKey]: brandedVal,
      },
      hydrateCommonPath: true,
      closeStdinOnStart: true,
    });

    expect(cmd).toContain(
      'PATH="$HOME/.bun/bin:$HOME/.proto/shims:$HOME/.local/bin:$HOME/.cargo/bin:$HOME/.npm-global/bin:$PATH" && export PATH',
    );
    expect(cmd).toContain("export GIT_OPTIONAL_LOCKS='0'");
    expect(cmd).not.toContain(brandedKey);
    expect(cmd).not.toContain("must-drop");
    expect(cmd).not.toContain(brandedValKey);
    expect(cmd).toContain("cd -- '/tmp/my repo/it'\\''s here'");
    expect(cmd).toContain(
      "exec </dev/null 'claude' '-p' 'hello $USER `id`; rm -rf / | cat\nline2'",
    );

    const bare = buildRemoteExecCommand({
      command: "echo",
      args: ["ok"],
      hydrateCommonPath: false,
      closeStdinOnStart: false,
    });
    expect(bare).toBe("exec 'echo' 'ok'");

    expect(() => buildRemoteExecCommand({ command: "" })).toThrow();
    expect(() => buildRemoteExecCommand({ command: "-flag" })).toThrow();
    expect(() => buildRemoteExecCommand({ command: "echo\nbad" })).toThrow();
    expect(() => buildRemoteExecCommand({ command: "echo", cwd: "/tmp/\nbad" })).toThrow();
    expect(() => buildRemoteExecCommand({ command: "echo", env: { "BAD-KEY": "1" } })).toThrow();
    expect(() => buildRemoteExecCommand({ command: "echo", args: ["a\0b"] })).toThrow();
    expect(() => buildRemoteExecCommand({ command: "echo", env: { OK_KEY: "a\0b" } })).toThrow();
  });

  it("streams stdin/stdout/stderr, closes stdin on start, and handles kill + AbortSignal teardown", async () => {
    const bundle = createFakeClientChannel();
    const { transport, commands } = createMockTransport(bundle);
    const proc = await spawnRemoteStreamingProcess(transport, {
      command: "worker",
      args: ["--flag"],
      env: { MODE: "stream" },
    });

    expect(commands).toHaveLength(1);
    proc.stdin.write("hello ");
    proc.stdin.end("world\n");

    const stdoutParts: string[] = [];
    const stderrParts: string[] = [];
    proc.stdout.on("data", (chunk: Buffer) => stdoutParts.push(chunk.toString("utf8")));
    proc.stderr.on("data", (chunk: Buffer) => stderrParts.push(chunk.toString("utf8")));

    bundle.channel.emit("data", Buffer.from("out-1\n", "utf8"));
    bundle.stderr.write("err-1\n");
    bundle.emitExit(0, null);
    bundle.emitClose();

    const exited = await proc.exited;
    expect(exited).toEqual({ exitCode: 0, signal: null });
    expect(proc.exitCode).toBe(0);
    expect(proc.signalCode).toBeNull();
    expect(Buffer.concat(bundle.stdinChunks).toString("utf8")).toBe("hello world\n");
    expect(stdoutParts.join("")).toBe("out-1\n");
    expect(stderrParts.join("")).toBe("err-1\n");

    const closedStdinBundle = createFakeClientChannel();
    const closedMock = createMockTransport(closedStdinBundle);
    const closedProc = await spawnRemoteStreamingProcess(closedMock.transport, {
      command: "claude",
      args: ["-p"],
      closeStdinOnStart: true,
    });
    expect(closedStdinBundle.ended()).toBe(true);
    closedProc.kill("SIGTERM");
    closedProc.kill("SIGKILL");
    expect(closedProc.killed).toBe(true);
    expect(closedStdinBundle.signals).toEqual(["TERM"]);
    expect(closedStdinBundle.closed()).toBe(true);
    expect(closedStdinBundle.destroyed()).toBe(true);
    closedStdinBundle.emitExit(null, "SIGTERM");
    closedStdinBundle.emitClose();
    await closedProc.exited;

    const preAborted = new AbortController();
    preAborted.abort(new Error("already cancelled"));
    await expect(
      spawnRemoteStreamingProcess(closedMock.transport, {
        command: "claude",
        signal: preAborted.signal,
      }),
    ).rejects.toThrow(/already cancelled/iu);

    const midBundle = createFakeClientChannel();
    const midMock = createMockTransport(midBundle);
    const midAbort = new AbortController();
    const midProc = await spawnRemoteStreamingProcess(midMock.transport, {
      command: "claude",
      signal: midAbort.signal,
    });
    midAbort.abort();
    expect(midProc.killed).toBe(true);
    expect(midBundle.signals).toEqual(["TERM"]);
    expect(midBundle.destroyed()).toBe(true);
    midBundle.emitExit(null, "SIGTERM");
    midBundle.emitClose();
    await midProc.exited;
  });

  it("parses Claude stream-json NDJSON lines across chunks and summarizes init/tools/thinking/result", () => {
    expect(parseClaudeStreamJsonLine("   ")).toBeNull();
    const badEv = parseClaudeStreamJsonLine("{not json");
    expect(badEv?.kind).toBe("invalid");

    const acc = new ClaudeStreamJsonAccumulator();
    const lines = [
      JSON.stringify({
        type: "system",
        subtype: "init",
        model: "claude-opus-5-6",
        claude_code_version: "2.1.0",
        session_id: "sess-123",
      }),
      JSON.stringify({
        type: "assistant",
        message: {
          content: [
            { type: "thinking", thinking: "Inspecting crate boundaries" },
            { type: "text", text: "Draft partial text" },
            { type: "tool_use", id: "tool-1", name: "Read", input: { file_path: "a.rs" } },
          ],
        },
      }),
      JSON.stringify({
        type: "assistant",
        parent_tool_use_id: "tool-1",
        message: {
          content: [{ type: "text", text: "Subagent finding" }],
        },
      }),
      JSON.stringify({
        type: "user",
        message: {
          content: [{ type: "tool_result", tool_use_id: "tool-1", is_error: false }],
        },
      }),
      JSON.stringify({
        type: "result",
        subtype: "success",
        is_error: false,
        result: "Final adversarial report",
        duration_ms: 1234,
        duration_api_ms: 1100,
        num_turns: 4,
        total_cost_usd: 0.42,
        usage: {
          input_tokens: 100,
          output_tokens: 50,
          cache_read_input_tokens: 20,
          cache_creation_input_tokens: 10,
        },
      }),
    ];
    const joined = lines.join("\n");
    const splitAt = Math.floor(joined.length / 2);
    const firstEvents = acc.pushChunk(joined.slice(0, splitAt));
    const secondEvents = acc.pushChunk(joined.slice(splitAt));
    const tailEvents = acc.flush();
    expect(firstEvents.length + secondEvents.length + tailEvents.length).toBe(5);

    const summary = acc.getSummary();
    expect(summary.model).toBe("claude-opus-5-6");
    expect(summary.claudeCodeVersion).toBe("2.1.0");
    expect(summary.sessionId).toBe("sess-123");
    expect(summary.toolUses).toHaveLength(1);
    expect(summary.toolUses[0]?.name).toBe("Read");
    expect(summary.thinkingTexts).toEqual(["Inspecting crate boundaries"]);
    expect(summary.assistantTexts).toEqual(["Draft partial text"]);
    expect(summary.subagentTexts).toEqual(["Subagent finding"]);
    expect(summary.resultText).toBe("Final adversarial report");
    expect(summary.finalText).toBe("Final adversarial report");
    expect(summary.isError).toBe(false);
    expect(summary.subtype).toBe("success");
    expect(summary.durationMs).toBe(1234);
    expect(summary.durationApiMs).toBe(1100);
    expect(summary.numTurns).toBe(4);
    expect(summary.totalCostUsd).toBe(0.42);
    expect(summary.usage).toEqual({
      inputTokens: 100,
      outputTokens: 50,
      cacheReadInputTokens: 20,
      cacheCreationInputTokens: 10,
    });

    const fallbackAcc = new ClaudeStreamJsonAccumulator();
    fallbackAcc.pushLine(
      JSON.stringify({
        type: "assistant",
        message: { content: [{ type: "text", text: "Only assistant text" }] },
      }),
    );
    expect(fallbackAcc.getSummary().finalText).toBe("Only assistant text");
    expect(fallbackAcc.getSummary().resultText).toBeNull();
  });
});
