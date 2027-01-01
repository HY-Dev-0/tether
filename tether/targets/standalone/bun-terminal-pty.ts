import os from "node:os";

export interface IDisposable {
  dispose(): void;
}

export interface IExitEvent {
  exitCode: number;
  signal?: number;
}

export interface IPtyForkOptions {
  name?: string;
  cols?: number;
  rows?: number;
  cwd?: string;
  env?: Record<string, string | undefined>;
  encoding?: string | null;
  handleFlowControl?: boolean;
  flowControlPause?: string;
  flowControlResume?: string;
  useConpty?: boolean;
  useConptyDll?: boolean;
}

export interface IPty {
  readonly pid: number;
  cols: number;
  rows: number;
  readonly process: string;
  handleFlowControl: boolean;
  readonly onData: (listener: (data: string) => void) => IDisposable;
  readonly onExit: (listener: (event: IExitEvent) => void) => IDisposable;
  resize(columns: number, rows: number): void;
  clear(): void;
  write(data: string): void;
  kill(signal?: string): void;
  pause(): void;
  resume(): void;
}

export interface BunTerminalOptions {
  cols: number;
  rows: number;
  name?: string;
  data?: (terminal: BunTerminalLike, chunk: Uint8Array) => void;
  exit?: (
    terminal: BunTerminalLike,
    exitCode: number | null,
    signal: number | string | null,
  ) => void;
}

export interface BunTerminalLike {
  write(data: string): void;
  resize(cols: number, rows: number): void;
  close(): void;
}

export interface BunSubprocessLike {
  readonly pid: number;
  readonly exited: Promise<number>;
  readonly signalCode?: string | null;
  kill(signal?: string | number): void;
}

export interface BunSpawnOptions {
  cwd?: string;
  env?: Record<string, string | undefined>;
  terminal: BunTerminalLike;
  windowsVerbatimArguments?: boolean;
}

export interface BunPtyRuntimeDeps {
  platform?: NodeJS.Platform;
  exitFlushDelayMs?: number;
  createTerminal?: (options: BunTerminalOptions) => BunTerminalLike;
  spawnProcess?: (cmd: string[], options: BunSpawnOptions) => BunSubprocessLike;
}

interface BunGlobalSurface {
  Terminal: new (options: BunTerminalOptions) => BunTerminalLike;
  spawn(cmd: string[], options: BunSpawnOptions): BunSubprocessLike;
}

const DEFAULT_COLS = 80;
const DEFAULT_ROWS = 24;
const DEFAULT_EXIT_FLUSH_DELAY_MS = 15;
const WIN_SCRIPT_EXT_RE = /\.(?:cmd|bat)$/iu;
const CMD_METACHARACTERS_RE = /([()\][%!^"`<>&|;, *?])/gu;
const NEEDS_CMD_ESCAPE_RE = /[()\][%!^"`<>&|;, *?=\t]/u;

function readEnvCaseInsensitive(
  env: Record<string, string | undefined>,
  name: string,
): string | undefined {
  const key = Object.keys(env).find((candidate) => candidate.toLowerCase() === name.toLowerCase());
  return key === undefined ? undefined : env[key] || undefined;
}

function windowsCommandShell(env: Record<string, string | undefined>): string {
  return (
    readEnvCaseInsensitive(env, "ComSpec") ??
    readEnvCaseInsensitive(process.env, "ComSpec") ??
    "cmd.exe"
  );
}

function quoteWindowsCommand(command: string): string {
  if (command.startsWith('"') && command.endsWith('"')) return command;
  if (command === "" || /[\s()!^"<>&|%;,=]/u.test(command)) return `"${command}"`;
  return command;
}

function escapeCmdArgument(argument: string, twice: boolean): string {
  const quoted = `"${argument.replace(/(\\*)"/gu, '$1$1\\"').replace(/(\\*)$/u, "$1$1")}"`;
  const escaped = quoted.replace(CMD_METACHARACTERS_RE, "^$1");
  return twice ? escaped.replace(CMD_METACHARACTERS_RE, "^$1") : escaped;
}

function joinPromptLines(argument: string): string {
  return argument.replace(/\r\n|\r|\n/gu, " ");
}

function windowsCommandLine(
  command: string,
  args: readonly string[],
  { commandScript }: { commandScript: boolean },
): string {
  const escaped = args.map((argument) => {
    if (/[\r\n]/u.test(argument)) {
      throw new Error(`cmd.exe cannot pass an argument with a line break to ${command}`);
    }
    if (argument !== "" && !NEEDS_CMD_ESCAPE_RE.test(argument)) return argument;
    return escapeCmdArgument(argument, commandScript && argument.includes('"'));
  });
  return `"${[quoteWindowsCommand(command), ...escaped].join(" ")}"`;
}

function clampDimension(value: number | undefined, fallback: number): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return fallback;
  }
  const rounded = Math.floor(value);
  return rounded > 0 ? rounded : fallback;
}

export function buildSpawnCommand(
  file: string,
  args: string | readonly string[],
  platform: NodeJS.Platform = process.platform,
  env: Record<string, string | undefined> = process.env,
): { cmd: string[]; windowsVerbatimArguments: boolean } {
  if (typeof args === "string") {
    return {
      cmd: args.length > 0 ? [file, args] : [file],
      windowsVerbatimArguments: platform === "win32",
    };
  }
  if (platform === "win32" && WIN_SCRIPT_EXT_RE.test(file)) {
    const line = windowsCommandLine(file, args.map(joinPromptLines), { commandScript: true });
    return {
      cmd: [windowsCommandShell(env), `/d /s /c ${line}`],
      windowsVerbatimArguments: true,
    };
  }
  return {
    cmd: [file, ...args],
    windowsVerbatimArguments: false,
  };
}

function resolveSignalNumber(rawSignal: number | string | null | undefined): number | undefined {
  if (typeof rawSignal === "number" && Number.isFinite(rawSignal) && rawSignal > 0) {
    return rawSignal;
  }
  if (typeof rawSignal === "string" && rawSignal.length > 0) {
    const table = os.constants.signals as Record<string, number | undefined>;
    const mapped = table[rawSignal];
    if (typeof mapped === "number" && mapped > 0) {
      return mapped;
    }
  }
  return undefined;
}

function getBunSurface(): BunGlobalSurface {
  const candidate = (globalThis as { Bun?: BunGlobalSurface }).Bun;
  if (
    !candidate ||
    typeof candidate.Terminal !== "function" ||
    typeof candidate.spawn !== "function"
  ) {
    throw new Error("Bun.Terminal adapter requires the Bun runtime (Bun >= 1.5)");
  }
  return candidate;
}

function sleep(ms: number): Promise<void> {
  if (ms <= 0) {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    if (typeof timer.unref === "function") {
      timer.unref();
    }
  });
}

function notifyDataListeners(listeners: Set<(data: string) => void>, text: string): void {
  if (!text) return;
  for (const listener of Array.from(listeners)) {
    try {
      listener(text);
    } catch {
      // Isolate individual listener errors to match node-pty semantics.
    }
  }
}

function notifyExitListeners(listeners: Set<(event: IExitEvent) => void>, event: IExitEvent): void {
  for (const listener of Array.from(listeners)) {
    try {
      listener(event);
    } catch {
      // Isolate individual listener errors to match node-pty semantics.
    }
  }
  listeners.clear();
}

export function createBunTerminalPtySpawn(
  deps: BunPtyRuntimeDeps = {},
): (file: string, args?: string | readonly string[], options?: IPtyForkOptions) => IPty {
  const platform = deps.platform ?? process.platform;
  const exitFlushDelayMs = deps.exitFlushDelayMs ?? DEFAULT_EXIT_FLUSH_DELAY_MS;
  const createTerminal =
    deps.createTerminal ??
    ((options: BunTerminalOptions) => new (getBunSurface().Terminal)(options));
  const spawnProcess =
    deps.spawnProcess ??
    ((cmd: string[], options: BunSpawnOptions) => getBunSurface().spawn(cmd, options));

  return function spawnPty(
    file: string,
    args: string | readonly string[] = [],
    options: IPtyForkOptions = {},
  ): IPty {
    let cols = clampDimension(options.cols, DEFAULT_COLS);
    let rows = clampDimension(options.rows, DEFAULT_ROWS);
    let handleFlowControl = Boolean(options.handleFlowControl);
    let closed = false;
    let exitEvent: IExitEvent | null = null;
    let terminalExitSignal: number | undefined;
    let resolveTerminalExit!: () => void;
    const terminalExitPromise = new Promise<void>((resolve) => {
      resolveTerminalExit = resolve;
    });

    const dataListeners = new Set<(data: string) => void>();
    const exitListeners = new Set<(event: IExitEvent) => void>();
    const decoder = new TextDecoder("utf-8", { fatal: false });

    const terminal = createTerminal({
      cols,
      rows,
      ...(options.name ? { name: options.name } : {}),
      data(_term, chunk) {
        if (exitEvent !== null) return;
        const text = decoder.decode(chunk, { stream: true });
        notifyDataListeners(dataListeners, text);
      },
      exit(_term, _exitCode, signal) {
        // Workaround for Bun 1.5.0 Windows ConPTY bug where terminal.exit reports 0.
        // Exit code is always sourced from spawned.exited below.
        const parsedSignal = resolveSignalNumber(signal);
        if (parsedSignal !== undefined) {
          terminalExitSignal = parsedSignal;
        }
        resolveTerminalExit();
      },
    });

    const closeTerminalSafe = (): void => {
      if (closed) return;
      closed = true;
      try {
        terminal.close();
      } catch {
        // Terminal may already be closed by the runtime.
      }
    };

    const { cmd, windowsVerbatimArguments } = buildSpawnCommand(
      file,
      args,
      platform,
      options.env ?? process.env,
    );
    let spawned: BunSubprocessLike;
    try {
      spawned = spawnProcess(cmd, {
        ...(options.cwd ? { cwd: options.cwd } : {}),
        ...(options.env ? { env: options.env } : {}),
        terminal,
        ...(windowsVerbatimArguments ? { windowsVerbatimArguments: true } : {}),
      });
    } catch (error) {
      closeTerminalSafe();
      throw error;
    }

    const finalizeExit = async (): Promise<void> => {
      let exitCode = 0;
      try {
        const resolved = await spawned.exited;
        exitCode = typeof resolved === "number" && Number.isFinite(resolved) ? resolved : 0;
      } catch {
        exitCode = 1;
      }
      await Promise.race([terminalExitPromise, sleep(exitFlushDelayMs)]);
      if (exitEvent !== null) return;
      const trailing = decoder.decode();
      notifyDataListeners(dataListeners, trailing);
      closeTerminalSafe();
      const signal = terminalExitSignal ?? resolveSignalNumber(spawned.signalCode);
      exitEvent = signal !== undefined ? { exitCode, signal } : { exitCode };
      dataListeners.clear();
      notifyExitListeners(exitListeners, exitEvent);
    };

    void finalizeExit();

    return {
      get pid(): number {
        return spawned.pid;
      },
      get cols(): number {
        return cols;
      },
      set cols(value: number) {
        cols = clampDimension(value, cols);
      },
      get rows(): number {
        return rows;
      },
      set rows(value: number) {
        rows = clampDimension(value, rows);
      },
      get process(): string {
        return file;
      },
      get handleFlowControl(): boolean {
        return handleFlowControl;
      },
      set handleFlowControl(value: boolean) {
        handleFlowControl = Boolean(value);
      },
      onData(listener: (data: string) => void): IDisposable {
        if (exitEvent !== null) {
          return { dispose() {} };
        }
        dataListeners.add(listener);
        return {
          dispose() {
            dataListeners.delete(listener);
          },
        };
      },
      onExit(listener: (event: IExitEvent) => void): IDisposable {
        if (exitEvent !== null) {
          const snapshot = exitEvent;
          let active = true;
          queueMicrotask(() => {
            if (!active) return;
            try {
              listener(snapshot);
            } catch {
              // Isolate individual listener errors to match node-pty semantics.
            }
          });
          return {
            dispose() {
              active = false;
            },
          };
        }
        exitListeners.add(listener);
        return {
          dispose() {
            exitListeners.delete(listener);
          },
        };
      },
      resize(columns: number, nextRows: number): void {
        if (closed || exitEvent !== null) return;
        const safeCols = clampDimension(columns, cols);
        const safeRows = clampDimension(nextRows, rows);
        cols = safeCols;
        rows = safeRows;
        try {
          terminal.resize(safeCols, safeRows);
        } catch {
          // Process may have exited concurrently.
        }
      },
      clear(): void {
        // No-op: headless emulator manages clear state.
      },
      write(data: string): void {
        if (closed || exitEvent !== null) return;
        try {
          terminal.write(data);
        } catch {
          // Process may have exited concurrently.
        }
      },
      kill(signal?: string): void {
        if (exitEvent !== null) return;
        try {
          if (signal) {
            spawned.kill(signal);
          } else {
            spawned.kill();
          }
        } catch {
          // Process may already be gone.
        }
        if (platform === "win32") {
          closeTerminalSafe();
        }
      },
      pause(): void {
        // Not exposed by Bun.Terminal in 1.5; handled gracefully.
      },
      resume(): void {
        // Not exposed by Bun.Terminal in 1.5; handled gracefully.
      },
    };
  };
}

export const spawn = createBunTerminalPtySpawn();

export default { spawn };
