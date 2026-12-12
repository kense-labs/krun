export declare const FileType: Readonly<{
  FILE: "file";
  DIR: "dir";
}>;

export type FileTypeValue = (typeof FileType)[keyof typeof FileType];

export declare const FilesystemEventType: Readonly<{
  CREATE: "create";
  WRITE: "write";
  REMOVE: "remove";
  RENAME: "rename";
  CHMOD: "chmod";
}>;

export type FilesystemEventTypeValue =
  (typeof FilesystemEventType)[keyof typeof FilesystemEventType];

export interface FilesystemEvent {
  type: FilesystemEventTypeValue;
  name: string;
}

export interface WatchHandle {
  readonly backend?: "inotify" | "poll";
  stop(): Promise<void>;
}

export declare class SandboxError extends Error {}
export declare class TimeoutError extends SandboxError {}
export declare class NotFoundError extends SandboxError {}
export declare class InvalidArgumentError extends SandboxError {}

export declare class CommandExitError extends SandboxError {
  readonly stdout: string;
  readonly stderr: string;
  readonly exitCode: number;
  readonly error?: string;
}

export declare class EntryInfo {
  readonly name: string;
  readonly type: FileTypeValue;
  readonly path: string;
  readonly size: number;
  readonly mode: number;
  readonly permissions: string;
  readonly owner: string;
  readonly group: string;
  readonly modifiedTime?: Date;
  readonly symlinkTarget?: string;
}

export declare class WriteInfo {
  readonly name: string;
  readonly type: FileTypeValue;
  readonly path: string;
}

export declare class SandboxInfo {
  readonly sandboxId: string;
  readonly templateId: string;
  readonly name?: string;
  readonly metadata: Record<string, string>;
  readonly startedAt: Date;
  readonly endAt: Date;
}

export declare class SandboxMetric {
  readonly timestamp: Date;
  readonly cpuCount: number;
  readonly cpuUsedPct: number;
  readonly memUsed: number;
  readonly memTotal: number;
  readonly diskUsed: number;
  readonly diskTotal: number;
  toJSON(): Record<string, unknown>;
}

export declare class CommandResult {
  readonly stdout: string;
  readonly stderr: string;
  readonly exitCode: number;
  readonly error?: string;
}

export declare class ProcessInfo {
  readonly pid: number;
  readonly tag?: string;
  readonly cmd: string;
  readonly args: string[];
  readonly envs: Record<string, string>;
  readonly cwd?: string;
}

export declare class Logs {
  readonly stdout: string[];
  readonly stderr: string[];
  toJSON(): { stdout: string[]; stderr: string[] };
}

export declare class ExecutionError {
  readonly name: string;
  readonly value: string;
  readonly traceback: string;
  toJSON(): { name: string; value: string; traceback: string };
}

export declare class Result {
  readonly text?: string;
  readonly html?: string;
  readonly markdown?: string;
  readonly svg?: string;
  readonly png?: string;
  readonly jpeg?: string;
  readonly pdf?: string;
  readonly latex?: string;
  readonly json?: unknown;
  readonly javascript?: string;
  readonly data?: unknown;
  readonly chart?: unknown;
  readonly isMainResult: boolean;
  readonly extra: Record<string, unknown>;
  formats(): string[];
  toJSON(): Record<string, unknown>;
}

export declare class Execution {
  readonly results: Result[];
  readonly logs: Logs;
  readonly error?: ExecutionError;
  readonly executionCount?: number;
  readonly text: string | undefined;
  toJSON(): Record<string, unknown>;
}

export declare class Context {
  readonly id: string;
  readonly language: string;
  readonly cwd: string;
}

export interface OutputMessage {
  line: string;
  timestamp: number;
  error: boolean;
}

export interface SandboxCreateOptions {
  template?: string;
  sandboxId?: string;
  machineName?: string;
  persistent?: boolean;
  removeOnKill?: boolean;
  timeoutMs?: number;
  metadata?: Record<string, string>;
  envs?: Record<string, string>;
  allowInternetAccess?: boolean;
  enableNet?: boolean;
  blockPrivate?: boolean;
  egressAllowDomains?: string[];
  egressDenyDomains?: string[];
  roBlocks?: string[];
  cacheBlocks?: string[];
  sciPack?: string;
  workspaceDir?: string;
  workspaceReadOnly?: boolean;
  cwd?: string;
  network?: "online" | "loopback" | "offline";
  hostDomain?: string;
  vcpus?: number;
  vmMemoryMiB?: number;
  krunVmBin?: string;
  runtimeDir?: string;
  image?: string;
  stateDir?: string;
}

export interface CommandRunOptions {
  cwd?: string;
  envs?: Record<string, string>;
  user?: string | number;
  timeoutMs?: number;
  stdin?: string | Uint8Array;
  background?: boolean;
  tag?: string;
  network?: "online" | "loopback" | "offline";
  onStdout?: (data: string) => void;
  onStderr?: (data: string) => void;
}

export interface PtyCreateOptions {
  cols?: number;
  rows?: number;
  cwd?: string;
  envs?: Record<string, string>;
  user?: string | number;
  timeoutMs?: number;
  network?: "online" | "loopback" | "offline";
  onData?: (data: Uint8Array) => void;
}

export interface RunCodeOptions {
  language?: "python" | "py" | "javascript" | "js" | "bash" | "sh";
  context?: Context | string;
  envs?: Record<string, string>;
  timeoutMs?: number;
  requestTimeoutMs?: number;
  onStdout?: (msg: OutputMessage) => void;
  onStderr?: (msg: OutputMessage) => void;
  onResult?: (result: Result) => void;
  onError?: (error: ExecutionError) => void;
}

export declare class CommandHandle {
  readonly pid: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly exitCode?: number;
  readonly error?: string;
  wait(): Promise<CommandResult>;
  sendStdin(data: string | Uint8Array): Promise<void>;
  sendInput(data: string | Uint8Array): Promise<void>;
  resize(size: { cols: number; rows: number }): Promise<void>;
  kill(): Promise<boolean>;
  disconnect(): Promise<void>;
}

export declare class SandboxPaginator {
  readonly hasNext: boolean;
  nextItems(): Promise<SandboxInfo[]>;
}

export interface FilesystemApi {
  read(path: string, opts?: { format?: "text"; user?: string | number; requestTimeoutMs?: number }): Promise<string>;
  read(path: string, opts: { format: "bytes"; user?: string | number; requestTimeoutMs?: number }): Promise<Uint8Array>;
  read(path: string, opts: { format: "blob"; user?: string | number; requestTimeoutMs?: number }): Promise<Blob>;
  read(
    path: string,
    opts: { format: "stream"; user?: string | number; requestTimeoutMs?: number },
  ): Promise<ReadableStream<Uint8Array>>;
  write(
    path: string,
    data: string | Uint8Array | ArrayBuffer | Blob | ReadableStream<Uint8Array>,
    opts?: { user?: string | number; requestTimeoutMs?: number },
  ): Promise<WriteInfo>;
  writeFiles(
    files: Array<{ path: string; data: string | Uint8Array | ArrayBuffer | Blob }>,
    opts?: { user?: string | number; requestTimeoutMs?: number },
  ): Promise<WriteInfo[]>;
  list(
    path: string,
    opts?: { depth?: number; user?: string | number; requestTimeoutMs?: number },
  ): Promise<EntryInfo[]>;
  getInfo(path: string, opts?: { user?: string | number; requestTimeoutMs?: number }): Promise<EntryInfo>;
  exists(path: string, opts?: { user?: string | number; requestTimeoutMs?: number }): Promise<boolean>;
  makeDir(path: string, opts?: { user?: string | number; requestTimeoutMs?: number }): Promise<boolean>;
  rename(
    oldPath: string,
    newPath: string,
    opts?: { user?: string | number; requestTimeoutMs?: number },
  ): Promise<EntryInfo>;
  remove(path: string, opts?: { user?: string | number; requestTimeoutMs?: number }): Promise<void>;
  watchDir(
    path: string,
    onEvent: (event: FilesystemEvent) => void | Promise<void>,
    opts?: {
      recursive?: boolean;
      intervalMs?: number;
      timeoutMs?: number;
      user?: string | number;
      onExit?: (err?: unknown) => void;
    },
  ): Promise<WatchHandle>;
}

export interface CommandsApi {
  run(cmd: string, opts?: CommandRunOptions & { background?: false }): Promise<CommandResult>;
  run(cmd: string, opts: CommandRunOptions & { background: true }): Promise<CommandHandle>;
  start(cmd: string, opts?: CommandRunOptions): Promise<CommandHandle>;
  list(): Promise<ProcessInfo[]>;
  connect(
    pid: number,
    opts?: { onStdout?: (data: string) => void; onStderr?: (data: string) => void },
  ): Promise<CommandHandle>;
  sendStdin(pid: number, data: string | Uint8Array): Promise<void>;
  kill(pid: number): Promise<boolean>;
}

export interface PtyApi {
  create(opts?: PtyCreateOptions): Promise<CommandHandle>;
  connect(pid: number, opts?: { onData?: (data: Uint8Array) => void }): Promise<CommandHandle>;
  sendInput(pid: number, data: string | Uint8Array): Promise<void>;
  resize(pid: number, size: { cols: number; rows: number }): Promise<void>;
  kill(pid: number): Promise<boolean>;
}

export declare class Sandbox {
  readonly sandboxId: string;
  readonly defaultCwd: string;
  readonly isDisposed: boolean;
  readonly files: FilesystemApi;
  readonly commands: CommandsApi;
  readonly pty: PtyApi;

  static create(opts?: SandboxCreateOptions): Promise<Sandbox>;
  static create(template: string, opts?: SandboxCreateOptions): Promise<Sandbox>;
  static connect(
    sandboxId: string,
    opts?: { timeoutMs?: number; autoStart?: boolean; krunVmBin?: string; runtimeDir?: string; stateDir?: string },
  ): Promise<Sandbox>;
  static list(opts?: {
    query?: { metadata?: Record<string, string> };
    limit?: number;
    stateDir?: string;
  }): SandboxPaginator;
  static kill(sandboxId: string, opts?: { krunVmBin?: string; stateDir?: string }): Promise<boolean>;

  setTimeout(timeoutMs: number): Promise<void>;
  getHost(port: number): string;
  getInfo(): Promise<SandboxInfo>;
  getMetrics(): Promise<SandboxMetric[]>;
  isRunning(): Promise<boolean>;
  kill(): Promise<boolean>;

  runCode(code: string, opts?: RunCodeOptions): Promise<Execution>;
  createCodeContext(opts?: { cwd?: string; language?: string; requestTimeoutMs?: number }): Promise<Context>;
  listCodeContexts(): Promise<Context[]>;
  restartCodeContext(context: Context | string): Promise<void>;
  removeCodeContext(context: Context | string): Promise<void>;

  [Symbol.asyncDispose](): Promise<void>;
}

export declare const CodeInterpreter: typeof Sandbox;
export declare function discoverKrunEnvironment(
  config?: Record<string, unknown>,
  env?: NodeJS.ProcessEnv,
): { krunVmBin: string; runtimeDir?: string; image?: string; env: NodeJS.ProcessEnv };

export declare function resolveTemplate(
  templateId: string,
  env?: NodeJS.ProcessEnv,
): Record<string, unknown> | null;
export declare function registerTemplate(
  name: string,
  manifest: Record<string, unknown>,
  env?: NodeJS.ProcessEnv,
): Record<string, unknown>;
export declare function listTemplates(env?: NodeJS.ProcessEnv): Record<string, unknown>[];

export interface E2bGatewayOptions {
  host?: string;
  port?: number;
  apiKey?: string;
  maxSandboxes?: number;
  maxJsonBytes?: number;
  maxUploadBytes?: number;
  defaultCreateOpts?: SandboxCreateOptions;
}

export declare class E2bGatewayServer {
  constructor(opts?: E2bGatewayOptions);
  readonly apiKey: string;
  readonly maxSandboxes: number;
  readonly isClosing: boolean;
  readonly isClosed: boolean;
  readonly activeSandboxCount: number;
  readonly inflightCreateCount: number;
  readonly reservedSlotCount: number;
  readonly address: { host: string; port: number; url: string } | null;
  readonly url: string | null;
  start(): Promise<this>;
  close(): Promise<void>;
}

export declare function startE2bGateway(opts?: E2bGatewayOptions): Promise<E2bGatewayServer>;
