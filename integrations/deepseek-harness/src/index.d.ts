export type SandboxMode = "read-only" | "workspace-write" | "danger-full-access";
export type SandboxEnforcement = "full" | "partial";
export type ShellExpiryPolicy = "kill" | "none";
export type KrunNetworkConfig = "auto" | "offline" | "loopback" | "online";

export interface SandboxExecutionPolicy {
  mode: SandboxMode;
  workspaceRoot: string;
  additionalWritableRoots?: readonly string[];
  sessionId?: string;
}

export interface KrunShellConfig {
  /** Path to `krun-vm` binary (auto-discovered if omitted). */
  krunVmBin?: string;
  /** Path to sealed `krun` native runtime directory (defaults to `KRUN_VM_RUNTIME_DIR`). */
  runtimeDir?: string;
  /** Path to guest `rootfs.ext4` or `rootfs.tar.gz` (defaults to `KRUN_VM_IMAGE` or runtime dir). */
  image?: string;
  /** Optional isolated `KRUN_VM_STATE_DIR` override. */
  stateDir?: string;
  /** Explicit machine name (auto-generated ephemeral name when omitted). */
  machineName?: string;
  /** Attach to an already-created VM instead of creating/managing one. */
  connectExisting?: boolean;
  /** Guest mount path for the session workspace (must start with `/mnt/`, default `/mnt/workspace`). */
  guestWorkspacePath?: string;
  /** Default working directory when a request omits `workdir`. */
  cwd?: string;
  /** Default foreground timeout in ms (default `120000`). */
  timeoutMs?: number;
  /** Maximum allowed timeout in ms (default `600000`). */
  maxTimeoutMs?: number;
  /** Per-stream output capture cap in bytes (default `64000`). */
  maxOutputBytes?: number;
  /** Per-stream overflow spill file cap in bytes (default `67108864` / 64 MiB). */
  maxSpillBytes?: number;
  /** Keep generated spill files on disk after executor disposal (default `false`). */
  keepSpillFilesOnDispose?: boolean;
  /** Network mode: `auto` (`offline` in read-only, `online` otherwise), `offline`, `loopback`, or `online`. */
  networkMode?: KrunNetworkConfig;
  /** Attach `virtio-net` + pure-Rust `smoltcp` NAT on VM creation (default `true`). */
  enableNet?: boolean;
  /** Block private/RFC1918/loopback/DNS-rebind egress (default `true`). */
  blockPrivate?: boolean;
  /** Optional domain allowlist passed to `--egress-allow-domains`. */
  egressAllowDomains?: readonly string[];
  /** Optional domain denylist passed to `--egress-deny-domains`. */
  egressDenyDomains?: readonly string[];
  /** Optional read-only ext4 Scientific Computing Pack mounted at `/opt/krun/sci` (defaults to `KRUN_SCI_PACK`). */
  sciPack?: string;
  /** Optional read-only `--ro-block` specs (`<host_image>:<guest_path>:<fstype>`). */
  roBlocks?: readonly string[];
  /** Optional persistent writable `--cache-block` specs (`<host_image>:<guest_path>`). */
  cacheBlocks?: readonly string[];
  /** Optional vCPU count for managed VM creation. */
  vcpus?: number;
  /** Optional guest RAM in MiB for managed VM creation. */
  vmMemoryMiB?: number;
  /** Per-job cgroup2 memory ceiling in bytes. */
  memoryMaxBytes?: number;
  /** Per-job cgroup2 PID limit. */
  pidsMax?: number;
  /** Per-job cgroup2 CPU quota percentage. */
  cpuQuotaPercent?: number;
  /** Per-job `RLIMIT_FSIZE` single-file write ceiling in bytes. */
  maxFileSizeBytes?: number;
  /** Default sandbox mode when `ctx.sandboxPolicy` is absent (default `workspace-write`). */
  defaultSandboxMode?: SandboxMode;
  /** Eagerly boot the microVM in the background when the plugin loads (default `false`). */
  prewarm?: boolean;
  /** Stop the managed VM on plugin disposal (default `true`). */
  stopVmOnDispose?: boolean;
  /** Remove auto-generated ephemeral VM on plugin disposal (default `true`). */
  removeVmOnDispose?: boolean;
}

export interface SubprocessOutputRead {
  text: string;
  lossy: boolean;
  nextOffset: number;
  spillPath?: string;
}

export interface SubprocessOutputReader {
  readFrom(fromByte?: number): SubprocessOutputRead;
}

export interface CollectedOutput {
  text: string;
  truncated: boolean;
  spillPath?: string;
}

export interface ShellSandboxInfo {
  mode: SandboxMode;
  denied: boolean;
  enforcement?: SandboxEnforcement;
  runnerFailed?: boolean;
}

export interface ShellExecRequest {
  command: string;
  workdir?: string;
  timeoutMs?: number;
  onExpiry?: ShellExpiryPolicy;
  stdoutMaxBytes?: number;
  signal?: AbortSignal;
  stdin?: string;
  env?: Record<string, string>;
  dshEnv?: Record<string, string>;
  sandboxPolicy?: SandboxExecutionPolicy;
}

export interface ShellExecSpec {
  command: string;
  workdir: string;
  timeoutMs: number;
  onExpiry: ShellExpiryPolicy;
  stdoutMaxBytes: number;
  signal?: AbortSignal;
  stdin?: string;
  env?: Record<string, string>;
  dshEnv?: Record<string, string>;
  sandboxPolicy: SandboxExecutionPolicy | undefined;
}

export interface ShellRunResult {
  exitCode: number | null;
  signal: NodeJS.Signals | null;
  timedOut: boolean;
  aborted: boolean;
  timeoutMs: number;
  stdout: CollectedOutput;
  stderr: CollectedOutput;
  sandbox?: ShellSandboxInfo;
}

export type ShellProcessStatus = "running" | "completed" | "killed";

export interface ShellProcessRead {
  delta: string;
  lossy: boolean;
  stdoutSpillPath?: string;
  stderrSpillPath?: string;
}

export interface ShellExecution {
  status: ShellProcessStatus;
  exitCode: number | null;
  signal: NodeJS.Signals | null;
  readonly done: Promise<void>;
  sandbox?: ShellSandboxInfo;
  observed: {
    stdout: SubprocessOutputReader;
    stderr: SubprocessOutputReader;
  };
  readOutput(): ShellProcessRead;
  kill(): boolean;
  result(): Promise<ShellRunResult>;
}

export class BoundedStreamBuffer {
  constructor(
    maxBytes?: number,
    opts?: { maxSpillBytes?: number; createSpillFile?: () => string },
  );
  readonly totalBytes: number;
  readonly truncated: boolean;
  readonly spillPath: string | undefined;
  push(chunk: Buffer | string): void;
  close(): void;
  readFrom(fromByte?: number): SubprocessOutputRead;
  toCollectedOutput(): CollectedOutput;
}

export class KrunMicroVmRuntime {
  constructor(config?: KrunShellConfig);
  readonly machineName: string;
  readonly guestShell: string;
  readonly guestTools: {
    bash: boolean;
    python3: boolean;
    node: boolean;
    npm: boolean;
    git: boolean;
  };
  readonly guestWorkspacePath: string;
  readonly activeLeaseCount: number;
  ensureStarted(): Promise<void>;
  prepareMounts(opts: {
    workspaceRoot: string;
    workdir: string;
    readOnly: boolean;
    additionalWritableRoots?: readonly string[];
  }): Promise<{
    mounts: Array<{ leaseId: string; guestPath: string; readOnly: boolean }>;
    guestCwd: string;
    extraGuestRoots: string[];
  }>;
  exec(opts: Record<string, unknown>): Promise<{
    exitCode: number;
    stdout: Buffer;
    stderr: Buffer;
    timedOut: boolean;
    cancelled: boolean;
    oomKilled: boolean;
  }>;
  cancel(jobId: string): void;
  dispose(): Promise<void>;
}

export class KrunShellExecutor {
  constructor(
    config?: KrunShellConfig,
    deps?: {
      sandboxPolicy?: { defaultMode: SandboxMode; resolve(req?: unknown): SandboxExecutionPolicy };
      runtime?: KrunMicroVmRuntime;
    },
  );
  readonly sandboxMode: SandboxMode | undefined;
  readonly program: { readonly dialect: "bash"; readonly executable: string };
  readonly runtime: KrunMicroVmRuntime;
  resolve(request: ShellExecRequest): ShellExecSpec;
  execute(spec: ShellExecSpec): Promise<ShellExecution>;
  dispose(): Promise<void>;
}

export interface PythonWorkerOptions {
  workdir?: string;
  workspaceRoot?: string;
  readOnly?: boolean;
  additionalWritableRoots?: readonly string[];
  network?: "offline" | "loopback" | "online";
  env?: Record<string, string>;
  pythonBin?: string;
  sessionId?: string;
  /** Optional module names to import eagerly on start (e.g. `["numpy", "scipy"]`). */
  preload?: readonly string[];
  timeoutMs?: number;
}

export interface PythonEvalResult {
  id: string;
  ok: boolean;
  stdout: string;
  stderr: string;
  error: string | null;
  durationMs: number;
}

export class KrunPythonWorker {
  constructor(runtime: KrunMicroVmRuntime, opts?: PythonWorkerOptions);
  start(): Promise<void>;
  eval(code: string, opts?: { timeoutMs?: number }): Promise<PythonEvalResult>;
  reset(): Promise<PythonEvalResult>;
  close(): Promise<void>;
}

export function createKrunPythonWorker(
  executorOrRuntime: KrunShellExecutor | KrunMicroVmRuntime,
  opts?: PythonWorkerOptions,
): KrunPythonWorker;

export function createKrunShellExecutor(
  config?: KrunShellConfig,
  deps?: {
    sandboxPolicy?: { defaultMode: SandboxMode; resolve(req?: unknown): SandboxExecutionPolicy };
    runtime?: KrunMicroVmRuntime;
  },
): KrunShellExecutor;

export function discoverKrunEnvironment(
  config?: KrunShellConfig,
  env?: NodeJS.ProcessEnv,
): {
  krunVmBin: string;
  runtimeDir?: string;
  image?: string;
  env: NodeJS.ProcessEnv;
};

export function mapHostPathToGuest(
  workspaceRoot: string,
  targetPath: string,
  guestMountRoot?: string,
): string | null;

export function resolveHostDirectory(
  dirPath: string,
  opts?: { rejectSymlink?: boolean; label?: string },
): string;

export const name: "krun-shell";
export const inject: readonly ["sandboxPolicy"];
export function apply(ctx: unknown, config?: KrunShellConfig): KrunShellExecutor;

declare const plugin: {
  readonly name: typeof name;
  readonly inject: typeof inject;
  readonly apply: typeof apply;
};
export default plugin;
