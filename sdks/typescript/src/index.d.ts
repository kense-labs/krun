export type NetworkMode = "offline" | "loopback" | "online";

export interface ReadyInfo {
  type: "ready";
  guestPid?: number;
  poolSlots?: number;
  cgroupV2?: boolean;
  cgroupControllers?: string[];
  seccompEnabled?: boolean;
  pidNamespaceIsolation?: boolean;
  loopbackNetnsIsolated?: boolean;
  ptySupported?: boolean;
  managedServices?: boolean;
  fuseBinaryFrames?: boolean;
  cacheRoot?: string;
  [key: string]: unknown;
}

export interface MountGrant {
  leaseId?: string;
  hostPath?: string;
  guestPath: string;
  readOnly?: boolean;
}

export interface ExecOptions {
  jobId?: string;
  argv: string[];
  cwd?: string;
  env?: Record<string, string>;
  uid?: number;
  gid?: number;
  network?: NetworkMode;
  timeoutMs?: number;
  memoryMaxBytes?: number;
  pidsMax?: number;
  cpuQuotaPercent?: number;
  maxFileSizeBytes?: number;
  isolatePid?: boolean;
  stdin?: Buffer | string;
  mounts?: MountGrant[];
  signal?: AbortSignal;
  onStdout?: (chunk: Buffer) => void;
  onStderr?: (chunk: Buffer) => void;
  /** When false, skip retaining stdout/stderr in memory (for streaming callers using onStdout/onStderr). Defaults to true. */
  collectOutput?: boolean;
}

export interface ExecOutput {
  exitCode: number;
  stdout: Buffer;
  stderr: Buffer;
  timedOut: boolean;
  cancelled: boolean;
  oomKilled: boolean;
  memoryPeakBytes?: number;
  cpuTimeMs?: number;
  pidsPeak?: number;
}

export interface SessionOptions {
  timeoutMs?: number;
  sessionId: string;
  argv: string[];
  cwd?: string;
  env?: Record<string, string>;
  uid?: number;
  gid?: number;
  network?: NetworkMode;
  pty?: boolean;
  cols?: number;
  rows?: number;
  mounts?: MountGrant[];
  /** When false, skip retaining unbounded session stdout/stderr buffers in memory. Defaults to true. */
  collectOutput?: boolean;
}

export interface SessionHandle {
  readonly sessionId: string;
  writeStdin(data: Buffer | string): void;
  endStdin(): Promise<void>;
  resize(cols: number, rows: number): Promise<Record<string, unknown>>;
  signal(sig: string): void;
  onStdout(cb: (chunk: Buffer) => void): void;
  offStdout(cb: (chunk: Buffer) => void): void;
  onStderr(cb: (chunk: Buffer) => void): void;
  offStderr(cb: (chunk: Buffer) => void): void;
  waitExit(): Promise<{ exitCode: number; stdout: Buffer; stderr: Buffer }>;
}

export interface ReclaimOptions {
  dropCaches?: boolean;
  gcDisk?: boolean;
  fstrim?: boolean;
  maxCacheBytes?: number;
}

export interface ConnectOptions {
  krunVmBin?: string;
  machineName: string;
  autoStart?: boolean;
  /** Ephemeral single-owner session: zero-copy root overlay / in-process VMM + cleanup on exit. */
  ephemeral?: boolean;
  /** Serve dynamic workspace-io FUSE leases in-process inside the broker (`hostPath` on `mountWorkspace`). */
  inlineWorkspaceIo?: boolean;
  /** Optional inline machine creation flags (`--image`, `--net`, `--ro-block`, etc.) passed to `machine broker --start`. */
  createArgs?: string[];
  env?: NodeJS.ProcessEnv;
}

export function encodeFrame(obj: Record<string, unknown>): Buffer;
export function decodeFrames(
  buf: Buffer,
  onFrame: (obj: Record<string, unknown>) => void,
): Buffer;

export class FrameAccumulator {
  readonly bufferedBytes: number;
  push(chunk: Buffer, onFrame: (obj: Record<string, unknown>) => void): void;
}

export class BrokerError extends Error {
  readonly requestId: string;
  readonly code: string;
  constructor(requestId: string, code: string);
}

export class BrokerClient {
  readonly readyInfo: ReadyInfo;
  readonly isClosed: boolean;
  static connect(opts: ConnectOptions): Promise<BrokerClient>;
  exec(opts: ExecOptions): Promise<ExecOutput>;
  cancel(jobId: string): void;
  openSession(opts: SessionOptions): SessionHandle;
  mountWorkspace(
    leaseId: string,
    guestPath: string,
    opts?: {
      fuseToken?: string;
      hostPath?: string;
      readOnly?: boolean;
      readOnlyFiles?: string[];
      cacheSubdirs?: string[];
    },
  ): Promise<Record<string, unknown>>;
  unmountWorkspace(leaseId: string): Promise<Record<string, unknown>>;
  serviceStart(opts: {
    serviceId: string;
    argv: string[];
    network?: NetworkMode;
    readyPort?: number;
    readyTimeoutMs?: number;
  }): Promise<Record<string, unknown>>;
  serviceLogs(serviceId: string): Promise<Record<string, unknown>>;
  serviceStop(serviceId: string): Promise<Record<string, unknown>>;
  serviceList(): Promise<Record<string, unknown>>;
  health(): Promise<Record<string, unknown>>;
  clockSync(epochMs?: number): Promise<Record<string, unknown>>;
  reclaim(opts?: ReclaimOptions): Promise<Record<string, unknown>>;
  shutdown(opts?: { fast?: boolean }): Promise<void>;
}

export class WsIoLeaseServer {
  readonly endpoint: string;
  static start(opts: {
    krunVmBin?: string;
    endpoint: string;
    env?: NodeJS.ProcessEnv;
  }): Promise<WsIoLeaseServer>;
  addLease(
    token: string,
    hostPath: string,
    opts?: { readOnly?: boolean; readOnlyFiles?: string[] },
  ): Promise<Record<string, unknown>>;
  removeLease(token: string): Promise<Record<string, unknown>>;
  close(): Promise<void>;
}
