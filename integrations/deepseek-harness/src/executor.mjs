import { BoundedStreamBuffer, formatShellDelta } from "./output.mjs";
import { KrunMicroVmRuntime } from "./runtime.mjs";

/** Model-friendly terminal overrides matching `@deepseek-ai/dsh-bash-local`. */
export const ENV_OVERRIDES = Object.freeze({
  NO_COLOR: "1",
  TERM: "dumb",
  PAGER: "cat",
  GIT_PAGER: "cat",
});

const DENIAL_SIGNATURES = [
  "read-only file system",
  "permission denied",
  "operation not permitted",
  "erofs",
  "eacces",
];

const DEFAULT_TIMEOUT_MS = 120_000;
const DEFAULT_MAX_TIMEOUT_MS = 600_000;
const DEFAULT_MAX_OUTPUT_BYTES = 64_000;

function assertPositiveFinite(name, value) {
  if (!Number.isFinite(value) || value <= 0) {
    throw new RangeError(`krun-shell: ${name} must be a positive finite number, got ${value}`);
  }
}

function matchesDenialSignature(exitCode, stderrText) {
  if (exitCode === null || exitCode === 0) return false;
  const low = stderrText.toLowerCase();
  return DENIAL_SIGNATURES.some((sig) => low.includes(sig));
}

function resolveNetworkMode(configMode, sandboxMode) {
  if (configMode === "offline" || configMode === "loopback" || configMode === "online") {
    return configMode;
  }
  return sandboxMode === "read-only" ? "offline" : "online";
}

function sanitizeEnv(envObj) {
  const out = {};
  if (!envObj || typeof envObj !== "object") return out;
  for (const [k, v] of Object.entries(envObj)) {
    if (typeof k === "string" && k.length > 0 && typeof v === "string") {
      out[k] = v;
    }
  }
  return out;
}

/**
 * DeepSeek Harness `ctx.shell` (`ShellExecutor`) implementation backed by a
 * persistent `krun` Linux microVM warm execution broker.
 */
export class KrunShellExecutor {
  #config;
  #runtime;
  #sandboxPolicy;
  #jobSeq = 0;
  #activeCancels = new Set();

  constructor(config = {}, deps = {}) {
    const timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const maxTimeoutMs = config.maxTimeoutMs ?? DEFAULT_MAX_TIMEOUT_MS;
    const maxOutputBytes = config.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES;
    assertPositiveFinite("timeoutMs", timeoutMs);
    assertPositiveFinite("maxTimeoutMs", maxTimeoutMs);
    assertPositiveFinite("maxOutputBytes", maxOutputBytes);

    this.#config = {
      ...config,
      timeoutMs,
      maxTimeoutMs,
      maxOutputBytes,
      networkMode: config.networkMode ?? "auto",
      defaultSandboxMode: config.defaultSandboxMode ?? "workspace-write",
    };
    this.#sandboxPolicy = deps.sandboxPolicy;
    this.#runtime = deps.runtime ?? new KrunMicroVmRuntime(this.#config);
  }

  /** Configured default sandbox mode (advertised to `tool-bash` and `permission-presets`). */
  get sandboxMode() {
    if (this.#sandboxPolicy?.defaultMode !== undefined) {
      return this.#sandboxPolicy.defaultMode;
    }
    return this.#config.defaultSandboxMode;
  }

  /** Shell dialect and executable identity reported to DeepSeek Harness consumers. */
  get program() {
    return { dialect: "bash", executable: "bash" };
  }

  /** Underlying krun microVM runtime (for inspection / health checks). */
  get runtime() {
    return this.#runtime;
  }

  /**
   * Resolve a caller's `ShellExecRequest` into a fully-specified `ShellExecSpec`.
   */
  resolve(request) {
    if (!request || typeof request.command !== "string") {
      throw new TypeError("krun-shell: request.command must be a string");
    }
    const rawTimeout = request.timeoutMs ?? this.#config.timeoutMs;
    assertPositiveFinite("request.timeoutMs", rawTimeout);
    const timeoutMs = Math.min(rawTimeout, this.#config.maxTimeoutMs);

    const stdoutMaxBytes = request.stdoutMaxBytes ?? this.#config.maxOutputBytes;
    assertPositiveFinite("request.stdoutMaxBytes", stdoutMaxBytes);

    const onExpiry = request.onExpiry ?? "kill";
    if (onExpiry !== "kill" && onExpiry !== "none") {
      throw new RangeError(`krun-shell: invalid onExpiry ${JSON.stringify(onExpiry)}`);
    }

    const workdir = request.workdir ?? this.#config.cwd ?? process.cwd();
    const sandboxPolicy =
      request.sandboxPolicy ??
      (this.#sandboxPolicy ? this.#sandboxPolicy.resolve() : {
        mode: this.#config.defaultSandboxMode,
        workspaceRoot: workdir,
      });

    return {
      command: request.command,
      workdir,
      timeoutMs,
      onExpiry,
      stdoutMaxBytes,
      ...(request.signal ? { signal: request.signal } : {}),
      ...(request.stdin !== undefined ? { stdin: request.stdin } : {}),
      ...(request.env !== undefined ? { env: request.env } : {}),
      ...(request.dshEnv !== undefined ? { dshEnv: request.dshEnv } : {}),
      sandboxPolicy,
    };
  }

  /**
   * Execute a resolved `ShellExecSpec` inside the persistent `krun` microVM.
   * Returns a live `ShellExecution` handle supporting both foreground `result()`
   * and incremental background `readOutput()` / `observed` / `kill()`.
   */
  async execute(spec) {
    const policy = spec.sandboxPolicy ?? {
      mode: this.sandboxMode ?? "workspace-write",
      workspaceRoot: spec.workdir,
    };
    const mode = policy.mode;
    const readOnly = mode === "read-only";
    const network = resolveNetworkMode(this.#config.networkMode, mode);

    const stdoutBuf = new BoundedStreamBuffer(spec.stdoutMaxBytes);
    const stderrBuf = new BoundedStreamBuffer(this.#config.maxOutputBytes);

    // Fused first-cause abort controller: timeout vs caller signal vs explicit kill().
    const execAbort = new AbortController();
    let firstCause = null; // 'timeout' | 'abort' | 'kill' | null
    let timer = null;

    const triggerCause = (cause) => {
      if (firstCause !== null) return;
      firstCause = cause;
      execAbort.abort(new Error(`krun-shell: ${cause}`));
    };

    const onCallerAbort = () => triggerCause("abort");
    if (spec.signal) {
      if (spec.signal.aborted) {
        triggerCause("abort");
      } else {
        spec.signal.addEventListener("abort", onCallerAbort, { once: true });
      }
    }
    if (spec.onExpiry === "kill") {
      timer = setTimeout(() => triggerCause("timeout"), spec.timeoutMs);
      timer.unref?.();
    }

    const disarm = () => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      if (spec.signal) {
        spec.signal.removeEventListener("abort", onCallerAbort);
      }
    };

    // Preparation phase: ensure microVM is booted & workspace FUSE lease is mounted.
    let prepared = null;
    let preparationTimedOut = false;
    let providerFailure = null;

    if (firstCause === "abort") {
      disarm();
      throw spec.signal.reason ?? new Error("Aborted");
    }

    try {
      prepared = await Promise.race([
        this.#runtime.prepareMounts({
          workspaceRoot: policy.workspaceRoot,
          workdir: spec.workdir,
          readOnly,
          additionalWritableRoots: policy.additionalWritableRoots,
        }),
        new Promise((_, reject) => {
          execAbort.signal.addEventListener(
            "abort",
            () => reject(execAbort.signal.reason ?? new Error("Aborted")),
            { once: true },
          );
        }),
      ]);
    } catch (err) {
      if (firstCause === "abort") {
        disarm();
        throw spec.signal?.reason ?? err;
      }
      if (firstCause === "timeout") {
        preparationTimedOut = true;
      } else {
        providerFailure = {
          error: err,
          note: `krun microVM failed before command execution: ${err?.message ?? String(err)}`,
        };
      }
    }

    const jobId = `dsh-job-${++this.#jobSeq}`;
    let stdoutOffset = 0;
    let stderrOffset = 0;
    let providerFailureReported = false;
    let resultPromise;

    const observedStderr = {
      readFrom(fromByte = 0) {
        if (!providerFailure) return stderrBuf.readFrom(fromByte);
        const note = Buffer.from(providerFailure.note, "utf8");
        const start = Math.max(0, Math.floor(fromByte));
        return {
          text: note.subarray(Math.min(start, note.length)).toString("utf8"),
          nextOffset: note.length,
          lossy: false,
        };
      },
    };

    const cancelActive = () => {
      triggerCause("kill");
      this.#runtime.cancel(jobId);
    };

    const proc = {
      status: "running",
      exitCode: null,
      signal: null,
      sandbox: undefined,
      observed: {
        stdout: { readFrom: (fromByte = 0) => stdoutBuf.readFrom(fromByte) },
        stderr: observedStderr,
      },
      done: null,
      readOutput() {
        const out = stdoutBuf.readFrom(stdoutOffset);
        const err = stderrBuf.readFrom(stderrOffset);
        stdoutOffset = out.nextOffset;
        stderrOffset = err.nextOffset;
        let note = "";
        if (providerFailure && !providerFailureReported) {
          providerFailureReported = true;
          note = providerFailure.note;
        }
        return formatShellDelta(out, err, note);
      },
      kill() {
        if (proc.status !== "running") return false;
        proc.status = "killed";
        cancelActive();
        return true;
      },
      result() {
        resultPromise ??= proc.done.then(() => {
          if (providerFailure) throw providerFailure.error;
          return {
            exitCode: proc.exitCode,
            signal: proc.signal,
            timedOut: firstCause === "timeout",
            aborted: firstCause === "abort",
            timeoutMs: spec.timeoutMs,
            stdout: stdoutBuf.toCollectedOutput(),
            stderr: stderrBuf.toCollectedOutput(),
            sandbox: proc.sandbox,
          };
        });
        return resultPromise;
      },
    };

    if (preparationTimedOut) {
      disarm();
      proc.status = "killed";
      proc.exitCode = null;
      proc.signal = null;
      proc.sandbox = { mode, denied: false, enforcement: "full" };
      proc.done = Promise.resolve();
      return proc;
    }

    if (providerFailure) {
      disarm();
      proc.status = "killed";
      proc.exitCode = null;
      proc.signal = null;
      proc.sandbox = { mode, denied: false, enforcement: "full", runnerFailed: true };
      proc.done = Promise.resolve();
      return proc;
    }

    const env = {
      ...ENV_OVERRIDES,
      ...sanitizeEnv(spec.env),
      ...sanitizeEnv(spec.dshEnv),
      KRUN_SANDBOX_MODE: mode,
      KRUN_GUEST_WORKSPACE: this.#runtime.guestWorkspacePath,
      ...(prepared.extraGuestRoots.length > 0
        ? { KRUN_EXTRA_WRITABLE_ROOTS: prepared.extraGuestRoots.join(":") }
        : {}),
    };

    const execOpts = {
      jobId,
      argv: [this.#runtime.guestShell, "-c", spec.command],
      cwd: prepared.guestCwd,
      env,
      network,
      mounts: prepared.mounts,
      signal: execAbort.signal,
      onStdout: (chunk) => stdoutBuf.push(chunk),
      onStderr: (chunk) => stderrBuf.push(chunk),
    };
    if (spec.onExpiry === "kill") execOpts.timeoutMs = spec.timeoutMs;
    if (spec.stdin !== undefined) execOpts.stdin = spec.stdin;
    if (this.#config.memoryMaxBytes) execOpts.memoryMaxBytes = this.#config.memoryMaxBytes;
    if (this.#config.pidsMax) execOpts.pidsMax = this.#config.pidsMax;
    if (this.#config.cpuQuotaPercent) execOpts.cpuQuotaPercent = this.#config.cpuQuotaPercent;
    if (this.#config.maxFileSizeBytes) execOpts.maxFileSizeBytes = this.#config.maxFileSizeBytes;

    this.#activeCancels.add(cancelActive);
    proc.done = this.#runtime
      .exec(execOpts)
      .then(
        (res) => {
          if (res.timedOut && firstCause === null) firstCause = "timeout";
          const terminated =
            firstCause !== null || res.cancelled || res.timedOut || res.oomKilled;
          proc.status = terminated ? "killed" : "completed";
          proc.exitCode = terminated ? null : res.exitCode;
          proc.signal = terminated ? "SIGKILL" : null;
          const stderrText = stderrBuf.toCollectedOutput().text;
          const denied =
            !terminated &&
            mode !== "danger-full-access" &&
            matchesDenialSignature(res.exitCode, stderrText);
          proc.sandbox = { mode, denied, enforcement: "full" };
        },
        (err) => {
          proc.status = "killed";
          proc.exitCode = null;
          proc.signal = null;
          providerFailure = {
            error: err,
            note: `krun broker failed: ${err?.message ?? String(err)}`,
          };
          proc.sandbox = { mode, denied: false, enforcement: "full", runnerFailed: true };
        },
      )
      .finally(() => {
        this.#activeCancels.delete(cancelActive);
        disarm();
      });

    return proc;
  }

  async dispose() {
    for (const cancel of Array.from(this.#activeCancels)) {
      try {
        cancel();
      } catch {}
    }
    this.#activeCancels.clear();
    await this.#runtime.dispose();
  }
}

export function createKrunShellExecutor(config = {}, deps = {}) {
  return new KrunShellExecutor(config, deps);
}
