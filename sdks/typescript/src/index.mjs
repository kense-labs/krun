import { spawn } from "node:child_process";
import { existsSync, realpathSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { createInterface } from "node:readline";

const MAX_BROKER_FRAME_BYTES = 16 * 1024 * 1024;

export class BrokerError extends Error {
  constructor(requestId, code) {
    super(`broker error (${requestId}): ${code}`);
    this.name = "BrokerError";
    this.requestId = requestId;
    this.code = code;
  }
}

export function encodeFrame(obj) {
  const payload = Buffer.from(JSON.stringify(obj), "utf8");
  if (payload.length === 0 || payload.length > MAX_BROKER_FRAME_BYTES) {
    throw new RangeError(`invalid broker frame length: ${payload.length}`);
  }
  const frame = Buffer.allocUnsafe(4 + payload.length);
  frame.writeUInt32BE(payload.length, 0);
  payload.copy(frame, 4);
  return frame;
}

export function decodeFrames(buf, onFrame) {
  let offset = 0;
  while (buf.length - offset >= 4) {
    const len = buf.readUInt32BE(offset);
    if (len === 0 || len > MAX_BROKER_FRAME_BYTES) {
      throw new RangeError(`invalid incoming broker frame length: ${len}`);
    }
    if (buf.length - offset < 4 + len) {
      break;
    }
    const body = buf.subarray(offset + 4, offset + 4 + len).toString("utf8");
    offset += 4 + len;
    onFrame(JSON.parse(body));
  }
  return offset === 0 ? buf : buf.subarray(offset);
}

export class BrokerClient {
  #child;
  #seq = 0;
  #buf = Buffer.alloc(0);
  #pending = new Map();
  #sessions = new Map();
  #stderrChunks = [];
  #closed = false;
  #readyResolve;
  #readyReject;

  constructor(child) {
    this.#child = child;
    this.readyInfo = {};
    this.#readyPromise = new Promise((resolve, reject) => {
      this.#readyResolve = resolve;
      this.#readyReject = reject;
    });

    child.stderr?.on("data", (chunk) => {
      this.#stderrChunks.push(chunk);
    });
    child.stdout.on("data", (chunk) => {
      this.#buf = Buffer.concat([this.#buf, chunk]);
      try {
        this.#buf = decodeFrames(this.#buf, (ev) => this.#dispatch(ev));
      } catch (err) {
        this.#failAll(err);
      }
    });
    child.on("error", (err) => this.#failAll(err));
    child.on("close", (code) => {
      this.#closed = true;
      const tail = Buffer.concat(this.#stderrChunks).toString("utf8").trim();
      const err = new Error(
        `broker closed (code=${code})${tail ? `: ${tail.slice(0, 400)}` : ""}`,
      );
      this.#failAll(err);
    });
  }

  #readyPromise;

  static async connect({
    krunVmBin = "krun-vm",
    machineName,
    autoStart = true,
    ephemeral = false,
    inlineWorkspaceIo = false,
    createArgs,
    env,
  }) {
    const args = ["machine", "broker", "--name", machineName];
    if (autoStart) args.push("--start");
    if (ephemeral) args.push("--ephemeral");
    if (inlineWorkspaceIo) args.push("--inline-workspace-io");
    if (Array.isArray(createArgs) && createArgs.length > 0) {
      args.push(...createArgs);
    }
    const child = spawn(krunVmBin, args, {
      stdio: ["pipe", "pipe", "pipe"],
      env: env ?? process.env,
    });
    const client = new BrokerClient(child);
    client.readyInfo = await client.#readyPromise;
    return client;
  }

  #nextId(prefix) {
    this.#seq += 1;
    return `${prefix}-${this.#seq}`;
  }

  #send(obj) {
    if (this.#closed || !this.#child.stdin?.writable) {
      throw new Error("broker stdin is closed");
    }
    this.#child.stdin.write(encodeFrame(obj));
  }

  #failAll(err) {
    if (this.#readyReject) {
      const rej = this.#readyReject;
      this.#readyReject = null;
      this.#readyResolve = null;
      rej(err);
    }
    for (const entry of this.#pending.values()) entry.reject(err);
    this.#pending.clear();
    for (const sess of this.#sessions.values()) sess.reject(err);
    this.#sessions.clear();
  }

  #dispatch(ev) {
    if (ev.type === "ready" && this.#readyResolve) {
      const res = this.#readyResolve;
      this.#readyResolve = null;
      this.#readyReject = null;
      res(ev);
      return;
    }
    if (ev.type === "error" && this.#readyReject && !ev.id) {
      const rej = this.#readyReject;
      this.#readyResolve = null;
      this.#readyReject = null;
      rej(new BrokerError("", String(ev.error ?? "unknown")));
      return;
    }

    const id = typeof ev.id === "string" ? ev.id : "";
    if (
      ev.type === "session_stdout" ||
      ev.type === "session_stderr" ||
      ev.type === "session_exit"
    ) {
      const sess = this.#sessions.get(id);
      if (!sess) return;
      if (ev.type === "session_stdout" && typeof ev.data_b64 === "string") {
        const chunk = Buffer.from(ev.data_b64, "base64");
        sess.stdout.push(chunk);
        for (const cb of sess.stdoutCbs) cb(chunk);
      } else if (ev.type === "session_stderr" && typeof ev.data_b64 === "string") {
        const chunk = Buffer.from(ev.data_b64, "base64");
        sess.stderr.push(chunk);
        for (const cb of sess.stderrCbs) cb(chunk);
      } else if (ev.type === "session_exit") {
        this.#sessions.delete(id);
        sess.resolve({
          exitCode: Number(ev.exitCode ?? 0),
          stdout: Buffer.concat(sess.stdout),
          stderr: Buffer.concat(sess.stderr),
        });
      }
      return;
    }

    const entry = this.#pending.get(id);
    if (!entry) return;
    if (ev.type === "stdout" && typeof ev.data_b64 === "string") {
      const chunk = Buffer.from(ev.data_b64, "base64");
      entry.stdout.push(chunk);
      entry.onStdout?.(chunk);
    } else if (ev.type === "stderr" && typeof ev.data_b64 === "string") {
      const chunk = Buffer.from(ev.data_b64, "base64");
      entry.stderr.push(chunk);
      entry.onStderr?.(chunk);
    } else if (ev.type === "result") {
      this.#pending.delete(id);
      entry.resolve(ev);
    } else if (ev.type === "error") {
      this.#pending.delete(id);
      entry.reject(new BrokerError(id, String(ev.error ?? "broker error")));
    }
  }

  #rpc(op, extra = {}) {
    const id = this.#nextId(op.slice(0, 5));
    return new Promise((resolve, reject) => {
      this.#pending.set(id, { resolve, reject, stdout: [], stderr: [] });
      try {
        this.#send({ id, op, ...extra });
      } catch (err) {
        this.#pending.delete(id);
        reject(err);
      }
    });
  }

  exec(opts) {
    if (!opts?.argv?.length) {
      return Promise.reject(new Error("broker_exec requires non-empty argv"));
    }
    const id = opts.jobId || this.#nextId("exec");
    const req = { id, op: "broker_exec", argv: opts.argv };
    if (opts.cwd !== undefined) req.cwd = opts.cwd;
    if (opts.env !== undefined) req.env = opts.env;
    if (opts.network !== undefined) req.network = opts.network;
    if (opts.timeoutMs !== undefined) req.timeoutMs = opts.timeoutMs;
    if (opts.memoryMaxBytes !== undefined) req.memoryMaxBytes = opts.memoryMaxBytes;
    if (opts.pidsMax !== undefined) req.pidsMax = opts.pidsMax;
    if (opts.cpuQuotaPercent !== undefined) req.cpuQuotaPercent = opts.cpuQuotaPercent;
    if (opts.maxFileSizeBytes !== undefined) req.maxFileSizeBytes = opts.maxFileSizeBytes;
    if (opts.isolatePid !== undefined) req.isolatePid = opts.isolatePid;
    if (opts.stdin !== undefined) {
      const buf = Buffer.isBuffer(opts.stdin) ? opts.stdin : Buffer.from(opts.stdin, "utf8");
      req.stdin_b64 = buf.toString("base64");
    }
    if (opts.mounts?.length) req.mounts = opts.mounts;

    const signal = opts.signal;
    if (signal?.aborted) {
      return Promise.resolve({
        exitCode: 137,
        stdout: Buffer.alloc(0),
        stderr: Buffer.alloc(0),
        timedOut: false,
        cancelled: true,
        oomKilled: false,
      });
    }

    return new Promise((resolve, reject) => {
      const onAbort = () => {
        try {
          this.cancel(id);
        } catch {
          // Ignore if broker already closed.
        }
      };
      const cleanup = () => {
        signal?.removeEventListener("abort", onAbort);
      };
      const entry = {
        stdout: [],
        stderr: [],
        onStdout: opts.onStdout,
        onStderr: opts.onStderr,
        resolve: (ev) => {
          cleanup();
          resolve({
            exitCode: Number(ev.exitCode ?? 1),
            stdout: Buffer.concat(entry.stdout),
            stderr: Buffer.concat(entry.stderr),
            timedOut: Boolean(ev.timedOut),
            cancelled: Boolean(ev.cancelled),
            oomKilled: Boolean(ev.oomKilled),
            memoryPeakBytes: ev.memoryPeakBytes,
            cpuTimeMs: ev.cpuTimeMs,
            pidsPeak: ev.pidsPeak,
          });
        },
        reject: (err) => {
          cleanup();
          reject(err);
        },
      };
      this.#pending.set(id, entry);
      if (signal) signal.addEventListener("abort", onAbort, { once: true });
      try {
        this.#send(req);
      } catch (err) {
        cleanup();
        this.#pending.delete(id);
        reject(err);
      }
    });
  }

  cancel(jobId) {
    this.#send({ id: this.#nextId("cancel"), op: "broker_cancel", jobId });
  }

  openSession(opts) {
    if (!opts?.sessionId || !opts?.argv?.length) {
      throw new Error("openSession requires sessionId and non-empty argv");
    }
    let resolveExit;
    let rejectExit;
    const exitPromise = new Promise((res, rej) => {
      resolveExit = res;
      rejectExit = rej;
    });
    const state = {
      stdout: [],
      stderr: [],
      stdoutCbs: [],
      stderrCbs: [],
      resolve: resolveExit,
      reject: rejectExit,
    };
    this.#sessions.set(opts.sessionId, state);
    const req = {
      id: this.#nextId("sopen"),
      op: "session_open",
      sessionId: opts.sessionId,
      argv: opts.argv,
      pty: Boolean(opts.pty),
    };
    if (opts.cols !== undefined) req.cols = opts.cols;
    if (opts.rows !== undefined) req.rows = opts.rows;
    if (opts.cwd !== undefined) req.cwd = opts.cwd;
    if (opts.env !== undefined) req.env = opts.env;
    if (opts.network !== undefined) req.network = opts.network;
    if (opts.mounts?.length) req.mounts = opts.mounts;
    this.#send(req);

    return {
      sessionId: opts.sessionId,
      writeStdin: (data) => {
        const buf = Buffer.isBuffer(data) ? data : Buffer.from(data, "utf8");
        this.#send({
          id: this.#nextId("sin"),
          op: "session_stdin",
          sessionId: opts.sessionId,
          data_b64: buf.toString("base64"),
        });
      },
      resize: (cols, rows) =>
        this.#rpc("session_resize", { sessionId: opts.sessionId, cols, rows }),
      signal: (sig) =>
        this.#send({
          id: this.#nextId("ssig"),
          op: "session_signal",
          sessionId: opts.sessionId,
          signal: sig,
        }),
      onStdout: (cb) => state.stdoutCbs.push(cb),
      onStderr: (cb) => state.stderrCbs.push(cb),
      waitExit: () => exitPromise,
    };
  }

  mountWorkspace(leaseId, guestPath, opts = {}) {
    const extra = { leaseId, guestPath, readOnly: Boolean(opts.readOnly) };
    if (opts.fuseToken) extra.fuseToken = opts.fuseToken;
    if (opts.hostPath) extra.hostPath = opts.hostPath;
    if (opts.readOnlyFiles?.length) extra.readOnlyFiles = opts.readOnlyFiles;
    if (opts.cacheSubdirs?.length) extra.cacheSubdirs = opts.cacheSubdirs;
    return this.#rpc("mount_workspace", extra);
  }

  unmountWorkspace(leaseId) {
    return this.#rpc("unmount_workspace", { leaseId });
  }

  serviceStart({ serviceId, argv, network = "offline", readyPort, readyTimeoutMs }) {
    const extra = { serviceId, argv, network };
    if (readyPort !== undefined) extra.readyPort = readyPort;
    if (readyTimeoutMs !== undefined) extra.readyTimeoutMs = readyTimeoutMs;
    return this.#rpc("service_start", extra);
  }

  serviceLogs(serviceId) {
    return this.#rpc("service_logs", { serviceId });
  }

  serviceStop(serviceId) {
    return this.#rpc("service_stop", { serviceId });
  }

  serviceList() {
    return this.#rpc("service_list");
  }

  health() {
    return this.#rpc("health");
  }

  clockSync(epochMs = Date.now()) {
    return this.#rpc("clock_sync", { epochMs });
  }

  reclaim({ dropCaches = true, gcDisk = true, fstrim = true, maxCacheBytes } = {}) {
    const extra = { dropCaches, gcDisk, fstrim };
    if (maxCacheBytes !== undefined) extra.maxCacheBytes = maxCacheBytes;
    return this.#rpc("reclaim", extra);
  }

  async shutdown() {
    if (this.#closed) return;
    try {
      this.#send({ id: this.#nextId("shut"), op: "shutdown" });
      this.#child.stdin?.end();
    } catch {
      // Ignore already-closed stdin.
    }
    await new Promise((resolve) => {
      if (this.#closed) return resolve();
      const timer = setTimeout(() => {
        try {
          this.#child.kill("SIGKILL");
        } catch {}
        resolve();
      }, 5000);
      this.#child.once("close", () => {
        clearTimeout(timer);
        resolve();
      });
    });
  }
}

export class WsIoLeaseServer {
  #child;
  #lines;
  #waiters = [];

  constructor(endpoint, child) {
    this.endpoint = endpoint;
    this.#child = child;
    this.#lines = createInterface({ input: child.stdout });
    this.#lines.on("line", (line) => {
      const next = this.#waiters.shift();
      if (next) next.resolve(line.trim());
    });
    child.on("close", () => {
      while (this.#waiters.length) {
        this.#waiters.shift().reject(new Error("native-workspace-io exited"));
      }
    });
  }

  #readLine() {
    return new Promise((resolve, reject) => this.#waiters.push({ resolve, reject }));
  }

  static async start({ krunVmBin = "krun-vm", endpoint, env }) {
    const parent = dirname(endpoint);
    const resolvedEndpoint = existsSync(parent)
      ? join(realpathSync(parent), basename(endpoint))
      : endpoint;
    const child = spawn(
      krunVmBin,
      ["native-workspace-io", "--endpoint", resolvedEndpoint, "--dynamic-leases"],
      { stdio: ["pipe", "pipe", "pipe"], env: env ?? process.env },
    );
    const srv = new WsIoLeaseServer(resolvedEndpoint, child);
    const banner = await srv.#readLine();
    if (banner !== "KRUN_WORKSPACE_IO_READY") {
      child.kill("SIGKILL");
      throw new Error(`native-workspace-io failed to start: ${banner}`);
    }
    return srv;
  }

  async #cmd(obj) {
    this.#child.stdin.write(`${JSON.stringify(obj)}\n`);
    return JSON.parse(await this.#readLine());
  }

  addLease(token, hostPath, opts = {}) {
    return this.#cmd({
      op: "add_lease",
      token,
      path: hostPath,
      readOnly: Boolean(opts.readOnly),
      readOnlyFiles: opts.readOnlyFiles ?? [],
    });
  }

  removeLease(token) {
    return this.#cmd({ op: "remove_lease", token });
  }

  async close() {
    this.#lines.close();
    try {
      this.#child.stdin?.end();
    } catch {}
    await new Promise((resolve) => {
      const timer = setTimeout(() => {
        try {
          this.#child.kill("SIGKILL");
        } catch {}
        resolve();
      }, 3000);
      this.#child.once("close", () => {
        clearTimeout(timer);
        resolve();
      });
    });
  }
}
