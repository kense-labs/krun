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

/**
 * O(N) chunked length-prefixed JSON frame decoder.
 * Avoids O(N^2) `Buffer.concat` reallocations when large stdout/stderr frames arrive
 * across many pipe reads while remaining zero-copy when a frame fits inside one chunk.
 */
export class FrameAccumulator {
  #chunks = [];
  #headOff = 0;
  #totalBytes = 0;

  get bufferedBytes() {
    return this.#totalBytes;
  }

  #readUInt32BE() {
    const first = this.#chunks[0];
    if (first.length - this.#headOff >= 4) {
      return first.readUInt32BE(this.#headOff);
    }
    let val = 0;
    let remaining = 4;
    let idx = 0;
    let off = this.#headOff;
    while (remaining > 0) {
      const c = this.#chunks[idx];
      const take = Math.min(remaining, c.length - off);
      for (let i = 0; i < take; i += 1) {
        val = (val * 256) + c[off + i];
      }
      remaining -= take;
      idx += 1;
      off = 0;
    }
    return val;
  }

  #consume(n) {
    let rem = n;
    while (rem > 0) {
      const first = this.#chunks[0];
      const avail = first.length - this.#headOff;
      if (avail <= rem) {
        this.#chunks.shift();
        this.#headOff = 0;
        rem -= avail;
      } else {
        this.#headOff += rem;
        rem = 0;
      }
    }
    this.#totalBytes -= n;
  }

  #readBytes(n) {
    const first = this.#chunks[0];
    if (first.length - this.#headOff >= n) {
      const slice = first.subarray(this.#headOff, this.#headOff + n);
      this.#consume(n);
      return slice;
    }
    const out = Buffer.allocUnsafe(n);
    let written = 0;
    while (written < n) {
      const c = this.#chunks[0];
      const avail = c.length - this.#headOff;
      const take = Math.min(n - written, avail);
      c.copy(out, written, this.#headOff, this.#headOff + take);
      written += take;
      if (take === avail) {
        this.#chunks.shift();
        this.#headOff = 0;
      } else {
        this.#headOff += take;
      }
    }
    this.#totalBytes -= n;
    return out;
  }

  push(chunk, onFrame) {
    if (!chunk || chunk.length === 0) return;
    // Fast path: nothing buffered previously — parse directly out of `chunk` with zero copy.
    if (this.#totalBytes === 0) {
      let off = 0;
      while (chunk.length - off >= 4) {
        const len = chunk.readUInt32BE(off);
        if (len === 0 || len > MAX_BROKER_FRAME_BYTES) {
          throw new RangeError(`invalid incoming broker frame length: ${len}`);
        }
        if (chunk.length - off < 4 + len) {
          break;
        }
        const body = chunk.subarray(off + 4, off + 4 + len).toString("utf8");
        off += 4 + len;
        onFrame(JSON.parse(body));
      }
      if (off < chunk.length) {
        this.#chunks.push(off === 0 ? chunk : chunk.subarray(off));
        this.#headOff = 0;
        this.#totalBytes = chunk.length - off;
      }
      return;
    }

    this.#chunks.push(chunk);
    this.#totalBytes += chunk.length;
    while (this.#totalBytes >= 4) {
      const len = this.#readUInt32BE();
      if (len === 0 || len > MAX_BROKER_FRAME_BYTES) {
        throw new RangeError(`invalid incoming broker frame length: ${len}`);
      }
      if (this.#totalBytes < 4 + len) {
        break;
      }
      this.#consume(4);
      const bodyBuf = this.#readBytes(len);
      onFrame(JSON.parse(bodyBuf.toString("utf8")));
    }
  }
}

export class BrokerClient {
  #child;
  #seq = 0;
  #decoder = new FrameAccumulator();
  #pending = new Map();
  #inFlight = new Set();
  #sessions = new Map();
  #opening = new Map();
  #stderrChunks = [];
  #stderrBytes = 0;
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
      if (this.#stderrBytes < 65536) {
        const take = chunk.subarray(0, 65536 - this.#stderrBytes);
        this.#stderrChunks.push(take);
        this.#stderrBytes += take.length;
      }
    });
    child.stdout.on("data", (chunk) => {
      try {
        this.#decoder.push(chunk, (ev) => this.#dispatch(ev));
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
    try {
      client.readyInfo = await client.#readyPromise;
      return client;
    } catch (err) {
      if (!client.isClosed && child.pid) {
        const closed = new Promise(resolve => child.once("close", resolve));
        child.kill("SIGKILL");
        await closed;
      }
      throw err;
    }
  }

  get isClosed() {
    return this.#closed;
  }

  #nextId(prefix) {
    let id;
    do {
      id = `${prefix}-${++this.#seq}`;
    } while (this.#inFlight.has(id));
    return id;
  }

  #send(obj) {
    if (this.#closed || !this.#child.stdin?.writable) {
      throw new Error("broker stdin is closed");
    }
    this.#inFlight.add(obj.id);
    try {
      this.#child.stdin.write(encodeFrame(obj));
    } catch (err) {
      this.#inFlight.delete(obj.id);
      throw err;
    }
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
    this.#inFlight.clear();
    for (const sess of this.#sessions.values()) sess.reject(err);
    this.#sessions.clear();
    this.#opening.clear();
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
        if (sess.collectOutput) sess.stdout.push(chunk);
        for (const cb of sess.stdoutCbs) cb(chunk);
      } else if (ev.type === "session_stderr" && typeof ev.data_b64 === "string") {
        const chunk = Buffer.from(ev.data_b64, "base64");
        if (sess.collectOutput) sess.stderr.push(chunk);
        for (const cb of sess.stderrCbs) cb(chunk);
      } else if (ev.type === "session_exit") {
        this.#sessions.delete(id);
        sess.resolve({
          exitCode: Number(ev.exitCode ?? 0),
          stdout: sess.collectOutput ? Buffer.concat(sess.stdout) : Buffer.alloc(0),
          stderr: sess.collectOutput ? Buffer.concat(sess.stderr) : Buffer.alloc(0),
        });
      }
      return;
    }

    if (ev.type === "result" || ev.type === "error") this.#inFlight.delete(id);
    if ((ev.type === "result" || ev.type === "error") && this.#opening.has(id)) {
      const { sid, state } = this.#opening.get(id);
      this.#opening.delete(id);
      if (ev.type === "error") {
        if (this.#sessions.get(sid) === state) this.#sessions.delete(sid);
        state.reject(new BrokerError(id, String(ev.error ?? "broker error")));
      }
      return;
    }
    const entry = this.#pending.get(id);
    if (!entry) return;
    if (ev.type === "stdout" && typeof ev.data_b64 === "string") {
      const chunk = Buffer.from(ev.data_b64, "base64");
      if (entry.collectOutput) entry.stdout.push(chunk);
      entry.onStdout?.(chunk);
    } else if (ev.type === "stderr" && typeof ev.data_b64 === "string") {
      const chunk = Buffer.from(ev.data_b64, "base64");
      if (entry.collectOutput) entry.stderr.push(chunk);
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
    if (opts.uid !== undefined) req.uid = opts.uid;
    if (opts.gid !== undefined) req.gid = opts.gid;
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
      if (this.#inFlight.has(id)) throw new Error(`request ID already in use: ${id}`);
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
      const collectOutput = opts.collectOutput !== false;
      const entry = {
        collectOutput,
        stdout: [],
        stderr: [],
        onStdout: opts.onStdout,
        onStderr: opts.onStderr,
        resolve: (ev) => {
          cleanup();
          resolve({
            exitCode: Number(ev.exitCode ?? 1),
            stdout: collectOutput ? Buffer.concat(entry.stdout) : Buffer.alloc(0),
            stderr: collectOutput ? Buffer.concat(entry.stderr) : Buffer.alloc(0),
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
      collectOutput: opts.collectOutput !== false,
      stdout: [],
      stderr: [],
      stdoutCbs: [],
      stderrCbs: [],
      resolve: resolveExit,
      reject: rejectExit,
    };
    if (opts.timeoutMs !== undefined && (!Number.isSafeInteger(opts.timeoutMs) || opts.timeoutMs < 0)) {
      throw new RangeError("timeoutMs must be a non-negative integer");
    }
    if (this.#sessions.has(opts.sessionId)) throw new Error("session already open");
    // Avoid an unhandled rejection if the caller subscribes to waitExit later.
    exitPromise.catch(() => {});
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
    if (opts.uid !== undefined) req.uid = opts.uid;
    if (opts.gid !== undefined) req.gid = opts.gid;
    if (opts.network !== undefined) req.network = opts.network;
    if (opts.mounts?.length) req.mounts = opts.mounts;
    if (opts.timeoutMs !== undefined) req.timeoutMs = opts.timeoutMs;
    this.#opening.set(req.id, { sid: opts.sessionId, state });
    try {
      this.#send(req);
    } catch (err) {
      this.#opening.delete(req.id);
      this.#sessions.delete(opts.sessionId);
      throw err;
    }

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
      endStdin: () => {
        const ack = this.#rpc("session_stdin_eof", { sessionId: opts.sessionId }).then(() => {});
        // Legacy callers may ignore the return value. Awaiting it still exposes errors.
        ack.catch(() => {});
        return ack;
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
      offStdout: (cb) => {
        const idx = state.stdoutCbs.indexOf(cb);
        if (idx >= 0) state.stdoutCbs.splice(idx, 1);
      },
      onStderr: (cb) => state.stderrCbs.push(cb),
      offStderr: (cb) => {
        const idx = state.stderrCbs.indexOf(cb);
        if (idx >= 0) state.stderrCbs.splice(idx, 1);
      },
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

  async shutdown(opts = {}) {
    if (this.#closed) return;
    try {
      const req = { id: this.#nextId("shut"), op: "shutdown" };
      if (opts?.fast) req.fast = true;
      this.#send(req);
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
  #queued = [];
  #exitedErr = null;

  constructor(endpoint, child) {
    this.endpoint = endpoint;
    this.#child = child;
    child.stderr?.resume();
    this.#lines = createInterface({ input: child.stdout });
    this.#lines.on("line", (line) => {
      const trimmed = line.trim();
      const next = this.#waiters.shift();
      if (next) next.resolve(trimmed);
      else this.#queued.push(trimmed);
    });
    const failWaiters = (err) => {
      if (!this.#exitedErr) this.#exitedErr = err;
      while (this.#waiters.length) {
        this.#waiters.shift().reject(this.#exitedErr);
      }
    };
    child.on("error", (err) => failWaiters(err));
    child.on("close", () => failWaiters(new Error("native-workspace-io exited")));
  }

  #readLine() {
    if (this.#queued.length > 0) return Promise.resolve(this.#queued.shift());
    if (this.#exitedErr) return Promise.reject(this.#exitedErr);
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
