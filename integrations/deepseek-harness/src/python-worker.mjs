import { performance } from "node:perf_hooks";

const SENTINEL = "\x1e";

// Persistent JSON-lines Python execution loop running inside the microVM over `session_open`.
// Keeps heavy native extensions (NumPy/SciPy/OpenBLAS/Pandas) loaded in memory across turns
// so multi-step scientific workflows avoid paying 110-250 ms cold `import` overhead per step.
const GUEST_WORKER_SCRIPT = [
  "import contextlib, importlib, io, json, sys, traceback",
  "SENTINEL = '\\x1e'",
  "ns = {'__name__': '__main__'}",
  "raw_out = sys.stdout",
  "def emit(obj):",
  "    raw_out.write(SENTINEL + json.dumps(obj, ensure_ascii=False) + '\\n')",
  "    raw_out.flush()",
  "for raw in sys.stdin:",
  "    line = raw.strip()",
  "    if not line:",
  "        continue",
  "    req = json.loads(line)",
  "    rid = req.get('id', '')",
  "    op = req.get('op', 'eval')",
  "    if op == 'preload':",
  "        loaded = []",
  "        err = None",
  "        try:",
  "            for mod in req.get('modules', []):",
  "                importlib.import_module(mod)",
  "                loaded.append(mod)",
  "        except BaseException:",
  "            err = traceback.format_exc()",
  "        emit({'id': rid, 'ok': err is None, 'loaded': loaded, 'stdout': '', 'stderr': '', 'error': err})",
  "        continue",
  "    if op == 'reset':",
  "        ns.clear()",
  "        ns['__name__'] = '__main__'",
  "        emit({'id': rid, 'ok': True, 'stdout': '', 'stderr': '', 'error': None})",
  "        continue",
  "    out_buf, err_buf = io.StringIO(), io.StringIO()",
  "    err = None",
  "    try:",
  "        code = compile(req.get('code', ''), '<krun-py>', 'exec')",
  "        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):",
  "            exec(code, ns)",
  "    except BaseException:",
  "        err = traceback.format_exc()",
  "    emit({'id': rid, 'ok': err is None, 'stdout': out_buf.getvalue(), 'stderr': err_buf.getvalue(), 'error': err})",
].join("\n");

/**
 * Persistent warm Python worker backed by a `krun` microVM interactive session (`session_open`).
 * Eliminates repeated `python3` startup and `import numpy`/`scipy` cold-load latency across
 * multi-step data-analysis and scientific-computing loops while preserving microVM isolation.
 */
export class KrunPythonWorker {
  #runtime;
  #opts;
  #session = null;
  #startPromise = null;
  #seq = 0;
  #lineBuf = "";
  #pending = new Map();
  #closed = false;

  constructor(runtime, opts = {}) {
    this.#runtime = runtime;
    this.#opts = opts;
  }

  async #ensureStarted() {
    if (this.#closed) {
      throw new Error("krun-python-worker: worker has been closed");
    }
    if (this.#session) return this.#session;
    if (this.#startPromise) return this.#startPromise;

    this.#startPromise = (async () => {
      const workdir = this.#opts.workdir ?? process.cwd();
      const workspaceRoot = this.#opts.workspaceRoot ?? workdir;
      const readOnly = Boolean(this.#opts.readOnly);
      const prepared = await this.#runtime.prepareMounts({
        workspaceRoot,
        workdir,
        readOnly,
        additionalWritableRoots: this.#opts.additionalWritableRoots ?? [],
      });
      const sessionId =
        this.#opts.sessionId || `dsh-py-${process.pid}-${Date.now().toString(36)}`;
      const session = await this.#runtime.openSession({
        timeoutMs: 0,
        sessionId,
        argv: [this.#opts.pythonBin || "python3", "-u", "-c", GUEST_WORKER_SCRIPT],
        cwd: prepared.guestCwd,
        env: this.#opts.env,
        network: this.#opts.network ?? (readOnly ? "offline" : "online"),
        mounts: prepared.mounts,
        pty: false,
        collectOutput: false,
      });

      session.onStdout((chunk) => {
        this.#lineBuf += chunk.toString("utf8");
        let nl = this.#lineBuf.indexOf("\n");
        while (nl !== -1) {
          const line = this.#lineBuf.slice(0, nl);
          this.#lineBuf = this.#lineBuf.slice(nl + 1);
          const marker = line.indexOf(SENTINEL);
          if (marker !== -1) {
            try {
              const msg = JSON.parse(line.slice(marker + 1));
              const waiter = this.#pending.get(msg.id);
              if (waiter) {
                this.#pending.delete(msg.id);
                waiter.resolve(msg);
              }
            } catch {
              // Ignore non-protocol noise lines.
            }
          }
          nl = this.#lineBuf.indexOf("\n");
        }
      });

      session.waitExit().then(
        (res) => {
          this.#session = null;
          const err = new Error(
            `krun-python-worker exited unexpectedly (code=${res?.exitCode ?? "?"})`,
          );
          for (const waiter of this.#pending.values()) waiter.reject(err);
          this.#pending.clear();
        },
        (err) => {
          this.#session = null;
          for (const waiter of this.#pending.values()) waiter.reject(err);
          this.#pending.clear();
        },
      );

      this.#session = session;
      if (this.#closed) {
        this.#session = null;
        try { session.endStdin(); } catch {}
        try { session.signal("SIGKILL"); } catch {}
        throw new Error("krun-python-worker closed during startup");
      }
      if (Array.isArray(this.#opts.preload) && this.#opts.preload.length > 0) {
        try {
          const pre = await this.#request({ op: "preload", modules: this.#opts.preload });
          if (!pre.ok) {
            throw new Error(`krun-python-worker preload failed: ${pre.error}`);
          }
        } catch (err) {
          if (this.#session === session) this.#session = null;
          try { session.endStdin(); } catch {}
          try { session.signal("SIGKILL"); } catch {}
          throw err;
        }
      }
      return session;
    })().finally(() => {
      this.#startPromise = null;
    });

    return this.#startPromise;
  }

  async #request(payload, timeoutMs = this.#opts.timeoutMs ?? 60_000) {
    const session = this.#session || (await this.#ensureStarted());
    const id = `py-${++this.#seq}`;
    const t0 = performance.now();
    return new Promise((resolve, reject) => {
      let timer = null;
      if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
        timer = setTimeout(() => {
          if (this.#pending.delete(id)) {
            try {
              session.signal("SIGINT");
            } catch {}
            reject(new Error(`krun-python-worker timed out after ${timeoutMs}ms`));
          }
        }, timeoutMs);
        timer.unref?.();
      }
      this.#pending.set(id, {
        resolve: (msg) => {
          if (timer) clearTimeout(timer);
          resolve({ ...msg, durationMs: performance.now() - t0 });
        },
        reject: (err) => {
          if (timer) clearTimeout(timer);
          reject(err);
        },
      });
      try {
        session.writeStdin(`${JSON.stringify({ id, ...payload })}\n`);
      } catch (err) {
        if (timer) clearTimeout(timer);
        this.#pending.delete(id);
        reject(err);
      }
    });
  }

  /** Eagerly start the persistent Python worker and run any configured module `preload`. */
  async start() {
    await this.#ensureStarted();
  }

  /** Execute Python code inside the persistent namespace and return captured stdout/stderr/error. */
  async eval(code, opts = {}) {
    await this.#ensureStarted();
    return this.#request({ op: "eval", code: String(code) }, opts.timeoutMs);
  }

  /** Clear user variables in the persistent namespace while keeping imported C extensions warm. */
  async reset() {
    await this.#ensureStarted();
    return this.#request({ op: "reset" });
  }

  async close() {
    if (this.#closed) return;
    this.#closed = true;
    if (this.#startPromise) {
      await this.#startPromise.catch(() => {});
    }
    const session = this.#session;
    this.#session = null;
    for (const waiter of this.#pending.values()) {
      waiter.reject(new Error("krun-python-worker closed"));
    }
    this.#pending.clear();
    if (session) {
      try {
        await session.endStdin();
      } catch {}
      await Promise.race([
        session.waitExit().catch(() => {}),
        new Promise((res) => {
          const t = setTimeout(() => {
            try {
              session.signal("SIGKILL");
            } catch {}
            res();
          }, 1000);
          t.unref?.();
        }),
      ]);
    }
  }
}

export function createKrunPythonWorker(executorOrRuntime, opts = {}) {
  const runtime = executorOrRuntime?.runtime ?? executorOrRuntime;
  if (!runtime || typeof runtime.openSession !== "function") {
    throw new TypeError("createKrunPythonWorker requires a KrunShellExecutor or KrunMicroVmRuntime");
  }
  return new KrunPythonWorker(runtime, opts);
}
