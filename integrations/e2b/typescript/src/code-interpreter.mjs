import { Context, Execution, ExecutionError, Logs, Result } from "./models.mjs";
import { InvalidArgumentError, NotFoundError, SandboxError, TimeoutError } from "./errors.mjs";

const SENTINEL = "\x1e";

/**
 * Pure-stdlib Jupyter-compatible Python execution kernel running inside a krun
 * microVM interactive session (`session_open`). Keeps imported C extensions
 * (NumPy, SciPy, Pandas, Matplotlib, etc.) warm across calls, splits trailing
 * expressions with `ast.parse`, captures rich `_repr_*_()` / `display()` / open
 * `matplotlib.pyplot` PNG figures, and emits real-time streaming stdout/stderr.
 */
export const GUEST_CODE_INTERPRETER_SCRIPT = [
  "import ast, base64, contextlib, io, json, os, sys, traceback",
  "SENTINEL = '\\x1e'",
  "raw_out = sys.stdout",
  "exec_count = 0",
  "def emit(obj):",
  "    raw_out.write(SENTINEL + json.dumps(obj, ensure_ascii=False) + '\\n')",
  "    raw_out.flush()",
  "def _b64(val):",
  "    if isinstance(val, (bytes, bytearray)):",
  "        return base64.b64encode(bytes(val)).decode('ascii')",
  "    return val",
  "def _extract_result(val, is_main=False):",
  "    d = {'isMainResult': is_main}",
  "    for attr, key, is_bin in (",
  "        ('_repr_html_', 'html', False),",
  "        ('_repr_markdown_', 'markdown', False),",
  "        ('_repr_svg_', 'svg', False),",
  "        ('_repr_png_', 'png', True),",
  "        ('_repr_jpeg_', 'jpeg', True),",
  "        ('_repr_pdf_', 'pdf', True),",
  "        ('_repr_latex_', 'latex', False),",
  "        ('_repr_json_', 'json', False),",
  "        ('_repr_javascript_', 'javascript', False),",
  "    ):",
  "        fn = getattr(val, attr, None)",
  "        if callable(fn):",
  "            try:",
  "                out = fn()",
  "                if isinstance(out, tuple) and len(out) >= 1:",
  "                    out = out[0]",
  "                if out is not None:",
  "                    d[key] = _b64(out) if is_bin else out",
  "            except Exception:",
  "                pass",
  "    try:",
  "        d['text'] = repr(val)",
  "    except Exception:",
  "        d['text'] = str(type(val))",
  "    return d",
  "def _capture_matplotlib(results, rid):",
  "    plt = sys.modules.get('matplotlib.pyplot')",
  "    if plt is None:",
  "        return",
  "    try:",
  "        fignums = list(plt.get_fignums())",
  "        for num in fignums:",
  "            fig = plt.figure(num)",
  "            buf = io.BytesIO()",
  "            fig.savefig(buf, format='png', bbox_inches='tight')",
  "            res = {'png': base64.b64encode(buf.getvalue()).decode('ascii'), 'isMainResult': False}",
  "            results.append(res)",
  "            emit({'type': 'result', 'id': rid, 'result': res})",
  "            plt.close(fig)",
  "    except Exception:",
  "        pass",
  "class _StreamWriter(io.TextIOBase):",
  "    def __init__(self, kind, rid, bucket):",
  "        self._kind = kind",
  "        self._rid = rid",
  "        self._bucket = bucket",
  "    def write(self, s):",
  "        if not s:",
  "            return 0",
  "        self._bucket.append(s)",
  "        emit({'type': self._kind, 'id': self._rid, 'line': s})",
  "        return len(s)",
  "    def flush(self):",
  "        pass",
  "def _make_ns():",
  "    return {'__name__': '__main__'}",
  "ns = _make_ns()",
  "for raw in sys.stdin:",
  "    line = raw.strip()",
  "    if not line:",
  "        continue",
  "    req = json.loads(line)",
  "    rid = req.get('id', '')",
  "    op = req.get('op', 'eval')",
  "    if op == 'reset':",
  "        ns.clear()",
  "        ns.update(_make_ns())",
  "        exec_count = 0",
  "        emit({'type': 'done', 'id': rid, 'ok': True, 'results': [], 'stdout': [], 'stderr': [], 'error': None, 'executionCount': 0})",
  "        continue",
  "    exec_count += 1",
  "    results = []",
  "    stdout_lines = []",
  "    stderr_lines = []",
  "    err_obj = None",
  "    def _display(*objs):",
  "        for o in objs:",
  "            res = _extract_result(o, is_main=False)",
  "            results.append(res)",
  "            emit({'type': 'result', 'id': rid, 'result': res})",
  "    ns['display'] = _display",
  "    old_env = {}",
  "    req_envs = req.get('envs') or {}",
  "    for k, v in req_envs.items():",
  "        old_env[k] = os.environ.get(k)",
  "        os.environ[str(k)] = str(v)",
  "    old_cwd = None",
  "    req_cwd = req.get('cwd')",
  "    try:",
  "        if req_cwd:",
  "            old_cwd = os.getcwd()",
  "            os.chdir(req_cwd)",
  "        code = req.get('code', '')",
  "        tree = ast.parse(code, filename='<e2b-cell>', mode='exec')",
  "        last_expr = None",
  "        if tree.body and isinstance(tree.body[-1], ast.Expr):",
  "            last_expr = ast.Expression(body=tree.body.pop().value)",
  "            ast.fix_missing_locations(last_expr)",
  "        out_w = _StreamWriter('stdout', rid, stdout_lines)",
  "        err_w = _StreamWriter('stderr', rid, stderr_lines)",
  "        with contextlib.redirect_stdout(out_w), contextlib.redirect_stderr(err_w):",
  "            if tree.body:",
  "                exec(compile(tree, '<e2b-cell>', 'exec'), ns)",
  "            if last_expr is not None:",
  "                val = eval(compile(last_expr, '<e2b-cell>', 'eval'), ns)",
  "                if val is not None:",
  "                    res = _extract_result(val, is_main=True)",
  "                    results.append(res)",
  "                    emit({'type': 'result', 'id': rid, 'result': res})",
  "        _capture_matplotlib(results, rid)",
  "    except BaseException as exc:",
  "        tb = traceback.format_exc()",
  "        err_obj = {'name': type(exc).__name__, 'value': str(exc), 'traceback': tb}",
  "        emit({'type': 'error', 'id': rid, 'error': err_obj})",
  "    finally:",
  "        if old_cwd is not None:",
  "            try:",
  "                os.chdir(old_cwd)",
  "            except Exception:",
  "                pass",
  "        for k, prev in old_env.items():",
  "            if prev is None:",
  "                os.environ.pop(k, None)",
  "            else:",
  "                os.environ[k] = prev",
  "    emit({'type': 'done', 'id': rid, 'ok': err_obj is None, 'results': results, 'stdout': stdout_lines, 'stderr': stderr_lines, 'error': err_obj, 'executionCount': exec_count})",
].join("\n");

const SUPPORTED_LANGUAGES = new Set(["python", "py", "javascript", "js", "bash", "sh"]);

export function normalizeLanguage(language = "python") {
  const norm = String(language || "python").trim().toLowerCase();
  if (!SUPPORTED_LANGUAGES.has(norm)) {
    throw new InvalidArgumentError(`Unsupported code interpreter language: ${language}`);
  }
  if (norm === "py") return "python";
  if (norm === "js") return "javascript";
  if (norm === "sh") return "bash";
  return norm;
}

/**
 * Manages stateful Code Interpreter contexts over `krun` microVM broker sessions.
 * Enforces:
 *   - Single-flight creation per context ID (no duplicate worker sessions under races)
 *   - Strict FIFO per-context execution serialization (no interleaved stdin/stdout frames)
 *   - Leak-free teardown under concurrent `removeContext()` and `sandbox.kill()`
 */
export class CodeContextManager {
  #sandbox;
  #disposed = false;
  #ctxSeq = 0;
  #reqSeq = 0;
  #contexts = new Map();
  #inflightCreate = new Map();
  #defaultContextIds = new Map();

  constructor(sandbox) {
    this.#sandbox = sandbox;
  }

  get activeSessionCount() {
    let count = 0;
    for (const entry of this.#contexts.values()) {
      if (entry.session && !entry.removed) count += 1;
    }
    return count;
  }

  #assertOpen() {
    if (this.#disposed || this.#sandbox.isDisposed) {
      throw new SandboxError("Sandbox has been killed");
    }
  }

  #attachPythonSession(entry) {
    const broker = this.#sandbox._requireBroker();
    const sessionId = `e2b-ctx-${entry.id}-${++this.#reqSeq}`;
    const env = this.#sandbox._buildJobEnv();
    const session = broker.openSession({
      timeoutMs: 0,
      sessionId,
      argv: ["python3", "-u", "-c", GUEST_CODE_INTERPRETER_SCRIPT],
      cwd: entry.context.cwd,
      env,
      network: this.#sandbox._defaultNetwork,
      mounts: this.#sandbox._defaultMounts,
      pty: false,
      collectOutput: false,
    });
    entry.session = session;
    entry.lineBuf = "";

    session.onStdout((chunk) => {
      entry.lineBuf += chunk.toString("utf8");
      let nl = entry.lineBuf.indexOf("\n");
      while (nl !== -1) {
        const line = entry.lineBuf.slice(0, nl);
        entry.lineBuf = entry.lineBuf.slice(nl + 1);
        const marker = line.indexOf(SENTINEL);
        if (marker !== -1) {
          try {
            const msg = JSON.parse(line.slice(marker + 1));
            const req = entry.activeRequest;
            if (req && msg.id === req.id) {
              if (msg.type === "stdout") {
                req.onStdout?.({ line: msg.line, timestamp: Date.now() * 1000, error: false });
              } else if (msg.type === "stderr") {
                req.onStderr?.({ line: msg.line, timestamp: Date.now() * 1000, error: true });
              } else if (msg.type === "result") {
                req.onResult?.(new Result(msg.result, msg.result?.isMainResult));
              } else if (msg.type === "error") {
                req.onError?.(
                  new ExecutionError(msg.error?.name, msg.error?.value, msg.error?.traceback),
                );
              } else if (msg.type === "done") {
                entry.activeRequest = null;
                req.resolve(msg);
              }
            }
          } catch {
            // Ignore non-protocol lines on stdout.
          }
        }
        nl = entry.lineBuf.indexOf("\n");
      }
    });

    session.waitExit().then(
      (res) => {
        if (entry.session === session) entry.session = null;
        const req = entry.activeRequest;
        entry.activeRequest = null;
        if (req) {
          req.reject(
            new SandboxError(
              `Code context "${entry.id}" exited unexpectedly (code=${res?.exitCode ?? "?"})`,
            ),
          );
        }
      },
      (err) => {
        if (entry.session === session) entry.session = null;
        const req = entry.activeRequest;
        entry.activeRequest = null;
        if (req) req.reject(err);
      },
    );

    return session;
  }

  async #spawnPythonSession(contextId, cwd) {
    const entry = {
      id: contextId,
      context: new Context({ id: contextId, language: "python", cwd }),
      session: null,
      removed: false,
      lineBuf: "",
      activeRequest: null,
      queue: Promise.resolve(),
    };
    this.#attachPythonSession(entry);
    return entry;
  }

  async #closeEntrySession(entry) {
    const session = entry.session;
    entry.session = null;
    if (entry.activeRequest) {
      const req = entry.activeRequest;
      entry.activeRequest = null;
      req.reject(new SandboxError(`Code context "${entry.id}" was closed`));
    }
    if (!session) return;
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
        }, 750);
        t.unref?.();
      }),
    ]);
  }

  async #createEntry(contextId, language, cwd) {
    this.#assertOpen();
    if (this.#contexts.has(contextId)) {
      return this.#contexts.get(contextId);
    }
    if (this.#inflightCreate.has(contextId)) {
      return this.#inflightCreate.get(contextId);
    }

    const promise = (async () => {
      let entry;
      if (language === "python") {
        entry = await this.#spawnPythonSession(contextId, cwd);
      } else {
        entry = {
          id: contextId,
          context: new Context({ id: contextId, language, cwd }),
          session: null,
          removed: false,
          lineBuf: "",
          activeRequest: null,
          queue: Promise.resolve(),
        };
      }

      if (this.#disposed || this.#sandbox.isDisposed || entry.removed) {
        entry.removed = true;
        await this.#closeEntrySession(entry);
        throw new SandboxError(`Sandbox or code context "${contextId}" closed during creation`);
      }

      this.#contexts.set(contextId, entry);
      return entry;
    })().finally(() => {
      this.#inflightCreate.delete(contextId);
    });

    this.#inflightCreate.set(contextId, promise);
    return promise;
  }

  async createContext(opts = {}) {
    this.#assertOpen();
    const language = normalizeLanguage(opts.language ?? "python");
    const cwd = opts.cwd ? this.#sandbox._resolveGuestPath(opts.cwd) : this.#sandbox.defaultCwd;
    const contextId = `ctx-${++this.#ctxSeq}`;
    const entry = await this.#createEntry(contextId, language, cwd);
    return entry.context;
  }

  async #getOrCreateDefaultEntry(language) {
    this.#assertOpen();
    let contextId = this.#defaultContextIds.get(language);
    if (!contextId) {
      contextId = `default-${language}`;
      this.#defaultContextIds.set(language, contextId);
    }
    const existing = this.#contexts.get(contextId);
    if (existing && !existing.removed) return existing;
    return this.#createEntry(contextId, language, this.#sandbox.defaultCwd);
  }

  listContexts() {
    this.#assertOpen();
    return Array.from(this.#contexts.values())
      .filter((e) => !e.removed)
      .map((e) => e.context);
  }

  #resolveContextId(contextOrId) {
    const id = typeof contextOrId === "string" ? contextOrId : contextOrId?.id;
    if (!id) throw new InvalidArgumentError("context or context.id is required");
    return id;
  }

  #enqueue(entry, fn) {
    const next = entry.queue.then(fn, fn);
    entry.queue = next.then(
      () => {},
      () => {},
    );
    return next;
  }

  async #sendPythonRequest(entry, payload, opts = {}) {
    return this.#enqueue(entry, async () => {
      if (this.#disposed || this.#sandbox.isDisposed || entry.removed) {
        throw new SandboxError(`Code context "${entry.id}" is closed`);
      }
      if (!entry.session) {
        this.#attachPythonSession(entry);
        if (this.#disposed || this.#sandbox.isDisposed || entry.removed) {
          await this.#closeEntrySession(entry);
          throw new SandboxError(`Code context "${entry.id}" closed during respawn`);
        }
      }

      const id = `cell-${++this.#reqSeq}`;
      const timeoutMs = opts.timeoutMs ?? opts.requestTimeoutMs ?? 60_000;
      return new Promise((resolve, reject) => {
        let timer = null;
        const finish = (cb, val) => {
          if (timer) clearTimeout(timer);
          cb(val);
        };
        if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
          timer = setTimeout(() => {
            if (entry.activeRequest?.id === id) {
              entry.activeRequest = null;
              try {
                entry.session?.signal("SIGINT");
              } catch {}
              reject(new TimeoutError(`Code execution timed out after ${timeoutMs}ms`));
            }
          }, timeoutMs);
          timer.unref?.();
        }

        entry.activeRequest = {
          id,
          onStdout: opts.onStdout,
          onStderr: opts.onStderr,
          onResult: opts.onResult,
          onError: opts.onError,
          resolve: (msg) => finish(resolve, msg),
          reject: (err) => finish(reject, err),
        };

        try {
          entry.session.writeStdin(`${JSON.stringify({ id, ...payload })}\n`);
        } catch (err) {
          if (entry.activeRequest?.id === id) entry.activeRequest = null;
          finish(reject, err);
        }
      });
    });
  }

  async restartContext(contextOrId) {
    this.#assertOpen();
    const id = this.#resolveContextId(contextOrId);
    const entry = this.#contexts.get(id);
    if (!entry || entry.removed) {
      throw new NotFoundError(`Code context not found: ${id}`);
    }
    if (entry.context.language === "python") {
      await this.#sendPythonRequest(entry, { op: "reset" }, { timeoutMs: 10_000 });
    }
  }

  async removeContext(contextOrId) {
    const id = this.#resolveContextId(contextOrId);
    const inflight = this.#inflightCreate.get(id);
    if (inflight) {
      await inflight.catch(() => {});
    }
    const entry = this.#contexts.get(id);
    if (!entry) {
      throw new NotFoundError(`Code context not found: ${id}`);
    }
    entry.removed = true;
    this.#contexts.delete(id);
    for (const [lang, defId] of this.#defaultContextIds.entries()) {
      if (defId === id) this.#defaultContextIds.delete(lang);
    }
    await this.#closeEntrySession(entry);
  }

  async runCode(code, opts = {}) {
    this.#assertOpen();
    if (typeof code !== "string") {
      throw new InvalidArgumentError("runCode requires a string code argument");
    }

    let entry;
    if (opts.context) {
      const id = this.#resolveContextId(opts.context);
      const inflight = this.#inflightCreate.get(id);
      if (inflight) await inflight;
      entry = this.#contexts.get(id);
      if (!entry || entry.removed) {
        throw new NotFoundError(`Code context not found: ${id}`);
      }
    } else {
      const language = normalizeLanguage(opts.language ?? "python");
      entry = await this.#getOrCreateDefaultEntry(language);
    }

    if (entry.context.language === "python") {
      const res = await this.#sendPythonRequest(
        entry,
        {
          op: "eval",
          code,
          cwd: opts.cwd ? this.#sandbox._resolveGuestPath(opts.cwd) : undefined,
          envs: opts.envs,
        },
        opts,
      );
      return new Execution({
        results: (res.results ?? []).map((r) => new Result(r, r.isMainResult)),
        logs: new Logs({ stdout: res.stdout ?? [], stderr: res.stderr ?? [] }),
        error: res.error
          ? new ExecutionError(res.error.name, res.error.value, res.error.traceback)
          : undefined,
        executionCount: res.executionCount,
      });
    }

    // Non-Python languages (JavaScript / Bash) run via broker_exec with full isolation.
    const broker = this.#sandbox._requireBroker();
    const argv =
      entry.context.language === "javascript"
        ? ["node", "-e", code]
        : [this.#sandbox._guestShell, "-c", code];
    const stdoutLines = [];
    const stderrLines = [];
    const execOut = await broker.exec({
      argv,
      cwd: entry.context.cwd,
      env: this.#sandbox._buildJobEnv(opts.envs),
      network: this.#sandbox._defaultNetwork,
      mounts: this.#sandbox._defaultMounts,
      timeoutMs: opts.timeoutMs ?? opts.requestTimeoutMs ?? 60_000,
      onStdout: (chunk) => {
        const line = chunk.toString("utf8");
        stdoutLines.push(line);
        opts.onStdout?.({ line, timestamp: Date.now() * 1000, error: false });
      },
      onStderr: (chunk) => {
        const line = chunk.toString("utf8");
        stderrLines.push(line);
        opts.onStderr?.({ line, timestamp: Date.now() * 1000, error: true });
      },
    });

    if (execOut.timedOut) {
      throw new TimeoutError(
        `Code execution timed out after ${opts.timeoutMs ?? opts.requestTimeoutMs ?? 60_000}ms`,
      );
    }

    let error;
    if (execOut.exitCode !== 0) {
      const errMsg = execOut.stderr.toString("utf8").trim() || `exit code ${execOut.exitCode}`;
      error = new ExecutionError(
        entry.context.language === "javascript" ? "JavaScriptError" : "ShellError",
        errMsg,
        errMsg,
      );
      opts.onError?.(error);
    }

    return new Execution({
      results: [],
      logs: new Logs({ stdout: stdoutLines, stderr: stderrLines }),
      error,
    });
  }

  async disposeAll() {
    if (this.#disposed) return;
    this.#disposed = true;
    if (this.#inflightCreate.size > 0) {
      await Promise.allSettled(Array.from(this.#inflightCreate.values()));
    }
    const entries = Array.from(this.#contexts.values());
    this.#contexts.clear();
    this.#defaultContextIds.clear();
    await Promise.allSettled(
      entries.map(async (entry) => {
        entry.removed = true;
        await this.#closeEntrySession(entry);
      }),
    );
  }
}
