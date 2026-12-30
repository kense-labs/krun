import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { tmpdir } from "node:os";

import {
  CodeInterpreter,
  CommandExitError,
  FileType,
  InvalidArgumentError,
  NotFoundError,
  Sandbox,
  SandboxError,
  TimeoutError,
} from "../src/index.mjs";

/**
 * Deterministic in-memory mock BrokerClient for unit testing all E2B APIs
 * and concurrency invariants without booting a VM.
 */
function createMockBroker({ execHandler, spawnRealPythonSession = false } = {}) {
  const execCalls = [];
  const sessions = new Map();
  let sessionCount = 0;
  let closed = false;
  let healthCalls = 0;

  return {
    readyInfo: { type: "ready", seccompEnabled: true, guestTools: { shell: "/bin/sh" } },
    get isClosed() {
      return closed;
    },
    execCalls,
    sessions,
    get sessionSpawnCount() {
      return sessionCount;
    },
    get healthCalls() {
      return healthCalls;
    },
    async health() {
      healthCalls += 1;
      if (closed) throw new Error("closed");
      return { ok: true, openFds: 8 };
    },
    async exec(opts) {
      if (closed) throw new Error("closed");
      execCalls.push(opts);
      if (execHandler) return execHandler(opts);
      return {
        exitCode: 0,
        stdout: Buffer.from("ok\n"),
        stderr: Buffer.alloc(0),
        timedOut: false,
        cancelled: false,
        oomKilled: false,
      };
    },
    openSession(opts) {
      if (closed) throw new Error("closed");
      sessionCount += 1;
      const stdoutCbs = [];
      const stderrCbs = [];
      const stdoutChunks = [];
      const stderrChunks = [];
      const resizes = [];
      const signals = [];
      const stdinWrites = [];
      let resolveExit;
      const exitPromise = new Promise((res) => {
        resolveExit = res;
      });
      let exited = false;
      let child = null;

      const finish = (exitCode = 0) => {
        if (exited) return;
        exited = true;
        sessions.delete(opts.sessionId);
        resolveExit({
          exitCode,
          stdout: opts.collectOutput !== false ? Buffer.concat(stdoutChunks) : Buffer.alloc(0),
          stderr: opts.collectOutput !== false ? Buffer.concat(stderrChunks) : Buffer.alloc(0),
        });
      };

      if (spawnRealPythonSession && opts.argv?.[0] === "python3") {
        child = spawn(process.platform === "win32" ? "python" : "python3", opts.argv.slice(1), {
          stdio: ["pipe", "pipe", "pipe"],
        });
        child.stdout.on("data", (chunk) => {
          if (opts.collectOutput !== false) stdoutChunks.push(chunk);
          for (const cb of [...stdoutCbs]) cb(chunk);
        });
        child.stderr.on("data", (chunk) => {
          if (opts.collectOutput !== false) stderrChunks.push(chunk);
          for (const cb of [...stderrCbs]) cb(chunk);
        });
        child.on("close", (code) => finish(code ?? 0));
      }

      const handle = {
        sessionId: opts.sessionId,
        opts,
        resizes,
        signals,
        stdinWrites,
        emitStdout(data) {
          const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
          if (opts.collectOutput !== false) stdoutChunks.push(buf);
          for (const cb of [...stdoutCbs]) cb(buf);
        },
        emitStderr(data) {
          const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
          if (opts.collectOutput !== false) stderrChunks.push(buf);
          for (const cb of [...stderrCbs]) cb(buf);
        },
        finish,
        writeStdin(data) {
          const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
          stdinWrites.push(buf);
          if (child?.stdin?.writable) child.stdin.write(buf);
        },
        endStdin() {
          if (child?.stdin?.writable) child.stdin.end();
          else finish(0);
        },
        async resize(cols, rows) {
          resizes.push({ cols, rows });
          return { ok: true, cols, rows };
        },
        signal(sig) {
          signals.push(sig);
          if (child) {
            try {
              child.kill(sig === "SIGINT" ? "SIGINT" : "SIGKILL");
            } catch {}
          } else if (sig === "SIGKILL" || sig === "SIGTERM") {
            finish(137);
          }
        },
        onStdout(cb) {
          stdoutCbs.push(cb);
        },
        offStdout(cb) {
          const i = stdoutCbs.indexOf(cb);
          if (i >= 0) stdoutCbs.splice(i, 1);
        },
        onStderr(cb) {
          stderrCbs.push(cb);
        },
        offStderr(cb) {
          const i = stderrCbs.indexOf(cb);
          if (i >= 0) stderrCbs.splice(i, 1);
        },
        waitExit() {
          return exitPromise;
        },
      };
      sessions.set(opts.sessionId, handle);
      return handle;
    },
    async shutdown() {
      closed = true;
      for (const s of Array.from(sessions.values())) {
        s.signal("SIGKILL");
      }
      sessions.clear();
    },
  };
}

test("Sandbox lifecycle, registry connect/list/kill, getHost, and idempotent kill", async () => {
  const broker = createMockBroker();
  const sbx = await Sandbox.create("code-interpreter-v1", {
    _broker: broker,
    metadata: { env: "unit-test", tenant: "alpha" },
    timeoutMs: 30_000,
  });

  assert.equal(CodeInterpreter, Sandbox);
  assert.ok(sbx.sandboxId.startsWith("sbx-"));
  assert.equal(await sbx.isRunning(), true);

  const info = await sbx.getInfo();
  assert.equal(info.sandboxId, sbx.sandboxId);
  assert.equal(info.templateId, "code-interpreter-v1");
  assert.deepEqual(info.metadata, { env: "unit-test", tenant: "alpha" });

  // Registry connect + list with metadata filter
  const reconnected = await Sandbox.connect(sbx.sandboxId);
  assert.equal(reconnected, sbx);

  const pager = Sandbox.list({ query: { metadata: { tenant: "alpha" } } });
  assert.equal(pager.hasNext, true);
  const found = await pager.nextItems();
  assert.ok(found.some((item) => item.sandboxId === sbx.sandboxId));
  assert.equal(pager.hasNext, false);

  const emptyPager = Sandbox.list({ query: { metadata: { tenant: "nope" } } });
  assert.deepEqual(await emptyPager.nextItems(), []);

  // getHost validation
  assert.equal(sbx.getHost(8080), "127.0.0.1:8080");
  assert.throws(() => sbx.getHost(0), InvalidArgumentError);
  assert.throws(() => sbx.getHost(70000), InvalidArgumentError);
  assert.throws(() => sbx.getHost(3.14), InvalidArgumentError);

  // Concurrent idempotent kill
  const [k1, k2] = await Promise.all([sbx.kill(), sbx.kill()]);
  assert.equal(k1, true);
  assert.equal(k2, false);
  assert.equal(await sbx.isRunning(), false);
  assert.equal(broker.isClosed, true);

  // Post-kill invariants: connect throws NotFoundError, list excludes killed sandbox
  await assert.rejects(() => Sandbox.connect(sbx.sandboxId), NotFoundError);
  const afterKill = await Sandbox.list({ query: { metadata: { tenant: "alpha" } } }).nextItems();
  assert.equal(afterKill.some((item) => item.sandboxId === sbx.sandboxId), false);
  assert.throws(() => sbx.getHost(8080), SandboxError);
  await assert.rejects(() => sbx.setTimeout(5000), SandboxError);
});

test("setTimeout advances timeoutEpoch so stale timer never kills extended sandbox", async () => {
  const broker = createMockBroker();
  const sbx = await Sandbox.create({ _broker: broker, timeoutMs: 90 });

  await new Promise((r) => setTimeout(r, 30));
  await sbx.setTimeout(10_000);
  // Wait well past the original 90 ms deadline.
  await new Promise((r) => setTimeout(r, 120));
  assert.equal(sbx.isDisposed, false);
  assert.equal(await sbx.isRunning(), true);

  // Now set a short timeout and verify auto-expiration cleans up the sandbox.
  await sbx.setTimeout(60);
  await new Promise((r) => setTimeout(r, 140));
  assert.equal(sbx.isDisposed, true);
  assert.equal(broker.isClosed, true);
});

test("commands.run foreground streaming, uid mapping, CommandExitError, TimeoutError, and background lifecycle", async () => {
  const broker = createMockBroker({
    execHandler(opts) {
      const cmd = opts.argv[2];
      if (cmd === "fail") {
        opts.onStderr?.(Buffer.from("boom\n"));
        return { exitCode: 42, stdout: Buffer.alloc(0), stderr: Buffer.from("boom\n"), timedOut: false };
      }
      if (cmd === "slow") {
        return { exitCode: 124, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), timedOut: true };
      }
      opts.onStdout?.(Buffer.from(`uid=${opts.uid} env=${opts.env?.FOO ?? ""}\n`));
      return {
        exitCode: 0,
        stdout: Buffer.from(`uid=${opts.uid} env=${opts.env?.FOO ?? ""}\n`),
        stderr: Buffer.alloc(0),
        timedOut: false,
      };
    },
  });

  const sbx = await Sandbox.create({ _broker: broker, envs: { FOO: "bar" } });
  try {
    const chunks = [];
    const res = await sbx.commands.run("hello", {
      user: "root",
      onStdout: (s) => chunks.push(s),
    });
    assert.equal(res.exitCode, 0);
    assert.equal(res.stdout.trim(), "uid=0 env=bar");
    assert.deepEqual(chunks, ["uid=0 env=bar\n"]);

    await assert.rejects(
      () => sbx.commands.run("fail"),
      (err) => err instanceof CommandExitError && err.exitCode === 42 && err.stderr.includes("boom"),
    );

    await assert.rejects(() => sbx.commands.run("slow", { timeoutMs: 50 }), TimeoutError);

    // Background process: start, list, connect, sendStdin, disconnect, kill
    const seen = [];
    const handle = await sbx.commands.run("tail -f /dev/null", {
      background: true,
      tag: "bg-worker",
      timeoutMs: 90_000,
      onStdout: (s) => seen.push(s),
    });
    assert.ok(Number.isInteger(handle.pid));
    const procs = await sbx.commands.list();
    assert.equal(procs.length, 1);
    assert.equal(procs[0].pid, handle.pid);
    assert.equal(procs[0].tag, "bg-worker");

    const rawSess = broker.sessions.get(`e2b-cmd-${handle.pid}`);
    assert.equal(rawSess.opts.timeoutMs, 90_000);
    rawSess.emitStdout("chunk-1\n");
    assert.deepEqual(seen, ["chunk-1\n"]);

    await sbx.commands.sendStdin(handle.pid, "hello\n");
    assert.equal(rawSess.stdinWrites[0].toString("utf8"), "hello\n");

    const reattached = await sbx.commands.connect(handle.pid, { onStdout: (s) => seen.push(`re:${s}`) });
    rawSess.emitStdout("chunk-2\n");
    assert.deepEqual(seen, ["chunk-1\n", "chunk-2\n", "re:chunk-2\n"]);

    await reattached.disconnect();
    rawSess.emitStdout("chunk-3\n");
    assert.deepEqual(seen, ["chunk-1\n", "chunk-2\n", "re:chunk-2\n", "chunk-3\n"]);

    assert.equal(await handle.kill(), true);
    assert.equal(await handle.kill(), false);
    assert.equal((await sbx.commands.list()).length, 0);
  } finally {
    await sbx.kill();
  }
});

test("files API supports binary/chunked writes, formats, path validation, and zero shell interpolation", async () => {
  const fsMap = new Map();
  const broker = createMockBroker({
    execHandler(opts) {
      const [bin, flag, arg2, arg3, arg4] = opts.argv;
      if (bin === "/bin/cat") {
        const p = arg2;
        if (!fsMap.has(p)) {
          return { exitCode: 1, stdout: Buffer.alloc(0), stderr: Buffer.from("No such file or directory\n"), timedOut: false };
        }
        return { exitCode: 0, stdout: fsMap.get(p), stderr: Buffer.alloc(0), timedOut: false };
      }
      if (bin === "/bin/sh" && flag === "-c" && arg2.includes('exec cat > "$1"')) {
        fsMap.set(arg4, Buffer.from(opts.stdin));
        return { exitCode: 0, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), timedOut: false };
      }
      if (bin === "/bin/sh" && flag === "-c" && arg2.includes('exec cat >> "$1"')) {
        const prev = fsMap.get(arg4) ?? Buffer.alloc(0);
        fsMap.set(arg4, Buffer.concat([prev, Buffer.from(opts.stdin)]));
        return { exitCode: 0, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), timedOut: false };
      }
      if (bin === "/bin/sh" && flag === "-c" && arg2.includes("[ -e ")) {
        return { exitCode: fsMap.has(arg4) ? 0 : 1, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), timedOut: false };
      }
      if (bin === "/bin/rm") {
        fsMap.delete(arg3);
        return { exitCode: 0, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), timedOut: false };
      }
      return { exitCode: 0, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), timedOut: false };
    },
  });

  const sbx = await Sandbox.create({ _broker: broker });
  try {
    // Reject NUL bytes
    await assert.rejects(() => sbx.files.read("/home/user/bad\0path"), InvalidArgumentError);
    await assert.rejects(() => sbx.files.read("missing.txt"), NotFoundError);

    // Special chars passed as positional argv (never shell-interpolated)
    const trickyPath = "dir with spaces/file'$(whoami)\".bin";
    const payload = new Uint8Array([0, 1, 2, 255, 42]);
    const winfo = await sbx.files.write(trickyPath, payload);
    assert.equal(winfo.path, `/home/user/${trickyPath}`);
    assert.equal(winfo.type, FileType.FILE);
    assert.equal(await sbx.files.exists(trickyPath), true);

    const bytes = await sbx.files.read(trickyPath, { format: "bytes" });
    assert.deepEqual(Array.from(bytes), [0, 1, 2, 255, 42]);

    const stream = await sbx.files.read(trickyPath, { format: "stream" });
    const reader = stream.getReader();
    const { value } = await reader.read();
    assert.deepEqual(Array.from(value), [0, 1, 2, 255, 42]);

    // Chunked write > 8 MiB
    const big = Buffer.alloc(9 * 1024 * 1024, 0x5a);
    await sbx.files.write("/tmp/big.bin", big);
    assert.equal(fsMap.get("/tmp/big.bin").length, big.length);

    await sbx.files.remove(trickyPath);
    assert.equal(await sbx.files.exists(trickyPath), false);
  } finally {
    await sbx.kill();
  }
});

test("pty create, resize, sendInput, onData, and kill", async () => {
  const broker = createMockBroker();
  const sbx = await Sandbox.create({ _broker: broker });
  try {
    const received = [];
    const pty = await sbx.pty.create({
      cols: 90,
      rows: 30,
      onData: (bytes) => received.push(Buffer.from(bytes).toString("utf8")),
    });
    const raw = broker.sessions.get(`e2b-pty-${pty.pid}`);
    assert.equal(raw.opts.pty, true);
    assert.equal(raw.opts.cols, 90);
    assert.equal(raw.opts.rows, 30);

    await sbx.pty.resize(pty.pid, { cols: 120, rows: 40 });
    assert.deepEqual(raw.resizes, [{ cols: 120, rows: 40 }]);

    await sbx.pty.sendInput(pty.pid, "echo hi\n");
    assert.equal(raw.stdinWrites[0].toString("utf8"), "echo hi\n");

    raw.emitStdout("hi\r\n");
    assert.deepEqual(received, ["hi\r\n"]);

    assert.equal(await sbx.pty.kill(pty.pid), true);
    assert.equal(sbx._activeProcessCount, 0);
  } finally {
    await sbx.kill();
  }
});

test("Code Interpreter stateful Python kernel, rich display, error parsing, single-flight dedup & serialization", async () => {
  const broker = createMockBroker({ spawnRealPythonSession: true });
  const sbx = await Sandbox.create({ _broker: broker, cwd: tmpdir() });
  try {
    // Concurrent first runCode calls on default context must single-flight into ONE worker session
    // and serialize cleanly without interleaving frames.
    const [e1, e2] = await Promise.all([
      sbx.runCode("x = 20\nx + 1"),
      sbx.runCode("x = x + 22\nx"),
    ]);
    assert.equal(broker.sessionSpawnCount, 1);
    assert.equal(e1.error, undefined);
    assert.equal(e2.error, undefined);
    assert.equal(e1.text, "21");
    assert.equal(e2.text, "42");

    // Rich display (_repr_html_, _repr_markdown_, display()) + live streaming callbacks
    const outStream = [];
    const resStream = [];
    const rich = await sbx.runCode(
      [
        "class Card:",
        "    def _repr_html_(self): return '<b>hi</b>'",
        "    def _repr_markdown_(self): return '**hi**'",
        "print('hello-stream')",
        "display(Card())",
        "Card()",
      ].join("\n"),
      {
        onStdout: (m) => outStream.push(m.line),
        onResult: (r) => resStream.push(r),
      },
    );
    assert.equal(rich.error, undefined);
    assert.equal(outStream.join(""), "hello-stream\n");
    assert.equal(rich.logs.stdout.join(""), "hello-stream\n");
    assert.equal(rich.results.length, 2);
    assert.equal(rich.results[0].isMainResult, false);
    assert.equal(rich.results[0].html, "<b>hi</b>");
    assert.equal(rich.results[1].isMainResult, true);
    assert.equal(rich.results[1].markdown, "**hi**");
    assert.equal(resStream.length, 2);

    // Structured ExecutionError
    let streamedErr = null;
    const failed = await sbx.runCode("1 / 0", { onError: (e) => (streamedErr = e) });
    assert.ok(failed.error);
    assert.equal(failed.error.name, "ZeroDivisionError");
    assert.match(failed.error.traceback, /ZeroDivisionError/);
    assert.equal(streamedErr?.name, "ZeroDivisionError");

    // Isolated Code Contexts: create, list, restart, remove
    const ctx2 = await sbx.createCodeContext({ language: "python", cwd: tmpdir() });
    const list = await sbx.listCodeContexts();
    assert.equal(list.length, 2);
    await sbx.runCode("secret = 999", { context: ctx2 });
    const checkIsolated = await sbx.runCode("'secret' in globals()");
    assert.equal(checkIsolated.text, "False");
    const checkCtx2 = await sbx.runCode("secret", { context: ctx2 });
    assert.equal(checkCtx2.text, "999");

    await sbx.restartCodeContext(ctx2);
    const afterRestart = await sbx.runCode("'secret' in globals()", { context: ctx2 });
    assert.equal(afterRestart.text, "False");

    await sbx.removeCodeContext(ctx2);
    assert.equal((await sbx.listCodeContexts()).length, 1);
    await assert.rejects(() => sbx.runCode("1", { context: ctx2 }), NotFoundError);
  } finally {
    await sbx.kill();
  }
  assert.equal(sbx._activeCodeSessionCount, 0);
  assert.equal(broker.sessions.size, 0);
});
