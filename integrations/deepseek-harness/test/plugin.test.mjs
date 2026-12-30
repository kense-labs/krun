import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import plugin, {
  apply,
  BoundedStreamBuffer,
  createKrunPythonWorker,
  createKrunShellExecutor,
  discoverKrunEnvironment,
  inject,
  makeSpillFileFactory,
  mapHostPathToGuest,
  name,
  resolveHostDirectory,
} from "../src/index.mjs";

function makeMockRuntime(handler) {
  const calls = [];
  const cancelled = [];
  let disposed = false;
  return {
    guestShell: "/bin/bash",
    guestTools: { bash: true, python3: true, node: true, npm: true, git: true },
    guestWorkspacePath: "/mnt/workspace",
    activeLeaseCount: 1,
    calls,
    cancelled,
    get disposed() {
      return disposed;
    },
    async prepareMounts({ workspaceRoot, workdir, readOnly, additionalWritableRoots = [] }) {
      const guestCwd = mapHostPathToGuest(workspaceRoot, workdir, "/mnt/workspace") ?? "/mnt/workdir";
      return {
        mounts: [{ leaseId: readOnly ? "ro-1" : "rw-1", guestPath: "/mnt/workspace", readOnly }],
        guestCwd,
        extraGuestRoots: additionalWritableRoots.map((_, i) => `/mnt/extra-${i}`),
      };
    },
    async exec(opts) {
      calls.push(opts);
      return handler(opts);
    },
    cancel(jobId) {
      cancelled.push(jobId);
    },
    async dispose() {
      disposed = true;
    },
  };
}

/** Deterministic PRNG (Mulberry32) for reproducible property-based tests. */
function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

test("BoundedStreamBuffer tracks offsets, tail truncation, lazy spill files, and spill caps", () => {
  const spillDir = mkdtempSync(join(tmpdir(), "dsh-krun-spill-test-"));
  try {
    // 1. Small stream fits in memory -> NO spill file created.
    const small = new BoundedStreamBuffer(32, {
      createSpillFile: makeSpillFileFactory(() => spillDir, "small"),
    });
    small.push("hello world");
    small.close();
    assert.equal(small.truncated, false);
    assert.equal(small.spillPath, undefined);
    assert.deepEqual(small.toCollectedOutput(), { text: "hello world", truncated: false });

    // 2. Overflowing stream creates lazy spill file with FULL bytes while retaining tail in RAM.
    const big = new BoundedStreamBuffer(10, {
      maxSpillBytes: 100,
      createSpillFile: makeSpillFileFactory(() => spillDir, "big"),
    });
    big.push("hello ");
    const r1 = big.readFrom(0);
    assert.equal(r1.text, "hello ");
    assert.equal(r1.lossy, false);
    assert.equal(r1.nextOffset, 6);

    big.push("world-123456"); // total 18 bytes > cap 10 -> tail "rld-123456", spill has all 18 bytes
    big.push("!end"); // total 22 bytes -> tail "123456!end", spill has all 22 bytes
    big.close();

    assert.equal(big.truncated, true);
    assert.ok(big.spillPath && existsSync(big.spillPath));
    assert.equal(readFileSync(big.spillPath, "utf8"), "hello world-123456!end");

    const stale = big.readFrom(0);
    assert.equal(stale.lossy, true);
    assert.equal(stale.text, "123456!end");
    assert.equal(stale.spillPath, big.spillPath);
    assert.equal(stale.nextOffset, 22);

    const collected = big.toCollectedOutput();
    assert.equal(collected.text, "123456!end");
    assert.equal(collected.truncated, true);
    assert.equal(collected.spillPath, big.spillPath);

    // 3. Stream exceeding maxSpillBytes drops spillPath cleanly while keeping tail.
    const huge = new BoundedStreamBuffer(8, {
      maxSpillBytes: 12,
      createSpillFile: makeSpillFileFactory(() => spillDir, "huge"),
    });
    huge.push("0123456789"); // 10 bytes -> spills
    assert.ok(huge.spillPath);
    huge.push("abcdef"); // 16 bytes > maxSpillBytes(12) -> spill disabled
    huge.close();
    assert.equal(huge.truncated, true);
    assert.equal(huge.spillPath, undefined);
    assert.equal(huge.toCollectedOutput().text, "89abcdef");
  } finally {
    rmSync(spillDir, { recursive: true, force: true });
  }
});

test("Property test (seed=0x20261212, 500 runs): BoundedStreamBuffer matches independent byte-slice oracle", () => {
  const rng = mulberry32(0x20261212);
  const spillDir = mkdtempSync(join(tmpdir(), "dsh-krun-prop-"));
  const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789\n_-";
  try {
    for (let run = 0; run < 500; run += 1) {
      const maxBytes = 1 + Math.floor(rng() * 48);
      const maxSpillBytes = maxBytes + Math.floor(rng() * 128);
      const buf = new BoundedStreamBuffer(maxBytes, {
        maxSpillBytes,
        createSpillFile: makeSpillFileFactory(() => spillDir, `p${run}`),
      });
      const chunks = [];
      const nChunks = Math.floor(rng() * 12);
      let cursor = 0;
      let incremental = "";
      let sawLossy = false;

      for (let i = 0; i < nChunks; i += 1) {
        const len = Math.floor(rng() * 24);
        let s = "";
        for (let j = 0; j < len; j += 1) {
          s += alphabet[Math.floor(rng() * alphabet.length)];
        }
        chunks.push(s);
        buf.push(s);
        if (rng() < 0.4) {
          const r = buf.readFrom(cursor);
          if (r.lossy) sawLossy = true;
          incremental += r.text;
          cursor = r.nextOffset;
        }
      }
      const tailRead = buf.readFrom(cursor);
      if (tailRead.lossy) sawLossy = true;
      incremental += tailRead.text;
      buf.close();

      const full = chunks.join("");
      const expectedTail = full.length > maxBytes ? full.slice(full.length - maxBytes) : full;
      const out = buf.toCollectedOutput();
      assert.equal(out.text, expectedTail, `run=${run} tail mismatch`);
      assert.equal(out.truncated, full.length > maxBytes, `run=${run} truncated mismatch`);
      if (!sawLossy) {
        assert.equal(incremental, full, `run=${run} non-lossy incremental mismatch`);
      }
      if (full.length > maxBytes && full.length <= maxSpillBytes) {
        assert.ok(out.spillPath, `run=${run} expected spillPath`);
        assert.equal(readFileSync(out.spillPath, "utf8"), full, `run=${run} spill content mismatch`);
      } else {
        assert.equal(out.spillPath, undefined, `run=${run} unexpected spillPath`);
      }
    }
  } finally {
    rmSync(spillDir, { recursive: true, force: true });
  }
});

test("mapHostPathToGuest maps subdirectories, rejects escapes, and satisfies path confinement invariants", () => {
  const dir = mkdtempSync(join(tmpdir(), "dsh-krun-path-"));
  const sub = join(dir, "packages", "app");
  const outside = mkdtempSync(join(tmpdir(), "dsh-krun-out-"));
  try {
    mkdirSync(sub, { recursive: true });
    assert.equal(mapHostPathToGuest(dir, dir), "/mnt/workspace");
    assert.equal(mapHostPathToGuest(dir, sub), "/mnt/workspace/packages/app");
    assert.equal(mapHostPathToGuest(dir, outside), null);
    assert.equal(mapHostPathToGuest(dir, join(dir, "..")), null);

    // Symlink rejection for additionalWritableRoots
    const link = join(dir, "link-out");
    symlinkSync(outside, link);
    assert.throws(
      () => resolveHostDirectory(link, { rejectSymlink: true, label: "extra" }),
      /must not be a symlink/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});

test("resolve() clamps timeouts and execute() injects Python/Node/Git defaults under caller & dshEnv precedence", async () => {
  const rt = makeMockRuntime(async () => ({
    exitCode: 0,
    stdout: Buffer.alloc(0),
    stderr: Buffer.alloc(0),
    timedOut: false,
    cancelled: false,
    oomKilled: false,
  }));
  const executor = createKrunShellExecutor(
    { timeoutMs: 30_000, maxTimeoutMs: 60_000, maxOutputBytes: 8192 },
    {
      runtime: rt,
      sandboxPolicy: {
        defaultMode: "workspace-write",
        resolve: () => ({ mode: "workspace-write", workspaceRoot: tmpdir() }),
      },
    },
  );
  assert.equal(executor.sandboxMode, "workspace-write");
  assert.deepEqual(executor.program, { dialect: "bash", executable: "bash" });

  // workspace-write call
  const specRw = executor.resolve({
    command: "echo hi",
    timeoutMs: 999_999,
    stdin: "abc",
    env: { FOO: "bar", DSH_SESSION_ID: "caller-val", HOME: "/tmp/custom-home" },
    dshEnv: { DSH_SESSION_ID: "managed-val" },
  });
  assert.equal(specRw.timeoutMs, 60_000);
  await (await executor.execute(specRw)).result();

  const rwEnv = rt.calls[0].env;
  assert.equal(rwEnv.HOME, "/tmp/custom-home"); // caller overrides default HOME
  assert.equal(rwEnv.PYTHONUNBUFFERED, "1");
  assert.equal(rwEnv.NPM_CONFIG_CACHE, "/tmp/.cache/npm");
  assert.equal(rwEnv.PIP_CACHE_DIR, "/tmp/.cache/pip");
  assert.equal(rwEnv.UV_CACHE_DIR, "/tmp/.cache/uv");
  assert.equal(rwEnv.MPLBACKEND, "Agg");
  assert.equal(rwEnv.MPLCONFIGDIR, "/tmp/.config/matplotlib");
  assert.equal(rwEnv.HDF5_DISABLE_VERSION_CHECK, "1");
  assert.equal(rwEnv.GIT_CONFIG_COUNT, "1");
  assert.equal(rwEnv.GIT_CONFIG_KEY_0, "safe.directory");
  assert.equal(rwEnv.GIT_CONFIG_VALUE_0, "*");
  assert.equal(rwEnv.PYTHONDONTWRITEBYTECODE, undefined); // only forced in read-only
  assert.equal(rwEnv.DSH_SESSION_ID, "managed-val"); // dshEnv beats caller env

  // read-only call sets PYTHONDONTWRITEBYTECODE=1 automatically
  const specRo = executor.resolve({
    command: "python3 -c 'print(1)'",
    workdir: tmpdir(),
    sandboxPolicy: { mode: "read-only", workspaceRoot: tmpdir() },
  });
  await (await executor.execute(specRo)).result();
  assert.equal(rt.calls[1].env.PYTHONDONTWRITEBYTECODE, "1");
  assert.equal(rt.calls[1].env.HOME, "/tmp");

  await executor.dispose();
});

test("execute() maps read-only EROFS denials, spills large output, and cleans spill dir on dispose", async () => {
  const bigLine = "x".repeat(256) + "\n";
  const rt = makeMockRuntime(async (opts) => {
    for (let i = 0; i < 4; i += 1) opts.onStdout?.(Buffer.from(bigLine));
    opts.onStderr?.(Buffer.from("sh: can't create /mnt/workspace/x: Read-only file system\n"));
    return {
      exitCode: 1,
      stdout: Buffer.from(bigLine.repeat(4)),
      stderr: Buffer.from("sh: can't create /mnt/workspace/x: Read-only file system\n"),
      timedOut: false,
      cancelled: false,
      oomKilled: false,
    };
  });
  const executor = createKrunShellExecutor({ maxOutputBytes: 128 }, { runtime: rt });
  const spec = executor.resolve({
    command: "touch /mnt/workspace/x",
    workdir: tmpdir(),
    sandboxPolicy: { mode: "read-only", workspaceRoot: tmpdir() },
  });
  const handle = await executor.execute(spec);
  const res = await handle.result();
  assert.equal(res.exitCode, 1);
  assert.deepEqual(res.sandbox, { mode: "read-only", denied: true, enforcement: "full" });
  assert.equal(res.stdout.truncated, true);
  assert.ok(res.stdout.spillPath && existsSync(res.stdout.spillPath));
  assert.equal(readFileSync(res.stdout.spillPath, "utf8"), bigLine.repeat(4));
  const spillPath = res.stdout.spillPath;

  await executor.dispose();
  assert.equal(existsSync(spillPath), false);
});

test("execute() streams incremental readOutput(), observed readers, and supports kill()", async () => {
  let resolveRun;
  const rt = makeMockRuntime((opts) => {
    assert.equal(opts.timeoutMs, 0);
    opts.onStdout?.(Buffer.from("line-1\n"));
    opts.onStderr?.(Buffer.from("warn-1\n"));
    opts.signal?.addEventListener("abort", () => {
      resolveRun({
        exitCode: 137,
        stdout: Buffer.from("line-1\n"),
        stderr: Buffer.from("warn-1\n"),
        timedOut: false,
        cancelled: true,
        oomKilled: false,
      });
    });
    return new Promise((r) => {
      resolveRun = r;
    });
  });

  const executor = createKrunShellExecutor({}, { runtime: rt });
  const spec = executor.resolve({
    command: "sleep 60",
    workdir: tmpdir(),
    onExpiry: "none",
    sandboxPolicy: { mode: "workspace-write", workspaceRoot: tmpdir() },
  });
  const proc = await executor.execute(spec);
  assert.equal(proc.status, "running");

  const first = proc.readOutput();
  assert.match(first.delta, /line-1\n\[stderr\]\nwarn-1\n/);
  assert.equal(proc.readOutput().delta, "");
  assert.equal(proc.observed.stdout.readFrom(0).text, "line-1\n");

  assert.equal(proc.kill(), true);
  assert.equal(proc.kill(), false);
  await proc.done;
  assert.equal(proc.status, "killed");
  assert.equal(proc.signal, "SIGKILL");
  assert.equal(rt.cancelled.length, 1);

  const result = await proc.result();
  assert.equal(result.timedOut, false);
  assert.equal(result.aborted, false);
  assert.equal(result.signal, "SIGKILL");
});

test("execute() classifies timeout vs AbortSignal mutually exclusively", async () => {
  const rt = makeMockRuntime(
    (opts) =>
      new Promise((resolve) => {
        opts.signal?.addEventListener("abort", () =>
          resolve({
            exitCode: 137,
            stdout: Buffer.alloc(0),
            stderr: Buffer.alloc(0),
            timedOut: false,
            cancelled: true,
            oomKilled: false,
          }),
        );
      }),
  );

  const executor = createKrunShellExecutor({}, { runtime: rt });

  const p1 = await executor.execute(
    executor.resolve({
      command: "sleep 10",
      workdir: tmpdir(),
      timeoutMs: 30,
      onExpiry: "kill",
      sandboxPolicy: { mode: "workspace-write", workspaceRoot: tmpdir() },
    }),
  );
  const r1 = await p1.result();
  assert.equal(r1.timedOut, true);
  assert.equal(r1.aborted, false);
  assert.equal(r1.exitCode, null);

  const ac = new AbortController();
  const p2 = await executor.execute(
    executor.resolve({
      command: "sleep 10",
      workdir: tmpdir(),
      timeoutMs: 60_000,
      signal: ac.signal,
      sandboxPolicy: { mode: "workspace-write", workspaceRoot: tmpdir() },
    }),
  );
  setTimeout(() => ac.abort(new Error("user-stop")), 20);
  const r2 = await p2.result();
  assert.equal(r2.aborted, true);
  assert.equal(r2.timedOut, false);
});

test("Cordis plugin registers ctx.shell, systemPrompt krun:microvm context, and disposes cleanly", async () => {
  assert.equal(name, "krun-shell");
  assert.deepEqual(inject, ["sandboxPolicy"]);
  assert.equal(plugin.apply, apply);

  let providedName = null;
  let providedValue = null;
  let registeredPrompt = null;
  const disposers = [];

  const fakeCtx = {
    get(svc) {
      if (svc === "sandboxPolicy") {
        return {
          defaultMode: "workspace-write",
          resolve: () => ({ mode: "workspace-write", workspaceRoot: tmpdir() }),
        };
      }
      return undefined;
    },
    reflect: {
      provide(k, v) {
        providedName = k;
        providedValue = v;
      },
    },
    inject(deps, cb) {
      if (deps.includes("systemPrompt")) {
        cb({
          systemPrompt: {
            getContextOrder: () => 40,
            context(entry) {
              registeredPrompt = entry;
            },
          },
        });
      }
    },
    effect(fn) {
      const d = fn();
      if (typeof d === "function") disposers.push(d);
    },
  };

  const exec = apply(fakeCtx, { networkMode: "offline" });
  assert.equal(providedName, "shell");
  assert.equal(providedValue, exec);
  assert.equal(exec.sandboxMode, "workspace-write");
  assert.ok(registeredPrompt && registeredPrompt.name === "krun:microvm");
  assert.equal(registeredPrompt.order, 41);
  assert.match(registeredPrompt.text(), /\/mnt\/workspace/);
  assert.equal(disposers.length, 1);

  const discovered = discoverKrunEnvironment();
  assert.ok(typeof discovered.krunVmBin === "string" && discovered.krunVmBin.length > 0);

  // Missing sciPack image must fail cleanly before spawning krun-vm
  const badExec = createKrunShellExecutor({
    sciPack: "/nonexistent/path/krun-sci-pack-missing.ext4",
    image: "/nonexistent/rootfs.tar.gz",
  });
  await assert.rejects(() => badExec.runtime.ensureStarted(), /sciPack image not found|no guest rootfs/);
  await badExec.dispose();

  // warmup() delegates to runtime.ensureStarted() cleanly
  let warmCalls = 0;
  const mockRt = makeMockRuntime(async () => ({
    exitCode: 0,
    stdout: Buffer.alloc(0),
    stderr: Buffer.alloc(0),
    timedOut: false,
    cancelled: false,
    oomKilled: false,
  }));
  mockRt.ensureStarted = async () => {
    warmCalls += 1;
  };
  const warmExec = createKrunShellExecutor({}, { runtime: mockRt });
  await warmExec.warmup();
  assert.equal(warmCalls, 1);
  await warmExec.dispose();

  for (const d of disposers) await d();
});

test("KrunPythonWorker frames eval, preload, reset, and close over interactive session", async () => {
  let stdoutCb = null;
  let exitResolve = null;
  const exitPromise = new Promise((r) => { exitResolve = r; });
  const sent = [];
  let stdinEnded = false;
  const mockRuntime = {
    async prepareMounts() {
      return { mounts: [{ leaseId: "l1", guestPath: "/mnt/workspace", readOnly: false }], guestCwd: "/mnt/workspace" };
    },
    async openSession(opts) {
      assert.equal(opts.timeoutMs, 0);
      assert.equal(opts.collectOutput, false);
      assert.equal(opts.pty, false);
      return {
        sessionId: opts.sessionId,
        writeStdin(line) {
          const req = JSON.parse(String(line));
          sent.push(req);
          const reply =
            req.op === "preload"
              ? { id: req.id, ok: true, loaded: req.modules, stdout: "", stderr: "", error: null }
              : req.op === "reset"
                ? { id: req.id, ok: true, stdout: "", stderr: "", error: null }
                : { id: req.id, ok: true, stdout: `OUT:${req.code}\n`, stderr: "", error: null };
          queueMicrotask(() => stdoutCb?.(Buffer.from(`noise\x1e${JSON.stringify(reply)}\n`)));
        },
        endStdin() {
          stdinEnded = true;
          exitResolve?.({ exitCode: 0, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0) });
        },
        signal() {},
        onStdout(cb) {
          stdoutCb = cb;
        },
        onStderr() {},
        waitExit: () => exitPromise,
      };
    },
  };

  const worker = createKrunPythonWorker(mockRuntime, { workdir: tmpdir(), preload: ["numpy"] });
  await worker.start();
  const r1 = await worker.eval("print(1+1)");
  assert.equal(r1.ok, true);
  assert.equal(r1.stdout, "OUT:print(1+1)\n");
  assert.equal(typeof r1.durationMs, "number");
  const r2 = await worker.reset();
  assert.equal(r2.ok, true);
  await worker.close();
  assert.equal(stdinEnded, true);
  assert.deepEqual(sent.map((x) => x.op), ["preload", "eval", "reset"]);
});

test("KrunMicroVmRuntime rejects traversal machineName/guestWorkspacePath and KrunPythonWorker cleans up on preload failure", async () => {
  assert.throws(() => createKrunShellExecutor({ machineName: "../escape" }), /invalid machineName/);
  assert.throws(() => createKrunShellExecutor({ machineName: "--flag" }), /invalid machineName/);
  assert.throws(() => createKrunShellExecutor({ guestWorkspacePath: "/mnt/../etc" }), /guestWorkspacePath/);
  assert.throws(() => createKrunShellExecutor({ guestWorkspacePath: "/mnt/a//b" }), /guestWorkspacePath/);

  let stdoutCb = null;
  let killed = false;
  let ended = false;
  const mockRt = {
    async prepareMounts() {
      return { mounts: [], guestCwd: "/mnt/workspace" };
    },
    async openSession(opts) {
      return {
        sessionId: opts.sessionId,
        writeStdin(line) {
          const req = JSON.parse(String(line));
          queueMicrotask(() =>
            stdoutCb?.(Buffer.from(`\x1e${JSON.stringify({ id: req.id, ok: false, error: "ImportError" })}\n`)),
          );
        },
        endStdin() { ended = true; },
        signal(sig) { if (sig === "SIGKILL") killed = true; },
        onStdout(cb) { stdoutCb = cb; },
        onStderr() {},
        waitExit: () => new Promise(() => {}),
      };
    },
  };
  const badWorker = createKrunPythonWorker(mockRt, { workdir: tmpdir(), preload: ["nonexistent_mod"] });
  await assert.rejects(() => badWorker.start(), /preload failed/);
  assert.equal(ended, true);
  assert.equal(killed, true);
});
