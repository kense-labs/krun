import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import plugin, {
  apply,
  BoundedStreamBuffer,
  createKrunShellExecutor,
  discoverKrunEnvironment,
  inject,
  mapHostPathToGuest,
  name,
  resolveHostDirectory,
} from "../src/index.mjs";

function makeMockRuntime(handler) {
  const calls = [];
  const cancelled = [];
  let disposed = false;
  return {
    guestShell: "/bin/sh",
    guestWorkspacePath: "/mnt/workspace",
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

test("BoundedStreamBuffer tracks offsets, tail truncation, and lossy reads", () => {
  const buf = new BoundedStreamBuffer(10);
  buf.push("hello ");
  const r1 = buf.readFrom(0);
  assert.equal(r1.text, "hello ");
  assert.equal(r1.lossy, false);
  assert.equal(r1.nextOffset, 6);

  buf.push("world-123456"); // total 18 bytes > cap 10 -> keeps last 10 bytes ("rld-123456")
  assert.equal(buf.truncated, true);

  // Stale cursor (offset 0 < baseOffset 8) is marked lossy and returns retained tail.
  const stale = buf.readFrom(0);
  assert.equal(stale.lossy, true);
  assert.equal(stale.text, "rld-123456");
  assert.equal(stale.nextOffset, 18);

  // Up-to-date cursor returns empty delta without loss.
  const caughtUp = buf.readFrom(stale.nextOffset);
  assert.equal(caughtUp.text, "");
  assert.equal(caughtUp.lossy, false);
  assert.equal(caughtUp.nextOffset, 18);
});

test("mapHostPathToGuest maps subdirectories and rejects escapes", () => {
  const dir = mkdtempSync(join(tmpdir(), "dsh-krun-path-"));
  const sub = join(dir, "packages", "app");
  const outside = mkdtempSync(join(tmpdir(), "dsh-krun-out-"));
  try {
    mkdirSync(sub, { recursive: true });
    assert.equal(mapHostPathToGuest(dir, dir), "/mnt/workspace");
    assert.equal(mapHostPathToGuest(dir, sub), "/mnt/workspace/packages/app");
    assert.equal(mapHostPathToGuest(dir, outside), null);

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

test("resolve() clamps timeouts and preserves stdin/env/dshEnv and sandboxPolicy", () => {
  const rt = makeMockRuntime(async () => ({ exitCode: 0, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), timedOut: false, cancelled: false, oomKilled: false }));
  const exec = createKrunShellExecutor(
    { timeoutMs: 30_000, maxTimeoutMs: 60_000, maxOutputBytes: 8192 },
    {
      runtime: rt,
      sandboxPolicy: {
        defaultMode: "workspace-write",
        resolve: () => ({ mode: "workspace-write", workspaceRoot: "/tmp/ws" }),
      },
    },
  );
  assert.equal(exec.sandboxMode, "workspace-write");
  assert.deepEqual(exec.program, { dialect: "bash", executable: "bash" });

  const spec = exec.resolve({
    command: "echo hi",
    timeoutMs: 999_999,
    stdin: "abc",
    env: { FOO: "bar" },
    dshEnv: { DSH_SESSION_ID: "s-1" },
  });
  assert.equal(spec.timeoutMs, 60_000);
  assert.equal(spec.onExpiry, "kill");
  assert.equal(spec.stdoutMaxBytes, 8192);
  assert.equal(spec.stdin, "abc");
  assert.deepEqual(spec.sandboxPolicy, { mode: "workspace-write", workspaceRoot: "/tmp/ws" });
});

test("execute() maps read-only EROFS denials and auto-offline networking", async () => {
  const rt = makeMockRuntime(async (opts) => {
    opts.onStderr?.(Buffer.from("sh: can't create /mnt/workspace/x: Read-only file system\n"));
    return {
      exitCode: 1,
      stdout: Buffer.alloc(0),
      stderr: Buffer.from("sh: can't create /mnt/workspace/x: Read-only file system\n"),
      timedOut: false,
      cancelled: false,
      oomKilled: false,
    };
  });
  const executor = createKrunShellExecutor({}, { runtime: rt });
  const spec = executor.resolve({
    command: "touch /mnt/workspace/x",
    workdir: tmpdir(),
    sandboxPolicy: { mode: "read-only", workspaceRoot: tmpdir() },
  });
  const handle = await executor.execute(spec);
  const res = await handle.result();
  assert.equal(res.exitCode, 1);
  assert.equal(res.timedOut, false);
  assert.equal(res.aborted, false);
  assert.deepEqual(res.sandbox, { mode: "read-only", denied: true, enforcement: "full" });
  assert.equal(rt.calls[0].network, "offline");
  assert.equal(rt.calls[0].mounts[0].readOnly, true);
});

test("execute() streams incremental readOutput(), observed readers, and supports kill()", async () => {
  let resolveRun;
  const rt = makeMockRuntime((opts) => {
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
  // Consuming readOutput does not repeat already-read bytes.
  assert.equal(proc.readOutput().delta, "");
  // Independent observed reader still sees from byte 0.
  assert.equal(proc.observed.stdout.readFrom(0).text, "line-1\n");

  assert.equal(proc.kill(), true);
  assert.equal(proc.kill(), false); // idempotent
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

  // Case 1: timeout wins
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

  // Case 2: AbortSignal wins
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

test("Cordis plugin export provides ctx.shell and disposes cleanly", async () => {
  assert.equal(name, "krun-shell");
  assert.deepEqual(inject, ["sandboxPolicy"]);
  assert.equal(plugin.apply, apply);

  let providedName = null;
  let providedValue = null;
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
    effect(fn) {
      const d = fn();
      if (typeof d === "function") disposers.push(d);
    },
  };

  const exec = apply(fakeCtx, { networkMode: "offline" });
  assert.equal(providedName, "shell");
  assert.equal(providedValue, exec);
  assert.equal(exec.sandboxMode, "workspace-write");
  assert.equal(disposers.length, 1);

  // Verify env discovery works without throwing.
  const discovered = discoverKrunEnvironment();
  assert.ok(typeof discovered.krunVmBin === "string" && discovered.krunVmBin.length > 0);

  for (const d of disposers) await d();
});
