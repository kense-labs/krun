import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createKrunShellExecutor, discoverKrunEnvironment } from "../src/index.mjs";

const envInfo = discoverKrunEnvironment();
const canRunLive =
  process.env.KRUN_DSH_LIVE_E2E === "1" ||
  (existsSync(envInfo.krunVmBin) && Boolean(envInfo.image && existsSync(envInfo.image)));

test(
  "Live krun microVM DeepSeek Harness E2E: workspace-write, read-only EROFS, isolation, warm latency, streaming kill & timeout",
  { skip: !canRunLive, timeout: 120_000 },
  async () => {
    const workspace = mkdtempSync(join(tmpdir(), "dsh-krun-e2e-ws-"));
    const subdir = join(workspace, "sub");
    const extraDir = mkdtempSync(join(tmpdir(), "dsh-krun-e2e-extra-"));
    mkdirSync(subdir, { recursive: true });
    writeFileSync(join(workspace, "seed.txt"), "hello-from-host\n", "utf8");
    writeFileSync(join(subdir, "nested.txt"), "nested-value\n", "utf8");

    const executor = createKrunShellExecutor({
      networkMode: "auto",
      timeoutMs: 30_000,
      maxTimeoutMs: 60_000,
    });

    try {
      // 1. workspace-write: reads host files, writes new file visible immediately on host, verifies Linux kernel + uid=2000 + seccomp=2.
      const s1 = executor.resolve({
        command: [
          "set -e",
          "cat /mnt/workspace/seed.txt",
          "printf 'written-in-microvm\\n' > /mnt/workspace/from_vm.txt",
          "uname -s",
          "id -u",
          "awk '/^(NoNewPrivs|Seccomp):/{print $1,$2}' /proc/self/status",
          "test ! -d /Users && echo HOST_USERS_ISOLATED || echo HOST_LEAK",
        ].join("\n"),
        workdir: workspace,
        sandboxPolicy: { mode: "workspace-write", workspaceRoot: workspace },
      });
      const r1 = await (await executor.execute(s1)).result();
      assert.equal(r1.exitCode, 0, `stderr=${r1.stderr.text}`);
      assert.equal(r1.timedOut, false);
      assert.equal(r1.aborted, false);
      assert.deepEqual(r1.sandbox, { mode: "workspace-write", denied: false, enforcement: "full" });
      assert.match(r1.stdout.text, /hello-from-host/);
      assert.match(r1.stdout.text, /Linux/);
      assert.match(r1.stdout.text, /\b2000\b/);
      assert.match(r1.stdout.text, /NoNewPrivs:\s*1/);
      assert.match(r1.stdout.text, /Seccomp:\s*2/);
      assert.match(r1.stdout.text, /HOST_USERS_ISOLATED/);
      assert.equal(readFileSync(join(workspace, "from_vm.txt"), "utf8"), "written-in-microvm\n");

      // 2. Subdirectory workdir mapping + additionalWritableRoots + stdin + dshEnv precedence.
      const s2 = executor.resolve({
        command:
          'pwd; cat nested.txt; read line; echo "STDIN:$line"; echo "ENV:$DSH_SESSION_ID:$CUSTOM_VAR"; echo ok > /mnt/extra-0/extra.txt',
        workdir: subdir,
        stdin: "piped-payload\n",
        env: { CUSTOM_VAR: "v1", DSH_SESSION_ID: "should-be-overridden" },
        dshEnv: { DSH_SESSION_ID: "sess-real" },
        sandboxPolicy: {
          mode: "workspace-write",
          workspaceRoot: workspace,
          additionalWritableRoots: [extraDir],
        },
      });
      const r2 = await (await executor.execute(s2)).result();
      assert.equal(r2.exitCode, 0, `stderr=${r2.stderr.text}`);
      assert.match(r2.stdout.text, /\/mnt\/workspace\/sub/);
      assert.match(r2.stdout.text, /nested-value/);
      assert.match(r2.stdout.text, /STDIN:piped-payload/);
      assert.match(r2.stdout.text, /ENV:sess-real:v1/);
      assert.equal(readFileSync(join(extraDir, "extra.txt"), "utf8").trim(), "ok");

      // 3. read-only mode: reads succeed, writes fail with EROFS + sandbox.denied = true, host file untouched.
      const s3 = executor.resolve({
        command: "cat /mnt/workspace/seed.txt && echo pwn > /mnt/workspace/seed.txt",
        workdir: workspace,
        sandboxPolicy: { mode: "read-only", workspaceRoot: workspace },
      });
      const r3 = await (await executor.execute(s3)).result();
      assert.notEqual(r3.exitCode, 0);
      assert.deepEqual(r3.sandbox, { mode: "read-only", denied: true, enforcement: "full" });
      assert.equal(readFileSync(join(workspace, "seed.txt"), "utf8"), "hello-from-host\n");

      // 4. Warm execution speed across 10 consecutive commands (persistent 16-slot broker).
      const latencies = [];
      for (let i = 0; i < 10; i += 1) {
        const t0 = performance.now();
        const r = await (
          await executor.execute(
            executor.resolve({
              command: `echo warm-${i}`,
              workdir: workspace,
              sandboxPolicy: { mode: "workspace-write", workspaceRoot: workspace },
            }),
          )
        ).result();
        latencies.push(performance.now() - t0);
        assert.equal(r.exitCode, 0);
        assert.equal(r.stdout.text.trim(), `warm-${i}`);
      }
      latencies.sort((a, b) => a - b);
      const p50 = latencies[Math.floor(latencies.length / 2)];
      console.log(`krun-dsh warm exec P50=${p50.toFixed(2)}ms (min=${latencies[0].toFixed(2)}ms)`);
      assert.ok(p50 < 50, `expected warm exec P50 < 50ms, got ${p50.toFixed(2)}ms`);

      // 5. Background streaming + kill() cancellation via broker_cancel.
      const bg = await executor.execute(
        executor.resolve({
          command: "echo STREAM_READY; sleep 30",
          workdir: workspace,
          onExpiry: "none",
          sandboxPolicy: { mode: "workspace-write", workspaceRoot: workspace },
        }),
      );
      const deadline = Date.now() + 5_000;
      let seen = "";
      while (Date.now() < deadline && !seen.includes("STREAM_READY")) {
        seen += bg.readOutput().delta;
        if (!seen.includes("STREAM_READY")) await new Promise((r) => setTimeout(r, 25));
      }
      assert.match(seen, /STREAM_READY/);
      assert.equal(bg.observed.stdout.readFrom(0).text.trim(), "STREAM_READY");
      assert.equal(bg.kill(), true);
      await bg.done;
      assert.equal(bg.status, "killed");
      assert.equal(bg.signal, "SIGKILL");

      // 6. Foreground timeout classification (`timedOut: true`, `aborted: false`).
      const timed = await (
        await executor.execute(
          executor.resolve({
            command: "sleep 10",
            workdir: workspace,
            timeoutMs: 250,
            onExpiry: "kill",
            sandboxPolicy: { mode: "workspace-write", workspaceRoot: workspace },
          }),
        )
      ).result();
      assert.equal(timed.timedOut, true);
      assert.equal(timed.aborted, false);
      assert.equal(timed.exitCode, null);
    } finally {
      await executor.dispose();
      rmSync(workspace, { recursive: true, force: true });
      rmSync(extraDir, { recursive: true, force: true });
    }
  },
);
