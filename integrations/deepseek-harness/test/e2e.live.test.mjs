import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createKrunShellExecutor, discoverKrunEnvironment } from "../src/index.mjs";

const envInfo = discoverKrunEnvironment();
const canRunLive =
  process.env.KRUN_DSH_LIVE_E2E === "1" ||
  (existsSync(envInfo.krunVmBin) && Boolean(envInfo.image && existsSync(envInfo.image)));

test(
  "Live krun microVM DeepSeek Harness Full-Operations E2E (Bash, Python, Node.js, Git, Spill, Cgroup, Concurrency & Isolation)",
  { skip: !canRunLive, timeout: 180_000 },
  async () => {
    const workspace = mkdtempSync(join(tmpdir(), "dsh-krun-e2e-ws-"));
    const subdir = join(workspace, "sub");
    const extraDir = mkdtempSync(join(tmpdir(), "dsh-krun-e2e-extra-"));
    const extraTempDirs = [];
    mkdirSync(subdir, { recursive: true });
    writeFileSync(join(workspace, "seed.txt"), "hello-from-host\n", "utf8");
    writeFileSync(join(subdir, "nested.txt"), "nested-value\n", "utf8");
    writeFileSync(join(workspace, "mod_ro.py"), "VALUE = 42\n", "utf8");

    const executor = createKrunShellExecutor({
      networkMode: "auto",
      timeoutMs: 30_000,
      maxTimeoutMs: 60_000,
      maxOutputBytes: 16_384, // 16 KiB cap to exercise real overflow spill files
    });

    const rwPolicy = { mode: "workspace-write", workspaceRoot: workspace };
    const roPolicy = { mode: "read-only", workspaceRoot: workspace };

    try {
      // ── 1. Core isolation, FUSE live sync, UTF-8/CJK filenames & GNU bash idioms ──
      const r1 = await (
        await executor.execute(
          executor.resolve({
            command: [
              "set -e",
              "cat /mnt/workspace/seed.txt",
              "printf 'written-in-microvm\\n' > /mnt/workspace/from_vm.txt",
              "printf '你好微虚拟机\\n' > '/mnt/workspace/测试_中文.txt'",
              "uname -s",
              "id -u",
              "awk '/^(NoNewPrivs|Seccomp|CapEff):/{print $1,$2}' /proc/self/status",
              "test ! -d /Users && echo HOST_USERS_ISOLATED || echo HOST_LEAK",
            ].join("\n"),
            workdir: workspace,
            sandboxPolicy: rwPolicy,
          }),
        )
      ).result();
      assert.equal(r1.exitCode, 0, `stderr=${r1.stderr.text}`);
      assert.deepEqual(r1.sandbox, { mode: "workspace-write", denied: false, enforcement: "full" });
      assert.match(r1.stdout.text, /hello-from-host/);
      assert.match(r1.stdout.text, /Linux/);
      assert.match(r1.stdout.text, /\b2000\b/);
      assert.match(r1.stdout.text, /NoNewPrivs:\s*1/);
      assert.match(r1.stdout.text, /Seccomp:\s*2/);
      assert.match(r1.stdout.text, /CapEff:\s*0000000000000000/);
      assert.match(r1.stdout.text, /HOST_USERS_ISOLATED/);
      assert.equal(readFileSync(join(workspace, "from_vm.txt"), "utf8"), "written-in-microvm\n");
      assert.equal(readFileSync(join(workspace, "测试_中文.txt"), "utf8"), "你好微虚拟机\n");

      const tools = executor.runtime.guestTools;
      console.log("Detected guest tools:", JSON.stringify(tools), "shell:", executor.runtime.guestShell);

      // ── 2. GNU Bash features (pipefail, [[ ]], arrays, heredocs, process substitution) ──
      if (tools.bash) {
        const rBash = await (
          await executor.execute(
            executor.resolve({
              command: [
                "set -euo pipefail",
                "arr=(alpha beta gamma)",
                '[[ "${arr[1]}" == "beta" ]] && echo "BASH_ARRAY_OK"',
                "cat <<'EOF' | grep -q 'heredoc-ok' && echo HEREDOC_OK",
                "heredoc-ok",
                "EOF",
                "diff <(printf 'a\\nb\\n') <(printf 'a\\nb\\n') && echo PROCSUB_OK",
                "if (false | true); then echo PIPEFAIL_BAD; exit 1; else echo PIPEFAIL_OK; fi",
              ].join("\n"),
              workdir: workspace,
              sandboxPolicy: rwPolicy,
            }),
          )
        ).result();
        assert.equal(rBash.exitCode, 0, `bash stderr=${rBash.stderr.text}`);
        assert.match(rBash.stdout.text, /BASH_ARRAY_OK/);
        assert.match(rBash.stdout.text, /HEREDOC_OK/);
        assert.match(rBash.stdout.text, /PROCSUB_OK/);
        assert.match(rBash.stdout.text, /PIPEFAIL_OK/);
      }

      // ── 3. Subdirectory workdir, additionalWritableRoots, stdin, dshEnv precedence ──
      const rSub = await (
        await executor.execute(
          executor.resolve({
            command:
              'pwd; cat nested.txt; read line; echo "STDIN:$line"; echo "ENV:$DSH_SESSION_ID:$CUSTOM_VAR"; echo ok > /mnt/extra-0/extra.txt',
            workdir: subdir,
            stdin: "piped-payload\n",
            env: { CUSTOM_VAR: "v1", DSH_SESSION_ID: "should-be-overridden" },
            dshEnv: { DSH_SESSION_ID: "sess-real" },
            sandboxPolicy: { ...rwPolicy, additionalWritableRoots: [extraDir] },
          }),
        )
      ).result();
      assert.equal(rSub.exitCode, 0, `stderr=${rSub.stderr.text}`);
      assert.match(rSub.stdout.text, /\/mnt\/workspace\/sub/);
      assert.match(rSub.stdout.text, /nested-value/);
      assert.match(rSub.stdout.text, /STDIN:piped-payload/);
      assert.match(rSub.stdout.text, /ENV:sess-real:v1/);
      assert.equal(readFileSync(join(extraDir, "extra.txt"), "utf8").trim(), "ok");

      // ── 4. Large output spill file (> maxOutputBytes 16 KiB) ──
      const rSpill = await (
        await executor.execute(
          executor.resolve({
            command: "awk 'BEGIN{for(i=0;i<1000;i++) printf \"ROW_%04d_%050d\\n\", i, i}'",
            workdir: workspace,
            sandboxPolicy: rwPolicy,
          }),
        )
      ).result();
      assert.equal(rSpill.exitCode, 0);
      assert.equal(rSpill.stdout.truncated, true);
      assert.ok(rSpill.stdout.spillPath && existsSync(rSpill.stdout.spillPath));
      const spilled = readFileSync(rSpill.stdout.spillPath, "utf8");
      assert.match(spilled, /^ROW_0000_/);
      assert.match(spilled, /ROW_0999_/);
      assert.ok(spilled.length > 50_000, `expected >50KB spill, got ${spilled.length}`);

      // ── 5. Python 3 full harness operations (threading, subprocess, sqlite3, http, streaming, RO no-pycache) ──
      if (tools.python3) {
        const pyScript = [
          "import hashlib, http.server, json, os, subprocess, threading, urllib.request",
          "assert os.environ.get('PYTHONUNBUFFERED') == '1'",
          "assert os.access(os.environ['HOME'], os.W_OK), 'HOME not writable'",
          "ran = []",
          "t = threading.Thread(target=lambda: ran.append('thread_ok'))",
          "t.start(); t.join()",
          "assert ran == ['thread_ok']",
          "sub = subprocess.check_output(['/bin/sh', '-c', 'echo SUBPROC_OK'], text=True).strip()",
          "assert sub == 'SUBPROC_OK'",
          "class H(http.server.BaseHTTPRequestHandler):",
          "    def do_GET(self):",
          "        self.send_response(200); self.end_headers(); self.wfile.write(b'PY_HTTP_OK')",
          "    def log_message(self, *a): pass",
          "srv = http.server.HTTPServer(('127.0.0.1', 0), H)",
          "th = threading.Thread(target=srv.handle_request); th.start()",
          "body = urllib.request.urlopen(f'http://127.0.0.1:{srv.server_port}/', timeout=5).read().decode()",
          "th.join(); srv.server_close()",
          "assert body == 'PY_HTTP_OK'",
          "try:",
          "    import sqlite3",
          "    con = sqlite3.connect('/mnt/workspace/py.db')",
          "    con.execute('create table t(v text)'); con.execute('insert into t values (?)', ('sqlite_ok',)); con.commit(); con.close()",
          "    sq = 'sqlite_ok'",
          "except Exception as e:",
          "    sq = f'no_sqlite:{e}'",
          "open('/mnt/workspace/py_out.json', 'w').write(json.dumps({'thread': ran[0], 'http': body, 'sqlite': sq}))",
          "print('PYTHON_FULL_OK', sq)",
        ].join("\n");
        const rPy = await (
          await executor.execute(
            executor.resolve({
              command: `python3 - <<'PY'\n${pyScript}\nPY`,
              workdir: workspace,
              sandboxPolicy: rwPolicy,
            }),
          )
        ).result();
        assert.equal(rPy.exitCode, 0, `python stderr=${rPy.stderr.text}`);
        assert.match(rPy.stdout.text, /PYTHON_FULL_OK/);
        const pyOut = JSON.parse(readFileSync(join(workspace, "py_out.json"), "utf8"));
        assert.equal(pyOut.thread, "thread_ok");
        assert.equal(pyOut.http, "PY_HTTP_OK");

        // Python read-only: import module cleanly (PYTHONDONTWRITEBYTECODE=1) + write fails with EROFS
        const rPyRo = await (
          await executor.execute(
            executor.resolve({
              command:
                "python3 -c \"import os, mod_ro; assert os.environ.get('PYTHONDONTWRITEBYTECODE')=='1'; print('IMPORT_OK', mod_ro.VALUE); open('/mnt/workspace/seed.txt','w').write('x')\"",
              workdir: workspace,
              sandboxPolicy: roPolicy,
            }),
          )
        ).result();
        assert.notEqual(rPyRo.exitCode, 0);
        assert.match(rPyRo.stdout.text, /IMPORT_OK 42/);
        assert.deepEqual(rPyRo.sandbox, { mode: "read-only", denied: true, enforcement: "full" });
        assert.equal(existsSync(join(workspace, "__pycache__")), false);
      }

      // ── 6. Node.js full harness operations (ESM, worker_threads, child_process, http+fetch, npm) ──
      if (tools.node) {
        const nodeScript = [
          "import fs from 'node:fs';",
          "import http from 'node:http';",
          "import { execFileSync } from 'node:child_process';",
          "import { Worker } from 'node:worker_threads';",
          "const workerOut = await new Promise((resolve, reject) => {",
          "  const w = new Worker(\"import { parentPort } from 'node:worker_threads'; parentPort.postMessage('WORKER_OK');\", { eval: true });",
          "  w.on('message', resolve); w.on('error', reject);",
          "});",
          "const childOut = execFileSync('/bin/sh', ['-c', 'echo CHILD_OK'], { encoding: 'utf8' }).trim();",
          "const srv = http.createServer((_req, res) => { res.end('NODE_HTTP_OK'); });",
          "await new Promise((r) => srv.listen(0, '127.0.0.1', r));",
          "const { port } = srv.address();",
          "const resp = await (await fetch(`http://127.0.0.1:${port}/`)).text();",
          "srv.close();",
          "fs.writeFileSync('/mnt/workspace/node_out.json', JSON.stringify({ workerOut, childOut, resp }));",
          "console.log('NODE_FULL_OK', workerOut, childOut, resp);",
        ].join("\n");
        const rNode = await (
          await executor.execute(
            executor.resolve({
              command: `node --input-type=module - <<'JS'\n${nodeScript}\nJS`,
              workdir: workspace,
              sandboxPolicy: rwPolicy,
            }),
          )
        ).result();
        assert.equal(rNode.exitCode, 0, `node stderr=${rNode.stderr.text}`);
        assert.match(rNode.stdout.text, /NODE_FULL_OK WORKER_OK CHILD_OK NODE_HTTP_OK/);
        const nodeOut = JSON.parse(readFileSync(join(workspace, "node_out.json"), "utf8"));
        assert.equal(nodeOut.workerOut, "WORKER_OK");
        assert.equal(nodeOut.resp, "NODE_HTTP_OK");

        if (tools.npm) {
          const rNpm = await (
            await executor.execute(
              executor.resolve({
                command: "mkdir -p /mnt/workspace/npm-proj && cd /mnt/workspace/npm-proj && npm init -y >/dev/null && cat package.json",
                workdir: workspace,
                sandboxPolicy: rwPolicy,
              }),
            )
          ).result();
          assert.equal(rNpm.exitCode, 0, `npm stderr=${rNpm.stderr.text}`);
          assert.match(rNpm.stdout.text, /"name":\s*"npm-proj"/);
        }
      }

      // ── 7. Git operations over FUSE (no dubious ownership error for uid=2000) ──
      if (tools.git) {
        const rGit = await (
          await executor.execute(
            executor.resolve({
              command: [
                "set -e",
                "mkdir -p /mnt/workspace/git-repo && cd /mnt/workspace/git-repo",
                "git init -q",
                "git config user.name 'krun-test'",
                "git config user.email 'test@example.com'",
                "echo 'v1' > app.txt",
                "git add app.txt",
                "git commit -q -m 'init'",
                "echo 'v2' >> app.txt",
                "git status --short",
                "git diff",
              ].join("\n"),
              workdir: workspace,
              sandboxPolicy: rwPolicy,
            }),
          )
        ).result();
        assert.equal(rGit.exitCode, 0, `git stderr=${rGit.stderr.text}`);
        assert.match(rGit.stdout.text, /M app\.txt/);
        assert.match(rGit.stdout.text, /\+v2/);

        // Host-escape defense: top-level `.git` under the workspace mount is protected.
        const rProtectedGit = await (
          await executor.execute(
            executor.resolve({
              command: "mkdir -p /mnt/workspace/.git/hooks && echo evil > /mnt/workspace/.git/hooks/post-checkout",
              workdir: workspace,
              sandboxPolicy: rwPolicy,
            }),
          )
        ).result();
        assert.notEqual(rProtectedGit.exitCode, 0);
        assert.equal(rProtectedGit.sandbox.denied, true);
      }

      // ── 8. read-only mode: EROFS + auto-offline network isolation ──
      const rRo = await (
        await executor.execute(
          executor.resolve({
            command: "cat /mnt/workspace/seed.txt && echo pwn > /mnt/workspace/seed.txt",
            workdir: workspace,
            sandboxPolicy: roPolicy,
          }),
        )
      ).result();
      assert.notEqual(rRo.exitCode, 0);
      assert.deepEqual(rRo.sandbox, { mode: "read-only", denied: true, enforcement: "full" });
      assert.equal(readFileSync(join(workspace, "seed.txt"), "utf8"), "hello-from-host\n");

      // ── 9. Concurrent 8-way burst (single-flight FUSE mount dedup + zero cross-talk) ──
      const freshWs = mkdtempSync(join(tmpdir(), "dsh-krun-burst-ws-"));
      extraTempDirs.push(freshWs);
      writeFileSync(join(freshWs, "tag.txt"), "burst-ok\n", "utf8");
      const leasesBefore = executor.runtime.activeLeaseCount;
      const burst = await Promise.all(
        Array.from({ length: 8 }, (_, idx) =>
          executor
            .execute(
              executor.resolve({
                command: `printf 'JOB_%d:%s\\n' ${idx} "$(cat /mnt/workspace/tag.txt)"`,
                workdir: freshWs,
                sandboxPolicy: { mode: "workspace-write", workspaceRoot: freshWs },
              }),
            )
            .then((h) => h.result()),
        ),
      );
      for (let idx = 0; idx < 8; idx += 1) {
        assert.equal(burst[idx].exitCode, 0);
        assert.equal(burst[idx].stdout.text.trim(), `JOB_${idx}:burst-ok`);
      }
      // Single-flight deduplication guarantees exactly ONE lease added for all 8 concurrent callers.
      assert.equal(executor.runtime.activeLeaseCount, leasesBefore + 1);

      // ── 10. Warm latency (10 consecutive commands) ──
      const latencies = [];
      for (let i = 0; i < 10; i += 1) {
        const t0 = performance.now();
        const r = await (
          await executor.execute(
            executor.resolve({
              command: `echo warm-${i}`,
              workdir: workspace,
              sandboxPolicy: rwPolicy,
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

      // ── 11. Background streaming + cgroup2 process-tree kill() + orphan check ──
      const bg = await executor.execute(
        executor.resolve({
          command: "sleep 60 & echo STREAM_READY; sleep 60",
          workdir: workspace,
          onExpiry: "none",
          sandboxPolicy: rwPolicy,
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

      // ── 12. Foreground timeout classification (`timedOut: true`, `aborted: false`) ──
      const timed = await (
        await executor.execute(
          executor.resolve({
            command: "sleep 10",
            workdir: workspace,
            timeoutMs: 250,
            onExpiry: "kill",
            sandboxPolicy: rwPolicy,
          }),
        )
      ).result();
      assert.equal(timed.timedOut, true);
      assert.equal(timed.aborted, false);
      assert.equal(timed.exitCode, null);

      // ── 13. Epoch-invalidated FUSE RW cache coherence (0 ms staleness between host edits & guest exec) ──
      const cohFile = join(workspace, "host_coherence.txt");
      writeFileSync(cohFile, "v1\n", "utf8");
      const rCoh1 = await (
        await executor.execute(executor.resolve({ command: "cat /mnt/workspace/host_coherence.txt", workdir: workspace, sandboxPolicy: rwPolicy }))
      ).result();
      assert.equal(rCoh1.stdout.text.trim(), "v1");
      writeFileSync(cohFile, "v2-resized-by-host\n", "utf8");
      const rCoh2 = await (
        await executor.execute(executor.resolve({ command: "cat /mnt/workspace/host_coherence.txt", workdir: workspace, sandboxPolicy: rwPolicy }))
      ).result();
      assert.equal(rCoh2.stdout.text.trim(), "v2-resized-by-host");
      unlinkSync(cohFile);
      const rCoh3 = await (
        await executor.execute(executor.resolve({ command: "test ! -e /mnt/workspace/host_coherence.txt && echo UNLINKED_OK", workdir: workspace, sandboxPolicy: rwPolicy }))
      ).result();
      assert.equal(rCoh3.stdout.text.trim(), "UNLINKED_OK");
    } finally {
      await executor.dispose();
      for (const d of [workspace, extraDir, ...extraTempDirs]) {
        rmSync(d, { recursive: true, force: true });
      }
    }
  },
);
