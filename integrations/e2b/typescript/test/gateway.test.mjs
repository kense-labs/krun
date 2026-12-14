import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  E2bGatewayServer,
  Sandbox,
  listTemplates,
  registerTemplate,
  resolveTemplate,
  startE2bGateway,
} from "../src/index.mjs";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../../..");
const PYTHON = process.platform === "win32" ? "python" : "python3";

function makeInMemoryBroker({ spawnRealPython = false } = {}) {
  const files = new Map();
  const sessions = new Map();
  let closed = false;
  let killCount = 0;

  return {
    readyInfo: { type: "ready", guestTools: { shell: "/bin/sh" } },
    get isClosed() {
      return closed;
    },
    get killCount() {
      return killCount;
    },
    async health() {
      if (closed) throw new Error("closed");
      return { ok: true };
    },
    async exec(opts) {
      if (closed) throw new Error("closed");
      const [cmd, ...rest] = opts.argv;
      if (cmd === "/bin/cat") {
        const p = rest[rest.length - 1];
        if (!files.has(p)) {
          const errBuf = Buffer.from(`cat: ${p}: No such file or directory\n`);
          opts.onStderr?.(errBuf);
          return { exitCode: 1, stdout: Buffer.alloc(0), stderr: errBuf, timedOut: false };
        }
        const data = files.get(p);
        // Simulate multi-chunk streaming when onStdout is supplied.
        const chunkSize = 7;
        for (let off = 0; off < data.length; off += chunkSize) {
          opts.onStdout?.(data.subarray(off, Math.min(off + chunkSize, data.length)));
        }
        return {
          exitCode: 0,
          stdout: opts.collectOutput === false ? Buffer.alloc(0) : data,
          stderr: Buffer.alloc(0),
          timedOut: false,
        };
      }
      if (cmd === "/bin/sh" && rest[0] === "-c" && rest[1]?.includes("cat >")) {
        const p = rest[3];
        files.set(p, Buffer.from(opts.stdin ?? Buffer.alloc(0)));
        return { exitCode: 0, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), timedOut: false };
      }
      if (cmd === "/bin/rm") {
        const p = rest[rest.length - 1];
        files.delete(p);
        return { exitCode: 0, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), timedOut: false };
      }
      if (cmd === "python3" && rest[0] === "-c" && rest[1]?.includes("/proc/stat")) {
        const payload = JSON.stringify({
          timestamp: new Date().toISOString(),
          cpuCount: 2,
          cpuUsedPct: 12.5,
          memUsed: 128 * 1024 * 1024,
          memTotal: 1024 * 1024 * 1024,
          diskUsed: 64 * 1024 * 1024,
          diskTotal: 4096 * 1024 * 1024,
        });
        return { exitCode: 0, stdout: Buffer.from(payload), stderr: Buffer.alloc(0), timedOut: false };
      }
      if (cmd === "python3" && rest[0] === "-c" && rest[2] === "list") {
        const dir = rest[3].replace(/\/+$/, "");
        const items = [];
        for (const [p, buf] of files.entries()) {
          if (p.startsWith(`${dir}/`)) {
            const name = p.slice(dir.length + 1);
            if (!name.includes("/")) {
              items.push({ name, type: "file", path: p, size: buf.length, mode: 0o644 });
            }
          }
        }
        return { exitCode: 0, stdout: Buffer.from(JSON.stringify(items)), stderr: Buffer.alloc(0), timedOut: false };
      }
      if (cmd === "/bin/sh" && rest[0] === "-c") {
        const script = rest[1];
        if (script === "fail7") {
          return { exitCode: 7, stdout: Buffer.alloc(0), stderr: Buffer.from("bad\n"), timedOut: false };
        }
        return { exitCode: 0, stdout: Buffer.from(`ran:${script}\n`), stderr: Buffer.alloc(0), timedOut: false };
      }
      return { exitCode: 0, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), timedOut: false };
    },
    openSession(opts) {
      let child = null;
      const stdoutCbs = [];
      let resolveExit;
      const exitPromise = new Promise((r) => {
        resolveExit = r;
      });
      if (spawnRealPython && opts.argv?.[0] === "python3") {
        child = spawn(PYTHON, opts.argv.slice(1), { stdio: ["pipe", "pipe", "pipe"] });
        child.stdout.on("data", (c) => {
          for (const cb of [...stdoutCbs]) cb(c);
        });
        child.on("close", (code) => {
          sessions.delete(opts.sessionId);
          resolveExit({ exitCode: code ?? 0, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0) });
        });
      }
      const sess = {
        writeStdin(d) {
          child?.stdin?.write(d);
        },
        endStdin() {
          if (child?.stdin?.writable) child.stdin.end();
          else resolveExit({ exitCode: 0, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0) });
        },
        signal() {
          if (child) child.kill("SIGKILL");
          else resolveExit({ exitCode: 137, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0) });
        },
        onStdout(cb) {
          stdoutCbs.push(cb);
        },
        offStdout(cb) {
          const i = stdoutCbs.indexOf(cb);
          if (i >= 0) stdoutCbs.splice(i, 1);
        },
        onStderr() {},
        offStderr() {},
        waitExit() {
          return exitPromise;
        },
      };
      sessions.set(opts.sessionId, sess);
      return sess;
    },
    async shutdown() {
      if (!closed) {
        closed = true;
        killCount += 1;
        for (const s of sessions.values()) s.signal("SIGKILL");
        sessions.clear();
      }
    },
  };
}

test("E2bGatewayServer fail-closed auth, full REST control/data plane, streaming files, metrics, and code interpreter", async () => {
  const brokers = [];
  const srv = await startE2bGateway({
    apiKey: "test-secret-key-1234",
    maxSandboxes: 2,
    _createSandbox: async (tpl, opts) => {
      const b = makeInMemoryBroker({ spawnRealPython: true });
      brokers.push(b);
      return Sandbox.create(tpl, { ...opts, _broker: b });
    },
  });

  try {
    assert.ok(srv.url.startsWith("http://127.0.0.1:"));

    // 1. /health is unauthenticated; all other endpoints fail closed with 401.
    const h = await fetch(`${srv.url}/health`);
    assert.equal(h.status, 200);
    assert.equal((await h.json()).ok, true);

    assert.equal((await fetch(`${srv.url}/sandboxes`)).status, 401);
    assert.equal(
      (await fetch(`${srv.url}/sandboxes`, { headers: { "x-api-key": "wrong-key" } })).status,
      401,
    );
    assert.equal(
      (await fetch(`${srv.url}/sandboxes/nonexistent/files?path=/home/user/a`)).status,
      401,
    );

    const authHeaders = { "x-api-key": "test-secret-key-1234", "content-type": "application/json" };

    // 2. Create sandbox via POST /sandboxes
    const cr = await fetch(`${srv.url}/sandboxes`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        templateID: "code-interpreter-v1",
        timeout: 60,
        metadata: { env: "gateway-unit" },
      }),
    });
    assert.equal(cr.status, 201);
    const desc = await cr.json();
    assert.ok(desc.sandboxID.startsWith("sbx-"));
    assert.equal(desc.templateID, "code-interpreter-v1");
    assert.ok(desc.envdAccessToken.length >= 32);

    // 3. List + filter + get + timeout + connect + metrics
    const listResp = await fetch(
      `${srv.url}/sandboxes?metadata=${encodeURIComponent(JSON.stringify({ env: "gateway-unit" }))}`,
      { headers: { authorization: "Bearer test-secret-key-1234" } },
    );
    assert.equal(listResp.status, 200);
    assert.equal((await listResp.json()).length, 1);

    const getResp = await fetch(`${srv.url}/sandboxes/${desc.sandboxID}`, { headers: authHeaders });
    assert.equal(getResp.status, 200);

    const toResp = await fetch(`${srv.url}/sandboxes/${desc.sandboxID}/timeout`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ timeout: 120 }),
    });
    assert.equal(toResp.status, 204);

    const connResp = await fetch(`${srv.url}/sandboxes/${desc.sandboxID}/connect`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ timeout: 90 }),
    });
    assert.equal(connResp.status, 200);

    const metResp = await fetch(`${srv.url}/sandboxes/${desc.sandboxID}/metrics`, { headers: authHeaders });
    assert.equal(metResp.status, 200);
    const metrics = await metResp.json();
    assert.equal(metrics.length, 1);
    assert.equal(metrics[0].cpuCount, 2);
    assert.equal(metrics[0].cpuUsedPct, 12.5);

    // 4. Data-plane accepts per-sandbox X-Access-Token (and rejects wrong token)
    const tokenHeaders = { "x-access-token": desc.envdAccessToken };
    assert.equal(
      (
        await fetch(`${srv.url}/sandboxes/${desc.sandboxID}/files?path=/home/user/test.bin`, {
          headers: { "x-access-token": "bad-token" },
        })
      ).status,
      401,
    );

    // Write + chunked streamed read + list + 404 on missing file
    const payload = "0123456789abcdefghijklmnopqrstuvwxyz-STREAM-OK";
    const wResp = await fetch(
      `${srv.url}/sandboxes/${desc.sandboxID}/files?path=${encodeURIComponent("/home/user/test.bin")}`,
      { method: "POST", headers: tokenHeaders, body: payload },
    );
    assert.equal(wResp.status, 200);

    const rResp = await fetch(
      `${srv.url}/sandboxes/${desc.sandboxID}/files?path=${encodeURIComponent("/home/user/test.bin")}`,
      { headers: tokenHeaders },
    );
    assert.equal(rResp.status, 200);
    assert.equal(await rResp.text(), payload);

    const missResp = await fetch(
      `${srv.url}/sandboxes/${desc.sandboxID}/files?path=${encodeURIComponent("/home/user/missing.bin")}`,
      { headers: tokenHeaders },
    );
    assert.equal(missResp.status, 404);

    const lsResp = await fetch(
      `${srv.url}/sandboxes/${desc.sandboxID}/files/list?path=${encodeURIComponent("/home/user")}`,
      { headers: tokenHeaders },
    );
    assert.equal(lsResp.status, 200);
    const lsItems = await lsResp.json();
    assert.equal(lsItems.length, 1);
    assert.equal(lsItems[0].name, "test.bin");

    // 5. Commands (exit 0 + non-zero exit) & host lookup
    const cmdOk = await fetch(`${srv.url}/sandboxes/${desc.sandboxID}/commands`, {
      method: "POST",
      headers: { ...tokenHeaders, "content-type": "application/json" },
      body: JSON.stringify({ cmd: "echo hi" }),
    });
    assert.equal(cmdOk.status, 200);
    assert.equal((await cmdOk.json()).stdout.trim(), "ran:echo hi");

    const cmdFail = await fetch(`${srv.url}/sandboxes/${desc.sandboxID}/commands`, {
      method: "POST",
      headers: { ...tokenHeaders, "content-type": "application/json" },
      body: JSON.stringify({ cmd: "fail7" }),
    });
    assert.equal(cmdFail.status, 200);
    assert.equal((await cmdFail.json()).exitCode, 7);

    const hostResp = await fetch(`${srv.url}/sandboxes/${desc.sandboxID}/host/8080`, {
      headers: tokenHeaders,
    });
    assert.equal(hostResp.status, 200);
    assert.equal((await hostResp.json()).host, "127.0.0.1:8080");
    assert.equal(
      (await fetch(`${srv.url}/sandboxes/${desc.sandboxID}/host/99999`, { headers: tokenHeaders })).status,
      400,
    );
    assert.equal(
      (await fetch(`${srv.url}/sandboxes/${desc.sandboxID}/commands/notapid`, { method: "DELETE", headers: tokenHeaders })).status,
      400,
    );
    assert.equal(
      (await fetch(`${srv.url}/sandboxes?metadata=null`, { headers: authHeaders })).status,
      400,
    );
    assert.equal(
      (await fetch(`${srv.url}/sandboxes/%E0%A4%A`, { headers: authHeaders })).status,
      400,
    );

    // 6. Code Interpreter stateful execution over HTTP
    const run1 = await fetch(`${srv.url}/sandboxes/${desc.sandboxID}/code/run`, {
      method: "POST",
      headers: { ...tokenHeaders, "content-type": "application/json" },
      body: JSON.stringify({ code: "x = 20\nx + 22" }),
    });
    assert.equal(run1.status, 200);
    const run1Json = await run1.json();
    assert.equal(run1Json.results[0].text, "42");

    // 7. Idempotent DELETE /sandboxes/:id
    const d1 = await fetch(`${srv.url}/sandboxes/${desc.sandboxID}`, {
      method: "DELETE",
      headers: authHeaders,
    });
    assert.equal(d1.status, 204);
    const d2 = await fetch(`${srv.url}/sandboxes/${desc.sandboxID}`, {
      method: "DELETE",
      headers: authHeaders,
    });
    assert.equal(d2.status, 404);
    assert.equal(brokers[0].isClosed, true);
    assert.equal(srv.activeSandboxCount, 0);
  } finally {
    await srv.close();
    assert.equal(srv.isClosed, true);
    assert.equal(srv.reservedSlotCount, 0);
  }
});

test("E2bGatewayServer enforces atomic maxSandboxes cap, rolls back failed creates, and drains in-flight creates on close()", async () => {
  const createdBrokers = [];
  let releaseCreate;
  let createCalls = 0;

  const srv = await startE2bGateway({
    apiKey: "cap-key",
    maxSandboxes: 2,
    _createSandbox: async (tpl, opts) => {
      createCalls += 1;
      if (tpl === "fail-me") {
        throw new Error("simulated boot failure");
      }
      if (tpl === "slow-boot") {
        await new Promise((r) => {
          releaseCreate = r;
        });
      }
      const b = makeInMemoryBroker();
      createdBrokers.push(b);
      return Sandbox.create(tpl, { ...opts, _broker: b });
    },
  });

  const headers = { "x-api-key": "cap-key", "content-type": "application/json" };

  try {
    // Failed create rolls back quota slot immediately.
    const failResp = await fetch(`${srv.url}/sandboxes`, {
      method: "POST",
      headers,
      body: JSON.stringify({ templateID: "fail-me" }),
    });
    assert.equal(failResp.status, 500);
    assert.equal(srv.reservedSlotCount, 0);

    // Concurrent creates: 3 simultaneous requests against maxSandboxes=2 -> exactly 2 succeed, 1 gets 429.
    const resps = await Promise.all([
      fetch(`${srv.url}/sandboxes`, { method: "POST", headers, body: JSON.stringify({}) }),
      fetch(`${srv.url}/sandboxes`, { method: "POST", headers, body: JSON.stringify({}) }),
      fetch(`${srv.url}/sandboxes`, { method: "POST", headers, body: JSON.stringify({}) }),
    ]);
    const statuses = resps.map((r) => r.status).sort();
    assert.deepEqual(statuses, [201, 201, 429]);
    assert.equal(srv.activeSandboxCount, 2);
    assert.equal(srv.reservedSlotCount, 2);

    // Delete one, then start a slow boot and call close() mid-flight -> late VM must be killed immediately.
    const firstDesc = await resps.find((r) => r.status === 201).json();
    await fetch(`${srv.url}/sandboxes/${firstDesc.sandboxID}`, { method: "DELETE", headers });
    assert.equal(srv.activeSandboxCount, 1);

    const slowReq = fetch(`${srv.url}/sandboxes`, {
      method: "POST",
      headers,
      body: JSON.stringify({ templateID: "slow-boot" }),
    });
    // Wait until slow create has reserved its slot.
    for (let i = 0; i < 50 && !releaseCreate; i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.ok(releaseCreate, "slow create should be in-flight");
    assert.equal(srv.inflightCreateCount, 1);

    const closeP = srv.close();
    releaseCreate();
    const slowResp = await slowReq;
    assert.equal(slowResp.status, 503);
    await closeP;

    assert.equal(srv.isClosed, true);
    assert.equal(srv.activeSandboxCount, 0);
    assert.equal(srv.inflightCreateCount, 0);
    assert.equal(srv.reservedSlotCount, 0);
    // Every broker ever created MUST be closed (zero VM leaks).
    assert.equal(createdBrokers.length, 3);
    for (const b of createdBrokers) {
      assert.equal(b.isClosed, true);
    }
  } finally {
    await srv.close();
  }
});

test("Template registry & scripts/build-e2b-template.py tarball builder", async () => {
  const td = mkdtempSync(join(tmpdir(), "krun-tpl-test-"));
  try {
    const fakeTar = join(td, "mini-rootfs.tar");
    // Build a valid minimal tar archive using Python stdlib so test works identically on macOS/Linux/Windows.
    execFileSync(PYTHON, [
      "-c",
      `import io, tarfile
with tarfile.open(${JSON.stringify(fakeTar)}, "w") as tf:
    ti = tarfile.TarInfo("etc/hello")
    data = b"custom-template\\n"
    ti.size = len(data)
    tf.addfile(ti, io.BytesIO(data))
`,
    ]);

    const out = execFileSync(
      PYTHON,
      [
        join(REPO_ROOT, "scripts", "build-e2b-template.py"),
        "--name",
        "my-py-tpl",
        "--from-tarball",
        fakeTar,
        "--env",
        "APP_MODE=prod",
        "--vcpus",
        "3",
        "--memory-mib",
        "1536",
        "--state-dir",
        td,
      ],
      { encoding: "utf8" },
    );
    const manifest = JSON.parse(out);
    assert.equal(manifest.templateId, "my-py-tpl");
    assert.ok(existsSync(manifest.image));
    assert.equal(manifest.envs.APP_MODE, "prod");
    assert.equal(manifest.vcpus, 3);
    assert.equal(manifest.vmMemoryMiB, 1536);

    const env = { ...process.env, KRUN_VM_STATE_DIR: td };
    const resolved = resolveTemplate("my-py-tpl", env);
    assert.equal(resolved.image, manifest.image);
    assert.equal(listTemplates(env).length, 1);

    // Direct programmatic registration + path traversal rejection
    registerTemplate("direct-tpl", { image: manifest.image, envs: { DIRECT: "1" } }, env);
    assert.equal(resolveTemplate("direct-tpl", env).envs.DIRECT, "1");
    assert.throws(() => registerTemplate("../evil", { image: "/tmp/x" }, env));
    assert.equal(resolveTemplate("../evil", env), null);
  } finally {
    rmSync(td, { recursive: true, force: true });
  }
});
