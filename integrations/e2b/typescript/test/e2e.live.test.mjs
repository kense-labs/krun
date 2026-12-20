import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { performance } from "node:perf_hooks";

import {
  CommandExitError,
  FileType,
  NotFoundError,
  Sandbox,
  TimeoutError,
  discoverKrunEnvironment,
  startE2bGateway,
} from "../src/index.mjs";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../../..");
const PYTHON = process.platform === "win32" ? "python" : "python3";

const envInfo = discoverKrunEnvironment();
const hasLiveRuntime = existsSync(envInfo.krunVmBin);

async function waitForHttp(url, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  let lastErr;
  while (Date.now() < deadline) {
    try {
      const resp = await fetch(url);
      if (resp.ok) return resp;
      lastErr = new Error(`HTTP ${resp.status}`);
    } catch (err) {
      lastErr = err;
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw lastErr ?? new Error(`Timed out waiting for ${url}`);
}

test("E2B TypeScript full real-hardware microVM E2E suite", { skip: !hasLiveRuntime }, async () => {
  const t0 = performance.now();
  const sbx = await Sandbox.create("code-interpreter-v1", {
    metadata: { suite: "ts-e2b-live" },
    timeoutMs: 120_000,
    envs: { E2B_GREETING: "hello-krun" },
  });
  const bootMs = performance.now() - t0;
  console.log(`[e2b-ts-e2e] ephemeral sandbox booted in ${bootMs.toFixed(1)} ms (${sbx.sandboxId})`);

  try {
    // 1. Lifecycle, registry, info, setTimeout
    assert.equal(await sbx.isRunning(), true);
    const info = await sbx.getInfo();
    assert.equal(info.sandboxId, sbx.sandboxId);
    assert.equal(info.metadata.suite, "ts-e2b-live");
    assert.equal(await Sandbox.connect(sbx.sandboxId), sbx);
    const listed = await Sandbox.list({ query: { metadata: { suite: "ts-e2b-live" } } }).nextItems();
    assert.ok(listed.some((x) => x.sandboxId === sbx.sandboxId));
    await sbx.setTimeout(180_000);

    // 2. Foreground commands: env, cwd, uid/user, streaming, error, timeout
    const streamed = [];
    const cmdRes = await sbx.commands.run('pwd && id -u && printf "%s\\n" "$E2B_GREETING"', {
      onStdout: (s) => streamed.push(s),
    });
    assert.equal(cmdRes.exitCode, 0);
    const lines = cmdRes.stdout.trim().split(/\r?\n/);
    assert.equal(lines[0], "/home/user");
    assert.equal(lines[1], "2000");
    assert.equal(lines[2], "hello-krun");
    assert.equal(streamed.join(""), cmdRes.stdout);

    const rootRes = await sbx.commands.run("id -u", { user: "root" });
    assert.equal(rootRes.stdout.trim(), "0");

    await assert.rejects(
      () => sbx.commands.run("echo err-line >&2; exit 7"),
      (err) => err instanceof CommandExitError && err.exitCode === 7 && err.stderr.includes("err-line"),
    );

    await assert.rejects(() => sbx.commands.run("sleep 5", { timeoutMs: 300 }), TimeoutError);

    // 3. Filesystem: write (text, binary, special chars), writeFiles, read formats, list, getInfo, rename, remove, watchDir
    assert.equal(await sbx.files.makeDir("nested/sub"), true);
    assert.equal(await sbx.files.makeDir("nested/sub"), false);

    const tricky = "nested/sub/a b'c\"$HOME.txt";
    await sbx.files.write(tricky, "safe-content");
    assert.equal(await sbx.files.exists(tricky), true);
    assert.equal(await sbx.files.read(tricky), "safe-content");

    const binData = new Uint8Array([0x00, 0x7f, 0x80, 0xff, 0x41, 0x42]);
    await sbx.files.write("nested/raw.bin", binData);
    const readBytes = await sbx.files.read("nested/raw.bin", { format: "bytes" });
    assert.deepEqual(Array.from(readBytes), Array.from(binData));

    await sbx.files.writeFiles([
      { path: "batch/one.txt", data: "1" },
      { path: "batch/two.txt", data: "2" },
    ]);
    const entries = await sbx.files.list("batch");
    assert.deepEqual(
      entries.map((e) => e.name),
      ["one.txt", "two.txt"],
    );
    assert.equal(entries[0].type, FileType.FILE);
    assert.equal(entries[0].size, 1);

    const renamed = await sbx.files.rename("batch/one.txt", "batch/one-renamed.txt");
    assert.equal(renamed.name, "one-renamed.txt");
    assert.equal(await sbx.files.exists("batch/one.txt"), false);

    const watchEvents = [];
    const watcher = await sbx.files.watchDir("batch", (ev) => watchEvents.push(ev), {
      intervalMs: 80,
    });
    assert.ok(["inotify", "poll"].includes(watcher.backend));
    await sbx.files.write("batch/watched.txt", "v1");
    if (watcher.backend === "poll") await new Promise((r) => setTimeout(r, 150));
    await sbx.files.remove("batch/watched.txt");
    for (let i = 0; i < 30 && (!watchEvents.some((e) => e.type === "create") || !watchEvents.some((e) => e.type === "remove")); i++) {
      await new Promise((r) => setTimeout(r, 25));
    }
    await watcher.stop();
    assert.ok(watchEvents.some((e) => e.type === "create" && e.name === "watched.txt"));
    assert.ok(watchEvents.some((e) => e.type === "remove" && e.name === "watched.txt"));

    // True O(1) chunked streaming read on a 256 KiB binary file + missing-file NotFoundError
    const bigBin = randomBytes(256 * 1024);
    await sbx.files.write("nested/big.bin", bigBin);
    const stream = await sbx.files.read("nested/big.bin", { format: "stream" });
    const streamChunks = [];
    for await (const chunk of stream) streamChunks.push(Buffer.from(chunk));
    assert.ok(Buffer.concat(streamChunks).equals(bigBin));
    await assert.rejects(async () => {
      const s = await sbx.files.read("does-not-exist.txt", { format: "stream" });
      for await (const _ of s) {
      }
    }, NotFoundError);

    // Live microVM kernel metrics (CPU, memory, disk)
    const metrics = await sbx.getMetrics();
    assert.equal(metrics.length, 1);
    assert.ok(metrics[0].cpuCount >= 1);
    assert.ok(metrics[0].memTotal > 0);
    assert.ok(metrics[0].diskTotal >= 0);

    await assert.rejects(() => sbx.files.read("does-not-exist.txt"), NotFoundError);

    // 4. Background command + stdin + list + kill
    const bgOut = [];
    const bg = await sbx.commands.run("read line; printf 'BG:%s\\n' \"$line\"", {
      background: true,
      tag: "echo-bg",
      onStdout: (s) => bgOut.push(s),
    });
    const activeProcs = await sbx.commands.list();
    assert.ok(activeProcs.some((p) => p.pid === bg.pid && p.tag === "echo-bg"));
    await bg.sendStdin("ping-e2b\n");
    const bgRes = await bg.wait();
    assert.equal(bgRes.exitCode, 0);
    assert.equal(bgRes.stdout.trim(), "BG:ping-e2b");

    // 5. Real /dev/ptmx PTY
    const ptyChunks = [];
    const pty = await sbx.pty.create({
      cols: 80,
      rows: 24,
      onData: (buf) => ptyChunks.push(Buffer.from(buf).toString("utf8")),
    });
    await sbx.pty.resize(pty.pid, { cols: 100, rows: 32 });
    await sbx.pty.sendInput(pty.pid, "printf 'PTY_READY_%s\\n' \"$((6*7))\"\nexit 0\n");
    const ptyRes = await pty.wait();
    assert.equal(ptyRes.exitCode, 0);
    assert.match(ptyChunks.join(""), /PTY_READY_42/);

    // 6. getHost(port) automatic loopback HTTP preview
    const port = 18321;
    await sbx.files.write("/home/user/www/hello.txt", "hello-from-e2b-krun");
    const srv = await sbx.commands.start(`python3 -m http.server ${port} --bind 0.0.0.0 --directory /home/user/www`, {
      tag: "http-preview",
    });
    try {
      const host = sbx.getHost(port);
      assert.equal(host, `127.0.0.1:${port}`);
      const resp = await waitForHttp(`http://${host}/hello.txt`);
      assert.equal(await resp.text(), "hello-from-e2b-krun");
    } finally {
      await srv.kill();
    }

    // 7. Code Interpreter: stateful Python, rich display, error, isolated contexts, JS & Bash
    const py1 = await sbx.runCode("x = 19\ny = 23\nprint('sum-log')\nx + y");
    assert.equal(py1.error, undefined);
    assert.equal(py1.text, "42");
    assert.equal(py1.logs.stdout.join(""), "sum-log\n");

    const tWarm = performance.now();
    const py2 = await sbx.runCode("x * y");
    const warmPyMs = performance.now() - tWarm;
    assert.equal(py2.text, "437");
    console.log(`[e2b-ts-e2e] warm runCode turn: ${warmPyMs.toFixed(2)} ms`);

    const pyErr = await sbx.runCode("raise ValueError('bad-input')");
    assert.equal(pyErr.error?.name, "ValueError");
    assert.equal(pyErr.error?.value, "bad-input");

    const ctxIso = await sbx.createCodeContext({ language: "python", cwd: "/home/user" });
    const isoCheck = await sbx.runCode("'x' in globals()", { context: ctxIso });
    assert.equal(isoCheck.text, "False");
    await sbx.runCode("z = 123", { context: ctxIso });
    await sbx.restartCodeContext(ctxIso);
    assert.equal((await sbx.runCode("'z' in globals()", { context: ctxIso })).text, "False");
    await sbx.removeCodeContext(ctxIso);

    const bashExec = await sbx.runCode("echo bash-ok", { language: "bash" });
    assert.equal(bashExec.error, undefined);
    assert.equal(bashExec.logs.stdout.join("").trim(), "bash-ok");

    // JavaScript execution (when Node is present in the guest rootfs)
    const hasNode = (await sbx.commands.run("command -v node || true")).stdout.trim().length > 0;
    if (hasNode) {
      const jsExec = await sbx.runCode("console.log(6 * 7);", { language: "javascript" });
      assert.equal(jsExec.error, undefined);
      assert.equal(jsExec.logs.stdout.join("").trim(), "42");
    }
  } finally {
    assert.equal(await sbx.kill(), true);
    assert.equal(await sbx.isRunning(), false);
  }
});

test("E2B TypeScript host workspaceDir FUSE mount & persistent Sandbox.connect", { skip: !hasLiveRuntime }, async () => {
  // Host workspaceDir FUSE mount
  const wsDir = mkdtempSync(join(tmpdir(), "e2b-ws-"));
  try {
    writeFileSync(join(wsDir, "from-host.txt"), "host-data", "utf8");
    const sbx = await Sandbox.create({ workspaceDir: wsDir, timeoutMs: 60_000 });
    try {
      assert.equal(await sbx.files.read("from-host.txt"), "host-data");
      await sbx.files.write("from-guest.txt", "guest-data");
      assert.equal(readFileSync(join(wsDir, "from-guest.txt"), "utf8"), "guest-data");
    } finally {
      await sbx.kill();
    }
  } finally {
    rmSync(wsDir, { recursive: true, force: true });
  }

  // Persistent named sandbox: create -> write -> kill local ref? No, verify cross-session persistence via Sandbox.kill(id)
  const pSbx = await Sandbox.create({ persistent: true, timeoutMs: 60_000 });
  const pId = pSbx.sandboxId;
  try {
    await pSbx.files.write("persist.txt", "survived");
    const same = await Sandbox.connect(pId);
    assert.equal(await same.files.read("persist.txt"), "survived");
  } finally {
    assert.equal(await Sandbox.kill(pId), true);
    await assert.rejects(() => Sandbox.connect(pId), NotFoundError);
  }
});

test("E2B local HTTP gateway & custom template live microVM E2E", { skip: !hasLiveRuntime }, async () => {
  // 1. Register a custom template via build-e2b-template.py and boot it with default template env.
  const tplStateDir = mkdtempSync(join(tmpdir(), "ke2b-tpl-"));
  try {
    execFileSync(PYTHON, [
      join(REPO_ROOT, "scripts", "build-e2b-template.py"),
      "--name",
      "live-custom-tpl",
      "--from-image-file",
      envInfo.image,
      "--env",
      "KRUN_TPL_MARKER=tpl-live-ok",
      "--state-dir",
      tplStateDir,
    ]);
    const tplSbx = await Sandbox.create("live-custom-tpl", {
      stateDir: tplStateDir,
      timeoutMs: 60_000,
    });
    try {
      const r = await tplSbx.commands.run('printf "%s" "$KRUN_TPL_MARKER"');
      assert.equal(r.stdout, "tpl-live-ok");
    } finally {
      await tplSbx.kill();
    }
  } finally {
    rmSync(tplStateDir, { recursive: true, force: true });
  }

  // 2. Live E2B HTTP Gateway against a real krun microVM
  const gw = await startE2bGateway({ maxSandboxes: 2 });
  const headers = { "x-api-key": gw.apiKey, "content-type": "application/json" };
  try {
    const cr = await fetch(`${gw.url}/sandboxes`, {
      method: "POST",
      headers,
      body: JSON.stringify({ templateID: "code-interpreter-v1", timeout: 60, metadata: { via: "gw-live" } }),
    });
    assert.equal(cr.status, 201);
    const desc = await cr.json();
    const tokHeaders = { "x-access-token": desc.envdAccessToken };

    const met = await (await fetch(`${gw.url}/sandboxes/${desc.sandboxID}/metrics`, { headers })).json();
    assert.ok(met[0].memTotal > 0);

    await fetch(`${gw.url}/sandboxes/${desc.sandboxID}/files?path=/home/user/gw.txt`, {
      method: "POST",
      headers: tokHeaders,
      body: "gateway-live-payload",
    });
    const rd = await fetch(`${gw.url}/sandboxes/${desc.sandboxID}/files?path=/home/user/gw.txt`, {
      headers: tokHeaders,
    });
    assert.equal(rd.status, 200);
    assert.equal(await rd.text(), "gateway-live-payload");

    const codeResp = await fetch(`${gw.url}/sandboxes/${desc.sandboxID}/code/run`, {
      method: "POST",
      headers: { ...tokHeaders, "content-type": "application/json" },
      body: JSON.stringify({ code: "6 * 7" }),
    });
    assert.equal(codeResp.status, 200);
    assert.equal((await codeResp.json()).results[0].text, "42");

    const del = await fetch(`${gw.url}/sandboxes/${desc.sandboxID}`, { method: "DELETE", headers });
    assert.equal(del.status, 204);
    assert.equal(gw.activeSandboxCount, 0);
  } finally {
    await gw.close();
    assert.equal(gw.reservedSlotCount, 0);
  }
});
