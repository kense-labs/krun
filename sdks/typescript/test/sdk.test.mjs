import test from "node:test";
import assert from "node:assert/strict";
import { BrokerClient, FrameAccumulator, decodeFrames, encodeFrame } from "../src/index.mjs";

test("FrameAccumulator decodes split-byte, multi-frame, and single-chunk streams in O(N)", () => {
  const f1 = encodeFrame({ id: "a", op: "health" });
  const f2 = encodeFrame({ id: "b", type: "stdout", data_b64: Buffer.from("hello world").toString("base64") });
  const f3 = encodeFrame({ id: "c", type: "result", ok: true });
  const joined = Buffer.concat([f1, f2, f3]);

  // Single-chunk fast path
  const decFast = new FrameAccumulator();
  const seenFast = [];
  decFast.push(joined, (obj) => seenFast.push(obj));
  assert.equal(decFast.bufferedBytes, 0);
  assert.equal(seenFast.length, 3);
  assert.equal(seenFast[2].id, "c");

  // 1-byte split path (exercises split header & split payload across chunks)
  const decSplit = new FrameAccumulator();
  const seenSplit = [];
  for (let i = 0; i < joined.length; i += 1) {
    decSplit.push(joined.subarray(i, i + 1), (obj) => seenSplit.push(obj));
  }
  assert.equal(decSplit.bufferedBytes, 0);
  assert.deepEqual(seenSplit, seenFast);

  // Rejects invalid 0-length frame
  assert.throws(() => {
    const bad = new FrameAccumulator();
    bad.push(Buffer.from([0, 0]), () => {});
    bad.push(Buffer.from([0, 0]), () => {});
  }, RangeError);
});

test("encodeFrame / decodeFrames handles partial and batched binary frames", () => {
  const f1 = encodeFrame({ id: "1", op: "health" });
  const f2 = encodeFrame({ id: "2", type: "result", ok: true });
  const joined = Buffer.concat([f1, f2]);
  const seen = [];
  // Feed 3 bytes at a time to exercise partial header & partial payload reassembly.
  let acc = Buffer.alloc(0);
  for (let i = 0; i < joined.length; i += 3) {
    acc = Buffer.concat([acc, joined.subarray(i, i + 3)]);
    acc = decodeFrames(acc, (obj) => seen.push(obj));
  }
  assert.equal(acc.length, 0);
  assert.deepEqual(seen, [
    { id: "1", op: "health" },
    { id: "2", type: "result", ok: true },
  ]);
  assert.throws(() => decodeFrames(Buffer.from([0, 0, 0, 0]), () => {}), RangeError);
});

test("BrokerClient.exec returns cancelled immediately when AbortSignal is already aborted", async () => {
  const ac = new AbortController();
  ac.abort(new Error("pre-aborted"));
  const fake = Object.create(BrokerClient.prototype);
  const res = await fake.exec({
    jobId: "pre-abort-1",
    argv: ["/bin/sh", "-c", "echo never"],
    signal: ac.signal,
  });
  assert.equal(res.cancelled, true);
  assert.equal(res.timedOut, false);
  assert.equal(res.exitCode, 137);
});

const liveVm = process.env.KRUN_E2E_VM_NAME;
test("live microVM BrokerClient exec + PTY + health", { skip: !liveVm }, async () => {
  const client = await BrokerClient.connect({
    krunVmBin: process.env.KRUN_VM_BIN || "krun-vm",
    machineName: liveVm,
    autoStart: process.env.KRUN_E2E_AUTO_START === "1",
  });
  try {
    assert.equal(client.readyInfo.seccompEnabled, true);
    const out = await client.exec({
      argv: ["/bin/sh", "-c", "read line; printf 'TS:%s\\n' \"$line\""],
      stdin: "hello-ts\n",
      network: "offline",
      timeoutMs: 5000,
    });
    assert.equal(out.exitCode, 0);
    assert.equal(out.stdout.toString("utf8").trim(), "TS:hello-ts");

    const sess = client.openSession({
      sessionId: "ts-pty",
      argv: ["/bin/sh", "-c", "read line; echo PTY:$line"],
      pty: true,
      cols: 80,
      rows: 24,
    });
    await sess.resize(100, 30);
    sess.writeStdin("ok\n");
    const res = await sess.waitExit();
    assert.equal(res.exitCode, 0);
    assert.match(res.stdout.toString("utf8"), /PTY:ok/);

    const h = await client.health();
    assert.ok(typeof h.openFds === "number");
  } finally {
    await client.shutdown();
  }
});
