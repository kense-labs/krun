import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { BrokerClient } from "../sdks/typescript/src/index.mjs";
import { Sandbox } from "../integrations/e2b/typescript/src/index.mjs";

const root = mkdtempSync(join(tmpdir(), "e2b-rollback-"));
const opts = { krunVmBin: process.argv[2], stateDir: root, allowInternetAccess: false };
const connect = BrokerClient.connect;
let captured;
BrokerClient.connect = async args => {
  captured = await connect.call(BrokerClient, args);
  captured.mountWorkspace = async () => { throw new Error("mount failed"); };
  return captured;
};
try {
  await assert.rejects(Sandbox.create({ ...opts, workspaceDir: join(root, "absent") }), /ENOENT/);
  assert.equal(captured, undefined);
  for (const persistent of [false, true]) {
    await assert.rejects(Sandbox.create({ ...opts, persistent, workspaceDir: root }), /mount failed/);
    assert.ok(captured.isClosed);
    await assert.rejects(captured.health(), /closed/);
  }
  console.log("PASS TypeScript startup rollback");
} finally {
  BrokerClient.connect = connect;
  if (captured && !captured.isClosed) await captured.shutdown();
  rmSync(root, { recursive: true, force: true });
}
