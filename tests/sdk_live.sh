#!/usr/bin/env bash
# Run both SDKs against a disposable persistent VM. Each client owns its broker.
set -euo pipefail
export KRUN_VM_BIN="$1" KRUN_E2E_VM_NAME="sdk-live" KRUN_E2E_AUTO_START=1
root=$(mktemp -d)
export KRUN_VM_STATE_DIR="$root/state" KRUN_DATA_DIR="$root/data"
cleanup_sdk_test() {
    "$KRUN_VM_BIN" machine delete --name "$KRUN_E2E_VM_NAME" --force || true
    rm -rf "$root"
}
trap cleanup_sdk_test EXIT
"$KRUN_VM_BIN" machine create --name "$KRUN_E2E_VM_NAME"
timeout 75 python3 -B -m unittest -v sdks.python.tests.test_sdk.TestLiveVm
timeout 75 node --test --test-name-pattern='live microVM BrokerClient' sdks/typescript/test/sdk.test.mjs
