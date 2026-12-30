#!/usr/bin/env bash
# Run only the unprivileged CRI startup step, without installing k3s or changing routes.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../deploy/k3s/start-cri.sh"
KRUN_BIN=$1
KNIX_BIN=$2
root=$(mktemp -d)
KRUN_SOCK=$root/cri.sock
KRUN_STATE_DIR=$root/state
KRUN_CRI_LOG=$root/gateway.log
cleanup_gateway_test() {
    if [[ -n ${KRUN_GATEWAY_PID:-} ]]; then
        kill "$KRUN_GATEWAY_PID" 2>/dev/null || true
        wait "$KRUN_GATEWAY_PID" || true
    fi
    rm -rf "$root"
}
trap cleanup_gateway_test EXIT
export KRUN_KNIX_BIN="$root/missing-knix"
for mode in single hybrid; do
    flags=()
    if [[ $mode == hybrid ]]; then flags=(--cidr 10.88.0.0/16); fi
    # Leave an abandoned socket in place, as after a process crash.
    python3 -c 'import socket, sys; s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1])' "$KRUN_SOCK"
    start_krun_gateway "${flags[@]}"
    original=$KRUN_GATEWAY_PID
    inode=$(stat -c %i "$KRUN_SOCK")
    if start_krun_gateway "${flags[@]}"; then exit 1; fi
    [[ "$KRUN_GATEWAY_PID" == "$original" && "$(stat -c %i "$KRUN_SOCK")" == "$inode" ]]
    kill -0 "$original"
    "$KRUN_BIN" cri status --socket "$KRUN_SOCK"
    kill "$original"
    wait "$original" || true
    unset KRUN_GATEWAY_PID
    KRUN_SOCK=$root/next.sock
done
echo 'PASS single and hybrid CRI startup, stale socket recovery and rerun'
