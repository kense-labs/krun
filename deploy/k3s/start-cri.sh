# Sourced by the k3s installers. Only the gateway may reclaim a stale socket,
# while holding the state and socket locks.
start_krun_gateway() {
    local log="${KRUN_CRI_LOG:-/var/log/krun-cri.log}" deadline pid
    mkdir -p "$(dirname "$KRUN_SOCK")" "$KRUN_STATE_DIR" || return 1
    if [[ -S "$KRUN_SOCK" ]] && timeout 2 "$KRUN_BIN" cri status --socket "$KRUN_SOCK" >/dev/null 2>&1; then
        echo "error: CRI already active at $KRUN_SOCK, leaving it running" >&2
        return 1
    fi
    KRUN_KNIX_BIN="$KNIX_BIN" nohup "$KRUN_BIN" cri serve \
        --socket "$KRUN_SOCK" --state-dir "$KRUN_STATE_DIR" \
        --capacity-tier node --stream-addr 127.0.0.1:0 "$@" \
        </dev/null >>"$log" 2>&1 &
    pid=$!
    deadline=$((SECONDS + 15))
    while ((SECONDS < deadline)); do
        if ! kill -0 "$pid" 2>/dev/null; then
            wait "$pid" || true
            echo "error: gateway exited during startup, see $log" >&2
            return 1
        fi
        if [[ -S "$KRUN_SOCK" ]] && timeout 2 "$KRUN_BIN" cri status --socket "$KRUN_SOCK" >/dev/null 2>&1 &&
            kill -0 "$pid" 2>/dev/null; then
            KRUN_GATEWAY_PID=$pid
            echo "CRI gateway $pid ready at $KRUN_SOCK"
            return 0
        fi
        sleep 0.1
    done
    kill "$pid" 2>/dev/null || true
    wait "$pid" || true
    echo "error: CRI runtime or network failed readiness, see $log" >&2
    return 1
}
