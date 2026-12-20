#!/usr/bin/env bash
# Fail-closed TLA+/TLC runner & invariant mutation gate for ALL krun specs/tla/*.tla.
# Verifies:
#   1. All >=19 TLA+ specs pass TLC with 0 errors and 0 states left on queue.
#   2. Existing 15 mutants in verify_port_lease.sh (5 specs).
#   3. 12 additional security/lifecycle invariant mutants across 6 core specs
#      (BrokerFateSharing, CriPodLifecycle, CriAsyncConcurrency,
#       OciContainerLifecycle, KrunZeroHvLifecycle, SandboxSnapshotLifecycle).
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -n "${TLA2TOOLS_JAR:-}" ] && [ -f "$TLA2TOOLS_JAR" ]; then
    jar="$(realpath "$TLA2TOOLS_JAR")"
elif [ -f "../kact/build/tla2tools.jar" ]; then
    jar="$(realpath "../kact/build/tla2tools.jar")"
elif [ -f "/tmp/tla2tools.jar" ]; then
    jar="/tmp/tla2tools.jar"
else
    echo "ERROR: tla2tools.jar not found (set TLA2TOOLS_JAR)" >&2
    exit 1
fi

JAVA_BIN="${JAVA_BIN:-$(command -v java || true)}"
if [ -x "/opt/homebrew/opt/openjdk@21/bin/java" ]; then
    JAVA_BIN="/opt/homebrew/opt/openjdk@21/bin/java"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

run_tlc() {
    local cfg="$1" spec="$2" out="$3"
    "$JAVA_BIN" -XX:+UseParallelGC -Djava.io.tmpdir="$tmp" -cp "$jar" \
        tlc2.TLC -workers auto -cleanup -config "$cfg" "$spec" >"$out" 2>&1
}

# 1. Exhaustive TLC pass on all specs/tla/*.tla
count=0
for spec in specs/tla/*.tla; do
    cfg="${spec%.tla}.cfg"
    base="$(basename "$spec" .tla)"
    count=$((count + 1))
    log="$tmp/base_${base}.log"
    run_tlc "$cfg" "$spec" "$log" || { cat "$log"; exit 1; }
    grep -q 'Model checking completed. No error has been found.' "$log" || { cat "$log"; exit 1; }
    grep -q '0 states left on queue' "$log" || { cat "$log"; exit 1; }
    states=$(grep -m1 'distinct states found' "$log" || true)
    echo "krun-tla [$count] $base: PASS ($states)"
done
test "$count" -ge 19

# 2. Existing 15 mutants (PodPortLease, PodRoute, PullLifetime, KnixWarmPool, CriStreamBuffer)
PATH="$(dirname "$JAVA_BIN"):$PATH" TLA2TOOLS_JAR="$jar" bash tests/verify_port_lease.sh

# 3. Additional 12 mutants across 6 core security/lifecycle specs
mutate_and_expect_fail() {
    local spec_name="$1" mut_name="$2" sed_expr="$3" expected="$4"
    local mdir="$tmp/mut_${spec_name}_${mut_name}"
    mkdir -p "$mdir"
    cp "specs/tla/${spec_name}.tla" "specs/tla/${spec_name}.cfg" "$mdir/"
    sed "$sed_expr" "specs/tla/${spec_name}.tla" >"$mdir/${spec_name}.tla"
    if cmp -s "specs/tla/${spec_name}.tla" "$mdir/${spec_name}.tla"; then
        echo "ERROR: mutant ${spec_name}/${mut_name} did not modify TLA spec!" >&2
        exit 1
    fi
    local log="$mdir/tlc.log"
    if (cd "$mdir" && run_tlc "${spec_name}.cfg" "${spec_name}.tla" "$log"); then
        echo "ERROR: mutant ${spec_name}/${mut_name} SURVIVED TLC!" >&2
        exit 1
    fi
    grep -q "$expected" "$log" || { cat "$log"; echo "ERROR: expected '$expected' for ${spec_name}/${mut_name}" >&2; exit 1; }
    echo "krun-tla/mutant-${spec_name}/${mut_name}: CAUGHT ($expected)"
}

# BrokerFateSharing (2 mutants)
mutate_and_expect_fail BrokerFateSharing keep_reaped_pid \
    's/reaperTracked'\'' = reaperTracked \\ {g}/reaperTracked'\'' = reaperTracked/' \
    'Invariant NoReusedPidTracked is violated'
mutate_and_expect_fail BrokerFateSharing skip_reaper_sweep \
    's/THEN "reaped" ELSE groupState\[g\]/THEN groupState[g] ELSE groupState[g]/' \
    'Invariant ZeroOrphansAfterExit is violated'

# CriPodLifecycle (2 mutants)
mutate_and_expect_fail CriPodLifecycle dup_pod_ip \
    's/\\A s2 \\in Sandboxes : sb_ip\[s2\] \/= ip/TRUE/' \
    'Invariant UniquePodIP is violated'
mutate_and_expect_fail CriPodLifecycle dup_host_port \
    's/port_bound\[p\] = 0 \/\\ \\A s2 \\in Sandboxes : sb_port\[s2\] \/= p/TRUE/' \
    'Invariant UniqueHostPort is violated'

# CriAsyncConcurrency (2 mutants)
mutate_and_expect_fail CriAsyncConcurrency gc_in_use_img \
    's/\\A c \\in CONTAINERS : ctr_img\[c\] # im/TRUE/' \
    'Invariant NoDanglingImageRef is violated'
mutate_and_expect_fail CriAsyncConcurrency replay_stream_token \
    's/tok_state\[t\] = "ISSUED"/tok_state[t] \\in {"ISSUED", "CONSUMED"}/' \
    'Invariant SingleUseStreamToken is violated'

# OciContainerLifecycle (2 mutants)
mutate_and_expect_fail OciContainerLifecycle skip_digest_check \
    's/digest_ok\[i\] = TRUE/TRUE/' \
    'Invariant AdmissionSoundness is violated'
mutate_and_expect_fail OciContainerLifecycle unisolated_start \
    's/net_isolated'\'' = \[net_isolated EXCEPT !\[i\] = TRUE\]/net_isolated'\'' = net_isolated/' \
    'Invariant RunningIsolation is violated'

# KrunZeroHvLifecycle (2 mutants)
mutate_and_expect_fail KrunZeroHvLifecycle bypass_block_private \
    's/LET permitted == net_online \/\\ ~block_private/LET permitted == net_online/' \
    'Invariant Safety is violated'
mutate_and_expect_fail KrunZeroHvLifecycle allow_ssh_add_id \
    's/(op \\in {11, 13})/(op \\in {11, 13, 17})/' \
    'Invariant Safety is violated'

# SandboxSnapshotLifecycle (2 mutants)
mutate_and_expect_fail SandboxSnapshotLifecycle checkpoint_with_socket \
    's/has_ext_sock\[s\] = FALSE/TRUE/' \
    'is violated'
mutate_and_expect_fail SandboxSnapshotLifecycle shared_cow_workspace \
    's/ws_owner\[w\] = 0/TRUE/' \
    'is violated'

# BrokerWarmQueue (4 mutants)
mutate_and_expect_fail BrokerWarmQueue leak_frame_on_cancel \
    '/^CancelOrTimeoutQueued(j) ==/,/^\\* Running job/ s/jHasFrame'\'' = \[jHasFrame EXCEPT !\[j\] = FALSE\]/UNCHANGED jHasFrame/' \
    'Invariant QueueFrameExact is violated'
mutate_and_expect_fail BrokerWarmQueue dispatch_to_handshaking \
    '/^DispatchDirect(j, w) ==/,/^\\* Queue burst/ s/wState\[w\] = "idle"/wState[w] \\in {"idle", "handshaking"}/' \
    'Invariant IdleOrHandshakingNoJob is violated'
mutate_and_expect_fail BrokerWarmQueue skip_reaper_drain_shutdown \
    '/^Shutdown ==/,/^IdleAfterShutdown ==/ s/rState'\'' = \[r \\in Reapers |-> "free"\]/UNCHANGED rState/' \
    'Invariant ZeroOrphansOnShutdown is violated'
mutate_and_expect_fail BrokerWarmQueue leave_queued_on_shutdown \
    '/^Shutdown ==/,/^IdleAfterShutdown ==/ s/{"queued", "running"}/{"running"}/' \
    'is violated'

echo "ALL_${count}_KRUN_TLA_SPECS_AND_31_MUTANTS_PASSED"
