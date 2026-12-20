---- MODULE SandboxSnapshotLifecycle ----
EXTENDS Naturals, FiniteSets

CONSTANTS Sandboxes, Workspaces

VARIABLES
    daemon_up,       \* BOOLEAN: krun daemon alive vs crashed
    golden_sealed,   \* BOOLEAN: golden snapshot sealed & read-only
    golden_ver,      \* Nat: golden snapshot content version (immutable once sealed)
    sb_state,        \* [Sandboxes -> {"none", "running", "checkpointing", "suspended", "restoring", "stopped"}]
    mem_live,        \* [Sandboxes -> BOOLEAN]: guest process holds host RAM
    policy_locked,   \* [Sandboxes -> BOOLEAN]: seccomp/net/mount policy applied BEFORE resume
    has_ext_sock,    \* [Sandboxes -> BOOLEAN]: active external TCP/UDP socket present
    snap_ready,      \* [Sandboxes -> BOOLEAN]: valid per-sandbox checkpoint exists on disk
    tmp_dirty,       \* [Sandboxes -> BOOLEAN]: in-flight temporary snapshot file exists
    ws_owner         \* [Workspaces -> {0} \cup Sandboxes]: exclusive writable CoW workspace ownership

vars == <<daemon_up, golden_sealed, golden_ver, sb_state, mem_live, policy_locked,
          has_ext_sock, snap_ready, tmp_dirty, ws_owner>>

Init ==
    /\ daemon_up = TRUE
    /\ golden_sealed = FALSE
    /\ golden_ver = 1
    /\ sb_state = [s \in Sandboxes |-> "none"]
    /\ mem_live = [s \in Sandboxes |-> FALSE]
    /\ policy_locked = [s \in Sandboxes |-> FALSE]
    /\ has_ext_sock = [s \in Sandboxes |-> FALSE]
    /\ snap_ready = [s \in Sandboxes |-> FALSE]
    /\ tmp_dirty = [s \in Sandboxes |-> FALSE]
    /\ ws_owner = [w \in Workspaces |-> 0]

\* 1. Seal a Golden Snapshot from a clean template (becomes permanently read-only).
SealGolden ==
    /\ daemon_up = TRUE
    /\ golden_sealed = FALSE
    /\ golden_sealed' = TRUE
    /\ UNCHANGED <<daemon_up, golden_ver, sb_state, mem_live, policy_locked,
                   has_ext_sock, snap_ready, tmp_dirty, ws_owner>>

\* 2. Cold start a sandbox with an exclusive CoW workspace and locked policy.
StartCold(s, w) ==
    /\ daemon_up = TRUE
    /\ sb_state[s] = "none"
    /\ w \in Workspaces
    /\ ws_owner[w] = 0
    /\ sb_state' = [sb_state EXCEPT ![s] = "running"]
    /\ mem_live' = [mem_live EXCEPT ![s] = TRUE]
    /\ policy_locked' = [policy_locked EXCEPT ![s] = TRUE]
    /\ has_ext_sock' = [has_ext_sock EXCEPT ![s] = FALSE]
    /\ ws_owner' = [ws_owner EXCEPT ![w] = s]
    /\ UNCHANGED <<daemon_up, golden_sealed, golden_ver, snap_ready, tmp_dirty>>

\* 3. Fork a new sandbox from the immutable Golden Snapshot with its own exclusive CoW workspace.
ForkFromGolden(s, w) ==
    /\ daemon_up = TRUE
    /\ golden_sealed = TRUE
    /\ sb_state[s] = "none"
    /\ w \in Workspaces
    /\ ws_owner[w] = 0
    /\ sb_state' = [sb_state EXCEPT ![s] = "restoring"]
    /\ policy_locked' = [policy_locked EXCEPT ![s] = TRUE]
    /\ ws_owner' = [ws_owner EXCEPT ![w] = s]
    /\ UNCHANGED <<daemon_up, golden_sealed, golden_ver, mem_live, has_ext_sock, snap_ready, tmp_dirty>>

\* 4. Running sandbox opens/closes an external TCP socket.
ToggleExternalSocket(s) ==
    /\ daemon_up = TRUE
    /\ sb_state[s] = "running"
    /\ has_ext_sock' = [has_ext_sock EXCEPT ![s] = ~has_ext_sock[s]]
    /\ UNCHANGED <<daemon_up, golden_sealed, golden_ver, sb_state, mem_live,
                   policy_locked, snap_ready, tmp_dirty, ws_owner>>

\* 5. Begin Checkpoint/Pause: FAIL-CLOSED rejects if active external socket exists.
BeginCheckpoint(s) ==
    /\ daemon_up = TRUE
    /\ sb_state[s] = "running"
    /\ has_ext_sock[s] = FALSE
    /\ sb_state' = [sb_state EXCEPT ![s] = "checkpointing"]
    /\ tmp_dirty' = [tmp_dirty EXCEPT ![s] = TRUE]
    /\ UNCHANGED <<daemon_up, golden_sealed, golden_ver, mem_live, policy_locked,
                   has_ext_sock, snap_ready, ws_owner>>

\* 6. Complete live Checkpoint (stays running, atomic commit clears tmp).
CommitLiveCheckpoint(s) ==
    /\ daemon_up = TRUE
    /\ sb_state[s] = "checkpointing"
    /\ sb_state' = [sb_state EXCEPT ![s] = "running"]
    /\ snap_ready' = [snap_ready EXCEPT ![s] = TRUE]
    /\ tmp_dirty' = [tmp_dirty EXCEPT ![s] = FALSE]
    /\ UNCHANGED <<daemon_up, golden_sealed, golden_ver, mem_live, policy_locked,
                   has_ext_sock, ws_owner>>

\* 7. Complete Suspend (Pause): atomic commit, guest exits and releases 100% RAM.
CommitSuspend(s) ==
    /\ daemon_up = TRUE
    /\ sb_state[s] = "checkpointing"
    /\ sb_state' = [sb_state EXCEPT ![s] = "suspended"]
    /\ mem_live' = [mem_live EXCEPT ![s] = FALSE]
    /\ snap_ready' = [snap_ready EXCEPT ![s] = TRUE]
    /\ tmp_dirty' = [tmp_dirty EXCEPT ![s] = FALSE]
    /\ UNCHANGED <<daemon_up, golden_sealed, golden_ver, policy_locked, has_ext_sock, ws_owner>>

\* 8. Begin Resume from Suspended state: re-lock sandbox/net policy BEFORE hydration.
BeginResume(s) ==
    /\ daemon_up = TRUE
    /\ sb_state[s] = "suspended"
    /\ snap_ready[s] = TRUE
    /\ sb_state' = [sb_state EXCEPT ![s] = "restoring"]
    /\ policy_locked' = [policy_locked EXCEPT ![s] = TRUE]
    /\ UNCHANGED <<daemon_up, golden_sealed, golden_ver, mem_live, has_ext_sock, snap_ready, tmp_dirty, ws_owner>>

\* 9. Finish Restore/Resume: guest enters running ONLY after policy_locked is TRUE.
FinishRestore(s) ==
    /\ daemon_up = TRUE
    /\ sb_state[s] = "restoring"
    /\ policy_locked[s] = TRUE
    /\ sb_state' = [sb_state EXCEPT ![s] = "running"]
    /\ mem_live' = [mem_live EXCEPT ![s] = TRUE]
    /\ UNCHANGED <<daemon_up, golden_sealed, golden_ver, policy_locked, has_ext_sock, snap_ready, tmp_dirty, ws_owner>>

\* 10. Stop & Destroy sandbox: releases RAM, workspace, temp files, and checkpoint.
StopAndDestroy(s) ==
    /\ daemon_up = TRUE
    /\ sb_state[s] \in {"running", "suspended", "stopped"}
    /\ sb_state' = [sb_state EXCEPT ![s] = "none"]
    /\ mem_live' = [mem_live EXCEPT ![s] = FALSE]
    /\ policy_locked' = [policy_locked EXCEPT ![s] = FALSE]
    /\ has_ext_sock' = [has_ext_sock EXCEPT ![s] = FALSE]
    /\ snap_ready' = [snap_ready EXCEPT ![s] = FALSE]
    /\ tmp_dirty' = [tmp_dirty EXCEPT ![s] = FALSE]
    /\ ws_owner' = [w \in Workspaces |-> IF ws_owner[w] = s THEN 0 ELSE ws_owner[w]]
    /\ UNCHANGED <<daemon_up, golden_sealed, golden_ver>>

\* 11. Crash injection (SIGKILL daemon): in-flight ops abort, running guests die (PR_SET_PDEATHSIG).
DaemonCrash ==
    /\ daemon_up = TRUE
    /\ daemon_up' = FALSE
    /\ mem_live' = [s \in Sandboxes |-> FALSE]
    /\ UNCHANGED <<golden_sealed, golden_ver, sb_state, policy_locked, has_ext_sock, snap_ready, tmp_dirty, ws_owner>>

\* 12. Crash recovery: reap stale tmp files, transition crashed running/inflight sandboxes to stopped or suspended.
DaemonRecover ==
    /\ daemon_up = FALSE
    /\ daemon_up' = TRUE
    /\ tmp_dirty' = [s \in Sandboxes |-> FALSE]
    /\ has_ext_sock' = [s \in Sandboxes |-> FALSE]
    /\ sb_state' = [s \in Sandboxes |->
            IF sb_state[s] \in {"running", "checkpointing", "restoring"} THEN
                (IF snap_ready[s] THEN "suspended" ELSE "stopped")
            ELSE sb_state[s]]
    /\ UNCHANGED <<golden_sealed, golden_ver, mem_live, policy_locked, snap_ready, ws_owner>>

Next ==
    \/ SealGolden
    \/ \E s \in Sandboxes, w \in Workspaces : StartCold(s, w)
    \/ \E s \in Sandboxes, w \in Workspaces : ForkFromGolden(s, w)
    \/ \E s \in Sandboxes : ToggleExternalSocket(s)
    \/ \E s \in Sandboxes : BeginCheckpoint(s)
    \/ \E s \in Sandboxes : CommitLiveCheckpoint(s)
    \/ \E s \in Sandboxes : CommitSuspend(s)
    \/ \E s \in Sandboxes : BeginResume(s)
    \/ \E s \in Sandboxes : FinishRestore(s)
    \/ \E s \in Sandboxes : StopAndDestroy(s)
    \/ DaemonCrash
    \/ DaemonRecover

\* === Safety Invariants ===

\* Inv 1: Suspended, Stopped, or None sandboxes MUST hold ZERO live host memory.
InvNoMemoryLeakWhenInactive ==
    \A s \in Sandboxes :
        sb_state[s] \in {"none", "suspended", "stopped"} => ~mem_live[s]

\* Inv 2: Golden Snapshot is strictly immutable once sealed.
InvGoldenImmutable ==
    golden_sealed => (golden_ver = 1)

\* Inv 3: Every active sandbox owns its own exclusive CoW workspace
\*        (non-vacuous: stealing w from s1 leaves s1 without an owned workspace).
InvForkWorkspaceIsolation ==
    \A s \in Sandboxes :
        sb_state[s] /= "none" => \E w \in Workspaces : ws_owner[w] = s

\* Inv 4: No guest runs without sandbox/net policy locked first (knix_sandbox_net invariant).
InvPolicyLockedBeforeRun ==
    \A s \in Sandboxes :
        mem_live[s] => policy_locked[s]

\* Inv 5: Active external sockets are NEVER checkpointed.
InvNoExternalSocketCheckpoint ==
    \A s \in Sandboxes :
        sb_state[s] = "checkpointing" => ~has_ext_sock[s]

\* Inv 6: Clean recovery leaves zero dirty temporary snapshot files outside active checkpointing.
InvZeroStaleTempFiles ==
    daemon_up => \A s \in Sandboxes : tmp_dirty[s] => (sb_state[s] = "checkpointing")

Spec == Init /\ [][Next]_vars
====
