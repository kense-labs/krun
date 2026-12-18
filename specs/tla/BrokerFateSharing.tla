------------------------- MODULE BrokerFateSharing -------------------------
\* Formal TLA+ model of krun broker + Darwin pipe-bound reaper fate-sharing.
\* Anchors:
\*   brokerState   : src/application/broker.k:run_broker
\*   reaperTracked : src/infrastructure/abi_gen.k:krun_reaper_loop
\*   groupState    : src/infrastructure/abi_gen.k:krun_job_spawn,krun_proc_poll_exit,krun_proc_close
EXTENDS Integers, FiniteSets

CONSTANTS Groups

VARIABLES
    brokerState,    \* "running" | "cleaning" | "dead"
    reaperState,    \* "watching" | "reaping" | "exited"
    pipeOpen,       \* TRUE while krun-vm owns g_reaper_wfd
    reaperTracked,  \* subset of Groups registered via ADD and not yet DEL
    groupState      \* [Groups -> "idle" | "alive" | "zombie" | "reaped"]

vars == <<brokerState, reaperState, pipeOpen, reaperTracked, groupState>>

Init ==
    /\ brokerState = "running"
    /\ reaperState = "watching"
    /\ pipeOpen = TRUE
    /\ reaperTracked = {}
    /\ groupState = [g \in Groups |-> "idle"]

\* Broker spawns an isolated child group (setpgid + ADD before returning slot).
SpawnGroup(g) ==
    /\ brokerState = "running"
    /\ groupState[g] = "idle"
    /\ groupState' = [groupState EXCEPT ![g] = "alive"]
    /\ reaperTracked' = reaperTracked \cup {g}
    /\ UNCHANGED <<brokerState, reaperState, pipeOpen>>

\* Guest exits on its own; leader stays zombie until wait4 reaps it.
GuestExitNatural(g) ==
    /\ groupState[g] = "alive"
    /\ groupState' = [groupState EXCEPT ![g] = "zombie"]
    /\ UNCHANGED <<brokerState, reaperState, pipeOpen, reaperTracked>>

\* krun_proc_poll_exit kills group, sends DEL BEFORE wait4 reaps zombie.
BrokerReapGroup(g) ==
    /\ brokerState \in {"running", "cleaning"}
    /\ groupState[g] \in {"alive", "zombie"}
    /\ groupState' = [groupState EXCEPT ![g] = "reaped"]
    /\ reaperTracked' = reaperTracked \ {g}
    /\ UNCHANGED <<brokerState, reaperState, pipeOpen>>

\* SIGTERM / SIGHUP / SIGINT / stdin EOF enters defer cleanup_broker.
BrokerBeginCleanup ==
    /\ brokerState = "running"
    /\ brokerState' = "cleaning"
    /\ UNCHANGED <<reaperState, pipeOpen, reaperTracked, groupState>>

\* cleanup_broker finishes after reaping all live/zombie groups, then closes reaper pipe.
BrokerFinishCleanup ==
    /\ brokerState = "cleaning"
    /\ \A g \in Groups : groupState[g] \notin {"alive", "zombie"}
    /\ brokerState' = "dead"
    /\ pipeOpen' = FALSE
    /\ UNCHANGED <<reaperState, reaperTracked, groupState>>

\* Uncatchable SIGKILL / crash of krun-vm: kernel atomically closes g_reaper_wfd.
BrokerSigkill ==
    /\ brokerState \in {"running", "cleaning"}
    /\ brokerState' = "dead"
    /\ pipeOpen' = FALSE
    /\ UNCHANGED <<reaperState, reaperTracked, groupState>>

\* Reaper observes EOF on pipe and kills all remaining tracked groups, then exits.
ReaperSweepAndExit ==
    /\ reaperState = "watching"
    /\ pipeOpen = FALSE
    /\ groupState' = [g \in Groups |->
        IF g \in reaperTracked /\ groupState[g] \in {"alive", "zombie"}
        THEN "reaped" ELSE groupState[g]]
    /\ reaperTracked' = {}
    /\ reaperState' = "exited"
    /\ UNCHANGED <<brokerState, pipeOpen>>

Done ==
    /\ brokerState = "dead"
    /\ reaperState = "exited"
    /\ UNCHANGED vars

Next ==
    \/ \E g \in Groups : SpawnGroup(g) \/ GuestExitNatural(g) \/ BrokerReapGroup(g)
    \/ BrokerBeginCleanup
    \/ BrokerFinishCleanup
    \/ BrokerSigkill
    \/ ReaperSweepAndExit
    \/ Done

Spec == Init /\ [][Next]_vars /\ WF_vars(ReaperSweepAndExit) /\ WF_vars(BrokerFinishCleanup)

\* Safety 1: Never track an already-reaped PID (prevents signalling a reused PID).
NoReusedPidTracked ==
    \A g \in Groups : groupState[g] = "reaped" => g \notin reaperTracked

\* Safety 2: Once both broker and reaper have exited, zero orphan groups survive.
ZeroOrphansAfterExit ==
    (brokerState = "dead" /\ reaperState = "exited") =>
        \A g \in Groups : groupState[g] # "alive"

\* Safety 3: Every live group is always tracked while broker is alive or cleaning.
AllLiveGroupsTracked ==
    (pipeOpen = TRUE) =>
        \A g \in Groups : groupState[g] = "alive" => g \in reaperTracked

\* Liveness: Broker death eventually leads to reaper exit with zero live orphans.
EventualZeroOrphans ==
    (brokerState = "dead") ~> (reaperState = "exited" /\ \A g \in Groups : groupState[g] # "alive")

=============================================================================
