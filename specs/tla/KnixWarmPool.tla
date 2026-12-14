---- MODULE KnixWarmPool ----
EXTENDS Naturals, FiniteSets
CONSTANTS Workers, Profiles, Jobs
VARIABLES wState, wProfile, wJob, jState, jProfile, jWorker, diskGen, wGen, shuttingDown
vars == <<wState, wProfile, wJob, jState, jProfile, jWorker, diskGen, wGen, shuttingDown>>

\* Models krun broker's warm pre-fork sealed `knix worker` pool:
\* - Workers transition: "dead" -> "idle" -> "busy" (and sealed to (profile, diskGen)) -> "idle" | "dead"
\* - Dispatch checks profile match BEFORE sending (recycling mismatched sealed worker first)
\* - On-disk ELF update increments diskGen; sealed worker returns EXIT_RESPAWN_NEEDED (-2) fail-closed
\* - Cancel or Shutdown kills worker immediately with zero orphan busy workers

Init ==
    /\ wState = [w \in Workers |-> "dead"]
    /\ wProfile = [w \in Workers |-> 0]
    /\ wJob = [w \in Workers |-> 0]
    /\ jState = [j \in Jobs |-> "none"]
    /\ jProfile = [j \in Jobs |-> 0]
    /\ jWorker = [j \in Jobs |-> 0]
    /\ diskGen = 1
    /\ wGen = [w \in Workers |-> 0]
    /\ shuttingDown = FALSE

SpawnWorker(w) ==
    /\ ~shuttingDown
    /\ wState[w] = "dead"
    /\ wState' = [wState EXCEPT ![w] = "idle"]
    /\ wProfile' = [wProfile EXCEPT ![w] = 0]
    /\ wGen' = [wGen EXCEPT ![w] = 0]
    /\ wJob' = [wJob EXCEPT ![w] = 0]
    /\ UNCHANGED <<jState, jProfile, jWorker, diskGen, shuttingDown>>

\* Dispatch job j with sandbox profile p to idle worker w.
\* If w is already sealed to a different profile, broker recycles w first (fail-closed).
Dispatch(j, p, w) ==
    /\ ~shuttingDown
    /\ jState[j] = "none"
    /\ wState[w] = "idle"
    /\ (wProfile[w] = 0 \/ wProfile[w] = p)
    /\ wState' = [wState EXCEPT ![w] = "busy"]
    /\ wProfile' = [wProfile EXCEPT ![w] = IF wProfile[w] = 0 THEN p ELSE wProfile[w]]
    /\ wGen' = [wGen EXCEPT ![w] = IF wGen[w] = 0 THEN diskGen ELSE wGen[w]]
    /\ wJob' = [wJob EXCEPT ![w] = j]
    /\ jState' = [jState EXCEPT ![j] = "running"]
    /\ jProfile' = [jProfile EXCEPT ![j] = p]
    /\ jWorker' = [jWorker EXCEPT ![j] = w]
    /\ UNCHANGED <<diskGen, shuttingDown>>

RecycleIdle(w) ==
    /\ wState[w] = "idle"
    /\ wProfile[w] # 0
    /\ wState' = [wState EXCEPT ![w] = "dead"]
    /\ wProfile' = [wProfile EXCEPT ![w] = 0]
    /\ wGen' = [wGen EXCEPT ![w] = 0]
    /\ wJob' = [wJob EXCEPT ![w] = 0]
    /\ UNCHANGED <<jState, jProfile, jWorker, diskGen, shuttingDown>>

\* ELF modified on disk while workers may hold older cached images.
UpdateElfOnDisk ==
    /\ diskGen < 2
    /\ diskGen' = diskGen + 1
    /\ UNCHANGED <<wState, wProfile, wJob, jState, jProfile, jWorker, wGen, shuttingDown>>

\* Worker completes job ONLY if its sealed profile AND cached ELF gen match current diskGen!
CompleteOk(w) ==
    /\ wState[w] = "busy"
    /\ wGen[w] = diskGen
    /\ LET j == wJob[w] IN
       /\ jState[j] = "running"
       /\ wState' = [wState EXCEPT ![w] = "idle"]
       /\ wJob' = [wJob EXCEPT ![w] = 0]
       /\ jState' = [jState EXCEPT ![j] = "done"]
       /\ jWorker' = [jWorker EXCEPT ![j] = 0]
    /\ UNCHANGED <<wProfile, jProfile, diskGen, wGen, shuttingDown>>

\* Stale on-disk ELF detected by stat(): sealed worker returns EXIT_RESPAWN_NEEDED (-2) fail-closed.
RespawnStale(w) ==
    /\ wState[w] = "busy"
    /\ wGen[w] # diskGen
    /\ LET j == wJob[w] IN
       /\ jState[j] = "running"
       /\ wState' = [wState EXCEPT ![w] = "idle"]
       /\ wProfile' = [wProfile EXCEPT ![w] = 0]
       /\ wGen' = [wGen EXCEPT ![w] = 0]
       /\ wJob' = [wJob EXCEPT ![w] = 0]
       /\ jState' = [jState EXCEPT ![j] = "none"]
       /\ jProfile' = [jProfile EXCEPT ![j] = 0]
       /\ jWorker' = [jWorker EXCEPT ![j] = 0]
    /\ UNCHANGED <<diskGen, shuttingDown>>

CancelOrCrash(w) ==
    /\ wState[w] = "busy"
    /\ LET j == wJob[w] IN
       /\ wState' = [wState EXCEPT ![w] = "dead"]
       /\ wProfile' = [wProfile EXCEPT ![w] = 0]
       /\ wGen' = [wGen EXCEPT ![w] = 0]
       /\ wJob' = [wJob EXCEPT ![w] = 0]
       /\ jState' = [jState EXCEPT ![j] = "cancelled"]
       /\ jWorker' = [jWorker EXCEPT ![j] = 0]
    /\ UNCHANGED <<jProfile, diskGen, shuttingDown>>

Shutdown ==
    /\ ~shuttingDown
    /\ shuttingDown' = TRUE
    /\ wState' = [w \in Workers |-> "dead"]
    /\ wProfile' = [w \in Workers |-> 0]
    /\ wGen' = [w \in Workers |-> 0]
    /\ wJob' = [w \in Workers |-> 0]
    /\ jState' = [j \in Jobs |-> IF jState[j] = "running" THEN "cancelled" ELSE jState[j]]
    /\ jWorker' = [j \in Jobs |-> 0]
    /\ UNCHANGED <<jProfile, diskGen>>

IdleAfterShutdown ==
    /\ shuttingDown
    /\ UNCHANGED vars

Next ==
    \/ UpdateElfOnDisk
    \/ Shutdown
    \/ IdleAfterShutdown
    \/ \E w \in Workers : SpawnWorker(w) \/ RecycleIdle(w) \/ CompleteOk(w) \/ RespawnStale(w) \/ CancelOrCrash(w)
    \/ \E j \in Jobs, p \in Profiles, w \in Workers : Dispatch(j, p, w)

Spec == Init /\ [][Next]_vars

\* Invariants:
\* 1. No worker serves two jobs, and every running job maps uniquely to a busy worker.
NoDoubleCheckout ==
    \A j1, j2 \in Jobs : (j1 # j2 /\ jState[j1] = "running" /\ jState[j2] = "running") => jWorker[j1] # jWorker[j2]

\* 2. Fail-closed Seatbelt seal: a running job NEVER executes on a worker sealed to a different sandbox profile.
FailClosedSeal ==
    \A j \in Jobs : jState[j] = "running" =>
        (wState[jWorker[j]] = "busy" /\ wJob[jWorker[j]] = j /\ wProfile[jWorker[j]] = jProfile[j])

\* 3. Zero orphans after broker shutdown.
ZeroOrphansOnShutdown ==
    shuttingDown => (\A w \in Workers : wState[w] = "dead") /\ (\A j \in Jobs : jState[j] # "running")
====
