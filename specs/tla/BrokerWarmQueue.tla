---- MODULE BrokerWarmQueue ----
EXTENDS Naturals, FiniteSets
CONSTANTS Workers, Jobs, Reapers
VARIABLES wState, wReady, wJob, jState, jWorker, jHasFrame, rState, shuttingDown
vars == <<wState, wReady, wJob, jState, jWorker, jHasFrame, rState, shuttingDown>>

\* Models krun broker's Windows/cross-platform warm-worker burst queue (worker_slot == -2),
\* async parallel worker handshaking (KNIXW1), cancel/timeout, and async reaper pool.
\*
\* Worker states: "dead", "handshaking", "idle", "busy"
\* Job states:    "none", "queued", "running", "done", "cancelled", "timedout"
\* Reaper states: "free", "draining"

Init ==
    /\ wState = [w \in Workers |-> "dead"]
    /\ wReady = [w \in Workers |-> FALSE]
    /\ wJob = [w \in Workers |-> 0]
    /\ jState = [j \in Jobs |-> "none"]
    /\ jWorker = [j \in Jobs |-> 0]
    /\ jHasFrame = [j \in Jobs |-> FALSE]
    /\ rState = [r \in Reapers |-> "free"]
    /\ shuttingDown = FALSE

\* Start async worker handshake (c_worker_spawn_async)
StartHandshake(w) ==
    /\ ~shuttingDown
    /\ wState[w] = "dead"
    /\ wState' = [wState EXCEPT ![w] = "handshaking"]
    /\ wReady' = [wReady EXCEPT ![w] = FALSE]
    /\ wJob' = [wJob EXCEPT ![w] = 0]
    /\ UNCHANGED <<jState, jWorker, jHasFrame, rState, shuttingDown>>

\* Complete KNIXW1 handshake -> idle
CompleteHandshake(w) ==
    /\ ~shuttingDown
    /\ wState[w] = "handshaking"
    /\ wState' = [wState EXCEPT ![w] = "idle"]
    /\ wReady' = [wReady EXCEPT ![w] = TRUE]
    /\ UNCHANGED <<wJob, jState, jWorker, jHasFrame, rState, shuttingDown>>

\* Handshake failure or timeout moves worker into async reaper slot
FailHandshake(w, r) ==
    /\ wState[w] = "handshaking"
    /\ rState[r] = "free"
    /\ wState' = [wState EXCEPT ![w] = "dead"]
    /\ wReady' = [wReady EXCEPT ![w] = FALSE]
    /\ wJob' = [wJob EXCEPT ![w] = 0]
    /\ rState' = [rState EXCEPT ![r] = "draining"]
    /\ UNCHANGED <<jState, jWorker, jHasFrame, shuttingDown>>

\* Submit job directly to idle worker
DispatchDirect(j, w) ==
    /\ ~shuttingDown
    /\ jState[j] = "none"
    /\ wState[w] = "idle"
    /\ wState' = [wState EXCEPT ![w] = "busy"]
    /\ wJob' = [wJob EXCEPT ![w] = j]
    /\ jState' = [jState EXCEPT ![j] = "running"]
    /\ jWorker' = [jWorker EXCEPT ![j] = w]
    /\ jHasFrame' = [jHasFrame EXCEPT ![j] = FALSE]
    /\ UNCHANGED <<wReady, rState, shuttingDown>>

\* Queue burst job when no idle worker is immediately available (worker_slot == -2)
EnqueueBurst(j) ==
    /\ ~shuttingDown
    /\ jState[j] = "none"
    /\ \A w \in Workers : wState[w] # "idle"
    /\ jState' = [jState EXCEPT ![j] = "queued"]
    /\ jWorker' = [jWorker EXCEPT ![j] = 0]
    /\ jHasFrame' = [jHasFrame EXCEPT ![j] = TRUE]
    /\ UNCHANGED <<wState, wReady, wJob, rState, shuttingDown>>

\* Dequeue a queued job onto an idle worker (dispatch_queued_warm_jobs)
DequeueToWorker(j, w) ==
    /\ ~shuttingDown
    /\ jState[j] = "queued"
    /\ jHasFrame[j] = TRUE
    /\ wState[w] = "idle"
    /\ wState' = [wState EXCEPT ![w] = "busy"]
    /\ wJob' = [wJob EXCEPT ![w] = j]
    /\ jState' = [jState EXCEPT ![j] = "running"]
    /\ jWorker' = [jWorker EXCEPT ![j] = w]
    /\ jHasFrame' = [jHasFrame EXCEPT ![j] = FALSE]
    /\ UNCHANGED <<wReady, rState, shuttingDown>>

\* Cancel or timeout a queued job (clears jq_len)
CancelOrTimeoutQueued(j) ==
    /\ jState[j] = "queued"
    /\ jState' = [jState EXCEPT ![j] = "cancelled"]
    /\ jWorker' = [jWorker EXCEPT ![j] = 0]
    /\ jHasFrame' = [jHasFrame EXCEPT ![j] = FALSE]
    /\ UNCHANGED <<wState, wReady, wJob, rState, shuttingDown>>

\* Running job finishes normally -> worker returns idle
CompleteRunning(w) ==
    /\ wState[w] = "busy"
    /\ LET j == wJob[w] IN
       /\ jState[j] = "running"
       /\ wState' = [wState EXCEPT ![w] = "idle"]
       /\ wJob' = [wJob EXCEPT ![w] = 0]
       /\ jState' = [jState EXCEPT ![j] = "done"]
       /\ jWorker' = [jWorker EXCEPT ![j] = 0]
    /\ UNCHANGED <<wReady, jHasFrame, rState, shuttingDown>>

\* Cancel or timeout a running job -> close worker into async reaper slot
CancelRunning(w, r) ==
    /\ wState[w] = "busy"
    /\ rState[r] = "free"
    /\ LET j == wJob[w] IN
       /\ jState[j] = "running"
       /\ wState' = [wState EXCEPT ![w] = "dead"]
       /\ wReady' = [wReady EXCEPT ![w] = FALSE]
       /\ wJob' = [wJob EXCEPT ![w] = 0]
       /\ jState' = [jState EXCEPT ![j] = "cancelled"]
       /\ jWorker' = [jWorker EXCEPT ![j] = 0]
       /\ rState' = [rState EXCEPT ![r] = "draining"]
    /\ UNCHANGED <<jHasFrame, shuttingDown>>

\* Idle burst worker TTL reap -> close worker into async reaper slot (0ms stall)
ReapIdleWorker(w, r) ==
    /\ wState[w] = "idle"
    /\ rState[r] = "free"
    /\ wState' = [wState EXCEPT ![w] = "dead"]
    /\ wReady' = [wReady EXCEPT ![w] = FALSE]
    /\ wJob' = [wJob EXCEPT ![w] = 0]
    /\ rState' = [rState EXCEPT ![r] = "draining"]
    /\ UNCHANGED <<jState, jWorker, jHasFrame, shuttingDown>>

\* Async reaper completes graceful exit (or 5s deadline kill) and frees slot
ReaperComplete(r) ==
    /\ rState[r] = "draining"
    /\ rState' = [rState EXCEPT ![r] = "free"]
    /\ UNCHANGED <<wState, wReady, wJob, jState, jWorker, jHasFrame, shuttingDown>>

\* Broker shutdown: close all workers, drain all reapers, cancel queued & running jobs
Shutdown ==
    /\ ~shuttingDown
    /\ shuttingDown' = TRUE
    /\ wState' = [w \in Workers |-> "dead"]
    /\ wReady' = [w \in Workers |-> FALSE]
    /\ wJob' = [w \in Workers |-> 0]
    /\ jState' = [j \in Jobs |-> IF jState[j] \in {"queued", "running"} THEN "cancelled" ELSE jState[j]]
    /\ jWorker' = [j \in Jobs |-> 0]
    /\ jHasFrame' = [j \in Jobs |-> FALSE]
    /\ rState' = [r \in Reapers |-> "free"]

IdleAfterShutdown ==
    /\ shuttingDown
    /\ UNCHANGED vars

Next ==
    \/ Shutdown
    \/ IdleAfterShutdown
    \/ \E w \in Workers : StartHandshake(w) \/ CompleteHandshake(w) \/ CompleteRunning(w)
    \/ \E w \in Workers, r \in Reapers : FailHandshake(w, r) \/ CancelRunning(w, r) \/ ReapIdleWorker(w, r)
    \/ \E r \in Reapers : ReaperComplete(r)
    \/ \E j \in Jobs : EnqueueBurst(j) \/ CancelOrTimeoutQueued(j)
    \/ \E j \in Jobs, w \in Workers : DispatchDirect(j, w) \/ DequeueToWorker(j, w)

Spec == Init /\ [][Next]_vars

\* Invariants:
\* 1. No two running jobs share the same worker, and worker/job pointers are exact bijections.
NoDoubleDispatch ==
    /\ \A j1, j2 \in Jobs : (j1 # j2 /\ jState[j1] = "running" /\ jState[j2] = "running") => jWorker[j1] # jWorker[j2]
    /\ \A j \in Jobs : jState[j] = "running" => (wState[jWorker[j]] = "busy" /\ wJob[jWorker[j]] = j)
    /\ \A w \in Workers : wState[w] = "busy" => (jState[wJob[w]] = "running" /\ jWorker[wJob[w]] = w)

\* 2. Queued frame buffer is held IF AND ONLY IF the job is queued (never leaked on cancel/dispatch/shutdown).
QueueFrameExact ==
    \A j \in Jobs : jHasFrame[j] <=> (jState[j] = "queued")

\* 3. Handshaking or idle workers never hold a job, and every running job executes only on a handshaked worker.
IdleOrHandshakingNoJob ==
    /\ \A w \in Workers : wState[w] \in {"dead", "handshaking", "idle"} => wJob[w] = 0
    /\ \A j \in Jobs : jState[j] = "running" => wReady[jWorker[j]]

\* 4. Zero orphans after broker shutdown (all workers dead, all reapers drained, zero queued/running jobs).
ZeroOrphansOnShutdown ==
    shuttingDown =>
        /\ (\A w \in Workers : wState[w] = "dead")
        /\ (\A r \in Reapers : rState[r] = "free")
        /\ (\A j \in Jobs : jState[j] \notin {"queued", "running"} /\ ~jHasFrame[j])
====
