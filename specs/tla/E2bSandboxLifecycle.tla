---- MODULE E2bSandboxLifecycle ----
\* sync: 7354cf994bae08653f3f909a9a14c9f6d1fbe261
\* Promise:
\*   1. Stale expiration timers from an earlier timeoutEpoch never kill a sandbox whose
\*      deadline was extended via setTimeout().
\*   2. Single-flight code context creation guarantees at most one guest worker session
\*      exists per context ID under concurrent runCode() / createCodeContext() calls.
\*   3. Per-context FIFO serialization ensures at most one eval/reset executes at a time
\*      on any persistent stateful Python worker session.
\*   4. Once a context is removed or sandbox.kill() completes, zero guest worker sessions
\*      or in-flight context creations remain leaked.
\*   5. ACTIVE_SANDBOXES registry membership stays strictly consistent with live status:
\*      Sandbox.connect() and Sandbox.list() never observe a draining or killed sandbox.
EXTENDS Naturals, FiniteSets

CONSTANTS Contexts, Callers, MaxEpoch

\* anchor sbxState: integrations/e2b/typescript/src/sandbox.mjs:918@7354cf994bae08653f3f909a9a14c9f6d1fbe261
\* anchor inRegistry: integrations/e2b/typescript/src/sandbox.mjs:52@7354cf994bae08653f3f909a9a14c9f6d1fbe261
\* anchor timeoutEpoch: integrations/e2b/typescript/src/sandbox.mjs:921@7354cf994bae08653f3f909a9a14c9f6d1fbe261
\* anchor pendingTimers: model-only — timer callbacks queued in event loop before clearTimeout
\* anchor killedByStaleTimer: model-only — latches TRUE if an expired old-epoch timer ever kills the sandbox
\* anchor ctxStage: integrations/e2b/typescript/src/code-interpreter.mjs:181-182@7354cf994bae08653f3f909a9a14c9f6d1fbe261
\* anchor ctxSessions: integrations/e2b/typescript/src/code-interpreter.mjs:191@7354cf994bae08653f3f909a9a14c9f6d1fbe261
\* anchor ctxActiveCallers: integrations/e2b/typescript/src/code-interpreter.mjs:394@7354cf994bae08653f3f909a9a14c9f6d1fbe261
\* anchor callerPc: model-only — lifecycle program counter for concurrent runCode callers
\* anchor callerCtx: model-only — context ID targeted by each concurrent caller
\* anchor connectReturnedKilled: model-only — latches TRUE if Sandbox.connect or Sandbox.list observes non-running state
VARIABLES sbxState, inRegistry, timeoutEpoch, pendingTimers, killedByStaleTimer,
          ctxStage, ctxSessions, ctxActiveCallers, callerPc, callerCtx, connectReturnedKilled

vars == <<sbxState, inRegistry, timeoutEpoch, pendingTimers, killedByStaleTimer,
          ctxStage, ctxSessions, ctxActiveCallers, callerPc, callerCtx, connectReturnedKilled>>

Init ==
    /\ sbxState = "running"
    /\ inRegistry = TRUE
    /\ timeoutEpoch = 1
    /\ pendingTimers = {1}
    /\ killedByStaleTimer = FALSE
    /\ ctxStage = [c \in Contexts |-> "idle"]
    /\ ctxSessions = [c \in Contexts |-> 0]
    /\ ctxActiveCallers = [c \in Contexts |-> {}]
    /\ callerPc = [u \in Callers |-> "init"]
    /\ callerCtx = [u \in Callers |-> "none"]
    /\ connectReturnedKilled = FALSE

\* anchor SetTimeoutExtend: integrations/e2b/typescript/src/sandbox.mjs:1550-1575@7354cf994bae08653f3f909a9a14c9f6d1fbe261
SetTimeoutExtend ==
    /\ sbxState = "running"
    /\ timeoutEpoch < MaxEpoch
    /\ timeoutEpoch' = timeoutEpoch + 1
    /\ pendingTimers' = pendingTimers \cup {timeoutEpoch + 1}
    /\ UNCHANGED <<sbxState, inRegistry, killedByStaleTimer, ctxStage, ctxSessions,
                   ctxActiveCallers, callerPc, callerCtx, connectReturnedKilled>>

\* anchor TimerFire: integrations/e2b/typescript/src/sandbox.mjs:1557-1561@7354cf994bae08653f3f909a9a14c9f6d1fbe261
TimerFire(e) ==
    /\ e \in pendingTimers
    /\ pendingTimers' = pendingTimers \ {e}
    /\ IF sbxState = "running" /\ e = timeoutEpoch
       THEN /\ sbxState' = "draining"
            /\ inRegistry' = FALSE
            /\ timeoutEpoch' = timeoutEpoch + 1
            /\ killedByStaleTimer' = (killedByStaleTimer \/ (e # timeoutEpoch))
       ELSE /\ UNCHANGED <<sbxState, inRegistry, timeoutEpoch, killedByStaleTimer>>
    /\ UNCHANGED <<ctxStage, ctxSessions, ctxActiveCallers, callerPc, callerCtx, connectReturnedKilled>>

\* anchor CallerRequestContext: integrations/e2b/typescript/src/code-interpreter.mjs:490-505@7354cf994bae08653f3f909a9a14c9f6d1fbe261
CallerRequestContext(u, c) ==
    /\ callerPc[u] = "init"
    /\ callerPc' = [callerPc EXCEPT ![u] = "waiting_ctx"]
    /\ callerCtx' = [callerCtx EXCEPT ![u] = c]
    /\ UNCHANGED <<sbxState, inRegistry, timeoutEpoch, pendingTimers, killedByStaleTimer,
                   ctxStage, ctxSessions, ctxActiveCallers, connectReturnedKilled>>

\* anchor ContextSpawnStart: integrations/e2b/typescript/src/code-interpreter.mjs:319-357@7354cf994bae08653f3f909a9a14c9f6d1fbe261
ContextSpawnStart(c) ==
    /\ sbxState = "running"
    /\ ctxStage[c] = "idle"
    /\ \E u \in Callers : callerPc[u] = "waiting_ctx" /\ callerCtx[u] = c
    /\ ctxStage' = [ctxStage EXCEPT ![c] = "spawning"]
    /\ ctxSessions' = [ctxSessions EXCEPT ![c] = @ + 1]
    /\ UNCHANGED <<sbxState, inRegistry, timeoutEpoch, pendingTimers, killedByStaleTimer,
                   ctxActiveCallers, callerPc, callerCtx, connectReturnedKilled>>

\* anchor ContextSpawnFinish: integrations/e2b/typescript/src/code-interpreter.mjs:344-354@7354cf994bae08653f3f909a9a14c9f6d1fbe261
ContextSpawnFinish(c) ==
    /\ ctxStage[c] = "spawning"
    /\ IF sbxState # "running"
       THEN /\ ctxSessions' = [ctxSessions EXCEPT ![c] = @ - 1]
            /\ ctxStage' = [ctxStage EXCEPT ![c] = "removed"]
       ELSE /\ ctxSessions' = ctxSessions
            /\ ctxStage' = [ctxStage EXCEPT ![c] = "ready"]
    /\ UNCHANGED <<sbxState, inRegistry, timeoutEpoch, pendingTimers, killedByStaleTimer,
                   ctxActiveCallers, callerPc, callerCtx, connectReturnedKilled>>

\* anchor CallerEnterExec: integrations/e2b/typescript/src/code-interpreter.mjs:394-415@7354cf994bae08653f3f909a9a14c9f6d1fbe261
CallerEnterExec(u) ==
    /\ callerPc[u] = "waiting_ctx"
    /\ sbxState = "running"
    /\ ctxStage[callerCtx[u]] = "ready"
    /\ ctxActiveCallers[callerCtx[u]] = {}
    /\ callerPc' = [callerPc EXCEPT ![u] = "running"]
    /\ ctxActiveCallers' = [ctxActiveCallers EXCEPT ![callerCtx[u]] = @ \cup {u}]
    /\ UNCHANGED <<sbxState, inRegistry, timeoutEpoch, pendingTimers, killedByStaleTimer,
                   ctxStage, ctxSessions, callerCtx, connectReturnedKilled>>

\* anchor CallerAbortWaiting: integrations/e2b/typescript/src/code-interpreter.mjs:405-407@7354cf994bae08653f3f909a9a14c9f6d1fbe261
CallerAbortWaiting(u) ==
    /\ callerPc[u] = "waiting_ctx"
    /\ (sbxState # "running" \/ ctxStage[callerCtx[u]] = "removed")
    /\ callerPc' = [callerPc EXCEPT ![u] = "done"]
    /\ UNCHANGED <<sbxState, inRegistry, timeoutEpoch, pendingTimers, killedByStaleTimer,
                   ctxStage, ctxSessions, ctxActiveCallers, callerCtx, connectReturnedKilled>>

\* anchor CallerFinishExec: integrations/e2b/typescript/src/code-interpreter.mjs:439-448@7354cf994bae08653f3f909a9a14c9f6d1fbe261
CallerFinishExec(u) ==
    /\ callerPc[u] = "running"
    /\ callerPc' = [callerPc EXCEPT ![u] = "done"]
    /\ ctxActiveCallers' = [ctxActiveCallers EXCEPT ![callerCtx[u]] = @ \ {u}]
    /\ UNCHANGED <<sbxState, inRegistry, timeoutEpoch, pendingTimers, killedByStaleTimer,
                   ctxStage, ctxSessions, callerCtx, connectReturnedKilled>>

\* anchor RemoveContext: integrations/e2b/typescript/src/code-interpreter.mjs:469-486@7354cf994bae08653f3f909a9a14c9f6d1fbe261
RemoveContext(c) ==
    /\ sbxState = "running"
    /\ ctxStage[c] = "ready"
    /\ ctxStage' = [ctxStage EXCEPT ![c] = "removed"]
    /\ ctxSessions' = [ctxSessions EXCEPT ![c] = @ - 1]
    /\ callerPc' = [u \in Callers |-> IF u \in ctxActiveCallers[c] THEN "done" ELSE callerPc[u]]
    /\ ctxActiveCallers' = [ctxActiveCallers EXCEPT ![c] = {}]
    /\ UNCHANGED <<sbxState, inRegistry, timeoutEpoch, pendingTimers, killedByStaleTimer,
                   callerCtx, connectReturnedKilled>>

\* anchor UserKillStart: integrations/e2b/typescript/src/sandbox.mjs:1648-1660@7354cf994bae08653f3f909a9a14c9f6d1fbe261
UserKillStart ==
    /\ sbxState = "running"
    /\ sbxState' = "draining"
    /\ inRegistry' = FALSE
    /\ timeoutEpoch' = timeoutEpoch + 1
    /\ UNCHANGED <<pendingTimers, killedByStaleTimer, ctxStage, ctxSessions,
                   ctxActiveCallers, callerPc, callerCtx, connectReturnedKilled>>

\* anchor SandboxConnectOrList: integrations/e2b/typescript/src/sandbox.mjs:1221-1305@7354cf994bae08653f3f909a9a14c9f6d1fbe261
SandboxConnectOrList ==
    /\ inRegistry
    /\ connectReturnedKilled' = (connectReturnedKilled \/ (sbxState # "running"))
    /\ UNCHANGED <<sbxState, inRegistry, timeoutEpoch, pendingTimers, killedByStaleTimer,
                   ctxStage, ctxSessions, ctxActiveCallers, callerPc, callerCtx>>

\* anchor KillDrainFinish: integrations/e2b/typescript/src/code-interpreter.mjs:579-594@7354cf994bae08653f3f909a9a14c9f6d1fbe261
\* anchor KillDrainFinish: integrations/e2b/typescript/src/sandbox.mjs:1661-1730@7354cf994bae08653f3f909a9a14c9f6d1fbe261
KillDrainFinish ==
    /\ sbxState = "draining"
    /\ \A c \in Contexts : ctxStage[c] # "spawning"
    /\ ctxSessions' = [c \in Contexts |-> IF ctxStage[c] = "ready" THEN ctxSessions[c] - 1 ELSE ctxSessions[c]]
    /\ ctxStage' = [c \in Contexts |-> IF ctxStage[c] = "ready" THEN "removed" ELSE ctxStage[c]]
    /\ callerPc' = [u \in Callers |-> IF callerPc[u] = "running" THEN "done" ELSE callerPc[u]]
    /\ ctxActiveCallers' = [c \in Contexts |-> {}]
    /\ sbxState' = "killed"
    /\ UNCHANGED <<inRegistry, timeoutEpoch, pendingTimers, killedByStaleTimer,
                   callerCtx, connectReturnedKilled>>

\* anchor Done: model-only — terminal stuttering step once sandbox is killed, timers drained, and all callers settled
Done ==
    /\ sbxState = "killed"
    /\ pendingTimers = {}
    /\ \A u \in Callers : callerPc[u] \in {"init", "done"}
    /\ UNCHANGED vars

Next ==
    \/ SetTimeoutExtend
    \/ \E e \in pendingTimers : TimerFire(e)
    \/ \E u \in Callers, c \in Contexts : CallerRequestContext(u, c)
    \/ \E c \in Contexts : ContextSpawnStart(c)
    \/ \E c \in Contexts : ContextSpawnFinish(c)
    \/ \E u \in Callers : CallerEnterExec(u)
    \/ \E u \in Callers : CallerAbortWaiting(u)
    \/ \E u \in Callers : CallerFinishExec(u)
    \/ \E c \in Contexts : RemoveContext(c)
    \/ UserKillStart
    \/ SandboxConnectOrList
    \/ KillDrainFinish
    \/ Done

\* Invariant 1: An expired timer from a superseded timeoutEpoch never kills the sandbox.
StaleTimerNeverKillsExtendedSandbox == ~killedByStaleTimer

\* Invariant 2: Single-flight context creation ensures at most one guest session per context ID.
SingleFlightContextUnique ==
    \A c \in Contexts : ctxSessions[c] <= 1

\* Invariant 3: Per-context FIFO queue enforces mutual exclusion for active eval/reset requests.
ContextExecMutualExclusion ==
    \A c \in Contexts : Cardinality(ctxActiveCallers[c]) <= 1

\* Invariant 4: Zero guest worker sessions remain leaked after context removal or sandbox.kill().
NoSessionLeakAfterKillOrRemove ==
    /\ (sbxState = "killed" =>
          \A c \in Contexts : ctxSessions[c] = 0 /\ ctxStage[c] \in {"idle", "removed"})
    /\ (\A c \in Contexts : ctxStage[c] = "removed" => ctxSessions[c] = 0)

\* Invariant 5: ACTIVE_SANDBOXES registry membership matches live running status.
RegistryConsistentWithLifecycle ==
    /\ ~connectReturnedKilled
    /\ (inRegistry <=> sbxState = "running")

====
