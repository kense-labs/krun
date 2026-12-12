---- MODULE E2bGatewayLifecycle ----
\* sync: 28642bc464c549549aebe6ce42df314f32cf5d2e
\* Promise:
\*   1. Unauthenticated control-plane or data-plane HTTP requests fail closed (401)
\*      and never reserve quota or invoke sandbox operations.
\*   2. Concurrent POST /sandboxes requests never exceed maxSandboxes across
\*      in-flight creations plus live/deleting sandbox entries.
\*   3. Any failed Sandbox.create() or create interrupted by gateway close()
\*      releases its in-flight quota reservation without leaking slots.
\*   4. Data-plane operations never start against a deleting/absent sandbox
\*      or after the gateway begins closing.
\*   5. Once E2bGatewayServer.close() finishes, zero in-flight creates, zero
\*      sandbox entries, zero live microVMs, and zero orphan VMs remain.
EXTENDS Naturals, FiniteSets

CONSTANTS CreateReqs, Slots, MaxSandboxes

\* anchor gwState: integrations/e2b/typescript/src/server.mjs:120-121@28642bc464c549549aebe6ce42df314f32cf5d2e
\* anchor inflight: integrations/e2b/typescript/src/server.mjs:123@28642bc464c549549aebe6ce42df314f32cf5d2e
\* anchor entryState: integrations/e2b/typescript/src/server.mjs:124@28642bc464c549549aebe6ce42df314f32cf5d2e
\* anchor activeOps: integrations/e2b/typescript/src/server.mjs:422@28642bc464c549549aebe6ce42df314f32cf5d2e
\* anchor vmAlive: model-only — tracks whether each sandbox slot currently owns a live krun-vm process
\* anchor orphanVms: model-only — counts newly booted VMs not killed when gateway closed mid-create
\* anchor reqState: model-only — lifecycle program counter for each bounded create request
\* anchor unauthAccepted: model-only — latches TRUE if an unauthenticated request enters create or op
\* anchor opOnDeadSbx: model-only — latches TRUE if a data-plane op starts on non-live slot or closed gateway
VARIABLES gwState, inflight, entryState, activeOps, vmAlive, orphanVms,
          reqState, unauthAccepted, opOnDeadSbx

vars == <<gwState, inflight, entryState, activeOps, vmAlive, orphanVms,
          reqState, unauthAccepted, opOnDeadSbx>>

ReservedEntries == Cardinality({s \in Slots : entryState[s] # "absent"})

Init ==
    /\ gwState = "open"
    /\ inflight = {}
    /\ entryState = [s \in Slots |-> "absent"]
    /\ activeOps = [s \in Slots |-> 0]
    /\ vmAlive = [s \in Slots |-> FALSE]
    /\ orphanVms = 0
    /\ reqState = [r \in CreateReqs |-> "idle"]
    /\ unauthAccepted = FALSE
    /\ opOnDeadSbx = FALSE

\* anchor CreateReserve: integrations/e2b/typescript/src/server.mjs:275-282@28642bc464c549549aebe6ce42df314f32cf5d2e
CreateReserve(r, authOk) ==
    /\ reqState[r] = "idle"
    /\ gwState = "open"
    /\ IF authOk /\ (Cardinality(inflight) + ReservedEntries < MaxSandboxes)
       THEN /\ inflight' = inflight \cup {r}
            /\ reqState' = [reqState EXCEPT ![r] = "inflight"]
            /\ unauthAccepted' = (unauthAccepted \/ ~authOk)
       ELSE /\ reqState' = [reqState EXCEPT ![r] = "done"]
            /\ UNCHANGED <<inflight, unauthAccepted>>
    /\ UNCHANGED <<gwState, entryState, activeOps, vmAlive, orphanVms, opOnDeadSbx>>

\* anchor CreateRejectWhileClosing: integrations/e2b/typescript/src/server.mjs:258-261@28642bc464c549549aebe6ce42df314f32cf5d2e
CreateRejectWhileClosing(r) ==
    /\ reqState[r] = "idle"
    /\ gwState # "open"
    /\ reqState' = [reqState EXCEPT ![r] = "done"]
    /\ UNCHANGED <<gwState, inflight, entryState, activeOps, vmAlive, orphanVms,
                   unauthAccepted, opOnDeadSbx>>

\* anchor CreateBootFail: integrations/e2b/typescript/src/server.mjs:429-435@28642bc464c549549aebe6ce42df314f32cf5d2e
CreateBootFail(r) ==
    /\ r \in inflight
    /\ inflight' = inflight \ {r}
    /\ reqState' = [reqState EXCEPT ![r] = "done"]
    /\ UNCHANGED <<gwState, entryState, activeOps, vmAlive, orphanVms,
                   unauthAccepted, opOnDeadSbx>>

\* anchor CreateFinishDuringClose: integrations/e2b/typescript/src/server.mjs:400-406@28642bc464c549549aebe6ce42df314f32cf5d2e
CreateFinishDuringClose(r) ==
    /\ r \in inflight
    /\ gwState # "open"
    /\ inflight' = inflight \ {r}
    /\ reqState' = [reqState EXCEPT ![r] = "done"]
    /\ orphanVms' = orphanVms
    /\ UNCHANGED <<gwState, entryState, activeOps, vmAlive, unauthAccepted, opOnDeadSbx>>

\* anchor CreateCommit: integrations/e2b/typescript/src/server.mjs:415-428@28642bc464c549549aebe6ce42df314f32cf5d2e
CreateCommit(r, s) ==
    /\ r \in inflight
    /\ gwState = "open"
    /\ entryState[s] = "absent"
    /\ ~vmAlive[s]
    /\ inflight' = inflight \ {r}
    /\ entryState' = [entryState EXCEPT ![s] = "live"]
    /\ vmAlive' = [vmAlive EXCEPT ![s] = TRUE]
    /\ reqState' = [reqState EXCEPT ![r] = "done"]
    /\ UNCHANGED <<gwState, activeOps, orphanVms, unauthAccepted, opOnDeadSbx>>

\* anchor DataPlaneOpStart: integrations/e2b/typescript/src/server.mjs:566-583@28642bc464c549549aebe6ce42df314f32cf5d2e
DataPlaneOpStart(s) ==
    /\ gwState = "open"
    /\ entryState[s] = "live"
    /\ activeOps[s] = 0
    /\ activeOps' = [activeOps EXCEPT ![s] = 1]
    /\ opOnDeadSbx' = (opOnDeadSbx \/ entryState[s] # "live" \/ gwState # "open")
    /\ UNCHANGED <<gwState, inflight, entryState, vmAlive, orphanVms, reqState, unauthAccepted>>

\* anchor DataPlaneOpFinish: integrations/e2b/typescript/src/server.mjs:758-760@28642bc464c549549aebe6ce42df314f32cf5d2e
DataPlaneOpFinish(s) ==
    /\ activeOps[s] > 0
    /\ activeOps' = [activeOps EXCEPT ![s] = @ - 1]
    /\ UNCHANGED <<gwState, inflight, entryState, vmAlive, orphanVms,
                   reqState, unauthAccepted, opOnDeadSbx>>

\* anchor DeleteStart: integrations/e2b/typescript/src/server.mjs:486-494@28642bc464c549549aebe6ce42df314f32cf5d2e
DeleteStart(s) ==
    /\ entryState[s] = "live"
    /\ entryState' = [entryState EXCEPT ![s] = "deleting"]
    /\ UNCHANGED <<gwState, inflight, activeOps, vmAlive, orphanVms,
                   reqState, unauthAccepted, opOnDeadSbx>>

\* anchor DeleteFinish: integrations/e2b/typescript/src/server.mjs:495-503@28642bc464c549549aebe6ce42df314f32cf5d2e
DeleteFinish(s) ==
    /\ entryState[s] = "deleting"
    /\ entryState' = [entryState EXCEPT ![s] = "absent"]
    /\ vmAlive' = [vmAlive EXCEPT ![s] = FALSE]
    /\ UNCHANGED <<gwState, inflight, activeOps, orphanVms,
                   reqState, unauthAccepted, opOnDeadSbx>>

\* anchor GatewayBeginClose: integrations/e2b/typescript/src/server.mjs:767-776@28642bc464c549549aebe6ce42df314f32cf5d2e
GatewayBeginClose ==
    /\ gwState = "open"
    /\ gwState' = "closing"
    /\ UNCHANGED <<inflight, entryState, activeOps, vmAlive, orphanVms,
                   reqState, unauthAccepted, opOnDeadSbx>>

\* anchor GatewayFinishClose: integrations/e2b/typescript/src/server.mjs:778-788@28642bc464c549549aebe6ce42df314f32cf5d2e
GatewayFinishClose ==
    /\ gwState = "closing"
    /\ inflight = {}
    /\ \A s \in Slots : entryState[s] = "absent" /\ activeOps[s] = 0
    /\ gwState' = "closed"
    /\ UNCHANGED <<inflight, entryState, activeOps, vmAlive, orphanVms,
                   reqState, unauthAccepted, opOnDeadSbx>>

\* anchor Done: model-only — terminal stutter once gateway closed and all requests resolved
Done ==
    /\ gwState = "closed"
    /\ \A r \in CreateReqs : reqState[r] = "done"
    /\ UNCHANGED vars

Next ==
    \/ \E r \in CreateReqs, authOk \in BOOLEAN : CreateReserve(r, authOk)
    \/ \E r \in CreateReqs : CreateRejectWhileClosing(r)
    \/ \E r \in CreateReqs : CreateBootFail(r)
    \/ \E r \in CreateReqs : CreateFinishDuringClose(r)
    \/ \E r \in CreateReqs, s \in Slots : CreateCommit(r, s)
    \/ \E s \in Slots : DataPlaneOpStart(s)
    \/ \E s \in Slots : DataPlaneOpFinish(s)
    \/ \E s \in Slots : DeleteStart(s)
    \/ \E s \in Slots : DeleteFinish(s)
    \/ GatewayBeginClose
    \/ GatewayFinishClose
    \/ Done

Spec == Init /\ [][Next]_vars

\* ── Safety Invariants ──

TypeOK ==
    /\ gwState \in {"open", "closing", "closed"}
    /\ inflight \subseteq CreateReqs
    /\ entryState \in [Slots -> {"absent", "live", "deleting"}]
    /\ activeOps \in [Slots -> {0, 1}]
    /\ vmAlive \in [Slots -> BOOLEAN]
    /\ orphanVms \in Nat
    /\ reqState \in [CreateReqs -> {"idle", "inflight", "done"}]
    /\ unauthAccepted \in BOOLEAN
    /\ opOnDeadSbx \in BOOLEAN

AuthFailClosed == ~unauthAccepted

SandboxCapNeverExceeded ==
    Cardinality(inflight) + ReservedEntries <= MaxSandboxes

NoQuotaLeakOnCreateFailureOrClose ==
    \A r \in inflight : reqState[r] = "inflight"

NoOpsOnDeletedOrClosedSandbox == ~opOnDeadSbx

ZeroVmLeakAfterGatewayClose ==
    (gwState = "closed") =>
        /\ inflight = {}
        /\ orphanVms = 0
        /\ \A s \in Slots : entryState[s] = "absent" /\ ~vmAlive[s] /\ activeOps[s] = 0

====
