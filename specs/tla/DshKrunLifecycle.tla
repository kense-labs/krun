---- MODULE DshKrunLifecycle ----
\* sync: 5df80649a7ee6d9f1c590004fc08aab9d6efe28d
\* Promise:
\*   1. Single-flight FUSE mount dedup ensures at most one host WsIoLeaseServer token
\*      and at most one guest broker mount exist per workspace key under concurrent jobs.
\*   2. runtime.dispose() drains every in-flight mount and tears down every cached lease
\*      so zero host tokens or guest mounts leak once disposal completes.
\*   3. KrunShellExecutor firstCause (timeout / abort / kill) is immutable once triggered
\*      and mutually exclusive with normal completion.
\*   4. Any termination cause on an active running job delivers cancellation.
\*   5. Read-only sandbox keys never execute against a writable FUSE mount.
EXTENDS Naturals

CONSTANTS Jobs, Keys, RoKeys

\* anchor disposePc: integrations/deepseek-harness/src/runtime.mjs:141@5df80649a7ee6d9f1c590004fc08aab9d6efe28d
\* anchor mountStage: integrations/deepseek-harness/src/runtime.mjs:144@5df80649a7ee6d9f1c590004fc08aab9d6efe28d
\* anchor wsioLeases: integrations/deepseek-harness/src/runtime.mjs:350-352@5df80649a7ee6d9f1c590004fc08aab9d6efe28d
\* anchor brokerMounts: integrations/deepseek-harness/src/runtime.mjs:356-367@5df80649a7ee6d9f1c590004fc08aab9d6efe28d
\* anchor cached: integrations/deepseek-harness/src/runtime.mjs:143@5df80649a7ee6d9f1c590004fc08aab9d6efe28d
\* anchor mountWritable: integrations/deepseek-harness/src/runtime.mjs:336@5df80649a7ee6d9f1c590004fc08aab9d6efe28d
\* anchor jobPc: model-only — lifecycle program counter for KrunShellExecutor.execute()
\* anchor jobKey: model-only — (workspaceRoot, readOnly) lease key selected by a job
\* anchor firstCause: integrations/deepseek-harness/src/executor.mjs:208@5df80649a7ee6d9f1c590004fc08aab9d6efe28d
\* anchor firstCauseOverwritten: model-only — latches TRUE if a second cause ever overwrites firstCause
\* anchor cancelSent: integrations/deepseek-harness/src/executor.mjs:214@5df80649a7ee6d9f1c590004fc08aab9d6efe28d
\* anchor wroteReadOnly: model-only — latches TRUE if a read-only job runs on a writable mount
VARIABLES disposePc, mountStage, wsioLeases, brokerMounts, cached, mountWritable,
          jobPc, jobKey, firstCause, firstCauseOverwritten, cancelSent, wroteReadOnly

vars == <<disposePc, mountStage, wsioLeases, brokerMounts, cached, mountWritable,
          jobPc, jobKey, firstCause, firstCauseOverwritten, cancelSent, wroteReadOnly>>

Init ==
    /\ disposePc = "open"
    /\ mountStage = [k \in Keys |-> "idle"]
    /\ wsioLeases = [k \in Keys |-> 0]
    /\ brokerMounts = [k \in Keys |-> 0]
    /\ cached = {}
    /\ mountWritable = [k \in Keys |-> FALSE]
    /\ jobPc = [j \in Jobs |-> "init"]
    /\ jobKey = [j \in Jobs |-> "none"]
    /\ firstCause = [j \in Jobs |-> "none"]
    /\ firstCauseOverwritten = FALSE
    /\ cancelSent = [j \in Jobs |-> FALSE]
    /\ wroteReadOnly = FALSE

\* anchor JobStartPrepare: integrations/deepseek-harness/src/executor.mjs:188-267@5df80649a7ee6d9f1c590004fc08aab9d6efe28d
JobStartPrepare(j, k) ==
    /\ jobPc[j] = "init"
    /\ jobPc' = [jobPc EXCEPT ![j] = "preparing"]
    /\ jobKey' = [jobKey EXCEPT ![j] = k]
    /\ UNCHANGED <<disposePc, mountStage, wsioLeases, brokerMounts, cached, mountWritable,
                   firstCause, firstCauseOverwritten, cancelSent, wroteReadOnly>>

\* anchor MountStart: integrations/deepseek-harness/src/runtime.mjs:332-350@5df80649a7ee6d9f1c590004fc08aab9d6efe28d
MountStart(k) ==
    /\ disposePc = "open"
    /\ k \notin cached
    /\ mountStage[k] = "idle"
    /\ \E j \in Jobs : jobPc[j] = "preparing" /\ jobKey[j] = k
    /\ mountStage' = [mountStage EXCEPT ![k] = "wsio_added"]
    /\ wsioLeases' = [wsioLeases EXCEPT ![k] = @ + 1]
    /\ mountWritable' = [mountWritable EXCEPT ![k] = (k \notin RoKeys)]
    /\ UNCHANGED <<disposePc, brokerMounts, cached, jobPc, jobKey,
                   firstCause, firstCauseOverwritten, cancelSent, wroteReadOnly>>

\* anchor MountWorkspace: integrations/deepseek-harness/src/runtime.mjs:351-363@5df80649a7ee6d9f1c590004fc08aab9d6efe28d
MountWorkspace(k) ==
    /\ mountStage[k] = "wsio_added"
    /\ IF disposePc # "open"
       THEN /\ wsioLeases' = [wsioLeases EXCEPT ![k] = @ - 1]
            /\ brokerMounts' = brokerMounts
            /\ mountStage' = [mountStage EXCEPT ![k] = "idle"]
       ELSE /\ wsioLeases' = wsioLeases
            /\ brokerMounts' = [brokerMounts EXCEPT ![k] = @ + 1]
            /\ mountStage' = [mountStage EXCEPT ![k] = "mounted"]
    /\ UNCHANGED <<disposePc, cached, mountWritable, jobPc, jobKey,
                   firstCause, firstCauseOverwritten, cancelSent, wroteReadOnly>>

\* anchor MountCommitOrRollback: integrations/deepseek-harness/src/runtime.mjs:365-375@5df80649a7ee6d9f1c590004fc08aab9d6efe28d
MountCommitOrRollback(k) ==
    /\ mountStage[k] = "mounted"
    /\ IF disposePc # "open"
       THEN /\ brokerMounts' = [brokerMounts EXCEPT ![k] = @ - 1]
            /\ wsioLeases' = [wsioLeases EXCEPT ![k] = @ - 1]
            /\ cached' = cached
       ELSE /\ brokerMounts' = brokerMounts
            /\ wsioLeases' = wsioLeases
            /\ cached' = cached \cup {k}
    /\ mountStage' = [mountStage EXCEPT ![k] = "idle"]
    /\ UNCHANGED <<disposePc, mountWritable, jobPc, jobKey,
                   firstCause, firstCauseOverwritten, cancelSent, wroteReadOnly>>

\* anchor JobPrepareToRun: integrations/deepseek-harness/src/executor.mjs:252-275@5df80649a7ee6d9f1c590004fc08aab9d6efe28d
\* anchor JobPrepareToRun: integrations/deepseek-harness/src/executor.mjs:404-424@5df80649a7ee6d9f1c590004fc08aab9d6efe28d
JobPrepareToRun(j) ==
    /\ jobPc[j] = "preparing"
    /\ disposePc = "open"
    /\ jobKey[j] \in cached
    /\ firstCause[j] = "none"
    /\ jobPc' = [jobPc EXCEPT ![j] = "running"]
    /\ wroteReadOnly' = (wroteReadOnly \/ (jobKey[j] \in RoKeys /\ mountWritable[jobKey[j]]))
    /\ UNCHANGED <<disposePc, mountStage, wsioLeases, brokerMounts, cached, mountWritable,
                   jobKey, firstCause, firstCauseOverwritten, cancelSent>>

\* anchor JobPrepareAbortedOrDisposed: integrations/deepseek-harness/src/executor.mjs:269-289@5df80649a7ee6d9f1c590004fc08aab9d6efe28d
\* anchor JobPrepareAbortedOrDisposed: integrations/deepseek-harness/src/executor.mjs:360-378@5df80649a7ee6d9f1c590004fc08aab9d6efe28d
JobPrepareAbortedOrDisposed(j) ==
    /\ jobPc[j] = "preparing"
    /\ firstCause[j] # "none" \/ disposePc # "open"
    /\ jobPc' = [jobPc EXCEPT ![j] = "done_killed"]
    /\ UNCHANGED <<disposePc, mountStage, wsioLeases, brokerMounts, cached, mountWritable,
                   jobKey, firstCause, firstCauseOverwritten, cancelSent, wroteReadOnly>>

\* anchor JobTriggerCause: integrations/deepseek-harness/src/executor.mjs:211-228@5df80649a7ee6d9f1c590004fc08aab9d6efe28d
\* anchor JobTriggerCause: integrations/deepseek-harness/src/executor.mjs:309-341@5df80649a7ee6d9f1c590004fc08aab9d6efe28d
JobTriggerCause(j, c) ==
    /\ (   (jobPc[j] = "preparing" /\ c \in {"timeout", "abort"})
        \/ (jobPc[j] = "running"   /\ c \in {"timeout", "abort", "kill"}))
    /\ firstCause[j] = "none"
    /\ firstCauseOverwritten' = (firstCauseOverwritten \/ (firstCause[j] # "none"))
    /\ firstCause' = [firstCause EXCEPT ![j] = c]
    /\ cancelSent' = [cancelSent EXCEPT ![j] = TRUE]
    /\ UNCHANGED <<disposePc, mountStage, wsioLeases, brokerMounts, cached, mountWritable,
                   jobPc, jobKey, wroteReadOnly>>

\* anchor JobComplete: integrations/deepseek-harness/src/executor.mjs:425-454@5df80649a7ee6d9f1c590004fc08aab9d6efe28d
JobComplete(j) ==
    /\ jobPc[j] = "running"
    /\ jobPc' = [jobPc EXCEPT ![j] =
                   IF firstCause[j] = "none" /\ disposePc = "open"
                   THEN "done_ok"
                   ELSE "done_killed"]
    /\ UNCHANGED <<disposePc, mountStage, wsioLeases, brokerMounts, cached, mountWritable,
                   jobKey, firstCause, firstCauseOverwritten, cancelSent, wroteReadOnly>>

\* anchor DisposeStart: integrations/deepseek-harness/src/runtime.mjs:431-441@5df80649a7ee6d9f1c590004fc08aab9d6efe28d
DisposeStart ==
    /\ disposePc = "open"
    /\ disposePc' = "draining"
    /\ UNCHANGED <<mountStage, wsioLeases, brokerMounts, cached, mountWritable,
                   jobPc, jobKey, firstCause, firstCauseOverwritten, cancelSent, wroteReadOnly>>

\* anchor DisposeFinish: integrations/deepseek-harness/src/runtime.mjs:548-600
\* Models BOTH persistent teardown (explicit per-lease unmountWorkspace + shutdown) AND
\* ephemeral fast teardown (atomic VM shutdown destroying guest mounts + inline leases).
DisposeFinish ==
    /\ disposePc = "draining"
    /\ \A k \in Keys : mountStage[k] = "idle"
    /\ brokerMounts' = [k \in Keys |-> IF k \in cached THEN brokerMounts[k] - 1 ELSE brokerMounts[k]]
    /\ wsioLeases' = [k \in Keys |-> IF k \in cached THEN wsioLeases[k] - 1 ELSE wsioLeases[k]]
    /\ cached' = {}
    /\ disposePc' = "closed"
    /\ UNCHANGED <<mountStage, mountWritable, jobPc, jobKey,
                   firstCause, firstCauseOverwritten, cancelSent, wroteReadOnly>>

\* anchor Done: model-only — terminal stuttering step once runtime is disposed and every job settled
Done ==
    /\ disposePc = "closed"
    /\ \A j \in Jobs : jobPc[j] \in {"done_ok", "done_killed"}
    /\ UNCHANGED vars

Next ==
    \/ \E j \in Jobs, k \in Keys : JobStartPrepare(j, k)
    \/ \E k \in Keys : MountStart(k)
    \/ \E k \in Keys : MountWorkspace(k)
    \/ \E k \in Keys : MountCommitOrRollback(k)
    \/ \E j \in Jobs : JobPrepareToRun(j)
    \/ \E j \in Jobs : JobPrepareAbortedOrDisposed(j)
    \/ \E j \in Jobs, c \in {"timeout", "abort", "kill"} : JobTriggerCause(j, c)
    \/ \E j \in Jobs : JobComplete(j)
    \/ DisposeStart
    \/ DisposeFinish
    \/ Done

\* Invariant 1: At most one host WsIo lease token and one guest broker mount ever exist per key.
SingleFlightLeaseUnique ==
    \A k \in Keys : wsioLeases[k] <= 1 /\ brokerMounts[k] <= 1

\* Invariant 2: Once runtime.dispose() finishes, zero host tokens, guest mounts, cached leases, or in-flight mounts remain.
NoLeaseLeakAfterDispose ==
    disposePc = "closed" =>
        /\ cached = {}
        /\ \A k \in Keys : mountStage[k] = "idle" /\ wsioLeases[k] = 0 /\ brokerMounts[k] = 0

\* Invariant 3: firstCause is never overwritten once set, and a triggered termination cause never finishes as completed.
FirstCauseImmutableAndExclusive ==
    /\ ~firstCauseOverwritten
    /\ \A j \in Jobs : (firstCause[j] # "none") => (jobPc[j] # "done_ok")

\* Invariant 4: Any termination cause on an active running job delivers cancellation.
ActiveTerminationDeliversCancel ==
    \A j \in Jobs : (jobPc[j] = "running" /\ firstCause[j] # "none") => cancelSent[j]

\* Invariant 5: No job on a read-only workspace key ever runs against a writable mount.
ReadOnlyMountNeverWritable == ~wroteReadOnly

====
