---- MODULE FuseBulkBarrier ----
\* sync: ba62122cfa83276cfe92b0522b80999c701a231f
\* Promise: FUSE-over-vsock 4-thread bulk flow-control barrier never permits simultaneous
\* bulk reads and bulk writes, never leaks inflight/waiting counters or reply slots, and
\* never deadlocks even when TX writes fail or the RX receiver thread crashes.
EXTENDS Naturals

CONSTANTS Readers, Writers

Actors == Readers \cup Writers

\* anchor inflightReads: crates/krun-vm/src/workspace_mount.rs:263@ba62122cfa83276cfe92b0522b80999c701a231f
\* anchor inflightWrites: crates/krun-vm/src/workspace_mount.rs:264@ba62122cfa83276cfe92b0522b80999c701a231f
\* anchor waitingWrites: crates/krun-vm/src/workspace_mount.rs:265@ba62122cfa83276cfe92b0522b80999c701a231f
\* anchor slots: crates/krun-vm/src/workspace_mount.rs:262@ba62122cfa83276cfe92b0522b80999c701a231f
\* anchor dead: crates/krun-vm/src/workspace_mount.rs:266@ba62122cfa83276cfe92b0522b80999c701a231f
\* anchor pc: model-only — execution step of each concurrent FUSE worker thread
VARIABLES inflightReads, inflightWrites, waitingWrites, slots, dead, pc

vars == <<inflightReads, inflightWrites, waitingWrites, slots, dead, pc>>

Init ==
    /\ inflightReads = 0
    /\ inflightWrites = 0
    /\ waitingWrites = 0
    /\ slots = [a \in Actors |-> "none"]
    /\ dead = FALSE
    /\ pc = [a \in Actors |-> "init"]

\* anchor ReaderAcquire: crates/krun-vm/src/workspace_mount.rs:519-552@ba62122cfa83276cfe92b0522b80999c701a231f
ReaderAcquire(r) ==
    /\ pc[r] = "init"
    /\ ~dead
    /\ inflightWrites = 0
    /\ waitingWrites = 0
    /\ inflightReads' = inflightReads + 1
    /\ slots' = [slots EXCEPT ![r] = "pending"]
    /\ pc' = [pc EXCEPT ![r] = "tx"]
    /\ UNCHANGED <<inflightWrites, waitingWrites, dead>>

\* anchor ReaderAcquireDead: crates/krun-vm/src/workspace_mount.rs:523-525@ba62122cfa83276cfe92b0522b80999c701a231f
ReaderAcquireDead(r) ==
    /\ pc[r] = "init"
    /\ dead
    /\ pc' = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<inflightReads, inflightWrites, waitingWrites, slots, dead>>

\* anchor WriterWait: crates/krun-vm/src/workspace_mount.rs:529-535@ba62122cfa83276cfe92b0522b80999c701a231f
WriterWait(w) ==
    /\ pc[w] = "init"
    /\ ~dead
    /\ inflightReads > 0
    /\ waitingWrites' = waitingWrites + 1
    /\ pc' = [pc EXCEPT ![w] = "wait"]
    /\ UNCHANGED <<inflightReads, inflightWrites, slots, dead>>

\* anchor WriterAcquireImmediate: crates/krun-vm/src/workspace_mount.rs:529-552@ba62122cfa83276cfe92b0522b80999c701a231f
WriterAcquireImmediate(w) ==
    /\ pc[w] = "init"
    /\ ~dead
    /\ inflightReads = 0
    /\ inflightWrites' = inflightWrites + 1
    /\ slots' = [slots EXCEPT ![w] = "pending"]
    /\ pc' = [pc EXCEPT ![w] = "tx"]
    /\ UNCHANGED <<inflightReads, waitingWrites, dead>>

\* anchor WriterAcquireDeadInit: crates/krun-vm/src/workspace_mount.rs:529-540@ba62122cfa83276cfe92b0522b80999c701a231f
WriterAcquireDeadInit(w) ==
    /\ pc[w] = "init"
    /\ dead
    /\ pc' = [pc EXCEPT ![w] = "done"]
    /\ UNCHANGED <<inflightReads, inflightWrites, waitingWrites, slots, dead>>

\* anchor WriterWakeAcquire: crates/krun-vm/src/workspace_mount.rs:530-552@ba62122cfa83276cfe92b0522b80999c701a231f
WriterWakeAcquire(w) ==
    /\ pc[w] = "wait"
    /\ ~dead
    /\ inflightReads = 0
    /\ waitingWrites' = waitingWrites - 1
    /\ inflightWrites' = inflightWrites + 1
    /\ slots' = [slots EXCEPT ![w] = "pending"]
    /\ pc' = [pc EXCEPT ![w] = "tx"]
    /\ UNCHANGED <<inflightReads, dead>>

\* anchor WriterWakeDead: crates/krun-vm/src/workspace_mount.rs:536-540@ba62122cfa83276cfe92b0522b80999c701a231f
WriterWakeDead(w) ==
    /\ pc[w] = "wait"
    /\ dead
    /\ waitingWrites' = waitingWrites - 1
    /\ pc' = [pc EXCEPT ![w] = "done"]
    /\ UNCHANGED <<inflightReads, inflightWrites, slots, dead>>

\* anchor TxSendOk: crates/krun-vm/src/workspace_mount.rs:563-569@ba62122cfa83276cfe92b0522b80999c701a231f
\* anchor TxSendOk: crates/krun-vm/src/workspace_mount.rs:592-598@ba62122cfa83276cfe92b0522b80999c701a231f
TxSendOk(a) ==
    /\ pc[a] = "tx"
    /\ pc' = [pc EXCEPT ![a] = "wait_reply"]
    /\ UNCHANGED <<inflightReads, inflightWrites, waitingWrites, slots, dead>>

\* anchor TxSendFail: crates/krun-vm/src/workspace_mount.rs:565-568@ba62122cfa83276cfe92b0522b80999c701a231f
\* anchor TxSendFail: crates/krun-vm/src/workspace_mount.rs:594-597@ba62122cfa83276cfe92b0522b80999c701a231f
\* anchor TxSendFail: crates/krun-vm/src/workspace_mount.rs:280-291@ba62122cfa83276cfe92b0522b80999c701a231f
TxSendFail(a) ==
    /\ pc[a] = "tx"
    /\ slots' = [slots EXCEPT ![a] = "none"]
    /\ inflightReads' = IF a \in Readers THEN inflightReads - 1 ELSE inflightReads
    /\ inflightWrites' = IF a \in Writers THEN inflightWrites - 1 ELSE inflightWrites
    /\ pc' = [pc EXCEPT ![a] = "done"]
    /\ UNCHANGED <<waitingWrites, dead>>

\* anchor RxDeliver: crates/krun-vm/src/workspace_mount.rs:345-353@ba62122cfa83276cfe92b0522b80999c701a231f
RxDeliver(a) ==
    /\ ~dead
    /\ pc[a] = "wait_reply"
    /\ slots[a] = "pending"
    /\ slots' = [slots EXCEPT ![a] = "replied"]
    /\ UNCHANGED <<inflightReads, inflightWrites, waitingWrites, dead, pc>>

\* anchor RxCrash: crates/krun-vm/src/workspace_mount.rs:431-435@ba62122cfa83276cfe92b0522b80999c701a231f
RxCrash ==
    /\ ~dead
    /\ dead' = TRUE
    /\ UNCHANGED <<inflightReads, inflightWrites, waitingWrites, slots, pc>>

\* anchor WorkerCompleteOk: crates/krun-vm/src/workspace_mount.rs:467-469@ba62122cfa83276cfe92b0522b80999c701a231f
\* anchor WorkerCompleteOk: crates/krun-vm/src/workspace_mount.rs:280-291@ba62122cfa83276cfe92b0522b80999c701a231f
WorkerCompleteOk(a) ==
    /\ pc[a] = "wait_reply"
    /\ slots[a] = "replied"
    /\ slots' = [slots EXCEPT ![a] = "none"]
    /\ inflightReads' = IF a \in Readers THEN inflightReads - 1 ELSE inflightReads
    /\ inflightWrites' = IF a \in Writers THEN inflightWrites - 1 ELSE inflightWrites
    /\ pc' = [pc EXCEPT ![a] = "done"]
    /\ UNCHANGED <<waitingWrites, dead>>

\* anchor WorkerCompleteDead: crates/krun-vm/src/workspace_mount.rs:470-473@ba62122cfa83276cfe92b0522b80999c701a231f
\* anchor WorkerCompleteDead: crates/krun-vm/src/workspace_mount.rs:280-291@ba62122cfa83276cfe92b0522b80999c701a231f
WorkerCompleteDead(a) ==
    /\ pc[a] = "wait_reply"
    /\ slots[a] = "pending"
    /\ dead
    /\ slots' = [slots EXCEPT ![a] = "none"]
    /\ inflightReads' = IF a \in Readers THEN inflightReads - 1 ELSE inflightReads
    /\ inflightWrites' = IF a \in Writers THEN inflightWrites - 1 ELSE inflightWrites
    /\ pc' = [pc EXCEPT ![a] = "done"]
    /\ UNCHANGED <<waitingWrites, dead>>

\* anchor Done: model-only — all workers terminated; lets TLC separate finished from deadlocked
Done ==
    /\ \A a \in Actors : pc[a] = "done"
    /\ UNCHANGED vars

Next ==
    \/ \E r \in Readers : ReaderAcquire(r) \/ ReaderAcquireDead(r)
    \/ \E w \in Writers : WriterWait(w) \/ WriterAcquireImmediate(w)
                          \/ WriterAcquireDeadInit(w) \/ WriterWakeAcquire(w) \/ WriterWakeDead(w)
    \/ \E a \in Actors : TxSendOk(a) \/ TxSendFail(a) \/ RxDeliver(a)
                         \/ WorkerCompleteOk(a) \/ WorkerCompleteDead(a)
    \/ RxCrash
    \/ Done

Spec == Init /\ [][Next]_vars

\* I1: Bulk reads and bulk writes are never in flight simultaneously.
MutualExclusion ==
    inflightReads = 0 \/ inflightWrites = 0

\* I2: Once all workers finish, every inflight and waiting counter returns cleanly to zero.
NoCounterLeak ==
    (\A a \in Actors : pc[a] = "done") =>
        (inflightReads = 0 /\ inflightWrites = 0 /\ waitingWrites = 0)

\* I3: Once all workers finish, no request ID remains stranded in PendingReplies.slots.
NoSlotLeak ==
    (\A a \in Actors : pc[a] = "done") =>
        (\A a \in Actors : slots[a] = "none")

====
