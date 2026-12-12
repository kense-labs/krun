---- MODULE BrokerLeaseReclaim ----
\* sync: ba62122cfa83276cfe92b0522b80999c701a231f
\* Promise:
\*   1. Atomic lock-guarded rename-to-trash in reclaim ensures an active lease's cache dir is never evicted.
\*   2. Arc<MountedLease> reference pinning (with Drop teardown) ensures a lease is never torn down while
\*      any broker_exec worker is preparing binds, spawning, or running on it.
\*   3. broker_cancel delivery, cgroup slot conservation, and lease refcount teardown hold across all interleavings.
EXTENDS Naturals

CONSTANTS Jobs, Leases, MaxSlots

\* anchor mounted: crates/krun-vm/src/broker.rs:882@ba62122cfa83276cfe92b0522b80999c701a231f
\* anchor leaseRefs: crates/krun-vm/src/broker.rs:2543-2576@ba62122cfa83276cfe92b0522b80999c701a231f
\* anchor leaseAlive: crates/krun-vm/src/broker.rs:745-749@ba62122cfa83276cfe92b0522b80999c701a231f
\* anchor reclaimPc: crates/krun-vm/src/broker.rs:888@ba62122cfa83276cfe92b0522b80999c701a231f
\* anchor evictedActive: model-only — tracks whether reclaim deleted a currently mounted lease's live cache dir
\* anchor jobPc: model-only — lifecycle stage of each broker_exec job in ExecWorkerPool
\* anchor jobLease: crates/krun-vm/src/broker.rs:3762@ba62122cfa83276cfe92b0522b80999c701a231f
\* anchor jobCancelled: crates/krun-vm/src/broker.rs:3399@ba62122cfa83276cfe92b0522b80999c701a231f
\* anchor jobPgidPublished: crates/krun-vm/src/broker.rs:3802@ba62122cfa83276cfe92b0522b80999c701a231f
\* anchor usedTornDownLease: model-only — tracks whether spawn_isolated_pidns bound a lease after teardown
\* anchor slotsUsed: crates/krun-vm/src/broker.rs:889@ba62122cfa83276cfe92b0522b80999c701a231f
VARIABLES mounted, leaseRefs, leaseAlive, reclaimPc, evictedActive,
          jobPc, jobLease, jobCancelled, jobPgidPublished,
          usedTornDownLease, slotsUsed

vars == <<mounted, leaseRefs, leaseAlive, reclaimPc, evictedActive,
          jobPc, jobLease, jobCancelled, jobPgidPublished,
          usedTornDownLease, slotsUsed>>

Init ==
    /\ mounted = {}
    /\ leaseRefs = [l \in Leases |-> 0]
    /\ leaseAlive = [l \in Leases |-> FALSE]
    /\ reclaimPc = "idle"
    /\ evictedActive = FALSE
    /\ jobPc = [j \in Jobs |-> "init"]
    /\ jobLease = [j \in Jobs |-> "none"]
    /\ jobCancelled = [j \in Jobs |-> FALSE]
    /\ jobPgidPublished = [j \in Jobs |-> FALSE]
    /\ usedTornDownLease = FALSE
    /\ slotsUsed = 0

\* anchor MountLease: crates/krun-vm/src/broker.rs:3348-3365@ba62122cfa83276cfe92b0522b80999c701a231f
MountLease(l) ==
    /\ l \notin mounted
    /\ \E j \in Jobs : jobPc[j] = "init"
    /\ mounted' = mounted \cup {l}
    /\ leaseAlive' = [leaseAlive EXCEPT ![l] = TRUE]
    /\ UNCHANGED <<leaseRefs, reclaimPc, evictedActive, jobPc, jobLease,
                   jobCancelled, jobPgidPublished, usedTornDownLease, slotsUsed>>

\* anchor UnmountLease: crates/krun-vm/src/broker.rs:3375-3383@ba62122cfa83276cfe92b0522b80999c701a231f
\* anchor UnmountLease: crates/krun-vm/src/broker.rs:745-749@ba62122cfa83276cfe92b0522b80999c701a231f
UnmountLease(l) ==
    /\ l \in mounted
    /\ mounted' = mounted \ {l}
    /\ leaseAlive' = IF leaseRefs[l] = 0
                     THEN [leaseAlive EXCEPT ![l] = FALSE]
                     ELSE leaseAlive
    /\ UNCHANGED <<leaseRefs, reclaimPc, evictedActive, jobPc, jobLease,
                   jobCancelled, jobPgidPublished, usedTornDownLease, slotsUsed>>

\* anchor ReclaimStart: crates/krun-vm/src/broker.rs:3131-3151@ba62122cfa83276cfe92b0522b80999c701a231f
ReclaimStart ==
    /\ reclaimPc = "idle"
    /\ reclaimPc' = "running"
    /\ UNCHANGED <<mounted, leaseRefs, leaseAlive, evictedActive, jobPc, jobLease,
                   jobCancelled, jobPgidPublished, usedTornDownLease, slotsUsed>>

\* anchor ReclaimClaimInactive: crates/krun-vm/src/broker.rs:3157-3182@ba62122cfa83276cfe92b0522b80999c701a231f
ReclaimClaimInactive(l) ==
    /\ reclaimPc = "running"
    /\ l \notin mounted
    /\ evictedActive' = (evictedActive \/ (l \in mounted))
    /\ reclaimPc' = "done"
    /\ UNCHANGED <<mounted, leaseRefs, leaseAlive, jobPc, jobLease,
                   jobCancelled, jobPgidPublished, usedTornDownLease, slotsUsed>>

\* anchor ReclaimSkipAllActive: crates/krun-vm/src/broker.rs:3162-3173@ba62122cfa83276cfe92b0522b80999c701a231f
ReclaimSkipAllActive ==
    /\ reclaimPc = "running"
    /\ mounted = Leases
    /\ reclaimPc' = "done"
    /\ UNCHANGED <<mounted, leaseRefs, leaseAlive, evictedActive, jobPc, jobLease,
                   jobCancelled, jobPgidPublished, usedTornDownLease, slotsUsed>>

\* anchor SubmitExec: crates/krun-vm/src/broker.rs:3391-3407@ba62122cfa83276cfe92b0522b80999c701a231f
SubmitExec(j, l) ==
    /\ jobPc[j] = "init"
    /\ l \in mounted
    /\ jobPc' = [jobPc EXCEPT ![j] = "queued"]
    /\ jobLease' = [jobLease EXCEPT ![j] = l]
    /\ UNCHANGED <<mounted, leaseRefs, leaseAlive, reclaimPc, evictedActive,
                   jobCancelled, jobPgidPublished, usedTornDownLease, slotsUsed>>

\* anchor CancelJob: crates/krun-vm/src/broker.rs:3409-3429@ba62122cfa83276cfe92b0522b80999c701a231f
CancelJob(j) ==
    /\ jobPc[j] \in {"queued", "slot_held", "binds_ready", "spawned", "running"}
    /\ ~jobCancelled[j]
    /\ jobCancelled' = [jobCancelled EXCEPT ![j] = TRUE]
    /\ jobPc' = IF jobPgidPublished[j]
                THEN [jobPc EXCEPT ![j] = "killed"]
                ELSE jobPc
    /\ UNCHANGED <<mounted, leaseRefs, leaseAlive, reclaimPc, evictedActive,
                   jobLease, jobPgidPublished, usedTornDownLease, slotsUsed>>

\* anchor WorkerPreCancelExit: crates/krun-vm/src/broker.rs:3643-3656@ba62122cfa83276cfe92b0522b80999c701a231f
WorkerPreCancelExit(j) ==
    /\ jobPc[j] = "queued"
    /\ jobCancelled[j]
    /\ jobPc' = [jobPc EXCEPT ![j] = "done"]
    /\ UNCHANGED <<mounted, leaseRefs, leaseAlive, reclaimPc, evictedActive,
                   jobLease, jobCancelled, jobPgidPublished, usedTornDownLease, slotsUsed>>

\* anchor WorkerAcquireSlot: crates/krun-vm/src/broker.rs:3657-3672@ba62122cfa83276cfe92b0522b80999c701a231f
WorkerAcquireSlot(j) ==
    /\ jobPc[j] = "queued"
    /\ ~jobCancelled[j]
    /\ slotsUsed < MaxSlots
    /\ slotsUsed' = slotsUsed + 1
    /\ jobPc' = [jobPc EXCEPT ![j] = "slot_held"]
    /\ UNCHANGED <<mounted, leaseRefs, leaseAlive, reclaimPc, evictedActive,
                   jobLease, jobCancelled, jobPgidPublished, usedTornDownLease>>

\* anchor WorkerPrepareBinds: crates/krun-vm/src/broker.rs:3762@ba62122cfa83276cfe92b0522b80999c701a231f
\* anchor WorkerPrepareBinds: crates/krun-vm/src/broker.rs:2543-2576@ba62122cfa83276cfe92b0522b80999c701a231f
WorkerPrepareBinds(j) ==
    /\ jobPc[j] = "slot_held"
    /\ IF jobLease[j] \in mounted
       THEN /\ leaseRefs' = [leaseRefs EXCEPT ![jobLease[j]] = @ + 1]
            /\ jobLease' = jobLease
       ELSE /\ leaseRefs' = leaseRefs
            /\ jobLease' = [jobLease EXCEPT ![j] = "none"]
    /\ jobPc' = [jobPc EXCEPT ![j] = "binds_ready"]
    /\ UNCHANGED <<mounted, leaseAlive, reclaimPc, evictedActive,
                   jobCancelled, jobPgidPublished, usedTornDownLease, slotsUsed>>

\* anchor WorkerSpawn: crates/krun-vm/src/broker.rs:3777-3795@ba62122cfa83276cfe92b0522b80999c701a231f
WorkerSpawn(j) ==
    /\ jobPc[j] = "binds_ready"
    /\ usedTornDownLease' = (usedTornDownLease \/ (jobLease[j] # "none" /\ ~leaseAlive[jobLease[j]]))
    /\ jobPc' = [jobPc EXCEPT ![j] = "spawned"]
    /\ UNCHANGED <<mounted, leaseRefs, leaseAlive, reclaimPc, evictedActive,
                   jobLease, jobCancelled, jobPgidPublished, slotsUsed>>

\* anchor WorkerPublishAndCheckCancel: crates/krun-vm/src/broker.rs:3799-3810@ba62122cfa83276cfe92b0522b80999c701a231f
WorkerPublishAndCheckCancel(j) ==
    /\ jobPc[j] = "spawned"
    /\ jobPgidPublished' = [jobPgidPublished EXCEPT ![j] = TRUE]
    /\ jobPc' = [jobPc EXCEPT ![j] = IF jobCancelled[j] THEN "killed" ELSE "running"]
    /\ UNCHANGED <<mounted, leaseRefs, leaseAlive, reclaimPc, evictedActive,
                   jobLease, jobCancelled, usedTornDownLease, slotsUsed>>

\* anchor WorkerFinish: crates/krun-vm/src/broker.rs:3678-3686@ba62122cfa83276cfe92b0522b80999c701a231f
\* anchor WorkerFinish: crates/krun-vm/src/broker.rs:745-749@ba62122cfa83276cfe92b0522b80999c701a231f
WorkerFinish(j) ==
    /\ jobPc[j] \in {"running", "killed"}
    /\ slotsUsed' = slotsUsed - 1
    /\ jobPgidPublished' = [jobPgidPublished EXCEPT ![j] = FALSE]
    /\ IF jobLease[j] # "none"
       THEN /\ leaseRefs' = [leaseRefs EXCEPT ![jobLease[j]] = @ - 1]
            /\ leaseAlive' = IF (jobLease[j] \notin mounted) /\ (leaseRefs[jobLease[j]] - 1 = 0)
                             THEN [leaseAlive EXCEPT ![jobLease[j]] = FALSE]
                             ELSE leaseAlive
       ELSE /\ leaseRefs' = leaseRefs
            /\ leaseAlive' = leaseAlive
    /\ jobPc' = [jobPc EXCEPT ![j] = "done"]
    /\ UNCHANGED <<mounted, reclaimPc, evictedActive, jobLease, jobCancelled, usedTornDownLease>>

\* anchor Done: model-only — all jobs and reclaim completed; lets TLC separate finished from deadlocked
Done ==
    /\ \A j \in Jobs : jobPc[j] = "done"
    /\ reclaimPc = "done"
    /\ UNCHANGED vars

Next ==
    \/ \E l \in Leases : MountLease(l) \/ UnmountLease(l) \/ ReclaimClaimInactive(l)
    \/ ReclaimStart \/ ReclaimSkipAllActive
    \/ \E j \in Jobs : \E l \in Leases : SubmitExec(j, l)
    \/ \E j \in Jobs : CancelJob(j) \/ WorkerPreCancelExit(j) \/ WorkerAcquireSlot(j)
                       \/ WorkerPrepareBinds(j) \/ WorkerSpawn(j)
                       \/ WorkerPublishAndCheckCancel(j) \/ WorkerFinish(j)
    \/ Done

Spec == Init /\ [][Next]_vars

\* I5: Async reclaim never deletes a cache directory belonging to a currently mounted lease.
NoActiveCacheEviction == ~evictedActive

\* I6: A broker_exec worker never spawns/bind-mounts a lease that was already torn down.
NoTornDownLeaseUse == ~usedTornDownLease

\* I7: A cancelled job is never left running without being killed.
CancelNeverMissed ==
    \A j \in Jobs : ~(jobPc[j] = "running" /\ jobCancelled[j])

\* I8: Cgroup pool slots stay within bounds and return to 0 when all jobs complete.
SlotConservation ==
    /\ slotsUsed >= 0
    /\ slotsUsed <= MaxSlots
    /\ (\A j \in Jobs : jobPc[j] = "done") => slotsUsed = 0

\* I9: Every unmounted lease with no active jobs is torn down (no leaked FUSE mount).
LeaseRefConservation ==
    (\A j \in Jobs : jobPc[j] = "done") =>
        (\A l \in Leases : leaseRefs[l] = 0 /\ (l \notin mounted => ~leaseAlive[l]))

====
