---- MODULE SciPackOverlayLifecycle ----
\* sync: ea59833b5963a8912d0f8e8b2ce7509641e9432f
\* Promise:
\*   1. Kernel MS_BIND|MS_REMOUNT|MS_RDONLY locking guarantees no job can mutate /opt/krun/sci.
\*   2. Per-job private tmpfs(mode=1777) on /dev/shm isolates POSIX SharedMemory across concurrent
\*      jobs and guarantees uid=2000 writability for multiprocessing/joblib/DataLoader.
\*   3. build_merged_job_env always exports non-empty PATH (and /opt/krun/sci overlay env when
\*      the scientific pack is mounted) so CPython sys.executable never breaks after env_clear().
\*   4. Cgroup slot allocation & clamped BLAS/OpenMP thread budgets stay bounded and leak-free
\*      across normal exit, cancellation, and OOM kill.
EXTENDS Naturals

CONSTANTS Jobs, MaxSlots, MaxThreads

\* anchor sciPackMounted: integrations/deepseek-harness/src/runtime.mjs:255-272@ea59833b5963a8912d0f8e8b2ce7509641e9432f
\* anchor sciPackMutated: model-only — latches TRUE if any job mutates the read-only /opt/krun/sci pack
\* anchor slotsUsed: crates/krun-vm/src/broker.rs:1406@ea59833b5963a8912d0f8e8b2ce7509641e9432f
\* anchor jobPc: model-only — per-job lifecycle program counter inside broker_exec
\* anchor jobRoLocked: crates/krun-vm/src/broker.rs:2169-2185@ea59833b5963a8912d0f8e8b2ce7509641e9432f
\* anchor jobShm: crates/krun-vm/src/broker.rs:2216-2226@ea59833b5963a8912d0f8e8b2ce7509641e9432f
\* anchor jobShmWritable: crates/krun-vm/src/guest.rs:463@ea59833b5963a8912d0f8e8b2ce7509641e9432f
\* anchor jobHasPath: crates/krun-vm/src/broker.rs:704@ea59833b5963a8912d0f8e8b2ce7509641e9432f
\* anchor jobHasSciEnv: crates/krun-vm/src/broker.rs:2334@ea59833b5963a8912d0f8e8b2ce7509641e9432f
\* anchor jobThreads: crates/krun-vm/src/broker.rs:639@ea59833b5963a8912d0f8e8b2ce7509641e9432f
VARIABLES sciPackMounted, sciPackMutated, slotsUsed, jobPc, jobRoLocked,
          jobShm, jobShmWritable, jobHasPath, jobHasSciEnv, jobThreads

vars == <<sciPackMounted, sciPackMutated, slotsUsed, jobPc, jobRoLocked,
          jobShm, jobShmWritable, jobHasPath, jobHasSciEnv, jobThreads>>

AllDone == \A j \in Jobs : jobPc[j] = "done"

Init ==
    /\ sciPackMounted = FALSE
    /\ sciPackMutated = FALSE
    /\ slotsUsed = 0
    /\ jobPc = [j \in Jobs |-> "init"]
    /\ jobRoLocked = [j \in Jobs |-> FALSE]
    /\ jobShm = [j \in Jobs |-> "none"]
    /\ jobShmWritable = [j \in Jobs |-> FALSE]
    /\ jobHasPath = [j \in Jobs |-> FALSE]
    /\ jobHasSciEnv = [j \in Jobs |-> FALSE]
    /\ jobThreads = [j \in Jobs |-> 0]

\* anchor VmBootWithSciPack: integrations/deepseek-harness/src/runtime.mjs:255-296@ea59833b5963a8912d0f8e8b2ce7509641e9432f
VmBootWithSciPack ==
    /\ ~sciPackMounted
    /\ \A j \in Jobs : jobPc[j] = "init"
    /\ sciPackMounted' = TRUE
    /\ UNCHANGED <<sciPackMutated, slotsUsed, jobPc, jobRoLocked,
                   jobShm, jobShmWritable, jobHasPath, jobHasSciEnv, jobThreads>>

\* anchor JobAcquireSlot: crates/krun-vm/src/broker.rs:1446@ea59833b5963a8912d0f8e8b2ce7509641e9432f
JobAcquireSlot(j) ==
    /\ jobPc[j] = "init"
    /\ slotsUsed < MaxSlots
    /\ slotsUsed' = slotsUsed + 1
    /\ jobPc' = [jobPc EXCEPT ![j] = "slot_held"]
    /\ UNCHANGED <<sciPackMounted, sciPackMutated, jobRoLocked,
                   jobShm, jobShmWritable, jobHasPath, jobHasSciEnv, jobThreads>>

\* anchor JobIsolateMountsAndShm: crates/krun-vm/src/broker.rs:2169-2226@ea59833b5963a8912d0f8e8b2ce7509641e9432f
JobIsolateMountsAndShm(j) ==
    /\ jobPc[j] = "slot_held"
    /\ jobRoLocked' = [jobRoLocked EXCEPT ![j] = TRUE]
    /\ jobShm' = [jobShm EXCEPT ![j] = j]
    /\ jobShmWritable' = [jobShmWritable EXCEPT ![j] = TRUE]
    /\ jobPc' = [jobPc EXCEPT ![j] = "ns_isolated"]
    /\ UNCHANGED <<sciPackMounted, sciPackMutated, slotsUsed,
                   jobHasPath, jobHasSciEnv, jobThreads>>

\* anchor JobMergeSciEnv: crates/krun-vm/src/broker.rs:704-755@ea59833b5963a8912d0f8e8b2ce7509641e9432f
\* anchor JobMergeSciEnv: crates/krun-vm/src/broker.rs:2350@ea59833b5963a8912d0f8e8b2ce7509641e9432f
JobMergeSciEnv(j, t) ==
    /\ jobPc[j] = "ns_isolated"
    /\ t \in 1..MaxThreads
    /\ jobHasPath' = [jobHasPath EXCEPT ![j] = TRUE]
    /\ jobHasSciEnv' = [jobHasSciEnv EXCEPT ![j] = sciPackMounted]
    /\ jobThreads' = [jobThreads EXCEPT ![j] = t]
    /\ jobPc' = [jobPc EXCEPT ![j] = "env_ready"]
    /\ UNCHANGED <<sciPackMounted, sciPackMutated, slotsUsed, jobRoLocked,
                   jobShm, jobShmWritable>>

\* anchor JobSpawnAndRun: crates/krun-vm/src/broker.rs:2462@ea59833b5963a8912d0f8e8b2ce7509641e9432f
JobSpawnAndRun(j) ==
    /\ jobPc[j] = "env_ready"
    /\ jobPc' = [jobPc EXCEPT ![j] = "running"]
    /\ UNCHANGED <<sciPackMounted, sciPackMutated, slotsUsed, jobRoLocked,
                   jobShm, jobShmWritable, jobHasPath, jobHasSciEnv, jobThreads>>

\* anchor JobAttemptSciWrite: crates/krun-vm/src/broker.rs:2169-2185@ea59833b5963a8912d0f8e8b2ce7509641e9432f
JobAttemptSciWrite(j) ==
    /\ jobPc[j] = "running"
    /\ sciPackMounted
    /\ sciPackMutated' = (sciPackMutated \/ ~jobRoLocked[j])
    /\ UNCHANGED <<sciPackMounted, slotsUsed, jobPc, jobRoLocked,
                   jobShm, jobShmWritable, jobHasPath, jobHasSciEnv, jobThreads>>

\* anchor JobFinishOrOomKill: crates/krun-vm/src/broker.rs:1654@ea59833b5963a8912d0f8e8b2ce7509641e9432f
JobFinishOrOomKill(j) ==
    /\ jobPc[j] = "running"
    /\ slotsUsed' = slotsUsed - 1
    /\ jobShm' = [jobShm EXCEPT ![j] = "none"]
    /\ jobShmWritable' = [jobShmWritable EXCEPT ![j] = FALSE]
    /\ jobThreads' = [jobThreads EXCEPT ![j] = 0]
    /\ jobPc' = [jobPc EXCEPT ![j] = "done"]
    /\ UNCHANGED <<sciPackMounted, sciPackMutated, jobRoLocked,
                   jobHasPath, jobHasSciEnv>>

\* anchor Done: model-only — terminal stuttering step once all jobs have completed
Done ==
    /\ AllDone
    /\ UNCHANGED vars

Next ==
    \/ VmBootWithSciPack
    \/ \E j \in Jobs : JobAcquireSlot(j)
    \/ \E j \in Jobs : JobIsolateMountsAndShm(j)
    \/ \E j \in Jobs, t \in 1..MaxThreads : JobMergeSciEnv(j, t)
    \/ \E j \in Jobs : JobSpawnAndRun(j)
    \/ \E j \in Jobs : JobAttemptSciWrite(j)
    \/ \E j \in Jobs : JobFinishOrOomKill(j)
    \/ Done

\* Invariant 1: Immutable /opt/krun/sci pack can never be mutated by any job.
RoSciPackNeverMutated == ~sciPackMutated

\* Invariant 2: Concurrently running jobs never share the same /dev/shm tmpfs instance.
PrivateShmIsolatedAcrossJobs ==
    \A j1, j2 \in Jobs :
        (j1 # j2 /\ jobPc[j1] = "running" /\ jobPc[j2] = "running") =>
            (jobShm[j1] # jobShm[j2] /\ jobShm[j1] # "none")

\* Invariant 3: Every running job has writable mode=1777 /dev/shm.
ShmWritableForAllRunningJobs ==
    \A j \in Jobs : jobPc[j] = "running" => jobShmWritable[j]

\* Invariant 4: Every running job exports PATH (and sci overlay env when sci pack is mounted).
SciEnvPathAlwaysExported ==
    \A j \in Jobs : jobPc[j] = "running" =>
        (jobHasPath[j] /\ (sciPackMounted => jobHasSciEnv[j]))

\* Invariant 5: Cgroup slots & thread budgets stay bounded and reach 0 once all jobs complete.
CgroupSlotsAndThreadsConserved ==
    /\ slotsUsed <= MaxSlots
    /\ \A j \in Jobs : jobPc[j] = "running" => (jobThreads[j] >= 1 /\ jobThreads[j] <= MaxThreads)
    /\ AllDone => slotsUsed = 0

====
