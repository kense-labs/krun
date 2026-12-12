---- MODULE RootExt4OverlayLifecycle ----
\* sync: working-tree
\* Promise:
\*   1. Digest-keyed RO rootfs.ext4 template is built exclusively under flock and published
\*      atomically (rename + READY.ext4); no VM ever attaches an unready or partial image.
\*   2. RO rootfs.ext4 lowerdir is always mounted MS_RDONLY|MS_NOATIME (noload) and can never
\*      be mutated by any guest workload.
\*   3. Per-VM persistent root-upper.ext4 enforces exclusive LOCK_EX|LOCK_NB single-writer
\*      ownership across concurrent VMM boots and stop/start restarts.
\*   4. Every running guest completes pivot_root + MNT_DETACH of /.oldroot before serving execs.
\*   5. Clean persistent shutdown (stop_locked Request::Sync / broker libc::sync()) flushes
\*      dirty upperdir writes before releasing the exclusive flock.
EXTENDS Naturals

CONSTANTS Vms, MaxRestarts

\* anchor tmplLock: crates/krun-vm/src/native.rs (ensure_rootfs_template flock)
\* anchor tmplExt4State: crates/krun-vm/src/native.rs (rootfs.ext4.tmp -> rename -> READY.ext4)
\* anchor tmplExt4Mutated: model-only — latches TRUE if any running VM mutates RO rootfs.ext4
\* anchor upperLock: crates/krun-vm/src/native.rs (lock_ext4_exclusive LOCK_EX|LOCK_NB)
\* anchor vmPc: model-only — per-VM rootfs lifecycle stage
\* anchor vmLowerRo: crates/krun-vm/src/guest.rs (MS_RDONLY|MS_NOATIME noload on /run/.ro-root)
\* anchor vmOldRootDetached: crates/krun-vm/src/guest.rs (pivot_root + umount2 /.oldroot MNT_DETACH)
\* anchor upperDirty: model-only — TRUE while persistent root-upper.ext4 has unsynced writes
\* anchor upperCorrupted: model-only — latches TRUE on dual-writer or unsynced persistent stop
\* anchor restartsUsed: model-only — bounds stop->start cycles for finite state exploration
VARIABLES tmplLock, tmplExt4State, tmplExt4Mutated, upperLock, vmPc,
          vmLowerRo, vmOldRootDetached, upperDirty, upperCorrupted, restartsUsed

vars == <<tmplLock, tmplExt4State, tmplExt4Mutated, upperLock, vmPc,
          vmLowerRo, vmOldRootDetached, upperDirty, upperCorrupted, restartsUsed>>

ActiveStates == {"locked_upper", "running", "synced"}
AllStopped == \A v \in Vms : vmPc[v] = "stopped"

Init ==
    /\ tmplLock = "none"
    /\ tmplExt4State = "absent"
    /\ tmplExt4Mutated = FALSE
    /\ upperLock = "none"
    /\ vmPc = [v \in Vms |-> "init"]
    /\ vmLowerRo = [v \in Vms |-> FALSE]
    /\ vmOldRootDetached = [v \in Vms |-> FALSE]
    /\ upperDirty = FALSE
    /\ upperCorrupted = FALSE
    /\ restartsUsed = 0

\* anchor AcquireTemplateBuildLock: crates/krun-vm/src/native.rs (ensure_rootfs_template LOCK_EX)
AcquireTemplateBuildLock(v) ==
    /\ vmPc[v] = "init"
    /\ tmplLock = "none"
    /\ tmplExt4State = "absent"
    /\ tmplLock' = v
    /\ tmplExt4State' = "building"
    /\ vmPc' = [vmPc EXCEPT ![v] = "building_tmpl"]
    /\ UNCHANGED <<tmplExt4Mutated, upperLock, vmLowerRo, vmOldRootDetached,
                   upperDirty, upperCorrupted, restartsUsed>>

\* anchor PublishTemplateExt4: crates/krun-vm/src/native.rs (build_ro_root_ext4 + READY.ext4 rename)
PublishTemplateExt4(v) ==
    /\ vmPc[v] = "building_tmpl"
    /\ tmplLock = v
    /\ tmplExt4State = "building"
    /\ tmplExt4State' = "ready"
    /\ tmplLock' = "none"
    /\ vmPc' = [vmPc EXCEPT ![v] = "init"]
    /\ UNCHANGED <<tmplExt4Mutated, upperLock, vmLowerRo, vmOldRootDetached,
                   upperDirty, upperCorrupted, restartsUsed>>

\* anchor BootAcquireUpperLock: crates/krun-vm/src/native.rs (boot_inner lock_ext4_exclusive)
BootAcquireUpperLock(v) ==
    /\ vmPc[v] = "init"
    /\ tmplExt4State = "ready"
    /\ upperLock = "none"
    /\ upperLock' = v
    /\ vmPc' = [vmPc EXCEPT ![v] = "locked_upper"]
    /\ UNCHANGED <<tmplLock, tmplExt4State, tmplExt4Mutated, vmLowerRo, vmOldRootDetached,
                   upperDirty, upperCorrupted, restartsUsed>>

\* anchor GuestMountRootOverlayAndPivot: crates/krun-vm/src/guest.rs (mount_root_overlay_if_requested)
GuestMountRootOverlayAndPivot(v) ==
    /\ vmPc[v] = "locked_upper"
    /\ upperLock = v
    /\ vmLowerRo' = [vmLowerRo EXCEPT ![v] = TRUE]
    /\ vmOldRootDetached' = [vmOldRootDetached EXCEPT ![v] = TRUE]
    /\ vmPc' = [vmPc EXCEPT ![v] = "running"]
    /\ UNCHANGED <<tmplLock, tmplExt4State, tmplExt4Mutated, upperLock,
                   upperDirty, upperCorrupted, restartsUsed>>

\* anchor GuestWriteRootfs: model-only — guest writes to overlayfs (copy-up to upperdir)
GuestWriteRootfs(v) ==
    /\ vmPc[v] = "running"
    /\ upperDirty' = TRUE
    /\ tmplExt4Mutated' = (tmplExt4Mutated \/ ~vmLowerRo[v])
    /\ upperCorrupted' = (upperCorrupted \/ (\E w \in Vms : w # v /\ vmPc[w] \in ActiveStates))
    /\ UNCHANGED <<tmplLock, tmplExt4State, upperLock, vmPc,
                   vmLowerRo, vmOldRootDetached, restartsUsed>>

\* anchor GuestSyncBeforeStop: crates/krun-vm/src/native.rs (stop_locked sync_guest) & broker.rs (libc::sync)
GuestSyncBeforeStop(v) ==
    /\ vmPc[v] = "running"
    /\ upperDirty' = FALSE
    /\ vmPc' = [vmPc EXCEPT ![v] = "synced"]
    /\ UNCHANGED <<tmplLock, tmplExt4State, tmplExt4Mutated, upperLock,
                   vmLowerRo, vmOldRootDetached, upperCorrupted, restartsUsed>>

\* anchor VmStopAndReleaseLock: crates/krun-vm/src/native.rs (boot_inner drop _root_upper_lock)
VmStopAndReleaseLock(v) ==
    /\ vmPc[v] = "synced"
    /\ upperLock = v
    /\ upperCorrupted' = (upperCorrupted \/ upperDirty)
    /\ upperLock' = "none"
    /\ vmLowerRo' = [vmLowerRo EXCEPT ![v] = FALSE]
    /\ vmOldRootDetached' = [vmOldRootDetached EXCEPT ![v] = FALSE]
    /\ vmPc' = [vmPc EXCEPT ![v] = "stopped"]
    /\ UNCHANGED <<tmplLock, tmplExt4State, tmplExt4Mutated, upperDirty, restartsUsed>>

\* anchor VmRestart: crates/krun-vm/src/native.rs (persistent machine start after stop)
VmRestart(v) ==
    /\ vmPc[v] = "stopped"
    /\ restartsUsed < MaxRestarts
    /\ restartsUsed' = restartsUsed + 1
    /\ vmPc' = [vmPc EXCEPT ![v] = "init"]
    /\ UNCHANGED <<tmplLock, tmplExt4State, tmplExt4Mutated, upperLock,
                   vmLowerRo, vmOldRootDetached, upperDirty, upperCorrupted>>

\* anchor Done: model-only — terminal stuttering step after all VMs stopped and restarts exhausted
Done ==
    /\ AllStopped
    /\ restartsUsed = MaxRestarts
    /\ UNCHANGED vars

Next ==
    \/ \E v \in Vms : AcquireTemplateBuildLock(v)
    \/ \E v \in Vms : PublishTemplateExt4(v)
    \/ \E v \in Vms : BootAcquireUpperLock(v)
    \/ \E v \in Vms : GuestMountRootOverlayAndPivot(v)
    \/ \E v \in Vms : GuestWriteRootfs(v)
    \/ \E v \in Vms : GuestSyncBeforeStop(v)
    \/ \E v \in Vms : VmStopAndReleaseLock(v)
    \/ \E v \in Vms : VmRestart(v)
    \/ Done

\* Invariant 1: No VM ever attaches or runs against an unready rootfs.ext4 template.
TemplateExt4NeverReadUnready ==
    \A v \in Vms : vmPc[v] \in ActiveStates => tmplExt4State = "ready"

\* Invariant 2: Read-only rootfs.ext4 lowerdir can never be mutated.
RoTemplateNeverMutated == ~tmplExt4Mutated

\* Invariant 3: At most one VM can ever hold RW ownership of persistent root-upper.ext4.
UpperExt4SingleWriter ==
    /\ \A v1, v2 \in Vms : (v1 # v2 /\ vmPc[v1] \in ActiveStates /\ vmPc[v2] \in ActiveStates) => FALSE
    /\ ~upperCorrupted

\* Invariant 4: Every running VM has RO lowerdir, detached /.oldroot, and exclusive upper lock.
RunningVmAlwaysPivotedAndRoLower ==
    \A v \in Vms : vmPc[v] = "running" =>
        (vmLowerRo[v] /\ vmOldRootDetached[v] /\ upperLock = v)

\* Invariant 5: Once all VMs are stopped, upperdir is synced and all host locks are released.
StoppedVmAlwaysSyncedAndUnlocked ==
    AllStopped => (~upperDirty /\ upperLock = "none" /\ tmplLock = "none" /\ ~upperCorrupted)

====
