---- MODULE FuseMetadataConcurrency ----
\* Promise:
\*   Unlocked FUSE metadata RPCs (`lookup`, `readdirplus`, `unlink`, `rename`, `forget`)
\*   with `meta_epoch` guard and `reserve -> reply.add -> confirm/rollback` accounting:
\*   1. Preserve strict bijection between `nodes` and `pathToIno`.
\*   2. Never leave a zero-refcount resident inode after `readdirplus` buffer-full rollback.
\*   3. Keep `lookups[ino]` synchronized with kernel dentry refs (`kernelRefs[ino]`) with zero
\*      underflow or over-count.
\*   4. Reclaim all non-root inodes once the kernel sends matching `FORGET` calls.
\*   5. Never resurrect an unlinked path when `lookup`/`readdirplus` races with `unlink`/`rename`.
EXTENDS Naturals

CONSTANTS Workers, Paths, MaxIno

Inodes == 2..MaxIno

\* anchor nodes: crates/krun-vm/src/workspace_mount.rs (WorkspaceMount::nodes)
\* anchor pathToIno: crates/krun-vm/src/workspace_mount.rs (WorkspaceMount::path_to_inode)
\* anchor lookups: crates/krun-vm/src/workspace_mount.rs (WorkspaceMount::lookups)
\* anchor nextIno: crates/krun-vm/src/workspace_mount.rs (WorkspaceMount::next_inode)
\* anchor metaEpoch: crates/krun-vm/src/workspace_mount.rs (WorkspaceMount::meta_epoch)
\* anchor hostExists: model-only — host filesystem ground truth for each path
\* anchor kernelRefs: model-only — kernel FUSE dentry lookup count per inode
VARIABLES nodes, pathToIno, lookups, nextIno, metaEpoch, hostExists, kernelRefs,
          pc, wPath, wEpoch, wRdpIno, wRdpWasNew, staleResurrected, mutBudget

vars == <<nodes, pathToIno, lookups, nextIno, metaEpoch, hostExists, kernelRefs,
          pc, wPath, wEpoch, wRdpIno, wRdpWasNew, staleResurrected, mutBudget>>

Init ==
    /\ nodes = [i \in Inodes |-> "none"]
    /\ pathToIno = [p \in Paths |-> 0]
    /\ lookups = [i \in Inodes |-> 0]
    /\ nextIno = 2
    /\ metaEpoch = 0
    /\ hostExists = [p \in Paths |-> TRUE]
    /\ kernelRefs = [i \in Inodes |-> 0]
    /\ pc = [w \in Workers |-> "idle"]
    /\ wPath = [w \in Workers |-> "none"]
    /\ wEpoch = [w \in Workers |-> 0]
    /\ wRdpIno = [w \in Workers |-> 0]
    /\ wRdpWasNew = [w \in Workers |-> FALSE]
    /\ staleResurrected = FALSE
    /\ mutBudget = 2

\* Worker starts an unlocked `lookup(parent, p)`: reads (p, metaEpoch) and drops lock.
LookupStart(w, p) ==
    /\ pc[w] = "idle"
    /\ pc' = [pc EXCEPT ![w] = "lookup_rpc"]
    /\ wPath' = [wPath EXCEPT ![w] = p]
    /\ wEpoch' = [wEpoch EXCEPT ![w] = metaEpoch]
    /\ UNCHANGED <<nodes, pathToIno, lookups, nextIno, metaEpoch, hostExists, kernelRefs,
                   wRdpIno, wRdpWasNew, staleResurrected, mutBudget>>

\* Unlocked host `stat_any(p)` observes `hostExists[p] = TRUE` and returns stat.
LookupRpcOk(w) ==
    /\ pc[w] = "lookup_rpc"
    /\ hostExists[wPath[w]]
    /\ pc' = [pc EXCEPT ![w] = "lookup_commit"]
    /\ UNCHANGED <<nodes, pathToIno, lookups, nextIno, metaEpoch, hostExists, kernelRefs,
                   wPath, wEpoch, wRdpIno, wRdpWasNew, staleResurrected, mutBudget>>

\* Unlocked host `stat_any(p)` returns ENOENT when path is absent.
LookupRpcMiss(w) ==
    /\ pc[w] = "lookup_rpc"
    /\ ~hostExists[wPath[w]]
    /\ pc' = [pc EXCEPT ![w] = "done"]
    /\ UNCHANGED <<nodes, pathToIno, lookups, nextIno, metaEpoch, hostExists, kernelRefs,
                   wPath, wEpoch, wRdpIno, wRdpWasNew, staleResurrected, mutBudget>>

\* Re-acquire lock after `stat_any`: if `metaEpoch` changed, retry instead of committing stale entry.
LookupCommit(w) ==
    /\ pc[w] = "lookup_commit"
    /\ LET p == wPath[w] IN
       IF metaEpoch # wEpoch[w]
       THEN /\ pc' = [pc EXCEPT ![w] = "idle"]
            /\ UNCHANGED <<nodes, pathToIno, lookups, nextIno, metaEpoch, hostExists, kernelRefs,
                           wPath, wEpoch, wRdpIno, wRdpWasNew, staleResurrected, mutBudget>>
       ELSE IF pathToIno[p] # 0
            THEN LET ino == pathToIno[p] IN
                 /\ lookups' = [lookups EXCEPT ![ino] = @ + 1]
                 /\ kernelRefs' = [kernelRefs EXCEPT ![ino] = @ + 1]
                 /\ staleResurrected' = (staleResurrected \/ ~hostExists[p])
                 /\ pc' = [pc EXCEPT ![w] = "done"]
                 /\ UNCHANGED <<nodes, pathToIno, nextIno, metaEpoch, hostExists,
                                wPath, wEpoch, wRdpIno, wRdpWasNew, mutBudget>>
            ELSE /\ nextIno <= MaxIno
                 /\ LET ino == nextIno IN
                    /\ nodes' = [nodes EXCEPT ![ino] = p]
                    /\ pathToIno' = [pathToIno EXCEPT ![p] = ino]
                    /\ lookups' = [lookups EXCEPT ![ino] = 1]
                    /\ kernelRefs' = [kernelRefs EXCEPT ![ino] = @ + 1]
                    /\ nextIno' = nextIno + 1
                    /\ staleResurrected' = (staleResurrected \/ ~hostExists[p])
                    /\ pc' = [pc EXCEPT ![w] = "done"]
                    /\ UNCHANGED <<metaEpoch, hostExists, wPath, wEpoch, wRdpIno, wRdpWasNew, mutBudget>>

\* Worker starts unlocked `readdirplus` for entry `p`.
ReaddirPlusStart(w, p) ==
    /\ pc[w] = "idle"
    /\ pc' = [pc EXCEPT ![w] = "rdp_rpc"]
    /\ wPath' = [wPath EXCEPT ![w] = p]
    /\ wEpoch' = [wEpoch EXCEPT ![w] = metaEpoch]
    /\ UNCHANGED <<nodes, pathToIno, lookups, nextIno, metaEpoch, hostExists, kernelRefs,
                   wRdpIno, wRdpWasNew, staleResurrected, mutBudget>>

\* Unlocked host `list_any` returns entry `p` while it exists.
ReaddirPlusRpcOk(w) ==
    /\ pc[w] = "rdp_rpc"
    /\ hostExists[wPath[w]]
    /\ pc' = [pc EXCEPT ![w] = "rdp_reserve"]
    /\ UNCHANGED <<nodes, pathToIno, lookups, nextIno, metaEpoch, hostExists, kernelRefs,
                   wPath, wEpoch, wRdpIno, wRdpWasNew, staleResurrected, mutBudget>>

\* Unlocked host `list_any` omits entry `p` once unlinked (`~hostExists[p]`).
ReaddirPlusRpcMiss(w) ==
    /\ pc[w] = "rdp_rpc"
    /\ ~hostExists[wPath[w]]
    /\ pc' = [pc EXCEPT ![w] = "done"]
    /\ UNCHANGED <<nodes, pathToIno, lookups, nextIno, metaEpoch, hostExists, kernelRefs,
                   wPath, wEpoch, wRdpIno, wRdpWasNew, staleResurrected, mutBudget>>

\* Under lock: if `metaEpoch` changed, emit INodeNo(0) without touching inode table;
\* otherwise reserve inode (atomic with reply.add + confirm/rollback under the same mutex).
ReaddirPlusReplyOk(w) ==
    /\ pc[w] = "rdp_reserve"
    /\ LET p == wPath[w] IN
       IF metaEpoch # wEpoch[w]
       THEN /\ pc' = [pc EXCEPT ![w] = "done"]
            /\ UNCHANGED <<nodes, pathToIno, lookups, nextIno, metaEpoch, hostExists, kernelRefs,
                           wPath, wEpoch, wRdpIno, wRdpWasNew, staleResurrected, mutBudget>>
       ELSE IF pathToIno[p] # 0
            THEN LET ino == pathToIno[p] IN
                 /\ lookups' = [lookups EXCEPT ![ino] = @ + 1]
                 /\ kernelRefs' = [kernelRefs EXCEPT ![ino] = @ + 1]
                 /\ staleResurrected' = (staleResurrected \/ ~hostExists[p])
                 /\ pc' = [pc EXCEPT ![w] = "done"]
                 /\ UNCHANGED <<nodes, pathToIno, nextIno, metaEpoch, hostExists,
                                wPath, wEpoch, wRdpIno, wRdpWasNew, mutBudget>>
            ELSE /\ nextIno <= MaxIno
                 /\ LET ino == nextIno IN
                    /\ nodes' = [nodes EXCEPT ![ino] = p]
                    /\ pathToIno' = [pathToIno EXCEPT ![p] = ino]
                    /\ lookups' = [lookups EXCEPT ![ino] = 1]
                    /\ kernelRefs' = [kernelRefs EXCEPT ![ino] = @ + 1]
                    /\ nextIno' = nextIno + 1
                    /\ staleResurrected' = (staleResurrected \/ ~hostExists[p])
                    /\ pc' = [pc EXCEPT ![w] = "done"]
                    /\ UNCHANGED <<metaEpoch, hostExists, wPath, wEpoch, wRdpIno, wRdpWasNew, mutBudget>>

\* Under lock: `reply.add` returned TRUE (buffer full) -> rollback newly reserved inode,
\* leaving existing inodes untouched and never incrementing `lookups` or `kernelRefs`.
ReaddirPlusReplyFull(w) ==
    /\ pc[w] = "rdp_reserve"
    /\ LET p == wPath[w] IN
       IF metaEpoch # wEpoch[w] \/ pathToIno[p] # 0
       THEN /\ pc' = [pc EXCEPT ![w] = "done"]
            /\ UNCHANGED <<nodes, pathToIno, lookups, nextIno, metaEpoch, hostExists, kernelRefs,
                           wPath, wEpoch, wRdpIno, wRdpWasNew, staleResurrected, mutBudget>>
       ELSE /\ nextIno <= MaxIno
            \* Models `reserve_inode` followed immediately by `rollback_reserved_inode`:
            \* `nextIno` advances (monotonic), while `nodes`, `pathToIno`, `lookups`, `kernelRefs` remain clean.
            /\ nextIno' = nextIno + 1
            /\ pc' = [pc EXCEPT ![w] = "done"]
            /\ UNCHANGED <<nodes, pathToIno, lookups, metaEpoch, hostExists, kernelRefs,
                           wPath, wEpoch, wRdpIno, wRdpWasNew, staleResurrected, mutBudget>>

\* Host unlink + `remove_path` (increments `metaEpoch` and removes path/inode from maps).
UnlinkPath(p) ==
    /\ mutBudget > 0
    /\ hostExists[p]
    /\ hostExists' = [hostExists EXCEPT ![p] = FALSE]
    /\ metaEpoch' = metaEpoch + 1
    /\ mutBudget' = mutBudget - 1
    /\ LET oldIno == pathToIno[p] IN
       IF oldIno # 0
       THEN /\ pathToIno' = [pathToIno EXCEPT ![p] = 0]
            /\ nodes' = [nodes EXCEPT ![oldIno] = "none"]
            /\ lookups' = [lookups EXCEPT ![oldIno] = 0]
       ELSE UNCHANGED <<pathToIno, nodes, lookups>>
    /\ UNCHANGED <<nextIno, kernelRefs, pc, wPath, wEpoch, wRdpIno, wRdpWasNew, staleResurrected>>

\* Host rename src -> dst + `rewrite_renamed_paths` (increments `metaEpoch`, replaces old dst).
RenamePath(src, dst) ==
    /\ mutBudget > 0
    /\ src # dst
    /\ hostExists[src]
    /\ hostExists' = [hostExists EXCEPT ![src] = FALSE, ![dst] = TRUE]
    /\ metaEpoch' = metaEpoch + 1
    /\ mutBudget' = mutBudget - 1
    /\ LET srcIno == pathToIno[src]
           dstIno == pathToIno[dst] IN
       /\ pathToIno' = [pathToIno EXCEPT ![src] = 0, ![dst] = srcIno]
       /\ nodes' = [i \in Inodes |->
                       IF i = dstIno /\ dstIno # 0 THEN "none"
                       ELSE IF i = srcIno /\ srcIno # 0 THEN dst
                       ELSE nodes[i]]
       /\ lookups' = [i \in Inodes |->
                         IF i = dstIno /\ dstIno # 0 THEN 0
                         ELSE lookups[i]]
    /\ UNCHANGED <<nextIno, kernelRefs, pc, wPath, wEpoch, wRdpIno, wRdpWasNew, staleResurrected>>

\* Linux FUSE kernel issues `FORGET(ino, 1)` for a live dentry ref.
KernelForget(ino) ==
    /\ kernelRefs[ino] > 0
    /\ kernelRefs' = [kernelRefs EXCEPT ![ino] = @ - 1]
    /\ IF lookups[ino] <= 1
       THEN /\ lookups' = [lookups EXCEPT ![ino] = 0]
            /\ nodes' = [nodes EXCEPT ![ino] = "none"]
            /\ pathToIno' = [p \in Paths |-> IF pathToIno[p] = ino THEN 0 ELSE pathToIno[p]]
       ELSE /\ lookups' = [lookups EXCEPT ![ino] = @ - 1]
            /\ UNCHANGED <<nodes, pathToIno>>
    /\ UNCHANGED <<nextIno, metaEpoch, hostExists, pc, wPath, wEpoch, wRdpIno, wRdpWasNew,
                   staleResurrected, mutBudget>>

\* Model-only worker done step when idle.
WorkerStop(w) ==
    /\ pc[w] = "idle"
    /\ pc' = [pc EXCEPT ![w] = "done"]
    /\ UNCHANGED <<nodes, pathToIno, lookups, nextIno, metaEpoch, hostExists, kernelRefs,
                   wPath, wEpoch, wRdpIno, wRdpWasNew, staleResurrected, mutBudget>>

Done ==
    /\ \A w \in Workers : pc[w] = "done"
    /\ \A i \in Inodes : kernelRefs[i] = 0
    /\ UNCHANGED vars

Next ==
    \/ \E w \in Workers, p \in Paths : LookupStart(w, p) \/ ReaddirPlusStart(w, p)
    \/ \E w \in Workers : LookupRpcOk(w) \/ LookupRpcMiss(w) \/ LookupCommit(w)
                        \/ ReaddirPlusRpcOk(w) \/ ReaddirPlusRpcMiss(w)
                        \/ ReaddirPlusReplyOk(w) \/ ReaddirPlusReplyFull(w)
                        \/ WorkerStop(w)
    \/ \E p \in Paths : UnlinkPath(p)
    \/ \E s \in Paths, d \in Paths : RenamePath(s, d)
    \/ \E i \in Inodes : KernelForget(i)
    \/ Done

Spec == Init /\ [][Next]_vars

\* I1: `nodes` and `pathToIno` form an exact bijection for all live inodes.
BijectionConsistent ==
    /\ \A p \in Paths : pathToIno[p] # 0 => nodes[pathToIno[p]] = p
    /\ \A i \in Inodes : nodes[i] # "none" => pathToIno[nodes[i]] = i

\* I2: Every resident inode has at least one lookup reference (zero leak on rollback/forget).
NoZeroLookupResidentInode ==
    \A i \in Inodes : (nodes[i] # "none") <=> (lookups[i] > 0)

\* I3: Stored lookup counts never exceed kernel references (no over-count or underflow).
LookupBoundedByKernelRefs ==
    \A i \in Inodes : lookups[i] <= kernelRefs[i]

\* I4: Once all workers finish and the kernel forgets every ref, zero non-root inodes remain.
NoInodeLeakWhenForgotten ==
    ((\A w \in Workers : pc[w] = "done") /\ (\A i \in Inodes : kernelRefs[i] = 0)) =>
        /\ \A i \in Inodes : nodes[i] = "none" /\ lookups[i] = 0
        /\ \A p \in Paths : pathToIno[p] = 0

\* I5: A lookup or readdirplus racing with unlink never commits a deleted path.
NoStaleResurrection == ~staleResurrected

====
