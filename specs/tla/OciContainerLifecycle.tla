---- MODULE OciContainerLifecycle ----
EXTENDS Naturals

CONSTANTS MaxContainers

VARIABLES
    status,        \* [1..MaxContainers -> {"none","creating","created","running","stopped"}]
    digest_ok,     \* [1..MaxContainers -> BOOLEAN]
    paths_safe,    \* [1..MaxContainers -> BOOLEAN]
    net_isolated   \* [1..MaxContainers -> BOOLEAN]

vars == <<status, digest_ok, paths_safe, net_isolated>>

Ids == 1..MaxContainers

Init ==
    /\ status = [i \in Ids |-> "none"]
    /\ digest_ok = [i \in Ids |-> FALSE]
    /\ paths_safe = [i \in Ids |-> FALSE]
    /\ net_isolated = [i \in Ids |-> FALSE]

\* Step 1: Begin creating container & verify OCI blob SHA-256 digests and tar/symlink path safety.
BeginCreate(i, d_ok, p_ok) ==
    /\ status[i] = "none"
    /\ status' = [status EXCEPT ![i] = "creating"]
    /\ digest_ok' = [digest_ok EXCEPT ![i] = d_ok]
    /\ paths_safe' = [paths_safe EXCEPT ![i] = p_ok]
    /\ net_isolated' = [net_isolated EXCEPT ![i] = FALSE]

\* Step 2: Finish create ONLY when BOTH blob digests AND tar/symlink paths passed fail-closed validation.
FinishCreate(i) ==
    /\ status[i] = "creating"
    /\ digest_ok[i] = TRUE
    /\ paths_safe[i] = TRUE
    /\ status' = [status EXCEPT ![i] = "created"]
    /\ UNCHANGED <<digest_ok, paths_safe, net_isolated>>

\* Step 2b: Abort create when admission fails (fail-closed rollback to none).
AbortCreate(i) ==
    /\ status[i] = "creating"
    /\ (~digest_ok[i] \/ ~paths_safe[i])
    /\ status' = [status EXCEPT ![i] = "none"]
    /\ digest_ok' = [digest_ok EXCEPT ![i] = FALSE]
    /\ paths_safe' = [paths_safe EXCEPT ![i] = FALSE]
    /\ UNCHANGED <<net_isolated>>

\* Step 3: Start container inside zero-HV ./knix with network isolation enabled.
Start(i) ==
    /\ status[i] = "created"
    /\ status' = [status EXCEPT ![i] = "running"]
    /\ net_isolated' = [net_isolated EXCEPT ![i] = TRUE]
    /\ UNCHANGED <<digest_ok, paths_safe>>

\* Step 4: Stop / Exit running container.
Stop(i) ==
    /\ status[i] = "running"
    /\ status' = [status EXCEPT ![i] = "stopped"]
    /\ net_isolated' = [net_isolated EXCEPT ![i] = FALSE]
    /\ UNCHANGED <<digest_ok, paths_safe>>

\* Step 5: Delete created or stopped container (non-forced delete CANNOT delete running container).
Delete(i) ==
    /\ status[i] \in {"created", "stopped"}
    /\ status' = [status EXCEPT ![i] = "none"]
    /\ digest_ok' = [digest_ok EXCEPT ![i] = FALSE]
    /\ paths_safe' = [paths_safe EXCEPT ![i] = FALSE]
    /\ net_isolated' = [net_isolated EXCEPT ![i] = FALSE]

\* Step 5b: Forced delete kills running container and cleans all state.
ForceDelete(i) ==
    /\ status[i] = "running"
    /\ status' = [status EXCEPT ![i] = "none"]
    /\ digest_ok' = [digest_ok EXCEPT ![i] = FALSE]
    /\ paths_safe' = [paths_safe EXCEPT ![i] = FALSE]
    /\ net_isolated' = [net_isolated EXCEPT ![i] = FALSE]

Next ==
    \E i \in Ids :
        \/ \E d_ok \in BOOLEAN, p_ok \in BOOLEAN : BeginCreate(i, d_ok, p_ok)
        \/ FinishCreate(i)
        \/ AbortCreate(i)
        \/ Start(i)
        \/ Stop(i)
        \/ Delete(i)
        \/ ForceDelete(i)

\* Safety Invariants
TypeOK ==
    /\ \A i \in Ids : status[i] \in {"none", "creating", "created", "running", "stopped"}
    /\ \A i \in Ids : digest_ok[i] \in BOOLEAN
    /\ \A i \in Ids : paths_safe[i] \in BOOLEAN
    /\ \A i \in Ids : net_isolated[i] \in BOOLEAN

\* No container may ever be created or running without verified SHA-256 digests and safe tar/symlink paths.
AdmissionSoundness ==
    \A i \in Ids : (status[i] \in {"created", "running"}) => (digest_ok[i] /\ paths_safe[i])

\* Every running container is always network-isolated inside zero-HV ./knix.
RunningIsolation ==
    \A i \in Ids : (status[i] = "running") => net_isolated[i]

\* Non-running containers never leak active network isolation handles.
NoLeakedIsolation ==
    \A i \in Ids : (status[i] /= "running") => ~net_isolated[i]

Spec == Init /\ [][Next]_vars
====
