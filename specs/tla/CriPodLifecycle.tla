---- MODULE CriPodLifecycle ----
EXTENDS Naturals

CONSTANTS Sandboxes, Containers, IPs, Ports

VARIABLES
    gw_up,          \* BOOLEAN: CRI gateway daemon alive vs crashed
    sb_state,       \* [Sandboxes -> {"none", "ready", "notready"}]
    sb_ip,          \* [Sandboxes -> {0} \cup IPs]
    sb_port,        \* [Sandboxes -> {0} \cup Ports]
    c_state,        \* [Containers -> {"none", "created", "running", "exited"}]
    c_sb,           \* [Containers -> {0} \cup Sandboxes]
    c_proc_alive,   \* [Containers -> BOOLEAN]
    port_bound      \* [Ports -> {0} \cup Sandboxes] (host TCP proxy binding)

vars == <<gw_up, sb_state, sb_ip, sb_port, c_state, c_sb, c_proc_alive, port_bound>>

Init ==
    /\ gw_up = TRUE
    /\ sb_state = [s \in Sandboxes |-> "none"]
    /\ sb_ip = [s \in Sandboxes |-> 0]
    /\ sb_port = [s \in Sandboxes |-> 0]
    /\ c_state = [c \in Containers |-> "none"]
    /\ c_sb = [c \in Containers |-> 0]
    /\ c_proc_alive = [c \in Containers |-> FALSE]
    /\ port_bound = [p \in Ports |-> 0]

\* 1. RunPodSandbox: allocate unique Pod IP + optional unique hostPort lease atomically.
RunPodSandbox(s, ip, p) ==
    /\ gw_up = TRUE
    /\ sb_state[s] = "none"
    /\ ip \in IPs
    /\ \A s2 \in Sandboxes : sb_ip[s2] /= ip
    /\ p \in ({0} \cup Ports)
    /\ IF p = 0 THEN TRUE ELSE (port_bound[p] = 0 /\ \A s2 \in Sandboxes : sb_port[s2] /= p)
    /\ sb_state' = [sb_state EXCEPT ![s] = "ready"]
    /\ sb_ip' = [sb_ip EXCEPT ![s] = ip]
    /\ sb_port' = [sb_port EXCEPT ![s] = p]
    /\ port_bound' = IF p /= 0 THEN [port_bound EXCEPT ![p] = s] ELSE port_bound
    /\ UNCHANGED <<gw_up, c_state, c_sb, c_proc_alive>>

\* 2. CreateContainer: permitted ONLY inside a READY PodSandbox.
CreateContainer(c, s) ==
    /\ gw_up = TRUE
    /\ c_state[c] = "none"
    /\ sb_state[s] = "ready"
    /\ c_state' = [c_state EXCEPT ![c] = "created"]
    /\ c_sb' = [c_sb EXCEPT ![c] = s]
    /\ c_proc_alive' = [c_proc_alive EXCEPT ![c] = FALSE]
    /\ UNCHANGED <<gw_up, sb_state, sb_ip, sb_port, port_bound>>

\* 3. StartContainer: launches OS container process inside READY sandbox namespaces.
StartContainer(c) ==
    /\ gw_up = TRUE
    /\ c_state[c] = "created"
    /\ c_sb[c] \in Sandboxes
    /\ sb_state[c_sb[c]] = "ready"
    /\ c_state' = [c_state EXCEPT ![c] = "running"]
    /\ c_proc_alive' = [c_proc_alive EXCEPT ![c] = TRUE]
    /\ UNCHANGED <<gw_up, sb_state, sb_ip, sb_port, c_sb, port_bound>>

\* 4. Async container process exit (can happen while gateway is up or crashed).
ContainerProcessExit(c) ==
    /\ c_proc_alive[c] = TRUE
    /\ c_proc_alive' = [c_proc_alive EXCEPT ![c] = FALSE]
    /\ c_state' = IF gw_up THEN [c_state EXCEPT ![c] = "exited"] ELSE c_state
    /\ UNCHANGED <<gw_up, sb_state, sb_ip, sb_port, c_sb, port_bound>>

\* 5. StopContainer: SIGTERM -> timeout SIGKILL + cgroup.kill; leaves 0 live processes.
StopContainer(c) ==
    /\ gw_up = TRUE
    /\ c_state[c] = "running"
    /\ c_state' = [c_state EXCEPT ![c] = "exited"]
    /\ c_proc_alive' = [c_proc_alive EXCEPT ![c] = FALSE]
    /\ UNCHANGED <<gw_up, sb_state, sb_ip, sb_port, c_sb, port_bound>>

\* 6. RemoveContainer: requires container NOT running.
RemoveContainer(c) ==
    /\ gw_up = TRUE
    /\ c_state[c] \in {"created", "exited"}
    /\ ~c_proc_alive[c]
    /\ c_state' = [c_state EXCEPT ![c] = "none"]
    /\ c_sb' = [c_sb EXCEPT ![c] = 0]
    /\ c_proc_alive' = [c_proc_alive EXCEPT ![c] = FALSE]
    /\ UNCHANGED <<gw_up, sb_state, sb_ip, sb_port, port_bound>>

\* 7. StopPodSandbox: stops all containers in sandbox, tears down netns/veth, releases IP & hostPort leases.
StopPodSandbox(s) ==
    /\ gw_up = TRUE
    /\ sb_state[s] = "ready"
    /\ sb_state' = [sb_state EXCEPT ![s] = "notready"]
    /\ sb_ip' = [sb_ip EXCEPT ![s] = 0]
    /\ sb_port' = [sb_port EXCEPT ![s] = 0]
    /\ port_bound' = [p \in Ports |-> IF port_bound[p] = s THEN 0 ELSE port_bound[p]]
    /\ c_state' = [c \in Containers |-> IF c_sb[c] = s /\ c_state[c] = "running" THEN "exited" ELSE c_state[c]]
    /\ c_proc_alive' = [c \in Containers |-> IF c_sb[c] = s THEN FALSE ELSE c_proc_alive[c]]
    /\ UNCHANGED <<gw_up, c_sb>>

\* 8. RemovePodSandbox: cascades stop/remove of child containers and releases all leases.
RemovePodSandbox(s) ==
    /\ gw_up = TRUE
    /\ sb_state[s] \in {"ready", "notready"}
    /\ sb_state' = [sb_state EXCEPT ![s] = "none"]
    /\ sb_ip' = [sb_ip EXCEPT ![s] = 0]
    /\ sb_port' = [sb_port EXCEPT ![s] = 0]
    /\ port_bound' = [p \in Ports |-> IF port_bound[p] = s THEN 0 ELSE port_bound[p]]
    /\ c_state' = [c \in Containers |-> IF c_sb[c] = s THEN "none" ELSE c_state[c]]
    /\ c_sb' = [c \in Containers |-> IF c_sb[c] = s THEN 0 ELSE c_sb[c]]
    /\ c_proc_alive' = [c \in Containers |-> IF c_sb[c] = s THEN FALSE ELSE c_proc_alive[c]]
    /\ UNCHANGED <<gw_up>>

\* 9. GatewayCrash: daemon dies, closing in-memory hostPort proxy sockets; disk state & conmon processes persist.
GatewayCrash ==
    /\ gw_up = TRUE
    /\ gw_up' = FALSE
    /\ port_bound' = [p \in Ports |-> 0]
    /\ UNCHANGED <<sb_state, sb_ip, sb_port, c_state, c_sb, c_proc_alive>>

\* 10. GatewayRecover: reconciles dead container processes, cleans orphan containers, rebinds ready hostPorts.
GatewayRecover ==
    /\ gw_up = FALSE
    /\ gw_up' = TRUE
    /\ port_bound' = [p \in Ports |->
            IF \E s \in Sandboxes : sb_state[s] = "ready" /\ sb_port[s] = p
            THEN CHOOSE s \in Sandboxes : sb_state[s] = "ready" /\ sb_port[s] = p
            ELSE 0]
    /\ c_state' = [c \in Containers |->
            IF c_state[c] = "running" /\ ~c_proc_alive[c] THEN "exited"
            ELSE c_state[c]]
    /\ UNCHANGED <<sb_state, sb_ip, sb_port, c_sb, c_proc_alive>>

Next ==
    \/ \E s \in Sandboxes, ip \in IPs, p \in ({0} \cup Ports) : RunPodSandbox(s, ip, p)
    \/ \E c \in Containers, s \in Sandboxes : CreateContainer(c, s)
    \/ \E c \in Containers : StartContainer(c)
    \/ \E c \in Containers : ContainerProcessExit(c)
    \/ \E c \in Containers : StopContainer(c)
    \/ \E c \in Containers : RemoveContainer(c)
    \/ \E s \in Sandboxes : StopPodSandbox(s)
    \/ \E s \in Sandboxes : RemovePodSandbox(s)
    \/ GatewayCrash
    \/ GatewayRecover

\* Safety Invariants
TypeOK ==
    /\ gw_up \in BOOLEAN
    /\ \A s \in Sandboxes : sb_state[s] \in {"none", "ready", "notready"}
    /\ \A s \in Sandboxes : sb_ip[s] \in ({0} \cup IPs)
    /\ \A s \in Sandboxes : sb_port[s] \in ({0} \cup Ports)
    /\ \A c \in Containers : c_state[c] \in {"none", "created", "running", "exited"}
    /\ \A c \in Containers : c_sb[c] \in ({0} \cup Sandboxes)
    /\ \A c \in Containers : c_proc_alive[c] \in BOOLEAN
    /\ \A p \in Ports : port_bound[p] \in ({0} \cup Sandboxes)

UniquePodIP ==
    \A s1, s2 \in Sandboxes : (s1 /= s2 /\ sb_ip[s1] /= 0) => sb_ip[s1] /= sb_ip[s2]

UniqueHostPort ==
    \A s1, s2 \in Sandboxes : (s1 /= s2 /\ sb_port[s1] /= 0) => sb_port[s1] /= sb_port[s2]

NoLeakedLeases ==
    \A s \in Sandboxes : (sb_state[s] /= "ready") => (sb_ip[s] = 0 /\ sb_port[s] = 0)

PortBindingConsistent ==
    gw_up =>
        /\ (\A s \in Sandboxes : sb_port[s] /= 0 => port_bound[sb_port[s]] = s)
        /\ (\A p \in Ports : port_bound[p] /= 0 => (sb_state[port_bound[p]] = "ready" /\ sb_port[port_bound[p]] = p))

NoRunningContainerInStoppedSandbox ==
    \A c \in Containers : (c_state[c] = "running" \/ c_proc_alive[c]) =>
        (c_sb[c] \in Sandboxes /\ sb_state[c_sb[c]] = "ready")

NoOrphanContainer ==
    \A c \in Containers : (c_state[c] /= "none") =>
        (c_sb[c] \in Sandboxes /\ sb_state[c_sb[c]] /= "none")

Spec == Init /\ [][Next]_vars
====
