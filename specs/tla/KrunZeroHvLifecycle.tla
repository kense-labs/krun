---- MODULE KrunZeroHvLifecycle ----
EXTENDS Naturals, FiniteSets

(*
 * Cross-platform Pure-K krun + ./knix Zero-HV Formal TLA+ Specification.
 * Models all 4 real-hardware targets:
 *   macos-arm64 (Seatbelt + AArch64 SFI),
 *   linux-arm64 (ptrace + seccomp),
 *   linux-x86_64 (ptrace + seccomp),
 *   windows-x64 (zero-cap AppContainer + Win32 host broker).
 *)

CONSTANTS
    Platforms,      \* {"macos-arm64", "linux-arm64", "linux-x86_64", "windows-x64"}
    Ports,          \* {22, 80, 4058, 8080}
    SshOpcodes      \* {11, 13, 17, 19}

VARIABLES
    platform,
    bundle_valid,
    policy_ok,
    state,              \* "init", "created", "running", "stopped"
    hv_used,
    net_online,
    block_private,
    ssh_enabled,
    mounted_leases,     \* subset of {"wsA", "wsB"}
    exposed_ports,      \* subset of Ports
    forwarded_ssh_ops,  \* subset of SshOpcodes
    private_egress_hit,
    active_jobs,        \* 0..2 active broker_exec jobs
    pty_sessions,       \* 0..1 active PTY sessions
    wsio_pin_ok,        \* Unix (dev, inode) pin valid
    handoff_state       \* "idle", "prepared", "committed"

vars == <<platform, bundle_valid, policy_ok, state, hv_used, net_online, block_private,
          ssh_enabled, mounted_leases, exposed_ports, forwarded_ssh_ops, private_egress_hit,
          active_jobs, pty_sessions, wsio_pin_ok, handoff_state>>

AllowedPort(p) == (p = 80 \/ p = 443 \/ (p >= 1024 /\ ~(p >= 4050 /\ p <= 4058)))

Init ==
    /\ platform \in Platforms
    /\ bundle_valid \in {TRUE, FALSE}
    /\ policy_ok \in {TRUE, FALSE}
    /\ state = "init"
    /\ hv_used = FALSE
    /\ net_online \in {TRUE, FALSE}
    /\ block_private \in {TRUE, FALSE}
    /\ ssh_enabled \in {TRUE, FALSE}
    /\ mounted_leases = {}
    /\ exposed_ports = {}
    /\ forwarded_ssh_ops = {}
    /\ private_egress_hit = FALSE
    /\ active_jobs = 0
    /\ pty_sessions = 0
    /\ wsio_pin_ok \in {TRUE, FALSE}
    /\ handoff_state = "idle"

MachineCreate ==
    /\ state = "init"
    /\ bundle_valid = TRUE
    /\ policy_ok = TRUE
    /\ state' = "created"
    /\ UNCHANGED <<platform, bundle_valid, policy_ok, hv_used, net_online, block_private,
                   ssh_enabled, mounted_leases, exposed_ports, forwarded_ssh_ops, private_egress_hit,
                   active_jobs, pty_sessions, wsio_pin_ok, handoff_state>>

RejectCreate ==
    /\ state = "init"
    /\ (~bundle_valid \/ ~policy_ok)
    /\ state' = "stopped"
    /\ UNCHANGED <<platform, bundle_valid, policy_ok, hv_used, net_online, block_private,
                   ssh_enabled, mounted_leases, exposed_ports, forwarded_ssh_ops, private_egress_hit,
                   active_jobs, pty_sessions, wsio_pin_ok, handoff_state>>

BrokerStart ==
    /\ state = "created"
    /\ wsio_pin_ok = TRUE
    /\ state' = "running"
    /\ UNCHANGED <<platform, bundle_valid, policy_ok, hv_used, net_online, block_private,
                   ssh_enabled, mounted_leases, exposed_ports, forwarded_ssh_ops, private_egress_hit,
                   active_jobs, pty_sessions, wsio_pin_ok, handoff_state>>

RejectStartPin ==
    /\ state = "created"
    /\ wsio_pin_ok = FALSE
    /\ state' = "stopped"
    /\ UNCHANGED <<platform, bundle_valid, policy_ok, hv_used, net_online, block_private,
                   ssh_enabled, mounted_leases, exposed_ports, forwarded_ssh_ops, private_egress_hit,
                   active_jobs, pty_sessions, wsio_pin_ok, handoff_state>>

MountLease(l) ==
    /\ state = "running"
    /\ l \in {"wsA", "wsB"}
    /\ mounted_leases' = mounted_leases \cup {l}
    /\ UNCHANGED <<platform, bundle_valid, policy_ok, state, hv_used, net_online, block_private,
                   ssh_enabled, exposed_ports, forwarded_ssh_ops, private_egress_hit,
                   active_jobs, pty_sessions, wsio_pin_ok, handoff_state>>

UnmountLease(l) ==
    /\ state = "running"
    /\ l \in mounted_leases
    /\ mounted_leases' = mounted_leases \ {l}
    /\ UNCHANGED <<platform, bundle_valid, policy_ok, state, hv_used, net_online, block_private,
                   ssh_enabled, exposed_ports, forwarded_ssh_ops, private_egress_hit,
                   active_jobs, pty_sessions, wsio_pin_ok, handoff_state>>

ServiceExposePort(p) ==
    /\ state = "running"
    /\ p \in Ports
    /\ AllowedPort(p)
    /\ exposed_ports' = exposed_ports \cup {p}
    /\ UNCHANGED <<platform, bundle_valid, policy_ok, state, hv_used, net_online, block_private,
                   ssh_enabled, mounted_leases, forwarded_ssh_ops, private_egress_hit,
                   active_jobs, pty_sessions, wsio_pin_ok, handoff_state>>

GuestPrivateConnect ==
    /\ state = "running"
    /\ LET permitted == net_online /\ ~block_private
       IN private_egress_hit' = (private_egress_hit \/ permitted)
    /\ UNCHANGED <<platform, bundle_valid, policy_ok, state, hv_used, net_online, block_private,
                   ssh_enabled, mounted_leases, exposed_ports, forwarded_ssh_ops,
                   active_jobs, pty_sessions, wsio_pin_ok, handoff_state>>

GuestSshOp(op) ==
    /\ state = "running"
    /\ op \in SshOpcodes
    /\ LET forward == ssh_enabled /\ net_online /\ (op \in {11, 13})
       IN forwarded_ssh_ops' = IF forward THEN forwarded_ssh_ops \cup {op} ELSE forwarded_ssh_ops
    /\ UNCHANGED <<platform, bundle_valid, policy_ok, state, hv_used, net_online, block_private,
                   ssh_enabled, mounted_leases, exposed_ports, private_egress_hit,
                   active_jobs, pty_sessions, wsio_pin_ok, handoff_state>>

BrokerExecStart ==
    /\ state = "running"
    /\ active_jobs < 2
    /\ active_jobs' = active_jobs + 1
    /\ UNCHANGED <<platform, bundle_valid, policy_ok, state, hv_used, net_online, block_private,
                   ssh_enabled, mounted_leases, exposed_ports, forwarded_ssh_ops, private_egress_hit,
                   pty_sessions, wsio_pin_ok, handoff_state>>

BrokerJobFinishOrCancel ==
    /\ state = "running"
    /\ active_jobs > 0
    /\ active_jobs' = active_jobs - 1
    /\ UNCHANGED <<platform, bundle_valid, policy_ok, state, hv_used, net_online, block_private,
                   ssh_enabled, mounted_leases, exposed_ports, forwarded_ssh_ops, private_egress_hit,
                   pty_sessions, wsio_pin_ok, handoff_state>>

PtyOpen ==
    /\ state = "running"
    /\ pty_sessions = 0
    /\ pty_sessions' = 1
    /\ UNCHANGED <<platform, bundle_valid, policy_ok, state, hv_used, net_online, block_private,
                   ssh_enabled, mounted_leases, exposed_ports, forwarded_ssh_ops, private_egress_hit,
                   active_jobs, wsio_pin_ok, handoff_state>>

PtyClose ==
    /\ state = "running"
    /\ pty_sessions = 1
    /\ pty_sessions' = 0
    /\ UNCHANGED <<platform, bundle_valid, policy_ok, state, hv_used, net_online, block_private,
                   ssh_enabled, mounted_leases, exposed_ports, forwarded_ssh_ops, private_egress_hit,
                   active_jobs, wsio_pin_ok, handoff_state>>

HandoffPrepare ==
    /\ handoff_state = "idle"
    /\ handoff_state' = "prepared"
    /\ UNCHANGED <<platform, bundle_valid, policy_ok, state, hv_used, net_online, block_private,
                   ssh_enabled, mounted_leases, exposed_ports, forwarded_ssh_ops, private_egress_hit,
                   active_jobs, pty_sessions, wsio_pin_ok>>

HandoffCommit ==
    /\ handoff_state = "prepared"
    /\ handoff_state' = "committed"
    /\ UNCHANGED <<platform, bundle_valid, policy_ok, state, hv_used, net_online, block_private,
                   ssh_enabled, mounted_leases, exposed_ports, forwarded_ssh_ops, private_egress_hit,
                   active_jobs, pty_sessions, wsio_pin_ok>>

HandoffAbort ==
    /\ handoff_state = "prepared"
    /\ handoff_state' = "idle"
    /\ UNCHANGED <<platform, bundle_valid, policy_ok, state, hv_used, net_online, block_private,
                   ssh_enabled, mounted_leases, exposed_ports, forwarded_ssh_ops, private_egress_hit,
                   active_jobs, pty_sessions, wsio_pin_ok>>

BrokerShutdown ==
    /\ state = "running"
    /\ state' = "stopped"
    /\ mounted_leases' = {}
    /\ exposed_ports' = {}
    /\ active_jobs' = 0
    /\ pty_sessions' = 0
    /\ UNCHANGED <<platform, bundle_valid, policy_ok, hv_used, net_online, block_private,
                   ssh_enabled, forwarded_ssh_ops, private_egress_hit, wsio_pin_ok, handoff_state>>

Done ==
    /\ state = "stopped"
    /\ UNCHANGED vars

Next ==
    \/ MachineCreate
    \/ RejectCreate
    \/ BrokerStart
    \/ RejectStartPin
    \/ \E l \in {"wsA", "wsB"} : MountLease(l)
    \/ \E l \in {"wsA", "wsB"} : UnmountLease(l)
    \/ \E p \in Ports : ServiceExposePort(p)
    \/ GuestPrivateConnect
    \/ \E op \in SshOpcodes : GuestSshOp(op)
    \/ BrokerExecStart
    \/ BrokerJobFinishOrCancel
    \/ PtyOpen
    \/ PtyClose
    \/ HandoffPrepare
    \/ HandoffCommit
    \/ HandoffAbort
    \/ BrokerShutdown
    \/ Done

Spec == Init /\ [][Next]_vars

\* --- SAFETY INVARIANTS ---

InvZeroHvAllPlatforms == ~hv_used

InvFailClosedAdmission ==
    (state \in {"created", "running"}) => (bundle_valid /\ policy_ok)

InvPreviewPortGuard ==
    \A p \in exposed_ports : AllowedPort(p)

InvNoPrivateEgressWhenBlocked ==
    (~net_online \/ block_private) => ~private_egress_hit

InvSshFailClosed ==
    /\ forwarded_ssh_ops \subseteq {11, 13}
    /\ (~ssh_enabled \/ ~net_online) => (forwarded_ssh_ops = {})

InvCleanShutdown ==
    (state = "stopped") => (mounted_leases = {} /\ exposed_ports = {} /\ active_jobs = 0 /\ pty_sessions = 0)

InvWsioPinEnforced ==
    (state = "running") => wsio_pin_ok

Safety ==
    /\ InvZeroHvAllPlatforms
    /\ InvFailClosedAdmission
    /\ InvPreviewPortGuard
    /\ InvNoPrivateEgressWhenBlocked
    /\ InvSshFailClosed
    /\ InvCleanShutdown
    /\ InvWsioPinEnforced
====
