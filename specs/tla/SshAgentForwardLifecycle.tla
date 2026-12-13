---- MODULE SshAgentForwardLifecycle ----
\* sync: 74388d9e
\* Promise:
\*   1. Host SSH Agent bridge (vsock:4058) never activates when KRUN_POLICY_FILE sets
\*      allow_ssh_agent=false, when the configured Unix socket / Windows named pipe endpoint
\*      is invalid, or while the VM is stopped.
\*   2. Mutating SSH Agent opcodes (ADD_IDENTITY, REMOVE_*, LOCK, UNLOCK, EXTENSION) never
\*      reach or mutate the host SSH Agent; they receive SSH_AGENT_FAILURE fail-closed.
\*   3. Offline, loopback, and opt-out (sshAgent=false) guest jobs never receive the
\*      mount-namespace bind mount (/run/krun-agent/ssh-agent.sock) and cannot dial the agent.
\*   4. Concurrent host/guest agent connections never exceed MaxConns and stay in exact
\*      bijection with active guest job connections.
\*   5. Stopping the VM reclaims the bridge, guest socket, and every active connection.
EXTENDS Naturals, FiniteSets

CONSTANTS Jobs, MaxConns

\* anchor policyAllows: crates/krun-vm/src/policy.rs:30@74388d9e
\* anchor endpointValid: crates/krun-vm/src/ssh_agent.rs:110@74388d9e
\* anchor vmState: crates/krun-vm/src/native.rs:3385@74388d9e
\* anchor bridgeActive: crates/krun-vm/src/native.rs:3385@74388d9e
\* anchor bridgeActive: crates/krun-vm/src/native_windows.rs:3393@74388d9e
\* anchor guestSocketReady: crates/krun-vm/src/guest.rs:1303@74388d9e
\* anchor jobNet: crates/krun-vm/src/broker.rs:2421@74388d9e
\* anchor jobOptIn: crates/krun-vm/src/broker.rs:2421@74388d9e
\* anchor jobAgentBound: crates/krun-vm/src/broker.rs:2170@74388d9e
\* anchor jobConnState: crates/krun-vm/src/ssh_agent.rs:265@74388d9e
\* anchor inFlightOp: crates/krun-vm/src/ssh_agent.rs:91@74388d9e
\* anchor activeConns: crates/krun-vm/src/ssh_agent.rs:37@74388d9e
\* anchor hostKeysMutated: crates/krun-vm/src/ssh_agent.rs:265@74388d9e
\* anchor blockedAudited: crates/krun-vm/src/native.rs:3366@74388d9e
VARIABLES policyAllows, endpointValid, vmState, bridgeActive, guestSocketReady,
          jobNet, jobOptIn, jobAgentBound, jobConnState, inFlightOp,
          activeConns, hostKeysMutated, blockedAudited

vars == <<policyAllows, endpointValid, vmState, bridgeActive, guestSocketReady,
          jobNet, jobOptIn, jobAgentBound, jobConnState, inFlightOp,
          activeConns, hostKeysMutated, blockedAudited>>

Init ==
    /\ policyAllows \in BOOLEAN
    /\ endpointValid \in BOOLEAN
    /\ vmState = "stopped"
    /\ bridgeActive = FALSE
    /\ guestSocketReady = FALSE
    /\ jobNet = [j \in Jobs |-> "none"]
    /\ jobOptIn = [j \in Jobs |-> FALSE]
    /\ jobAgentBound = [j \in Jobs |-> FALSE]
    /\ jobConnState = [j \in Jobs |-> "idle"]
    /\ inFlightOp = [j \in Jobs |-> "none"]
    /\ activeConns = 0
    /\ hostKeysMutated = FALSE
    /\ blockedAudited = FALSE

\* anchor BootVmWithSshAgent: crates/krun-vm/src/policy.rs:120@74388d9e
\* anchor BootVmWithSshAgent: crates/krun-vm/src/native.rs:3385@74388d9e
\* anchor BootVmWithSshAgent: crates/krun-vm/src/native_windows.rs:3393@74388d9e
\* anchor BootVmWithSshAgent: crates/krun-vm/src/guest.rs:782@74388d9e
BootVmWithSshAgent ==
    /\ vmState = "stopped"
    /\ policyAllows
    /\ endpointValid
    /\ vmState' = "running"
    /\ bridgeActive' = TRUE
    /\ guestSocketReady' = TRUE
    /\ UNCHANGED <<policyAllows, endpointValid, jobNet, jobOptIn, jobAgentBound,
                   jobConnState, inFlightOp, activeConns, hostKeysMutated, blockedAudited>>

\* anchor BootVmWithoutSshAgent: crates/krun-vm/src/native.rs:3320@74388d9e
BootVmWithoutSshAgent ==
    /\ vmState = "stopped"
    /\ vmState' = "running"
    /\ bridgeActive' = FALSE
    /\ guestSocketReady' = FALSE
    /\ UNCHANGED <<policyAllows, endpointValid, jobNet, jobOptIn, jobAgentBound,
                   jobConnState, inFlightOp, activeConns, hostKeysMutated, blockedAudited>>

\* anchor SpawnJob: crates/krun-vm/src/broker.rs:2421@74388d9e
\* anchor SpawnJob: crates/krun-vm/src/broker.rs:2170@74388d9e
SpawnJob(j, netMode, optIn) ==
    /\ vmState = "running"
    /\ jobNet[j] = "none"
    /\ netMode \in {"offline", "loopback", "online"}
    /\ optIn \in BOOLEAN
    /\ jobNet' = [jobNet EXCEPT ![j] = netMode]
    /\ jobOptIn' = [jobOptIn EXCEPT ![j] = optIn]
    /\ jobAgentBound' = [jobAgentBound EXCEPT ![j] = (netMode = "online" /\ optIn /\ guestSocketReady)]
    /\ UNCHANGED <<policyAllows, endpointValid, vmState, bridgeActive, guestSocketReady,
                   jobConnState, inFlightOp, activeConns, hostKeysMutated, blockedAudited>>

\* anchor DialAgent: crates/krun-vm/src/ssh_agent.rs:37@74388d9e
\* anchor DialAgent: crates/krun-vm/src/guest.rs:1330@74388d9e
DialAgent(j) ==
    /\ vmState = "running"
    /\ bridgeActive
    /\ jobAgentBound[j]
    /\ jobConnState[j] = "idle"
    /\ activeConns < MaxConns
    /\ jobConnState' = [jobConnState EXCEPT ![j] = "connected"]
    /\ activeConns' = activeConns + 1
    /\ UNCHANGED <<policyAllows, endpointValid, vmState, bridgeActive, guestSocketReady,
                   jobNet, jobOptIn, jobAgentBound, inFlightOp, hostKeysMutated, blockedAudited>>

\* anchor SendRequest: crates/krun-vm/src/ssh_agent.rs:277@74388d9e
SendRequest(j, op) ==
    /\ jobConnState[j] = "connected"
    /\ op \in {"LIST", "SIGN", "MUTATE", "OVERSIZE"}
    /\ jobConnState' = [jobConnState EXCEPT ![j] = "awaiting_reply"]
    /\ inFlightOp' = [inFlightOp EXCEPT ![j] = op]
    /\ UNCHANGED <<policyAllows, endpointValid, vmState, bridgeActive, guestSocketReady,
                   jobNet, jobOptIn, jobAgentBound, activeConns, hostKeysMutated, blockedAudited>>

\* anchor HandleAllowedOp: crates/krun-vm/src/ssh_agent.rs:91@74388d9e
\* anchor HandleAllowedOp: crates/krun-vm/src/ssh_agent.rs:297@74388d9e
HandleAllowedOp(j) ==
    /\ bridgeActive
    /\ jobConnState[j] = "awaiting_reply"
    /\ inFlightOp[j] \in {"LIST", "SIGN"}
    /\ jobConnState' = [jobConnState EXCEPT ![j] = "connected"]
    /\ inFlightOp' = [inFlightOp EXCEPT ![j] = "none"]
    /\ UNCHANGED <<policyAllows, endpointValid, vmState, bridgeActive, guestSocketReady,
                   jobNet, jobOptIn, jobAgentBound, activeConns, hostKeysMutated, blockedAudited>>

\* anchor RejectMutatingOp: crates/krun-vm/src/ssh_agent.rs:97@74388d9e
\* anchor RejectMutatingOp: crates/krun-vm/src/ssh_agent.rs:344@74388d9e
RejectMutatingOp(j) ==
    /\ bridgeActive
    /\ jobConnState[j] = "awaiting_reply"
    /\ inFlightOp[j] = "MUTATE"
    /\ jobConnState' = [jobConnState EXCEPT ![j] = "connected"]
    /\ inFlightOp' = [inFlightOp EXCEPT ![j] = "none"]
    /\ blockedAudited' = TRUE
    /\ UNCHANGED <<policyAllows, endpointValid, vmState, bridgeActive, guestSocketReady,
                   jobNet, jobOptIn, jobAgentBound, activeConns, hostKeysMutated>>

\* anchor DisconnectOnOversize: crates/krun-vm/src/ssh_agent.rs:74@74388d9e
\* anchor DisconnectOnOversize: crates/krun-vm/src/ssh_agent.rs:286@74388d9e
DisconnectOnOversize(j) ==
    /\ bridgeActive
    /\ jobConnState[j] = "awaiting_reply"
    /\ inFlightOp[j] = "OVERSIZE"
    /\ jobConnState' = [jobConnState EXCEPT ![j] = "idle"]
    /\ inFlightOp' = [inFlightOp EXCEPT ![j] = "none"]
    /\ activeConns' = activeConns - 1
    /\ blockedAudited' = TRUE
    /\ UNCHANGED <<policyAllows, endpointValid, vmState, bridgeActive, guestSocketReady,
                   jobNet, jobOptIn, jobAgentBound, hostKeysMutated>>

\* anchor CloseConn: crates/krun-vm/src/ssh_agent.rs:279@74388d9e
CloseConn(j) ==
    /\ jobConnState[j] = "connected"
    /\ jobConnState' = [jobConnState EXCEPT ![j] = "idle"]
    /\ activeConns' = activeConns - 1
    /\ UNCHANGED <<policyAllows, endpointValid, vmState, bridgeActive, guestSocketReady,
                   jobNet, jobOptIn, jobAgentBound, inFlightOp, hostKeysMutated, blockedAudited>>

\* anchor ExitJob: crates/krun-vm/src/broker.rs:4295@74388d9e
ExitJob(j) ==
    /\ jobNet[j] # "none"
    /\ jobConnState[j] = "idle"
    /\ jobNet' = [jobNet EXCEPT ![j] = "none"]
    /\ jobOptIn' = [jobOptIn EXCEPT ![j] = FALSE]
    /\ jobAgentBound' = [jobAgentBound EXCEPT ![j] = FALSE]
    /\ UNCHANGED <<policyAllows, endpointValid, vmState, bridgeActive, guestSocketReady,
                   jobConnState, inFlightOp, activeConns, hostKeysMutated, blockedAudited>>

\* anchor StopVm: crates/krun-vm/src/native.rs:1728@74388d9e
StopVm ==
    /\ vmState = "running"
    /\ vmState' = "stopped"
    /\ bridgeActive' = FALSE
    /\ guestSocketReady' = FALSE
    /\ jobNet' = [j \in Jobs |-> "none"]
    /\ jobOptIn' = [j \in Jobs |-> FALSE]
    /\ jobAgentBound' = [j \in Jobs |-> FALSE]
    /\ jobConnState' = [j \in Jobs |-> "idle"]
    /\ inFlightOp' = [j \in Jobs |-> "none"]
    /\ activeConns' = 0
    /\ UNCHANGED <<policyAllows, endpointValid, hostKeysMutated, blockedAudited>>

Next ==
    \/ BootVmWithSshAgent
    \/ BootVmWithoutSshAgent
    \/ \E j \in Jobs, netMode \in {"offline", "loopback", "online"}, optIn \in BOOLEAN :
           SpawnJob(j, netMode, optIn)
    \/ \E j \in Jobs : DialAgent(j)
    \/ \E j \in Jobs, op \in {"LIST", "SIGN", "MUTATE", "OVERSIZE"} : SendRequest(j, op)
    \/ \E j \in Jobs : HandleAllowedOp(j)
    \/ \E j \in Jobs : RejectMutatingOp(j)
    \/ \E j \in Jobs : DisconnectOnOversize(j)
    \/ \E j \in Jobs : CloseConn(j)
    \/ \E j \in Jobs : ExitJob(j)
    \/ StopVm

\* Invariant 1: Bridge activates only when enterprise policy permits, endpoint is valid, and VM is running.
PolicyAndEndpointEnforced ==
    bridgeActive => (policyAllows /\ endpointValid /\ vmState = "running")

\* Invariant 2: Host SSH Agent keys are never mutated by any guest frame.
HostKeysNeverMutated ==
    ~hostKeysMutated

\* Invariant 3: Offline, loopback, and opt-out jobs never receive the SSH Agent socket bind mount.
OfflineAndOptOutJobsIsolated ==
    \A j \in Jobs : jobAgentBound[j] => (jobNet[j] = "online" /\ jobOptIn[j] /\ guestSocketReady)

\* Invariant 4: Only jobs with an active mount-namespace bind mount can hold a connection to the host bridge.
OnlyBoundJobsConnect ==
    \A j \in Jobs : jobConnState[j] # "idle" => (jobAgentBound[j] /\ bridgeActive)

\* Invariant 5: Concurrent connections never exceed MaxConns and match active job connections exactly.
ConnBoundRespected ==
    /\ activeConns <= MaxConns
    /\ activeConns = Cardinality({j \in Jobs : jobConnState[j] # "idle"})

\* Invariant 6: Stopping the VM leaves no active bridge, guest socket, mount bind, or leaked connection.
NoLeakedStateAfterStop ==
    vmState = "stopped" =>
        /\ ~bridgeActive
        /\ ~guestSocketReady
        /\ activeConns = 0
        /\ \A j \in Jobs : ~jobAgentBound[j] /\ jobConnState[j] = "idle"

====
