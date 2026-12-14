---- MODULE PodPortLease ----
EXTENDS Naturals, FiniteSets

CONSTANTS Actors, Endpoints
VARIABLES held, bound, path
vars == <<held, bound, path>>

\* One endpoint denotes the entire (sandbox, transport, port) tuple.
\* A process crash closes the socket and lock but leaves a filesystem name.
Init ==
    /\ held = [a \in Actors |-> 0]
    /\ bound = [a \in Actors |-> 0]
    /\ path = [p \in Endpoints |-> 0]

Acquire(a,p) ==
    /\ held[a] = 0
    /\ \A b \in Actors : held[b] # p
    /\ held' = [held EXCEPT ![a] = p]
    /\ UNCHANGED <<bound,path>>

Bind(a,p) ==
    /\ held[a] = p
    /\ bound[a] = 0
    /\ path' = [path EXCEPT ![p] = a]
    /\ bound' = [bound EXCEPT ![a] = p]
    /\ UNCHANGED held

Close(a) ==
    /\ held[a] # 0
    /\ bound' = [bound EXCEPT ![a] = 0]
    /\ held' = [held EXCEPT ![a] = 0]
    /\ UNCHANGED path

Next == \E a \in Actors :
    Close(a) \/ (\E p \in Endpoints : Acquire(a,p) \/ Bind(a,p))
Spec == Init /\ [][Next]_vars

Exclusive == \A p \in Endpoints : Cardinality({a \in Actors : held[a] = p}) <= 1
LivePath == \A a \in Actors : bound[a] # 0 =>
    (held[a] = bound[a] /\ path[bound[a]] = a)
Reusable == \A p \in Endpoints :
    (\A b \in Actors : held[b] # p) =>
        (\A a \in Actors : held[a] = 0 => ENABLED Acquire(a,p))
====
