---- MODULE CriLaunchClaim ----
EXTENDS Naturals, FiniteSets
CONSTANT Workers
VARIABLES pending, admitted, state, starts
vars == <<pending, admitted, state, starts>>

Init == /\ pending = Workers
        /\ admitted = {}
        /\ state = "created"
        /\ starts = 0

\* All aliases resolve to one container. A worker checks state only after
\* obtaining its process lock. A busy or ineligible worker returns an error.
Check(w) == /\ w \in pending
            /\ pending' = pending \ {w}
            /\ admitted' = IF admitted = {} /\ state = "created"
                            THEN admitted \cup {w} ELSE admitted
            /\ UNCHANGED <<state, starts>>

\* A pre-dispatch failure can be retried. An ambiguous acknowledgement
\* preserves the durable intent and must never admit a second guest.
Dispatch(w, result) ==
    /\ w \in admitted
    /\ admitted' = admitted \ {w}
    /\ state' = result
    /\ starts' = IF result = "created" THEN starts ELSE starts + 1
    /\ UNCHANGED pending

Progress == \E w \in Workers : Check(w) \/
            (\E r \in {"created","unknown","running"} : Dispatch(w, r))
Next == Progress \/ (pending = {} /\ admitted = {} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
StartsOnce == starts <= 1
Settles == <>(pending = {} /\ admitted = {})
====
