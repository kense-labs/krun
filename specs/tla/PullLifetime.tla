---- MODULE PullLifetime ----
\* A stalled registry request shared by clients. Gateway exit may race the
\* interval between checking the parent and spawning the HTTPS helper.
CONSTANT Fault
VARIABLES owner, client, phase, helper
vars == <<owner, client, phase, helper>>
Init ==
    /\ owner = TRUE /\ client = TRUE /\ helper = FALSE
    /\ phase \in {"checked", "http"}

Exit == owner /\ owner' = FALSE /\ UNCHANGED <<phase, client, helper>>
Disconnect == client /\ client' = FALSE /\ UNCHANGED <<phase, owner, helper>>
Spawn ==
    /\ phase = "checked"
    /\ phase' = "https" /\ helper' = TRUE
    /\ UNCHANGED <<owner, client>>

Poll ==
    /\ phase \in {"http", "https"}
    /\ (~owner \/ (Fault = "client" /\ ~client))
    /\ Fault # phase
    /\ phase' = IF helper /\ Fault # "leak" THEN "reap" ELSE "done"
    /\ UNCHANGED <<owner, client, helper>>
Reap ==
    /\ phase = "reap"
    /\ phase' = "done" /\ helper' = FALSE
    /\ UNCHANGED <<owner, client>>
Next == Exit \/ Disconnect \/ Spawn \/ Poll \/ Reap \/ UNCHANGED vars
Spec == Init /\ [][Next]_vars /\ WF_vars(Spawn) /\ WF_vars(Poll) /\ WF_vars(Reap)

SharedPull == owner => phase \notin {"reap","done"}
NoOrphan == phase = "done" => ~helper
Released == ~owner ~> (phase = "done")
====
