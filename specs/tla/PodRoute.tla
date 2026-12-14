---- MODULE PodRoute ----
EXTENDS Naturals
CONSTANT Generations
VARIABLES live, expired, link, cached, accepted, expected
vars == <<live, expired, link, cached, accepted, expected>>

\* A single IPv4 slot with distinct, non-repeating sandbox generations.
Init == /\ live = 0 /\ expired = {} /\ link = 0
        /\ cached = 0 /\ accepted = 0 /\ expected = 0

Start(g) == /\ live = 0 /\ g \notin expired
            /\ live' = g /\ link' = g
            /\ UNCHANGED <<expired, cached, accepted, expected>>
Stop == /\ live # 0 /\ expired' = expired \cup {live}
        /\ live' = 0 /\ link' = 0
        /\ UNCHANGED <<cached, accepted, expected>>
DelayedRemove(g) ==
    /\ g \in expired
    /\ link' = IF link = g THEN 0 ELSE link
    /\ UNCHANGED <<live, expired, cached, accepted, expected>>
Lookup == /\ live # 0 /\ cached' = live
          /\ UNCHANGED <<live, expired, link, accepted, expected>>
Dial == /\ cached # 0 /\ live # 0
        /\ accepted' = IF cached = live THEN link ELSE 0
        /\ expected' = cached
        /\ UNCHANGED <<live, expired, link, cached>>
Next == Stop \/ Lookup \/ Dial \/ (\E g \in Generations : Start(g) \/ DelayedRemove(g))
Spec == Init /\ [][Next]_vars
RouteOwnership == link = live
NoRetarget == accepted = 0 \/ accepted = expected
====
