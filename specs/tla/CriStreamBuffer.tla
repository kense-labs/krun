------------------------- MODULE CriStreamBuffer -------------------------
EXTENDS Naturals, Sequences
Slots == 0..1
Cap == 2
VARIABLES pool, high, used, expected
vars == <<pool, high, used, expected>>
Init == /\ pool = [j \in 1..(2*Cap) |-> 0]
        /\ high = 0
        /\ used = [s \in Slots |-> 0]
        /\ expected = [s \in Slots |-> <<>>]
AppendBytes(s,n,b) ==
    LET base == s*Cap + used[s]
        last == base + n
    IN /\ used[s] + n <= Cap
       /\ pool' = [j \in DOMAIN pool |-> IF j > base /\ j <= last THEN b ELSE pool[j]]
       /\ high' = IF high < last THEN last ELSE high
       /\ used' = [used EXCEPT ![s] = @ + n]
       /\ expected' = [expected EXCEPT ![s] = @ \o [j \in 1..n |-> b]]
Reset(s) ==
    /\ used' = [used EXCEPT ![s] = 0]
    /\ expected' = [expected EXCEPT ![s] = <<>>]
    /\ UNCHANGED <<pool,high>>
Next == \E s \in Slots : Reset(s) \/ (\E n \in 0..(Cap+1), b \in 1..2 : AppendBytes(s,n,b))
Spec == Init /\ [][Next]_vars
Bounded == /\ high <= 2*Cap
           /\ \A s \in Slots : used[s] <= Cap
Readable == \A s \in Slots : used[s] > 0 => s*Cap + used[s] <= high
Fresh == \A s \in Slots : /\ used[s] = Len(expected[s])
                            /\ \A j \in 1..used[s] : pool[s*Cap+j] = expected[s][j]
============================================================================
