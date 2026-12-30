----------------------------- MODULE RuralReuse -----------------------------
EXTENDS Naturals
CONSTANT Fault

(* One exclusive keeper open. Two object addresses collide in one bucket.
   Each accepted visit needs one credit. Each stamp remains immutable
   while it is current. Changing the stamp can invalidate the file.
   A hit does not observe an error limited to a second physical read.
   Authentication, stamp comparison and the keeper are trusted inputs. *)
Keys == {"x", "y"}
Empty == [key |-> "none", stamp |-> 0]
NoVisit == [key |-> "none", hit |-> FALSE, exact |-> FALSE, full |-> FALSE,
            admitted |-> FALSE, confirmed |-> FALSE]

VARIABLES reuse, phase, stamp, good, cache, visits, charges, reads, result
vars == <<reuse, phase, stamp, good, cache, visits, charges, reads, result>>

Init ==
    /\ reuse \in BOOLEAN /\ phase = "opening"
    /\ stamp = 1 /\ good = TRUE /\ cache = Empty
    /\ visits = 0 /\ charges = 0 /\ reads = 0 /\ result = NoVisit

Change ==
    /\ phase = "opening" /\ stamp = 1 /\ visits = 1 /\ cache # Empty
    /\ stamp' = 2 /\ good' \in BOOLEAN
    /\ UNCHANGED <<reuse, phase, cache, visits, charges, reads, result>>

Visit(k, full, admitted, confirmed) ==
    LET exact == cache = [key |-> k, stamp |-> stamp]
        hit == /\ reuse \/ Fault = "SkipOptIn"
               /\ cache # Empty
               /\ full \/ Fault = "Partial"
               /\ cache.key = k \/ Fault = "BucketOnly"
               /\ cache.stamp = stamp \/ Fault = "StaleStamp"
    IN  /\ phase = "opening" /\ visits < 3
        /\ admitted \/ (hit /\ Fault = "NoAdmission")
        /\ confirmed \/ (hit /\ Fault = "NoConfirm")
        /\ good \/ hit
        /\ visits' = visits + 1
        /\ charges' = IF hit /\ Fault = "NoCharge" THEN charges ELSE charges + 1
        /\ reads' = IF hit THEN reads ELSE reads + 1
        /\ result' = [key |-> k, hit |-> hit, exact |-> exact, full |-> full,
                      admitted |-> admitted, confirmed |-> confirmed]
        /\ cache' = IF (reuse \/ Fault = "SkipOptIn") /\ full /\ ~hit
                    THEN [key |-> k, stamp |-> stamp] ELSE cache
        /\ UNCHANGED <<reuse, phase, stamp, good>>

Close(mode) ==
    /\ phase = "opening"
    /\ phase' = mode
    /\ cache' = IF Fault = "Retain" THEN cache ELSE Empty
    /\ UNCHANGED <<reuse, stamp, good, visits, charges, reads, result>>

Next ==
    \/ Change
    \/ \E mode \in {"live", "failed"} : Close(mode)
    \/ \E k \in Keys, f, a, c \in BOOLEAN : Visit(k, f, a, c)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ phase \in {"opening", "live", "failed"} /\ reuse \in BOOLEAN
    /\ stamp \in {1, 2} /\ good \in BOOLEAN
    /\ cache \in {Empty} \cup [key : Keys, stamp : {1, 2}]
    /\ visits \in 0..3 /\ charges \in 0..3 /\ reads \in 0..visits
    /\ result \in {NoVisit} \cup [key : Keys, hit : BOOLEAN, exact : BOOLEAN,
             full : BOOLEAN, admitted : BOOLEAN, confirmed : BOOLEAN]

OptIn == result.hit => reuse
ExactObject == result.hit => result.exact
FullOnly == result.hit => result.full
StillAdmitted == visits # 0 => result.admitted
StillConfirmed == visits # 0 => result.confirmed
FullCost == charges = visits
Scoped == phase # "opening" => cache = Empty
NoReuse == ~(phase = "live" /\ visits = 3 /\ reads = 1)
NoRefresh == ~(visits = 3 /\ stamp = 2 /\ result.hit /\ reads = 2 /\ cache.stamp = 2)
=============================================================================
