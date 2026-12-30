---------------------------- MODULE RuralIntake ----------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS Events, BrokenForgetFence, BrokenAddCorrection

VARIABLES active, everAccepted, acceptedHistory, deletedEver, acked,
          reportVersion, reportValue

vars == <<active, everAccepted, acceptedHistory, deletedEver, acked,
          reportVersion, reportValue>>

(* Acceptance abstracts one atomic durable transaction. This model does not
   model journal I/O or fsync; those obligations belong to the kernel model.
   Each event contributes one unit. Deleted IDs cannot represent new facts. *)
Init ==
    /\ active = {}
    /\ everAccepted = {}
    /\ acceptedHistory = {}
    /\ deletedEver = {}
    /\ acked = {}
    /\ reportVersion = 0
    /\ reportValue = 0

AcceptFresh(e) ==
    /\ e \notin everAccepted
    /\ active' = active \cup {e}
    /\ everAccepted' = everAccepted \cup {e}
    /\ acceptedHistory' = acceptedHistory \cup {e}
    /\ UNCHANGED <<deletedEver, acked, reportVersion, reportValue>>

Retry(e) ==
    /\ e \in everAccepted
    /\ UNCHANGED vars

Delete(e) ==
    /\ e \in active
    /\ active' = active \ {e}
    /\ deletedEver' = deletedEver \cup {e}
    /\ everAccepted' = IF BrokenForgetFence
                        THEN everAccepted \ {e} ELSE everAccepted
    /\ UNCHANGED <<acceptedHistory, acked, reportVersion, reportValue>>

Ack(e) ==
    /\ e \in everAccepted \ acked
    /\ acked' = acked \cup {e}
    /\ UNCHANGED <<active, everAccepted, acceptedHistory, deletedEver,
                   reportVersion, reportValue>>

InitialReport ==
    /\ reportVersion = 0
    /\ reportVersion' = 1
    /\ reportValue' = 2
    /\ UNCHANGED <<active, everAccepted, acceptedHistory, deletedEver, acked>>

CorrectReport ==
    /\ reportVersion = 1
    /\ reportVersion' = 2
    /\ reportValue' = IF BrokenAddCorrection THEN reportValue + 3 ELSE 3
    /\ UNCHANGED <<active, everAccepted, acceptedHistory, deletedEver, acked>>

Next ==
    \/ \E e \in Events : AcceptFresh(e) \/ Retry(e) \/ Delete(e) \/ Ack(e)
    \/ InitialReport
    \/ CorrectReport

Spec == Init /\ [][Next]_vars

Aggregate == Cardinality(active) + reportValue

TypeOK ==
    /\ active \subseteq Events
    /\ everAccepted \subseteq Events
    /\ acceptedHistory \subseteq Events
    /\ deletedEver \subseteq Events
    /\ acked \subseteq Events
    /\ reportVersion \in 0..2
    /\ reportValue \in {0, 2, 3, 5}

DeletedNeverResurrected == deletedEver \intersect active = {}
ReceiptFence ==
    /\ acked \subseteq everAccepted
    /\ active \subseteq everAccepted
    /\ everAccepted \subseteq acceptedHistory
ReplacementCorrect ==
    reportValue = CASE reportVersion = 0 -> 0
                   [] reportVersion = 1 -> 2
                   [] OTHER -> 3

=============================================================================
