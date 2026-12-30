-------------------------- MODULE RuralAuthority --------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Principals, MaxEpoch, BrokenStaleDelivery, BrokenStaleCommit
VARIABLES epoch, allowed, captured, capturedEpoch, delivered, admissions,
          proposed, committed, commitAdmissions
vars == <<epoch, allowed, captured, capturedEpoch, delivered, admissions,
          proposed, committed, commitAdmissions>>

\* One bounded read per principal. Old data snapshots confer no permission.
\* A delivered history entry records permission at admission, not forever.
Init ==
  /\ epoch = 0 /\ allowed = Principals /\ captured = {}
  /\ capturedEpoch = [p \in Principals |-> 0]
  /\ delivered = {} /\ admissions = {}
  /\ proposed = {} /\ committed = {} /\ commitAdmissions = {}
Capture(p) ==
  /\ p \in allowed \ captured
  /\ captured' = captured \cup {p}
  /\ capturedEpoch' = [capturedEpoch EXCEPT ![p] = epoch]
  /\ UNCHANGED <<epoch, allowed, delivered, admissions, proposed, committed, commitAdmissions>>
Revoke(p) ==
  /\ p \in allowed /\ epoch < MaxEpoch
  /\ epoch' = epoch + 1 /\ allowed' = allowed \ {p}
  /\ UNCHANGED <<captured, capturedEpoch, delivered, admissions, proposed, committed, commitAdmissions>>
Deliver(p) ==
  /\ p \in captured \ delivered
  /\ (p \in allowed \/ BrokenStaleDelivery)
  /\ delivered' = delivered \cup {p}
  /\ admissions' = admissions \cup
       {[principal |-> p, deliveryEpoch |-> epoch,
         captureEpoch |-> capturedEpoch[p], authorized |-> p \in allowed]}
  /\ UNCHANGED <<epoch, allowed, captured, capturedEpoch, proposed, committed, commitAdmissions>>
Propose(p) ==
  /\ p \in allowed \ proposed
  /\ proposed' = proposed \cup {p}
  /\ UNCHANGED <<epoch, allowed, captured, capturedEpoch, delivered, admissions, committed, commitAdmissions>>
Commit(p) ==
  /\ p \in proposed \ committed
  /\ (p \in allowed \/ BrokenStaleCommit)
  /\ committed' = committed \cup {p}
  /\ commitAdmissions' = commitAdmissions \cup
       {[principal |-> p, commitEpoch |-> epoch, authorized |-> p \in allowed]}
  /\ UNCHANGED <<epoch, allowed, captured, capturedEpoch, delivered, admissions, proposed>>
Next ==
  \E p \in Principals : Capture(p) \/ Revoke(p) \/ Deliver(p) \/ Propose(p) \/ Commit(p)
Spec == Init /\ [][Next]_vars
TypeOK ==
  /\ epoch \in 0..MaxEpoch /\ allowed \subseteq Principals
  /\ captured \subseteq Principals /\ delivered \subseteq captured
  /\ capturedEpoch \in [Principals -> 0..MaxEpoch]
  /\ proposed \subseteq Principals /\ committed \subseteq proposed
  /\ commitAdmissions \subseteq [principal : Principals, commitEpoch : 0..MaxEpoch, authorized : BOOLEAN]
  /\ admissions \subseteq [principal : Principals,
       deliveryEpoch : 0..MaxEpoch, captureEpoch : 0..MaxEpoch, authorized : BOOLEAN]
CurrentPermissionAtDelivery == \A a \in admissions : a.authorized
CurrentPermissionAtCommit == \A a \in commitAdmissions : a.authorized
NoEpochTimeTravel == \A a \in admissions : a.captureEpoch <= a.deliveryEpoch
=============================================================================
