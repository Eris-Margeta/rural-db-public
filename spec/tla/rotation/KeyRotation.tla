----------------------------- MODULE KeyRotation -----------------------------
EXTENDS Integers

CONSTANT Break
ASSUME Break \in {"None", "MissingBackup", "SameEndpoint", "StaleRestore",
                  "EarlyRetirement", "CompromiseRewrap"}

(* One wrapping successor and two independently held object closures. "live"
   and "backup" are separate objects. The old closure survives on the second
   installation until retirement; the primary custodian can be lost. Proofs
   are synthetic metadata for verification of the full closure, including
   its key, at one installation, policy stamp, and representation revision.

   A trace can advance to one authority change. The monotone policy is
   external to both installations and is never read out of a snapshot.
   Unavailability is allowed if a required successor is lost or compromised.
   Another rotation, physical evidence, and cryptographic behavior are
   outside the model. *)
Objects == {"live", "backup"}
Policies == {"initial", "revoked", "erased", "compromised", "admin-revoked"}
Installations == {"primary", "independent"}
Readers == {"current", "revocable"}
Representations == {"none", "rewrap", "fresh"}
Hosts == {"primary", "primary-crashed", "lost", "replacement", "replacement-crashed"}
Paths == {"old", "successor"}
NoProof == <<"none", "initial", "none">>
Proofs == {NoProof} \cup (Installations \X Policies \X {"rewrap", "fresh"})
EmptyAudit == <<"none">>

VARIABLES policy, host, staged, available, proofs, cut, view, applied, audit
vars == <<policy, host, staged, available, proofs, cut, view, applied, audit>>

Required(p) == IF p = "erased" THEN {"live"} ELSE Objects
RotationAllowed(p) == p /= "admin-revoked"
ReadAllowed(p, reader, object) ==
    /\ object \in Required(p)
    /\ ~(p = "revoked" /\ reader = "revocable")

LegalRepresentation(p, representation) ==
    /\ representation /= "none"
    /\ (p = "compromised" => representation = "fresh")

CanUseSuccessor(p, object) ==
    /\ cut # "old"
    /\ object \in available
    /\ LegalRepresentation(p, staged[object])

CanRestore(path) ==
    IF path = "old" THEN cut # "retired" /\ policy # "compromised"
    ELSE \A object \in Required(policy) : CanUseSuccessor(policy, object)

(* A policy stamp alone does not establish a proof. The candidate must still
   exist and its exact representation must match what was verified. *)
Verified(object) ==
    /\ object \in available
    /\ proofs[object][1] \in Installations
    /\ proofs[object][2] = policy /\ proofs[object][3] = staged[object]

Covered == {object \in Objects : Verified(object)}
Independent == {object \in Covered : proofs[object][1] = "independent"}
Fresh == {object \in Objects : staged[object] = "fresh"}
RotationAudit(kind) == <<kind, policy, Covered, Independent, Fresh>>

Init ==
    /\ policy = "initial" /\ host = "primary"
    /\ staged = [object \in Objects |-> "none"] /\ available = {}
    /\ proofs = [object \in Objects |-> NoProof]
    /\ cut = "old" /\ view = "old" /\ applied = "initial"
    /\ audit = EmptyAudit

ChangePolicy(p) ==
    /\ policy = "initial" /\ p \in Policies \ {"initial"}
    /\ policy' = p /\ audit' = EmptyAudit
    /\ UNCHANGED <<host, staged, available, proofs, cut, view, applied>>

Stage(object, representation) ==
    /\ host = "primary" /\ cut = "old" /\ RotationAllowed(policy)
    /\ object \in Required(policy) /\ LegalRepresentation(policy, representation)
    /\ staged[object] = "none" \/ (staged[object] = "rewrap" /\ representation = "fresh")
    /\ staged' = [staged EXCEPT ![object] = representation]
    /\ available' = available \cup {object}
    /\ proofs' = [proofs EXCEPT ![object] = NoProof]
    /\ audit' = EmptyAudit
    /\ UNCHANGED <<policy, host, cut, view, applied>>

Verify(object, installation) ==
    /\ host = "primary" /\ RotationAllowed(policy)
    /\ object \in Required(policy) \cap available
    /\ installation = "independent" \/ Break = "SameEndpoint"
    /\ LegalRepresentation(policy, staged[object]) \/ Break = "CompromiseRewrap"
    /\ proofs' = [proofs EXCEPT ![object] = <<installation, policy, staged[object]>>]
    /\ audit' = EmptyAudit
    /\ UNCHANGED <<policy, host, staged, available, cut, view, applied>>

Promote ==
    /\ host = "primary" /\ cut = "old" /\ RotationAllowed(policy)
    /\ LET need == IF Break = "MissingBackup" THEN {"live"} ELSE Required(policy)
           verifiers == IF Break = "SameEndpoint" THEN Covered ELSE Independent
       IN /\ need \subseteq verifiers
          /\ (policy = "compromised" /\ Break # "CompromiseRewrap" => need \subseteq Fresh)
    /\ cut' = "promoted" /\ audit' = RotationAudit("promote")
    /\ UNCHANGED <<policy, host, staged, available, proofs, view, applied>>

Retire ==
    /\ host = "primary" /\ cut = "promoted" /\ RotationAllowed(policy)
    /\ LET need == IF Break = "EarlyRetirement" THEN {"live"} ELSE Required(policy)
       IN /\ need \subseteq Independent
          /\ (policy = "compromised" => need \subseteq Fresh)
    /\ cut' = "retired" /\ audit' = RotationAudit("retire")
    /\ UNCHANGED <<policy, host, staged, available, proofs, view, applied>>

LoseSuccessor(object) ==
    /\ cut = "promoted" /\ object \in available
    /\ available' = available \ {object} /\ audit' = EmptyAudit
    /\ UNCHANGED <<policy, host, staged, proofs, cut, view, applied>>

Crash ==
    /\ host \in {"primary", "replacement"}
    /\ host' = IF host = "primary" THEN "primary-crashed" ELSE "replacement-crashed"
    /\ audit' = EmptyAudit
    /\ UNCHANGED <<policy, staged, available, proofs, cut, view, applied>>

Reopen ==
    /\ host \in {"primary-crashed", "replacement-crashed"}
    /\ host = "replacement-crashed" => CanRestore(view)
    /\ host' = IF host = "primary-crashed" THEN "primary" ELSE "replacement"
    /\ applied' = policy /\ audit' = EmptyAudit
    /\ UNCHANGED <<policy, staged, available, proofs, cut, view>>

LosePrimary ==
    /\ host \in {"primary", "primary-crashed"}
    /\ host' = "lost" /\ audit' = EmptyAudit
    /\ UNCHANGED <<policy, staged, available, proofs, cut, view, applied>>

(* The replacement verifies the exact surviving closure for its chosen path.
   Even if it selects the old metadata, it synchronizes current authority
   before exposing objects. The snapshot contains an obsolete initial policy. *)
Restore(path) ==
    /\ host = "lost" /\ CanRestore(path)
    /\ host' = "replacement" /\ view' = path
    /\ LET restoredPolicy == IF path = "old" /\ Break = "StaleRestore" THEN "initial" ELSE policy
       IN /\ applied' = restoredPolicy /\ audit' = <<"restore", policy, restoredPolicy>>
    /\ UNCHANGED <<policy, staged, available, proofs, cut>>

Refresh ==
    /\ host = "replacement" /\ CanRestore(view)
    /\ applied' = policy /\ audit' = EmptyAudit
    /\ UNCHANGED <<policy, host, staged, available, proofs, cut, view>>

Read(reader, object, path) ==
    /\ host \in {"primary", "replacement"}
    /\ host = "replacement" => path = view
    /\ LET checkPolicy == IF host = "replacement" THEN applied ELSE policy
       IN /\ (checkPolicy = policy \/ (Break = "StaleRestore" /\ host = "replacement" /\ view = "old"))
          /\ ReadAllowed(checkPolicy, reader, object)
    /\ IF path = "old" THEN cut # "retired" /\ policy # "compromised"
       ELSE CanUseSuccessor(policy, object)
    /\ audit' = <<"read", policy, reader, object, path,
                  IF path = "old" THEN "old" ELSE staged[object]>>
    /\ UNCHANGED <<policy, host, staged, available, proofs, cut, view, applied>>

Next ==
    \/ \E p \in Policies : ChangePolicy(p)
    \/ \E object \in Objects, r \in {"rewrap", "fresh"} : Stage(object, r)
    \/ \E object \in Objects, installation \in Installations : Verify(object, installation)
    \/ Promote \/ Retire
    \/ \E object \in Objects : LoseSuccessor(object)
    \/ Crash \/ Reopen \/ LosePrimary \/ Refresh
    \/ \E path \in Paths : Restore(path)
    \/ \E reader \in Readers, object \in Objects, path \in Paths : Read(reader, object, path)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ policy \in Policies /\ host \in Hosts /\ view \in Paths /\ applied \in Policies
    /\ staged \in [Objects -> Representations] /\ available \subseteq {o \in Objects : staged[o] # "none"}
    /\ proofs \in [Objects -> Proofs] /\ cut \in {"old", "promoted", "retired"}

PromotionCoversRequired ==
    IF audit[1] = "promote" THEN Required(audit[2]) \subseteq audit[3] ELSE TRUE

IndependentPromotion ==
    IF audit[1] = "promote" THEN Required(audit[2]) \subseteq audit[4] ELSE TRUE

FreshAfterCompromise ==
    IF audit[1] = "promote" THEN audit[2] = "compromised" => Required(audit[2]) \subseteq audit[5]
    ELSE TRUE

RetirementCoversSuccessors ==
    IF audit[1] = "retire"
    THEN /\ Required(audit[2]) \subseteq audit[4]
         /\ (audit[2] = "compromised" => Required(audit[2]) \subseteq audit[5])
    ELSE TRUE

RestoreAppliesCurrentPolicy ==
    IF audit[1] = "restore" THEN audit[2] = audit[3] ELSE TRUE

CurrentPolicyDelivery ==
    IF audit[1] = "read" THEN ReadAllowed(audit[2], audit[3], audit[4]) ELSE TRUE

NoCompromisedRead ==
    IF audit[1] = "read" THEN audit[2] = "compromised" => audit[6] = "fresh" ELSE TRUE

NoOldPathAfterRetirement ==
    IF audit[1] = "read" THEN cut = "retired" => audit[5] = "successor" ELSE TRUE

=============================================================================
