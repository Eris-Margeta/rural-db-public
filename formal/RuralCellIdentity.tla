------------------------- MODULE RuralCellIdentity -------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS BrokenCopy, BrokenRestore
Rights == {"writer", "spend", "execute"}
Modes == {"absent", "inspect", "import", "fork", "restore"}
VARIABLES capsule, mode, cell, instance, ancestry, grants, issued,
          epoch, allowed, currentHold, surviving, seenEpoch, seenHold,
          reconciled, quarantined, effects
vars == <<capsule, mode, cell, instance, ancestry, grants, issued,
          epoch, allowed, currentHold, surviving, seenEpoch, seenHold,
          reconciled, quarantined, effects>>

\* Capsule fields are historical claims, never a credential accepted by an issuer.
Historical == [cell |-> "original", root |-> 0, epoch |-> 0,
               grants |-> Rights, hold |-> FALSE]
Init ==
  /\ capsule = Historical
  /\ mode = "absent" /\ cell = "none" /\ instance = "none"
  /\ ancestry = {} /\ grants = {} /\ issued = FALSE
  /\ epoch = 0 /\ allowed = Rights /\ currentHold = FALSE
  /\ surviving = TRUE /\ seenEpoch = 0 /\ seenHold = FALSE
  /\ reconciled = FALSE /\ quarantined = TRUE /\ effects = {}

Materialize(m) ==
  /\ mode = "absent" /\ m \in Modes \ {"absent"}
  /\ mode' = m /\ instance' = "new-instance"
  /\ cell' = IF m = "fork" THEN "independent" ELSE capsule.cell
  /\ ancestry' = IF m = "fork" THEN {capsule.cell} ELSE {}
  /\ grants' = IF BrokenCopy /\ m \in {"inspect", "import", "fork"}
                  THEN capsule.grants ELSE {}
  /\ UNCHANGED <<capsule, issued, epoch, allowed, currentHold, surviving,
                 seenEpoch, seenHold, reconciled, quarantined, effects>>

\* Newer accepted facts may include either revocation or a pending obligation.
Advance ==
  /\ epoch = 0
  /\ epoch' = 1
  /\ \E a \in {Rights, {}}, h \in BOOLEAN :
       /\ allowed' = a /\ currentHold' = h
  /\ UNCHANGED <<capsule, mode, cell, instance, ancestry, grants, issued,
                 surviving, seenEpoch, seenHold, reconciled, quarantined, effects>>

LoseNewerFacts ==
  /\ epoch = 1 /\ surviving
  /\ surviving' = FALSE
  /\ UNCHANGED <<capsule, mode, cell, instance, ancestry, grants, issued,
                 epoch, allowed, currentHold, seenEpoch, seenHold,
                 reconciled, quarantined, effects>>

Reconcile ==
  /\ mode = "restore" /\ surviving
  /\ seenEpoch' = epoch /\ seenHold' = currentHold
  /\ reconciled' = TRUE /\ quarantined' = FALSE
  /\ UNCHANGED <<capsule, mode, cell, instance, ancestry, grants, issued,
                 epoch, allowed, currentHold, surviving, effects>>

\* External current authority admits a fresh instance explicitly. Historical
\* ancestry is never consulted. A restored instance must first catch up.
Admit ==
  /\ mode \in {"import", "fork", "restore"}
  /\ mode = "restore" =>
       (reconciled /\ ~quarantined /\ seenEpoch = epoch /\ surviving)
  /\ grants' = allowed /\ issued' = TRUE
  /\ seenEpoch' = epoch /\ seenHold' = currentHold
  /\ UNCHANGED <<capsule, mode, cell, instance, ancestry, epoch, allowed,
                 currentHold, surviving, reconciled, quarantined, effects>>

Effect(r) ==
  /\ mode # "absent" /\ r \in Rights
  /\ IF BrokenRestore /\ mode = "restore"
        THEN /\ epoch = 1 /\ r \in capsule.grants
        ELSE /\ r \in grants /\ r \in allowed /\ seenEpoch = epoch
             /\ mode # "inspect"
             /\ mode = "restore" =>
                  (reconciled /\ ~quarantined /\ surviving)
             /\ r = "spend" => ~seenHold
  /\ effects' = effects \cup
       {[right |-> r, authorized |-> (issued /\ r \in allowed /\ seenEpoch = epoch),
         recoverySafe |-> (mode # "restore" \/
            (reconciled /\ ~quarantined /\ surviving /\ seenEpoch = epoch)),
         covered |-> (r # "spend" \/ ~currentHold)]}
  /\ UNCHANGED <<capsule, mode, cell, instance, ancestry, grants, issued,
                 epoch, allowed, currentHold, surviving, seenEpoch, seenHold,
                 reconciled, quarantined>>
Next == (\E m \in Modes : Materialize(m)) \/ Advance \/ LoseNewerFacts
        \/ Reconcile \/ Admit \/ (\E r \in Rights : Effect(r))
Spec == Init /\ [][Next]_vars
TypeOK ==
  /\ capsule = Historical /\ mode \in Modes
  /\ cell \in {"none", "original", "independent"}
  /\ instance \in {"none", "new-instance"}
  /\ ancestry \subseteq {"original"} /\ grants \subseteq Rights
  /\ epoch \in 0..1 /\ seenEpoch \in 0..1 /\ allowed \subseteq Rights
  /\ <<issued, currentHold, surviving, seenHold, reconciled, quarantined>>
       \in BOOLEAN \X BOOLEAN \X BOOLEAN \X BOOLEAN \X BOOLEAN \X BOOLEAN
  /\ effects \subseteq [right : Rights, authorized : BOOLEAN,
                         recoverySafe : BOOLEAN, covered : BOOLEAN]
HistoricalMetadataImmutable == capsule = Historical
CopyDoesNotGrant == ~issued => grants = {}
ForkIdentityAndInertAncestry ==
  mode = "fork" => (cell # capsule.cell /\ ancestry = {capsule.cell}
                    /\ (~issued => grants = {}))
RestoredEffectsQuarantined == \A e \in effects : e.recoverySafe
CurrentAuthorityAtEffect == \A e \in effects : e.authorized
PendingHoldsRespected == \A e \in effects : e.covered
=============================================================================
