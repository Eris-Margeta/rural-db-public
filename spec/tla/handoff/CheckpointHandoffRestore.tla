---------------------- MODULE CheckpointHandoffRestore ------------------------
CONSTANT Break
ASSUME Break \in {"None", "FallbackToLoose", "AllowExtra", "IssuePartial", "TrustArchivePin"}

(* Cold restoration begins with a separately saved pin, a private archive
   candidate and no live grant or resident keeper. Required abstracts the
   dependencies visited by replay. Every candidate row authenticates as an
   immutable record, including the row outside the required set.
   The existing CheckpointHandoff model covers life after issuance. *)
IndependentPin == "base"
OtherPin == "sibling"
Required(pin) ==
    IF pin = IndependentPin THEN {"root", "outcome"} ELSE {"sibling-root", "sibling-outcome"}
Archive(pin, rows) == [pin |-> pin, rows |-> rows]
Archives ==
    {Archive(IndependentPin, Required(IndependentPin)),
     Archive(IndependentPin, {"root"}),
     Archive(IndependentPin, Required(IndependentPin) \cup {"unreachable"}),
     Archive(OtherPin, Required(OtherPin))}
LooseChoices == {{}, {"outcome"}}
Phases == {"idle", "copying", "sealed", "refused", "issued"}
NoGrant == [pin |-> "none", rows |-> {}, sealed |-> FALSE]

VARIABLES archive, loose, phase, copied, grant, partialInterrupted
vars == <<archive, loose, phase, copied, grant, partialInterrupted>>

Init ==
    /\ archive \in Archives /\ loose \in LooseChoices
    /\ phase = "idle" /\ copied = {} /\ grant = NoGrant /\ partialInterrupted = FALSE

Begin ==
    /\ phase = "idle"
    /\ phase' = IF archive.pin = IndependentPin \/ Break = "TrustArchivePin"
                THEN "copying" ELSE "refused"
    /\ UNCHANGED <<archive, loose, copied, grant, partialInterrupted>>

Copy(row) ==
    /\ phase = "copying" /\ row \in archive.rows \ copied
    /\ copied' = copied \cup {row}
    /\ UNCHANGED <<archive, loose, phase, grant, partialInterrupted>>

(* Completion stands for finishing the index and verifying its sealed
   read-only descriptor before replay can admit a grant. *)
Seal ==
    /\ phase = "copying" /\ copied = archive.rows
    /\ phase' = "sealed"
    /\ UNCHANGED <<archive, loose, copied, grant, partialInterrupted>>

Partial == copied # {} /\ copied # archive.rows

Interrupt ==
    /\ phase \in {"copying", "sealed"}
    /\ phase' = "idle" /\ copied' = {}
    /\ partialInterrupted' = (partialInterrupted \/ Partial)
    /\ UNCHANGED <<archive, loose, grant>>

ReplayAllows ==
    LET required == Required(archive.pin)
        readable == IF Break = "FallbackToLoose" THEN copied \cup loose ELSE copied
    IN /\ required \subseteq readable
       /\ (copied \subseteq required \/ Break = "AllowExtra")

CopyGrant(sealed) == [pin |-> archive.pin, rows |-> copied, sealed |-> sealed]

Replay ==
    /\ phase = "sealed"
    /\ IF ReplayAllows
       THEN /\ phase' = "issued" /\ grant' = CopyGrant(TRUE)
       ELSE /\ phase' = "refused" /\ grant' = NoGrant
    /\ UNCHANGED <<archive, loose, copied, partialInterrupted>>

IssuePartial ==
    /\ Break = "IssuePartial" /\ phase = "copying" /\ Partial
    /\ phase' = "issued" /\ grant' = CopyGrant(FALSE)
    /\ UNCHANGED <<archive, loose, copied, partialInterrupted>>

Next ==
    \/ Begin \/ Seal \/ Interrupt \/ Replay \/ IssuePartial
    \/ \E row \in archive.rows : Copy(row)
Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ archive \in Archives /\ loose \in LooseChoices /\ phase \in Phases
    /\ copied \subseteq archive.rows /\ partialInterrupted \in BOOLEAN
    /\ grant \in {NoGrant, CopyGrant(TRUE), CopyGrant(FALSE)}
    /\ (phase = "issued") = (grant # NoGrant)

PinnedIssuance == grant # NoGrant => grant.pin = IndependentPin
CompleteArchivedPrefix == grant # NoGrant => Required(IndependentPin) \subseteq grant.rows
OnlyReachableRecords == grant # NoGrant => grant.rows \subseteq Required(IndependentPin)
SealedBeforeIssuance == grant # NoGrant => grant.sealed /\ grant.rows = archive.rows

(* A violated reachability claim witnesses a clean retry from the pin
   after a partial construction was discarded, with no loose records. *)
NoRetryWithoutLoose == ~(partialInterrupted /\ loose = {} /\ grant # NoGrant)
=============================================================================
