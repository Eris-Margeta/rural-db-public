----------------------------- MODULE CollectOne -----------------------------
EXTENDS Integers

CONSTANT Break
ASSUME Break \in {"None", "StaleIdentity", "AdmitDecided", "EarlyUnlink",
                  "CreditWithoutBarrier", "LastCopy", "LivePin"}

(* Offline collection of one loose object, modeled after collection.zig,
   collection_record.zig and collection_file.zig. One exact retained ticket
   binds the original physical identity. Identities 1 and 2 have identical
   bytes; 0 means the name is absent. A caller holds the lock for each apply.
   The host freezes policy, reference and survival evidence while it is held.
   The booleans stand for independently checked conditions, including a walk
   of the entire replay closure. Directory barriers make the respective
   namespace durable. No claims are made about media or policy authenticity. *)
RecordStates == {"idle", "offered", "decided", "completed", "voided"}
WorkStates == {"idle", "decision-file", "decision-renamed", "remove", "unlinked",
               "shard-synced", "completion-file", "completion-renamed", "answer"}
EmptyAudit == <<"none">>

VARIABLE state

Init ==
    state = [
        record |-> "idle", durableRecord |-> "idle", work |-> "idle",
        identity |-> 1, durableIdentity |-> 1, offeredIdentity |-> 0,
        pinned |-> FALSE, referenced |-> FALSE, survivor |-> TRUE, allowed |-> TRUE,
        unlinkedThisCall |-> FALSE, credits |-> 0, audit |-> EmptyAudit
    ]

Idle == state.work = "idle"

(* Host-side events may change current authorization between calls. *)
ChangeGuard ==
    /\ Idle
    /\ \E hold, reference, otherCopy, permission \in BOOLEAN :
        state' = [state EXCEPT !.pinned = hold, !.referenced = reference,
                   !.survivor = otherCopy, !.allowed = permission, !.audit = EmptyAudit]

Guard ==
    /\ state.allowed /\ ~state.referenced
    /\ state.survivor \/ Break = "LastCopy"
    /\ ~state.pinned \/ Break = "LivePin"

SameIdentity == state.identity = state.offeredIdentity \/ Break = "StaleIdentity"

Offer ==
    /\ Idle /\ state.record = "idle" /\ state.identity # 0
    /\ state.allowed /\ ~state.referenced /\ ~state.pinned /\ state.survivor
    /\ state' = [state EXCEPT !.record = "offered", !.durableRecord = "offered",
                 !.offeredIdentity = state.identity, !.audit = EmptyAudit]

(* An intervening maintenance publication can replace the loose file with
   byte-identical content. The old ticket still designates the first file. *)
RepublishSameBytes ==
    /\ Idle /\ state.record = "offered" /\ state.identity = 1
    /\ state' = [state EXCEPT !.identity = 2, !.durableIdentity = 2, !.audit = EmptyAudit]

OrdinaryOpen ==
    /\ Idle /\ (state.record # "decided" \/ Break = "AdmitDecided")
    /\ LET selected == IF state.record = "offered" THEN "voided" ELSE state.record
       IN state' = [state EXCEPT !.record = selected, !.durableRecord = selected,
                    !.audit = <<"open", state.record>>]

BeginApply(ticket) ==
    /\ Idle /\ ticket = state.offeredIdentity
    /\ state.record \in {"offered", "decided", "completed"}
    /\ Guard
    /\ state.record = "offered" => state.identity # 0 /\ SameIdentity
    /\ LET next == CASE state.record = "offered" -> "decision-file"
                      [] state.record = "decided" -> "remove"
                      [] OTHER -> "answer"
       IN state' = [state EXCEPT !.durableRecord = state.record, !.work = next,
                    !.unlinkedThisCall = FALSE, !.audit = EmptyAudit]

RenameDecision ==
    /\ state.work = "decision-file"
    /\ state' = [state EXCEPT !.record = "decided", !.work = "decision-renamed"]

SyncDecision ==
    /\ state.work = "decision-renamed"
    /\ state' = [state EXCEPT !.durableRecord = "decided", !.work = "remove"]

Unlink ==
    /\ state.work = "remove" \/ (Break = "EarlyUnlink" /\ state.work = "decision-renamed")
    /\ Guard /\ state.identity # 0 /\ SameIdentity
    /\ state' = [state EXCEPT !.identity = 0, !.work = "unlinked", !.unlinkedThisCall = TRUE,
                 !.audit = <<"unlink", state.durableRecord, state.identity, state.offeredIdentity,
                             state.survivor, state.pinned, state.allowed, state.referenced>>]

(* If the name is already absent, recovery still syncs the shard. It does
   not turn that observation into a newly credited unlink. *)
SyncShard ==
    /\ state.work \in {"remove", "unlinked"} /\ state.identity = 0
    /\ state' = [state EXCEPT !.durableIdentity =
                     IF Break = "CreditWithoutBarrier" THEN state.durableIdentity ELSE 0,
                 !.work = "shard-synced", !.audit = EmptyAudit]

PrepareCompletion ==
    /\ state.work = "shard-synced"
    /\ state' = [state EXCEPT !.work = "completion-file"]

RenameCompletion ==
    /\ state.work = "completion-file"
    /\ state' = [state EXCEPT !.record = "completed", !.work = "completion-renamed"]

SyncCompletion ==
    /\ state.work = "completion-renamed"
    /\ state' = [state EXCEPT !.durableRecord = "completed", !.work = "answer"]

Answer ==
    /\ state.work = "answer"
    /\ LET credit == IF state.unlinkedThisCall THEN 1 ELSE 0
       IN state' = [state EXCEPT !.work = "idle", !.unlinkedThisCall = FALSE,
                    !.credits = @ + credit,
                    !.audit = <<"answer", credit, state.durableIdentity, state.durableRecord>>]

(* A process interruption keeps the current directory entries. A device
   cut may keep either namespace image independently until its own sync.
   Both drop any in-memory claim to have performed this call's unlink. *)
Interrupt ==
    /\ ~Idle
    /\ state' = [state EXCEPT !.work = "idle", !.unlinkedThisCall = FALSE, !.audit = EmptyAudit]

PowerCut ==
    /\ ~Idle \/ state.record # state.durableRecord \/ state.identity # state.durableIdentity
    /\ \E savedRecord \in {state.record, state.durableRecord},
          savedIdentity \in {state.identity, state.durableIdentity} :
        state' = [state EXCEPT !.record = savedRecord, !.durableRecord = savedRecord,
                  !.identity = savedIdentity, !.durableIdentity = savedIdentity,
                  !.work = "idle", !.unlinkedThisCall = FALSE, !.audit = EmptyAudit]

Next ==
    \/ ChangeGuard \/ Offer \/ RepublishSameBytes \/ OrdinaryOpen
    \/ \E ticket \in 1..2 : BeginApply(ticket)
    \/ RenameDecision \/ SyncDecision \/ Unlink \/ SyncShard
    \/ PrepareCompletion \/ RenameCompletion \/ SyncCompletion \/ Answer
    \/ Interrupt \/ PowerCut

Spec == Init /\ [][Next]_state

TypeOK ==
    /\ state.record \in RecordStates /\ state.durableRecord \in RecordStates /\ state.work \in WorkStates
    /\ state.identity \in 0..2 /\ state.durableIdentity \in 0..2 /\ state.offeredIdentity \in 0..2
    /\ state.pinned \in BOOLEAN /\ state.referenced \in BOOLEAN /\ state.survivor \in BOOLEAN
    /\ state.allowed \in BOOLEAN /\ state.unlinkedThisCall \in BOOLEAN /\ state.credits \in Nat

UnlinkMatchesTicket ==
    IF state.audit[1] = "unlink" THEN state.audit[3] = state.audit[4] ELSE TRUE

OrdinaryOpenCannotCrossDecision ==
    IF state.audit[1] = "open" THEN state.audit[2] # "decided" ELSE TRUE

UnlinkRequiresDurableDecision ==
    IF state.audit[1] = "unlink" THEN state.audit[2] = "decided" ELSE TRUE

CreditRequiresBarriers ==
    IF state.audit[1] = "answer" /\ state.audit[2] = 1
    THEN state.audit[3] = 0 /\ state.audit[4] = "completed"
    ELSE TRUE

UnlinkKeepsSurvivor ==
    IF state.audit[1] = "unlink" THEN state.audit[5] ELSE TRUE

UnlinkRespectsPins ==
    IF state.audit[1] = "unlink" THEN ~state.audit[6] ELSE TRUE

UnlinkRespectsAuthorityAndHistory ==
    IF state.audit[1] = "unlink" THEN state.audit[7] /\ ~state.audit[8] ELSE TRUE

CompletionMeansDurableAbsence ==
    state.durableRecord = "completed" => state.durableIdentity = 0

OneCreditPerTicket == state.credits <= 1

=============================================================================
