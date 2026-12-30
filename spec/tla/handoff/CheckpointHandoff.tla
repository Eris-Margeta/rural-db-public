-------------------------- MODULE CheckpointHandoff ---------------------------
EXTENDS Integers, FiniteSets

CONSTANT Break
ASSUME Break \in {"None", "IssueIncomplete", "IssueLinked", "IssueWritable",
                  "AcceptSubstitute", "IgnoreTicket", "IgnoreTransport", "NeedOriginal",
                  "SkipOpenBranch", "SkipServeBranch", "SkipArchiveCustody",
                  "SkipEscrowCustody", "CorruptFallback"}

(* transaction_checkpoint_handoff.zig and its indexed open/read paths.
   One certified pin and outcome, two branches, one unlinked escrow file.
   The archive identity and escrow stamp stand for their checked metadata.
   The trusted transport can retain a duplicate across worker death. A ticket
   can outlive every reference, but it cannot recreate the unlinked file.
   Hashes are abstract identities. Read outcomes separate authenticated hits
   and misses from errors authenticating a page or the entire object. *)
Base == <<"left", 1>>
Successor == <<"left", 2>>
NoCut == <<"none", 0>>
Cuts == {Base, Successor, <<"right", 1>>, <<"right", 2>>}
Ancestor(pin, head) == pin[1] = head[1] /\ pin[2] <= head[2]
Closure == {"root", "outcome"}
Origins == {"supervisor", "duplicate"}
ArchiveStatuses == {"original", "replaced", "withdrawn"}

Artifact(stamp, ro, private, objects, verified) ==
    [stamp |-> stamp, ro |-> ro, unlinked |-> private, objects |-> objects, verified |-> verified]
Complete == Artifact("escrow", TRUE, TRUE, Closure, TRUE)
Incomplete == Artifact("escrow", TRUE, TRUE, {"root"}, FALSE)
Linked == Artifact("linked", TRUE, FALSE, Closure, TRUE)
Writable == Artifact("escrow", FALSE, TRUE, Closure, TRUE)
Substitute == Artifact("substitute", TRUE, TRUE, Closure, TRUE)
NoFile == Artifact("none", FALSE, FALSE, {}, FALSE)
IssueFiles == {Complete, Incomplete, Linked, Writable}
Verified(file) == file.ro /\ file.unlinked /\ file.objects = Closure /\ file.verified

Ticket(file) == [pin |-> Base, stamp |-> file.stamp, root |-> "verified-root", backing |-> "original"]
Altered(ticket) == [ticket EXCEPT !.root = "altered-root"]
NoTicket == [pin |-> NoCut, stamp |-> "none", root |-> "none", backing |-> "none"]
NoGrant == [file |-> NoFile, ticket |-> NoTicket]
Idle == [file |-> NoFile, ticket |-> NoTicket, trusted |-> FALSE, opened |-> NoCut]
Lookups == {"hit", "miss", "corrupt-page", "corrupt-object"}
NoRead == [lookup |-> "none", source |-> "none", custody |-> FALSE, exact |-> FALSE,
           cold |-> FALSE, onlyDuplicate |-> FALSE, successor |-> FALSE]

VARIABLES selected, archive, grant, held, escrowIntact, worker, restarted, primary, read
vars == <<selected, archive, grant, held, escrowIntact, worker, restarted, primary, read>>
Refs == Cardinality(held) + (IF worker = Idle THEN 0 ELSE 1)
LiveCustody(ticket) == archive = ticket.backing /\ escrowIntact

Init ==
    /\ selected = Base /\ archive = "original" /\ grant = NoGrant /\ held = {}
    /\ escrowIntact = TRUE /\ worker = Idle /\ restarted = FALSE /\ read = NoRead
    /\ primary \in BOOLEAN

Issue(file) ==
    /\ grant = NoGrant /\ archive = "original" /\ Ancestor(Base, selected)
    /\ \/ Verified(file)
       \/ Break = "IssueIncomplete" /\ file = Incomplete
       \/ Break = "IssueLinked" /\ file = Linked
       \/ Break = "IssueWritable" /\ file = Writable
    /\ grant' = [file |-> file, ticket |-> Ticket(file)] /\ held' = {"supervisor"}
    /\ UNCHANGED <<selected, archive, escrowIntact, worker, restarted, primary, read>>

Duplicate ==
    /\ "supervisor" \in held /\ "duplicate" \notin held
    /\ held' = held \cup {"duplicate"}
    /\ UNCHANGED <<selected, archive, grant, escrowIntact, worker, restarted, primary, read>>

Drop(reference) ==
    /\ reference \in held /\ held' = held \ {reference}
    /\ UNCHANGED <<selected, archive, grant, escrowIntact, worker, restarted, primary, read>>

ChangeArchive(status) ==
    /\ archive = "original" /\ status \in ArchiveStatuses \ {"original"} /\ archive' = status
    /\ UNCHANGED <<selected, grant, held, escrowIntact, worker, restarted, primary, read>>

ChangeEscrow ==
    /\ Refs > 0 /\ escrowIntact /\ escrowIntact' = FALSE
    /\ UNCHANGED <<selected, archive, grant, held, worker, restarted, primary, read>>

Advance ==
    /\ selected = Base /\ selected' = Successor
    /\ worker' = IF worker.opened = Base THEN [worker EXCEPT !.opened = Successor] ELSE worker
    /\ UNCHANGED <<archive, grant, held, escrowIntact, restarted, primary, read>>

SelectSibling ==
    /\ selected[1] = "left" /\ selected' = <<"right", selected[2]>>
    /\ UNCHANGED <<archive, grant, held, escrowIntact, worker, restarted, primary, read>>

Adopt(ticket, file, trusted) ==
    /\ worker = Idle /\ held # {} /\ LiveCustody(ticket)
    /\ (Break # "NeedOriginal" \/ "supervisor" \in held)
    /\ (trusted \/ Break = "IgnoreTransport")
    /\ (ticket = grant.ticket \/ Break = "IgnoreTicket")
    /\ file.ro /\ file.unlinked
    /\ (file.stamp = ticket.stamp \/ Break = "AcceptSubstitute")
    /\ worker' = [file |-> file, ticket |-> ticket, trusted |-> trusted, opened |-> NoCut]
    /\ UNCHANGED <<selected, archive, grant, held, escrowIntact, restarted, primary, read>>

Open ==
    /\ worker # Idle /\ worker.opened = NoCut /\ LiveCustody(worker.ticket)
    /\ (Ancestor(worker.ticket.pin, selected) \/ Break = "SkipOpenBranch")
    /\ worker' = [worker EXCEPT !.opened = selected]
    /\ UNCHANGED <<selected, archive, grant, held, escrowIntact, restarted, primary, read>>

Close ==
    /\ worker # Idle /\ worker' = Idle
    /\ UNCHANGED <<selected, archive, grant, held, escrowIntact, restarted, primary, read>>

Crash ==
    /\ worker.opened # NoCut /\ worker' = Idle /\ restarted' = TRUE
    /\ UNCHANGED <<selected, archive, grant, held, escrowIntact, primary, read>>

Read(lookup) ==
    /\ worker.opened # NoCut
    /\ LET custody == LiveCustody(worker.ticket)
           exact == worker.opened = selected /\ Ancestor(worker.ticket.pin, selected)
           allowed == /\ (archive = worker.ticket.backing \/ Break = "SkipArchiveCustody")
                      /\ (escrowIntact \/ Break = "SkipEscrowCustody")
                      /\ (exact \/ Break = "SkipServeBranch")
           source == IF allowed
                     THEN CASE lookup = "hit" -> "escrow"
                            [] primary /\ (lookup = "miss" \/ Break = "CorruptFallback") -> "primary"
                            [] OTHER -> "refused"
                     ELSE "refused"
       IN read' = [lookup |-> lookup, source |-> source, custody |-> custody, exact |-> exact,
                   cold |-> restarted, onlyDuplicate |-> held = {"duplicate"},
                   successor |-> selected = Successor]
    /\ UNCHANGED <<selected, archive, grant, held, escrowIntact, worker, restarted, primary>>

Next ==
    \/ Duplicate \/ ChangeEscrow \/ Advance \/ SelectSibling \/ Open \/ Close \/ Crash
    \/ \E candidate \in IssueFiles : Issue(candidate)
    \/ \E reference \in Origins : Drop(reference)
    \/ \E status \in ArchiveStatuses : ChangeArchive(status)
    \/ \E ticket \in {grant.ticket, Altered(grant.ticket)},
         file \in {grant.file, Substitute, Linked, Writable}, trusted \in BOOLEAN : Adopt(ticket, file, trusted)
    \/ \E lookup \in Lookups : Read(lookup)
Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ selected \in Cuts /\ archive \in ArchiveStatuses /\ held \subseteq Origins
    /\ grant \in {NoGrant} \cup {[file |-> f, ticket |-> Ticket(f)] : f \in IssueFiles}
    /\ worker.file \in IssueFiles \cup {NoFile, Substitute} /\ worker.opened \in Cuts \cup {NoCut}
    /\ worker.trusted \in BOOLEAN /\ escrowIntact \in BOOLEAN /\ restarted \in BOOLEAN /\ primary \in BOOLEAN
    /\ Refs \in 0..3 /\ (grant = NoGrant => Refs = 0)

VerifiedGrant == grant # NoGrant => Verified(grant.file)
ExactTicket == worker # Idle => worker.trusted /\ worker.ticket = grant.ticket
BoundDescriptor == worker # Idle => worker.file = grant.file
DuplicateAdoptable ==
    (worker = Idle /\ held = {"duplicate"} /\ LiveCustody(grant.ticket) /\ Verified(grant.file))
    => ENABLED Adopt(grant.ticket, grant.file, TRUE)
ZeroRefsCannotAdopt ==
    (grant # NoGrant /\ Refs = 0) => ~ENABLED Adopt(grant.ticket, grant.file, TRUE)
ExactOpen == worker.opened # NoCut => Ancestor(worker.ticket.pin, worker.opened)
Serving == read.source \in {"escrow", "primary"}
ServingNeedsCustody == Serving => read.custody
ServingNeedsBranch == Serving => read.exact
FallbackOnlyOnMiss == read.source = "primary" => read.lookup = "miss"

(* Negative reachability claims produce witnesses using the unbroken model. *)
ColdRecovery == read.source = "escrow" /\ read.cold /\ read.onlyDuplicate /\ read.successor /\ ~primary
NoColdRecovery == ~ColdRecovery
NoFinalRelease == ~(ColdRecovery /\ Refs = 0)
=============================================================================
