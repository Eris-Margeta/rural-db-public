----------------------------- MODULE PipeTickets -----------------------------
EXTENDS Integers, Sequences

CONSTANT Break
ASSUME Break \in {"None", "ForgetCounter", "DuplicateArrival", "BypassLive",
                  "EarlyReply"}

(* Source src/service/pipe_counters.zig Journal.advance/current
   and src/service/peer_pipe.zig Link.live. One node and one bidirectional peer.
   A second peer's allocation shares the node index but cannot supersede the
   first peer's tickets. Synthetic arrivals are already authenticated. Two
   contenders can read the same durable cut before either wins the CAS.
   The ledger is a specification history, independent of recovered state.
   One ambiguous outcome cuts volatile state after a commit with no reply;
   a crash before the commit leaves the cut unchanged. Reopen never revives
   a dial, handle or historical reply. The writer's protected durable cut
   and serialized host-side ticket checks are assumed. *)
Indices == 1..3
Counters == 1..3
Contenders == {"left", "right"}
Directions == {"inbound", "outbound", "other"}
Ticket(dir, counter, index) == [dir |-> dir, counter |-> counter, index |-> index]
Tickets == {Ticket(d, c, i) : d \in Directions, c \in Counters, i \in Indices}
None == Ticket("none", 0, 0)
Attempt(counter, cut) == [counter |-> counter, cut |-> cut]
NoAttempt == Attempt(0, 0)
EmptyPending == [s \in Contenders |-> NoAttempt]
Audit(kind, ticket) == [kind |-> kind, ticket |-> ticket]
NoAudit == Audit("none", None)

VARIABLES journal, ledger, mode, pending, replies, handles, audit
vars == <<journal, ledger, mode, pending, replies, handles, audit>>

Init ==
    /\ journal = [index |-> 0, inbound |-> 0, outbound |-> 0, latest |-> None]
    /\ ledger = <<>> /\ mode = "open" /\ pending = EmptyPending
    /\ replies = {} /\ handles = {} /\ audit = NoAudit

ReadArrival(slot, counter) ==
    /\ mode = "open" /\ pending[slot] = NoAttempt
    /\ counter > journal.inbound /\ journal.index + 1 \in Indices
    /\ pending' = [pending EXCEPT ![slot] = Attempt(counter, journal.index)]
    /\ audit' = NoAudit
    /\ UNCHANGED <<journal, ledger, mode, replies, handles>>

DropArrival(slot) ==
    /\ pending[slot] # NoAttempt
    /\ pending' = [pending EXCEPT ![slot] = NoAttempt]
    /\ audit' = NoAudit
    /\ UNCHANGED <<journal, ledger, mode, replies, handles>>

(* A successful response hands out exactly the ticket at the new durable cut.
   The fenced path can spend that same cut without returning it to the caller. *)
Advance(t, ambiguous) ==
    /\ mode = "open" /\ t.index \in Indices /\ Len(ledger) < 3
    /\ journal' = [journal EXCEPT
                    !.index = t.index,
                    !.inbound = IF t.dir = "inbound" THEN t.counter ELSE @,
                    !.outbound = IF t.dir = "outbound" THEN t.counter ELSE @,
                    !.latest = IF t.dir = "other" THEN @ ELSE t]
    /\ ledger' = Append(ledger, t)
    /\ IF ambiguous
       THEN /\ mode' = "fenced" /\ pending' = EmptyPending
            /\ replies' = {} /\ handles' = {} /\ audit' = NoAudit
       ELSE /\ mode' = mode /\ handles' = handles
            /\ replies' = IF t.dir = "other" THEN replies ELSE replies \cup {t}
            /\ audit' = IF t.dir = "other" THEN NoAudit ELSE Audit("reply", t)

CommitArrival(slot, ambiguous) ==
    LET attempt == pending[slot]
        ticket == Ticket("inbound", attempt.counter, attempt.cut + 1)
    IN /\ attempt # NoAttempt
       /\ (attempt.cut = journal.index \/ Break = "DuplicateArrival")
       /\ Advance(ticket, ambiguous)
       /\ ambiguous \/ pending' = [pending EXCEPT ![slot] = NoAttempt]

BeginDial(ambiguous) ==
    /\ Advance(Ticket("outbound", journal.outbound + 1, journal.index + 1), ambiguous)
    /\ ambiguous \/ UNCHANGED pending

OtherPeer ==
    /\ Advance(Ticket("other", 1, journal.index + 1), FALSE)
    /\ UNCHANGED pending

ReplyEarly(slot) ==
    /\ Break = "EarlyReply" /\ mode = "open" /\ pending[slot] # NoAttempt
    /\ LET attempt == pending[slot]
           ticket == Ticket("inbound", attempt.counter, attempt.cut + 1)
       IN /\ replies' = replies \cup {ticket}
          /\ audit' = Audit("reply", ticket)
    /\ UNCHANGED <<journal, ledger, mode, pending, handles>>

Install(ticket) ==
    /\ mode = "open" /\ ticket \in replies \ handles
    /\ ticket = journal.latest
    /\ handles' = handles \cup {ticket}
    /\ audit' = Audit("install", ticket)
    /\ UNCHANGED <<journal, ledger, mode, pending, replies>>

(* Old handles can still be presented after a newer handshake. The link's
   current-ticket check gates release even before a new handle is installed. *)
Release(ticket) ==
    /\ mode = "open" /\ ticket \in handles
    /\ (ticket = journal.latest \/ Break = "BypassLive")
    /\ audit' = Audit("release", ticket)
    /\ UNCHANGED <<journal, ledger, mode, pending, replies, handles>>

Crash ==
    /\ mode = "open" /\ mode' = "crashed"
    /\ journal' = IF Break = "ForgetCounter" THEN [journal EXCEPT !.inbound = 0] ELSE journal
    /\ pending' = EmptyPending /\ replies' = {} /\ handles' = {} /\ audit' = NoAudit
    /\ UNCHANGED ledger

Reopen ==
    /\ mode \in {"crashed", "fenced"} /\ mode' = "open"
    /\ UNCHANGED <<journal, ledger, pending, replies, handles, audit>>

Next ==
    \/ \E slot \in Contenders, counter \in Counters : ReadArrival(slot, counter)
    \/ \E slot \in Contenders : DropArrival(slot) \/ ReplyEarly(slot)
    \/ \E slot \in Contenders, ambiguous \in BOOLEAN : CommitArrival(slot, ambiguous)
    \/ \E ambiguous \in BOOLEAN : BeginDial(ambiguous)
    \/ OtherPeer \/ Crash \/ Reopen
    \/ \E ticket \in replies : Install(ticket)
    \/ \E ticket \in handles : Release(ticket)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ journal \in [index : 0..3, inbound : 0..3, outbound : 0..3, latest : Tickets \cup {None}]
    /\ Len(ledger) <= 3 /\ \A i \in DOMAIN ledger : ledger[i] \in Tickets
    /\ mode \in {"open", "crashed", "fenced"}
    /\ pending \in [Contenders -> [counter : 0..3, cut : 0..3]]
    /\ handles \subseteq replies /\ replies \subseteq Tickets
    /\ audit \in [kind : {"none", "reply", "install", "release"}, ticket : Tickets \cup {None}]

MonotoneSenderIndex ==
    /\ journal.index = Len(ledger)
    /\ \A i \in DOMAIN ledger : ledger[i].index = i

PersistentIncoming ==
    \A i \in DOMAIN ledger : ledger[i].dir = "inbound" => ledger[i].counter <= journal.inbound

NoAdmissionReuse ==
    \A i, j \in DOMAIN ledger :
        i < j /\ ledger[i].dir = ledger[j].dir /\ ledger[i].dir # "other"
            => ledger[i].counter < ledger[j].counter

ReplyIsDurable ==
    \A ticket \in replies : \E i \in DOMAIN ledger : ledger[i] = ticket

NoOldTicketRelease == audit.kind # "none" => audit.ticket = journal.latest

NoVolatileTicketsAfterLoss ==
    mode # "open" => pending = EmptyPending /\ replies = {} /\ handles = {}
=============================================================================
