----------------------------- MODULE RuralGrants -----------------------------
EXTENDS Naturals, Sequences, FiniteSets

(*
One authenticated, open root and three direct reservations on one resource.
The durable sequence contains Book.commit decisions after the root record.
A request's evidence and exact arguments are part of its journal entry. The
root's generation starts at one and advances on each modeled decision, which
always moves a positive quantity. The admission budget includes the root's
close and each outstanding spend and return, as in Book.checkCapacity.

Preparing a reserve captures the root generation in the caller's request.
The journal and the provider's issued IDs survive a crash. The Book's open
view and undelivered reply do not. This models host ordering from section 4
of TRANSACTIONS.md: the durable reservation is the external intent, and a
provider receipt supplies evidence for the spend. It assumes stable provider
IDs and models one partial charge with its later return, without delegation.
*)
CONSTANTS MaxDecisions, EarlyIssue, DoubleSettlement, IgnoreBase

Actors == {1, 2, 3}
Kinds == {"reserve", "spend", "return"}
MaxGrant == 6
ReserveQuantity == 2
ChargeQuantity == 1
NoReply == <<>>
Reply(request, cut) == <<[request |-> request, cut |-> cut]>>
VARIABLES journal, book, online, prepared, issued, reply
vars == <<journal, book, online, prepared, issued, reply>>

Request(actor, serial, kind, base, quantity) ==
    [actor |-> actor, serial |-> serial, kind |-> kind, base |-> base,
     quantity |-> quantity, evidence |-> "original"]

Count(log, actor, kind) ==
    Cardinality({i \in 1..Len(log) :
        log[i].actor = actor /\ log[i].kind = kind})

Reserved(log) == {a \in Actors : Count(log, a, "reserve") = 1}
Spent(log) == Cardinality({i \in 1..Len(log) : log[i].kind = "spend"}) * ChargeQuantity
Free(log) ==
    MaxGrant - Cardinality(Reserved(log)) * ReserveQuantity
             + Cardinality({i \in 1..Len(log) : log[i].kind = "return"})
               * (ReserveQuantity - ChargeQuantity)

Remaining(log, a) ==
    IF a \notin Reserved(log) \/ Count(log, a, "return") = 1 THEN 0
    ELSE ReserveQuantity - Count(log, a, "spend") * ChargeQuantity

Owed(log, a) ==
    IF Remaining(log, a) = 0 THEN 0
    ELSE IF Count(log, a, "spend") = 0 THEN 2 ELSE 1

\* Three explicit summands keep the model independent of library extensions.
Room(log) == Len(log) + 1 + Owed(log, 1) + Owed(log, 2) + Owed(log, 3)
CurrentBase == Len(book) + 1

Init ==
    /\ journal = <<>>
    /\ book = <<>>
    /\ online = TRUE
    /\ prepared = [a \in Actors |-> 0]
    /\ issued = {}
    /\ reply = NoReply

Prepare(a) ==
    /\ online
    /\ a \notin Reserved(book)
    /\ prepared[a] # CurrentBase
    /\ prepared' = [prepared EXCEPT ![a] = CurrentBase]
    /\ UNCHANGED <<journal, book, online, issued, reply>>

Commit(req) ==
    LET successor == Append(book, req) IN
    /\ online
    /\ reply = NoReply
    /\ Room(successor) <= MaxDecisions
    /\ journal' = successor
    /\ book' = successor
    /\ reply' = Reply(req, Len(successor))
    /\ UNCHANGED <<online, prepared, issued>>

ReserveRequest(a) == Request(a, 1, "reserve", prepared[a], ReserveQuantity)

CanReserve(a) ==
    /\ prepared[a] > 0
    /\ a \notin Reserved(book)
    /\ Free(book) >= ReserveQuantity
    /\ IgnoreBase \/ prepared[a] = CurrentBase

Reserve(a) == CanReserve(a) /\ Commit(ReserveRequest(a))

Issue(a) ==
    /\ online
    /\ a \notin issued
    /\ a \in Reserved(book)
       \/ (EarlyIssue /\ CanReserve(a)
                      /\ Room(Append(book, ReserveRequest(a))) <= MaxDecisions)
    /\ issued' = issued \cup {a}
    /\ UNCHANGED <<journal, book, online, prepared, reply>>

Settle(a) ==
    LET prior == Count(book, a, "spend") IN
    /\ a \in issued
    /\ a \in Reserved(book)
    /\ Remaining(book, a) >= ChargeQuantity
    /\ prior = 0 \/ DoubleSettlement
    /\ Commit(Request(a, 2 + prior, "spend", 1 + prior, ChargeQuantity))

ReturnUnused(a) ==
    /\ Count(book, a, "spend") = 1
    /\ Remaining(book, a) > 0
    /\ Commit(Request(a, 3, "return", 2, Remaining(book, a)))

\* An exact retry returns the saved cut, even after later decisions. Changed
\* evidence at the same operation key conflicts (cut zero) without appending.
Retry(i, request) ==
    /\ online
    /\ reply = NoReply
    /\ reply' = Reply(request, IF request = book[i] THEN i ELSE 0)
    /\ UNCHANGED <<journal, book, online, prepared, issued>>

LoseReply ==
    /\ reply # NoReply
    /\ reply' = NoReply
    /\ UNCHANGED <<journal, book, online, prepared, issued>>

Crash ==
    /\ online
    /\ online' = FALSE
    /\ book' = <<>>
    /\ reply' = NoReply
    /\ UNCHANGED <<journal, prepared, issued>>

Reopen ==
    /\ ~online
    /\ online' = TRUE
    /\ book' = journal
    /\ UNCHANGED <<journal, prepared, issued, reply>>

Next ==
    \/ \E a \in Actors : Prepare(a) \/ Reserve(a) \/ Issue(a) \/ Settle(a) \/ ReturnUnused(a)
    \/ \E i \in 1..Len(book) :
        Retry(i, book[i]) \/ Retry(i, [book[i] EXCEPT !.evidence = "changed"])
    \/ LoseReply
    \/ Crash
    \/ Reopen

Spec == Init /\ [][Next]_vars

RequestType ==
    [actor : Actors, serial : 1..3, kind : Kinds, base : 1..MaxDecisions,
     quantity : 1..ReserveQuantity, evidence : {"original", "changed"}]

TypeOK ==
    /\ journal \in Seq(RequestType)
    /\ book \in Seq(RequestType)
    /\ online \in BOOLEAN
    /\ prepared \in [Actors -> 0..MaxDecisions]
    /\ issued \subseteq Actors
    /\ reply \in {NoReply} \cup [{1} -> [request : RequestType, cut : 0..MaxDecisions]]

DurableBeforeIssue == issued \subseteq Reserved(journal)
SettleOnce == \A a \in Actors : Count(journal, a, "spend") <= 1
ReserveUsesCurrentBase ==
    \A i \in 1..Len(journal) : journal[i].kind = "reserve" => journal[i].base = i

BookMatchesJournal == book = IF online THEN journal ELSE <<>>
FinishCapacity == Room(journal) <= MaxDecisions
Conservation ==
    /\ Free(journal) >= 0
    /\ \A a \in Actors : Remaining(journal, a) >= 0
    /\ Free(journal) + Spent(journal) +
       Remaining(journal, 1) + Remaining(journal, 2) + Remaining(journal, 3) = MaxGrant

ReplyMatchesDecision ==
    IF reply = NoReply THEN TRUE
    ELSE LET message == reply[1]
             keys == {i \in 1..Len(journal) :
                /\ journal[i].actor = message.request.actor
                /\ journal[i].serial = message.request.serial}
         IN /\ Cardinality(keys) = 1
            /\ \A i \in keys :
                message.cut = IF journal[i] = message.request THEN i ELSE 0
=============================================================================
