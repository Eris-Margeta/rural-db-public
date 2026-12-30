---------------------------- MODULE RuralMajority ----------------------------
EXTENDS Naturals, FiniteSets, Sequences

CONSTANT Fault

(*
One register, four voters, two eligible claimants and three terms. The two
three-voter rosters overlap at two distinct physical voters. The six-slot
script is write, joint/move, finalize, write, move, write. Either claimant
can win the first term. Each move enters a new term and changes home.

Authenticated append receipts, exact prefix verification and atomic durable
append are abstract primitives. Prefixes use slot numbers in this script:
the source verifies the entire immutable prefix before installing a slot.
Store crashes retain the certified log and election votes. They can occur
before or after any scripted decision and force reinstallation of the cut.
This is a finite projection model, not an election, log, or liveness proof.
*)
Voters == 1..4
Candidates == {2, 3}
Old == {1, 2, 3}
New == {2, 3, 4}
Last == 6
Writes == {1, 4, 6}
Moves == {2, 5}
Slots == 1..Last

Term(n) == IF n = 1 THEN 1 ELSE IF n <= 4 THEN 2 ELSE 3
First(n) == n \in {1, 2, 5}
Joint(n) == n \in {2, 3}
Roster(n) == IF n <= 3 THEN Old ELSE New
VotingSet(n) == IF Joint(n) THEN Old \cup New ELSE Roster(n)
Majority(group, evidence) == Cardinality(group \cap evidence) > Cardinality(group) \div 2
Qualified(n, evidence) ==
    /\ Majority(Roster(n), evidence)
    /\ (Joint(n) => Majority(New, evidence))

VARIABLES history, home, ballot, winners, appendAcks, delayed, online, installed,
          replies, extra

vars == <<history, home, ballot, winners, appendAcks, delayed, online,
          installed, replies, extra>>

NextSlot == Len(history) + 1
Generation(cut) == Cardinality({n \in Writes : n <= cut})
NoBallot == [term |-> 0, candidate |-> 0]
NoBallots == [v \in Voters |-> NoBallot]
NoMessage == [voter |-> 0, term |-> 0, candidate |-> 0]
NoAppendAcks == [c \in Candidates |-> {}]
NoReply == [serial |-> 0, generation |-> 0, writer |-> 0]
Response(n, leader) == [serial |-> n, generation |-> Generation(n), writer |-> leader]
Entry(n, leader, predecessor, verified, evidence) ==
    [index |-> n, term |-> Term(n), leader |-> leader, prior |-> predecessor,
     verified |-> verified, qualified |-> Qualified(n, evidence), generation |-> Generation(n),
     response |-> IF n \in Writes THEN Response(n, leader) ELSE NoReply]
CanPublish == online /\ installed = Len(history)

Init ==
    /\ history = <<>>
    /\ home = 0
    /\ ballot = NoBallots
    /\ winners = {}
    /\ appendAcks = NoAppendAcks
    /\ delayed = NoMessage
    /\ online = TRUE
    /\ installed = 0
    /\ replies = {}
    /\ extra = {}

Receive(msg) ==
    IF msg.term = Term(NextSlot) /\ msg.voter \in VotingSet(NextSlot)
       /\ (ballot[msg.voter] = NoBallot \/ ballot[msg.voter].candidate = msg.candidate)
    THEN [ballot EXCEPT ![msg.voter] = [term |-> msg.term, candidate |-> msg.candidate]]
    ELSE ballot

Cast(v, candidate) ==
    /\ NextSlot <= Last
    /\ First(NextSlot)
    /\ CanPublish
    /\ v \in VotingSet(NextSlot)
    /\ ballot[v] = NoBallot
    /\ ballot' = Receive([voter |-> v, term |-> Term(NextSlot), candidate |-> candidate])
    /\ UNCHANGED <<history, home, winners, appendAcks, delayed, online, installed, replies, extra>>

DeliverDelayed ==
    /\ delayed # NoMessage
    /\ ballot' = Receive(delayed)
    /\ delayed' = NoMessage
    /\ UNCHANGED <<history, home, winners, appendAcks, online, installed, replies, extra>>

Elect(candidate) ==
    /\ NextSlot <= Last
    /\ First(NextSlot)
    /\ CanPublish
    /\ candidate \notin winners
    /\ Qualified(NextSlot, {v \in Voters : ballot[v].candidate = candidate /\
                                         ballot[v].term = Term(NextSlot)})
    /\ winners' = winners \cup {candidate}
    /\ UNCHANGED <<history, home, ballot, appendAcks, delayed, online, installed, replies, extra>>

Leader(n, candidate) ==
    /\ candidate \in winners
    /\ IF n \in Moves THEN candidate # home ELSE home = 0 \/ candidate = home

\* Acknowledgments refer to this slot and its qualified leader. The normal
\* certificate establishes which claimant may use them. Clear on each append.
AcceptAppend(v, candidate) ==
    /\ NextSlot <= Last
    /\ CanPublish
    /\ Leader(NextSlot, candidate)
    /\ v \in VotingSet(NextSlot) \ appendAcks[candidate]
    /\ appendAcks' = [appendAcks EXCEPT ![candidate] = @ \cup {v}]
    /\ UNCHANGED <<history, home, ballot, winners, delayed, online, installed, replies, extra>>

Commit(candidate) ==
    LET n == NextSlot
        newTerm == n \in {1, 4}
    IN
    /\ n <= Last
    /\ CanPublish
    /\ Leader(n, candidate)
    /\ IF Joint(n) /\ Fault = "UnilateralConfiguration"
       THEN Majority(Old, appendAcks[candidate])
       ELSE Qualified(n, appendAcks[candidate])
    /\ history' = Append(history, Entry(n, candidate, installed, TRUE, appendAcks[candidate]))
    /\ home' = candidate
    /\ appendAcks' = NoAppendAcks
    /\ IF newTerm
       THEN /\ ballot' = NoBallots
            /\ winners' = {}
            \* A delayed copy of one vote arrives in the next term.
            /\ LET v == CHOOSE voter \in Voters : ballot[voter].candidate = candidate
               IN delayed' = [voter |-> v, term |-> Term(n), candidate |-> candidate]
       ELSE UNCHANGED <<ballot, winners, delayed>>
    /\ UNCHANGED <<online, installed, replies, extra>>

Crash(v) ==
    /\ online
    /\ online' = FALSE
    /\ IF Fault = "MissingPersistentVote"
       THEN ballot' = [ballot EXCEPT ![v] = NoBallot]
       ELSE ballot' = ballot
    /\ UNCHANGED <<history, home, winners, appendAcks, delayed, installed, replies, extra>>

\* Includes restart from a stale snapshot after a durable decision whose
\* reply was lost. Installing the exact certified cut is a separate step.
Reopen ==
    /\ ~online
    /\ online' = TRUE
    /\ installed' = IF history = <<>> THEN 0 ELSE Len(history) - 1
    /\ UNCHANGED <<history, home, ballot, winners, appendAcks, delayed, replies, extra>>

VerifyCut ==
    /\ online
    /\ installed < Len(history)
    /\ installed' = Len(history)
    /\ UNCHANGED <<history, home, ballot, winners, appendAcks, delayed, online, replies, extra>>

Respond(n) ==
    /\ CanPublish
    /\ n \in Writes
    /\ n <= Len(history)
    /\ replies' = replies \cup {history[n].response}
    /\ UNCHANGED <<history, home, ballot, winners, appendAcks, delayed, online, installed, extra>>

LocalOnlyReply(candidate) ==
    /\ Fault = "LocalOnlyAck"
    /\ CanPublish
    /\ NextSlot \in Writes
    /\ Leader(NextSlot, candidate)
    /\ appendAcks[candidate] # {}
    /\ replies' = replies \cup {Response(NextSlot, candidate)}
    /\ UNCHANGED <<history, home, ballot, winners, appendAcks, delayed, online, installed, extra>>

\* A displaced old writer tries to serve from a stale snapshot after seeing a
\* synthetic timeout. It has no proof for that cut or majority for its claim.
ExpiredTakeover ==
    /\ Fault = "ExpiredTimeTakeover"
    /\ online
    /\ Len(history) >= 2
    /\ installed < Len(history)
    /\ extra = {}
    /\ extra' = {Entry(installed + 1, history[1].leader, installed, FALSE, {})}
    /\ UNCHANGED <<history, home, ballot, winners, appendAcks, delayed, online, installed, replies>>

Next ==
    \/ \E v \in Voters :
        \/ \E c \in Candidates : Cast(v, c)
        \/ \E c \in Candidates : AcceptAppend(v, c)
        \/ Crash(v)
    \/ DeliverDelayed
    \/ \E c \in Candidates :
        \/ Elect(c)
        \/ Commit(c)
        \/ LocalOnlyReply(c)
    \/ Reopen
    \/ VerifyCut
    \/ \E n \in Writes : Respond(n)
    \/ ExpiredTakeover

Spec == Init /\ [][Next]_vars

ResponseSet == [serial : Writes, generation : 1..3, writer : Candidates]

RecordSet ==
    [index : Slots, term : 1..3, leader : Candidates, prior : 0..Last,
     verified : BOOLEAN, qualified : BOOLEAN, generation : 1..3,
     response : ResponseSet \cup {NoReply}]

TypeOK ==
    /\ Len(history) <= Last
    /\ \A n \in 1..Len(history) : history[n] \in RecordSet
    /\ home \in Candidates \cup {0}
    /\ ballot \in [Voters -> [term : 0..3, candidate : Candidates \cup {0}]]
    /\ winners \subseteq Candidates
    /\ appendAcks \in [Candidates -> SUBSET Voters]
    /\ delayed \in [voter : Voters \cup {0}, term : 0..3, candidate : Candidates \cup {0}]
    /\ online \in BOOLEAN
    /\ installed \in 0..Len(history)
    /\ replies \subseteq ResponseSet
    /\ extra \subseteq RecordSet

Publications == {history[i] : i \in 1..Len(history)} \cup extra

UniqueTermLeader == Cardinality(winners) <= 1

UniqueCommittedSuccessor ==
    \A a, b \in Publications : a.prior = b.prior => a = b

NoLostAcknowledgedWrite ==
    \A r \in replies : r.serial <= Len(history)

ReplayPreservesResponse ==
    \A r \in replies :
        IF r.serial <= Len(history)
        THEN r = Response(r.serial, history[r.serial].leader)
        ELSE FALSE

NondecreasingGeneration ==
    \A n \in 2..Len(history) :
        history[n].generation = history[n - 1].generation + (IF n \in Writes THEN 1 ELSE 0)

PublicationUsesVerifiedCut ==
    \A entry \in Publications : entry.verified /\ entry.prior + 1 = entry.index

DelayedVotesStayInTerm ==
    \A v \in Voters : ballot[v] # NoBallot => ballot[v].term = Term(NextSlot)

JointConfigurationCommit ==
    \A entry \in Publications : Joint(entry.index) => entry.qualified

=============================================================================
