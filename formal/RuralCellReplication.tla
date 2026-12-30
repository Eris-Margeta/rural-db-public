---------------------- MODULE RuralCellReplication ----------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Replicas, Values, NoValue, MaxBallot,
          BrokenEarlyAck, BrokenForgetAccepted
ASSUME /\ Cardinality(Replicas) = 3
       /\ NoValue \notin Values
       /\ MaxBallot = 2
Ballots == 1..MaxBallot
Quorums == {q \in SUBSET Replicas : 2 * Cardinality(q) > Cardinality(Replicas)}
VARIABLES promised, acceptedBallot, acceptedValue, proposal,
          replies, history, receipts, online
vars == <<promised, acceptedBallot, acceptedValue, proposal,
          replies, history, receipts, online>>

\* One cell, one log slot, fixed membership, two unique proposal ballots.
\* Prepare collapses a whole successful phase-1 majority to one atomic step.
\* Promises and acceptor registers model durable storage; outage preserves them.
\* history is monotone ghost evidence: no protocol action reads it.
\* proposal never changes within a ballot; it abstracts unique proposer state.
Init ==
  /\ promised = [a \in Replicas |-> 0]
  /\ acceptedBallot = [a \in Replicas |-> 0]
  /\ acceptedValue = [a \in Replicas |-> NoValue]
  /\ proposal = [b \in Ballots |-> NoValue]
  /\ replies = [b \in Ballots |-> {}]
  /\ history = {} /\ receipts = {} /\ online = Replicas

Highest(q) == CHOOSE a \in q : \A other \in q :
                  acceptedBallot[a] >= acceptedBallot[other]
Prepare(b,q,v) ==
  /\ proposal[b] = NoValue /\ q \subseteq online
  /\ \A a \in q : promised[a] < b
  /\ LET prior == Highest(q) IN
       acceptedBallot[prior] = 0 \/ BrokenForgetAccepted \/ v = acceptedValue[prior]
  /\ promised' = [a \in Replicas |-> IF a \in q THEN b ELSE promised[a]]
  /\ proposal' = [proposal EXCEPT ![b] = v]
  /\ UNCHANGED <<acceptedBallot, acceptedValue, replies, history, receipts, online>>

Accept(b,a) ==
  /\ a \in online /\ proposal[b] # NoValue /\ b >= promised[a]
  /\ acceptedBallot[a] # b
  /\ promised' = [promised EXCEPT ![a] = b]
  /\ acceptedBallot' = [acceptedBallot EXCEPT ![a] = b]
  /\ acceptedValue' = [acceptedValue EXCEPT ![a] = proposal[b]]
  /\ history' = history \cup {[replica |-> a, ballot |-> b, value |-> proposal[b]]}
  /\ replies' = [replies EXCEPT ![b] = @ \cup {a}]
  /\ UNCHANGED <<proposal, receipts, online>>

\* Replies follow durable acceptance. Dropped replies may be retried only
\* from a matching current accepted register, never from ghost history.
LoseReply(b,a) ==
  /\ a \in replies[b]
  /\ replies' = [replies EXCEPT ![b] = @ \ {a}]
  /\ UNCHANGED <<promised, acceptedBallot, acceptedValue, proposal, history, receipts, online>>
RetryReply(b,a) ==
  /\ a \in online /\ a \notin replies[b]
  /\ acceptedBallot[a] = b /\ acceptedValue[a] = proposal[b]
  /\ replies' = [replies EXCEPT ![b] = @ \cup {a}]
  /\ UNCHANGED <<promised, acceptedBallot, acceptedValue, proposal, history, receipts, online>>
Ack(b) ==
  /\ proposal[b] # NoValue
  /\ IF BrokenEarlyAck THEN Cardinality(replies[b]) >= 1
                         ELSE replies[b] \in Quorums
  /\ receipts' = receipts \cup {[ballot |-> b, value |-> proposal[b]]}
  /\ UNCHANGED <<promised, acceptedBallot, acceptedValue, proposal, replies, history, online>>
Toggle(a) ==
  /\ online' = IF a \in online THEN online \ {a} ELSE online \cup {a}
  /\ UNCHANGED <<promised, acceptedBallot, acceptedValue, proposal, replies, history, receipts>>
Next ==
  \/ \E b \in Ballots, q \in Quorums, v \in Values : Prepare(b,q,v)
  \/ \E b \in Ballots, a \in Replicas : Accept(b,a) \/ LoseReply(b,a) \/ RetryReply(b,a)
  \/ \E b \in Ballots : Ack(b)
  \/ \E a \in Replicas : Toggle(a)
Spec == Init /\ [][Next]_vars

HasDurableQuorum(b,v) ==
  {a \in Replicas : [replica |-> a, ballot |-> b, value |-> v] \in history} \in Quorums
ChosenValues == {v \in Values : \E b \in Ballots : HasDurableQuorum(b,v)}
TypeOK ==
  /\ promised \in [Replicas -> 0..MaxBallot]
  /\ acceptedBallot \in [Replicas -> 0..MaxBallot]
  /\ acceptedValue \in [Replicas -> Values \cup {NoValue}]
  /\ proposal \in [Ballots -> Values \cup {NoValue}]
  /\ replies \in [Ballots -> SUBSET Replicas]
  /\ history \subseteq [replica : Replicas, ballot : Ballots, value : Values]
  /\ receipts \subseteq [ballot : Ballots, value : Values]
  /\ online \subseteq Replicas
RegistersSupported ==
  \A a \in Replicas :
    /\ acceptedBallot[a] <= promised[a]
    /\ (acceptedBallot[a] = 0) = (acceptedValue[a] = NoValue)
    /\ acceptedBallot[a] > 0 =>
         [replica |-> a, ballot |-> acceptedBallot[a], value |-> acceptedValue[a]] \in history
RepliesSupported == \A b \in Ballots : \A a \in replies[b] :
  [replica |-> a, ballot |-> b, value |-> proposal[b]] \in history
StrongAckHasQuorum == \A r \in receipts : HasDurableQuorum(r.ballot,r.value)
AgreementAcrossBallots == Cardinality(ChosenValues) <= 1
=============================================================================
