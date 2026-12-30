--------------------------- MODULE RuralVoterLog ---------------------------
EXTENDS Naturals, FiniteSets, Sequences

CONSTANT Fault

(* RU-17 local fixed-roster projection. The address is a symbolic, injective
   encoding of the complete entry and its predecessor. A voter record is one
   durable CAS target. No voter is repaired, truncated, or silently caught up.
   Two terms, two candidates, one request and one in-flight append bound the
   model. Term 2 opens after the term 1 barrier. Quorum operations are
   sampled at one transition. This abstracts storage, signer and transport
   behavior and does not model membership changes or promise progress. *)
Voters == 1..3
Candidates == 1..2
Terms == 1..2
EmptyVote == [term |-> 0, choice |-> 0, log |-> <<>>]
EmptyPending == [voter |-> 0, term |-> 0, leader |-> 0,
                 before |-> EmptyVote, after |-> <<>>]

VARIABLE s

Tip(log) == IF log = <<>> THEN <<>> ELSE log[Len(log)].address
Before(log, n) == SubSeq(log, 1, n)
IsPrefix(prefix, log) == Len(prefix) <= Len(log) /\ Before(log, Len(prefix)) = prefix
Majority(voters) == Cardinality(voters) >= 2

Put(log, term, leader, kind) ==
    LET command == IF kind = "decision" THEN "request" ELSE "none"
        result == IF kind = "decision" THEN "applied" ELSE "none"
        prior == Tip(log)
    IN Append(log, [index |-> Len(log) + 1, term |-> term, leader |-> leader,
                    kind |-> kind, command |-> command, result |-> result,
                    prior |-> prior,
                    address |-> Append(prior, <<term, leader, kind, command, result>>)])

HasBarrier(log, t, c) == \E i \in DOMAIN log :
    /\ log[i].kind = "barrier"
    /\ log[i].term = t
    /\ log[i].leader = c
DecisionIndices(log) == {i \in DOMAIN log : log[i].kind = "decision"}
Decision(log) == log[CHOOSE i \in DecisionIndices(log) : TRUE]
ReplyFrom(log) == IF DecisionIndices(log) = {} THEN "none" ELSE Decision(log).result

Init == s = [voters |-> [v \in Voters |-> EmptyVote],
             elections |-> [t \in Terms |-> {}],
             committed |-> <<>>,
             commitProof |-> {},
             pending |-> EmptyPending,
             staleAppend |-> FALSE,
             appendReceipt |-> EmptyPending,
             serialRetry |-> "none",
             read |-> "none",
             reply |-> "none",
             replayed |-> "none"]

TermOpen(t) == t = 1 \/ Len(s.committed) > 0

ObserveHigher(t, v) ==
    /\ TermOpen(t)
    /\ s.voters[v].term < t
    /\ s' = [s EXCEPT !.voters[v].term = t, !.voters[v].choice = 0]

Grant(t, c, v) ==
    /\ TermOpen(t)
    /\ s.voters[c].term = t
    /\ s.voters[v].term = t
    /\ s.voters[v].choice = 0
    /\ Tip(s.voters[v].log) = Tip(s.voters[c].log)
    /\ s' = [s EXCEPT !.voters[v].choice = c]

Chose(t, c, v) == s.voters[v].term = t /\ s.voters[v].choice = c
Choices(t, c) == {v \in Voters : Chose(t, c, v)}
Elected(t, c) == \E e \in s.elections[t] : e.leader = c

Elect(t, c) ==
    LET proof == Choices(t, c) IN
    /\ c \in proof
    /\ ~Elected(t, c)
    /\ Majority(proof) \/ Fault = "TimeoutElection"
    /\ s' = [s EXCEPT !.elections[t] = @ \cup {[leader |-> c, proof |-> proof]}]

Prepare(v, t, c, log) ==
    /\ s.pending = EmptyPending
    /\ Elected(t, c)
    /\ Chose(t, c, c)
    /\ Chose(t, c, v)
    /\ s' = [s EXCEPT !.pending = [voter |-> v, term |-> t, leader |-> c,
                                   before |-> s.voters[v], after |-> log]]

PrepareLocal(t, c) ==
    LET log == s.voters[c].log
        kind == IF HasBarrier(log, t, c) THEN "decision" ELSE "barrier"
    IN /\ log = s.committed
       /\ kind = "barrier" \/ DecisionIndices(log) = {}
       /\ Prepare(c, t, c, Put(log, t, c, kind))

PrepareReplica(t, c, v) ==
    LET log == s.voters[c].log
        prior == s.voters[v].log
        next == Len(prior) + 1
    IN /\ v # c
       /\ IsPrefix(prior, log)
       /\ next <= Len(log)
       /\ log[next].term = t
       /\ log[next].leader = c
       /\ Prepare(v, t, c, Before(log, next))

Install ==
    LET p == s.pending
        current == s.voters[p.voter]
        exact == current = p.before
    IN /\ p # EmptyPending
       /\ exact \/ (Fault = "MissingAppendCAS" /\ current.log = p.before.log)
       /\ s' = [s EXCEPT !.voters[p.voter].log = p.after,
                         !.pending = EmptyPending, !.staleAppend = @ \/ ~exact,
                         !.appendReceipt = IF p.voter = p.leader /\ p.term = 1
                                               /\ Len(p.after) = 1 THEN p ELSE @]

DropPrepared ==
    /\ s.pending # EmptyPending
    /\ s' = [s EXCEPT !.pending = EmptyPending]

Matching(log) == {v \in Voters : IsPrefix(log, s.voters[v].log)}
Commit(t, c, delivery) ==
    LET log == s.voters[c].log
        matched == Matching(log)
        weak == {v \in Voters : Len(s.voters[v].log) = Len(log)}
        kind == log[Len(log)].kind
    IN /\ Elected(t, c)
       /\ Chose(t, c, c)
       /\ Majority(Choices(t, c))
       /\ Len(log) = Len(s.committed) + 1
       /\ IsPrefix(s.committed, log)
       /\ log[Len(log)].term = t
       /\ Majority(matched)
           \/ (Fault = "LocalAck" /\ c \in matched)
           \/ (Fault = "IndexOnly" /\ Majority(weak))
       /\ kind = "decision" \/ delivery = "none"
       /\ kind = "barrier" \/ delivery # "none"
       /\ s' = [s EXCEPT !.committed = log, !.commitProof = matched,
                         !.reply = IF kind = "decision" THEN delivery ELSE @]

CurrentProof(t, c) == {v \in Choices(t, c) : Tip(s.voters[v].log) = Tip(s.committed)}
Read(t, c) ==
    LET proof == CurrentProof(t, c)
        current == c \in proof /\ Majority(proof)
    IN
    /\ s.read = "none"
    /\ Elected(t, c)
    /\ HasBarrier(s.committed, t, c)
    /\ Tip(s.voters[c].log) = Tip(s.committed)
    /\ current \/ Fault = "StaleRead"
    /\ s' = [s EXCEPT !.read = IF current THEN "verified" ELSE "stale"]

Restart(v) ==
    LET decisionLost == s.reply = "lost" /\ v = Decision(s.committed).leader
        appendLost == s.appendReceipt.voter = v /\ s.serialRetry = "none"
    IN /\ decisionLost \/ appendLost
       /\ s' = [s EXCEPT !.reply = IF decisionLost THEN "reopened" ELSE @,
                         !.serialRetry = IF appendLost THEN "reopened" ELSE @,
                         !.pending = IF @.voter = v THEN EmptyPending ELSE @]

(* The predecessor record identifies the stored serial in this projection.
   A retry can recover the exact historical receipt even after a new term.
   The receipt cannot alter the voter record or serve as current quorum proof. *)
ReplayAppend(retry) ==
    /\ s.serialRetry = "reopened"
    /\ retry = s.appendReceipt
    /\ IsPrefix(retry.after, s.voters[retry.voter].log)
    /\ s' = [s EXCEPT !.serialRetry =
                          IF s.voters[retry.voter].term > retry.term
                          THEN "historical" ELSE "confirmed"]

Replay(t, c) ==
    LET proof == CurrentProof(t, c) IN
    /\ s.reply \in {"reopened", "delivered"}
    /\ s.replayed = "none"
    /\ Elected(t, c)
    /\ HasBarrier(s.committed, t, c)
    /\ c \in proof
    /\ Majority(proof)
    /\ s' = [s EXCEPT !.replayed = ReplyFrom(s.committed)]

Next ==
    \/ \E v \in Voters : Restart(v) \/ (\E t \in Terms : ObserveHigher(t, v))
    \/ \E t \in Terms, c \in Candidates :
           \/ Elect(t, c)
           \/ PrepareLocal(t, c)
           \/ Read(t, c) \/ Replay(t, c)
           \/ \E v \in Voters : Grant(t, c, v) \/ PrepareReplica(t, c, v)
           \/ \E delivery \in {"none", "lost", "delivered"} : Commit(t, c, delivery)
    \/ Install \/ DropPrepared
    \/ \E retry \in {s.appendReceipt, [s.appendReceipt EXCEPT !.after = <<>>]} : ReplayAppend(retry)

Spec == Init /\ [][Next]_s

WellLinked(log) == \A i \in DOMAIN log :
    LET entry == log[i]
        prefix == Before(log, i - 1)
    IN /\ entry = Put(prefix, entry.term, entry.leader, entry.kind)[i]
       /\ i > 1 => entry.term >= log[i - 1].term
       /\ entry.kind = "decision" => HasBarrier(prefix, entry.term, entry.leader)

LogsAreComplete == \A v \in Voters : WellLinked(s.voters[v].log)
ElectionHasMajority == \A t \in Terms : \A e \in s.elections[t] :
    e.leader \in e.proof /\ Majority(e.proof)
UniqueLeader == \A t \in Terms : Cardinality(s.elections[t]) <= 1
AppendUsedCurrentRecord == ~s.staleAppend
CommitHasExactMajority == s.committed = <<>> \/ Majority(s.commitProof)
CommitRemainsDurable == s.committed = <<>> \/ Majority(Matching(s.committed))
ReadHasCurrentMajority == s.read # "stale"
ReplyKeepsDecision ==
    /\ s.reply # "none" => Cardinality(DecisionIndices(s.committed)) = 1
    /\ s.replayed # "none" => s.replayed = ReplyFrom(s.committed)
    /\ \A v \in Voters : Cardinality(DecisionIndices(s.voters[v].log)) <= 1

\* Reachability controls are expected to fail at the named successful traversal.
NoTransferAfterCommit == ~(
    /\ Len(s.committed) = 3
    /\ s.committed[2].kind = "decision"
    /\ s.committed[2].term = 1
    /\ s.committed[3].kind = "barrier"
    /\ s.committed[3].term = 2
    /\ s.committed[3].leader # s.committed[2].leader)
NoMinorityStop == ~(
    /\ Len(s.committed) = 2
    /\ s.committed[2].kind = "barrier"
    /\ s.committed[2].term = 2
    /\ \E c \in Candidates :
           /\ Len(s.voters[c].log) = 2
           /\ s.voters[c].log[2].kind = "decision"
           /\ s.voters[c].log[2].term = 1
           /\ Matching(s.voters[c].log) = {c}
    /\ s.reply = "none")
NoRestartReplay == ~(s.reply = "reopened" /\ s.replayed = "applied")
NoHistoricalAppendReplay == s.serialRetry # "historical"
NoLiveRead == s.read # "verified"
=============================================================================
