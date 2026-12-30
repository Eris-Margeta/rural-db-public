-------------------------- MODULE RuralVoterRepair --------------------------
EXTENDS Naturals, FiniteSets, Sequences

CONSTANT Fault

(* Fixed voters A, B and C. A has a real term-one vote and genesis
   acceptance, and may also have an uncommitted divergent suffix. B and C
   independently accepted a common history through the term-three tip.
   Entry and slot identities stand for exact authenticated bytes.

   A repairs one next entry at a durable journal CAS. Verified staging is
   volatile and can survive pin withdrawal in the current process. Receipt
   loss and cuts leave either the old or the complete new journal revision.
   Three pin lives bound retries. After B is removed, an exact A/C campaign
   and a newly accepted term-four barrier can authorize a current read.
   Storage, data verification and the source elections are abstracted. *)

Voters == {"A", "B", "C"}
Choices == Voters \cup {"none"}
Terms == 1..4

Entry(index, term, leader, kind, prior, address, slot) ==
    [index |-> index, term |-> term, leader |-> leader, kind |-> kind,
     prior |-> prior, address |-> address, slot |-> slot]

Genesis == Entry(1, 1, "A", "barrier", "none", "genesis", 0)
Fork == Entry(2, 1, "A", "decision", "genesis", "fork", 2)
History == <<Genesis,
             Entry(2, 2, "B", "barrier", "genesis", "barrierB", 0),
             Entry(3, 2, "B", "decision", "barrierB", "decisionB", 1),
             Entry(4, 3, "B", "barrier", "decisionB", "tipB", 1)>>
Tip == History[Len(History)]
Fresh == Entry(5, 4, "A", "barrier", Tip.address, "freshA", Tip.slot)
Entries == {History[i] : i \in DOMAIN History} \cup {Fork, Fresh}

Position(entry, origin) == [entry |-> entry, origin |-> origin]
Start(forked) == IF forked THEN <<Position(Genesis, "accepted"), Position(Fork, "accepted")>>
                           ELSE <<Position(Genesis, "accepted")>>
EmptyStage == [phase |-> "idle", index |-> 0, session |-> 0,
               revision |-> 0, term |-> 0, choice |-> "none"]

VARIABLE s

Init ==
    \E forked \in BOOLEAN :
        s = [a |-> [positions |-> Start(forked), revision |-> 1, term |-> 1,
                    choice |-> "A", votes |-> [t \in Terms |-> IF t = 1 THEN "A" ELSE "none"]],
             c |-> [term |-> Tip.term, choice |-> Tip.leader, acceptedFresh |-> FALSE],
             forked |-> forked, termFloor |-> 1, up |-> TRUE, bPresent |-> TRUE,
             pin |-> [generation |-> 0, held |-> FALSE, valid |-> FALSE],
             stage |-> EmptyStage, cuts |-> {}, lost |-> 0, replayed |-> FALSE,
             withdrewDuringStage |-> FALSE, learnedThrough |-> 0,
             usedLivePin |-> TRUE, usedSourceMajority |-> TRUE, comparedHead |-> TRUE,
             historyProof |-> 0, elected |-> FALSE, committed |-> FALSE, read |-> "none"]

SourceVotes ==
    {v \in {"B", "C"} :
        IF v = "B" THEN s.bPresent ELSE s.c.term = Tip.term /\ s.c.choice = Tip.leader}

SourceMajority == Tip.leader \in SourceVotes /\ Cardinality(SourceVotes) = 2
UsesSource == SourceMajority \/ (Fault = "SingleSource" /\ "C" \in SourceVotes)

LivePin ==
    s.up /\ s.pin.held /\ s.pin.valid /\ UsesSource

OpenPin ==
    /\ s.up /\ ~s.pin.held /\ UsesSource
    /\ s.pin.generation < 3
    /\ s' = [s EXCEPT !.pin = [generation |-> @.generation + 1, held |-> TRUE, valid |-> TRUE]]

ReleasePin ==
    /\ s.pin.held
    /\ s' = [s EXCEPT !.pin.held = FALSE, !.pin.valid = FALSE]

\* Permission can be restored on a new pin. A copied staging session keeps
\* its original generation and cannot be revived by that new permission.
Withdraw ==
    /\ LivePin
    /\ s' = [s EXCEPT !.pin.valid = FALSE,
                      !.withdrewDuringStage = @ \/ s.stage.phase \in {"receiving", "verified"}]

CurrentStage ==
    LivePin /\ s.stage.session = s.pin.generation

Aligned(i) ==
    /\ i = Len(s.a.positions) + 1
    /\ History[i].prior = s.a.positions[Len(s.a.positions)].entry.address

Stage(i) ==
    /\ s.stage = EmptyStage /\ LivePin
    /\ Tip.term >= s.a.term \/ Fault = "LowerTermTip"
    /\ Aligned(i)
        \/ (Fault = "SkipPosition" /\ i = Len(s.a.positions) + 2)
        \/ (Fault = "ReplaceDivergent" /\ s.forked /\ i = Fork.index)
    /\ s' = [s EXCEPT !.stage = [phase |-> "receiving", index |-> i, session |-> s.pin.generation,
                                 revision |-> s.a.revision, term |-> s.a.term, choice |-> s.a.choice]]

VerifyStage ==
    /\ s.stage.phase = "receiving" /\ CurrentStage
    /\ s' = [s EXCEPT !.stage.phase = "verified"]

PublishLearn ==
    LET p == s.stage
        prior == IF p.index \in DOMAIN s.a.positions
                 THEN SubSeq(s.a.positions, 1, p.index - 1) ELSE s.a.positions
        compared == s.a.revision = p.revision
    IN
        /\ p.phase = "verified"
        /\ CurrentStage
            \/ (Fault = "PublishAfterWithdrawal" /\ s.pin.held /\ p.session = s.pin.generation)
            \/ (Fault = "ReuseOldSession" /\ LivePin)
        /\ compared \/ Fault = "SkipHeadCompare"
        /\ s' = [s EXCEPT !.a.positions = Append(prior, Position(History[p.index], "learned")),
                          !.a.revision = @ + 1,
                          !.a.term = Tip.term,
                          !.a.choice = IF Fault = "InventVote" THEN Tip.leader
                                       ELSE IF p.term < Tip.term THEN "none" ELSE p.choice,
                          !.termFloor = IF Tip.term > @ THEN Tip.term ELSE @,
                          !.stage.phase = "published",
                          !.learnedThrough = IF p.index > @ THEN p.index ELSE @,
                          !.usedLivePin = @ /\ CurrentStage,
                          !.usedSourceMajority = @ /\ SourceMajority,
                          !.comparedHead = @ /\ compared]

ReplyLearn ==
    /\ s.stage.phase = "published"
    /\ CurrentStage
        \/ (Fault = "ReplyAfterWithdrawal" /\ s.pin.held /\ s.stage.session = s.pin.generation)
    /\ s' = [s EXCEPT !.stage = EmptyStage, !.usedLivePin = @ /\ CurrentStage]

AbandonStage ==
    /\ s.stage # EmptyStage /\ ~CurrentStage
    /\ s' = [s EXCEPT !.stage = EmptyStage]

Crash ==
    LET published == s.stage.phase = "published" IN
        /\ s.stage # EmptyStage
        /\ s' = [s EXCEPT !.up = FALSE, !.pin.held = FALSE, !.pin.valid = FALSE,
                          !.stage = EmptyStage,
                          !.a.positions = IF published /\ Fault = "LoseDurableLearn"
                                          THEN SubSeq(@, 1, Len(@) - 1) ELSE @,
                          !.cuts = @ \cup {IF published THEN "after" ELSE "before"},
                          !.lost = IF published THEN s.stage.index ELSE @]

Restart ==
    /\ ~s.up
    /\ s' = [s EXCEPT !.up = TRUE]

ReplayLost ==
    /\ LivePin /\ s.stage = EmptyStage /\ s.lost # 0 /\ ~s.replayed
    /\ s.lost \in DOMAIN s.a.positions
    /\ s.a.positions[s.lost] = Position(History[s.lost], "learned")
    /\ s' = [s EXCEPT !.replayed = TRUE]

ObserveA(t) ==
    /\ s.up /\ t > s.a.term
    /\ s' = [s EXCEPT !.a.term = t, !.termFloor = t, !.a.choice = "none", !.a.revision = @ + 1]

LearnedTip == s.a.positions[Len(s.a.positions)].origin = "learned"
EqualSourceHistory == [i \in DOMAIN s.a.positions |-> s.a.positions[i].entry] = History

\* An isolated A may genuinely vote for itself while its log is still short.
\* A subsequent learn preserves that choice only at the same observed term.
VoteA ==
    /\ s.up /\ s.a.choice = "none" /\ s.a.votes[s.a.term] = "none"
    /\ s.a.term < 4 \/ (~s.bPresent /\ EqualSourceHistory)
    /\ ~LearnedTip \/ s.a.term > Tip.term
    /\ s' = [s EXCEPT !.a.choice = "A", !.a.votes[s.a.term] = "A", !.a.revision = @ + 1]

RemoveB ==
    /\ s.bPresent
    /\ s.stage = EmptyStage /\ ~s.pin.held
    /\ s' = [s EXCEPT !.bPresent = FALSE]

ObserveC ==
    /\ ~s.bPresent /\ s.c.term = Tip.term
    /\ s' = [s EXCEPT !.c.term = 4, !.c.choice = "none"]

VoteC ==
    /\ s.up /\ EqualSourceHistory /\ s.a.term = 4
    /\ s.c.term = 4 /\ s.c.choice = "none"
    /\ s' = [s EXCEPT !.c.choice = "A"]

CurrentVoters ==
    {v \in {"A", "C"} :
        IF v = "A" THEN s.up /\ s.a.term = 4 /\ s.a.choice = "A" /\ s.a.votes[4] = "A"
                   ELSE s.c.term = 4 /\ s.c.choice = "A"}

ElectA ==
    /\ ~s.elected /\ EqualSourceHistory
    /\ Cardinality(CurrentVoters) = 2
    /\ s' = [s EXCEPT !.elected = TRUE]

AcceptFreshA ==
    /\ s.elected /\ "A" \in CurrentVoters /\ EqualSourceHistory
    /\ s' = [s EXCEPT !.a.positions = Append(@, Position(Fresh, "accepted")), !.a.revision = @ + 1]

AcceptFreshC ==
    /\ s.elected /\ "C" \in CurrentVoters /\ ~s.c.acceptedFresh
    /\ s' = [s EXCEPT !.c.acceptedFresh = TRUE]

OriginalAcceptance(v, e) ==
    CASE v = "A" -> IF e.index \in DOMAIN s.a.positions
                    THEN s.a.positions[e.index] = Position(e, "accepted") ELSE FALSE
      [] v = "C" /\ e = Fresh -> s.c.acceptedFresh
      [] OTHER -> IF e.index \in DOMAIN History THEN History[e.index] = e ELSE FALSE

\* After B has gone, an exact learned copy on A must not fill a missing
\* original ballot in C's historical evidence.
HistoricalProof(i) ==
    /\ s.up /\ ~s.bPresent /\ s.historyProof = 0
    /\ i \in DOMAIN s.a.positions /\ s.a.positions[i].entry = History[i]
    /\ OriginalAcceptance("C", History[i])
    /\ OriginalAcceptance("A", History[i]) \/ Fault = "CountLearnedAsAcceptance"
    /\ s' = [s EXCEPT !.historyProof = i]

FreshQuorum == {v \in CurrentVoters : OriginalAcceptance(v, Fresh)}

CommitFresh ==
    /\ s.elected /\ ~s.committed /\ Cardinality(FreshQuorum) = 2
    /\ s' = [s EXCEPT !.committed = TRUE]

ReadFresh ==
    /\ s.read = "none" /\ s.committed /\ Cardinality(FreshQuorum) = 2
    /\ s' = [s EXCEPT !.read = Fresh.address]

ReadLearned ==
    /\ Fault = "ReadOnLearnedTip" /\ s.read = "none" /\ s.up /\ EqualSourceHistory
    /\ s' = [s EXCEPT !.read = Tip.address]

Next ==
    \/ OpenPin \/ ReleasePin \/ Withdraw
    \/ \E i \in 2..Len(History) : Stage(i) \/ HistoricalProof(i)
    \/ VerifyStage \/ PublishLearn \/ ReplyLearn \/ AbandonStage
    \/ Crash \/ Restart \/ ReplayLost
    \/ \E t \in 2..4 : ObserveA(t)
    \/ VoteA \/ RemoveB \/ ObserveC \/ VoteC \/ ElectA
    \/ AcceptFreshA \/ AcceptFreshC \/ CommitFresh \/ ReadFresh \/ ReadLearned

Spec == Init /\ [][Next]_s

TypeOK ==
    /\ Len(s.a.positions) \in 1..Len(History) + 1
    /\ \A i \in DOMAIN s.a.positions :
        /\ s.a.positions[i].entry \in Entries /\ s.a.positions[i].origin \in {"accepted", "learned"}
    /\ s.a.term \in Terms /\ s.termFloor \in Terms /\ s.a.choice \in Choices
    /\ s.a.votes \in [Terms -> Choices] /\ s.a.revision \in 1..15
    /\ s.c.term \in Tip.term..4 /\ s.c.choice \in Choices
    /\ s.pin.generation \in 0..3 /\ s.stage.session \in 0..3
    /\ s.stage.phase \in {"idle", "receiving", "verified", "published"}
    /\ s.stage.index \in 0..Len(History) /\ s.stage.revision \in 0..15
    /\ s.stage.term \in 0..4 /\ s.stage.choice \in Choices
    /\ s.cuts \subseteq {"before", "after"} /\ s.lost \in 0..Len(History)
    /\ s.learnedThrough \in 0..Len(History)
    /\ s.historyProof \in 0..Len(History) /\ s.read \in {"none", Tip.address, Fresh.address}
    /\ {s.forked, s.up, s.bPresent, s.pin.held, s.pin.valid, s.c.acceptedFresh,
        s.comparedHead, s.usedLivePin, s.usedSourceMajority, s.withdrewDuringStage, s.replayed,
        s.elected, s.committed} \subseteq BOOLEAN

HistoryIsContiguous ==
    \A i \in DOMAIN s.a.positions :
        LET e == s.a.positions[i].entry IN
            /\ e.index = i
            /\ e.prior = (IF i = 1 THEN "none" ELSE s.a.positions[i - 1].entry.address)
            /\ IF s.a.positions[i].origin = "learned" THEN
                   i \in DOMAIN History /\ e = History[i]
               ELSE TRUE

KeepsDurablePrefix ==
    SubSeq(s.a.positions, 1, Len(Start(s.forked))) = Start(s.forked)

TermNeverRegresses == s.a.term = s.termFloor

ChoiceIsRealVote == s.a.choice = s.a.votes[s.a.term]

OriginalProofHasRealAcceptance ==
    IF s.historyProof = 0 THEN TRUE ELSE OriginalAcceptance("A", History[s.historyProof])

LearnUsesLivePin == s.usedLivePin
LearnUsesSourceMajority == s.usedSourceMajority
LearnComparesDurableHead == s.comparedHead
LearnSurvivesCut == Len(s.a.positions) >= s.learnedThrough

ElectionUsesRealVotes == s.elected => Cardinality(CurrentVoters) = 2

CommitUsesFreshAcceptances == s.committed => Cardinality(FreshQuorum) = 2

ReadNeedsFreshBarrier ==
    s.read # "none" =>
        /\ s.read = Fresh.address /\ s.elected /\ s.committed
        /\ Cardinality(FreshQuorum) = 2

\* These deliberately false invariants witness complete retries under the good rules.
NoReadAfterEarlyCut == ~(s.read = Fresh.address /\ "before" \in s.cuts)
NoLostLearnReplyReplay == ~(s.replayed /\ "after" \in s.cuts)
NoReadAfterWithdrawal == ~(s.read = Fresh.address /\ s.withdrewDuringStage)
NoReadWithPreservedVote ==
    ~(s.read = Fresh.address /\ s.a.votes[Tip.term] = "A" /\ "after" \in s.cuts)

=============================================================================
