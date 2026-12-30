-------------------------- MODULE RuralJointPrefix --------------------------
EXTENDS Naturals, FiniteSets, Sequences

CONSTANT Fault

(*
RU-17 projection for one register and one offered range. The durable base is
an old-roster barrier. The seven-entry range crosses joint and finish,
then installs a new-roster barrier and a decision. A certificate is required
at joint, finish and the current tip. An authentic final certificate does not
supply either historical certificate. Exact claim binding, durable votes and
provider log matching are abstract inputs. Symbolic addresses distinguish the
complete represented entries. Each install is an atomic durable publication.
A competing durable prefix can predate the range; it cannot be overwritten.
*)
Old == {1, 2, 3}
New == {3, 4, 5}
JointIndex == 5
FinishIndex == 6
Tip == 8
MaxRange == 64
Historical == {JointIndex, FinishIndex}
Certified == Historical \cup {Tip}

Entry(index, address, prior, kind, term, leader, roster, after, data, dataPrior) ==
    [index |-> index, address |-> address, prior |-> prior, kind |-> kind,
     term |-> term, leader |-> leader, roster |-> roster, after |-> after,
     data |-> data, dataPrior |-> dataPrior]

Log == <<Entry(1, "base", "none", "barrier", 1, 1, "old", "old", "genesis", "none"),
         Entry(2, "old", "base", "barrier", 2, 1, "old", "old", "genesis", "none"),
         Entry(3, "renewed", "old", "barrier", 4, 1, "old", "old", "genesis", "none"),
         Entry(4, "decision", "renewed", "decision", 4, 1, "old", "old", "a", "genesis"),
         Entry(5, "joint", "decision", "joint", 4, 1, "old", "joint", "a", "genesis"),
         Entry(6, "finish", "joint", "finish", 4, 1, "joint", "new", "a", "genesis"),
         Entry(7, "new", "finish", "barrier", 5, 4, "new", "new", "a", "genesis"),
         Entry(8, "tip", "new", "decision", 5, 4, "new", "new", "b", "a")>>

Prefix(n) == SubSeq(Log, 1, n)
Base == Prefix(1)

\* Same index and previous address, different decision data.
DataFork == Append(Prefix(3), [Log[4] EXCEPT !.address = "otherData", !.data = "other"])
\* Same index, leader, term and data at the head, different predecessor.
PriorFork == <<Log[1], [Log[2] EXCEPT !.address = "otherOld", !.term = 3],
                        [Log[3] EXCEPT !.address = "otherRenewed", !.prior = "otherOld"]>>

Offers == {"Full", "MissingJoint", "OldOnlyJoint", "NewOnlyFinish",
           "ForgedJoint", "ForgedFinish", "ForgedTip"}
Fences == {"Fresh", "JointAuth", "FinishAuth", "TipAuth", "TipAdvanced", "Admission"}

Votes(offer, n) ==
    CASE n = JointIndex /\ offer = "MissingJoint" -> {}
      [] n = JointIndex /\ offer = "OldOnlyJoint" -> Old
      [] n = FinishIndex /\ offer = "NewOnlyFinish" -> New
      [] n = Tip -> {4, 5}
      [] OTHER -> {1, 3, 4}

Majority(among, votes) == Cardinality(among \cap votes) > Cardinality(among) \div 2
Qualified(offer, n) ==
    /\ Majority(New, Votes(offer, n))
    /\ (n \in Historical => Majority(Old, Votes(offer, n)))

Authenticated(offer, n, fence) ==
    CASE n = JointIndex -> offer # "ForgedJoint" /\ fence # "JointAuth"
      [] n = FinishIndex -> offer # "ForgedFinish" /\ fence # "FinishAuth"
      [] n = Tip -> offer # "ForgedTip" /\ fence # "TipAuth"

AllQualified(offer) == \A n \in Certified : Qualified(offer, n)
AllAuthenticated(offer, fence) == \A n \in Certified : Authenticated(offer, n, fence)
AdmissionLive(fence) == fence # "Admission"
CurrentTip(fence) == fence # "TipAdvanced"

VARIABLE s

CompleteApproval(offer) ==
    /\ AllQualified(offer)
    /\ AllAuthenticated(offer, s.fence)
    /\ AdmissionLive(s.fence)
    /\ CurrentTip(s.fence)

\* The first group of controls changes validation of the offered evidence.
OfferedProofs(offer) ==
    /\ \A n \in Certified :
          CASE Fault = "OldOnlyJoint" /\ n = JointIndex -> Majority(Old, Votes(offer, n))
            [] Fault = "NewOnlyFinish" /\ n = FinishIndex -> Majority(New, Votes(offer, n))
            [] Fault = "MissingHistory" /\ n \in Historical /\ Votes(offer, n) = {} -> TRUE
            [] OTHER -> Qualified(offer, n)
    /\ \A n \in Certified :
          (Fault = "UnauthenticatedHistory" /\ n \in Historical)
          \/ (Fault = "UnauthenticatedTip" /\ n = Tip)
          \/ Authenticated(offer, n, s.fence)

CanStart(offer) == OfferedProofs(offer) /\ AdmissionLive(s.fence) /\ CurrentTip(s.fence)

\* Recheck at both the start of an install and its durable publication.
CanInstall(offer) ==
    /\ IF Fault = "NoHistoryRecheck"
       THEN AllQualified(offer) /\ Authenticated(offer, Tip, s.fence)
       ELSE OfferedProofs(offer)
    /\ AdmissionLive(s.fence)
    /\ (Fault = "StaleInstall" \/ CurrentTip(s.fence))

DurableHead == s.journal[Len(s.journal)]
ExactHead == DurableHead = Log[Len(s.journal)]
MatchHead ==
    \/ ExactHead
    \/ /\ Fault = "SkipData"
       /\ [DurableHead EXCEPT !.data = Log[DurableHead.index].data, !.address = Log[DurableHead.index].address]
          = Log[DurableHead.index]
    \/ /\ Fault = "SkipPredecessor"
       /\ [DurableHead EXCEPT !.prior = Log[DurableHead.index].prior, !.address = Log[DurableHead.index].address]
          = Log[DurableHead.index]

LiveRead ==
    /\ s.up
    /\ s.admitted
    /\ AdmissionLive(s.fence)
    /\ CurrentTip(s.fence)
    /\ Authenticated("Full", Tip, s.fence)
    /\ s.journal = Log

Init ==
    s = [journal |-> Base, admitted |-> FALSE, fence |-> "Fresh", up |-> TRUE,
         phase |-> "idle", offer |-> "Full", started |-> 0, recovery |-> "none",
         checked |-> TRUE, outcome |-> "none", count |-> 0]

Admit ==
    /\ s.up
    /\ ~s.admitted
    /\ s' = [s EXCEPT !.admitted = TRUE]

Compete(fork) ==
    /\ s.up
    /\ ~s.admitted
    /\ s.journal = Base
    /\ s' = [s EXCEPT !.journal = fork]

Fence(reason) ==
    /\ s.admitted
    /\ s.fence = "Fresh"
    /\ reason # "Fresh"
    /\ s' = [s EXCEPT !.fence = reason]

Start(offer) ==
    /\ s.up
    /\ s.admitted
    /\ s.phase = "idle"
    /\ Tip - Len(Base) \in 1..MaxRange
    /\ CanStart(offer)
    /\ MatchHead
    /\ s' = [s EXCEPT !.phase = "ready", !.offer = offer, !.started = Len(s.journal),
                      !.outcome = "none", !.count = 0]

Stage ==
    /\ s.phase = "ready"
    /\ Len(s.journal) < Tip
    /\ CanStart(s.offer)
    /\ s' = [s EXCEPT !.phase = "staged"]

Publish ==
    LET e == Log[Len(s.journal) + 1] IN
    /\ s.phase = "staged"
    /\ e.prior = DurableHead.address
    /\ e.roster = DurableHead.after
    /\ IF e.kind = "decision"
       THEN e.dataPrior = DurableHead.data
       ELSE e.data = DurableHead.data /\ e.dataPrior = DurableHead.dataPrior
    /\ CanInstall(s.offer)
    /\ s' = [s EXCEPT !.journal = Append(@, e), !.phase = "ready",
                      !.checked = CompleteApproval(s.offer)]

Stop ==
    /\ s.phase \in {"ready", "staged"}
    /\ ~CanInstall(s.offer)
    /\ s' = [s EXCEPT !.phase = "idle", !.outcome = "stopped"]

Reply ==
    /\ s.phase = "ready"
    /\ s.journal = Log
    /\ IF Fault = "StaleReply"
       THEN OfferedProofs(s.offer) /\ AdmissionLive(s.fence)
       ELSE CompleteApproval(s.offer)
    /\ s' = [s EXCEPT !.phase = "idle",
                      !.outcome = IF CompleteApproval(s.offer) THEN "success" ELSE "badReply",
                      !.count = Tip - s.started]

Read ==
    /\ s.phase = "idle"
    /\ IF Fault = "StaleRead"
       THEN /\ s.up /\ s.admitted /\ AdmissionLive(s.fence) /\ s.journal = Log
            /\ Authenticated("Full", Tip, s.fence)
       ELSE LiveRead
    /\ s' = [s EXCEPT !.outcome = IF LiveRead THEN "read" ELSE "badRead", !.count = 0]

Crash ==
    /\ s.up
    /\ s' = [s EXCEPT !.up = FALSE, !.phase = "idle", !.started = 0,
                      !.outcome = "none", !.count = 0,
                      !.recovery = CASE s.phase = "ready" /\ s.started < Tip /\ s.journal = Log -> "lostReply"
                                      [] Len(s.journal) = JointIndex -> "joint"
                                      [] OTHER -> s.recovery]

Reopen ==
    /\ ~s.up
    /\ s' = [s EXCEPT !.up = TRUE]

Next ==
    \/ Admit
    \/ \E fork \in {DataFork, PriorFork} : Compete(fork)
    \/ \E reason \in Fences : Fence(reason)
    \/ \E offer \in Offers : Start(offer)
    \/ Stage
    \/ Publish
    \/ Stop
    \/ Reply
    \/ Read
    \/ Crash
    \/ Reopen

Spec == Init /\ [][Next]_s

TypeOK ==
    /\ s.admitted \in BOOLEAN
    /\ s.up \in BOOLEAN
    /\ s.checked \in BOOLEAN
    /\ s.phase \in {"idle", "ready", "staged"}
    /\ s.fence \in Fences
    /\ s.offer \in Offers
    /\ s.recovery \in {"none", "joint", "lostReply"}
    /\ s.outcome \in {"none", "stopped", "success", "read", "badReply", "badRead"}
    /\ s.count \in 0..(Tip - Len(Base))
    /\ s.started \in 0..Len(s.journal)
    /\ s.phase # "idle" => s.up /\ s.admitted /\ s.started >= Len(Base)
    /\ s.phase = "staged" => Len(s.journal) < Tip

DurablePrefix == s.journal \in {Prefix(n) : n \in 1..Tip} \cup {DataFork, PriorFork}

KeepDurablePrefix ==
    /\ Len(s.journal') >= Len(s.journal)
    /\ SubSeq(s.journal', 1, Len(s.journal)) = s.journal
    /\ (s.admitted /\ s.journal' # s.journal) =>
           s.phase = "staged" /\ Len(s.journal') = Len(s.journal) + 1

DurableGrowth == [][KeepDurablePrefix]_s

ExactRetry == s.phase # "idle" => s.journal = Prefix(Len(s.journal))

ValidBeforeWrite == s.phase # "idle" =>
    AllQualified(s.offer) /\ AllAuthenticated(s.offer, "Fresh")

WritesUseFullApproval == s.checked

SuccessIsCurrent ==
    /\ s.outcome # "badReply"
    /\ s.outcome = "success" => s.journal = Log /\ s.count = Tip - s.started

ReadIsCurrent == s.outcome # "badRead"

\* These deliberately false invariants are positive traversal controls.
NoJointRecovery == ~(s.recovery = "joint" /\ s.outcome = "success" /\ s.started = JointIndex)
NoLostReplyRetry == ~(s.recovery = "lostReply" /\ s.outcome = "success" /\ s.count = 0)
NoStoppedPrefix ==
    ~(s.outcome = "stopped" /\ s.started = Len(Base) /\
      s.fence = "JointAuth" /\ s.journal = Prefix(JointIndex))
NoLiveRead == s.outcome # "read"

=============================================================================
