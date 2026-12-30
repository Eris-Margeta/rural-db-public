--------------------------- MODULE RuralPrepared ---------------------------
EXTENDS Naturals, FiniteSets

CONSTANT Fault

\* One fixed index after an elected, shared predecessor. A leads, B is
\* reachable and C is unavailable. Two canonical requests compete at that
\* index. Immutable durability, replay verification and follower recovery
\* are modeled as separate completed actions.
Leader == "A"
Online == {Leader, "B"}
Roster == Online \cup {"C"}
Requests == {"left", "right"}
Base == "base"
Cuts == [request : Requests, previous : {Base, "fork"}]
EmptyCut == [request |-> "none", previous |-> "none"]
CopyStep == [v \in Online |-> IF v = Leader THEN "copy A" ELSE "copy B"]
VoteStep == [v \in Online |-> IF v = Leader THEN "vote A" ELSE "vote B"]
Idle == [cut |-> EmptyCut, step |-> "idle", retry |-> FALSE, verified |-> FALSE]
NoRead == [request |-> "none", cut |-> EmptyCut, pin |-> 0]
NoReply == [request |-> "none", cut |-> EmptyCut, follower |-> FALSE, live |-> FALSE]

VARIABLES staged, custody, ballots, votes, flight, interrupted, grant,
          retryDenied, lost, follower, pin, lastPin, reading, blocked, reply
vars == <<staged, custody, ballots, votes, flight, interrupted, grant,
          retryDenied, lost, follower, pin, lastPin, reading, blocked, reply>>

Init ==
    /\ staged = {}
    /\ custody = [v \in Roster |-> {}]
    /\ ballots = [v \in Roster |-> {}]
    /\ votes = [v \in Roster |-> 0]
    /\ flight = Idle
    /\ interrupted = FALSE
    /\ grant = TRUE
    /\ retryDenied = FALSE
    /\ lost = FALSE
    /\ follower = EmptyCut
    /\ pin = 0
    /\ lastPin = 0
    /\ reading = NoRead
    /\ blocked = FALSE
    /\ reply = NoReply

Quorum(cut) == cut \in ballots[Leader] /\ Cardinality({v \in Roster : cut \in ballots[v]}) >= 2

Stage(cut) ==
    /\ flight = Idle
    /\ ballots[Leader] = {}
    /\ cut \notin staged
    /\ cut.previous = Base \/ Fault = "WrongBase"
    /\ staged' = staged \cup {cut}
    /\ UNCHANGED <<custody, ballots, votes, flight, interrupted, grant, retryDenied,
                   lost, follower, pin, lastPin, reading, blocked, reply>>

Begin(cut) ==
    LET retry == ballots[Leader] # {}
        exact == cut \in ballots[Leader]
    IN
    /\ flight = Idle /\ pin = 0 /\ ballots["B"] = {}
    /\ cut \in staged
    /\ ~retry \/ exact \/ Fault = "ConflictingRetry"
    /\ flight' = [cut |-> cut,
                  step |-> IF ~exact THEN "copy A"
                           ELSE IF Fault = "SkipReverify" THEN "copy B" ELSE "reverify A",
                  retry |-> retry, verified |-> FALSE]
    /\ UNCHANGED <<staged, custody, ballots, votes, interrupted, grant, retryDenied,
                   lost, follower, pin, lastPin, reading, blocked, reply>>

Cover(v) ==
    /\ flight.step = CopyStep[v]
    /\ custody' = [custody EXCEPT ![v] = @ \cup {flight.cut}]
    /\ flight' = [flight EXCEPT !.step = VoteStep[v]]
    /\ UNCHANGED <<staged, ballots, votes, interrupted, grant, retryDenied,
                   lost, follower, pin, lastPin, reading, blocked, reply>>

Cast(v) ==
    /\ flight.step = VoteStep[v] \/ (Fault = "VoteBeforeCopy" /\ flight.step = CopyStep[v])
    /\ votes[v] < 2
    /\ ballots' = [ballots EXCEPT ![v] = @ \cup {flight.cut}]
    /\ votes' = [votes EXCEPT ![v] = @ + 1]
    /\ flight' = [flight EXCEPT !.step = IF v = Leader THEN "copy B" ELSE "finish"]
    /\ UNCHANGED <<staged, custody, interrupted, grant, retryDenied,
                   lost, follower, pin, lastPin, reading, blocked, reply>>

InterruptMinority ==
    /\ flight.step \in {"copy B", "vote B"}
    /\ ~interrupted
    /\ flight' = Idle
    /\ interrupted' = TRUE
    /\ UNCHANGED <<staged, custody, ballots, votes, grant, retryDenied,
                   lost, follower, pin, lastPin, reading, blocked, reply>>

ReverifyA ==
    /\ flight.step = "reverify A"
    /\ flight.cut \in ballots[Leader] \cap custody[Leader]
    /\ grant
    /\ flight' = [flight EXCEPT !.verified = TRUE,
                      !.step = IF Fault = "DuplicateAcceptance" THEN "vote A" ELSE "copy B"]
    /\ UNCHANGED <<staged, custody, ballots, votes, interrupted, grant, retryDenied,
                   lost, follower, pin, lastPin, reading, blocked, reply>>

WithdrawGrant ==
    /\ flight.step = "reverify A" /\ grant
    /\ grant' = FALSE
    /\ UNCHANGED <<staged, custody, ballots, votes, flight, interrupted, retryDenied,
                   lost, follower, pin, lastPin, reading, blocked, reply>>

RefuseRetry ==
    /\ flight.step = "reverify A" /\ ~grant
    /\ flight' = Idle
    /\ retryDenied' = TRUE
    /\ UNCHANGED <<staged, custody, ballots, votes, interrupted, grant,
                   lost, follower, pin, lastPin, reading, blocked, reply>>

RestoreGrant ==
    /\ flight = Idle /\ ~grant
    /\ grant' = TRUE
    /\ UNCHANGED <<staged, custody, ballots, votes, flight, interrupted, retryDenied,
                   lost, follower, pin, lastPin, reading, blocked, reply>>

Complete(losesReply) ==
    /\ flight.step = "finish"
    /\ Quorum(flight.cut)
    /\ lost' = losesReply
    /\ flight' = Idle
    /\ UNCHANGED <<staged, custody, ballots, votes, interrupted, grant, retryDenied,
                   follower, pin, lastPin, reading, blocked, reply>>

OpenFollower(cut) ==
    /\ flight = Idle /\ pin = 0 /\ lastPin < 2
    /\ Quorum(cut) \/ (Fault = "ReadMinority" /\ cut \in ballots[Leader])
    /\ follower' = cut
    /\ lastPin' = lastPin + 1
    /\ pin' = lastPin'
    /\ UNCHANGED <<staged, custody, ballots, votes, flight, interrupted, grant,
                   retryDenied, lost, reading, blocked, reply>>

BeginRead(request) ==
    /\ pin # 0 /\ reading = NoRead /\ reply = NoReply
    /\ reading' = [request |-> request, cut |-> follower, pin |-> pin]
    /\ UNCHANGED <<staged, custody, ballots, votes, flight, interrupted, grant,
                   retryDenied, lost, follower, pin, lastPin, blocked, reply>>

WithdrawPin ==
    /\ pin # 0
    /\ pin' = 0
    /\ UNCHANGED <<staged, custody, ballots, votes, flight, interrupted, grant,
                   retryDenied, lost, follower, lastPin, reading, blocked, reply>>

FinishRead ==
    LET live == pin = reading.pin /\ follower = reading.cut
        exact == reading.request = reading.cut.request
        return == (live \/ Fault = "ReplyAfterWithdraw") /\ (exact \/ Fault = "ResolveByIndex")
    IN
    /\ reading # NoRead
    /\ reading' = NoRead
    /\ blocked' = (blocked \/ ~live)
    /\ reply' = IF return THEN [request |-> reading.request, cut |-> reading.cut,
                               follower |-> TRUE, live |-> live] ELSE NoReply
    /\ UNCHANGED <<staged, custody, ballots, votes, flight, interrupted, grant,
                   retryDenied, lost, follower, pin, lastPin>>

ReplyFromStage(cut) ==
    /\ Fault = "ReplyFromStage"
    /\ cut \in staged /\ reply = NoReply /\ reading = NoRead
    /\ reply' = [request |-> cut.request, cut |-> cut, follower |-> FALSE, live |-> FALSE]
    /\ UNCHANGED <<staged, custody, ballots, votes, flight, interrupted, grant,
                   retryDenied, lost, follower, pin, lastPin, reading, blocked>>

Next ==
    \/ \E cut \in Cuts : Stage(cut) \/ Begin(cut) \/ OpenFollower(cut) \/ ReplyFromStage(cut)
    \/ \E v \in Online : Cover(v) \/ Cast(v)
    \/ InterruptMinority \/ ReverifyA \/ WithdrawGrant \/ RefuseRetry \/ RestoreGrant
    \/ \E losesReply \in BOOLEAN : Complete(losesReply)
    \/ \E request \in Requests : BeginRead(request)
    \/ WithdrawPin \/ FinishRead

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ staged \subseteq Cuts
    /\ custody \in [Roster -> SUBSET Cuts]
    /\ ballots \in [Roster -> SUBSET Cuts]
    /\ votes \in [Roster -> 0..2]
    /\ flight \in [cut : Cuts \cup {EmptyCut},
                  step : {"idle", "copy A", "vote A", "reverify A", "copy B", "vote B", "finish"},
                  retry : BOOLEAN, verified : BOOLEAN]
    /\ <<interrupted, grant, retryDenied, lost, blocked>> \in BOOLEAN \X BOOLEAN \X BOOLEAN \X BOOLEAN \X BOOLEAN
    /\ follower \in Cuts \cup {EmptyCut}
    /\ lastPin \in 0..2 /\ pin \in {0, lastPin}
    /\ reading \in [request : Requests \cup {"none"}, cut : Cuts \cup {EmptyCut}, pin : 0..2]
    /\ reply \in [request : Requests \cup {"none"}, cut : Cuts \cup {EmptyCut}, follower : BOOLEAN, live : BOOLEAN]

ExactPreparedBase == \A cut \in staged : cut.previous = Base
AcceptedOnlyWithCopy == \A v \in Roster : ballots[v] \subseteq custody[v]
OneValueAtIndex == Cardinality(UNION {ballots[v] : v \in Roster}) <= 1
UnavailableNeverAccepts == ballots["C"] = {} /\ votes["C"] = 0
RetryFirstReverifies == flight.retry /\ flight.step \in {"copy B", "vote B", "finish"} => flight.verified
NoDuplicateAcceptance == \A v \in Roster : votes[v] <= 1
RepliesUseFollower == reply # NoReply => reply.follower
RepliesNeedQuorum == reply # NoReply => Quorum(reply.cut)
RepliesMatchRequest == reply # NoReply => reply.request = reply.cut.request
RepliesUseLivePin == reply # NoReply => reply.live

\* Deliberately false invariants witness successful recovery after minority
\* interruption and denied retry, loss of a quorum response, and pin withdrawal.
NoMinorityRecovery == ~(interrupted /\ retryDenied /\ reply # NoReply /\ votes[Leader] = 1)
NoLostQuorumRecovery == ~(lost /\ reply # NoReply /\ Cardinality(staged) = 2)
NoRepinRecovery == ~(blocked /\ lastPin = 2 /\ reply # NoReply)

=============================================================================
