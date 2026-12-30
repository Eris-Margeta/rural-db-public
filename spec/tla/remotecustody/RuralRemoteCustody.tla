------------------------- MODULE RuralRemoteCustody -------------------------
EXTENDS Naturals

CONSTANT Fault
VARIABLE s

(* One remote proposal, one inactive application replica, one local voter,
   and two ordered chunks standing for the proposal's dependency closure.
   The host binds the channel to one authenticated recipient and exact cut.
   A sound transfer matches the bound addresses, lengths and ancestry. The
   device barrier covers verified files and directories and survives restart.
   The host can withdraw one grant, and a fresh attempt uses the same grant
   if it is still live. The receiver can discard an interrupted attempt.
   Historical and current projection proofs come from an external correct
   quorum, abstracted here. The current proof stays stable through install.
   There is no fairness, availability or election claim. *)

Init == s = [grant |-> TRUE,
             phase |-> "idle",
             sound |-> FALSE,
             readAfterWithdrawal |-> FALSE,
             interrupted |-> FALSE,
             rejected |-> FALSE,
             head |-> "base",
             accepts |-> 0,
             appendWithoutGrant |-> FALSE,
             appendWithStalePrior |-> FALSE,
             result |-> "none",
             projection |-> "none",
             selected |-> FALSE,
             follower |-> FALSE]

OpenVerifiedDonor ==
    /\ s.grant
    /\ s.phase = "idle"
    /\ s' = [s EXCEPT !.phase = "open", !.sound = FALSE]

ReadFirst ==
    /\ s.phase = "open"
    /\ s.grant \/ Fault = "IgnoreWithdrawal"
    /\ s' = [s EXCEPT !.phase = "first", !.readAfterWithdrawal = @ \/ ~s.grant]

ReadLast(sound) ==
    /\ s.phase = "first"
    /\ s.grant \/ Fault = "IgnoreWithdrawal"
    /\ s' = [s EXCEPT !.phase = "complete", !.sound = sound,
                      !.readAfterWithdrawal = @ \/ ~s.grant]

Interrupt ==
    /\ s.phase \in {"open", "first", "complete", "verified"}
    /\ s' = [s EXCEPT !.phase = "idle", !.sound = FALSE, !.interrupted = TRUE]

RejectCorrupt ==
    /\ s.phase = "complete"
    /\ ~s.sound
    /\ s' = [s EXCEPT !.phase = "idle", !.rejected = TRUE]

Verify ==
    /\ (s.phase = "complete" /\ (s.sound \/ Fault = "TrustCorrupt"))
       \/ (s.phase = "first" /\ Fault = "TrustPartial")
    /\ s.grant
    /\ s' = [s EXCEPT !.phase = "verified"]

Cover ==
    /\ s.phase = "verified"
    /\ s.grant
    /\ s' = [s EXCEPT !.phase = "covered", !.selected = @ \/ Fault = "SelectOnStage"]

Withdraw ==
    /\ s.grant
    /\ s' = [s EXCEPT !.grant = FALSE]

MoveHead ==
    /\ s.head \in {"base", "accepted"}
    /\ s' = [s EXCEPT !.head = IF @ = "base" THEN "other" ELSE "later"]

Accept ==
    /\ s.accepts = 0
    /\ s.grant \/ Fault = "AppendAfterWithdrawal"
    /\ s.head = "base" \/ Fault = "StalePrior"
    /\ s.phase = "covered" \/ (s.phase = "verified" /\ Fault = "EarlyAppend")
    /\ s' = [s EXCEPT !.head = "accepted", !.accepts = 1, !.result = "pending",
                      !.appendWithoutGrant = ~s.grant, !.appendWithStalePrior = s.head # "base"]

FinishAcceptance(delivery) ==
    /\ s.result = "pending"
    /\ delivery = "lost" \/ s.grant
    /\ s' = [s EXCEPT !.result = delivery]

Replay(exact) ==
    /\ s.result = "lost"
    /\ s.grant
    /\ s.head \in {"accepted", "later"}
    /\ exact \/ Fault = "WrongReplay"
    /\ s' = [s EXCEPT !.result = IF exact THEN "replayed" ELSE "wrong",
                      !.accepts = IF Fault = "RepeatAppend" THEN @ + 1 ELSE @]

ObserveHistorical ==
    /\ s.projection = "none"
    /\ s' = [s EXCEPT !.projection = "historical"]

ObserveCurrent ==
    /\ s.projection = "historical"
    /\ s' = [s EXCEPT !.projection = "current"]

Activate ==
    /\ ~s.follower
    /\ s.projection = "current" \/ (s.projection = "historical" /\ Fault = "TrustHistorical")
    /\ s.phase = "covered" \/ Fault = "SkipFollowerData"
    /\ s' = [s EXCEPT !.selected = TRUE, !.follower = TRUE]

Next ==
    \/ OpenVerifiedDonor \/ ReadFirst \/ (\E sound \in BOOLEAN : ReadLast(sound))
    \/ Interrupt \/ RejectCorrupt \/ Verify \/ Cover \/ Withdraw
    \/ MoveHead \/ Accept \/ (\E delivery \in {"delivered", "lost"} : FinishAcceptance(delivery))
    \/ (\E exact \in BOOLEAN : Replay(exact))
    \/ ObserveHistorical \/ ObserveCurrent \/ Activate

Spec == Init /\ [][Next]_s

NoUnauthorizedTransfer == ~s.readAfterWithdrawal
VerifiedData == s.phase \in {"verified", "covered"} => s.sound
DurableBeforeAccept == s.accepts > 0 => s.phase = "covered" /\ s.sound
AcceptUsesGrant == ~s.appendWithoutGrant
AcceptUsesCurrentPrior == ~s.appendWithStalePrior
StageLeavesSlotUnselected == s.selected => s.follower
FollowerRequiresCurrentData == s.follower =>
    s.selected /\ s.projection = "current" /\ s.phase = "covered" /\ s.sound
ExactReplay == s.accepts \in {0, 1} /\ s.result # "wrong"

(* Positive reachability controls. A violation witnesses the named state. *)
NoInactiveStage == ~(s.phase = "covered" /\ s.accepts = 0 /\ ~s.selected)
NoRecoveredTransfer == ~(s.interrupted /\ s.rejected /\ s.follower /\ s.accepts = 0)
NoLostReplyReplay == ~(s.result = "replayed" /\ s.head = "later" /\ s.accepts = 1 /\ ~s.selected)
NoWithdrawalAfterStage == ~(s.phase = "covered" /\ ~s.grant /\ s.accepts = 0 /\ ~s.selected)
=============================================================================
