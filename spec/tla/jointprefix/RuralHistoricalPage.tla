------------------------ MODULE RuralHistoricalPage -------------------------
EXTENDS Naturals, FiniteSets, Sequences

CONSTANT Fault

(*
One register, one historical page, and one later live fence. The symbolic
addresses represent complete entries with exact predecessor links. The page
installs joint, finish and a decision. A separate exact live installation can
then catch up the last entry. Each roster certificate and current ancestry
check represents trusted provider evidence. Publication and retirement are
separate atomic durable actions. The private projection receipt window holds
three entries; the application reply window belongs to a separate namespace.
*)
Old == {1, 2, 3}
New == {3, 4, 5}
Live == <<"base", "joint", "finish", "endpoint", "live">>
End == 4
Window == 3
MaxPage == 64
MaxRetire == 64

Offers == {"Full", "Uncertified", "OneSidedJoint", "Sibling", "NoAncestry"}
Revocations == {"None", "Endpoint", "Joint", "Finish", "Ancestry", "Live", "Admission"}

Page(offer) ==
    IF offer = "Sibling" THEN <<"base", "joint", "finish", "siblingEndpoint">>
    ELSE SubSeq(Live, 1, End)

Majority(roster, votes) == Cardinality(roster \cap votes) > Cardinality(roster) \div 2

EndpointCert(offer, withdrawn) ==
    /\ Majority(New, IF offer = "Uncertified" THEN {4} ELSE {4, 5})
    /\ withdrawn # "Endpoint"

JointCerts(offer, withdrawn) ==
    /\ \A entry \in {"Joint", "Finish"} :
          LET votes == IF entry = "Joint" /\ offer = "OneSidedJoint" THEN Old ELSE {1, 3, 4} IN
          /\ Majority(Old, votes)
          /\ Majority(New, votes)
          /\ withdrawn # entry

ExactAncestry(offer, withdrawn) ==
    /\ End < Len(Live)
    /\ Page(offer) = SubSeq(Live, 1, End)
    /\ offer # "NoAncestry"
    /\ withdrawn # "Ancestry"

VARIABLE s

LiveFence == s.withdrawn \notin {"Live", "Admission"}
Cut == Len(s.facts)
Matches(offer) == Cut <= End /\ s.facts = SubSeq(Page(offer), 1, Cut)

Approved(offer) ==
    /\ EndpointCert(offer, s.withdrawn)
    /\ JointCerts(offer, s.withdrawn)
    /\ ExactAncestry(offer, s.withdrawn)
    /\ LiveFence

CanStart(offer) ==
    /\ (Fault = "UncertifiedEndpoint" \/ EndpointCert(offer, s.withdrawn))
    /\ JointCerts(offer, s.withdrawn)
    /\ (Fault = "UnverifiedAncestry" \/ ExactAncestry(offer, s.withdrawn))
    /\ LiveFence

CanServe == s.up /\ LiveFence /\ s.facts = Live

Init ==
    \E optIn \in BOOLEAN, facts \in {<<"base">>, <<"base", "competingJoint">>} :
        s = [facts |-> facts, floor |-> 0, application |-> {"applicationReply"},
             optIn |-> optIn, up |-> TRUE, withdrawn |-> "None", phase |-> "idle",
             offer |-> "Full", started |-> 0, wroteWithProof |-> TRUE,
             replyWithProof |-> TRUE, retiredWithProof |-> TRUE, crashedAt |-> 0,
             outcome |-> "none", count |-> 0]

Start(offer) ==
    /\ s.up
    /\ s.phase = "idle"
    /\ Len(Page(offer)) - 1 \in 1..MaxPage
    /\ Matches(offer)
    /\ CanStart(offer)
    /\ s' = [s EXCEPT !.phase = "ready", !.offer = offer, !.started = Cut,
                      !.outcome = "none", !.count = 0]

Withdraw(why) ==
    /\ s.withdrawn = "None"
    /\ why # "None"
    /\ s' = [s EXCEPT !.withdrawn = why]

\* Retire only in a live page installation with a full private window.
\* Facts remain available after their receipts are retired.
Retire(through) ==
    /\ s.phase = "ready"
    /\ s.optIn
    /\ Cut < End
    /\ Cut - s.floor = Window
    /\ Approved(s.offer) /\ Matches(s.offer)
    /\ through - s.floor \in 1..MaxRetire
    /\ through <= IF Fault = "RetirePastHead" THEN Cut + 1 ELSE Cut
    /\ s' = [s EXCEPT !.floor = through,
                      !.retiredWithProof = through <= Cut,
                      !.application = IF Fault = "RecycleApplicationReply" THEN {} ELSE @]

Stage ==
    /\ s.phase = "ready"
    /\ Cut < End
    /\ Cut - s.floor < Window
    /\ CanStart(s.offer)
    /\ s' = [s EXCEPT !.phase = "staged"]

Publish ==
    /\ s.phase = "staged"
    /\ Matches(s.offer)
    /\ Fault = "UncheckedPublish" \/ CanStart(s.offer)
    /\ s' = [s EXCEPT !.facts = Append(@, Page(s.offer)[Cut + 1]), !.phase = "ready",
                      !.wroteWithProof = Approved(s.offer)]

Stop ==
    /\ s.phase # "idle"
    /\ ~CanStart(s.offer) \/ (Cut < End /\ Cut - s.floor = Window /\ ~s.optIn)
    /\ s' = [s EXCEPT !.phase = "idle", !.outcome = "stopped"]

Reply ==
    /\ s.phase = "ready"
    /\ s.facts = Page(s.offer)
    /\ Fault = "UncheckedReply" \/ CanStart(s.offer)
    /\ s' = [s EXCEPT !.phase = "idle", !.replyWithProof = Approved(s.offer),
                      !.outcome = "success", !.count = End - s.started]

\* Independent live installation used to exercise the read gate at both cuts.
CatchLive ==
    /\ s.up
    /\ s.phase = "idle"
    /\ s.facts = Page("Full")
    /\ LiveFence
    /\ Cut - s.floor < Window
    /\ s' = [s EXCEPT !.facts = Live]

Read ==
    /\ CanServe
    /\ s' = [s EXCEPT !.outcome = "read", !.count = 0]

Crash ==
    /\ s.up
    /\ s' = [s EXCEPT !.up = FALSE, !.phase = "idle", !.started = 0,
                      !.outcome = "none", !.count = 0,
                      !.crashedAt = IF s.floor = Cut /\ Cut < End THEN Cut ELSE @]

Reopen ==
    /\ ~s.up
    /\ s' = [s EXCEPT !.up = TRUE]

Next ==
    \/ \E offer \in Offers : Start(offer)
    \/ \E reason \in Revocations : Withdraw(reason)
    \/ \E through \in 1..End : Retire(through)
    \/ Stage
    \/ Publish
    \/ Stop
    \/ Reply
    \/ CatchLive
    \/ Read
    \/ Crash
    \/ Reopen

Spec == Init /\ [][Next]_s

TypeOK ==
    /\ s.floor \in 0..Len(Live)
    /\ s.optIn \in BOOLEAN
    /\ s.up \in BOOLEAN
    /\ s.withdrawn \in Revocations
    /\ s.phase \in {"idle", "ready", "staged"}
    /\ s.offer \in Offers
    /\ s.started \in 0..End
    /\ s.count \in 0..End
    /\ s.crashedAt \in 0..End
    /\ s.outcome \in {"none", "stopped", "success", "read"}
    /\ s.phase # "idle" => s.up /\ s.started \in 1..Cut

ExactFacts ==
    s.facts \in {SubSeq(Live, 1, n) : n \in 1..Len(Live)} \cup {<<"base", "competingJoint">>}

ExactAdmission == s.phase # "idle" =>
    /\ EndpointCert(s.offer, "None")
    /\ JointCerts(s.offer, "None")
    /\ ExactAncestry(s.offer, "None")
    /\ Matches(s.offer)

PublicationRechecked == s.wroteWithProof
ReplyRechecked == s.replyWithProof
PrivateRetirement == s.floor <= Cut /\ Cut - s.floor <= Window /\ s.retiredWithProof
ApplicationRepliesKept == s.application = {"applicationReply"}
LiveReadsOnly == s.outcome = "read" => s.facts = Live

KeepDurableState ==
    /\ Cut <= Len((s').facts)
    /\ s.facts = SubSeq((s').facts, 1, Cut)
    /\ s.floor <= (s').floor
    /\ (s').floor # s.floor =>
           /\ s.optIn /\ s.phase = "ready" /\ Cut - s.floor = Window
           /\ (s').floor - s.floor \in 1..MaxRetire
           /\ (s').facts = s.facts /\ (s').application = s.application

DurableState == [][KeepDurableState]_s

\* Deliberately false traversal control. Lost private receipts cannot force
\* replacement of retained facts. Exact retry skips those entries.
NoRecycledRecovery ==
    ~(s.crashedAt = 3 /\ s.outcome = "success" /\ s.started = 3 /\ s.count = End - 3)

=============================================================================
