--------------------------- MODULE RuralReplyWindow ---------------------------
EXTENDS Integers, FiniteSets

CONSTANTS Capacity, PartCount, Break
ASSUME /\ Capacity \in Nat /\ PartCount \in Nat
       /\ Capacity >= PartCount + 4 /\ PartCount >= 2
       /\ Break \in {"None", "MissingPartReserve", "RetryConsumesAgain",
                     "ReopenDropsDebt", "MissingPinReserve", "UnrelatedStealsCredit"}

(* One seeded grant, one multipart upload, and one independently acquired
   range pin. The published upload also becomes a pin. Pin identities are
   separate and each acquisition has exactly one matching release. The
   selected durable cut remembers exact request identities; a retry returns
   that identity's existing outcome. Reply bytes, physical space, and client
   scheduling are outside this model. No transition retires a reply. *)
VARIABLES committed, answers, live, debt, up
vars == <<committed, answers, live, debt, up>>

Parts == 1..PartCount
BeginId == <<"begin", 0>>
PartId(i) == <<"part", i>>
FinishId == <<"finish", 0>>
CancelId == <<"cancel", 0>>
AcquireId == <<"acquire", 0>>
ReleaseId(pin) == <<"release", pin>>
OtherId(i) == <<"unrelated", i>>
Pins == {"range", "upload"}
Requests == {BeginId, FinishId, CancelId, AcquireId}
            \cup {PartId(i) : i \in Parts}
            \cup {ReleaseId(pin) : pin \in Pins}
            \cup {OtherId(i) : i \in 1..Capacity}

Open == BeginId \in committed /\ FinishId \notin committed /\ CancelId \notin committed
Unbound == {i \in Parts : PartId(i) \notin committed}
Acquisition(pin) == IF pin = "range" THEN AcquireId ELSE FinishId
Held == {pin \in Pins : Acquisition(pin) \in committed /\ ReleaseId(pin) \notin committed}
RecoveredDebt == <<IF Open THEN 3 ELSE 1,
                   IF Open THEN Cardinality(Unbound) ELSE 0,
                   Cardinality(Held)>>
Total(d) == d[1] + d[2] + d[3]

(* With a missing reservation an operation can still use spare window
   capacity, but a competing decision can exhaust it first. Healthy
   progress always has the corresponding credit to consume. *)
UseCredit(credit, used) == IF credit >= used THEN credit - used ELSE 0

Init ==
    /\ committed = {} /\ answers = {} /\ live = 0
    /\ debt = <<1, 0, 0>> /\ up = TRUE

(* One publication creates one saved reply, whether or not its answer is delivered. *)
Publish(id, nextDebt, ignoresDebt) ==
    /\ up /\ id \notin committed
    /\ live + 1 + (IF ignoresDebt THEN 0 ELSE Total(nextDebt)) <= Capacity
    /\ committed' = committed \cup {id}
    /\ answers' \in {answers, answers \cup {id}}
    /\ live' = live + 1 /\ debt' = nextDebt
    /\ UNCHANGED up

Begin ==
    /\ BeginId \notin committed
    /\ Publish(BeginId, <<debt[1] + 2,
                           IF Break = "MissingPartReserve" THEN 0 ELSE PartCount,
                           debt[3]>>, FALSE)

Part(i) ==
    /\ Open /\ i \in Unbound
    /\ Publish(PartId(i), [debt EXCEPT ![2] = UseCredit(@, 1)], FALSE)

NewPinCredit == IF Break = "MissingPinReserve" THEN 0 ELSE 1

Finish ==
    /\ Open /\ Unbound = {}
    /\ Publish(FinishId, <<1 + UseCredit(debt[1] - 1, 2), 0, debt[3] + NewPinCredit>>, FALSE)

Cancel ==
    /\ Open
    /\ Publish(CancelId, <<1 + UseCredit(debt[1] - 1, 2), 0, debt[3]>>, FALSE)

Acquire ==
    Publish(AcquireId, [debt EXCEPT ![3] = @ + NewPinCredit], FALSE)

Release(pin) ==
    /\ pin \in Held
    /\ Publish(ReleaseId(pin), [debt EXCEPT ![3] = UseCredit(@, 1)], FALSE)

(* Unrelated requests form a separate consecutive client serial prefix. *)
Other ==
    \E i \in 1..Capacity :
        /\ i = 1 \/ OtherId(i - 1) \in committed
        /\ Publish(OtherId(i), debt, Break = "UnrelatedStealsCredit")

Retry(id) ==
    /\ up /\ id \in committed \ answers
    /\ answers' = answers \cup {id}
    /\ debt' = IF Break = "RetryConsumesAgain" /\ id[1] = "part" /\ Open /\ debt[2] > 0
               THEN [debt EXCEPT ![2] = @ - 1] ELSE debt
    /\ UNCHANGED <<committed, live, up>>

Crash ==
    /\ up /\ up' = FALSE /\ debt' = <<0, 0, 0>>
    /\ UNCHANGED <<committed, answers, live>>

Reopen ==
    /\ ~up /\ up' = TRUE
    /\ debt' = IF Break = "ReopenDropsDebt" THEN <<1, 0, 0>> ELSE RecoveredDebt
    /\ UNCHANGED <<committed, answers, live>>

Next ==
    \/ Begin \/ \E i \in Parts : Part(i)
    \/ Finish \/ Cancel \/ Acquire \/ \E pin \in Pins : Release(pin)
    \/ Other \/ \E id \in Requests : Retry(id)
    \/ Crash \/ Reopen

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ committed \subseteq Requests
    /\ answers \subseteq Requests
    /\ live \in 0..Capacity /\ debt \in (0..Capacity) \X (0..Capacity) \X (0..Capacity)
    /\ up \in BOOLEAN

RepliesMatchCut == live = Cardinality(committed) /\ answers \subseteq committed
DebtMatchesCut == up => debt = RecoveredDebt
WithinWindow == up => live + Total(RecoveredDebt) <= Capacity

(* Availability, independent of scheduler fairness: all remaining parts can
   be submitted in any order, then Finish, or the upload can Cancel now.
   Every outstanding pin can release without anyone retiring a reply. *)
AdmittedCanDrain ==
    up =>
        /\ Open => /\ ENABLED Cancel
                   /\ Unbound = {} => ENABLED Finish
                   /\ \A i \in Unbound : ENABLED Part(i)
        /\ \A pin \in Held : ENABLED Release(pin)

(* Part reduces unbound work, a terminal upload leaves at most one pin, and
   each Release removes one pin. An execution that takes only progress steps
   therefore drains in finitely many steps without a fairness assumption. *)
Rank == (IF Open THEN 2 + Cardinality(Unbound) ELSE 0) + Cardinality(Held)
Progress == (\E i \in Parts : Part(i)) \/ Finish \/ Cancel \/ (\E pin \in Pins : Release(pin))
ProgressReducesRank == [][Progress => Rank' < Rank]_vars

=============================================================================
