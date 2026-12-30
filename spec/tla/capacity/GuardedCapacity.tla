---- MODULE GuardedCapacity ----
EXTENDS Naturals, Sequences, FiniteSets

CONSTANT Break
VARIABLE s

\* Units are abstract allocation blocks, files and directories. Each fixture
\* has a private fixed budget. No model step stands for a device guarantee.
Cost(b, f, d) == <<b, f, d>>
Zero == Cost(0, 0, 0)
Add(x, y) == [i \in 1..3 |-> x[i] + y[i]]
Upper(x, y) == [i \in 1..3 |-> IF x[i] > y[i] THEN x[i] ELSE y[i]]
Fits(x, y) == \A i \in 1..3 : x[i] <= y[i]
Baseline == Cost(1, 1, 1)
Budgets == {Cost(5, 9, 9), Cost(6, 9, 9), Cost(9, 4, 9), Cost(9, 9, 2),
            Cost(12, 6, 4), Cost(12, 12, 12)}

\* Each named operation represents one distinct exact request identity.
\* A conversion exchanges a grant for a pin priced differently by dimension.
Requests == {"hold", "convert", "finish", "ordinary"}
Obligations == {"none", "grant", "pin"}
W(r) == CASE r = "hold" -> Cost(2, 2, 1)
          [] r = "finish" -> Cost(2, 1, 1)
          [] OTHER -> Cost(1, 1, 1)
Debt(o) == CASE o = "grant" -> Cost(3, 2, 1)
             [] o = "pin" -> Cost(1, 3, 2)
             [] OTHER -> Zero
After(r, o) == CASE r = "hold" -> "grant"
                 [] r = "convert" -> "pin"
                 [] r = "finish" -> "none"
                 [] OTHER -> o
Legal(r, o) == CASE r = "hold" -> o = "none"
                 [] r = "convert" -> o = "grant"
                 [] r = "finish" -> o \in {"grant", "pin"}
                 [] OTHER -> TRUE
Members(cut) == {cut[i] : i \in 1..Len(cut)}
Outcome(r, cut) == CHOOSE i \in 1..Len(cut) : cut[i] = r

Init ==
    \E budget \in Budgets :
      s = [budget |-> budget, phase |-> "idle", request |-> "none", cut |-> <<>>,
           saved |-> [r \in Requests |-> 0], receipt |-> [r \in Requests |-> 0],
           live |-> "none", debits |-> 0, retained |-> Zero,
           orphans |-> Zero, countedOrphans |-> Zero]

Charge(x) == Add(x.retained, x.countedOrphans)
Obligation(x, r) == Upper(Debt(x.live), Debt(After(r, x.live)))
QuoteDebt(x, r) ==
    LET old == Debt(x.live)
        new == Debt(After(r, x.live))
    IN CASE Break = "BeforeOnly" -> old
         [] Break = "AfterOnly" -> new
         [] Break = "WholeDebt" -> IF old[1] >= new[1] THEN old ELSE new
         [] OTHER -> Obligation(x, r)

Admits(x, r) ==
    LET reserve == IF Break = "SpendRecovery" THEN Zero ELSE Baseline
        required == Add(Add(Charge(x), W(r)), Add(reserve, QuoteDebt(x, r)))
        dimensions == CASE Break = "SkipFiles" -> {1, 3}
                        [] Break = "SkipDirectories" -> {1, 2}
                        [] OTHER -> 1..3
    IN \A i \in dimensions : required[i] <= x.budget[i]

Preflight(r) ==
    /\ s.phase = "idle" /\ s.saved[r] = 0 /\ Legal(r, s.live) /\ Admits(s, r)
    /\ s' = [s EXCEPT !.phase = "quoted", !.request = r]

Stage == /\ s.phase = "quoted"
         /\ s' = [s EXCEPT !.phase = "staged"]

Select == /\ s.phase = "staged"
          /\ s' = [s EXCEPT !.phase = "selected"]

\* Before confirming the publication barrier, an interruption after
\* selection can recover either whole cut. Model both, including the case
\* where the new cut survived but the caller never learned the outcome.
BeforeBarrierLoss ==
    /\ s.phase \in {"quoted", "staged", "selected"}
    /\ s' = [s EXCEPT !.phase = "offline", !.request = "none",
               !.orphans = IF s.phase = "quoted" THEN @ ELSE Add(@, W(s.request))]

Install(phase) ==
    LET r == s.request
    IN s' = [s EXCEPT !.phase = phase,
                      !.request = IF phase = "offline" THEN "none" ELSE r,
                      !.cut = Append(@, r), !.saved[r] = Len(s.cut) + 1,
                      !.live = After(r, @), !.retained = Add(@, W(r)),
                      !.debits = IF r = "hold" THEN @ + 1 ELSE @]

Barrier == /\ s.phase = "selected" /\ Install("published")
SelectedLoss == /\ s.phase = "selected" /\ Install("offline")

AfterBarrierLoss ==
    /\ s.phase = "published"
    /\ s' = [s EXCEPT !.phase = "offline", !.request = "none"]

Reopen ==
    /\ s.phase = "offline"
    /\ LET found == IF Break = "ForgetOrphans" THEN Zero ELSE s.orphans
           restored == [r \in Requests |->
               IF Break = "ForgetUnanswered" /\ s.receipt[r] = 0 THEN 0 ELSE s.saved[r]]
       IN /\ Fits(Add(Add(s.retained, found), Add(Baseline, Debt(s.live))), s.budget)
          /\ s' = [s EXCEPT !.phase = "idle", !.countedOrphans = found, !.saved = restored]

Answer ==
    /\ s.phase = "published"
    /\ s' = [s EXCEPT !.phase = "idle", !.request = "none",
                       !.receipt[s.request] = s.saved[s.request]]

Retry(r) ==
    /\ s.phase = "idle" /\ s.saved[r] > 0
    /\ s' = [s EXCEPT !.receipt[r] = s.saved[r],
                        !.debits = IF Break = "RetryDebits" /\ r = "hold" THEN @ + 1 ELSE @]

Next ==
    \/ \E r \in Requests : Preflight(r) \/ Retry(r)
    \/ Stage \/ Select \/ BeforeBarrierLoss \/ Barrier \/ SelectedLoss
    \/ AfterBarrierLoss \/ Reopen \/ Answer

Spec == Init /\ [][Next]_s

TypeOK ==
    /\ s.budget \in Budgets
    /\ s.retained \in [1..3 -> Nat] /\ s.orphans \in [1..3 -> Nat]
    /\ s.countedOrphans \in [1..3 -> Nat]
    /\ s.phase \in {"idle", "quoted", "staged", "selected", "published", "offline"}
    /\ s.request \in Requests \cup {"none"}
    /\ s.cut \in Seq(Requests) /\ Len(s.cut) <= Cardinality(Requests)
    /\ s.saved \in [Requests -> 0..Cardinality(Requests)]
    /\ s.receipt \in [Requests -> 0..Cardinality(Requests)]
    /\ s.live \in Obligations /\ s.debits \in Nat

SafePreflight ==
    s.phase \in {"quoted", "staged", "selected"} =>
        Fits(Add(Add(Add(s.retained, s.orphans), W(s.request)),
                 Add(Baseline, Obligation(s, s.request))), s.budget)

OrphansCharged == s.phase # "offline" => s.countedOrphans = s.orphans

RecoveryRoom ==
    Fits(Add(Add(s.retained, s.orphans), Add(Baseline, Debt(s.live))), s.budget)

DurableObligation ==
    s.live = IF "finish" \in Members(s.cut) THEN "none"
             ELSE IF "convert" \in Members(s.cut) THEN "pin"
             ELSE IF "hold" \in Members(s.cut) THEN "grant"
             ELSE "none"

DurableOutcome ==
    /\ Len(s.cut) = Cardinality(Members(s.cut))
    /\ \A r \in Requests :
         /\ IF r \in Members(s.cut)
               THEN s.saved[r] = Outcome(r, s.cut)
               ELSE s.saved[r] = 0
         /\ s.receipt[r] \in {0, s.saved[r]}

NoDuplicateDebit == s.debits = Cardinality(Members(s.cut) \cap {"hold"})
=============================================================================
