/-
RU-17 append-only learning in one fixed roster for one bound register.

A learned entry extends history without creating this voter's acceptance at
that position. The sponsoring pin identifies an exact live tip and a quorum
of other enrolled voters. The model checks those voters' durable cuts and
permissions. It assumes authenticated identities, exact entry addresses,
a non-clonable journal, and a host that reports withdrawals and holds the
final permission through atomic publication. The staged application data is
abstracted by the entry's version. Transport, storage encoding, machine bounds,
rollback, reconfiguration, and availability are outside the model.
-/
namespace RuralVoterRepair

abbrev Roster := List Nat

inductive Kind where
  | barrier
  | decision
  deriving DecidableEq

structure Entry where
  index : Nat
  term : Nat
  leader : Nat
  address : Nat
  previous : Option Nat
  version : Nat
  kind : Kind
  deriving DecidableEq

structure Cut where
  revision : Nat
  term : Nat
  votedFor : Option Nat
  history : List Entry
  repairTerm : Option Nat
  deriving DecidableEq

structure Voter where
  revision : Nat
  term : Nat
  votedFor : Option Nat
  history : List Entry
  accepted : Nat → Option Entry
  -- The most recent unmatched learning event supplies this term. The durable
  -- native head's learned bit clears on observation, which itself must advance
  -- the term. The model remembers the term through the next real acceptance.
  repairTerm : Option Nat

def Voter.cut (state : Voter) : Cut :=
  ⟨state.revision, state.term, state.votedFor, state.history, state.repairTerm⟩

def Voter.tip (state : Voter) : Option Entry := state.history.getLast?

def Voter.historyAt (state : Voter) (index : Nat) : Option Entry :=
  if index = 0 then none else state.history[index - 1]?

def genesis : Voter := ⟨0, 0, none, [], fun _ => none, none⟩

def Voter.observe (state : Voter) (term : Nat) : Voter :=
  { state with revision := state.revision + 1, term := term, votedFor := none }

def Voter.cast (state : Voter) (candidate : Nat) : Voter :=
  { state with revision := state.revision + 1, votedFor := some candidate }

def Voter.append (state : Voter) (entry : Entry) : Voter :=
  { state with
    revision := state.revision + 1
    history := state.history ++ [entry]
    accepted := fun index => if index = entry.index then some entry else state.accepted index
    repairTerm := none }

def Voter.learn (state : Voter) (entry : Entry) (sponsorTerm : Nat) : Voter :=
  { state with
    revision := state.revision + 1
    term := sponsorTerm
    votedFor := if state.term < sponsorTerm then none else state.votedFor
    history := state.history ++ [entry]
    repairTerm := some sponsorTerm }

def ValidNext (roster : Roster) (state : Voter) (entry : Entry) : Prop :=
  entry.index = state.history.length + 1 ∧ entry.leader ∈ roster ∧
  entry.previous = state.tip.map Entry.address ∧
  match entry.kind with
  | .barrier => (state.tip.map Entry.term).getD 0 < entry.term ∧
      entry.version = (state.tip.map Entry.version).getD 0
  | .decision => ∃ prior, state.tip = some prior ∧ prior.term = entry.term ∧
      prior.leader = entry.leader ∧ entry.version = prior.version + 1

structure Quorum (roster voters : Roster) : Prop where
  rosterDistinct : roster.Nodup
  votersDistinct : voters.Nodup
  enrolled : ∀ voter ∈ voters, voter ∈ roster
  majority : roster.length < 2 * (roster.filter (voters.contains ·)).length

structure Plan where
  expected : Cut
  entry : Entry
  history : List Entry
  tip : Entry
  voters : Roster
  pin : Nat

structure View where
  network : Nat → Voter
  permits : Nat → Bool
  pin : Option Nat

def LiveMember (state : Voter) (tip : Entry) : Prop :=
  state.term = tip.term ∧ state.votedFor = some tip.leader ∧ state.tip = some tip ∧
    state.accepted tip.index = some tip ∧ state.repairTerm = none

structure Authority (roster : Roster) (target : Nat) (plan : Plan) (view : View) : Prop where
  targetEnrolled : target ∈ roster
  independent : target ∉ plan.voters
  quorum : Quorum roster plan.voters
  leaderIncluded : plan.tip.leader ∈ plan.voters
  exactTip : plan.history.getLast? = some plan.tip
  livePin : view.pin = some plan.pin
  localPermission : view.permits target = true
  member : ∀ voter ∈ plan.voters, view.permits voter = true ∧
    LiveMember (view.network voter) plan.tip ∧ (view.network voter).history = plan.history

structure Preflight (roster : Roster) (target : Nat) (state : Voter)
    (plan : Plan) (view : View) : Prop where
  expected : plan.expected = state.cut
  linked : ValidNext roster state plan.entry
  covered : ∃ rest, plan.history = state.history ++ plan.entry :: rest
  entryTerm : plan.entry.term ≤ plan.tip.term
  termLeader : plan.entry.term = plan.tip.term → plan.entry.leader = plan.tip.leader
  currentTerm : state.term ≤ plan.tip.term
  authorized : Authority roster target plan view

/-- The expected cut represents the exact durable head and its bound ancestry.
The final view is the host's current view after staging, at publication. -/
structure Publication (roster : Roster) (target : Nat) (prepared current : Voter)
    (plan : Plan) (before after : View) : Prop where
  staged : Preflight roster target prepared plan before
  compares : plan.expected = current.cut
  confirms : Authority roster target plan after

theorem publicationChecksCurrentCut {roster target prepared current plan before after}
    (published : Publication roster target prepared current plan before after) :
    Preflight roster target current plan after := by
  have equal := published.compares.symm.trans published.staged.expected
  have history : current.history = prepared.history := congrArg Cut.history equal
  have term : current.term = prepared.term := congrArg Cut.term equal
  refine ⟨published.compares, ?_, ?_, published.staged.entryTerm, published.staged.termLeader,
    ?_, published.confirms⟩
  · simpa only [ValidNext, Voter.tip, history] using published.staged.linked
  · simpa only [history] using published.staged.covered
  · simpa only [term] using published.staged.currentTerm

theorem publicationBlockedAfterStaging {roster target prepared current plan before after}
    (revoked : after.pin ≠ some plan.pin ∨ after.permits target = false ∨
      ∃ voter ∈ plan.voters, after.permits voter = false) :
    ¬Publication roster target prepared current plan before after := by
  intro published
  rcases revoked with pin | localDenied | ⟨voter, selected, donorDenied⟩
  · exact pin published.confirms.livePin
  · have permission := published.confirms.localPermission
    rw [localDenied] at permission
    contradiction
  · have permission := (published.confirms.member voter selected).1
    rw [donorDenied] at permission
    contradiction

theorem publicationRejectsChangedHead {roster target prepared current plan before after}
    (changed : current.cut ≠ prepared.cut) :
    ¬Publication roster target prepared current plan before after := by
  intro published
  exact changed (published.compares.symm.trans published.staged.expected)

inductive Action where
  | observe (term : Nat)
  | vote (term candidate : Nat) (history : List Entry)
  | append (entry : Entry)
  | learn (entry : Entry) (sponsorTerm : Nat)

inductive Step (roster : Roster) (target : Nat) : Voter → Action → Voter → Prop where
  | observe {state term} : state.term < term →
      Step roster target state (.observe term) (state.observe term)
  | vote {state term candidate history} : state.term = term → 0 < term →
      state.votedFor = none → candidate ∈ roster → history = state.history →
      (∀ sponsor, state.repairTerm = some sponsor → sponsor < term) →
      Step roster target state (.vote term candidate history) (state.cast candidate)
  | append {state entry} : state.term = entry.term → state.votedFor = some entry.leader →
      ValidNext roster state entry →
      (∀ sponsor, state.repairTerm = some sponsor → sponsor < entry.term) →
      Step roster target state (.append entry) (state.append entry)
  | learn {prepared state plan before after} : Publication roster target prepared state plan before after →
      Step roster target state (.learn plan.entry plan.tip.term) (state.learn plan.entry plan.tip.term)

inductive Trace (roster : Roster) (target : Nat) (before : Voter) : Voter → Prop where
  | idle : Trace roster target before before
  | next {current after action} : Trace roster target before current →
      Step roster target current action after → Trace roster target before after

theorem Trace.trans {roster target before middle after}
    (first : Trace roster target before middle) (last : Trace roster target middle after) :
    Trace roster target before after := by
  induction last with
  | idle => exact first
  | next _ step ih => exact .next ih step

theorem stepTermMonotone {roster target before action after}
    (step : Step roster target before action after) : before.term ≤ after.term := by
  cases step with
  | observe newer => exact Nat.le_of_lt newer
  | vote => exact Nat.le_refl _
  | append => exact Nat.le_refl _
  | learn published => exact (publicationChecksCurrentCut published).currentTerm

theorem traceTermMonotone {roster target before after}
    (trace : Trace roster target before after) : before.term ≤ after.term := by
  induction trace with
  | idle => exact Nat.le_refl _
  | next _ step ih => exact Nat.le_trans ih (stepTermMonotone step)

theorem stepAdvancesRevision {roster target before action after}
    (step : Step roster target before action after) : after.revision = before.revision + 1 := by
  cases step <;> rfl

theorem traceRevisionMonotone {roster target before after}
    (trace : Trace roster target before after) : before.revision ≤ after.revision := by
  induction trace with
  | idle => exact Nat.le_refl _
  | next _ step ih =>
    have advanced := stepAdvancesRevision step
    omega

theorem interveningMutationBlocksPublication {roster target prepared changed current action plan before after}
    (mutation : Step roster target prepared action changed) (trace : Trace roster target changed current) :
    ¬Publication roster target prepared current plan before after := by
  apply publicationRejectsChangedHead
  intro same
  have revision : current.revision = prepared.revision := congrArg Cut.revision same
  have advanced := stepAdvancesRevision mutation
  have monotone := traceRevisionMonotone trace
  omega

theorem learnPreservesActualVote {roster target before entry sponsor after}
    (step : Step roster target before (.learn entry sponsor) after) :
    after.term = sponsor ∧
      (before.term < sponsor → after.votedFor = none) ∧
      (before.term = sponsor → after.votedFor = before.votedFor) := by
  cases step with
  | learn =>
    exact ⟨rfl, fun higher => if_pos higher, fun equal => if_neg (by simp [equal])⟩

theorem learnLeavesActualAcceptancesUnchanged {roster target before entry sponsor after}
    (learn : Step roster target before (.learn entry sponsor) after) : after.accepted = before.accepted := by
  cases learn <;> rfl

theorem learnBlocksCampaignInSponsoringTerm {roster target before entry sponsor after candidate history next}
    (learn : Step roster target before (.learn entry sponsor) after) :
    ¬Step roster target after (.vote sponsor candidate history) next := by
  have pending : after.repairTerm = some sponsor := by cases learn <;> rfl
  intro vote
  cases vote with
  | vote _ _ _ _ _ higher => exact Nat.lt_irrefl _ (higher sponsor pending)

theorem learnUsesIndependentCurrentQuorum {roster target before entry sponsor after}
    (step : Step roster target before (.learn entry sponsor) after) :
    ∃ plan view, plan.entry = entry ∧ plan.tip.term = sponsor ∧
      Authority roster target plan view ∧ ∃ remainder, plan.history = after.history ++ remainder := by
  cases step with
  | @learn _ _ plan _ view published =>
    obtain ⟨rest, covered⟩ := (publicationChecksCurrentCut published).covered
    exact ⟨plan, view, rfl, rfl, published.confirms, rest,
      by simpa [Voter.learn, List.append_assoc] using covered⟩

theorem tracePreservesExactHistory {roster target before after}
    (trace : Trace roster target before after) : ∃ suffix, after.history = before.history ++ suffix := by
  induction trace with
  | idle => exact ⟨[], by simp⟩
  | next _ step ih =>
    obtain ⟨suffix, exactPrefix⟩ := ih
    cases step with
    | observe => exact ⟨suffix, exactPrefix⟩
    | vote => exact ⟨suffix, exactPrefix⟩
    | @append _ entry _ _ _ _ =>
      exact ⟨suffix ++ [entry], by simp [Voter.append, exactPrefix, List.append_assoc]⟩
    | @learn _ _ plan _ _ _ =>
      exact ⟨suffix ++ [plan.entry], by simp [Voter.learn, exactPrefix, List.append_assoc]⟩

private theorem historyAtAppend {state : Voter} {entry : Entry}
    (index : entry.index = state.history.length + 1) :
    (state.append entry).historyAt entry.index = some entry := by
  simp [Voter.historyAt, Voter.append, index]

private theorem historyAtOccupied {before after : Voter} {index : Nat} {entry : Entry}
    (saved : before.historyAt index = some entry) (extension : ∃ extra, after.history = before.history ++ extra) :
    after.historyAt index = some entry ∧ index ≤ before.history.length := by
  by_cases zero : index = 0
  · simp [Voter.historyAt, zero] at saved
  · have lookup : before.history[index - 1]? = some entry := by
      simpa [Voter.historyAt, zero] using saved
    obtain ⟨inRange, _⟩ := List.getElem?_eq_some_iff.mp lookup
    obtain ⟨extra, exactHistory⟩ := extension
    exact ⟨by simpa [Voter.historyAt, zero, exactHistory, List.getElem?_append_left inRange] using lookup,
      by omega⟩

theorem traceKeepsHistoryAndAcceptance {roster target before after index entry}
    (trace : Trace roster target before after) (saved : before.historyAt index = some entry) :
    after.historyAt index = some entry ∧ after.accepted index = before.accepted index := by
  refine ⟨(historyAtOccupied saved (tracePreservesExactHistory trace)).1, ?_⟩
  induction trace with
  | idle => rfl
  | @next current after action prior step ih =>
    have atCurrent := (historyAtOccupied saved (tracePreservesExactHistory prior)).1
    have bound : index ≤ current.history.length := (historyAtOccupied (after := current) atCurrent ⟨[], by simp⟩).2
    cases step with
    | observe => exact ih
    | vote => exact ih
    | learn => exact ih
    | @append _ inserted _ _ linked _ =>
      have nextIndex := linked.1
      have distinct : index ≠ inserted.index := by omega
      simpa [Voter.append, distinct] using ih

/-- Real acceptances and history agree on genesis traces. Learning does not
fill the separate acceptance at the newly occupied position. -/
def AcceptanceSound (state : Voter) : Prop :=
  ∀ index entry, state.accepted index = some entry → state.historyAt index = some entry

theorem reachableAcceptanceSound {roster target state}
    (trace : Trace roster target genesis state) : AcceptanceSound state := by
  induction trace with
  | idle => simp [AcceptanceSound, genesis]
  | next _ step ih =>
    cases step with
    | observe => exact ih
    | vote => exact ih
    | @append current inserted _ _ linked _ =>
      intro index entry accepted
      by_cases same : index = inserted.index
      · subst index
        have equal : inserted = entry := by simpa [Voter.append] using accepted
        simpa [← equal] using historyAtAppend linked.1
      · have saved := ih index entry (by simpa [Voter.append, same] using accepted)
        exact (historyAtOccupied saved ⟨[inserted], rfl⟩).1
    | @learn _ current plan _ _ _ =>
      intro index entry accepted
      exact (historyAtOccupied (ih index entry accepted) ⟨[plan.entry], rfl⟩).1

theorem learnedPositionNeverCountsAsAcceptance {roster target before learned after entry sponsor}
    (reachable : Trace roster target genesis before)
    (learn : Step roster target before (.learn entry sponsor) learned)
    (trace : Trace roster target learned after) :
    after.historyAt entry.index = some entry ∧ after.accepted entry.index = none := by
  have newIndex : entry.index = before.history.length + 1 := by
    cases learn with
    | learn published => exact (publicationChecksCurrentCut published).linked.1
  have history : learned.historyAt entry.index = some entry := by
    cases learn with
    | learn => exact historyAtAppend (state := before) newIndex
  have vacant : learned.accepted entry.index = none := by
    cases learn with
    | @learn _ _ plan _ _ _ =>
      cases found : before.accepted plan.entry.index with
      | none => exact found
      | some recorded =>
        have old := reachableAcceptanceSound reachable plan.entry.index recorded found
        simp [Voter.historyAt, newIndex] at old
  obtain ⟨kept, acceptance⟩ := traceKeepsHistoryAndAcceptance trace history
  exact ⟨kept, acceptance.trans vacant⟩

private theorem traceVoteFromEarlierTerm {roster target before after candidate}
    (trace : Trace roster target before after) (older : before.term < after.term)
    (choice : after.votedFor = some candidate) :
    ∃ beforeVote afterVote, Trace roster target before beforeVote ∧
      Step roster target beforeVote (.vote after.term candidate beforeVote.history) afterVote ∧
      Trace roster target afterVote after := by
  induction trace with
  | idle => omega
  | @next current after action prior step ih =>
    cases step with
    | observe => simp [Voter.observe] at choice
    | @vote _ term elected history sameTerm positive empty member exactHistory allowed =>
      have sameCandidate : elected = candidate := Option.some.inj choice
      subst term candidate history
      exact ⟨current, current.cast elected, prior, Step.vote rfl positive empty member rfl allowed, .idle⟩
    | append sameTerm voted linked higher =>
      obtain ⟨start, finish, prefixTrace, cast, suffixTrace⟩ := ih older choice
      exact ⟨start, finish, prefixTrace, cast,
        .next suffixTrace (.append sameTerm voted linked higher)⟩
    | @learn prepared _ plan beforeView afterView published =>
      by_cases higher : current.term < plan.tip.term
      · simp [Voter.learn, higher] at choice
      · have keptTerm : current.term = plan.tip.term :=
          Nat.le_antisymm (publicationChecksCurrentCut published).currentTerm (Nat.le_of_not_gt higher)
        have oldTerm : before.term < current.term := by
          change before.term < plan.tip.term at older
          simpa only [keptTerm] using older
        have keptVote : current.votedFor = some candidate := by simpa [Voter.learn, higher] using choice
        obtain ⟨start, finish, prefixTrace, cast, suffixTrace⟩ := ih oldTerm keptVote
        exact ⟨start, finish, prefixTrace, by simpa only [Voter.learn, keptTerm] using cast,
          .next suffixTrace (.learn published)⟩

private def RepairSound (state : Voter) : Prop :=
  ∀ sponsor, state.repairTerm = some sponsor →
    (state.tip.map Entry.term).getD 0 ≤ sponsor ∧ sponsor ≤ state.term

private theorem learnRepairSound {roster target before entry sponsor after}
    (step : Step roster target before (.learn entry sponsor) after) : RepairSound after := by
  cases step with
  | learn published =>
    intro term pending
    cases Option.some.inj pending
    simpa [Voter.tip, Voter.learn] using (publicationChecksCurrentCut published).entryTerm

private theorem traceKeepsRepairSound {roster target before after}
    (trace : Trace roster target before after) (initial : RepairSound before) : RepairSound after := by
  induction trace with
  | idle => exact initial
  | next _ step ih =>
    cases step with
    | observe higher =>
      intro term pending
      obtain ⟨tip, seen⟩ := ih term pending
      exact ⟨tip, Nat.le_trans seen (Nat.le_of_lt higher)⟩
    | vote => exact ih
    | append => simp [RepairSound, Voter.append]
    | learn published => exact learnRepairSound (.learn published)

private theorem repairProgress {roster target before after sponsor}
    (trace : Trace roster target before after) (pending : before.repairTerm = some sponsor)
    (sound : RepairSound before) :
    (∃ repairTerm, after.repairTerm = some repairTerm ∧ sponsor ≤ repairTerm) ∨
    ∃ beforeBarrier afterBarrier barrier, Trace roster target before beforeBarrier ∧
      Step roster target beforeBarrier (.append barrier) afterBarrier ∧
      Trace roster target afterBarrier after ∧ barrier.kind = .barrier ∧ sponsor < barrier.term := by
  induction trace with
  | idle => exact .inl ⟨sponsor, pending, Nat.le_refl _⟩
  | @next current after action prior step ih =>
    rcases ih with ⟨repairTerm, saved, noEarlier⟩ | ⟨start, finish, barrier, prefixTrace, accept, suffixTrace, shape, higher⟩
    · have ⟨tipBound, termBound⟩ := traceKeepsRepairSound prior sound repairTerm saved
      cases step with
      | observe => exact .inl ⟨repairTerm, saved, noEarlier⟩
      | vote => exact .inl ⟨repairTerm, saved, noEarlier⟩
      | @learn _ _ plan _ _ published =>
        have checked := publicationChecksCurrentCut published
        exact .inl ⟨plan.tip.term, rfl, Nat.le_trans noEarlier (Nat.le_trans termBound checked.currentTerm)⟩
      | @append _ entry term voted linked allowed =>
        have laterTerm := allowed repairTerm saved
        have shape : entry.kind = .barrier := by
          cases kind : entry.kind with
          | barrier => rfl
          | decision =>
            obtain ⟨earlier, tip, sameTerm, _, _⟩ := by simpa [ValidNext, kind] using linked.2.2.2
            simp [tip, sameTerm] at tipBound
            omega
        exact .inr ⟨current, current.append entry, entry, prior, .append term voted linked allowed,
          .idle, shape, Nat.lt_of_le_of_lt noEarlier laterTerm⟩
    · exact .inr ⟨start, finish, barrier, prefixTrace, accept, .next suffixTrace step, shape, higher⟩

/-- Even through additional learning, restart with the same durable state, or
term observations, this voter can return to a live quorum only after its own
new vote and real acceptance of a later barrier. -/
theorem liveAfterLearnNeedsLaterVoteAndBarrier {roster target before learned after entry sponsor tip}
    (learn : Step roster target before (.learn entry sponsor) learned)
    (trace : Trace roster target learned after) (live : LiveMember after tip) :
    ∃ beforeVote afterVote beforeBarrier afterBarrier barrier,
      Trace roster target learned beforeVote ∧
      Step roster target beforeVote (.vote barrier.term barrier.leader beforeVote.history) afterVote ∧
      Trace roster target afterVote beforeBarrier ∧
      Step roster target beforeBarrier (.append barrier) afterBarrier ∧
      Trace roster target afterBarrier after ∧ barrier.kind = .barrier ∧ sponsor < barrier.term ∧
      after.accepted barrier.index = some barrier := by
  have pending : learned.repairTerm = some sponsor := by cases learn <;> rfl
  have term : learned.term = sponsor := (learnPreservesActualVote learn).1
  rcases repairProgress trace pending (learnRepairSound learn) with
    ⟨repairTerm, stillLearning, _⟩ | ⟨start, finish, barrier, prior, accept, later, shape, higher⟩
  · rw [live.2.2.2.2] at stillLearning
    contradiction
  · have ⟨barrierTerm, voted, stored, accepted⟩ : start.term = barrier.term ∧
        start.votedFor = some barrier.leader ∧ finish.historyAt barrier.index = some barrier ∧
        finish.accepted barrier.index = some barrier := by
      cases accept with
      | append sameTerm voted linked _ =>
        exact ⟨sameTerm, voted, historyAtAppend linked.1, by simp [Voter.append]⟩
    obtain ⟨startVote, finishVote, beforeVote, cast, afterVote⟩ :=
      traceVoteFromEarlierTerm prior (by omega) voted
    exact ⟨startVote, finishVote, start, finish, barrier, beforeVote,
      by simpa only [barrierTerm] using cast, afterVote, accept, later, shape, higher,
      (traceKeepsHistoryAndAcceptance later stored).2.trans accepted⟩

namespace Example

private def roster : Roster := [1, 2, 3]
private def first : Entry := ⟨1, 1, 1, 11, none, 0, .barrier⟩
private def decision : Entry := ⟨2, 1, 1, 12, some 11, 1, .decision⟩
private def tip : Entry := ⟨3, 2, 2, 13, some 12, 1, .barrier⟩
private def rejoined : Entry := ⟨4, 3, 3, 14, some 13, 1, .barrier⟩

private def donor1 := ((genesis.observe 1).cast 1).append first
private def donor2 := donor1.append decision
private def donor := ((donor2.observe 2).cast 2).append tip

private theorem firstNext {state : Voter} (history : state.history = []) : ValidNext roster state first := by
  simp [ValidNext, Voter.tip, roster, first, history]

private theorem decisionNext {state : Voter} (history : state.history = [first]) :
    ValidNext roster state decision := by
  simp [ValidNext, Voter.tip, roster, first, decision, history]

private theorem tipNext {state : Voter} (history : state.history = [first, decision]) :
    ValidNext roster state tip := by
  simp [ValidNext, Voter.tip, roster, decision, tip, history]

private theorem donorReachable (voter : Nat) : Trace roster voter genesis donor := by
  have observed : Trace roster voter genesis (genesis.observe 1) := .next .idle (.observe (by decide))
  have voted : Trace roster voter genesis ((genesis.observe 1).cast 1) :=
    .next observed (.vote rfl (by decide) rfl (by decide) rfl (by simp [genesis, Voter.observe]))
  have accepted : Trace roster voter genesis donor1 :=
    .next voted (.append rfl rfl (firstNext rfl) (by simp [genesis, Voter.observe, Voter.cast]))
  have decided : Trace roster voter genesis donor2 :=
    .next accepted (.append rfl rfl (decisionNext rfl) (by simp [donor1, Voter.append]))
  have advanced : Trace roster voter genesis (donor2.observe 2) := .next decided (.observe (by decide))
  have reelected : Trace roster voter genesis ((donor2.observe 2).cast 2) :=
    .next advanced (.vote rfl (by decide) rfl (by decide) rfl (by simp [donor2, Voter.observe, Voter.append]))
  exact .next reelected (.append rfl rfl (tipNext rfl) (by simp [donor2, Voter.observe, Voter.cast, Voter.append]))

private def plan (state : Voter) (entry : Entry) : Plan :=
  ⟨state.cut, entry, [first, decision, tip], tip, [1, 2], 1⟩

private def view (targetState : Voter) : View :=
  ⟨fun voter => if voter = 3 then targetState else donor, fun _ => true, some 1⟩

private theorem exampleAuthority (state : Voter) (entry : Entry) :
    Authority roster 3 (plan state entry) (view state) := by
  refine ⟨by decide, ?_, ⟨by decide, ?_, ?_, ?_⟩, ?_, rfl, rfl, rfl, ?_⟩
  · change 3 ∉ ([1, 2] : Roster)
    decide
  · change ([1, 2] : Roster).Nodup
    decide
  · intro voter member
    simp [plan] at member
    rcases member with rfl | rfl <;> decide
  · change roster.length < 2 * (roster.filter (([1, 2] : Roster).contains ·)).length
    decide
  · change 2 ∈ ([1, 2] : Roster)
    decide
  · intro voter member
    simp [plan] at member
    rcases member with rfl | rfl <;> exact ⟨rfl, ⟨rfl, rfl, rfl, rfl, rfl⟩, rfl⟩

private theorem exampleLearn {state : Voter} {entry : Entry} (linked : ValidNext roster state entry)
    (covered : ∃ rest, [first, decision, tip] = state.history ++ entry :: rest)
    (entryTerm : entry.term ≤ 2) (termLeader : entry.term = 2 → entry.leader = 2)
    (currentTerm : state.term ≤ 2) :
    Step roster 3 state (.learn entry 2) (state.learn entry 2) :=
  .learn ⟨⟨rfl, linked, covered, entryTerm, termLeader, currentTerm, exampleAuthority state entry⟩,
    rfl, exampleAuthority state entry⟩

private def learned1 := genesis.learn first 2
private def learned2 := learned1.learn decision 2
private def learned3 := learned2.learn tip 2
private def recovered := ((learned3.observe 3).cast 3).append rejoined

private theorem importFirst : Step roster 3 genesis (.learn first 2) learned1 :=
  exampleLearn (firstNext rfl) ⟨[decision, tip], rfl⟩ (by decide) (by decide) (by decide)

private theorem importDecision : Step roster 3 learned1 (.learn decision 2) learned2 :=
  exampleLearn (decisionNext rfl) ⟨[tip], rfl⟩ (by decide) (by decide) (by decide)

private theorem importTip : Step roster 3 learned2 (.learn tip 2) learned3 :=
  exampleLearn (tipNext rfl) ⟨[], rfl⟩ (by decide) (fun _ => rfl) (by decide)

/-- Two donors genuinely accept entries across terms one and two. The third
voter learns their entire prefix, then accepts a fresh barrier in term three.
The term-one decision remains readable history with no local acceptance. -/
theorem threeVotersRecoverAcrossTerms :
    Trace roster 1 genesis donor ∧ Trace roster 2 genesis donor ∧
    Trace roster 3 genesis learned3 ∧ Trace roster 3 learned3 recovered ∧
    LiveMember recovered rejoined ∧
    recovered.historyAt decision.index = some decision ∧ recovered.accepted decision.index = none := by
  have imported : Trace roster 3 genesis learned3 :=
    .next (.next (.next .idle importFirst) importDecision) importTip
  have observed : Trace roster 3 learned3 (learned3.observe 3) := .next .idle (.observe (by decide))
  have voted : Trace roster 3 learned3 ((learned3.observe 3).cast 3) := by
    refine .next observed (.vote rfl (by decide) rfl (by decide) rfl ?_)
    intro term pending
    change some 2 = some term at pending
    cases Option.some.inj pending
    decide
  have newBarrier : ValidNext roster ((learned3.observe 3).cast 3) rejoined := by
    change rejoined.index = 4 ∧ rejoined.leader ∈ roster ∧ rejoined.previous = some tip.address ∧
      tip.term < rejoined.term ∧ rejoined.version = tip.version
    decide
  have fresh : Trace roster 3 learned3 recovered := by
    refine .next voted (.append rfl rfl newBarrier ?_)
    intro term pending
    change some 2 = some term at pending
    cases Option.some.inj pending
    decide
  have historical := learnedPositionNeverCountsAsAcceptance (.next .idle importFirst) importDecision
    ((Trace.next .idle importTip).trans fresh)
  exact ⟨donorReachable 1, donorReachable 2, imported, fresh, ⟨rfl, rfl, rfl, rfl, rfl⟩, historical⟩

theorem sameTermRepairKeepsPriorChoice :
    let voted := (genesis.observe 2).cast 3
    let learned := voted.learn first 2
    Trace roster 3 genesis voted ∧ Step roster 3 voted (.learn first 2) learned ∧
      learned.votedFor = some 3 := by
  have voted : Trace roster 3 genesis ((genesis.observe 2).cast 3) :=
    .next (.next .idle (.observe (by decide)))
      (.vote rfl (by decide) rfl (by decide) rfl (by simp [genesis, Voter.observe]))
  exact ⟨voted, exampleLearn (firstNext rfl) ⟨[decision, tip], rfl⟩
    (by decide) (by decide) (by decide), rfl⟩

theorem withdrawingDecisionPinBlocksPublication :
    Publication roster 3 learned1 learned1 (plan learned1 decision) (view learned1) (view learned1) ∧
    ¬Publication roster 3 learned1 learned1 (plan learned1 decision) (view learned1)
      { view learned1 with pin := none } := by
  constructor
  · exact ⟨⟨rfl, decisionNext rfl, ⟨[tip], rfl⟩, by decide, by decide, by decide,
      exampleAuthority learned1 decision⟩, rfl, exampleAuthority learned1 decision⟩
  · apply publicationBlockedAfterStaging
    exact .inl (by decide)

end Example

end RuralVoterRepair
