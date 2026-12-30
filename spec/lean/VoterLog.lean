/-
RU-17 fixed-roster voter log for one register and configuration.

Each roster identity has one protected durable history. A successful operation
is a single transaction on one voter. The host authenticates the binding,
identity and campaign position supplied to that transaction. Entry addresses
are opaque and bind the complete entry and its ancestry. The proofs compare
exact entries in occupied slots. Quorum evidence uses states from a common
observation cut. Historical evidence certifies an immutable entry, while
current authority requires a fresh quorum at the exact tip in its own term.

Counters are natural numbers. The model omits storage encoding, crashes inside
transactions, cloned or restored voter state, reconfiguration and liveness.
-/
namespace RuralVoterLog

abbrev Roster := List Nat

structure Position where
  index : Nat
  term : Nat
  address : Nat
  deriving DecidableEq

inductive Kind where
  | barrier
  | decision (descriptor : Nat)
  deriving DecidableEq

structure Entry where
  position : Position
  previous : Option Position
  leader : Nat
  kind : Kind
  deriving DecidableEq

structure Cut where
  voteRevision : Nat
  term : Nat
  votedFor : Option Nat
  logRevision : Nat
  position : Option Position
  deriving DecidableEq

structure Voter where
  voteRevision : Nat
  term : Nat
  votedFor : Option Nat
  logRevision : Nat
  tip : Option Entry
  slot : Nat → Option Entry

def Voter.cut (state : Voter) : Cut :=
  ⟨state.voteRevision, state.term, state.votedFor, state.logRevision,
    state.tip.map Entry.position⟩

def genesis : Voter := ⟨0, 0, none, 0, none, fun _ => none⟩

def Voter.observe (state : Voter) (term : Nat) : Voter :=
  { state with voteRevision := state.voteRevision + 1, term := term, votedFor := none }

def Voter.cast (state : Voter) (candidate : Nat) : Voter :=
  { state with voteRevision := state.voteRevision + 1, votedFor := some candidate }

def Voter.append (state : Voter) (entry : Entry) : Voter :=
  { state with
    logRevision := state.logRevision + 1
    tip := some entry
    slot := fun index => if index = entry.position.index then some entry else state.slot index }

def ValidKind (prior : Option Entry) (entry : Entry) : Prop :=
  match entry.kind with
  | .barrier => (prior.map (fun old => old.position.term)).getD 0 < entry.position.term
  | .decision _ => ∃ old, prior = some old ∧ old.position.term = entry.position.term ∧
      old.leader = entry.leader

inductive Action where
  | observe (expected : Cut) (term : Nat)
  | campaign (expected : Cut) (term candidate : Nat) (position : Option Position)
  | append (expected : Cut) (entry : Entry)

/-- An operation with an exact expected cut either takes one of these atomic
transitions or leaves the stored state unchanged. -/
inductive Step (roster : Roster) : Voter → Action → Voter → Prop where
  | observe {state expected term} : expected = state.cut → state.term < term →
      Step roster state (.observe expected term) (state.observe term)
  | campaign {state expected term candidate position} : expected = state.cut →
      state.term = term → 0 < term → state.votedFor = none → candidate ∈ roster →
      position = state.cut.position →
      Step roster state (.campaign expected term candidate position) (state.cast candidate)
  | append {state expected entry} : expected = state.cut →
      state.term = entry.position.term → state.votedFor = some entry.leader →
      entry.position.index = state.logRevision + 1 → entry.previous = state.cut.position →
      state.slot entry.position.index = none → ValidKind state.tip entry →
      Step roster state (.append expected entry) (state.append entry)

inductive Trace (roster : Roster) (before : Voter) : Voter → Prop where
  | idle : Trace roster before before
  | next {current after action} : Trace roster before current →
      Step roster current action after → Trace roster before after

theorem stepRevisions {roster before after action} (step : Step roster before action after) :
    before.term ≤ after.term ∧
      ((after.voteRevision = before.voteRevision + 1 ∧ after.logRevision = before.logRevision) ∨
        (after.voteRevision = before.voteRevision ∧ after.logRevision = before.logRevision + 1)) := by
  cases step with
  | observe _ term => exact ⟨Nat.le_of_lt term, Or.inl ⟨rfl, rfl⟩⟩
  | campaign => exact ⟨Nat.le_refl _, Or.inl ⟨rfl, rfl⟩⟩
  | append => exact ⟨Nat.le_refl _, Or.inr ⟨rfl, rfl⟩⟩

theorem traceMonotonic {roster before after} (trace : Trace roster before after) :
    before.term ≤ after.term ∧ before.voteRevision ≤ after.voteRevision ∧
      before.logRevision ≤ after.logRevision := by
  induction trace with
  | idle => exact ⟨Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩
  | next _ step ih =>
    obtain ⟨term, revisions⟩ := stepRevisions step
    rcases revisions with ⟨vote, log⟩ | ⟨vote, log⟩ <;> omega

theorem traceKeepsVoteInTerm {roster before after} (trace : Trace roster before after)
    {candidate} (sameTerm : after.term = before.term) (saved : before.votedFor = some candidate) :
    after.votedFor = some candidate := by
  induction trace with
  | idle => exact saved
  | @next current after action prior step ih =>
    have noLess := (traceMonotonic prior).1
    cases step with
    | observe _ newer =>
      simp only [Voter.observe] at sameTerm
      omega
    | campaign _ _ _ empty _ _ =>
      have kept := ih sameTerm
      rw [empty] at kept
      contradiction
    | append => exact ih sameTerm

theorem campaignMatchesExactPosition {roster before after expected term candidate position}
    (step : Step roster before (.campaign expected term candidate position) after) :
    position = before.cut.position ∧ after.votedFor = some candidate := by
  cases step with
  | campaign _ _ _ _ _ exactPosition => exact ⟨exactPosition, rfl⟩

theorem appendRejectsStaleCut {roster before expected entry}
    (stale : expected ≠ before.cut) : ¬∃ after, Step roster before (.append expected entry) after := by
  rintro ⟨after, saved⟩
  cases saved with
  | append same _ _ _ _ _ _ => exact stale same

theorem acceptedMutationInvalidatesAppendCut {roster before after action entry}
    (step : Step roster before action after) :
    ¬∃ next, Step roster after (.append before.cut entry) next := by
  apply appendRejectsStaleCut
  intro same
  have vote := congrArg Cut.voteRevision same
  have log := congrArg Cut.logRevision same
  obtain ⟨_, revisions⟩ := stepRevisions step
  simp only [Voter.cut] at vote log
  rcases revisions with ⟨voteStep, _⟩ | ⟨_, logStep⟩ <;> omega

theorem appendAtomicallyInstallsEntry {roster before after expected entry}
    (step : Step roster before (.append expected entry) after) :
    expected = before.cut ∧ after.voteRevision = before.voteRevision ∧
      after.term = before.term ∧ after.votedFor = before.votedFor ∧
      after.logRevision = before.logRevision + 1 ∧ after.tip = some entry ∧
      after.slot entry.position.index = some entry := by
  cases step with
  | append same => exact ⟨same, rfl, rfl, rfl, rfl, rfl, by simp [Voter.append]⟩

theorem traceKeepsSlot {roster before after} (trace : Trace roster before after)
    {index entry} (saved : before.slot index = some entry) : after.slot index = some entry := by
  induction trace with
  | idle => exact saved
  | @next current after action _ step ih =>
    cases step with
    | observe => exact ih
    | campaign => exact ih
    | @append _ inserted _ _ _ _ _ vacant _ =>
      by_cases same : index = inserted.position.index
      · rw [same, vacant] at ih
        contradiction
      · simpa [Voter.append, same] using ih

/-- The tip is supported by a durable barrier in its own term and for its own
leader. Each successful decision follows another entry in that same term. -/
def HasBarrier (state : Voter) : Prop :=
  ∀ tip, state.tip = some tip → ∃ barrier,
    state.slot barrier.position.index = some barrier ∧ barrier.kind = .barrier ∧
      barrier.position.term = tip.position.term ∧ barrier.leader = tip.leader ∧
      barrier.position.index ≤ state.logRevision

theorem reachableTipHasBarrier {roster state} (trace : Trace roster genesis state) :
    HasBarrier state := by
  induction trace with
  | idle => simp [HasBarrier, genesis]
  | @next current after action _ step ih =>
    cases step with
    | observe => exact ih
    | campaign => exact ih
    | @append _ entry _ _ _ index _ _ kind =>
      intro tip atTip
      have same : entry = tip := Option.some.inj atTip
      subst tip
      cases shape : entry.kind with
      | barrier => exact ⟨entry, by simp [Voter.append], shape, rfl, rfl, by simp [Voter.append, index]⟩
      | decision descriptor =>
        obtain ⟨prior, atPrior, term, leader⟩ : ∃ prior, current.tip = some prior ∧
            prior.position.term = entry.position.term ∧ prior.leader = entry.leader := by
          simpa [ValidKind, shape] using kind
        obtain ⟨barrier, saved, barrierKind, barrierTerm, barrierLeader, bound⟩ := ih prior atPrior
        have distinct : barrier.position.index ≠ entry.position.index := by omega
        exact ⟨barrier, by simpa [Voter.append, distinct] using saved, barrierKind,
          barrierTerm.trans term, barrierLeader.trans leader, Nat.le_succ_of_le bound⟩

theorem firstAppendInTermIsBarrier {roster before after expected entry}
    (step : Step roster before (.append expected entry) after)
    (newTerm : (before.tip.map (fun old => old.position.term)) ≠ some entry.position.term) :
    entry.kind = .barrier := by
  cases step with
  | append _ _ _ _ _ _ kind =>
    cases shape : entry.kind with
    | barrier => rfl
    | decision descriptor =>
      obtain ⟨prior, atPrior, term, _⟩ : ∃ prior, before.tip = some prior ∧
          prior.position.term = entry.position.term ∧ prior.leader = entry.leader := by
        simpa [ValidKind, shape] using kind
      exact False.elim (newTerm (by simp [atPrior, term]))

theorem decisionRequiresEarlierDurableBarrier {roster before after expected entry descriptor}
    (reachable : Trace roster genesis before)
    (step : Step roster before (.append expected entry) after)
    (decision : entry.kind = .decision descriptor) :
    ∃ barrier, before.slot barrier.position.index = some barrier ∧ barrier.kind = .barrier ∧
      barrier.position.term = entry.position.term ∧ barrier.leader = entry.leader ∧
      barrier.position.index < entry.position.index := by
  cases step with
  | append _ _ _ index _ _ kind =>
    obtain ⟨prior, atPrior, term, leader⟩ : ∃ prior, before.tip = some prior ∧
        prior.position.term = entry.position.term ∧ prior.leader = entry.leader := by
      simpa [ValidKind, decision] using kind
    obtain ⟨barrier, saved, shape, barrierTerm, barrierLeader, bound⟩ :=
      reachableTipHasBarrier reachable prior atPrior
    exact ⟨barrier, saved, shape, barrierTerm.trans term, barrierLeader.trans leader, by omega⟩

abbrev Network := Nat → Voter

def NetworkTrace (roster : Roster) (before after : Network) : Prop :=
  ∀ voter ∈ roster, Trace roster (before voter) (after voter)

def tally (voters : List Nat) (roster : Roster) : Nat :=
  (roster.filter (voters.contains ·)).length

def Majority (roster : Roster) (voters : List Nat) : Prop :=
  roster.length < 2 * tally voters roster

structure Quorum (roster : Roster) (voters : List Nat) : Prop where
  rosterDistinct : roster.Nodup
  votersDistinct : voters.Nodup
  enrolled : ∀ voter ∈ voters, voter ∈ roster
  majority : Majority roster voters

theorem disjointTallyBound (roster : Roster) (left right : List Nat)
    (disjoint : ∀ voter ∈ roster, ¬(voter ∈ left ∧ voter ∈ right)) :
    tally left roster + tally right roster ≤ roster.length := by
  induction roster with
  | nil => simp [tally]
  | cons voter rest ih =>
    have tail := ih (fun v mem => disjoint v (List.mem_cons_of_mem voter mem))
    have head := disjoint voter List.mem_cons_self
    by_cases atL : voter ∈ left <;> by_cases atR : voter ∈ right <;>
      simp [tally, atL, atR] at tail head ⊢ <;> omega

theorem strictMajoritiesIntersect {roster left right} (l : Majority roster left)
    (r : Majority roster right) : ∃ voter ∈ roster, voter ∈ left ∧ voter ∈ right := by
  by_cases shared : ∃ voter ∈ roster, voter ∈ left ∧ voter ∈ right
  · exact shared
  · have bound := disjointTallyBound roster left right (fun v mem both => shared ⟨v, mem, both⟩)
    unfold Majority at l r
    omega

theorem tallyMonotone (roster : Roster) {left right : List Nat}
    (subset : ∀ voter ∈ left, voter ∈ right) : tally left roster ≤ tally right roster := by
  induction roster with
  | nil => simp [tally]
  | cons voter rest ih =>
    by_cases atL : voter ∈ left
    · simp [tally, atL, subset voter atL] at ih ⊢
      omega
    · by_cases atR : voter ∈ right <;> simp [tally, atL, atR] at ih ⊢ <;> omega

structure Certificate (roster : Roster) (network : Network) (entry : Entry)
    (voters : List Nat) : Prop where
  quorum : Quorum roster voters
  recorded : ∀ voter ∈ voters, (network voter).slot entry.position.index = some entry

structure Election (roster : Roster) (network : Network) (term candidate : Nat)
    (voters : List Nat) : Prop where
  quorum : Quorum roster voters
  voted : ∀ voter ∈ voters, (network voter).term = term ∧
    (network voter).votedFor = some candidate

def matchesCurrent (state : Voter) (entry : Entry) : Bool :=
  decide (state.term = entry.position.term ∧ state.votedFor = some entry.leader ∧
    state.tip = some entry ∧ state.slot entry.position.index = some entry)

structure CurrentRead (roster : Roster) (network : Network) (entry : Entry)
    (voters : List Nat) : Prop where
  quorum : Quorum roster voters
  live : ∀ voter ∈ voters, matchesCurrent (network voter) entry = true

theorem certificatePersists {roster before after entry voters}
    (trace : NetworkTrace roster before after)
    (certified : Certificate roster before entry voters) : Certificate roster after entry voters := by
  exact ⟨certified.quorum, fun voter mem =>
    traceKeepsSlot (trace voter (certified.quorum.enrolled voter mem)) (certified.recorded voter mem)⟩

theorem noConflictingCertificates {roster before after first rival left right}
    (trace : NetworkTrace roster before after) (sameIndex : first.position.index = rival.position.index)
    (certified : Certificate roster before first left) (contested : Certificate roster after rival right) :
    first = rival := by
  obtain ⟨voter, _, firstVote, rivalVote⟩ :=
    strictMajoritiesIntersect certified.quorum.majority contested.quorum.majority
  have saved := (certificatePersists trace certified).recorded voter firstVote
  rw [sameIndex] at saved
  exact Option.some.inj (saved.symm.trans (contested.recorded voter rivalVote))

theorem oneLeaderInTerm {roster before after term first rival left right}
    (trace : NetworkTrace roster before after) (elected : Election roster before term first left)
    (contested : Election roster after term rival right) : first = rival := by
  obtain ⟨voter, mem, firstVote, rivalVote⟩ :=
    strictMajoritiesIntersect elected.quorum.majority contested.quorum.majority
  obtain ⟨earlierTerm, earlierVote⟩ := elected.voted voter firstVote
  obtain ⟨laterTerm, laterVote⟩ := contested.voted voter rivalVote
  have saved := traceKeepsVoteInTerm (trace voter mem) (laterTerm.trans earlierTerm.symm) earlierVote
  exact Option.some.inj (saved.symm.trans laterVote)

theorem currentReadNeedsExactDurableTip {roster network entry voters}
    (read : CurrentRead roster network entry voters) :
    Certificate roster network entry voters ∧
      Election roster network entry.position.term entry.leader voters ∧
      ∀ voter ∈ voters, (network voter).tip = some entry := by
  have exactMatch : ∀ voter ∈ voters, (network voter).term = entry.position.term ∧
      (network voter).votedFor = some entry.leader ∧ (network voter).tip = some entry ∧
      (network voter).slot entry.position.index = some entry := by
    intro voter mem
    simpa [matchesCurrent] using read.live voter mem
  exact ⟨⟨read.quorum, fun v mem => (exactMatch v mem).2.2.2⟩,
    ⟨read.quorum, fun v mem => ⟨(exactMatch v mem).1, (exactMatch v mem).2.1⟩⟩,
    fun v mem => (exactMatch v mem).2.2.1⟩

theorem currentReadsAtOneCutAgree {roster network first rival left right}
    (read : CurrentRead roster network first left)
    (contested : CurrentRead roster network rival right) : first = rival := by
  obtain ⟨voter, _, firstVote, rivalVote⟩ :=
    strictMajoritiesIntersect read.quorum.majority contested.quorum.majority
  have firstTip := (currentReadNeedsExactDurableTip read).2.2 voter firstVote
  have rivalTip := (currentReadNeedsExactDurableTip contested).2.2 voter rivalVote
  exact Option.some.inj (firstTip.symm.trans rivalTip)

theorem minorityCannotAuthorizeCurrentRead {roster network entry available voters}
    (minority : ¬Majority roster available) (present : ∀ voter ∈ voters, voter ∈ available) :
    ¬CurrentRead roster network entry voters := by
  intro read
  have bound := tallyMonotone roster present
  have majority := read.quorum.majority
  unfold Majority at minority majority
  omega

theorem newerTermMajorityFencesOldRead {roster before after old newer voters advanced}
    (trace : NetworkTrace roster before after) (newTerm : old.position.term < newer)
    (observed : Majority roster advanced)
    (seen : ∀ voter ∈ advanced, newer ≤ (before voter).term) :
    ¬CurrentRead roster after old voters := by
  intro read
  obtain ⟨voter, enrolled, live, newerTerm⟩ :=
    strictMajoritiesIntersect read.quorum.majority observed
  have savedTerm := (traceMonotonic (trace voter enrolled)).1
  have originalTerm := seen voter newerTerm
  have askedTerm := ((currentReadNeedsExactDurableTip read).2.1.voted voter live).1
  omega

end RuralVoterLog
