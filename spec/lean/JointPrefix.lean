/-
RU-17 projection of an independently authenticated commit range.

The model covers one bound register. Voters, addresses and slot descriptors
are opaque identities. Address equality binds the immutable entry and its
linked predecessor. Roster eligibility, durable votes, election validity and
the committed prefix through each certificate are provider assumptions. A live
fence also covers membership and policy floors. The local head comes from the
durable journal. Publication is serialized and each admitted entry either
advances that journal exactly once or leaves it at its prior position. The
model uses natural numbers and omits wire format, counter overflow, storage
mechanics and consensus.
-/
namespace RuralJointPrefix

abbrev Roster := List Nat

def tally (votes : List Nat) (roster : Roster) : Nat :=
  (roster.filter (votes.contains ·)).length

def Majority (roster : Roster) (votes : List Nat) : Prop :=
  roster.length < 2 * tally votes roster

def SharedVote (roster : Roster) (left right : List Nat) : Prop :=
  ∃ voter ∈ roster, voter ∈ left ∧ voter ∈ right

theorem disjointTallyBound (roster : Roster) (left right : List Nat)
    (disjoint : ¬SharedVote roster left right) :
    tally left roster + tally right roster ≤ roster.length := by
  induction roster with
  | nil => simp [tally]
  | cons voter rest ih =>
    have tail := ih (fun ⟨v, atRest, atL, atR⟩ =>
      disjoint ⟨v, List.mem_cons_of_mem voter atRest, atL, atR⟩)
    have head : ¬(voter ∈ left ∧ voter ∈ right) :=
      fun both => disjoint ⟨voter, by simp, both⟩
    by_cases atL : voter ∈ left <;> by_cases atR : voter ∈ right <;>
      simp [tally, atL, atR] at tail head ⊢ <;> omega

theorem strictMajoritiesIntersect (roster : Roster) (left right : List Nat)
    (l : Majority roster left) (r : Majority roster right) :
    SharedVote roster left right := by
  by_cases common : SharedVote roster left right
  · exact common
  · have bound := disjointTallyBound roster left right common
    unfold Majority at l r
    omega

structure Configuration where
  revision : Nat
  old : Roster
  next : Option Roster := none
  deriving DecidableEq

def Configuration.contains (config : Configuration) (voter : Nat) : Prop :=
  voter ∈ config.old ∨ ∃ next, config.next = some next ∧ voter ∈ next

structure Configuration.qualified (config : Configuration) (votes : List Nat) : Prop where
  oldDistinct : config.old.Nodup
  nextDistinct : ∀ next, config.next = some next → next.Nodup
  distinctVotes : votes.Nodup
  members : ∀ voter ∈ votes, config.contains voter
  oldMajority : Majority config.old votes
  nextMajority : ∀ next, config.next = some next → Majority next votes

inductive Kind
  | barrier
  | decision
  | joint
  | finish
  deriving DecidableEq

def Kind.boundary : Kind → Prop
  | .joint | .finish => True
  | .barrier | .decision => False

structure Slot where
  generation : Nat
  descriptor : Nat
  previous : Option Nat
  deriving DecidableEq

structure Entry where
  index : Nat
  address : Nat
  previous : Option Nat
  term : Nat
  leader : Nat
  configuration : Configuration
  next : Option Configuration
  slot : Slot
  kind : Kind
  deriving DecidableEq

def Entry.after (entry : Entry) : Configuration :=
  entry.next.getD entry.configuration

def Entry.certifying (entry : Entry) : Configuration :=
  if entry.kind = .joint then entry.after else entry.configuration

def Entry.membershipTransition (entry : Entry) : Prop :=
  match entry.kind with
  | .joint => ∃ next, entry.configuration.next = none ∧
      entry.next = some ⟨entry.configuration.revision + 1, entry.configuration.old, some next⟩
  | .finish => ∃ next, entry.configuration.next = some next ∧
      entry.next = some ⟨entry.configuration.revision + 1, next, none⟩
  | .barrier | .decision => entry.next = none

structure Origin where
  initial : Configuration
  slot : Slot

def position (head : Option Entry) : Nat :=
  (head.map Entry.index).getD 0

def Successor (origin : Origin) (prior : Option Entry) (entry : Entry) : Prop :=
  entry.index = position prior + 1 ∧ entry.previous = prior.map Entry.address ∧
    entry.configuration.contains entry.leader ∧ entry.membershipTransition ∧
    match prior with
    | none => entry.kind = .barrier ∧ entry.configuration = origin.initial ∧
        origin.initial.next = none ∧ entry.slot = origin.slot ∧ 0 < entry.term
    | some old => entry.configuration = old.after ∧
        (if entry.kind = .barrier then old.term < entry.term
          else entry.term = old.term ∧ entry.leader = old.leader) ∧
        (if entry.kind = .decision then entry.slot.generation = old.slot.generation + 1 ∧
            entry.slot.previous = some old.slot.descriptor
          else entry.slot = old.slot)

structure Certificate where
  claim : Entry
  voters : List Nat

/-- Provider authentication covers the exact claim, all listed durable votes
and the committed history through the claim. -/
structure View where
  authenticates : Certificate → Prop
  liveFence : Option Entry

structure Item where
  entry : Entry
  evidence : Option Certificate

def Confirmed (view : View) (item : Item) : Prop :=
  ∃ cert, item.evidence = some cert ∧ cert.claim = item.entry ∧
    item.entry.certifying.qualified cert.voters ∧ view.authenticates cert

/-- Each boundary and the final entry needs a certificate of its own.
An ordinary entry may omit its certificate only when followed by more entries. -/
inductive EvidenceOK (view : View) : List Item → Prop
  | empty : EvidenceOK view []
  | exact {item rest} :
      Confirmed view item → EvidenceOK view rest → EvidenceOK view (item :: rest)
  | covered {item next rest} :
      ¬item.entry.kind.boundary → item.evidence = none →
      EvidenceOK view (next :: rest) → EvidenceOK view (item :: next :: rest)

def firstCertified : List Item → Option Item
  | [] => none
  | item :: rest => if item.evidence.isSome then some item else firstCertified rest

theorem firstCertifiedIsConfirmed (view : View) {items : List Item}
    (valid : EvidenceOK view items) (nonempty : items ≠ []) :
    ∃ middle suffix cover, items = middle ++ cover :: suffix ∧
      firstCertified items = some cover ∧ Confirmed view cover ∧
      ∀ skipped ∈ middle, ¬skipped.entry.kind.boundary := by
  induction valid with
  | empty => contradiction
  | @exact current tail proof _ _ =>
    have ⟨cert, evidence, _⟩ := proof
    exact ⟨[], tail, current, rfl, by simp [firstCertified, evidence], proof, by simp⟩
  | @covered current next tail ordinary absent _ ih =>
    obtain ⟨middle, suffix, cover, split, selection, proof, skipped⟩ := ih (by simp)
    refine ⟨current :: middle, suffix, cover, ?_, ?_, proof, ?_⟩
    · rw [List.cons_append, ← split]
    · simpa [firstCertified, absent] using selection
    · intro e mem
      rcases List.mem_cons.mp mem with rfl | later
      · exact ordinary
      · exact skipped e later

theorem evidenceTail (view : View) (item : Item) (tail : List Item)
    (valid : EvidenceOK view (item :: tail)) : EvidenceOK view tail := by
  cases valid with
  | exact _ rest => exact rest
  | covered _ _ rest => exact rest

theorem evidenceSuffix (view : View) (seen remaining : List Item)
    (valid : EvidenceOK view (seen ++ remaining)) :
    EvidenceOK view remaining := by
  induction seen with
  | nil => exact valid
  | cons item rest ih => exact ih (evidenceTail view item (rest ++ remaining) valid)

theorem boundaryOrFinalHasExactEvidence (view : View) (seen : List Item)
    (item : Item) (remaining : List Item)
    (valid : EvidenceOK view (seen ++ item :: remaining))
    (required : item.entry.kind.boundary ∨ remaining = []) :
    Confirmed view item := by
  have suffix := evidenceSuffix view seen (item :: remaining) valid
  cases suffix with
  | exact proof _ => exact proof
  | covered ordinary _ _ =>
    rcases required with boundary | empty
    · exact False.elim (ordinary boundary)
    · contradiction

theorem jointEvidenceBindsBothRosters (view : View) (item : Item)
    (confirmed : Confirmed view item) (transition : item.entry.membershipTransition)
    (head : item.entry.kind = .joint) :
    ∃ next cert, item.evidence = some cert ∧ cert.claim = item.entry ∧
      Majority item.entry.configuration.old cert.voters ∧ Majority next cert.voters ∧
      item.entry.after.next = some next := by
  obtain ⟨cert, evidence, exactClaim, qualified, _⟩ := confirmed
  obtain ⟨next, _, successor⟩ :
    ∃ next, item.entry.configuration.next = none ∧
        item.entry.next = some ⟨item.entry.configuration.revision + 1,
          item.entry.configuration.old, some next⟩ := by
    simpa [Entry.membershipTransition, head] using transition
  have both : (⟨item.entry.configuration.revision + 1,
      item.entry.configuration.old, some next⟩ : Configuration).qualified cert.voters := by
    simpa [Entry.certifying, Entry.after, head, successor] using qualified
  exact ⟨next, cert, evidence, exactClaim, both.oldMajority, both.nextMajority next rfl,
    by simp [Entry.after, successor]⟩

theorem finishEvidenceRetainsOldMajority (view : View) (item : Item)
    (confirmed : Confirmed view item) (transition : item.entry.membershipTransition)
    (head : item.entry.kind = .finish) :
    ∃ next cert, item.evidence = some cert ∧ cert.claim = item.entry ∧
      Majority item.entry.configuration.old cert.voters ∧ Majority next cert.voters ∧
      item.entry.after.old = next ∧ item.entry.after.next = none := by
  obtain ⟨cert, evidence, exactClaim, qualified, _⟩ := confirmed
  obtain ⟨next, inJoint, successor⟩ :
    ∃ next, item.entry.configuration.next = some next ∧
        item.entry.next = some ⟨item.entry.configuration.revision + 1, next, none⟩ := by
    simpa [Entry.membershipTransition, head] using transition
  have both : item.entry.configuration.qualified cert.voters := by
    simpa [Entry.certifying, head] using qualified
  exact ⟨next, cert, evidence, exactClaim, both.oldMajority, both.nextMajority next inJoint,
    by simp [Entry.after, successor], by simp [Entry.after, successor]⟩

theorem jointQuorumBridgesBothSides (old next : Roster) (revision : Nat)
    (votes oldVotes nextVotes : List Nat)
    (joint : (⟨revision, old, some next⟩ : Configuration).qualified votes)
    (prior : Majority old oldVotes) (later : Majority next nextVotes) :
    SharedVote old votes oldVotes ∧ SharedVote next votes nextVotes :=
  ⟨strictMajoritiesIntersect old votes oldVotes joint.oldMajority prior,
    strictMajoritiesIntersect next votes nextVotes (joint.nextMajority next rfl) later⟩

/-- The shared voter counts in both rosters. A union majority can still
lack an old majority, so it cannot stand in for the two local majorities. -/
theorem overlappingRostersRequireIndependentTallies :
    tally [1, 3, 4] [1, 2, 3] = 2 ∧ tally [1, 3, 4] [3, 4, 5] = 2 ∧
    Majority [1, 2, 3, 4, 5] [3, 4, 5] ∧ ¬Majority [1, 2, 3] [3, 4, 5] := by
  unfold Majority tally
  decide

def headAfter (head : Option Entry) : List Item → Option Entry
  | [] => head
  | item :: rest => headAfter (some item.entry) rest

theorem headAfterAppend (head : Option Entry) (left right : List Item) :
    headAfter head (left ++ right) = headAfter (headAfter head left) right := by
  induction left generalizing head with
  | nil => rfl
  | cons item rest ih => exact ih (some item.entry)

theorem headAfterLast (head : Option Entry) (items : List Item) :
    headAfter head items = (items.getLast?.map Item.entry).orElse (fun () => head) := by
  induction items generalizing head with
  | nil => rfl
  | cons item rest ih =>
    cases rest with
    | nil => rfl
    | cons next tail =>
      rw [headAfter, ih, List.getLast?_cons_cons]
      rw [List.getLast?_eq_some_getLast (by simp)]
      rfl

def Chain (origin : Origin) (head : Option Entry) : List Item → Prop
  | [] => True
  | item :: rest => Successor origin head item.entry ∧ Chain origin (some item.entry) rest

theorem chainAppend (origin : Origin) (head : Option Entry) (left right : List Item) :
    Chain origin head (left ++ right) ↔
      Chain origin head left ∧ Chain origin (headAfter head left) right := by
  induction left generalizing head with
  | nil => simp [Chain, headAfter]
  | cons item rest ih =>
    simp only [List.cons_append, Chain, headAfter, ih, and_assoc]

theorem chainIndex (origin : Origin) (head : Option Entry) (items : List Item)
    (chain : Chain origin head items) :
    position (headAfter head items) = position head + items.length := by
  induction items generalizing head with
  | nil => simp [headAfter]
  | cons item rest ih =>
    have step := chain.1.1
    have length := ih (some item.entry) chain.2
    change position (some item.entry) = position head + 1 at step
    simp only [headAfter, List.length_cons]
    omega

def Authorized (view : View) (items : List Item) (tip : Item) : Prop :=
  EvidenceOK view items ∧ view.liveFence = some tip.entry

structure Preflight (origin : Origin) (base : Option Entry) (items : List Item)
    (tip : Item) (view : View) : Prop where
  bounded : 1 ≤ items.length ∧ items.length ≤ 64
  linked : Chain origin base items
  last : items.getLast? = some tip
  member : tip.entry.after.contains tip.entry.leader
  authority : Authorized view items tip

structure Cut (base : Option Entry) (items seen pending : List Item)
    (current : Option Entry) : Prop where
  split : items = seen ++ pending
  exactHead : current = headAfter base seen

theorem cutUnique (origin : Origin) (base current : Option Entry)
    (items leftSeen leftPending rightSeen rightPending : List Item)
    (chain : Chain origin base items)
    (left : Cut base items leftSeen leftPending current)
    (right : Cut base items rightSeen rightPending current) :
    leftSeen = rightSeen ∧ leftPending = rightPending := by
  have leftChain := ((chainAppend origin base leftSeen leftPending).mp (left.split ▸ chain)).1
  have rightChain := ((chainAppend origin base rightSeen rightPending).mp (right.split ▸ chain)).1
  have leftIndex := chainIndex origin base leftSeen leftChain
  have rightIndex := chainIndex origin base rightSeen rightChain
  rw [← left.exactHead] at leftIndex
  rw [← right.exactHead] at rightIndex
  have equalLength : leftSeen.length = rightSeen.length := by omega
  have leftPrefix : items.take leftSeen.length = leftSeen := by simp [left.split]
  have rightPrefix : items.take rightSeen.length = rightSeen := by simp [right.split]
  have samePrefix : leftSeen = rightSeen := by rw [← leftPrefix, equalLength, rightPrefix]
  have appendEq : leftSeen ++ leftPending = rightSeen ++ rightPending :=
    left.split.symm.trans right.split
  exact ⟨samePrefix, by simpa [samePrefix] using appendEq⟩

/-- An authorization observation can differ between preflight, admission,
staging and return. Every gate reconfirms the entire supplied evidence list,
including skipped certificates, and the final exact fence. -/
structure Observations where
  preflight : View
  admission : Nat → View
  stage : Nat → View
  finish : View

/-- A trace can stop before any atomic append, including after a lost reply.
Each successful append uses a fresh admission and staging observation. -/
inductive Admissions (observed : Observations) (items : List Item) (tip : Item) :
    Nat → Option Entry → List Item → List Item → Option Entry → Prop
  | stop (n head pending) :
      Admissions observed items tip n head pending [] head
  | append {n before item pending written head} :
      Authorized (observed.admission n) items tip →
      Authorized (observed.stage n) items tip →
      Admissions observed items tip (n + 1) (some item.entry) pending written head →
      Admissions observed items tip n before (item :: pending) (item :: written) head

theorem admittedPrefix {observed : Observations} {items : List Item} {tip : Item}
    {n : Nat} {before : Option Entry} {pending written : List Item} {head : Option Entry}
    (admitted : Admissions observed items tip n before pending written head) :
    ∃ remaining, pending = written ++ remaining ∧ head = headAfter before written := by
  induction admitted with
  | stop _ _ pending => exact ⟨pending, rfl, rfl⟩
  | @append n before item pending written head _ _ _ ih =>
    obtain ⟨remaining, split, result⟩ := ih
    exact ⟨remaining, congrArg (item :: ·) split, result⟩

theorem admissionReconfirmsAtEveryWrite
    {observed : Observations} {items : List Item} {tip : Item}
    {n : Nat} {before : Option Entry} {pending written : List Item} {head : Option Entry}
    (admitted : Admissions observed items tip n before pending written head)
    (i : Nat) (performed : i < written.length) :
    Authorized (observed.admission (n + i)) items tip ∧
      Authorized (observed.stage (n + i)) items tip := by
  induction admitted generalizing i with
  | stop _ _ _ => simp at performed
  | @append n _ _ _ _ _ first stage _ ih =>
    cases i with
    | zero => exact ⟨first, stage⟩
    | succ i =>
      have checked := ih i (by simpa using performed)
      have same : n + 1 + i = n + (i + 1) := by omega
      rwa [same] at checked

theorem authorizedSuffixCanReachTip
    (observed : Observations) (items : List Item) (tip : Item)
    (n : Nat) (head : Option Entry) (pending : List Item)
    (checked : ∀ i < pending.length, Authorized (observed.admission (n + i)) items tip ∧
      Authorized (observed.stage (n + i)) items tip) :
    Admissions observed items tip n head pending pending (headAfter head pending) := by
  induction pending generalizing n head with
  | nil => exact .stop n head []
  | cons item rest ih =>
    have first := checked 0 (by simp)
    refine .append first.1 first.2 (ih (n + 1) (some item.entry) ?_)
    intro i within
    have later := checked (i + 1) (by simp; omega)
    have offset : n + 1 + i = n + (i + 1) := by omega
    rwa [offset]

/-- An accepted attempt can be interrupted after publishing a prefix, or
return success once all of its remaining entries and the final check pass. -/
structure Started (origin : Origin) (observed : Observations)
    (base current : Option Entry) (items seen pending : List Item) (tip : Item) : Prop where
  preflight : Preflight origin base items tip observed.preflight
  cut : Cut base items seen pending current

structure Successful (origin : Origin) (observed : Observations)
    (base current : Option Entry) (items seen pending : List Item) (tip : Item)
    (head : Option Entry) : Prop where
  started : Started origin observed base current items seen pending tip
  published : Admissions observed items tip 0 current pending pending head
  finalCheck : Authorized observed.finish items tip

theorem admittedRangeNeedsPreflight
    {origin : Origin} {observed : Observations} {base current : Option Entry}
    {items seen pending written : List Item} {tip : Item} {head : Option Entry}
    (attempt : ∃ _ : Started origin observed base current items seen pending tip,
      Admissions observed items tip 0 current pending written head) :
    Chain origin base items ∧ 1 ≤ items.length ∧ items.length ≤ 64 ∧
      Authorized observed.preflight items tip := by
  obtain ⟨start, _⟩ := attempt
  exact ⟨start.preflight.linked, start.preflight.bounded.1, start.preflight.bounded.2,
    start.preflight.authority⟩

theorem eachAdmittedEntryUsesItsFollowingCertifiedTip
    {origin : Origin} {observed : Observations} {base current head : Option Entry}
    {items seen pending written earlier later : List Item} {tip item : Item}
    (started : Started origin observed base current items seen pending tip)
    (admitted : Admissions observed items tip 0 current pending written head)
    (location : pending = earlier ++ item :: later)
    (performed : earlier.length < written.length) :
    ∃ middle suffix cover, item :: later = middle ++ cover :: suffix ∧
      firstCertified (item :: later) = some cover ∧
      Confirmed (observed.admission earlier.length) cover ∧
      Confirmed (observed.stage earlier.length) cover ∧
      (∀ skipped ∈ middle, ¬skipped.entry.kind.boundary) := by
  have split : items = (seen ++ earlier) ++ item :: later := by
    rw [started.cut.split, location, List.append_assoc]
  obtain ⟨entryGate, stageGate⟩ :=
    admissionReconfirmsAtEveryWrite admitted earlier.length performed
  simp only [Nat.zero_add] at entryGate stageGate
  rw [split] at entryGate stageGate
  have admission := evidenceSuffix _ (seen ++ earlier) (item :: later) entryGate.1
  have staging := evidenceSuffix _ (seen ++ earlier) (item :: later) stageGate.1
  obtain ⟨middle, suffix, cover, placement, selected, exactEvidence, ordinary⟩ :=
    firstCertifiedIsConfirmed _ admission (by simp)
  obtain ⟨_, _, stagedCover, _, sameSelection, stagedEvidence, _⟩ :=
    firstCertifiedIsConfirmed _ staging (by simp)
  cases selected.symm.trans sameSelection
  exact ⟨middle, suffix, cover, placement, selected, exactEvidence, stagedEvidence, ordinary⟩

theorem interruptedAttemptLeavesExactCut
    {observed : Observations} {base current : Option Entry}
    {items seen pending written : List Item} {tip : Item} {head : Option Entry}
    (cut : Cut base items seen pending current)
    (admitted : Admissions observed items tip 0 current pending written head) :
    ∃ remaining, Cut base items (seen ++ written) remaining head := by
  obtain ⟨remaining, split, resultingHead⟩ := admittedPrefix admitted
  exact ⟨remaining, ⟨by rw [cut.split, split, List.append_assoc],
    by rw [headAfterAppend, ← cut.exactHead, resultingHead]⟩⟩

theorem successfulAttemptEndsAtExactTip
    {origin : Origin} {observed : Observations} {base current : Option Entry}
    {items seen pending : List Item} {tip : Item} {head : Option Entry}
    (success : Successful origin observed base current items seen pending tip head) :
    head = some tip.entry ∧ observed.finish.liveFence = head := by
  obtain ⟨_, _, resultingHead⟩ := admittedPrefix success.published
  have start := success.started
  have complete : head = headAfter base items := by
    rw [start.cut.split, headAfterAppend, ← start.cut.exactHead, resultingHead]
  rw [headAfterLast, start.preflight.last] at complete
  exact ⟨complete, success.finalCheck.2.trans complete.symm⟩

theorem restartWritesOnlyMissingSuffix
    {origin : Origin} {first retry : Observations} {base current head finalHead : Option Entry}
    {items seen pending written retrySeen retryPending : List Item} {tip : Item}
    (firstRun : Started origin first base current items seen pending tip)
    (interrupted : Admissions first items tip 0 current pending written head)
    (recovered : Successful origin retry base head items retrySeen retryPending tip finalHead) :
    retrySeen = seen ++ written ∧ pending = written ++ retryPending ∧
      written.length + retryPending.length = pending.length ∧ finalHead = some tip.entry := by
  obtain ⟨remaining, reached⟩ := interruptedAttemptLeavesExactCut firstRun.cut interrupted
  obtain ⟨sameSeen, samePending⟩ := cutUnique origin base head items
    retrySeen retryPending (seen ++ written) remaining firstRun.preflight.linked
    recovered.started.cut reached
  have split : pending = written ++ retryPending := by
    have full := firstRun.cut.split.symm.trans reached.split
    simpa [List.append_assoc, ← samePending] using full
  exact ⟨sameSeen, split, by rw [split, List.length_append], (successfulAttemptEndsAtExactTip recovered).1⟩

theorem mismatchedBranchCannotStart
    {origin : Origin} {observed : Observations} {base current : Option Entry}
    {items : List Item} {tip : Item}
    (alternate : ∀ seen pending, items = seen ++ pending → current ≠ headAfter base seen) :
    ¬∃ seen pending, Started origin observed base current items seen pending tip := by
  intro ⟨seen, pending, start⟩
  exact alternate seen pending start.cut.split start.cut.exactHead

theorem sameIndexDifferentEntryCannotResume
    {origin : Origin} {observed : Observations} {base expected rival : Option Entry}
    {items seen pending : List Item} {tip : Item}
    (chain : Chain origin base items)
    (correct : Cut base items seen pending expected)
    (sameIndex : position expected = position rival) (different : expected ≠ rival) :
    ¬∃ otherSeen otherPending, Started origin observed base rival items otherSeen otherPending tip := by
  intro ⟨otherSeen, otherPending, start⟩
  have left := ((chainAppend origin base seen pending).mp (correct.split ▸ chain)).1
  have right := ((chainAppend origin base otherSeen otherPending).mp (start.cut.split ▸ chain)).1
  have leftIndex := chainIndex origin base seen left
  have rightIndex := chainIndex origin base otherSeen right
  rw [← correct.exactHead] at leftIndex
  rw [← start.cut.exactHead] at rightIndex
  have sameLength : seen.length = otherSeen.length := by omega
  have exactPrefix : items.take seen.length = seen := by simp [correct.split]
  have otherPrefix : items.take otherSeen.length = otherSeen := by simp [start.cut.split]
  have sameItems : seen = otherSeen := by rw [← exactPrefix, sameLength, otherPrefix]
  exact different (by rw [correct.exactHead, start.cut.exactHead, sameItems])

theorem missingHistoricEvidenceRejectsEvenCompleteRetry
    {origin : Origin} {observed : Observations} {base current head : Option Entry}
    {items seen pending older newer : List Item} {tip boundary : Item}
    (location : items = older ++ boundary :: newer)
    (change : boundary.entry.kind.boundary)
    (lost : ¬Confirmed observed.preflight boundary) :
    ¬Successful origin observed base current items seen pending tip head := by
  intro success
  have checked := success.started.preflight.authority.1
  rw [location] at checked
  exact lost (boundaryOrFinalHasExactEvidence observed.preflight older boundary newer checked (.inl change))

theorem lostEvidenceBlocksStaging
    {observed : Observations} {base head : Option Entry} {tip boundary : Item}
    {items older newer pending written : List Item} {i : Nat}
    (location : items = older ++ boundary :: newer)
    (change : boundary.entry.kind.boundary)
    (lost : ¬Confirmed (observed.stage i) boundary)
    (admitted : Admissions observed items tip 0 base pending written head) :
    written.length ≤ i := by
  by_cases performed : i < written.length
  · have checked := (admissionReconfirmsAtEveryWrite admitted i performed).2.1
    simp only [Nat.zero_add] at checked
    rw [location] at checked
    exact False.elim (lost (boundaryOrFinalHasExactEvidence (observed.stage i)
      older boundary newer checked (.inl change)))
  · omega

theorem lostHistoricEvidenceCannotReturnSuccess
    {origin : Origin} {observed : Observations} {base current head : Option Entry}
    {items seen pending older newer : List Item} {tip boundary : Item}
    (location : items = older ++ boundary :: newer)
    (change : boundary.entry.kind.boundary)
    (lost : ¬Confirmed observed.finish boundary) :
    ¬Successful origin observed base current items seen pending tip head := by
  intro success
  have confirmed := success.finalCheck.1
  rw [location] at confirmed
  exact lost (boundaryOrFinalHasExactEvidence observed.finish older boundary newer confirmed (.inl change))

theorem revokedFenceCannotReturnSuccess
    {origin : Origin} {observed : Observations} {base current head : Option Entry}
    {items seen pending : List Item} {tip : Item}
    (revoked : observed.finish.liveFence ≠ some tip.entry) :
    ¬Successful origin observed base current items seen pending tip head :=
  fun success => revoked success.finalCheck.2

theorem retiringLeaderCannotUseFinishAsLiveTip
    {origin : Origin} {base : Option Entry} {items : List Item} {tip : Item}
    {view : View} {next : Roster}
    (kind : tip.entry.kind = .finish) (transition : tip.entry.membershipTransition)
    (replacement : tip.entry.configuration.next = some next) (removed : tip.entry.leader ∉ next) :
    ¬Preflight origin base items tip view := by
  intro checked
  obtain ⟨roster, before, successor⟩ :
    ∃ roster, tip.entry.configuration.next = some roster ∧
        tip.entry.next = some ⟨tip.entry.configuration.revision + 1, roster, none⟩ := by
    simpa [Entry.membershipTransition, kind] using transition
  cases replacement.symm.trans before
  have member := checked.member
  simp [Entry.after, successor, Configuration.contains, removed] at member

theorem retiredLeaderNeedsNewBarrier
    {origin : Origin} {finish following : Entry}
    (removed : ¬finish.after.contains finish.leader)
    (step : Successor origin (some finish) following) :
    following.kind = .barrier := by
  -- The finish preserves the outgoing term and leader. The next entry's
  -- configuration has already dropped that leader.
  by_cases barrier : following.kind = .barrier
  · exact barrier
  · have ⟨configuration, term, _⟩ := step.2.2.2.2
    have sameLeader : following.leader = finish.leader := by
      simp only [barrier, ite_false] at term
      exact term.2
    have member := step.2.2.1
    rw [configuration, sameLeader] at member
    exact False.elim (removed member)

/- A historical page projects an exact bounded prefix of a separately live
commit. The provider asserts inclusion of the exact boundary in the exact
live history. Currentness is an independent check of that live entry. -/
structure HistoricalView where
  provider : View
  includes : Entry → Entry → Prop

def HistoricalAuthorized (view : HistoricalView) (items : List Item) (boundary : Item)
    (live : Entry) : Prop :=
  EvidenceOK view.provider items ∧ view.includes boundary.entry live ∧
    view.provider.liveFence = some live

structure HistoricalPreflight (origin : Origin) (base : Option Entry) (items : List Item)
    (boundary : Item) (live : Entry) (view : HistoricalView) : Prop where
  bounded : 1 ≤ items.length ∧ items.length ≤ 64
  linked : Chain origin base items
  last : items.getLast? = some boundary
  change : boundary.entry.kind.boundary
  earlier : boundary.entry.index < live.index
  liveMember : live.after.contains live.leader
  authority : HistoricalAuthorized view items boundary live

structure HistoricalSuccess (origin : Origin) (base current : Option Entry)
    (items seen pending : List Item) (boundary : Item) (live : Entry)
    (preflight finished : HistoricalView) (beforePublish : Nat → HistoricalView) : Prop where
  checked : HistoricalPreflight origin base items boundary live preflight
  cut : Cut base items seen pending current
  publishes : ∀ i < pending.length, HistoricalAuthorized (beforePublish i) items boundary live
  finalCheck : HistoricalAuthorized finished items boundary live

theorem historicalPublicationNeedsInclusionAndCurrentFence
    {origin : Origin} {base current : Option Entry} {items seen pending : List Item}
    {boundary : Item} {live : Entry} {preflight finished : HistoricalView}
    {beforePublish : Nat → HistoricalView} {i : Nat}
    (publishing : i < pending.length)
    (revoked : ¬ (beforePublish i).includes boundary.entry live ∨
      (beforePublish i).provider.liveFence ≠ some live) :
    ¬HistoricalSuccess origin base current items seen pending boundary live preflight finished
      beforePublish := by
  intro success
  have confirmed := success.publishes i publishing
  rcases revoked with inclusion | fence
  · exact inclusion confirmed.2.1
  · exact fence confirmed.2.2

theorem historicalPageEndsAtExactCertifiedBoundary
    {origin : Origin} {base : Option Entry} {items : List Item} {boundary : Item}
    {live : Entry} {view : HistoricalView}
    (checked : HistoricalPreflight origin base items boundary live view) :
    Confirmed view.provider boundary ∧ ∃ earlier, items = earlier ++ [boundary] := by
  have split : items = items.dropLast ++ [boundary] := by
    have nonempty : items ≠ [] := by
      intro empty
      simp [empty] at checked
      exact Nat.not_succ_le_zero _ checked.bounded.1
    have last : items.getLast nonempty = boundary :=
      List.getLast_of_getLast?_eq_some checked.last
    simpa only [last] using (List.dropLast_concat_getLast nonempty).symm
  have exactEvidence := checked.authority.1
  rw [split] at exactEvidence
  exact ⟨boundaryOrFinalHasExactEvidence view.provider items.dropLast boundary [] exactEvidence
    (.inl checked.change), items.dropLast, split⟩

theorem chainLastSuccessor (origin : Origin) (base : Option Entry)
    (items : List Item) (last : Item)
    (linked : Chain origin base items) (ends : items.getLast? = some last) :
    ∃ prior, Successor origin prior last.entry := by
  induction items generalizing base with
  | nil => simp at ends
  | cons item rest ih =>
    cases rest with
    | nil =>
      have same : item = last := Option.some.inj ends
      exact ⟨base, same ▸ linked.1⟩
    | cons next tail =>
      exact ih (some item.entry) linked.2 (by simpa only [List.getLast?_cons_cons] using ends)

theorem historicalPageWithRemovedLeaderEndsAtFinish
    {origin : Origin} {base : Option Entry} {items : List Item} {boundary : Item}
    {live : Entry} {view : HistoricalView}
    (checked : HistoricalPreflight origin base items boundary live view)
    (removed : ¬ boundary.entry.after.contains boundary.entry.leader) :
    boundary.entry.kind = .finish := by
  obtain ⟨prior, follows⟩ := chainLastSuccessor origin base items boundary checked.linked checked.last
  have kind := checked.change
  cases h : boundary.entry.kind with
  | barrier => simp [h, Kind.boundary] at kind
  | decision => simp [h, Kind.boundary] at kind
  | finish => rfl
  | joint =>
    obtain ⟨next, oldOnly, config⟩ :
        ∃ next, boundary.entry.configuration.next = none ∧
          boundary.entry.next = some ⟨boundary.entry.configuration.revision + 1,
            boundary.entry.configuration.old, some next⟩ := by
      simpa [Entry.membershipTransition, h] using follows.2.2.2.1
    have member := follows.2.2.1
    simp [Configuration.contains, Entry.after, config] at removed
    rcases member with old | ⟨roster, before, elected⟩
    · exact False.elim (removed.1 old)
    · rw [oldOnly] at before
      contradiction

theorem historicalPagePublishesToBoundaryBeforeLive
    {origin : Origin} {base current : Option Entry} {items seen pending : List Item}
    {boundary : Item} {live : Entry} {preflight finished : HistoricalView}
    {beforePublish : Nat → HistoricalView}
    (success : HistoricalSuccess origin base current items seen pending boundary live
      preflight finished beforePublish) :
    headAfter current pending = some boundary.entry ∧
      position (headAfter current pending) < live.index ∧
      headAfter current pending ≠ some live := by
  have result : headAfter current pending = some boundary.entry := by
    rw [success.cut.exactHead, ← headAfterAppend, ← success.cut.split,
      headAfterLast, success.checked.last]
    rfl
  have earlier : position (headAfter current pending) < live.index := by
    simpa [result, position] using success.checked.earlier
  exact ⟨result, earlier, fun same => by simp [same, position] at earlier⟩

theorem historicalPageRepeatWritesNothing
    {origin : Origin} {base : Option Entry} {items seen pending : List Item}
    {boundary : Item} {live : Entry} {preflight finished : HistoricalView}
    {beforePublish : Nat → HistoricalView}
    (success : HistoricalSuccess origin base (some boundary.entry) items seen pending
      boundary live preflight finished beforePublish) :
    pending = [] := by
  have whole : Cut base items items [] (some boundary.entry) := by
    refine ⟨by simp, ?_⟩
    rw [headAfterLast, success.checked.last]
    rfl
  exact (cutUnique origin base (some boundary.entry) items seen pending items []
    success.checked.linked success.cut whole).2

/- This models advancing the lowest retained projection receipt serial.
The caller supplies the journal's own acknowledged head and next serial.
Fullness is the result of the receipt window's capacity check. -/
structure ProjectionReceipts where
  floor : Nat
  projection : Nat → Option Nat
  facts : Nat → Option Entry
  application : Nat → Option Nat

def advanceProjectionReceiptFloor (state : ProjectionReceipts) (optedIn full : Bool)
    (target acknowledged nextSerial : Nat) : Option ProjectionReceipts :=
  if optedIn && full &&
    decide (state.floor < target ∧ target ≤ state.floor + 64 ∧
      target ≤ acknowledged ∧ target < nextSerial) then
    some { state with
      floor := target
      projection := fun serial => if serial < target then none else state.projection serial }
  else none

theorem projectionReceiptFloorAdvanceIsBounded
    (state advanced : ProjectionReceipts) (optedIn full : Bool)
    (target acknowledged nextSerial : Nat)
    (accepted : advanceProjectionReceiptFloor state optedIn full target acknowledged nextSerial =
      some advanced) :
    optedIn = true ∧ full = true ∧ state.floor < advanced.floor ∧
      advanced.floor ≤ state.floor + 64 ∧ advanced.floor ≤ acknowledged ∧
      advanced.floor < nextSerial ∧ advanced.facts = state.facts ∧
      advanced.application = state.application ∧
      (∀ serial ≥ advanced.floor, advanced.projection serial = state.projection serial) ∧
      (∀ serial < advanced.floor, advanced.projection serial = none) := by
  unfold advanceProjectionReceiptFloor at accepted
  split at accepted
  · rename_i permitted
    cases Option.some.inj accepted
    have guards : (optedIn = true ∧ full = true) ∧
        state.floor < target ∧ target ≤ state.floor + 64 ∧
        target ≤ acknowledged ∧ target < nextSerial := by
      simpa only [Bool.and_eq_true, decide_eq_true_eq] using permitted
    obtain ⟨⟨opted, atCapacity⟩, step, limit, saved, before⟩ := guards
    exact ⟨opted, atCapacity, step, limit, saved, before, rfl, rfl,
      (fun serial retained => if_neg (Nat.not_lt.mpr retained)),
      fun serial expired => if_pos expired⟩
  · contradiction

end RuralJointPrefix
