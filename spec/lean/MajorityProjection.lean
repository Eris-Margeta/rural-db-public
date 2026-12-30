/-
RU-17 provider-neutral projection of an independently certified replicated log.

The counting lemmas apply to arbitrary finite rosters of distinct identities.
The provider authenticates voter identity, one durable ballot history per voter,
configuration succession, the exact immutable entry address and prefix. The
model treats addresses as opaque identities, uses natural-number counters,
and assumes serialized publication. This proves neither a replicated log
implementation nor the safety of restoring stale voter disks.
-/
namespace RuralMajorityProjection

def tally (supports : Voter → Bool) : List Voter → Nat
  | [] => 0
  | voter :: tail => (if supports voter then 1 else 0) + tally supports tail

def hasMajority (roster : List Voter) (supports : Voter → Bool) : Bool :=
  decide (roster.length < 2 * tally supports roster)

theorem disjointTallyBound (roster : List Voter) (left right : Voter → Bool)
    (disjoint : ∀ voter ∈ roster, ¬(left voter = true ∧ right voter = true)) :
    tally left roster + tally right roster ≤ roster.length := by
  induction roster with
  | nil => simp [tally]
  | cons voter rest ih =>
    have tail := ih (fun v mem => disjoint v (List.mem_cons_of_mem voter mem))
    have head := disjoint voter (List.mem_cons_self)
    cases hLeft : left voter <;> cases hRight : right voter <;>
      simp [tally, hLeft, hRight] at * <;> omega

theorem strictMajoritiesIntersect (roster : List Voter) (left right : Voter → Bool)
    (l : hasMajority roster left = true) (r : hasMajority roster right = true) :
    ∃ voter ∈ roster, left voter = true ∧ right voter = true := by
  by_cases existsCommon : ∃ voter ∈ roster, left voter = true ∧ right voter = true
  · exact existsCommon
  · have bound := disjointTallyBound roster left right (fun v mem yes => existsCommon ⟨v, mem, yes⟩)
    simp [hasMajority] at l r
    omega

structure Configuration (Voter : Type) where
  old : List Voter
  replacement : Option (List Voter) := none

def certifies (configuration : Configuration Voter) (supports : Voter → Bool) : Bool :=
  hasMajority configuration.old supports &&
    match configuration.replacement with
    | none => true
    | some next => hasMajority next supports

theorem jointRequiresBothMajorities (old replacement : List Voter) (support : Voter → Bool) :
    certifies ⟨old, some replacement⟩ support = true ↔
      hasMajority old support = true ∧ hasMajority replacement support = true := by
  simp [certifies]

theorem jointIntersectsOldAndReplacement (old replacement : List Voter)
    (joint oldSupport replacementSupport : Voter → Bool)
    (qualified : certifies ⟨old, some replacement⟩ joint = true)
    (past : hasMajority old oldSupport = true)
    (future : hasMajority replacement replacementSupport = true) :
    (∃ voter ∈ old, joint voter = true ∧ oldSupport voter = true) ∧
      (∃ voter ∈ replacement, joint voter = true ∧ replacementSupport voter = true) := by
  obtain ⟨oldMajority, newMajority⟩ := (jointRequiresBothMajorities old replacement joint).mp qualified
  exact ⟨strictMajoritiesIntersect old joint oldSupport oldMajority past,
    strictMajoritiesIntersect replacement joint replacementSupport newMajority future⟩

abbrev Ledger (Voter : Type) := Nat → Voter → Option Nat

/-- Abstract durable history of one ballot per voter and term. Recording a
vote may fill an empty cell. Replay or another candidate cannot overwrite it. -/
def recordVote [DecidableEq Voter] (ledger : Ledger Voter)
    (term : Nat) (voter : Voter) (candidate : Nat) : Ledger Voter :=
  fun atTerm atVoter =>
    if atTerm = term ∧ atVoter = voter then
      (ledger atTerm atVoter).orElse fun () => some candidate
    else ledger atTerm atVoter

theorem durableVoteCannotBeOverwritten [DecidableEq Voter] (ledger : Ledger Voter)
    (term voteTerm : Nat) (voter votingMember : Voter) (winner candidate : Nat)
    (saved : ledger term voter = some winner) :
    recordVote ledger voteTerm votingMember candidate term voter = some winner := by
  simp [recordVote, saved]

def backs (ledger : Ledger Voter) (term candidate : Nat) (voter : Voter) : Bool :=
  decide (ledger term voter = some candidate)

theorem sameTermQuorumHasUniqueLeader (configuration : Configuration Voter) (ledger : Ledger Voter)
    (term first rival : Nat)
    (l : certifies configuration (backs ledger term first) = true)
    (r : certifies configuration (backs ledger term rival) = true) : first = rival := by
  have lOld : hasMajority configuration.old (backs ledger term first) = true :=
    (Bool.and_eq_true_iff.mp l).1
  have rOld : hasMajority configuration.old (backs ledger term rival) = true :=
    (Bool.and_eq_true_iff.mp r).1
  obtain ⟨voter, _, yes, other⟩ := strictMajoritiesIntersect configuration.old
    (backs ledger term first) (backs ledger term rival) lOld rOld
  have a : ledger term voter = some first := by simpa [backs] using yes
  have b : ledger term voter = some rival := by simpa [backs] using other
  exact Option.some.inj (a.symm.trans b)

inductive BallotTrace [DecidableEq Voter] : Ledger Voter → Ledger Voter → Prop
  | start (ledger : Ledger Voter) : BallotTrace ledger ledger
  | record {a b : Ledger Voter} (prior : BallotTrace a b) (term : Nat) (voter : Voter)
      (candidate : Nat) : BallotTrace a (recordVote b term voter candidate)

theorem ballotTracePreservesDurableVotes [DecidableEq Voter] {before after : Ledger Voter}
    (trace : BallotTrace before after) (term : Nat) (voter : Voter) (candidate : Nat)
    (saved : before term voter = some candidate) : after term voter = some candidate := by
  induction trace with
  | start => exact saved
  | record _ _ _ _ preserved => exact durableVoteCannotBeOverwritten _ _ _ _ _ _ _ preserved

theorem earlierAndLaterMajoritiesCannotElectDifferentLeaders [DecidableEq Voter]
    (roster : List Voter) {before after : Ledger Voter} (trace : BallotTrace before after)
    (term first rival : Nat) (l : hasMajority roster (backs before term first) = true)
    (r : hasMajority roster (backs after term rival) = true) : first = rival := by
  obtain ⟨voter, _, yes, other⟩ :=
    strictMajoritiesIntersect roster (backs before term first) (backs after term rival) l r
  have saved : before term voter = some first := by simpa [backs] using yes
  have contested : after term voter = some rival := by simpa [backs] using other
  exact Option.some.inj ((ballotTracePreservesDurableVotes trace term voter first saved).symm.trans contested)

inductive Kind
  | barrier
  | decision
  | enterJoint
  | leaveJoint
  deriving DecidableEq

/-- Entering joint configuration requires the proposed pair immediately.
Leaving it still needs both current rosters, including the old one. -/
def commitConfiguration (kind : Kind) (configuration : Configuration Voter)
    (replacement : Option (List Voter)) : Option (Configuration Voter) :=
  match kind, configuration.replacement, replacement with
  | .enterJoint, none, some roster => some ⟨configuration.old, some roster⟩
  | .leaveJoint, some _, none => some configuration
  | .barrier, _, none | .decision, _, none => some configuration
  | _, _, _ => none

def qualified (kind : Kind) (configuration : Configuration Voter)
    (replacement : Option (List Voter)) (support : Voter → Bool) : Bool :=
  match commitConfiguration kind configuration replacement with
  | some selected => certifies selected support
  | none => false

theorem enteringAndLeavingJointBothRequireTwoMajorities (old replacement : List Voter)
    (support : Voter → Bool) :
    (qualified .enterJoint ⟨old, none⟩ (some replacement) support = true ↔
      hasMajority old support = true ∧ hasMajority replacement support = true) ∧
    (qualified .leaveJoint ⟨old, some replacement⟩ none support = true ↔
      hasMajority old support = true ∧ hasMajority replacement support = true) := by
  exact ⟨jointRequiresBothMajorities old replacement support,
    jointRequiresBothMajorities old replacement support⟩

structure Slot where
  generation : Nat
  descriptor : Nat
  previous : Option Nat
  deriving DecidableEq

structure Entry where
  address : Nat
  index : Nat
  previous : Option Nat
  configuration : Nat
  nextConfiguration : Option Nat
  term : Nat
  leader : Nat
  slot : Slot
  kind : Kind
  deriving DecidableEq

def follows (prior next : Entry) : Bool :=
  decide (next.index = prior.index + 1 ∧ next.previous = some prior.address ∧
    next.configuration = prior.nextConfiguration.getD prior.configuration)

def currentTerm (prior next : Entry) : Bool :=
  if next.kind = .barrier then decide (prior.term < next.term)
  else decide (next.term = prior.term ∧ next.leader = prior.leader)

def matchingData (prior next : Entry) : Bool :=
  if next.kind = .decision then decide (next.slot.generation = prior.slot.generation + 1 ∧
    next.slot.previous = some prior.slot.descriptor)
  else decide (next.slot = prior.slot)

inductive Refusal
  | unqualified
  | predecessor
  | term
  | data
  deriving DecidableEq

/-- The provider confirms the exact entry and configuration progression.
This step checks the local predecessor, leader barrier and data slot. -/
def project (prior next : Entry) (provider : Bool) (quorum : Bool) : Except Refusal Entry :=
  if !provider || !quorum then .error .unqualified
  else if !follows prior next then .error .predecessor
  else if !currentTerm prior next then .error .term
  else if !matchingData prior next then .error .data
  else .ok next

def install (prior next : Entry) (provider : Bool) (configuration : Configuration Voter)
    (replacement : Option (List Voter)) (support : Voter → Bool) : Except Refusal Entry :=
  project prior next provider (qualified next.kind configuration replacement support)

theorem projectedEntryExtendsExactPrefix (prior next : Entry) (provider quorum : Bool)
    (success : project prior next provider quorum = .ok next) :
    next.index = prior.index + 1 ∧ next.previous = some prior.address ∧
      next.configuration = prior.nextConfiguration.getD prior.configuration ∧
      provider = true ∧ quorum = true ∧ currentTerm prior next = true ∧ matchingData prior next = true := by
  unfold project at success
  split at success
  · contradiction
  · rename_i approved
    split at success
    · contradiction
    · rename_i linked
      split at success
      · contradiction
      · rename_i termOk
        split at success
        · contradiction
        · rename_i dataOk
          obtain ⟨index, parent, config⟩ :
              next.index = prior.index + 1 ∧ next.previous = some prior.address ∧
                next.configuration = prior.nextConfiguration.getD prior.configuration := by
            simpa [follows] using linked
          obtain ⟨host, certificate⟩ : provider = true ∧ quorum = true := by
            cases provider <;> cases quorum <;> simp_all
          exact ⟨index, parent, config, host, certificate, by simpa using termOk, by simpa using dataOk⟩

theorem decisionIncrementsGenerationWithExactDataPredecessor (prior next : Entry)
    (provider quorum : Bool) (data : next.kind = .decision)
    (success : project prior next provider quorum = .ok next) :
    next.slot.generation = prior.slot.generation + 1 ∧
      next.slot.previous = some prior.slot.descriptor ∧
      next.term = prior.term ∧ next.leader = prior.leader := by
  have checked := projectedEntryExtendsExactPrefix prior next provider quorum success
  obtain ⟨generation, previous⟩ :
      next.slot.generation = prior.slot.generation + 1 ∧
        next.slot.previous = some prior.slot.descriptor := by
    simpa [matchingData, data] using checked.2.2.2.2.2.2
  exact ⟨generation, previous, by simpa [currentTerm, data] using checked.2.2.2.2.2.1⟩

theorem higherTermBarrierPreservesExactSlot (prior next : Entry) (provider quorum : Bool)
    (barrier : next.kind = .barrier) (success : project prior next provider quorum = .ok next) :
    prior.term < next.term ∧ next.slot = prior.slot := by
  have checked := projectedEntryExtendsExactPrefix prior next provider quorum success
  exact ⟨by simpa [currentTerm, barrier] using checked.2.2.2.2.2.1,
    by simpa [matchingData, barrier] using checked.2.2.2.2.2.2⟩

structure Lease where
  life : Nat
  entryAddress : Nat
  deriving DecidableEq

/-- Match the local reader life, installed slot, and exact current entry
identity confirmed by the independent provider. -/
def canRead (current : Entry) (lease : Lease) (life : Nat) (installed : Slot)
    (confirmed : Option Nat) : Bool :=
  decide (lease.life = life ∧ installed = current.slot ∧ lease.entryAddress = current.address ∧
    confirmed = some current.address)

theorem oldReaderRefusedEvenWhenSlotUnchanged (before after : Entry) (life : Nat)
    (sameSlot : before.slot = after.slot) (otherEntry : before.address ≠ after.address) :
    canRead after ⟨life, before.address⟩ life before.slot (some after.address) = false := by
  simp [canRead, sameSlot, otherEntry]

private inductive Voter
  | atlas
  | harbor
  | cedar
  | delta
  | elm
  deriving DecidableEq

private def old : List Voter := [.atlas, .harbor, .cedar]
private def replacement : List Voter := [.cedar, .delta, .elm]
private def joint : Configuration Voter := ⟨old, some replacement⟩

private def jointSupport (voter : Voter) : Bool :=
  [.atlas, .cedar, .delta].contains voter

theorem singleRosterAcknowledgmentsCannotFinishJointChange :
    qualified .leaveJoint joint none (replacement.contains ·) = false ∧
      qualified .leaveJoint joint none (old.contains ·) = false ∧
      qualified .leaveJoint joint none jointSupport = true := by
  decide

private def emptyLedger : Ledger Voter := fun _ _ => none

private def firstElection : Ledger Voter :=
  recordVote (recordVote emptyLedger 7 .atlas 1) 7 .harbor 1

private def contender : Ledger Voter :=
  recordVote (recordVote firstElection 7 .cedar 2) 7 .harbor 2

theorem competingSameTermCandidateCannotCountPriorBallot :
    certifies ⟨old, none⟩ (backs contender 7 1) = true ∧
      certifies ⟨old, none⟩ (backs contender 7 2) = false ∧
      contender 7 .harbor = some 1 := by
  decide

private def prior : Entry :=
  ⟨31, 4, some 30, 11, none, 7, 1, ⟨2, 102, some 101⟩, .decision⟩

private def barrier : Entry :=
  ⟨32, 5, some 31, 11, none, 8, 2, prior.slot, .barrier⟩

private def decision : Entry :=
  ⟨33, 6, some 32, 11, none, 8, 2, ⟨3, 103, some 102⟩, .decision⟩

private def electedSupport (voter : Voter) : Bool :=
  [.harbor, .cedar].contains voter

private def errorOf (result : Except Refusal Entry) : Option Refusal :=
  match result with
  | .error reason => some reason
  | .ok _ => none

private def installed (result : Except Refusal Entry) : Option Entry :=
  match result with
  | .error _ => none
  | .ok entry => some entry

theorem normalDecisionRequiresNewLeaderBarrier :
    errorOf (install prior { decision with index := 5, previous := some prior.address }
      true ⟨old, none⟩ none electedSupport) = some .term ∧
      installed (install prior barrier true ⟨old, none⟩ none electedSupport) = some barrier ∧
      installed (install barrier decision true ⟨old, none⟩ none electedSupport) = some decision ∧
      errorOf (install barrier decision false ⟨old, none⟩ none electedSupport) = some .unqualified := by
  decide

private def slotOnlyRead (current : Entry) (installedSlot : Slot) : Bool :=
  decide (installedSlot = current.slot)

/-- Reading by data slot alone mistakenly accepts a reader from the old term. -/
theorem counterexampleToReadFenceUsingOnlyDataSlot :
    slotOnlyRead barrier prior.slot = true ∧
      canRead barrier ⟨9, prior.address⟩ 9 prior.slot (some barrier.address) = false ∧
      canRead barrier ⟨10, barrier.address⟩ 10 barrier.slot (some barrier.address) = true := by
  decide

end RuralMajorityProjection
