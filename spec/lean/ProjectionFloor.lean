import Lean

/-
RU-17 provider qualification for follower recovery.

The trusted floor is an external input. The model assumes atomic, serialized
control changes and independently authenticated certification and live evidence.
An address represents the identity of the complete canonical entry. The barrier
proofs state the required distinct-address assumption explicitly. Natural-number
counters omit machine bounds. This model does not certify the provider, any
object transfer, or the physical durability of either store.
-/
namespace RuralProjectionFloor

structure Scope where
  store : Nat
  tenant : Nat
  domain : Nat
  deriving DecidableEq

structure StoreIdentity where
  scope : Scope
  epoch : Nat
  genesis : Nat
  authority : Nat
  maxReplies : Nat
  deriving DecidableEq

structure Binding where
  control : StoreIdentity
  client : Nat
  data : StoreIdentity
  cluster : Nat
  initialConfiguration : Nat
  deriving DecidableEq

structure DataSlot where
  scope : Scope
  epoch : Nat
  generation : Nat
  descriptor : Nat
  previous : Option Nat
  deriving DecidableEq

inductive Kind where
  | barrier
  | decision
  | joint
  | finish
  deriving DecidableEq

structure Entry where
  cluster : Nat
  configuration : Nat
  nextConfiguration : Option Nat
  term : Nat
  leader : Nat
  index : Nat
  previous : Option Nat
  slot : DataSlot
  kind : Kind
  deriving DecidableEq

abbrev Address := Nat
abbrev AddressOf := Entry → Address

structure Projection where
  binding : Binding
  controlGeneration : Nat
  history : List Entry
  retiredThrough : Nat

def Projection.index (state : Projection) : Nat := state.history.length

def Projection.tip (state : Projection) : Option Entry := state.history.getLast?

def Projection.fact (state : Projection) (index : Nat) : Option Entry :=
  if index = 0 then none else state.history[index - 1]?

def empty (binding : Binding) : Projection := ⟨binding, 0, [], 0⟩

def Projection.append (state : Projection) (entry : Entry) : Projection :=
  { state with
    controlGeneration := state.controlGeneration + 1
    history := state.history ++ [entry] }

def Projection.retire (state : Projection) (through : Nat) : Projection :=
  { state with controlGeneration := state.controlGeneration + 1, retiredThrough := through }

def Belongs (binding : Binding) (entry : Entry) : Prop :=
  entry.cluster = binding.cluster ∧ entry.slot.scope = binding.data.scope ∧
  entry.slot.epoch = binding.data.epoch ∧
  (entry.slot.generation = 0 ↔ entry.slot.descriptor = binding.data.genesis)

def ValidSuccessor (address : AddressOf) (state : Projection) (entry : Entry) : Prop :=
  entry.index = state.index + 1 ∧ Belongs state.binding entry ∧
  match state.tip with
  | none => entry.kind = .barrier ∧ 0 < entry.term ∧ entry.previous = none ∧
      entry.slot.generation = 0 ∧ entry.configuration = state.binding.initialConfiguration ∧
      entry.nextConfiguration = none
  | some prior =>
      entry.previous = some (address prior) ∧
      entry.configuration = prior.nextConfiguration.getD prior.configuration ∧
      (if entry.kind = .barrier then prior.term < entry.term
       else prior.term = entry.term ∧ prior.leader = entry.leader) ∧
      (if entry.kind = .decision then entry.slot.generation = prior.slot.generation + 1 ∧
          entry.slot.previous = some prior.slot.descriptor
       else entry.slot = prior.slot)

/-- Certification is an independent provider premise. It authenticates
membership and commitment under the configured entry rules. -/
inductive Step (address : AddressOf) (certified : Entry → Prop) :
    Projection → Projection → Prop where
  | append {state entry} (valid : ValidSuccessor address state entry) (approved : certified entry) :
      Step address certified state (state.append entry)
  | retire {state through} (advances : state.retiredThrough < through)
      (committed : through ≤ state.index) : Step address certified state (state.retire through)

inductive Trace (address : AddressOf) (certified : Entry → Prop) :
    Projection → Projection → Prop where
  | idle (state) : Trace address certified state state
  | next {start middle finish} (past : Trace address certified start middle)
      (step : Step address certified middle finish) : Trace address certified start finish

/-- A nonempty enrollment pins a committed entry. Empty enrollment has
index zero and no address, so it checks identity and generation separately. -/
structure Floor where
  binding : Binding
  minGeneration : Nat
  index : Nat
  entry : Address

def admits (address : AddressOf) (floor : Floor) (state : Projection) : Bool :=
  decide (state.binding = floor.binding ∧ floor.minGeneration ≤ state.controlGeneration ∧
    (state.fact floor.index).map address = some floor.entry)

def admitsEmptyEnrollment (binding : Binding) (minGeneration : Nat)
    (state : Projection) : Bool :=
  decide (state.binding = binding ∧ minGeneration ≤ state.controlGeneration)

def capture (address : AddressOf) (state : Projection) : Option Floor :=
  state.tip.map fun entry => ⟨state.binding, state.controlGeneration, state.index, address entry⟩

theorem emptyEnrollmentAdmitsEmpty (binding : Binding) :
    admitsEmptyEnrollment binding 0 (empty binding) = true := by
  simp [admitsEmptyEnrollment, empty]

theorem emptyEnrollmentNeedsNoCommittedEntry (address : AddressOf) (binding : Binding) :
    capture address (empty binding) = none := rfl

theorem factBounds {state : Projection} {index : Nat} {entry : Entry}
    (saved : state.fact index = some entry) : 0 < index ∧ index ≤ state.index := by
  by_cases zero : index = 0
  · simp [Projection.fact, zero] at saved
  · have atIndex : state.history[index - 1]? = some entry := by
      simpa [Projection.fact, zero] using saved
    obtain ⟨within, _⟩ := List.getElem?_eq_some_iff.mp atIndex
    unfold Projection.index
    omega

theorem stepKeepsFact {address certified before after index entry}
    (step : Step address certified before after)
    (saved : before.fact index = some entry) : after.fact index = some entry := by
  obtain ⟨positive, bounded⟩ := factBounds saved
  have within : index - 1 < before.history.length := by
    unfold Projection.index at bounded
    omega
  have nonzero : index ≠ 0 := by omega
  cases step with
  | append => simpa [Projection.fact, Projection.append, nonzero,
      List.getElem?_append_left within] using saved
  | retire => exact saved

theorem appendPublishesExactFact {address before entry}
    (valid : ValidSuccessor address before entry) :
    (before.append entry).fact entry.index = some entry ∧
    (before.append entry).tip = some entry := by
  have next : entry.index = before.history.length + 1 := valid.1
  constructor
  · have positive : entry.index ≠ 0 := by omega
    rw [Projection.fact, if_neg positive, next, Nat.add_sub_cancel]
    exact List.getElem?_concat_length
  · exact List.getLast?_concat

theorem stepMonotonic {address certified before after}
    (step : Step address certified before after) :
    after.binding = before.binding ∧ after.controlGeneration = before.controlGeneration + 1 ∧
    before.index ≤ after.index := by
  cases step <;> simp [Projection.append, Projection.retire, Projection.index]

theorem traceKeepsFact {address certified before after index entry}
    (trace : Trace address certified before after)
    (saved : before.fact index = some entry) : after.fact index = some entry := by
  induction trace with
  | idle => exact saved
  | next _ step ih => exact stepKeepsFact step ih

theorem traceMonotonic {address certified before after}
    (trace : Trace address certified before after) :
    after.binding = before.binding ∧ before.controlGeneration ≤ after.controlGeneration ∧
    before.index ≤ after.index := by
  induction trace with
  | idle => exact ⟨rfl, Nat.le_refl _, Nat.le_refl _⟩
  | next _ step ih =>
    obtain ⟨binding, generation, index⟩ := stepMonotonic step
    exact ⟨binding.trans ih.1, by omega, Nat.le_trans ih.2.2 index⟩

theorem emptyEnrollmentAdmitsOnExtension {address certified binding minGeneration before after}
    (admitted : admitsEmptyEnrollment binding minGeneration before = true)
    (trace : Trace address certified before after) :
    admitsEmptyEnrollment binding minGeneration after = true := by
  obtain ⟨same, generation⟩ := of_decide_eq_true admitted
  obtain ⟨bindingPreserved, monotonic, _⟩ := traceMonotonic trace
  exact decide_eq_true ⟨bindingPreserved.trans same, Nat.le_trans generation monotonic⟩

theorem wrongGenesisConfigurationRejects {address state entry}
    (uninitialized : state.tip = none)
    (wrong : entry.configuration ≠ state.binding.initialConfiguration) :
    ¬ ValidSuccessor address state entry := by
  simp [ValidSuccessor, uninitialized, wrong]

theorem admitsOnExtension {address certified floor before after}
    (accepted : admits address floor before = true)
    (trace : Trace address certified before after) : admits address floor after = true := by
  obtain ⟨same, generation, anchored⟩ := of_decide_eq_true accepted
  obtain ⟨binding, monotonic, _⟩ := traceMonotonic trace
  apply decide_eq_true
  refine ⟨binding.trans same, Nat.le_trans generation monotonic, ?_⟩
  cases found : before.fact floor.index with
  | none => simp [found] at anchored
  | some entry => rwa [traceKeepsFact trace found, ← found]

theorem captureAdmits {address state floor}
    (captured : capture address state = some floor) : admits address floor state = true := by
  cases tip : state.tip with
  | none => simp [capture, tip] at captured
  | some entry =>
    have exactFloor : (⟨state.binding, state.controlGeneration, state.index, address entry⟩ :
        Floor) = floor := by simpa [capture, tip] using captured
    subst floor
    change state.history.getLast? = some entry at tip
    rw [List.getLast?_eq_getElem?] at tip
    have nonzero : state.index ≠ 0 := by
      intro zero
      change state.history.length = 0 at zero
      simp [List.length_eq_zero_iff.mp zero] at tip
    have fact : state.fact state.index = some entry := by
      unfold Projection.fact
      rw [if_neg nonzero]
      exact tip
    simp [admits, fact]

theorem wrongBindingRejects {address floor state}
    (wrong : state.binding ≠ floor.binding) : admits address floor state = false := by
  simp [admits, wrong]

theorem lowerControlGenerationRejects {address floor state}
    (stale : state.controlGeneration < floor.minGeneration) : admits address floor state = false := by
  simp [admits, Nat.not_le.mpr stale]

theorem sameIndexRetirementRollbackRejects {address state through floor}
    (captured : capture address (state.retire through) = some floor) :
    state.index = (state.retire through).index ∧
    state.tip = (state.retire through).tip ∧
    admits address floor (state.retire through) = true ∧ admits address floor state = false := by
  have accepted := captureAdmits captured
  have minimum : floor.minGeneration = state.controlGeneration + 1 := by
    cases tip : state.tip with
    | none =>
      have retiredTip : (state.retire through).tip = none := tip
      simp [capture, retiredTip] at captured
    | some entry =>
      have retiredTip : (state.retire through).tip = some entry := tip
      have equal : (⟨state.binding, state.controlGeneration + 1, state.index, address entry⟩ :
          Floor) = floor := by
        unfold capture at captured
        rw [retiredTip] at captured
        exact Option.some.inj captured
      exact (congrArg Floor.minGeneration equal).symm
  exact ⟨rfl, rfl, accepted, lowerControlGenerationRejects (by omega)⟩

theorem wrongHistoricalEntryRejects {address floor state wrong}
    (saved : state.fact floor.index = some wrong) (different : address wrong ≠ floor.entry) :
    admits address floor state = false := by
  simp [admits, saved, different]

theorem laterTipCannotHideWrongPrior {address certified floor before after wrong}
    (saved : before.fact floor.index = some wrong) (different : address wrong ≠ floor.entry)
    (trace : Trace address certified before after) : admits address floor after = false :=
  wrongHistoricalEntryRejects (traceKeepsFact trace saved) different

structure Provider where
  binding : Binding
  live : Option Address
  pinGeneration : Nat

def Provider.revoke (provider : Provider) : Provider := { provider with live := none }

/-- After releasing a pin, the provider issues a fresh generation even if
the authenticated tip address is identical. -/
def Provider.repin (provider : Provider) (live : Address) : Provider :=
  { provider with live := some live, pinGeneration := provider.pinGeneration + 1 }

structure Reader where
  binding : Binding
  life : Nat
  pinGeneration : Nat
  entry : Address
  slot : DataSlot
  deriving DecidableEq

def pin (address : AddressOf) (floor : Floor) (state : Projection) (provider : Provider)
    (life : Nat) : Option Reader := do
  let entry ← state.tip
  if admits address floor state && decide (provider.binding = state.binding ∧
      provider.live = some (address entry)) then
    some ⟨state.binding, life, provider.pinGeneration, address entry, entry.slot⟩
  else none

def check (address : AddressOf) (reader : Reader) (state : Projection) (provider : Provider)
    (life : Nat) : Bool :=
  match state.tip with
  | none => false
  | some tip => decide (reader.binding = state.binding ∧ provider.binding = state.binding ∧
      reader.life = life ∧ reader.pinGeneration = provider.pinGeneration ∧
      reader.slot = tip.slot ∧ reader.entry = address tip ∧ provider.live = some (address tip))

/-- The caller repeats the live check after recovering the complete data cut. -/
def finishRecovery (address : AddressOf) (reader : Reader) (state : Projection)
    (provider : Provider) (complete : Bool) : Option Reader :=
  if complete && check address reader state provider reader.life then some reader else none

theorem pinBindsExactEntry {address floor state provider life reader}
    (held : pin address floor state provider life = some reader) :
    admits address floor state = true ∧ check address reader state provider life = true := by
  cases tip : state.tip with
  | none => simp [pin, tip] at held
  | some entry =>
    by_cases valid : admits address floor state = true ∧
        provider.binding = state.binding ∧ provider.live = some (address entry)
    · obtain ⟨admitted, binding, live⟩ := valid
      simp [pin, tip, admitted, binding, live] at held
      subst reader
      simp [check, tip, admitted, binding, live]
    · simp [pin, tip, valid] at held

theorem emptyProjectionHasNoReadPin (address : AddressOf) (floor : Floor)
    (binding : Binding) (provider : Provider) (life : Nat) :
    pin address floor (empty binding) provider life = none := rfl

theorem pinRejectsUnadmittedFloor {address floor state provider life}
    (refused : admits address floor state = false) :
    pin address floor state provider life = none := by
  cases tip : state.tip <;> simp [pin, tip, refused]

theorem revokedAuthorityFencesRead (address : AddressOf) (reader : Reader) (state : Projection)
    (provider : Provider) (life : Nat) : check address reader state provider.revoke life = false := by
  cases tip : state.tip <;> simp [check, tip, Provider.revoke]

theorem revocationDuringRecoveryDeniesHandle (address : AddressOf) (reader : Reader)
    (state : Projection) (provider : Provider) :
    finishRecovery address reader state provider.revoke true = none := by
  simp [finishRecovery, revokedAuthorityFencesRead]

theorem completeCurrentRecoveryReturnsHandle {address reader state provider}
    (current : check address reader state provider reader.life = true) :
    finishRecovery address reader state provider true = some reader := by
  simp [finishRecovery, current]

theorem checkNeedsPinGeneration {address reader state provider life}
    (current : check address reader state provider life = true) :
    reader.pinGeneration = provider.pinGeneration := by
  cases tip : state.tip with
  | none => simp [check, tip] at current
  | some entry =>
    simp [check, tip] at current
    exact current.2.2.2.1

theorem repinSameCutFencesOldHandle {address reader state provider life entry}
    (current : check address reader state provider life = true)
    (same : provider.live = some entry) :
    (provider.repin entry).binding = provider.binding ∧
    (provider.repin entry).live = provider.live ∧
    check address reader state (provider.repin entry) life = false ∧
    finishRecovery address reader state (provider.repin entry) true = none := by
  have generation := checkNeedsPinGeneration current
  have unequal : reader.pinGeneration ≠ provider.pinGeneration + 1 := by omega
  have denied : ∀ requestedLife,
      check address reader state (provider.repin entry) requestedLife = false := by
    intro requestedLife
    cases tip : state.tip <;> simp [check, tip, Provider.repin, unequal]
  exact ⟨rfl, same.symm, denied life, by simp [finishRecovery, denied]⟩

theorem laterBarrierFencesUnchangedSlot {address before prior barrier reader provider life}
    (atTip : before.tip = some prior) (valid : ValidSuccessor address before barrier)
    (kind : barrier.kind = .barrier)
    (bindsContent : address barrier = address prior → barrier = prior)
    (held : check address reader before provider life = true) :
    barrier.slot = prior.slot ∧
    check address reader before { provider with live := some (address barrier) } life = false ∧
    check address reader (before.append barrier)
      { provider with live := some (address barrier) } life = false := by
  have heldEntry : reader.entry = address prior := by
    simp [check, atTip] at held
    exact held.2.2.2.2.2.1
  have transition : prior.term < barrier.term ∧ barrier.slot = prior.slot := by
    simp [ValidSuccessor, atTip, kind] at valid
    exact valid.2.2.2.2
  have different : address barrier ≠ address prior := by
    intro sameAddress
    have same := bindsContent sameAddress
    exact (Nat.ne_of_lt transition.1) (congrArg Entry.term same).symm
  have newTip := (appendPublishesExactFact valid).2
  have entryMoved : reader.entry ≠ address barrier :=
    fun same => different (same.symm.trans heldEntry)
  exact ⟨transition.2, by simp [check, atTip, different], by simp [check, newTip, entryMoved]⟩

theorem currentFloorCanCoexistWithFencedReader {certified : Entry → Prop}
    {address floor before prior barrier reader provider life}
    (accepted : admits address floor before = true)
    (atTip : before.tip = some prior) (valid : ValidSuccessor address before barrier)
    (approved : certified barrier) (kind : barrier.kind = .barrier)
    (bindsContent : address barrier = address prior → barrier = prior)
    (held : check address reader before provider life = true) :
    admits address floor (before.append barrier) = true ∧
    finishRecovery address reader (before.append barrier)
      { provider with live := some (address barrier) } true = none := by
  have liveLife : reader.life = life := by
    simp [check, atTip] at held
    exact held.2.2.1
  have fenced := (laterBarrierFencesUnchangedSlot atTip valid kind bindsContent held).2.2
  have trace : Trace address certified before (before.append barrier) :=
    .next (.idle before) (.append valid approved)
  exact ⟨admitsOnExtension accepted trace, by simp [finishRecovery, liveLife, fenced]⟩

private def sampleBinding : Binding :=
  ⟨⟨⟨1, 2, 3⟩, 4, 5, 6, 7⟩, 4, ⟨⟨5, 6, 7⟩, 8, 9, 10, 13⟩, 10, 11⟩

private def firstBarrier : Entry :=
  ⟨10, 11, none, 1, 12, 1, none, ⟨⟨5, 6, 7⟩, 8, 0, 9, none⟩, .barrier⟩

private def nextBarrier : Entry :=
  { firstBarrier with term := 3, index := 2, previous := some 1 }

private def sampleFloor : Floor := ⟨sampleBinding, 1, 1, 1⟩
private def firstState : Projection := (empty sampleBinding).append firstBarrier

/-- Both projections reach index two at generation two and select the same
data. Only one retains the independently pinned entry at index one. -/
theorem historicalAddressControl :
    admits Entry.term sampleFloor (firstState.append nextBarrier) = true ∧
    admits Entry.term sampleFloor
      (((empty sampleBinding).append { firstBarrier with term := 2 }).append
        { nextBarrier with previous := some 2 }) = false := by
  decide

/-- Same committed history, same index, same selected data, different
generation. A floor captured after retirement must reject the old snapshot. -/
theorem retirementGenerationControl :
    admits Entry.term { sampleFloor with minGeneration := 2 } (firstState.retire 1) = true ∧
    admits Entry.term { sampleFloor with minGeneration := 2 } firstState = false := by
  decide

private def firstProvider : Provider := ⟨sampleBinding, some 1, 1⟩
private def firstReader : Reader := ⟨sampleBinding, 14, 1, 1, firstBarrier.slot⟩
private def newReader : Reader := { firstReader with pinGeneration := 2 }

/-- Reusing the exact entry, binding and life leaves only the pin generation
to distinguish the old handle from the new one. -/
theorem repinGenerationControl :
    pin Entry.term sampleFloor firstState firstProvider 14 = some firstReader ∧
    pin Entry.term sampleFloor firstState (firstProvider.revoke.repin 1) 14 = some newReader ∧
    finishRecovery Entry.term newReader firstState (firstProvider.revoke.repin 1) true =
      some newReader ∧
    finishRecovery Entry.term firstReader firstState (firstProvider.revoke.repin 1) true =
      none := by
  decide

end RuralProjectionFloor
