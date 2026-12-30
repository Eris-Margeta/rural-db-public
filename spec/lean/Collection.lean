/-!
RU-10 guarded, offline collection of one loose object address. The model
distinguishes an offer, a durable decision, unlink, the shard durability
barrier, and durable completion. An interruption can lose an unsynced unlink
and always loses this call's credit and guard. A fresh call supplies current
authorization, reachability and survivor evidence, even for an old decision.

The evidence components abstract observations by the trusted host and the
verified replay/receipt paths. Ticket numbers abstract fresh digest
identities; cuts bind all compared store, policy and protection inputs.
The model does not prove filesystem behavior, cryptography, completeness
of the replay algorithm or the correspondence of Zig bytes to these types.
-/
namespace RuralCollection

structure Object where
  address : Nat
  incarnation : Nat
  length : Nat
  deriving DecidableEq

structure Cut where
  descriptor : Nat
  copyRevision : Nat
  pinDigest : Nat
  tombstoneFloor : Nat
  policy : Nat
  deriving DecidableEq

structure Ticket where
  serial : Nat
  object : Object
  departing : Nat
  cut : Cut
  deriving DecidableEq

inductive Record
  | voided
  | offered (ticket : Ticket)
  | decided (ticket : Ticket)
  | completed (ticket : Ticket)
  deriving DecidableEq

inductive Presence
  | present (object : Object)
  | unlinked (object : Object)
  | absent
  deriving DecidableEq

structure Custody where
  departing : Nat
  parent : Nat → Nat
  trusted : Nat → Prop
  data : Nat → Prop
  keys : Nat → Prop
  sealed : Prop
  declaredLoss : Nat → Prop
  lost : Nat → Nat → Prop
  meetsBaseline : Prop

def SurvivingHolder (c : Custody) (h : Nat) : Prop :=
  h ≠ c.departing ∧ c.parent h ≠ c.parent c.departing ∧ c.trusted h

def Survives (c : Custody) : Prop :=
  c.meetsBaseline ∧
  (∀ d k, c.data d → c.keys k → c.parent d ≠ c.parent k) ∧
  (∃ h, SurvivingHolder c h ∧ c.data h) ∧
  (c.sealed → ∃ h, SurvivingHolder c h ∧ c.keys h) ∧
  ∀ loss, c.declaredLoss loss →
    (∃ h, SurvivingHolder c h ∧ c.data h ∧ ¬ c.lost loss h) ∧
    (c.sealed → ∃ h, SurvivingHolder c h ∧ c.keys h ∧ ¬ c.lost loss h)

structure Evidence where
  object : Object
  cut : Cut
  round : Nat
  authorized : Prop
  closureVerified : Prop
  reachable : Prop
  custody : Custody

structure State where
  record : Record
  file : Presence
  cut : Cut
  issued : Nat
  round : Nat
  guarded : Bool
  writerOpen : Bool
  holding : Bool
  unlinkedHere : Bool
  /-- Highest ticket whose positive credit reached the caller. Ghost state. -/
  creditHigh : Nat

def init (object : Object) (cut : Cut) : State :=
  ⟨.voided, .present object, cut, 0, 0, false, false, false, false, 0⟩

def Current (s : State) (q : Ticket) (e : Evidence) : Prop :=
  s.guarded = true ∧ s.writerOpen = false ∧ s.holding = false ∧
  e.round = s.round ∧ s.cut = q.cut ∧ e.cut = q.cut ∧ e.object = q.object ∧
  e.authorized ∧ e.closureVerified ∧ ¬ e.reachable ∧
  e.custody.departing = q.departing ∧ Survives e.custody

def IsDecided : Record → Prop
  | .decided _ => True
  | _ => False

def ordinaryRecord : Record → Record
  | .offered _ => .voided
  | r => r

def crashFile (file : Presence) (kept : Bool) : Presence :=
  match file with
  | .unlinked obj => if kept then .absent else .present obj
  | other => other

def interruptedState (s : State) (kept : Bool) : State :=
  { s with guarded := false, writerOpen := false, unlinkedHere := false,
           file := crashFile s.file kept }

def guardedState (s : State) : State :=
  { s with guarded := true, round := s.round + 1 }

inductive Event
  | internal
  | opened
  | staged
  | removed (serial : Nat)
  | completedZero
  | replayed
  | credit (serial : Nat)
  deriving DecidableEq

inductive Step : State → Event → State → Prop where
  | enter (writerClosed : s.writerOpen = false) (unguarded : s.guarded = false) :
      Step s .internal (guardedState s)
  | exit :
      Step s .internal { s with guarded := false, unlinkedHere := false }
  | interrupt (kept : Bool) :
      Step s .internal (interruptedState s kept)
  | changeHold (unguarded : s.guarded = false) (holding : Bool) :
      Step s .internal { s with holding := holding }
  | ordinaryOpen (unguarded : s.guarded = false) (closed : s.writerOpen = false)
      (admissible : ¬ IsDecided s.record) :
      Step s .opened { s with record := ordinaryRecord s.record, writerOpen := true }
  | ordinaryClose :
      Step s .internal { s with writerOpen := false }
  | restage (writer : s.writerOpen = true) (object : Object) (cut : Cut) :
      Step s .staged { s with file := .present object, cut := cut }
  | offer (admissible : ¬ IsDecided s.record) (present : s.file = .present q.object)
      (fresh : q.serial = s.issued + 1) (current : Current s q e) :
      Step s .internal { s with record := .offered q, issued := q.serial }
  | decide (prior : s.record = .offered q) (present : s.file = .present q.object)
      (current : Current s q e) :
      Step s .internal { s with record := .decided q }
  | unlink (decided : s.record = .decided q) (present : s.file = .present q.object)
      (current : Current s q e) :
      Step s (.removed q.serial) { s with file := .unlinked q.object, unlinkedHere := true }
  | syncAbsence (decided : s.record = .decided q) (unlinked : s.file = .unlinked q.object)
      (guard : s.guarded = true) :
      Step s .internal { s with file := .absent }
  | completeUncredited (decided : s.record = .decided q) (absent : s.file = .absent)
      (current : Current s q e) :
      Step s .completedZero { s with record := .completed q, unlinkedHere := false }
  | completeCredited (decided : s.record = .decided q) (absent : s.file = .absent)
      (current : Current s q e) (newRemoval : s.unlinkedHere = true) :
      Step s (.credit q.serial)
        { s with record := .completed q, unlinkedHere := false, creditHigh := q.serial }
  | replay (complete : s.record = .completed q) (current : Current s q e) :
      Step s .replayed s

/- A completed publication can lose its response. completeUncredited covers
that outcome as well as an apply that confirmed an already absent object. A
later apply matches the completed ticket and revalidates the live guard, but
returns only replayed, never positive credit. -/

inductive Trace : State → List Event → State → Prop where
  | nil : Trace s [] s
  | cons : Step s e mid → Trace mid es final → Trace s (e :: es) final

def RecordInvariant (r : Record) (issued creditHigh : Nat) : Prop :=
  match r with
  | .offered q | .decided q => q.serial = issued ∧ creditHigh < q.serial
  | .completed q => q.serial = issued
  | .voided => True

def Invariant (s : State) : Prop :=
  s.creditHigh ≤ s.issued ∧ RecordInvariant s.record s.issued s.creditHigh ∧
  (s.writerOpen = true → ¬ IsDecided s.record)

theorem initialInvariant (object : Object) (cut : Cut) : Invariant (init object cut) := by
  simp [Invariant, init, RecordInvariant]

theorem invariantStep (valid : Invariant s) (step : Step s event next) : Invariant next := by
  obtain ⟨bound, active, writer⟩ := valid
  cases step with
  | enter | exit | changeHold | restage | unlink | syncAbsence | replay =>
    exact ⟨bound, active, writer⟩
  | interrupt | ordinaryClose =>
    exact ⟨bound, active, by simp [interruptedState]⟩
  | ordinaryOpen _ _ admissible =>
    refine ⟨bound, ?_, ?_⟩
    · cases h : s.record <;> simp_all [ordinaryRecord, RecordInvariant, IsDecided]
    · cases h : s.record <;> simp_all [ordinaryRecord, IsDecided]
  | @offer q _ _ _ fresh _ =>
    have below : s.creditHigh < q.serial := by omega
    exact ⟨Nat.le_of_lt below, ⟨rfl, below⟩, by simp [IsDecided]⟩
  | decide prior _ current =>
    rw [prior] at active
    exact ⟨bound, active, fun open_ => by simp [current.2.1] at open_⟩
  | completeUncredited decided _ _ =>
    rw [decided] at active
    exact ⟨bound, active.1, by simp [IsDecided]⟩
  | completeCredited decided _ _ _ =>
    rw [decided] at active
    exact ⟨Nat.le_of_eq active.1, active.1, by simp [IsDecided]⟩

theorem invariantTrace (valid : Invariant s) (trace : Trace s events final) : Invariant final := by
  induction trace with
  | nil => exact valid
  | cons step _ ih => exact ih (invariantStep valid step)

theorem ordinaryOpenBlockedByDecision (decided : s.record = .decided q) :
    ¬ Step s .opened next := by
  intro step
  cases step with
  | ordinaryOpen _ _ admissible => exact admissible (by simp [decided, IsDecided])

theorem openerThenIdenticalRestageVoidsOffer (offered : s.record = .offered q)
    (open_ : Step s .opened opened)
    (restaged : Step opened .staged next) :
    next.record = .voided ∧ next.issued = s.issued := by
  cases open_ with
  | ordinaryOpen =>
    cases restaged
    simp [ordinaryRecord, offered]

theorem laterOfferCannotReuseLatestTicket (valid : Invariant s)
    (wasOffered : s.record = .offered old)
    (opened : Step s .opened mid) (put : Step mid .staged restaged)
    (later : Step restaged .internal next)
    (isOffer : next.record = .offered fresh) : fresh.serial ≠ old.serial := by
  have ⟨voided, issued⟩ := openerThenIdenticalRestageVoidsOffer wasOffered opened put
  have previous := valid.2.1
  rw [wasOffered] at previous
  cases later <;> simp [voided, guardedState, interruptedState] at isOffer
  case offer serial =>
    subst fresh
    have oldSerial := previous.1
    omega

theorem removalChecksCurrent (step : Step s (.removed serial) next) :
    ∃ q e, serial = q.serial ∧ s.record = .decided q ∧
      s.file = .present q.object ∧ Current s q e := by
  cases step with
  | unlink decided present current => exact ⟨_, _, rfl, decided, present, current⟩

theorem holdingBlocksRemoval (hold : s.holding = true) : ¬ Step s (.removed serial) next := by
  intro step
  obtain ⟨_, _, _, _, _, _, _, free, _⟩ := removalChecksCurrent step
  simp [hold] at free

theorem removalLeavesVerifiedSurvivors (step : Step s (.removed serial) next) :
    ∃ c : Custody,
      (∃ h, SurvivingHolder c h ∧ c.data h) ∧
      ∀ loss, c.declaredLoss loss →
        (∃ h, SurvivingHolder c h ∧ c.data h ∧ ¬ c.lost loss h) ∧
        (c.sealed → ∃ h, SurvivingHolder c h ∧ c.keys h ∧ ¬ c.lost loss h) := by
  obtain ⟨_, evidence, _, _, _, current⟩ := removalChecksCurrent step
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, survives⟩ := current
  exact ⟨evidence.custody, survives.2.2.1, survives.2.2.2.2⟩

theorem removalBindsIndependentSealedSurvivors (step : Step s (.removed serial) next) :
    ∃ (q : Ticket) (e : Evidence), s.record = .decided q ∧ e.custody.departing = q.departing ∧
      ∀ loss, e.custody.declaredLoss loss → e.custody.sealed →
        ∃ d k, SurvivingHolder e.custody d ∧ SurvivingHolder e.custody k ∧
          e.custody.data d ∧ e.custody.keys k ∧ ¬ e.custody.lost loss d ∧
          ¬ e.custody.lost loss k ∧ e.custody.parent d ≠ e.custody.parent k := by
  obtain ⟨q, evidence, _, decided, _, current⟩ := removalChecksCurrent step
  obtain ⟨_, _, _, _, _, _, _, _, _, _, departing, survives⟩ := current
  refine ⟨q, evidence, decided, departing, ?_⟩
  intro loss declared sealed
  obtain ⟨data, keys⟩ := survives.2.2.2.2 loss declared
  obtain ⟨d, survivesD, copy, notLostD⟩ := data
  obtain ⟨k, survivesK, recovery, notLostK⟩ := keys sealed
  exact ⟨d, k, survivesD, survivesK, copy, recovery, notLostD, notLostK,
    survives.2.1 d k copy recovery⟩

theorem interruptedReentryRejectsCachedEvidence
    (s : State) (kept : Bool) (evidence : Evidence) (oldRound : evidence.round = s.round) :
    ¬ Current (guardedState (interruptedState s kept)) q evidence := by
  intro current
  have round := current.2.2.2.1
  simp [guardedState, interruptedState] at round
  omega

theorem reauthorizedRecoveryCanUnlink (decided : s.record = .decided q)
    (present : crashFile s.file kept = .present q.object)
    (renewed : Current (guardedState (interruptedState s kept)) q e) :
    ∃ next, Trace s [.internal, .internal, .removed q.serial] next ∧
      next.file = .unlinked q.object := by
  exact ⟨_, .cons (.interrupt kept) (.cons (.enter rfl rfl)
    (.cons (.unlink decided present renewed) .nil)), rfl⟩

theorem recoveredAbsenceCanOnlyCompleteWithoutCredit (decided : s.record = .decided q)
    (absent : crashFile s.file kept = .absent)
    (renewed : Current (guardedState (interruptedState s kept)) q e) :
    (∃ next, Trace s [.internal, .internal, .completedZero] next ∧
      next.record = .completed q) ∧
    ¬ Step (guardedState (interruptedState s kept)) (.credit serial) final := by
  constructor
  · exact ⟨_, .cons (.interrupt kept) (.cons (.enter rfl rfl)
      (.cons (.completeUncredited decided absent renewed) .nil)), rfl⟩
  · intro step
    cases step with
    | completeCredited _ _ _ newRemoval => simp [guardedState, interruptedState] at newRemoval

def PendingCredit (s : State) : Prop :=
  s.unlinkedHere = true → s.guarded = true ∧
    ∃ q, s.record = .decided q ∧ (s.file = .unlinked q.object ∨ s.file = .absent)

theorem pendingCreditStep (valid : Invariant s) (pending : PendingCredit s)
    (step : Step s event next) : PendingCredit next := by
  cases step with
  | enter _ closed =>
    intro sought
    have guarded := (pending sought).1
    simp [closed] at guarded
  | exit | interrupt | completeUncredited | completeCredited =>
    simp [PendingCredit, interruptedState]
  | changeHold | ordinaryClose | replay =>
    exact pending
  | ordinaryOpen _ _ admissible | offer admissible _ _ _ =>
    intro sought
    obtain ⟨_, q, same, _⟩ := pending sought
    exact (admissible (by simp [same, IsDecided])).elim
  | restage writer _ _ =>
    intro sought
    obtain ⟨_, q, same, _⟩ := pending sought
    exact (valid.2.2 writer (by simp [same, IsDecided])).elim
  | decide offered _ _ =>
    intro sought
    obtain ⟨_, q, same, _⟩ := pending sought
    rw [offered] at same
    cases same
  | unlink decided _ current =>
    intro _
    exact ⟨current.1, _, decided, Or.inl rfl⟩
  | syncAbsence decided _ guard =>
    intro _
    exact ⟨guard, _, decided, Or.inr rfl⟩

theorem reachablePendingCredit (trace : Trace (init object cut) events final) :
    PendingCredit final := by
  have general : ∀ s es end_, Trace s es end_ → Invariant s → PendingCredit s → PendingCredit end_ := by
    intro s es end_ run
    induction run with
    | nil => exact fun _ pending => pending
    | cons step _ ih =>
      intro valid pending
      exact ih (invariantStep valid step) (pendingCreditStep valid pending step)
  exact general _ _ _ trace (initialInvariant object cut) (by simp [PendingCredit, init])

theorem replayCannotDeliverCredit (step : Step s .replayed next) : next = s := by
  cases step
  rfl

theorem creditHighMonotone (valid : Invariant s) (step : Step s event next) :
    s.creditHigh ≤ next.creditHigh := by
  cases step with
  | completeCredited decided _ _ _ =>
    have active := valid.2.1
    rw [decided] at active
    exact Nat.le_of_lt active.2
  | _ => exact Nat.le_refl _

theorem deliveredCreditIsFresh (valid : Invariant s) (step : Step s (.credit serial) next) :
    s.creditHigh < serial ∧ next.creditHigh = serial := by
  cases step with
  | completeCredited decided _ _ _ =>
    have active := valid.2.1
    rw [decided] at active
    exact ⟨active.2, rfl⟩

def creditSerial : Event → Option Nat
  | .credit serial => some serial
  | _ => none

theorem traceCreditsAboveStart (valid : Invariant s) (trace : Trace s events final)
    (seen : serial ∈ events.filterMap creditSerial) : s.creditHigh < serial := by
  induction trace with
  | nil => simp at seen
  | @cons _ first _ _ _ step _ ih =>
    have nextValid := invariantStep valid step
    have nondecreasing := creditHighMonotone valid step
    cases first <;> simp only [List.filterMap_cons, creditSerial, List.mem_cons] at seen
    all_goals try exact Nat.lt_of_le_of_lt nondecreasing (ih nextValid seen)
    rcases seen with same | later
    · subst serial
      exact (deliveredCreditIsFresh valid step).1
    · exact Nat.lt_of_le_of_lt nondecreasing (ih nextValid later)

theorem atMostOneCreditPerTicket (valid : Invariant s) (trace : Trace s events final) :
    (events.filterMap creditSerial).Nodup := by
  induction trace with
  | nil => simp
  | @cons _ first _ _ _ step tail ih =>
    have nextValid := invariantStep valid step
    cases first <;> simp only [List.filterMap_cons, creditSerial, List.nodup_cons]
    all_goals try exact ih nextValid
    refine ⟨?_, ih nextValid⟩
    intro duplicate
    have fresh := deliveredCreditIsFresh valid step
    have above := traceCreditsAboveStart nextValid tail duplicate
    omega

end RuralCollection
