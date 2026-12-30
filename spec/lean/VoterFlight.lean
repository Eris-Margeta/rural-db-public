import Lean

/-
RU-17 coordinator handoff with one exclusive source-I/O reservation.

A transition is an atomic coordinator action under the mutex. A begin
reserves all Source handles, the reserved caller runs Source I/O outside
the mutex, and that same caller alone reports completion once. Callbacks
can inspect host permission only with no outstanding reservation. External
permission changes can interleave with any flight. Release never interrupts
Source I/O and never frees the reservation; it can withdraw provisional or
active authority while the reserved caller is away.

A natural number identifies one exact entry. Permission for an entry
abstracts the conjunction of live permissions over the selected quorum. A
replication success also needs this permission at its coordinator handoff.
Source success abstracts the existing election, append, and exact-quorum
validation, including the identity of the entry returned by a read. This
model tracks coordination and publication, not log validity, partial durable
effects, machine bounds, lock acquisition fairness, or transport liveness.
-/
namespace RuralVoterFlight

structure Fence where
  tip : Nat
  boundary : Option Nat

structure Pin where
  generation : Nat
  fence : Fence
  revoked : Bool := false

inductive Flight where
  | campaign
  | replicate (entry : Nat)
  | acquire (fence : Fence) (cancelled : Bool)
  | read (generation entry : Nat)

inductive Outcome where
  | done
  | replicated (entry : Nat)
  | failed
  | pinned (generation : Nat)
  | read (entry : Nat)

inductive Event where
  | started (flight : Flight)
  | finished (outcome : Outcome)
  | releaseOwner
  | releaseSession (generation : Nat)
  | permission
  | callbackBusy
  | callbackChecked (allowed : Bool)

structure State where
  lastGeneration : Nat
  pin : Option Pin
  flight : Option Flight
  permits : Nat → Bool

def empty (permits : Nat → Bool) : State := ⟨0, none, none, permits⟩

def State.allows (s : State) (fence : Fence) : Bool :=
  s.permits fence.tip && (fence.boundary.map s.permits).getD true

def State.authorizes (s : State) (generation : Option Nat) : Bool :=
  match s.pin with
  | none => false
  | some p => (generation.map (· == p.generation)).getD true &&
      !p.revoked && s.allows p.fence

def State.withdraw (s : State) (generation : Option Nat) : State :=
  match s.pin with
  | none => s
  | some p =>
      if (generation.map (· == p.generation)).getD true then
        { s with pin := some { p with revoked := true } }
      else s

def State.releaseOwner (s : State) : State :=
  { s with
    pin := none
    flight := s.flight.map fun
      | .acquire fence _ => .acquire fence true
      | other => other }

def State.releaseSession (s : State) (generation : Nat) : State :=
  match s.pin with
  | none => s
  | some p => if p.generation = generation then { s with pin := none } else s

def State.finish (s : State) (flight : Flight) (sourceOk : Bool) : State × Outcome :=
  let idle := { s with flight := none }
  match flight with
  | .campaign => (idle, if sourceOk then .done else .failed)
  | .replicate entry =>
      (idle, if sourceOk && s.permits entry then .replicated entry else .failed)
  | .acquire fence cancelled =>
      if sourceOk && !cancelled && s.allows fence then
        let generation := s.lastGeneration + 1
        ({ idle with lastGeneration := generation, pin := some ⟨generation, fence, false⟩ },
          .pinned generation)
      else (idle, .failed)
  | .read generation entry =>
      if sourceOk && s.authorizes (some generation) && s.permits entry then
        (idle, .read entry)
      else (idle.withdraw (some generation), .failed)

inductive Step : State → Event → State → Prop where
  | beginCampaign {s} (idle : s.flight = none) (unpinned : s.pin = none) :
      Step s (.started .campaign) { s with flight := some .campaign }
  | beginReplicate {s entry} (idle : s.flight = none) (unpinned : s.pin = none) :
      Step s (.started (.replicate entry)) { s with flight := some (.replicate entry) }
  | beginAcquire {s fence} (idle : s.flight = none) (unpinned : s.pin = none) :
      Step s (.started (.acquire fence false)) { s with flight := some (.acquire fence false) }
  | beginRead {s generation entry} (idle : s.flight = none)
      (authorized : s.authorizes (some generation) = true) :
      Step s (.started (.read generation entry)) { s with flight := some (.read generation entry) }
  | finish {s flight sourceOk} (owns : s.flight = some flight) :
      Step s (.finished (s.finish flight sourceOk).2) (s.finish flight sourceOk).1
  | releaseOwner (s) : Step s .releaseOwner s.releaseOwner
  | releaseSession (s generation) : Step s (.releaseSession generation) (s.releaseSession generation)
  | permission (s permits) : Step s .permission { s with permits := permits }
  | callbackBusy {s flight} (busy : s.flight = some flight) : Step s .callbackBusy s
  | callbackCheck {s generation} (idle : s.flight = none) :
      Step s (.callbackChecked (s.authorizes generation))
        (if s.authorizes generation then s else s.withdraw generation)

inductive Trace (admit : Event → Prop) : State → State → Prop where
  | idle (s) : Trace admit s s
  | next {start before event after} (past : Trace admit start before)
      (step : Step before event after) (allowed : admit event) : Trace admit start after

def AnyEvent : Event → Prop := fun _ => True

def WhileInFlight : Event → Prop
  | .finished _ => False
  | _ => True

theorem State.withdrawReservation {s : State} {generation} :
    (s.withdraw generation).flight = s.flight := by
  unfold State.withdraw
  split
  · rfl
  · split <;> rfl

theorem State.withdrawGeneration {s : State} {generation} :
    (s.withdraw generation).lastGeneration = s.lastGeneration := by
  unfold State.withdraw
  split
  · rfl
  · split <;> rfl

theorem State.releaseSessionReservation {s : State} {generation} :
    (s.releaseSession generation).flight = s.flight := by
  unfold State.releaseSession
  split
  · rfl
  · split <;> rfl

theorem State.releaseSessionGeneration {s : State} {generation} :
    (s.releaseSession generation).lastGeneration = s.lastGeneration := by
  unfold State.releaseSession
  split
  · rfl
  · split <;> rfl

theorem State.finishClearsReservation {s : State} {flight sourceOk} :
    (s.finish flight sourceOk).1.flight = none := by
  cases flight with
  | campaign | replicate => rfl
  | acquire => unfold State.finish; dsimp; split <;> rfl
  | read => unfold State.finish; dsimp; split <;> simp [State.withdrawReservation]

theorem State.finishGenerationMonotonic {s : State} {flight sourceOk} :
    s.lastGeneration ≤ (s.finish flight sourceOk).1.lastGeneration := by
  cases flight with
  | campaign | replicate => exact Nat.le_refl _
  | acquire => unfold State.finish; dsimp; split <;> simp
  | read => unfold State.finish; dsimp; split <;> simp [State.withdrawGeneration]

theorem stepGenerationMonotonic {before after event} (step : Step before event after) :
    before.lastGeneration ≤ after.lastGeneration := by
  cases step with
  | finish => exact State.finishGenerationMonotonic
  | releaseSession => simp [State.releaseSessionGeneration]
  | callbackCheck => split <;> simp [State.withdrawGeneration]
  | _ => exact Nat.le_refl _

theorem traceGenerationMonotonic {admit before after} (trace : Trace admit before after) :
    before.lastGeneration ≤ after.lastGeneration := by
  induction trace with
  | idle => exact Nat.le_refl _
  | next _ step _ monotonic => exact Nat.le_trans monotonic (stepGenerationMonotonic step)

theorem State.replicationHandoff {s : State} {flight sourceOk entry}
    (result : (s.finish flight sourceOk).2 = .replicated entry) :
    flight = .replicate entry ∧ sourceOk = true ∧ s.permits entry = true := by
  cases flight with
  | campaign | acquire | read =>
      unfold State.finish at result
      dsimp at result
      split at result <;> contradiction
  | replicate proposed =>
      simp only [State.finish] at result
      split at result
      · rename_i approved
        cases result
        simp only [Bool.and_eq_true] at approved
        exact ⟨rfl, approved.1, approved.2⟩
      · contradiction

theorem replicationHandoff {before after entry}
    (step : Step before (.finished (.replicated entry)) after) :
    before.flight = some (.replicate entry) ∧ before.permits entry = true ∧ after.flight = none := by
  generalize eventEq : Event.finished (.replicated entry) = event at step
  cases step <;> try contradiction
  rename_i flight sourceOk owns
  obtain ⟨reservation, _, permission⟩ :=
    State.replicationHandoff (sourceOk := sourceOk) (Event.finished.inj eventEq.symm)
  exact ⟨owns.trans (congrArg some reservation), permission, State.finishClearsReservation⟩

theorem replicationWithdrawalRefusesSuccessfulSource {s : State} {entry}
    (owns : s.flight = some (.replicate entry)) (withdrawn : s.permits entry = false) :
    Step s (.finished .failed) { s with flight := none } := by
  have finished := Step.finish (sourceOk := true) owns
  simpa [State.finish, withdrawn] using finished

theorem State.pinHandoff {s : State} {flight sourceOk generation}
    (result : (s.finish flight sourceOk).2 = .pinned generation) :
    ∃ fence, flight = .acquire fence false ∧ sourceOk = true ∧ s.allows fence = true ∧
      (s.finish flight sourceOk).1.pin = some ⟨generation, fence, false⟩ ∧
      (s.finish flight sourceOk).1.lastGeneration = generation ∧ generation = s.lastGeneration + 1 := by
  cases flight with
  | campaign | replicate | read =>
      unfold State.finish at result
      dsimp at result
      split at result <;> contradiction
  | acquire fence cancelled =>
      by_cases accept : (sourceOk && !cancelled && s.allows fence) = true
      · simp [State.finish, accept] at result
        subst generation
        have good := accept
        simp only [Bool.and_eq_true] at good
        have notCancelled : cancelled = false := by cases cancelled <;> simp_all
        exact ⟨fence, by rw [notCancelled], good.1.1, good.2,
          by simp [State.finish, accept], by simp [State.finish, accept], rfl⟩
      · simp [State.finish, accept] at result

theorem pinHandoff {before after generation}
    (step : Step before (.finished (.pinned generation)) after) :
    ∃ fence, before.flight = some (.acquire fence false) ∧ before.allows fence = true ∧
      after.pin = some ⟨generation, fence, false⟩ ∧
      after.lastGeneration = generation ∧ generation = before.lastGeneration + 1 := by
  generalize eventEq : Event.finished (.pinned generation) = event at step
  cases step <;> try contradiction
  rename_i flight sourceOk owns
  obtain ⟨fence, reservation, _, permission, live, published, fresh⟩ :=
    State.pinHandoff (s := before) (flight := flight) (sourceOk := sourceOk) (generation := generation) (Event.finished.inj eventEq.symm)
  exact ⟨fence, owns.trans (congrArg some reservation), permission, live, published, fresh⟩

theorem successivePinsIncrease {before first middle after firstGen nextGen}
    (published : Step before (.finished (.pinned firstGen)) first)
    (between : Trace AnyEvent first middle)
    (replaced : Step middle (.finished (.pinned nextGen)) after) :
    firstGen < nextGen := by
  obtain ⟨_, _, _, _, firstCounter, _⟩ := pinHandoff published
  obtain ⟨_, _, _, _, _, nextCounter⟩ := pinHandoff replaced
  have monotonic := traceGenerationMonotonic between
  omega

theorem staleReleaseKeepsPin {before after stale pin}
    (step : Step before (.releaseSession stale) after)
    (live : before.pin = some pin) (older : stale < pin.generation) :
    after = before := by
  cases step
  have different : pin.generation ≠ stale := by omega
  simp [State.releaseSession, live, different]

theorem ownerReleaseCancelsPending {before after fence}
    (step : Step before .releaseOwner after) (pending : before.flight = some (.acquire fence false)) :
    after.flight = some (.acquire fence true) := by
  cases step
  simp [State.releaseOwner, pending]

theorem cancelledAcquisitionStaysCancelled {before after fence}
    (trace : Trace WhileInFlight before after) (cancelled : before.flight = some (.acquire fence true)) :
    after.flight = some (.acquire fence true) := by
  induction trace with
  | idle => exact cancelled
  | next _ step allowed stays =>
      cases step with
      | beginCampaign idle _ | beginReplicate idle _ | beginAcquire idle _ | beginRead idle _ =>
          simp [stays] at idle
      | finish => exact False.elim allowed
      | releaseOwner => simp [State.releaseOwner, stays]
      | releaseSession => simpa [State.releaseSessionReservation] using stays
      | permission | callbackBusy => exact stays
      | callbackCheck idle => simp [stays] at idle

theorem releasedAcquisitionCannotActivate {before cancelled handoff after fence generation}
    (pending : before.flight = some (.acquire fence false)) (release : Step before .releaseOwner cancelled)
    (between : Trace WhileInFlight cancelled handoff) :
    ¬ Step handoff (.finished (.pinned generation)) after := by
  intro published
  have blocked := cancelledAcquisitionStaysCancelled between (ownerReleaseCancelsPending release pending)
  obtain ⟨_, stillPending, _, _, _, _⟩ := pinHandoff published
  rw [blocked] at stillPending
  cases stillPending

theorem State.livePermission {s : State} {generation}
    (authorized : s.authorizes (some generation) = true) :
    ∃ p, s.pin = some p ∧ p.generation = generation ∧ p.revoked = false ∧
      s.allows p.fence = true := by
  cases live : s.pin with
  | none => simp [State.authorizes, live] at authorized
  | some p =>
      simp [State.authorizes, live] at authorized
      exact ⟨p, rfl, authorized.1.1.symm, authorized.1.2, authorized.2⟩

theorem State.readHandoff {s : State} {flight sourceOk entry}
    (result : (s.finish flight sourceOk).2 = .read entry) :
    ∃ p, flight = .read p.generation entry ∧ sourceOk = true ∧ s.pin = some p ∧
      p.revoked = false ∧ s.allows p.fence = true ∧ s.permits entry = true := by
  cases flight with
  | campaign | replicate | acquire =>
      unfold State.finish at result
      dsimp at result
      split at result <;> contradiction
  | read generation requested =>
      by_cases accept : (sourceOk && s.authorizes (some generation) && s.permits requested) = true
      · simp [State.finish, accept] at result
        subst entry
        simp only [Bool.and_eq_true] at accept
        obtain ⟨p, live, token, active, permits⟩ := State.livePermission accept.1.2
        exact ⟨p, by rw [token], accept.1.1, live, active, permits, accept.2⟩
      · simp [State.finish, accept] at result

theorem readHandoff {before after entry}
    (step : Step before (.finished (.read entry)) after) :
    ∃ p, before.flight = some (.read p.generation entry) ∧ before.pin = some p ∧
      p.revoked = false ∧ before.allows p.fence = true ∧ before.permits entry = true := by
  generalize eventEq : Event.finished (.read entry) = event at step
  cases step <;> try contradiction
  rename_i flight sourceOk owns
  obtain ⟨p, reservation, _, live, active, fence, permits⟩ :=
    State.readHandoff (s := before) (flight := flight) (sourceOk := sourceOk) (entry := entry) (Event.finished.inj eventEq.symm)
  exact ⟨p, owns.trans (congrArg some reservation), live, active, fence, permits⟩

theorem startRequiresIdle {before after flight}
    (step : Step before (.started flight) after) :
    before.flight = none ∧ after.flight = some flight := by
  cases step <;> exact ⟨by assumption, rfl⟩

theorem callbackCheckRequiresIdle {before after allowed}
    (step : Step before (.callbackChecked allowed) after) :
    before.flight = none := by
  cases step
  assumption

theorem flightExcludesOtherSourceUse {before after event flight}
    (occupied : before.flight = some flight) (step : Step before event after) :
    (∀ other, event ≠ .started other) ∧ (∀ allowed, event ≠ .callbackChecked allowed) := by
  constructor
  · intro other equal
    subst event
    have idle := (startRequiresIdle step).1
    simp [occupied] at idle
  · intro allowed equal
    subst event
    have idle := callbackCheckRequiresIdle step
    simp [occupied] at idle

theorem State.failedSourceReleases {s : State} {flight} :
    (s.finish flight false).1.flight = none ∧ (s.finish flight false).2 = .failed := by
  exact ⟨State.finishClearsReservation, by cases flight <;> simp [State.finish]⟩

theorem anyFailureReleases {before after}
    (step : Step before (.finished .failed) after) : after.flight = none := by
  generalize eventEq : Event.finished .failed = event at step
  cases step <;> try contradiction
  exact State.finishClearsReservation

theorem matchingReleaseUnpins {s : State} {p : Pin}
    (live : s.pin = some p) : (s.releaseSession p.generation).pin = none := by
  simp [State.releaseSession, live]

theorem releaseWithdrawsRead {before after event p}
    (step : Step before event after) (live : before.pin = some p)
    (releasing : event = .releaseOwner ∨ event = .releaseSession p.generation) :
    after.pin = none := by
  rcases releasing with equal | equal <;> subst event <;> cases step
  · rfl
  · exact matchingReleaseUnpins live

theorem noPinWhileInFlight {before after}
    (trace : Trace WhileInFlight before after) (unpinned : before.pin = none) :
    after.pin = none := by
  induction trace with
  | idle => exact unpinned
  | next _ step allowed stays =>
      cases step with
      | finish => exact False.elim allowed
      | beginRead _ authorized => simp [State.authorizes, stays] at authorized
      | releaseOwner => rfl
      | releaseSession => simp [State.releaseSession, stays]
      | callbackCheck => simp [State.authorizes, State.withdraw, stays]
      | _ => exact stays

theorem releasedReadCannotReturn {before withdrawn handoff after event p entry}
    (live : before.pin = some p) (release : Step before event withdrawn)
    (releasing : event = .releaseOwner ∨ event = .releaseSession p.generation)
    (between : Trace WhileInFlight withdrawn handoff) :
    ¬ Step handoff (.finished (.read entry)) after := by
  intro published
  have unpinned := noPinWhileInFlight between (releaseWithdrawsRead release live releasing)
  obtain ⟨_, _, stillLive, _, _, _⟩ := readHandoff published
  simp [unpinned] at stillLive

theorem reachableRead :
    ∃ before after, Trace AnyEvent (empty fun _ => true) before ∧
      Step before (.finished (.read 17)) after ∧ after.flight = none := by
  let start := empty fun _ => true
  let campaign : State := { start with flight := some .campaign }
  let replicate : State := { start with flight := some (.replicate 18) }
  let fence : Fence := ⟨18, some 17⟩
  let checking : State := { start with flight := some (.acquire fence false) }
  let pinned := (checking.finish (.acquire fence false) true).1
  let reading : State := { pinned with flight := some (.read 1 17) }
  have elected : Trace AnyEvent start start :=
    .next (.next (.idle start) (.beginCampaign rfl rfl) trivial)
      (.finish (s := campaign) (sourceOk := true) rfl) trivial
  have replicated : Trace AnyEvent start start :=
    .next (.next elected (.beginReplicate (entry := 18) rfl rfl) trivial)
      (.finish (s := replicate) (sourceOk := true) rfl) trivial
  have acquired : Trace AnyEvent start pinned :=
    .next (.next replicated (.beginAcquire rfl rfl) trivial)
      (.finish (s := checking) (sourceOk := true) rfl) trivial
  refine ⟨reading, (reading.finish (.read 1 17) true).1,
    .next acquired (.beginRead rfl rfl) trivial, ?_, State.finishClearsReservation⟩
  exact .finish (s := reading) (flight := .read 1 17) (sourceOk := true) rfl

end RuralVoterFlight
