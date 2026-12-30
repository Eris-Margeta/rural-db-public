import Lean

/-
RU-17 one prepared application decision immediately after an elected
barrier, in one bound register and a fixed roster of three. Capacities,
replay, device sync and authorization are checked by the native owners.
Here an entry names exact canonical data, and coverage records successful
verification and the durability barrier in that recipient's independent
store. Only genuine durable voter acceptance counts. An uncertain reply
leaves durable data and ballots intact and discards this attempt's checks.

The host pins enrollment and ownership, reports grant withdrawal, and
keeps the final check valid through the corresponding atomic action.
Rollback, device loss, later terms, reconfiguration, and availability are
outside the model. The same application slot can be proposed in a different
log context, so pins and retries compare the entire log entry.
-/
namespace RuralPreparedVote

inductive Voter where
  | a | b | c
  deriving DecidableEq

structure Slot where
  generation : Nat
  descriptor : Nat
  previous : Option Nat
  deriving DecidableEq

structure Barrier where
  position : Nat
  term : Nat
  leader : Voter
  address : Nat
  slot : Slot
  deriving DecidableEq

-- Scope is fixed by the enrolled register. The digest identifies the
-- canonical request, including the address of the supplied reply bytes.
structure Request where
  client : Nat
  serial : Nat
  digest : Nat
  deriving DecidableEq

structure Entry where
  position : Nat
  term : Nat
  leader : Voter
  previous : Nat
  slot : Slot
  request : Request
  outcome : Nat
  deriving DecidableEq

structure Receipt where
  request : Request
  generation : Nat
  outcome : Nat
  deriving DecidableEq

def Entry.receipt (e : Entry) : Receipt := ⟨e.request, e.slot.generation, e.outcome⟩

def Linked (base : Barrier) (entry : Entry) : Prop :=
  entry.position = base.position + 1 ∧ entry.term = base.term ∧ entry.leader = base.leader ∧
  entry.previous = base.address ∧ entry.slot.generation = base.slot.generation + 1 ∧
  entry.slot.previous = some base.slot.descriptor ∧ entry.slot.descriptor ≠ base.slot.descriptor

structure Pair where
  first : Voter
  second : Voter
  deriving DecidableEq

def Pair.contains (q : Pair) (voter : Voter) : Prop := voter = q.first ∨ voter = q.second

structure Pin where
  generation : Nat
  entry : Entry
  voters : Pair
  deriving DecidableEq

structure State where
  privateSelected : Slot
  prepared : List Entry
  covered : Voter → Option Entry
  checked : Voter → Option Entry
  accepted : Voter → Option Entry
  sourceGrant : Bool
  voterGrant : Voter → Bool
  readGrant : Bool
  generation : Nat
  pin : Option Pin
  replayed : Option Pin
  follower : Option Pin

def initial (base : Barrier) : State :=
  ⟨base.slot, [], fun _ => none, fun _ => none, fun _ => none, true, fun _ => true, true,
    0, none, none, none⟩

def setVote (f : Voter → Option Entry) (voter : Voter) (entry : Entry) : Voter → Option Entry :=
  fun index => if index = voter then some entry else f index

def State.cover (s : State) (voter : Voter) (entry : Entry) : State :=
  { s with covered := setVote s.covered voter entry, checked := setVote s.checked voter entry }

def State.accept (s : State) (voter : Voter) (entry : Entry) : State :=
  { s with accepted := setVote s.accepted voter entry }

def State.acquire (s : State) (quorum : Pair) (entry : Entry) : State :=
  let pin : Pin := ⟨s.generation + 1, entry, quorum⟩
  { s with generation := pin.generation, pin := some pin }

def State.release (s : State) (generation : Nat) : State :=
  if s.pin.map Pin.generation = some generation then { s with pin := none } else s

structure Quorum (s : State) (q : Pair) (e : Entry) : Prop where
  distinct : q.first ≠ q.second
  leader : q.contains e.leader
  first : s.accepted q.first = some e
  second : s.accepted q.second = some e

structure Live (s : State) (q : Pair) (e : Entry) : Prop where
  ballots : Quorum s q e
  first : s.voterGrant q.first = true
  second : s.voterGrant q.second = true

def Active (s : State) (p : Pin) : Prop := s.pin = some p ∧ Live s p.voters p.entry

def Custody (s : State) : Prop :=
  ∀ voter entry, s.accepted voter = some entry → s.covered voter = some entry

inductive Event where
  | prepare (expected : Slot) (e : Entry)
  | export (e : Entry)
  | cover (voter : Voter) (e : Entry)
  | accept (voter : Voter) (e : Entry)
  | exactRetry (voter : Voter) (e : Entry)
  | uncertain (e : Entry)
  | handoff (e : Entry)
  | acquire (e : Entry)
  | release (generation : Nat)
  | withdrawSource
  | withdrawVoter (voter : Voter)
  | withdrawReader
  | replay (p : Pin)
  | recover (p : Pin)
  | resolve (query : Request) (receipt : Receipt)

def Event.receipt : Event → Option Receipt
  | .resolve _ receipt => some receipt
  | _ => none

-- Cover can reuse verified local data after a lost response. Export models
-- the separate permission check when the source actually serves a transfer.
inductive Step (base : Barrier) : State → Event → State → Prop where
  | prepare {s expected e} (currentBase : expected = s.privateSelected) (atBase : expected = base.slot)
      (linked : Linked base e) (authorized : s.sourceGrant = true) :
      Step base s (.prepare expected e) { s with prepared := e :: s.prepared }
  | export {s e} (prepared : e ∈ s.prepared) (authorized : s.sourceGrant = true) :
      Step base s (.export e) s
  | cover {s voter e} (prepared : e ∈ s.prepared) (verifiedCut : Slot) (exact : verifiedCut = e.slot)
      (authorized : s.voterGrant voter = true)
      (compatible : s.accepted voter = none ∨ s.accepted voter = some e) :
      Step base s (.cover voter e) (s.cover voter e)
  | accept {s voter e} (empty : s.accepted voter = none) (covered : s.covered voter = some e)
      (checked : s.checked voter = some e) (authorized : s.voterGrant voter = true) :
      Step base s (.accept voter e) (s.accept voter e)
  | exactRetry {s voter e} (exact : s.accepted voter = some e) (covered : s.covered voter = some e)
      (checked : s.checked voter = some e) (authorized : s.voterGrant voter = true) :
      Step base s (.exactRetry voter e) s
  | uncertain {s e} (prepared : e ∈ s.prepared) :
      Step base s (.uncertain e) { s with checked := fun _ => none }
  | handoff {s q e} (live : Live s q e)
      (checkedFirst : s.checked q.first = some e) (checkedSecond : s.checked q.second = some e) :
      Step base s (.handoff e) s
  | acquire {s q e} (idle : s.pin = none) (live : Live s q e) :
      Step base s (.acquire e) (s.acquire q e)
  | release (s generation) : Step base s (.release generation) (s.release generation)
  | withdrawSource (s) : Step base s .withdrawSource { s with sourceGrant := false }
  | withdrawVoter (s voter) : Step base s (.withdrawVoter voter)
      { s with voterGrant := fun index => if index = voter then false else s.voterGrant index }
  | withdrawReader (s) : Step base s .withdrawReader { s with readGrant := false }
  | replay {s p} (active : Active s p) (verifiedCut : Slot) (exact : verifiedCut = p.entry.slot) :
      Step base s (.replay p) { s with replayed := some p }
  | recover {s p} (replayed : s.replayed = some p) (active : Active s p) :
      Step base s (.recover p) { s with follower := some p }
  | resolve {s p query} (selected : s.follower = some p) (active : Active s p)
      (authorized : s.readGrant = true) (exact : query = p.entry.request) :
      Step base s (.resolve query p.entry.receipt) s

inductive Trace (base : Barrier) : State → State → Prop where
  | idle (s) : Trace base s s
  | next {start before event after} (past : Trace base start before)
      (step : Step base before event after) : Trace base start after

private theorem State.releaseSelected (s : State) (generation : Nat) :
    (s.release generation).privateSelected = s.privateSelected := by
  unfold State.release
  split <;> rfl

private theorem State.releaseAccepted (s : State) (generation : Nat) :
    (s.release generation).accepted = s.accepted := by
  unfold State.release
  split <;> rfl

private theorem State.releaseCovered (s : State) (generation : Nat) :
    (s.release generation).covered = s.covered := by
  unfold State.release
  split <;> rfl

private theorem stepKeepsPrivateCut {base before event after} (step : Step base before event after) :
    after.privateSelected = before.privateSelected := by
  cases step <;> try rfl
  exact State.releaseSelected _ _

theorem privateCutUnselected {base before after}
    (trace : Trace base before after) : after.privateSelected = before.privateSelected := by
  induction trace with
  | idle => rfl
  | next _ step ih => exact (stepKeepsPrivateCut step).trans ih

theorem acceptancePersists {base before after voter entry} (trace : Trace base before after)
    (accepted : before.accepted voter = some entry) : after.accepted voter = some entry := by
  induction trace with
  | idle => exact accepted
  | next _ step ih =>
    cases step <;> try exact ih
    · rename_i s owner e empty _ _ _
      by_cases same : voter = owner
      · subst voter
        rw [empty] at ih
        contradiction
      · simpa [State.accept, setVote, same] using ih
    · rw [State.releaseAccepted]
      exact ih

theorem stepKeepsCustody {base before event after} (step : Step base before event after)
    (custody : Custody before) : Custody after := by
  intro voter entry ballot
  cases step <;> try exact custody voter entry ballot
  case cover owner e _ _ _ _ compatible =>
    by_cases same : voter = owner
    · subst voter
      change before.accepted owner = some entry at ballot
      have matchEntry : entry = e := by
        rcases compatible with empty | equal
        · rw [empty] at ballot
          contradiction
        · exact Option.some.inj (ballot.symm.trans equal)
      simp [State.cover, setVote, matchEntry]
    · simpa [State.cover, setVote, same] using custody voter entry ballot
  case accept owner e _ covered _ _ =>
    by_cases same : voter = owner
    · subst voter
      have matchEntry : e = entry := by simpa [State.accept, setVote] using ballot
      simpa [matchEntry] using covered
    · have earlier : before.accepted voter = some entry := by
        simpa [State.accept, setVote, same] using ballot
      exact custody voter entry earlier
  case release generation =>
    rw [State.releaseAccepted] at ballot
    rw [State.releaseCovered]
    exact custody voter entry ballot

theorem verifiedCustody {base after} (trace : Trace base (initial base) after) : Custody after := by
  have inherited {before after} (steps : Trace base before after) : Custody before → Custody after := by
    induction steps with
    | idle => exact id
    | next _ step ih => exact fun custody => stepKeepsCustody step (ih custody)
  exact inherited trace (by simp [Custody, initial])

private theorem pairsIntersect {q r : Pair} (qDistinct : q.first ≠ q.second)
    (rDistinct : r.first ≠ r.second) : ∃ v, q.contains v ∧ r.contains v := by
  rcases q with ⟨ql, qr⟩
  rcases r with ⟨rl, rr⟩
  cases ql <;> cases qr <;> cases rl <;> cases rr <;>
    simp_all [Pair.contains] <;> first | exact ⟨.a, by simp⟩ | exact ⟨.b, by simp⟩ | exact ⟨.c, by simp⟩

private theorem Quorum.at {s q e voter} (ballots : Quorum s q e) (member : q.contains voter) :
    s.accepted voter = some e := by
  rcases member with rfl | rfl
  · exact ballots.first
  · exact ballots.second

theorem exactQuorumCannotFork {base before after q r e other} (trace : Trace base before after)
    (first : Quorum before q e) (second : Quorum after r other) : e = other := by
  obtain ⟨voter, inFirst, inSecond⟩ := pairsIntersect first.distinct second.distinct
  exact Option.some.inj ((acceptancePersists trace (first.at inFirst)).symm.trans (second.at inSecond))

theorem uncertainDeliveryLeavesNoReceipt {base before after e}
    (step : Step base before (.uncertain e) after) :
    before.accepted = after.accepted ∧ before.covered = after.covered ∧
      (Event.uncertain e).receipt = none := by
  cases step
  exact ⟨rfl, rfl, rfl⟩

theorem retryNeedsFreshVerification {base s interrupted after voter e}
    (lost : Step base s (.uncertain e) interrupted) :
    ¬Step base interrupted (.exactRetry voter e) after := by
  intro retry
  cases lost
  cases retry with
  | exactRetry _ _ checked _ => contradiction

theorem wrongPredecessorRefused {base s after expected e} (wrong : expected ≠ s.privateSelected) :
    ¬Step base s (.prepare expected e) after := by
  intro step
  cases step with
  | prepare currentBase => exact wrong currentBase

theorem conflictingRetryRefused {base s after voter e other}
    (stored : s.accepted voter = some e) (different : e ≠ other) :
    ¬Step base s (.exactRetry voter other) after := by
  intro step
  cases step with
  | exactRetry exact => exact different (Option.some.inj (stored.symm.trans exact))

theorem resolveRequiresRecoveredExactQuorum {base s after query receipt}
    (step : Step base s (.resolve query receipt) after) :
    ∃ p, s.follower = some p ∧ Active s p ∧ s.readGrant = true ∧
      query = p.entry.request ∧ receipt = p.entry.receipt ∧ s = after := by
  cases step with
  | resolve selected active authorized exact => exact ⟨_, selected, active, authorized, exact, rfl, rfl⟩

theorem resolveReturnedFromCoveredQuorum {base s after query receipt}
    (trace : Trace base (initial base) s) (step : Step base s (.resolve query receipt) after) :
    ∃ (p : Pin), p.voters.first ≠ p.voters.second ∧ query = p.entry.request ∧
      s.covered p.voters.first = some p.entry ∧ s.covered p.voters.second = some p.entry ∧
      receipt = p.entry.receipt := by
  obtain ⟨p, _, active, _, exact, response, _⟩ := resolveRequiresRecoveredExactQuorum step
  have custody := verifiedCustody trace
  have ballots := active.2.ballots
  exact ⟨p, ballots.distinct, exact, custody _ _ ballots.first, custody _ _ ballots.second, response⟩

theorem withdrawnVoterBlocksRecover {base s after p}
    (denied : s.voterGrant p.voters.first = false ∨ s.voterGrant p.voters.second = false) :
    ¬Step base s (.recover p) after := by
  intro step
  cases step with
  | recover _ active =>
    rcases denied with first | second
    · exact Bool.noConfusion (first.symm.trans active.2.first)
    · exact Bool.noConfusion (second.symm.trans active.2.second)

theorem releasedPinCannotRecover {base s after p} (stale : s.pin ≠ some p) :
    ¬Step base s (.recover p) after := by
  intro step
  cases step with
  | recover _ active => exact stale active.1

theorem exactResolveRetryIsIdempotent {base s after query receipt}
    (step : Step base s (.resolve query receipt) after) :
    Step base after (.resolve query receipt) after := by
  cases step
  constructor <;> assumption

theorem privateStagingCannotResolve {base s after query receipt} (unselected : s.follower = none) :
    ¬Step base s (.resolve query receipt) after := by
  intro step
  obtain ⟨_, selected, _⟩ := resolveRequiresRecoveredExactQuorum step
  rw [unselected] at selected
  contradiction

theorem wrongRequestCannotResolve {base s after p query receipt}
    (follower : s.follower = some p) (different : query ≠ p.entry.request) :
    ¬Step base s (.resolve query receipt) after := by
  intro step
  obtain ⟨attached, selected, _, _, exact, _, _⟩ := resolveRequiresRecoveredExactQuorum step
  cases Option.some.inj (selected.symm.trans follower)
  exact different exact

private def barrier : Barrier := ⟨4, 2, .a, 11, ⟨0, 20, none⟩⟩
private def decision : Entry := ⟨5, 2, .a, 11, ⟨1, 21, some 20⟩, ⟨31, 1, 41⟩, 51⟩
private def voters : Pair := ⟨.a, .b⟩
private def prepared : State := { initial barrier with prepared := [decision] }
private def minority : State := (prepared.cover .a decision).accept .a decision
private def majority : State := (minority.cover .b decision).accept .b decision
private def lostMinority : State := { minority with checked := fun _ => none }
private def lostMajority : State := { majority with checked := fun _ => none }
private def pin : Pin := ⟨1, decision, voters⟩
private def pinned : State := lostMajority.acquire voters decision
private def replayed : State := { pinned with replayed := some pin }
private def recovered : State := { replayed with follower := some pin }

private theorem prepareExample : Trace barrier (initial barrier) prepared :=
  .next (.idle _) (.prepare rfl rfl (by unfold Linked; decide) rfl)

private theorem oneVoterAccepted : Trace barrier (initial barrier) minority :=
  .next (.next prepareExample (.cover (by simp [prepared]) decision.slot rfl rfl (.inl rfl)))
    (.accept rfl rfl rfl rfl)

private theorem twoVotersAccepted : Trace barrier (initial barrier) majority :=
  .next (.next oneVoterAccepted (.cover (by simp [minority, prepared, State.accept, State.cover])
    decision.slot rfl rfl (.inl rfl))) (.accept rfl rfl rfl rfl)

private theorem exampleLive (s : State)
    (first : s.accepted .a = some decision) (second : s.accepted .b = some decision)
    (firstGrant : s.voterGrant .a = true) (secondGrant : s.voterGrant .b = true) :
    Live s voters decision :=
  ⟨⟨by decide, .inl rfl, first, second⟩, firstGrant, secondGrant⟩

private theorem liveAfterLoss : Live lostMajority voters decision := exampleLive _ rfl rfl rfl rfl

/-- The same uncertain response can follow either one or two durable ballots.
Only the latter can sponsor a pin at this entry. -/
theorem uncertainAfterMinorityOrMajority :
    Trace barrier (initial barrier) lostMinority ∧ Trace barrier (initial barrier) lostMajority ∧
      (∀ after, ¬Step barrier lostMinority (.acquire decision) after) ∧
      Step barrier lostMajority (.acquire decision) pinned := by
  have lostAfterOne : Step barrier minority (.uncertain decision) lostMinority :=
    .uncertain (by simp [minority, prepared, State.accept, State.cover])
  have lostAfterTwo : Step barrier majority (.uncertain decision) lostMajority :=
    .uncertain (by simp [majority, minority, prepared, State.accept, State.cover])
  refine ⟨.next oneVoterAccepted lostAfterOne, .next twoVotersAccepted lostAfterTwo,
    ?_, .acquire rfl liveAfterLoss⟩
  intro after step
  cases step with
  | acquire _ live =>
    have onlyLeader (v : Voter) (ballot : lostMinority.accepted v = some decision) : v = .a := by
      cases v with
      | a => rfl
      | b | c =>
        change none = some decision at ballot
        contradiction
    exact live.ballots.distinct ((onlyLeader _ live.ballots.first).trans
      (onlyLeader _ live.ballots.second).symm)

/-- Verifying the same entry again after losing the quorum's response does
not append another ballot. A fresh pin can also recover directly from the
original durable ballots. -/
theorem checkedRetryKeepsOriginalBallots :
    let checkedOnce := lostMajority.cover .a decision
    let checkedBoth := checkedOnce.cover .b decision
    Step barrier lostMajority (.cover .a decision) checkedOnce ∧
      Step barrier checkedOnce (.exactRetry .a decision) checkedOnce ∧
      Step barrier checkedOnce (.cover .b decision) checkedBoth ∧
      Step barrier checkedBoth (.exactRetry .b decision) checkedBoth ∧
      Step barrier checkedBoth (.handoff decision) checkedBoth ∧
      checkedBoth.accepted = lostMajority.accepted := by
  have candidate : decision ∈ lostMajority.prepared := by
    simp [lostMajority, majority, minority, prepared, State.accept, State.cover]
  exact ⟨.cover candidate decision.slot rfl rfl (.inr rfl), .exactRetry rfl rfl rfl rfl,
    .cover candidate decision.slot rfl rfl (.inr rfl), .exactRetry rfl rfl rfl rfl,
    .handoff (exampleLive _ rfl rfl rfl rfl) rfl rfl, rfl⟩

/-- Losing the response does not itself permit a reply. Only projection of
that exact live entry followed by an exact request lookup can emit one. -/
theorem recoveredQuorumCanResolveOriginalRequest :
    Trace barrier (initial barrier) recovered ∧
      (∀ after receipt, ¬Step barrier lostMajority (.resolve decision.request receipt) after) ∧
      Step barrier recovered (.resolve decision.request decision.receipt) recovered := by
  have active : Active replayed pin := ⟨rfl, exampleLive _ rfl rfl rfl rfl⟩
  have acquire : Step barrier lostMajority (.acquire decision) pinned := .acquire rfl liveAfterLoss
  have replay : Step barrier pinned (.replay pin) replayed :=
    .replay ⟨rfl, exampleLive _ rfl rfl rfl rfl⟩ decision.slot rfl
  have recover : Step barrier replayed (.recover pin) recovered := .recover rfl active
  exact ⟨.next (.next (.next uncertainAfterMinorityOrMajority.2.1 acquire) replay) recover,
    fun _ _ => privateStagingCannotResolve rfl,
    .resolve (p := pin) rfl ⟨rfl, exampleLive _ rfl rfl rfl rfl⟩ rfl rfl⟩

/-- A second pin at the same entry has the same data but a different
session generation. The old replay cannot activate the follower. -/
theorem oldReplayRefusedAfterRepin :
    let released := replayed.release pin.generation
    let reattached := released.acquire voters decision
    Step barrier replayed (.release pin.generation) released ∧
      Step barrier released (.acquire decision) reattached ∧
      (∀ after, ¬Step barrier reattached (.recover pin) after) := by
  exact ⟨.release _ _, .acquire rfl (exampleLive _ rfl rfl rfl rfl), fun _ => releasedPinCannotRecover (by decide)⟩

/-- Another descriptor at the same position is a conflicting operation even
if the term, leader, predecessor and request are unchanged. -/
theorem equalPositionConflictCannotRetry :
    let conflict := { decision with slot := { decision.slot with descriptor := 22 } }
    ∀ after, ¬Step barrier lostMajority (.exactRetry .a conflict) after := by
  intro conflict after
  exact conflictingRetryRefused (e := decision) rfl (by decide)

/-- Withdrawal after replay blocks activation. Withdrawal after activation
blocks delivery without discarding either voter's durable state. -/
theorem withdrawalFencesActivationAndReceipt :
    let fencedReplay := { replayed with voterGrant := fun v => if v = .b then false else replayed.voterGrant v }
    let fencedFollower := { recovered with voterGrant := fun v => if v = .b then false else recovered.voterGrant v }
    Step barrier replayed (.withdrawVoter .b) fencedReplay ∧
      Step barrier recovered (.withdrawVoter .b) fencedFollower ∧
      (∀ after, ¬Step barrier fencedReplay (.recover pin) after) ∧
      (∀ after, ¬Step barrier fencedFollower (.resolve decision.request decision.receipt) after) := by
  intro fencedReplay fencedFollower
  refine ⟨.withdrawVoter _ _, .withdrawVoter _ _, fun _ => withdrawnVoterBlocksRecover (.inr rfl), ?_⟩
  intro after step
  obtain ⟨attached, selected, active, _⟩ := resolveRequiresRecoveredExactQuorum step
  have same : attached = pin := Option.some.inj selected.symm
  subst attached
  have denied : fencedFollower.voterGrant pin.voters.second = false := rfl
  exact Bool.noConfusion (denied.symm.trans active.2.second)

end RuralPreparedVote
