/-
A model of the local transaction profile in src/storage/transaction_{slots,recovery,state,commit}.zig.

A verified slot denotes a whole, immutable descriptor and its verified closure.
Atomic replacement leaves the target slot at its old or new value. The model
also considers detected damage, in which case recovery refuses. These are
assumptions on the media, durable sync, and verifier, separate from the
proofs below. The slot rules model steady-state adjacent pairs. The twin
genesis slots and file parsing are outside this model.

The reducer models one authorized domain. It checks an exact request as well
as its digest, enforces a client's contiguous serial and retirement floor,
checks key generations and values, and publishes one balance debit with
the new key state and saved reply. Nat is used where the implementation
checks u64 overflow. The facts, pins and allocation roots are atomic
components in recovery. A scalar balance abstracts a single debit, rather
than the internal grant hierarchy. The tests and grant model cover other
parts of that implementation. The model assumes serialized calls and
durable inclusion of each predecessor in the successor's history. It proves
neither filesystem behavior nor correspondence of the Zig bytes or trees.
-/
namespace RuralTransactions

namespace Recovery

structure Roots (α : Type) where
  keys : α
  facts : α
  pins : α
  allocations : α
  replay : α

structure Cut (α : Type) where
  id : Nat
  generation : Nat
  previous : Option Nat
  roots : Roots α
  history : Nat → Option (Roots α)

def atGeneration (c : Cut α) (g : Nat) : Option (Roots α) :=
  if g = c.generation then some c.roots else c.history g

def successor (c : Cut α) (id : Nat) (roots : Roots α) : Cut α :=
  ⟨id, c.generation + 1, some c.id, roots, atGeneration c⟩

def linked (older newer : Cut α) : Prop :=
  newer.generation = older.generation + 1 ∧ newer.previous = some older.id

/-- Each slot is already decoded and verified, or is unusable.
Called with the alternating slots in either order. -/
def select (a b : Option (Cut α)) : Option (Cut α) :=
  match a, b with
  | some left, some right =>
    if right.generation = left.generation + 1 ∧ right.previous = some left.id then some right
    else if left.generation = right.generation + 1 ∧ left.previous = some right.id then some left
    else none
  | _, _ => none

inductive Image
  | beforeReplacement
  | afterReplacement
  | detectedDamage

def recover (older base next : Cut α) : Image → Option (Cut α)
  | .beforeReplacement => select (some older) (some base)
  | .afterReplacement => select (some next) (some base)
  | .detectedDamage => select none (some base)

theorem priorSlotSelected (h : linked older base) :
    select (some older) (some base) = some base := by
  exact if_pos h

theorem successorSelected (base : Cut α) (id : Nat) (roots : Roots α) :
    select (some (successor base id roots)) (some base) = some (successor base id roots) := by
  have h : base.generation ≠ base.generation + 1 + 1 := by omega
  simp [select, successor, h]

theorem recoveryIsWhole (older base : Cut α) (id : Nat) (roots : Roots α)
    (adjacent : linked older base) (image : Image) (visible : Cut α)
    (opened : recover older base (successor base id roots) image = some visible) :
    visible = base ∨ visible = successor base id roots := by
  cases image with
  | beforeReplacement =>
    rw [recover, priorSlotSelected adjacent] at opened
    exact Or.inl (Option.some.inj opened).symm
  | afterReplacement =>
    rw [recover, successorSelected] at opened
    exact Or.inr (Option.some.inj opened).symm
  | detectedDamage => simp [recover, select] at opened

/-- A reader receives the predecessor's whole root bundle or the successor's
whole root bundle. Choosing predecessor keys and successor allocations
cannot pass this conclusion if that combination differs from both bundles. -/
theorem recoveryCannotMixRoots (older base : Cut α) (id : Nat) (roots : Roots α)
    (adjacent : linked older base) (image : Image) (visible : Cut α)
    (opened : recover older base (successor base id roots) image = some visible) :
    visible.roots = base.roots ∨ visible.roots = roots := by
  rcases recoveryIsWhole older base id roots adjacent image visible opened with rfl | rfl
  · exact Or.inl rfl
  · exact Or.inr rfl

theorem successorKeepsHistory (base : Cut α) (id : Nat) (roots : Roots α)
    {g : Nat} (old : g ≤ base.generation) :
    atGeneration (successor base id roots) g = atGeneration base g := by
  have different : g ≠ base.generation + 1 := by omega
  simp [atGeneration, successor, different]

def acknowledged (c : Cut α) (g : Nat) (roots : Roots α) : Prop :=
  g ≤ c.generation ∧ atGeneration c g = some roots

/-- Successful recovery cannot roll back an acknowledged generation or lose
its root bundle. Detected corruption promises refusal, not availability. -/
theorem recoveryPreservesAcknowledgment (older base : Cut α) (id : Nat)
    (roots : Roots α) (adjacent : linked older base) (image : Image) (visible : Cut α)
    (opened : recover older base (successor base id roots) image = some visible)
    (g : Nat) (oldRoots : Roots α) (ack : acknowledged base g oldRoots) :
    acknowledged visible g oldRoots := by
  rcases recoveryIsWhole older base id roots adjacent image visible opened with rfl | rfl
  · exact ack
  · exact ⟨Nat.le_trans ack.1 (Nat.le_succ _), (successorKeepsHistory base id roots ack.1).trans ack.2⟩

theorem confirmedSuccessorIsSelected (older base : Cut α) (id : Nat) (roots : Roots α) :
    recover older base (successor base id roots) .afterReplacement =
      some (successor base id roots) :=
  successorSelected base id roots

theorem invalidSlotRefuses (older base next : Cut α) :
    recover older base next .detectedDamage = none := rfl

end Recovery

abbrev Bytes := List UInt8

structure Row where
  generation : Nat
  address : Option Nat
  deriving DecidableEq

structure Reply where
  generation : Nat
  address : Nat
  bytes : Bytes
  deriving DecidableEq

structure Saved where
  digest : Nat
  bytes : Bytes
  reply : Reply

structure Ledger where
  floor : Nat
  last : Nat
  saved : Nat → Option Saved

structure State where
  generation : Nat
  rows : Nat → Row
  clients : Nat → Ledger
  balance : Nat

structure Commit where
  client : Nat
  serial : Nat
  digest : Nat
  bytes : Bytes
  compares : List (Nat × Row)
  writes : List (Nat × Option Nat)
  debit : Nat
  replyAddress : Nat
  /-- The canonical outcome encoder, abstracted as a function of commit generation. -/
  outcomeBytes : Nat → Bytes

inductive Admission
  | fresh
  | replay (reply : Reply)
  | retired
  | conflict
  | corrupt
  | serialGap
  | compareFailed
  | missingCompare
  | overdraw
  deriving DecidableEq

def comparesMatch (s : State) (q : Commit) : Bool :=
  q.compares.all fun (key, row) => decide (s.rows key = row)

def writesCompared (q : Commit) : Bool :=
  q.writes.all fun (key, _) => q.compares.any fun (checked, _) => checked == key

/-- The order matters: a retry is answered before mutable compare or debit
checks. A missing replay under a live serial is corruption. -/
def admission (s : State) (q : Commit) : Admission :=
  let c := s.clients q.client
  if q.serial ≤ c.floor then .retired
  else if q.serial ≤ c.last then
    match c.saved q.serial with
    | none => .corrupt
    | some entry =>
      if q.digest = entry.digest ∧ q.bytes = entry.bytes then .replay entry.reply else .conflict
  else if q.serial ≠ c.last + 1 then .serialGap
  else if !comparesMatch s q then .compareFailed
  else if !writesCompared q then .missingCompare
  else if s.balance < q.debit then .overdraw
  else .fresh

def putAt (old : Nat → α) (key : Nat) (value : α) : Nat → α :=
  fun k => if k = key then value else old k

def replyFor (s : State) (q : Commit) : Reply :=
  ⟨s.generation + 1, q.replyAddress, q.outcomeBytes (s.generation + 1)⟩

def publish (s : State) (q : Commit) : State :=
  let c := s.clients q.client
  let entry : Saved := ⟨q.digest, q.bytes, replyFor s q⟩
  let next : Ledger := { c with last := q.serial, saved := putAt c.saved q.serial (some entry) }
  { generation := s.generation + 1
    rows := fun key =>
      match q.writes.lookup key with
      | none => s.rows key
      | some address => ⟨(s.rows key).generation + 1, address⟩
    clients := putAt s.clients q.client next
    balance := s.balance - q.debit }

def commit (s : State) (q : Commit) : State :=
  if admission s q = .fresh then publish s q else s

theorem retiredAdmission (s : State) (q : Commit) (old : q.serial ≤ (s.clients q.client).floor) :
    admission s q = .retired := by
  simp [admission, old]

theorem exactReplay (s : State) (q : Commit) (entry : Saved)
    (live : (s.clients q.client).floor < q.serial)
    (seen : q.serial ≤ (s.clients q.client).last)
    (stored : (s.clients q.client).saved q.serial = some entry)
    (digest : q.digest = entry.digest) (bytes : q.bytes = entry.bytes) :
    admission s q = .replay entry.reply ∧ commit s q = s := by
  have decision : admission s q = .replay entry.reply := by
    simp [admission, Nat.not_le.mpr live, seen, stored, digest, bytes]
  exact ⟨decision, by simp [commit, decision]⟩

theorem equalDigestDifferentBytesConflict (s : State) (q : Commit) (entry : Saved)
    (live : (s.clients q.client).floor < q.serial)
    (seen : q.serial ≤ (s.clients q.client).last)
    (stored : (s.clients q.client).saved q.serial = some entry)
    (digest : q.digest = entry.digest) (different : q.bytes ≠ entry.bytes) :
    admission s q = .conflict ∧ commit s q = s := by
  have decision : admission s q = .conflict := by
    simp [admission, Nat.not_le.mpr live, seen, stored, digest, different]
  exact ⟨decision, by simp [commit, decision]⟩

theorem seenCannotBeFresh (s : State) (q : Commit) (seen : q.serial ≤ (s.clients q.client).last) :
    admission s q ≠ .fresh := by
  by_cases old : q.serial ≤ (s.clients q.client).floor
  · simp [admission, old]
  · simp only [admission, if_neg old, if_pos seen]
    split <;> (try split) <;> simp

theorem freshRequiresChecks (s : State) (q : Commit) (fresh : admission s q = .fresh) :
    q.serial = (s.clients q.client).last + 1 ∧ comparesMatch s q = true ∧
      writesCompared q = true ∧ q.debit ≤ s.balance := by
  have live : ¬ q.serial ≤ (s.clients q.client).floor := by
    intro old
    have := (retiredAdmission s q old).symm.trans fresh
    contradiction
  have unseen : ¬ q.serial ≤ (s.clients q.client).last :=
    fun seen => seenCannotBeFresh s q seen fresh
  simp only [admission, if_neg live, if_neg unseen] at fresh
  by_cases serial : q.serial = (s.clients q.client).last + 1
  · cases hCompare : comparesMatch s q <;> cases hWrites : writesCompared q <;>
      by_cases over : s.balance < q.debit <;> simp_all [Nat.not_lt]
  · simp [serial] at fresh

theorem freshChecksGenerationAndAddress (s : State) (q : Commit)
    (fresh : admission s q = .fresh) (key : Nat) (expected : Row)
    (checked : (key, expected) ∈ q.compares) :
    (s.rows key).generation = expected.generation ∧ (s.rows key).address = expected.address := by
  have matching : q.compares.all (fun (k, row) => decide (s.rows k = row)) = true :=
    (freshRequiresChecks s q fresh).2.1
  have row : s.rows key = expected := of_decide_eq_true (List.all_eq_true.mp matching _ checked)
  exact ⟨congrArg Row.generation row, congrArg Row.address row⟩

theorem mismatchedCompareLeavesStateUnchanged (s : State) (q : Commit)
    (mismatch : comparesMatch s q = false) : commit s q = s := by
  have notFresh : admission s q ≠ .fresh := by
    intro fresh
    have m := (freshRequiresChecks s q fresh).2.1
    simp_all
  simp [commit, notFresh]

theorem serialGapLeavesStateUnchanged (s : State) (q : Commit)
    (gap : q.serial ≠ (s.clients q.client).last + 1) : commit s q = s := by
  have notFresh : admission s q ≠ .fresh := fun h => gap (freshRequiresChecks s q h).1
  simp [commit, notFresh]

theorem publicationDebitsOnce (s : State) (q : Commit) (fresh : admission s q = .fresh) :
    (commit s q).balance + q.debit = s.balance := by
  have within := (freshRequiresChecks s q fresh).2.2.2
  simp [commit, fresh, publish, Nat.sub_add_cancel within]

/-- An absent value still has a new generation after a deletion. A stale
compare of an absent value cannot pass against that tombstone. -/
theorem deletionBumpsGeneration (s : State) (q : Commit) (fresh : admission s q = .fresh)
    (key : Nat) (deletion : q.writes.lookup key = some none) :
    (commit s q).rows key = ⟨(s.rows key).generation + 1, none⟩ := by
  simp [commit, fresh, publish, deletion]

theorem tombstoneDoesNotMatchStaleAbsent (s : State) (q : Commit)
    (fresh : admission s q = .fresh) (key : Nat) (deletion : q.writes.lookup key = some none) :
    (commit s q).rows key ≠ ⟨(s.rows key).generation, none⟩ := by
  rw [deletionBumpsGeneration s q fresh key deletion]
  intro equal
  have same := congrArg Row.generation equal
  simp at same

theorem successfulCommitReplaysExactly (s : State) (q : Commit)
    (fresh : admission s q = .fresh) :
    admission (commit s q) q = .replay (replyFor s q) ∧ commit (commit s q) q = commit s q := by
  have live : ¬ q.serial ≤ (s.clients q.client).floor := by
    intro old
    have := (retiredAdmission s q old).symm.trans fresh
    contradiction
  have published : commit s q = publish s q := if_pos fresh
  have decision : admission (commit s q) q = .replay (replyFor s q) := by
    rw [published]
    simp [admission, publish, putAt, live]
  exact ⟨decision, if_neg (by rw [decision]; simp)⟩

/-- If verified recovery selects either endpoint of a prepared publication,
retrying a previously fresh request reaches exactly the intended successor.
The interpretation relates a verified root bundle to the reducer state. -/
theorem retryAcrossRecovery (interpret : Recovery.Roots α → State)
    (older base : Recovery.Cut α) (id : Nat) (roots : Recovery.Roots α)
    (adjacent : Recovery.linked older base) (image : Recovery.Image) (visible : Recovery.Cut α)
    (opened : Recovery.recover older base (Recovery.successor base id roots) image = some visible)
    (q : Commit) (fresh : admission (interpret base.roots) q = .fresh)
    (prepared : interpret roots = commit (interpret base.roots) q) :
    commit (interpret visible.roots) q = commit (interpret base.roots) q := by
  rcases Recovery.recoveryCannotMixRoots older base id roots adjacent image visible opened with old | new
  · rw [old]
  · rw [new, prepared]
    exact (successfulCommitReplaysExactly (interpret base.roots) q fresh).2

structure Retire where
  client : Nat
  expected : Nat
  through : Nat

/-- 'cleared' abstracts validation of all intervening entries and the check
that no entry owns an unresolved allocation. This profile retains the saved
rows. The floor is what makes them unreachable to retries. -/
def retirement (s : State) (q : Retire) (cleared : Bool) : Option State :=
  let c := s.clients q.client
  if q.expected = c.floor ∧ c.floor < q.through ∧ q.through ≤ c.last ∧ cleared = true then
    some { s with
      generation := s.generation + 1
      clients := putAt s.clients q.client { c with floor := q.through } }
  else none

theorem commitKeepsFloors (s : State) (q : Commit) (c : Nat) :
    ((commit s q).clients c).floor = (s.clients c).floor := by
  by_cases fresh : admission s q = .fresh
  · by_cases same : c = q.client <;> simp [commit, fresh, publish, putAt, same]
  · simp [commit, fresh]

theorem commitLastMonotone (s : State) (q : Commit) (c : Nat) :
    (s.clients c).last ≤ ((commit s q).clients c).last := by
  by_cases fresh : admission s q = .fresh
  · have serial := (freshRequiresChecks s q fresh).1
    by_cases same : c = q.client <;> simp [commit, fresh, publish, putAt, same, serial]
  · simp [commit, fresh]

theorem retirementPreservesBalanceAndLast (s next : State) (q : Retire) (cleared : Bool)
    (advanced : retirement s q cleared = some next) :
    (next.clients q.client).floor = q.through ∧ next.balance = s.balance ∧
      (∀ c, (s.clients c).floor ≤ (next.clients c).floor) ∧
      (∀ c, (next.clients c).last = (s.clients c).last) := by
  by_cases valid : q.expected = (s.clients q.client).floor ∧
      (s.clients q.client).floor < q.through ∧ q.through ≤ (s.clients q.client).last ∧ cleared = true
  · simp [retirement, valid] at advanced
    subst next
    refine ⟨by simp [putAt], rfl, ?_, ?_⟩
    · intro c
      by_cases same : c = q.client <;> simp [putAt, same, Nat.le_of_lt valid.2.1]
    · intro c
      by_cases same : c = q.client <;> simp [putAt, same]
  · simp [retirement, valid] at advanced

/-- A trace consists only of serialized commit decisions and accepted
retirements. Failed attempts may occur without changing the state. -/
inductive Trace : State → State → Prop
  | start (s : State) : Trace s s
  | commit (earlier : Trace start s) (q : Commit) : Trace start (commit s q)
  | retire (earlier : Trace start s) (advanced : retirement s q cleared = some next) :
    Trace start next

theorem traceFloorsAndLastMonotone {s next : State} (trace : Trace s next) (c : Nat) :
    (s.clients c).floor ≤ (next.clients c).floor ∧ (s.clients c).last ≤ (next.clients c).last := by
  induction trace with
  | start => exact ⟨Nat.le_refl _, Nat.le_refl _⟩
  | commit earlier q ih =>
    exact ⟨(commitKeepsFloors _ q c).symm ▸ ih.1, Nat.le_trans ih.2 (commitLastMonotone _ q c)⟩
  | retire earlier advanced ih =>
    have preserved := retirementPreservesBalanceAndLast _ _ _ _ advanced
    exact ⟨Nat.le_trans ih.1 (preserved.2.2.1 c), (preserved.2.2.2 c).symm ▸ ih.2⟩

theorem commitKeepsSeenEntry (s : State) (q : Commit) (c n : Nat)
    (seen : n ≤ (s.clients c).last) :
    ((commit s q).clients c).saved n = (s.clients c).saved n := by
  by_cases fresh : admission s q = .fresh
  · by_cases same : c = q.client
    · subst c
      have serial := (freshRequiresChecks s q fresh).1
      have different : n ≠ q.serial := by omega
      simp [commit, fresh, publish, putAt, different]
    · simp [commit, fresh, publish, putAt, same]
  · simp [commit, fresh]

theorem retirementKeepsEntries (s next : State) (q : Retire) (cleared : Bool)
    (advanced : retirement s q cleared = some next) (c n : Nat) :
    (next.clients c).saved n = (s.clients c).saved n := by
  by_cases valid : q.expected = (s.clients q.client).floor ∧
      (s.clients q.client).floor < q.through ∧ q.through ≤ (s.clients q.client).last ∧ cleared = true
  · simp [retirement, valid] at advanced
    subst next
    by_cases same : c = q.client <;> simp [putAt, same]
  · simp [retirement, valid] at advanced

theorem traceKeepsSeenEntry {s next : State} (trace : Trace s next) (c n : Nat)
    (seen : n ≤ (s.clients c).last) :
    (next.clients c).saved n = (s.clients c).saved n := by
  induction trace with
  | start => rfl
  | commit earlier q ih =>
    have middle := Nat.le_trans seen (traceFloorsAndLastMonotone earlier c).2
    exact (commitKeepsSeenEntry _ q c n middle).trans ih
  | retire earlier advanced ih =>
    exact (retirementKeepsEntries _ _ _ _ advanced c n).trans ih

/-- An outcome remains byte-identical through other decisions as long as
its serial is above the retirement floor. -/
theorem liveReplayAfterTrace {s later : State} (trace : Trace s later)
    (q : Commit) (entry : Saved) (seen : q.serial ≤ (s.clients q.client).last)
    (stored : (s.clients q.client).saved q.serial = some entry)
    (live : (later.clients q.client).floor < q.serial)
    (digest : q.digest = entry.digest) (bytes : q.bytes = entry.bytes) :
    admission later q = .replay entry.reply ∧ commit later q = later := by
  have last := Nat.le_trans seen (traceFloorsAndLastMonotone trace q.client).2
  have preserved := traceKeepsSeenEntry trace q.client q.serial seen
  exact exactReplay later q entry live last (preserved.trans stored) digest bytes

/-- Even across intervening decisions, the admitted serial is no longer
fresh. Its retries cannot perform a second debit or any other update. -/
theorem committedSerialCannotReapply (s later : State) (q : Commit)
    (fresh : admission s q = .fresh) (trace : Trace (commit s q) later) :
    commit later q = later := by
  have current : ((commit s q).clients q.client).last = q.serial := by
    simp [commit, fresh, publish, putAt]
  have seen := (traceFloorsAndLastMonotone trace q.client).2
  rw [current] at seen
  simp [commit, seenCannotBeFresh later q seen]

theorem retiredSerialCannotReapply (s later : State) (q : Commit)
    (old : q.serial ≤ (s.clients q.client).floor) (trace : Trace s later) :
    admission later q = .retired ∧ commit later q = later := by
  have floor := (traceFloorsAndLastMonotone trace q.client).1
  have decision := retiredAdmission later q (Nat.le_trans old floor)
  exact ⟨decision, by simp [commit, decision]⟩

end RuralTransactions
