/-!
RU-04. A single exclusive keeper replay. A memo models the candidate slot of
the bounded table. A stamp abstracts the confirmed file metadata. The payload
identifier stands for bytes that pass authentication at their address. The
soundness premise also assumes a successful device read of those same bytes.
-/
namespace RuralReplayReuse

inductive Mode where
  | reread | reuse

inductive Output where
  | overBudget | badFile | readError | value (payload : Nat)
  deriving DecidableEq

structure Work where
  visits : Nat
  bytes : Nat
  deriving DecidableEq

structure Visit where
  address : Nat
  stamp : Nat
  size : Nat
  full : Bool
  opened : Bool
  confirmed : Bool
  device : Option Nat

structure Memo where
  address : Nat
  stamp : Nat
  size : Nat
  payload : Nat

def eligible (v : Visit) : Prop := v.full = true ∧ v.size ≤ 1024
instance (v : Visit) : Decidable (eligible v) := inferInstanceAs (Decidable (_ ∧ _))

def hit (v : Visit) (memo : Option Memo) : Option Nat := do
  let m ← memo
  if eligible v ∧ v.address = m.address ∧ v.stamp = m.stamp ∧ v.size = m.size
  then some m.payload else none

def choose (mode : Mode) (v : Visit) (memo : Option Memo) : Option Nat :=
  match mode with
  | .reread => v.device
  | .reuse => (hit v memo).orElse (fun _ => v.device)

def observe (v : Visit) : Option Nat → Output
  | none => .readError
  | some p => if v.confirmed = true ∧ v.address = p then .value p else .badFile

def inspect (mode : Mode) (credit : Work) (v : Visit) (memo : Option Memo) : Output × Work :=
  if credit.visits = 0 then (.overBudget, credit) else
  let opened := { credit with visits := credit.visits - 1 }
  if v.opened = false then (.badFile, opened) else
  if credit.bytes < v.size then (.overBudget, opened) else
    (observe v (choose mode v memo), { opened with bytes := credit.bytes - v.size })

def remember (v : Visit) (result : Output) : Option Memo :=
  if eligible v then
    match result with
    | .value p => some ⟨v.address, v.stamp, v.size, p⟩
    | _ => none
  else none

def Stable (v : Visit) (memo : Option Memo) : Prop :=
  ∀ p, hit v memo = some p → v.device = some p

theorem stableChoice (v : Visit) (memo : Option Memo) (stable : Stable v memo) :
    choose .reuse v memo = choose .reread v memo := by
  cases h : hit v memo with
  | none => simp [choose, h]
  | some p => simp [choose, h, stable p h]

theorem stableObservation (credit : Work) (v : Visit) (memo : Option Memo)
    (stable : Stable v memo) : inspect .reuse credit v memo = inspect .reread credit v memo := by
  simp only [inspect, stableChoice v memo stable]

def walk (mode : Mode) (credit : Work) : List (Visit × Option Memo) → List Output × Work
  | [] => ([], credit)
  | (v, memo) :: rest =>
      let step := inspect mode credit v memo
      match step.1 with
      | .value _ =>
          let tail := walk mode step.2 rest
          (step.1 :: tail.1, tail.2)
      | failure => ([failure], step.2)

theorem stableReplay (items : List (Visit × Option Memo)) (credit : Work)
    (stable : ∀ item ∈ items, Stable item.1 item.2) :
    walk .reuse credit items = walk .reread credit items := by
  induction items generalizing credit with
  | nil => rfl
  | cons first rest ih =>
    obtain ⟨v, memo⟩ := first
    have head := stableObservation credit v memo (stable (v, memo) (by simp))
    have tail (remaining) := ih remaining (fun item member => stable item (by simp [member]))
    simp only [walk, head, tail]

theorem sameWork (credit : Work) (v : Visit) (memo : Option Memo) :
    (inspect .reuse credit v memo).2 = (inspect .reread credit v memo).2 := by
  by_cases visits : credit.visits = 0
  · simp [inspect, visits]
  by_cases opened : v.opened = false
  · simp [inspect, visits, opened]
  by_cases bytes : credit.bytes < v.size <;> simp [inspect, visits, opened, bytes]

theorem changedStampRereads (v : Visit) (memo : Memo) (changed : v.stamp ≠ memo.stamp) :
    choose .reuse v (some memo) = v.device := by
  simp [choose, hit, changed]

theorem partialOrLargeRereads (v : Visit) (memo : Option Memo) (skip : ¬eligible v) :
    choose .reuse v memo = v.device := by
  cases memo <;> simp [choose, hit, skip]

theorem insufficientRefuses (mode : Mode) (credit : Work) (v : Visit) (memo : Option Memo)
    (short : credit.visits = 0 ∨ v.opened = true ∧ credit.bytes < v.size) :
    (inspect mode credit v memo).1 = .overBudget := by
  rcases short with zero | ⟨opened, bytes⟩
  · simp [inspect, zero]
  · by_cases zero : credit.visits = 0 <;> simp [inspect, zero, opened, bytes]

theorem repeatedVisitsChargeFullSize (mode : Mode) (credit : Work) (v : Visit)
    (memo : Option Memo) (opened : v.opened = true)
    (visits : 2 ≤ credit.visits) (bytes : 2 * v.size ≤ credit.bytes) :
    let first := (inspect mode credit v memo).2
    (inspect mode first v memo).2 = ⟨credit.visits - 2, credit.bytes - 2 * v.size⟩ := by
  have v0 : credit.visits ≠ 0 := by omega
  have v1 : credit.visits - 1 ≠ 0 := by omega
  have b0 : ¬credit.bytes < v.size := by omega
  have b1 : ¬credit.bytes - v.size < v.size := by omega
  simp [inspect, opened, v0, v1, b0, b1]
  congr 1 <;> omega

structure LiveView where
  selected : Nat

def finish (selected : Nat) (_ : Option Memo) : LiveView := ⟨selected⟩

def LiveView.read (_ : LiveView) (v : Visit) : Output := observe v v.device

theorem liveReaderCannotReuse (selected : Nat) (left right : Option Memo) (v : Visit) :
    finish selected left = finish selected right ∧
      (finish selected left).read v = observe v v.device := ⟨rfl, rfl⟩

/-- A confirmed first read and an unchanged stamp can coexist with a later
device error if the trusted premise on the repeat read is dropped. -/
theorem sameStampMayHideReadError :
    let first : Visit := ⟨7, 42, 4, true, true, true, some 7⟩
    let second := { first with device := none }
    let read := inspect .reread ⟨2, 8⟩ first none
    let memo := remember first read.1
    second.stamp = first.stamp ∧
      inspect .reread read.2 second memo = (.readError, ⟨0, 0⟩) ∧
      inspect .reuse read.2 second memo = (.value 7, ⟨0, 0⟩) := by decide

end RuralReplayReuse
