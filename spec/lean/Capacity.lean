/-!
Logical admission for the optional single-home capacity provider in
`transaction_space.zig` and `transaction_commit.zig`.

Each dimension is a natural-number cost with a checked u64 boundary. The
model uses ceiling division for the file-size rounding of a valid allocation
unit. The shard count comes from the planner. A verified cut decides whether
reopen uses previous or successor debt. Retained orphan writes can still
consume capacity after a failure, up to the estimated write cost.

The host must independently establish available capacity and price all
obligations and metadata overhead. These proofs do not establish physical
reservations, filesystem behavior, or refinement of the Zig bit mask.
-/
namespace RuralCapacity

inductive Dimension
  | allocationBytes | files | directories

structure Cost where
  allocationBytes : Nat
  files : Nat
  directories : Nat
  deriving DecidableEq

def amount (c : Cost) : Dimension → Nat
  | .allocationBytes => c.allocationBytes
  | .files => c.files
  | .directories => c.directories

def zero : Cost := ⟨0, 0, 0⟩

def add (a b : Cost) : Cost :=
  ⟨a.allocationBytes + b.allocationBytes, a.files + b.files, a.directories + b.directories⟩

def multiply (a : Cost) (n : Nat) : Cost :=
  ⟨a.allocationBytes * n, a.files * n, a.directories * n⟩

def maxima (a b : Cost) : Cost :=
  ⟨max a.allocationBytes b.allocationBytes, max a.files b.files, max a.directories b.directories⟩

def Fits (a available : Cost) : Prop :=
  a.allocationBytes ≤ available.allocationBytes ∧ a.files ≤ available.files ∧
    a.directories ≤ available.directories

instance fitsDecidable (a available : Cost) : Decidable (Fits a available) :=
  inferInstanceAs (Decidable (_ ∧ _ ∧ _))

theorem fitsByDimension (a available : Cost) :
    Fits a available ↔ ∀ d, amount a d ≤ amount available d := by
  constructor
  · intro fits d
    cases d
    · exact fits.1
    · exact fits.2.1
    · exact fits.2.2
  · intro fits
    exact ⟨fits .allocationBytes, fits .files, fits .directories⟩

def wordMax : Nat := 2 ^ 64 - 1

def wordBound : Cost := ⟨wordMax, wordMax, wordMax⟩

def checked (c : Cost) : Option Cost :=
  if Fits c wordBound then some c else none

def checkedAdd (a b : Cost) : Option Cost := checked (add a b)

def checkedMultiply (a : Cost) (n : Nat) : Option Cost :=
  if n ≤ wordMax then checked (multiply a n) else none

theorem checkedExact :
    checked c = some result ↔ c = result ∧ Fits c wordBound := by
  unfold checked
  split <;> rename_i h <;> simp [h]

theorem checkedAddNeverWraps (ok : checkedAdd a b = some result) :
    result = add a b ∧ Fits result wordBound := by
  obtain ⟨rfl, fits⟩ := checkedExact.mp ok
  exact ⟨rfl, fits⟩

theorem checkedAddRejectsOverflow (d : Dimension)
    (overflow : amount wordBound d < amount (add a b) d) : checkedAdd a b = none := by
  unfold checkedAdd checked
  refine if_neg ?_
  intro fits
  exact Nat.not_lt_of_ge ((fitsByDimension _ _).mp fits d) overflow

theorem checkedMultiplyNeverWraps (ok : checkedMultiply a n = some result) :
    n ≤ wordMax ∧ result = multiply a n ∧ Fits result wordBound := by
  by_cases count : n ≤ wordMax
  · rw [checkedMultiply, if_pos count] at ok
    obtain ⟨rfl, fits⟩ := checkedExact.mp ok
    exact ⟨count, rfl, fits⟩
  · simp [checkedMultiply, count] at ok

theorem countCastRejectsEvenZeroCost (n : Nat) (tooLarge : wordMax < n) :
    checkedMultiply zero n = none := by
  simp [checkedMultiply, Nat.not_le.mpr tooLarge]

structure Debt where
  grants : Nat
  intents : Nat
  unboundParts : Nat
  readerPins : Nat

structure Floors where
  recovery : Cost
  grant : Cost
  intent : Cost
  part : Cost
  pin : Cost

def reserve (f : Floors) (d : Debt) : Option Cost := do
  let withGrants ← checkedAdd f.recovery (← checkedMultiply f.grant d.grants)
  let withIntents ← checkedAdd withGrants (← checkedMultiply f.intent d.intents)
  let withParts ← checkedAdd withIntents (← checkedMultiply f.part d.unboundParts)
  checkedAdd withParts (← checkedMultiply f.pin d.readerPins)

theorem reserveIsExact (ok : reserve f d = some floor) :
    floor = add (add (add (add f.recovery (multiply f.grant d.grants))
      (multiply f.intent d.intents)) (multiply f.part d.unboundParts))
      (multiply f.pin d.readerPins) ∧ Fits floor wordBound := by
  simp only [reserve, bind, Option.bind_eq_some_iff] at ok
  obtain ⟨grant, hGrant, withGrants, hWithGrants, intent, hIntent, withIntents,
    hWithIntents, part, hPart, withParts, hWithParts, pin, hPin, hResult⟩ := ok
  obtain ⟨exactCost, fit⟩ := checkedAddNeverWraps hResult
  refine ⟨?_, fit⟩
  simpa only [(checkedAddNeverWraps hWithParts).1, (checkedAddNeverWraps hWithIntents).1,
    (checkedAddNeverWraps hWithGrants).1, (checkedMultiplyNeverWraps hGrant).2.1,
    (checkedMultiplyNeverWraps hIntent).2.1, (checkedMultiplyNeverWraps hPart).2.1,
    (checkedMultiplyNeverWraps hPin).2.1] using exactCost

structure Proposal where
  writes : Cost
  before : Debt
  after : Debt

def required (f : Floors) (p : Proposal) : Option Cost := do
  let old ← reserve f p.before
  let next ← reserve f p.after
  checkedAdd p.writes (maxima old next)

theorem requiredIncludesWritesAndBothFloors (ok : required f p = some total) :
    ∃ old next, reserve f p.before = some old ∧ reserve f p.after = some next ∧
      total = add p.writes (maxima old next) ∧ Fits total wordBound := by
  cases hOld : reserve f p.before with
  | none => simp [required, hOld] at ok
  | some old =>
    cases hNext : reserve f p.after with
    | none => simp [required, hOld, hNext] at ok
    | some next =>
      simp [required, hOld, hNext] at ok
      exact ⟨old, next, rfl, rfl, checkedAddNeverWraps ok⟩

def remaining (available written : Cost) : Cost :=
  ⟨available.allocationBytes - written.allocationBytes,
    available.files - written.files, available.directories - written.directories⟩

theorem reservedAfterObservedWrites (est old next observed available : Cost)
    (bounded : Fits observed est) (admitted : Fits (add est (maxima old next)) available) :
    Fits old (remaining available observed) ∧ Fits next (remaining available observed) := by
  simp [Fits, add, maxima, remaining] at bounded admitted ⊢
  obtain ⟨writtenBytes, writtenFiles, writtenDirs⟩ := bounded
  obtain ⟨availableBytes, availableFiles, availableDirs⟩ := admitted
  exact ⟨⟨by omega, by omega, by omega⟩, ⟨by omega, by omega, by omega⟩⟩

inductive Selection
  | predecessor | successor

def selectedDebt (p : Proposal) : Selection → Debt
  | .predecessor => p.before
  | .successor => p.after

/-- An unsuccessful write can have left orphans. Either verified cut keeps
its own debt priced with the same floors, even after charging those writes. -/
theorem conservativeReopen (ok : required f p = some total) (admitted : Fits total available)
    (observed : Fits written p.writes) (cut : Selection) :
    ∃ floor, reserve f (selectedDebt p cut) = some floor ∧
      Fits floor (remaining available written) := by
  obtain ⟨old, next, oldCost, nextCost, rfl, _⟩ := requiredIncludesWritesAndBothFloors ok
  have covers := reservedAfterObservedWrites _ old next _ _ observed admitted
  cases cut
  · exact ⟨old, oldCost, covers.1⟩
  · exact ⟨next, nextCost, covers.2⟩

theorem reopenPricesOnlySelectedDebt (cut : Selection)
    (priced : reserve f (selectedDebt p cut) = some floor) :
    required f ⟨zero, selectedDebt p cut, selectedDebt p cut⟩ = some floor := by
  have fit := (reserveIsExact priced).2
  have noWrite : add zero (maxima floor floor) = floor := by
    cases floor
    simp [add, zero, maxima]
  simpa [required, priced, checkedAdd, noWrite] using
    (checkedExact.mpr ⟨rfl, fit⟩ : checked floor = some floor)

theorem oneShortDimensionRefuses (d : Dimension)
    (short : amount available d < amount total d) : ¬ Fits total available := by
  intro fits
  exact Nat.not_lt_of_ge ((fitsByDimension _ _).mp fits d) short

def rounded (unit len : Nat) : Nat :=
  unit * ((len + (unit - 1)) / unit)

theorem roundingCoversLength (unit len : Nat) (positive : 0 < unit) :
    len ≤ rounded unit len ∧ rounded unit len < len + unit := by
  have remainder := Nat.mod_lt (len + (unit - 1)) positive
  have split := Nat.mod_add_div (len + (unit - 1)) unit
  unfold rounded
  omega

def checkedRounded (unit len : Nat) : Option Nat :=
  if 0 < unit ∧ len + (unit - 1) ≤ wordMax then some (rounded unit len) else none

theorem roundingRefusesOverflow (overflow : wordMax < len + (unit - 1)) :
    checkedRounded unit len = none := by
  simp [checkedRounded, Nat.not_le.mpr overflow]

theorem roundedResultWithinWord (ok : checkedRounded unit len = some cost) :
    len ≤ cost ∧ cost ≤ wordMax := by
  unfold checkedRounded at ok
  split at ok
  next h =>
    obtain rfl := Option.some.inj ok
    have remainder := Nat.mod_add_div (len + (unit - 1)) unit
    exact ⟨(roundingCoversLength unit len h.1).1, by unfold rounded; omega⟩
  next => simp at ok

theorem emptyFileAllocatesNoDataBlocks (unit : Nat) (positive : 0 < unit) :
    rounded unit 0 = 0 := by
  have small : unit - 1 < unit := by omega
  simp [rounded, Nat.div_eq_of_lt small]

def perFileBytes (unit : Nat) : List Nat → Nat
  | [] => 0
  | len :: rest => rounded unit len + perFileBytes unit rest

def estimate (unit : Nat) (lengths : List Nat) (shards : Nat) : Cost :=
  ⟨perFileBytes unit lengths, lengths.length, shards⟩

theorem estimateCoversEachFileAndAllPayload (unit : Nat) (positive : 0 < unit)
    (lengths : List Nat) (shards : Nat) :
    lengths.sum ≤ (estimate unit lengths shards).allocationBytes ∧
      (estimate unit lengths shards).files = lengths.length := by
  refine ⟨?_, rfl⟩
  change lengths.sum ≤ perFileBytes unit lengths
  induction lengths with
  | nil => exact Nat.le_refl _
  | cons len rest ih =>
    exact Nat.add_le_add (roundingCoversLength unit len positive).1 ih

theorem twoSmallFilesRoundSeparately (unit : Nat) (block : 2 ≤ unit) :
    (estimate unit [1, 1] 1).allocationBytes = 2 * unit ∧
      rounded unit 2 = unit := by
  have positive : 0 < unit := by omega
  have one : 1 + (unit - 1) = unit := by omega
  have two : 2 + (unit - 1) = unit + 1 := by omega
  have quotient : (unit + 1) / unit = 1 := by
    apply Nat.div_eq_of_lt_le _ _ <;> omega
  simp [estimate, perFileBytes, rounded, one, two, Nat.div_self positive, quotient]
  omega

abbrev RequestBytes := List UInt8

/-- The caller previously checked scope, enrollment and the saved serial.
Exact replay returns the prior outcome without obtaining new write capacity. -/
def charge (authorized : Bool) (saved : Option RequestBytes) (request : RequestBytes)
    (f : Floors) (p : Proposal) (available : Cost) : Option Cost :=
  if !authorized then none else
    match saved with
    | some bytes => if bytes = request then some zero else none
    | none => do
      let budget ← required f p
      if Fits budget available then some budget else none

theorem exactRetryHasNoNewCharge (request : RequestBytes) :
    charge true (some request) request f p available = some zero := by
  simp [charge]

theorem differentBytesAtSavedSerialRefuse (different : prior ≠ request) :
    charge true (some prior) request f p available = none := by
  simp [charge, different]

theorem freshRequestWithOneShortDimensionRefuses (d : Dimension)
    (priced : required f p = some total) (short : amount available d < amount total d) :
    charge true none request f p available = none := by
  simp [charge, priced, oneShortDimensionRefuses d short]

end RuralCapacity
