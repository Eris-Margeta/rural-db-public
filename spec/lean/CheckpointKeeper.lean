/-!
RU-04. The state parameter represents the entire verified cut, including
retirement floors and obligations. The decision function checks the linked
predecessor and can refuse a step. Certification requires complete replay
using only the retained closure. A warm open uses the same decision function
on the selected suffix. The lemmas assume authenticated objects, a fixed
policy, stable custody and a valid decomposition of the selected history.
-/
namespace RuralCheckpoint

variable {State Entry Key Blob : Type}

def replay (step : State → Entry → Option State) (initial : State) :
    List Entry → Option State
  | [] => some initial
  | item :: rest => (step initial item).bind (fun s => replay step s rest)

theorem splitReplay (step : State → Entry → Option State)
    (base tail : List Entry) (initial : State) :
    replay step initial (base ++ tail) =
      (replay step initial base).bind (fun s => replay step s tail) := by
  induction base generalizing initial with
  | nil => rfl
  | cons first rest ih =>
    simp only [List.cons_append, replay]
    cases step initial first with
    | none => rfl
    | some next => exact ih next

theorem sameResult (step : State → Entry → Option State)
    (base tail : List Entry) (initial certified : State)
    (validated : replay step initial base = some certified) :
    replay step certified tail = replay step initial (base ++ tail) := by
  rw [splitReplay, validated]
  rfl

theorem rejectBadTail (step : State → Entry → Option State)
    (base tail : List Entry) (initial certified : State)
    (validated : replay step initial base = some certified)
    (bad : replay step certified tail = none) :
    replay step initial (base ++ tail) = none := by
  rw [← sameResult step base tail initial certified validated]
  exact bad

theorem uniqueBase (step : State → Entry → Option State)
    (base : List Entry) (initial left right : State)
    (first : replay step initial base = some left)
    (second : replay step initial base = some right) : left = right := by
  exact Option.some.inj (first.symm.trans second)

def overlay (kept disk : Key → Option Blob) (key : Key) : Option Blob :=
  match kept key with
  | some value => some value
  | none => disk key

theorem retainedAvailable (kept disk : Key → Option Blob) (key : Key)
    (value : Blob) (held : kept key = some value) :
    overlay kept disk key = some value := by
  simp [overlay, held]

theorem missingUncovered (kept disk : Key → Option Blob) (key : Key)
    (absent : kept key = none) (missing : disk key = none) :
    overlay kept disk key = none := by
  simp [overlay, absent, missing]

structure Cost where
  visits : Nat
  bytes : Nat

def fits (used limit : Cost) : Prop :=
  used.visits ≤ limit.visits ∧ used.bytes ≤ limit.bytes

def charge (available work : Cost) : Option Cost :=
  if work.visits ≤ available.visits ∧ work.bytes ≤ available.bytes then
    some ⟨available.visits - work.visits, available.bytes - work.bytes⟩
  else none

theorem chargedWithin (available work left : Cost) (ok : charge available work = some left) :
    fits work available ∧
    left.visits + work.visits = available.visits ∧ left.bytes + work.bytes = available.bytes := by
  unfold charge at ok
  split at ok
  · rename_i h
    cases ok
    exact ⟨h, Nat.sub_add_cancel h.1, Nat.sub_add_cancel h.2⟩
  · contradiction

theorem prefixAndScansFit (available replayCost scans left final : Cost)
    (tail : charge available replayCost = some left)
    (obligations : charge left scans = some final) :
    fits ⟨replayCost.visits + scans.visits, replayCost.bytes + scans.bytes⟩ available := by
  obtain ⟨_, visits, bytes⟩ := chargedWithin _ _ _ tail
  obtain ⟨⟨a,b⟩, _⟩ := chargedWithin _ _ _ obligations
  simp only [fits]
  constructor
  · omega
  · omega

theorem freshWithin (base selected horizon : Nat) (ordered : base ≤ selected)
    (fresh : selected - base < horizon) :
    selected + 1 ≤ base + horizon := by
  omega

theorem refuseAtHorizon (base horizon : Nat) :
    ¬ ((base + horizon) - base < horizon) := by
  omega

end RuralCheckpoint
