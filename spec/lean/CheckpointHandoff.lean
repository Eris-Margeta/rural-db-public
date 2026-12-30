/-!
The checkpoint handoff stores packed payload bytes before the authenticated
index. Each page represents at most 128 entries from the level below, with
consecutive ordinals and a single root even for an empty index. These lemmas
model the page and payload arithmetic after the seal and pages have been
validated. They assume immutable custody and do not establish authentication
of bytes, the correctness of the operating system, or successful allocation.
-/
namespace RuralCheckpointHandoff

def pages (entries : Nat) : Nat :=
  max 1 (entries / 128 + if entries % 128 = 0 then 0 else 1)

def ancestor : Nat → Nat → Nat
  | 0, index => index
  | levels + 1, index => ancestor levels index / 128

def levelEntries : Nat → Nat → Nat
  | 0, entries => entries
  | levels + 1, entries => pages (levelEntries levels entries)

def child (parent row : Nat) : Nat := parent * 128 + row

def rows (entries parent : Nat) : Nat := min 128 (entries - parent * 128)

theorem pagesLastOrdinal (entries : Nat) (nonempty : 0 < entries) :
    pages entries = (entries - 1) / 128 + 1 := by
  have split := Nat.div_add_mod entries 128
  have part := Nat.mod_lt entries (by decide : 0 < 128)
  unfold pages
  split <;> omega

theorem nextLevelCount (levels index : Nat) :
    pages (ancestor levels index + 1) = ancestor (levels + 1) index + 1 := by
  rw [pagesLastOrdinal _ (by omega), ancestor]
  simp

theorem levelCounts (levels entries : Nat) (nonempty : 0 < entries) :
    levelEntries levels entries = ancestor levels (entries - 1) + 1 := by
  induction levels with
  | zero => simp [levelEntries, ancestor]; omega
  | succ levels ih => rw [levelEntries, ih, nextLevelCount]

theorem ancestorByCapacity (levels index : Nat) :
    ancestor levels index = index / 128 ^ levels := by
  induction levels with
  | zero => simp [ancestor]
  | succ levels ih => rw [ancestor, ih, Nat.div_div_eq_div_mul, Nat.pow_succ]

theorem capacityExact (levels index parents : Nat) :
    ancestor levels index < parents ↔ index < parents * 128 ^ levels := by
  rw [ancestorByCapacity, Nat.div_lt_iff_lt_mul (Nat.pow_pos (by decide : 0 < 128))]

theorem rootWhenCapacityFits (levels entries : Nat) (nonempty : 0 < entries) :
    levelEntries levels entries = 1 ↔ entries ≤ 128 ^ levels := by
  rw [levelCounts _ _ nonempty]
  have covered := capacityExact levels (entries - 1) 1
  rw [Nat.one_mul] at covered
  omega

theorem rootWithinTenLevels (entries : Nat) (fits : entries < 2 ^ 64) :
    ancestor 10 (entries - 1) = 0 := by
  have enough : 2 ^ 64 ≤ 1 * 128 ^ 10 := by decide
  have covered : entries - 1 < 1 * 128 ^ 10 := by omega
  have atRoot := (capacityExact 10 (entries - 1) 1).2 covered
  omega

theorem rootLevelCount (entries : Nat) (fits : entries < 2 ^ 64) :
    levelEntries 10 entries = 1 := by
  cases entries with
  | zero => decide
  | succ entries => rw [levelCounts _ _ (by omega), rootWithinTenLevels _ fits]

theorem emptyRoot : pages 0 = 1 ∧ rows 0 0 = 0 := by decide

theorem childInLevel (entries parent row : Nat) :
    row < rows entries parent ↔ row < 128 ∧ child parent row < entries := by
  simp only [rows, child, Nat.lt_min]
  omega

theorem childCoordinates (parent row : Nat) (within : row < 128) :
    (child parent row) / 128 = parent ∧ (child parent row) % 128 = row := by
  rw [child, Nat.mul_comm parent 128, Nat.mul_add_div (by decide : 0 < 128),
    Nat.mul_add_mod, Nat.div_eq_of_lt within, Nat.mod_eq_of_lt within, Nat.add_zero]
  exact ⟨rfl, rfl⟩

theorem eachEntryHasUniqueRow (entries index : Nat) (present : index < entries) :
    ∃ parent row, parent < pages entries ∧ row < rows entries parent ∧
      child parent row = index ∧
      ∀ p r, r < rows entries p → child p r = index → p = parent ∧ r = row := by
  have decomposed : child (index / 128) (index % 128) = index := Nat.div_add_mod' _ _
  have within : index % 128 < 128 := Nat.mod_lt _ (by decide)
  refine ⟨index / 128, index % 128, ?_, ?_, decomposed, ?_⟩
  · rw [pagesLastOrdinal entries (by omega)]
    omega
  · apply (childInLevel _ _ _).2
    exact ⟨within, by rwa [decomposed]⟩
  · intro p r valid same
    have bound := ((childInLevel _ _ _).1 valid).1
    have coordinates := childCoordinates p r bound
    rw [same] at coordinates
    exact ⟨coordinates.1.symm, coordinates.2.symm⟩

structure Range where
  start : Nat
  length : Nat

def validRange (capacity : Nat) (requested : Range) : Prop :=
  requested.start ≤ capacity ∧ requested.length ≤ capacity - requested.start

theorem readStaysInPayload (bytes : Nat) (object requested : Range)
    (location : validRange bytes object) (inside : validRange object.length requested) :
    validRange bytes ⟨object.start + requested.start, requested.length⟩ := by
  simp only [validRange] at *
  omega

theorem scanChunkStaysInPayload (bytes cursor : Nat) (object : Range)
    (location : validRange bytes object) (pending : cursor < object.length) :
    let n := min (64 * 1024) (object.length - cursor)
    0 < n ∧ n ≤ 64 * 1024 ∧ validRange bytes ⟨object.start + cursor, n⟩ := by
  have left : 0 < object.length - cursor := by omega
  have nonempty : 0 < min (64 * 1024) (object.length - cursor) :=
    Nat.lt_min.mpr ⟨by decide, left⟩
  have within : validRange object.length ⟨cursor, min (64 * 1024) (object.length - cursor)⟩ :=
    ⟨Nat.le_of_lt pending, Nat.min_le_right _ _⟩
  exact ⟨nonempty, Nat.min_le_left _ _, readStaysInPayload _ _ _ location within⟩

theorem scanCopyWithinBuffers (chunk request : Range)
    (overlap : max chunk.start request.start <
      min (chunk.start + chunk.length) (request.start + request.length)) :
    let lo := max chunk.start request.start
    let hi := min (chunk.start + chunk.length) (request.start + request.length)
    lo - chunk.start < hi - chunk.start ∧ hi - chunk.start ≤ chunk.length ∧
      lo - request.start < hi - request.start ∧ hi - request.start ≤ request.length ∧
      (hi - chunk.start) - (lo - chunk.start) = (hi - request.start) - (lo - request.start) := by
  have a := Nat.le_max_left chunk.start request.start
  have b := Nat.le_max_right chunk.start request.start
  have c := Nat.min_le_left (chunk.start + chunk.length) (request.start + request.length)
  have d := Nat.min_le_right (chunk.start + chunk.length) (request.start + request.length)
  dsimp
  omega

-- Only an authenticated miss permits primary, while validation or a
-- subsequent retained payload read can return an error to the caller.
def readWithPrimary {Err Loc Blob : Type} (lookup : Except Err (Option Loc))
    (retained : Loc → Except Err Blob) (primary : Unit → Except Err Blob) : Except Err Blob :=
  lookup.bind (fun found => match found with
    | none => primary ()
    | some loc => retained loc)

theorem rejectLookup {Err Loc Blob : Type} (fault : Err)
    (retained : Loc → Except Err Blob) (primary : Unit → Except Err Blob) :
    readWithPrimary (.error fault) retained primary = .error fault := by rfl

theorem rejectPayload {Err Loc Blob : Type} (loc : Loc) (fault : Err)
    (retained : Loc → Except Err Blob) (primary : Unit → Except Err Blob)
    (failed : retained loc = .error fault) :
    readWithPrimary (.ok (some loc)) retained primary = .error fault := by
  exact failed

-- During full offline replay, `requests` is the address trace supplied by
-- semantic validation. The authenticated, ordered unique index supplies one
-- key per ordinal and resolves precisely that key to the ordinal. Payload
-- reads and the rest of semantic validation must also succeed independently.
def retainedTrace {entries : Nat} (lookup : Nat → Option (Fin entries)) :
    List Nat → Option (List (Fin entries))
  | [] => some []
  | address :: rest => do
      let ordinal ← lookup address
      let visited ← retainedTrace lookup rest
      pure (ordinal :: visited)

-- Membership models setting a bit. Counting scans the ordinal space, so a
-- repeated ordinal contributes at most one even when the trace repeats it.
def markedCount {entries : Nat} (visited : List (Fin entries)) : Nat :=
  (List.finRange entries).countP visited.contains

private theorem allOrdinalsMarked {entries : Nat} (visited : List (Fin entries)) :
    markedCount visited = entries ↔ ∀ ordinal, ordinal ∈ visited := by
  simpa [markedCount, List.finRange, List.mem_ofFn, List.contains_iff_mem] using
    (List.countP_eq_length (p := visited.contains) (l := List.finRange entries))

private theorem ordinalReached {entries : Nat} (key : Fin entries → Nat)
    (lookup : Nat → Option (Fin entries))
    (indexed : ∀ address ordinal, lookup address = some ordinal ↔ key ordinal = address)
    {requests : List Nat} {visited : List (Fin entries)}
    (replayed : retainedTrace lookup requests = some visited) (ordinal : Fin entries) :
    ordinal ∈ visited ↔ key ordinal ∈ requests := by
  induction requests generalizing visited with
  | nil =>
    simp [retainedTrace] at replayed
    subst visited
    simp
  | cons address rest ih =>
    cases found : lookup address with
    | none => simp [retainedTrace, found] at replayed
    | some first =>
      cases followed : retainedTrace lookup rest with
      | none => simp [retainedTrace, found, followed] at replayed
      | some remaining =>
        simp [retainedTrace, found, followed] at replayed
        subst visited
        have same : ordinal = first ↔ key ordinal = address := by
          rw [← indexed, found, Option.some.injEq, eq_comm]
        simp only [List.mem_cons, same, ih followed]

-- A required key absent from custody fails the offline replay.
theorem missingRetainedKey {entries : Nat} (lookup : Nat → Option (Fin entries))
    {address : Nat} {requests : List Nat} (required : address ∈ requests)
    (missing : lookup address = none) : retainedTrace lookup requests = none := by
  induction requests with
  | nil => simp at required
  | cons first rest ih =>
    rcases List.mem_cons.mp required with equal | later
    · subst first
      simp [retainedTrace, missing]
    · rw [retainedTrace, ih later]
      cases lookup first <;> rfl

theorem looseHitCannotCompleteReplay {entries : Nat} {Err Blob : Type}
    (lookup : Nat → Option (Fin entries)) (retained : Fin entries → Except Err Blob)
    (loose : Unit → Except Err Blob) {address : Nat} {requests : List Nat} {blob : Blob}
    (required : address ∈ requests) (missing : lookup address = none)
    (available : loose () = .ok blob) :
    readWithPrimary (.ok (lookup address)) retained loose = .ok blob ∧
      retainedTrace lookup requests = none := by
  refine ⟨?_, missingRetainedKey lookup required missing⟩
  rw [missing]
  exact available

theorem indexedReplayExactSet {entries : Nat} (key : Fin entries → Nat)
    (lookup : Nat → Option (Fin entries))
    (indexed : ∀ address ordinal, lookup address = some ordinal ↔ key ordinal = address)
    {requests : List Nat} {visited : List (Fin entries)}
    (replayed : retainedTrace lookup requests = some visited) :
    markedCount visited = entries ↔
      ∀ address, address ∈ requests ↔ ∃ ordinal, key ordinal = address := by
  rw [allOrdinalsMarked]
  constructor
  · intro complete address
    constructor
    · intro required
      cases found : lookup address with
      | none =>
        rw [missingRetainedKey lookup required found] at replayed
        contradiction
      | some ordinal => exact ⟨ordinal, (indexed _ _).mp found⟩
    · rintro ⟨ordinal, rfl⟩
      exact (ordinalReached key lookup indexed replayed ordinal).mp (complete ordinal)
  · intro exactSet ordinal
    apply (ordinalReached key lookup indexed replayed ordinal).mpr
    exact (exactSet (key ordinal)).mpr ⟨ordinal, rfl⟩

-- Both records are in custody, but replay visits record 0 twice and never
-- requests record 1. Counting visits accepts the extra record in this case.
theorem repeatedVisitsDoNotCoverExtra :
    let lookup (address : Nat) : Option (Fin 2) :=
      if address = 10 then some 0 else if address = 20 then some 1 else none
    let requests := [10, 10]
    lookup 20 = some 1 ∧ requests.length = 2 ∧ retainedTrace lookup requests = some [0, 0] ∧
      markedCount ([0, 0] : List (Fin 2)) < 2 := by decide

end RuralCheckpointHandoff
