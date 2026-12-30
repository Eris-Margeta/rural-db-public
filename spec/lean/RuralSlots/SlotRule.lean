/-
L-01 — the fsck COMMIT slot rule (RS-01) and its agreement with the kernel.

Code it models:
* kernel `grove_commit.zig select()`: undecodable, oversize, special or foreign-identity slots are
  skipped; equal valid generations are `Corrupt`; a present pair with no valid slot is `Corrupt`;
  otherwise the higher generation wins.
* fsck `grove_fsck.zig inspectSlots` + the selection annotation: an empty or all-zero slot is
  "torn"; any other undecodable / foreign / special slot is "invalid"; verdict
  `corruption` if invalid, or torn without a valid sibling, or `select()` fails / returns none
  ("no valid COMMIT slot"); `unacknowledged` if torn beside a valid slot; else clean.

Slot abstraction: `torn` = empty or all-zero bytes; `foreign g` = decodes, wrong store/node;
`garbage` = undecodable non-zero bytes or not a regular single-link file of at most 247 bytes.
-/
namespace RuralSlots

inductive Slot where
  | absent
  | torn
  | valid (gen : Nat)
  | foreign (gen : Nat)
  | garbage
  deriving DecidableEq, Repr

inductive Sel where
  | corrupt
  | none
  | sel (gen : Nat)
  deriving DecidableEq, Repr

inductive Verdict where
  | clean
  | unacknowledged
  | corruption
  deriving DecidableEq, Repr

def Slot.isValid : Slot → Bool
  | .valid _ => true
  | _ => false

def Slot.isTorn : Slot → Bool
  | .torn => true
  | _ => false

def Slot.isInvalid : Slot → Bool
  | .foreign _ => true
  | .garbage => true
  | _ => false

def Slot.present : Slot → Bool
  | .absent => false
  | _ => true

/-- Kernel slot selection (`select()`), for the pair (COMMIT.A, COMMIT.B). -/
def select : Slot → Slot → Sel
  | .valid g, .valid h => if g = h then .corrupt else .sel (max g h)
  | .valid g, _ => .sel g
  | _, .valid h => .sel h
  | a, b => if a.present || b.present then .corrupt else .none

/-- fsck verdict for one node's slot pair. -/
def fsck (a b : Slot) : Verdict :=
  let torn := a.isTorn || b.isTorn
  let invalid := a.isInvalid || b.isInvalid
  let valid := a.isValid || b.isValid
  if invalid || (torn && !valid) then .corruption
  else
    match select a b with
    | .corrupt => .corruption
    | .none => .corruption
    | .sel _ => if torn then .unacknowledged else .clean

/-! ## The RS-01 slot rule, as stated in design note RS-01 -/

/-- Empty or zero-filled slot beside a valid sibling → `unacknowledged` (both orders). -/
theorem rs01_torn_beside_valid (g : Nat) :
    fsck .torn (.valid g) = .unacknowledged ∧ fsck (.valid g) .torn = .unacknowledged := by
  simp [fsck, select, Slot.isTorn, Slot.isInvalid, Slot.isValid]

/-- Empty or zero-filled slot with no valid sibling → `corruption`. -/
theorem rs01_torn_without_valid (o : Slot) (h : o.isValid = false) :
    fsck .torn o = .corruption ∧ fsck o .torn = .corruption := by
  cases o <;> simp_all [fsck, Slot.isTorn, Slot.isInvalid, Slot.isValid]

/-- Garbage (any non-zero undecodable content) beside a valid slot → `corruption`. -/
theorem rs01_garbage_beside_valid (g : Nat) :
    fsck .garbage (.valid g) = .corruption ∧ fsck (.valid g) .garbage = .corruption := by
  simp [fsck, Slot.isInvalid]

/-! ## Kernel/fsck agreement -/

theorem select_comm (a b : Slot) : select a b = select b a := by
  cases a <;> cases b <;> simp [select, Slot.present, Nat.max_comm, eq_comm]

theorem fsck_comm (a b : Slot) : fsck a b = fsck b a := by
  unfold fsck
  rw [select_comm a b]
  cases a <;> cases b <;> simp [Slot.isTorn, Slot.isInvalid, Slot.isValid]

/-- Soundness: whenever fsck does not say `corruption`, the kernel opens the node, i.e. fsck is
never more lenient than the kernel. -/
theorem fsck_ok_implies_kernel_opens (a b : Slot) (h : fsck a b ≠ .corruption) :
    ∃ g, select a b = .sel g := by
  cases hs : select a b with
  | sel g => exact ⟨g, rfl⟩
  | corrupt => exact absurd (by simp [fsck, hs]) h
  | none => exact absurd (by simp [fsck, hs]) h

/-- `unacknowledged` exactly characterises "one torn slot beside a valid one". -/
theorem unack_iff (a b : Slot) :
    fsck a b = .unacknowledged ↔
      (∃ g, (a = .torn ∧ b = .valid g) ∨ (a = .valid g ∧ b = .torn)) := by
  constructor
  · intro h
    cases a <;> cases b <;> simp_all [fsck, select, Slot.isTorn, Slot.isInvalid, Slot.isValid,
      Slot.present] <;> (try split at h) <;> simp_all
  · rintro ⟨g, (⟨rfl, rfl⟩ | ⟨rfl, rfl⟩)⟩ <;>
      simp [fsck, select, Slot.isTorn, Slot.isInvalid, Slot.isValid]

/-! ## Crash safety of one steady-state publication

The writer holds generation `g` in the current slot and overwrites the OTHER slot (old content
`old`: absent on the first B write, a torn leftover, or an older generation) with `valid (g+1)`,
in place and without truncation (`openSlot`). Under the RS-01 crash model a ≤247-byte slot is
one sector, so after a cut the target holds the old content, the new content, a zero-filled
extension (only if it was empty/absent before) or, for a create that never reached its directory
sync, nothing. -/

def Image (old new t : Slot) : Prop :=
  t = old ∨ t = new ∨ (t = .torn ∧ (old = .absent ∨ old = .torn)) ∨ (t = .absent ∧ old = .absent)

def StaleOk (g : Nat) (old : Slot) : Prop :=
  old = .absent ∨ old = .torn ∨ ∃ h, h < g ∧ old = .valid h

/-- Every crash image of a steady publication opens at generation ≥ g (nothing acknowledged is
lost) and fsck never reports `corruption` on it (PL-1 + PL-4 for the slot pair). -/
theorem steady_publication_crash_safe (g : Nat) (old t : Slot)
    (hold : StaleOk g old) (ht : Image old (.valid (g + 1)) t) :
    (∃ k, g ≤ k ∧ select t (.valid g) = .sel k) ∧ fsck t (.valid g) ≠ .corruption := by
  rcases ht with rfl | rfl | ⟨rfl, _⟩ | ⟨rfl, _⟩
  · rcases hold with rfl | rfl | ⟨h, hlt, rfl⟩
    · exact ⟨⟨g, Nat.le_refl g, rfl⟩, by simp [fsck, select, Slot.isTorn, Slot.isInvalid, Slot.isValid]⟩
    · exact ⟨⟨g, Nat.le_refl g, rfl⟩, by simp [fsck, select, Slot.isTorn, Slot.isInvalid, Slot.isValid]⟩
    · have hne : h ≠ g := Nat.ne_of_lt hlt
      refine ⟨⟨g, Nat.le_refl g, ?_⟩, ?_⟩
      · simp [select, hne, Nat.max_eq_right (Nat.le_of_lt hlt)]
      · simp [fsck, select, hne, Slot.isTorn, Slot.isInvalid, Slot.isValid]
  · have hne : g + 1 ≠ g := Nat.succ_ne_self g
    refine ⟨⟨g + 1, Nat.le_succ g, ?_⟩, ?_⟩
    · simp [select, Nat.max_eq_left (Nat.le_succ g)]
    · simp [fsck, select, Slot.isTorn, Slot.isInvalid, Slot.isValid]
  · exact ⟨⟨g, Nat.le_refl g, rfl⟩, by simp [fsck, select, Slot.isTorn, Slot.isInvalid, Slot.isValid]⟩
  · exact ⟨⟨g, Nat.le_refl g, rfl⟩, by simp [fsck, select, Slot.isTorn, Slot.isInvalid, Slot.isValid]⟩

/-- After a completed publication the new generation is selected (acknowledged ⇒ recovered). -/
theorem completed_publication_selected (g : Nat) :
    select (.valid (g + 1)) (.valid g) = .sel (g + 1) := by
  simp [select, Nat.max_eq_left (Nat.le_succ g)]

/-! ## H-03 (spec/README.md): the rule depends on sector atomicity

If a torn overwrite could mix old and new bytes (sub-sector tearing), the target becomes
`garbage`. The kernel still recovers from the sibling, but fsck reports `corruption`, so the
steady-publication theorem above needs the one-sector image set. -/

theorem fsck_mixed_beside_valid_is_corrupt (g : Nat) :
    fsck .garbage (.valid g) = .corruption := (rs01_garbage_beside_valid g).1

theorem kernel_recovers_mixed_beside_valid (g : Nat) :
    select .garbage (.valid g) = .sel g := rfl

/-- Stated as the failure of the extended image set: there is a sub-sector image on which
the PL-4 conclusion is false. -/
theorem sub_sector_breaks_pl4 :
    ∃ g old t, StaleOk g old ∧ (t = .garbage) ∧ fsck t (.valid g) = .corruption ∧
      select t (.valid g) = .sel g :=
  ⟨1, .valid 0, .garbage, Or.inr (Or.inr ⟨0, Nat.zero_lt_one, rfl⟩), rfl, rfl, rfl⟩

/-! ## H-03 closed by a documented, open-checked requirement

`docs/c-interface.md` "Slot-write sector atomicity": a slot write (at most 247 bytes at
offset 0, so one logical block; the block size is checked at writer open by
`grove_commit.zig requireSlotSector`) leaves the old or the new bytes, never a mix. `SectorAtomic`
states that requirement on crash images. Under it no crash image of a steady publication is
`garbage`, so fsck's `corruption` on garbage beside a valid sibling is never a false alarm on a
crash image (it means bit rot), and fsck agrees with the kernel on every crash image. The
sub-sector theorems above stay as the documented violation of the requirement. -/

def SectorAtomic (old new t : Slot) : Prop := Image old new t

theorem sector_atomic_excludes_mixed (g : Nat) (old t : Slot)
    (hold : StaleOk g old) (ht : SectorAtomic old (.valid (g + 1)) t) : t ≠ .garbage := by
  intro h
  subst h
  rcases ht with h | h | ⟨h, _⟩ | ⟨h, _⟩
  · rcases hold with rfl | rfl | ⟨k, _, rfl⟩ <;> cases h
  · cases h
  · cases h
  · cases h

theorem h03_fsck_agrees_with_kernel_under_requirement (g : Nat) (old t : Slot)
    (hold : StaleOk g old) (ht : SectorAtomic old (.valid (g + 1)) t) :
    fsck t (.valid g) ≠ .corruption ∧ ∃ k, g ≤ k ∧ select t (.valid g) = .sel k :=
  ⟨(steady_publication_crash_safe g old t hold ht).2, (steady_publication_crash_safe g old t hold ht).1⟩

end RuralSlots
