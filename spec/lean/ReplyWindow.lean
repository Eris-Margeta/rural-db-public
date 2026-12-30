/- Admission for one upload in a shared replay window. "other" includes
   pre-existing intent, grant, handover and pin obligations. Live receipts
   stay charged through this proof. No retirement or scheduler progress is
   assumed. Authentication, storage capacity and crash recovery are separate. -/
namespace RuralReplyWindow

structure Window where
  live : Nat
  other : Nat
  holding : Bool
  missing : Nat
  pins : Nat

def used (w : Window) : Nat :=
  w.live + w.other + (if w.holding then 2 else 0) + w.missing + w.pins

def beginUpload (w : Window) (n : Nat) : Window :=
  { w with live := w.live + 1, holding := true, missing := n }

def part (w : Window) : Window :=
  { w with live := w.live + 1, missing := w.missing - 1 }

def finish (w : Window) : Window :=
  { w with live := w.live + 1, holding := false, missing := 0, pins := w.pins + 1 }

def cancel (w : Window) : Window :=
  { w with live := w.live + 1, holding := false, missing := 0 }

def acquire (w : Window) : Window :=
  { w with live := w.live + 1, pins := w.pins + 1 }

def release (w : Window) : Window :=
  { w with live := w.live + 1, pins := w.pins - 1 }

theorem beginCost (w : Window) (n : Nat) (idle : w.holding = false)
    (clean : w.missing = 0) : used (beginUpload w n) = used w + n + 3 := by
  simp [used, beginUpload, idle, clean]
  omega

theorem partCost (w : Window) (fresh : w.missing > 0) :
    used (part w) = used w := by
  simp only [used, part]
  omega

theorem finishCost (w : Window) (held : w.holding = true) (done : w.missing = 0) :
    used (finish w) = used w := by
  simp [used, finish, held, done]
  omega

theorem cancelCost (w : Window) (held : w.holding = true) :
    used (cancel w) + w.missing + 1 = used w := by
  simp [used, cancel, held]
  omega

theorem acquireCost (w : Window) : used (acquire w) = used w + 2 := by
  simp only [used, acquire]
  omega

theorem releaseCost (w : Window) (live : w.pins > 0) :
    used (release w) = used w := by
  simp only [used, release]
  omega

/-- Finishing and then releasing the resulting pin fits at exact capacity. -/
theorem finishThenRelease (w : Window) (cap : Nat) (fits : used w ≤ cap)
    (held : w.holding = true) (done : w.missing = 0) :
    used (finish w) ≤ cap ∧ used (release (finish w)) ≤ cap := by
  have p : 0 < (finish w).pins := Nat.succ_pos _
  rw [releaseCost _ p, finishCost _ held done]
  exact ⟨fits, fits⟩

/-- A finite sequence of all remaining fresh parts, with no retirement,
    ends with exactly the same total charge and zero parts outstanding. -/
def completeParts (w : Window) : Nat → Window
  | 0 => w
  | n + 1 => completeParts (part w) n

theorem allParts (w : Window) (n : Nat) (count : w.missing = n) :
    used (completeParts w n) = used w ∧
    (completeParts w n).missing = 0 ∧
    (completeParts w n).holding = w.holding := by
  induction n generalizing w with
  | zero => exact ⟨rfl, count, rfl⟩
  | succ n ih =>
    have step : (part w).missing = n := by simp [part, count]
    have h := ih (part w) step
    exact ⟨h.1.trans (partCost w (by omega)), h.2⟩

theorem admittedCompletes (w : Window) (n cap : Nat) (idle : w.holding = false)
    (clean : w.missing = 0) (admit : used w + n + 3 ≤ cap) :
    let last := completeParts (beginUpload w n) n
    used (finish last) ≤ cap ∧ used (release (finish last)) ≤ cap := by
  have h := allParts (beginUpload w n) n rfl
  apply finishThenRelease _ _ _ h.2.2 h.2.1
  rwa [h.1, beginCost _ _ idle clean]

def allowed (cap before after : Nat) : Prop := after ≤ cap ∨ after ≤ before

theorem oldOvercommitCannotGrow (cap before after : Nat) (over : cap < before)
    (permitted : allowed cap before after) : after ≤ before := by
  unfold allowed at permitted
  omega

theorem saturatedRefusesUnrelated (cap : Nat) (w : Window) (full : cap ≤ used w) :
    ¬ allowed cap (used w) (used w + 1) := by
  unfold allowed
  omega

end RuralReplyWindow
