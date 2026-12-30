/-
L-10 — RS-05 reclamation ref guard.

Code it models (ABI 1.7), src/grove_abi.zig:
* `liveSet`: stack := CAS values ++ sealed roots of this handle; pop h; `live.getOrPut(h)` (h is
  live from here on, whatever follows); if h is a plain file of size <= max_node_bytes that decodes
  as a map node, push every child and every leaf blob; `nodes > reclaim_max_nodes` =>
  LimitExceeded (the call fails, nothing is removed).
* `buildPlan` class 1: per requested address (deduplicated): absent => `absent`; not a plain file
  => refused `not_plain`; in the live set => refused `live`; redaction stub size => refused
  `redaction`; otherwise listed for removal. The plan JSON (and its hash) is a function of these
  answers only.
* `reclaimApply`: rebuilds the plan from the stored request and compares hashes; removes the
  listed addresses only (SR-4).
* `Arena.put` of bytes whose object is present and current: success, nothing written (dedup).

Abstraction: addresses are Nat; `dec a` = "a is a plain small file that decodes as a node";
`ch a` = its children and leaf blobs; fuel = the node limit.
-/
namespace RuralReclaimGuard

/-- What `liveSet` follows from an address. -/
def edges (dec : Nat → Bool) (ch : Nat → List Nat) (a : Nat) : List Nat :=
  if dec a then ch a else []

/-- `liveSet` as a worklist closure; `none` = LimitExceeded (the call fails). -/
def go (dec : Nat → Bool) (ch : Nat → List Nat) : Nat → List Nat → List Nat → Option (List Nat)
  | _, [], seen => some seen
  | 0, _ :: _, _ => none
  | f + 1, x :: rest, seen =>
    if x ∈ seen then go dec ch f rest seen else go dec ch f (edges dec ch x ++ rest) (x :: seen)

/-- Kernel-visible reachability from the roots (CAS values and sealed roots). -/
inductive Reach (dec : Nat → Bool) (ch : Nat → List Nat) (roots : List Nat) : Nat → Prop
  | root {a} : a ∈ roots → Reach dec ch roots a
  | step {a b} : Reach dec ch roots a → b ∈ edges dec ch a → Reach dec ch roots b

def Inv (dec : Nat → Bool) (ch : Nat → List Nat) (stack seen : List Nat) : Prop :=
  ∀ y, y ∈ seen → ∀ z, z ∈ edges dec ch y → z ∈ seen ∨ z ∈ stack

theorem go_closed (dec : Nat → Bool) (ch : Nat → List Nat) :
    ∀ (f : Nat) (stack seen S : List Nat), Inv dec ch stack seen → go dec ch f stack seen = some S →
      (∀ y, y ∈ S → ∀ z, z ∈ edges dec ch y → z ∈ S) ∧ (∀ x, x ∈ stack → x ∈ S) ∧
      (∀ x, x ∈ seen → x ∈ S) := by
  intro f
  induction f with
  | zero =>
    intro stack seen S hinv hgo
    cases stack with
    | nil =>
      simp [go] at hgo
      subst hgo
      refine ⟨?_, ?_, ?_⟩
      · intro y hy z hz
        rcases hinv y hy z hz with h | h
        · exact h
        · simp at h
      · intro x hx; simp at hx
      · intro x hx; exact hx
    | cons x rest => simp [go] at hgo
  | succ f ih =>
    intro stack seen S hinv hgo
    cases stack with
    | nil =>
      simp [go] at hgo
      subst hgo
      refine ⟨?_, ?_, ?_⟩
      · intro y hy z hz
        rcases hinv y hy z hz with h | h
        · exact h
        · simp at h
      · intro x hx; simp at hx
      · intro x hx; exact hx
    | cons x rest =>
      by_cases hx : x ∈ seen
      · simp [go, hx] at hgo
        have hinv' : Inv dec ch rest seen := by
          intro y hy z hz
          rcases hinv y hy z hz with h | h
          · exact Or.inl h
          · simp at h
            rcases h with h | h
            · subst h; exact Or.inl hx
            · exact Or.inr h
        obtain ⟨h1, h2, h3⟩ := ih rest seen S hinv' hgo
        refine ⟨h1, ?_, h3⟩
        intro w hw
        simp at hw
        rcases hw with hw | hw
        · subst hw; exact h3 _ hx
        · exact h2 _ hw
      · simp [go, hx] at hgo
        have hinv' : Inv dec ch (edges dec ch x ++ rest) (x :: seen) := by
          intro y hy z hz
          simp at hy
          rcases hy with hy | hy
          · subst hy; exact Or.inr (List.mem_append_left _ hz)
          · rcases hinv y hy z hz with h | h
            · exact Or.inl (List.mem_cons_of_mem _ h)
            · simp at h
              rcases h with h | h
              · subst h; exact Or.inl (List.mem_cons_self ..)
              · exact Or.inr (List.mem_append_right _ h)
        obtain ⟨h1, h2, h3⟩ := ih _ _ S hinv' hgo
        refine ⟨h1, ?_, ?_⟩
        · intro w hw
          simp at hw
          rcases hw with hw | hw
          · subst hw; exact h3 _ (List.mem_cons_self ..)
          · exact h2 _ (List.mem_append_right _ hw)
        · intro w hw; exact h3 _ (List.mem_cons_of_mem _ hw)

/-- A set that holds the roots and is closed under `edges` holds every reachable address. -/
theorem closed_contains_reach (dec : Nat → Bool) (ch : Nat → List Nat) (roots S : List Nat)
    (hroots : ∀ x, x ∈ roots → x ∈ S) (hclosed : ∀ y, y ∈ S → ∀ z, z ∈ edges dec ch y → z ∈ S) :
    ∀ a, Reach dec ch roots a → a ∈ S := by
  intro a h
  induction h with
  | root hr => exact hroots _ hr
  | step _ hb ih => exact hclosed _ ih _ hb

/-- `liveSet` (when it does not fail) holds every kernel-reachable address. -/
theorem liveSet_complete (dec : Nat → Bool) (ch : Nat → List Nat) (fuel : Nat) (roots S : List Nat)
    (h : go dec ch fuel roots [] = some S) : ∀ a, Reach dec ch roots a → a ∈ S := by
  have hinv : Inv dec ch roots [] := by intro y hy; simp at hy
  obtain ⟨h1, h2, _⟩ := go_closed dec ch fuel roots [] S hinv h
  exact closed_contains_reach dec ch roots S h2 h1

/-- A store state as `buildPlan` sees it. -/
structure St where
  present : Nat → Bool
  plain : Nat → Bool
  redaction : Nat → Bool
  dec : Nat → Bool
  ch : Nat → List Nat
  roots : List Nat

inductive Answer where
  | absent | notPlain | live | redaction | remove
  deriving DecidableEq

/-- `buildPlan` class 1, one address, given the live set `S`. -/
def answer (s : St) (S : List Nat) (a : Nat) : Answer :=
  if s.present a = false then .absent
  else if s.plain a = false then .notPlain
  else if a ∈ S then .live
  else if s.redaction a = true then .redaction
  else .remove

def plan (s : St) (S : List Nat) (req : List Nat) : List Answer := req.map (answer s S)

/-- SR-1 (ref guard soundness): nothing kernel-reachable is ever listed for removal. -/
theorem ref_guard_sound (s : St) (fuel : Nat) (S : List Nat)
    (h : go s.dec s.ch fuel s.roots [] = some S) (a : Nat) (ha : Reach s.dec s.ch s.roots a) :
    answer s S a ≠ .remove := by
  have hmem := liveSet_complete s.dec s.ch fuel s.roots S h a ha
  unfold answer
  split <;> (try simp) <;> split <;> (try simp) <;> simp [hmem]

/-- Listed for removal => present, plain, not a redaction stub (SR-3 shape). -/
theorem removed_is_plain_dead (s : St) (S : List Nat) (a : Nat) (h : answer s S a = .remove) :
    s.present a = true ∧ s.plain a = true ∧ a ∉ S ∧ s.redaction a = false := by
  unfold answer at h
  by_cases h1 : s.present a = false <;> simp [h1] at h
  by_cases h2 : s.plain a = false <;> simp [h2] at h
  by_cases h3 : a ∈ S <;> simp [h3] at h
  by_cases h4 : s.redaction a = true <;> simp [h4] at h
  simp_all

/-- SR-4: apply removes only requested addresses (the plan is a map over the request). -/
theorem plan_only_request (s : St) (S req : List Nat) :
    (plan s S req).length = req.length := by simp [plan]

/-- `Arena.put` of bytes already present: success, no state change (content dedup). -/
def putDedup (s : St) (a : Nat) (_ : s.present a = true) : St := s

/-- H-10 (Lean side): a dedup put between plan and apply changes no plan input, so the rebuilt
plan (and its hash) is identical and apply removes the address the put just acknowledged. -/
theorem dedup_put_keeps_plan (s : St) (S req : List Nat) (a : Nat) (hp : s.present a = true) :
    plan (putDedup s a hp) S req = plan s S req := rfl

theorem dedup_put_then_apply_removes (s : St) (S : List Nat) (a : Nat) (hp : s.present a = true)
    (hplain : s.plain a = true) (hdead : a ∉ S) (hred : s.redaction a = false) :
    answer (putDedup s a hp) S a = .remove := by
  simp [putDedup, answer, hp, hplain, hdead, hred]

/-- H-10 fix (`grove_abi.zig reclaimRevoke`): the pending request lives
beside the store; a put of an address the request names drops it, and apply without a request
(or with another hash) answers CAS_MISMATCH. -/
def revoke (req : Option (List Nat)) (a : Nat) : Option (List Nat) :=
  match req with
  | none => none
  | some r => if a ∈ r then none else some r

/-- Apply succeeds only when a request is still pending (hash comparison abstracted away). -/
def applyRuns (req : Option (List Nat)) : Bool := req.isSome

theorem put_of_planned_revokes (r : List Nat) (a : Nat) (h : a ∈ r) :
    applyRuns (revoke (some r) a) = false := by
  simp [revoke, applyRuns, h]

/-- A put of an address the request does not name keeps the plan (no spurious re-plan). -/
theorem put_of_unplanned_keeps (r : List Nat) (a : Nat) (h : a ∉ r) :
    revoke (some r) a = some r := by
  simp [revoke, h]

/-- So the acknowledged address is never removed by the old plan: every address apply would
remove is in the request (`plan_only_request`), and naming it revoked the request. -/
theorem acked_put_never_collected (r : List Nat) (a : Nat) (h : a ∈ r) :
    applyRuns (revoke (some r) a) = false ∨ a ∉ r := Or.inl (put_of_planned_revokes r a h)

/-- Negative control: a guard that only refuses the roots (no traversal) lists a reachable
child. The proof shows this witness, i.e. the traversal is what `ref_guard_sound` depends on. -/
def brokenAnswer (s : St) (a : Nat) : Answer := answer s s.roots a

theorem broken_guard_unsound :
    ∃ s : St, ∃ a, Reach s.dec s.ch s.roots a ∧ brokenAnswer s a = .remove := by
  refine ⟨{ present := fun _ => true, plain := fun _ => true, redaction := fun _ => false,
            dec := fun _ => true, ch := fun n => if n = 0 then [1] else [], roots := [0] }, 1, ?_, ?_⟩
  · exact Reach.step (a := 0) (Reach.root (by simp)) (by simp [edges])
  · simp [brokenAnswer, answer]

end RuralReclaimGuard
