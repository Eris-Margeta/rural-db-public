/-
L-07 — RS-02 heads journal replay: idempotence, prefix safety, generations.

Code it models:
* `heads_journal.zig replay`: header gen 0 or gen > base gen => Corrupt; gen < base gen => stale
  (records ignored); records must carry seq = last + 1 (else Corrupt); a damaged record is a torn
  tail only when it is the final record (`total == rest`, no later record with a higher seq),
  otherwise Corrupt (HJ-5 "mid-file damage is Corrupt").
* `receipt_log.zig loadJournal`: journal_end = valid end, journal_seq = last seq, torn bytes kept
  (open does not truncate); `journalAppend`: if torn, setLength(journal_end) + sync, then write
  seq + 1 at journal_end, sync, then acknowledge; `fold`: base gen g+1 holding the in-memory map,
  then an empty journal gen g+1.

Abstraction: a journal body is a list of entries, `good seq ops` (checksum-valid record) or
`bad` (torn / damaged bytes). Keys and values are Nat; a map is `Nat → Option Nat`.
-/
namespace RuralHeadsReplay

abbrev Map := Nat → Option Nat
abbrev Ops := List (Nat × Option Nat)

inductive Ent where
  | good (seq : Nat) (ops : Ops)
  | bad

inductive Res where
  | corrupt
  | ok (m : Map) (last : Nat) (torn : Bool)

def applyOps (m : Map) : Ops → Map
  | [] => m
  | (k, v) :: r => applyOps (fun x => if x = k then v else m x) r

/-- Record loop of `replay`, from state `m` after record `n`. -/
def go (m : Map) (n : Nat) : List Ent → Res
  | [] => .ok m n false
  | [.bad] => .ok m n true
  | .bad :: _ :: _ => .corrupt
  | .good s ops :: rest => if s = n + 1 then go (applyOps m ops) (n + 1) rest else .corrupt

/-- Whole replay against a base of generation `bg` (gen 0 = RHEADS02, never beside a journal). -/
def replay (base : Map) (bg jg : Nat) (es : List Ent) : Res :=
  if jg = 0 ∨ jg > bg then .corrupt
  else if jg < bg then .ok base 0 false
  else go base 0 es

/-- `ps` is a run of acknowledged records seq n+1, n+2, … -/
def Acked : Nat → List Ent → Prop
  | _, [] => True
  | n, .good s _ :: rest => s = n + 1 ∧ Acked (n + 1) rest
  | _, .bad :: _ => False

def applyAll (m : Map) : List Ent → Map
  | [] => m
  | .good _ ops :: rest => applyAll (applyOps m ops) rest
  | .bad :: rest => applyAll m rest

/-- Prefix decomposition: acknowledged records are replayed exactly, whatever follows them. -/
theorem go_acked_prefix (ps ts : List Ent) :
    ∀ m n, Acked n ps → go m n (ps ++ ts) = go (applyAll m ps) (n + ps.length) ts := by
  induction ps with
  | nil => intro m n _; simp [applyAll]
  | cons p ps ih =>
    intro m n h
    cases p with
    | bad => exact absurd h (by simp [Acked])
    | good s ops =>
      simp only [Acked] at h
      obtain ⟨hs, hr⟩ := h
      simp only [List.cons_append, go, hs, if_pos, applyAll, List.length_cons]
      rw [ih _ _ hr]; congr 1; omega

theorem go_last_mono : ∀ (es : List Ent) (m : Map) (n : Nat) m' k t,
    go m n es = .ok m' k t → n ≤ k := by
  intro es
  induction es with
  | nil => intro m n m' k t h; simp [go] at h; omega
  | cons e es ih =>
    intro m n m' k t h
    cases e with
    | bad => cases es with
      | nil => simp [go] at h; omega
      | cons _ _ => simp [go] at h
    | good s ops =>
      simp only [go] at h; split at h
      · have := ih _ _ _ _ _ h; omega
      · simp at h

/-- HJ-5: an acknowledged record is never dropped. Replay either refuses the store (Corrupt,
never silent loss) or keeps every acknowledged record. -/
theorem acked_never_dropped (ps ts : List Ent) (m : Map) (n : Nat) (h : Acked n ps) :
    go m n (ps ++ ts) = .corrupt ∨
    ∃ m' k t, go m n (ps ++ ts) = .ok m' k t ∧ n + ps.length ≤ k := by
  rw [go_acked_prefix ps ts m n h]
  cases hr : go (applyAll m ps) (n + ps.length) ts with
  | corrupt => exact Or.inl rfl
  | ok m' k t => exact Or.inr ⟨m', k, t, rfl, go_last_mono _ _ _ _ _ _ hr⟩

/-- Crash inside journalAppend (after the torn-tail cut): the durable body is the acknowledged
records plus nothing, a torn prefix of the new record, or the whole new record. All replay. -/
theorem crash_in_append_replays (ps : List Ent) (m : Map) (ops : Ops) (h : Acked 0 ps) :
    go m 0 ps = .ok (applyAll m ps) ps.length false ∧
    go m 0 (ps ++ [.bad]) = .ok (applyAll m ps) ps.length true ∧
    go m 0 (ps ++ [.good (ps.length + 1) ops]) =
      .ok (applyOps (applyAll m ps) ops) (ps.length + 1) false := by
  refine ⟨?_, ?_, ?_⟩
  · have := go_acked_prefix ps [] m 0 h; simp at this; simpa [go] using this
  · rw [go_acked_prefix ps [.bad] m 0 h]; simp [go]
  · rw [go_acked_prefix ps _ m 0 h]; simp [go]

/-- Replay idempotence for the torn-tail cut: replaying the journal cut back to its valid end
gives the same map and seq (what journalAppend's setLength + sync persists). -/
theorem truncate_idem (ps : List Ent) (m : Map) (h : Acked 0 ps) :
    go m 0 (ps ++ [.bad]) = .ok (applyAll m ps) ps.length true ∧
    go m 0 ps = .ok (applyAll m ps) ps.length false :=
  ⟨(crash_in_append_replays ps m [] h).2.1, (crash_in_append_replays ps m [] h).1⟩

/-- Append after the cut continues the sequence: replay = old state + the new record. -/
theorem append_after_cut (ps : List Ent) (m : Map) (ops : Ops) (h : Acked 0 ps) :
    go m 0 (ps ++ [.good (ps.length + 1) ops]) =
      .ok (applyOps (applyAll m ps) ops) (ps.length + 1) false :=
  (crash_in_append_replays ps m ops h).2.2

/-- Damage that is not the final record is never taken as a torn tail. -/
theorem midfile_damage_corrupt (ps : List Ent) (e : Ent) (rest : List Ent) (m : Map) (h : Acked 0 ps) :
    go m 0 (ps ++ .bad :: e :: rest) = .corrupt := by
  rw [go_acked_prefix ps _ m 0 h]; simp [go]

/-- Fold: a new base of gen g+1 holding the map makes the old journal (gen g) stale, so its
records are not applied twice (replay idempotence across a fold). -/
theorem fold_stale_not_reapplied (m : Map) (g : Nat) (es : List Ent) (hg : 0 < g) :
    replay m (g + 1) g es = .ok m 0 false := by
  unfold replay; simp; omega

/-- Fold correctness: the new base with its fresh empty journal replays to the folded map. -/
theorem fold_fresh_journal (m : Map) (g : Nat) :
    replay m (g + 1) (g + 1) [] = .ok m 0 false := by
  simp [replay, go]

/-- A journal newer than the base is Corrupt. This is what a reader that read heads.bin before a
concurrent fold and heads.journal after it gets (H-04): the rule itself is right for a writer at
rest, the read order of loadKeys/loadJournal is not atomic. H-04 FIXED: the
reader re-reads the pair when heads.bin changed since it was read (TLA Readers_FoldRetry); this
verdict then only remains for a torn pair at rest, where it is right. -/
theorem newer_journal_corrupt (m : Map) (g : Nat) (es : List Ent) :
    replay m g (g + 1) es = .corrupt := by
  simp [replay]

/-- Same journal, same base: replay is a function, so two opens agree (open is read-only). -/
theorem replay_deterministic (m : Map) (bg jg : Nat) (es : List Ent) (r₁ r₂ : Res)
    (h₁ : replay m bg jg es = r₁) (h₂ : replay m bg jg es = r₂) : r₁ = r₂ := by
  rw [← h₁, ← h₂]

end RuralHeadsReplay
