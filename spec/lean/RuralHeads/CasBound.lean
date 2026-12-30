/-
L-06 — RS-02 bounded CAS cost (HJ-2, HJ-3), proved for all inputs.

Code it models:
* `heads_journal.zig recordLen`: 4 + 9 + 32 + Σ (2 + key.len + 1 + 34) per op.
* `heads_journal.zig max_record_bytes` = 4 + 9 + max_ops·(2 + max_key + 1 + 34) + 32,
  `max_ops = 16`, `max_key = 512`; `receipt_log.zig casAll` refuses 0 or > 16 ops and keys
  outside 1..512 before any I/O.
* `heads_journal.zig imageLen` = 8 + 8 + Σ (2 + key.len + 34) + 32 (RHEADS03 base); a fold also
  writes the 48-byte journal header (`header_bytes`).
* `receipt_log.zig journalAppend`: fold first iff `journal_end + len > fold_bytes` (2^20) on a
  live journal; after a fold `journal_end = 48`, then the record is appended.

HJ-2 (design note RS-02): bytes per successful CAS outside a fold
≤ 4096 + 2·Σ(key + value lengths). Proved with value length 34 (set) and 0 (delete).
HJ-3: over any 1,000 consecutive single-key CAS on a 10,000-key store, total ≤ 1,000·65,536.
Proved from any reachable journal end (≤ fold_bytes): at most one fold happens in the window.
Not modelled: folds from a non-live journal (first CAS after reopen beside a stale journal) and
checkpoint folds; both are outside "consecutive CAS on a live journal".
-/
namespace RuralHeads

def opLen (k : Nat) : Nat := 2 + k + 1 + 34

/-- `recordLen` over the key lengths of the ops. -/
def recordLen : List Nat → Nat
  | [] => 4 + 9 + 32
  | k :: ks => opLen k + recordLen ks

def maxOps : Nat := 16
def maxKey : Nat := 512
def maxRecordBytes : Nat := 4 + 9 + maxOps * (2 + maxKey + 1 + 34) + 32
def foldBytes : Nat := 1048576
def headerBytes : Nat := 48

def sumKV : List Nat → Nat
  | [] => 0
  | k :: ks => (k + 34) + sumKV ks

def sumK : List Nat → Nat
  | [] => 0
  | k :: ks => k + sumK ks

theorem recordLen_le_kv (ks : List Nat) : recordLen ks ≤ 45 + 2 * sumKV ks := by
  induction ks with
  | nil => simp [recordLen, sumKV]
  | cons k ks ih => simp only [recordLen, sumKV, opLen]; omega

/-- HJ-2 with value length 34 (a set): any op list. -/
theorem hj2_set (ks : List Nat) : recordLen ks ≤ 4096 + 2 * sumKV ks := by
  have := recordLen_le_kv ks; omega

theorem recordLen_eq (ks : List Nat) : recordLen ks = 45 + 37 * ks.length + sumK ks := by
  induction ks with
  | nil => simp [recordLen, sumK]
  | cons k ks ih => simp only [recordLen, sumK, opLen, List.length_cons]; omega

/-- HJ-2 with value length 0 (a delete counts no value bytes): needs the casAll op bound. -/
theorem hj2_delete (ks : List Nat) (h : ks.length ≤ maxOps) :
    recordLen ks ≤ 4096 + 2 * sumK ks := by
  have := recordLen_eq ks; simp [maxOps] at h; omega

set_option maxRecDepth 20000 in
/-- Control: without casAll's 16-op limit the delete form of HJ-2 is false (the bound needs it). -/
theorem control_delete_needs_op_limit : ∃ ks, ks.length > maxOps ∧ recordLen ks > 4096 + 2 * sumK ks :=
  ⟨List.replicate 120 1, by rw [recordLen_eq]; decide⟩

theorem sumK_le (ks : List Nat) (h : ∀ k ∈ ks, k ≤ maxKey) : sumK ks ≤ maxKey * ks.length := by
  induction ks with
  | nil => simp [sumK]
  | cons k ks ih =>
    have hk := h k (by simp)
    have ht := ih (fun x hx => h x (by simp [hx]))
    simp only [sumK, List.length_cons]; simp [maxKey] at hk ht ⊢; omega

/-- The stack buffer in journalAppend is large enough for every record casAll admits. -/
theorem record_fits (ks : List Nat) (hn : ks.length ≤ maxOps) (hk : ∀ k ∈ ks, k ≤ maxKey) :
    recordLen ks ≤ maxRecordBytes := by
  have e := recordLen_eq ks; have s := sumK_le ks hk
  simp [maxOps, maxKey, maxRecordBytes] at hn s ⊢; omega

/-- Single-key record bound used by HJ-3. -/
def maxSingle : Nat := recordLen [maxKey]

/-! ### Fold amortisation (HJ-3) -/

/-- One append from journal end `e`: (new end, folds 0/1). -/
def step (e len : Nat) : Nat × Nat :=
  if e + len > foldBytes then (headerBytes + len, 1) else (e + len, 0)

/-- Run a sequence of appends: (final end, number of folds). -/
def run : Nat → List Nat → Nat × Nat
  | e, [] => (e, 0)
  | e, l :: ls =>
    let s := step e l
    let r := run s.1 ls
    (r.1, s.2 + r.2)

def sumL : List Nat → Nat
  | [] => 0
  | l :: ls => l + sumL ls

def D : Nat := foldBytes - maxSingle - headerBytes

/-- Potential argument: every fold consumes at least D bytes of journal growth. -/
theorem run_potential (ls : List Nat) (hl : ∀ l ∈ ls, l ≤ maxSingle) :
    ∀ e, (run e ls).2 * D + (run e ls).1 ≤ e + sumL ls := by
  induction ls with
  | nil => intro e; simp [run, sumL]
  | cons l ls ih =>
    intro e
    have hl0 : l ≤ maxSingle := hl l (by simp)
    have ih' := ih (fun x hx => hl x (by simp [hx]))
    simp only [run, sumL, step]
    split <;> rename_i hc
    · have := ih' (headerBytes + l)
      simp [maxSingle, recordLen, opLen, maxKey, D, foldBytes, headerBytes] at hl0 this hc ⊢
      rw [Nat.add_mul]; omega
    · have := ih' (e + l)
      simp only [Nat.zero_add]; omega

theorem run_end_le (ls : List Nat) (hl : ∀ l ∈ ls, l ≤ maxSingle) :
    ∀ e, e ≤ foldBytes → (run e ls).1 ≤ foldBytes := by
  induction ls with
  | nil => intro e he; simpa [run] using he
  | cons l ls ih =>
    intro e he
    have hl0 : l ≤ maxSingle := hl l (by simp)
    have ih' := ih (fun x hx => hl x (by simp [hx]))
    simp only [run, step]
    split
    · apply ih'; simp [maxSingle, recordLen, opLen, maxKey, foldBytes, headerBytes] at hl0 ⊢; omega
    · apply ih'; omega

theorem sumL_le (ls : List Nat) (hl : ∀ l ∈ ls, l ≤ maxSingle) : sumL ls ≤ maxSingle * ls.length := by
  induction ls with
  | nil => simp [sumL]
  | cons l ls ih =>
    have := hl l (by simp); have := ih (fun x hx => hl x (by simp [hx]))
    simp only [sumL, List.length_cons, Nat.mul_succ]; omega

/-- At most one fold in any 1,000 consecutive single-key CAS from a reachable journal end. -/
theorem at_most_one_fold (ls : List Nat) (hl : ∀ l ∈ ls, l ≤ maxSingle) (hn : ls.length ≤ 1000)
    (e : Nat) (he : e ≤ foldBytes) : (run e ls).2 ≤ 1 := by
  have p := run_potential ls hl e
  have s := sumL_le ls hl
  have hD : D = 1047934 := by decide
  have hM : maxSingle = 594 := by decide
  rw [hD] at p; rw [hM] at s
  simp [foldBytes] at he
  have : (run e ls).2 * 1047934 ≤ 1048576 + 594 * 1000 := by
    have : 594 * ls.length ≤ 594 * 1000 := Nat.mul_le_mul_left _ hn
    omega
  omega

/-- Largest RHEADS03 image of a store with `n` keys of at most 512 bytes, plus the journal header. -/
def foldCost (n : Nat) : Nat := (8 + 8 + n * (2 + maxKey + 34) + 32) + headerBytes

/-- HJ-3: bytes written by 1,000 consecutive single-key CAS on a ≤ 10,000-key store. -/
theorem hj3 (ls : List Nat) (hl : ∀ l ∈ ls, l ≤ maxSingle) (hn : ls.length ≤ 1000)
    (e : Nat) (he : e ≤ foldBytes) (keys : Nat) (hk : keys ≤ 10000) :
    sumL ls + (run e ls).2 * foldCost keys ≤ 1000 * 65536 := by
  have f := at_most_one_fold ls hl hn e he
  have s := sumL_le ls hl
  have hM : maxSingle = 594 := by decide
  rw [hM] at s
  have c : foldCost keys ≤ foldCost 10000 := by
    unfold foldCost; have := Nat.mul_le_mul_right (2 + maxKey + 34) hk; omega
  have c2 : foldCost 10000 = 5480096 := by decide
  have : (run e ls).2 * foldCost keys ≤ 1 * foldCost keys := Nat.mul_le_mul_right _ f
  have : 594 * ls.length ≤ 594 * 1000 := Nat.mul_le_mul_left _ hn
  omega

end RuralHeads
