/-
RURAL Canopy CP-02: the deterministic certificate of master spec chapter 21 (VEC-1), formalised.
Module `Canopy.Certificate` named in VEC-1 §11.1 row 1.
Core Lean 4.22 only (spec/lean/run.sh, lean-toolchain): no Mathlib, no package, no placeholder
proof, no added postulate. The carrier is a class parameter, so every theorem is a statement
"for every K satisfying `Carrier`"; `Carrier Int` below shows the class is inhabited.

REVIEWER GUIDE (statement -> VEC-1 text)
* `lemma_A`      VEC-1 §4.2 Lemma A. ⟨o,q⟩ ∈ [⟨d,q⟩ − ρ‖q‖, ⟨d,q⟩ + ρ‖q‖]
                 for any d and ρ ≥ ‖o − d‖. Norms are written through `IsNorm` (see below).
* `lemma_A_sq`   the same lemma in squared form, the form the code checks: any ρ, ν ≥ 0 with
                 ‖o − d‖² ≤ ρ² and ‖q‖² ≤ ν² (covers ρ_up, ‖q‖_up rounded outward).
* `cauchy_schwarz` the step "|⟨o−d,q⟩| ≤ ‖o−d‖‖q‖ (Cauchy–Schwarz)" of the proof, squared form,
                 proved here from the carrier laws by induction on the dimension.
* `stage_Q`      VEC-1 §4.2 "Stage Q interval": the two-term interval the
                 code checks, ⟨o,q⟩ ∈ ⟨d,c⟩ ± (ρν + δσ) with c the quantised query, s = q − c,
                 ρ² ≥ ‖o−d‖², ν² ≥ ‖q‖², δ² ≥ ‖d‖², σ² ≥ ‖s‖² (Lemma A applied twice).
* metric upper bounds (F8, VEC-1 §4.2:68 and §4.3:102-104 after CP03FIX):
  - `stage_Q_squared_l2`, `bounded_squared_l2_upper` (via `neg_normSq_sub`, `neg_normSq_sub_centred`):
    derives U ≥ −‖o−q‖² from Stage Q and from centred bounded estimation with `x_norm2_lo`, `‖g‖²_lo`.
  - `stage_Q_cosine`, `bounded_cosine_upper` (via `dot_scale_left`, `cosine_div_bound`,
    `cosine_upper_of_dot_bound`): cross-multiplied cosine upper bound ⟨o,q⟩ ≤ U_cos·(ν_o·ν_q)
    with normalisation slack ‖û − fl(û)‖ ≤ ε (2^−22) and directed division by ‖q‖.
* `lemma_C`      VEC-1 §4.2 Lemma C. Pruning every unscored row with U < τ
                 keeps the D1 top k (score descending, then lesser id), ties included.
* `lemma_C_true_rows` Lemma C in the form the bounded theorem uses (VEC-1):
                 U ≥ S is needed only for the rows of the true top k, and the k rows that
                 justify τ need only exact scores ≥ τ. `pruned_cover` is its one-row core.
* re-scaling and Zig cosine key order (F9, `src/query/vector_exact_acc.zig:193-218`):
  - `beats_of_strictMono`, `topK_of_strictMono`, `lemma_C_rescaled`: any strictly increasing
    re-scaling of S preserves `Beats`, `TopK` and single-scale pruning.
  - `zig_cosine_lt_iff`, `zig_cosine_eq_iff`, `zig_cosine_beats_iff`, `zig_cosine_prune_witness`:
    Zig's cross-multiplied key K = sign(dot)·dot²/‖v‖² defines the exact same strict order and
    tie-break as true cosine, and single-scale outward-rounded U_cos < τ_cos implies a witness
    beats the pruned row without division in `K`.
* `lemma_D`      VEC-1 §9 item 3, Lemma D. The global top k is contained in the
                 union of the shard top-k lists.
* multi-level probability union bound (F10, VEC-1 §4.3:108-109 after CP03FIX F5):
  - `ProbModel` (inhabited by `diracProb`), `union_bound_list`, `union_bound_nested`:
    finite union bound over at most k true rows × L tested levels.
  - `bounded_failure_event_levels`, `bounded_class_prob`: with per-test budget δ' satisfying
    (k·L)·δ' ≤ δ (i.e. δ' ≤ δ/(k·L)), per-test Lemma-B tail bounds ≤ δ' imply merged failure
    probability ≤ δ for any number of rows, parts and shards (seed-dependent scan/τ allowed).
    The measure-theoretic Lemma B tail (Haar on O(n), spherical moments, Chernoff, Hoeffding)
    remains the paper proof of VEC-1 §4.3 / §11.1 row 2.
* overlapping shards and revision resolution (F11):
  - `merge_overlapping_shards`, `compose_exact_overlapping_shards`: allows rows in multiple
    shards (e.g. during splits), deduplicated by union.
  - `idOrder_live`, `merge_resolved_revisions`: shows revision resolution to one live entry
    per id restores `IdOrder` and exact coordinator merge.
* class composition, VEC-1 §9 item 3 (F7):
  - `class_composition`   the uniform-δ table: all exact -> exact; exact/bounded(δ) with one
                          bounded -> bounded(δ); any approximate -> approximate.
  - `answerClass_sound`   semantic soundness of `answerClass`: `.exact` implies exact merged
                          global top k; `.bounded δ` implies any discrepancy needs a true row
                          in a `.bounded` shard with U < S (exact shards never fail).
  - `ShardClassD`, `answerClassD`, `class_composition_delta`, `answerClassD_uniform`,
    `answerClassD_prob_sound`: per-shard δ composition via the maximum, agreeing with
    `answerClass` on uniform δ and proving failure probability ≤ δ_max.
  - `compose_exact`       its meaning for `exact`: if every shard returns its exact top k, the
                          coordinator's top k of the union is the exact global top k.
  - `compose_failure_event` its meaning for `bounded(δ)`: the merged answer can differ from the
                          exact top k only if some row of the true global top k is missing from
                          its own shard's list.
  - `compose_pruned_shards` shards that prune by Lemma C, each with its own threshold τ_s, which
                          may be a forwarded one (VEC-1: the k rows behind τ_s may
                          lie in other shards): if U ≥ S holds on the true global top k, the
                          merged answer is the exact global top k.
  - `bounded_failure_event` its contrapositive, the single-level deterministic half of
                          "bounded(δ) gives bounded(δ)".
* `merge_exact`, `merge_shards` the merge step both rest on; `topK_length_le`, `exists_topK` show
  that under D1 `TopK` has at most k members and k members whenever there are at least k rows,
  i.e. it is the top-k set.

THE CARRIER (`Carrier K`): exactly the laws of a linearly ordered commutative ring, taken from
the core classes `Lean.Grind.CommRing`, `Lean.Grind.LinearOrder`, `Lean.Grind.OrderedRing`:
  ring:   + associative, commutative, 0 neutral; −a + a = 0; a − b = a + −b; * associative,
          commutative, 1 neutral; * distributes over +; 0 * a = 0; a^0 = 1, a^(n+1) = a^n * a;
          numerals, ℕ/ℤ casts and ℕ/ℤ scalar multiples agree with repeated addition and negation.
  order:  ≤ reflexive, transitive, antisymmetric, total; a < b ↔ a ≤ b ∧ ¬ b ≤ a.
  link:   a ≤ b ↔ a + c ≤ b + c; 0 < 1; a < b ∧ 0 < c → c*a < c*b and a*c < b*c.
No inverse, no completeness and no square root are assumed: the real numbers ℝ are one model,
and so are ℚ and the dyadic rationals (every f32 value and every bound the code computes).
Because no square root exists in general, a norm is named by its defining property:
`IsNorm v ν` ⇔ ν ≥ 0 ∧ ν² = ‖v‖², which over ℝ holds for exactly ν = ‖v‖ (`isNorm_unique`),
and "ρ ≥ ‖v‖" is equivalent to "ρ ≥ 0 ∧ ‖v‖² ≤ ρ²" (`norm_le_iff`).

MODELLING (what each symbol of VEC-1 is here)
* vector of dimension D: `Fin n → K` (n = D), ⟨x,y⟩ = `dot x y`, ‖x‖² = `normSq x`.
* rows: any type `R` (with decidable equality where lists of rows are counted); a row set is a
  predicate `X : R → Prop` or, where finiteness is needed, a duplicate-free list.
* score S: any function `R → K`. Lemma C, Lemma D and the composition hold for every oriented
  score (`dot`, `cosine`, `squared_l2` of VEC-1 §4) because they use only the order of scores.
* D1 order: `Beats S idLt x r` ⇔ S r < S x ∨ (S x = S r ∧ idLt x r), `idLt` = "lesser id bytes".
  `IdOrder idLt` (irreflexive, transitive, total on distinct rows) holds for the byte order of
  distinct ids; Lemma C and Lemma D do not need it, the merge and counting theorems do.
* "the top k of X under D1": `TopK k S idLt X r` ⇔ r ∈ X and fewer than k rows of X beat r
  (every duplicate-free list of rows of X that beat r is shorter than k).
* exact arithmetic: the code's outward rounding (U up, τ down, ρ_up, ‖q‖_up) enters only as the
  inequality hypotheses (U ≥ S, τ ≤ k-th score, ρ² ≥ ‖o−d‖², ν² ≥ ‖q‖²).
-/
namespace Canopy.Certificate

/-- The carrier: a linearly ordered commutative ring (laws listed in the header). -/
class Carrier (K : Type) extends Lean.Grind.CommRing K, Lean.Grind.LinearOrder K,
    Lean.Grind.OrderedRing K

/-- The class is inhabited (the integers), so no theorem below is vacuous in its carrier. -/
instance : Carrier Int := {}

open Lean.Grind

variable {K : Type} [Carrier K]

/-- Σ_{i<n} f i, by recursion on n. -/
def sum : (n : Nat) → (Fin n → K) → K
  | 0, _ => 0
  | n + 1, f => sum n (fun i => f i.castSucc) + f (Fin.last n)

/-- ⟨x,y⟩ = Σ x_i y_i (VEC-1 §4 notation). -/
def dot {n : Nat} (x y : Fin n → K) : K := sum n (fun i => x i * y i)
/-- ‖x‖² = ⟨x,x⟩. -/
def normSq {n : Nat} (x : Fin n → K) : K := dot x x

/-- a² ≥ 0. -/
theorem mul_self_nonneg (a : K) : 0 ≤ a * a := by
  have := OrderedRing.sq_nonneg (a := a); grind

/-- x² ≤ y² and y ≥ 0 give x ≤ y (replaces taking square roots). -/
theorem le_of_mul_self_le {x y : K} (hy : 0 ≤ y) (h : x * x ≤ y * y) : x ≤ y := by
  apply Classical.byContradiction
  intro hn
  have hlt : y < x := by grind
  have h1 : y * y ≤ y * x := OrderedRing.mul_le_mul_of_nonneg_left (Preorder.le_of_lt hlt) hy
  have hx : 0 < x := by grind
  have h2 : y * x < x * x := OrderedRing.mul_lt_mul_of_pos_right hlt hx
  grind

/-- A sum of non-negative terms is non-negative. -/
theorem sum_nonneg (n : Nat) (f : Fin n → K) (h : ∀ i, 0 ≤ f i) : 0 ≤ sum n f := by
  induction n with
  | zero => simp [sum]; exact Preorder.le_refl _
  | succ n ih =>
    simp only [sum]
    have := ih (fun i => f i.castSucc) (fun i => h _)
    have := h (Fin.last n)
    grind

/-- ‖x‖² ≥ 0. -/
theorem normSq_nonneg {n : Nat} (x : Fin n → K) : 0 ≤ normSq x :=
  sum_nonneg n _ (fun i => mul_self_nonneg (x i))

/-- ⟨o,q⟩ = ⟨d,q⟩ + ⟨o−d,q⟩ (first step of the proof of Lemma A). -/
theorem dot_sub_left {n : Nat} (o d q : Fin n → K) :
    dot o q = dot d q + dot (fun i => o i - d i) q := by
  induction n with
  | zero => simp [dot, sum]; grind
  | succ n ih =>
    have := ih (fun i => o i.castSucc) (fun i => d i.castSucc) (fun i => q i.castSucc)
    simp only [dot, sum] at *
    grind

/-- Cauchy–Schwarz, squared form: ⟨x,y⟩² ≤ ‖x‖²‖y‖² (step of Lemma A, VEC-1 §4.2). -/
theorem cauchy_schwarz {n : Nat} (x y : Fin n → K) :
    dot x y * dot x y ≤ normSq x * normSq y := by
  induction n with
  | zero => simp [dot, normSq, sum]; grind
  | succ n ih =>
    have ih' := ih (fun i => x i.castSucc) (fun i => y i.castSucc)
    have hP := normSq_nonneg (fun i => x i.castSucc)
    have hQ := normSq_nonneg (fun i => y i.castSucc)
    simp only [dot, normSq, sum] at *
    generalize sum n (fun i => x i.castSucc * y i.castSucc) = S at *
    generalize sum n (fun i => x i.castSucc * x i.castSucc) = P at *
    generalize sum n (fun i => y i.castSucc * y i.castSucc) = Q at *
    generalize x (Fin.last n) = a
    generalize y (Fin.last n) = b
    have hT : 0 ≤ P * (b * b) + (a * a) * Q :=
      by have := OrderedRing.mul_nonneg hP (mul_self_nonneg b)
         have := OrderedRing.mul_nonneg (mul_self_nonneg a) hQ
         grind
    have hab : 0 ≤ 4 * (a * a) * (b * b) := by
      have := OrderedRing.mul_nonneg (mul_self_nonneg a) (mul_self_nonneg b); grind
    have h1 := OrderedRing.mul_le_mul_of_nonneg_left ih' hab
    have h2 := mul_self_nonneg (P * (b * b) - (a * a) * Q)
    have h3 : (2 * a * b * S) * (2 * a * b * S) ≤
        (P * (b * b) + (a * a) * Q) * (P * (b * b) + (a * a) * Q) := by grind
    have h4 := le_of_mul_self_le hT h3
    grind

/-- ν is the Euclidean norm ‖v‖: ν ≥ 0 and ν² = ‖v‖². -/
def IsNorm {n : Nat} (v : Fin n → K) (ν : K) : Prop := 0 ≤ ν ∧ ν * ν = normSq v

/-- The norm is unique: `IsNorm` names exactly one value (over ℝ: √‖v‖²). -/
theorem isNorm_unique {n : Nat} {v : Fin n → K} {ν μ : K} (hν : IsNorm v ν) (hμ : IsNorm v μ) :
    ν = μ := by
  have h1 : ν ≤ μ := le_of_mul_self_le hμ.1 (by grind [IsNorm])
  have h2 : μ ≤ ν := le_of_mul_self_le hν.1 (by grind [IsNorm])
  exact PartialOrder.le_antisymm h1 h2

/-- ρ ≥ ‖v‖ ⇔ ρ ≥ 0 ∧ ‖v‖² ≤ ρ² (the squared form loses nothing). -/
theorem norm_le_iff {n : Nat} {v : Fin n → K} {ν ρ : K} (hν : IsNorm v ν) :
    ν ≤ ρ ↔ (0 ≤ ρ ∧ normSq v ≤ ρ * ρ) := by
  constructor
  · intro h
    have hρ : 0 ≤ ρ := Preorder.le_trans hν.1 h
    have h1 : ν * ν ≤ ν * ρ := OrderedRing.mul_le_mul_of_nonneg_left h hν.1
    have h2 : ν * ρ ≤ ρ * ρ := OrderedRing.mul_le_mul_of_nonneg_right h hρ
    exact ⟨hρ, by grind [IsNorm]⟩
  · intro ⟨hρ, h⟩
    exact le_of_mul_self_le hρ (by grind [IsNorm])

/-- Lemma A (VEC-1 §4.2), squared form: for any vector d, any ρ ≥ 0 with ‖o−d‖² ≤ ρ² and any
ν ≥ 0 with ‖q‖² ≤ ν², ⟨d,q⟩ − ρν ≤ ⟨o,q⟩ ≤ ⟨d,q⟩ + ρν. Nothing is assumed about d. -/
theorem lemma_A_sq {n : Nat} (o d q : Fin n → K) (ρ ν : K)
    (hρ : 0 ≤ ρ) (hρod : normSq (fun i => o i - d i) ≤ ρ * ρ)
    (hν : 0 ≤ ν) (hνq : normSq q ≤ ν * ν) :
    dot d q - ρ * ν ≤ dot o q ∧ dot o q ≤ dot d q + ρ * ν := by
  have hsplit := dot_sub_left o d q
  have hcs := cauchy_schwarz (fun i => o i - d i) q
  generalize dot (fun i => o i - d i) q = e at *
  generalize normSq (fun i => o i - d i) = A at *
  have hA := Preorder.le_trans (mul_self_nonneg e) hcs
  have hB := normSq_nonneg q
  generalize normSq q = B at *
  have h1 : A * B ≤ (ρ * ρ) * B := OrderedRing.mul_le_mul_of_nonneg_right hρod hB
  have h2 : (ρ * ρ) * B ≤ (ρ * ρ) * (ν * ν) :=
    OrderedRing.mul_le_mul_of_nonneg_left hνq (mul_self_nonneg ρ)
  have hρν : 0 ≤ ρ * ν := OrderedRing.mul_nonneg hρ hν
  have h3 : e ≤ ρ * ν := le_of_mul_self_le hρν (by grind)
  have h4 : -e ≤ ρ * ν := le_of_mul_self_le hρν (by grind)
  grind

/-- Lemma A (interval from any code, VEC-1 §4.2): let d be any vector and ρ ≥ ‖o − d‖. Then
⟨o,q⟩ ∈ [⟨d,q⟩ − ρ‖q‖, ⟨d,q⟩ + ρ‖q‖]. -/
theorem lemma_A {n : Nat} (o d q : Fin n → K) (ρ νod νq : K)
    (hod : IsNorm (fun i => o i - d i) νod) (hq : IsNorm q νq) (hρ : νod ≤ ρ) :
    dot d q - ρ * νq ≤ dot o q ∧ dot o q ≤ dot d q + ρ * νq := by
  have ⟨h0, h1⟩ := (norm_le_iff hod).mp hρ
  exact lemma_A_sq o d q ρ νq h0 h1 hq.1 (by grind [IsNorm])

/-- ⟨x,y⟩ = ⟨y,x⟩. -/
theorem dot_comm {n : Nat} (x y : Fin n → K) : dot x y = dot y x := by
  induction n with
  | zero => simp [dot, sum]
  | succ n ih =>
    have := ih (fun i => x i.castSucc) (fun i => y i.castSucc)
    simp only [dot, sum] at *
    grind

/-- Stage Q interval (VEC-1 §4.2): c is the quantised query (2^f·u), s = q − c its remainder,
d the decoded code. With ρ² ≥ ‖o−d‖², ν² ≥ ‖q‖², δ² ≥ ‖d‖², σ² ≥ ‖s‖² (all four rounded
outward by the code), ⟨o,q⟩ ∈ ⟨d,c⟩ ± (ρν + δσ). -/
theorem stage_Q {n : Nat} (o d q c : Fin n → K) (ρ ν δ σ : K)
    (hρ : 0 ≤ ρ) (hρod : normSq (fun i => o i - d i) ≤ ρ * ρ)
    (hν : 0 ≤ ν) (hνq : normSq q ≤ ν * ν)
    (hδ : 0 ≤ δ) (hδd : normSq d ≤ δ * δ)
    (hσ : 0 ≤ σ) (hσs : normSq (fun i => q i - c i) ≤ σ * σ) :
    dot d c - (ρ * ν + δ * σ) ≤ dot o q ∧ dot o q ≤ dot d c + (ρ * ν + δ * σ) := by
  have h1 := lemma_A_sq o d q ρ ν hρ hρod hν hνq
  have h2 := lemma_A_sq q c d σ δ hσ hσs hδ hδd
  have h3 := dot_comm q d
  have h4 := dot_comm c d
  grind

/-- Oriented `squared_l2` identity (VEC-1 §4): −‖o − q‖² = 2⟨o,q⟩ − ‖o‖² − ‖q‖². -/
theorem neg_normSq_sub {n : Nat} (o q : Fin n → K) :
    - normSq (fun i => o i - q i) = 2 * dot o q - normSq o - normSq q := by
  induction n with
  | zero => simp [dot, normSq, sum]; grind
  | succ n ih =>
    have := ih (fun i => o i.castSucc) (fun i => q i.castSucc)
    simp only [dot, normSq, sum] at *
    grind

/-- Stage Q interval for `squared_l2` (VEC-1 §4.2, F8): with directed norm² bounds
no_lo ≤ ‖o‖² ≤ no_hi and nq_lo ≤ ‖q‖² ≤ nq_hi, the oriented score −‖o − q‖² lies in the
interval derived from `stage_Q`. -/
theorem stage_Q_squared_l2 {n : Nat} (o d q c : Fin n → K)
    (ρ ν δ σ no_lo no_hi nq_lo nq_hi : K)
    (hρ : 0 ≤ ρ) (hρod : normSq (fun i => o i - d i) ≤ ρ * ρ)
    (hν : 0 ≤ ν) (hνq : normSq q ≤ ν * ν)
    (hδ : 0 ≤ δ) (hδd : normSq d ≤ δ * δ)
    (hσ : 0 ≤ σ) (hσs : normSq (fun i => q i - c i) ≤ σ * σ)
    (hno_lo : no_lo ≤ normSq o) (hno_hi : normSq o ≤ no_hi)
    (hnq_lo : nq_lo ≤ normSq q) (hnq_hi : normSq q ≤ nq_hi) :
    2 * (dot d c - (ρ * ν + δ * σ)) - no_hi - nq_hi ≤ - normSq (fun i => o i - q i) ∧
    - normSq (fun i => o i - q i) ≤ 2 * (dot d c + (ρ * ν + δ * σ)) - no_lo - nq_lo := by
  have hq := stage_Q o d q c ρ ν δ σ hρ hρod hν hνq hδ hδd hσ hσs
  have hid := neg_normSq_sub o q
  grind

/-- Translation invariance of `squared_l2` around any part centre `ctr` (VEC-1 §4.3):
with x = o − ctr and g = q − ctr, −‖o − q‖² = 2⟨x,g⟩ − ‖x‖² − ‖g‖². -/
theorem neg_normSq_sub_centred {n : Nat} (o q ctr : Fin n → K) :
    - normSq (fun i => o i - q i) =
      2 * dot (fun i => o i - ctr i) (fun i => q i - ctr i) -
      normSq (fun i => o i - ctr i) - normSq (fun i => q i - ctr i) := by
  have hfun : (fun i => o i - q i) = (fun i => (o i - ctr i) - (q i - ctr i)) := by
    funext i; grind
  rw [hfun]
  exact neg_normSq_sub (fun i => o i - ctr i) (fun i => q i - ctr i)

/-- Bounded-class upper bound for `squared_l2` (VEC-1 §4.3, CP03FIX F6, F8):
with x = o − ctr, g = q − ctr, ⟨x,g⟩ ≤ est_hi, nx_lo ≤ ‖x‖² and ng_lo ≤ ‖g‖²,
−‖o − q‖² ≤ −(nx_lo + ng_lo) + 2·est_hi. -/
theorem bounded_squared_l2_upper {n : Nat} (o q ctr : Fin n → K) (est_hi nx_lo ng_lo : K)
    (hest : dot (fun i => o i - ctr i) (fun i => q i - ctr i) ≤ est_hi)
    (hnx : nx_lo ≤ normSq (fun i => o i - ctr i))
    (hng : ng_lo ≤ normSq (fun i => q i - ctr i)) :
    - normSq (fun i => o i - q i) ≤ -(nx_lo + ng_lo) + 2 * est_hi := by
  have hid := neg_normSq_sub_centred o q ctr
  grind

/-- Scaling on the left of an inner product: if α·u = o coordinatewise, α⟨u,q⟩ = ⟨o,q⟩. -/
theorem dot_scale_left {n : Nat} (α : K) (u o q : Fin n → K) (h : ∀ i, α * u i = o i) :
    α * dot u q = dot o q := by
  induction n with
  | zero => simp [dot, sum]; grind
  | succ n ih =>
    have := ih (fun i => u i.castSucc) (fun i => o i.castSucc) (fun i => q i.castSucc)
      (fun i => h i.castSucc)
    have hlast := h (Fin.last n)
    simp only [dot, sum] at *
    grind

/-- Directed division by ‖q‖ (VEC-1 §4.3, CP03FIX F6): dividing an upper bracket `B` by `q_lo ≤ ν_q`
when `B ≥ 0` and by `q_hi ≥ ν_q` when `B ≤ 0` (rounding up) gives `B ≤ U_cos · ν_q` in all signs. -/
theorem cosine_div_bound {B ν_q q_lo q_hi U_cos : K}
    (hq_lo_pos : 0 < q_lo) (hlo : q_lo ≤ ν_q) (hhi : ν_q ≤ q_hi)
    (hpos : 0 ≤ B → B ≤ U_cos * q_lo) (hneg : B ≤ 0 → B ≤ U_cos * q_hi) :
    B ≤ U_cos * ν_q := by
  cases LinearOrder.le_total 0 B with
  | inl hB =>
    have h1 : B ≤ U_cos * q_lo := hpos hB
    have hU : 0 ≤ U_cos := by
      apply Classical.byContradiction
      intro hn
      have hUlt : U_cos < 0 := by grind
      have : U_cos * q_lo < 0 * q_lo := OrderedRing.mul_lt_mul_of_pos_right hUlt hq_lo_pos
      grind
    have h2 : U_cos * q_lo ≤ U_cos * ν_q := OrderedRing.mul_le_mul_of_nonneg_left hlo hU
    grind
  | inr hB =>
    have h1 : B ≤ U_cos * q_hi := hneg hB
    cases LinearOrder.le_total 0 U_cos with
    | inl hU =>
      have hνpos : 0 ≤ ν_q := by grind
      have : 0 ≤ U_cos * ν_q := OrderedRing.mul_nonneg hU hνpos
      grind
    | inr hU =>
      have hUneg : 0 ≤ -U_cos := by grind
      have h2 : (-U_cos) * ν_q ≤ (-U_cos) * q_hi := OrderedRing.mul_le_mul_of_nonneg_left hhi hUneg
      grind

/-- Cosine upper bound from any upper bound `B` on `⟨fl(û), q⟩` (VEC-1 §4.2, §4.3, F8):
given normalised row `û` (`ν_o · û = o`, `ν_o > 0`), rounded vector `u_fl` with slack
`‖û − u_fl‖² ≤ ε²` (in VEC-1, `ε = 2^−22`), `‖q‖² ≤ ν_q_up²`, directed bounds
`0 < q_lo ≤ ν_q ≤ q_hi` and `U_cos` obtained by directed division of `B + ε·ν_q_up`,
we get `⟨o, q⟩ ≤ U_cos · (ν_o · ν_q)` (cross-multiplied form of `⟨o,q⟩/(‖o‖‖q‖) ≤ U_cos`). -/
theorem cosine_upper_of_dot_bound {n : Nat} (o u_hat u_fl q : Fin n → K)
    (ν_o ν_q ν_q_up q_lo q_hi ε B U_cos : K)
    (hνo_pos : 0 < ν_o) (hu_hat : ∀ i, ν_o * u_hat i = o i)
    (hε : 0 ≤ ε) (hslack : normSq (fun i => u_hat i - u_fl i) ≤ ε * ε)
    (hνqup : 0 ≤ ν_q_up) (hνqup_sq : normSq q ≤ ν_q_up * ν_q_up)
    (hB : dot u_fl q ≤ B)
    (hq_lo_pos : 0 < q_lo) (hlo : q_lo ≤ ν_q) (hhi : ν_q ≤ q_hi)
    (hpos : 0 ≤ B + ε * ν_q_up → B + ε * ν_q_up ≤ U_cos * q_lo)
    (hneg : B + ε * ν_q_up ≤ 0 → B + ε * ν_q_up ≤ U_cos * q_hi) :
    dot o q ≤ U_cos * (ν_o * ν_q) := by
  have ha := lemma_A_sq u_hat u_fl q ε ν_q_up hε hslack hνqup hνqup_sq
  have hnum : dot u_hat q ≤ B + ε * ν_q_up := by grind
  have hdiv : B + ε * ν_q_up ≤ U_cos * ν_q :=
    cosine_div_bound hq_lo_pos hlo hhi hpos hneg
  have h1 : dot u_hat q ≤ U_cos * ν_q := by grind
  have h2 : ν_o * dot u_hat q ≤ ν_o * (U_cos * ν_q) :=
    OrderedRing.mul_le_mul_of_nonneg_left h1 (Preorder.le_of_lt hνo_pos)
  have hsc := dot_scale_left ν_o u_hat o q hu_hat
  grind

/-- Stage Q upper bound for `cosine` (VEC-1 §4.2, F8): combines `stage_Q` on the rounded
normalised row `u_fl = fl(û)`, the normalisation slack `ε`, and directed division by `‖q‖`,
yielding `⟨o, q⟩ ≤ U_cos · (ν_o · ν_q)`. -/
theorem stage_Q_cosine {n : Nat} (o u_hat u_fl d q c : Fin n → K)
    (ν_o ν_q ρ ν_q_up δ σ q_lo q_hi ε U_cos : K)
    (hνo_pos : 0 < ν_o) (hu_hat : ∀ i, ν_o * u_hat i = o i)
    (hε : 0 ≤ ε) (hslack : normSq (fun i => u_hat i - u_fl i) ≤ ε * ε)
    (hρ : 0 ≤ ρ) (hρd : normSq (fun i => u_fl i - d i) ≤ ρ * ρ)
    (hν : 0 ≤ ν_q_up) (hνq : normSq q ≤ ν_q_up * ν_q_up)
    (hδ : 0 ≤ δ) (hδd : normSq d ≤ δ * δ)
    (hσ : 0 ≤ σ) (hσs : normSq (fun i => q i - c i) ≤ σ * σ)
    (hq_lo_pos : 0 < q_lo) (hlo : q_lo ≤ ν_q) (hhi : ν_q ≤ q_hi)
    (hpos : 0 ≤ (dot d c + (ρ * ν_q_up + δ * σ)) + ε * ν_q_up →
      (dot d c + (ρ * ν_q_up + δ * σ)) + ε * ν_q_up ≤ U_cos * q_lo)
    (hneg : (dot d c + (ρ * ν_q_up + δ * σ)) + ε * ν_q_up ≤ 0 →
      (dot d c + (ρ * ν_q_up + δ * σ)) + ε * ν_q_up ≤ U_cos * q_hi) :
    dot o q ≤ U_cos * (ν_o * ν_q) :=
  cosine_upper_of_dot_bound o u_hat u_fl q ν_o ν_q ν_q_up q_lo q_hi ε
    (dot d c + (ρ * ν_q_up + δ * σ)) U_cos hνo_pos hu_hat hε hslack hν hνq
    (stage_Q u_fl d q c ρ ν_q_up δ σ hρ hρd hν hνq hδ hδd hσ hσs).2
    hq_lo_pos hlo hhi hpos hneg

/-- Bounded-class upper bound for `cosine` (VEC-1 §4.3, CP03FIX F6, F8): takes `g = q`,
centre term `C_hi ≥ ⟨ctr, q⟩` and centred residual bound `est_hi ≥ ⟨u_fl − ctr, q⟩`,
normalisation slack `ε`, and directed division by `‖q‖`, yielding `⟨o, q⟩ ≤ U_cos · (ν_o · ν_q)`. -/
theorem bounded_cosine_upper {n : Nat} (o u_hat u_fl ctr q : Fin n → K)
    (ν_o ν_q ν_q_up q_lo q_hi ε C_hi est_hi U_cos : K)
    (hνo_pos : 0 < ν_o) (hu_hat : ∀ i, ν_o * u_hat i = o i)
    (hε : 0 ≤ ε) (hslack : normSq (fun i => u_hat i - u_fl i) ≤ ε * ε)
    (hν : 0 ≤ ν_q_up) (hνq : normSq q ≤ ν_q_up * ν_q_up)
    (hC : dot ctr q ≤ C_hi) (hest : dot (fun i => u_fl i - ctr i) q ≤ est_hi)
    (hq_lo_pos : 0 < q_lo) (hlo : q_lo ≤ ν_q) (hhi : ν_q ≤ q_hi)
    (hpos : 0 ≤ (C_hi + est_hi) + ε * ν_q_up → (C_hi + est_hi) + ε * ν_q_up ≤ U_cos * q_lo)
    (hneg : (C_hi + est_hi) + ε * ν_q_up ≤ 0 → (C_hi + est_hi) + ε * ν_q_up ≤ U_cos * q_hi) :
    dot o q ≤ U_cos * (ν_o * ν_q) := by
  have hsplit := dot_sub_left u_fl ctr q
  exact cosine_upper_of_dot_bound o u_hat u_fl q ν_o ν_q ν_q_up q_lo q_hi ε
    (C_hi + est_hi) U_cos hνo_pos hu_hat hε hslack hν hνq (by grind)
    hq_lo_pos hlo hhi hpos hneg

section Ranking

variable {R : Type}

/-- D1: x is ranked strictly above r (higher score, or equal score and lesser id). -/
def Beats (S : R → K) (idLt : R → R → Prop) (x r : R) : Prop :=
  S r < S x ∨ (S x = S r ∧ idLt x r)

/-- r is in the top k of X under D1: r ∈ X and fewer than k rows of X are ranked above r. -/
def TopK (k : Nat) (S : R → K) (idLt : R → R → Prop) (X : R → Prop) (r : R) : Prop :=
  X r ∧ ∀ L : List R, L.Nodup → (∀ x ∈ L, X x ∧ Beats S idLt x r) → L.length < k

/-- The id tie-break is a strict total order on distinct rows (byte order of distinct ids). -/
structure IdOrder (idLt : R → R → Prop) : Prop where
  irrefl : ∀ a, ¬ idLt a a
  trans : ∀ {a b c}, idLt a b → idLt b c → idLt a c
  total : ∀ {a b}, a ≠ b → idLt a b ∨ idLt b a

/-- Lemma C (threshold pruning is sound, VEC-1 §4.2). `W` is k rows scored exactly, each with
S ≥ τ (τ = the exact k-th best score among them, or anything below it); U_i ≥ S(o_i) for every
row; every row not scored exactly has U_i < τ. Then the top k of the exactly scored rows under
D1 is the top k of all rows under D1 (same rows, ties at the k-th score included). -/
theorem lemma_C (k : Nat) (S U : R → K) (idLt : R → R → Prop) (all : R → Prop)
    (scored : R → Bool) (τ : K) (W : List R) (hWnd : W.Nodup) (hWk : k ≤ W.length)
    (hW : ∀ w ∈ W, all w ∧ scored w = true ∧ τ ≤ S w)
    (hU : ∀ i, all i → S i ≤ U i)
    (hprune : ∀ i, all i → scored i = false → U i < τ) (r : R) :
    TopK k S idLt (fun i => all i ∧ scored i = true) r ↔ TopK k S idLt all r := by
  -- a row scoring below τ has the k rows of W strictly above it
  have below : S r < τ → ¬ (W.length < k) := fun _ h => Nat.lt_irrefl _ (Nat.lt_of_lt_of_le h hWk)
  have wit : S r < τ → ∀ w ∈ W, (all w ∧ scored w = true) ∧ Beats S idLt w r := by
    intro hr w hw
    have ⟨ha, hs, ht⟩ := hW w hw
    exact ⟨⟨ha, hs⟩, Or.inl (by grind)⟩
  constructor
  · intro ⟨⟨ha, _⟩, hL⟩
    refine ⟨ha, fun L hnd hin => ?_⟩
    by_cases hx : ∃ x ∈ L, scored x = false
    · have ⟨x, hxL, hxs⟩ := hx
      have ⟨hxa, hb⟩ := hin x hxL
      have h1 := hU x hxa
      have h2 := hprune x hxa hxs
      have hr : S r < τ := by unfold Beats at hb; grind
      exact absurd (hL W hWnd (wit hr)) (below hr)
    · apply hL L hnd
      intro x hxL
      have ⟨hxa, hb⟩ := hin x hxL
      refine ⟨⟨hxa, ?_⟩, hb⟩
      cases h : scored x
      · exact absurd ⟨x, hxL, h⟩ hx
      · rfl
  · intro ⟨ha, hL⟩
    have hs : scored r = true := by
      cases h : scored r
      · have hr : S r < τ := by have := hU r ha; have := hprune r ha h; grind
        exact absurd (hL W hWnd (fun w hw => ⟨(wit hr w hw).1.1, (wit hr w hw).2⟩)) (below hr)
      · rfl
    exact ⟨⟨ha, hs⟩, fun L hnd hin => hL L hnd (fun x hx => ⟨(hin x hx).1.1, (hin x hx).2⟩)⟩

/-- Lemma D (merge, VEC-1 §9): the global top k is contained in the union of the shard top-k
lists (a row of the global top k is in the top k of some shard: its own). -/
theorem lemma_D {Sh : Type} (k : Nat) (S : R → K) (idLt : R → R → Prop) (X : R → Prop)
    (shard : R → Sh) (r : R) (h : TopK k S idLt X r) :
    ∃ s, TopK k S idLt (fun x => X x ∧ shard x = s) r :=
  ⟨shard r, ⟨h.1, rfl⟩, fun L hnd hin => h.2 L hnd (fun x hx => ⟨(hin x hx).1.1, (hin x hx).2⟩)⟩

/-- D1 is irreflexive. -/
theorem beats_irrefl {S : R → K} {idLt : R → R → Prop} (ho : IdOrder idLt) (x : R) :
    ¬ Beats S idLt x x := by
  intro h; unfold Beats at h
  cases h with
  | inl h => exact Preorder.lt_irrefl _ h
  | inr h => exact ho.irrefl x h.2

/-- D1 is transitive. -/
theorem beats_trans {S : R → K} {idLt : R → R → Prop} (ho : IdOrder idLt) {a b c : R}
    (h1 : Beats S idLt a b) (h2 : Beats S idLt b c) : Beats S idLt a c := by
  unfold Beats at *
  cases h1 with
  | inl h1 => cases h2 with
    | inl h2 => exact Or.inl (Preorder.lt_trans h2 h1)
    | inr h2 => exact Or.inl (by grind)
  | inr h1 => cases h2 with
    | inl h2 => exact Or.inl (by grind)
    | inr h2 => exact Or.inr ⟨by grind, ho.trans h1.2 h2.2⟩

/-- D1 is asymmetric. -/
theorem beats_asymm {S : R → K} {idLt : R → R → Prop} (ho : IdOrder idLt) {a b : R}
    (h : Beats S idLt a b) : ¬ Beats S idLt b a :=
  fun h' => beats_irrefl ho a (beats_trans ho h h')

/-- D1 is total on distinct rows. -/
theorem beats_total {S : R → K} {idLt : R → R → Prop} (ho : IdOrder idLt) {a b : R}
    (hne : a ≠ b) : Beats S idLt a b ∨ Beats S idLt b a := by
  unfold Beats
  cases LinearOrder.trichotomy (S a) (S b) with
  | inl h => exact Or.inr (Or.inl h)
  | inr h => cases h with
    | inl h => cases ho.total hne with
      | inl hi => exact Or.inl (Or.inr ⟨h, hi⟩)
      | inr hi => exact Or.inr (Or.inr ⟨h.symm, hi⟩)
    | inr h => exact Or.inl (Or.inl h)

/-- Counting: a duplicate-free list inside M that misses some y ∈ M is shorter than M. -/
theorem length_lt_of_nodup_subset [DecidableEq R] {L M : List R} (hL : L.Nodup)
    (hsub : ∀ x ∈ L, x ∈ M) (y : R) (hyM : y ∈ M) (hyL : y ∉ L) : L.length < M.length := by
  induction L generalizing M with
  | nil => exact List.length_pos_of_mem hyM
  | cons a t ih =>
    have ⟨hat, htn⟩ := List.nodup_cons.mp hL
    have haM : a ∈ M := hsub a (List.mem_cons_self ..)
    have hya : y ≠ a := fun h => hyL (h ▸ List.mem_cons_self ..)
    have hlen := List.length_erase_of_mem haM
    have := ih htn (M := M.erase a)
      (fun x hx => (List.mem_erase_of_ne (fun (h : x = a) => hat (h ▸ hx))).mpr (hsub x (List.mem_cons_of_mem _ hx)))
      ((List.mem_erase_of_ne hya).mpr hyM) (fun h => hyL (List.mem_cons_of_mem _ h))
    have := List.length_pos_of_mem haM
    simp only [List.length_cons]; omega

/-- Counting: a duplicate-free list inside M is no longer than M. -/
theorem length_le_of_nodup_subset [DecidableEq R] {L M : List R} (hL : L.Nodup)
    (hsub : ∀ x ∈ L, x ∈ M) : L.length ≤ M.length := by
  induction L generalizing M with
  | nil => exact Nat.zero_le _
  | cons a t ih =>
    exact Nat.succ_le_of_lt (length_lt_of_nodup_subset (List.nodup_cons.mp hL).2
      (fun x hx => hsub x (List.mem_cons_of_mem _ hx)) a (hsub a (List.mem_cons_self ..))
      (List.nodup_cons.mp hL).1)

/-- A non-empty list has a D1-last row. -/
theorem exists_last_of_D1 {S : R → K} {idLt : R → R → Prop} (ho : IdOrder idLt)
    (L : List R) (hne : L ≠ []) :
    ∃ m ∈ L, ∀ x ∈ L, x ≠ m → Beats S idLt x m := by
  induction L with
  | nil => exact absurd rfl hne
  | cons a t ih =>
    by_cases ht : t = []
    · subst ht; exact ⟨a, List.mem_cons_self .., fun x hx hxa => by simp_all⟩
    · have ⟨m, hm, hmin⟩ := ih ht
      by_cases ham : a = m
      · subst ham
        exact ⟨a, List.mem_cons_self .., fun x hx hxa => by
          cases List.mem_cons.mp hx with
          | inl h => exact absurd h hxa
          | inr h => exact hmin x h hxa⟩
      · cases beats_total (S := S) ho ham with
        | inl hab =>
          exact ⟨m, List.mem_cons_of_mem _ hm, fun x hx hxm => by
            cases List.mem_cons.mp hx with
            | inl h => exact h ▸ hab
            | inr h => exact hmin x h hxm⟩
        | inr hba =>
          exact ⟨a, List.mem_cons_self .., fun x hx hxa => by
            cases List.mem_cons.mp hx with
            | inl h => exact absurd h hxa
            | inr h =>
              by_cases hxm : x = m
              · exact hxm ▸ hba
              · exact beats_trans ho (hmin x h hxm) hba⟩

/-- The top k under D1 has at most k rows. -/
theorem topK_length_le [DecidableEq R] {k : Nat} {S : R → K} {idLt : R → R → Prop}
    (ho : IdOrder idLt) {X : R → Prop} (T : List R) (hT : T.Nodup)
    (hin : ∀ t ∈ T, TopK k S idLt X t) : T.length ≤ k := by
  cases T with
  | nil => exact Nat.zero_le _
  | cons a t =>
    have ⟨m, hm, hmin⟩ := exists_last_of_D1 (S := S) ho (a :: t) (List.cons_ne_nil _ _)
    have hlt := (hin m hm).2 ((a :: t).erase m) (List.Nodup.erase m hT) (fun x hx => by
      have ⟨hxm, hxT⟩ := (List.Nodup.mem_erase_iff hT).mp hx
      exact ⟨(hin x hxT).1, hmin x hxT hxm⟩)
    have := List.length_erase_of_mem hm
    have := List.length_pos_of_mem hm
    omega

/-- A finite row set with at least k rows has k distinct rows in its top k under D1. -/
theorem exists_topK [DecidableEq R] (k : Nat) (S : R → K) (idLt : R → R → Prop)
    (ho : IdOrder idLt) (xs : List R) (hxs : xs.Nodup) (hk : k ≤ xs.length) :
    ∃ T : List R, T.Nodup ∧ T.length = k ∧ ∀ t ∈ T, TopK k S idLt (· ∈ xs) t := by
  generalize hn : xs.length = n at hk
  induction n generalizing xs with
  | zero => exact ⟨[], List.nodup_nil, by simp; omega, by simp⟩
  | succ n ih =>
    by_cases hkn : k = n + 1
    · refine ⟨xs, hxs, by omega, fun t ht => ⟨ht, fun L hL hin => ?_⟩⟩
      have := length_lt_of_nodup_subset hL (fun x hx => (hin x hx).1) t ht
        (fun h => beats_irrefl ho t (hin t h).2)
      omega
    · have hne : xs ≠ [] := by intro h; subst h; simp at hn
      have ⟨m, hm, hmin⟩ := exists_last_of_D1 (S := S) ho xs hne
      have hlen := List.length_erase_of_mem hm
      have ⟨T, hTn, hTl, hT⟩ := ih (xs.erase m) (List.Nodup.erase m hxs) (by omega) (by omega)
      refine ⟨T, hTn, hTl, fun t htT => ?_⟩
      have ⟨htm, htxs⟩ := (List.Nodup.mem_erase_iff hxs).mp (hT t htT).1
      refine ⟨htxs, fun L hL hin => (hT t htT).2 L hL (fun x hx => ⟨?_, (hin x hx).2⟩)⟩
      have hxm : x ≠ m := fun h => beats_asymm ho (hmin t htxs htm) (h ▸ (hin x hx).2)
      exact (List.Nodup.mem_erase_iff hxs).mpr ⟨hxm, (hin x hx).1⟩

/-- Merge: if C ⊆ X and C contains the top k of X, the top k of C is the top k of X. -/
theorem merge_exact [DecidableEq R] (k : Nat) (S : R → K) (idLt : R → R → Prop)
    (ho : IdOrder idLt) (xs : List R) (hxs : xs.Nodup) (C : R → Prop)
    (hC : ∀ x, C x → x ∈ xs) (hTop : ∀ r, TopK k S idLt (· ∈ xs) r → C r) (r : R) :
    TopK k S idLt C r ↔ TopK k S idLt (· ∈ xs) r := by
  constructor
  · intro ⟨hCr, hL⟩
    refine ⟨hC r hCr, fun L hLn hin => ?_⟩
    apply Nat.lt_of_not_le; intro hkL
    have hk : k ≤ xs.length :=
      Nat.le_trans hkL (length_le_of_nodup_subset hLn (fun x hx => (hin x hx).1))
    have ⟨T, hTn, hTl, hT⟩ := exists_topK k S idLt ho xs hxs hk
    have habove : ∀ t ∈ T, Beats S idLt t r := by
      intro t ht
      by_cases htr : t = r
      · subst htr; exact absurd ((hT t ht).2 L hLn hin) (by omega)
      · cases beats_total (S := S) ho htr with
        | inl h => exact h
        | inr h =>
          exact absurd ((hT t ht).2 L hLn
            (fun x hx => ⟨(hin x hx).1, beats_trans ho (hin x hx).2 h⟩)) (by omega)
    have := hL T hTn (fun t ht => ⟨hTop t (hT t ht), habove t ht⟩)
    omega
  · intro h
    exact ⟨hTop r h, fun L hLn hin => h.2 L hLn (fun x hx => ⟨hC x (hin x hx).1, (hin x hx).2⟩)⟩

/-- Coordinator merge (VEC-1 §9 item 3): shard answers `ans s` drawn from shard s; if each
row of the global top k is in its own shard's answer, the top k of the union of the answers is
the global top k. -/
theorem merge_shards [DecidableEq R] {Sh : Type} (k : Nat) (S : R → K) (idLt : R → R → Prop)
    (ho : IdOrder idLt) (xs : List R) (hxs : xs.Nodup) (shard : R → Sh)
    (ans : Sh → R → Prop) (hans : ∀ s x, ans s x → x ∈ xs ∧ shard x = s)
    (hcover : ∀ r, TopK k S idLt (· ∈ xs) r → ans (shard r) r) (r : R) :
    TopK k S idLt (fun x => ∃ s, ans s x) r ↔ TopK k S idLt (· ∈ xs) r :=
  merge_exact k S idLt ho xs hxs _ (fun x ⟨s, h⟩ => (hans s x h).1)
    (fun r h => ⟨shard r, hcover r h⟩) r

/-- Class composition, `exact` (VEC-1 §9 item 3): `exact` shards give an `exact` answer. -/
theorem compose_exact [DecidableEq R] {Sh : Type} (k : Nat) (S : R → K) (idLt : R → R → Prop)
    (ho : IdOrder idLt) (xs : List R) (hxs : xs.Nodup) (shard : R → Sh)
    (ans : Sh → R → Prop)
    (hexact : ∀ s x, ans s x ↔ TopK k S idLt (fun y => y ∈ xs ∧ shard y = s) x) (r : R) :
    TopK k S idLt (fun x => ∃ s, ans s x) r ↔ TopK k S idLt (· ∈ xs) r :=
  merge_shards k S idLt ho xs hxs shard ans
    (fun s x h => ((hexact s x).mp h).1)
    (fun r h => (hexact (shard r) r).mpr
      ⟨⟨h.1, rfl⟩, fun L hLn hin => h.2 L hLn (fun x hx => ⟨(hin x hx).1.1, (hin x hx).2⟩)⟩) r

/-- Class composition, `bounded(δ)` (VEC-1 §9 item 3): the merged answer is wrong only if a row
of the true global top k is missing from its own shard's list; the union bound of §4.3 is
therefore over the k true rows, not over shards. -/
theorem compose_failure_event [DecidableEq R] {Sh : Type} (k : Nat) (S : R → K)
    (idLt : R → R → Prop) (ho : IdOrder idLt) (xs : List R) (hxs : xs.Nodup)
    (shard : R → Sh) (ans : Sh → R → Prop) (hans : ∀ s x, ans s x → x ∈ xs ∧ shard x = s)
    (hfail : ¬ ∀ r, (TopK k S idLt (fun x => ∃ s, ans s x) r ↔ TopK k S idLt (· ∈ xs) r)) :
    ∃ r, TopK k S idLt (· ∈ xs) r ∧ ¬ ans (shard r) r := by
  apply Classical.byContradiction
  intro hno
  apply hfail
  apply merge_shards k S idLt ho xs hxs shard ans hans
  intro r h
  apply Classical.byContradiction
  intro hn
  exact hno ⟨r, h, hn⟩

/-- One row of Lemma C: a row r of the top k of X whose own bound holds (U r ≥ S r) is never
pruned by a threshold τ that k rows of X reach. Nothing is assumed about any other row's U. -/
theorem pruned_cover (k : Nat) (S U : R → K) (idLt : R → R → Prop) (X : R → Prop)
    (scored : R → Bool) (τ : K) (W : List R) (hWnd : W.Nodup) (hWk : k ≤ W.length)
    (hW : ∀ w ∈ W, X w ∧ τ ≤ S w) (r : R) (hr : TopK k S idLt X r) (hUr : S r ≤ U r)
    (hprune : scored r = false → U r < τ) : scored r = true := by
  cases h : scored r
  · have h1 := hprune h
    have hlt : S r < τ := by grind
    have := hr.2 W hWnd (fun w hw => ⟨(hW w hw).1, Or.inl (by have := (hW w hw).2; grind)⟩)
    omega
  · rfl

/-- Lemma C with the hypothesis the bounded theorem has (VEC-1 §4.3): U ≥ S only on the rows of
the true top k. The top k of the exactly scored rows is still the top k of all rows. -/
theorem lemma_C_true_rows [DecidableEq R] (k : Nat) (S U : R → K) (idLt : R → R → Prop)
    (ho : IdOrder idLt) (xs : List R) (hxs : xs.Nodup) (scored : R → Bool) (τ : K)
    (W : List R) (hWnd : W.Nodup) (hWk : k ≤ W.length) (hW : ∀ w ∈ W, w ∈ xs ∧ τ ≤ S w)
    (hU : ∀ i, TopK k S idLt (· ∈ xs) i → S i ≤ U i)
    (hprune : ∀ i, i ∈ xs → scored i = false → U i < τ) (r : R) :
    TopK k S idLt (fun i => i ∈ xs ∧ scored i = true) r ↔ TopK k S idLt (· ∈ xs) r :=
  merge_exact k S idLt ho xs hxs _ (fun _ h => h.1)
    (fun i h => ⟨h.1, pruned_cover k S U idLt (· ∈ xs) scored τ W hWnd hWk hW i h (hU i h)
      (hprune i h.1)⟩) r

/-- Shards that prune (VEC-1 §9 item 3, all three bullets). Shard s prunes its unscored rows
against its own threshold `τ s`, which k rows `W s` of the whole store reach (its own rows, or
rows of other shards when τ was forwarded), and returns the top k of its exactly scored rows.
If U ≥ S holds on the true global top k, the top k of the union of the shard answers is the
exact global top k. -/
theorem compose_pruned_shards [DecidableEq R] {Sh : Type} (k : Nat) (S U : R → K)
    (idLt : R → R → Prop) (ho : IdOrder idLt) (xs : List R) (hxs : xs.Nodup)
    (shard : R → Sh) (scored : R → Bool) (τ : Sh → K) (W : Sh → List R)
    (hW : ∀ s, (W s).Nodup ∧ k ≤ (W s).length ∧ ∀ w ∈ W s, w ∈ xs ∧ τ s ≤ S w)
    (hprune : ∀ i, i ∈ xs → scored i = false → U i < τ (shard i))
    (ans : Sh → R → Prop)
    (hans : ∀ s x, ans s x ↔
      TopK k S idLt (fun y => (y ∈ xs ∧ shard y = s) ∧ scored y = true) x)
    (hU : ∀ i, TopK k S idLt (· ∈ xs) i → S i ≤ U i) (r : R) :
    TopK k S idLt (fun x => ∃ s, ans s x) r ↔ TopK k S idLt (· ∈ xs) r :=
  merge_shards k S idLt ho xs hxs shard ans
    (fun s x h => ((hans s x).mp h).1.1)
    (fun i h => (hans (shard i) i).mpr
      ⟨⟨⟨h.1, rfl⟩, pruned_cover k S U idLt (· ∈ xs) scored (τ (shard i)) (W (shard i))
          (hW (shard i)).1 (hW (shard i)).2.1 (hW (shard i)).2.2 i h (hU i h) (hprune i h.1)⟩,
        fun L hLn hin => h.2 L hLn (fun x hx => ⟨(hin x hx).1.1.1, (hin x hx).2⟩)⟩) r

/-- Class composition, `bounded(δ)`, deterministic half (VEC-1 §4.3 theorem, §9 item 3): if the
merged answer of pruning shards is not the exact global top k, some row of the true global top
k has its own U below its own score. The event is indexed by the true rows only. -/
theorem bounded_failure_event [DecidableEq R] {Sh : Type} (k : Nat) (S U : R → K)
    (idLt : R → R → Prop) (ho : IdOrder idLt) (xs : List R) (hxs : xs.Nodup)
    (shard : R → Sh) (scored : R → Bool) (τ : Sh → K) (W : Sh → List R)
    (hW : ∀ s, (W s).Nodup ∧ k ≤ (W s).length ∧ ∀ w ∈ W s, w ∈ xs ∧ τ s ≤ S w)
    (hprune : ∀ i, i ∈ xs → scored i = false → U i < τ (shard i))
    (ans : Sh → R → Prop)
    (hans : ∀ s x, ans s x ↔
      TopK k S idLt (fun y => (y ∈ xs ∧ shard y = s) ∧ scored y = true) x)
    (hfail : ¬ ∀ r, (TopK k S idLt (fun x => ∃ s, ans s x) r ↔ TopK k S idLt (· ∈ xs) r)) :
    ∃ r, TopK k S idLt (· ∈ xs) r ∧ U r < S r := by
  apply Classical.byContradiction
  intro hno
  apply hfail
  apply compose_pruned_shards k S U idLt ho xs hxs shard scored τ W hW hprune ans hans
  intro i h
  apply Classical.byContradiction
  intro hn
  exact hno ⟨i, h, by grind⟩

/-- A strictly increasing map `f : K → K'` reflects `<`. -/
theorem strictMono_lt_iff {K' : Type} [Carrier K'] {f : K → K'}
    (hf : ∀ a b, a < b → f a < f b) (a b : K) : f a < f b ↔ a < b := by
  constructor
  · intro h
    cases LinearOrder.trichotomy a b with
    | inl hab => exact hab
    | inr hab => cases hab with
      | inl heq => subst heq; exact absurd h (Preorder.lt_irrefl _)
      | inr hba => exact absurd (Preorder.lt_trans h (hf b a hba)) (Preorder.lt_irrefl _)
  · exact hf a b

/-- A strictly increasing map `f : K → K'` is injective. -/
theorem strictMono_eq_iff {K' : Type} [Carrier K'] {f : K → K'}
    (hf : ∀ a b, a < b → f a < f b) (a b : K) : f a = f b ↔ a = b := by
  constructor
  · intro h
    cases LinearOrder.trichotomy a b with
    | inl hab => have := hf a b hab; exact absurd (h ▸ this) (Preorder.lt_irrefl _)
    | inr hab => cases hab with
      | inl heq => exact heq
      | inr hba => have := hf b a hba; exact absurd (h ▸ this) (Preorder.lt_irrefl _)
  · intro h; subst h; rfl

/-- Strictly increasing re-scaling of S preserves `Beats` (F9). -/
theorem beats_of_strictMono {K' : Type} [Carrier K'] {f : K → K'}
    (hf : ∀ a b, a < b → f a < f b) (S : R → K) (idLt : R → R → Prop) (x r : R) :
    Beats (fun i => f (S i)) idLt x r ↔ Beats S idLt x r := by
  unfold Beats
  rw [strictMono_lt_iff hf, strictMono_eq_iff hf]

/-- Strictly increasing re-scaling of S preserves `TopK` (F9). -/
theorem topK_of_strictMono {K' : Type} [Carrier K'] {f : K → K'}
    (hf : ∀ a b, a < b → f a < f b) (k : Nat) (S : R → K) (idLt : R → R → Prop)
    (X : R → Prop) (r : R) :
    TopK k (fun i => f (S i)) idLt X r ↔ TopK k S idLt X r := by
  unfold TopK
  constructor
  · intro ⟨hX, hL⟩
    exact ⟨hX, fun L hnd hin =>
      hL L hnd (fun x hx => ⟨(hin x hx).1, (beats_of_strictMono hf S idLt x r).mpr (hin x hx).2⟩)⟩
  · intro ⟨hX, hL⟩
    exact ⟨hX, fun L hnd hin =>
      hL L hnd (fun x hx => ⟨(hin x hx).1, (beats_of_strictMono hf S idLt x r).mp (hin x hx).2⟩)⟩

/-- Pruning on the `S` scale (with `U` rounded up and `τ` converted down to `S`'s scale)
preserves `TopK` of any strictly increasing re-scaling `f ∘ S` (F9). -/
theorem lemma_C_rescaled {K' : Type} [Carrier K'] [DecidableEq R] {f : K → K'}
    (hf : ∀ a b, a < b → f a < f b)
    (k : Nat) (S U : R → K) (idLt : R → R → Prop) (ho : IdOrder idLt)
    (xs : List R) (hxs : xs.Nodup) (scored : R → Bool) (τ : K)
    (W : List R) (hWnd : W.Nodup) (hWk : k ≤ W.length)
    (hW : ∀ w ∈ W, w ∈ xs ∧ τ ≤ S w)
    (hU : ∀ i, TopK k (fun j => f (S j)) idLt (· ∈ xs) i → S i ≤ U i)
    (hprune : ∀ i, i ∈ xs → scored i = false → U i < τ) (r : R) :
    TopK k (fun j => f (S j)) idLt (fun i => i ∈ xs ∧ scored i = true) r ↔
    TopK k (fun j => f (S j)) idLt (· ∈ xs) r := by
  rw [topK_of_strictMono hf, topK_of_strictMono hf]
  exact lemma_C_true_rows k S U idLt ho xs hxs scored τ W hWnd hWk hW
    (fun i hi => hU i ((topK_of_strictMono hf k S idLt (· ∈ xs) i).mpr hi)) hprune r

/-- Zig's exact cosine comparison key (`src/query/vector_exact_acc.zig:193-215`):
orders by `K = sign(dot)·dot²/‖v‖²` via cross-multiplication `da²·mb < db²·ma` (inverted when
both dots are negative). -/
def CosineKeyLt (da ma db mb : K) : Prop :=
  (da < 0 ∧ 0 ≤ db) ∨
  (da = 0 ∧ 0 < db) ∨
  (0 < da ∧ 0 < db ∧ da * da * mb < db * db * ma) ∨
  (da < 0 ∧ db < 0 ∧ db * db * ma < da * da * mb)

/-- Zig's exact cosine equality condition (`src/query/vector_exact_acc.zig:193-215`). -/
def CosineKeyEq (da ma db mb : K) : Prop :=
  (da = 0 ∧ db = 0) ∨
  (0 < da ∧ 0 < db ∧ da * da * mb = db * db * ma) ∨
  (da < 0 ∧ db < 0 ∧ da * da * mb = db * db * ma)

/-- Helper: for positive x, y in an ordered ring, x² < y² ↔ x < y. -/
theorem sq_lt_sq_iff_of_pos {x y : K} (hx : 0 < x) (hy : 0 < y) :
    x * x < y * y ↔ x < y := by
  constructor
  · intro h
    apply Classical.byContradiction
    intro hn
    have hle : y ≤ x := by grind
    have h1 : y * y ≤ y * x := OrderedRing.mul_le_mul_of_nonneg_left hle (Preorder.le_of_lt hy)
    have h2 : y * x ≤ x * x := OrderedRing.mul_le_mul_of_nonneg_right hle (Preorder.le_of_lt hx)
    grind
  · intro h
    have h1 : x * x < x * y := OrderedRing.mul_lt_mul_of_pos_left h hx
    have h2 : x * y < y * y := OrderedRing.mul_lt_mul_of_pos_right h hy
    exact Preorder.lt_trans h1 h2

/-- Zig's cosine key strict order (`vector_exact_acc.zig:193-215`) is equivalent to the true
cross-multiplied cosine order `da · νb < db · νa` for any positive norms `νa, νb` (F9). -/
theorem zig_cosine_lt_iff {da db νa νb : K} (hνa : 0 < νa) (hνb : 0 < νb) :
    CosineKeyLt da (νa * νa) db (νb * νb) ↔ da * νb < db * νa := by
  unfold CosineKeyLt
  constructor
  · intro h
    rcases h with ⟨ha, hb⟩ | ⟨ha, hb⟩ | ⟨ha, hb, hsq⟩ | ⟨ha, hb, hsq⟩
    · have h1 : da * νb < 0 := by
        have := OrderedRing.mul_lt_mul_of_pos_right ha hνb; grind
      have h2 : 0 ≤ db * νa := OrderedRing.mul_nonneg hb (Preorder.le_of_lt hνa)
      grind
    · have h2 : 0 < db * νa := OrderedRing.mul_pos hb hνa
      rw [ha, Semiring.zero_mul]; exact h2
    · have hx : 0 < da * νb := OrderedRing.mul_pos ha hνb
      have hy : 0 < db * νa := OrderedRing.mul_pos hb hνa
      have hsq' : (da * νb) * (da * νb) < (db * νa) * (db * νa) := by grind
      exact (sq_lt_sq_iff_of_pos hx hy).mp hsq'
    · have hx : 0 < (-db) * νa := OrderedRing.mul_pos (by grind) hνa
      have hy : 0 < (-da) * νb := OrderedRing.mul_pos (by grind) hνb
      have hsq' : ((-db) * νa) * ((-db) * νa) < ((-da) * νb) * ((-da) * νb) := by grind
      have hlt := (sq_lt_sq_iff_of_pos hx hy).mp hsq'
      grind
  · intro hlt
    cases LinearOrder.trichotomy da 0 with
    | inl ha =>
      cases LinearOrder.trichotomy db 0 with
      | inl hb =>
        right; right; right
        refine ⟨ha, hb, ?_⟩
        have hx : 0 < (-db) * νa := OrderedRing.mul_pos (by grind) hνa
        have hy : 0 < (-da) * νb := OrderedRing.mul_pos (by grind) hνb
        have hsq' := (sq_lt_sq_iff_of_pos hx hy).mpr (by grind)
        grind
      | inr hb =>
        left; exact ⟨ha, by grind⟩
    | inr ha => cases ha with
      | inl ha0 =>
        right; left
        refine ⟨ha0, ?_⟩
        have hdb : 0 < db * νa := by rw [ha0, Semiring.zero_mul] at hlt; exact hlt
        apply Classical.byContradiction
        intro hn
        have hle : db ≤ 0 := by grind
        have : db * νa ≤ 0 * νa := OrderedRing.mul_le_mul_of_nonneg_right hle (Preorder.le_of_lt hνa)
        rw [Semiring.zero_mul] at this
        grind
      | inr ha_pos =>
        have hdb_pos : 0 < db := by
          have h1 : 0 < da * νb := OrderedRing.mul_pos ha_pos hνb
          have h2 : 0 < db * νa := by grind
          apply Classical.byContradiction
          intro hn
          have hle : db ≤ 0 := by grind
          have : db * νa ≤ 0 * νa := OrderedRing.mul_le_mul_of_nonneg_right hle (Preorder.le_of_lt hνa)
          grind
        right; right; left
        refine ⟨ha_pos, hdb_pos, ?_⟩
        have hx : 0 < da * νb := OrderedRing.mul_pos ha_pos hνb
        have hy : 0 < db * νa := OrderedRing.mul_pos hdb_pos hνa
        have hsq' := (sq_lt_sq_iff_of_pos hx hy).mpr hlt
        grind

/-- Zig's cosine key equality (`vector_exact_acc.zig:193-215`) is equivalent to the true
cross-multiplied cosine equality `da · νb = db · νa` for any positive norms `νa, νb` (F9). -/
theorem zig_cosine_eq_iff {da db νa νb : K} (hνa : 0 < νa) (hνb : 0 < νb) :
    CosineKeyEq da (νa * νa) db (νb * νb) ↔ da * νb = db * νa := by
  unfold CosineKeyEq
  constructor
  · intro h
    rcases h with ⟨ha, hb⟩ | ⟨ha, hb, hsq⟩ | ⟨ha, hb, hsq⟩
    · rw [ha, hb, Semiring.zero_mul, Semiring.zero_mul]
    · have hx : 0 ≤ da * νb := Preorder.le_of_lt (OrderedRing.mul_pos ha hνb)
      have hy : 0 ≤ db * νa := Preorder.le_of_lt (OrderedRing.mul_pos hb hνa)
      have h1 : da * νb ≤ db * νa := le_of_mul_self_le hy (by grind)
      have h2 : db * νa ≤ da * νb := le_of_mul_self_le hx (by grind)
      exact PartialOrder.le_antisymm h1 h2
    · have hx : 0 ≤ (-da) * νb := Preorder.le_of_lt (OrderedRing.mul_pos (by grind) hνb)
      have hy : 0 ≤ (-db) * νa := Preorder.le_of_lt (OrderedRing.mul_pos (by grind) hνa)
      have h1 : (-da) * νb ≤ (-db) * νa := le_of_mul_self_le hy (by grind)
      have h2 : (-db) * νa ≤ (-da) * νb := le_of_mul_self_le hx (by grind)
      grind
  · intro heq
    cases LinearOrder.trichotomy da 0 with
    | inl ha =>
      have hb : db < 0 := by
        have h1 : da * νb < 0 := by
          have := OrderedRing.mul_lt_mul_of_pos_right ha hνb; grind
        apply Classical.byContradiction
        intro hn
        have : 0 ≤ db * νa := OrderedRing.mul_nonneg (by grind) (Preorder.le_of_lt hνa)
        grind
      right; right; exact ⟨ha, hb, by grind⟩
    | inr ha => cases ha with
      | inl ha0 =>
        have hb0 : db = 0 := by
          rw [ha0, Semiring.zero_mul] at heq
          cases LinearOrder.trichotomy db 0 with
          | inl hlt =>
            have : db * νa < 0 := by
              have := OrderedRing.mul_lt_mul_of_pos_right hlt hνa
              rw [Semiring.zero_mul] at this; exact this
            grind
          | inr hge => cases hge with
            | inl h0 => exact h0
            | inr hgt =>
              have : 0 < db * νa := OrderedRing.mul_pos hgt hνa
              grind
        left; exact ⟨ha0, hb0⟩
      | inr ha_pos =>
        have hb : 0 < db := by
          have h1 : 0 < da * νb := OrderedRing.mul_pos ha_pos hνb
          apply Classical.byContradiction
          intro hn
          have : db * νa ≤ 0 := by
            have := OrderedRing.mul_le_mul_of_nonneg_right (show db ≤ 0 by grind) (Preorder.le_of_lt hνa)
            grind
          grind
        right; left; exact ⟨ha_pos, hb, by grind⟩

/-- Zig's `rank` relation for `cosine` (`vector_exact_acc.zig:218`). -/
def CosineKeyBeats (d m : R → K) (idLt : R → R → Prop) (x r : R) : Prop :=
  CosineKeyLt (d r) (m r) (d x) (m x) ∨ (CosineKeyEq (d x) (m x) (d r) (m r) ∧ idLt x r)

/-- Zig's cosine `rank` equals D1 `Beats` on the true cosine score `S` (F9):
whenever `S i · (ν i · νq) = d i` with positive norms `ν i, νq > 0`. -/
theorem zig_cosine_beats_iff (S d ν : R → K) (νq : K) (idLt : R → R → Prop)
    (hνq : 0 < νq) (hν : ∀ i, 0 < ν i) (hS : ∀ i, S i * (ν i * νq) = d i) (x r : R) :
    CosineKeyBeats d (fun i => ν i * ν i) idLt x r ↔ Beats S idLt x r := by
  unfold CosineKeyBeats Beats
  rw [zig_cosine_lt_iff (hν r) (hν x), zig_cosine_eq_iff (hν x) (hν r)]
  have hpos : 0 < ν r * ν x * νq :=
    OrderedRing.mul_pos (OrderedRing.mul_pos (hν r) (hν x)) hνq
  have hSr := hS r
  have hSx := hS x
  have hlt_iff : d r * ν x < d x * ν r ↔ S r < S x := by
    have hmul_r : d r * ν x = S r * (ν r * ν x * νq) := by grind
    have hmul_x : d x * ν r = S x * (ν r * ν x * νq) := by grind
    rw [hmul_r, hmul_x]
    constructor
    · intro h
      apply Classical.byContradiction
      intro hn
      have : S x * (ν r * ν x * νq) ≤ S r * (ν r * ν x * νq) :=
        OrderedRing.mul_le_mul_of_nonneg_right (by grind) (Preorder.le_of_lt hpos)
      grind
    · intro h
      exact OrderedRing.mul_lt_mul_of_pos_right h hpos
  have heq_iff : d x * ν r = d r * ν x ↔ S x = S r := by
    have hmul_r : d r * ν x = S r * (ν r * ν x * νq) := by grind
    have hmul_x : d x * ν r = S x * (ν r * ν x * νq) := by grind
    rw [hmul_r, hmul_x]
    constructor
    · intro h
      cases LinearOrder.trichotomy (S x) (S r) with
      | inl hlt =>
        have := OrderedRing.mul_lt_mul_of_pos_right hlt hpos; grind
      | inr hge => cases hge with
        | inl heq => exact heq
        | inr hgt =>
          have := OrderedRing.mul_lt_mul_of_pos_right hgt hpos; grind
    · intro h; rw [h]
  rw [hlt_iff, heq_iff]

/-- Single-scale outward-rounded cosine pruning witness (F9, no division in `K`):
if `U_cos` is an outward-rounded cosine upper bound on row `r` (`d r ≤ U_cos · (ν r · νq)`,
as produced by `stage_Q_cosine` or `bounded_cosine_upper`) and `τ_cos` is an outward-rounded
cosine lower bound on a witness row `w` (`τ_cos · (ν w · νq) ≤ d w`), then `U_cos < τ_cos`
implies `w` strictly beats `r` in Zig's cosine key order. -/
theorem zig_cosine_prune_witness {dr dw νr νw νq U_cos τ_cos : K}
    (hνr : 0 < νr) (hνw : 0 < νw) (hνq : 0 < νq)
    (hU : dr ≤ U_cos * (νr * νq)) (hτ : τ_cos * (νw * νq) ≤ dw) (hcmp : U_cos < τ_cos) :
    CosineKeyLt dr (νr * νr) dw (νw * νw) := by
  rw [zig_cosine_lt_iff hνr hνw]
  have h1 : dr * νw ≤ (U_cos * (νr * νq)) * νw :=
    OrderedRing.mul_le_mul_of_nonneg_right hU (Preorder.le_of_lt hνw)
  have hpos : 0 < νr * νw * νq :=
    OrderedRing.mul_pos (OrderedRing.mul_pos hνr hνw) hνq
  have h2 : U_cos * (νr * νw * νq) < τ_cos * (νr * νw * νq) :=
    OrderedRing.mul_lt_mul_of_pos_right hcmp hpos
  have h3 : (τ_cos * (νw * νq)) * νr ≤ dw * νr :=
    OrderedRing.mul_le_mul_of_nonneg_right hτ (Preorder.le_of_lt hνr)
  grind

/-- Repeated addition `n · x` in the carrier (expresses `(k · L) · δ' ≤ δ` without division). -/
def natMul : Nat → K → K
  | 0, _ => 0
  | n + 1, x => natMul n x + x

theorem natMul_add (a b : Nat) (x : K) : natMul (a + b) x = natMul a x + natMul b x := by
  induction b with
  | zero => simp [natMul]; grind
  | succ b ih =>
    rw [Nat.add_succ]
    simp only [natMul]
    rw [ih]; grind

theorem natMul_mul (a b : Nat) (x : K) : natMul (a * b) x = natMul a (natMul b x) := by
  induction a with
  | zero => simp [natMul]
  | succ a ih =>
    rw [Nat.succ_mul, natMul_add, ih]
    simp only [natMul]

theorem natMul_mono {a b : Nat} {x : K} (hab : a ≤ b) (hx : 0 ≤ x) : natMul a x ≤ natMul b x := by
  induction b with
  | zero =>
    have ha : a = 0 := by omega
    subst ha; exact Preorder.le_refl _
  | succ b ih =>
    by_cases h : a = b + 1
    · subst h; exact Preorder.le_refl _
    · have hab' : a ≤ b := by omega
      have h1 := ih hab'
      simp only [natMul]
      grind

/-- Sub-additive probability model on a sample space `Ω` with values in `K` (F10).
Captures the finite probability laws needed for the union bound; the measure-theoretic
construction of Haar measure on O(n) and Lemma B's Chernoff tail stay in VEC-1 §4.3. -/
structure ProbModel (Ω : Type) (K : Type) [Carrier K] where
  P : (Ω → Prop) → K
  nonneg : ∀ E, 0 ≤ P E
  empty : P (fun _ => False) = 0
  mono : ∀ {E F : Ω → Prop}, (∀ ω, E ω → F ω) → P E ≤ P F
  union_le : ∀ E F : Ω → Prop, P (fun ω => E ω ∨ F ω) ≤ P E + P F

omit [Carrier K] in
/-- `ProbModel` is inhabited (Dirac point mass at any `ω₀ : Ω` over `Carrier Int`). -/
noncomputable def diracProb {Ω : Type} (ω₀ : Ω) : ProbModel Ω Int where
  P := fun E => @ite _ (E ω₀) (Classical.propDecidable _) 1 0
  nonneg := fun E => by
    by_cases h : E ω₀ <;> simp [h]
  empty := by simp
  mono := fun h => by
    rename_i E F
    by_cases hE : E ω₀
    · have hF := h ω₀ hE; simp [hE, hF]
    · by_cases hF : F ω₀ <;> simp [hE, hF]
  union_le := fun E F => by
    by_cases hE : E ω₀ <;> by_cases hF : F ω₀ <;> simp [hE, hF]

/-- Finite union bound over a list of events (F10):
if `P(E i) ≤ p` for every `i ∈ is`, then `P(∃ i ∈ is, E i) ≤ is.length · p`. -/
theorem union_bound_list {Ω I : Type} (M : ProbModel Ω K) (is : List I)
    (E : I → Ω → Prop) (p : K) (hE : ∀ i ∈ is, M.P (E i) ≤ p) :
    M.P (fun ω => ∃ i ∈ is, E i ω) ≤ natMul is.length p := by
  induction is with
  | nil =>
    have hsub : ∀ ω, (∃ i ∈ ([] : List I), E i ω) → False := fun _ ⟨_, hm, _⟩ => by cases hm
    have hle := M.mono hsub
    rw [M.empty] at hle
    simpa [natMul] using hle
  | cons a t ih =>
    have hsub : ∀ ω, (∃ i ∈ a :: t, E i ω) → E a ω ∨ (∃ i ∈ t, E i ω) := by
      intro ω ⟨i, hi, hEi⟩
      cases List.mem_cons.mp hi with
      | inl hia => exact Or.inl (hia ▸ hEi)
      | inr hit => exact Or.inr ⟨i, hit, hEi⟩
    have h1 := M.mono hsub
    have h2 := M.union_le (E a) (fun ω => ∃ i ∈ t, E i ω)
    have ha := hE a (List.mem_cons_self ..)
    have ht := ih (fun i hi => hE i (List.mem_cons_of_mem _ hi))
    simp only [List.length_cons, natMul]
    grind

/-- Two-level finite union bound (F10, CP03FIX F5):
over a list `T` of at most `k` rows, each tested at most `L` levels, with per-test
probability `≤ δ'` (`0 ≤ δ'`), the union probability is at most `(k · L) · δ'`. -/
theorem union_bound_nested {Ω Lv : Type} (M : ProbModel Ω K)
    (k L : Nat) (T : List R) (hTk : T.length ≤ k)
    (levels : R → List Lv) (hL : ∀ r ∈ T, (levels r).length ≤ L)
    (E : R → Lv → Ω → Prop) (δ' : K) (hδ' : 0 ≤ δ')
    (hE : ∀ r ∈ T, ∀ l ∈ levels r, M.P (E r l) ≤ δ') :
    M.P (fun ω => ∃ r ∈ T, ∃ l ∈ levels r, E r l ω) ≤ natMul (k * L) δ' := by
  have hrow : ∀ r ∈ T, M.P (fun ω => ∃ l ∈ levels r, E r l ω) ≤ natMul L δ' := by
    intro r hr
    have h1 := union_bound_list M (levels r) (E r) δ' (hE r hr)
    have h2 := natMul_mono (hL r hr) hδ'
    grind
  have h1 := union_bound_list M T (fun r ω => ∃ l ∈ levels r, E r l ω) (natMul L δ') hrow
  rw [← natMul_mul] at h1
  have hmul : T.length * L ≤ k * L := Nat.mul_le_mul_right L hTk
  have h2 := natMul_mono hmul hδ'
  grind

/-- Multi-level pruning failure event (VEC-1 §4.3, CP03FIX F5, F10):
each row `i` is tested at levels `levels i`; an unscored row was pruned at some level
`l ∈ levels i` with `U_lvl i l < τ (shard i)`. A wrong merged answer implies some true global
top-k row had `U_lvl r l < S r` at one of its tested levels. -/
theorem bounded_failure_event_levels [DecidableEq R] {Sh Lv : Type} (k : Nat) (S : R → K)
    (idLt : R → R → Prop) (ho : IdOrder idLt) (xs : List R) (hxs : xs.Nodup)
    (shard : R → Sh) (levels : R → List Lv) (U_lvl : R → Lv → K)
    (scored : R → Bool) (τ : Sh → K) (W : Sh → List R)
    (hW : ∀ s, (W s).Nodup ∧ k ≤ (W s).length ∧ ∀ w ∈ W s, w ∈ xs ∧ τ s ≤ S w)
    (hprune : ∀ i, i ∈ xs → scored i = false → ∃ l ∈ levels i, U_lvl i l < τ (shard i))
    (ans : Sh → R → Prop)
    (hans : ∀ s x, ans s x ↔
      TopK k S idLt (fun y => (y ∈ xs ∧ shard y = s) ∧ scored y = true) x)
    (hfail : ¬ ∀ r, (TopK k S idLt (fun x => ∃ s, ans s x) r ↔ TopK k S idLt (· ∈ xs) r)) :
    ∃ r, TopK k S idLt (· ∈ xs) r ∧ ∃ l ∈ levels r, U_lvl r l < S r := by
  apply Classical.byContradiction
  intro hno
  apply hfail
  apply merge_shards k S idLt ho xs hxs shard ans (fun s x h => ((hans s x).mp h).1.1)
  intro r hr
  refine (hans (shard r) r).mpr ⟨⟨⟨hr.1, rfl⟩, ?_⟩,
    fun L hLn hin => hr.2 L hLn (fun x hx => ⟨(hin x hx).1.1.1, (hin x hx).2⟩)⟩
  cases hs : scored r
  · have ⟨l, hl, hlt⟩ := hprune r hr.1 hs
    have hge : S r ≤ U_lvl r l := by
      apply Classical.byContradiction
      intro hn
      exact hno ⟨r, hr, l, hl, by grind⟩
    have hrlt : S r < τ (shard r) := by grind
    have ⟨hWnd, hWk, hWin⟩ := hW (shard r)
    have hlen := hr.2 (W (shard r)) hWnd (fun w hw =>
      ⟨(hWin w hw).1, Or.inl (by have := (hWin w hw).2; grind)⟩)
    omega
  · rfl

/-- Bounded-class probability theorem (VEC-1 §4.3 theorem, CP03FIX F5, F10):
with per-test budget `δ'` satisfying `(k · L) · δ' ≤ δ`, if every `(true row r, level l)` test
fails with probability `≤ δ'` (discharged by Lemma B in VEC-1 §4.3), then the merged answer
over any number of rows `n`, parts and shards differs from the exact global top k with
probability at most `δ`. Scan order, `τ` (including forwarded `τ`), and `W` may all depend
on the seed `ω`. -/
theorem bounded_class_prob [DecidableEq R] {Sh Lv Ω : Type} (M : ProbModel Ω K)
    (k L : Nat) (δ δ' : K) (hδ' : 0 ≤ δ') (hbudget : natMul (k * L) δ' ≤ δ)
    (S : R → K) (idLt : R → R → Prop) (ho : IdOrder idLt) (xs : List R) (hxs : xs.Nodup)
    (shard : R → Sh) (levels : R → List Lv) (hL : ∀ r ∈ xs, (levels r).length ≤ L)
    (U_lvl : Ω → R → Lv → K) (scored : Ω → R → Bool)
    (τ : Ω → Sh → K) (W : Ω → Sh → List R) (ans : Ω → Sh → R → Prop)
    (hW : ∀ ω s, (W ω s).Nodup ∧ k ≤ (W ω s).length ∧ ∀ w ∈ W ω s, w ∈ xs ∧ τ ω s ≤ S w)
    (hprune : ∀ ω i, i ∈ xs → scored ω i = false → ∃ l ∈ levels i, U_lvl ω i l < τ ω (shard i))
    (hans : ∀ ω s x, ans ω s x ↔
      TopK k S idLt (fun y => (y ∈ xs ∧ shard y = s) ∧ scored ω y = true) x)
    (hLB : ∀ r, TopK k S idLt (· ∈ xs) r → ∀ l ∈ levels r, M.P (fun ω => U_lvl ω r l < S r) ≤ δ') :
    M.P (fun ω => ¬ ∀ r, (TopK k S idLt (fun x => ∃ s, ans ω s x) r ↔ TopK k S idLt (· ∈ xs) r)) ≤ δ := by
  letI : DecidablePred (TopK k S idLt (· ∈ xs)) := fun _ => Classical.propDecidable _
  let T : List R := xs.filter (fun r => decide (TopK k S idLt (· ∈ xs) r))
  have hTmem : ∀ r, r ∈ T ↔ TopK k S idLt (· ∈ xs) r := by
    intro r
    simp only [T, List.mem_filter, decide_eq_true_eq]
    exact ⟨fun h => h.2, fun h => ⟨h.1, h⟩⟩
  have hTnd : T.Nodup := List.Pairwise.filter _ hxs
  have hTk : T.length ≤ k := topK_length_le ho T hTnd (fun r hr => (hTmem r).mp hr)
  have hsub : ∀ ω,
      (¬ ∀ r, (TopK k S idLt (fun x => ∃ s, ans ω s x) r ↔ TopK k S idLt (· ∈ xs) r)) →
      ∃ r ∈ T, ∃ l ∈ levels r, U_lvl ω r l < S r := by
    intro ω hfail
    have ⟨r, hr, l, hl, hlt⟩ := bounded_failure_event_levels k S idLt ho xs hxs shard levels
      (U_lvl ω) (scored ω) (τ ω) (W ω) (hW ω) (hprune ω) (ans ω) (hans ω) hfail
    exact ⟨r, (hTmem r).mpr hr, l, hl, hlt⟩
  have h1 := M.mono hsub
  have h2 := union_bound_nested M k L T hTk levels
    (fun r hr => hL r ((hTmem r).mp hr).1)
    (fun r l ω => U_lvl ω r l < S r) δ' hδ'
    (fun r hr l hl => hLB r ((hTmem r).mp hr) l hl)
  grind

/-- Overlapping-shard merge (F11): drops the functional `shard : R → Sh` assumption so a row
may reside in multiple shards (e.g. during a shard split). The predicate union `∃ s, ans s x`
deduplicates rows across shards; if every global top-k row appears in at least one shard's
answer, the top k of the deduplicated union is the exact global top k. -/
theorem merge_overlapping_shards [DecidableEq R] {Sh : Type} (k : Nat) (S : R → K)
    (idLt : R → R → Prop) (ho : IdOrder idLt) (xs : List R) (hxs : xs.Nodup)
    (inShard : Sh → R → Prop) (ans : Sh → R → Prop)
    (hans : ∀ s x, ans s x → x ∈ xs ∧ inShard s x)
    (hcover : ∀ r, TopK k S idLt (· ∈ xs) r → ∃ s, ans s r) (r : R) :
    TopK k S idLt (fun x => ∃ s, ans s x) r ↔ TopK k S idLt (· ∈ xs) r :=
  merge_exact k S idLt ho xs hxs _ (fun x ⟨s, h⟩ => (hans s x h).1) hcover r

/-- Exact composition with overlapping shards (F11): when every row of `xs` belongs to at least
one shard (possibly more than one during a split) and every shard returns the exact top k of
its rows, the top k of the deduplicated union is the exact global top k. -/
theorem compose_exact_overlapping_shards [DecidableEq R] {Sh : Type} (k : Nat) (S : R → K)
    (idLt : R → R → Prop) (ho : IdOrder idLt) (xs : List R) (hxs : xs.Nodup)
    (inShard : Sh → R → Prop) (hcov : ∀ x ∈ xs, ∃ s, inShard s x)
    (ans : Sh → R → Prop)
    (hexact : ∀ s x, ans s x ↔ TopK k S idLt (fun y => y ∈ xs ∧ inShard s y) x) (r : R) :
    TopK k S idLt (fun x => ∃ s, ans s x) r ↔ TopK k S idLt (· ∈ xs) r :=
  merge_overlapping_shards k S idLt ho xs hxs inShard ans
    (fun s x h => ((hexact s x).mp h).1)
    (fun r h =>
      let ⟨s, hs⟩ := hcov r h.1
      ⟨s, (hexact s r).mpr ⟨⟨h.1, hs⟩,
        fun L hLn hin => h.2 L hLn (fun x hx => ⟨(hin x hx).1.1, (hin x hx).2⟩)⟩⟩) r

/-- Revision-resolved row set induces a valid `IdOrder` on its live entries (F11):
even when raw shard entries may hold multiple revisions of the same id, once the coordinator
resolves revisions to a set `live` with at most one winning entry per id, the id byte order
`idLt` is a strict total order on distinct live entries. -/
theorem idOrder_live {E Id : Type} (idOf : E → Id) (idLt : Id → Id → Prop)
    (ho : IdOrder idLt) (live : List E)
    (huniq : ∀ a ∈ live, ∀ b ∈ live, idOf a = idOf b → a = b) :
    IdOrder (fun a b : { e : E // e ∈ live } => idLt (idOf a.1) (idOf b.1)) where
  irrefl := fun a => ho.irrefl (idOf a.1)
  trans := fun h1 h2 => ho.trans h1 h2
  total := fun {a b} hne =>
    ho.total (fun hid => hne (Subtype.ext (huniq a.1 a.2 b.1 b.2 hid)))

/-- Coordinator merge after revision resolution and id deduplication (F11):
raw shard answers `ans : Sh → E → Prop` may contain duplicate ids across shards or stale
revisions. Once the coordinator filters to the live winning revisions `live` (one entry per
id) and deduplicates via set union `∃ s, ans s e.1`, if every globally top-k live entry
appears in at least one shard's answer, ranking the resolved union yields the exact global
top k of `live`. -/
theorem merge_resolved_revisions [DecidableEq E] {Sh Id : Type} (k : Nat) (S : E → K)
    (idOf : E → Id) (idLt : Id → Id → Prop) (ho : IdOrder idLt)
    (live : List E) (hlive : live.Nodup)
    (huniq : ∀ a ∈ live, ∀ b ∈ live, idOf a = idOf b → a = b)
    (ans : Sh → E → Prop)
    (hcover : ∀ r : { e : E // e ∈ live },
      TopK k (fun e : { e : E // e ∈ live } => S e.1)
        (fun a b => idLt (idOf a.1) (idOf b.1)) (fun _ => True) r →
      ∃ s, ans s r.1)
    (r : { e : E // e ∈ live }) :
    TopK k (fun e : { e : E // e ∈ live } => S e.1)
      (fun a b => idLt (idOf a.1) (idOf b.1)) (fun e => ∃ s, ans s e.1) r ↔
    TopK k (fun e : { e : E // e ∈ live } => S e.1)
      (fun a b => idLt (idOf a.1) (idOf b.1)) (fun _ => True) r := by
  let xsSub : List { e : E // e ∈ live } := live.attach
  have hxsSub_mem : ∀ e : { e : E // e ∈ live }, e ∈ xsSub ↔ True := fun e => by
    simp [xsSub]
  have hxsSub_nd : xsSub.Nodup := by
    have hmap : xsSub.map Subtype.val = live := by simp [xsSub]
    have go : ∀ (L : List { e : E // e ∈ live }), (L.map Subtype.val).Nodup → L.Nodup := by
      intro L
      induction L with
      | nil => intro _; exact List.nodup_nil
      | cons a t ih =>
        intro h
        have ⟨h1, h2⟩ := List.nodup_cons.mp h
        exact List.nodup_cons.mpr ⟨fun hat => h1 (List.mem_map_of_mem hat), ih h2⟩
    exact go xsSub (hmap.symm ▸ hlive)
  have hho := idOrder_live idOf idLt ho live huniq
  have hiff : ∀ (e : { e : E // e ∈ live }),
      TopK k (fun x => S x.1) (fun a b => idLt (idOf a.1) (idOf b.1)) (· ∈ xsSub) e ↔
      TopK k (fun x => S x.1) (fun a b => idLt (idOf a.1) (idOf b.1)) (fun _ => True) e := by
    intro e
    unfold TopK
    simp only [hxsSub_mem]
  have hm := merge_exact k (fun e : { e : E // e ∈ live } => S e.1)
    (fun a b => idLt (idOf a.1) (idOf b.1)) hho xsSub hxsSub_nd
    (fun e => ∃ s, ans s e.1)
    (fun e _ => (hxsSub_mem e).mpr trivial)
    (fun e he => hcover e ((hiff e).mp he)) r
  exact Iff.trans hm (hiff r)

end Ranking

/-- The class a shard reports for one query; `bounded` = Lemma C pruning at the query's δ. -/
inductive ShardClass where
  | exact
  | bounded
  | approximate
  deriving DecidableEq, Repr

/-- The class of the merged answer (VEC-1 §2 item 2). -/
inductive AnswerClass (K : Type) where
  | exact
  | bounded (δ : K)
  | approximate

/-- The composition rule of VEC-1 §9 item 3 for a query with failure budget δ. -/
def answerClass (δ : K) (cs : List ShardClass) : AnswerClass K :=
  if ShardClass.approximate ∈ cs then .approximate
  else if ShardClass.bounded ∈ cs then .bounded δ
  else .exact

omit [Carrier K] in
/-- Class composition (VEC-1 §9 item 3): exact + exact = exact; exact/bounded(δ) with a bounded
shard stays bounded(δ); any approximate shard makes the answer approximate. -/
theorem class_composition (δ : K) (cs : List ShardClass) :
    ((∀ c ∈ cs, c = .exact) → answerClass δ cs = .exact) ∧
    ((∀ c ∈ cs, c ≠ .approximate) → ShardClass.bounded ∈ cs → answerClass δ cs = .bounded δ) ∧
    (ShardClass.approximate ∈ cs → answerClass δ cs = .approximate) := by
  refine ⟨fun h => ?_, fun h hb => ?_, fun h => ?_⟩
  · have ha : ShardClass.approximate ∉ cs := fun hm => by cases h _ hm
    have hb : ShardClass.bounded ∉ cs := fun hm => by cases h _ hm
    simp [answerClass, ha, hb]
  · have ha : ShardClass.approximate ∉ cs := fun hm => h _ hm rfl
    simp [answerClass, ha, hb]
  · simp [answerClass, h]

/-- Semantic soundness of `answerClass` (F7): links the class table to the merge theorems.
Given shards covering `xs` where every `.exact` shard returns its exact top k and every
`.bounded` shard prunes via Lemma C:
(1) when `answerClass δ (shards.map cls) = .exact`, the merged answer equals the exact global top k;
(2) when `answerClass δ (shards.map cls) = .bounded δ`, any discrepancy from the exact global
    top k implies a true global top-k row **in a bounded shard** violated `U r < S r`
    (exact shards contribute zero failure events). -/
theorem answerClass_sound {R Sh : Type} [DecidableEq R] (k : Nat) (δ : K) (S U : R → K)
    (idLt : R → R → Prop) (ho : IdOrder idLt) (xs : List R) (hxs : xs.Nodup)
    (shard : R → Sh) (shards : List Sh) (hshards : ∀ x ∈ xs, shard x ∈ shards)
    (cls : Sh → ShardClass)
    (scored : R → Bool) (τ : Sh → K) (W : Sh → List R) (ans : Sh → R → Prop)
    (hexact : ∀ s, cls s = .exact →
      ∀ x, ans s x ↔ TopK k S idLt (fun y => y ∈ xs ∧ shard y = s) x)
    (hbounded_W : ∀ s, cls s = .bounded →
      (W s).Nodup ∧ k ≤ (W s).length ∧ ∀ w ∈ W s, w ∈ xs ∧ τ s ≤ S w)
    (hbounded_prune : ∀ i, i ∈ xs → cls (shard i) = .bounded →
      scored i = false → U i < τ (shard i))
    (hbounded_ans : ∀ s, cls s = .bounded →
      ∀ x, ans s x ↔ TopK k S idLt (fun y => (y ∈ xs ∧ shard y = s) ∧ scored y = true) x) :
    (answerClass δ (shards.map cls) = .exact →
      ∀ r, TopK k S idLt (fun x => ∃ s ∈ shards, ans s x) r ↔ TopK k S idLt (· ∈ xs) r) ∧
    (answerClass δ (shards.map cls) = .bounded δ →
      (¬ ∀ r, (TopK k S idLt (fun x => ∃ s ∈ shards, ans s x) r ↔ TopK k S idLt (· ∈ xs) r)) →
      ∃ r, TopK k S idLt (· ∈ xs) r ∧ cls (shard r) = .bounded ∧ U r < S r) := by
  have hans_valid : ∀ s, cls s ≠ .approximate → ∀ x, ans s x → x ∈ xs ∧ shard x = s := by
    intro s hna x hx
    cases hcs : cls s with
    | exact => exact ((hexact s hcs x).mp hx).1
    | bounded => exact ((hbounded_ans s hcs x).mp hx).1.1
    | approximate => exact absurd hcs hna
  constructor
  · intro hcls r
    have hall : ∀ s ∈ shards, cls s = .exact := by
      intro s hs
      have hm : cls s ∈ shards.map cls := List.mem_map_of_mem hs
      unfold answerClass at hcls
      split at hcls
      · cases hcls
      · split at hcls
        · cases hcls
        · rename_i hna hnb
          cases hcs : cls s with
          | exact => rfl
          | bounded => exact absurd (hcs ▸ hm) hnb
          | approximate => exact absurd (hcs ▸ hm) hna
    apply merge_exact k S idLt ho xs hxs (fun x => ∃ s ∈ shards, ans s x)
      (fun x ⟨s, hs, hax⟩ => (hans_valid s (by rw [hall s hs]; intro h; cases h) x hax).1)
      (fun i hi => by
        have hsi : shard i ∈ shards := hshards i hi.1
        have hce : cls (shard i) = .exact := hall (shard i) hsi
        refine ⟨shard i, hsi, (hexact (shard i) hce i).mpr ?_⟩
        exact ⟨⟨hi.1, rfl⟩, fun L hLn hin => hi.2 L hLn (fun x hx => ⟨(hin x hx).1.1, (hin x hx).2⟩)⟩) r
  · intro hcls hfail
    have hnoapprox : ∀ s ∈ shards, cls s ≠ .approximate := by
      intro s hs heq
      have hm : ShardClass.approximate ∈ shards.map cls := heq ▸ List.mem_map_of_mem hs
      unfold answerClass at hcls
      simp [hm] at hcls
    apply Classical.byContradiction
    intro hno
    apply hfail
    intro r
    apply merge_exact k S idLt ho xs hxs (fun x => ∃ s ∈ shards, ans s x)
      (fun x ⟨s, hs, hax⟩ => (hans_valid s (hnoapprox s hs) x hax).1)
      (fun i hi => by
        have hsi : shard i ∈ shards := hshards i hi.1
        cases hcs : cls (shard i) with
        | exact =>
          refine ⟨shard i, hsi, (hexact (shard i) hcs i).mpr ?_⟩
          exact ⟨⟨hi.1, rfl⟩, fun L hLn hin => hi.2 L hLn (fun x hx => ⟨(hin x hx).1.1, (hin x hx).2⟩)⟩
        | bounded =>
          have hUi : S i ≤ U i := by
            apply Classical.byContradiction
            intro hn
            exact hno ⟨i, hi, hcs, by grind⟩
          have ⟨hWnd, hWk, hWin⟩ := hbounded_W (shard i) hcs
          have hsc : scored i = true :=
            pruned_cover k S U idLt (· ∈ xs) scored (τ (shard i)) (W (shard i))
              hWnd hWk hWin i hi hUi (hbounded_prune i hi.1 hcs)
          refine ⟨shard i, hsi, (hbounded_ans (shard i) hcs i).mpr ?_⟩
          exact ⟨⟨⟨hi.1, rfl⟩, hsc⟩,
            fun L hLn hin => hi.2 L hLn (fun x hx => ⟨(hin x hx).1.1.1, (hin x hx).2⟩)⟩
        | approximate => exact absurd hcs (hnoapprox (shard i) hsi)) r

/-- Per-shard answer class carrying each bounded shard's own failure budget `δ` (F7). -/
inductive ShardClassD (K : Type) where
  | exact
  | bounded (δ : K)
  | approximate

/-- Maximum of two carrier elements (defined via `LinearOrder`). -/
noncomputable def maxK (a b : K) : K :=
  @ite _ (a ≤ b) (Classical.propDecidable _) b a

theorem le_maxK_left (a b : K) : a ≤ maxK a b := by
  unfold maxK
  by_cases h : a ≤ b
  · simp [h]
  · simp [h]; exact Preorder.le_refl _

theorem le_maxK_right (a b : K) : b ≤ maxK a b := by
  unfold maxK
  by_cases h : a ≤ b
  · simp [h]; exact Preorder.le_refl _
  · simp [h]; grind

theorem maxK_eq_or (a b : K) : maxK a b = a ∨ maxK a b = b := by
  unfold maxK
  by_cases h : a ≤ b <;> simp [h]

/-- Per-shard δ composition rule (F7): all exact → exact; any approximate → approximate;
otherwise bounded(max δ_s over all bounded shards). -/
noncomputable def answerClassD : List (ShardClassD K) → AnswerClass K
  | [] => .exact
  | .approximate :: _ => .approximate
  | .exact :: t => answerClassD t
  | .bounded d :: t =>
    match answerClassD t with
    | .approximate => .approximate
    | .exact => .bounded d
    | .bounded m => .bounded (maxK d m)

/-- Class composition with per-shard δ (F7):
(1) all exact → exact;
(2) no approximate and at least one bounded shard → bounded(δ_max), where `δ_max` is the
    exact maximum of the bounded shards' δ values and is attained by one of them;
(3) any approximate → approximate. -/
theorem class_composition_delta (cs : List (ShardClassD K)) :
    ((∀ c ∈ cs, c = .exact) → answerClassD cs = .exact) ∧
    ((∀ c ∈ cs, c ≠ .approximate) → (∃ d, ShardClassD.bounded d ∈ cs) →
      ∃ δ_max, answerClassD cs = .bounded δ_max ∧
        (∀ d, ShardClassD.bounded d ∈ cs → d ≤ δ_max) ∧
        ShardClassD.bounded δ_max ∈ cs) ∧
    (ShardClassD.approximate ∈ cs → answerClassD cs = .approximate) := by
  induction cs with
  | nil =>
    refine ⟨fun _ => rfl, ?_, ?_⟩
    · intro _ ⟨_, hm⟩; cases hm
    · intro hm; cases hm
  | cons a t ih =>
    have ⟨ihE, ihB, ihA⟩ := ih
    refine ⟨?_, ?_, ?_⟩
    · intro hall
      have ha : a = .exact := hall a (List.mem_cons_self ..)
      subst ha
      exact ihE (fun c hc => hall c (List.mem_cons_of_mem _ hc))
    · intro hno ⟨d0, hd0⟩
      have hno_t : ∀ c ∈ t, c ≠ .approximate := fun c hc => hno c (List.mem_cons_of_mem _ hc)
      cases a with
      | approximate => exact absurd rfl (hno .approximate (List.mem_cons_self ..))
      | exact =>
        have hd0' : ∃ d, ShardClassD.bounded d ∈ t := by
          cases List.mem_cons.mp hd0 with
          | inl h => cases h
          | inr h => exact ⟨d0, h⟩
        have ⟨m, hm, hmax, hmem⟩ := ihB hno_t hd0'
        refine ⟨m, hm, ?_, List.mem_cons_of_mem _ hmem⟩
        intro d hd
        cases List.mem_cons.mp hd with
        | inl h => cases h
        | inr h => exact hmax d h
      | bounded d =>
        by_cases htB : ∃ d', ShardClassD.bounded d' ∈ t
        · have ⟨m, hm, hmax, hmem⟩ := ihB hno_t htB
          refine ⟨maxK d m, ?_, ?_, ?_⟩
          · simp [answerClassD, hm]
          · intro d' hd'
            cases List.mem_cons.mp hd' with
            | inl h => cases h; exact le_maxK_left d m
            | inr h => exact Preorder.le_trans (hmax d' h) (le_maxK_right d m)
          · cases maxK_eq_or d m with
            | inl h => rw [h]; exact List.mem_cons_self ..
            | inr h => rw [h]; exact List.mem_cons_of_mem _ hmem
        · have htE : ∀ c ∈ t, c = .exact := by
            intro c hc
            cases c with
            | exact => rfl
            | bounded d' => exact absurd ⟨d', hc⟩ htB
            | approximate => exact absurd rfl (hno_t .approximate hc)
          have hm := ihE htE
          refine ⟨d, ?_, ?_, List.mem_cons_self ..⟩
          · simp [answerClassD, hm]
          · intro d' hd'
            cases List.mem_cons.mp hd' with
            | inl h => cases h; exact Preorder.le_refl _
            | inr h => exact absurd ⟨d', h⟩ htB
    · intro ha
      cases List.mem_cons.mp ha with
      | inl h => subst h; rfl
      | inr h =>
        have ihA' := ihA h
        cases a with
        | approximate => rfl
        | exact => exact ihA'
        | bounded d => simp [answerClassD, ihA']

/-- Lift uniform `ShardClass` to `ShardClassD` at budget `δ`. -/
def toShardClassD (δ : K) : ShardClass → ShardClassD K
  | .exact => .exact
  | .bounded => .bounded δ
  | .approximate => .approximate

/-- When every bounded shard uses the same `δ`, `answerClassD` agrees with `answerClass δ` (F7). -/
theorem answerClassD_uniform (δ : K) (cs : List ShardClass) :
    answerClassD (cs.map (toShardClassD δ)) = answerClass δ cs := by
  have ⟨hE, hB, hA⟩ := class_composition_delta (cs.map (toShardClassD δ))
  by_cases ha : ShardClass.approximate ∈ cs
  · have ha' : ShardClassD.approximate ∈ cs.map (toShardClassD δ) := by
      have := List.mem_map_of_mem (f := toShardClassD δ) ha
      simpa [toShardClassD] using this
    rw [hA ha', (class_composition δ cs).2.2 ha]
  · by_cases hb : ShardClass.bounded ∈ cs
    · have hno : ∀ c ∈ cs.map (toShardClassD δ), c ≠ .approximate := by
        intro c hc heq
        have ⟨x, hx, hfx⟩ := List.mem_map.mp hc
        cases x with
        | exact => simp [toShardClassD] at hfx; rw [heq] at hfx; cases hfx
        | bounded => simp [toShardClassD] at hfx; rw [heq] at hfx; cases hfx
        | approximate => exact ha hx
      have hb' : ∃ d, ShardClassD.bounded d ∈ cs.map (toShardClassD δ) :=
        ⟨δ, by have := List.mem_map_of_mem (f := toShardClassD δ) hb; simpa [toShardClassD] using this⟩
      have ⟨m, hm, _, hmem⟩ := hB hno hb'
      have hm_eq : m = δ := by
        have ⟨x, _, hfx⟩ := List.mem_map.mp hmem
        cases x with
        | exact => simp [toShardClassD] at hfx
        | bounded => simp [toShardClassD] at hfx; exact hfx.symm
        | approximate => simp [toShardClassD] at hfx
      rw [hm, hm_eq]
      exact ((class_composition δ cs).2.1 (fun c hc hca => ha (hca ▸ hc)) hb).symm
    · have hall : ∀ c ∈ cs, c = .exact := by
        intro c hc
        cases c with
        | exact => rfl
        | bounded => exact absurd hc hb
        | approximate => exact absurd hc ha
      have hall' : ∀ c ∈ cs.map (toShardClassD δ), c = .exact := by
        intro c hc
        have ⟨x, hx, hfx⟩ := List.mem_map.mp hc
        rw [hall x hx] at hfx
        simpa [toShardClassD] using hfx.symm
      rw [hE hall', (class_composition δ cs).1 hall]

/-- Probabilistic soundness of per-shard δ composition (F7 + F10):
when `answerClassD (shards.map cls) = .bounded δ_max`, every exact shard returns its exact
top k, and every bounded shard `s` (with budget `δ_s ≤ δ_max`) runs multi-level Lemma-C pruning
with per-test probability bound `δ'_s ≤ δ'_max` where `(k · L) · δ'_max ≤ δ_max`, the merged
answer differs from the exact global top k with probability at most `δ_max`. -/
theorem answerClassD_prob_sound {R Sh Lv Ω : Type} [DecidableEq R] (M : ProbModel Ω K)
    (k L : Nat) (δ_max δ'_max : K) (hδ' : 0 ≤ δ'_max) (hbudget : natMul (k * L) δ'_max ≤ δ_max)
    (S : R → K) (idLt : R → R → Prop) (ho : IdOrder idLt) (xs : List R) (hxs : xs.Nodup)
    (shard : R → Sh) (shards : List Sh) (hshards : ∀ x ∈ xs, shard x ∈ shards)
    (cls : Sh → ShardClassD K)
    (hcls : answerClassD (shards.map cls) = .bounded δ_max)
    (levels : R → List Lv) (hL : ∀ r ∈ xs, (levels r).length ≤ L)
    (U_lvl : Ω → R → Lv → K) (scored : Ω → R → Bool)
    (τ : Ω → Sh → K) (W : Ω → Sh → List R) (ans : Ω → Sh → R → Prop)
    (hexact : ∀ ω s, cls s = .exact →
      ∀ x, ans ω s x ↔ TopK k S idLt (fun y => y ∈ xs ∧ shard y = s) x)
    (hbounded_W : ∀ ω s d, cls s = .bounded d →
      (W ω s).Nodup ∧ k ≤ (W ω s).length ∧ ∀ w ∈ W ω s, w ∈ xs ∧ τ ω s ≤ S w)
    (hbounded_prune : ∀ ω i d, i ∈ xs → cls (shard i) = .bounded d →
      scored ω i = false → ∃ l ∈ levels i, U_lvl ω i l < τ ω (shard i))
    (hbounded_ans : ∀ ω s d, cls s = .bounded d →
      ∀ x, ans ω s x ↔ TopK k S idLt (fun y => (y ∈ xs ∧ shard y = s) ∧ scored ω y = true) x)
    (hLB : ∀ r d, TopK k S idLt (· ∈ xs) r → cls (shard r) = .bounded d →
      ∀ l ∈ levels r, M.P (fun ω => U_lvl ω r l < S r) ≤ δ'_max) :
    M.P (fun ω => ¬ ∀ r, (TopK k S idLt (fun x => ∃ s ∈ shards, ans ω s x) r ↔
      TopK k S idLt (· ∈ xs) r)) ≤ δ_max := by
  have hnoapprox : ∀ s ∈ shards, cls s ≠ .approximate := by
    intro s hs heq
    have hm : ShardClassD.approximate ∈ shards.map cls := heq ▸ List.mem_map_of_mem hs
    have hA := (class_composition_delta (shards.map cls)).2.2 hm
    rw [hA] at hcls; cases hcls
  letI : DecidablePred (TopK k S idLt (· ∈ xs)) := fun _ => Classical.propDecidable _
  let T : List R := xs.filter (fun r => decide (TopK k S idLt (· ∈ xs) r))
  have hTmem : ∀ r, r ∈ T ↔ TopK k S idLt (· ∈ xs) r := by
    intro r
    simp only [T, List.mem_filter, decide_eq_true_eq]
    exact ⟨fun h => h.2, fun h => ⟨h.1, h⟩⟩
  have hTnd : T.Nodup := List.Pairwise.filter _ hxs
  have hTk : T.length ≤ k := topK_length_le ho T hTnd (fun r hr => (hTmem r).mp hr)
  have hsub : ∀ ω,
      (¬ ∀ r, (TopK k S idLt (fun x => ∃ s ∈ shards, ans ω s x) r ↔ TopK k S idLt (· ∈ xs) r)) →
      ∃ r ∈ T, ∃ l ∈ levels r, (∃ d, cls (shard r) = .bounded d) ∧ U_lvl ω r l < S r := by
    intro ω hfail
    apply Classical.byContradiction
    intro hno
    apply hfail
    intro r
    apply merge_exact k S idLt ho xs hxs (fun x => ∃ s ∈ shards, ans ω s x)
      (fun x ⟨s, hs, hax⟩ => by
        cases hcs : cls s with
        | exact => exact ((hexact ω s hcs x).mp hax).1.1
        | bounded d => exact ((hbounded_ans ω s d hcs x).mp hax).1.1.1
        | approximate => exact absurd hcs (hnoapprox s hs))
      (fun i hi => by
        have hsi : shard i ∈ shards := hshards i hi.1
        cases hcs : cls (shard i) with
        | exact =>
          refine ⟨shard i, hsi, (hexact ω (shard i) hcs i).mpr ?_⟩
          exact ⟨⟨hi.1, rfl⟩, fun L hLn hin => hi.2 L hLn (fun x hx => ⟨(hin x hx).1.1, (hin x hx).2⟩)⟩
        | bounded d =>
          have hsc : scored ω i = true := by
            cases hs : scored ω i
            · have ⟨l, hl, hlt⟩ := hbounded_prune ω i d hi.1 hcs hs
              have hge : S i ≤ U_lvl ω i l := by
                apply Classical.byContradiction
                intro hn
                exact hno ⟨i, (hTmem i).mpr hi, l, hl, ⟨d, hcs⟩, by grind⟩
              have hilt : S i < τ ω (shard i) := by grind
              have ⟨hWnd, hWk, hWin⟩ := hbounded_W ω (shard i) d hcs
              have hlen := hi.2 (W ω (shard i)) hWnd (fun w hw =>
                ⟨(hWin w hw).1, Or.inl (by have := (hWin w hw).2; grind)⟩)
              omega
            · rfl
          refine ⟨shard i, hsi, (hbounded_ans ω (shard i) d hcs i).mpr ?_⟩
          exact ⟨⟨⟨hi.1, rfl⟩, hsc⟩,
            fun L hLn hin => hi.2 L hLn (fun x hx => ⟨(hin x hx).1.1.1, (hin x hx).2⟩)⟩
        | approximate => exact absurd hcs (hnoapprox (shard i) hsi)) r
  have h1 := M.mono hsub
  have h2 := union_bound_nested M k L T hTk levels
    (fun r hr => hL r ((hTmem r).mp hr).1)
    (fun r l ω => (∃ d, cls (shard r) = .bounded d) ∧ U_lvl ω r l < S r) δ'_max hδ'
    (fun r hr l hl => by
      cases hcs : cls (shard r) with
      | bounded d =>
        have hle := hLB r d ((hTmem r).mp hr) hcs l hl
        have hm : M.P (fun ω => (∃ d', cls (shard r) = .bounded d') ∧ U_lvl ω r l < S r) ≤
            M.P (fun ω => U_lvl ω r l < S r) := M.mono (fun _ h => h.2)
        grind
      | exact =>
        have hfalse : ∀ ω, ((∃ d', cls (shard r) = .bounded d') ∧ U_lvl ω r l < S r) → False :=
          fun _ ⟨⟨_, hd⟩, _⟩ => by rw [hcs] at hd; cases hd
        have hm := M.mono hfalse
        rw [M.empty] at hm
        grind
      | approximate =>
        have hfalse : ∀ ω, ((∃ d', cls (shard r) = .bounded d') ∧ U_lvl ω r l < S r) → False :=
          fun _ ⟨⟨_, hd⟩, _⟩ => by rw [hcs] at hd; cases hd
        have hm := M.mono hfalse
        rw [M.empty] at hm
        grind)
  grind

end Canopy.Certificate
