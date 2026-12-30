/-!
RU-12 rotation metadata from `rotation_journal.zig` and `rotation_plan.zig`.

The required inventory is an arbitrary predicate over copy identities, including
live objects and backups. The current authority supplies that predicate, a
revocation and erasure policy, and the independently pinned catalog tip.
Evidence denotes the trusted provider's successful check of the named closure.
Plan identifiers abstract the journal's exact authenticated plan digest. The
model treats a checked catalog transition as one serialized publication. These
theorems do not establish physical independence, key freshness in a provider,
cipher security, filesystem durability, or byte-level refinement of Zig.
-/
namespace RuralKeyRotation

inductive Phase
  | staged | verified | promoted | retired | abandoned

inductive Path
  | previous | successor

structure Tip where
  generation : Nat
  address : Nat

structure Representation where
  keyIdentity : Nat
  representation : Nat
  ciphertext : Nat

structure Plan (Copy : Type) where
  digest : Nat
  fromWrapper : Nat
  toWrapper : Nat
  inventory : Copy → Prop
  before : Copy → Representation
  after : Copy → Representation
  compromised : Prop

structure Catalog (Copy : Type) where
  tip : Tip
  plan : Plan Copy
  phase : Phase

structure Policy (Copy : Type) where
  stamp : Nat
  tip : Tip
  required : Copy → Prop
  permits : Nat → Prop
  erased : Copy → Prop
  compromised : Prop

structure Evidence (Copy : Type) where
  source : Nat
  sourceDomain : Nat
  verifier : Nat
  verifierDomain : Nat
  planDigest : Nat
  policyStamp : Nat
  checked : Path → Copy → Prop

def Independent (e : Evidence Copy) : Prop :=
  e.source ≠ e.verifier ∧ e.sourceDomain ≠ e.verifierDomain

def Separated (a b : Representation) : Prop :=
  a.keyIdentity ≠ b.keyIdentity ∧ a.representation ≠ b.representation ∧
    a.ciphertext ≠ b.ciphertext

def FreshAgainstInventory (p : Plan Copy) : Prop :=
  (∀ a b, p.inventory a → p.inventory b → Separated (p.after a) (p.before b)) ∧
  (∀ a b, p.inventory a → p.inventory b → a ≠ b → Separated (p.after a) (p.after b))

def PlanAuthorized (p : Plan Copy) (policy : Policy Copy) (principal : Nat) : Prop :=
  policy.permits principal ∧
  (∀ copy, p.inventory copy ↔ policy.required copy) ∧
  (∀ copy, p.inventory copy → ¬ policy.erased copy) ∧
  (policy.compromised → p.compromised) ∧
  (p.compromised → FreshAgainstInventory p) ∧
  (¬ p.compromised → ∀ copy, p.inventory copy → p.after copy = p.before copy)

def VerifiedClosure (p : Plan Copy) (policy : Policy Copy) (e : Evidence Copy)
    (path : Path) : Prop :=
  Independent e ∧ e.planDigest = p.digest ∧ e.policyStamp = policy.stamp ∧
    ∀ copy, p.inventory copy → e.checked path copy

def AllowsDecision (record : Catalog Copy) (policy : Policy Copy) (principal : Nat)
    (e : Evidence Copy) : Prop :=
  record.tip = policy.tip ∧ PlanAuthorized record.plan policy principal ∧
    VerifiedClosure record.plan policy e .successor

def Promotable (record : Catalog Copy) (policy : Policy Copy) (principal : Nat)
    (e : Evidence Copy) : Prop :=
  record.phase = .verified ∧ AllowsDecision record policy principal e

/-- Retirement rechecks the entire successor closure at the current tip. -/
def Retirable (record : Catalog Copy) (policy : Policy Copy) (principal : Nat)
    (e : Evidence Copy) : Prop :=
  record.phase = .promoted ∧ AllowsDecision record policy principal e

theorem decisionChecksRequiredCopy
    (accepted : AllowsDecision record policy principal e) (h : policy.required copy) :
    record.plan.inventory copy ∧ e.checked .successor copy := by
  obtain ⟨_, ⟨_, binding, _⟩, _, _, _, checked⟩ := accepted
  exact ⟨(binding copy).2 h, checked copy ((binding copy).2 h)⟩

theorem promotionChecksCompleteInventory
    (accepted : Promotable record policy principal e) :
    ∀ copy, policy.required copy → record.plan.inventory copy ∧ e.checked .successor copy :=
  fun _ h => decisionChecksRequiredCopy accepted.2 h

theorem retirementChecksCompleteInventory
    (accepted : Retirable record policy principal e) :
    ∀ copy, policy.required copy → record.plan.inventory copy ∧ e.checked .successor copy :=
  fun _ h => decisionChecksRequiredCopy accepted.2 h

theorem missingRequiredClosureBlocksBoth
    (required : policy.required copy) (missing : ¬ e.checked .successor copy) :
    ¬ Promotable record policy principal e ∧ ¬ Retirable record policy principal e := by
  exact ⟨fun h => missing (promotionChecksCompleteInventory h copy required).2,
         fun h => missing (retirementChecksCompleteInventory h copy required).2⟩

theorem promotionUsesDistinctVerifierAndCurrentEvidence
    (accepted : Promotable record policy principal e) :
    Independent e ∧ e.planDigest = record.plan.digest ∧ e.policyStamp = policy.stamp := by
  obtain ⟨_, _, _, independent, samePlan, current, _⟩ := accepted
  exact ⟨independent, samePlan, current⟩

theorem staleEvidenceBlocksRetirement (stale : e.policyStamp ≠ policy.stamp) :
    ¬ Retirable record policy principal e := by
  rintro ⟨_, _, _, _, _, current, _⟩
  exact stale current

theorem compromiseRequiresFreshInventory
    (authorized : PlanAuthorized p policy principal) (compromise : policy.compromised) :
    FreshAgainstInventory p :=
  authorized.2.2.2.2.1 (authorized.2.2.2.1 compromise)

theorem compromiseRejectsRewrap
    (authorized : PlanAuthorized p policy principal) (compromise : policy.compromised)
    (present : p.inventory copy) :
    (p.after copy).keyIdentity ≠ (p.before copy).keyIdentity := by
  exact ((compromiseRequiresFreshInventory authorized compromise).1 copy copy present present).1

theorem ordinaryRewrapKeepsRepresentation
    (authorized : PlanAuthorized p policy principal) (ordinary : ¬ p.compromised)
    (present : p.inventory copy) : p.after copy = p.before copy :=
  authorized.2.2.2.2.2 ordinary copy present

def selectedPath : Phase → Path
  | .promoted | .retired => .successor
  | .staged | .verified | .abandoned => .previous

def selectedWrapper (record : Catalog Copy) : Nat :=
  match selectedPath record.phase with
  | .previous => record.plan.fromWrapper
  | .successor => record.plan.toWrapper

/-- This abstracts publication of a single accepted successor record. -/
def publishPromotion (record : Catalog Copy) (tip : Tip) : Catalog Copy :=
  { record with phase := .promoted, tip := tip }

theorem verifiedThenPromotedChangesSelection
    (accepted : Promotable record policy principal e) (tip : Tip)
    (newWrapper : record.plan.fromWrapper ≠ record.plan.toWrapper) :
    selectedWrapper record = record.plan.fromWrapper ∧
    selectedWrapper (publishPromotion record tip) = record.plan.toWrapper ∧
    selectedWrapper record ≠ selectedWrapper (publishPromotion record tip) := by
  have previous : selectedWrapper record = record.plan.fromWrapper := by
    simp [selectedWrapper, accepted.1, selectedPath]
  exact ⟨previous, rfl, by simpa [previous] using newWrapper⟩

structure Snapshot (Copy : Type) where
  record : Catalog Copy
  cachedAuthority : Nat

structure RestoreSources (Copy : Type) where
  independent : Policy Copy
  original : Option (Policy Copy)

/-- Restore uses the live independent authority and verifies the selected
path. The returned wrapper reference grants no access on its own. -/
def RestoreAllowed (sources : RestoreSources Copy) (image : Snapshot Copy)
    (principal : Nat) (e : Evidence Copy) : Prop :=
  let current := sources.independent
  image.record.tip = current.tip ∧ PlanAuthorized image.record.plan current principal ∧
    VerifiedClosure image.record.plan current e (selectedPath image.record.phase)

theorem restoreIgnoresSnapshotAuthority (cached : Nat) :
    RestoreAllowed sources { image with cachedAuthority := cached } principal e ↔
      RestoreAllowed sources image principal e := Iff.rfl

theorem restoreAfterLossUsesCurrentPolicy
    (restored : RestoreAllowed ⟨current, none⟩ image principal e) :
    current.permits principal ∧ Independent e ∧ e.policyStamp = current.stamp := by
  obtain ⟨_, ⟨permitted, _⟩, independent, _, stamp, _⟩ := restored
  exact ⟨permitted, independent, stamp⟩

theorem revokedReaderCannotUseOldSnapshot
    (revoked : ¬ current.permits principal) :
    ¬ RestoreAllowed ⟨current, none⟩ image principal e :=
  fun h => revoked (restoreAfterLossUsesCurrentPolicy h).1

theorem erasedCopyCannotReturnFromSnapshot
    (present : image.record.plan.inventory copy) (erased : current.erased copy) :
    ¬ RestoreAllowed ⟨current, none⟩ image principal e := by
  rintro ⟨_, ⟨_, _, permitted, _⟩, _⟩
  exact permitted copy present erased

theorem staleSnapshotTipCannotRestoreAfterLoss
    (stale : image.record.tip ≠ current.tip) :
    ¬ RestoreAllowed ⟨current, none⟩ image principal e :=
  fun h => stale h.1

theorem exactSelectedClosureCanRestoreAfterLoss
    (tip : image.record.tip = current.tip)
    (permitted : PlanAuthorized image.record.plan current principal)
    (verified : VerifiedClosure image.record.plan current e (selectedPath image.record.phase)) :
    RestoreAllowed ⟨current, none⟩ image principal e :=
  ⟨tip, permitted, verified⟩

end RuralKeyRotation
