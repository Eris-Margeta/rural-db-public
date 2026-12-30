/-
RU-18 write-floor control over one serialized, durable decision domain.

Three distinct members model a finite required roster. Versions, revisions and
data generations use natural numbers without overflow. Cut equality represents
a verified immutable scope and history, including its logical rows. Independent
host checks supply the current configuration, enrollment and required roster.
Qualification abstracts authentication, live boot/build and the disposable
downgrade test. The model assumes serialization of the data and control checks
at publication. It does not model signatures, disk barriers or vote placement.
-/
namespace RuralUpgradeFloor

inductive Member
  | atlas
  | harbor
  | cedar
  deriving DecidableEq

structure Cut where
  generation : Nat
  representation : Nat
  rows : List Nat
  deriving DecidableEq

structure Plan where
  revision : Nat
  current : Nat
  target : Nat
  configuration : Nat
  membership : Nat
  cut : Cut
  required : List Member
  deriving DecidableEq

structure Request where
  client : Nat
  serial : Nat
  plan : Plan
  deriving DecidableEq

structure Evidence where
  member : Member
  plan : Plan
  qualified : Bool
  deriving DecidableEq

structure Decision where
  request : Request
  certificate : List Evidence
  deriving DecidableEq

structure State where
  revision : Nat
  format : Nat
  configuration : Nat
  membership : Nat
  required : List Member
  cut : Cut
  latest : Option Decision
  deriving DecidableEq

inductive Refusal
  | denied
  | stalePlan
  | wrongOrder
  | missingReadiness
  | staleWriter
  | staleCut
  | incompatible
  | incompleteConversion
  deriving DecidableEq

inductive Reply
  | committed (decision : Decision)
  | replayed (decision : Decision)
  | uncertain
  | refused (reason : Refusal)
  deriving DecidableEq

def isEvidenceFor (p : Plan) (m : Member) (e : Evidence) : Bool :=
  decide (e.member = m ∧ e.plan = p ∧ e.qualified = true)

def allReady (p : Plan) (evidence : List Evidence) : Bool :=
  p.required.all fun m => evidence.any (isEvidenceFor p m)

def currentPlan (s : State) (p : Plan) : Bool :=
  decide (p.configuration = s.configuration ∧ p.membership = s.membership ∧
    p.required = s.required ∧ p.required ≠ [] ∧ p.cut = s.cut)

def isSuccessor (s : State) (p : Plan) : Bool :=
  decide (p.revision = s.revision + 1 ∧ p.current = s.format ∧ 0 < p.current ∧
    p.current < p.target)

def install (s : State) (d : Decision) : State :=
  { s with revision := d.request.plan.revision, format := d.request.plan.target, latest := some d }

def fresh (s : State) (q : Request) (evidence : List Evidence) : Reply × State :=
  if isSuccessor s q.plan = false then (.refused .wrongOrder, s)
  else if allReady q.plan evidence = false then (.refused .missingReadiness, s)
  else
    let d := ⟨q, evidence⟩
    (.committed d, install s d)

def advance (s : State) (q : Request) (evidence : List Evidence) (approved : Bool) :
    Reply × State :=
  if approved = false then (.refused .denied, s)
  else if currentPlan s q.plan = false then (.refused .stalePlan, s)
  else
    match s.latest with
    | none => fresh s q evidence
    | some d =>
      if q.plan.revision = d.request.plan.revision then
        if q = d.request then (.replayed d, s) else (.refused .stalePlan, s)
      else fresh s q evidence

def loseReply (result : Reply × State) : Reply × State :=
  match result with
  | (.committed _, s) | (.replayed _, s) => (.uncertain, s)
  | refused => refused

structure Writer where
  revision : Nat
  format : Nat
  deriving DecidableEq

def negotiate (s : State) (format : Nat) : Option Writer :=
  if format = s.format then some ⟨s.revision, format⟩ else none

/-- Hold the host's decision guard from this recheck through publication. -/
def publish (s : State) (writer : Writer) (predecessor : Cut) (row : Nat) :
    Except Refusal State :=
  if writer.revision ≠ s.revision ∨ writer.format ≠ s.format then .error .staleWriter
  else if predecessor ≠ s.cut then .error .staleCut
  else .ok { s with cut := ⟨s.cut.generation + 1, s.format, s.cut.rows ++ [row]⟩ }

inductive Recovery
  | compatible (base : Cut) (readerVerified : Bool)
  | convert (base : Cut) (rows : List Nat) (format : Nat) (verified : Bool)

/-- An exact compatible reader can open the existing history. A verified
conversion installs another representation of the entire current history. -/
def recover (s : State) (q : Recovery) : Except Refusal State :=
  match q with
  | .compatible base verified =>
    if base ≠ s.cut then .error .staleCut
    else if verified = false then .error .incompatible
    else .ok s
  | .convert base rows format verified =>
    if base ≠ s.cut then .error .staleCut
    else if verified = false ∨ format < s.format then .error .incompatible
    else if rows ≠ s.cut.rows then .error .incompleteConversion
    else .ok { s with cut := ⟨s.cut.generation + 1, format, rows⟩ }

private theorem boolTrue {b : Bool} (h : b ≠ false) : b = true := by
  cases b <;> simp_all

theorem nextRevisionRequiresEveryQualifiedMember (s next : State) (q : Request)
    (evidence : List Evidence) (d : Decision)
    (success : fresh s q evidence = (.committed d, next)) :
    d = ⟨q, evidence⟩ ∧ next = install s d ∧ next.cut = s.cut ∧
      q.plan.revision = s.revision + 1 ∧ q.plan.current = s.format ∧
      0 < q.plan.current ∧ s.format < next.format ∧
      ∀ m ∈ q.plan.required, ∃ e ∈ d.certificate,
        e.member = m ∧ e.plan = q.plan ∧ e.qualified = true := by
  unfold fresh at success
  split at success
  · simp at success
  · rename_i ordered
    split at success
    · simp at success
    · rename_i ready
      obtain ⟨revision, prior, positive, higher⟩ :
          q.plan.revision = s.revision + 1 ∧ q.plan.current = s.format ∧
            0 < q.plan.current ∧ q.plan.current < q.plan.target := by
        simpa [isSuccessor] using (boolTrue ordered)
      have found : ∀ m ∈ q.plan.required, ∃ e ∈ evidence,
          e.member = m ∧ e.plan = q.plan ∧ e.qualified = true := by
        simpa [allReady, isEvidenceFor] using (boolTrue ready)
      have reply := Reply.committed.inj (Prod.mk.inj success).1
      have installed := (Prod.mk.inj success).2
      subst d
      subst next
      exact ⟨rfl, rfl, rfl, revision, prior, positive, prior ▸ higher, found⟩

theorem commitUsesExactCurrentDataCut (s next : State) (q : Request)
    (evidence : List Evidence) (approved : Bool) (d : Decision)
    (success : advance s q evidence approved = (.committed d, next)) :
    approved = true ∧ currentPlan s q.plan = true ∧
      fresh s q evidence = (.committed d, next) := by
  unfold advance at success
  split at success
  · simp at success
  · rename_i permitted
    split at success
    · simp at success
    · rename_i exactPlan
      have guards := And.intro (boolTrue permitted)
        (boolTrue exactPlan)
      split at success
      · exact ⟨guards.1, guards.2, success⟩
      · split at success
        · split at success <;> simp at success
        · exact ⟨guards.1, guards.2, success⟩

theorem freshDecisionComparesCurrentCutAndRoster (s next : State) (q : Request)
    (evidence : List Evidence) (approved : Bool) (d : Decision)
    (success : advance s q evidence approved = (.committed d, next)) :
    q.plan.cut = s.cut ∧ q.plan.configuration = s.configuration ∧
      q.plan.membership = s.membership ∧ q.plan.required = s.required ∧ q.plan.required ≠ [] := by
  have checks := (commitUsesExactCurrentDataCut s next q evidence approved d success).2.1
  obtain ⟨config, members, roster, nonempty, cut⟩ :
      q.plan.configuration = s.configuration ∧ q.plan.membership = s.membership ∧
        q.plan.required = s.required ∧ q.plan.required ≠ [] ∧ q.plan.cut = s.cut := by
    simpa [currentPlan] using checks
  exact ⟨cut, config, members, roster, nonempty⟩

theorem losingReplyKeepsDecisionAndExactRetryReplays (s next : State) (q : Request)
    (evidence laterEvidence : List Evidence) (d : Decision)
    (success : advance s q evidence true = (.committed d, next)) :
    loseReply (advance s q evidence true) = (.uncertain, next) ∧
      advance next q laterEvidence true = (.replayed d, next) := by
  have bound := commitUsesExactCurrentDataCut s next q evidence true d success
  have made := nextRevisionRequiresEveryQualifiedMember s next q evidence d bound.2.2
  have current : currentPlan next q.plan = true := by
    rw [made.2.1]
    exact bound.2.1
  have last : next.latest = some d := by rw [made.2.1]; rfl
  have original : d.request = q := by rw [made.1]
  exact ⟨by simp [success, loseReply], by simp [advance, current, last, original]⟩

theorem earlierNegotiatedWriterCannotDecide (s next : State) (q : Request)
    (evidence : List Evidence) (d : Decision) (writer : Writer)
    (known : negotiate s writer.format = some writer)
    (success : advance s q evidence true = (.committed d, next))
    (predecessor : Cut) (row : Nat) :
    publish next writer predecessor row = .error .staleWriter := by
  have bound := commitUsesExactCurrentDataCut s next q evidence true d success
  have made := nextRevisionRequiresEveryQualifiedMember s next q evidence d bound.2.2
  have version : writer.format = s.format := by
    unfold negotiate at known
    split at known
    · assumption
    · contradiction
  have stale : writer.format ≠ next.format :=
    Nat.ne_of_lt (version ▸ made.2.2.2.2.2.2.1)
  simp [publish, stale]

theorem recoveryKeepsExactHistoryAndFloor (s next : State) (q : Recovery)
    (success : recover s q = .ok next) :
    next.cut.rows = s.cut.rows ∧ next.format = s.format ∧
      next.revision = s.revision ∧ next.latest = s.latest := by
  cases q with
  | compatible base verified =>
    simp only [recover] at success
    split at success
    · contradiction
    · split at success
      · contradiction
      · cases success; exact ⟨rfl, rfl, rfl, rfl⟩
  | convert base rows format verified =>
    simp only [recover] at success
    split at success
    · contradiction
    · split at success
      · contradiction
      · split at success
        · contradiction
        · rename_i unchanged
          cases success
          exact ⟨Classical.not_not.mp unchanged, rfl, rfl, rfl⟩

theorem preUpgradeSnapshotCannotReplaceSuffix (s : State) (old : Cut)
    (suffix : List Nat) (added : suffix ≠ []) (history : s.cut.rows = old.rows ++ suffix)
    (format : Nat) (compatible : s.format ≤ format) :
    recover s (.convert s.cut old.rows format true) = .error .incompleteConversion := by
  have dropsRows : old.rows ≠ s.cut.rows := by
    intro dropped
    have length := congrArg List.length (dropped.trans history)
    have empty : suffix.length = 0 := by rw [List.length_append] at length; omega
    exact added (List.length_eq_zero_iff.mp empty)
  simp [recover, dropsRows, Nat.not_lt_of_ge compatible]

inductive Step : State → State → Prop
  | control {s next : State} (q : Request) (evidence : List Evidence) (d : Decision)
      (success : advance s q evidence true = (.committed d, next)) : Step s next
  | data {s next : State} (writer : Writer) (predecessor : Cut) (row : Nat)
      (success : publish s writer predecessor row = .ok next) : Step s next
  | recovery {s next : State} (q : Recovery) (success : recover s q = .ok next) : Step s next
  | unchanged (s : State) : Step s s

inductive Trace : State → State → Prop
  | initial (s : State) : Trace s s
  | more {a b c : State} : Trace a b → Step b c → Trace a c

theorem stepPreservesPrefixAndFloor {s next : State} (step : Step s next) :
    s.format ≤ next.format ∧ ∃ extension, next.cut.rows = s.cut.rows ++ extension := by
  cases step with
  | control q evidence d success =>
    have checked := (commitUsesExactCurrentDataCut s next q evidence true d success).2.2
    have result := nextRevisionRequiresEveryQualifiedMember s next q evidence d checked
    exact ⟨Nat.le_of_lt result.2.2.2.2.2.2.1, [], by simp [result.2.2.1]⟩
  | data writer predecessor row success =>
    unfold publish at success
    split at success
    · contradiction
    · split at success
      · contradiction
      · cases success
        exact ⟨Nat.le_refl _, [row], rfl⟩
  | recovery q success =>
    have kept := recoveryKeepsExactHistoryAndFloor s next q success
    exact ⟨by simp [kept.2.1], [], by simp [kept.1]⟩
  | unchanged => exact ⟨Nat.le_refl _, [], by simp⟩

theorem traceNeverLowersFloorOrDropsSuffix {s next : State} (trace : Trace s next) :
    s.format ≤ next.format ∧ ∃ extension, next.cut.rows = s.cut.rows ++ extension := by
  induction trace with
  | initial => exact ⟨Nat.le_refl _, [], by simp⟩
  | more _ step ih =>
    obtain ⟨previousFloor, earlier, eh⟩ := ih
    obtain ⟨laterFloor, later, lh⟩ := stepPreservesPrefixAndFloor step
    exact ⟨Nat.le_trans previousFloor laterFloor, earlier ++ later, by rw [lh, eh, List.append_assoc]⟩

private def before : State := ⟨0, 1, 21, 31, [.atlas, .harbor, .cedar], ⟨1, 1, [10]⟩, none⟩
private def firstPlan : Plan := ⟨1, 1, 2, 21, 31, before.cut, before.required⟩
private def firstRequest : Request := ⟨17, 81, firstPlan⟩
private def evidenceOf (p : Plan) : List Evidence :=
  p.required.map fun m => ⟨m, p, true⟩
private def oldWriter : Writer := ⟨0, 1⟩
private def upgraded : State := (advance before firstRequest (evidenceOf firstPlan) true).2

private def reason (result : Except Refusal State) : Option Refusal :=
  match result with
  | .error cause => some cause
  | .ok _ => none

private def stateOr (base : State) (result : Except Refusal State) : State :=
  match result with
  | .error _ => base
  | .ok next => next

private def afterWrite : State :=
  stateOr upgraded (publish upgraded ⟨1, 2⟩ upgraded.cut 20)

theorem missingOrStaleCedarCannotBeCountedAsReady :
    advance before firstRequest ((evidenceOf firstPlan).take 2) true =
      (.refused .missingReadiness, before) ∧
    advance before firstRequest
      ((evidenceOf firstPlan).take 2 ++ [⟨.cedar, { firstPlan with membership := 30 }, true⟩])
      true = (.refused .missingReadiness, before) := by
  decide

theorem twoSerialFloorChangesAndExactLossReplay :
    loseReply (advance before firstRequest (evidenceOf firstPlan) true) = (.uncertain, upgraded) ∧
      advance upgraded firstRequest [] true =
        (.replayed ⟨firstRequest, evidenceOf firstPlan⟩, upgraded) ∧
      advance upgraded { firstRequest with serial := 82 } (evidenceOf firstPlan) true =
        (.refused .stalePlan, upgraded) ∧
      let plan : Plan := { firstPlan with revision := 2, current := 2, target := 3, cut := afterWrite.cut }
      let finalState := (advance afterWrite ⟨17, 83, plan⟩ (evidenceOf plan) true).2
      finalState.revision = 2 ∧ finalState.format = 3 ∧ finalState.cut.rows = [10, 20] := by
  decide

theorem checksCurrentFloorAndDataAtBothBoundaries :
    negotiate before 1 = some oldWriter ∧ negotiate upgraded 1 = none ∧
      reason (publish upgraded oldWriter upgraded.cut 20) = some .staleWriter ∧
      advance afterWrite
        ⟨17, 83, { firstPlan with revision := 2, current := 2, target := 3 }⟩
        (evidenceOf { firstPlan with revision := 2, current := 2, target := 3 }) true =
        (.refused .stalePlan, afterWrite) := by
  decide

theorem forwardConversionRetainsPostUpgradeWrite :
    reason (recover afterWrite (.compatible before.cut true)) = some .staleCut ∧
      reason (recover afterWrite (.convert afterWrite.cut before.cut.rows 3 true)) =
        some .incompleteConversion ∧
      let converted := stateOr afterWrite (recover afterWrite (.convert afterWrite.cut [10, 20] 3 true))
      converted.cut = ⟨3, 3, [10, 20]⟩ ∧ converted.revision = 1 ∧ converted.format = 2 := by
  decide

end RuralUpgradeFloor
