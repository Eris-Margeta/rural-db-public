/-
Remote application custody before one voter's durable acceptance.

Identity and digests are opaque exact names. A host pins the application
directory, donor session and retention grant for an operation. The closure
list is the complete dependency set identified by replay of the exact
proposal, including its outcome. Transfer evidence abstracts the receiver's
address, content and prefix checks, per-object grants and storage barriers.
The host supplies live policy and the independently established current
authority. Durable history and local application files survive restart.

This model separates preparation, local acceptance and follower activation.
It assumes valid leader, term and successor checks on proposals and atomic
voter compare-and-append. Elections, hashing, filesystem behavior and the
transport are outside its scope.
-/
namespace RuralRemoteCustody

structure Cut where
  identity : Nat
  generation : Nat
  descriptor : Nat
  previous : Nat
  deriving DecidableEq

structure Head where
  revision : Nat
  digest : Nat
  deriving DecidableEq

structure Proposal where
  prior : Head
  entry : Nat
  cut : Cut
  closure : List Nat
  deriving DecidableEq

structure Transfer where
  bound : Cut
  verified : List Nat
  permitted : List Nat
  prefixVerified : Bool
  durable : Bool
  live : Bool

def covers (objects available : List Nat) : Bool :=
  objects.all fun address => available.contains address

theorem coveredObject {objects available : List Nat} (complete : covers objects available = true)
    {address : Nat} (dependency : address ∈ objects) : address ∈ available := by
  simp only [covers, List.all_eq_true, List.contains_iff_mem] at complete
  exact complete address dependency

def Prepared (base : Cut) (q : Proposal) (transfer : Transfer) : Prop :=
  transfer.bound = q.cut ∧ base.identity = q.cut.identity ∧
    base.generation < q.cut.generation ∧ transfer.prefixVerified = true ∧
    transfer.durable = true ∧ transfer.live = true ∧
    covers q.closure transfer.verified = true ∧ covers q.closure transfer.permitted = true

instance (base : Cut) (q : Proposal) (transfer : Transfer) :
    Decidable (Prepared base q transfer) := by
  unfold Prepared
  infer_instance

structure Voter where
  head : Head
  accepted : List Proposal
  selected : Cut
  deriving DecidableEq

inductive Reply
  | fresh
  | uncertain
  | historical
  | refused
  deriving DecidableEq

def Voter.append (v : Voter) (q : Proposal) : Voter :=
  { v with head := ⟨v.head.revision + 1, q.entry⟩, accepted := q :: v.accepted }

/-- On the fresh path, preparation precedes the final head comparison and
    policy veto. The historical path uses the exact durable entry. -/
def receive (v : Voter) (q : Proposal) (transfer : Transfer)
    (compared : Head) (permit delivered : Bool) : Reply × Voter :=
  if transfer.bound ≠ q.cut then (.refused, v)
  else if q.prior ≠ v.head then
    if permit = true ∧ q.prior.revision < v.head.revision ∧ q ∈ v.accepted then
      (.historical, v)
    else (.refused, v)
  else if Prepared v.selected q transfer then
    if compared = v.head ∧ permit = true then
      (if delivered then .fresh else .uncertain, v.append q)
    else (.refused, v)
  else (.refused, v)

theorem freshAcceptanceRequiresPreparation {v next : Voter} {q : Proposal}
    {transfer : Transfer} {compared : Head} {permit delivered : Bool} {reply : Reply}
    (received : receive v q transfer compared permit delivered = (reply, next))
    (changed : next ≠ v) :
    q.prior = v.head ∧ compared = v.head ∧ permit = true ∧
      Prepared v.selected q transfer ∧ next = v.append q := by
  unfold receive at received
  split at received
  · cases received
    exact False.elim (changed rfl)
  · split at received
    · split at received <;> cases received <;> exact False.elim (changed rfl)
    · rename_i prior
      split at received
      · rename_i prepared
        split at received
        · rename_i current
          cases received
          exact ⟨Decidable.not_not.mp prior, current.1, current.2, prepared, rfl⟩
        · cases received
          exact False.elim (changed rfl)
      · cases received
        exact False.elim (changed rfl)

theorem acceptedClosureIsAuthorized {v next : Voter} {q : Proposal}
    {transfer : Transfer} {compared : Head} {permit delivered : Bool} {reply : Reply}
    (received : receive v q transfer compared permit delivered = (reply, next))
    (changed : next ≠ v) :
    q ∈ next.accepted ∧ next.selected = v.selected ∧
      ∀ address ∈ q.closure, address ∈ transfer.verified ∧ address ∈ transfer.permitted := by
  obtain ⟨_, _, _, ready, rfl⟩ := freshAcceptanceRequiresPreparation received changed
  obtain ⟨_, _, _, _, _, _, verified, permitted⟩ := ready
  exact ⟨by simp [Voter.append], rfl,
    fun _ member => ⟨coveredObject verified member, coveredObject permitted member⟩⟩

theorem rejectMismatchedBinding (v : Voter) (q : Proposal) (transfer : Transfer)
    (compared : Head) (permit delivered : Bool) (different : transfer.bound ≠ q.cut) :
    receive v q transfer compared permit delivered = (.refused, v) := by
  simp [receive, different]

theorem rejectRevokedAcceptance (v : Voter) (q : Proposal) (transfer : Transfer)
    (compared : Head) (delivered : Bool) :
    receive v q transfer compared false delivered = (.refused, v) := by
  simp [receive]

theorem rejectStaleProposal (v : Voter) (q : Proposal) (transfer : Transfer)
    (compared : Head) (permit delivered : Bool) (stale : q.prior ≠ v.head)
    (unrecorded : q ∉ v.accepted) :
    receive v q transfer compared permit delivered = (.refused, v) := by
  simp [receive, stale, unrecorded]

theorem rejectChangedHeadAfterPreparation (v : Voter) (q : Proposal) (transfer : Transfer)
    (compared : Head) (delivered : Bool) (prior : q.prior = v.head)
    (changed : compared ≠ v.head) :
    receive v q transfer compared true delivered = (.refused, v) := by
  simp [receive, prior, changed]

theorem historicalReplyRequiresRecordedProposal {v next : Voter} {q : Proposal}
    {transfer : Transfer} {compared : Head} {permit delivered : Bool}
    (reported : receive v q transfer compared permit delivered = (.historical, next)) :
    q ∈ v.accepted ∧ q.prior.revision < v.head.revision ∧ next = v := by
  unfold receive at reported
  split at reported
  · simp at reported
  · split at reported
    · split at reported
      · rename_i recorded
        cases reported
        exact ⟨recorded.2.2, recorded.2.1, rfl⟩
      · simp at reported
    · split at reported
      · split at reported
        · cases delivered <;> simp at reported
        · simp at reported
      · simp at reported

theorem lostReplyRetryDoesNotAppend {v next : Voter} {q : Proposal}
    {transfer : Transfer} {compared : Head}
    (lost : receive v q transfer compared true false = (.uncertain, next))
    (retry : Transfer) (exactCut : retry.bound = q.cut) (now : Head) :
    receive next q retry now true true = (.historical, next) := by
  have changed : next ≠ v := by
    unfold receive at lost
    split at lost
    · simp at lost
    · split at lost
      · split at lost <;> simp at lost
      · split at lost
        · split at lost
          · intro same
            have heads := congrArg (fun result : Reply × Voter => result.2.head.revision) lost
            simp only [Voter.append] at heads
            rw [same] at heads
            omega
          · simp at lost
        · simp at lost
  obtain ⟨prior, _, _, _, rfl⟩ := freshAcceptanceRequiresPreparation lost changed
  have newer : q.prior.revision < (v.append q).head.revision := by
    simp [Voter.append, prior]
  have stale : q.prior ≠ (v.append q).head := by
    intro same
    have eqRev := congrArg Head.revision same
    omega
  have recorded : q ∈ (v.append q).accepted := by simp [Voter.append]
  simp [receive, exactCut, stale, newer, recorded]

structure Authority where
  tip : Nat
  cut : Cut
  current : Bool

structure Follower where
  selected : Cut
  verified : Bool
  activated : Option (Nat × Nat)
  deriving DecidableEq

def restart (node : Follower) : Follower :=
  { node with verified := false, activated := none }

/-- Replay revalidates the installed data. The caller supplies verified
    replay evidence from a locked local view. -/
def verifyLocal (node : Follower) (complete : Bool) : Follower :=
  { node with verified := complete, activated := none }

def activate (node : Follower) (authority : Authority) (life : Nat) : Follower :=
  if authority.current = true ∧ node.selected = authority.cut ∧ node.verified = true then
    { node with activated := some (authority.tip, life) }
  else node

def read (node : Follower) (authority : Authority) (life : Nat) : Option Cut :=
  if authority.current = true ∧ node.selected = authority.cut ∧ node.verified = true ∧
      node.activated = some (authority.tip, life)
  then some node.selected else none

theorem restartNeedsActivation (node : Follower) (authority : Authority) (life : Nat)
    (complete : Bool) :
    read (verifyLocal (restart node) complete) authority life = none := by
  simp [read, verifyLocal]

theorem readableOnlyAtActivatedCurrentTip {node : Follower} {authority : Authority}
    {life : Nat} {cut : Cut} (opened : read node authority life = some cut) :
    authority.current = true ∧ cut = authority.cut ∧ node.verified = true ∧
      node.activated = some (authority.tip, life) := by
  unfold read at opened
  split at opened
  · rename_i checked
    exact ⟨checked.1, (Option.some.inj opened).symm.trans checked.2.1,
      checked.2.2.1, checked.2.2.2⟩
  · contradiction

theorem changedTipFencesReader {node : Follower} {authority : Authority} {life tip : Nat}
    (active : node.activated = some (tip, life)) (changed : tip ≠ authority.tip) :
    read node authority life = none := by
  simp [read, active, changed]

structure Budget where
  objects : Nat
  bytes : Nat
  deriving DecidableEq

/-- Any initiated probe spends an object credit. A permitted size reserves
    the full byte credit before a content read. Later failure adds no credit. -/
def charge (before : Budget) (size : Option Nat) : Budget :=
  if before.objects = 0 then before else
    ⟨before.objects - 1, match size with
      | some n => if n ≤ before.bytes then before.bytes - n else before.bytes
      | none => before.bytes⟩

theorem chargeNeverIncreasesBudget (before : Budget) (size : Option Nat) :
    (charge before size).objects ≤ before.objects ∧ (charge before size).bytes ≤ before.bytes := by
  by_cases empty : before.objects = 0
  · simp [charge, empty]
  · cases size with
    | none => simp [charge, empty, Nat.sub_le]
    | some size =>
      by_cases fits : size ≤ before.bytes <;> simp [charge, empty, fits, Nat.sub_le]

theorem reservedAttemptSpendsFullCharge (before : Budget) (size : Nat)
    (credit : before.objects > 0) (fits : size ≤ before.bytes) :
    (charge before (some size)).objects + 1 = before.objects ∧
      (charge before (some size)).bytes + size = before.bytes := by
  simp [charge, Nat.ne_of_gt credit, fits]
  omega

theorem missingObjectSpendsProbeCredit (before : Budget) (credit : before.objects > 0) :
    (charge before none).objects + 1 = before.objects ∧
      (charge before none).bytes = before.bytes := by
  simp [charge, Nat.ne_of_gt credit]
  omega

def exampleBase : Cut := ⟨1, 0, 10, 0⟩
def exampleProposal : Proposal := ⟨⟨1, 20⟩, 21, ⟨1, 1, 11, 10⟩, [11, 12]⟩
def exampleVoter : Voter := ⟨exampleProposal.prior, [], exampleBase⟩
def exampleTransfer : Transfer := ⟨exampleProposal.cut, [11, 12], [11, 12], true, true, true⟩

example : receive exampleVoter exampleProposal exampleTransfer exampleVoter.head true false =
    (.uncertain, exampleVoter.append exampleProposal) ∧
    (exampleVoter.append exampleProposal).selected ≠ exampleProposal.cut := by decide

example : receive exampleVoter exampleProposal { exampleTransfer with live := false }
    exampleVoter.head true true = (.refused, exampleVoter) := by decide

example : receive exampleVoter exampleProposal { exampleTransfer with verified := [11] }
    exampleVoter.head true true = (.refused, exampleVoter) := by decide

example :
    let node : Follower := ⟨exampleProposal.cut, true, some (30, 7)⟩
    let current : Authority := ⟨30, exampleProposal.cut, true⟩
    let replayed := verifyLocal (restart node) true
    read replayed current 7 = none ∧
      read (activate replayed current 8) current 8 = some exampleProposal.cut ∧
      read (activate replayed current 8) { current with tip := 31 } 8 = none := by decide

end RuralRemoteCustody
