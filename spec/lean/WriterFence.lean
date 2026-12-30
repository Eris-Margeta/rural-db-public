/-
RU-11 online witness and local publication model.

One independently protected, linearizable witness owns the certified history.
Each entry abstracts a verified immutable descriptor, its complete closure,
and the exact retained transaction outcome. A life is a fresh token. The
counter below abstracts uniqueness, not a time lease or a native counter.
Approval is an independent host input: for takeover it says the prior life
can no longer decide, and for advancement it certifies durable closure.
Neither local copies nor receipt/reply arrival supply that approval.

A witness decision, local slot publication, and response delivery are separate.
The uncertain-publication cases model a candidate that stops serving.
Recovery checks the candidate is a prefix and the certified closure is
available. It returns an unowned copy until a separately approved acquisition.
The proofs concern one witness, one domain and the retained reply window.
They do not prove consensus, durability of an actual device, fresh-token
generation, or correspondence to Zig's encoding, policy hooks or filesystem.
-/
namespace RuralWriterFence

abbrev Life := Nat

structure Request where
  serial : Nat
  bytes : List UInt8
  deriving DecidableEq

structure Entry where
  request : Request
  reply : Nat
  deriving DecidableEq

abbrev History := List Entry

structure Proposal where
  life : Life
  base : History
  entry : Entry
  deriving DecidableEq

structure Witness where
  certified : History
  owner : Option Life
  issued : Life
  last : Option Proposal

structure Local where
  image : History
  life : Option Life
  verified : Bool
  fenced : Bool

inductive Refusal
  | denied
  | wrongLife
  | stalePredecessor
  | staleImage
  | unavailable
  | operationConflict
  deriving DecidableEq

inductive Decision
  | advance
  | exactRetry
  | refuse (why : Refusal)
  deriving DecidableEq

inductive OpenResult
  | opened (witness : Witness) (node : Local)
  | refused (why : Refusal)

inductive Reply
  | committed (value : Nat)
  | replayed (value : Nat)
  | uncertain
  | refused (why : Refusal)
  deriving DecidableEq

inductive Delivery
  | witnessReplyLost
  | localSlotFailure
  | applicationReplyLost
  | delivered
  deriving DecidableEq

def admissible (w : Witness) (node : Local) : Prop :=
  node.verified = true ∧ node.fenced = false ∧
    node.life ≠ none ∧ node.life = w.owner ∧ node.image = w.certified

def view (w : Witness) (node : Local) : Option History :=
  if node.verified = true ∧ node.fenced = false ∧
      node.life ≠ none ∧ node.life = w.owner ∧ node.image = w.certified
  then some node.image else none

def acquire (w : Witness) (node : Local) (life : Life) (approved : Bool) : OpenResult :=
  if approved = false then .refused .denied
  else if node.verified = false ∨ node.image ≠ w.certified then .refused .staleImage
  else if life ≤ w.issued then .refused .wrongLife
  else .opened { w with owner := some life, issued := life, last := none }
    { node with life := some life, fenced := false }

def release (w : Witness) (life : Life) : Witness :=
  if w.owner = some life then { w with owner := none, last := none } else w

def advance (w : Witness) (q : Proposal) : Witness :=
  { w with certified := w.certified ++ [q.entry], last := some q }

def offer (w : Witness) (q : Proposal) (approved : Bool) : Decision × Witness :=
  if approved = false then (.refuse .denied, w)
  else if w.owner ≠ some q.life then (.refuse .wrongLife, w)
  else if w.last = some q ∧ w.certified = q.base ++ [q.entry] then (.exactRetry, w)
  else if q.base ≠ w.certified then (.refuse .stalePredecessor, w)
  else (.advance, advance w q)

def saved (history : History) (serial : Nat) : Option Entry :=
  history.find? fun entry => entry.request.serial == serial

def publish (w : Witness) (node : Local) (q : Proposal) (delivery : Delivery) :
    Reply × Witness × Local :=
  match delivery with
  | .witnessReplyLost | .localSlotFailure => (.uncertain, w, { node with fenced := true })
  | .applicationReplyLost => (.uncertain, w, { node with image := w.certified, fenced := true })
  | .delivered => (.committed q.entry.reply, w, { node with image := w.certified })

/-- Transaction-level retry uses the recovered saved outcome before submitting
another witness decision. A fresh request must still compare the exact cut. -/
def commit (w : Witness) (node : Local) (q : Proposal) (approved : Bool)
    (delivery : Delivery) : Reply × Witness × Local :=
  if node.verified = true ∧ node.fenced = false ∧
      node.life = some q.life ∧ w.owner = some q.life ∧ node.image = w.certified
  then
    match saved node.image q.entry.request.serial with
    | some found =>
      if found.request = q.entry.request then (.replayed found.reply, w, node)
      else (.refused .operationConflict, w, node)
    | none =>
      match offer w q approved with
      | (.advance, next) => publish next node q delivery
      | (.exactRetry, _) => (.replayed q.entry.reply, w, node)
      | (.refuse reason, _) => (.refused reason, w, node)
  else (.refused .wrongLife, w, node)

def recover (w : Witness) (node : Local) (closureVerified : Bool) : OpenResult :=
  if closureVerified = false then .refused .unavailable
  else if w.certified.take node.image.length ≠ node.image then .refused .staleImage
  else .opened w ⟨w.certified, none, true, true⟩

theorem viewRequiresExactHistoryAndLife (w : Witness) (node : Local) (seen : History)
    (visible : view w node = some seen) :
    admissible w node ∧ seen = w.certified := by
  unfold view at visible
  split at visible
  · rename_i h
    exact ⟨h, (Option.some.inj visible).symm.trans h.2.2.2.2⟩
  · contradiction

theorem cloneWithStaleHistoryCannotRead (w : Witness) (node : Local)
    (stale : node.image ≠ w.certified) : view w node = none := by
  simp [view, stale]

theorem stalePredecessorRefused (w : Witness) (q : Proposal)
    (owner : w.owner = some q.life) (notRetry : w.last ≠ some q)
    (stale : q.base ≠ w.certified) :
    offer w q true = (.refuse .stalePredecessor, w) := by
  simp [offer, owner, notRetry, stale]

theorem onlyApprovedCurrentOwnerAdvances (w next : Witness) (q : Proposal)
    (approved : Bool) (decision : offer w q approved = (.advance, next)) :
    approved = true ∧ w.owner = some q.life ∧ q.base = w.certified ∧
      next = advance w q := by
  unfold offer at decision
  split at decision
  · simp at decision
  · rename_i permitted
    split at decision
    · simp at decision
    · rename_i owner
      split at decision
      · simp at decision
      · split at decision
        · simp at decision
        · rename_i current
          cases decision
          exact ⟨by cases approved <;> simp_all, Classical.not_not.mp owner,
            Classical.not_not.mp current, rfl⟩

theorem exactWitnessRetryDoesNotAdvance (w next : Witness) (q : Proposal)
    (accepted : offer w q true = (.advance, next)) :
    offer next q true = (.exactRetry, next) := by
  obtain ⟨_, owner, base, rfl⟩ := onlyApprovedCurrentOwnerAdvances w next q true accepted
  simp [offer, advance, owner, base]

theorem handoffBindsCurrentHistory (w next : Witness) (node joined : Local) (newLife : Life)
    (approved : Bool) (opened : acquire w node newLife approved = .opened next joined) :
    approved = true ∧ node.image = w.certified ∧
      w.issued < newLife ∧ admissible next joined ∧
      next.owner = some newLife ∧ next.certified = w.certified := by
  unfold acquire at opened
  split at opened
  · contradiction
  · rename_i permitted
    split at opened
    · contradiction
    · rename_i installed
      split at opened
      · contradiction
      · rename_i fresh
        have exactImage : node.image = w.certified :=
          Classical.not_not.mp (fun h => installed (Or.inr h))
        have verified : node.verified = true := by
          cases h : node.verified with
          | false => exact False.elim (installed (Or.inl h))
          | true => rfl
        cases opened
        exact ⟨by cases approved <;> simp_all, exactImage, Nat.lt_of_not_ge fresh,
          ⟨verified, rfl, by simp, rfl, exactImage⟩, rfl, rfl⟩

theorem handoffFencesPriorOwner (w next : Witness) (node joined : Local) (newLife : Life)
    (q : Proposal) (different : q.life ≠ newLife)
    (opened : acquire w node newLife true = .opened next joined) :
    offer next q true = (.refuse .wrongLife, next) ∧ release next q.life = next := by
  have owner := (handoffBindsCurrentHistory w next node joined newLife true opened).2.2.2.2.1
  have stale : some newLife ≠ some q.life := by
    intro same
    exact different (Option.some.inj same).symm
  simp [offer, release, owner, stale]

theorem approvedDecisionSurvivesUncertainPublication (w : Witness) (node : Local)
    (q : Proposal) (delivery : Delivery) (admitted : admissible w node)
    (own : node.life = some q.life) (base : q.base = w.certified)
    (fresh : saved w.certified q.entry.request.serial = none)
    (notRetry : w.last ≠ some q) (lost : delivery ≠ .delivered) :
    let (reply, next, replica) := commit w node q true delivery
    reply = .uncertain ∧ next.certified = w.certified ++ [q.entry] ∧
      replica.fenced = true ∧ view next replica = none ∧
      recover next replica true = .opened next ⟨next.certified, none, true, true⟩ := by
  rcases admitted with ⟨verified, live, _, life, image⟩
  have owner := life.symm.trans own
  cases delivery <;> simp_all [commit, offer, advance, publish, view, recover, List.take_length_add_append]

theorem unavailableClosureCannotBeRestored (w : Witness) (node : Local) :
    recover w node false = .refused .unavailable := by
  simp [recover]

theorem divergentCloneCannotBeRestored (w : Witness) (node : Local)
    (fork : w.certified.take node.image.length ≠ node.image) :
    recover w node true = .refused .staleImage := by
  simp [recover, fork]

theorem recoveredCloneCannotServeUntilAcquisition (w next : Witness) (node restored : Local)
    (verified : Bool) (opened : recover w node verified = .opened next restored) :
    next.certified = w.certified ∧ restored.image = w.certified ∧
      restored.life = none ∧ view next restored = none := by
  unfold recover at opened
  split at opened
  · contradiction
  · split at opened
    · contradiction
    · cases opened
      simp [view]

theorem freshCommitIsInCertifiedHistory (w : Witness) (entry : Entry)
    (fresh : saved w.certified entry.request.serial = none) :
    saved (w.certified ++ [entry]) entry.request.serial = some entry := by
  simp [saved, List.find?_append, show List.find? (fun x => x.request.serial == entry.request.serial)
    w.certified = none from fresh]

theorem retainedReplyAfterHandoffIsExact (w next : Witness) (node joined : Local)
    (life : Life) (opened : acquire w node life true = .opened next joined)
    (q : Proposal) (issue : q.life = life) (entry : Entry)
    (remembered : saved w.certified q.entry.request.serial = some entry)
    (same : entry.request = q.entry.request) (approved : Bool) (delivery : Delivery) :
    commit next joined q approved delivery = (.replayed entry.reply, next, joined) := by
  rcases handoffBindsCurrentHistory w next node joined life true opened with
    ⟨_, _, _, ⟨verified, active, _, localOwner, image⟩, owner, history⟩
  have localLife := localOwner.trans (owner.trans (congrArg some issue.symm))
  have witnessLife := owner.trans (congrArg some issue.symm)
  simp [commit, verified, active, localLife, witnessLife, image, history, remembered, same]

/-- Take a committed entry through all three uncertain storage/response
cuts, recovery, and a new writer life. Retry returns the original reply and
leaves the replacement witness and replica unchanged. -/
theorem approvedDecisionRecoveredAndReplayed (w : Witness) (node : Local)
    (q : Proposal) (delivery : Delivery) (admitted : admissible w node)
    (own : node.life = some q.life) (base : q.base = w.certified)
    (fresh : saved w.certified q.entry.request.serial = none)
    (notRetry : w.last ≠ some q) (lost : delivery ≠ .delivered) :
    let (_, next, replica) := commit w node q true delivery
    ∃ restored replacement joined,
      recover next replica true = .opened next restored ∧
      acquire next restored (next.issued + 1) true = .opened replacement joined ∧
      commit replacement joined { q with life := next.issued + 1 } true .delivered =
        (.replayed q.entry.reply, replacement, joined) := by
  have preserved := approvedDecisionSurvivesUncertainPublication w node q delivery
    admitted own base fresh notRetry lost
  generalize commit w node q true delivery = run at preserved ⊢
  rcases run with ⟨_, next, _⟩
  rcases preserved with ⟨_, history, _, _, recovered⟩
  let restored : Local := ⟨next.certified, none, true, true⟩
  let joined : Local := { restored with life := some (next.issued + 1), fenced := false }
  let replacement : Witness := { next with owner := some (next.issued + 1), issued := next.issued + 1, last := none }
  have opened : acquire next restored (next.issued + 1) true = .opened replacement joined := by
    simp [acquire, restored, replacement, joined]
  have remembered : saved next.certified q.entry.request.serial = some q.entry := by
    rw [history]
    exact freshCommitIsInCertifiedHistory w q.entry fresh
  exact ⟨restored, replacement, joined, recovered, opened,
    retainedReplyAfterHandoffIsExact next replacement restored joined (next.issued + 1)
      opened { q with life := next.issued + 1 } rfl q.entry remembered rfl true .delivered⟩

theorem offerPreservesCertifiedPrefix (w : Witness) (q : Proposal) (approved : Bool) :
    ∃ suffix, (offer w q approved).2.certified = w.certified ++ suffix := by
  unfold offer
  split
  · exact ⟨[], by simp⟩
  · split
    · exact ⟨[], by simp⟩
    · split
      · exact ⟨[], by simp⟩
      · split
        · exact ⟨[], by simp⟩
        · exact ⟨[q.entry], rfl⟩

inductive Step : Witness → Witness → Prop
  | decision (w : Witness) (q : Proposal) (approved : Bool) :
    Step w (offer w q approved).2
  | handoff (w next : Witness) (node joined : Local) (life : Life)
      (opened : acquire w node life true = .opened next joined) : Step w next
  | close (w : Witness) (life : Life) : Step w (release w life)

inductive Trace : Witness → Witness → Prop
  | nil (w : Witness) : Trace w w
  | extend {a b c : Witness} : Trace a b → Step b c → Trace a c

theorem stepPreservesCertifiedPrefix {w next : Witness} (step : Step w next) :
    ∃ suffix, next.certified = w.certified ++ suffix := by
  cases step with
  | decision q approved => exact offerPreservesCertifiedPrefix w q approved
  | handoff next node joined life opened =>
    exact ⟨[], by simpa using (handoffBindsCurrentHistory w next node joined life true opened).2.2.2.2.2⟩
  | close life =>
    refine ⟨[], ?_⟩
    unfold release
    split <;> simp

theorem certifiedHistoryNeverRollsBack {w next : Witness} (trace : Trace w next) :
    ∃ suffix, next.certified = w.certified ++ suffix := by
  induction trace with
  | nil => exact ⟨[], by simp⟩
  | extend _ tail ih =>
    obtain ⟨earlier, eh⟩ := ih
    obtain ⟨later, lh⟩ := stepPreservesCertifiedPrefix tail
    exact ⟨earlier ++ later, by rw [lh, eh, List.append_assoc]⟩

end RuralWriterFence
