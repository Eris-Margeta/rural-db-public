/-
RU-17 cooperative handover over one independently protected witness.

The finite device model has three homes. Counters and request serials are
natural numbers; the implementation checks bounded counters for overflow.
An exact Cut abstracts a verified immutable register record and the
transaction descriptor that included it. Exact equality represents the
checked identity and all committed fields, without modeling hashing.
A host approval represents current authorization, complete retained state
and resolved or transferred obligations. The signed offer is represented
by its checked fields. These are inputs to the model, not claims about
cryptography, device durability or distributed consensus.

The witness assignment and certified register state are durable. Reply
loss changes what the caller knows, not either durable state. A restarted
or cloned local reader may serve only the exact current cut with its
current credential. This model has no timeout, force-move or quorum path.
-/
namespace RuralRegisterHandover

inductive Home
  | atlas
  | harbor
  | cedar
  deriving DecidableEq

structure Credential where
  home : Home
  life : Nat
  deriving DecidableEq

structure Cut where
  configuration : Nat
  home : Home
  epoch : Nat
  index : Nat
  generation : Nat
  value : Nat
  deriving DecidableEq

structure Offer where
  predecessor : Cut
  source : Home
  recipient : Home
  nextEpoch : Nat
  deriving DecidableEq

def forSeal (cut : Cut) (recipient : Home) : Offer :=
  ⟨cut, cut.home, recipient, cut.epoch + 1⟩

inductive Action
  | write (value : Nat)
  | seal (recipient : Home)
  | accept (offer : Offer)
  deriving DecidableEq

structure Request where
  serial : Nat
  predecessor : Cut
  action : Action
  deriving DecidableEq

structure Receipt where
  requester : Home
  request : Request
  cut : Cut
  deriving DecidableEq

structure State where
  cut : Cut
  nominee : Option Home
  witness : Option Credential
  issued : Nat
  receipts : List Receipt
  deriving DecidableEq

inductive Refusal
  | denied
  | staleWriter
  | stalePredecessor
  | sealed
  | notSealed
  | wrongHome
  | wrongOffer
  | noChange
  | serialReused
  deriving DecidableEq

inductive Reply
  | committed (cut : Cut)
  | replayed (cut : Cut)
  | uncertain
  | refused (reason : Refusal)
  deriving DecidableEq

inductive Delivery
  | delivered
  | lost
  deriving DecidableEq

/-- Only the current active home with the exact installed cut may serve. -/
def canServe (s : State) (actor : Credential) (installed : Cut) : Prop :=
  s.nominee = none ∧ s.witness = some actor ∧ actor.home = s.cut.home ∧ installed = s.cut

def view (s : State) (actor : Credential) (installed : Cut) : Option Nat :=
  if s.nominee = none ∧ s.witness = some actor ∧ actor.home = s.cut.home ∧ installed = s.cut
  then some s.cut.value else none

/-- Reassign only from a named durable seal to its recipient. Approval
certifies that the old writer cannot continue and that the recipient
holds the exact sealed cut. Reassignment alone cannot open the register. -/
def reassign (s : State) (atSeal : Cut) (previous : Option Credential)
    (recipient : Credential) (approved : Bool) : Except Refusal State :=
  if approved = false then .error .denied
  else if atSeal ≠ s.cut then .error .stalePredecessor
  else if s.nominee ≠ some recipient.home then .error .wrongHome
  else if s.witness ≠ previous ∨ recipient.life ≤ s.issued then .error .staleWriter
  else .ok { s with witness := some recipient, issued := recipient.life }

def release (s : State) (actor : Credential) : State :=
  if s.witness = some actor then { s with witness := none } else s

/-- Pure shape reducer. The entry point below checks the live credential
and stable request receipt before running this reducer. -/
def change (s : State) (actor : Credential) (q : Request) : Except Refusal State :=
  if q.predecessor ≠ s.cut then .error .stalePredecessor
  else match s.nominee, q.action with
  | none, .write value =>
    if actor.home ≠ s.cut.home then .error .wrongHome
    else if value = s.cut.value then .error .noChange
    else .ok { s with cut := { s.cut with
      value := value
      index := s.cut.index + 1
      generation := s.cut.generation + 1 } }
  | none, .seal recipient =>
    if actor.home ≠ s.cut.home ∨ recipient = s.cut.home then .error .wrongHome
    else .ok { s with cut := { s.cut with index := s.cut.index + 1 }, nominee := some recipient }
  | none, .accept _ => .error .notSealed
  | some recipient, .accept offer =>
    if actor.home ≠ recipient then .error .wrongHome
    else if offer ≠ forSeal s.cut recipient then .error .wrongOffer
    else .ok { s with
      cut := { s.cut with
        home := recipient
        epoch := s.cut.epoch + 1
        index := s.cut.index + 1 }
      nominee := none }
  | some _, _ => .error .sealed

def prior (s : State) (home : Home) (serial : Nat) : Option Receipt :=
  s.receipts.find? fun entry => decide (entry.requester = home ∧ entry.request.serial = serial)

def record (before next : State) (actor : Credential) (q : Request) : State :=
  { next with receipts := ⟨actor.home, q, next.cut⟩ :: before.receipts }

def apply (s : State) (actor : Credential) (q : Request) (approved : Bool) : Reply × State :=
  if approved = false then (.refused .denied, s)
  else if s.witness ≠ some actor then (.refused .staleWriter, s)
  else match prior s actor.home q.serial with
  | some done =>
    if q = done.request then (.replayed done.cut, s) else (.refused .serialReused, s)
  | none =>
    match change s actor q with
    | .error reason => (.refused reason, s)
    | .ok next => (.committed next.cut, record s next actor q)

def submit (s : State) (actor : Credential) (q : Request) (approved : Bool)
    (delivery : Delivery) : Reply × State :=
  match apply s actor q approved, delivery with
  | (.committed _, next), .lost => (.uncertain, next)
  | (.replayed _, next), .lost => (.uncertain, next)
  | result, _ => result

theorem servingRequiresExactCutAndCurrentHome (s : State) (actor : Credential)
    (installed : Cut) (value : Nat) (serving : view s actor installed = some value) :
    canServe s actor installed ∧ value = s.cut.value := by
  unfold view at serving
  split at serving
  · rename_i checks
    exact ⟨checks, (Option.some.inj serving).symm⟩
  · contradiction

theorem sealedCannotServe (s : State) (actor : Credential) (installed : Cut)
    (recipient : Home) (fenced : s.nominee = some recipient) :
    view s actor installed = none := by
  simp [view, fenced]

theorem sealDurablyBlocksFurtherChanges (s : State) (actor : Credential) (q : Request)
    (recipient : Home) (fenced : s.nominee = some recipient)
    (nonAccept : ∀ offer, q.action ≠ .accept offer) (approved : Bool) :
    (apply s actor q approved).2 = s := by
  unfold apply
  split
  · rfl
  · split
    · rfl
    · split
      · split <;> rfl
      · have refuses : change s actor q = .error .stalePredecessor ∨
            change s actor q = .error .sealed := by
          by_cases stale : q.predecessor ≠ s.cut
          · exact Or.inl (by simp [change, stale])
          · apply Or.inr
            cases h : q.action with
            | write value => simp [change, stale, fenced, h]
            | «seal» nominated => simp [change, stale, fenced, h]
            | accept offer => exact False.elim (nonAccept offer h)
        rcases refuses with h | h <;> simp [h]

theorem acceptanceComparesExactSealAndNominee (s next : State) (actor : Credential)
    (q : Request) (offer : Offer) (action : q.action = .accept offer)
    (accepted : change s actor q = .ok next) :
    q.predecessor = s.cut ∧ s.nominee = some actor.home ∧
      offer = forSeal s.cut actor.home ∧ next.cut.home = actor.home ∧
      next.cut.epoch = s.cut.epoch + 1 ∧ next.cut.index = s.cut.index + 1 ∧
      next.cut.generation = s.cut.generation ∧ next.cut.value = s.cut.value ∧
      next.cut.configuration = s.cut.configuration ∧ next.nominee = none := by
  by_cases stale : q.predecessor ≠ s.cut
  · simp [change, stale] at accepted
  · cases phase : s.nominee with
    | none => simp [change, stale, phase, action] at accepted
    | some recipient =>
      by_cases wrong : actor.home ≠ recipient
      · simp [change, stale, phase, action, wrong] at accepted
      · have home := Classical.not_not.mp wrong
        subst recipient
        by_cases unrelated : offer ≠ forSeal s.cut actor.home
        · simp [change, stale, phase, action, unrelated] at accepted
        · simp [change, stale, phase, action, unrelated] at accepted
          subst next
          exact ⟨Classical.not_not.mp stale, rfl, Classical.not_not.mp unrelated,
            rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

theorem onlyExactAcceptanceCanLiftDurableSeal (s : State) (actor : Credential)
    (q : Request) (recipient : Home) (sealedTo : s.nominee = some recipient)
    (approved : Bool) (opened : (apply s actor q approved).2.nominee = none) :
    approved = true ∧ s.witness = some actor ∧ actor.home = recipient ∧
      q.predecessor = s.cut ∧ q.action = .accept (forSeal s.cut recipient) := by
  by_cases accepts : ∃ offer, q.action = .accept offer
  · obtain ⟨offer, action⟩ := accepts
    unfold apply at opened
    split at opened
    · simp [sealedTo] at opened
    · rename_i policy
      split at opened
      · simp [sealedTo] at opened
      · rename_i owner
        split at opened
        · split at opened <;> simp [sealedTo] at opened
        · split at opened
          · simp [sealedTo] at opened
          · rename_i next changed
            have bound := acceptanceComparesExactSealAndNominee s next actor q offer action changed
            have home : actor.home = recipient := Option.some.inj (bound.2.1.symm.trans sealedTo)
            have exactOffer := bound.2.2.1
            rw [home] at exactOffer
            exact ⟨by cases approved <;> simp_all, Classical.not_not.mp owner,
              home, bound.1, action.trans (congrArg Action.accept exactOffer)⟩
  · have blocked := sealDurablyBlocksFurtherChanges s actor q recipient sealedTo
          (fun offer action => accepts ⟨offer, action⟩) approved
    rw [blocked, sealedTo] at opened
    contradiction

theorem successfulReassignmentRetainsSeal (s next : State) (atSeal : Cut)
    (previous : Option Credential) (recipient : Credential) (approved : Bool)
    (accepted : reassign s atSeal previous recipient approved = .ok next) :
    approved = true ∧ atSeal = s.cut ∧ s.nominee = some recipient.home ∧
      s.witness = previous ∧ s.issued < recipient.life ∧ next.cut = s.cut ∧
      next.nominee = s.nominee ∧ next.witness = some recipient ∧ next.receipts = s.receipts := by
  unfold reassign at accepted
  split at accepted
  · contradiction
  · rename_i permitted
    split at accepted
    · contradiction
    · rename_i exactCut
      split at accepted
      · contradiction
      · rename_i exactNominee
        split at accepted
        · contradiction
        · rename_i current
          cases accepted
          exact ⟨by cases approved <;> simp_all, Classical.not_not.mp exactCut,
            Classical.not_not.mp exactNominee,
            Classical.not_not.mp (fun h => current (Or.inl h)),
            Nat.lt_of_not_ge (fun h => current (Or.inr h)), rfl, rfl, rfl, rfl⟩

theorem supersededCredentialCannotWriteOrRelease (s next : State) (atSeal : Cut)
    (old recipient : Credential) (different : old ≠ recipient) (q : Request)
    (moved : reassign s atSeal (some old) recipient true = .ok next) :
    apply next old q true = (.refused .staleWriter, next) ∧ release next old = next := by
  have details := successfulReassignmentRetainsSeal s next atSeal (some old) recipient true moved
  have owner := details.2.2.2.2.2.2.2.1
  have stale : some recipient ≠ some old := fun h => different (Option.some.inj h).symm
  simp [apply, release, owner, stale]

theorem lostReplyLeavesPublishedCut (s next : State) (actor : Credential)
    (q : Request) (cut : Cut) (approved : Bool)
    (written : apply s actor q approved = (.committed cut, next)) :
    submit s actor q approved .lost = (.uncertain, next) := by
  simp [submit, written]

theorem exactRetryAfterLostAcceptance (s next : State) (actor : Credential)
    (q : Request) (offer : Offer) (acceptance : q.action = .accept offer)
    (owner : s.witness = some actor) (fresh : prior s actor.home q.serial = none)
    (accepted : change s actor q = .ok next) :
    let durable := record s next actor q
    submit s actor q true .lost = (.uncertain, durable) ∧
      apply durable actor q true = (.replayed next.cut, durable) := by
  have bound := acceptanceComparesExactSealAndNominee s next actor q offer acceptance accepted
  have kept : next.witness = s.witness := by
    have exactPred := bound.1
    have exactNominee := bound.2.1
    have exactOffer := bound.2.2.1
    simp [change, exactPred, exactNominee, exactOffer, acceptance] at accepted
    subst next
    rfl
  constructor
  · exact lostReplyLeavesPublishedCut s (record s next actor q) actor q next.cut true
      (by simp [apply, owner, fresh, accepted])
  · have durableOwner : (record s next actor q).witness = some actor := by
      exact kept.trans owner
    have saved : prior (record s next actor q) actor.home q.serial =
        some ⟨actor.home, q, next.cut⟩ := by
      simp [prior, record]
    simp [apply, durableOwner, saved]

theorem staleHomeCannotServeAcceptedValue (s next : State) (old recipient : Credential)
    (q : Request) (offer : Offer) (action : q.action = .accept offer)
    (accepted : change s recipient q = .ok next)
    (different : old.home ≠ recipient.home) (installed : Cut) :
    view next old installed = none := by
  have home := (acceptanceComparesExactSealAndNominee s next recipient q offer action accepted).2.2.2.1
  simp [view, home, different]

private def atlasOwner : Credential := ⟨.atlas, 1⟩
private def harborOwner : Credential := ⟨.harbor, 2⟩
private def cedarOwner : Credential := ⟨.cedar, 3⟩

private def initial : State :=
  ⟨⟨9, .atlas, 1, 1, 1, 100⟩, none, some atlasOwner, 1, []⟩

private def sealForHarbor : Request := ⟨1, initial.cut, .seal .harbor⟩

private def sealedForHarbor : State :=
  (submit initial atlasOwner sealForHarbor true .lost).2

private def resultOr (base : State) (result : Except Refusal State) : State :=
  match result with
  | .ok next => next
  | .error _ => base

private def assignedHarbor : State :=
  resultOr sealedForHarbor
    (reassign sealedForHarbor sealedForHarbor.cut (some atlasOwner) harborOwner true)

private def acceptAtHarbor : Request :=
  ⟨1, sealedForHarbor.cut, .accept (forSeal sealedForHarbor.cut .harbor)⟩

private def acceptedHarbor : State :=
  (submit assignedHarbor harborOwner acceptAtHarbor true .lost).2

private def wroteAtHarbor : State :=
  (apply acceptedHarbor harborOwner ⟨2, acceptedHarbor.cut, .write 200⟩ true).2

private def sealedForCedar : State :=
  (apply wroteAtHarbor harborOwner ⟨3, wroteAtHarbor.cut, .seal .cedar⟩ true).2

private def assignedCedar : State :=
  resultOr sealedForCedar
    (reassign sealedForCedar sealedForCedar.cut (some harborOwner) cedarOwner true)

private def acceptedCedar : State :=
  (apply assignedCedar cedarOwner
    ⟨1, assignedCedar.cut, .accept (forSeal assignedCedar.cut .cedar)⟩ true).2

theorem twoConsecutiveHandoversPreserveValueAndAdvanceEpoch :
    acceptedCedar.cut = ⟨9, .cedar, 3, 6, 2, 200⟩ ∧
      view acceptedCedar cedarOwner acceptedCedar.cut = some 200 ∧
      view acceptedCedar harborOwner wroteAtHarbor.cut = none ∧
      view acceptedCedar atlasOwner initial.cut = none := by
  decide

theorem uncertainSealAndAcceptanceRemainExactOnRetry :
    submit initial atlasOwner sealForHarbor true .lost = (.uncertain, sealedForHarbor) ∧
      apply sealedForHarbor atlasOwner sealForHarbor true =
        (.replayed sealedForHarbor.cut, sealedForHarbor) ∧
      submit assignedHarbor harborOwner acceptAtHarbor true .lost =
        (.uncertain, acceptedHarbor) ∧
      apply acceptedHarbor harborOwner acceptAtHarbor true =
        (.replayed acceptedHarbor.cut, acceptedHarbor) := by
  decide

theorem rebootedOrCompetingHomeCannotUseTheHarborSeal :
    view sealedForHarbor atlasOwner sealedForHarbor.cut = none ∧
      view assignedHarbor harborOwner assignedHarbor.cut = none ∧
      (apply sealedForHarbor atlasOwner ⟨2, sealedForHarbor.cut, .write 150⟩ true).1 =
        .refused .sealed ∧
      (apply assignedHarbor atlasOwner ⟨2, assignedHarbor.cut, .write 150⟩ true).1 =
        .refused .staleWriter ∧
      release assignedHarbor atlasOwner = assignedHarbor := by
  decide

private def attemptedReassign (s : State) (cut : Cut) (actor : Credential)
    (approved : Bool) : Option Refusal :=
  match reassign s cut (some atlasOwner) actor approved with
  | .error cause => some cause
  | .ok _ => none

theorem witnessRefusesForeignStaleAndUnapprovedClaims :
    attemptedReassign sealedForHarbor sealedForHarbor.cut cedarOwner true = some .wrongHome ∧
      attemptedReassign sealedForHarbor initial.cut harborOwner true = some .stalePredecessor ∧
      attemptedReassign sealedForHarbor sealedForHarbor.cut harborOwner false = some .denied ∧
      attemptedReassign assignedHarbor assignedHarbor.cut harborOwner true = some .staleWriter := by
  decide

/-- A faulty receiver comparing only the nominee and next epoch accepts a
pre-seal offer. The real receiver also binds the exact persisted cut. -/
private def nomineeAndEpochOnly (s : State) (offer : Offer) : Bool :=
  decide (s.nominee = some offer.recipient ∧ offer.nextEpoch = s.cut.epoch + 1)

private def preSealOffer : Offer := forSeal initial.cut .harbor

theorem counterexampleToNomineeAndEpochOnly :
    nomineeAndEpochOnly assignedHarbor preSealOffer = true ∧
      apply assignedHarbor harborOwner
        ⟨1, assignedHarbor.cut, .accept preSealOffer⟩ true =
        (.refused .wrongOffer, assignedHarbor) := by
  decide

end RuralRegisterHandover
