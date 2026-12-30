/-!
Source `src/service/pipe_counters.zig`, Journal.advance and
Journal.current. Counter decisions for one static local
identity. Peers and record values abstract authenticated keys and decoded
rows. A reservation models the atomic compare-and-set on the node index and
the peer row. Restore checks against a separately protected decision. These
theorems assume authenticated inbound counters and independent, serialized
decisions. They do not prove cryptography, durability, or refinement of Zig.
-/
namespace RuralPipeCounters

def maxIndex : Nat := 2 ^ 32 - 1
def maxCounter : Nat := 2 ^ 64 - 1

inductive Direction
  | outbound | inbound
  deriving DecidableEq

inductive Request
  | begin
  | accept (counter : Nat)

def Request.direction : Request → Direction
  | .begin => .outbound
  | .accept _ => .inbound

structure Ticket where
  counter : Nat
  index : Nat

structure Row where
  outbound : Nat
  inbound : Nat
  index : Nat
  last : Direction
  deriving DecidableEq

def Row.ticket (row : Row) : Ticket :=
  ⟨match row.last with | .outbound => row.outbound | .inbound => row.inbound, row.index⟩

structure Journal where
  index : Nat
  peer : Nat → Row

def Ready (journal : Journal) (peer : Nat) (request : Request) : Prop :=
  journal.index < maxIndex ∧ (journal.peer peer).index ≤ journal.index ∧
    match request with
    | .begin => (journal.peer peer).outbound < maxCounter
    | .accept counter => (journal.peer peer).inbound < counter ∧ counter ≤ maxCounter

def successor (journal : Journal) (peer : Nat) (request : Request) : Row :=
  let old := journal.peer peer
  match request with
  | .begin => { old with outbound := old.outbound + 1, index := journal.index + 1, last := .outbound }
  | .accept counter => { old with inbound := counter, index := journal.index + 1, last := .inbound }

def reserve (journal : Journal) (peer : Nat) (request : Request) : Journal :=
  ⟨journal.index + 1, fun p => if p = peer then successor journal peer request else journal.peer p⟩

def Current (journal : Journal) (peer : Nat) (direction : Direction) (ticket : Ticket) : Prop :=
  let row := journal.peer peer
  row.last = direction ∧ row.ticket = ticket ∧ 0 < ticket.index ∧ 0 < ticket.counter

theorem reservationPreservesDirectionalFloors (ready : Ready journal peer request) (p : Nat) :
    let updated := reserve journal peer request
    (journal.peer p).outbound ≤ (updated.peer p).outbound ∧
      (journal.peer p).inbound ≤ (updated.peer p).inbound := by
  by_cases same : p = peer
  · subst p
    cases request with
    | begin => simp [reserve, successor]
    | accept counter =>
      exact ⟨by simp [reserve, successor], by simpa [reserve, successor] using Nat.le_of_lt ready.2.2.1⟩
  · simp [reserve, same]

theorem acceptedInboundIsStrict (ready : Ready journal peer (.accept counter)) :
    (journal.peer peer).inbound < counter := ready.2.2.1

theorem replayCannotReserve (replay : counter ≤ (journal.peer peer).inbound) :
    ¬ Ready journal peer (.accept counter) :=
  fun ready => Nat.not_lt_of_ge replay (acceptedInboundIsStrict ready)

theorem reservationUsesNextSharedIndex (ready : Ready journal peer request) :
    let updated := reserve journal peer request
    journal.index < updated.index ∧ updated.index ≤ maxIndex ∧
      (updated.peer peer).ticket.index = updated.index := by
  refine ⟨Nat.lt_succ_self _, ready.1, ?_⟩
  cases request <;> simp [reserve, successor, Row.ticket]

theorem reservationSupersedesEitherDirection (ready : Ready journal peer request)
    (old : Current journal peer direction ticket) :
    ¬ Current (reserve journal peer request) peer anyDirection ticket := by
  intro current
  have oldIndex : (journal.peer peer).index = ticket.index := congrArg Ticket.index old.2.1
  have newIndex : ((reserve journal peer request).peer peer).ticket.index = ticket.index :=
    congrArg Ticket.index current.2.1
  have shared := (reservationUsesNextSharedIndex ready).2.2
  have bound := ready.2.1
  change ((reserve journal peer request).peer peer).ticket.index = journal.index + 1 at shared
  omega

def Compared (expected journal : Journal) (peer : Nat) : Prop :=
  expected.index = journal.index ∧ expected.peer peer = journal.peer peer

instance (expected journal : Journal) (peer : Nat) : Decidable (Compared expected journal peer) := by
  unfold Compared
  infer_instance

instance (journal : Journal) (peer : Nat) (request : Request) : Decidable (Ready journal peer request) := by
  cases request <;> unfold Ready <;> infer_instance

inductive Receipt
  | fresh | lostBeforeDecision | lostAfterDecision | historical

/-- A lost reply can fence the handle while the independent decision either
stays at its predecessor or consumes the reservation. Historical receipts
grant no ticket. The returned journal is the authority's durable state. -/
def attempt (expected journal : Journal) (peer : Nat) (request : Request) (receipt : Receipt) :
    Journal × Option Ticket :=
  if Compared expected journal peer ∧ Ready journal peer request then
    match receipt with
    | .fresh => (reserve journal peer request, some (successor journal peer request).ticket)
    | .lostAfterDecision => (reserve journal peer request, none)
    | .lostBeforeDecision | .historical => (journal, none)
  else (journal, none)

theorem attemptPreservesDirectionalFloors (p : Nat) :
    let updated := (attempt expected journal peer request receipt).1
    (journal.peer p).outbound ≤ (updated.peer p).outbound ∧
      (journal.peer p).inbound ≤ (updated.peer p).inbound := by
  by_cases allowed : Compared expected journal peer ∧ Ready journal peer request
  · cases receipt <;>
      simp [attempt, allowed, reservationPreservesDirectionalFloors allowed.2 p]
  · simp [attempt, allowed]

theorem freshReceiptIssuesCurrentTicket
    (allowed : Compared expected journal peer ∧ Ready journal peer request) :
    let issued := (successor journal peer request).ticket
    let result := attempt expected journal peer request .fresh
    result.2 = some issued ∧ Current result.1 peer request.direction issued := by
  simp only [attempt, if_pos allowed, true_and]
  cases request with
  | begin => simp [Current, reserve, successor, Row.ticket, Request.direction]
  | accept counter =>
    have positive : 0 < counter := Nat.lt_of_le_of_lt (Nat.zero_le _) (acceptedInboundIsStrict allowed.2)
    simp [Current, reserve, successor, Row.ticket, Request.direction, positive]

theorem exhaustedIndexRefuses (exhausted : maxIndex ≤ journal.index) :
    attempt expected journal peer request receipt = (journal, none) := by
  have notReady : ¬ Ready journal peer request := fun ready => Nat.not_lt_of_ge exhausted ready.1
  simp [attempt, notReady]

theorem staleRowsRefuse (stale : ¬ Compared expected journal peer) :
    attempt expected journal peer request receipt = (journal, none) := by
  simp [attempt, stale]

theorem lostReplyNeverIssuesTicket :
    (attempt expected journal peer request .lostBeforeDecision).2 = none ∧
      (attempt expected journal peer request .lostAfterDecision).2 = none := by
  by_cases allowed : Compared expected journal peer ∧ Ready journal peer request <;> simp [attempt, allowed]

theorem historicalReceiptNeverIssuesTicket :
    attempt expected journal peer request .historical = (journal, none) := by
  by_cases allowed : Compared expected journal peer ∧ Ready journal peer request <;> simp [attempt, allowed]

theorem lostCommittedReservationMakesRetryStale
    (allowed : Compared expected journal peer ∧ Ready journal peer request) :
    let durable := (attempt expected journal peer request .lostAfterDecision).1
    attempt expected durable peer request .fresh = (durable, none) := by
  have spent : (attempt expected journal peer request .lostAfterDecision).1 = reserve journal peer request := by
    simp [attempt, allowed]
  simp only [spent]
  apply staleRowsRefuse
  intro replay
  have before := allowed.1.1
  have after := replay.1
  change expected.index = journal.index + 1 at after
  omega

theorem lostAcceptedCounterCannotBeAcceptedAgain
    (allowed : Compared expected journal peer ∧ Ready journal peer (.accept counter)) :
    let durable := (attempt expected journal peer (.accept counter) .lostAfterDecision).1
    attempt durable durable peer (.accept counter) .fresh = (durable, none) := by
  have spent : (attempt expected journal peer (.accept counter) .lostAfterDecision).1 =
      reserve journal peer (.accept counter) := by simp [attempt, allowed]
  simp only [spent]
  have floor : ((reserve journal peer (.accept counter)).peer peer).inbound = counter := by
    simp [reserve, successor]
  simp [attempt, replayCannotReserve (Nat.le_of_eq floor.symm)]

/-- A restored candidate must recover exactly the independently certified
state before it can run another attempt. The candidate supplies no floor. -/
def RestoreAllowed (candidate certified : Journal) : Prop := candidate = certified

theorem staleIndexCannotResume (stale : candidate.index ≠ certified.index) :
    ¬ RestoreAllowed candidate certified := fun restore => stale (congrArg Journal.index restore)

end RuralPipeCounters
