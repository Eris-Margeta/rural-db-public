# A one-resource transaction trace with a single client incarnation.
# Model process-level publication visibility and retirement. Kernel state
# survives the modeled cuts. Every arithmetic input satisfies cost <= hold.

import Base

type Cut is Data:
  Wrote{}
  SyncedFile{}
  Renamed{}
  SyncedDir{}
  DroppedReply{}

type Ledger is Data:
  Balance{generation: Nat, serial: Nat, floor: Nat, free: Nat, hold: Nat, cost: Nat}

type Answer is Data:
  Unknown{}
  Absent{}
  Saved{generation: Nat}
  Retired{}

def genesis() -> Ledger:
  Balance{0n, 0n, 0n, 100n, 0n, 0n}

def fenced(cut: Cut) -> Bool:
  match cut:
    case DroppedReply{}:
      False{}
    case _:
      True{}

def published(cut: Cut) -> Bool:
  match cut:
    case Wrote{}:
      False{}
    case SyncedFile{}:
      False{}
    case _:
      True{}

# The original reserve carries serial one. Retry uses that same operation
# identity, and a saved or retired serial never debits its grant again.
def retry(s: Ledger, +amount: Nat) -> Ledger:
  match s:
    case Balance{+g, +n, floor, +free, hold, cost}:
      match n:
        case 0n:
          Balance{1n+g, 1n, floor, Nat.sub(free, amount), amount, cost}
        case 1n+p:
          Balance{g, 1n+p, floor, free, hold, cost}

def select(available: Bool, amount: Nat) -> Ledger:
  match available:
    case True{}:
      retry(genesis(), amount)
    case False{}:
      genesis()

def recovered(cut: Cut, amount: Nat) -> Ledger:
  select(published(cut), amount)

def resolve_active(serial: Nat) -> Answer:
  match serial:
    case 0n:
      Absent{}
    case 1n+_:
      Saved{1n}

# Resolution always concerns the original reserve and its original receipt.
def resolve(s: Ledger) -> Answer:
  match s:
    case Balance{_, serial, floor, _, _, _}:
      match floor:
        case 0n:
          resolve_active(serial)
        case 1n+_:
          Retired{}

def observe(unknown: Bool, s: Ledger) -> Answer:
  match unknown:
    case True{}:
      Unknown{}
    case False{}:
      resolve(s)

def resolve_live(cut: Cut, s: Ledger) -> Answer:
  observe(fenced(cut), s)

def spend(s: Ledger, +payment: Nat) -> Ledger:
  match s:
    case Balance{g, n, floor, free, hold, cost}:
      Balance{1n+g, 1n+n, floor, free, Nat.sub(hold, payment), Nat.add(cost, payment)}

def pending(s: Ledger) -> Bool:
  match s:
    case Balance{_, _, _, _, hold, _}:
      match hold:
        case 0n:
          False{}
        case 1n+_:
          True{}

# A full spend is terminal already. Returning a positive remainder needs a
# separate decision and leaves the consumed amount untouched.
def release(s: Ledger) -> Ledger:
  match s:
    case Balance{+g, +n, floor, +free, hold, cost}:
      match hold:
        case 0n:
          Balance{g, n, floor, free, 0n, cost}
        case 1n+h:
          Balance{1n+g, 1n+n, floor, Nat.add(free, 1n+h), 0n, cost}

def retire_terminal(empty: Bool, +g: Nat, +n: Nat, floor: Nat, free: Nat, cost: Nat) -> Ledger:
  match empty:
    case True{}:
      Balance{g, n, floor, free, 0n, cost}
    case False{}:
      Balance{1n+g, n, n, free, 0n, cost}

# Retirement advances the entire acknowledged contiguous suffix once the
# reservation is settled. Rejected retirement consumes no generation.
def retire(s: Ledger) -> Ledger:
  match s:
    case Balance{+g, +n, +floor, free, +hold, cost}:
      match hold:
        case 0n:
          retire_terminal(Nat.is_eq(n, floor), g, n, floor, free, cost)
        case 1n+h:
          Balance{g, n, floor, free, 1n+h, cost}

law before_rename_recovers_original:
  {recovered(SyncedFile{}, 80n) == genesis() : Ledger}

def before_rename_recovers_original():
  {==}

law visible_rename_recovers_all:
  {recovered(Renamed{}, 80n) == Balance{1n, 1n, 0n, 20n, 80n, 0n} : Ledger}

def visible_rename_recovers_all():
  {==}

law fenced_rename_keeps_resolution_unknown:
  {resolve_live(Renamed{}, recovered(Renamed{}, 80n)) == Unknown{} : Answer}

def fenced_rename_keeps_resolution_unknown():
  {==}

law dropped_reply_resolves_to_original_receipt:
  {resolve(recovered(DroppedReply{}, 80n)) == Saved{1n} : Answer}

def dropped_reply_resolves_to_original_receipt():
  {==}

law retry_after_uncertain_rename_spends_one_reservation:
  {retry(recovered(Renamed{}, 80n), 80n) == retry(recovered(Wrote{}, 80n), 80n) : Ledger}

def retry_after_uncertain_rename_spends_one_reservation():
  {==}

law partial_spend_prevents_retirement:
  {retire(spend(recovered(SyncedDir{}, 80n), 27n)) == Balance{2n, 2n, 0n, 20n, 53n, 27n} : Ledger}

def partial_spend_prevents_retirement():
  {==}

law release_allows_retirement_with_cost_preserved:
  {retire(release(spend(recovered(Renamed{}, 80n), 27n))) == Balance{4n, 3n, 3n, 73n, 0n, 27n} : Ledger}

def release_allows_retirement_with_cost_preserved():
  {==}

law full_settlement_retires_original_receipt:
  {resolve(retire(release(spend(recovered(DroppedReply{}, 80n), 80n)))) == Retired{} : Answer}

def full_settlement_retires_original_receipt():
  {==}
