# A single protected writer decision over a separately durable authority.
# Model process loss with a surviving kernel. An authority decision selects
# the whole prefix, even when the candidate's local slot has not been renamed.
# Same-serial recovery can publish an undecided reservation only once.

import Base

type Cut is Data:
  BeforeDecision{}
  AfterDecision{}
  Wrote{}
  SyncedFile{}
  Renamed{}
  SyncedDir{}
  DroppedReply{}

type Ledger is Data:
  Balance{generation: Nat, free: Nat, held: Nat}

type Answer is Data:
  Absent{}
  Saved{}
  Unknown{}

def genesis() -> Ledger:
  Balance{0n, 100n, 0n}

def generation(s: Ledger) -> Nat:
  match s:
    case Balance{g, _, _}:
      g

def retry(s: Ledger, +amount: Nat) -> Ledger:
  match s:
    case Balance{g, free, held}:
      match g:
        case 0n:
          Balance{1n, Nat.sub(free, amount), amount}
        case 1n+n:
          Balance{1n+n, free, held}

def intended(amount: Nat) -> Ledger:
  retry(genesis(), amount)

def decided(cut: Cut) -> Bool:
  match cut:
    case BeforeDecision{}:
      False{}
    case _:
      True{}

def visible(cut: Cut) -> Bool:
  match cut:
    case Renamed{}:
      True{}
    case SyncedDir{}:
      True{}
    case DroppedReply{}:
      True{}
    case _:
      False{}

def select(which: Bool, amount: Nat) -> Ledger:
  match which:
    case True{}:
      intended(amount)
    case False{}:
      genesis()

def local_slot(cut: Cut, amount: Nat) -> Ledger:
  select(visible(cut), amount)

def authority(cut: Cut, amount: Nat) -> Ledger:
  select(decided(cut), amount)

def recovered(cut: Cut, amount: Nat) -> Ledger:
  authority(cut, amount)

def resolve(s: Ledger) -> Answer:
  match s:
    case Balance{0n, _, _}:
      Absent{}
    case Balance{1n+_, _, _}:
      Saved{}

def resolve_live(cut: Cut, s: Ledger) -> Answer:
  match cut:
    case DroppedReply{}:
      resolve(s)
    case _:
      Unknown{}

def replayed(s: Ledger) -> Bool:
  match s:
    case Balance{0n, _, _}:
      False{}
    case Balance{1n+_, _, _}:
      True{}

# One external certificate per newly published successor. Exact replay needs
# no new certificate and preserves the reservation selected before restart.
def certificates_after(s: Ledger) -> Nat:
  match s:
    case Balance{0n, _, _}:
      1n
    case Balance{1n+g, _, _}:
      1n+g

law before_authority_reopens_the_predecessor:
  {recovered(BeforeDecision{}, 31n) == genesis() : Ledger}

def before_authority_reopens_the_predecessor():
  {==}

law durable_authority_selects_successor_before_local_visibility:
  {recovered(AfterDecision{}, 31n) == Balance{1n, 69n, 31n} : Ledger}

def durable_authority_selects_successor_before_local_visibility():
  {==}

law synced_temporary_slot_is_not_visible:
  {local_slot(SyncedFile{}, 31n) == genesis() : Ledger}

def synced_temporary_slot_is_not_visible():
  {==}

law synced_temporary_slot_recovers_from_external_certificate:
  {recovered(SyncedFile{}, 31n) == intended(31n) : Ledger}

def synced_temporary_slot_recovers_from_external_certificate():
  {==}

law rename_agrees_with_durable_authority:
  {local_slot(Renamed{}, 31n) == authority(Renamed{}, 31n) : Ledger}

def rename_agrees_with_durable_authority():
  {==}

law lost_reply_does_not_change_the_saved_result:
  {resolve_live(DroppedReply{}, recovered(DroppedReply{}, 31n)) == Saved{} : Answer}

def lost_reply_does_not_change_the_saved_result():
  {==}

law directory_sync_fault_remains_live_unknown:
  {resolve_live(SyncedDir{}, recovered(SyncedDir{}, 31n)) == Unknown{} : Answer}

def directory_sync_fault_remains_live_unknown():
  {==}

law retry_after_either_authority_cut_holds_one_reservation:
  {retry(recovered(BeforeDecision{}, 31n), 31n) == retry(recovered(AfterDecision{}, 31n), 31n) : Ledger}

def retry_after_either_authority_cut_holds_one_reservation():
  {==}

law replay_after_authority_decision_does_not_recertify:
  {certificates_after(recovered(Wrote{}, 31n)) == 1n : Nat}

def replay_after_authority_decision_does_not_recertify():
  {==}
