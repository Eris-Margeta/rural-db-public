import Base
import ./Stream.bend as M

# Columns: cut, hold, intended generation, local slot before recovery,
# external cut, live resolution, recovered resolution, recovered gen/free/held,
# first retry replayed, final gen/free/held, final authority decision count.
# Resolution codes: absent=0, saved=1, unknown=2.

def code(answer: M.Answer) -> String:
  match answer:
    case M.Absent{}:
      "0"
    case M.Saved{}:
      "1"
    case M.Unknown{}:
      "2"

def flag(value: Bool) -> String:
  match value:
    case True{}:
      "1"
    case False{}:
      "0"

def name(cut: M.Cut) -> String:
  match cut:
    case M.BeforeDecision{}:
      "before_decision"
    case M.AfterDecision{}:
      "after_decision"
    case M.Wrote{}:
      "write"
    case M.SyncedFile{}:
      "file_sync"
    case M.Renamed{}:
      "rename"
    case M.SyncedDir{}:
      "directory_sync"
    case M.DroppedReply{}:
      "lost_reply"

def balance(s: M.Ledger) -> String:
  match s:
    case M.Balance{g, free, held}:
      Nat.show(g) ++ " " ++ Nat.show(free) ++ " " ++ Nat.show(held)

def row(+cut: M.Cut, +amount: Nat) -> String:
  +s = M.recovered(cut, amount)
  name(cut) ++ " " ++ Nat.show(amount) ++ " " ++ Nat.show(M.generation(M.intended(amount))) ++ " " ++ Nat.show(M.generation(M.local_slot(cut, amount))) ++ " " ++ Nat.show(M.generation(M.authority(cut, amount))) ++ " " ++ code(M.resolve_live(cut, s)) ++ " " ++ code(M.resolve(s)) ++ " " ++ balance(s) ++ " " ++ flag(M.replayed(s)) ++ " " ++ balance(M.retry(s, amount)) ++ " " ++ Nat.show(M.certificates_after(s)) ++ "
"

def main() -> String:
  row(M.BeforeDecision{}, 31n) ++ row(M.AfterDecision{}, 31n) ++ row(M.Wrote{}, 31n) ++ row(M.SyncedFile{}, 31n) ++ row(M.Renamed{}, 31n) ++ row(M.SyncedDir{}, 31n) ++ row(M.DroppedReply{}, 31n) ++ row(M.BeforeDecision{}, 1n) ++ row(M.DroppedReply{}, 100n)
