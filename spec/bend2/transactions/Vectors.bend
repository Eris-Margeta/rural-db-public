import Base
import ./Stream.bend as M

# Columns: cut, hold, payment, live resolution, recovered resolution, recovered
# generation/free/hold, retry replayed, pending after spend, terminal free,
# retirement floor and final generation.
# Resolution codes: absent=0, saved=1, unknown=2, retired=3.

def code(answer: M.Answer) -> String:
  match answer:
    case M.Absent{}:
      "0"
    case M.Saved{_}:
      "1"
    case M.Unknown{}:
      "2"
    case M.Retired{}:
      "3"

def flag(value: Bool) -> String:
  match value:
    case True{}:
      "1"
    case False{}:
      "0"

def name(cut: M.Cut) -> String:
  match cut:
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

def recovery(s: M.Ledger) -> String:
  match s:
    case M.Balance{g, _, _, free, hold, _}:
      Nat.show(g) ++ " " ++ Nat.show(free) ++ " " ++ Nat.show(hold)

def final(s: M.Ledger) -> String:
  match s:
    case M.Balance{g, _, floor, free, _, _}:
      Nat.show(free) ++ " " ++ Nat.show(floor) ++ " " ++ Nat.show(g)

def row(+cut: M.Cut, +hold: Nat, +cost: Nat) -> String:
  +s = M.recovered(cut, hold)
  +settled = M.spend(M.retry(s, hold), cost)
  name(cut) ++ " " ++ Nat.show(hold) ++ " " ++ Nat.show(cost) ++ " " ++ code(M.resolve_live(cut, s)) ++ " " ++ code(M.resolve(s)) ++ " " ++ recovery(s) ++ " " ++ flag(M.published(cut)) ++ " " ++ flag(M.pending(settled)) ++ " " ++ final(M.retire(M.release(settled))) ++ "\n"

def main() -> String:
  row(M.Wrote{}, 80n, 27n) ++ row(M.SyncedFile{}, 80n, 27n) ++ row(M.Renamed{}, 80n, 27n) ++ row(M.SyncedDir{}, 80n, 27n) ++ row(M.DroppedReply{}, 80n, 27n) ++ row(M.Wrote{}, 1n, 0n) ++ row(M.Renamed{}, 1n, 1n) ++ row(M.DroppedReply{}, 100n, 100n)
