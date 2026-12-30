import Base
import ./Stream.bend as M

def bit(b: Bool) -> String:
  match b:
    case True{}:
      "1"
    case False{}:
      "0"

def result(r: M.Retry) -> String:
  match r:
    case M.Answer{removed, replayed}:
      bit(removed) ++ " " ++ bit(replayed)
    case M.Refused{}:
      "refused"

# CutEvent ordinal, selected phase, object present, retry removed it, retry replayed.
def row(i: Nat, +s: M.State) -> String:
  Nat.show(i) ++ " " ++ Nat.show(M.phase(s)) ++ " " ++ bit(M.present(s)) ++ " " ++ result(M.retry(s)) ++ "\n"

def rows(events: List<M.CutEvent>, +i: Nat, s: M.State) -> String:
  match events:
    case Nil{}:
      ""
    case Con{ev, rest}:
      +next = M.step(ev, s)
      row(i, next) ++ rows(rest, Nat.add(i,1n), next)

def main() -> String:
  rows(M.schedule(), 0n, M.initial())
