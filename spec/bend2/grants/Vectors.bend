import Base
import ./Stream.bend as M

# reserve, actual, accepted, parent free, outstanding, consumed
# Overrun leaves the full hold in place pending external reconciliation.
def result(valid: Bool, lead: String, free: Nat, hold: Nat, +cost: Nat) -> String:
  match valid:
    case True{}:
      lead ++ " 1 " ++ Nat.show(M.available(free,hold,cost)) ++ " 0 " ++ Nat.show(cost) ++ "\n"
    case False{}:
      lead ++ " 0 " ++ Nat.show(free) ++ " " ++ Nat.show(hold) ++ " 0\n"

def row(+hold: Nat, +cost: Nat) -> String:
  result(Nat.is_ge(hold,cost),Nat.show(hold) ++ " " ++ Nat.show(cost),Nat.sub(100n,hold),hold,cost)

def main() -> String:
  row(1n,0n) ++ row(1n,1n) ++ row(80n,27n) ++ row(80n,79n) ++ row(80n,80n) ++ row(80n,81n) ++ row(100n,0n) ++ row(100n,100n) ++ row(100n,101n)
