import Base
# In term one all three voters share a barrier under A. In term two
# B campaigns among exactly the reachable set. Count the whole roster
# and require the candidate to be reachable. Before B's barrier is
# durably replicated, even a successful campaign cannot serve reads.
def bit(mask: U32, weight: U32) -> U32:
  U32.mod(U32.div(mask, weight), 2)

def cells(won: Bool) -> String:
  match won:
    case True{}:
      "1 0 0 1"
    case False{}:
      "0 1 0 0"

def row(+mask: U32) -> String:
  +candidate = bit(mask, 2)
  count = ((bit(mask, 1) + candidate : U32) + bit(mask, 4) : U32)
  elected = Bool.and(U32.is_lt(0, candidate), U32.is_lt(1, count))
  U32.show(mask) ++ " " ++ cells(elected)

def main() -> String:
  row(0) ++ "\n" ++ row(1) ++ "\n" ++ row(2) ++ "\n" ++ row(3) ++ "\n" ++ row(4) ++ "\n" ++ row(5) ++ "\n" ++ row(6) ++ "\n" ++ row(7)
