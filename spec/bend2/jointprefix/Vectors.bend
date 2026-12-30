import Base
# Four distinct physical voters. Old = 1,2,3 and new = 2,3,4.
# An entering or leaving certificate needs two in each roster.
# A final stable barrier accepts votes only from the new roster.
def bit(mask: U32, weight: U32) -> U32:
  U32.mod(U32.div(mask, weight), 2)

def yes(value: Bool) -> String:
  match value:
    case True{}:
      "1"
    case False{}:
      "0"

def row(+mask: U32) -> String:
  +leaving = bit(mask, 1)
  +overlap = (bit(mask, 2) + bit(mask, 4) : U32)
  outgoing = U32.is_lt(1, (leaving + overlap : U32))
  +incoming = U32.is_lt(1, (overlap + bit(mask, 8) : U32))
  +both = Bool.and(outgoing, incoming)
  stable = Bool.and(U32.is_zero(leaving), incoming)
  U32.show(mask) ++ " " ++ yes(both) ++ " " ++ yes(both) ++ " " ++ yes(stable)

def run(rest: List<U32>, current: U32) -> String:
  match rest:
    case Nil{}:
      row(current)
    case Con{next, more}:
      row(current) ++ "\n" ++ run(more, next)

def main() -> String:
  run([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15], 0)
