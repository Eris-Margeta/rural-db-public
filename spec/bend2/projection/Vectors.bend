import Base
# In an exclusive projection window of capacity c, the first c
# entries fit without retirement. Every further group of min(c,64)
# requires exactly one floor advance before its first entry.
def chunk(c: U32, small: Bool) -> U32:
  match small:
    case True{}:
      c
    case False{}:
      64

def advances(c: U32, n: U32, step: U32, full: Bool) -> U32:
  match full:
    case True{}:
      (1 + U32.div(((n - c : U32) - 1 : U32), step) : U32)
    case False{}:
      0

def row(+c: U32, +n: U32) -> String:
  +step = chunk(c, U32.is_lt(c, 65))
  +count = advances(c, n, step, U32.is_lt(c, n))
  U32.show(c) ++ " " ++ U32.show(n) ++ " " ++ U32.show((count * step : U32)) ++ " " ++ U32.show((count + n : U32))

def main() -> String:
  row(1, 3) ++ "\n" ++ row(3, 3) ++ "\n" ++ row(3, 4) ++ "\n" ++ row(3, 7) ++ "\n" ++ row(65, 67)
