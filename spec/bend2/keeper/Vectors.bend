import Base
# A retained base at generation two. Max tail and both work dimensions
# must admit the selected generation before a new decision is possible.
type Attempt is Data:
  Open{window: U32, pinned: Bool, visits: Bool, bytes: Bool, append: Bool}

type AttemptResult is Data:
  Seen{admit: Bool, published: Bool, tail: U32}

def amount(flag: Bool) -> U32:
  match flag:
    case True{}:
      1
    case False{}:
      0

def trial(input: Attempt, +tail: U32) -> AttemptResult:
  match input:
    case Open{+window, pinned, visits, bytes, append}:
      +admit = Bool.and(pinned, Bool.and(Bool.and(visits, bytes), Bool.not(U32.is_lt(window, tail))))
      +write = Bool.and(admit, Bool.and(append, U32.is_lt(tail, window)))
      Seen{admit, write, (tail + amount(write) : U32)}

def row(admit: Bool, write: Bool, tail: U32) -> String:
  U32.show(amount(admit)) ++ " " ++ U32.show(amount(write)) ++ " " ++ U32.show((2 + tail : U32))

def run(rest: List<Attempt>, result: AttemptResult) -> String:
  match rest result:
    case Nil{} Seen{admit, write, tail}:
      row(admit, write, tail)
    case Con{next, more} Seen{admit, write, +tail}:
      row(admit, write, tail) ++ "\n" ++ run(more, trial(next, tail))

def main() -> String:
  run([Open{2, False{}, True{}, True{}, True{}},
       Open{2, True{}, False{}, True{}, True{}},
       Open{2, True{}, True{}, False{}, True{}},
       Open{2, True{}, True{}, True{}, True{}},
       Open{0, True{}, True{}, True{}, True{}},
       Open{2, True{}, True{}, True{}, True{}},
       Open{2, True{}, True{}, True{}, True{}},
       Open{2, True{}, True{}, True{}, False{}}],
      trial(Open{0, True{}, True{}, True{}, True{}}, 0))
