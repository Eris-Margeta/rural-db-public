import Base

# Current-term, contiguous committed decisions from a trusted log.
type LogPoint is Data:
  Position{index: Nat, term: Nat, data: Nat}

def barrier(s: LogPoint) -> LogPoint:
  match s:
    case Position{i, t, d}:
      Position{1n+i, 1n+t, d}

def append_at(s: LogPoint, majority: Bool) -> LogPoint:
  match s:
    case Position{i, t, d}:
      match majority:
        case True{}:
          Position{1n+i, t, 1n+d}
        case False{}:
          Position{i, t, d}

def initial() -> LogPoint:
  barrier(Position{0n, 0n, 0n})

def first() -> LogPoint:
  append_at(initial(), True{})

def second() -> LogPoint:
  append_at(first(), True{})

def moved() -> LogPoint:
  barrier(second())

law one_copy_does_not_authorize:
  {append_at(initial(), False{}) == initial() : LogPoint}

def one_copy_does_not_authorize():
  {==}

law new_term_preserves_data:
  {moved() == Position{4n, 2n, 2n} : LogPoint}

def new_term_preserves_data():
  {==}

law two_moves_with_third_write:
  {append_at(barrier(moved()), True{}) == Position{6n, 3n, 3n} : LogPoint}

def two_moves_with_third_write():
  {==}
