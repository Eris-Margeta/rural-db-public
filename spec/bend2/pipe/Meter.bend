import Base

# One protected wire budget of 87 bytes, reserved in blocks of 32.
# Only successful durable reservations add live credit. Reopen loses it.
type Meter is Data:
  Balance{reserved: U32, available: U32}

type Operation is Data:
  Spend{bytes: U32}
  Reopen{}

type MeterOutcome is Data:
  Outcome{accepted: Bool, changed: Bool, meter: Meter}

def choose(first: Bool, a: U32, b: U32) -> U32:
  match first:
    case True{}:
      a
    case False{}:
      b

def smaller(+a: U32, +b: U32) -> U32:
  choose(U32.is_lt(a, b), a, b)

def larger(+a: U32, +b: U32) -> U32:
  choose(U32.is_lt(a, b), b, a)

def refill(enough: Bool, +reserved: U32, cached: U32, +shortage: U32, remaining: U32) -> MeterOutcome:
  match enough:
    case True{}:
      +extra = smaller(remaining, larger(32, shortage))
      Outcome{True{}, True{}, Balance{(reserved + extra : U32), (extra - shortage : U32)}}
    case False{}:
      Outcome{False{}, False{}, Balance{reserved, cached}}

def spend(refill_needed: Bool, +bytes: U32, +reserved: U32, +cached: U32) -> MeterOutcome:
  match refill_needed:
    case True{}:
      +shortage = (bytes - cached : U32)
      +remaining = (87 - reserved : U32)
      refill(Bool.not(U32.is_lt(remaining, shortage)), reserved, cached, shortage, remaining)
    case False{}:
      Outcome{True{}, False{}, Balance{reserved, (cached - bytes : U32)}}

def step(operation: Operation, meter: Meter) -> MeterOutcome:
  match operation meter:
    case Spend{+bytes} Balance{reserved, +cached}:
      spend(U32.is_lt(cached, bytes), bytes, reserved, cached)
    case Reopen{} Balance{reserved, _}:
      Outcome{True{}, False{}, Balance{reserved, 0}}

def bit(value: Bool) -> String:
  match value:
    case True{}:
      "1"
    case False{}:
      "0"

# Rows record admission, durable reservation, and whether the witness advances.
def row(accepted: Bool, changed: Bool, meter: Meter) -> String:
  match meter:
    case Balance{reserved, _}:
      bit(accepted) ++ " " ++ U32.show(reserved) ++ " " ++ bit(changed)

def run(operations: List<Operation>, result: MeterOutcome) -> String:
  match operations result:
    case Nil{} Outcome{accepted, changed, meter}:
      row(accepted, changed, meter)
    case Con{operation, rest} Outcome{accepted, changed, +meter}:
      row(accepted, changed, meter) ++ "\n" ++ run(rest, step(operation, meter))

def main() -> String:
  run([Spend{12}, Spend{25}, Reopen{}, Spend{24}, Spend{15}, Spend{8}, Spend{1}], step(Spend{10}, Balance{0, 0}))
