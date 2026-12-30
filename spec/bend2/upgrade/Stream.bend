import Base

# One upgrade after two distinct signed reports. A durable witness owns
# the data generation. Readiness reports occupy the first two control rows.
type Roll is Data:
  Floor{format: Nat, control: Nat, data: Nat}

def ready() -> Roll:
  Floor{1n, 2n, 1n}

def raise_floor(s: Roll, current: Bool) -> Roll:
  match s:
    case Floor{1n, c, d}:
      match current:
        case True{}:
          Floor{2n, 1n+c, d}
        case False{}:
          Floor{1n, c, d}
    case Floor{f, c, d}:
      Floor{f, c, d}

def choose(ok: Bool, f: Nat, c: Nat, d: Nat) -> Roll:
  match ok:
    case True{}:
      Floor{f, c, 1n+d}
    case False{}:
      Floor{f, c, d}

def write_if(+f: Nat, c: Nat, d: Nat, writer: Nat) -> Roll:
  ok = Nat.is_eq(f, writer)
  choose(ok, f, c, d)

def publish(s: Roll, writer: Nat) -> Roll:
  match s:
    case Floor{f, c, d}:
      write_if(f, c, d, writer)

def installed() -> Roll:
  raise_floor(ready(), True{})

def suffix() -> Roll:
  publish(installed(), 2n)

law stale_ownership_keeps_floor:
  {raise_floor(ready(), False{}) == ready() : Roll}

def stale_ownership_keeps_floor():
  {==}

law obsolete_negotiation_cannot_publish:
  {publish(installed(), 1n) == installed() : Roll}

def obsolete_negotiation_cannot_publish():
  {==}

law exact_replay_keeps_new_data:
  {raise_floor(suffix(), True{}) == Floor{2n, 3n, 2n} : Roll}

def exact_replay_keeps_new_data():
  {==}
