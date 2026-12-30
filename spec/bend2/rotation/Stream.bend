import Base

# A selected catalog maps to a wrapper version. Process exits leave the
# kernel's namespace intact; file sync alone never selects the new record.
type Phase is Data:
  Empty{}
  Staged{}
  Verified{}
  Promoted{}
  Retired{}

def index(p: Phase) -> Nat:
  match p:
    case Empty{}:
      0n
    case Staged{}:
      1n
    case Verified{}:
      2n
    case Promoted{}:
      3n
    case Retired{}:
      4n

def wrapper(p: Phase) -> Nat:
  match p:
    case Empty{}:
      0n
    case Staged{}:
      1n
    case Verified{}:
      1n
    case Promoted{}:
      2n
    case Retired{}:
      2n

def next_phase(p: Phase) -> Phase:
  match p:
    case Empty{}:
      Staged{}
    case Staged{}:
      Verified{}
    case Verified{}:
      Promoted{}
    case Promoted{}:
      Retired{}
    case Retired{}:
      Retired{}

def recover(prior: Phase, renamed: Bool) -> Phase:
  match renamed:
    case True{}:
      next_phase(prior)
    case False{}:
      prior

law verification_keeps_old:
  {wrapper(recover(Staged{}, True{})) == 1n : Nat}

def verification_keeps_old():
  {==}

law unpublished_keeps_old:
  {wrapper(recover(Verified{}, False{})) == 1n : Nat}

def unpublished_keeps_old():
  {==}

law selected_switches:
  {wrapper(recover(Verified{}, True{})) == 2n : Nat}

def selected_switches():
  {==}

law retirement_preserves:
  {wrapper(recover(Promoted{}, True{})) == 2n : Nat}

def retirement_preserves():
  {==}
