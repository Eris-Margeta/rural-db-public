import Base

# One protected writer has one selected response and a prospective successor.
# Preparation only changes the local immutable staging and the staging debit.
type Cut is Data:
  Selected{local: U32, certified: U32}

type Binding is Data:
  Match{}
  WrongBase{}
  WrongPayload{}

type Prior is Data:
  Unused{}
  Exact{}
  Conflict{}
  StaleEpoch{}
  Gap{}

type Finish is Data:
  Granted{}
  InvalidCompare{}
  CallerWithdraws{}
  GuardVetoes{}

type Attempt is Data:
  Try{label: String, binding: Binding, prior: Prior, credit: Bool, finish: Finish}

type Observation is Data:
  Seen{status: String, successor: U32, metered: U32, debit: U32}

def early(status: String) -> Observation:
  Seen{status, 0, 0, 0}

def stage(credit: Bool, finish: Finish, generation: U32, +size: U32) -> Observation:
  match credit finish:
    case False{} _:
      Seen{"AccessDenied", 0, 1, 0}
    case True{} InvalidCompare{}:
      Seen{"CompareFailed", 0, 1, size}
    case True{} CallerWithdraws{}:
      Seen{"AccessDenied", 0, 1, size}
    case True{} GuardVetoes{}:
      Seen{"AccessDenied", 0, 1, size}
    case True{} Granted{}:
      Seen{"prepared", (generation + 1 : U32), 1, size}

def prepare(binding: Binding, prior: Prior, credit: Bool, finish: Finish, generation: U32, size: U32) -> Observation:
  match binding prior:
    case WrongBase{} _:
      early("CompareFailed")
    case WrongPayload{} _:
      early("AddressMismatch")
    case Match{} Exact{}:
      early("replay")
    case Match{} Conflict{}:
      early("OperationConflict")
    case Match{} StaleEpoch{}:
      early("StaleEpoch")
    case Match{} Gap{}:
      early("SerialGap")
    case Match{} Unused{}:
      stage(credit, finish, generation, size)

def receipt(prior: Prior) -> String:
  match prior:
    case Exact{}:
      "saved"
    case Conflict{}:
      "OperationConflict"
    case _:
      "absent"

def columns(result: Observation, local: U32, certified: U32) -> String:
  match result:
    case Seen{status, successor, metered, debit}:
      status ++ " " ++ U32.show(local) ++ " " ++ U32.show(certified) ++ " " ++
        U32.show(successor) ++ " " ++ U32.show(metered) ++ " " ++ U32.show(debit)

def row(cut: Cut, attempt: Attempt, size: U32) -> String:
  match cut attempt:
    case Selected{+local, certified} Try{label, binding, +prior, credit, finish}:
      result = prepare(binding, prior, credit, finish, local, size)
      label ++ " " ++ columns(result, local, certified) ++ " " ++ receipt(prior) ++ "\n"

def rows(+cut: Cut, attempts: List<Attempt>, +size: U32) -> String:
  match attempts:
    case Nil{}:
      ""
    case Con{attempt, rest}:
      row(cut, attempt, size) ++ rows(cut, rest, size)

def main() -> String:
  rows(Selected{1, 1}, [
    Try{"fresh", Match{}, Unused{}, True{}, Granted{}},
    Try{"repeat", Match{}, Unused{}, True{}, Granted{}},
    Try{"guard", Match{}, Unused{}, True{}, GuardVetoes{}},
    Try{"caller", Match{}, Unused{}, True{}, CallerWithdraws{}},
    Try{"quota", Match{}, Unused{}, False{}, Granted{}},
    Try{"base", WrongBase{}, Unused{}, True{}, Granted{}},
    Try{"payload", WrongPayload{}, Unused{}, True{}, Granted{}},
    Try{"reduction", Match{}, Unused{}, True{}, InvalidCompare{}},
    Try{"epoch", Match{}, StaleEpoch{}, True{}, Granted{}},
    Try{"gap", Match{}, Gap{}, True{}, Granted{}},
    Try{"replay", Match{}, Exact{}, False{}, GuardVetoes{}},
    Try{"conflict", Match{}, Conflict{}, True{}, Granted{}}
  ], 4)
