import Base

# One offered ticket for one nonempty, verified object. Current policy and
# the exclusive collection lock admit each step. SIGKILL leaves the live
# kernel's namespace in place. File sync without rename does not select a
# journal record. This model does not predict physical power loss.
type State is Data:
  Offered{}
  Decided{synced: Bool}
  Removed{synced: Bool}
  Completed{}

type CutEvent is Data:
  DecisionFile{}
  DecisionRename{}
  DecisionSync{}
  BeforeUnlink{}
  Unlinked{}
  DirectorySync{}
  CompletionFile{}
  CompletionRename{}
  CompletionSync{}

type Retry is Data:
  Answer{removed: Bool, replayed: Bool}
  Refused{}

def schedule() -> List<CutEvent>:
  [DecisionFile{}, DecisionRename{}, DecisionSync{}, BeforeUnlink{}, Unlinked{},
   DirectorySync{}, CompletionFile{}, CompletionRename{}, CompletionSync{}]

def initial() -> State:
  Offered{}

def phase(s: State) -> Nat:
  match s:
    case Offered{}:
      1n
    case Completed{}:
      3n
    case _:
      2n

def present(s: State) -> Bool:
  match s:
    case Offered{}:
      True{}
    case Decided{_}:
      True{}
    case _:
      False{}

def step(ev: CutEvent, +s: State) -> State:
  match ev:
    case DecisionRename{}:
      match s:
        case Offered{}:
          Decided{False{}}
        case _:
          s
    case DecisionSync{}:
      match s:
        case Decided{_}:
          Decided{True{}}
        case _:
          s
    case Unlinked{}:
      match s:
        case Decided{True{}}:
          Removed{False{}}
        case _:
          s
    case DirectorySync{}:
      match s:
        case Removed{_}:
          Removed{True{}}
        case _:
          s
    case CompletionRename{}:
      match s:
        case Removed{True{}}:
          Completed{}
        case _:
          s
    case _:
      s

def run(events: List<CutEvent>, s: State) -> State:
  match events:
    case Nil{}:
      s
    case Con{ev, rest}:
      run(rest, step(ev, s))

def response(before: State, after: State) -> Retry:
  match after:
    case Completed{}:
      Answer{present(before), False{}}
    case _:
      Refused{}

# Retry can start from the already selected decision. It syncs the absence
# even when there is no unlink to count. A selected completion only replays.
def retry(+s: State) -> Retry:
  match s:
    case Completed{}:
      Answer{False{}, True{}}
    case _:
      response(s, run(schedule(), s))

law candidate_file_does_not_select_decision:
  {step(DecisionFile{}, initial()) == Offered{} : State}

def candidate_file_does_not_select_decision():
  {==}

law no_unlink_before_decision_barrier:
  {step(Unlinked{}, step(DecisionRename{}, initial())) == Decided{False{}} : State}

def no_unlink_before_decision_barrier():
  {==}

law retry_from_selected_decision_removes_once:
  {retry(step(DecisionRename{}, initial())) == Answer{True{}, False{}} : Retry}

def retry_from_selected_decision_removes_once():
  {==}

law absent_retry_finishes_without_removing:
  {retry(Removed{False{}}) == Answer{False{}, False{}} : Retry}

def absent_retry_finishes_without_removing():
  {==}

law no_completion_before_absence_barrier:
  {step(CompletionRename{}, Removed{False{}}) == Removed{False{}} : State}

def no_completion_before_absence_barrier():
  {==}

law candidate_completion_file_is_not_replay:
  {retry(step(CompletionFile{}, Removed{True{}})) == Answer{False{}, False{}} : Retry}

def candidate_completion_file_is_not_replay():
  {==}

law selected_completion_only_replays:
  {retry(step(CompletionRename{}, Removed{True{}})) == Answer{False{}, True{}} : Retry}

def selected_completion_only_replays():
  {==}
