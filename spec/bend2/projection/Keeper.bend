import Base

# Reopen observes completed publication steps on a running host.
# Rename makes the staged record visible, including after process death.
type Step is Data:
  Write{}
  FileSync{}
  Rename{}
  DirectorySync{}
  AfterCommit{}

# Both models assume one fixed, validated history. Index and control
# generation distinguish its floors without repeating the identity or hash.
type Projection is Data:
  At{index: U32, generation: U32}

type Keeper is Data:
  Floor{projection: Projection, revision: U32}

type Observation is Data:
  Seen{step: Step, reopened: Keeper, retried: Keeper}

def step_name(step: Step) -> String:
  match step:
    case Write{}:
      "write"
    case FileSync{}:
      "file_sync"
    case Rename{}:
      "rename"
    case DirectorySync{}:
      "directory_sync"
    case AfterCommit{}:
      "after_commit"

def slot_steps(tail: List<Step>) -> List<Step>:
  Con{Write{}, Con{FileSync{}, Con{Rename{}, Con{DirectorySync{}, tail}}}}

def completed(step: Step, visible: Keeper, staged: Keeper) -> Keeper:
  match step:
    case Rename{}:
      staged
    case other:
      visible

# Retry uses the reopened predecessor. If it already records this exact
# projection, keeper publication is a no-op.
def same_projection(before: Projection, after: Projection) -> Bool:
  match before after:
    case At{i, g} At{j, h}:
      Bool.and(U32.is_eq(i, j), U32.is_eq(g, h))

def record(previous: Projection, target: Projection, revision: U32, same: Bool) -> Keeper:
  match same:
    case True{}:
      Floor{previous, revision}
    case False{}:
      Floor{target, (revision + 1 : U32)}

def advance(visible: Keeper, +target: Projection) -> Keeper:
  match visible:
    case Floor{+previous, revision}:
      record(previous, target, revision, same_projection(previous, target))

def observe(steps: List<Step>, visible: Keeper, +staged: Keeper, +target: Projection) -> List<Observation>:
  match steps:
    case Nil{}:
      Nil{}
    case Con{+step, rest}:
      +reopened = completed(step, visible, staged)
      Con{Seen{step, reopened, advance(reopened, target)}, observe(rest, reopened, staged, target)}

def simulate(steps: List<Step>, +visible: Keeper, +target: Projection) -> List<Observation>:
  observe(steps, visible, advance(visible, target), target)

def cells(floor: Keeper) -> String:
  match floor:
    case Floor{At{index, _}, revision}:
      U32.show(index) ++ " " ++ U32.show(revision)

def rows(observations: List<Observation>, +projection: U32, +data: U32) -> String:
  match observations:
    case Nil{}:
      ""
    case Con{Seen{step, reopened, retried}, rest}:
      step_name(step) ++ " " ++ cells(reopened) ++ " " ++ cells(retried) ++ " " ++
        U32.show(projection) ++ " " ++ U32.show(data) ++ "\n" ++ rows(rest, projection, data)

# Enrollment records the empty projected cut at keeper generation one.
def enroll() -> Keeper:
  Floor{At{0, 0}, 1}

# The first barrier advances projection generation and index without changing data.
def first_barrier() -> Projection:
  At{1, 1}

def main() -> String:
  rows(simulate(slot_steps([]), enroll(), first_barrier()), 1, 0)
