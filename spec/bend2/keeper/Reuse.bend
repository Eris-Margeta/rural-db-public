import Base

# The file was already authenticated. This table predicts whether a copy
# can be made from bounded replay storage after observing the file again.
type Probe is Data:
  Match{}
  CollidingHash{}
  Modified{}
  ChangedStatus{}

type Case is Data:
  Try{label: String, size: U32, capacity: Bool, probe: Probe}

def hit(capacity: Bool, probe: Probe, size: U32) -> Bool:
  match capacity probe:
    case True{} Match{}:
      (size <= 1024 : U32)
    case _ _:
      False{}

def render(label: String, reused: Bool) -> String:
  match reused:
    case True{}:
      label ++ " hit 65\n"
    case False{}:
      label ++ " miss 0\n"

def row(attempt: Case) -> String:
  match attempt:
    case Try{label, size, capacity, probe}:
      render(label, hit(capacity, probe, size))

def rows(attempts: List<Case>) -> String:
  match attempts:
    case Nil{}:
      ""
    case Con{attempt, rest}:
      row(attempt) ++ rows(rest)

def main() -> String:
  rows([
    Try{"same", 1, True{}, Match{}},
    Try{"collision", 1, True{}, CollidingHash{}},
    Try{"mtime", 1, True{}, Modified{}},
    Try{"ctime", 1, True{}, ChangedStatus{}},
    Try{"limit", 1024, True{}, Match{}},
    Try{"too_big", 1025, True{}, Match{}},
    Try{"copy", 1, True{}, Match{}},
    Try{"no_storage", 1, False{}, Match{}}
  ])
