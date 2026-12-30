import Base
import ./Keeper.bend as K

# Retiring a reply changes the control generation without moving the index.
def retire(before: K.Projection) -> K.Projection:
  match before:
    case K.At{index, generation}:
      K.At{index, (generation + 1 : U32)}

def row(step: K.Step, reopened: K.Keeper, retried: K.Keeper) -> String:
  match reopened retried:
    case K.Floor{K.At{index, before}, before_rev} K.Floor{K.At{_, after}, after_rev}:
      K.step_name(step) ++ " " ++ U32.show(index) ++ " " ++ U32.show(before) ++ " " ++
        U32.show(before_rev) ++ " " ++ U32.show(after) ++ " " ++ U32.show(after_rev)

def rows(observations: List<K.Observation>) -> String:
  match observations:
    case Nil{}:
      ""
    case Con{K.Seen{step, reopened, retried}, rest}:
      row(step, reopened, retried) ++ "\n" ++ rows(rest)

def main() -> String:
  +barrier = K.first_barrier()
  rows(K.simulate(K.slot_steps([K.AfterCommit{}]), K.advance(K.enroll(), barrier), retire(barrier)))
