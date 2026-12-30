import Base

# One live majority at one tip. Voter A replies first. While B returns
# its result, the supervisor may cancel, withdraw A or receive a one-shot reply error from B.
# Rechecking a replicated entry reserves the same voters but creates no pin.
type Action is Data:
  Acquire{}
  Read{}
  Replicate{}

type Interruption is Data:
  Finish{}
  Cancel{}
  Expire{}
  ReleaseOld{}
  ReplyError{}

type Flight is Data:
  Waiting{generation: U32, owned: Bool, permission: Bool, delivered: Bool}

def phase(action: Action) -> String:
  match action:
    case Acquire{}:
      "acquire"
    case Read{}:
      "read"
    case Replicate{}:
      "replicate"

def label(event: Interruption) -> String:
  match event:
    case Finish{}:
      "finish"
    case Cancel{}:
      "cancel"
    case Expire{}:
      "expire"
    case ReleaseOld{}:
      "release_old"
    case ReplyError{}:
      "reply_error"

def survives(same: Bool) -> Bool:
  match same:
    case True{}:
      False{}
    case False{}:
      True{}

def interleave(event: Interruption, +current: U32, previous: U32) -> Flight:
  match event:
    case Finish{}:
      Waiting{current, True{}, True{}, True{}}
    case Cancel{}:
      Waiting{current, False{}, True{}, True{}}
    case Expire{}:
      Waiting{current, True{}, False{}, True{}}
    case ReleaseOld{}:
      Waiting{current, survives(U32.is_eq(current, previous)), True{}, True{}}
    case ReplyError{}:
      Waiting{current, True{}, True{}, False{}}

def permitted_generation(generation: U32, allowed: Bool) -> U32:
  match allowed:
    case True{}:
      generation
    case False{}:
      0

def authority(flight: Flight) -> U32:
  match flight:
    case Waiting{generation, owned, permission, delivered}:
      permitted_generation(generation, Bool.and(owned, Bool.and(permission, delivered)))

def bit(same: Bool) -> String:
  match same:
    case True{}:
      "1"
    case False{}:
      "0"

def same_session(active: U32, id: U32) -> String:
  bit(U32.is_eq(active, id))

def result(flight: Flight) -> String:
  match flight:
    case Waiting{_, _, _, False{}}:
      "lost"
    case Waiting{_, True{}, True{}, True{}}:
      "ok"
    case other:
      "withdrawn"

# Releasing a read capability cannot undo an append. A successful
# replication still needs its own permission check and never serves a read.
def handoff(action: Action, flight: Flight) -> Flight:
  match action flight:
    case Replicate{} Waiting{_, _, permission, delivered}:
      Waiting{0, True{}, permission, delivered}
    case _ other:
      other

# First two checks run after local permissions return. A later fresh pin
# can use the same tip. Neither restoring a grant nor releasing the old
# session revives its authority.
# A failed acquisition consumes no generation. A read already owns one.
def next_id(action: Action, previous: U32, +active: U32) -> U32:
  match action:
    case Read{}:
      (previous + 2 : U32)
    case Replicate{}:
      (previous + 1 : U32)
    case Acquire{}:
      (U32.max(previous, active) + 1 : U32)

def row(+action: Action, +event: Interruption, +previous: U32) -> String:
  +current = (previous + 1 : U32)
  +end = handoff(action, interleave(event, current, previous))
  +active = authority(end)
  +next = next_id(action, previous, active)
  fresh = authority(interleave(ReleaseOld{}, next, (next - 1 : U32)))
  phase(action) ++ " " ++ label(event) ++ " " ++ result(end) ++ " " ++
    same_session(active, current) ++ " " ++ same_session(active, previous) ++ " " ++
    same_session(fresh, next) ++ " " ++ U32.show(next) ++ "\n"

def rows(events: List<Interruption>) -> String:
  match events:
    case Nil{}:
      ""
    case Con{+event, rest}:
      row(Acquire{}, event, 1) ++ row(Read{}, event, 1) ++ row(Replicate{}, event, 1) ++ rows(rest)

def main() -> String:
  rows([Finish{}, Cancel{}, Expire{}, ReleaseOld{}, ReplyError{}])
