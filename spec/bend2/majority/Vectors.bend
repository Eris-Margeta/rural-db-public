import Base
import ./Stream.bend as M

def row(label: String, s: M.LogPoint) -> String:
  match s:
    case M.Position{i, t, d}:
      label ++ " " ++ Nat.show(i) ++ " " ++ Nat.show(t) ++ " " ++ Nat.show(d) ++ "
"

def main() -> String:
  row("barrier", M.initial()) ++ row("noquorum", M.append_at(M.initial(), False{})) ++ row("first", M.first()) ++ row("reopen", M.second()) ++ row("move", M.moved()) ++ row("return", M.barrier(M.moved())) ++ row("third", M.append_at(M.barrier(M.moved()), True{}))
