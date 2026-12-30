import Base
import ./Stream.bend as M

def row(label: String, w: M.ReplyWindow) -> String:
  match w:
    case M.Slots{l, h, m, p}:
      label ++ " " ++ Nat.show(l) ++ " " ++ Nat.show(h) ++ " " ++ Nat.show(m) ++ " " ++ Nat.show(p) ++ "
"

def main() -> String:
  row("begin", M.begin(M.initial(), 2n)) ++ row("part", M.first()) ++ row("reopen", M.first()) ++ row("retry", M.first()) ++ row("cancel", M.end_upload(M.first(), False{})) ++ row("bound", M.bind_part(M.first())) ++ row("finish", M.finished()) ++ row("release", M.release_pin(M.finished()))
