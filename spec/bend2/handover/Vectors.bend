import Base
import ./Stream.bend as M

def bit(flag: Bool) -> String:
  match flag:
    case False{}:
      "0"
    case True{}:
      "1"

def row(label: String, img: M.HomeCut) -> String:
  match img:
    case M.At{n, i, e, g, s}:
      label ++ " " ++ Nat.show(n) ++ " " ++ Nat.show(i) ++ " " ++ Nat.show(e) ++ " " ++ Nat.show(g) ++ " " ++ bit(s) ++ "
"

def main() -> String:
  row("create", M.created()) ++ row("write", M.write(M.created())) ++ row("seal", M.fence()) ++ row("refuse", M.accept(M.app(M.fence()), False{})) ++ row("replay", M.accept(M.moved(), True{})) ++ row("update", M.write(M.moved())) ++ row("return", M.seal(M.app(M.write(M.moved())))) ++ row("accept", M.accept(M.seal(M.app(M.write(M.moved()))), True{}))
