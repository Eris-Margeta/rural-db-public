import Base
import ./Stream.bend as M

def row(label: String, s: M.Roll) -> String:
  match s:
    case M.Floor{f, c, d}:
      label ++ " " ++ Nat.show(f) ++ " " ++ Nat.show(c) ++ " " ++ Nat.show(d) ++ "
"

def main() -> String:
  row("ready", M.ready()) ++ row("advance", M.installed()) ++ row("stale", M.publish(M.installed(), 1n)) ++ row("suffix", M.suffix()) ++ row("replay", M.raise_floor(M.suffix(), True{}))
