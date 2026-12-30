import Base
import ./Stream.bend as M

def row(label: String, cut: String, +phase: M.Phase) -> String:
  "rotation." ++ label ++ "." ++ cut ++ " " ++ Nat.show(M.index(phase)) ++ " " ++ Nat.show(M.wrapper(phase)) ++ "
"

def cuts(+label: String, +prior: M.Phase) -> String:
  row(label, "write", M.recover(prior, False{})) ++ row(label, "file_sync", M.recover(prior, False{})) ++ row(label, "rename", M.recover(prior, True{})) ++ row(label, "directory_sync", M.recover(prior, True{}))

def main() -> String:
  cuts("staged", M.Empty{}) ++ cuts("verified", M.Staged{}) ++ cuts("promoted", M.Verified{}) ++ cuts("retired", M.Promoted{})
