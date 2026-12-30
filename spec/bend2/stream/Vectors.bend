import Base
import ./Stream.bend as M

# Prints the prediction table that src/u1203_trinity_abi17_test.zig embeds (spec/bend2/run.sh diffs).
def main() -> String:
  M.rows(M.vectors())
