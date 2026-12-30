import Base
import ./Abi16.bend as M

# Prints the prediction table that src/u1203_trinity_abi16_test.zig embeds (spec/bend2/run.sh diffs).
def main() -> String:
  M.rows(M.vectors())
