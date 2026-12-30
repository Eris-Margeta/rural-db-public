import Base
import ./PowerLoss.bend as P

# Prints the prediction table consumed by replay_real.py.
def main() -> String:
  P.rows(P.alphabet())
