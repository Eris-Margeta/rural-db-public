import Base

def admits(used: Nat, owed: Nat, cap: Nat) -> Bool:
  Nat.is_lt(Nat.add(Nat.add(used,owed),2n),cap)

def fits(now: Nat, window: Nat, deadline: Nat) -> Bool:
  Nat.is_lt(Nat.add(now,window),Nat.add(deadline,1n))

def split(lo: Nat, +at: Nat, hi: Nat) -> Nat:
  Nat.add(Nat.sub(at,lo),Nat.sub(hi,at))

law one_more:
  {admits(362n,19n,384n) == True{} : Bool}

def one_more():
  {==}

law owed_exits_block:
  {admits(365n,19n,384n) == False{} : Bool}

def owed_exits_block():
  {==}

law fits_last_tick:
  {fits(260n,40n,300n) == True{} : Bool}

def fits_last_tick():
  {==}

law expires_next_tick:
  {fits(261n,40n,300n) == False{} : Bool}

def expires_next_tick():
  {==}

law crosses_part:
  {split(4095n,4096n,4104n) == 9n : Nat}

def crosses_part():
  {==}
