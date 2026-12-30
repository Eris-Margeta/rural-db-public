import Base

def refund(reserved: Nat, actual: Nat) -> Nat:
  Nat.sub(reserved,actual)

def available(free: Nat, reserved: Nat, actual: Nat) -> Nat:
  Nat.add(free,refund(reserved,actual))

def finish_space(used: Nat, envelopes: Nat, unsettled: Nat, partials: Nat) -> Nat:
  Nat.add(Nat.add(used,envelopes),Nat.add(Nat.mul(2n,unsettled),partials))

law initial_reservation:
  {Nat.sub(100n,80n) == 20n : Nat}

def initial_reservation():
  {==}

law paid_reply:
  {refund(80n,27n) == 53n : Nat}

def paid_reply():
  {==}

law final_balance:
  {available(20n,80n,27n) == 73n : Nat}

def final_balance():
  {==}

law open_max:
  {finish_space(4093n,1n,1n,0n) == 4096n : Nat}

def open_max():
  {==}

law next_rejected:
  {finish_space(4094n,1n,1n,0n) == 4097n : Nat}

def next_rejected():
  {==}

law after_settlement:
  {finish_space(4094n,1n,0n,1n) == 4096n : Nat}

def after_settlement():
  {==}
