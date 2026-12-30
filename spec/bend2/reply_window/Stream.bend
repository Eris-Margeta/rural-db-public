import Base

# One seeded envelope. Every bound part consumes exactly one reserved
# outcome. Finish exchanges the two grant outcomes for a reply and a pin.
type ReplyWindow is Data:
  Slots{live: Nat, holds: Nat, missing: Nat, pins: Nat}

def initial() -> ReplyWindow:
  Slots{0n, 1n, 0n, 0n}

def begin(w: ReplyWindow, parts: Nat) -> ReplyWindow:
  match w:
    case Slots{l, h, m, p}:
      Slots{1n+l, 2n+h, Nat.add(m,parts), p}

def bind_part(w: ReplyWindow) -> ReplyWindow:
  match w:
    case Slots{l, h, m, p}:
      Slots{1n+l, h, Nat.sub(m,1n), p}

def end_upload(w: ReplyWindow, publish: Bool) -> ReplyWindow:
  match w:
    case Slots{l, h, m, p}:
      match publish:
        case True{}:
          Slots{1n+l, Nat.sub(h,2n), 0n, 1n+p}
        case False{}:
          Slots{1n+l, Nat.sub(h,2n), 0n, p}

def release_pin(w: ReplyWindow) -> ReplyWindow:
  match w:
    case Slots{l, h, m, p}:
      Slots{1n+l, h, m, Nat.sub(p,1n)}

def charge(w: ReplyWindow) -> Nat:
  match w:
    case Slots{l, h, m, p}:
      Nat.add(Nat.add(l,h),Nat.add(m,p))

def first() -> ReplyWindow:
  bind_part(begin(initial(), 2n))

def finished() -> ReplyWindow:
  end_upload(bind_part(first()), True{})

law one_missing:
  {first() == Slots{2n, 3n, 1n, 0n} : ReplyWindow}

def one_missing():
  {==}

law cancel_releases_unused:
  {charge(end_upload(first(), False{})) == 4n : Nat}

def cancel_releases_unused():
  {==}

law exact_capacity:
  {charge(release_pin(finished())) == 6n : Nat}

def exact_capacity():
  {==}
