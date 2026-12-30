import Base

# Cut, register index, home epoch, value generation, sealed.
# One ordinary application operation precedes register creation.
type HomeCut is Data:
  At{cut: Nat, index: Nat, epoch: Nat, gen: Nat, sealed: Bool}

def created() -> HomeCut:
  At{2n, 1n, 1n, 1n, False{}}

def write(s: HomeCut) -> HomeCut:
  match s:
    case At{n, i, e, g, False{}}:
      At{1n+n, 1n+i, e, 1n+g, False{}}
    case At{n, i, e, g, True{}}:
      At{n, i, e, g, True{}}

def app(s: HomeCut) -> HomeCut:
  match s:
    case At{n, i, e, g, False{}}:
      At{1n+n, i, e, g, False{}}
    case At{n, i, e, g, True{}}:
      At{n, i, e, g, True{}}

def seal(s: HomeCut) -> HomeCut:
  match s:
    case At{n, i, e, g, False{}}:
      At{1n+n, 1n+i, e, g, True{}}
    case At{n, i, e, g, True{}}:
      At{n, i, e, g, True{}}

# Checked exact proof for this predecessor or a replay with no fresh effect.
def accept(s: HomeCut, verified: Bool) -> HomeCut:
  match s:
    case At{n, i, e, g, True{}}:
      match verified:
        case True{}:
          At{1n+n, 1n+i, 1n+e, g, False{}}
        case False{}:
          At{n, i, e, g, True{}}
    case At{n, i, e, g, False{}}:
      At{n, i, e, g, False{}}

def fence() -> HomeCut:
  seal(write(created()))

def moved() -> HomeCut:
  accept(fence(), True{})

law no_post_seal_work:
  {app(write(fence())) == fence() : HomeCut}

def no_post_seal_work():
  {==}

law reject_wrong_offer:
  {accept(fence(), False{}) == fence() : HomeCut}

def reject_wrong_offer():
  {==}

law accept_keeps_value:
  {moved() == At{5n, 4n, 2n, 2n, False{}} : HomeCut}

def accept_keeps_value():
  {==}

law lost_accept_reply_exact_retry:
  {accept(moved(), True{}) == moved() : HomeCut}

def lost_accept_reply_exact_retry():
  {==}

law two_moves_one_new_write:
  {accept(seal(app(write(moved()))), True{}) == At{9n, 7n, 3n, 3n, False{}} : HomeCut}

def two_moves_one_new_write():
  {==}
