# B-01: power-loss replay property over the COMMIT slot pair.
#
# Mirrors grove_commit.zig select() and grove_fsck.zig inspectSlots, and
# replays every crash image of a sequence of A/B publications the way publishFault writes them
# (overwrite the slot that is NOT selected, in place, generation + 1). Crash images of the target
# per the RS-01 model: old content, new content, zero-filled extension of an empty/absent file,
# vanished create; with `sub` also a sub-sector mix of old and new bytes (Garbage).
# PL-1: the recovered generation is >= the last acknowledged one. PL-4: fsck is never Corrupt.
# The laws are closed computations: `bend PowerLoss.bend` normalizes them, `{==}` proves them.

import Base

type Slot is Data:
  Absent{}
  Torn{}
  Valid{g: Nat}
  Garbage{}

type Sel is Data:
  Bad{}
  Fresh{}
  Pick{g: Nat}

type Verdict is Data:
  Clean{}
  Unack{}
  Corrupt{}

def is_valid(s: Slot) -> Bool:
  match s:
    case Absent{}:
      False{}
    case Torn{}:
      False{}
    case Valid{_}:
      True{}
    case Garbage{}:
      False{}

def is_torn(s: Slot) -> Bool:
  match s:
    case Absent{}:
      False{}
    case Torn{}:
      True{}
    case Valid{_}:
      False{}
    case Garbage{}:
      False{}

def is_garbage(s: Slot) -> Bool:
  match s:
    case Absent{}:
      False{}
    case Torn{}:
      False{}
    case Valid{_}:
      False{}
    case Garbage{}:
      True{}

# select(): equal generations -> Corrupt; higher generation wins.
def sel_vv(eq: Bool, +g: Nat, +h: Nat) -> Sel:
  match eq:
    case True{}:
      Bad{}
    case False{}:
      Pick{Nat.max(g, h)}

def sel_v(+g: Nat, b: Slot) -> Sel:
  match b:
    case Absent{}:
      Pick{g}
    case Torn{}:
      Pick{g}
    case Valid{+h}:
      sel_vv(Nat.is_eq(g, h), g, h)
    case Garbage{}:
      Pick{g}

# a is absent: both absent = first publication (null), else present-and-none-valid = Corrupt.
def sel_absent(b: Slot) -> Sel:
  match b:
    case Absent{}:
      Fresh{}
    case Torn{}:
      Bad{}
    case Valid{+h}:
      Pick{h}
    case Garbage{}:
      Bad{}

# a is present but not valid (torn or garbage): skipped.
def sel_present(b: Slot) -> Sel:
  match b:
    case Absent{}:
      Bad{}
    case Torn{}:
      Bad{}
    case Valid{+h}:
      Pick{h}
    case Garbage{}:
      Bad{}

def select(a: Slot, b: Slot) -> Sel:
  match a:
    case Absent{}:
      sel_absent(b)
    case Torn{}:
      sel_present(b)
    case Valid{+g}:
      sel_v(g, b)
    case Garbage{}:
      sel_present(b)

# fsck: invalid, or torn without a valid sibling -> corruption; selection failure or
# "no valid COMMIT slot" -> corruption; torn beside valid -> unacknowledged.
def fsck_torn(torn: Bool) -> Verdict:
  match torn:
    case True{}:
      Unack{}
    case False{}:
      Clean{}

def fsck_sel(s: Sel, torn: Bool) -> Verdict:
  match s:
    case Bad{}:
      Corrupt{}
    case Fresh{}:
      Corrupt{}
    case Pick{_}:
      fsck_torn(torn)

def fsck_go(bad: Bool, torn: Bool, s: Sel) -> Verdict:
  match bad:
    case True{}:
      Corrupt{}
    case False{}:
      fsck_sel(s, torn)

def fsck(+a: Slot, +b: Slot) -> Verdict:
  fsck_go(
    Bool.or(Bool.or(is_garbage(a), is_garbage(b)),
      Bool.and(Bool.or(is_torn(a), is_torn(b)), Bool.not(Bool.or(is_valid(a), is_valid(b))))),
    Bool.or(is_torn(a), is_torn(b)),
    select(a, b))

def is_corrupt(v: Verdict) -> Bool:
  match v:
    case Clean{}:
      False{}
    case Unack{}:
      False{}
    case Corrupt{}:
      True{}

def sel_ge(s: Sel, +c: Nat) -> Bool:
  match s:
    case Bad{}:
      False{}
    case Fresh{}:
      False{}
    case Pick{g}:
      Nat.is_ge(g, c)

# PL-1 + PL-4 for one crash image (a = COMMIT.A, b = COMMIT.B), c = acknowledged generation.
def pair_ok(+a: Slot, +b: Slot, +c: Nat) -> Bool:
  Bool.and(sel_ge(select(a, b), c), Bool.not(is_corrupt(fsck(a, b))))

def img_ok(+img: Slot, +cur: Slot, +c: Nat, tb: Bool) -> Bool:
  match tb:
    case True{}:
      pair_ok(cur, img, c)
    case False{}:
      pair_ok(img, cur, c)

def all_ok(xs: List<Slot>, +cur: Slot, +c: Nat, +tb: Bool) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case Con{h, t}:
      Bool.and(img_ok(h, cur, c, tb), all_ok(t, cur, c, tb))

def valid_images(sub: Bool, +h: Nat, +c: Nat) -> List<Slot>:
  match sub:
    case True{}:
      [Valid{h}, Valid{1n+c}, Garbage{}]
    case False{}:
      [Valid{h}, Valid{1n+c}]

# Crash images of the target slot whose old content is `old`, publishing generation c + 1.
def images(+sub: Bool, old: Slot, +c: Nat) -> List<Slot>:
  match old:
    case Absent{}:
      [Absent{}, Torn{}, Valid{1n+c}]
    case Torn{}:
      [Torn{}, Valid{1n+c}]
    case Valid{+h}:
      valid_images(sub, h, c)
    case Garbage{}:
      [Garbage{}, Valid{1n+c}]

def step_ok(+sub: Bool, +a: Slot, +b: Slot, +c: Nat, tb: Bool) -> Bool:
  match tb:
    case True{}:
      all_ok(images(sub, b, c), a, c, True{})
    case False{}:
      all_ok(images(sub, a, c), b, c, False{})

def next_a(+a: Slot, +c: Nat, tb: Bool) -> Slot:
  match tb:
    case True{}:
      a
    case False{}:
      Valid{1n+c}

def next_b(+b: Slot, +c: Nat, tb: Bool) -> Slot:
  match tb:
    case True{}:
      Valid{1n+c}
    case False{}:
      b

# n publications from (A, B) with generation c acknowledged; tb = the next target is COMMIT.B.
def replay(n: Nat, +sub: Bool, +a: Slot, +b: Slot, +c: Nat, +tb: Bool) -> Bool:
  match n:
    case 0n:
      True{}
    case 1n+p:
      Bool.and(step_ok(sub, a, b, c, tb),
        replay(p, sub, next_a(a, c, tb), next_b(b, c, tb), 1n+c, Bool.not(tb)))

# PL-1 + PL-4 hold on every crash image of 8 consecutive publications after a durable
# generation 1 in COMMIT.A (first B write creates the file).
law steady_replay:
  {replay(8n, False{}, Valid{1n}, Absent{}, 1n, True{}) == True{} : Bool}

def steady_replay():
  {==}

# Same after a torn leftover in B (an earlier interrupted create).
law torn_leftover_replay:
  {replay(8n, False{}, Valid{1n}, Torn{}, 1n, True{}) == True{} : Bool}

def torn_leftover_replay():
  {==}

# H-03 (spec/README.md): with sub-sector tearing the property FAILS (fsck says Corrupt on
# a mixed slot beside a valid one). Since this is the documented VIOLATION of the
# environment requirement "slot-write sector atomicity" (docs/c-interface.md, block size
# checked at writer open); kept pinned as the failure so the check shows what the requirement buys.
law sub_sector_breaks_replay:
  {replay(3n, True{}, Valid{1n}, Absent{}, 1n, True{}) == False{} : Bool}

def sub_sector_breaks_replay():
  {==}

# H-03 FIXED by the requirement: the same three publications that break above pass when a slot
# write is sector-atomic (the case the writer open admits).
law sector_atomic_requirement_replay:
  {replay(3n, False{}, Valid{1n}, Absent{}, 1n, True{}) == True{} : Bool}

def sector_atomic_requirement_replay():
  {==}

# Self-check of the oracle: an equal-generation pair is Corrupt for both kernel and fsck.
law equal_generation_corrupt:
  {pair_ok(Valid{2n}, Valid{2n}, 0n) == False{} : Bool}

def equal_generation_corrupt():
  {==}

# Prediction table for the real-code replay (replay_real.py): one "V a b select fsck" row per pair
# of the slot alphabet; the driver materialises each pair in a real store and compares.
def show_slot(s: Slot) -> String:
  match s:
    case Absent{}:
      "absent"
    case Torn{}:
      "torn"
    case Valid{g}:
      "valid" ++ Nat.show(g)
    case Garbage{}:
      "garbage"

def show_sel(s: Sel) -> String:
  match s:
    case Bad{}:
      "corrupt"
    case Fresh{}:
      "none"
    case Pick{g}:
      "sel" ++ Nat.show(g)

def show_verdict(v: Verdict) -> String:
  match v:
    case Clean{}:
      "clean"
    case Unack{}:
      "unacknowledged"
    case Corrupt{}:
      "corrupt"

def row(+a: Slot, +b: Slot) -> String:
  "V " ++ show_slot(a) ++ " " ++ show_slot(b) ++ " " ++ show_sel(select(a, b)) ++ " " ++ show_verdict(fsck(a, b)) ++ "\n"

def alphabet() -> List<Slot>:
  [Absent{}, Torn{}, Valid{1n}, Valid{2n}, Garbage{}]

def rows_b(bs: List<Slot>, +a: Slot) -> String:
  match bs:
    case Nil{}:
      ""
    case Con{b, t}:
      row(a, b) ++ rows_b(t, a)

def rows(xs: List<Slot>) -> String:
  match xs:
    case Nil{}:
      ""
    case Con{a, t}:
      rows_b(alphabet(), a) ++ rows(t)
