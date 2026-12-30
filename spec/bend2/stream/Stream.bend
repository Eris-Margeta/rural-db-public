# B-07: RS-07 streaming put (begin, chunk*, finish) with write faults, as an
# executable model. The real-code side is src/u1203_trinity_abi17_test.zig (test "S-07 stream
# vectors ..."): Vectors.bend prints the prediction table, spec/bend2/run.sh diffs it against the
# table in that test, and the test runs every row on the real ABI with grove_fault_io faults.
#
# Mirrors (ABI 1.7):
#  - arena.zig Stream.write: an empty chunk is a no-op; otherwise
#    faultio.write(file, .metadata_write, chunk, offset = size), then hasher.update(chunk) and
#    size += len. A failed write leaves size and hasher unchanged and the stream usable
#    (grove_abi.zig put_chunk returns the error; nothing marks the stream dead).
#  - grove_fault_io.zig write short_write: writes bytes[0 .. len / 2] at the offset, then EIO.
#  - arena.zig Stream.finish (object not present yet): cut the temp to `size` (H-09 fix,
#    before the fix), fsync temp, rename temp -> arena/xx/<hash> where hash = blake3(accepted chunks).
#    Before the fix the temp was published as it was (no length cut): `reads_ok_unfixed` keeps that.
#  - arena_get(whole): CORRUPT (10) when the stored bytes do not hash to the address.
# Chunks are runs of one letter: Run{letter, count}; letters 0..3 print as A..D.

import Base

type Ch is Data:
  Run{l: U32, n: Nat}
  Short{l: U32, n: Nat}

# Byte strings and chunk lists as first-order Data (so `+` may copy them).
type B is Data:
  BN{}
  BC{h: U32, t: B}

type Cs is Data:
  CN{}
  CC{c: Ch, t: Cs}

def rep(+l: U32, n: Nat) -> B:
  match n:
    case 0n:
      BN{}
    case 1n+p:
      BC{l, rep(l, p)}

def app(xs: B, ys: B) -> B:
  match xs:
    case BN{}:
      ys
    case BC{h, t}:
      BC{h, app(t, ys)}

def add(a: Nat, +b: Nat) -> Nat:
  match a:
    case 0n:
      b
    case 1n+p:
      1n+add(p, b)

def half(n: Nat) -> Nat:
  match n:
    case 0n:
      0n
    case 1n+p:
      match p:
        case 0n:
          0n
        case 1n+q:
          1n+half(q)

def is_zero(n: Nat) -> Bool:
  match n:
    case 0n:
      True{}
    case 1n+_:
      False{}

# Overwrite from the start of `file` with `data` (extends the file when data is longer).
def over(data: B, file: B) -> B:
  match data:
    case BN{}:
      file
    case BC{d, dt}:
      match file:
        case BN{}:
          BC{d, over(dt, BN{})}
        case BC{_, ft}:
          BC{d, over(dt, ft)}

# pwrite(file, data, offset); the offset is never past the end here (offset = accepted size).
def pwrite(off: Nat, file: B, data: B) -> B:
  match off:
    case 0n:
      over(data, file)
    case 1n+p:
      match file:
        case BN{}:
          BC{0, pwrite(p, BN{}, data)}
        case BC{h, t}:
          BC{h, pwrite(p, t, data)}

# The temp file after the chunks, given the accepted size so far.
def file_of(cs: Cs, f: B, +sz: Nat) -> B:
  match cs:
    case CN{}:
      f
    case CC{c, t}:
      match c:
        case Run{+l, +n}:
          file_of(t, pwrite(sz, f, rep(l, n)), add(sz, n))
        case Short{+l, +n}:
          file_of(t, pwrite(sz, f, rep(l, half(n))), sz)

# The bytes the hasher saw (accepted chunks): the address finish returns.
def acc_of(cs: Cs, a: B) -> B:
  match cs:
    case CN{}:
      a
    case CC{c, t}:
      match c:
        case Run{+l, +n}:
          acc_of(t, app(a, rep(l, n)))
        case Short{_, _}:
          acc_of(t, a)

def and(c: Bool, d: Bool) -> Bool:
  match c:
    case True{}:
      d
    case False{}:
      False{}

def eq(xs: B, ys: B) -> Bool:
  match xs:
    case BN{}:
      match ys:
        case BN{}:
          True{}
        case BC{_, _}:
          False{}
    case BC{+x, xt}:
      match ys:
        case BN{}:
          False{}
        case BC{+y, yt}:
          and(U32.is_eq(x, y), eq(xt, yt))

# The accepted size after the chunks (what Stream.size holds at finish).
def size_of(cs: Cs, +sz: Nat) -> Nat:
  match cs:
    case CN{}:
      sz
    case CC{c, t}:
      match c:
        case Run{_, +n}:
          size_of(t, add(sz, n))
        case Short{_, _}:
          size_of(t, sz)

# The first n bytes of a file (setLength(n); n is never past the end here).
def take(n: Nat, xs: B) -> B:
  match n:
    case 0n:
      BN{}
    case 1n+p:
      match xs:
        case BN{}:
          BN{}
        case BC{h, t}:
          BC{h, take(p, t)}

# Before the H-09 fix: finish published the temp file as it was under hash(acc).
def reads_ok_unfixed(+cs: Cs) -> Bool:
  eq(file_of(cs, BN{}, 0n), acc_of(cs, BN{}))

# finish cuts the temp to the accepted size, then publishes it under hash(acc): reads back iff
# the cut file == acc.
def reads_ok(+cs: Cs) -> Bool:
  eq(take(size_of(cs, 0n), file_of(cs, BN{}, 0n)), acc_of(cs, BN{}))

# ST-1: without faults, every split (empty chunks included) publishes exactly the concatenation.
law st1_splits_equal_whole:
  {reads_ok(CC{Run{0, 4n}, CC{Run{1, 2n}, CN{}}}) == True{} : Bool}

def st1_splits_equal_whole():
  {==}

law st1_empty_chunks:
  {reads_ok(CC{Run{0, 0n}, CC{Run{0, 4n}, CC{Run{1, 0n}, CC{Run{1, 2n}, CC{Run{2, 0n}, CN{}}}}}}) == True{} : Bool}

def st1_empty_chunks():
  {==}

# A short write followed by a chunk at least as long overwrites the partial bytes: still correct.
law short_then_longer_heals:
  {reads_ok(CC{Short{0, 4n}, CC{Run{1, 2n}, CN{}}}) == True{} : Bool}

def short_then_longer_heals():
  {==}

# H-09 (FIXED): a short write followed by a SHORTER chunk (or none) leaves partial bytes
# past the accepted size; finish now cuts them off, so the object reads back.
law h09_short_write_then_shorter_chunk_reads:
  {reads_ok(CC{Short{0, 8n}, CC{Run{1, 2n}, CN{}}}) == True{} : Bool}

def h09_short_write_then_shorter_chunk_reads():
  {==}

law h09_short_write_last_reads:
  {reads_ok(CC{Run{0, 2n}, CC{Short{1, 6n}, CN{}}}) == True{} : Bool}

def h09_short_write_last_reads():
  {==}

# Controls: the unfixed finish (no length cut) still corrupts on the same streams (the hole).
law h09_unfixed_shorter_chunk_corrupts:
  {reads_ok_unfixed(CC{Short{0, 8n}, CC{Run{1, 2n}, CN{}}}) == False{} : Bool}

def h09_unfixed_shorter_chunk_corrupts():
  {==}

law h09_unfixed_short_write_last_corrupts:
  {reads_ok_unfixed(CC{Run{0, 2n}, CC{Short{1, 6n}, CN{}}}) == False{} : Bool}

def h09_unfixed_short_write_last_corrupts():
  {==}

# ---- prediction table (Vectors.bend prints it) ----

def pick_s(c: Bool, a: String, b: String) -> String:
  match c:
    case True{}:
      a
    case False{}:
      b

def letter(+l: U32) -> String:
  pick_s(U32.is_eq(l, 0), "A", pick_s(U32.is_eq(l, 1), "B", pick_s(U32.is_eq(l, 2), "C", "D")))

def letters(xs: B) -> String:
  match xs:
    case BN{}:
      ""
    case BC{h, t}:
      letter(h) ++ letters(t)

def show_ch(c: Ch) -> String:
  match c:
    case Run{+l, +n}:
      pick_s(is_zero(n), "!", letters(rep(l, n)))
    case Short{+l, +n}:
      "!" ++ letters(rep(l, n))

def show_chs(cs: Cs) -> String:
  match cs:
    case CN{}:
      ""
    case CC{c, t}:
      " " ++ show_ch(c) ++ show_chs(t)

def row(+cs: Cs) -> String:
  "S" ++ show_chs(cs) ++ " | finish=0 " ++ pick_s(reads_ok(cs), "read=0 bytes=" ++ letters(acc_of(cs, BN{})), "read=10 bytes=-") ++ "\n"

def vectors() -> List<Cs>:
  [CC{Run{0, 4n}, CC{Run{1, 2n}, CN{}}},
   CC{Run{0, 4n}, CC{Run{0, 0n}, CC{Run{1, 2n}, CN{}}}},
   CC{Short{0, 4n}, CC{Run{1, 2n}, CN{}}},
   CC{Run{0, 8n}, CC{Short{2, 2n}, CC{Run{3, 2n}, CN{}}}},
   CC{Short{0, 8n}, CC{Run{1, 2n}, CN{}}},
   CC{Short{0, 6n}, CC{Run{1, 3n}, CC{Run{2, 2n}, CN{}}}},
   CC{Run{0, 2n}, CC{Short{1, 6n}, CC{Run{2, 1n}, CN{}}}}]

def rows(vs: List<Cs>) -> String:
  match vs:
    case Nil{}:
      ""
    case Con{v, t}:
      row(v) ++ rows(t)
