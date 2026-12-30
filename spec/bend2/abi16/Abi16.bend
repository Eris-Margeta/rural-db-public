# B-06: RS-11 counters + RS-04 generation over CAS sequences with faults, and the
# RS-02 record cost, as an executable model. The real-code side is
# src/u1203_trinity_abi16_test.zig (test "trinity B-06 ..."): Vectors.bend prints the prediction
# table, spec/bend2/run.sh diffs it against the table in that test, and the test checks the real
# ABI (rural_grove_cas / cas_all with grove_fault_io faults) against every row.
#
# Mirrors:
#  - heads_journal.zig recordLen: 45 + n * (37 + key length) for n ops of one key length.
#  - grove_fault_io.zig writeAs/noteWrite: bytes are counted only when a write proceeds, so a
#    no_space write counts 0; a sync_failure comes after a counted write (the record is then cut
#    back by unwindAppend, the bytes were still written).
#  - grove_abi.zig mutate()/notifyBump: every mutating call bumps NOTIFY once, failed ones too.
#  - grove_abi.zig Calls: counted at entry; max_bytes_written_one_cas = max per cas/cas_all call.
#  - writeOpenReport / writeStats (holes H-06, H-07, H-08 below; FIXED ones state the agreement).

import Base

type Ev is Data:
  Cas{k: U32}
  All{k: U32, n: U32}
  WFail{k: U32}
  SFail{k: U32}

type Obs is Data:
  Obs{notify: U32, heads: U32, cas: U32, all: U32, max: U32, unknown: U32}

def rec_len(+k: U32, +n: U32) -> U32:
  (45 + n * (37 + k) : U32)

def pick(c: Bool, +a: U32, +b: U32) -> U32:
  match c:
    case True{}:
      b
    case False{}:
      a

def max(+a: U32, +b: U32) -> U32:
  pick(U32.is_lt(a, b), a, b)

def bump(o: Obs, +bytes: U32, +single: Bool) -> Obs:
  match o:
    case Obs{+nt, +h, +c, +al, +m, u}:
      match single:
        case True{}:
          Obs{(nt + 1 : U32), (h + bytes : U32), (c + 1 : U32), al, max(m, bytes), u}
        case False{}:
          Obs{(nt + 1 : U32), (h + bytes : U32), c, (al + 1 : U32), max(m, bytes), u}

def step(o: Obs, e: Ev) -> Obs:
  match e:
    case Cas{+k}:
      bump(o, rec_len(k, 1), True{})
    case All{+k, +n}:
      bump(o, rec_len(k, n), False{})
    case WFail{_}:
      bump(o, 0, True{})
    case SFail{+k}:
      bump(o, rec_len(k, 1), True{})

def run(evs: List<Ev>, o: Obs) -> Obs:
  match evs:
    case Nil{}:
      o
    case Con{e, t}:
      run(t, step(o, e))

def zero() -> Obs:
  Obs{0, 0, 0, 0, 0, 0}

def notify_of(o: Obs) -> U32:
  match o:
    case Obs{nt, _, _, _, _, _}:
      nt

def heads_of(o: Obs) -> U32:
  match o:
    case Obs{_, h, _, _, _, _}:
      h

def max_of(o: Obs) -> U32:
  match o:
    case Obs{_, _, _, _, m, _}:
      m

# NT: every mutating call bumps once, failed calls included (a spurious wake-up is allowed).
law notify_counts_failed_calls:
  {notify_of(run([WFail{6}, SFail{6}, Cas{6}], zero())) == 3 : U32}

def notify_counts_failed_calls():
  {==}

# A refused write (no_space) writes and counts nothing.
law no_space_counts_nothing:
  {heads_of(run([WFail{512}], zero())) == 0 : U32}

def no_space_counts_nothing():
  {==}

# HJ-2 at the casAll limits: 16 ops of 512-byte keys = max_record_bytes (8829) and within
# 4096 + 2 * 16 * (512 + 34) = 21568 (Lean RuralHeads.hj2_set proves it for all inputs).
law hj2_limits:
  {max_of(run([All{512, 16}], zero())) == 8829 : U32}

def hj2_limits():
  {==}

law hj2_limits_bound:
  {U32.is_le(rec_len(512, 16), (4096 + 2 * 16 * (512 + 34) : U32)) == True{} : Bool}

def hj2_limits_bound():
  {==}

# ---- Hole pins: spec value vs the value the code emits. Each law states the DISAGREEMENT; the
# fix flips it to agreement (and the matching pinned test in u1203_trinity_abi16_test.zig).

# H-07 (HJ-5, RS-08): open_report.heads_journal_truncated_bytes for a 74-byte torn journal tail.
def spec_truncated(+torn: U32) -> U32:
  torn

# H-07 FIXED: grove_abi.zig headsJournalTruncated = ReceiptLog.heads_journal_torn
# (the replay's torn_bytes at this writer open; 0 on a read handle).
def code_truncated(+torn: U32) -> U32:
  torn

law h07_report_shows_journal_tail:
  {U32.is_eq(code_truncated(74), spec_truncated(74)) == True{} : Bool}

def h07_report_shows_journal_tail():
  {==}

law h07_clean_open_zero:
  {U32.is_eq(code_truncated(0), 0) == True{} : Bool}

def h07_clean_open_zero():
  {==}

# H-08 (RS-08 on an RS-03 read handle): needs_recovery beside an unacknowledged log tail.
def spec_needs_recovery(tail: Bool) -> Bool:
  tail

# H-08 FIXED: grove_abi.zig needsRecovery -> Format2.needsRecovery (any node log
# with an unacknowledged tail, or a torn heads-journal tail) on a read handle.
def code_needs_recovery(tail: Bool) -> Bool:
  tail

law h08_spec_wants_recovery:
  {spec_needs_recovery(True{}) == True{} : Bool}

def h08_spec_wants_recovery():
  {==}

law h08_code_reports_recovery:
  {code_needs_recovery(True{}) == spec_needs_recovery(True{}) : Bool}

def h08_code_reports_recovery():
  {==}

law h08_clean_store_no_recovery:
  {code_needs_recovery(False{}) == spec_needs_recovery(False{}) : Bool}

def h08_clean_store_no_recovery():
  {==}

# H-06 (NT-1, RS-11): one failed NOTIFY pwrite; stats.notify_failures must show it.
# H-06 FIXED: writeStats prints Engine.notify_failures (the owed bump is retried:
# TLA Notify_BumpFail with BumpRetry is green under ReaderNotStaleUnlessOwed).
def code_notify_failures(+n: U32) -> U32:
  n

law h06_stats_show_notify_failure:
  {U32.is_eq(code_notify_failures(1), 1) == True{} : Bool}

def h06_stats_show_notify_failure():
  {==}

law h06_no_failure_zero:
  {U32.is_eq(code_notify_failures(0), 0) == True{} : Bool}

def h06_no_failure_zero():
  {==}

# Control: a model where a refused call does not bump NOTIFY (the pre-RS-04 shape) predicts a
# different generation, so the vector table would catch it against the real code.
def step_nobump(o: Obs, e: Ev) -> Obs:
  match e:
    case WFail{_}:
      o
    case Cas{k}:
      step(o, Cas{k})
    case All{k, n}:
      step(o, All{k, n})
    case SFail{k}:
      step(o, SFail{k})

def run_nobump(evs: List<Ev>, o: Obs) -> Obs:
  match evs:
    case Nil{}:
      o
    case Con{e, t}:
      run_nobump(t, step_nobump(o, e))

law control_nobump_differs:
  {U32.is_eq(notify_of(run_nobump([WFail{6}, WFail{6}, Cas{6}], zero())), 3) == False{} : Bool}

def control_nobump_differs():
  {==}

# ---- prediction table (Vectors.bend prints it) ----
def show_ev(e: Ev) -> String:
  match e:
    case Cas{k}:
      "c" ++ U32.show(k)
    case All{k, n}:
      "a" ++ U32.show(k) ++ "x" ++ U32.show(n)
    case WFail{k}:
      "w" ++ U32.show(k)
    case SFail{k}:
      "s" ++ U32.show(k)

def show_evs(evs: List<Ev>) -> String:
  match evs:
    case Nil{}:
      ""
    case Con{e, t}:
      " " ++ show_ev(e) ++ show_evs(t)

def show_obs(o: Obs) -> String:
  match o:
    case Obs{nt, h, c, al, m, u}:
      "notify=" ++ U32.show(nt) ++ " heads=" ++ U32.show(h) ++ " cas=" ++ U32.show(c) ++ " cas_all=" ++ U32.show(al) ++ " max=" ++ U32.show(m) ++ " unknown=" ++ U32.show(u)

def row_go(evs: List<Ev>, o: Obs, s: String) -> String:
  match evs:
    case Nil{}:
      "V" ++ s ++ " | " ++ show_obs(o) ++ "\n"
    case Con{+e, t}:
      row_go(t, step(o, e), s ++ " " ++ show_ev(e))

def row(evs: List<Ev>) -> String:
  row_go(evs, zero(), "")

def vectors() -> List<List<Ev>>:
  [[Cas{6}, Cas{9}, Cas{6}],
   [All{8, 3}, WFail{7}, Cas{12}],
   [WFail{6}, WFail{6}, Cas{6}],
   [SFail{10}, Cas{10}],
   [All{512, 16}, Cas{512}],
   [All{6, 2}, SFail{6}, All{6, 2}, WFail{6}]]

def rows(vs: List<List<Ev>>) -> String:
  match vs:
    case Nil{}:
      ""
    case Con{v, t}:
      row(v) ++ rows(t)
