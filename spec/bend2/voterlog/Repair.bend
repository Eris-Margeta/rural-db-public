import Base

# Fixed roster A, B, C and one validated history. Index and term identify
# each exact entry in this fixture. A's learned entry has no local acceptance.
type Entry is Data:
  Accepted{index: U32, term: U32}
  Learned{index: U32, term: U32}

type Voter is Data:
  State{revision: U32, term: U32, leader: U32, tip: Entry}

type Step is Data:
  Write{}
  FileSync{}
  Rename{}
  DirectorySync{}
  BeforeReply{}

type Repair is Data:
  Result{installed: U32, voter: Voter}

def index(tip: Entry) -> U32:
  match tip:
    case Accepted{i, _}:
      i
    case Learned{i, _}:
      i

def entry_term(tip: Entry) -> U32:
  match tip:
    case Accepted{_, term}:
      term
    case Learned{_, term}:
      term

def same_position(+a: Entry, +b: Entry) -> Bool:
  Bool.and(U32.is_eq(index(a), index(b)), U32.is_eq(entry_term(a), entry_term(b)))

def learned(tip: Entry) -> U32:
  match tip:
    case Accepted{_, _}:
      0
    case Learned{_, _}:
      1

def accepted(tip: Entry, wanted_index: U32, wanted_term: U32) -> Bool:
  match tip:
    case Accepted{i, t}:
      Bool.and(U32.is_eq(i, wanted_index), U32.is_eq(t, wanted_term))
    case Learned{_, _}:
      False{}

def observe(voter: Voter, new_term: U32) -> Voter:
  match voter:
    case State{revision, _, _, tip}:
      State{(revision + 1 : U32), new_term, 0, tip}

def vote(voter: Voter, candidate: U32) -> Voter:
  match voter:
    case State{revision, term, _, tip}:
      State{(revision + 1 : U32), term, candidate, tip}

def append(voter: Voter) -> Voter:
  match voter:
    case State{revision, +term, leader, tip}:
      State{(revision + 1 : U32), term, leader, Accepted{(index(tip) + 1 : U32), term}}

def confirms(voter: Voter, wanted_index: U32, +wanted_term: U32, candidate: U32) -> Bool:
  match voter:
    case State{_, term, leader, tip}:
      live_leader = Bool.and(U32.is_eq(term, wanted_term), U32.is_eq(leader, candidate))
      Bool.and(live_leader, accepted(tip, wanted_index, wanted_term))

def install(allowed: Bool, local: Voter) -> Repair:
  match allowed local:
    case True{} State{rev, _, _, _}:
      Result{1, State{(rev + 1 : U32), 2, 0, Learned{2, 2}}}
    case False{} previous:
      Result{0, previous}

def repair(+local: Voter, b: Voter, c: Voter) -> Repair:
  # B and C are independent voters for B's live term-two barrier at index two.
  match local:
    case State{_, term, _, tip}:
      majority = Bool.and(confirms(b, 2, 2, 2), confirms(c, 2, 2, 2))
      predecessor = Bool.and(U32.is_eq(term, 1), same_position(tip, Accepted{1, 1}))
      install(Bool.and(majority, predecessor), local)

# These cuts stop a process on a running host. A completed rename exposes
# the whole CAS image, including the term, cleared leader and learned tip.
def reopen(step: Step, before: Voter, staged: Voter) -> Voter:
  match step:
    case Write{}:
      before
    case FileSync{}:
      before
    case Rename{}:
      staged
    case DirectorySync{}:
      staged
    case BeforeReply{}:
      staged

def revision(voter: Voter) -> U32:
  match voter:
    case State{value, _, _, _}:
      value

def read_revision(current: Bool, voter: Voter) -> U32:
  match current:
    case True{}:
      revision(voter)
    case False{}:
      0

def fresh_revision(same_tip: Bool, a: Voter, b: Voter) -> U32:
  match same_tip:
    case True{}:
      +new_a = append(vote(observe(a, 3), 1))
      new_b = append(vote(observe(b, 3), 1))
      read_revision(Bool.and(confirms(new_a, 3, 3, 1), confirms(new_b, 3, 3, 1)), new_a)
    case False{}:
      0

def next_revision(+a: Voter, +b: Voter) -> U32:
  match a b:
    case State{_, _, _, tip_a} State{_, _, _, tip_b}:
      # The learned position matches B's barrier. A and B can vote for A,
      # then accept its new term-three barrier to establish a current read.
      fresh_revision(same_position(tip_a, tip_b), a, b)

def bit(flag: Bool) -> U32:
  match flag:
    case True{}:
      1
    case False{}:
      0

def recovered_cells(recovered: Voter) -> String:
  match recovered:
    case State{rev, term, leader, +tip}:
      U32.show(rev) ++ " " ++ U32.show(term) ++ " " ++ U32.show(leader) ++ " " ++
        U32.show(index(tip)) ++ " " ++ U32.show(learned(tip))

def retried_cells(retry: Repair, b: Voter) -> String:
  match retry:
    case Result{installed, +retried}:
      match retried:
        case State{retry_revision, _, _, retry_tip}:
          U32.show(installed) ++ " " ++ U32.show(retry_revision) ++ " " ++
            U32.show(bit(accepted(retry_tip, 2, 2))) ++ " " ++ U32.show(next_revision(retried, b))

def row(cut: U32, +recovered: Voter, +b: Voter, c: Voter) -> String:
  U32.show(cut) ++ " " ++ recovered_cells(recovered) ++ " " ++ retried_cells(repair(recovered, b, c), b)

def rows(steps: List<Step>, +cut: U32, +before: Voter, +staged: Voter, +b: Voter, +c: Voter) -> String:
  match steps:
    case Nil{}:
      ""
    case Con{step, rest}:
      row(cut, reopen(step, before, staged), b, c) ++ "\n" ++ rows(rest, (cut + 1 : U32), before, staged, b, c)

def predictions(proposed: Repair, before: Voter, b: Voter, c: Voter) -> String:
  match proposed:
    case Result{_, staged}:
      rows([Write{}, FileSync{}, Rename{}, DirectorySync{}, BeforeReply{}], 0, before, staged, b, c)

def initial() -> Voter:
  State{0, 0, 0, Accepted{0, 0}}

def main() -> String:
  +before = append(vote(observe(initial(), 1), 1))
  +b = append(vote(observe(before, 2), 2))
  +c = append(vote(observe(before, 2), 2))
  predictions(repair(before, b, c), before, b, c)
