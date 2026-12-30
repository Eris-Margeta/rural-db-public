import Base

# Source src/service/pipe_counters.zig Journal.advance and Journal.current.
# State for one local node and two remote peers. The global index advances
# on every accepted operation, while each peer retains its own latest ticket.
type Peer is Data:
  A{}
  B{}

type Operation is Data:
  Begin{peer: Peer}
  Inbound{peer: Peer, counter: U32}

type PeerRow is Data:
  Counters{outbound: U32, inbound: U32, index: U32, last_inbound: Bool}

type Journal is Data:
  State{index: U32, a: PeerRow, b: PeerRow}

type Ticket is Data:
  OutboundTicket{counter: U32, index: U32}

type StepResult is Data:
  Outcome{accepted: Bool, journal: Journal}

def initial() -> Journal:
  State{0, Counters{0, 0, 0, False{}}, Counters{0, 0, 0, False{}}}

def read_peer(peer: Peer, journal: Journal) -> PeerRow:
  match peer journal:
    case A{} State{_, a, _}:
      a
    case B{} State{_, _, b}:
      b

def commit(peer: Peer, journal: Journal, row: PeerRow) -> StepResult:
  match peer journal row:
    case A{} State{index, _, b} Counters{outbound, inbound, _, last_inbound}:
      +next = (index + 1 : U32)
      Outcome{True{}, State{next, Counters{outbound, inbound, next, last_inbound}, b}}
    case B{} State{index, a, _} Counters{outbound, inbound, _, last_inbound}:
      +next = (index + 1 : U32)
      Outcome{True{}, State{next, a, Counters{outbound, inbound, next, last_inbound}}}

def begin(peer: Peer, journal: Journal, held: PeerRow) -> StepResult:
  match held:
    case Counters{outbound, inbound, _, _}:
      commit(peer, journal, Counters{(outbound + 1 : U32), inbound, 0, False{}})

def accept(fresh: Bool, peer: Peer, +journal: Journal, outbound: U32, counter: U32) -> StepResult:
  match fresh:
    case True{}:
      commit(peer, journal, Counters{outbound, counter, 0, True{}})
    case False{}:
      Outcome{False{}, journal}

def inbound(peer: Peer, +counter: U32, journal: Journal, held: PeerRow) -> StepResult:
  match held:
    case Counters{outbound, previous, _, _}:
      accept(U32.is_lt(previous, counter), peer, journal, outbound, counter)

def step(operation: Operation, +journal: Journal) -> StepResult:
  match operation:
    case Begin{+peer}:
      begin(peer, journal, read_peer(peer, journal))
    case Inbound{+peer, counter}:
      inbound(peer, counter, journal, read_peer(peer, journal))

def current(ticket: Ticket, a: PeerRow) -> Bool:
  match ticket a:
    case OutboundTicket{counter, index} Counters{outbound, _, latest, False{}}:
      Bool.and(U32.is_eq(index, latest), U32.is_eq(counter, outbound))
    case OutboundTicket{_, _} Counters{_, _, _, True{}}:
      False{}

def bit(value: Bool) -> String:
  match value:
    case True{}:
      "1"
    case False{}:
      "0"

def field(n: U32) -> String:
  " " ++ U32.show(n)

# Accepted, latest sender index, A outbound and inbound counters,
# B outbound and inbound counters, and whether the first A ticket is current.
def row(accepted: Bool, journal: Journal, ticket: Ticket) -> String:
  match journal:
    case State{index, Counters{+a_out, +a_in, a_index, a_last}, Counters{b_out, b_in, _, _}}:
      bit(accepted) ++ field(index) ++ field(a_out) ++ field(a_in) ++ field(b_out) ++ field(b_in)
        ++ " " ++ bit(current(ticket, Counters{a_out, a_in, a_index, a_last}))

def run(operations: List<Operation>, result: StepResult, +ticket: Ticket) -> String:
  match operations result:
    case Nil{} Outcome{accepted, journal}:
      row(accepted, journal, ticket)
    case Con{operation, rest} Outcome{accepted, +journal}:
      row(accepted, journal, ticket) ++ "\n" ++ run(rest, step(operation, journal), ticket)

def outbound_ticket(held: PeerRow) -> Ticket:
  match held:
    case Counters{outbound, _, index, _}:
      OutboundTicket{outbound, index}

def start(result: StepResult) -> String:
  match result:
    case Outcome{accepted, +first}:
      run(
        [Begin{B{}}, Inbound{A{}, 7}, Inbound{A{}, 7}, Inbound{A{}, 5}, Begin{A{}}, Inbound{B{}, 2}],
        Outcome{accepted, first}, outbound_ticket(read_peer(A{}, first)))

def main() -> String:
  start(step(Begin{A{}}, initial()))
