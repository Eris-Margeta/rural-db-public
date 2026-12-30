import Base

# Small 32-bit predictions for the sample host's capacity policy.
# Bytes, file entries and directories are independently limited. These
# laws use finite fixtures; they do not model integer overflow or disk I/O.
type Cost is Data:
  Cost{bytes: U32, files: U32, dirs: U32}

type Debt is Data:
  Debt{grants: U32, intents: U32, parts: U32, pins: U32}

type Operation is Data:
  Reopen{}
  Stage{}
  Publish{}

def plus(a: Cost, b: Cost) -> Cost:
  match a b:
    case Cost{x, y, z} Cost{u, v, w}:
      Cost{U32.add(x,u), U32.add(y,v), U32.add(z,w)}

def peak(a: Cost, b: Cost) -> Cost:
  match a b:
    case Cost{x, y, z} Cost{u, v, w}:
      Cost{U32.max(x,u), U32.max(y,v), U32.max(z,w)}

# Use quotient and remainder for rounding, with positive units in every sample.
def round_blocks(unit: U32, blocks: U32, exact: Bool) -> U32:
  match exact:
    case True{}:
      U32.mul(unit,blocks)
    case _:
      U32.mul(unit,U32.add(1,blocks))

def rounded(+unit: U32, +n: U32) -> U32:
  round_blocks(unit, U32.div(n,unit), U32.is_zero(U32.mod(n,unit)))

def write_cost(kind: Operation, +unit: U32, length: U32) -> Cost:
  match kind:
    case Reopen{}:
      Cost{0, 0, 0}
    case Stage{}:
      Cost{rounded(unit,length), 1, 1}
    case Publish{}:
      # A format-1 slot has 143 body bytes and a 32-byte checksum.
      Cost{U32.add(rounded(unit,length),rounded(unit,175)), 2, 1}

def reserve(debt: Debt) -> Cost:
  match debt:
    case Debt{+g, +i, +p, r}:
      bytes = U32.add(U32.mul(4096,U32.add(U32.add(1,g),p)),U32.mul(8192,i))
      files = U32.add(U32.add(1,g),U32.mul(5,i))
      dirs = U32.add(U32.add(1,U32.mul(2,p)),r)
      Cost{bytes, files, dirs}

def required(kind: Operation, unit: U32, length: U32, before: Debt, after: Debt) -> Cost:
  plus(write_cost(kind,unit,length), peak(reserve(before),reserve(after)))

def all(x: Bool, y: Bool, z: Bool) -> Bool:
  match x y z:
    case True{} True{} True{}:
      True{}
    case _ _ _:
      False{}

def fits(need: Cost, free: Cost) -> Bool:
  match need free:
    case Cost{x, y, z} Cost{u, v, w}:
      all(U32.is_ge(u,x), U32.is_ge(v,y), U32.is_ge(w,z))

law empty_object_still_consumes_entries:
  {write_cost(Stage{},4096,0) == Cost{0,1,1} : Cost}

def empty_object_still_consumes_entries():
  {==}

law slot_rounds_separately:
  {write_cost(Publish{},512,513) == Cost{1536,2,1} : Cost}

def slot_rounds_separately():
  {==}

law reopen_keeps_recovery_floor:
  {required(Reopen{},4096,0,Debt{0,0,0,0},Debt{0,0,0,0}) == Cost{4096,1,1} : Cost}

def reopen_keeps_recovery_floor():
  {==}

law required_keeps_peak_in_each_dimension:
  {required(Publish{},4096,1,Debt{4,0,1,0},Debt{0,2,0,4}) == Cost{32768,13,6} : Cost}

def required_keeps_peak_in_each_dimension():
  {==}

law exact_capacity_fits:
  {fits(Cost{32768,13,6},Cost{32768,13,6}) == True{} : Bool}

def exact_capacity_fits():
  {==}

law file_shortage_refuses:
  {fits(Cost{32768,13,6},Cost{65536,12,6}) == False{} : Bool}

def file_shortage_refuses():
  {==}

law directory_shortage_refuses:
  {fits(Cost{32768,13,6},Cost{65536,14,5}) == False{} : Bool}

def directory_shortage_refuses():
  {==}
