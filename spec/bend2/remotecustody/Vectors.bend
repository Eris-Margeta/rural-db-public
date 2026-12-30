import Base

# These cases model one pull into an unoccupied destination. A read fault
# occurs in the first chunk. Content mismatch appears only after all reads.
# Each row prints the inputs, then the debits, reads, result and publication.
type Fault is Data:
  NoFault{}
  Denied{}
  Short{}
  Mismatch{}
  Revoked{}
  FinalDenied{}

def cells(objects: U32, bytes: U32, reads: U32, outcome: String, published: U32) -> String:
  U32.show(objects) ++ " " ++ U32.show(bytes) ++ " " ++ U32.show(reads) ++ " " ++ outcome ++ " " ++ U32.show(published)

def transfer(+size: U32, +reads: U32, fault: Fault) -> String:
  match fault:
    case NoFault{}:
      cells(1, size, reads, "ok", 1)
    case Denied{}:
      cells(1, 0, 0, "AccessDenied", 0)
    case Short{}:
      cells(1, size, 1, "UnverifiedDonor", 0)
    case Mismatch{}:
      cells(1, size, reads, "UnverifiedDonor", 0)
    case Revoked{}:
      cells(1, size, 1, "AccessDenied", 0)
    case FinalDenied{}:
      cells(1, size, reads, "AccessDenied", 0)

def reserve(+size: U32, shortfall: Bool, fault: Fault) -> String:
  match shortfall:
    case True{}:
      cells(1, 0, 0, "OverBudget", 0)
    case False{}:
      transfer(size, U32.div((size + 65535 : U32), 65536), fault)

def admitted(+size: U32, bytes: U32, fault: Fault) -> String:
  match fault:
    case Denied{}:
      cells(1, 0, 0, "AccessDenied", 0)
    case other:
      reserve(size, U32.is_lt(bytes, size), other)

def predict(size: U32, credit: Bool, bytes: U32, fault: Fault) -> String:
  match credit:
    case True{}:
      admitted(size, bytes, fault)
    case False{}:
      cells(0, 0, 0, "OverBudget", 0)

def row(name: String, +size: U32, +objects: U32, +bytes: U32, fault: Fault) -> String:
  name ++ " " ++ U32.show(size) ++ " " ++ U32.show(objects) ++ " " ++ U32.show(bytes) ++ " " ++ predict(size, U32.is_lt(0, objects), bytes, fault)

def main() -> String:
  row("denied", 17, 2, 0, Denied{}) ++ "\n" ++
  row("objects", 17, 0, 17, NoFault{}) ++ "\n" ++
  row("bytes", 17, 2, 16, NoFault{}) ++ "\n" ++
  row("empty", 0, 1, 0, NoFault{}) ++ "\n" ++
  row("single", 17, 1, 17, NoFault{}) ++ "\n" ++
  row("boundary", 65536, 1, 65536, NoFault{}) ++ "\n" ++
  row("multi", 131073, 2, 131090, NoFault{}) ++ "\n" ++
  row("short", 131073, 2, 131090, Short{}) ++ "\n" ++
  row("corrupt", 65537, 1, 65537, Mismatch{}) ++ "\n" ++
  row("revoked", 131073, 2, 131090, Revoked{}) ++ "\n" ++
  row("final", 17, 1, 17, FinalDenied{})
