import Base
# RURALTX1 handoff records have a 34-byte address and a 32-byte digest
# in each of 128 branch slots. Even the empty index has a root leaf.
def step(levels: List<U32>, items: U32, height: U32, bytes: U32, done: Bool) -> String:
  match levels done:
    case Nil{} any:
      "too deep"
    case Con{dummy, rest} True{}:
      U32.show((height + 1 : U32)) ++ " " ++ U32.show((bytes + 8448 : U32))
    case Con{dummy, rest} False{}:
      +pages = U32.div((items + 127 : U32), 128)
      step(rest, pages, (height + 1 : U32), (bytes + (pages * 8448 : U32) : U32), U32.is_lt(pages, 129))

def row(+count: U32) -> String:
  U32.show(count) ++ " " ++ step([1, 2, 3], count, 0, (count * 8 : U32), U32.is_lt(count, 129))

def main() -> String:
  row(0) ++ "\n" ++ row(1) ++ "\n" ++ row(127) ++ "\n" ++ row(128) ++ "\n" ++ row(129) ++ "\n" ++ row(16383) ++ "\n" ++ row(16384) ++ "\n" ++ row(16385)
