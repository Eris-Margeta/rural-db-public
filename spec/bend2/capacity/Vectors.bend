import Base
import ./Stream.bend as M

def field(n: U32) -> String:
  "\t" ++ U32.show(n)

def kind_name(kind: M.Operation) -> String:
  match kind:
    case M.Reopen{}:
      "reopen"
    case M.Stage{}:
      "stage"
    case M.Publish{}:
      "publish"

def debt_fields(debt: M.Debt) -> String:
  match debt:
    case M.Debt{g, i, p, r}:
      field(g) ++ field(i) ++ field(p) ++ field(r)

def cost_fields(cost: M.Cost) -> String:
  match cost:
    case M.Cost{bytes, files, dirs}:
      field(bytes) ++ field(files) ++ field(dirs)

def bit(b: Bool) -> String:
  match b:
    case True{}:
      "1"
    case False{}:
      "0"

# Operation, allocation unit, payload bytes, before and after debt, available
# capacity, expected writes, expected required capacity, and admission.
def row(+kind: M.Operation, +unit: U32, +length: U32, +before: M.Debt, +after: M.Debt, +free: M.Cost) -> String:
  +need = M.required(kind,unit,length,before,after)
  kind_name(kind) ++ field(unit) ++ field(length) ++ debt_fields(before) ++ debt_fields(after)
    ++ cost_fields(free) ++ cost_fields(M.write_cost(kind,unit,length)) ++ cost_fields(need) ++ "\t" ++ bit(M.fits(need,free))

def empty() -> M.Debt:
  M.Debt{0,0,0,0}

def old() -> M.Debt:
  M.Debt{4,0,1,0}

def new() -> M.Debt:
  M.Debt{0,2,0,4}

def main() -> String:
  row(M.Reopen{},4096,0,empty(),empty,M.Cost{4096,1,1}) ++ "\n"
    ++ row(M.Reopen{},4096,0,old(),old,M.Cost{24575,5,3}) ++ "\n"
    ++ row(M.Stage{},4096,0,empty(),empty,M.Cost{4096,2,2}) ++ "\n"
    ++ row(M.Stage{},4096,4097,empty(),empty,M.Cost{12288,3,2}) ++ "\n"
    ++ row(M.Publish{},512,513,empty(),empty,M.Cost{5632,3,2}) ++ "\n"
    ++ row(M.Publish{},4096,1,old(),new(),M.Cost{32768,13,6}) ++ "\n"
    ++ row(M.Publish{},4096,1,new(),old(),M.Cost{65536,12,6}) ++ "\n"
    ++ row(M.Publish{},4096,4096,old(),new(),M.Cost{65536,14,5})
