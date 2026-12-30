-------------------------- MODULE CheckpointKeeper ---------------------------
EXTENDS Integers

CONSTANT Break
ASSUME Break \in {"None", "DigestOnly", "LostClosure", "SameGenerationFork",
                  "OverlongTail", "OverBudgetTail", "ServeAfterWithdrawal"}

(* transaction_keeper.zig, transaction_checkpoint_archive.zig and the
   certified paths in transaction_recovery.zig and transaction_commit.zig.
   One domain and policy, two independently valid histories with a shared
   genesis, one supervised archive, two checkpoint positions, one live Store.
   Addresses stand for the exact canonical objects. The prefix contains a
   historical outcome as well as a root; a pin without both cannot issue a
   keeper. A retained closure is independent of the primary loose objects.
   Archive replacement/withdrawal changes the backing identity. Renewal
   publishes a new exact closure from a verified ancestor and the primary.
   Replay work is scaled down to include a retained read, a debt scan, and
   one object visit and two bytes per successor. Open checks all work before
   exposing a Store. Subsequent writes enforce the horizon, not the open budget. *)
Branches == {"left", "right"}
Generations == 1..3
CheckpointGenerations == 1..2
MaxTail == 1
Cut(branch, generation) == [branch |-> branch, gen |-> generation]
Cuts == {Cut(b, n) : b \in Branches, n \in Generations}
NoCut == Cut("none", 0)
Object(branch, kind, generation) == <<branch, kind, generation>>
Genesis == Object("common", "genesis", 0)
Reply(c) == Object(c.branch, "outcome", 1)
Closure(c) == {Genesis, Reply(c)} \cup {Object(c.branch, "root", n) : n \in 1..c.gen}
Objects == UNION {Closure(c) : c \in Cuts}
Ancestor(base, tip) == base.branch = tip.branch /\ base.gen <= tip.gen
Tail(base, tip) == tip.gen - base.gen
VisitCost(base, tip) == 2 + Tail(base, tip)
ByteCost(base, tip) == 3 + 2 * Tail(base, tip)

NoArchive == [cut |-> NoCut, objects |-> {}, backing |-> "absent"]
NoKeeper == [cut |-> NoCut, objects |-> {}, held |-> FALSE, cold |-> FALSE]
Closed == [mode |-> "closed", base |-> NoCut, opened |-> NoCut, cut |-> NoCut,
           visits |-> 0, bytes |-> 0]
NoRead == [released |-> FALSE, backing |-> "absent", cold |-> FALSE,
           primaryMissing |-> FALSE, tail |-> 0]

VARIABLES selected, primary, pin, disk, resident, handle, restarted, read
vars == <<selected, primary, pin, disk, resident, handle, restarted, read>>

Init ==
    /\ selected = Cut("left", 1) /\ primary = Closure(selected)
    /\ pin = NoCut /\ disk = NoArchive /\ resident = NoKeeper
    /\ handle = Closed /\ restarted = FALSE /\ read = NoRead

AdvancePrimary ==
    /\ handle.mode = "closed" /\ selected.gen + 1 \in Generations
    /\ selected' = Cut(selected.branch, selected.gen + 1)
    /\ primary' = primary \cup (Closure(selected') \ Closure(selected))
    /\ UNCHANGED <<pin, disk, resident, handle, restarted, read>>

(* Select a sibling with the same generation and local domain. Matching a
   generation is insufficient to identify its checkpoint or its outcome. *)
SelectSibling ==
    /\ handle.mode = "closed" /\ pin # NoCut /\ selected.branch = "left"
    /\ selected' = Cut("right", selected.gen)
    /\ primary' = Closure(selected')
    /\ UNCHANGED <<pin, disk, resident, handle, restarted, read>>

LosePrimaryReply ==
    /\ pin # NoCut /\ Reply(selected) \in primary
    /\ primary' = primary \ {Reply(selected)}
    /\ UNCHANGED <<selected, pin, disk, resident, handle, restarted, read>>

(* The supervisor saves the exact pin only for the published archive. A
   full certification needs the primary; renewal also accepts its independently
   verified live ancestor. The new archive is self-contained either way. *)
PublishArchive ==
    /\ handle.mode = "closed" /\ selected.gen \in CheckpointGenerations
    /\ selected # disk.cut \/ disk.backing # "intact"
    /\ LET inherited ==
             IF resident.held /\ disk.backing = "intact" /\ Ancestor(resident.cut, selected)
             THEN resident.objects ELSE {}
       IN Closure(selected) \subseteq primary \cup inherited
    /\ pin' = selected
    /\ disk' = [cut |-> selected, objects |-> Closure(selected), backing |-> "intact"]
    /\ resident' = NoKeeper
    /\ UNCHANGED <<selected, primary, handle, restarted, read>>

LoseArchiveReply ==
    /\ disk.backing = "intact" /\ Reply(disk.cut) \in disk.objects
    /\ disk' = [disk EXCEPT !.objects = @ \ {Reply(disk.cut)}, !.backing = "changed"]
    /\ UNCHANGED <<selected, primary, pin, resident, handle, restarted, read>>

WithdrawArchive ==
    /\ disk.backing \in {"intact", "changed"}
    /\ disk' = [disk EXCEPT !.backing = "withdrawn", !.objects = {}]
    /\ UNCHANGED <<selected, primary, pin, resident, handle, restarted, read>>

(* A manifest may describe the exact checkpoint without retaining anything. *)
SupplyDigest ==
    /\ Break = "DigestOnly" /\ disk = NoArchive /\ pin = NoCut
    /\ selected.gen \in CheckpointGenerations /\ pin' = selected
    /\ UNCHANGED <<selected, primary, disk, resident, handle, restarted, read>>

(* Certification and cold restore both issue only after replaying the exact
   retained closure and binding it to the selected history. The primary is
   never allowed to hide an incomplete archive. *)
IssueKeeper ==
    /\ handle.mode = "closed" /\ resident = NoKeeper /\ pin # NoCut
    /\ \/ Break = "DigestOnly" /\ disk = NoArchive
       \/ /\ disk.cut = pin /\ disk.backing \in {"intact", "changed"}
          /\ (disk.objects = Closure(pin) \/
              (Break = "LostClosure" /\ Closure(pin) \subseteq disk.objects \cup primary))
    /\ (Ancestor(pin, selected) \/ (Break = "SameGenerationFork" /\ pin.gen = selected.gen))
    /\ resident' = [cut |-> pin, objects |-> disk.objects, held |-> TRUE, cold |-> restarted]
    /\ UNCHANGED <<selected, primary, pin, disk, handle, restarted, read>>

ReleaseKeeper ==
    /\ resident.held
    /\ resident' = IF handle.mode = "closed" THEN NoKeeper ELSE [resident EXCEPT !.held = FALSE]
    /\ UNCHANGED <<selected, primary, pin, disk, handle, restarted, read>>

Crash ==
    /\ ((pin # NoCut /\ ~restarted) \/ resident # NoKeeper \/ handle # Closed)
    /\ resident' = NoKeeper /\ handle' = Closed /\ restarted' = TRUE
    /\ UNCHANGED <<selected, primary, pin, disk, read>>

OpenCertified(visits, bytes) ==
    /\ handle.mode = "closed" /\ resident.held /\ disk.backing = "intact"
    /\ LET base == resident.cut
       IN /\ (Ancestor(base, selected) \/ (Break = "SameGenerationFork" /\ base.gen = selected.gen))
          /\ Tail(base, selected) <= MaxTail \/ Break = "OverlongTail"
          /\ (VisitCost(base, selected) <= visits /\ ByteCost(base, selected) <= bytes) \/ Break = "OverBudgetTail"
          /\ Closure(selected) \ Closure(base) \subseteq primary
          /\ handle' = [mode |-> "open", base |-> base, opened |-> selected, cut |-> selected,
                         visits |-> visits, bytes |-> bytes]
    /\ UNCHANGED <<selected, primary, pin, disk, resident, restarted, read>>

PublishLive ==
    /\ handle.mode = "open" /\ disk.backing = "intact"
    /\ selected.gen + 1 \in Generations /\ Tail(handle.base, selected) < MaxTail
    /\ selected' = Cut(selected.branch, selected.gen + 1)
    /\ primary' = primary \cup (Closure(selected') \ Closure(selected))
    /\ handle' = [handle EXCEPT !.cut = selected']
    /\ UNCHANGED <<pin, disk, resident, restarted, read>>

Serve ==
    /\ handle.mode = "open"
    /\ (disk.backing = "intact" \/ (Break = "ServeAfterWithdrawal" /\ disk.backing = "withdrawn"))
    /\ Reply(resident.cut) \in resident.objects
    /\ read' = [released |-> TRUE, backing |-> disk.backing, cold |-> resident.cold,
                primaryMissing |-> Reply(resident.cut) \notin primary, tail |-> Tail(handle.base, handle.opened)]
    /\ UNCHANGED <<selected, primary, pin, disk, resident, handle, restarted>>

Fence ==
    /\ handle.mode = "open" /\ disk.backing # "intact"
    /\ handle' = [handle EXCEPT !.mode = "fenced"]
    /\ UNCHANGED <<selected, primary, pin, disk, resident, restarted, read>>

Close ==
    /\ handle.mode # "closed" /\ handle' = Closed
    /\ resident' = IF resident.held THEN resident ELSE NoKeeper
    /\ UNCHANGED <<selected, primary, pin, disk, restarted, read>>

Next == AdvancePrimary \/ SelectSibling \/ LosePrimaryReply \/ PublishArchive \/ LoseArchiveReply
        \/ WithdrawArchive \/ SupplyDigest \/ IssueKeeper \/ ReleaseKeeper \/ Crash \/ PublishLive \/ Serve \/ Fence \/ Close
        \/ \E visits \in 2..4, bytes \in 3..7 : OpenCertified(visits, bytes)
Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ selected \in Cuts /\ primary \subseteq Objects /\ pin \in Cuts \cup {NoCut}
    /\ disk.cut \in Cuts \cup {NoCut} /\ disk.objects \subseteq Objects
    /\ disk.backing \in {"absent", "intact", "changed", "withdrawn"}
    /\ resident.cut \in Cuts \cup {NoCut} /\ resident.objects \subseteq Objects
    /\ resident.held \in BOOLEAN /\ resident.cold \in BOOLEAN /\ restarted \in BOOLEAN
    /\ handle.mode \in {"closed", "open", "fenced"}
    /\ handle.base \in Cuts \cup {NoCut} /\ handle.opened \in Cuts \cup {NoCut} /\ handle.cut \in Cuts \cup {NoCut}
    /\ handle.visits \in {0} \cup 2..4 /\ handle.bytes \in {0} \cup 3..7

CompleteKeeper == resident # NoKeeper => resident.objects = Closure(resident.cut)
ExactBranch == handle.mode # "closed" => Ancestor(handle.base, handle.cut)
TailBound == handle.mode # "closed" => Tail(handle.base, handle.cut) <= MaxTail
WorkBound == handle.mode # "closed" =>
    VisitCost(handle.base, handle.opened) <= handle.visits /\ ByteCost(handle.base, handle.opened) <= handle.bytes
ServingNeedsBacking == read.released => read.backing = "intact"

(* This deliberately false reachability claim is used only in a scratch
   coverage check for a cold, retained-only read after replaying a successor. *)
NoColdRecovery == ~(read.released /\ read.cold /\ read.primaryMissing /\ read.tail = 1)
=============================================================================
