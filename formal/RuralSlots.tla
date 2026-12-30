---------------------------- MODULE RuralSlots -----------------------------
EXTENDS Naturals, FiniteSets, TLC

\* FORMAT-2.1 section 3: one serialized writer, two independent files.
\* A checksum-valid slot abstracts the entire identity-checked envelope and
\* its already-durable referenced payload; no checksum collision is modelled.
\* Generation zero is the initialized empty cell, not a production byte layout.
\* B is absent until its first overwrite. Creation/name durability is included
\* in Fdatasync (the implementation also syncs the parent directory).
CONSTANTS Payloads, EmptyPayload, Absent, Corrupt, MaxGeneration,
          BrokenCurrent, BrokenEarlyAck
ASSUME /\ Payloads # {} /\ EmptyPayload \notin Payloads
       /\ MaxGeneration > 1

VARIABLES disk, cache, phase, pending, target, memory, acked, written, lastWritten
vars == <<disk, cache, phase, pending, target, memory, acked, written, lastWritten>>

Files == {"A", "B"}
Slot == [status : {"valid", "torn"}, generation : 0..MaxGeneration,
         payload : Payloads \cup {EmptyPayload}]
Empty == [status |-> "valid", generation |-> 0, payload |-> EmptyPayload]
InitialSlots == [f \in Files |-> IF f = "A" THEN Empty ELSE Absent]
Valid(s) == IF s \in Slot THEN s.status = "valid" ELSE FALSE
Other(f) == IF f = "A" THEN "B" ELSE "A"
ValidFiles(image) == {f \in Files : Valid(image[f])}
\* Both invalid, or equal valid generations, refuse rather than guess.
Current(image) ==
  IF ValidFiles(image) = {} THEN Corrupt
  ELSE IF ValidFiles(image) = Files /\
          image["A"].generation = image["B"].generation THEN Corrupt
  ELSE CHOOSE f \in ValidFiles(image) :
         \A g \in ValidFiles(image) : image[f].generation >= image[g].generation
Load(image) == IF Current(image) = Corrupt THEN Corrupt ELSE image[Current(image)]
Torn(s) == [s EXCEPT !.status = "torn"]

Init ==
  /\ disk = InitialSlots /\ cache = InitialSlots
  /\ phase = "idle" /\ pending = Empty /\ target = "B" /\ memory = Empty
  /\ acked = {} /\ written = {Empty} /\ lastWritten = 0

ReadBoth(p) ==
  /\ phase = "idle" /\ Current(cache) # Corrupt
  /\ Load(cache).generation < MaxGeneration
  /\ pending' = [status |-> "valid", generation |-> Load(cache).generation + 1,
                  payload |-> p]
  /\ target' = IF BrokenCurrent THEN Current(cache) ELSE Other(Current(cache))
  /\ phase' = "read"
  /\ UNCHANGED <<disk, cache, memory, acked, written, lastWritten>>

\* Full-length positional overwrite, without truncating the target. The torn
\* stage represents every checksum-invalid partial prefix, not specific bytes.
StartOverwrite ==
  /\ phase = "read" /\ cache' = [cache EXCEPT ![target] = Torn(pending)]
  /\ phase' = "torn"
  /\ UNCHANGED <<disk, pending, target, memory, acked, written, lastWritten>>
FinishOverwrite ==
  /\ phase = "torn" /\ cache' = [cache EXCEPT ![target] = pending]
  /\ written' = written \cup {pending}
  /\ lastWritten' = IF pending.generation > lastWritten
                     THEN pending.generation ELSE lastWritten
  /\ phase' = "written"
  /\ UNCHANGED <<disk, pending, target, memory, acked>>

\* Before the durability barrier the device may retain the old slot, persist
\* only a torn prefix, or persist the whole completed overwrite. Background
\* writeback and a power cut can each expose these choices; the OTHER file
\* cannot be damaged by this overwrite. No later media corruption is assumed.
Unsynced == phase \in {"torn", "written", "earlyAck"}
Images == IF Unsynced THEN {disk[target], Torn(pending), cache[target]}
          ELSE {disk[target]}
Writeback(s) ==
  /\ Unsynced /\ s \in Images /\ disk' = [disk EXCEPT ![target] = s]
  /\ UNCHANGED <<cache, phase, pending, target, memory, acked, written, lastWritten>>
Fdatasync ==
  /\ phase \in {"written", "earlyAck"} /\ disk' = cache
  /\ phase' = "synced"
  /\ UNCHANGED <<cache, pending, target, memory, acked, written, lastWritten>>
Publish ==
  /\ phase = "synced" /\ memory' = pending /\ phase' = "published"
  /\ UNCHANGED <<disk, cache, pending, target, acked, written, lastWritten>>
Ack ==
  /\ phase = "published" /\ acked' = acked \cup {pending} /\ phase' = "idle"
  /\ UNCHANGED <<disk, cache, pending, target, memory, written, lastWritten>>
EarlyAck ==
  /\ BrokenEarlyAck /\ phase = "written"
  /\ acked' = acked \cup {pending} /\ phase' = "earlyAck"
  /\ UNCHANGED <<disk, cache, pending, target, memory, written, lastWritten>>

\* Crashes are enabled before/after EVERY writer step, including idle and
\* recovery. Ghost acknowledgement/write history survives only for checking.
Crash(s) ==
  /\ phase # "down" /\ s \in Images
  /\ disk' = [disk EXCEPT ![target] = s] /\ cache' = disk'
  /\ phase' = "down" /\ memory' = Absent
  /\ UNCHANGED <<pending, target, acked, written, lastWritten>>
Recover ==
  /\ phase = "down" /\ Load(disk) # Corrupt
  /\ cache' = disk /\ memory' = Load(disk) /\ phase' = "idle"
  /\ UNCHANGED <<disk, pending, target, acked, written, lastWritten>>

Next ==
  \/ \E p \in Payloads : ReadBoth(p)
  \/ StartOverwrite \/ FinishOverwrite \/ Fdatasync \/ Publish \/ Ack \/ EarlyAck
  \/ \E s \in Images : Writeback(s) \/ Crash(s)
  \/ Recover
Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ disk \in [Files -> Slot \cup {Absent}]
  /\ cache \in [Files -> Slot \cup {Absent}]
  /\ phase \in {"idle", "read", "torn", "written", "earlyAck", "synced", "published", "down"}
  /\ pending \in Slot /\ target \in Files /\ memory \in Slot \cup {Absent}
  /\ acked \subseteq Slot /\ written \subseteq Slot
  /\ lastWritten \in 0..MaxGeneration
\* Check the loader's result even before a crash: the stronger inductive law
\* guarantees every future cut. A newer complete UNACKNOWLEDGED slot is legal;
\* at an acknowledged generation the entire acknowledged payload must match.
AckedIsRecoverable ==
  \A a \in acked :
    IF Load(disk) = Corrupt THEN FALSE
    ELSE /\ Load(disk).generation >= a.generation
         /\ (Load(disk).generation = a.generation => Load(disk) = a)
NeverTornRead ==
  /\ \A image \in {disk, cache} :
       Load(image) = Corrupt \/
         (Valid(Load(image)) /\ \E f \in Files : image[f] = Load(image))
  /\ memory = Absent \/ Valid(memory)
AtMostOneStep ==
  /\ \A image \in {disk, cache} :
       IF Load(image) = Corrupt THEN TRUE
       ELSE Load(image).generation <= lastWritten /\ Load(image) \in written
  /\ memory = Absent \/ memory \in written
FreshCellValid ==
  /\ Load(InitialSlots) = Empty
  /\ \A image \in {disk, cache} :
       (image["A"] = Empty /\ image["B"] = Absent) => Load(image) = Empty
=============================================================================
