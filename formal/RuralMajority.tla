--------------------------- MODULE RuralMajority ---------------------------
EXTENDS Naturals, FiniteSets, TLC

\* RF-148..151/156: A1 controls every tier-1 holder except one, including
\* disks/keys (A4/A5). A3 drop/replay/injection is overapproximated by offers.
\* NOT MODELLED: A2 metadata/A3 transport/AEAD and A4/A5
\* per-holder ciphertext; this safety model makes no confidentiality claim.
\* A0 (compromised owner/tier-0 key) is excluded. No liveness is asserted.
CONSTANTS Owners, Volunteers, Data, BadContent, NoOffer, NoDecision, K, N, KeyThreshold,
          VolunteerQuorum, BrokenVolunteerQuorum
ASSUME /\ Owners # {} /\ Cardinality(Volunteers) = N /\ N >= 3
       /\ Owners \cap Volunteers = {} /\ Data # {} /\ BadContent \notin Data
       /\ K \in 1..N /\ KeyThreshold \in 1..Cardinality(Owners)
       /\ VolunteerQuorum \in 1..(N - 1)

VARIABLES honest, offers, fullCopies, zeroShares, accepted, decision, keySupport
vars == <<honest, offers, fullCopies, zeroShares, accepted, decision, keySupport>>

Kinds == {"membership", "placement", "witness", "repair", "count"}
Contents == Data \cup {BadContent}
Message == [datum : Data, bytes : Contents]
Acceptance == [message : Message, authority : SUBSET (Owners \cup Volunteers)]
Decision == [kind : Kinds, authority : SUBSET (Owners \cup Volunteers)]
Byzantine == Volunteers \ {honest}
\* NOT MODELLED: collision resistance, canonical bytes,
\* the signed tier-0 index and address algorithms. Equality is an ideal hash;
\* each symbolic datum is also its canonical content/address, never a vote.
Hash(bytes) == bytes
Index(d) == d
Matches(m) == Hash(m.bytes) = Index(m.datum)
\* NOT MODELLED: Reed-Solomon reconstruction from
\* distinct authenticated k-of-n shares, their holder placement and repair.
\* zeroShares aggregates ONLY tier-0-held shares; volunteers add extra shares.
CanReconstruct(d) == fullCopies[d] # {} \/ Cardinality(zeroShares[d]) >= K
\* NOT MODELLED: Shamir shares, custody, signatures and owner
\* device crashes; this represents KeyThreshold distinct owner share holders.
KeyHolders == Owners

Init ==
  /\ honest \in Volunteers
  /\ offers = [v \in Volunteers |-> NoOffer]
  /\ fullCopies = [d \in Data |-> Owners]
  /\ zeroShares = [d \in Data |-> {}]
  /\ accepted = {} /\ decision = NoDecision /\ keySupport = {}

HonestOffer(d) ==
  /\ offers' = [offers EXCEPT ![honest] = [datum |-> d, bytes |-> d]]
  /\ UNCHANGED <<honest, fullCopies, zeroShares, accepted, decision, keySupport>>
Withhold(v) ==
  /\ v \in Volunteers /\ offers' = [offers EXCEPT ![v] = NoOffer]
  /\ UNCHANGED <<honest, fullCopies, zeroShares, accepted, decision, keySupport>>
Lie(v, m) ==
  /\ v \in Byzantine /\ m \in Message
  /\ offers' = [offers EXCEPT ![v] = m]
  /\ UNCHANGED <<honest, fullCopies, zeroShares, accepted, decision, keySupport>>
\* NOT MODELLED: bounded channels, epochs and replay windows.
\* Any old symbolic message may reappear, even after every peer withheld it;
\* this overapproximates history rather than assuming a fresh honest response.
Replay(v, old) == Lie(v, old)
Collude(m) ==
  /\ m \in Message
  /\ offers' = [v \in Volunteers |-> IF v \in Byzantine THEN m ELSE offers[v]]
  /\ UNCHANGED <<honest, fullCopies, zeroShares, accepted, decision, keySupport>>

\* NOT MODELLED: owner crash/restart, durable migration and
\* durability_policy@1 lowering. Only the default non-lowered policy is here;
\* a trusted full copy stays until trusted shares suffice, and vice versa.
EncodeAtTierZero(d) ==
  /\ CanReconstruct(d) /\ zeroShares' = [zeroShares EXCEPT ![d] = 1..K]
  /\ UNCHANGED <<honest, offers, fullCopies, accepted, decision, keySupport>>
DropFullCopy(d, o) ==
  /\ o \in fullCopies[d]
  /\ (fullCopies[d] \ {o} # {} \/ Cardinality(zeroShares[d]) >= K)
  /\ fullCopies' = [fullCopies EXCEPT ![d] = @ \ {o}]
  /\ UNCHANGED <<honest, offers, zeroShares, accepted, decision, keySupport>>
RestoreFullCopy(d, o) ==
  /\ CanReconstruct(d) /\ fullCopies' = [fullCopies EXCEPT ![d] = @ \cup {o}]
  /\ UNCHANGED <<honest, offers, zeroShares, accepted, decision, keySupport>>
DropShares(d) ==
  /\ fullCopies[d] # {} /\ zeroShares' = [zeroShares EXCEPT ![d] = {}]
  /\ UNCHANGED <<honest, offers, fullCopies, accepted, decision, keySupport>>

\* NOT MODELLED: receipt verification and authority policies
\* for each decision kind. These transitions inspect no volunteer reports,
\* remain enabled with every offer withheld, and trust only owner roots.
OwnerDecision(kind) ==
  /\ decision' = [kind |-> kind, authority |-> Owners]
  /\ UNCHANGED <<honest, offers, fullCopies, zeroShares, accepted, keySupport>>
RecoverKey ==
  /\ Cardinality(KeyHolders) >= KeyThreshold /\ keySupport' = KeyHolders
  /\ UNCHANGED <<honest, offers, fullCopies, zeroShares, accepted, decision>>
AcceptLocal(d) ==
  /\ CanReconstruct(d)
  /\ accepted' = accepted \cup
       {[message |-> [datum |-> d, bytes |-> d], authority |-> Owners]}
  /\ UNCHANGED <<honest, offers, fullCopies, zeroShares, decision, keySupport>>
AcceptOffer(v) ==
  /\ offers[v] # NoOffer /\ Matches(offers[v])
  /\ accepted' = accepted \cup {[message |-> offers[v], authority |-> Owners]}
  /\ UNCHANGED <<honest, offers, fullCopies, zeroShares, decision, keySupport>>
\* Even matching bytes may not acquire authority from volunteer agreement.
\* Keep address checking intact so this mutant isolates NoVolunteerAuthority.
AcceptVolunteerQuorum(m) ==
  LET voters == {v \in Volunteers : offers[v] = m} IN
  /\ BrokenVolunteerQuorum /\ Matches(m)
  /\ Cardinality(voters) >= VolunteerQuorum
  /\ accepted' = accepted \cup {[message |-> m, authority |-> voters]}
  /\ UNCHANGED <<honest, offers, fullCopies, zeroShares, decision, keySupport>>

Next ==
  \/ \E d \in Data : HonestOffer(d) \/ EncodeAtTierZero(d) \/ DropShares(d) \/ AcceptLocal(d)
  \/ \E d \in Data, o \in Owners : DropFullCopy(d, o) \/ RestoreFullCopy(d, o)
  \/ \E v \in Volunteers : Withhold(v) \/ AcceptOffer(v)
  \/ \E v \in Byzantine, m \in Message : Lie(v, m) \/ Replay(v, m)
  \/ \E m \in Message : Collude(m) \/ AcceptVolunteerQuorum(m)
  \/ \E kind \in Kinds : OwnerDecision(kind)
  \/ RecoverKey
Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ honest \in Volunteers /\ offers \in [Volunteers -> Message \cup {NoOffer}]
  /\ fullCopies \in [Data -> SUBSET Owners] /\ zeroShares \in [Data -> SUBSET (1..N)]
  /\ accepted \subseteq Acceptance /\ decision \in Decision \cup {NoDecision}
  /\ keySupport \subseteq Owners \cup Volunteers
TierZeroSufficiency == \A d \in Data : CanReconstruct(d)
NoVolunteerAuthority ==
  /\ \A a \in accepted : a.authority \subseteq Owners
  /\ IF decision = NoDecision THEN TRUE ELSE decision.authority \subseteq Owners
  /\ keySupport \subseteq Owners /\ KeyHolders \subseteq Owners
IntegrityByAddress == \A a \in accepted : Matches(a.message)
=============================================================================
