/-!
RU-08 accounting for one signed declaration and local identity, following
`service/pipe_meter.zig`. `used` counts all bytes authorized by successful
spends, including uses lost before transmission. `available` sums every
live allowance. An operation's `held` is only its own share of that sum.
The model assumes serialized durable reservations and no copied allowance.
Restart retains the independently certified reservation and discards all
live allowances. These proofs establish accounting, not filesystem or CAS
durability and not byte-level refinement of Zig.
-/
namespace RuralPipeMeter

structure Meter where
  used : Nat
  available : Nat
  reserved : Nat

def Conserved (limit : Nat) (m : Meter) : Prop :=
  m.used + m.available ≤ m.reserved ∧ m.reserved ≤ limit

def remaining (limit : Nat) (m : Meter) : Nat := limit - m.reserved

def refillAmount (limit : Nat) (m : Meter) (block held bytes : Nat) : Nat :=
  min (remaining limit m) (max block (bytes - held))

def commit (m : Meter) (extra : Nat) : Meter :=
  { m with reserved := m.reserved + extra }

def spend (m : Meter) (bytes : Nat) : Meter :=
  { m with used := m.used + bytes, available := m.available - bytes }

def refill (m : Meter) (extra held bytes : Nat) : Meter :=
  { commit m extra with
    used := m.used + bytes
    available := (m.available - held) + (extra - (bytes - held)) }

def forfeit (m : Meter) (held : Nat) : Meter :=
  { m with available := m.available - held }

def restart (m : Meter) : Meter := forfeit m m.available

theorem genesisConserved (limit : Nat) : Conserved limit ⟨0, 0, 0⟩ := by
  exact ⟨Nat.le_refl _, Nat.zero_le _⟩

theorem refillFitsAndCovers (fits : bytes - held ≤ remaining limit m) :
    bytes - held ≤ refillAmount limit m block held bytes ∧
      refillAmount limit m block held bytes ≤ remaining limit m := by
  exact ⟨Nat.le_min.mpr ⟨fits, Nat.le_max_right _ _⟩, Nat.min_le_left _ _⟩

theorem commitConserved (valid : Conserved limit m) (fits : extra ≤ remaining limit m) :
    Conserved limit (commit m extra) := by
  refine ⟨Nat.le_trans valid.1 (Nat.le_add_right _ _), ?_⟩
  calc
    m.reserved + extra ≤ m.reserved + (limit - m.reserved) := Nat.add_le_add_left fits _
    _ = limit := Nat.add_sub_of_le valid.2

theorem spendConserved (valid : Conserved limit m) (fits : bytes ≤ m.available) :
    Conserved limit (spend m bytes) ∧
      (spend m bytes).used + (spend m bytes).available = m.used + m.available := by
  have total : (spend m bytes).used + (spend m bytes).available = m.used + m.available := by
    exact (Nat.add_assoc _ _ _).trans (congrArg (m.used + ·) (Nat.add_sub_of_le fits))
  exact ⟨⟨by rw [total]; exact valid.1, valid.2⟩, total⟩

theorem refillConserved (valid : Conserved limit m) (owned : held ≤ m.available)
    (short : held < bytes) (fits : bytes - held ≤ remaining limit m) :
    let extra := refillAmount limit m block held bytes
    let next := refill m extra held bytes
    Conserved limit next ∧ next.used + next.available = m.used + m.available + extra := by
  let extra := refillAmount limit m block held bytes
  let shortfall := bytes - held
  have ⟨covers, room⟩ := refillFitsAndCovers (block := block) fits
  have total : (refill m extra held bytes).used + (refill m extra held bytes).available =
      m.used + m.available + extra := calc
    (m.used + bytes) + ((m.available - held) + (extra - shortfall)) =
        (m.used + (held + shortfall)) + ((m.available - held) + (extra - shortfall)) :=
      congrArg (fun n => (m.used + n) + ((m.available - held) + (extra - shortfall)))
        (Nat.add_sub_of_le (Nat.le_of_lt short)).symm
    _ = m.used + (held + (m.available - held)) + (shortfall + (extra - shortfall)) := by ac_rfl
    _ = m.used + m.available + extra := by rw [Nat.add_sub_of_le owned, Nat.add_sub_of_le covers]
  exact ⟨⟨by rw [total]; exact Nat.add_le_add_right valid.1 extra, (commitConserved valid room).2⟩, total⟩

theorem forfeitConserved (valid : Conserved limit m) (held : Nat) :
    Conserved limit (forfeit m held) := by
  exact ⟨Nat.le_trans (Nat.add_le_add_left (Nat.sub_le _ _) _) valid.1, valid.2⟩

/-- A lost reply can leave a committed reservation charged. The caller gains
no available credit and forfeits its prior share. -/
def loseReply (m : Meter) (held extra : Nat) (committed : Bool) : Meter :=
  forfeit (if committed then commit m extra else m) held

theorem lostReplyConserved (valid : Conserved limit m) (fits : extra ≤ remaining limit m)
    (committed : Bool) (held : Nat) : Conserved limit (loseReply m held extra committed) := by
  cases committed
  · exact forfeitConserved valid held
  · exact forfeitConserved (commitConserved valid fits) held

theorem restartAfterLostCommit (held extra : Nat) :
    let recovered := restart (loseReply m held extra true)
    recovered.used = m.used ∧ recovered.available = 0 ∧
      recovered.reserved = m.reserved + extra := by
  simp [restart, loseReply, forfeit, commit]

/-- A proved step authorizes a local spend only after a fresh decision.
Losing before commit and seeing a historical receipt both forfeit capacity
without another durable charge. Losing after commit keeps the new charge. -/
inductive Step (limit : Nat) : Meter → Meter → Prop
  | spend (owned : held ≤ m.available) (fits : bytes ≤ held) :
      Step limit m (RuralPipeMeter.spend m bytes)
  | refill (owned : held ≤ m.available) (short : held < bytes)
      (fits : bytes - held ≤ remaining limit m) :
      Step limit m (RuralPipeMeter.refill m (refillAmount limit m block held bytes) held bytes)
  | forfeit (owned : held ≤ m.available) : Step limit m (RuralPipeMeter.forfeit m held)
  | lost (owned : held ≤ m.available) (short : held < bytes)
      (fits : bytes - held ≤ remaining limit m) (committed : Bool) :
      Step limit m (loseReply m held (refillAmount limit m block held bytes) committed)
  | restart : Step limit m (RuralPipeMeter.restart m)

theorem stepConserved (step : Step limit before after) (valid : Conserved limit before) :
    Conserved limit after := by
  cases step with
  | spend owned fits => exact (spendConserved valid (Nat.le_trans fits owned)).1
  | refill owned short fits => exact (refillConserved valid owned short fits).1
  | forfeit _ => exact forfeitConserved valid _
  | lost _ _ fits committed => exact lostReplyConserved valid (refillFitsAndCovers fits).2 committed _
  | restart => exact forfeitConserved valid _

inductive Reachable (limit : Nat) : Meter → Prop
  | genesis : Reachable limit ⟨0, 0, 0⟩
  | next : Reachable limit before → Step limit before after → Reachable limit after

theorem reachableConserved (history : Reachable limit m) : Conserved limit m := by
  induction history with
  | genesis => exact genesisConserved limit
  | next _ step valid => exact stepConserved step valid

end RuralPipeMeter
