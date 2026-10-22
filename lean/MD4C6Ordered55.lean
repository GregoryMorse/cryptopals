import MD4C6LowerBit55
import MD4D6Ordered55

set_option autoImplicit false

namespace Cryptopals.MD4C6Ordered55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

def c6BitMet (block : Block) (bit : BitVec 5) (equal : Bool) : Prop :=
  if equal then
    (secondPrefix block 7)[1].getLsbD bit.toNat =
      (secondPrefix block 6)[1].getLsbD bit.toNat
  else
    (secondPrefix block 7)[1].getLsbD bit.toNat ≠
      (secondPrefix block 6)[1].getLsbD bit.toNat

instance (block : Block) (bit : BitVec 5) (equal : Bool) :
    Decidable (c6BitMet block bit equal) := by
  unfold c6BitMet
  infer_instance

def b3Shield (block : Block) (bit : BitVec 5) : Prop :=
  (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] &&&
    ((1 : Word) <<< (bit - 2).toNat) =
      ((1 : Word) <<< (bit - 2).toNat)

instance (block : Block) (bit : BitVec 5) : Decidable (b3Shield block bit) := by
  unfold b3Shield
  infer_instance

/-- The first two source c6 branches: skip a met relation, apply the signed
    m9/m10/m11/m13 correction under its b3 shield, or reject. -/
def correctC6Checked (block : Block) (bit : BitVec 5)
    (equal : Bool) : Option Block :=
  if c6BitMet block bit equal then some block
  else if b3Shield block bit then
    some (Cryptopals.MD4C6Correction55.naitoSignedC6Candidate block
      (bit - 9))
  else none

def hostC6LowStep (block : Block) (bit : BitVec 5) (equal : Bool) : Block :=
  if c6BitMet block bit equal then block
  else Cryptopals.MD4C6Correction55.naitoSignedC6Candidate block (bit - 9)

theorem checked_eq_host_of_shield (block : Block) (bit : BitVec 5)
    (equal : Bool) (shield : b3Shield block bit) :
    correctC6Checked block bit equal =
      some (hostC6LowStep block bit equal) := by
  by_cases met : c6BitMet block bit equal
  · simp [correctC6Checked, hostC6LowStep, met]
  · simp [correctC6Checked, hostC6LowStep, met, shield]

theorem signed_candidate_meets_target (block : Block) (bit : BitVec 5)
    (equal : Bool) (valid : bit = 28#5 ∨ bit = 29#5)
    (shield : b3Shield block bit)
    (missing : ¬ c6BitMet block bit equal) :
    c6BitMet (Cryptopals.MD4C6Correction55.naitoSignedC6Candidate
      block (bit - 9)) bit equal := by
  have inputValid : bit - 9 = 19#5 ∨ bit - 9 = 20#5 := by
    rcases valid with rfl | rfl <;> decide
  have index : (bit - 9).toNat + 9 = bit.toNat := by
    rcases valid with rfl | rfl <;> decide
  have shieldInput : (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] &&&
      ((1 : Word) <<< ((bit - 9) + 7).toNat) =
        ((1 : Word) <<< ((bit - 9) + 7).toNat) := by
    rcases valid with rfl | rfl <;> exact shield
  have prior := (Cryptopals.MD4C6Correction55.naito_signed_c6_preserves_d6
    block (bit - 9) shieldInput).2.2
  unfold c6BitMet at missing ⊢
  rw [← index, Cryptopals.MD4C6SignedBit55.signed_candidate_flips_c6_bit
    block (bit - 9) inputValid shieldInput, prior]
  cases current : (secondPrefix block 7)[1].getLsbD bit.toNat <;>
    cases reference : (secondPrefix block 6)[1].getLsbD bit.toNat <;>
    cases equal <;> simp_all

theorem checked_meets_target (block final : Block) (bit : BitVec 5)
    (equal : Bool) (valid : bit = 28#5 ∨ bit = 29#5)
    (accepted : correctC6Checked block bit equal = some final) :
    c6BitMet final bit equal := by
  unfold correctC6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted; exact met
  · cases accepted
    exact signed_candidate_meets_target block bit equal valid shield met

theorem checked_accepts_shielded (block : Block) (bit : BitVec 5)
    (equal : Bool) (shield : b3Shield block bit) :
    ∃ final, correctC6Checked block bit equal = some final := by
  by_cases met : c6BitMet block bit equal
  · exact ⟨block, by simp [correctC6Checked, met]⟩
  · exact ⟨Cryptopals.MD4C6Correction55.naitoSignedC6Candidate
      block (bit - 9), by simp [correctC6Checked, met, shield]⟩

theorem checked_preserves_through_d6 (block final : Block) (bit : BitVec 5)
    (equal : Bool) (valid : bit = 28#5 ∨ bit = 29#5)
    (accepted : correctC6Checked block bit equal = some final) :
    secondPrefix final 6 = secondPrefix block 6 := by
  unfold correctC6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted; rfl
  · cases accepted
    have shieldInput : (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] &&&
        ((1 : Word) <<< ((bit - 9) + 7).toNat) =
          ((1 : Word) <<< ((bit - 9) + 7).toNat) := by
      rcases valid with rfl | rfl <;> exact shield
    exact (Cryptopals.MD4C6Correction55.naito_signed_c6_preserves_d6
      block (bit - 9) shieldInput).2.2

theorem checked_preserves_through_c5 (block final : Block) (bit : BitVec 5)
    (equal : Bool) (valid : bit = 28#5 ∨ bit = 29#5)
    (accepted : correctC6Checked block bit equal = some final) :
    secondPrefix final 3 = secondPrefix block 3 := by
  unfold correctC6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted; rfl
  · cases accepted
    have shieldInput : (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] &&&
        ((1 : Word) <<< ((bit - 9) + 7).toNat) =
          ((1 : Word) <<< ((bit - 9) + 7).toNat) := by
      rcases valid with rfl | rfl <;> exact shield
    exact Cryptopals.MD4C6Correction55.naito_signed_c6_preserves_c5
      block (bit - 9) shieldInput

theorem checked_preserves_first_round (block final : Block) (bit : BitVec 5)
    (equal : Bool) (valid : bit = 28#5 ∨ bit = 29#5)
    (accepted : correctC6Checked block bit equal = some final) :
    firstRoundPrefix Cryptopals.MD4.initial final 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  unfold correctC6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted; rfl
  · cases accepted
    have shieldInput : (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] &&&
        ((1 : Word) <<< ((bit - 9) + 7).toNat) =
          ((1 : Word) <<< ((bit - 9) + 7).toNat) := by
      rcases valid with rfl | rfl <;> exact shield
    exact (Cryptopals.MD4C6Correction55.naito_signed_c6_preserves_d6
      block (bit - 9) shieldInput).2.1

theorem checked_preserves_b3 (block final : Block) (bit : BitVec 5)
    (equal : Bool)
    (accepted : correctC6Checked block bit equal = some final) :
    (firstRoundPrefix Cryptopals.MD4.initial final 12)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] := by
  unfold correctC6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted; rfl
  · cases accepted
    simpa [Cryptopals.MD4C6Correction55.naitoSignedC6Candidate,
      Cryptopals.MD4C6Correction55.repairM9ForC6] using
      (Cryptopals.MD4SkippedRepair55.restores_second block
        ⟨9, by decide⟩
        (Cryptopals.MD4C6Correction55.signedM9 block (bit - 9)))

theorem checked_preserves_later_shield (block final : Block)
    (bit later : BitVec 5) (equal : Bool)
    (shield : b3Shield block later)
    (accepted : correctC6Checked block bit equal = some final) :
    b3Shield final later := by
  unfold b3Shield at shield ⊢
  rw [checked_preserves_b3 block final bit equal accepted]
  exact shield

theorem checked29_preserves_bit28 (block final : Block) (equal : Bool)
    (accepted : correctC6Checked block (29#5) equal = some final) :
    (secondPrefix final 7)[1].getLsbD 28 =
      (secondPrefix block 7)[1].getLsbD 28 := by
  unfold correctC6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted; rfl
  · cases accepted
    exact Cryptopals.MD4C6LowerBit55.signed_candidate20_preserves_bit28
      block shield


end Cryptopals.MD4C6Ordered55
