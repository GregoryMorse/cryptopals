import MD4C6SourceShield55

set_option autoImplicit false

namespace Cryptopals.MD4C6HighOrdered55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

def highReady (block : Block) : Prop :=
  Cryptopals.MD4C6Bit32Correction55.c6Prepared
    (firstRoundPrefix Cryptopals.MD4.initial block 6)
    block[6] block[7] block[8]

instance (block : Block) : Decidable (highReady block) := by
  unfold highReady Cryptopals.MD4C6Bit32Correction55.c6Prepared
  infer_instance

/-- The distinct source bit-31 c6 branch has its own four prepared guards. -/
def correctHighChecked (block : Block) : Option Block :=
  if Cryptopals.MD4C6Ordered55.c6BitMet block (31#5) false then
    some block
  else if highReady block then
    some (Cryptopals.MD4C6Bit32Correction55.specialCorrection block)
  else none

def hostC6HighStep (block : Block) : Block :=
  if Cryptopals.MD4C6Ordered55.c6BitMet block (31#5) false then block
  else Cryptopals.MD4C6Bit32Correction55.specialCorrection block

theorem checked_eq_host_of_ready (block : Block)
    (ready : highReady block) :
    correctHighChecked block = some (hostC6HighStep block) := by
  by_cases met : Cryptopals.MD4C6Ordered55.c6BitMet block (31#5) false
  · simp [correctHighChecked, hostC6HighStep, met]
  · simp [correctHighChecked, hostC6HighStep, met, ready]

theorem correction_meets_high_target (block : Block)
    (ready : highReady block)
    (missing : ¬ Cryptopals.MD4C6Ordered55.c6BitMet block (31#5) false) :
    Cryptopals.MD4C6Ordered55.c6BitMet
      (Cryptopals.MD4C6Bit32Correction55.specialCorrection block)
      (31#5) false := by
  unfold Cryptopals.MD4C6Ordered55.c6BitMet at missing ⊢
  simp only [Bool.false_eq_true, ↓reduceIte] at missing ⊢
  have bad : (secondPrefix block 7)[1].getLsbD 31 =
      (secondPrefix block 6)[1].getLsbD 31 := by
    exact not_not.mp missing
  exact Cryptopals.MD4C6Bit32Correction55.special_correction_meets_c6_bit32
    block ready bad

theorem checked_accepts_ready (block : Block) (ready : highReady block) :
    ∃ final, correctHighChecked block = some final := by
  by_cases met : Cryptopals.MD4C6Ordered55.c6BitMet block (31#5) false
  · exact ⟨block, by simp [correctHighChecked, met]⟩
  · exact ⟨Cryptopals.MD4C6Bit32Correction55.specialCorrection block,
      by simp [correctHighChecked, met, ready]⟩

theorem checked_meets_high_target (block final : Block)
    (accepted : correctHighChecked block = some final) :
    Cryptopals.MD4C6Ordered55.c6BitMet final (31#5) false := by
  unfold correctHighChecked at accepted
  split_ifs at accepted with met ready
  · cases accepted; exact met
  · cases accepted; exact correction_meets_high_target block ready met

theorem checked_preserves_through_d6 (block final : Block)
    (accepted : correctHighChecked block = some final) :
    secondPrefix final 6 = secondPrefix block 6 := by
  unfold correctHighChecked at accepted
  split_ifs at accepted with met ready
  · cases accepted; rfl
  · cases accepted
    exact Cryptopals.MD4C6Bit32Correction55.special_correction_preserves_through_d6
      block ready

theorem checked_preserves_through_c5 (block final : Block)
    (accepted : correctHighChecked block = some final) :
    secondPrefix final 3 = secondPrefix block 3 := by
  unfold correctHighChecked at accepted
  split_ifs at accepted with met ready
  · cases accepted; rfl
  · cases accepted
    exact Cryptopals.MD4C6Bit32Correction55.special_correction_preserves_through_c5
      block ready

theorem checked_preserves_first_round (block final : Block)
    (accepted : correctHighChecked block = some final) :
    firstRoundPrefix Cryptopals.MD4.initial final 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  unfold correctHighChecked at accepted
  split_ifs at accepted with met ready
  · cases accepted; rfl
  · cases accepted
    exact Cryptopals.MD4C6Bit32Correction55.special_correction_preserves_first_round
      block ready

theorem checked_preserves_lower_target (block final : Block)
    (bit : BitVec 5) (equal : Bool)
    (valid : bit = 28#5 ∨ bit = 29#5)
    (accepted : correctHighChecked block = some final)
    (target : Cryptopals.MD4C6Ordered55.c6BitMet block bit equal) :
    Cryptopals.MD4C6Ordered55.c6BitMet final bit equal := by
  unfold correctHighChecked at accepted
  split_ifs at accepted with met ready
  · cases accepted; exact target
  · cases accepted
    have sameD := Cryptopals.MD4C6Bit32Correction55.special_correction_preserves_through_d6
      block ready
    have sameC (lower : Nat) (position : lower = 19 ∨ lower = 20) :=
      Cryptopals.MD4C6LowerBit55.special_correction_preserves_c6_lower
        block ready lower position
    unfold Cryptopals.MD4C6Ordered55.c6BitMet at target ⊢
    rcases valid with rfl | rfl
    · simpa only [show (28#5 : BitVec 5).toNat = 28 by decide,
        sameC 19 (Or.inl rfl), sameD] using target
    · simpa only [show (29#5 : BitVec 5).toNat = 29 by decide,
        sameC 20 (Or.inr rfl), sameD] using target

theorem ready_run_c6_high (block : Block) (ready : highReady block)
    (low : Cryptopals.MD4C6Ordered55.allC6LowTargets block) :
    ∃ final, correctHighChecked block = some final ∧
      Cryptopals.MD4C6Ordered55.c6BitMet final (31#5) false ∧
      Cryptopals.MD4C6Ordered55.allC6LowTargets final ∧
      secondPrefix final 6 = secondPrefix block 6 := by
  obtain ⟨final, accepted⟩ := checked_accepts_ready block ready
  exact ⟨final, accepted, checked_meets_high_target block final accepted,
    ⟨checked_preserves_lower_target block final (28#5) true (Or.inl rfl)
      accepted low.1,
     checked_preserves_lower_target block final (29#5) false (Or.inr rfl)
      accepted low.2⟩,
    checked_preserves_through_d6 block final accepted⟩

end Cryptopals.MD4C6HighOrdered55
