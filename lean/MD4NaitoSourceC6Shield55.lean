import MD4NaitoSourceD6Shield55
import Mathlib.Data.LawfulXor.Basic

set_option autoImplicit false

namespace Cryptopals.MD4NaitoSourceShield55

private theorem masked_xor_zero_eq (left right delta mask : BitVec 32)
    (difference : left ^^^ right = delta)
    (disjoint : mask &&& delta = 0) :
    mask &&& left = mask &&& right := by
  have projected := congrArg (fun word : BitVec 32 => mask &&& word)
    difference
  rw [Cryptopals.MD4NaitoThird55.mask_and_xor_distrib,
    disjoint] at projected
  exact xor_eq_zero_iff.mp projected

theorem c6_low_signed_preserves_free_shields (block : Block)
    (bit : BitVec 5) (valid : bit = 28#5 ∨ bit = 29#5)
    (shield : Cryptopals.MD4C6Ordered55.b3Shield block bit)
    (shields : freeShields block) :
    freeShields
      (Cryptopals.MD4C6Correction55.naitoSignedC6Candidate
        block (bit - 9)) := by
  let candidate :=
    Cryptopals.MD4C6Correction55.naitoSignedC6Candidate block (bit - 9)
  have inputShield :
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 12)[1] &&&
        ((1 : BitVec 32) <<< ((bit - 9) + 7).toNat) =
          ((1 : BitVec 32) <<< ((bit - 9) + 7).toNat) := by
    rcases valid with rfl | rfl <;> exact shield
  have same (step : Nat) (bounds : 10 ≤ step ∧ step < 16) :
      Cryptopals.MD4Path55.stepWord candidate step =
        Cryptopals.MD4Path55.stepWord block step :=
    Cryptopals.MD4PathBridge55.c6_low_signed_preserves_other_first_round_step
      block (bit - 9) inputShield step (Or.inr bounds)
  have difference :
      Cryptopals.MD4Path55.stepWord candidate 9 ^^^
        Cryptopals.MD4Path55.stepWord block 9 =
        ((1 : BitVec 32) <<< ((bit - 9) + 7).toNat) := by
    rw [Cryptopals.MD4PathBridge55.path_step_is_first_round _ 9
      (by decide),
      Cryptopals.MD4PathBridge55.path_step_is_first_round _ 9
        (by decide)]
    exact Cryptopals.MD4C6Correction55.signed_repair_d3_difference
      block (bit - 9)
  have disjoint : Cryptopals.MD4NaitoThird55.freeB3Mask &&&
      ((1 : BitVec 32) <<< ((bit - 9) + 7).toNat) = 0 := by
    rcases valid with rfl | rfl <;> decide
  have masked9 := masked_xor_zero_eq _ _ _ _ difference disjoint
  apply (free_shields_iff_output_shields _).2
  have prior := (free_shields_iff_output_shields block).1 shields
  unfold freeOutputShields at prior ⊢
  dsimp only at prior ⊢
  rw [masked9, same 10 (by decide), same 12 (by decide),
    same 13 (by decide)]
  exact prior

theorem c6_low_checked_preserves_free_shields (block final : Block)
    (bit : BitVec 5) (equal : Bool)
    (valid : bit = 28#5 ∨ bit = 29#5)
    (accepted : Cryptopals.MD4C6Ordered55.correctC6Checked
      block bit equal = some final)
    (shields : freeShields block) : freeShields final := by
  unfold Cryptopals.MD4C6Ordered55.correctC6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted
    exact shields
  · cases accepted
    exact c6_low_signed_preserves_free_shields block bit valid shield shields

end Cryptopals.MD4NaitoSourceShield55
