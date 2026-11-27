import GCM65CompleteComposition
import GCM65LengthDeltaBitWitness

set_option autoImplicit false

/-! The concrete affine edit is nonzero. This closes the extra predicate
checked by both Challenge 65 host solutions, independently of whether the
first packet is accepted. -/
namespace Cryptopals.GCM65AffineNonzero65

open GCMLengthExtension GCM64PackedEdit PackedAffineUnique65
open PackedAffineLength65 GCM65CompleteComposition

theorem length_target_has_one :
    lengthTarget ⟨0, by decide⟩ ⟨7, by decide⟩ = 1 := by
  change (if (GF128Bit.multiply (GF128Bit.blockToField 0x1FFFFC0)
    ((1 : GF128Bit.Word) <<< 7)).getLsbD 0 then (1 : ZMod 2) else 0) = 1
  rw [GCM65LengthDeltaBitWitness.length_delta_basis_bit]
  simp

theorem zero_tweak_has_zero_rows (output : Fin 17) (input : Fin 128) :
    packedRowMap (decode 0) output input = 0 := by
  unfold packedRowMap
  rw [decoded_exact_integer 0 (by positivity)]
  rw [manualPackedDot_eq_bit_sum]
  simp

theorem affine_tweak_nonzero : affineTweak ≠ 0 := by
  intro equal
  have equation := congrFun (congrFun affine_equations ⟨0, by decide⟩)
    ⟨7, by decide⟩
  rw [equal, zero_tweak_has_zero_rows, length_target_has_one] at equation
  exact zero_ne_one equation

end Cryptopals.GCM65AffineNonzero65
