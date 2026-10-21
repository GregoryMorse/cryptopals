import Mathlib.Tactic

set_option autoImplicit false

/-! The paired Vélu y-correction has a positive Laurent order in the
source curve's normalized local coordinate. -/
namespace Cryptopals.SEAVeluYLocalRegular

theorem paired_y_correction_factor
    {F : Type*} [Field F] (z B C u g h : F)
    (z_nonzero : z ≠ 0) :
    let X := z⁻¹ ^ 2 * B
    let Y := -(z⁻¹ ^ 3 * C)
    Y * (-g / (X - u) ^ 2 - h / (X - u) ^ 3) =
      z * (g * C / (B - u * z ^ 2) ^ 2 +
        z ^ 2 * h * C / (B - u * z ^ 2) ^ 3) := by
  dsimp only
  have denominator : z⁻¹ ^ 2 * B - u =
      (B - u * z ^ 2) / z ^ 2 := by
    field_simp [z_nonzero]
  rw [denominator]
  field_simp [z_nonzero]
  ring

end Cryptopals.SEAVeluYLocalRegular
