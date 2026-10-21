import Mathlib.RingTheory.LaurentSeries
import Mathlib.Tactic

set_option autoImplicit false

/-! A positive-order Laurent correction cannot change any coefficient
at exponent zero or below. -/
namespace Cryptopals.SEAVeluYPositiveCoeff

theorem positive_correction_coeff_zero
    {F : Type*} [Field F] (V : PowerSeries F) (k : ℤ)
    (low : k ≤ 0) :
    (HahnSeries.single 1 1 * (V : LaurentSeries F)).coeff k = 0 := by
  rw [HahnSeries.coeff_single_mul]
  have hnegative : k - 1 < 0 := by omega
  simp [PowerSeries.coeff_coe, hnegative]

end Cryptopals.SEAVeluYPositiveCoeff
