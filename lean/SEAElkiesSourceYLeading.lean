import SEAElkiesActualFunctionFieldLift
import SEAElkiesActualYLow
import SEAElkiesActualYUnit

set_option autoImplicit false

/-! Four leading Laurent cells of the actual source ordinate in the
invariant parameter: coefficient `-3` is `-1`, and `-2,-1,0` vanish. -/
namespace Cryptopals.SEAElkiesSourceYLeading

open SEAElkiesActualFunctionFieldLift SEAElkiesActualYLow
open SEAElkiesActualYUnit SEAElkiesInvariantCurveEquation

theorem source_y_leading_four
    (p d : ℕ) [Fact (Nat.Prime p)] (a b : ZMod p)
    (n : ℕ) (low : n < 4) :
    (sourceY p d a b).coeff ((n : ℤ) - 3) =
      if n = 0 then -1 else 0 := by
  change (-(HahnSeries.single (-3) 1 *
    (invariantYUnit a b (2 * d + 1) (by omega) :
      LaurentSeries (ZMod p)))).coeff ((n : ℤ) - 3) = _
  rw [HahnSeries.coeff_neg, HahnSeries.coeff_single_mul]
  have hindex : (n : ℤ) - 3 - (-3) = n := by omega
  rw [hindex]
  simp only [one_mul]
  have hcoe :
      (invariantYUnit a b (2 * d + 1) (by omega) :
        LaurentSeries (ZMod p)).coeff (n : ℤ) =
      PowerSeries.coeff n (invariantYUnit a b (2 * d + 1) (by omega)) := by
    simp [PowerSeries.coeff_coe]
  rw [hcoe]
  by_cases h0 : n = 0
  · subst n
    simp [invariant_y_unit_constant]
  · have positive : 0 < n := by omega
    rw [invariant_y_unit_low_zero a b (2 * d + 1) n (by omega)
      positive low]
    simp [h0]

end Cryptopals.SEAElkiesSourceYLeading
