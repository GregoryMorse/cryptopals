import SEAElkiesInvariantCurveEquation

set_option autoImplicit false

/-! The actual invariant-parameter ordinate has normalized leading unit. -/
namespace Cryptopals.SEAElkiesActualYUnit

open SEAElkiesInvariantCurveEquation SEAElkiesFiniteInvariantParameter
open SEAElkiesInvariantXUnit SEAElkiesRawFormalEquation

theorem invariant_y_unit_constant
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (positive : 1 ≤ limit) :
    PowerSeries.constantCoeff (invariantYUnit a b limit positive) = 1 := by
  let Q := inverseFiniteParameter a b limit positive
  have hQ0 : PowerSeries.constantCoeff Q = 0 := by
    simp [Q, inverseFiniteParameter]
  have hU0 : PowerSeries.constantCoeff
      (PowerSeries.subst Q (shortFormalCurve a b).formalU) = 1 := by
    rw [PowerSeries.constantCoeff_eq]
    simpa using (PowerSeries.constantCoeff_subst_of_constantCoeff_zero
      hQ0 (shortFormalCurve a b).formalU)
  change PowerSeries.constantCoeff
    ((parameterUnit a b limit positive)⁻¹ ^ 3 *
      (PowerSeries.subst Q (shortFormalCurve a b).formalU)⁻¹) = 1
  simp [parameter_unit_constant a b limit positive, hU0]

end Cryptopals.SEAElkiesActualYUnit
