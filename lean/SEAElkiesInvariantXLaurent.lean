import SEAElkiesInvariantXUnit
import SEAElkiesRawLaurentCurve

set_option autoImplicit false

/-! The normalized invariant-parameter x-unit is exactly the pole-cleared
reparameterized Laurent x-coordinate. This is the geometric candidate for
the host's `wpUnit`; equality to that host recurrence remains to prove. -/
namespace Cryptopals.SEAElkiesInvariantXLaurent

open SEAElkiesInvariantXUnit SEAElkiesFiniteInvariantParameter
open SEAElkiesRawFormalEquation SEAElkiesRawLaurentCurve

theorem coe_inverse_unit
    {F : Type*} [Field F] (V : PowerSeries F)
    (h : PowerSeries.constantCoeff V ≠ 0) :
    ((V⁻¹ : PowerSeries F) : LaurentSeries F) =
      (V : LaurentSeries F)⁻¹ := by
  have hmul := congrArg (fun q : PowerSeries F => (q : LaurentSeries F))
    (PowerSeries.mul_inv_cancel V h)
  simp only [PowerSeries.coe_mul, PowerSeries.coe_one] at hmul
  exact eq_inv_of_mul_eq_one_right hmul

theorem actual_invariant_x_laurent_unit
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (positive : 1 ≤ limit) :
    let Q := inverseFiniteParameter a b limit positive
    let W := PowerSeries.subst Q (shortFormalCurve a b).formalU
    1 / ((Q : LaurentSeries F) ^ 2 * (W : LaurentSeries F)) =
      (rawS F ^ 2)⁻¹ *
        (invariantXUnit a b limit positive : LaurentSeries F) := by
  dsimp only
  let Q := inverseFiniteParameter a b limit positive
  let V := parameterUnit a b limit positive
  let W := PowerSeries.subst Q (shortFormalCurve a b).formalU
  have hQ := inverse_parameter_eq_X_mul_unit a b limit positive
  have hQc : (Q : LaurentSeries F) = rawS F * (V : LaurentSeries F) := by
    have mapped := congrArg
      (fun q : PowerSeries F => (q : LaurentSeries F)) hQ
    simpa [rawS, V, PowerSeries.coe_mul, PowerSeries.coe_X] using mapped
  have hv : PowerSeries.constantCoeff V ≠ 0 := by
    rw [parameter_unit_constant a b limit positive]
    exact one_ne_zero
  have hq0 : PowerSeries.constantCoeff Q = 0 := by
    simp [Q, inverseFiniteParameter]
  have hw : PowerSeries.constantCoeff W ≠ 0 := by
    dsimp [W]
    rw [PowerSeries.constantCoeff_eq]
    have h := PowerSeries.constantCoeff_subst_of_constantCoeff_zero
      hq0 (shortFormalCurve a b).formalU
    rw [h]
    simp
  rw [hQc]
  change 1 / ((rawS F * (V : LaurentSeries F)) ^ 2 *
      (W : LaurentSeries F)) = (rawS F ^ 2)⁻¹ *
        (((V⁻¹ ^ 2 * W⁻¹ : PowerSeries F)) : LaurentSeries F)
  simp only [PowerSeries.coe_mul, PowerSeries.coe_pow]
  rw [coe_inverse_unit V hv, coe_inverse_unit W hw]
  simp [div_eq_mul_inv, mul_inv_rev]
  ring

end Cryptopals.SEAElkiesInvariantXLaurent
