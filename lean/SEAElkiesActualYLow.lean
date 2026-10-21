import SEAElkiesLowOrder
import SEAElkiesInvariantCurveEquation

set_option autoImplicit false

/-! The actual short-curve invariant ordinate has no local terms of
degrees one through three after its leading unit. -/
namespace Cryptopals.SEAElkiesActualYLow

open SEAElkiesLowOrder SEAElkiesInvariantXUnit
open SEAElkiesFiniteInvariantParameter SEAElkiesRawFormalEquation
open SEAElkiesInvariantCurveEquation

theorem invariant_y_unit_close
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (positive : 1 ≤ limit) :
    (4 : ℕ∞) ≤ PowerSeries.order
      (invariantYUnit a b limit positive - 1) := by
  let Q := inverseFiniteParameter a b limit positive
  let V := parameterUnit a b limit positive
  let W := PowerSeries.subst Q (shortFormalCurve a b).formalU
  have hv0 : PowerSeries.constantCoeff V = 1 :=
    parameter_unit_constant a b limit positive
  have hq0 : PowerSeries.constantCoeff Q = 0 := by
    simp [Q, inverseFiniteParameter]
  have hw0 : PowerSeries.constantCoeff W = 1 := by
    dsimp [W]
    rw [PowerSeries.constantCoeff_eq]
    rw [PowerSeries.constantCoeff_subst_of_constantCoeff_zero hq0]
    simp
  have hv : (4 : ℕ∞) ≤ PowerSeries.order (V⁻¹ - 1) :=
    inverse_preserves_close V hv0 (parameter_unit_close a b limit positive)
  have hw : (4 : ℕ∞) ≤ PowerSeries.order (W⁻¹ - 1) :=
    inverse_preserves_close W hw0 (reparameterized_unit_close a b limit positive)
  have hvv := mul_preserves_close V⁻¹ V⁻¹ hv hv
  have hvvv := mul_preserves_close (V⁻¹ * V⁻¹) V⁻¹ hvv hv
  have hpow : (4 : ℕ∞) ≤ PowerSeries.order ((V⁻¹) ^ 3 - 1) := by
    rw [show (V⁻¹) ^ 3 = (V⁻¹ * V⁻¹) * V⁻¹ by ring]
    exact hvvv
  have h := mul_preserves_close ((V⁻¹) ^ 3) W⁻¹ hpow hw
  simpa only [invariantYUnit] using h

theorem invariant_y_unit_low_zero
    {F : Type*} [Field F] (a b : F) (limit n : ℕ)
    (positive : 1 ≤ limit) (n_positive : 0 < n) (low : n < 4) :
    PowerSeries.coeff n (invariantYUnit a b limit positive) = 0 := by
  have h := (PowerSeries.nat_le_order_iff.mp
    (invariant_y_unit_close a b limit positive)) n low
  rw [map_sub] at h
  have h1 : PowerSeries.coeff n (1 : PowerSeries F) = 0 := by
    simp [Nat.ne_of_gt n_positive]
  simpa only [h1, sub_zero] using h

end Cryptopals.SEAElkiesActualYLow
