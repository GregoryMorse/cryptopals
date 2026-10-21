import SEAElkiesInvariantXUnit
import SEAElkiesRawFormalEquation
import SEAElkiesInvariantXLaurent

set_option autoImplicit false

/-! Transport the actual short-curve equation through the finite invariant
parameter. This is the algebraic half of the Weierstrass recurrence bridge. -/
namespace Cryptopals.SEAElkiesInvariantCurveEquation

open SEAElkiesInvariantXUnit SEAElkiesFiniteInvariantParameter
open SEAElkiesInvariantXLaurent
open SEAElkiesRawFormalEquation
open SEAElkiesRawLaurentCurve

noncomputable def invariantYUnit
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (positive : 1 ≤ limit) : PowerSeries F :=
  let Q := inverseFiniteParameter a b limit positive
  (parameterUnit a b limit positive)⁻¹ ^ 3 *
    (PowerSeries.subst Q (shortFormalCurve a b).formalU)⁻¹

theorem substituted_raw_equation
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (positive : 1 ≤ limit) :
    let Q := inverseFiniteParameter a b limit positive
    let W := PowerSeries.subst Q (shortFormalCurve a b).formalU
    W = 1 + PowerSeries.C a * Q ^ 4 * W ^ 2 +
      PowerSeries.C b * Q ^ 6 * W ^ 3 := by
  dsimp only
  let Q := inverseFiniteParameter a b limit positive
  have hq0 : PowerSeries.constantCoeff Q = 0 := by
    simp [Q, inverseFiniteParameter]
  have hq : PowerSeries.HasSubst Q :=
    PowerSeries.HasSubst.of_constantCoeff_zero' hq0
  have raw := short_formal_u_equation a b
  dsimp only at raw
  have mapped := congrArg (PowerSeries.subst Q) raw
  simp only [PowerSeries.subst_add hq, PowerSeries.subst_mul hq,
    PowerSeries.subst_pow hq, PowerSeries.subst_C,
    PowerSeries.subst_X (R := F) (S := F) (a := Q) hq] at mapped
  have hOne : PowerSeries.subst Q (1 : PowerSeries F) = 1 := by
    simpa only [map_one] using (PowerSeries.subst_C (a := Q) (1 : F))
  rw [hOne] at mapped
  simpa only [Q, PowerSeries.C_apply] using mapped

theorem normalized_curve_units
    {F : Type*} [Field F] (a b z V W : F)
    (hV : V ≠ 0) (hW : W ≠ 0)
    (equation : W = 1 + a * (z * V) ^ 4 * W ^ 2 +
      b * (z * V) ^ 6 * W ^ 3) :
    (V⁻¹ ^ 3 * W⁻¹) ^ 2 =
      (V⁻¹ ^ 2 * W⁻¹) ^ 3 +
        a * z ^ 4 * (V⁻¹ ^ 2 * W⁻¹) + b * z ^ 6 := by
  field_simp [hV, hW]
  linear_combination equation

theorem actual_invariant_curve_units
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (positive : 1 ≤ limit) :
    let Q := inverseFiniteParameter a b limit positive
    let V : LaurentSeries F := (parameterUnit a b limit positive : LaurentSeries F)
    let W : LaurentSeries F :=
      (PowerSeries.subst Q (shortFormalCurve a b).formalU : LaurentSeries F)
    (V⁻¹ ^ 3 * W⁻¹) ^ 2 =
      (V⁻¹ ^ 2 * W⁻¹) ^ 3 +
        HahnSeries.C a * rawS F ^ 4 * (V⁻¹ ^ 2 * W⁻¹) +
        HahnSeries.C b * rawS F ^ 6 := by
  dsimp only
  let Q := inverseFiniteParameter a b limit positive
  let V : LaurentSeries F := (parameterUnit a b limit positive : LaurentSeries F)
  let W : LaurentSeries F :=
    (PowerSeries.subst Q (shortFormalCurve a b).formalU : LaurentSeries F)
  have hq := inverse_parameter_eq_X_mul_unit a b limit positive
  have hqc : (Q : LaurentSeries F) = rawS F * V := by
    have mapped := congrArg
      (fun q : PowerSeries F => (q : LaurentSeries F)) hq
    simpa [rawS, V, PowerSeries.coe_mul, PowerSeries.coe_X] using mapped
  have hv0 : PowerSeries.constantCoeff
      (parameterUnit a b limit positive) = 1 :=
    parameter_unit_constant a b limit positive
  have hv : V ≠ 0 := by
    intro hz
    have hc := congrArg (fun q : LaurentSeries F => q.coeff 0) hz
    simp [V, PowerSeries.coeff_coe, hv0] at hc
  have hq0 : PowerSeries.constantCoeff Q = 0 := by
    simp [Q, inverseFiniteParameter]
  have hw0 : PowerSeries.constantCoeff
      (PowerSeries.subst Q (shortFormalCurve a b).formalU) = 1 := by
    rw [PowerSeries.constantCoeff_eq]
    rw [PowerSeries.constantCoeff_subst_of_constantCoeff_zero hq0]
    simp
  have hw : W ≠ 0 := by
    intro hz
    have hc := congrArg (fun q : LaurentSeries F => q.coeff 0) hz
    simp [W, PowerSeries.coeff_coe, hw0] at hc
  have heq := substituted_raw_equation a b limit positive
  dsimp only at heq
  have mapped := congrArg
    (fun q : PowerSeries F => (q : LaurentSeries F)) heq
  have heqLaurent : W = 1 + HahnSeries.C a * (rawS F * V) ^ 4 * W ^ 2 +
      HahnSeries.C b * (rawS F * V) ^ 6 * W ^ 3 := by
    simpa [Q, V, W, hqc, PowerSeries.coe_add, PowerSeries.coe_mul,
      PowerSeries.coe_pow, PowerSeries.coe_C] using mapped
  exact normalized_curve_units (HahnSeries.C a) (HahnSeries.C b)
    (rawS F) V W hv hw heqLaurent

theorem actual_invariant_power_series_curve
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (positive : 1 ≤ limit) :
    let B := invariantXUnit a b limit positive
    let C := invariantYUnit a b limit positive
    C ^ 2 = B ^ 3 +
      PowerSeries.C a * PowerSeries.X ^ 4 * B +
      PowerSeries.C b * PowerSeries.X ^ 6 := by
  dsimp only
  let Q := inverseFiniteParameter a b limit positive
  let P := parameterUnit a b limit positive
  let W := PowerSeries.subst Q (shortFormalCurve a b).formalU
  have hp : PowerSeries.constantCoeff P ≠ 0 := by
    rw [parameter_unit_constant a b limit positive]
    exact one_ne_zero
  have hq0 : PowerSeries.constantCoeff Q = 0 := by
    simp [Q, inverseFiniteParameter]
  have hw : PowerSeries.constantCoeff W ≠ 0 := by
    dsimp [W]
    rw [PowerSeries.constantCoeff_eq]
    rw [PowerSeries.constantCoeff_subst_of_constantCoeff_zero hq0]
    simp
  have hB : (invariantXUnit a b limit positive : LaurentSeries F) =
      ((P : LaurentSeries F)⁻¹) ^ 2 * (W : LaurentSeries F)⁻¹ := by
    change (((P⁻¹ ^ 2 * W⁻¹ : PowerSeries F)) : LaurentSeries F) = _
    rw [PowerSeries.coe_mul, PowerSeries.coe_pow,
      coe_inverse_unit P hp, coe_inverse_unit W hw]
  have hC : (invariantYUnit a b limit positive : LaurentSeries F) =
      ((P : LaurentSeries F)⁻¹) ^ 3 * (W : LaurentSeries F)⁻¹ := by
    change (((P⁻¹ ^ 3 * W⁻¹ : PowerSeries F)) : LaurentSeries F) = _
    rw [PowerSeries.coe_mul, PowerSeries.coe_pow,
      coe_inverse_unit P hp, coe_inverse_unit W hw]
  apply (HahnSeries.ofPowerSeries_injective :
    Function.Injective (HahnSeries.ofPowerSeries ℤ F))
  have hcurve := actual_invariant_curve_units a b limit positive
  dsimp only at hcurve
  simpa [Q, P, W, hB, hC, rawS, PowerSeries.coe_add,
    PowerSeries.coe_mul, PowerSeries.coe_pow,
    PowerSeries.coe_C, PowerSeries.coe_X] using hcurve

end Cryptopals.SEAElkiesInvariantCurveEquation
