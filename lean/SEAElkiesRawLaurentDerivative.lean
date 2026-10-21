import SEAElkiesLaurentDerivative
import SEAElkiesRawLaurentCurve
import Mathlib.RingTheory.PowerSeries.Inverse
import SEAElkiesRawLaurentDifferential

set_option autoImplicit false

/-! Formal differentiation of the actual short-curve raw coordinate after
embedding TauCeti's power series into Laurent series. -/
namespace Cryptopals.SEAElkiesRawLaurentDerivative


open SEAElkiesLaurentDerivative SEAElkiesRawLaurentCurve
open SEAElkiesRawFormalEquation

theorem C_two_eq_two {F : Type*} [Field F] :
    (HahnSeries.C (2 : F) : LaurentSeries F) = 2 := by
  simp
  rfl

theorem derivative_raw_u
    {F : Type*} [Field F] (a b : F) :
    LaurentSeries.derivative F (rawU a b) =
      ((PowerSeries.derivative (shortFormalCurve a b).formalU) :
        LaurentSeries F) :=
  derivative_coe_power_series (shortFormalCurve a b).formalU

theorem derivative_raw_s {F : Type*} [Field F] :
    LaurentSeries.derivative F (rawS F) = 1 := by
  simp [rawS, LaurentSeries.derivative_apply,
    LaurentSeries.hasseDeriv_single]

theorem coe_inverse_raw_u
    {F : Type*} [Field F] (a b : F) :
    (((shortFormalCurve a b).formalU⁻¹ : PowerSeries F) : LaurentSeries F) =
      (rawU a b)⁻¹ := by
  let U := (shortFormalCurve a b).formalU
  have hunit : PowerSeries.constantCoeff U ≠ 0 := by simp [U]
  have hmul := congrArg (fun q : PowerSeries F => (q : LaurentSeries F))
    (PowerSeries.mul_inv_cancel U hunit)
  simp only [PowerSeries.coe_mul, PowerSeries.coe_one] at hmul
  exact eq_inv_of_mul_eq_one_right hmul

theorem raw_x_eq_shifted_inverse
    {F : Type*} [Field F] (a b : F) :
    1 / (rawS F ^ 2 * rawU a b) =
      HahnSeries.single (-2) (1 : F) *
        (((shortFormalCurve a b).formalU⁻¹ : PowerSeries F) : LaurentSeries F) := by
  have hs : rawS F ^ 2 * HahnSeries.single (-2) (1 : F) = 1 := by
    simp [rawS, pow_two, HahnSeries.single_mul_single]
  have hshift : HahnSeries.single (-2) (1 : F) = (rawS F ^ 2)⁻¹ :=
    eq_inv_of_mul_eq_one_right hs
  rw [hshift, coe_inverse_raw_u]
  simp [div_eq_mul_inv, mul_inv_rev]
  ring_nf

theorem raw_shift_neg_three {F : Type*} [Field F] :
    HahnSeries.single (-3) (1 : F) = (rawS F ^ 3)⁻¹ := by
  have hs : rawS F ^ 3 * HahnSeries.single (-3) (1 : F) = 1 := by
    simp [rawS, HahnSeries.single_pow, HahnSeries.single_mul_single]
  exact eq_inv_of_mul_eq_one_right hs

theorem raw_shift_neg_two {F : Type*} [Field F] :
    HahnSeries.single (-2) (1 : F) = (rawS F ^ 2)⁻¹ := by
  have hs : rawS F ^ 2 * HahnSeries.single (-2) (1 : F) = 1 := by
    simp [rawS, HahnSeries.single_pow, HahnSeries.single_mul_single]
  exact eq_inv_of_mul_eq_one_right hs

theorem raw_negative_two_shift_three {F : Type*} [Field F] :
    HahnSeries.single (-3) (-2 : F) =
      -(2 : LaurentSeries F) * HahnSeries.single (-3) 1 := by
  calc
    _ = HahnSeries.single 0 (-2 : F) * HahnSeries.single (-3) 1 := by
      simp [HahnSeries.single_mul_single]
    _ = _ := by
      rw [← HahnSeries.C_apply, map_neg, C_two_eq_two]

theorem derivative_raw_x
    {F : Type*} [Field F] (a b : F) :
    LaurentSeries.derivative F (1 / (rawS F ^ 2 * rawU a b)) =
      HahnSeries.single (-3) (-2 : F) * (rawU a b)⁻¹ -
        HahnSeries.single (-2) (1 : F) *
          ((rawU a b)⁻¹ ^ 2 *
            ((PowerSeries.derivative (shortFormalCurve a b).formalU) :
              LaurentSeries F)) := by
  rw [raw_x_eq_shifted_inverse,
    derivative_single_mul, derivative_coe_power_series,
    PowerSeries.derivative_inv']
  simp only [PowerSeries.coe_neg, PowerSeries.coe_mul, PowerSeries.coe_pow]
  rw [coe_inverse_raw_u]
  ring_nf

theorem derivative_raw_x_invariant_density
    {F : Type*} [Field F] (a b : F) (h2 : (2 : F) ≠ 0) :
    LaurentSeries.derivative F (1 / (rawS F ^ 2 * rawU a b)) =
      2 * (-1 / (rawS F ^ 3 * rawU a b)) *
        (SEAElkiesRawInvariantDensity.rawDensity a b : LaurentSeries F) := by
  rw [derivative_raw_x, raw_negative_two_shift_three,
    raw_shift_neg_three, raw_shift_neg_two]
  have hs := raw_s_nonzero (F := F)
  have hu := raw_u_nonzero a b
  have hdensity :=
    SEAElkiesRawLaurentDifferential.raw_laurent_density_identity a b h2
  rw [C_two_eq_two] at hdensity
  field_simp [hs, hu]
  rw [hdensity]
  ring

end Cryptopals.SEAElkiesRawLaurentDerivative
