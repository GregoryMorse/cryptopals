import Mathlib.RingTheory.PowerSeries.Basic
import Mathlib.Tactic

set_option autoImplicit false

/-! The first two finite cells of a normalized Vélu pullback determine
the constants 5 and 7 in its short-Weierstrass target. Identifying these
formal local coordinates with the actual quotient is a separate gate. -/
namespace Cryptopals.SEAVeluTargetLocalAlgebra

open PowerSeries

theorem coeff_two_mul
    {F : Type*} [CommRing F] (U V : PowerSeries F) :
    coeff 2 (U * V) =
      coeff 0 U * coeff 2 V + coeff 1 U * coeff 1 V +
        coeff 2 U * coeff 0 V := by
  rw [PowerSeries.coeff_mul]
  have h : (Finset.HasAntidiagonal.antidiagonal (A := ℕ) 2) =
      ({(0, 2), (1, 1), (2, 0)} : Finset (ℕ × ℕ)) := by decide
  rw [h]
  simp
  ring

private theorem coeff_three_mul
    {F : Type*} [CommRing F] (U V : PowerSeries F) :
    coeff 3 (U * V) =
      coeff 0 U * coeff 3 V + coeff 1 U * coeff 2 V +
        coeff 2 U * coeff 1 V + coeff 3 U * coeff 0 V := by
  rw [PowerSeries.coeff_mul]
  have h : (Finset.HasAntidiagonal.antidiagonal (A := ℕ) 3) =
      ({(0, 3), (1, 2), (2, 1), (3, 0)} : Finset (ℕ × ℕ)) := by decide
  rw [h]
  simp
  ring

private theorem square_second
    {F : Type*} [CommRing F] (U : PowerSeries F)
    (h0 : coeff 0 U = 1) (h1 : coeff 1 U = 0) :
    coeff 2 (U ^ 2) = 2 * coeff 2 U := by
  rw [pow_two, coeff_two_mul, h0, h1]
  ring

private theorem square_third
    {F : Type*} [CommRing F] (U : PowerSeries F)
    (h0 : coeff 0 U = 1) (h1 : coeff 1 U = 0) :
    coeff 3 (U ^ 2) = 2 * coeff 3 U := by
  rw [pow_two, coeff_three_mul, h0, h1]
  ring

private theorem cube_second
    {F : Type*} [CommRing F] (U : PowerSeries F)
    (h0 : coeff 0 U = 1) (h1 : coeff 1 U = 0) :
    coeff 2 (U ^ 3) = 3 * coeff 2 U := by
  have hh0 : coeff 0 (U * U) = 1 := by
    have hc0 : PowerSeries.constantCoeff U = 1 := by
      simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using h0
    simp [PowerSeries.coeff_zero_eq_constantCoeff_apply, hc0]
  have hh1 : coeff 1 (U * U) = 0 := by
    rw [PowerSeries.coeff_one_mul]
    simp [h1]
  have hh2 : coeff 2 (U * U) = 2 * coeff 2 U := by
    rw [coeff_two_mul, h0, h1]
    ring
  rw [show U ^ 3 = (U * U) * U by ring, coeff_two_mul,
    hh0, hh1, hh2, h0, h1]
  ring

private theorem cube_third
    {F : Type*} [CommRing F] (U : PowerSeries F)
    (h0 : coeff 0 U = 1) (h1 : coeff 1 U = 0) :
    coeff 3 (U ^ 3) = 3 * coeff 3 U := by
  have hh0 : coeff 0 (U * U) = 1 := by
    have hc0 : PowerSeries.constantCoeff U = 1 := by
      simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using h0
    simp [PowerSeries.coeff_zero_eq_constantCoeff_apply, hc0]
  have hh1 : coeff 1 (U * U) = 0 := by
    rw [PowerSeries.coeff_one_mul]
    simp [h1]
  have hh3 : coeff 3 (U * U) = 2 * coeff 3 U := by
    rw [coeff_three_mul, h0, h1]
    ring
  rw [show U ^ 3 = (U * U) * U by ring, coeff_three_mul,
    hh0, hh1, hh3, h0, h1]
  ring

private noncomputable def source
    {F : Type*} [CommRing F] (a b : F) : PowerSeries F :=
  1 + C a * X ^ 2 + C b * X ^ 3

private noncomputable def quotientX
    {F : Type*} [CommRing F] (t w : F) : PowerSeries F :=
  1 + C t * X ^ 2 + C w * X ^ 3

private noncomputable def quotientDerivative
    {F : Type*} [CommRing F] (t w : F) : PowerSeries F :=
  1 - C t * X ^ 2 - C (2 * w) * X ^ 3

private theorem source_low
    {F : Type*} [CommRing F] (a b : F) :
    coeff 0 (source a b) = 1 ∧ coeff 1 (source a b) = 0 ∧
      coeff 2 (source a b) = a ∧ coeff 3 (source a b) = b := by
  simp [source]

private theorem quotient_x_low
    {F : Type*} [CommRing F] (t w : F) :
    coeff 0 (quotientX t w) = 1 ∧ coeff 1 (quotientX t w) = 0 ∧
      coeff 2 (quotientX t w) = t ∧ coeff 3 (quotientX t w) = w := by
  simp [quotientX]

private theorem quotient_derivative_low
    {F : Type*} [CommRing F] (t w : F) :
    coeff 0 (quotientDerivative t w) = 1 ∧
      coeff 1 (quotientDerivative t w) = 0 ∧
      coeff 2 (quotientDerivative t w) = -t ∧
      coeff 3 (quotientDerivative t w) = -(2 * w) := by
  simp [quotientDerivative, PowerSeries.coeff_C_mul,
    PowerSeries.coeff_X_pow]
  simp [mul_assoc, PowerSeries.coeff_C_mul, PowerSeries.coeff_X_pow]

noncomputable def localResidual
    {F : Type*} [CommRing F] (a b t w targetA targetB : F) :
    PowerSeries F :=
  source a b * quotientDerivative t w ^ 2 - quotientX t w ^ 3 -
    C targetA * X ^ 2 * quotientX t w - C targetB * X ^ 3

theorem local_residual_second
    {F : Type*} [CommRing F] (a b t w targetA targetB : F) :
    coeff 2 (localResidual a b t w targetA targetB) =
      a - 5 * t - targetA := by
  obtain ⟨hs0, hs1, hs2, _⟩ := source_low a b
  obtain ⟨hq0, hq1, hq2, _⟩ := quotient_x_low t w
  obtain ⟨hd0, hd1, hd2, _⟩ := quotient_derivative_low t w
  have hd20 : coeff 0 (quotientDerivative t w ^ 2) = 1 := by
    have hc0 : PowerSeries.constantCoeff (quotientDerivative t w) = 1 := by
      simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using hd0
    rw [pow_two]
    simp [PowerSeries.coeff_zero_eq_constantCoeff_apply, hc0]
  have hd21 : coeff 1 (quotientDerivative t w ^ 2) = 0 := by
    rw [pow_two, PowerSeries.coeff_one_mul, hd1]
    ring
  have hd22 : coeff 2 (quotientDerivative t w ^ 2) = -(2 * t) := by
    rw [square_second _ hd0 hd1, hd2]
    ring
  have hsource : coeff 2 (source a b * quotientDerivative t w ^ 2) =
      a - 2 * t := by
    rw [coeff_two_mul, hs0, hs1, hs2, hd20, hd21, hd22]
    ring
  have hcube : coeff 2 (quotientX t w ^ 3) = 3 * t := by
    rw [cube_second _ hq0 hq1, hq2]
  have ha : coeff 2 (C targetA * X ^ 2 * quotientX t w) = targetA := by
    rw [mul_assoc, PowerSeries.coeff_C_mul,
      PowerSeries.coeff_X_pow_mul']
    simp [hq0]
  have hb : coeff 2 (C targetB * X ^ 3 : PowerSeries F) = 0 := by simp
  simp only [localResidual, map_sub, hsource, hcube, ha, hb]
  ring

theorem local_residual_third
    {F : Type*} [CommRing F] (a b t w targetA targetB : F) :
    coeff 3 (localResidual a b t w targetA targetB) =
      b - 7 * w - targetB := by
  obtain ⟨hs0, hs1, _, hs3⟩ := source_low a b
  obtain ⟨hq0, hq1, _, hq3⟩ := quotient_x_low t w
  obtain ⟨hd0, hd1, _, hd3⟩ := quotient_derivative_low t w
  have hd20 : coeff 0 (quotientDerivative t w ^ 2) = 1 := by
    have hc0 : PowerSeries.constantCoeff (quotientDerivative t w) = 1 := by
      simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using hd0
    rw [pow_two]
    simp [PowerSeries.coeff_zero_eq_constantCoeff_apply, hc0]
  have hd21 : coeff 1 (quotientDerivative t w ^ 2) = 0 := by
    rw [pow_two, PowerSeries.coeff_one_mul, hd1]
    ring
  have hd23 : coeff 3 (quotientDerivative t w ^ 2) = -(4 * w) := by
    rw [square_third _ hd0 hd1, hd3]
    ring
  have hsource : coeff 3 (source a b * quotientDerivative t w ^ 2) =
      b - 4 * w := by
    rw [coeff_three_mul, hs0, hs1, hs3, hd20, hd21, hd23]
    ring
  have hcube : coeff 3 (quotientX t w ^ 3) = 3 * w := by
    rw [cube_third _ hq0 hq1, hq3]
  have ha : coeff 3 (C targetA * X ^ 2 * quotientX t w) = 0 := by
    rw [mul_assoc, PowerSeries.coeff_C_mul,
      PowerSeries.coeff_X_pow_mul', hq1]
    simp
  have hb : coeff 3 (C targetB * X ^ 3 : PowerSeries F) = targetB := by simp
  simp only [localResidual, map_sub, hsource, hcube, ha, hb]
  ring

/-- If the normalized Vélu coordinates satisfy a short-Weierstrass
equation through the two retained local cells, its coefficients are
forced to be `a-5t` and `b-7w`. -/
theorem target_coefficients_of_local_equation
    {F : Type*} [CommRing F] (a b t w targetA targetB : F)
    (second : coeff 2 (localResidual a b t w targetA targetB) = 0)
    (third : coeff 3 (localResidual a b t w targetA targetB) = 0) :
    targetA = a - 5 * t ∧ targetB = b - 7 * w := by
  rw [local_residual_second] at second
  rw [local_residual_third] at third
  constructor
  · linear_combination -second
  · linear_combination -third

end Cryptopals.SEAVeluTargetLocalAlgebra
