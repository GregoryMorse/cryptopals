import SEAElkiesEvenOde
import SEAElkiesLowOrder
import SEAElkiesWpHostBridge

set_option autoImplicit false

/-! The first host coefficients follow directly from the genuine
even-parameter Weierstrass equation. -/
namespace Cryptopals.SEAElkiesOdeLow

open SEAElkiesEvenOde
open SEAElkiesActualWpUnit SEAElkiesLowOrder
open SEAElkiesWpHostBridge

private theorem coeff_two_mul
    {F : Type*} [Field F] (U V : PowerSeries F) :
    PowerSeries.coeff 2 (U * V) =
      PowerSeries.coeff 0 U * PowerSeries.coeff 2 V +
      PowerSeries.coeff 1 U * PowerSeries.coeff 1 V +
      PowerSeries.coeff 2 U * PowerSeries.coeff 0 V := by
  rw [PowerSeries.coeff_mul]
  have h : (Finset.HasAntidiagonal.antidiagonal (A := ℕ) 2) =
      ({(0, 2), (1, 1), (2, 0)} : Finset (ℕ × ℕ)) := by decide
  rw [h]
  simp
  ring

private theorem coeff_three_mul
    {F : Type*} [Field F] (U V : PowerSeries F) :
    PowerSeries.coeff 3 (U * V) =
      PowerSeries.coeff 0 U * PowerSeries.coeff 3 V +
      PowerSeries.coeff 1 U * PowerSeries.coeff 2 V +
      PowerSeries.coeff 2 U * PowerSeries.coeff 1 V +
      PowerSeries.coeff 3 U * PowerSeries.coeff 0 V := by
  rw [PowerSeries.coeff_mul]
  have h : (Finset.HasAntidiagonal.antidiagonal (A := ℕ) 3) =
      ({(0, 3), (1, 2), (2, 1), (3, 0)} : Finset (ℕ × ℕ)) := by decide
  rw [h]
  simp
  ring

private theorem derivative_zero
    {F : Type*} [Field F] (U : PowerSeries F) :
    PowerSeries.coeff 0 (evenOdeDerivative U) =
      -PowerSeries.coeff 0 U := by
  simp [evenOdeDerivative]

private theorem derivative_one
    {F : Type*} [Field F] (U : PowerSeries F) :
    PowerSeries.coeff 1 (evenOdeDerivative U) = 0 := by
  rw [evenOdeDerivative, map_sub, coeff_X_derivative]
  ring

private theorem derivative_two
    {F : Type*} [Field F] (U : PowerSeries F) :
    PowerSeries.coeff 2 (evenOdeDerivative U) =
      PowerSeries.coeff 2 U := by
  rw [evenOdeDerivative, map_sub, coeff_X_derivative]
  norm_num
  ring

private theorem derivative_three
    {F : Type*} [Field F] (U : PowerSeries F) :
    PowerSeries.coeff 3 (evenOdeDerivative U) =
      (2 : F) * PowerSeries.coeff 3 U := by
  rw [evenOdeDerivative, map_sub, coeff_X_derivative]
  norm_num
  ring

private theorem ode_left_two
    {F : Type*} [Field F] (U : PowerSeries F)
    (constant : PowerSeries.coeff 0 U = 1) :
    PowerSeries.coeff 2 ((evenOdeDerivative U) ^ 2) =
      -(2 : F) * PowerSeries.coeff 2 U := by
  rw [pow_two, coeff_two_mul, derivative_zero,
    derivative_one, derivative_two, constant]
  ring

private theorem ode_left_three
    {F : Type*} [Field F] (U : PowerSeries F)
    (constant : PowerSeries.coeff 0 U = 1) :
    PowerSeries.coeff 3 ((evenOdeDerivative U) ^ 2) =
      -(4 : F) * PowerSeries.coeff 3 U := by
  rw [pow_two, coeff_three_mul, derivative_zero,
    derivative_one, derivative_two, derivative_three, constant]
  ring

private theorem cube_two
    {F : Type*} [Field F] (U : PowerSeries F)
    (constant : PowerSeries.coeff 0 U = 1)
    (first : PowerSeries.coeff 1 U = 0) :
    PowerSeries.coeff 2 (U ^ 3) =
      (3 : F) * PowerSeries.coeff 2 U := by
  have hc : PowerSeries.coeff 0 (U * U) = 1 := by
    have hc0 : PowerSeries.constantCoeff U = 1 := by
      simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using constant
    simp [PowerSeries.coeff_zero_eq_constantCoeff_apply, hc0]
  have h1 : PowerSeries.coeff 1 (U * U) = 0 := by
    rw [PowerSeries.coeff_one_mul]
    simp [first]
  have h2 : PowerSeries.coeff 2 (U * U) =
      (2 : F) * PowerSeries.coeff 2 U := by
    rw [coeff_two_mul, constant, first]
    ring
  rw [show U ^ 3 = (U * U) * U by ring, coeff_two_mul,
    hc, h1, h2, constant, first]
  ring

private theorem cube_three
    {F : Type*} [Field F] (U : PowerSeries F)
    (constant : PowerSeries.coeff 0 U = 1)
    (first : PowerSeries.coeff 1 U = 0) :
    PowerSeries.coeff 3 (U ^ 3) =
      (3 : F) * PowerSeries.coeff 3 U := by
  have hc : PowerSeries.coeff 0 (U * U) = 1 := by
    have hc0 : PowerSeries.constantCoeff U = 1 := by
      simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using constant
    simp [PowerSeries.coeff_zero_eq_constantCoeff_apply, hc0]
  have h1 : PowerSeries.coeff 1 (U * U) = 0 := by
    rw [PowerSeries.coeff_one_mul]
    simp [first]
  have h3 : PowerSeries.coeff 3 (U * U) =
      (2 : F) * PowerSeries.coeff 3 U := by
    rw [coeff_three_mul, constant, first]
    ring
  rw [show U ^ 3 = (U * U) * U by ring, coeff_three_mul,
    hc, h1, h3, constant, first]
  ring

theorem ode_second_coefficient
    {F : Type*} [Field F] (U : PowerSeries F) (a b : F)
    (constant : PowerSeries.coeff 0 U = 1)
    (first : PowerSeries.coeff 1 U = 0)
    (ode : PowerSeries.coeff 2 ((evenOdeDerivative U) ^ 2) =
      PowerSeries.coeff 2
        (U ^ 3 + PowerSeries.C a * PowerSeries.X ^ 2 * U +
          PowerSeries.C b * PowerSeries.X ^ 3)) :
    (5 : F) * PowerSeries.coeff 2 U = -a := by
  rw [ode_left_two U constant] at ode
  simp only [map_add, PowerSeries.coeff_C_mul] at ode
  rw [cube_two U constant first] at ode
  rw [mul_assoc (PowerSeries.C a) (PowerSeries.X ^ 2) U,
    PowerSeries.coeff_C_mul] at ode
  have hX2 : PowerSeries.coeff 2 (PowerSeries.X ^ 2 * U) = 1 := by
    rw [PowerSeries.coeff_X_pow_mul']
    simp [constant]
  rw [hX2] at ode
  have h3 : PowerSeries.coeff 2 (PowerSeries.X ^ 3 : PowerSeries F) = 0 := by simp
  rw [h3, mul_zero] at ode
  linear_combination -ode

theorem ode_third_coefficient
    {F : Type*} [Field F] (U : PowerSeries F) (a b : F)
    (constant : PowerSeries.coeff 0 U = 1)
    (first : PowerSeries.coeff 1 U = 0)
    (ode : PowerSeries.coeff 3 ((evenOdeDerivative U) ^ 2) =
      PowerSeries.coeff 3
        (U ^ 3 + PowerSeries.C a * PowerSeries.X ^ 2 * U +
          PowerSeries.C b * PowerSeries.X ^ 3)) :
    (7 : F) * PowerSeries.coeff 3 U = -b := by
  rw [ode_left_three U constant] at ode
  simp only [map_add, PowerSeries.coeff_C_mul] at ode
  rw [cube_three U constant first] at ode
  rw [mul_assoc (PowerSeries.C a) (PowerSeries.X ^ 2) U,
    PowerSeries.coeff_C_mul] at ode
  have hX2 : PowerSeries.coeff 3 (PowerSeries.X ^ 2 * U) = 0 := by
    rw [PowerSeries.coeff_X_pow_mul']
    simp [first]
  rw [hX2, mul_zero] at ode
  have hX3 : PowerSeries.coeff 3 (PowerSeries.X ^ 3 : PowerSeries F) = 1 := by simp
  rw [hX3, mul_one] at ode
  linear_combination -ode

theorem actual_zmod_second_coefficient
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 1 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) :
    (5 : ZMod p) *
      PowerSeries.coeff 2 (actualWpUnit a b (2 * d + 1) (by omega)) = -a := by
  let U := actualWpUnit a b (2 * d + 1) (by omega)
  apply ode_second_coefficient U a b
  · simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using
      actual_wp_unit_constant a b (2 * d + 1) (by omega)
  · exact actual_wp_unit_first_zero a b (2 * d + 1) (by omega)
  · exact actual_even_zmod_ode_prefix p d (by omega) bound a b 2 (by omega)

theorem actual_zmod_third_coefficient
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 2 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) :
    (7 : ZMod p) *
      PowerSeries.coeff 3 (actualWpUnit a b (2 * d + 1) (by omega)) = -b := by
  let U := actualWpUnit a b (2 * d + 1) (by omega)
  apply ode_third_coefficient U a b
  · simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using
      actual_wp_unit_constant a b (2 * d + 1) (by omega)
  · exact actual_wp_unit_first_zero a b (2 * d + 1) (by omega)
  · exact actual_even_zmod_ode_prefix p d (by omega) bound a b 3 (by omega)

theorem actual_zmod_first_host_value
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 1 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) :
    PowerSeries.coeff 2 (actualWpUnit a b (2 * d + 1) (by omega)) =
      -a * (5 : ZMod p)⁻¹ := by
  have h5 : (5 : ZMod p) ≠ 0 := by
    intro hz
    have dvd : p ∣ 5 := (ZMod.natCast_eq_zero_iff 5 p).mp hz
    have le : p ≤ 5 := Nat.le_of_dvd (by decide) dvd
    omega
  rw [← div_eq_mul_inv, eq_div_iff h5]
  simpa only [mul_comm] using
    actual_zmod_second_coefficient p d degree bound a b

theorem actual_zmod_second_host_value
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 2 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) :
    PowerSeries.coeff 3 (actualWpUnit a b (2 * d + 1) (by omega)) =
      -b * (7 : ZMod p)⁻¹ := by
  have h7 : (7 : ZMod p) ≠ 0 := by
    intro hz
    have dvd : p ∣ 7 := (ZMod.natCast_eq_zero_iff 7 p).mp hz
    have le : p ≤ 7 := Nat.le_of_dvd (by decide) dvd
    omega
  rw [← div_eq_mul_inv, eq_div_iff h7]
  simpa only [mul_comm] using
    actual_zmod_third_coefficient p d degree bound a b

theorem actual_source_c1
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 1 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) :
    actualSourceCoefficients a b (2 * d + 1) (by omega) 1 =
      -a * (5 : ZMod p)⁻¹ := by
  simpa only [actualSourceCoefficients] using
    actual_zmod_first_host_value p d degree bound a b

theorem actual_source_c2
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 2 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) :
    actualSourceCoefficients a b (2 * d + 1) (by omega) 2 =
      -b * (7 : ZMod p)⁻¹ := by
  simpa only [actualSourceCoefficients] using
    actual_zmod_second_host_value p d degree bound a b

end Cryptopals.SEAElkiesOdeLow
