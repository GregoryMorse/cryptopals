import SEAElkiesActualInvariantDifferential
import SEAElkiesActualWpUnit
import SEAElkiesEvenParameter

set_option autoImplicit false

/-! Convert the accepted invariant-parameter equation from z to the even
host parameter t=z². -/
namespace Cryptopals.SEAElkiesEvenOde

open SEAElkiesActualInvariantDifferential SEAElkiesActualWpUnit
open SEAElkiesEvenParameter SEAElkiesInvariantXUnit

noncomputable def evenOdeDerivative
    {F : Type*} [Field F] (U : PowerSeries F) : PowerSeries F :=
  PowerSeries.X * PowerSeries.derivative U - U

theorem coeff_X_derivative
    {F : Type*} [Field F] (U : PowerSeries F) (n : ℕ) :
    PowerSeries.coeff n (PowerSeries.X * PowerSeries.derivative U) =
      (n : F) * PowerSeries.coeff n U := by
  cases n with
  | zero => simp
  | succ n =>
      rw [show (PowerSeries.X : PowerSeries F) = PowerSeries.X ^ 1 by ring]
      rw [PowerSeries.coeff_X_pow_mul',
        ite_eq_left (by omega : 1 ≤ n + 1),
        PowerSeries.coeff_derivative]
      simp only [show n + 1 - 1 = n by omega, Nat.cast_add, Nat.cast_one]
      ring

theorem derivative_even_substitution
    {F : Type*} [Field F] (U : PowerSeries F) :
    PowerSeries.X * PowerSeries.derivative (evenSubstitution U) -
      PowerSeries.C (2 : F) * evenSubstitution U =
    PowerSeries.C (2 : F) * evenSubstitution (evenOdeDerivative U) := by
  ext n
  rw [map_sub, coeff_X_derivative, PowerSeries.coeff_C_mul,
    PowerSeries.coeff_C_mul, even_substitution_coefficient,
    even_substitution_coefficient]
  by_cases he : n % 2 = 0
  · simp only [he, ite_true, evenOdeDerivative, map_sub,
      coeff_X_derivative]
    have hn : n = 2 * (n / 2) := by omega
    rw [hn]
    have hd : (2 * (n / 2)) / 2 = n / 2 := by omega
    rw [hd]
    push_cast
    ring
  · simp [he]

theorem even_substitution_mul
    {F : Type*} [Field F] (U V : PowerSeries F) :
    evenSubstitution (U * V) = evenSubstitution U * evenSubstitution V := by
  have hq : PowerSeries.HasSubst (PowerSeries.X ^ 2 : PowerSeries F) :=
    PowerSeries.HasSubst.of_constantCoeff_zero' (by simp)
  simp only [even_substitution_eq_subst, PowerSeries.subst_mul hq]

theorem even_substitution_pow
    {F : Type*} [Field F] (U : PowerSeries F) (k : ℕ) :
    evenSubstitution (U ^ k) = evenSubstitution U ^ k := by
  have hq : PowerSeries.HasSubst (PowerSeries.X ^ 2 : PowerSeries F) :=
    PowerSeries.HasSubst.of_constantCoeff_zero' (by simp)
  simp only [even_substitution_eq_subst, PowerSeries.subst_pow hq]

theorem even_substitution_ode_rhs
    {F : Type*} [Field F] (U : PowerSeries F) (a b : F) :
    evenSubstitution
      (U ^ 3 + PowerSeries.C a * PowerSeries.X ^ 2 * U +
        PowerSeries.C b * PowerSeries.X ^ 3) =
    evenSubstitution U ^ 3 +
      PowerSeries.C a * PowerSeries.X ^ 4 * evenSubstitution U +
      PowerSeries.C b * PowerSeries.X ^ 6 := by
  have hq : PowerSeries.HasSubst (PowerSeries.X ^ 2 : PowerSeries F) :=
    PowerSeries.HasSubst.of_constantCoeff_zero' (by simp)
  simp only [even_substitution_eq_subst,
    PowerSeries.subst_add hq, PowerSeries.subst_mul hq,
    PowerSeries.subst_pow hq, PowerSeries.subst_C,
    PowerSeries.subst_X (R := F) (S := F)
      (a := (PowerSeries.X ^ 2 : PowerSeries F)) hq]
  simp only [PowerSeries.C_apply]
  ring

theorem actual_even_ode_prefix
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (h2 : (2 : F) ≠ 0) (positive : 1 ≤ limit)
    (denominators : ∀ i < limit, ((i + 1 : ℕ) : F) ≠ 0)
    (m : ℕ) (within : 2 * m < limit) :
    let U := actualWpUnit a b limit positive
    PowerSeries.coeff m ((evenOdeDerivative U) ^ 2) =
      PowerSeries.coeff m
        (U ^ 3 + PowerSeries.C a * PowerSeries.X ^ 2 * U +
          PowerSeries.C b * PowerSeries.X ^ 3) := by
  dsimp only
  let U := actualWpUnit a b limit positive
  let B := invariantXUnit a b limit positive
  let D := evenOdeDerivative U
  let R := U ^ 3 + PowerSeries.C a * PowerSeries.X ^ 2 * U +
    PowerSeries.C b * PowerSeries.X ^ 3
  have hB : evenSubstitution U = B :=
    actual_wp_unit_lift a b limit h2 positive
  have hleft :
      (PowerSeries.X * PowerSeries.derivative B -
          PowerSeries.C (2 : F) * B) ^ 2 =
        PowerSeries.C (4 : F) * evenSubstitution (D ^ 2) := by
    rw [← hB, derivative_even_substitution]
    rw [even_substitution_pow]
    simp only [map_ofNat]
    ring
  have hright :
      B ^ 3 + PowerSeries.C a * PowerSeries.X ^ 4 * B +
        PowerSeries.C b * PowerSeries.X ^ 6 = evenSubstitution R := by
    rw [← hB]
    exact (even_substitution_ode_rhs U a b).symm
  have h := actual_weierstrass_ode_prefix a b limit h2 positive
    denominators (2 * m) within
  dsimp only at h
  rw [hleft, hright,
    PowerSeries.coeff_C_mul, PowerSeries.coeff_C_mul,
    even_substitution_coefficient,
    even_substitution_coefficient] at h
  have hm : (2 * m) % 2 = 0 := by omega
  have hmdiv : (2 * m) / 2 = m := by omega
  simp only [hm, ite_true, hmdiv] at h
  have h4 : (4 : F) ≠ 0 := by
    have h : (4 : F) = (2 : F) ^ 2 := by norm_num
    rw [h]
    exact pow_ne_zero 2 h2
  exact (mul_left_cancel₀ h4) h

theorem actual_even_zmod_ode_prefix
    (p d : ℕ) [Fact (Nat.Prime p)] (degree : 0 < d)
    (bound : 2 * d + 1 < p) (a b : ZMod p)
    (m : ℕ) (within : 2 * m < 2 * d + 1) :
    let U := actualWpUnit a b (2 * d + 1) (by omega)
    PowerSeries.coeff m ((evenOdeDerivative U) ^ 2) =
      PowerSeries.coeff m
        (U ^ 3 + PowerSeries.C a * PowerSeries.X ^ 2 * U +
          PowerSeries.C b * PowerSeries.X ^ 3) := by
  have h2 : (2 : ZMod p) ≠ 0 := by
    intro hz
    have dvd : p ∣ 2 := (ZMod.natCast_eq_zero_iff 2 p).mp hz
    have le : p ≤ 2 := Nat.le_of_dvd (by decide) dvd
    omega
  exact actual_even_ode_prefix a b (2 * d + 1) h2 (by omega)
    (by
      intro i hi hz
      have dvd : p ∣ i + 1 := (ZMod.natCast_eq_zero_iff (i + 1) p).mp hz
      have le : p ≤ i + 1 := Nat.le_of_dvd (by omega) dvd
      omega) m within

end Cryptopals.SEAElkiesEvenOde
