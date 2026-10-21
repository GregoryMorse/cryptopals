import SEAElkiesEvenOde
import Mathlib.Tactic

set_option autoImplicit false

/-! A normalized short-curve equation and a finite invariant-
differential prefix imply the even abscissa ODE on that prefix. -/
namespace Cryptopals.SEAElkiesQuotientOdeFromResidual

open SEAElkiesEvenOde SEAElkiesEvenParameter

theorem normalized_ode_prefix_of_curve_and_residual
    {F : Type*} [Field F] (A B : PowerSeries F) (a b : F)
    (limit : ℕ)
    (curve : B ^ 2 = A ^ 3 + PowerSeries.C a * PowerSeries.X ^ 4 * A +
      PowerSeries.C b * PowerSeries.X ^ 6)
    (residual : ∀ i < limit,
      PowerSeries.coeff i
        (PowerSeries.X * PowerSeries.derivative A - 2 * A + 2 * B) = 0)
    (n : ℕ) (within : n < limit) :
    PowerSeries.coeff n
        ((PowerSeries.X * PowerSeries.derivative A - 2 * A) ^ 2) =
      PowerSeries.coeff n
        (4 * (A ^ 3 + PowerSeries.C a * PowerSeries.X ^ 4 * A +
          PowerSeries.C b * PowerSeries.X ^ 6)) := by
  let D := PowerSeries.X * PowerSeries.derivative A - 2 * A
  let E := -(2 * B)
  have hdiff : (limit : ℕ∞) ≤ PowerSeries.order (D - E) := by
    apply PowerSeries.nat_le_order_iff.mpr
    intro i hi
    have h := residual i hi
    simpa [D, E, map_sub] using h
  have hproduct : (limit : ℕ∞) ≤ PowerSeries.order ((D - E) * (D + E)) := by
    calc
      (limit : ℕ∞) ≤ PowerSeries.order (D - E) +
          PowerSeries.order (D + E) :=
        hdiff.trans (le_add_of_nonneg_right (by exact bot_le))
      _ ≤ PowerSeries.order ((D - E) * (D + E)) :=
        PowerSeries.le_order_mul _ _
  have hzero : PowerSeries.coeff n ((D - E) * (D + E)) = 0 :=
    (PowerSeries.nat_le_order_iff.mp hproduct) n within
  have heq : D ^ 2 -
      4 * (A ^ 3 + PowerSeries.C a * PowerSeries.X ^ 4 * A +
        PowerSeries.C b * PowerSeries.X ^ 6) =
      (D - E) * (D + E) := by
    rw [← curve]
    dsimp only [E]
    ring
  have hc := congrArg (PowerSeries.coeff n) heq
  rw [map_sub, hzero] at hc
  exact sub_eq_zero.mp hc

theorem even_ode_prefix_of_curve_and_residual
    {F : Type*} [Field F] (Q B : PowerSeries F) (a b : F)
    (h2 : (2 : F) ≠ 0) (limit : ℕ)
    (curve : B ^ 2 = (evenSubstitution Q) ^ 3 +
      PowerSeries.C a * PowerSeries.X ^ 4 * evenSubstitution Q +
      PowerSeries.C b * PowerSeries.X ^ 6)
    (residual : ∀ i < limit,
      PowerSeries.coeff i
        (PowerSeries.X * PowerSeries.derivative (evenSubstitution Q) -
          2 * evenSubstitution Q + 2 * B) = 0)
    (m : ℕ) (within : 2 * m < limit) :
    PowerSeries.coeff m ((evenOdeDerivative Q) ^ 2) =
      PowerSeries.coeff m
        (Q ^ 3 + PowerSeries.C a * PowerSeries.X ^ 2 * Q +
          PowerSeries.C b * PowerSeries.X ^ 3) := by
  let D := evenOdeDerivative Q
  let R := Q ^ 3 + PowerSeries.C a * PowerSeries.X ^ 2 * Q +
    PowerSeries.C b * PowerSeries.X ^ 3
  have hn2 : (2 : PowerSeries F) = PowerSeries.C (2 : F) :=
    (map_ofNat (PowerSeries.C : F →+* PowerSeries F) 2).symm
  have hn4 : (4 : PowerSeries F) = PowerSeries.C (4 : F) :=
    (map_ofNat (PowerSeries.C : F →+* PowerSeries F) 4).symm
  have hleft :
      (PowerSeries.X * PowerSeries.derivative (evenSubstitution Q) -
          2 * evenSubstitution Q) ^ 2 =
        4 * evenSubstitution (D ^ 2) := by
    rw [hn2, hn4, derivative_even_substitution, even_substitution_pow]
    simp only [map_ofNat]
    ring
  have hright : (evenSubstitution Q) ^ 3 +
      PowerSeries.C a * PowerSeries.X ^ 4 * evenSubstitution Q +
        PowerSeries.C b * PowerSeries.X ^ 6 = evenSubstitution R := by
    exact (even_substitution_ode_rhs Q a b).symm
  have h := normalized_ode_prefix_of_curve_and_residual
    (evenSubstitution Q) B a b limit curve residual (2 * m) within
  rw [hleft, hright, hn4, PowerSeries.coeff_C_mul,
    PowerSeries.coeff_C_mul, even_substitution_coefficient,
    even_substitution_coefficient] at h
  have hm : (2 * m) % 2 = 0 := by omega
  have hmdiv : (2 * m) / 2 = m := by omega
  simp only [hm, ite_true, hmdiv] at h
  have h4 : (4 : F) ≠ 0 := by
    have h : (4 : F) = (2 : F) ^ 2 := by norm_num
    rw [h]
    exact pow_ne_zero 2 h2
  exact (mul_left_cancel₀ h4) h

end Cryptopals.SEAElkiesQuotientOdeFromResidual
