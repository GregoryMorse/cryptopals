import SEAElkiesEvenOde
import SEAElkiesActualWpUnit

set_option autoImplicit false

/-! Uniqueness of each later Weierstrass coefficient under an accepted
odd denominator. This is the algebraic gate used by the manual ODE route. -/
namespace Cryptopals.SEAElkiesOdeUniqueness

open SEAElkiesEvenOde
open SEAElkiesActualWpUnit

theorem coeff_mul_left_prefix_zero
    {F : Type*} [Field F] (A B : PowerSeries F) (n : ℕ)
    (zeroBefore : ∀ i < n, PowerSeries.coeff i A = 0) :
    PowerSeries.coeff n (A * B) =
      PowerSeries.coeff n A * PowerSeries.coeff 0 B := by
  rw [PowerSeries.coeff_mul, Finset.sum_eq_single (n, 0)]
  · rintro ⟨i, j⟩ belongs different
    have sum : i + j = n :=
      Finset.HasAntidiagonal.mem_antidiagonal.mp belongs
    have hi : i < n := by
      by_contra notLess
      have : i = n ∧ j = 0 := by omega
      exact different (by cases this with | intro he hj => simp [he, hj])
    simp [zeroBefore i hi]
  · intro missing
    exact (missing (Finset.HasAntidiagonal.mem_antidiagonal.mpr (by simp))).elim

theorem ode_coefficient_unique
    {F : Type*} [Field F] (U V : PowerSeries F) (a b : F) (n : ℕ)
    (positive : 1 ≤ n)
    (denominator : ((2 * n + 1 : ℕ) : F) ≠ 0)
    (constantU : PowerSeries.coeff 0 U = 1)
    (constantV : PowerSeries.coeff 0 V = 1)
    (sameBefore : ∀ i < n, PowerSeries.coeff i U = PowerSeries.coeff i V)
    (odeU : PowerSeries.coeff n ((evenOdeDerivative U) ^ 2) =
      PowerSeries.coeff n
        (U ^ 3 + PowerSeries.C a * PowerSeries.X ^ 2 * U +
          PowerSeries.C b * PowerSeries.X ^ 3))
    (odeV : PowerSeries.coeff n ((evenOdeDerivative V) ^ 2) =
      PowerSeries.coeff n
        (V ^ 3 + PowerSeries.C a * PowerSeries.X ^ 2 * V +
          PowerSeries.C b * PowerSeries.X ^ 3)) :
    PowerSeries.coeff n U = PowerSeries.coeff n V := by
  let Δ := U - V
  have hzero : ∀ i < n, PowerSeries.coeff i Δ = 0 := by
    intro i hi
    simp [Δ, sameBefore i hi]
  have hD : evenOdeDerivative U - evenOdeDerivative V =
      evenOdeDerivative Δ := by
    simp only [evenOdeDerivative, Δ, map_sub, mul_sub]
    ring
  have hdBefore : ∀ i < n,
      PowerSeries.coeff i (evenOdeDerivative Δ) = 0 := by
    intro i hi
    rw [evenOdeDerivative, map_sub, coeff_X_derivative]
    simp [hzero i hi]
  have hd0U : PowerSeries.coeff 0 (evenOdeDerivative U) = -1 := by
    rw [evenOdeDerivative, map_sub, coeff_X_derivative, constantU]
    ring
  have hd0V : PowerSeries.coeff 0 (evenOdeDerivative V) = -1 := by
    rw [evenOdeDerivative, map_sub, coeff_X_derivative, constantV]
    ring
  have hleft :
      PowerSeries.coeff n ((evenOdeDerivative U) ^ 2) -
      PowerSeries.coeff n ((evenOdeDerivative V) ^ 2) =
        -((2 : F) * ((n : F) - 1)) * PowerSeries.coeff n Δ := by
    rw [← map_sub]
    have factor : (evenOdeDerivative U) ^ 2 -
        (evenOdeDerivative V) ^ 2 =
        (evenOdeDerivative U - evenOdeDerivative V) *
          (evenOdeDerivative U + evenOdeDerivative V) := by ring
    rw [factor, hD,
      coeff_mul_left_prefix_zero _ _ n hdBefore,
      map_add, hd0U, hd0V,
      evenOdeDerivative, map_sub, coeff_X_derivative]
    ring
  have hcube :
      PowerSeries.coeff n (U ^ 3) - PowerSeries.coeff n (V ^ 3) =
        (3 : F) * PowerSeries.coeff n Δ := by
    rw [← map_sub]
    have factor : U ^ 3 - V ^ 3 =
        Δ * (U ^ 2 + U * V + V ^ 2) := by dsimp [Δ]; ring
    rw [factor, coeff_mul_left_prefix_zero _ _ n hzero]
    have hc0 : PowerSeries.coeff 0
        (U ^ 2 + U * V + V ^ 2) = 3 := by
      simp [PowerSeries.coeff_zero_eq_constantCoeff_apply,
        show PowerSeries.constantCoeff U = 1 by
          simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using constantU,
        show PowerSeries.constantCoeff V = 1 by
          simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using constantV]
      norm_num
    rw [hc0]
    ring
  have hquad :
      PowerSeries.coeff n (PowerSeries.C a * PowerSeries.X ^ 2 * U) -
      PowerSeries.coeff n (PowerSeries.C a * PowerSeries.X ^ 2 * V) = 0 := by
    rw [← map_sub]
    have factor : PowerSeries.C a * PowerSeries.X ^ 2 * U -
        PowerSeries.C a * PowerSeries.X ^ 2 * V =
        PowerSeries.C a * (PowerSeries.X ^ 2 * Δ) := by
      dsimp [Δ]
      ring
    rw [factor, PowerSeries.coeff_C_mul,
      PowerSeries.coeff_X_pow_mul']
    by_cases hlt : n < 2
    · simp [show ¬ 2 ≤ n by omega]
    · have hn : 2 ≤ n := by omega
      simp [hn, hzero (n - 2) (by omega)]
  have hode :
      PowerSeries.coeff n ((evenOdeDerivative U) ^ 2) -
        PowerSeries.coeff n ((evenOdeDerivative V) ^ 2) =
      (PowerSeries.coeff n (U ^ 3) - PowerSeries.coeff n (V ^ 3)) +
      (PowerSeries.coeff n (PowerSeries.C a * PowerSeries.X ^ 2 * U) -
        PowerSeries.coeff n (PowerSeries.C a * PowerSeries.X ^ 2 * V)) := by
    rw [odeU, odeV]
    simp only [map_add]
    ring
  rw [hleft, hcube, hquad] at hode
  have hcoeff : PowerSeries.coeff n Δ =
      PowerSeries.coeff n U - PowerSeries.coeff n V := by
    simp [Δ]
  have hcast : ((2 * n + 1 : ℕ) : F) = (2 : F) * (n : F) + 1 := by
    push_cast
    ring
  have hzeroCoeff : ((2 * n + 1 : ℕ) : F) *
      PowerSeries.coeff n Δ = 0 := by
    rw [hcast]
    linear_combination -hode
  have hΔ : PowerSeries.coeff n Δ = 0 :=
    (mul_eq_zero.mp hzeroCoeff).resolve_left denominator
  rw [hcoeff] at hΔ
  exact sub_eq_zero.mp hΔ

noncomputable def odeResidual
    {F : Type*} [Field F] (U : PowerSeries F) (a b : F) (n : ℕ) : F :=
  PowerSeries.coeff n ((evenOdeDerivative U) ^ 2) -
    PowerSeries.coeff n
      (U ^ 3 + PowerSeries.C a * PowerSeries.X ^ 2 * U +
        PowerSeries.C b * PowerSeries.X ^ 3)

theorem ode_residual_shift
    {F : Type*} [Field F] (U V : PowerSeries F) (a b : F) (n : ℕ)
    (constantU : PowerSeries.coeff 0 U = 1)
    (constantV : PowerSeries.coeff 0 V = 1)
    (sameBefore : ∀ i < n, PowerSeries.coeff i U = PowerSeries.coeff i V) :
    odeResidual U a b n - odeResidual V a b n =
      -((2 * n + 1 : ℕ) : F) *
        (PowerSeries.coeff n U - PowerSeries.coeff n V) := by
  let Δ := U - V
  have hzero : ∀ i < n, PowerSeries.coeff i Δ = 0 := by
    intro i hi
    simp [Δ, sameBefore i hi]
  have hD : evenOdeDerivative U - evenOdeDerivative V =
      evenOdeDerivative Δ := by
    simp only [evenOdeDerivative, Δ, map_sub, mul_sub]
    ring
  have hdBefore : ∀ i < n,
      PowerSeries.coeff i (evenOdeDerivative Δ) = 0 := by
    intro i hi
    rw [evenOdeDerivative, map_sub, coeff_X_derivative]
    simp [hzero i hi]
  have hd0U : PowerSeries.coeff 0 (evenOdeDerivative U) = -1 := by
    rw [evenOdeDerivative, map_sub, coeff_X_derivative, constantU]
    ring
  have hd0V : PowerSeries.coeff 0 (evenOdeDerivative V) = -1 := by
    rw [evenOdeDerivative, map_sub, coeff_X_derivative, constantV]
    ring
  have hleft :
      PowerSeries.coeff n ((evenOdeDerivative U) ^ 2) -
      PowerSeries.coeff n ((evenOdeDerivative V) ^ 2) =
        -((2 : F) * ((n : F) - 1)) * PowerSeries.coeff n Δ := by
    rw [← map_sub]
    have factor : (evenOdeDerivative U) ^ 2 -
        (evenOdeDerivative V) ^ 2 =
        (evenOdeDerivative U - evenOdeDerivative V) *
          (evenOdeDerivative U + evenOdeDerivative V) := by ring
    rw [factor, hD,
      coeff_mul_left_prefix_zero _ _ n hdBefore,
      map_add, hd0U, hd0V,
      evenOdeDerivative, map_sub, coeff_X_derivative]
    ring
  have hcube :
      PowerSeries.coeff n (U ^ 3) - PowerSeries.coeff n (V ^ 3) =
        (3 : F) * PowerSeries.coeff n Δ := by
    rw [← map_sub]
    have factor : U ^ 3 - V ^ 3 =
        Δ * (U ^ 2 + U * V + V ^ 2) := by dsimp [Δ]; ring
    rw [factor, coeff_mul_left_prefix_zero _ _ n hzero]
    have hc0 : PowerSeries.coeff 0
        (U ^ 2 + U * V + V ^ 2) = 3 := by
      simp [PowerSeries.coeff_zero_eq_constantCoeff_apply,
        show PowerSeries.constantCoeff U = 1 by
          simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using constantU,
        show PowerSeries.constantCoeff V = 1 by
          simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using constantV]
      norm_num
    rw [hc0]
    ring
  have hquad :
      PowerSeries.coeff n (PowerSeries.C a * PowerSeries.X ^ 2 * U) -
      PowerSeries.coeff n (PowerSeries.C a * PowerSeries.X ^ 2 * V) = 0 := by
    rw [← map_sub]
    have factor : PowerSeries.C a * PowerSeries.X ^ 2 * U -
        PowerSeries.C a * PowerSeries.X ^ 2 * V =
        PowerSeries.C a * (PowerSeries.X ^ 2 * Δ) := by
      dsimp [Δ]
      ring
    rw [factor, PowerSeries.coeff_C_mul,
      PowerSeries.coeff_X_pow_mul']
    by_cases hlt : n < 2
    · simp [show ¬ 2 ≤ n by omega]
    · have hn : 2 ≤ n := by omega
      simp [hn, hzero (n - 2) (by omega)]
  have hcast : ((2 * n + 1 : ℕ) : F) = (2 : F) * (n : F) + 1 := by
    push_cast
    ring
  have hcoeff : PowerSeries.coeff n Δ =
      PowerSeries.coeff n U - PowerSeries.coeff n V := by
    simp [Δ]
  unfold odeResidual
  simp only [map_add]
  rw [hcast, ← hcoeff]
  linear_combination hleft - hcube - hquad

theorem ode_prefix_unique
    {F : Type*} [Field F] (U V : PowerSeries F) (a b : F) (degree : ℕ)
    (denominators : ∀ n ≤ degree, ((2 * n + 1 : ℕ) : F) ≠ 0)
    (constantU : PowerSeries.coeff 0 U = 1)
    (constantV : PowerSeries.coeff 0 V = 1)
    (odeU : ∀ n ≤ degree,
      PowerSeries.coeff n ((evenOdeDerivative U) ^ 2) =
        PowerSeries.coeff n
          (U ^ 3 + PowerSeries.C a * PowerSeries.X ^ 2 * U +
            PowerSeries.C b * PowerSeries.X ^ 3))
    (odeV : ∀ n ≤ degree,
      PowerSeries.coeff n ((evenOdeDerivative V) ^ 2) =
        PowerSeries.coeff n
          (V ^ 3 + PowerSeries.C a * PowerSeries.X ^ 2 * V +
            PowerSeries.C b * PowerSeries.X ^ 3)) :
    ∀ n ≤ degree, PowerSeries.coeff n U = PowerSeries.coeff n V := by
  intro n within
  induction n using Nat.strong_induction_on with
  | h n ih =>
      by_cases zero : n = 0
      · subst n
        exact constantU.trans constantV.symm
      · exact ode_coefficient_unique U V a b n (by omega)
          (denominators n within) constantU constantV
          (by
            intro i before
            exact ih i before (by omega))
          (odeU n within) (odeV n within)

theorem actual_zmod_ode_prefix_unique
    (p d : ℕ) [Fact (Nat.Prime p)] (degree : 0 < d)
    (bound : 2 * d + 1 < p) (a b : ZMod p)
    (V : PowerSeries (ZMod p))
    (constantV : PowerSeries.coeff 0 V = 1)
    (odeV : ∀ n ≤ d,
      PowerSeries.coeff n ((evenOdeDerivative V) ^ 2) =
        PowerSeries.coeff n
          (V ^ 3 + PowerSeries.C a * PowerSeries.X ^ 2 * V +
            PowerSeries.C b * PowerSeries.X ^ 3)) :
    ∀ n ≤ d,
      PowerSeries.coeff n V =
        PowerSeries.coeff n
          (actualWpUnit a b (2 * d + 1) (by omega)) := by
  let U := actualWpUnit a b (2 * d + 1) (by omega)
  have h0 : PowerSeries.coeff 0 U = 1 := by
    simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using
      actual_wp_unit_constant a b (2 * d + 1) (by omega)
  have hden : ∀ n ≤ d, ((2 * n + 1 : ℕ) : ZMod p) ≠ 0 := by
    intro n within hz
    have dvd : p ∣ 2 * n + 1 :=
      (ZMod.natCast_eq_zero_iff (2 * n + 1) p).mp hz
    have le : p ≤ 2 * n + 1 := Nat.le_of_dvd (by omega) dvd
    omega
  have hode : ∀ n ≤ d,
      PowerSeries.coeff n ((evenOdeDerivative U) ^ 2) =
        PowerSeries.coeff n
          (U ^ 3 + PowerSeries.C a * PowerSeries.X ^ 2 * U +
            PowerSeries.C b * PowerSeries.X ^ 3) := by
    intro n within
    exact actual_even_zmod_ode_prefix p d degree bound a b n (by omega)
  exact ode_prefix_unique V U a b d hden constantV h0 odeV hode

end Cryptopals.SEAElkiesOdeUniqueness
