import SEAElkiesEvenOde
import SEAElkiesOdeUniqueness

set_option autoImplicit false

/-! Reindex Cauchy products into the exact bounded loops used by the
Python and C# manual Weierstrass ODE coefficient generators. -/
namespace Cryptopals.SEAElkiesOdeHostSums

open SEAElkiesEvenOde
open SEAElkiesOdeUniqueness

theorem square_as_host_sum
    {F : Type*} [Field F] (U : PowerSeries F) (n : ℕ) :
    PowerSeries.coeff n (U ^ 2) =
      ∑ i ∈ Finset.range (n + 1),
        PowerSeries.coeff i U * PowerSeries.coeff (n - i) U := by
  rw [pow_two, PowerSeries.coeff_mul,
    Finset.Nat.sum_antidiagonal_eq_sum_range_succ_mk]

theorem cube_as_host_sum
    {F : Type*} [Field F] (U : PowerSeries F) (n : ℕ) :
    PowerSeries.coeff n (U ^ 3) =
      ∑ i ∈ Finset.range (n + 1),
        ∑ j ∈ Finset.range (n - i + 1),
          PowerSeries.coeff i U * PowerSeries.coeff j U *
            PowerSeries.coeff (n - i - j) U := by
  rw [show U ^ 3 = U * (U * U) by ring, PowerSeries.coeff_mul,
    Finset.Nat.sum_antidiagonal_eq_sum_range_succ_mk]
  simp_rw [PowerSeries.coeff_mul,
    Finset.Nat.sum_antidiagonal_eq_sum_range_succ_mk, Finset.mul_sum]
  apply Finset.sum_congr rfl
  intro i hi
  apply Finset.sum_congr rfl
  intro j hj
  ring

theorem ode_as_host_sums
    {F : Type*} [Field F] (U : PowerSeries F) (a b : F) (n : ℕ)
    (ode : PowerSeries.coeff n ((evenOdeDerivative U) ^ 2) =
      PowerSeries.coeff n
        (U ^ 3 + PowerSeries.C a * PowerSeries.X ^ 2 * U +
          PowerSeries.C b * PowerSeries.X ^ 3)) :
    (∑ i ∈ Finset.range (n + 1),
      (((i : F) - 1) * PowerSeries.coeff i U) *
        ((((n - i : ℕ) : F) - 1) * PowerSeries.coeff (n - i) U)) =
    (∑ i ∈ Finset.range (n + 1),
      ∑ j ∈ Finset.range (n - i + 1),
        PowerSeries.coeff i U * PowerSeries.coeff j U *
          PowerSeries.coeff (n - i - j) U) +
      a * (if 2 ≤ n then PowerSeries.coeff (n - 2) U else 0) +
      b * (if n = 3 then 1 else 0) := by
  have hd (i : ℕ) :
      PowerSeries.coeff i (evenOdeDerivative U) =
        ((i : F) - 1) * PowerSeries.coeff i U := by
    rw [evenOdeDerivative, map_sub, coeff_X_derivative]
    ring
  rw [square_as_host_sum] at ode
  simp_rw [hd] at ode
  simp only [map_add] at ode
  rw [cube_as_host_sum] at ode
  rw [mul_assoc (PowerSeries.C a) (PowerSeries.X ^ 2) U,
    PowerSeries.coeff_C_mul, PowerSeries.coeff_X_pow_mul',
    PowerSeries.coeff_C_mul, PowerSeries.coeff_X_pow] at ode
  exact ode

theorem host_sums_imply_ode
    {F : Type*} [Field F] (U : PowerSeries F) (a b : F) (n : ℕ)
    (host :
      (∑ i ∈ Finset.range (n + 1),
        (((i : F) - 1) * PowerSeries.coeff i U) *
          ((((n - i : ℕ) : F) - 1) * PowerSeries.coeff (n - i) U)) =
      (∑ i ∈ Finset.range (n + 1),
        ∑ j ∈ Finset.range (n - i + 1),
          PowerSeries.coeff i U * PowerSeries.coeff j U *
            PowerSeries.coeff (n - i - j) U) +
        a * (if 2 ≤ n then PowerSeries.coeff (n - 2) U else 0) +
        b * (if n = 3 then 1 else 0)) :
    PowerSeries.coeff n ((evenOdeDerivative U) ^ 2) =
      PowerSeries.coeff n
        (U ^ 3 + PowerSeries.C a * PowerSeries.X ^ 2 * U +
          PowerSeries.C b * PowerSeries.X ^ 3) := by
  have hd (i : ℕ) :
      PowerSeries.coeff i (evenOdeDerivative U) =
        ((i : F) - 1) * PowerSeries.coeff i U := by
    rw [evenOdeDerivative, map_sub, coeff_X_derivative]
    ring
  rw [square_as_host_sum]
  simp_rw [hd]
  simp only [map_add]
  rw [cube_as_host_sum]
  rw [mul_assoc (PowerSeries.C a) (PowerSeries.X ^ 2) U,
    PowerSeries.coeff_C_mul, PowerSeries.coeff_X_pow_mul',
    PowerSeries.coeff_C_mul, PowerSeries.coeff_X_pow]
  exact host

theorem residual_as_host_sums
    {F : Type*} [Field F] (U : PowerSeries F) (a b : F) (n : ℕ) :
    odeResidual U a b n =
      (∑ i ∈ Finset.range (n + 1),
        (((i : F) - 1) * PowerSeries.coeff i U) *
          ((((n - i : ℕ) : F) - 1) * PowerSeries.coeff (n - i) U)) -
      ((∑ i ∈ Finset.range (n + 1),
        ∑ j ∈ Finset.range (n - i + 1),
          PowerSeries.coeff i U * PowerSeries.coeff j U *
            PowerSeries.coeff (n - i - j) U) +
        a * (if 2 ≤ n then PowerSeries.coeff (n - 2) U else 0) +
        b * (if n = 3 then 1 else 0)) := by
  unfold odeResidual
  rw [square_as_host_sum]
  have hd (i : ℕ) :
      PowerSeries.coeff i (evenOdeDerivative U) =
        ((i : F) - 1) * PowerSeries.coeff i U := by
    rw [evenOdeDerivative, map_sub, coeff_X_derivative]
    ring
  simp_rw [hd]
  simp only [map_add]
  rw [cube_as_host_sum]
  rw [mul_assoc (PowerSeries.C a) (PowerSeries.X ^ 2) U,
    PowerSeries.coeff_C_mul, PowerSeries.coeff_X_pow_mul',
    PowerSeries.coeff_C_mul, PowerSeries.coeff_X_pow]

theorem prior_differential_interior
    {F : Type*} [Field F] (W : PowerSeries F) (n : ℕ)
    (positive : 1 ≤ n) (zero : PowerSeries.coeff n W = 0) :
    let f : ℕ → F := fun i =>
      (((i : F) - 1) * PowerSeries.coeff i W) *
        ((((n - i : ℕ) : F) - 1) * PowerSeries.coeff (n - i) W)
    (∑ i ∈ Finset.range (n + 1), f i) =
      ∑ i ∈ Finset.range (n - 1), f (i + 1) := by
  dsimp only
  let f : ℕ → F := fun i =>
    (((i : F) - 1) * PowerSeries.coeff i W) *
      ((((n - i : ℕ) : F) - 1) * PowerSeries.coeff (n - i) W)
  have h0 : f 0 = 0 := by
    simp [f, zero]
  have hn : f n = 0 := by
    simp [f, zero]
  have split : (∑ i ∈ Finset.range (n + 1), f i) =
      f 0 + (∑ i ∈ Finset.range (n - 1), f (i + 1)) + f n := by
    rw [Finset.sum_range_succ]
    have h : n - 1 + 1 = n := by omega
    conv_lhs => lhs; rw [← h, Finset.sum_range_succ']
    ring
  simpa only [h0, hn, zero_add, add_zero] using split

end Cryptopals.SEAElkiesOdeHostSums
