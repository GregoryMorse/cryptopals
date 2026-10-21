import SEAElkiesRawInvariantDensity
import Mathlib.Data.ZMod.Basic
import Mathlib.RingTheory.PowerSeries.Substitution

set_option autoImplicit false

/-! Finite integration of the actual short curve's raw invariant density.
The SEA host needs only a bounded prefix, and its accepted branch guarantees
the denominators of that prefix. Globally in characteristic p, an arbitrary
power series need not have an antiderivative because p-th coefficients cannot
be integrated by division; the cutoff is therefore part of the definition. -/
namespace Cryptopals.SEAElkiesFiniteInvariantParameter

open SEAElkiesRawInvariantDensity

noncomputable def finiteInvariantParameter
    {F : Type*} [Field F] (a b : F) (limit : ℕ) : PowerSeries F :=
  PowerSeries.mk fun n =>
    if n = 0 then 0 else if n ≤ limit then
      PowerSeries.coeff (n - 1) (rawDensity a b) / (n : F)
    else 0

theorem finite_parameter_constant
    {F : Type*} [Field F] (a b : F) (limit : ℕ) :
    PowerSeries.constantCoeff (finiteInvariantParameter a b limit) = 0 := by
  rw [← PowerSeries.coeff_zero_eq_constantCoeff_apply]
  simp [finiteInvariantParameter]

theorem finite_parameter_coefficient
    {F : Type*} [Field F] (a b : F) (limit n : ℕ)
    (positive : 0 < n) (within : n ≤ limit) :
    PowerSeries.coeff n (finiteInvariantParameter a b limit) =
      PowerSeries.coeff (n - 1) (rawDensity a b) / (n : F) := by
  simp [finiteInvariantParameter, ne_of_gt positive, within]

theorem finite_parameter_linear
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (within : 1 ≤ limit) :
    PowerSeries.coeff 1 (finiteInvariantParameter a b limit) = 1 := by
  rw [finite_parameter_coefficient a b limit 1 (by omega) within]
  simp [raw_density_constant]

theorem finite_parameter_even_coefficient_zero
    {F : Type*} [Field F] (a b : F) (limit n : ℕ)
    (h2 : (2 : F) ≠ 0) (positive : 0 < n) (even : Even n) :
    PowerSeries.coeff n (finiteInvariantParameter a b limit) = 0 := by
  by_cases within : n ≤ limit
  · rw [finite_parameter_coefficient a b limit n positive within]
    have odd : Odd (n - 1) := by
      obtain ⟨k, hk⟩ := even
      refine ⟨k - 1, ?_⟩
      omega
    rw [raw_density_odd_coefficient_zero a b (n - 1) h2 odd, zero_div]
  · simp [finiteInvariantParameter, ne_of_gt positive, within]

theorem finite_parameter_odd
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (h2 : (2 : F) ≠ 0) :
    PowerSeries.rescale (-1 : F) (finiteInvariantParameter a b limit) =
      -(finiteInvariantParameter a b limit) := by
  ext n
  rw [PowerSeries.coeff_rescale, map_neg]
  rcases Nat.even_or_odd n with even | odd
  · by_cases zero : n = 0
    · subst n
      simp [finite_parameter_constant]
    · have hz := finite_parameter_even_coefficient_zero a b limit n h2
        (Nat.pos_of_ne_zero zero) even
      rw [hz]
      simp
  · rw [odd.neg_one_pow]
    ring

theorem finite_parameter_derivative_prefix
    {F : Type*} [Field F] (a b : F) (limit n : ℕ)
    (within : n + 1 ≤ limit) (denominator : ((n + 1 : ℕ) : F) ≠ 0) :
    PowerSeries.coeff n
      (PowerSeries.derivative (finiteInvariantParameter a b limit)) =
        PowerSeries.coeff n (rawDensity a b) := by
  rw [PowerSeries.coeff_derivative,
    finite_parameter_coefficient a b limit (n + 1) (by omega) within]
  have hn : n + 1 - 1 = n := by omega
  rw [hn]
  simpa only [Nat.cast_add, Nat.cast_one] using
    (div_mul_cancel₀ (PowerSeries.coeff n (rawDensity a b)) denominator)

/-- In the accepted SEA range, every coefficient needed to integrate the
raw invariant differential has an invertible denominator. -/
theorem finite_parameter_zmod_derivative_prefix
    (p d : ℕ) [Fact (Nat.Prime p)] (bound : 2 * d + 1 < p)
    (a b : ZMod p) (n : ℕ) (within : n < 2 * d + 1) :
    PowerSeries.coeff n
      (PowerSeries.derivative (finiteInvariantParameter a b (2 * d + 1))) =
        PowerSeries.coeff n (rawDensity a b) := by
  apply finite_parameter_derivative_prefix a b (2 * d + 1) n (by omega)
  intro hz
  have dvd : p ∣ n + 1 := (ZMod.natCast_eq_zero_iff (n + 1) p).mp hz
  have le : p ≤ n + 1 := Nat.le_of_dvd (by omega) dvd
  omega

/-- The bounded integral is still a full formal coordinate: its linear
coefficient is one, so it admits a unique compositional inverse. -/
noncomputable def inverseFiniteParameter
    {F : Type*} [Field F] (a b : F) (limit : ℕ) (positive : 1 ≤ limit) :
    PowerSeries F :=
  (finiteInvariantParameter a b limit).substInvOfIsUnit
    (by rw [finite_parameter_linear a b limit positive]; exact isUnit_one)

theorem finite_parameter_inverse_right
    {F : Type*} [Field F] (a b : F) (limit : ℕ) (positive : 1 ≤ limit) :
    PowerSeries.subst (inverseFiniteParameter a b limit positive)
      (finiteInvariantParameter a b limit) = PowerSeries.X := by
  let P := finiteInvariantParameter a b limit
  have h0 : PowerSeries.constantCoeff P = 0 :=
    finite_parameter_constant a b limit
  have h1 : IsUnit (PowerSeries.coeff 1 P) := by
    rw [finite_parameter_linear a b limit positive]
    exact isUnit_one
  exact PowerSeries.subst_substInvOfIsUnit_right P h0 h1

theorem finite_parameter_inverse_left
    {F : Type*} [Field F] (a b : F) (limit : ℕ) (positive : 1 ≤ limit) :
    PowerSeries.subst (finiteInvariantParameter a b limit)
      (inverseFiniteParameter a b limit positive) = PowerSeries.X := by
  let P := finiteInvariantParameter a b limit
  have h0 : PowerSeries.constantCoeff P = 0 :=
    finite_parameter_constant a b limit
  have h1 : IsUnit (PowerSeries.coeff 1 P) := by
    rw [finite_parameter_linear a b limit positive]
    exact isUnit_one
  exact PowerSeries.subst_substInvOfIsUnit_left P h0 h1

/-- Exact chain rule for the finite parameter and its full formal inverse.
Its derivative can then be replaced by the raw invariant density through
the proved prefix, without claiming a global positive-characteristic log. -/
theorem finite_parameter_inverse_chain
    {F : Type*} [Field F] (a b : F) (limit : ℕ) (positive : 1 ≤ limit) :
    PowerSeries.subst (inverseFiniteParameter a b limit positive)
        (PowerSeries.derivative (finiteInvariantParameter a b limit)) *
      PowerSeries.derivative (inverseFiniteParameter a b limit positive) = 1 := by
  let P := finiteInvariantParameter a b limit
  let Q := inverseFiniteParameter a b limit positive
  have hq0 : PowerSeries.constantCoeff Q = 0 := by
    simp [Q, inverseFiniteParameter]
  have hq : PowerSeries.HasSubst Q :=
    PowerSeries.HasSubst.of_constantCoeff_zero' hq0
  have chain := PowerSeries.derivative_subst (f := P) hq
  rw [finite_parameter_inverse_right a b limit positive,
    PowerSeries.derivative_X] at chain
  exact chain.symm

end Cryptopals.SEAElkiesFiniteInvariantParameter
