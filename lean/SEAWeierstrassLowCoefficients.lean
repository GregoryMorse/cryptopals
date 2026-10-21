import Mathlib.RingTheory.PowerSeries.Basic
import Mathlib.Tactic

set_option autoImplicit false

/-! A normalized Laurent expansion at infinity determines the first three
Weierstrass coefficients. This calculation is independent of Vélu's formulas. -/
namespace Cryptopals.SEAWeierstrassLowCoefficients

open PowerSeries

private theorem coeff_mul_low
    {F : Type*} [Field F] (A B : PowerSeries F)
    (hA : ∀ n : ℕ, n < 4 → coeff n A = if n = 0 then 1 else 0)
    (hB : ∀ n : ℕ, n < 4 → coeff n B = if n = 0 then 1 else 0)
    (n : ℕ) (hn : n < 4) :
    coeff n (A * B) = if n = 0 then 1 else 0 := by
  rw [coeff_mul]
  interval_cases n <;> simp [Finset.antidiagonal, hA, hB]

private theorem coeff_pow_low
    {F : Type*} [Field F] (A : PowerSeries F)
    (hA : ∀ n : ℕ, n < 4 → coeff n A = if n = 0 then 1 else 0)
    (k : ℕ) : ∀ (n : ℕ), n < 4 →
    coeff n (A ^ k) = if n = 0 then 1 else 0 := by
  induction k with
  | zero => intro n hn; simp
  | succ k ih =>
      intro n hn
      rw [pow_succ]
      exact coeff_mul_low (A ^ k) A ih hA n hn

private theorem coeff_shift_low
    {F : Type*} [Field F] (A : PowerSeries F)
    (hA : ∀ n : ℕ, n < 4 → coeff n A = if n = 0 then 1 else 0)
    (c : F) (k n : ℕ) (hn : n < 4) :
    coeff n (C c * (X ^ k * A)) =
      if k = n then c else 0 := by
  rw [coeff_C_mul, coeff_X_pow_mul']
  by_cases hkn : k ≤ n
  · rw [ite_eq_left hkn]
    by_cases heq : k = n
    · subst n
      simp [hA 0 (by decide)]
    · have hlt : k < n := lt_of_le_of_ne hkn heq
      rw [hA (n - k) (by omega)]
      have hnonzero : n - k ≠ 0 := by omega
      simp [hnonzero, heq]
  · simp [hkn, ne_of_gt (Nat.lt_of_not_ge hkn)]

theorem normalized_equation_forces_short
    {F : Type*} [Field F] (A B : PowerSeries F)
    (hA : ∀ n : ℕ, n < 4 → coeff n A = if n = 0 then 1 else 0)
    (hB : ∀ n : ℕ, n < 4 → coeff n B = if n = 0 then 1 else 0)
    (a₁ a₂ a₃ a₄ a₆ : F)
    (equation : B ^ 2 - C a₁ * (X * (A * B)) - C a₃ * (X ^ 3 * B) =
      A ^ 3 + C a₂ * (X ^ 2 * A ^ 2) + C a₄ * (X ^ 4 * A) +
        C a₆ * (X ^ 6 * (1 : PowerSeries F))) :
    a₁ = 0 ∧ a₂ = 0 ∧ a₃ = 0 := by
  have hAB : ∀ n : ℕ, n < 4 → coeff n (A * B) = if n = 0 then 1 else 0 :=
    coeff_mul_low A B hA hB
  have h1 := congrArg (coeff 1) equation
  have h2 := congrArg (coeff 2) equation
  have h3 := congrArg (coeff 3) equation
  simp only [map_sub, map_add] at h1 h2 h3
  simp [coeff_pow_low A hA, coeff_pow_low B hB,
    coeff_shift_low B hB,
    coeff_shift_low (A ^ 2) (coeff_pow_low A hA 2),
    coeff_shift_low A hA] at h1 h2 h3
  have hA0 : constantCoeff A = 1 := by
    simpa using hA 0 (by decide)
  have hB0 : constantCoeff B = 1 := by
    simpa using hB 0 (by decide)
  simp [hA0, hB0, hAB 1 (by decide), hAB 2 (by decide)] at h1 h2 h3
  constructor
  · exact h1
  constructor
  · simpa [h1] using h2.symm
  · simpa [h1] using h3

end Cryptopals.SEAWeierstrassLowCoefficients
