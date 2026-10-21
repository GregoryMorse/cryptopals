import SEAWeierstrassLowCoefficients
import Mathlib.Tactic

set_option autoImplicit false

/-! Extract the two remaining short-Weierstrass coefficients from the
normalized x/y equation once their first nontrivial local cells agree
with preservation of the invariant differential. -/
namespace Cryptopals.SEAVeluTargetCoeffFromXY

open PowerSeries

private theorem square_four
    {F : Type*} [Field F] (P : PowerSeries F)
    (h : ∀ n : ℕ, n < 4 → coeff n P = if n = 0 then 1 else 0) :
    coeff 4 (P ^ 2) = 2 * coeff 4 P := by
  rw [pow_two, coeff_mul]
  simp [Finset.antidiagonal, h 0 (by decide), h 1 (by decide),
    h 2 (by decide), h 3 (by decide)]
  ring

private theorem square_six
    {F : Type*} [Field F] (P : PowerSeries F)
    (h : ∀ n : ℕ, n < 4 → coeff n P = if n = 0 then 1 else 0) :
    coeff 6 (P ^ 2) = 2 * coeff 6 P := by
  rw [pow_two, coeff_mul]
  simp [Finset.antidiagonal, h 0 (by decide), h 1 (by decide),
    h 2 (by decide), h 3 (by decide)]
  ring

private theorem square_low
    {F : Type*} [Field F] (P : PowerSeries F)
    (h : ∀ n : ℕ, n < 4 → coeff n P = if n = 0 then 1 else 0) :
    ∀ n : ℕ, n < 4 → coeff n (P ^ 2) = if n = 0 then 1 else 0 := by
  intro n hn
  interval_cases n <;>
    simp [pow_two, coeff_mul, Finset.antidiagonal,
      h 0 (by decide), h 1 (by decide), h 2 (by decide), h 3 (by decide)]

private theorem cube_four
    {F : Type*} [Field F] (P : PowerSeries F)
    (h : ∀ n : ℕ, n < 4 → coeff n P = if n = 0 then 1 else 0) :
    coeff 4 (P ^ 3) = 3 * coeff 4 P := by
  rw [show P ^ 3 = P ^ 2 * P by ring, coeff_mul]
  simp [Finset.antidiagonal, square_low P h 0 (by decide),
    square_low P h 1 (by decide), square_low P h 2 (by decide),
    square_low P h 3 (by decide), square_four P h,
    h 0 (by decide), h 1 (by decide), h 2 (by decide), h 3 (by decide)]
  ring

private theorem cube_six
    {F : Type*} [Field F] (P : PowerSeries F)
    (h : ∀ n : ℕ, n < 4 → coeff n P = if n = 0 then 1 else 0) :
    coeff 6 (P ^ 3) = 3 * coeff 6 P := by
  rw [show P ^ 3 = P ^ 2 * P by ring, coeff_mul]
  simp [Finset.antidiagonal, square_low P h 0 (by decide),
    square_low P h 1 (by decide), square_low P h 2 (by decide),
    square_low P h 3 (by decide), square_four P h,
    square_six P h, h 0 (by decide), h 1 (by decide),
    h 2 (by decide), h 3 (by decide)]
  ring

/-- The coefficient-four and coefficient-six form of Vélu's target rule.
The two y-cell premises are precisely the local invariant-differential
compatibility that still has to be transported for the actual quotient. -/
theorem target_coefficients_of_normalized_xy
    {F : Type*} [Field F] (A B : PowerSeries F)
    (hA : ∀ n : ℕ, n < 4 → coeff n A = if n = 0 then 1 else 0)
    (hB : ∀ n : ℕ, n < 4 → coeff n B = if n = 0 then 1 else 0)
    (hd4 : coeff 4 B = -coeff 4 A)
    (hd6 : coeff 6 B = -(2 * coeff 6 A))
    (a₄ a₆ : F)
    (equation : B ^ 2 = A ^ 3 +
      C a₄ * (X ^ 4 * A) + C a₆ * X ^ 6) :
    a₄ = -(5 * coeff 4 A) ∧ a₆ = -(7 * coeff 6 A) := by
  have h4 := congrArg (coeff 4) equation
  have h6 := congrArg (coeff 6) equation
  simp only [map_add, square_four B hB, cube_four A hA,
    coeff_C_mul_X_pow] at h4
  simp only [map_add, square_six B hB, cube_six A hA,
    coeff_C_mul_X_pow] at h6
  rw [coeff_C_mul, coeff_X_pow_mul', hA 0 (by decide)] at h4
  rw [coeff_C_mul, coeff_X_pow_mul', hA 2 (by decide)] at h6
  norm_num at h4 h6
  rw [hd4] at h4
  rw [hd6] at h6
  constructor
  · linear_combination -h4
  · linear_combination -h6

end Cryptopals.SEAVeluTargetCoeffFromXY
