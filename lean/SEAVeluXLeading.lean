import SEAVeluPairLocalExpansion
import Mathlib.Tactic

set_option autoImplicit false

/-! The normalized Vélu x-sum preserves the source unit's constant and
linear cells; every paired correction begins at degree two. -/
namespace Cryptopals.SEAVeluXLeading

open PowerSeries SEAVeluPairLocalExpansion

theorem pair_normalized_low
    {F : Type*} [Field F] (a b u : F) (U : PowerSeries F)
    (n : ℕ) (low : n < 2) :
    coeff n (pairNormalizedX a b u U) = coeff n U := by
  have hsecond :
      coeff n (C (2 * (3 * u ^ 2 + a)) * X ^ 2 *
        (denominator U u)⁻¹) = 0 := by
    rw [mul_assoc, PowerSeries.coeff_C_mul,
      PowerSeries.coeff_X_pow_mul']
    simp [show ¬2 ≤ n by omega]
  have hthird :
      coeff n (C (4 * (u ^ 3 + a * u + b)) * X ^ 3 *
        ((denominator U u)⁻¹) ^ 2) = 0 := by
    rw [mul_assoc, PowerSeries.coeff_C_mul,
      PowerSeries.coeff_X_pow_mul']
    simp [show ¬3 ≤ n by omega]
  simp only [pairNormalizedX, map_add, hsecond, hthird,
    add_zero]

theorem normalized_velu_x_low
    {F : Type*} [Field F] (a b : F) (U : PowerSeries F)
    (roots : List F) (n : ℕ) (low : n < 2) :
    coeff n (normalizedVeluX a b U roots) = coeff n U := by
  induction roots with
  | nil => rfl
  | cons u rest ih =>
      simp only [normalizedVeluX, map_add, map_sub,
        pair_normalized_low a b u U n low, ih]
      ring

end Cryptopals.SEAVeluXLeading
