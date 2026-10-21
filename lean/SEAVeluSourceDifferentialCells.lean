import Mathlib.RingTheory.PowerSeries.Derivative
import Mathlib.Tactic

set_option autoImplicit false

/-! The invariant differential fixes the fourth and sixth ordinate cells
from the abscissa cells in any characteristic other than two. -/
namespace Cryptopals.SEAVeluSourceDifferentialCells

open PowerSeries

theorem source_y_four_six
    {F : Type*} [Field F] (U C₀ : PowerSeries F)
    (h2 : (2 : F) ≠ 0)
    (h4 : coeff 4 (X * derivative U - C (2 : F) * U) =
      coeff 4 (-(C (2 : F) * C₀)))
    (h6 : coeff 6 (X * derivative U - C (2 : F) * U) =
      coeff 6 (-(C (2 : F) * C₀))) :
    coeff 4 C₀ = -coeff 4 U ∧
      coeff 6 C₀ = -(2 * coeff 6 U) := by
  simp only [map_sub, map_neg, coeff_C_mul] at h4 h6
  rw [show X * derivative U = X ^ 1 * derivative U by ring,
    coeff_X_pow_mul', coeff_derivative] at h4 h6
  norm_num at h4 h6
  have hz4 : (2 : F) * (coeff 4 C₀ + coeff 4 U) = 0 := by
    linear_combination h4
  have hz6 : (2 : F) * (coeff 6 C₀ + 2 * coeff 6 U) = 0 := by
    linear_combination h6
  have he4 := (mul_eq_zero.mp hz4).resolve_left h2
  have he6 := (mul_eq_zero.mp hz6).resolve_left h2
  constructor
  · linear_combination he4
  · linear_combination he6

end Cryptopals.SEAVeluSourceDifferentialCells
