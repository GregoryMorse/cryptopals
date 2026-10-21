import Mathlib.RingTheory.LaurentSeries
import Mathlib.Tactic

set_option autoImplicit false

/-! A source residual divisible by `z^(2d+1)` remains above every
retained even target cell after its `z^-3` pole and multiplication by
a regular cyclic Vélu Jacobian. -/
namespace Cryptopals.SEAVeluDifferentialOrder

theorem regular_factor_preserves_residual_order
    {F : Type*} [Field F] (d : ℕ) (T U : PowerSeries F) :
    (HahnSeries.single (-3) 1 *
        (((PowerSeries.X : PowerSeries F) ^ (2 * d + 1) * T :
          PowerSeries F) : LaurentSeries F)) *
        (U : LaurentSeries F) =
      HahnSeries.single (((2 * d : ℕ) : ℤ) - 2) 1 *
        ((T * U : PowerSeries F) : LaurentSeries F) := by
  simp only [PowerSeries.coe_mul, PowerSeries.coe_pow,
    PowerSeries.coe_X]
  have hmono :
      (HahnSeries.single (-3) (1 : F) : LaurentSeries F) *
          HahnSeries.single 1 1 ^ (2 * d + 1) =
        HahnSeries.single (((2 * d : ℕ) : ℤ) - 2) 1 := by
    rw [HahnSeries.single_pow, HahnSeries.single_mul_single]
    simp only [one_pow, mul_one, nsmul_eq_mul]
    have hidx : (-3 : ℤ) + ((2 * d + 1 : ℕ) : ℤ) =
        ((2 * d : ℕ) : ℤ) - 2 := by omega
    rw [hidx]
  calc
    (HahnSeries.single (-3) (1 : F) *
        (HahnSeries.single 1 1 ^ (2 * d + 1) *
          (T : LaurentSeries F))) * (U : LaurentSeries F) =
      (HahnSeries.single (-3) 1 *
        HahnSeries.single 1 1 ^ (2 * d + 1)) *
          ((T : LaurentSeries F) * (U : LaurentSeries F)) := by ring
    _ = _ := by rw [hmono]

end Cryptopals.SEAVeluDifferentialOrder
