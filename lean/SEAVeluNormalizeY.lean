import Mathlib.RingTheory.LaurentSeries
import Mathlib.Tactic

set_option autoImplicit false

namespace Cryptopals.SEAVeluNormalizeY

theorem corrected_unit_low
    {F : Type*} [Field F] (C V : PowerSeries F)
    (hC : ∀ n : ℕ, n < 4 → PowerSeries.coeff n C =
      if n = 0 then 1 else 0)
    (n : ℕ) (hn : n < 4) :
    PowerSeries.coeff n (C - PowerSeries.X ^ 4 * V) =
      if n = 0 then 1 else 0 := by
  rw [map_sub, PowerSeries.coeff_X_pow_mul']
  simp [not_le.mpr hn, hC n hn]

/-- A positive-order correction to a pole of order three stays a regular
normalized unit after multiplying by the fourth power of the parameter. -/
theorem normalize_positive_correction
    {F : Type*} [Field F] (C V : PowerSeries F) :
    (HahnSeries.single 3 1 : LaurentSeries F) *
        (-(HahnSeries.single (-3) 1 * (C : LaurentSeries F)) +
          HahnSeries.single 1 1 * (V : LaurentSeries F)) =
      -((C - PowerSeries.X ^ 4 * V : PowerSeries F) : LaurentSeries F) := by
  rw [PowerSeries.coe_sub, PowerSeries.coe_mul, map_pow, PowerSeries.coe_X]
  have hcancel : (HahnSeries.single 3 1 : LaurentSeries F) *
      HahnSeries.single (-3) 1 = 1 := by simp
  have hshift : (HahnSeries.single 3 1 : LaurentSeries F) *
      HahnSeries.single 1 1 = HahnSeries.single 4 1 := by simp
  have hfour : (HahnSeries.single 1 1 : LaurentSeries F) ^ 4 =
      HahnSeries.single 4 1 := by simp [HahnSeries.single_pow]
  calc
    (HahnSeries.single 3 1 : LaurentSeries F) *
        (-(HahnSeries.single (-3) 1 * (C : LaurentSeries F)) +
          HahnSeries.single 1 1 * (V : LaurentSeries F)) =
      -((HahnSeries.single 3 1 * HahnSeries.single (-3) 1 : LaurentSeries F) *
        (C : LaurentSeries F)) +
        (HahnSeries.single 3 1 * HahnSeries.single 1 1 : LaurentSeries F) *
          (V : LaurentSeries F) := by ring
    _ = -((C : LaurentSeries F) -
        (HahnSeries.single 1 1 : LaurentSeries F) ^ 4 * (V : LaurentSeries F)) := by
          rw [hcancel, hshift, hfour]
          ring

end Cryptopals.SEAVeluNormalizeY
