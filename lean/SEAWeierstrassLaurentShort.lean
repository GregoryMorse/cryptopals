import SEAWeierstrassLowCoefficients
import Mathlib.RingTheory.LaurentSeries

set_option autoImplicit false
set_option maxHeartbeats 800000

/-! Pass the low-coefficient comparison from a genuine Laurent curve equation
to normalized power series. -/
namespace Cryptopals.SEAWeierstrassLaurentShort

open PowerSeries SEAWeierstrassLowCoefficients

theorem normalized_laurent_equation
    {F : Type*} [Field F]
    (A B : PowerSeries F)
    (x y : LaurentSeries F) (a₁ a₂ a₃ a₄ a₆ : F)
    (hx : (((X : PowerSeries F) : LaurentSeries F) ^ 2) * x =
      (A : LaurentSeries F))
    (hy : (((X : PowerSeries F) : LaurentSeries F) ^ 3) * y =
      -(B : LaurentSeries F))
    (equation : y ^ 2 + algebraMap F (LaurentSeries F) a₁ * x * y +
        algebraMap F (LaurentSeries F) a₃ * y =
      x ^ 3 + algebraMap F (LaurentSeries F) a₂ * x ^ 2 +
        algebraMap F (LaurentSeries F) a₄ * x +
        algebraMap F (LaurentSeries F) a₆) :
    B ^ 2 - C a₁ * (X * (A * B)) - C a₃ * (X ^ 3 * B) =
      A ^ 3 + C a₂ * (X ^ 2 * A ^ 2) + C a₄ * (X ^ 4 * A) +
        C a₆ * (X ^ 6 * (1 : PowerSeries F)) := by
  let z : LaurentSeries F := HahnSeries.single 1 1
  have hxz : z ^ 2 * x = (A : LaurentSeries F) := by
    simpa only [z, PowerSeries.coe_X] using hx
  have hyz : z ^ 3 * y = -(B : LaurentSeries F) := by
    simpa only [z, PowerSeries.coe_X] using hy
  have hBneg : (B : LaurentSeries F) = -(z ^ 3 * y) := by
    simpa only [neg_neg] using (congrArg Neg.neg hyz).symm
  have hcurve := equation
  simp only [LaurentSeries.algebraMap_apply] at hcurve
  have hnormalized :
      (B ^ 2 - C a₁ * (X * (A * B)) - C a₃ * (X ^ 3 * B) : PowerSeries F) =
        A ^ 3 + C a₂ * (X ^ 2 * A ^ 2) + C a₄ * (X ^ 4 * A) +
          C a₆ * (X ^ 6 * (1 : PowerSeries F)) := by
    apply (HahnSeries.ofPowerSeries_injective (Γ := ℤ) (R := F))
    simp only [PowerSeries.coe_sub, PowerSeries.coe_add,
      PowerSeries.coe_mul, map_pow, PowerSeries.coe_X,
      PowerSeries.coe_C, PowerSeries.coe_one]
    calc
      (B : LaurentSeries F) ^ 2 -
          HahnSeries.C a₁ *
            ((HahnSeries.single 1 1 : LaurentSeries F) *
            ((A : LaurentSeries F) * (B : LaurentSeries F))) -
          HahnSeries.C a₃ *
            ((HahnSeries.single 1 1 : LaurentSeries F) ^ 3 * (B : LaurentSeries F)) =
        z ^ 6 * (y ^ 2 + HahnSeries.C a₁ * x * y + HahnSeries.C a₃ * y) := by
              rw [← hxz, hBneg]
              ring
      _ = z ^ 6 *
          (x ^ 3 + HahnSeries.C a₂ * x ^ 2 +
            HahnSeries.C a₄ * x + HahnSeries.C a₆) := by rw [hcurve]
      _ = (A : LaurentSeries F) ^ 3 +
          HahnSeries.C a₂ * (z ^ 2 * (A : LaurentSeries F) ^ 2) +
          HahnSeries.C a₄ * (z ^ 4 * (A : LaurentSeries F)) +
          HahnSeries.C a₆ * (z ^ 6 * 1) := by
              rw [← hxz]
              ring
  exact hnormalized

theorem normalized_laurent_equation_forces_short
    {F : Type*} [Field F]
    (A B : PowerSeries F)
    (hA : ∀ n : ℕ, n < 4 → coeff n A = if n = 0 then 1 else 0)
    (hB : ∀ n : ℕ, n < 4 → coeff n B = if n = 0 then 1 else 0)
    (x y : LaurentSeries F) (a₁ a₂ a₃ a₄ a₆ : F)
    (hx : (((X : PowerSeries F) : LaurentSeries F) ^ 2) * x =
      (A : LaurentSeries F))
    (hy : (((X : PowerSeries F) : LaurentSeries F) ^ 3) * y =
      -(B : LaurentSeries F))
    (equation : y ^ 2 + algebraMap F (LaurentSeries F) a₁ * x * y +
        algebraMap F (LaurentSeries F) a₃ * y =
      x ^ 3 + algebraMap F (LaurentSeries F) a₂ * x ^ 2 +
        algebraMap F (LaurentSeries F) a₄ * x +
        algebraMap F (LaurentSeries F) a₆) :
    a₁ = 0 ∧ a₂ = 0 ∧ a₃ = 0 :=
  normalized_equation_forces_short A B hA hB a₁ a₂ a₃ a₄ a₆
    (normalized_laurent_equation A B x y a₁ a₂ a₃ a₄ a₆ hx hy equation)

end Cryptopals.SEAWeierstrassLaurentShort
