import SEAElkiesLaurentDerivative
import Mathlib.RingTheory.PowerSeries.Inverse
import Mathlib.Tactic

set_option autoImplicit false

/-! A Laurent-only logarithmic derivative rule for a pole-cleared kernel.
It avoids assuming that Mathlib's linear-map derivative has been packaged as
a derivation on the entire Laurent field. -/
namespace Cryptopals.SEAElkiesLaurentPoleRule

open SEAElkiesLaurentDerivative

theorem single_one_pow
    {F : Type*} [Field F] (d : ℕ) :
    (HahnSeries.single 1 (1 : F) : LaurentSeries F) ^ d =
      HahnSeries.single (d : ℤ) 1 := by
  rw [HahnSeries.single_pow]
  simp

theorem log_derivative_coe_power_series
    {F : Type*} [Field F] (H : PowerSeries F)
    (unit : PowerSeries.constantCoeff H ≠ 0) :
    LaurentSeries.derivative F (H : LaurentSeries F) /
        (H : LaurentSeries F) =
      ((PowerSeries.derivative H * H⁻¹ : PowerSeries F) : LaurentSeries F) := by
  have mapped := congrArg (fun q : PowerSeries F => (q : LaurentSeries F))
    (PowerSeries.mul_inv_cancel H unit)
  simp only [PowerSeries.coe_mul, PowerSeries.coe_one] at mapped
  have coeInv : ((H⁻¹ : PowerSeries F) : LaurentSeries F) =
      (H : LaurentSeries F)⁻¹ := eq_inv_of_mul_eq_one_right mapped
  rw [derivative_coe_power_series]
  simp only [PowerSeries.coe_mul, coeInv, div_eq_mul_inv]

theorem pole_cleared_laurent_first
    {F : Type*} [Field F] (K H : LaurentSeries F) (d : ℕ)
    (kernelNonzero : K ≠ 0) (cleared :
      H = (HahnSeries.single 1 (1 : F) : LaurentSeries F) ^ d * K) :
    LaurentSeries.derivative F K / K =
      LaurentSeries.derivative F H / H -
        (d : LaurentSeries F) * HahnSeries.single (-1) 1 := by
  let M : LaurentSeries F := HahnSeries.single (-(d : ℤ)) 1
  have hM : M ≠ 0 := by simp [M]
  have hcancel : M *
      (HahnSeries.single 1 (1 : F) : LaurentSeries F) ^ d = 1 := by
    rw [single_one_pow]
    simp [M, HahnSeries.single_mul_single]
  have hK : K = M * H := by
    rw [cleared, ← mul_assoc, hcancel, one_mul]
  have hH : H ≠ 0 := by
    rw [cleared]
    exact mul_ne_zero (by simp) kernelNonzero
  have hder : LaurentSeries.derivative F (M * H) =
      HahnSeries.single (-(d : ℤ) - 1) (-(d : F)) * H +
        M * LaurentSeries.derivative F H := by
    simpa only [M, Int.cast_neg, Int.cast_natCast] using
      derivative_single_mul (F := F) (-(d : ℤ)) H
  have hshift : HahnSeries.single (-(d : ℤ) - 1) (-(d : F)) =
      -((d : LaurentSeries F) * HahnSeries.single (-1) 1 * M) := by
    change HahnSeries.single (-(d : ℤ) - 1) (-(d : F)) =
      -(HahnSeries.single 0 (d : F) *
        HahnSeries.single (-1) 1 * HahnSeries.single (-(d : ℤ)) 1)
    rw [HahnSeries.single_mul_single, HahnSeries.single_mul_single]
    simp
    rw [show -(d : ℤ) - 1 = -1 + -(d : ℤ) by omega]
  rw [hK, hder, hshift]
  field_simp [hM, hH]
  ring

theorem pole_cleared_laurent_second
    {F : Type*} [Field F] (K H : LaurentSeries F) (d : ℕ)
    (kernelNonzero : K ≠ 0) (cleared :
      H = (HahnSeries.single 1 (1 : F) : LaurentSeries F) ^ d * K) :
    LaurentSeries.derivative F
        (LaurentSeries.derivative F K / K) =
      LaurentSeries.derivative F
          (LaurentSeries.derivative F H / H) +
        (d : LaurentSeries F) * HahnSeries.single (-2) 1 := by
  have first := pole_cleared_laurent_first K H d kernelNonzero cleared
  have derived := congrArg (LaurentSeries.derivative F) first
  rw [map_sub] at derived
  have hmon : (d : LaurentSeries F) * HahnSeries.single (-1) 1 =
      HahnSeries.single (-1) (d : F) := by
    change HahnSeries.single 0 (d : F) * HahnSeries.single (-1) 1 = _
    rw [HahnSeries.single_mul_single]
    simp
  have hder : LaurentSeries.derivative F
      (HahnSeries.single (-1) (d : F)) =
        HahnSeries.single (-2) (-(d : F)) := by
    rw [LaurentSeries.derivative_apply, LaurentSeries.hasseDeriv_single]
    simp
  have hresult : LaurentSeries.derivative F
      ((d : LaurentSeries F) * HahnSeries.single (-1) 1) =
        -((d : LaurentSeries F) * HahnSeries.single (-2) 1) := by
    rw [hmon, hder]
    change HahnSeries.single (-2) (-(d : F)) =
      -(HahnSeries.single 0 (d : F) * HahnSeries.single (-2) 1)
    rw [HahnSeries.single_mul_single]
    simp
  rw [hresult] at derived
  linear_combination derived

end Cryptopals.SEAElkiesLaurentPoleRule
