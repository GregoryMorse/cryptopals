import SEAElkiesLaurentDerivative
import SEAVeluYRegularSeries
import Mathlib.RingTheory.PowerSeries.Inverse
import Mathlib.Tactic

set_option autoImplicit false

/-! An ordinate with pole order three makes a positive-order correction
to its ratio a regular power series. -/
namespace Cryptopals.SEAVeluLaurentRegularFactor

theorem correction_ratio_regular
    {F : Type*} [Field F] (C V : PowerSeries F)
    (unit : PowerSeries.constantCoeff C ≠ 0)
    (Q : LaurentSeries F)
    (relation :
      (-(HahnSeries.single (-3) 1 * (C : LaurentSeries F))) * Q =
        -(HahnSeries.single (-3) 1 * (C : LaurentSeries F)) +
          HahnSeries.single 1 1 * (V : LaurentSeries F)) :
    ∃ U : PowerSeries F, Q = (U : LaurentSeries F) := by
  let U : PowerSeries F := 1 - PowerSeries.X ^ 4 * V * C⁻¹
  have hC := congrArg (fun q : PowerSeries F => (q : LaurentSeries F))
    (PowerSeries.mul_inv_cancel C unit)
  simp only [PowerSeries.coe_mul, PowerSeries.coe_one] at hC
  have hCne : (C : LaurentSeries F) ≠ 0 := by
    intro hz
    rw [hz, zero_mul] at hC
    exact zero_ne_one hC
  have hCinv : ((C⁻¹ : PowerSeries F) : LaurentSeries F) =
      (C : LaurentSeries F)⁻¹ := eq_inv_of_mul_eq_one_right hC
  have hYne : -(HahnSeries.single (-3) (1 : F) *
      (C : LaurentSeries F)) ≠ 0 := by
    exact neg_ne_zero.mpr (mul_ne_zero (by simp) hCne)
  have hU :
      (-(HahnSeries.single (-3) 1 * (C : LaurentSeries F))) *
          (U : LaurentSeries F) =
        -(HahnSeries.single (-3) 1 * (C : LaurentSeries F)) +
          HahnSeries.single 1 1 * (V : LaurentSeries F) := by
    simp only [U, PowerSeries.coe_sub, PowerSeries.coe_mul,
      PowerSeries.coe_pow, PowerSeries.coe_X, PowerSeries.coe_one,
      hCinv]
    have hmon : (HahnSeries.single (-3) (1 : F) : LaurentSeries F) *
        HahnSeries.single 1 1 ^ 4 = HahnSeries.single 1 1 := by
      rw [HahnSeries.single_pow, HahnSeries.single_mul_single]
      norm_num
    field_simp [hCne]
    calc
      _ = -(HahnSeries.single (-3) 1 * (C : LaurentSeries F)) +
          (HahnSeries.single (-3) 1 * HahnSeries.single 1 1 ^ 4) *
            (V : LaurentSeries F) := by ring
      _ = _ := by rw [hmon]
  refine ⟨U, ?_⟩
  exact mul_left_cancel₀ hYne (relation.trans hU.symm)

theorem paired_factor_regular
    {F : Type*} [Field F] (B C : PowerSeries F) (u g h : F)
    (Bunit : PowerSeries.constantCoeff B = 1)
    (Cunit : PowerSeries.constantCoeff C ≠ 0) :
    let z : LaurentSeries F := HahnSeries.single 1 1
    let X := z⁻¹ ^ 2 * (B : LaurentSeries F)
    ∃ U : PowerSeries F,
      1 - HahnSeries.C g / (X - HahnSeries.C u) ^ 2 -
          HahnSeries.C h / (X - HahnSeries.C u) ^ 3 =
        (U : LaurentSeries F) := by
  dsimp only
  let z : LaurentSeries F := HahnSeries.single 1 1
  let X := z⁻¹ ^ 2 * (B : LaurentSeries F)
  let Y := -(z⁻¹ ^ 3 * (C : LaurentSeries F))
  let Q : LaurentSeries F :=
    1 - HahnSeries.C g / (X - HahnSeries.C u) ^ 2 -
      HahnSeries.C h / (X - HahnSeries.C u) ^ 3
  obtain ⟨V, hV⟩ :=
    SEAVeluYRegularSeries.paired_y_correction_is_regular
      B C u g h Bunit
  have hY : Y = -(HahnSeries.single (-3) 1 * (C : LaurentSeries F)) := by
    simp [Y, z, HahnSeries.inv_single, HahnSeries.single_pow]
  have hrelation : Y * Q = Y + z * (V : LaurentSeries F) := by
    calc
      Y * Q = Y +
          Y * (-HahnSeries.C g / (X - HahnSeries.C u) ^ 2 -
            HahnSeries.C h / (X - HahnSeries.C u) ^ 3) := by
          dsimp only [Q]
          ring
      _ = _ := by rw [hV]
  rw [hY] at hrelation
  obtain ⟨U, hU⟩ := correction_ratio_regular C V Cunit Q hrelation
  exact ⟨U, hU⟩

end Cryptopals.SEAVeluLaurentRegularFactor
