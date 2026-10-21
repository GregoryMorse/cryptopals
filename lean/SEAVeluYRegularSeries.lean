import SEAVeluYLocalRegular
import Mathlib.RingTheory.LaurentSeries
import Mathlib.Tactic

set_option autoImplicit false

/-! A Vélu y-pair contributes only positive local powers: after extracting
one parameter factor, the remainder is a genuine power series. -/
namespace Cryptopals.SEAVeluYRegularSeries

open PowerSeries SEAVeluYLocalRegular

theorem paired_y_correction_is_regular
    {F : Type*} [Field F] (B C : PowerSeries F) (u g h : F)
    (B_one : constantCoeff B = 1) :
    let z : LaurentSeries F := HahnSeries.single 1 1
    let X := z⁻¹ ^ 2 * (B : LaurentSeries F)
    let Y := -(z⁻¹ ^ 3 * (C : LaurentSeries F))
    ∃ V : PowerSeries F,
      Y * (-HahnSeries.C g / (X - HahnSeries.C u) ^ 2 -
        HahnSeries.C h / (X - HahnSeries.C u) ^ 3) =
        z * (V : LaurentSeries F) := by
  dsimp only
  let z : LaurentSeries F := HahnSeries.single 1 1
  let S : PowerSeries F := B - PowerSeries.C u * PowerSeries.X ^ 2
  let V : PowerSeries F :=
    PowerSeries.C g * C * S⁻¹ ^ 2 +
      PowerSeries.X ^ 2 * PowerSeries.C h * C * S⁻¹ ^ 3
  have hS0 : constantCoeff S = 1 := by
    simp [S, B_one]
  have hSunit : constantCoeff S ≠ 0 := by
    rw [hS0]
    exact one_ne_zero
  have hSinverse : ((S⁻¹ : PowerSeries F) : LaurentSeries F) =
      (S : LaurentSeries F)⁻¹ := by
    have hm := congrArg (fun q : PowerSeries F =>
      (q : LaurentSeries F)) (PowerSeries.mul_inv_cancel S hSunit)
    simp only [PowerSeries.coe_mul, PowerSeries.coe_one] at hm
    exact eq_inv_of_mul_eq_one_right hm
  have hS : (S : LaurentSeries F) =
      (B : LaurentSeries F) - HahnSeries.C u * z ^ 2 := by
    simp [S, z, PowerSeries.coe_sub, PowerSeries.coe_mul,
      PowerSeries.coe_pow]
  have hz : z ≠ 0 := by simp [z]
  have hV : (V : LaurentSeries F) =
      HahnSeries.C g * (C : LaurentSeries F) /
          (S : LaurentSeries F) ^ 2 +
        z ^ 2 * HahnSeries.C h * (C : LaurentSeries F) /
          (S : LaurentSeries F) ^ 3 := by
    simp only [V, PowerSeries.coe_add, PowerSeries.coe_mul,
      PowerSeries.coe_pow, PowerSeries.coe_C, PowerSeries.coe_X,
      hSinverse]
    dsimp only [z]
    simp only [div_eq_mul_inv, ← inv_pow]
  refine ⟨V, ?_⟩
  have hfactor := paired_y_correction_factor z
    (B : LaurentSeries F) (C : LaurentSeries F)
    (HahnSeries.C u) (HahnSeries.C g) (HahnSeries.C h) hz
  dsimp only at hfactor
  rw [← hS] at hfactor
  exact hfactor.trans (congrArg (z * ·) hV.symm)

end Cryptopals.SEAVeluYRegularSeries
