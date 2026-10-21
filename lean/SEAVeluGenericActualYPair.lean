import SEAVeluGenericFunctionFieldLift
import SEAVeluYCorrectionCells

set_option autoImplicit false

/-! An exact power-series witness for one opposite-point correction to the
actual Vélu ordinate, valid over an arbitrary field. -/
namespace Cryptopals.SEAVeluGenericActualYPair

open SEAVeluGenericFunctionFieldLift
open SEAElkiesInvariantXUnit SEAElkiesInvariantCurveEquation
open SEAVeluYCorrectionCells

theorem actual_pair_y_correction_explicit
    {F : Type*} [Field F] (a b u : F) (limit : Nat)
    (positive : 1 ≤ limit) :
    let B := invariantXUnit a b limit positive
    let C0 := invariantYUnit a b limit positive
    let X := sourceX a b limit positive
    let Y := sourceY a b limit positive
    Y *
      (-(2 * (3 * (HahnSeries.C u : LaurentSeries F) ^ 2 +
            HahnSeries.C a) / (X - HahnSeries.C u) ^ 2) -
        8 * ((HahnSeries.C u : LaurentSeries F) ^ 3 +
            HahnSeries.C a * HahnSeries.C u + HahnSeries.C b) /
            (X - HahnSeries.C u) ^ 3) =
      HahnSeries.single 1 1 *
        (pairedUnit B C0 u (2 * (3 * u ^ 2 + a))
          (8 * (u ^ 3 + a * u + b)) : LaurentSeries F) := by
  dsimp only
  let B := invariantXUnit a b limit positive
  let C0 := invariantYUnit a b limit positive
  have hb0 : PowerSeries.constantCoeff B = 1 :=
    invariant_x_unit_constant a b limit positive
  have h := paired_y_correction_explicit B C0 u
    (2 * (3 * u ^ 2 + a)) (8 * (u ^ 3 + a * u + b)) hb0
  dsimp only at h
  have hz2 :
      (HahnSeries.single 1 (1 : F) : LaurentSeries F)⁻¹ ^ 2 =
        HahnSeries.single (-2) 1 := by
    simp [HahnSeries.inv_single, HahnSeries.single_pow]
  have hz3 :
      (HahnSeries.single 1 (1 : F) : LaurentSeries F)⁻¹ ^ 3 =
        HahnSeries.single (-3) 1 := by
    simp [HahnSeries.inv_single, HahnSeries.single_pow]
  rw [hz2, hz3] at h
  simpa only [B, C0, sourceX, sourceY, map_mul, map_add, map_pow,
    map_ofNat, neg_div] using h

end Cryptopals.SEAVeluGenericActualYPair
