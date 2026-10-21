import SEAVeluYRegularSeries
import SEAElkiesActualFunctionFieldLift

set_option autoImplicit false

/-! One actual cyclic Vélu y-pair contributes a regular term beginning at
positive invariant-parameter order. -/
namespace Cryptopals.SEAElkiesActualVeluYRegular

open QuadraticTwistCount SEAElkiesActualFunctionFieldLift
open SEAElkiesInvariantXUnit SEAElkiesInvariantCurveEquation
open SEAVeluYRegularSeries

theorem actual_pair_y_correction_regular
    (p d : ℕ) [Fact (Nat.Prime p)] (a b u : ZMod p) :
    let X := sourceX p d a b
    let Y := sourceY p d a b
    ∃ V : PowerSeries (ZMod p),
      Y *
        (-(2 * (3 * (HahnSeries.C u : LaurentSeries (ZMod p)) ^ 2 +
              HahnSeries.C a) / (X - HahnSeries.C u) ^ 2) -
          8 * ((HahnSeries.C u : LaurentSeries (ZMod p)) ^ 3 +
              HahnSeries.C a * HahnSeries.C u + HahnSeries.C b) /
              (X - HahnSeries.C u) ^ 3) =
        HahnSeries.single 1 1 * (V : LaurentSeries (ZMod p)) := by
  dsimp only
  let B := invariantXUnit a b (2 * d + 1) (by omega)
  let C := invariantYUnit a b (2 * d + 1) (by omega)
  have hB : PowerSeries.constantCoeff B = 1 :=
    invariant_x_unit_constant a b (2 * d + 1) (by omega)
  have h := paired_y_correction_is_regular B C u
    (2 * (3 * u ^ 2 + a)) (8 * (u ^ 3 + a * u + b)) hB
  dsimp only at h
  have hz2 :
      (HahnSeries.single 1 (1 : ZMod p) : LaurentSeries (ZMod p))⁻¹ ^ 2 =
        HahnSeries.single (-2) 1 := by
    simp [HahnSeries.inv_single, HahnSeries.single_pow]
  have hz3 :
      (HahnSeries.single 1 (1 : ZMod p) : LaurentSeries (ZMod p))⁻¹ ^ 3 =
        HahnSeries.single (-3) 1 := by
    simp [HahnSeries.inv_single, HahnSeries.single_pow]
  rw [hz2, hz3] at h
  simpa only [B, C, sourceX, sourceY, map_mul, map_add, map_pow,
    map_ofNat, neg_div] using h

end Cryptopals.SEAElkiesActualVeluYRegular
