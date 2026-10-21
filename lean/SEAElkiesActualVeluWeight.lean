import SEAElkiesVeluWeightOrder
import SEAElkiesActualFunctionFieldLift

set_option autoImplicit false

/-! Each rational weight in the actual cyclic Vélu error has Laurent order
at least one, with a power-series witness. -/
namespace Cryptopals.SEAElkiesActualVeluWeight

open QuadraticTwistCount SEAElkiesActualFunctionFieldLift
open SEAElkiesInvariantXUnit SEAElkiesInvariantCurveEquation
open SEAElkiesActualYUnit SEAElkiesVeluWeightOrder

theorem actual_pair_weight_regular
    (p d : ℕ) [Fact (Nat.Prime p)] (a b u : ZMod p) :
    let X := sourceX p d a b
    let Y := sourceY p d a b
    ∃ V : PowerSeries (ZMod p),
      (3 * X ^ 2 + HahnSeries.C a) /
          (Y * (X - HahnSeries.C u)) -
        2 * Y / (X - HahnSeries.C u) ^ 2 =
          HahnSeries.single 1 1 * (V : LaurentSeries (ZMod p)) := by
  dsimp only
  let B := invariantXUnit a b (2 * d + 1) (by omega)
  let C := invariantYUnit a b (2 * d + 1) (by omega)
  have hB : PowerSeries.constantCoeff B ≠ 0 := by
    rw [invariant_x_unit_constant]
    exact one_ne_zero
  have hC : PowerSeries.constantCoeff C ≠ 0 := by
    rw [invariant_y_unit_constant]
    exact one_ne_zero
  have h := normalized_weight_regular a u B C hB hC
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
  simpa only [B, C, sourceX, sourceY] using h

end Cryptopals.SEAElkiesActualVeluWeight
