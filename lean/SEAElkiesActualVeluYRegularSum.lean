import SEAElkiesActualVeluYRegular
import SEAElkiesCyclicKernel

set_option autoImplicit false

/-! Finite cyclic summation preserves the positive Laurent order of all
paired Vélu y-corrections. -/
namespace Cryptopals.SEAElkiesActualVeluYRegularSum

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift SEAElkiesActualVeluYRegular
open WeierstrassCurve.Affine

theorem actual_kernel_y_correction_regular
    (p d : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point) :
    let X := sourceX p d a b
    let Y := sourceY p d a b
    let u : Fin d → ZMod p := fun i => Point.xCoord (halfPoint point d i)
    ∃ V : PowerSeries (ZMod p),
      (∑ i : Fin d,
        Y *
          (-(2 * (3 * (HahnSeries.C (u i) : LaurentSeries (ZMod p)) ^ 2 +
                HahnSeries.C a) / (X - HahnSeries.C (u i)) ^ 2) -
            8 * ((HahnSeries.C (u i) : LaurentSeries (ZMod p)) ^ 3 +
                HahnSeries.C a * HahnSeries.C (u i) + HahnSeries.C b) /
                (X - HahnSeries.C (u i)) ^ 3)) =
        HahnSeries.single 1 1 * (V : LaurentSeries (ZMod p)) := by
  dsimp only
  let u : Fin d → ZMod p := fun i => Point.xCoord (halfPoint point d i)
  classical
  choose V hV using (fun i : Fin d =>
    actual_pair_y_correction_regular p d a b (u i))
  refine ⟨∑ i : Fin d, V i, ?_⟩
  calc
    (∑ i : Fin d,
      sourceY p d a b *
        (-(2 * (3 * (HahnSeries.C (u i) : LaurentSeries (ZMod p)) ^ 2 +
              HahnSeries.C a) /
              (sourceX p d a b - HahnSeries.C (u i)) ^ 2) -
          8 * ((HahnSeries.C (u i) : LaurentSeries (ZMod p)) ^ 3 +
              HahnSeries.C a * HahnSeries.C (u i) + HahnSeries.C b) /
              (sourceX p d a b - HahnSeries.C (u i)) ^ 3)) =
        ∑ i : Fin d,
          HahnSeries.single 1 1 * (V i : LaurentSeries (ZMod p)) := by
      apply Finset.sum_congr rfl
      intro i _
      exact hV i
    _ = HahnSeries.single 1 1 *
        (∑ i : Fin d, (V i : LaurentSeries (ZMod p))) := by
      rw [Finset.mul_sum]
    _ = HahnSeries.single 1 1 *
        ((∑ i : Fin d, V i : PowerSeries (ZMod p)) :
          LaurentSeries (ZMod p)) := by
      simp only [map_sum]

end Cryptopals.SEAElkiesActualVeluYRegularSum
