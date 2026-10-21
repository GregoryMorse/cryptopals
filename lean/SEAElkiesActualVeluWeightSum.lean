import SEAElkiesActualVeluWeight
import SEAElkiesCyclicKernel

set_option autoImplicit false

/-! A finite cyclic kernel preserves the positive Laurent order of every
Vélu differential weight. -/
namespace Cryptopals.SEAElkiesActualVeluWeightSum

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift SEAElkiesActualVeluWeight
open WeierstrassCurve.Affine

theorem actual_kernel_weight_regular
    (p d : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point) :
    let X := sourceX p d a b
    let Y := sourceY p d a b
    let u : Fin d → ZMod p := fun i =>
      WeierstrassCurve.Affine.Point.xCoord (halfPoint point d i)
    ∃ V : PowerSeries (ZMod p),
      (∑ i : Fin d,
        ((3 * X ^ 2 + HahnSeries.C a) /
            (Y * (X - HahnSeries.C (u i))) -
          2 * Y / (X - HahnSeries.C (u i)) ^ 2)) =
        HahnSeries.single 1 1 * (V : LaurentSeries (ZMod p)) := by
  dsimp only
  let u : Fin d → ZMod p := fun i =>
    WeierstrassCurve.Affine.Point.xCoord (halfPoint point d i)
  classical
  choose V hV using (fun i : Fin d => actual_pair_weight_regular p d a b (u i))
  refine ⟨∑ i : Fin d, V i, ?_⟩
  calc
    (∑ i : Fin d,
      ((3 * (sourceX p d a b) ^ 2 + HahnSeries.C a) /
          (sourceY p d a b * (sourceX p d a b - HahnSeries.C (u i))) -
        2 * sourceY p d a b /
          (sourceX p d a b - HahnSeries.C (u i)) ^ 2)) =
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

end Cryptopals.SEAElkiesActualVeluWeightSum
