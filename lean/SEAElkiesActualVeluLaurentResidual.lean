import SEAVeluLaurentPairDifferential
import SEAElkiesActualVeluLift
import SEAElkiesActualVeluYLift
import SEAElkiesActualVeluResidual

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! The actual cyclic Vélu quotient's Laurent differential residual is
exactly the source finite-parameter residual multiplied by the rational
Jacobian of its x-map. This remains valid at finite precision. -/
namespace Cryptopals.SEAElkiesActualVeluLaurentResidual

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift SEAElkiesActualVeluLift
open SEAElkiesActualVeluYLift SEAVeluLaurentPairDifferential
open WeierstrassCurve.Affine

theorem actual_velu_laurent_differential_residual
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    let X := sourceX p d a b
    let Y := sourceY p d a b
    let u : Fin d → LaurentSeries (ZMod p) := fun i =>
      algebraMap (ZMod p) (LaurentSeries (ZMod p))
        (Point.xCoord (halfPoint point d i))
    let g : Fin d → LaurentSeries (ZMod p) := fun i =>
      2 * (3 * (u i) ^ 2 + HahnSeries.C a)
    let h : Fin d → LaurentSeries (ZMod p) := fun i =>
      4 * ((u i) ^ 3 + HahnSeries.C a * u i + HahnSeries.C b)
    letI := cyclicFintype point d order
    let φ := sourceFunctionFieldLift p d characteristic a b
    LaurentSeries.derivative (ZMod p)
        (φ (veluX (shortCurve a b) (AddSubgroup.zmultiples point))) -
        2 * φ (veluY (shortCurve a b) (AddSubgroup.zmultiples point)) =
      (LaurentSeries.derivative (ZMod p) X - 2 * Y) *
        (1 - ∑ i : Fin d,
          (g i / (X - u i) ^ 2 + 2 * h i / (X - u i) ^ 3)) := by
  dsimp only
  let X := sourceX p d a b
  let Y := sourceY p d a b
  let u : Fin d → LaurentSeries (ZMod p) := fun i =>
    algebraMap (ZMod p) (LaurentSeries (ZMod p))
      (Point.xCoord (halfPoint point d i))
  let g : Fin d → LaurentSeries (ZMod p) := fun i =>
    2 * (3 * (u i) ^ 2 + HahnSeries.C a)
  let h : Fin d → LaurentSeries (ZMod p) := fun i =>
    4 * ((u i) ^ 3 + HahnSeries.C a * u i + HahnSeries.C b)
  letI := cyclicFintype point d order
  have hc (c : ZMod p) :
      LaurentSeries.derivative (ZMod p)
        (algebraMap (ZMod p) (LaurentSeries (ZMod p)) c) = 0 := by
    simpa only [LaurentSeries.algebraMap_apply] using
      derivative_constant c
  have hu (i : Fin d) : LaurentSeries.derivative (ZMod p) (u i) = 0 :=
    hc _
  have hg (i : Fin d) : LaurentSeries.derivative (ZMod p) (g i) = 0 := by
    have heq : g i = HahnSeries.C
        (2 * (3 * (Point.xCoord (halfPoint point d i)) ^ 2 + a)) := by
      simp only [g, u, LaurentSeries.algebraMap_apply,
        map_mul, map_add, map_pow, map_ofNat]
    rw [heq]
    exact derivative_constant _
  have hh (i : Fin d) : LaurentSeries.derivative (ZMod p) (h i) = 0 := by
    have heq : h i = HahnSeries.C
        (4 * ((Point.xCoord (halfPoint point d i)) ^ 3 +
          a * Point.xCoord (halfPoint point d i) + b)) := by
      simp only [h, u, LaurentSeries.algebraMap_apply,
        map_mul, map_add, map_pow, map_ofNat]
    rw [heq]
    exact derivative_constant _
  have hdistinct (i : Fin d) : X ≠ u i := by
    simpa only [X, u, LaurentSeries.algebraMap_apply] using
      (SEAElkiesActualVeluResidual.actual_source_x_ne_constant
        p d characteristic a b
        (Point.xCoord (halfPoint point d i)))
  have hpair := finite_pair_differential_residual
    d X Y u g h hu hg hh hdistinct
  dsimp only at hpair
  have hx := actual_velu_x_laurent_rational_sum
    p d characteristic a b point order
  have hy := actual_velu_y_laurent_rational_sum
    p d characteristic a b point order
  dsimp only at hx hy
  have hx' : sourceFunctionFieldLift p d characteristic a b
      (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
      X + ∑ i : Fin d,
        (g i / (X - u i) + h i / (X - u i) ^ 2) := by
    rw [hx]
    simp only [X, u, g, h, LaurentSeries.algebraMap_apply]
  have hy' : sourceFunctionFieldLift p d characteristic a b
      (veluY (shortCurve a b) (AddSubgroup.zmultiples point)) =
      Y + ∑ i : Fin d,
        Y * (-g i / (X - u i) ^ 2 -
          2 * h i / (X - u i) ^ 3) := by
    rw [hy]
    congr 1
    apply Finset.sum_congr rfl
    intro i _
    dsimp only [X, Y, u, g, h]
    simp only [LaurentSeries.algebraMap_apply]
    ring
  rw [hx', hy']
  exact hpair

end Cryptopals.SEAElkiesActualVeluLaurentResidual
