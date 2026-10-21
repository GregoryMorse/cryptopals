import SEAElkiesActualVeluErrorForm

set_option autoImplicit false

/-! Reduce the actual Vélu quotient's finite-parameter error to the single
already-bounded source x-differential residual. -/
namespace Cryptopals.SEAElkiesActualVeluSingleError

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift SEAElkiesActualVeluResidual
open SEAElkiesActualVeluErrorForm WeierstrassCurve.Affine

theorem actual_velu_x_single_residual_form
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    let X := sourceX p d a b
    let Y := sourceY p d a b
    let u : Fin d → ZMod p := fun i => Point.xCoord (halfPoint point d i)
    let U : Fin d → LaurentSeries (ZMod p) := fun i => HahnSeries.C (u i)
    let D := LaurentSeries.derivative (ZMod p)
    let A := 3 * X ^ 2 + HahnSeries.C a
    let W : Fin d → LaurentSeries (ZMod p) := fun i =>
      A / (Y * (X - U i)) - 2 * Y / (X - U i) ^ 2
    letI := cyclicFintype point d order
    sourceFunctionFieldLift p d characteristic a b
        (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
      ((2 * d + 1 : ℕ) : LaurentSeries (ZMod p)) * X -
        2 * (∑ i : Fin d, U i) -
        D (∑ i : Fin d, 2 * Y / (X - U i)) +
        (D X - 2 * Y) * ∑ i : Fin d, W i := by
  dsimp only
  let _ := cyclicFintype point d order
  let X := sourceX p d a b
  let Y := sourceY p d a b
  let u : Fin d → ZMod p := fun i => Point.xCoord (halfPoint point d i)
  let U : Fin d → LaurentSeries (ZMod p) := fun i => HahnSeries.C (u i)
  let D : LaurentSeries (ZMod p) → LaurentSeries (ZMod p) :=
    LaurentSeries.derivative (ZMod p)
  let A := 3 * X ^ 2 + HahnSeries.C a
  let E : Fin d → LaurentSeries (ZMod p) := fun i =>
    2 * (D Y - A) / (X - U i) -
      2 * Y * (D X - 2 * Y) / (X - U i) ^ 2
  let W : Fin d → LaurentSeries (ZMod p) := fun i =>
    A / (Y * (X - U i)) - 2 * Y / (X - U i) ^ 2
  have herror : (∑ i : Fin d, E i) =
      (D X - 2 * Y) * ∑ i : Fin d, W i := by
    calc
      (∑ i : Fin d, E i) =
          ∑ i : Fin d, (D X - 2 * Y) * W i := by
        apply Finset.sum_congr rfl
        intro i _
        exact actual_pair_error_from_x_residual p d characteristic a b (u i)
      _ = _ := by rw [Finset.mul_sum]
  have hbase := actual_velu_x_laurent_error_form
    p d characteristic a b point order
  dsimp only at hbase
  change sourceFunctionFieldLift p d characteristic a b
      (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
    ((2 * d + 1 : ℕ) : LaurentSeries (ZMod p)) * X -
      2 * (∑ i : Fin d, U i) -
      D (∑ i : Fin d, 2 * Y / (X - U i)) +
      ∑ i : Fin d, E i at hbase
  rw [herror] at hbase
  exact hbase

end Cryptopals.SEAElkiesActualVeluSingleError
