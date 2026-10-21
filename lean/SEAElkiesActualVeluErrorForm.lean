import SEAElkiesActualVeluLift
import SEAElkiesActualVeluResidual

set_option autoImplicit false

/-! The actual finite cyclic Vélu pullback in the source Laurent field is
the expected second-derivative expression plus exactly the finite-parameter
differential error. -/
namespace Cryptopals.SEAElkiesActualVeluErrorForm

open QuadraticTwistCount SEAElkiesCyclicKernel SEAElkiesVeluPair
open SEAElkiesActualFunctionFieldLift SEAElkiesActualVeluLift
open SEAElkiesActualVeluResidual WeierstrassCurve.Affine

theorem actual_velu_x_laurent_error_form
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    let X := sourceX p d a b
    let Y := sourceY p d a b
    let u : Fin d → ZMod p := fun i => Point.xCoord (halfPoint point d i)
    let U : Fin d → LaurentSeries (ZMod p) := fun i => HahnSeries.C (u i)
    let D := LaurentSeries.derivative (ZMod p)
    let E : Fin d → LaurentSeries (ZMod p) := fun i =>
      2 * (D Y - (3 * X ^ 2 + HahnSeries.C a)) / (X - U i) -
        2 * Y * (D X - 2 * Y) / (X - U i) ^ 2
    letI := cyclicFintype point d order
    sourceFunctionFieldLift p d characteristic a b
        (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
      ((2 * d + 1 : ℕ) : LaurentSeries (ZMod p)) * X -
        2 * (∑ i : Fin d, U i) -
        D (∑ i : Fin d, 2 * Y / (X - U i)) +
        ∑ i : Fin d, E i := by
  dsimp only
  let _ := cyclicFintype point d order
  let X := sourceX p d a b
  let Y := sourceY p d a b
  let u : Fin d → ZMod p := fun i => Point.xCoord (halfPoint point d i)
  let U : Fin d → LaurentSeries (ZMod p) := fun i => HahnSeries.C (u i)
  let D : LaurentSeries (ZMod p) → LaurentSeries (ZMod p) :=
    LaurentSeries.derivative (ZMod p)
  let E : Fin d → LaurentSeries (ZMod p) := fun i =>
    2 * (D Y - (3 * X ^ 2 + HahnSeries.C a)) / (X - U i) -
      2 * Y * (D X - 2 * Y) / (X - U i) ^ 2
  let L : Fin d → LaurentSeries (ZMod p) := fun i =>
    (6 * X ^ 2 + 2 * HahnSeries.C a) / (X - U i) -
      4 * (X ^ 3 + HahnSeries.C a * X + HahnSeries.C b) /
        (X - U i) ^ 2
  have hdistinct : ∀ i, X ≠ U i := by
    intro i
    exact actual_source_x_ne_constant p d characteristic a b _
  have hlift := actual_velu_x_laurent_rational_sum
    p d characteristic a b point order
  have hlog := rational_kernel_sum_log_form
    (HahnSeries.C a : LaurentSeries (ZMod p)) (HahnSeries.C b)
    X d U hdistinct
  have hres := actual_kernel_rational_derivative_residual
    p d characteristic a b point
  dsimp only at hlift hlog hres
  calc
    sourceFunctionFieldLift p d characteristic a b
        (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
      X + ∑ i : Fin d,
        (2 * (3 * (U i) ^ 2 + HahnSeries.C a) / (X - U i) +
          4 * ((U i) ^ 3 + HahnSeries.C a * U i + HahnSeries.C b) /
            (X - U i) ^ 2) := by
      simpa only [X, Y, u, U, LaurentSeries.algebraMap_apply] using hlift
    _ = ((2 * d + 1 : ℕ) : LaurentSeries (ZMod p)) * X -
          2 * (∑ i : Fin d, U i) - ∑ i : Fin d, L i := by
      simpa only [L] using hlog
    _ = ((2 * d + 1 : ℕ) : LaurentSeries (ZMod p)) * X -
          2 * (∑ i : Fin d, U i) -
          D (∑ i : Fin d, 2 * Y / (X - U i)) +
          ∑ i : Fin d, E i := by
      change D (∑ i : Fin d, 2 * Y / (X - U i)) =
        (∑ i : Fin d, L i) + (∑ i : Fin d, E i) at hres
      rw [hres]
      ring

end Cryptopals.SEAElkiesActualVeluErrorForm
