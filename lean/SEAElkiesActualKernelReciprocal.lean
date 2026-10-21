import SEAElkiesActualVeluResidual
import SEAElkiesVeluPair

set_option autoImplicit false

/-! The sum over the actual cyclic kernel abscissae is exactly the
logarithmic derivative of its evaluated polynomial. -/
namespace Cryptopals.SEAElkiesActualKernelReciprocal

open QuadraticTwistCount SEAElkiesCyclicKernel SEAElkiesVeluPair
open SEAElkiesActualFunctionFieldLift SEAElkiesActualVeluResidual
open WeierstrassCurve.Affine

theorem actual_kernel_reciprocal_sum
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point) :
    let X := sourceX p d a b
    let P := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let u : Fin d → ZMod p := fun i =>
      WeierstrassCurve.Affine.Point.xCoord (halfPoint point d i)
    Polynomial.aeval X P.derivative / Polynomial.aeval X P =
      ∑ i : Fin d, (X - HahnSeries.C (u i))⁻¹ := by
  dsimp only
  let X := sourceX p d a b
  let P := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
  let u : Fin d → ZMod p := fun i =>
    WeierstrassCurve.Affine.Point.xCoord (halfPoint point d i)
  let A := algebraMap (ZMod p) (LaurentSeries (ZMod p))
  let U : Fin d → LaurentSeries (ZMod p) := fun i => A (u i)
  have hdistinct : ∀ i ∈ (Finset.univ : Finset (Fin d)), X ≠ U i := by
    intro i _
    simpa only [U, A, LaurentSeries.algebraMap_apply] using
      actual_source_x_ne_constant p d characteristic a b (u i)
  have h := finite_kernel_log_derivative Finset.univ U X hdistinct
  have hmap : P.map A =
      ∏ i : Fin d, (Polynomial.X - Polynomial.C (U i)) := by
    simp [P, U, A, u, cyclicKernel, Polynomial.map_prod,
      Polynomial.map_sub, Polynomial.map_X, Polynomial.map_C]
  rw [← hmap] at h
  simpa only [P, X, U, A, u, Polynomial.derivative_map,
    Polynomial.eval_map, Polynomial.aeval_def,
    LaurentSeries.algebraMap_apply] using h

end Cryptopals.SEAElkiesActualKernelReciprocal
