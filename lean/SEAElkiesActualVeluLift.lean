import SEAElkiesActualFunctionFieldLift
import SEAElkiesVeluPair

set_option autoImplicit false

/-! Transport the exact finite cyclic Vélu x-coordinate into the source
Laurent field. This is the target-side counterpart of the kernel prefix. -/
namespace Cryptopals.SEAElkiesActualVeluLift

open QuadraticTwistCount SEAElkiesCyclicKernel SEAElkiesVeluPair
open SEAElkiesActualFunctionFieldLift WeierstrassCurve.Affine

theorem actual_velu_x_laurent_rational_sum
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    let X := sourceX p d a b
    let u : Fin d → LaurentSeries (ZMod p) := fun i =>
      algebraMap (ZMod p) (LaurentSeries (ZMod p))
        (Point.xCoord (halfPoint point d i))
    letI := cyclicFintype point d order
    sourceFunctionFieldLift p d characteristic a b
        (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
      X + ∑ i : Fin d,
        (2 * (3 * (u i) ^ 2 +
            algebraMap (ZMod p) (LaurentSeries (ZMod p)) a) /
            (X - u i) +
          4 * ((u i) ^ 3 +
            algebraMap (ZMod p) (LaurentSeries (ZMod p)) a * u i +
            algebraMap (ZMod p) (LaurentSeries (ZMod p)) b) /
              (X - u i) ^ 2) := by
  dsimp only
  have h := short_velu_x_rational_kernel_sum a b point d order
  dsimp only at h
  apply_fun (sourceFunctionFieldLift p d characteristic a b) at h
  simpa [sourceFunctionFieldLift_genericX, map_ofNat] using h

end Cryptopals.SEAElkiesActualVeluLift
