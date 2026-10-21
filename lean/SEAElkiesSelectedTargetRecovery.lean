import SEAElkiesTargetPrefix
import SEAElkiesActualQuotientRecovery

set_option autoImplicit false

/-! A selected eta target needs to match the genuine quotient at only the
finite cells read by the host. This is the exact target-identification
interface for the remaining SEA modular specialization proof. -/
namespace Cryptopals.SEAElkiesSelectedTargetRecovery

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualQuotientCells SEAElkiesActualQuotientRecovery
open SEAElkiesTargetPrefix SEAElkiesWpHostBridge
open SEAElkiesKernelSeriesExtraction WeierstrassCurve.Affine

theorem actual_kernel_recovered_of_matching_target_prefix
    (p d : ℕ) [Fact (Nat.Prime p)]
    (characteristic : 3 < p) (degree : 0 < d)
    (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1)
    (selectedTarget : ℕ → ZMod p)
    (targetMatches : ∀ k, 0 < k → k < d →
      selectedTarget k =
        actualQuotientCoefficients p d characteristic a b point order k) :
    let source := actualSourceCoefficients a b (2 * d + 1) (by omega)
    let coordinateSum := ∑ i : Fin d, Point.xCoord (halfPoint point d i)
    ∀ j ≤ d,
      kernelCoefficient source
          (elkiesLogarithm (2 * d + 1) coordinateSum
            source selectedTarget) d j =
        (cyclicKernel Point.xCoord point d).coeff j := by
  dsimp only
  intro j within
  calc
    kernelCoefficient
        (actualSourceCoefficients a b (2 * d + 1) (by omega))
        (elkiesLogarithm (2 * d + 1)
          (∑ i : Fin d, Point.xCoord (halfPoint point d i))
          (actualSourceCoefficients a b (2 * d + 1) (by omega))
          selectedTarget) d j =
      kernelCoefficient
        (actualSourceCoefficients a b (2 * d + 1) (by omega))
        (elkiesLogarithm (2 * d + 1)
          (∑ i : Fin d, Point.xCoord (halfPoint point d i))
          (actualSourceCoefficients a b (2 * d + 1) (by omega))
          (actualQuotientCoefficients p d characteristic a b point order))
          d j :=
      kernel_coefficient_eq_of_target_prefix
        (2 * d + 1) d j
        (∑ i : Fin d, Point.xCoord (halfPoint point d i))
        (actualSourceCoefficients a b (2 * d + 1) (by omega))
        selectedTarget
        (actualQuotientCoefficients p d characteristic a b point order)
        targetMatches
    _ = (cyclicKernel Point.xCoord point d).coeff j :=
      actual_quotient_kernel_recovered p d characteristic degree bound
        a b point order j within

end Cryptopals.SEAElkiesSelectedTargetRecovery
