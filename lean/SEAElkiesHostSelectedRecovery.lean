import SEAElkiesSelectedTargetRecovery
import SEAElkiesHostTargetCells

set_option autoImplicit false

/-! The exact host target array, after its mathematical ODE refinement,
recovers the true kernel when the eta-selected curve's retained cells
identify with the actual normalized Vélu quotient. -/
namespace Cryptopals.SEAElkiesHostSelectedRecovery

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesSelectedTargetRecovery SEAElkiesHostTargetCells
open SEAElkiesActualQuotientCells SEAElkiesWpHostBridge
open SEAElkiesKernelSeriesExtraction WeierstrassCurve.Affine

theorem host_selected_target_recovers_actual_kernel
    (p d : ℕ) [Fact (Nat.Prime p)]
    (characteristic : 3 < p) (degree : 0 < d)
    (bound : 2 * d + 1 < p)
    (a b targetA targetB : ZMod p)
    [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1)
    (targetIdentified : ∀ k, 0 < k → k < d →
      actualSourceCoefficients targetA targetB (2 * d + 1) (by omega) k =
        actualQuotientCoefficients p d characteristic a b point order k) :
    let source := actualSourceCoefficients a b (2 * d + 1) (by omega)
    let coordinateSum := ∑ i : Fin d, Point.xCoord (halfPoint point d i)
    ∀ j ≤ d,
      kernelCoefficient source
          (elkiesLogarithm (2 * d + 1) coordinateSum source
            (hostCurveCoefficient targetA targetB d)) d j =
        (cyclicKernel Point.xCoord point d).coeff j := by
  apply actual_kernel_recovered_of_matching_target_prefix
    p d characteristic degree bound a b point order
      (hostCurveCoefficient targetA targetB d)
  intro k positive within
  rw [host_curve_coefficient_eq_actual p d degree bound
    targetA targetB k within]
  exact targetIdentified k positive within

end Cryptopals.SEAElkiesHostSelectedRecovery
