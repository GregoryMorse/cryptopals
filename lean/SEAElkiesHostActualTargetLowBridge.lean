import SEAElkiesActualTargetLowCells
import SEAElkiesHostSelectedRecovery

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! For an actual cyclic quotient, the first two target cells needed by
the host are discharged by the quotient curve itself. The remaining
identification premise starts at the third positive cell. -/
namespace Cryptopals.SEAElkiesHostActualTargetLowBridge

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualTargetLowCells SEAElkiesHostSelectedRecovery
open SEAElkiesActualQuotientCells SEAElkiesWpHostBridge
open SEAElkiesKernelSeriesExtraction WeierstrassCurve.Affine

theorem host_actual_target_recovers_of_high_cells
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 2 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1)
    (high : ∀ k, 2 < k → k < d →
      letI := cyclicFintype point d order
      let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
      actualSourceCoefficients W.a₄ W.a₆ (2 * d + 1) (by omega) k =
        actualQuotientCoefficients p d (by omega) a b point order k) :
    letI := cyclicFintype point d order
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    let source := actualSourceCoefficients a b (2 * d + 1) (by omega)
    let coordinateSum := ∑ i : Fin d, Point.xCoord (halfPoint point d i)
    ∀ j ≤ d,
      kernelCoefficient source
          (elkiesLogarithm (2 * d + 1) coordinateSum source
            (SEAElkiesHostTargetCells.hostCurveCoefficient W.a₄ W.a₆ d)) d j =
        (cyclicKernel Point.xCoord point d).coeff j := by
  letI := cyclicFintype point d order
  let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
  have low := actual_target_first_two_cells
    p d degree bound a b point order
  dsimp only at low high
  apply host_selected_target_recovers_actual_kernel
    p d (by omega) (by omega) bound a b W.a₄ W.a₆ point order
  intro k positive within
  rcases lt_trichotomy k 1 with lt | eq | gt
  · omega
  · subst k
    exact low.1
  · rcases lt_trichotomy k 2 with lt | eq | gt
    · omega
    · subst k
      exact low.2
    · exact high k gt within

end Cryptopals.SEAElkiesHostActualTargetLowBridge
