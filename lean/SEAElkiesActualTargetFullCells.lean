import SEAElkiesActualVeluEvenOde
import SEAElkiesOdeUniqueness
import SEAElkiesActualVeluLocalCells
import SEAElkiesActualVeluXLow
import SEAElkiesHostSelectedRecovery

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! The normalized actual quotient and the short-curve host source
stream have the same entire retained prefix. ODE uniqueness now closes
the real cyclic-kernel target identification. -/
namespace Cryptopals.SEAElkiesActualTargetFullCells

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualVeluEvenOde SEAElkiesOdeUniqueness
open SEAElkiesActualVeluLocalCells SEAElkiesActualVeluXLow
open SEAElkiesHostSelectedRecovery SEAElkiesHostTargetCells
open SEAElkiesActualQuotientCells SEAElkiesWpHostBridge
open SEAElkiesKernelSeriesExtraction SEAVeluPairLocalExpansion
open SEAElkiesActualWpUnit WeierstrassCurve.Affine

theorem actual_quotient_all_host_target_cells
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 0 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1)
    (k : ℕ) (within : k < d) :
    letI := cyclicFintype point d order
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    actualSourceCoefficients W.a₄ W.a₆ (2 * d + 1) (by omega) k =
      actualQuotientCoefficients p d (by omega) a b point order k := by
  letI := cyclicFintype point d order
  let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
  let U := actualWpUnit a b (2 * d + 1) (by omega)
  let roots := (Finset.univ.toList : List (Fin d)).map
    fun i => Point.xCoord (halfPoint point d i)
  let Q := normalizedVeluX a b U roots
  have hconst : PowerSeries.coeff 0 Q = 1 :=
    (actual_normalized_velu_x_low a b d roots).1
  have hode := actual_velu_even_ode_prefix
    p d degree bound a b point order
  have heq := actual_zmod_ode_prefix_unique
    p d degree bound W.a₄ W.a₆ Q hconst hode
  have hcell := actual_quotient_cell_eq_local
    p d (by omega) a b point order k
  dsimp only at hcell
  rw [hcell]
  exact (heq (k + 1) (by omega)).symm

theorem host_actual_quotient_recovers_cyclic_kernel
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 0 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    letI := cyclicFintype point d order
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    let source := actualSourceCoefficients a b (2 * d + 1) (by omega)
    let coordinateSum := ∑ i : Fin d, Point.xCoord (halfPoint point d i)
    ∀ j ≤ d,
      kernelCoefficient source
          (elkiesLogarithm (2 * d + 1) coordinateSum source
            (hostCurveCoefficient W.a₄ W.a₆ d)) d j =
        (cyclicKernel Point.xCoord point d).coeff j := by
  apply host_selected_target_recovers_actual_kernel
    p d (by omega) degree bound a b _ _ point order
  intro k _ within
  exact actual_quotient_all_host_target_cells
    p d degree bound a b point order k within

end Cryptopals.SEAElkiesActualTargetFullCells
