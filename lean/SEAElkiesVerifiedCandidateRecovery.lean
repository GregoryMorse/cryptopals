import SEAElkiesCheckedActualHostRecovery

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! The eta construction may propose any target. Once the independently
recomputed Vélu triple agrees with it and the rational cyclic-kernel
checks hold, the mathematical host recurrence recovers the checked
kernel without an eta identity as a soundness premise. -/
namespace Cryptopals.SEAElkiesVerifiedCandidateRecovery

open Polynomial QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesCheckedActualHostRecovery
open SEAElkiesHostTargetCells SEAElkiesWpHostBridge
open SEAElkiesKernelSeriesExtraction SEAVeluNewtonThree
open WeierstrassCurve.Affine

theorem matching_candidate_recovers_checked_kernel
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degreeMin : 2 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (order : addOrderOf point = 2 * d + 1)
    (kernel : (ZMod p)[X]) (monic : kernel.Monic)
    (degree : kernel.natDegree = d)
    (closure : ∀ i : Fin d,
      kernel.eval (Point.xCoord (halfPoint point d i)) = 0)
    (targetA targetB coordinateSum : ZMod p)
    (matched :
      targetFromHead a b d
          ⟨if 1 ≤ d then kernel.coeff (d - 1) else 0,
           if 2 ≤ d then kernel.coeff (d - 2) else 0,
           if 3 ≤ d then kernel.coeff (d - 3) else 0⟩ =
        (targetA, targetB, coordinateSum)) :
    let source := actualSourceCoefficients a b (2 * d + 1) (by omega)
    ∀ j ≤ d,
      kernelCoefficient source
          (elkiesLogarithm (2 * d + 1) coordinateSum source
            (hostCurveCoefficient targetA targetB d)) d j =
        kernel.coeff j := by
  obtain ⟨actualA, actualB, actualSum, actualMatch, recovered⟩ :=
    checked_rational_kernel_host_recovery p d degreeMin bound a b
      point order kernel monic degree closure
  have same : (targetA, targetB, coordinateSum) =
      (actualA, actualB, actualSum) := matched.symm.trans actualMatch
  cases same
  exact recovered

end Cryptopals.SEAElkiesVerifiedCandidateRecovery
