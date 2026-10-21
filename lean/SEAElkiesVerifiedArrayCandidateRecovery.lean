import SEAVeluSourceArrayHead
import SEAElkiesVerifiedCandidateRecovery

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! The low-first kernel array used by both hosts computes the same
Vélu target check as the polynomial proof route. A candidate matching
that array check recovers the checked polynomial in the mathematical
host recurrence. -/
namespace Cryptopals.SEAElkiesVerifiedArrayCandidateRecovery

open Polynomial QuadraticTwistCount SEAElkiesCyclicKernel
open SEAVeluSourceArrayHead SEAElkiesVerifiedCandidateRecovery
open SEAElkiesHostTargetCells SEAElkiesWpHostBridge
open SEAElkiesKernelSeriesExtraction WeierstrassCurve.Affine

theorem matching_array_candidate_recovers_checked_kernel
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degreeMin : 2 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (order : addOrderOf point = 2 * d + 1)
    (coefficients : List (ZMod p))
    (length : coefficients.length = d + 1)
    (top : coefficients.getD d 0 = 1)
    (closure : ∀ i : Fin d,
      (listPolynomial coefficients).eval
        (Point.xCoord (halfPoint point d i)) = 0)
    (targetA targetB coordinateSum : ZMod p)
    (matched : sourceArrayTarget a b coefficients =
      (targetA, targetB, coordinateSum)) :
    let kernel := listPolynomial coefficients
    let source := actualSourceCoefficients a b (2 * d + 1) (by omega)
    ∀ j ≤ d,
      kernelCoefficient source
          (elkiesLogarithm (2 * d + 1) coordinateSum source
            (hostCurveCoefficient targetA targetB d)) d j =
        kernel.coeff j := by
  have hmonicAndDegree :=
    listPolynomial_monic_degree coefficients d length top
  have monic := hmonicAndDegree.1
  have degree := hmonicAndDegree.2
  have hhead := source_array_target_eq_polynomial_target'
    a b coefficients d length
  rw [matched] at hhead
  exact matching_candidate_recovers_checked_kernel
    p d degreeMin bound a b point order
    (listPolynomial coefficients) monic degree closure
    targetA targetB coordinateSum hhead.symm

end Cryptopals.SEAElkiesVerifiedArrayCandidateRecovery
