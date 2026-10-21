import SEAElkiesVerifiedArrayCandidateRecovery
import SchoofIntBridge

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! A low-first integer kernel array, ending in one, has the same
field-reduced target check and polynomial denotation as the accepted
source-array branch. The checked rational-kernel theorem then applies
without separate monicity or degree assumptions. -/
namespace Cryptopals.SEAElkiesVerifiedSourceCandidateRecovery

open Polynomial QuadraticTwistCount SEAElkiesCyclicKernel
open SchoofIntBridge
open SEAVeluSourceArrayHead SEAElkiesVerifiedArrayCandidateRecovery
open SEAElkiesHostTargetCells SEAElkiesWpHostBridge
open SEAElkiesKernelSeriesExtraction WeierstrassCurve.Affine

theorem listPolynomial_eq_sourcePolynomial
    (p : Nat) (values : List Int) :
    listPolynomial (castCoefficients p values) =
      SchoofTorsionRing.fromCoefficients (castCoefficients p values) := rfl

theorem integer_array_candidate_recovers_checked_kernel
    (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int)
    (degreeMin : 2 < initial.length)
    (bound : 2 * initial.length + 1 < p)
    (a b : Int)
    [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (point : (shortCurve (a : ZMod p) (b : ZMod p)).Point)
    (order : addOrderOf point = 2 * initial.length + 1)
    (closure : forall i : Fin initial.length,
      (SchoofTorsionRing.fromCoefficients (castCoefficients p (initial ++ [1]))).eval
        (Point.xCoord (halfPoint point initial.length i)) = 0)
    (targetA targetB coordinateSum : ZMod p)
    (matched : sourceArrayTarget (a : ZMod p) (b : ZMod p)
      (castCoefficients p (initial ++ [1])) =
        (targetA, targetB, coordinateSum)) :
    let kernel := SchoofTorsionRing.fromCoefficients (castCoefficients p (initial ++ [1]))
    let source := actualSourceCoefficients (a : ZMod p) (b : ZMod p)
      (2 * initial.length + 1) (by omega)
    forall j, j <= initial.length ->
      kernelCoefficient source
          (elkiesLogarithm (2 * initial.length + 1) coordinateSum source
            (hostCurveCoefficient targetA targetB initial.length))
          initial.length j = kernel.coeff j := by
  let coefficients := castCoefficients p (initial ++ [1])
  have length : coefficients.length = initial.length + 1 := by
    simp [coefficients, castCoefficients_length]
  have top : coefficients.getD initial.length 0 = 1 := by
    dsimp [coefficients]
    rw [castCoefficients_append]
    rw [List.getD_append_right (castCoefficients p initial)
      (castCoefficients p [1]) (0 : ZMod p) initial.length
      (by simp [castCoefficients_length])]
    simp [castCoefficients_length, castCoefficients]
  have denotation : listPolynomial coefficients = SchoofTorsionRing.fromCoefficients coefficients := rfl
  have closure' : forall i : Fin initial.length,
      (listPolynomial coefficients).eval
        (Point.xCoord (halfPoint point initial.length i)) = 0 := by
    simpa only [coefficients, denotation] using closure
  have recovered := matching_array_candidate_recovers_checked_kernel
    p initial.length degreeMin bound (a : ZMod p) (b : ZMod p)
    point order coefficients length top closure'
    targetA targetB coordinateSum matched
  simpa only [coefficients, denotation] using recovered

end Cryptopals.SEAElkiesVerifiedSourceCandidateRecovery
