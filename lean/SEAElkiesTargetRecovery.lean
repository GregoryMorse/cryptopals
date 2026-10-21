import SEAElkiesCanonicalConstant

set_option autoImplicit false

namespace Cryptopals.SEAElkiesTargetRecovery

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesKernelSeriesExtraction SEAElkiesCanonicalQuotient
open SEAElkiesCanonicalConstant SEAElkiesDerivativePrefix
open WeierstrassCurve.Affine

/-- For a nontrivial odd cyclic kernel, the host's first logarithm cell
and its first-order identity are both derived from the actual kernel.
The only remaining premise is the positive-degree coefficient equation
linking the canonical quotient to the supplied source and target streams. -/
theorem actual_cyclic_kernel_recovered_of_target_coefficients
    (p d : ℕ) [Fact (Nat.Prime p)]
    (characteristic : 3 < p) (small : d < p) (positive : 0 < d)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (order : addOrderOf point = 2 * d + 1)
    (sourceCoefficients targetCoefficients : ℕ → ZMod p)
    (accepted : ∀ k, 0 < k → k < d →
      (((2 * k + 1) * (2 * k + 2) : ℕ) : ZMod p) ≠ 0)
    (targetEquation : ∀ k, 0 < k → k < d →
      (2 : ZMod p) * PowerSeries.coeff k
          (evenSecondLogOperator
            (cyclicLogDerivative p d a b point sourceCoefficients)) =
        ((2 * d + 1 : ℕ) : ZMod p) * sourceCoefficients k -
          targetCoefficients k) :
    let coordinateSum := ∑ i : Fin d, Point.xCoord (halfPoint point d i)
    ∀ degree ≤ d,
      kernelCoefficient sourceCoefficients
          (elkiesLogarithm (2 * d + 1) coordinateSum
            sourceCoefficients targetCoefficients) d degree =
        (cyclicKernel Point.xCoord point d).coeff degree := by
  exact actual_cyclic_kernel_recovered_of_canonical_second p d
    characteristic small a b point order sourceCoefficients
    targetCoefficients accepted
    (cyclic_log_derivative_constant p d a b point positive sourceCoefficients)
    targetEquation

end Cryptopals.SEAElkiesTargetRecovery
