import SEAElkiesLaurentPolynomialChain
import SEAElkiesActualZDifferentialPrefix
import SEAElkiesCyclicKernel

set_option autoImplicit false

/-! The genuine cyclic-kernel derivative differs from its invariant
curve-derivation value by exactly the source-coordinate differential
residual. The latter is proved coefficientwise to the finite limit. -/
namespace Cryptopals.SEAElkiesActualKernelChain

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift

theorem actual_kernel_differential_residual
    (p d : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let X := sourceX p d a b
    let Y := sourceY p d a b
    LaurentSeries.derivative (ZMod p) (Polynomial.aeval X kernel) -
        2 * Y * Polynomial.aeval X kernel.derivative =
      Polynomial.aeval X kernel.derivative *
        (LaurentSeries.derivative (ZMod p) X - 2 * Y) := by
  dsimp only
  rw [SEAElkiesLaurentPolynomialChain.derivative_aeval]
  ring

end Cryptopals.SEAElkiesActualKernelChain
