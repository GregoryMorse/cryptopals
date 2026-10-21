import SEAElkiesActualKernelSecondError
import SEAElkiesActualZHostSecond

set_option autoImplicit false

/-! The actual cyclic kernel's invariant derivative has the host
second-logarithmic coefficients throughout the finite source prefix. -/
namespace Cryptopals.SEAElkiesActualVeluHostPrefix

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift SEAElkiesActualZTranscendence
open SEAElkiesActualWpUnit SEAElkiesWpHostBridge
open SEAElkiesKernelSeriesExtraction SEAElkiesCanonicalQuotient
open SEAElkiesDerivativePrefix
open SEAElkiesActualKernelSecondError SEAElkiesActualZHostSecond
open WeierstrassCurve.Affine

theorem actual_kernel_invariant_second_host_even_prefix
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 0 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (k : ℕ) (within : k < d) :
    let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let K := Polynomial.aeval (sourceX p d a b) kernel
    let H := cyclicLogDerivative p d a b point
      (actualSourceCoefficients a b (2 * d + 1) (by omega))
    (LaurentSeries.derivative (ZMod p)
      ((2 * sourceY p d a b *
        Polynomial.aeval (sourceX p d a b) kernel.derivative) / K)).coeff
        ((2 * k : ℕ) : ℤ) =
      (2 : ZMod p) * PowerSeries.coeff k (evenSecondLogOperator H) := by
  dsimp only
  calc
    _ = (LaurentSeries.derivative (ZMod p)
          (LaurentSeries.derivative (ZMod p)
            (Polynomial.aeval (sourceX p d a b)
              (cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d)) /
            Polynomial.aeval (sourceX p d a b)
              (cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d))).coeff
              ((2 * k : ℕ) : ℤ) :=
      (actual_kernel_second_log_even_prefix_eq
        p d degree bound a b point k within).symm
    _ = _ := actual_source_z_kernel_host_even_cell
      p d (by omega) a b point k

end Cryptopals.SEAElkiesActualVeluHostPrefix
