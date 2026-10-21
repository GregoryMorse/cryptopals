import SEAElkiesDerivativePrefix
import SEAElkiesKernelSeriesCorrectness

set_option autoImplicit false

/-! A finite-characteristic geometric interface for the complete
Elkies cyclic-kernel recovery. The remaining premises concern the actual
invariant-parameter expansion and its normalized quotient, not the
source-language coefficient extraction. -/
namespace Cryptopals.SEAElkiesWeightedRecovery

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesKernelSeriesExtraction SEAElkiesKernelSeriesCorrectness
open SEAElkiesDerivativePrefix SEAEtaJTriangular
open WeierstrassCurve.Affine

/-- The genuine cyclic x-kernel is recovered from the weighted
source-minus-target second-derivative identity. Accepted divisions and
`d<p` are explicit, so no characteristic-zero integration is hidden. -/
theorem actual_cyclic_kernel_recovered_of_weighted_second
    (p d : ℕ) [Fact (Nat.Prime p)]
    (characteristic : 3 < p) (small : d < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (order : addOrderOf point = 2 * d + 1)
    (sourceCoefficients targetCoefficients : ℕ → ZMod p)
    (Q : PowerSeries (ZMod p))
    (accepted : ∀ k, 0 < k → k < d →
      (((2 * k + 1) * (2 * k + 2) : ℕ) : ZMod p) ≠ 0)
    (constant : PowerSeries.coeff 0 (evenSecondLogOperator Q) =
      -(∑ i : Fin d, Point.xCoord (halfPoint point d i)))
    (later : ∀ k, 0 < k → k < d →
      (2 : ZMod p) * PowerSeries.coeff k (evenSecondLogOperator Q) =
        ((2 * d + 1 : ℕ) : ZMod p) * sourceCoefficients k -
          targetCoefficients k)
    (first :
      let kernel := cyclicKernel Point.xCoord point d
      let H := normalizedKernelSeries (wpUnit sourceCoefficients)
        (fun cell => kernel.coeff (d - cell)) d
      PowerSeries.derivative H = Q * H) :
    let coordinateSum := ∑ i : Fin d, Point.xCoord (halfPoint point d i)
    ∀ degree ≤ d,
      kernelCoefficient sourceCoefficients
          (elkiesLogarithm (2 * d + 1) coordinateSum
            sourceCoefficients targetCoefficients) d degree =
        (cyclicKernel Point.xCoord point d).coeff degree := by
  apply actual_cyclic_kernel_recovered_of_log_derivative p d small a b point
    order sourceCoefficients targetCoefficients
  intro n positive within
  have two : (2 : ZMod p) ≠ 0 :=
    SEAEtaNewton.prime_field_denominators p 2 (by omega) 2
      (by omega) (by omega)
  exact source_target_second_implies_host_cells
    (2 * d + 1) d
    (∑ i : Fin d, Point.xCoord (halfPoint point d i))
    sourceCoefficients targetCoefficients
    (wpUnit sourceCoefficients)
    (fun cell => (cyclicKernel Point.xCoord point d).coeff (d - cell))
    Q two accepted constant later first n positive within

end Cryptopals.SEAElkiesWeightedRecovery
