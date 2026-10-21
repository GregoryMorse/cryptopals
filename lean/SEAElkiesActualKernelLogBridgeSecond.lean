import SEAElkiesActualKernelLogBridge

set_option autoImplicit false

/-! Differentiate the identified canonical quotient in the source Laurent field. -/
namespace Cryptopals.SEAElkiesActualKernelLogBridge

open SEAElkiesActualWpUnit SEAElkiesWpHostBridge
open SEAElkiesKernelSeriesExtraction SEAElkiesCanonicalQuotient
open SEAElkiesActualKernelPole SEAElkiesLaurentPoleRule
open QuadraticTwistCount SEAElkiesCyclicKernel WeierstrassCurve.Affine

theorem actual_source_kernel_host_second_log_derivative
    (p d : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel Point.xCoord point d
    let U : LaurentSeries (ZMod p) :=
      (actualWpUnit a b (2 * d + 1) (by omega) : LaurentSeries (ZMod p))
    let inverse : LaurentSeries (ZMod p) := HahnSeries.single (-1) 1
    let K := Polynomial.aeval (inverse * U) kernel
    LaurentSeries.derivative (ZMod p)
        (LaurentSeries.derivative (ZMod p) K / K) =
      ((PowerSeries.derivative
        (cyclicLogDerivative p d a b point
          (actualSourceCoefficients a b (2 * d + 1) (by omega))) :
            PowerSeries (ZMod p)) : LaurentSeries (ZMod p)) +
        (d : LaurentSeries (ZMod p)) * HahnSeries.single (-2) 1 := by
  dsimp only
  let kernel := cyclicKernel Point.xCoord point d
  let H := normalizedKernelSeries
    (wpUnit (actualSourceCoefficients a b (2 * d + 1) (by omega)))
    (fun cell => kernel.coeff (d - cell)) d
  have unit : PowerSeries.constantCoeff H ≠ 0 := by
    rw [actual_source_normalized_kernel_constant p d a b point]
    exact one_ne_zero
  have hQ :
      (cyclicLogDerivative p d a b point
          (actualSourceCoefficients a b (2 * d + 1) (by omega)) :
            LaurentSeries (ZMod p)) =
        LaurentSeries.derivative (ZMod p) (H : LaurentSeries (ZMod p)) /
          (H : LaurentSeries (ZMod p)) := by
    change ((PowerSeries.derivative H * H⁻¹ : PowerSeries (ZMod p)) :
      LaurentSeries (ZMod p)) = _
    exact (log_derivative_coe_power_series H unit).symm
  have second := actual_source_kernel_second_log_derivative p d a b point
  dsimp only at second
  rw [← hQ, SEAElkiesLaurentDerivative.derivative_coe_power_series] at second
  exact second

end Cryptopals.SEAElkiesActualKernelLogBridge
