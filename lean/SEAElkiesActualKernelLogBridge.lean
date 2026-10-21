import SEAElkiesActualKernelPole

set_option autoImplicit false

/-! Identify the source-side Laurent logarithmic derivative with the
canonical host power-series quotient, for the actual source recurrence. -/
namespace Cryptopals.SEAElkiesActualKernelLogBridge

open SEAElkiesActualWpUnit SEAElkiesWpHostBridge
open SEAElkiesKernelSeriesExtraction SEAElkiesCanonicalQuotient
open SEAElkiesActualKernelPole SEAElkiesLaurentPoleRule
open QuadraticTwistCount SEAElkiesCyclicKernel WeierstrassCurve.Affine

theorem actual_source_normalized_kernel_constant
    (p d : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel Point.xCoord point d
    PowerSeries.constantCoeff
      (normalizedKernelSeries
        (wpUnit (actualSourceCoefficients a b (2 * d + 1) (by omega)))
        (fun cell => kernel.coeff (d - cell)) d) = 1 := by
  dsimp only
  apply normalized_kernel_constant
    (wpUnit (actualSourceCoefficients a b (2 * d + 1) (by omega)))
    (fun cell => (cyclicKernel Point.xCoord point d).coeff (d - cell)) d
    (wp_unit_constant _)
  have monic := cyclic_kernel_monic Point.xCoord point d
  have degree := cyclic_kernel_degree Point.xCoord point d
  simpa only [Nat.sub_zero, degree] using monic.coeff_natDegree

theorem actual_source_kernel_host_log_derivative
    (p d : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel Point.xCoord point d
    let U : LaurentSeries (ZMod p) :=
      (actualWpUnit a b (2 * d + 1) (by omega) : LaurentSeries (ZMod p))
    let inverse : LaurentSeries (ZMod p) := HahnSeries.single (-1) 1
    let K := Polynomial.aeval (inverse * U) kernel
    LaurentSeries.derivative (ZMod p) K / K =
      (cyclicLogDerivative p d a b point
        (actualSourceCoefficients a b (2 * d + 1) (by omega)) :
          LaurentSeries (ZMod p)) -
        (d : LaurentSeries (ZMod p)) * HahnSeries.single (-1) 1 := by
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
  have first := actual_source_kernel_first_log_derivative p d a b point
  dsimp only at first
  rw [← hQ] at first
  exact first

end Cryptopals.SEAElkiesActualKernelLogBridge
