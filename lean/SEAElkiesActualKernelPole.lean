import SEAElkiesActualKernelNonzero
import SEAElkiesLaurentPoleRule

set_option autoImplicit false

/-! The logarithmic derivatives of the genuine cyclic kernel in the actual
source curve's invariant Laurent coordinate. The explicit pole corrections
are the terms needed when the normalized kernel series enters Vélu's formula. -/
namespace Cryptopals.SEAElkiesActualKernelPole

open SEAElkiesActualWpUnit SEAElkiesWpHostBridge
open SEAElkiesKernelSeriesExtraction SEAElkiesActualKernelUnit
open SEAElkiesActualKernelNonzero SEAElkiesLaurentPoleRule
open QuadraticTwistCount SEAElkiesCyclicKernel WeierstrassCurve.Affine

theorem actual_source_kernel_first_log_derivative
    (p d : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel Point.xCoord point d
    let U : LaurentSeries (ZMod p) :=
      (actualWpUnit a b (2 * d + 1) (by omega) : LaurentSeries (ZMod p))
    let inverse : LaurentSeries (ZMod p) := HahnSeries.single (-1) 1
    let K := Polynomial.aeval (inverse * U) kernel
    let H : LaurentSeries (ZMod p) :=
      normalizedKernelSeries
        (wpUnit (actualSourceCoefficients a b (2 * d + 1) (by omega)))
        (fun cell => kernel.coeff (d - cell)) d
    LaurentSeries.derivative (ZMod p) K / K =
      LaurentSeries.derivative (ZMod p) H / H -
        (d : LaurentSeries (ZMod p)) * HahnSeries.single (-1) 1 := by
  dsimp only
  apply pole_cleared_laurent_first
  · exact actual_source_kernel_evaluation_nonzero p d a b point
  · exact (actual_cyclic_kernel_laurent_source p d a b point).symm

theorem actual_source_kernel_second_log_derivative
    (p d : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel Point.xCoord point d
    let U : LaurentSeries (ZMod p) :=
      (actualWpUnit a b (2 * d + 1) (by omega) : LaurentSeries (ZMod p))
    let inverse : LaurentSeries (ZMod p) := HahnSeries.single (-1) 1
    let K := Polynomial.aeval (inverse * U) kernel
    let H : LaurentSeries (ZMod p) :=
      normalizedKernelSeries
        (wpUnit (actualSourceCoefficients a b (2 * d + 1) (by omega)))
        (fun cell => kernel.coeff (d - cell)) d
    LaurentSeries.derivative (ZMod p)
        (LaurentSeries.derivative (ZMod p) K / K) =
      LaurentSeries.derivative (ZMod p)
          (LaurentSeries.derivative (ZMod p) H / H) +
        (d : LaurentSeries (ZMod p)) * HahnSeries.single (-2) 1 := by
  dsimp only
  apply pole_cleared_laurent_second
  · exact actual_source_kernel_evaluation_nonzero p d a b point
  · exact (actual_cyclic_kernel_laurent_source p d a b point).symm

end Cryptopals.SEAElkiesActualKernelPole
