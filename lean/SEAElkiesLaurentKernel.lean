import SEAElkiesKernelSeriesExtraction
import SEAElkiesKernelIdentification

set_option autoImplicit false

/-! The formal Laurent substitution for the actual cyclic x-kernel. The
source formal coordinate still requires identification with the geometric
invariant parameter of the finite-field curve. -/
namespace Cryptopals.SEAElkiesLaurentKernel

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesKernelSeriesExtraction
open WeierstrassCurve.Affine

/-- The host's normalized series for the genuine cyclic kernel is the
actual kernel polynomial evaluated at the formal Laurent coordinate,
after clearing its order-`d` pole. -/
theorem actual_cyclic_kernel_laurent_substitution
    (p d : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (sourceCoefficients : ℕ → ZMod p) :
    let kernel := cyclicKernel Point.xCoord point d
    let unit := wpUnit sourceCoefficients
    let U : LaurentSeries (ZMod p) := SEAEtaFormalLaurent.formalPower unit
    let t : LaurentSeries (ZMod p) := HahnSeries.single 1 1
    let inverse : LaurentSeries (ZMod p) := HahnSeries.single (-1) 1
    t ^ d * Polynomial.aeval (inverse * U) kernel =
      (normalizedKernelSeries unit (fun cell => kernel.coeff (d - cell)) d :
        LaurentSeries (ZMod p)) := by
  exact normalized_kernel_laurent_polynomial
    (cyclicKernel Point.xCoord point d) d
    (by rw [cyclic_kernel_degree]) (wpUnit sourceCoefficients)

end Cryptopals.SEAElkiesLaurentKernel
