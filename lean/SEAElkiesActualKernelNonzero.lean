import SEAElkiesActualKernelUnit
import SEAElkiesCanonicalQuotient

set_option autoImplicit false

/-! The evaluated genuine cyclic kernel is nonzero in the actual source
Laurent field. This legitimizes its logarithmic derivative there. -/
namespace Cryptopals.SEAElkiesActualKernelNonzero

open SEAElkiesActualWpUnit SEAElkiesWpHostBridge
open SEAElkiesKernelSeriesExtraction SEAElkiesCanonicalQuotient
open SEAElkiesActualKernelUnit
open QuadraticTwistCount SEAElkiesCyclicKernel WeierstrassCurve.Affine

theorem actual_source_kernel_evaluation_nonzero
    (p d : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel Point.xCoord point d
    let U : LaurentSeries (ZMod p) :=
      (actualWpUnit a b (2 * d + 1) (by omega) : LaurentSeries (ZMod p))
    let inverse : LaurentSeries (ZMod p) := HahnSeries.single (-1) 1
    Polynomial.aeval (inverse * U) kernel ≠ 0 := by
  dsimp only
  let kernel := cyclicKernel Point.xCoord point d
  let source := actualSourceCoefficients a b (2 * d + 1) (by omega)
  let H := normalizedKernelSeries (wpUnit source)
    (fun cell => kernel.coeff (d - cell)) d
  have leading : kernel.coeff d = 1 := by
    have monic := cyclic_kernel_monic Point.xCoord point d
    have degree := cyclic_kernel_degree Point.xCoord point d
    simpa only [degree] using monic.coeff_natDegree
  have hconstant : PowerSeries.constantCoeff H = 1 := by
    apply normalized_kernel_constant (wpUnit source)
      (fun cell => kernel.coeff (d - cell)) d
      (wp_unit_constant source)
    simpa only [Nat.sub_zero] using leading
  have hH : (H : LaurentSeries (ZMod p)) ≠ 0 := by
    intro hz
    have hc := congrArg (fun x : LaurentSeries (ZMod p) => x.coeff 0) hz
    simp [PowerSeries.coeff_coe,
      PowerSeries.coeff_zero_eq_constantCoeff_apply, hconstant] at hc
  have identity := actual_cyclic_kernel_laurent_source p d a b point
  dsimp only at identity
  intro hz
  rw [hz, mul_zero] at identity
  exact hH identity.symm

end Cryptopals.SEAElkiesActualKernelNonzero
