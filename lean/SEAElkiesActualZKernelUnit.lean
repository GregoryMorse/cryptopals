import SEAElkiesActualKernelRegularResidual
import SEAElkiesZPolynomialPoleClear

set_option autoImplicit false

/-! The pole-cleared genuine cyclic kernel in the original `z` coordinate
is a unit power series. This validates its Laurent logarithmic quotient. -/
namespace Cryptopals.SEAElkiesActualZKernelUnit

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesInvariantXUnit SEAElkiesZPolynomialPoleClear
open SEAElkiesActualFunctionFieldLift

theorem actual_z_kernel_unit_constant
    (p d : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let B := invariantXUnit a b (2 * d + 1) (by omega)
    PowerSeries.constantCoeff
      (normalizedZPolynomialSeries kernel d B) = 1 := by
  dsimp only
  let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
  let B := invariantXUnit a b (2 * d + 1) (by omega)
  rw [normalized_z_polynomial_constant]
  have leading : kernel.coeff d = 1 := by
    have monic := cyclic_kernel_monic
      WeierstrassCurve.Affine.Point.xCoord point d
    have degree := cyclic_kernel_degree
      WeierstrassCurve.Affine.Point.xCoord point d
    simpa only [degree] using monic.coeff_natDegree
  rw [leading, invariant_x_unit_constant a b (2 * d + 1) (by omega)]
  simp

theorem actual_z_kernel_nonzero
    (p d : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    Polynomial.aeval (sourceX p d a b) kernel ≠ 0 := by
  dsimp only
  let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
  let B := invariantXUnit a b (2 * d + 1) (by omega)
  have degree : kernel.natDegree ≤ d := by
    rw [cyclic_kernel_degree]
  have pole := polynomial_pole_clear kernel d degree B
  have constant := actual_z_kernel_unit_constant p d a b point
  dsimp only at constant
  intro hz
  change Polynomial.aeval
    (HahnSeries.single (-2) 1 * (B : LaurentSeries (ZMod p))) kernel = 0 at hz
  rw [hz, mul_zero] at pole
  have hS : (normalizedZPolynomialSeries kernel d B :
      LaurentSeries (ZMod p)) ≠ 0 := by
    intro hzero
    have hc := congrArg (fun q : LaurentSeries (ZMod p) => q.coeff 0) hzero
    have hc0 : PowerSeries.constantCoeff
        (normalizedZPolynomialSeries kernel d B) = 0 := by
      simpa [PowerSeries.coeff_coe,
        PowerSeries.coeff_zero_eq_constantCoeff_apply] using hc
    change PowerSeries.constantCoeff
      (normalizedZPolynomialSeries kernel d B) = 1 at constant
    rw [constant] at hc0
    exact one_ne_zero hc0
  exact hS pole.symm

end Cryptopals.SEAElkiesActualZKernelUnit
