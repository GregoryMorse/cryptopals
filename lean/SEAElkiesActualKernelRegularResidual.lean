import SEAElkiesActualKernelChain
import SEAElkiesZPolynomialPoleClear
import Mathlib.Tactic

set_option autoImplicit false

/-! The finite invariant-parameter error cannot contribute a pole to the
genuine cyclic-kernel derivative: its vanishing prefix exactly cancels
the maximal pole of the kernel's derivative polynomial. -/
namespace Cryptopals.SEAElkiesActualKernelRegularResidual

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift
open SEAElkiesActualZDifferentialPrefix
open SEAElkiesActualKernelChain
open SEAElkiesZPolynomialPoleClear
open SEAElkiesInvariantXUnit SEAElkiesInvariantCurveEquation

theorem actual_kernel_differential_error_regular
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 0 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let X := sourceX p d a b
    let Y := sourceY p d a b
    ∃ T : PowerSeries (ZMod p),
      LaurentSeries.derivative (ZMod p) (Polynomial.aeval X kernel) -
          2 * Y * Polynomial.aeval X kernel.derivative =
        (T : LaurentSeries (ZMod p)) := by
  dsimp only
  let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
  let B := invariantXUnit a b (2 * d + 1) (by omega)
  let C := invariantYUnit a b (2 * d + 1) (by omega)
  let R : PowerSeries (ZMod p) :=
    PowerSeries.X * PowerSeries.derivative B - 2 * B + 2 * C
  have hdegree : kernel.natDegree = d := cyclic_kernel_degree _ _ d
  have hderdegree : kernel.derivative.natDegree ≤ d - 1 := by
    have h := Polynomial.natDegree_derivative_le kernel
    rw [hdegree] at h
    exact h
  have hpole := polynomial_pole_clear kernel.derivative (d - 1)
    hderdegree B
  have hdiv : (PowerSeries.X : PowerSeries (ZMod p)) ^
      (2 * (d - 1) + 3) ∣ R := by
    have h := actual_source_residual_divisible p d degree bound a b
    dsimp only at h
    have hindex : 2 * (d - 1) + 3 = 2 * d + 1 := by omega
    simpa only [hindex] using h
  have hregular := pole_clear_times_divisible_residual (d - 1)
    (Polynomial.aeval (sourceX p d a b) kernel.derivative)
    (normalizedZPolynomialSeries kernel.derivative (d - 1) B)
    R hpole hdiv
  obtain ⟨T, hT⟩ := hregular
  refine ⟨T, ?_⟩
  rw [actual_kernel_differential_residual p d a b point]
  have hres := normalized_residual B C
  change (LaurentSeries.derivative (ZMod p) (sourceX p d a b) -
    2 * sourceY p d a b) = _ at hres
  rw [hres]
  exact hT

end Cryptopals.SEAElkiesActualKernelRegularResidual
