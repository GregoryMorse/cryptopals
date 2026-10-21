import SEAElkiesZKernelQuotient
import SEAElkiesActualKernelRegularResidual

set_option autoImplicit false

/-! The actual cyclic-kernel logarithmic-chain correction starts only at
`z^(2d)`. This is the finite-precision replacement for a false exact
derivation-commutation statement for the approximate source parameter. -/
namespace Cryptopals.SEAElkiesActualKernelQuotient

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift
open SEAElkiesActualKernelRegularResidual
open SEAElkiesActualZKernelUnit SEAElkiesZKernelQuotient
open SEAElkiesZPolynomialPoleClear SEAElkiesInvariantXUnit

theorem actual_kernel_chain_quotient_high_order
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 0 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let K := Polynomial.aeval (sourceX p d a b) kernel
    ∃ U : PowerSeries (ZMod p),
      (LaurentSeries.derivative (ZMod p) K -
          2 * sourceY p d a b *
            Polynomial.aeval (sourceX p d a b) kernel.derivative) / K =
        (HahnSeries.single 2 1 : LaurentSeries (ZMod p)) ^ d *
          (U : LaurentSeries (ZMod p)) := by
  dsimp only
  let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
  let B := invariantXUnit a b (2 * d + 1) (by omega)
  let K := Polynomial.aeval (sourceX p d a b) kernel
  let S := normalizedZPolynomialSeries kernel d B
  have hdegree : kernel.natDegree ≤ d := by
    rw [cyclic_kernel_degree]
  have hclear : (HahnSeries.single 2 1 : LaurentSeries (ZMod p)) ^ d * K =
      (S : LaurentSeries (ZMod p)) :=
    polynomial_pole_clear kernel d hdegree B
  have hconstant : PowerSeries.constantCoeff S = 1 :=
    actual_z_kernel_unit_constant p d a b point
  have hunit : PowerSeries.constantCoeff S ≠ 0 := by
    rw [hconstant]
    exact one_ne_zero
  obtain ⟨T, hT⟩ :=
    actual_kernel_differential_error_regular p d degree bound a b point
  refine ⟨T * S⁻¹, ?_⟩
  rw [hT]
  exact quotient_by_pole_cleared_unit K S T d hunit hclear

end Cryptopals.SEAElkiesActualKernelQuotient
