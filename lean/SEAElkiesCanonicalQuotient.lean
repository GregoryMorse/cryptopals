import SEAElkiesWeightedRecovery
import Mathlib.RingTheory.PowerSeries.Inverse

set_option autoImplicit false

/-! The logarithmic derivative used for finite-field Elkies recovery is
constructed from the genuine cyclic kernel. Its defining first-order
identity is proved, rather than passed as an independent geometric premise.
The weighted second-derivative and target-identification equations remain
separate obligations. -/
namespace Cryptopals.SEAElkiesCanonicalQuotient

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesKernelSeriesExtraction SEAElkiesWeightedRecovery
open SEAEtaJTriangular WeierstrassCurve.Affine

theorem normalized_kernel_constant
    {F : Type*} [Field F]
    (unit coefficients : ℕ → F) (d : ℕ)
    (unitZero : unit 0 = 1) (monic : coefficients 0 = 1) :
    PowerSeries.constantCoeff (normalizedKernelSeries unit coefficients d) = 1 := by
  rw [← PowerSeries.coeff_zero_eq_constantCoeff_apply]
  rw [normalized_kernel_series_coefficient unit coefficients d 0 (by omega)]
  simpa [normalizedPolynomialCell, monic] using
    (power_stream_constant_one unit unitZero d)

noncomputable def cyclicLogDerivative
    (p d : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (sourceCoefficients : ℕ → ZMod p) : PowerSeries (ZMod p) :=
  let kernel := cyclicKernel Point.xCoord point d
  let H := normalizedKernelSeries (wpUnit sourceCoefficients)
    (fun cell => kernel.coeff (d - cell)) d
  PowerSeries.derivative H * H⁻¹

theorem cyclic_log_derivative_identity
    (p d : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (sourceCoefficients : ℕ → ZMod p) :
    let kernel := cyclicKernel Point.xCoord point d
    let H := normalizedKernelSeries (wpUnit sourceCoefficients)
      (fun cell => kernel.coeff (d - cell)) d
    PowerSeries.derivative H =
      cyclicLogDerivative p d a b point sourceCoefficients * H := by
  dsimp only
  let kernel := cyclicKernel Point.xCoord point d
  let H := normalizedKernelSeries (wpUnit sourceCoefficients)
    (fun cell => kernel.coeff (d - cell)) d
  have leading : kernel.coeff d = 1 := by
    have monic := cyclic_kernel_monic Point.xCoord point d
    have degree := cyclic_kernel_degree Point.xCoord point d
    simpa only [degree] using monic.coeff_natDegree
  have constant : PowerSeries.constantCoeff H = 1 := by
    apply normalized_kernel_constant
      (wpUnit sourceCoefficients) (fun cell => kernel.coeff (d - cell)) d
      (wp_unit_constant sourceCoefficients)
    simpa only [Nat.sub_zero] using leading
  have nonzero : PowerSeries.constantCoeff H ≠ 0 := by
    rw [constant]
    exact one_ne_zero
  unfold cyclicLogDerivative
  change PowerSeries.derivative H = PowerSeries.derivative H * H⁻¹ * H
  rw [mul_assoc, PowerSeries.inv_mul_cancel H nonzero, mul_one]

/-- Only the weighted coefficients of the canonical quotient remain as
finite-field geometric premises. The logarithmic first-order equation is
automatic for the genuine monic cyclic kernel. -/
theorem actual_cyclic_kernel_recovered_of_canonical_second
    (p d : ℕ) [Fact (Nat.Prime p)]
    (characteristic : 3 < p) (small : d < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (order : addOrderOf point = 2 * d + 1)
    (sourceCoefficients targetCoefficients : ℕ → ZMod p)
    (accepted : ∀ k, 0 < k → k < d →
      (((2 * k + 1) * (2 * k + 2) : ℕ) : ZMod p) ≠ 0)
    (constant : PowerSeries.coeff 0
        (SEAElkiesDerivativePrefix.evenSecondLogOperator
          (cyclicLogDerivative p d a b point sourceCoefficients)) =
      -(∑ i : Fin d, Point.xCoord (halfPoint point d i)))
    (later : ∀ k, 0 < k → k < d →
      (2 : ZMod p) * PowerSeries.coeff k
          (SEAElkiesDerivativePrefix.evenSecondLogOperator
            (cyclicLogDerivative p d a b point sourceCoefficients)) =
        ((2 * d + 1 : ℕ) : ZMod p) * sourceCoefficients k -
          targetCoefficients k) :
    let coordinateSum := ∑ i : Fin d, Point.xCoord (halfPoint point d i)
    ∀ degree ≤ d,
      kernelCoefficient sourceCoefficients
          (elkiesLogarithm (2 * d + 1) coordinateSum
            sourceCoefficients targetCoefficients) d degree =
        (cyclicKernel Point.xCoord point d).coeff degree := by
  apply actual_cyclic_kernel_recovered_of_weighted_second p d
    characteristic small a b point order sourceCoefficients
    targetCoefficients
    (cyclicLogDerivative p d a b point sourceCoefficients)
    accepted constant later
  exact cyclic_log_derivative_identity p d a b point sourceCoefficients

end Cryptopals.SEAElkiesCanonicalQuotient
