import SEAElkiesCanonicalConstant

set_option autoImplicit false

/-! Characteristic-independent finite kernel extraction. Every cancelled
natural number is an explicit unit; no global formal integration in finite
characteristic is assumed. The normalized logarithmic derivative is built
from the genuine monic cyclic kernel. -/
namespace Cryptopals.SEAFieldKernelRecovery59

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesKernelSeriesExtraction SEAElkiesFirstCoefficient
open SEAElkiesDerivativePrefix SEAEtaJTriangular
open SEAElkiesCanonicalQuotient
open WeierstrassCurve.Affine

variable {F : Type*} [Field F]

theorem source_kernel_recovers_actual_of_log_derivative
    (d ell : Nat)
    (denominators : ∀ n, 0 < n → n ≤ d → (n : F) ≠ 0)
    (coordinateSum : F)
    (sourceCoefficients targetCoefficients actualDescending : ℕ → F)
    (monic : actualDescending 0 = 1)
    (derivative : ∀ n, 0 < n → n ≤ d →
      ((n : ℕ) : F) *
          normalizedPolynomialCell
            (wpUnit sourceCoefficients) actualDescending d n =
        ∑ k ∈ Finset.range n,
          ((k + 1 : ℕ) : F) *
            elkiesLogarithm ell coordinateSum
              sourceCoefficients targetCoefficients (k + 1) *
            normalizedPolynomialCell
              (wpUnit sourceCoefficients) actualDescending d (n - 1 - k)) :
    ∀ degree ≤ d,
      kernelCoefficient sourceCoefficients
          (elkiesLogarithm ell coordinateSum
            sourceCoefficients targetCoefficients) d degree =
        actualDescending (d - degree) := by
  let logarithm := elkiesLogarithm ell coordinateSum
    sourceCoefficients targetCoefficients
  let target := normalizedPolynomialCell
    (wpUnit sourceCoefficients) actualDescending d
  have targetZero : target 0 = 1 := by
    have powerZero := power_stream_constant_one
      (wpUnit sourceCoefficients) (wp_unit_constant sourceCoefficients) d
    simp [target, normalizedPolynomialCell, powerZero, monic]
  have targetStep : ∀ n < d,
      target (n + 1) =
        (∑ k ∈ Finset.range (n + 1),
          ((k + 1 : ℕ) : F) * logarithm (k + 1) *
            target (n - k)) / (((n + 1 : ℕ) : F)) := by
    intro n within
    have nonzero : ((n + 1 : ℕ) : F) ≠ 0 :=
      denominators (n + 1) (by omega) (by omega)
    have identity := derivative (n + 1) (by omega) (by omega)
    have cancel : n + 1 - 1 = n := by omega
    apply (eq_div_iff nonzero).mpr
    simpa only [target, logarithm, cancel, mul_comm] using identity
  have targetEq := exp_stream_unique_prefix logarithm target d
    targetZero targetStep
  have representation : ∀ cell ≤ d,
      normalizedPolynomialCell
        (wpUnit sourceCoefficients) actualDescending d cell =
          expStream logarithm cell := by
    intro cell inside
    exact targetEq cell inside
  have recovered := SEAEtaJExtraction.extracted_matches_polynomial
    (wpUnit sourceCoefficients) (expStream logarithm)
    actualDescending d (wp_unit_constant sourceCoefficients)
    (by intro cell inside; exact representation cell inside)
  intro degree inside
  have cell := recovered (d - degree) (by omega)
  simpa only [kernelCoefficient, extracted, logarithm,
    ite_eq_left inside] using cell

variable [DecidableEq F]

noncomputable def cyclicLogDerivative
    (d : Nat)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (sourceCoefficients : ℕ → F) : PowerSeries F :=
  let kernel := cyclicKernel Point.xCoord point d
  let H := normalizedKernelSeries (wpUnit sourceCoefficients)
    (fun cell => kernel.coeff (d - cell)) d
  PowerSeries.derivative H * H⁻¹

theorem cyclic_log_derivative_identity
    (d : Nat)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (sourceCoefficients : ℕ → F) :
    let kernel := cyclicKernel Point.xCoord point d
    let H := normalizedKernelSeries (wpUnit sourceCoefficients)
      (fun cell => kernel.coeff (d - cell)) d
    PowerSeries.derivative H =
      SEAFieldKernelRecovery59.cyclicLogDerivative d a b point sourceCoefficients * H := by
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
  unfold SEAFieldKernelRecovery59.cyclicLogDerivative
  change PowerSeries.derivative H = PowerSeries.derivative H * H⁻¹ * H
  rw [mul_assoc, PowerSeries.inv_mul_cancel H nonzero, mul_one]


theorem cyclic_log_derivative_constant
    (d : Nat)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) (positive : 0 < d)
    (sourceCoefficients : ℕ → F) :
    PowerSeries.coeff 0 (evenSecondLogOperator
        (SEAFieldKernelRecovery59.cyclicLogDerivative d a b point sourceCoefficients)) =
      -(∑ i : Fin d, Point.xCoord (halfPoint point d i)) := by
  rw [even_second_log_coefficient]
  norm_num
  let kernel := cyclicKernel Point.xCoord point d
  let H := normalizedKernelSeries (wpUnit sourceCoefficients)
    (fun cell => kernel.coeff (d - cell)) d
  have leading : kernel.coeff d = 1 := by
    have monic := cyclic_kernel_monic Point.xCoord point d
    have degree := cyclic_kernel_degree Point.xCoord point d
    simpa only [degree] using monic.coeff_natDegree
  have Hconstant : PowerSeries.constantCoeff H = 1 := by
    apply normalized_kernel_constant
      (wpUnit sourceCoefficients) (fun cell => kernel.coeff (d - cell)) d
      (wp_unit_constant sourceCoefficients)
    simpa only [Nat.sub_zero] using leading
  have Hfirst : PowerSeries.coeff 1 H = kernel.coeff (d - 1) :=
    normalized_kernel_first sourceCoefficients
      (fun cell => kernel.coeff (d - cell)) d positive
  have coordinate : -(kernel.coeff (d - 1)) =
      ∑ i : Fin d, Point.xCoord (halfPoint point d i) :=
    coordinate_sum_from_coefficient Point.xCoord point d positive
  unfold SEAFieldKernelRecovery59.cyclicLogDerivative
  change PowerSeries.constantCoeff (PowerSeries.derivative H * H⁻¹) = _
  rw [map_mul, PowerSeries.constantCoeff_inv, Hconstant]
  simp only [inv_one, mul_one]
  rw [← PowerSeries.coeff_zero_eq_constantCoeff_apply,
    PowerSeries.coeff_derivative]
  simp only [zero_add, Hfirst]
  rw [← coordinate]
  ring

end Cryptopals.SEAFieldKernelRecovery59
