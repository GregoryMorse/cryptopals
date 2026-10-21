import SEAElkiesCanonicalQuotient
import SEAElkiesEvenLogDerivative

set_option autoImplicit false

/-! Apply the formal even-parameter derivative to the *actual* cyclic
kernel used by Elkies, with its monicity supplying the unit condition.
The geometric identification of this formal parameter with the completed
finite-field curve is still an independent theorem. -/
namespace Cryptopals.SEAElkiesCyclicEvenDifferential

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesKernelSeriesExtraction SEAElkiesCanonicalQuotient
open SEAElkiesEvenParameter SEAElkiesEvenLogDerivative
open SEAElkiesDerivativePrefix WeierstrassCurve.Affine

theorem actual_cyclic_kernel_even_differential
    (p d : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (sourceCoefficients : ℕ → ZMod p) :
    let kernel := cyclicKernel Point.xCoord point d
    let H := normalizedKernelSeries (wpUnit sourceCoefficients)
      (fun cell => kernel.coeff (d - cell)) d
    let Q := cyclicLogDerivative p d a b point sourceCoefficients
    PowerSeries.derivative (evenSubstitution H) =
        oddLogDerivative Q * evenSubstitution H ∧
      PowerSeries.derivative (oddLogDerivative Q) =
        PowerSeries.C (2 : ZMod p) *
          evenSubstitution (evenSecondLogOperator Q) := by
  dsimp only
  let kernel := cyclicKernel Point.xCoord point d
  let H := normalizedKernelSeries (wpUnit sourceCoefficients)
    (fun cell => kernel.coeff (d - cell)) d
  let Q := cyclicLogDerivative p d a b point sourceCoefficients
  have leading : kernel.coeff d = 1 := by
    have monic := cyclic_kernel_monic Point.xCoord point d
    have degree := cyclic_kernel_degree Point.xCoord point d
    simpa only [degree] using monic.coeff_natDegree
  have constant : PowerSeries.constantCoeff H ≠ 0 := by
    have unit := normalized_kernel_constant
      (wpUnit sourceCoefficients) (fun cell => kernel.coeff (d - cell)) d
      (wp_unit_constant sourceCoefficients)
      (by simpa only [Nat.sub_zero] using leading)
    rw [unit]
    exact one_ne_zero
  have first : PowerSeries.derivative H = Q * H :=
    cyclic_log_derivative_identity p d a b point sourceCoefficients
  exact ⟨even_log_derivative_of_first_order H Q constant first,
    derivative_odd_log_derivative Q⟩

end Cryptopals.SEAElkiesCyclicEvenDifferential
