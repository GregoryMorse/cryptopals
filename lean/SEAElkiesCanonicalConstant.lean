import SEAElkiesCanonicalQuotient
import SEAElkiesFirstCoefficient

set_option autoImplicit false

/-! The first weighted logarithmic cell is forced by the actual monic
cyclic kernel. Only the positive-degree source/target coefficients remain
as geometric input to the Elkies extraction theorem. -/
namespace Cryptopals.SEAElkiesCanonicalConstant

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesKernelSeriesExtraction SEAElkiesCanonicalQuotient
open SEAElkiesFirstCoefficient SEAElkiesDerivativePrefix
open WeierstrassCurve.Affine

theorem cyclic_log_derivative_constant
    (p d : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) (positive : 0 < d)
    (sourceCoefficients : ℕ → ZMod p) :
    PowerSeries.coeff 0 (evenSecondLogOperator
        (cyclicLogDerivative p d a b point sourceCoefficients)) =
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
  unfold cyclicLogDerivative
  change PowerSeries.constantCoeff (PowerSeries.derivative H * H⁻¹) = _
  rw [map_mul, PowerSeries.constantCoeff_inv, Hconstant]
  simp only [inv_one, mul_one]
  rw [← PowerSeries.coeff_zero_eq_constantCoeff_apply,
    PowerSeries.coeff_derivative]
  simp only [zero_add, Hfirst]
  rw [← coordinate]
  ring

end Cryptopals.SEAElkiesCanonicalConstant
