import SEAFieldVeluKernelCells59
import SEAElkiesTargetPrefix
import SEAFieldKernelPrefix59

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! Complete cyclic-kernel reconstruction over arbitrary fields. The
source arrays come from the invariant parameter, the target arrays from
the genuine cyclic Vélu quotient. No kernel coefficient, successful
recovery, or logarithmic identity is assumed. -/
namespace Cryptopals.SEAFieldActualKernelRecovery59

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAFieldVeluKernelCells59 SEAFieldHostOde59
open SEAElkiesKernelSeriesExtraction SEAElkiesWpHostBridge
open SEAElkiesDerivativePrefix SEAElkiesTargetPrefix
open SEAElkiesHostTargetCells WeierstrassCurve.Affine

variable {F : Type*} [Field F] [DecidableEq F]

theorem actual_quotient_kernel_recovered
    (d : Nat) (positive : 0 < d) (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ n, 0 < n → n ≤ 2 * d + 1 → (n : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    let source := actualSourceCoefficients a b (2 * d + 1) (by omega)
    let coordinateSum := ∑ i : Fin d, Point.xCoord (halfPoint point d i)
    ∀ j ≤ d, kernelCoefficient source
      (elkiesLogarithm (2 * d + 1) coordinateSum source
        (actualQuotientCoefficients d twoNonzero a b point order)) d j =
      (cyclicKernel Point.xCoord point d).coeff j := by
  let source := actualSourceCoefficients a b (2 * d + 1) (by omega)
  let kernel := cyclicKernel Point.xCoord point d
  let coordinateSum := ∑ i : Fin d, Point.xCoord (halfPoint point d i)
  let target := actualQuotientCoefficients d twoNonzero a b point order
  have leading : kernel.coeff d = 1 := by
    have monic := cyclic_kernel_monic Point.xCoord point d
    have degree := cyclic_kernel_degree Point.xCoord point d
    simpa only [degree] using monic.coeff_natDegree
  have recovered := SEAFieldKernelRecovery59.source_kernel_recovers_actual_of_log_derivative
    d (2 * d + 1) (fun n hn hd => denominators n hn (by omega))
    coordinateSum source target (fun cell => kernel.coeff (d - cell))
    (by simpa only [Nat.sub_zero] using leading) (by
      intro n hn hd
      apply source_target_second_implies_host_cells
        (2 * d + 1) d coordinateSum source target (wpUnit source)
        (fun cell => kernel.coeff (d - cell))
        (SEAFieldKernelRecovery59.cyclicLogDerivative d a b point source) twoNonzero
      · intro k hk hd
        rw [Nat.cast_mul]
        exact mul_ne_zero (denominators (2 * k + 1) (by omega) (by omega))
          (denominators (2 * k + 2) (by omega) (by omega))
      · exact SEAFieldKernelRecovery59.cyclic_log_derivative_constant
          d a b point positive source
      · intro k hk hd
        exact actual_quotient_positive_target_equation d positive twoNonzero
          (fun i hi => denominators (i + 1) (by omega) (by omega))
            a b point order k hk hd
      · exact SEAFieldKernelRecovery59.cyclic_log_derivative_identity d a b point source
      · exact hn
      · exact hd)
  dsimp only
  intro j hj
  have cancel : d - (d - j) = j := by omega
  simpa only [kernel, cancel] using recovered j hj

theorem host_actual_quotient_recovers_cyclic_kernel
    (d : Nat) (positive : 0 < d) (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ n, 0 < n → n ≤ 2 * d + 1 → (n : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    letI := cyclicFintype point d order
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    let source := actualSourceCoefficients a b (2 * d + 1) (by omega)
    let coordinateSum := ∑ i : Fin d, Point.xCoord (halfPoint point d i)
    ∀ j ≤ d, kernelCoefficient source
      (elkiesLogarithm (2 * d + 1) coordinateSum source
        (hostCurveCoefficient W.a₄ W.a₆ d)) d j =
      (cyclicKernel Point.xCoord point d).coeff j := by
  letI := cyclicFintype point d order
  let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
  let source := actualSourceCoefficients a b (2 * d + 1) (by omega)
  let coordinateSum := ∑ i : Fin d, Point.xCoord (halfPoint point d i)
  dsimp only
  intro j hj
  rw [kernel_coefficient_eq_of_target_prefix (2 * d + 1) d j coordinateSum
    source (hostCurveCoefficient W.a₄ W.a₆ d)
    (actualQuotientCoefficients d twoNonzero a b point order) (by
      intro k _ hk
      rw [actual_quotient_cell_eq_local d twoNonzero a b point order k]
      exact actual_quotient_host_target_cells d positive twoNonzero denominators
        a b point order k hk)]
  exact actual_quotient_kernel_recovered d positive twoNonzero denominators
    a b point order j hj

theorem host_recovers_actual_cyclic_kernel
    (d : Nat) (positive : 0 < d) (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ n, 0 < n → n ≤ 2 * d + 1 → (n : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    letI := cyclicFintype point d order
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    let source := hostCurveCoefficient a b d
    let coordinateSum := ∑ i : Fin d, Point.xCoord (halfPoint point d i)
    ∀ j ≤ d, kernelCoefficient source
      (elkiesLogarithm (2 * d + 1) coordinateSum source
        (hostCurveCoefficient W.a₄ W.a₆ d)) d j =
      (cyclicKernel Point.xCoord point d).coeff j := by
  letI := cyclicFintype point d order
  let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
  let source := actualSourceCoefficients a b (2 * d + 1) (by omega)
  let coordinateSum := ∑ i : Fin d, Point.xCoord (halfPoint point d i)
  dsimp only
  intro j hj
  rw [SEAFieldKernelPrefix59.kernel_coefficient_eq_of_inputs_prefix
    (2 * d + 1) d j coordinateSum (hostCurveCoefficient a b d) source
    (hostCurveCoefficient W.a₄ W.a₆ d) (hostCurveCoefficient W.a₄ W.a₆ d)
    (fun k hk => host_curve_coefficient_eq_actual d positive twoNonzero
      denominators a b k hk) (fun _ _ _ => rfl)]
  exact host_actual_quotient_recovers_cyclic_kernel d positive twoNonzero
    denominators a b point order j hj

/-- Characteristic zero needs no additional numerical-unit assumptions. -/
theorem host_recovers_actual_cyclic_kernel_char_zero
    [CharZero F] (d : Nat) (positive : 0 < d)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    letI := cyclicFintype point d order
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    let source := hostCurveCoefficient a b d
    let coordinateSum := ∑ i : Fin d, Point.xCoord (halfPoint point d i)
    ∀ j ≤ d, kernelCoefficient source
      (elkiesLogarithm (2 * d + 1) coordinateSum source
        (hostCurveCoefficient W.a₄ W.a₆ d)) d j =
      (cyclicKernel Point.xCoord point d).coeff j := by
  apply host_recovers_actual_cyclic_kernel d positive (by norm_num)
    (fun n hn _ => Nat.cast_ne_zero.mpr (by omega)) a b point order

end Cryptopals.SEAFieldActualKernelRecovery59
