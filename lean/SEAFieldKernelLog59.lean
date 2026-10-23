import SEAFieldKernelRecovery59
import SEAVeluGenericFunctionFieldLift
import SEAElkiesEvenPoleLogBridge
import SEAElkiesLaurentPoleRule

set_option autoImplicit false

/-! Logarithmic derivatives of an actual cyclic kernel over any field.
Pole clearing, unit inversion and the even parameter account for every
pole term; the source parameter's differential accuracy is not assumed. -/
namespace Cryptopals.SEAFieldKernelLog59

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesKernelSeriesExtraction SEAElkiesLaurentKernel
open SEAElkiesActualWpUnit SEAElkiesWpHostBridge
open SEAElkiesActualKernelUnit SEAElkiesLaurentPoleRule
open SEAElkiesCanonicalQuotient
open SEAVeluGenericFunctionFieldLift SEAElkiesEvenLaurent
open SEAElkiesEvenLaurentDerivative SEAElkiesEvenPoleLogBridge
open SEAElkiesDerivativePrefix WeierstrassCurve.Affine

variable {F : Type*} [Field F] [DecidableEq F]

theorem actual_cyclic_kernel_laurent_substitution
    (d : Nat)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (sourceCoefficients : ℕ → F) :
    let kernel := cyclicKernel Point.xCoord point d
    let unit := wpUnit sourceCoefficients
    let U : LaurentSeries F := SEAEtaFormalLaurent.formalPower unit
    let t : LaurentSeries F := HahnSeries.single 1 1
    let inverse : LaurentSeries F := HahnSeries.single (-1) 1
    t ^ d * Polynomial.aeval (inverse * U) kernel =
      (normalizedKernelSeries unit (fun cell => kernel.coeff (d - cell)) d :
        LaurentSeries F) := by
  exact normalized_kernel_laurent_polynomial
    (cyclicKernel Point.xCoord point d) d
    (by rw [cyclic_kernel_degree]) (wpUnit sourceCoefficients)


theorem actual_cyclic_kernel_laurent_source
    (d : Nat)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel Point.xCoord point d
    let U : LaurentSeries F :=
      (actualWpUnit a b (2 * d + 1) (by omega) : LaurentSeries F)
    let t : LaurentSeries F := HahnSeries.single 1 1
    let inverse : LaurentSeries F := HahnSeries.single (-1) 1
    t ^ d * Polynomial.aeval (inverse * U) kernel =
      (normalizedKernelSeries
        (wpUnit (actualSourceCoefficients a b (2 * d + 1) (by omega)))
        (fun cell => kernel.coeff (d - cell)) d : LaurentSeries F) := by
  have h := actual_cyclic_kernel_laurent_substitution d a b point
    (actualSourceCoefficients a b (2 * d + 1) (by omega))
  dsimp only at h ⊢
  rw [actual_wp_series_is_host_layout a b (2 * d + 1) (by omega)] at h
  exact h


theorem actual_source_kernel_evaluation_nonzero
    (d : Nat)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel Point.xCoord point d
    let U : LaurentSeries F :=
      (actualWpUnit a b (2 * d + 1) (by omega) : LaurentSeries F)
    let inverse : LaurentSeries F := HahnSeries.single (-1) 1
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
  have hH : (H : LaurentSeries F) ≠ 0 := by
    intro hz
    have hc := congrArg (fun x : LaurentSeries F => x.coeff 0) hz
    simp [PowerSeries.coeff_coe,
      PowerSeries.coeff_zero_eq_constantCoeff_apply, hconstant] at hc
  have identity := actual_cyclic_kernel_laurent_source d a b point
  dsimp only at identity
  intro hz
  rw [hz, mul_zero] at identity
  exact hH identity.symm


theorem actual_source_kernel_first_log_derivative
    (d : Nat)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel Point.xCoord point d
    let U : LaurentSeries F :=
      (actualWpUnit a b (2 * d + 1) (by omega) : LaurentSeries F)
    let inverse : LaurentSeries F := HahnSeries.single (-1) 1
    let K := Polynomial.aeval (inverse * U) kernel
    let H : LaurentSeries F :=
      normalizedKernelSeries
        (wpUnit (actualSourceCoefficients a b (2 * d + 1) (by omega)))
        (fun cell => kernel.coeff (d - cell)) d
    LaurentSeries.derivative F K / K =
      LaurentSeries.derivative F H / H -
        (d : LaurentSeries F) * HahnSeries.single (-1) 1 := by
  dsimp only
  apply pole_cleared_laurent_first
  · exact actual_source_kernel_evaluation_nonzero d a b point
  · exact (actual_cyclic_kernel_laurent_source d a b point).symm

theorem actual_source_kernel_second_log_derivative
    (d : Nat)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel Point.xCoord point d
    let U : LaurentSeries F :=
      (actualWpUnit a b (2 * d + 1) (by omega) : LaurentSeries F)
    let inverse : LaurentSeries F := HahnSeries.single (-1) 1
    let K := Polynomial.aeval (inverse * U) kernel
    let H : LaurentSeries F :=
      normalizedKernelSeries
        (wpUnit (actualSourceCoefficients a b (2 * d + 1) (by omega)))
        (fun cell => kernel.coeff (d - cell)) d
    LaurentSeries.derivative F
        (LaurentSeries.derivative F K / K) =
      LaurentSeries.derivative F
          (LaurentSeries.derivative F H / H) +
        (d : LaurentSeries F) * HahnSeries.single (-2) 1 := by
  dsimp only
  apply pole_cleared_laurent_second
  · exact actual_source_kernel_evaluation_nonzero d a b point
  · exact (actual_cyclic_kernel_laurent_source d a b point).symm


theorem actual_source_normalized_kernel_constant
    (d : Nat)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel Point.xCoord point d
    PowerSeries.constantCoeff
      (normalizedKernelSeries
        (wpUnit (actualSourceCoefficients a b (2 * d + 1) (by omega)))
        (fun cell => kernel.coeff (d - cell)) d) = 1 := by
  dsimp only
  apply normalized_kernel_constant
    (wpUnit (actualSourceCoefficients a b (2 * d + 1) (by omega)))
    (fun cell => (cyclicKernel Point.xCoord point d).coeff (d - cell)) d
    (wp_unit_constant _)
  have monic := cyclic_kernel_monic Point.xCoord point d
  have degree := cyclic_kernel_degree Point.xCoord point d
  simpa only [Nat.sub_zero, degree] using monic.coeff_natDegree

theorem actual_source_kernel_host_log_derivative
    (d : Nat)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel Point.xCoord point d
    let U : LaurentSeries F :=
      (actualWpUnit a b (2 * d + 1) (by omega) : LaurentSeries F)
    let inverse : LaurentSeries F := HahnSeries.single (-1) 1
    let K := Polynomial.aeval (inverse * U) kernel
    LaurentSeries.derivative F K / K =
      (SEAFieldKernelRecovery59.cyclicLogDerivative d a b point
        (actualSourceCoefficients a b (2 * d + 1) (by omega)) :
          LaurentSeries F) -
        (d : LaurentSeries F) * HahnSeries.single (-1) 1 := by
  dsimp only
  let kernel := cyclicKernel Point.xCoord point d
  let H := normalizedKernelSeries
    (wpUnit (actualSourceCoefficients a b (2 * d + 1) (by omega)))
    (fun cell => kernel.coeff (d - cell)) d
  have unit : PowerSeries.constantCoeff H ≠ 0 := by
    rw [actual_source_normalized_kernel_constant d a b point]
    exact one_ne_zero
  have hQ :
      (SEAFieldKernelRecovery59.cyclicLogDerivative d a b point
          (actualSourceCoefficients a b (2 * d + 1) (by omega)) :
            LaurentSeries F) =
        LaurentSeries.derivative F (H : LaurentSeries F) /
          (H : LaurentSeries F) := by
    change ((PowerSeries.derivative H * H⁻¹ : PowerSeries F) :
      LaurentSeries F) = _
    exact (log_derivative_coe_power_series H unit).symm
  have first := actual_source_kernel_first_log_derivative d a b point
  dsimp only at first
  rw [← hQ] at first
  exact first


theorem actual_source_kernel_host_second_log_derivative
    (d : Nat)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel Point.xCoord point d
    let U : LaurentSeries F :=
      (actualWpUnit a b (2 * d + 1) (by omega) : LaurentSeries F)
    let inverse : LaurentSeries F := HahnSeries.single (-1) 1
    let K := Polynomial.aeval (inverse * U) kernel
    LaurentSeries.derivative F
        (LaurentSeries.derivative F K / K) =
      ((PowerSeries.derivative
        (SEAFieldKernelRecovery59.cyclicLogDerivative d a b point
          (actualSourceCoefficients a b (2 * d + 1) (by omega))) :
            PowerSeries F) : LaurentSeries F) +
        (d : LaurentSeries F) * HahnSeries.single (-2) 1 := by
  dsimp only
  let kernel := cyclicKernel Point.xCoord point d
  let H := normalizedKernelSeries
    (wpUnit (actualSourceCoefficients a b (2 * d + 1) (by omega)))
    (fun cell => kernel.coeff (d - cell)) d
  have unit : PowerSeries.constantCoeff H ≠ 0 := by
    rw [actual_source_normalized_kernel_constant d a b point]
    exact one_ne_zero
  have hQ :
      (SEAFieldKernelRecovery59.cyclicLogDerivative d a b point
          (actualSourceCoefficients a b (2 * d + 1) (by omega)) :
            LaurentSeries F) =
        LaurentSeries.derivative F (H : LaurentSeries F) /
          (H : LaurentSeries F) := by
    change ((PowerSeries.derivative H * H⁻¹ : PowerSeries F) :
      LaurentSeries F) = _
    exact (log_derivative_coe_power_series H unit).symm
  have second := actual_source_kernel_second_log_derivative d a b point
  dsimp only at second
  rw [← hQ, SEAElkiesLaurentDerivative.derivative_coe_power_series] at second
  exact second


theorem actual_source_z_kernel_host_second
    (d : Nat) (twoNonzero : (2 : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let Kz := Polynomial.aeval (sourceX a b (2 * d + 1) (by omega)) kernel
    let H := SEAFieldKernelRecovery59.cyclicLogDerivative d a b point
      (actualSourceCoefficients a b (2 * d + 1) (by omega))
    LaurentSeries.derivative F
        (LaurentSeries.derivative F Kz / Kz) =
      evenLaurent F
        (((PowerSeries.C (2 : F) * evenSecondLogOperator H :
          PowerSeries F) : LaurentSeries F) +
          ((2 * d : ℕ) : LaurentSeries F) *
            HahnSeries.single (-1) 1) := by
  dsimp only
  let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
  let Xt : LaurentSeries F :=
    HahnSeries.single (-1) 1 *
      (actualWpUnit a b (2 * d + 1) (by omega) :
        LaurentSeries F)
  let Kt := Polynomial.aeval Xt kernel
  let H := SEAFieldKernelRecovery59.cyclicLogDerivative d a b point
    (actualSourceCoefficients a b (2 * d + 1) (by omega))
  have hx : sourceX a b (2 * d + 1) (by omega) = evenLaurent F Xt :=
    SEAVeluGenericZTranscendence.generic_source_z_x_eq_even_laurent a b (2 * d + 1) twoNonzero (by omega)
  have hK : Polynomial.aeval (sourceX a b (2 * d + 1) (by omega)) kernel =
      evenLaurent F Kt := by
    rw [hx]
    exact Polynomial.aeval_algHom_apply (evenLaurent F) Xt kernel
  have first : LaurentSeries.derivative F Kt / Kt =
      (H : LaurentSeries F) -
        (d : LaurentSeries F) * HahnSeries.single (-1) 1 :=
    actual_source_kernel_host_log_derivative d a b point
  have second : LaurentSeries.derivative F
        (LaurentSeries.derivative F Kt / Kt) =
      ((PowerSeries.derivative H) : LaurentSeries F) +
        (d : LaurentSeries F) * HahnSeries.single (-2) 1 :=
    actual_source_kernel_host_second_log_derivative d a b point
  rw [hK, log_derivative_even_laurent]
  exact even_second_log_with_pole
    (LaurentSeries.derivative F Kt / Kt) H d first second

theorem actual_source_z_kernel_host_even_cell
    (d : Nat) (twoNonzero : (2 : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) (k : ℕ) :
    let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let Kz := Polynomial.aeval (sourceX a b (2 * d + 1) (by omega)) kernel
    let H := SEAFieldKernelRecovery59.cyclicLogDerivative d a b point
      (actualSourceCoefficients a b (2 * d + 1) (by omega))
    (LaurentSeries.derivative F
      (LaurentSeries.derivative F Kz / Kz)).coeff
        ((2 * k : ℕ) : ℤ) =
      (2 : F) * PowerSeries.coeff k (evenSecondLogOperator H) := by
  dsimp only
  rw [actual_source_z_kernel_host_second d twoNonzero a b point]
  have hidx : ((2 * k : ℕ) : ℤ) = 2 * (k : ℤ) := by omega
  rw [hidx, evenLaurent_coeff_double, HahnSeries.coeff_add]
  have hpole :
      (((2 * d : ℕ) : LaurentSeries F) *
        HahnSeries.single (-1) 1).coeff (k : ℤ) = 0 := by
    change (HahnSeries.single 0 ((2 * d : ℕ) : F) *
      HahnSeries.single (-1) 1 : LaurentSeries F).coeff (k : ℤ) = 0
    rw [HahnSeries.single_mul_single]
    simp
  rw [hpole, add_zero, PowerSeries.coeff_coe]
  have hn : ¬((k : ℤ) < 0) := by omega
  simp [hn, PowerSeries.coeff_C_mul]

end Cryptopals.SEAFieldKernelLog59
