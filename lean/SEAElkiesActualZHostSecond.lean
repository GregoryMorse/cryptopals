import SEAElkiesEvenPoleLogBridge
import SEAElkiesActualKernelLogBridgeSecond
import SEAElkiesActualFunctionFieldLift
import SEAElkiesActualZTranscendence

set_option autoImplicit false

/-! The actual source cyclic kernel's `z` second logarithmic derivative
is the even host operator plus its explicit order-`2d` pole. -/
namespace Cryptopals.SEAElkiesActualZHostSecond

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift SEAElkiesActualZTranscendence
open SEAElkiesActualWpUnit SEAElkiesWpHostBridge
open SEAElkiesKernelSeriesExtraction SEAElkiesCanonicalQuotient
open SEAElkiesActualKernelLogBridge SEAElkiesEvenLaurent
open SEAElkiesEvenLaurentDerivative SEAElkiesEvenPoleLogBridge
open SEAElkiesDerivativePrefix

theorem actual_source_z_kernel_host_second
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let Kz := Polynomial.aeval (sourceX p d a b) kernel
    let H := cyclicLogDerivative p d a b point
      (actualSourceCoefficients a b (2 * d + 1) (by omega))
    LaurentSeries.derivative (ZMod p)
        (LaurentSeries.derivative (ZMod p) Kz / Kz) =
      evenLaurent (ZMod p)
        (((PowerSeries.C (2 : ZMod p) * evenSecondLogOperator H :
          PowerSeries (ZMod p)) : LaurentSeries (ZMod p)) +
          ((2 * d : ℕ) : LaurentSeries (ZMod p)) *
            HahnSeries.single (-1) 1) := by
  dsimp only
  let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
  let Xt : LaurentSeries (ZMod p) :=
    HahnSeries.single (-1) 1 *
      (actualWpUnit a b (2 * d + 1) (by omega) :
        LaurentSeries (ZMod p))
  let Kt := Polynomial.aeval Xt kernel
  let H := cyclicLogDerivative p d a b point
    (actualSourceCoefficients a b (2 * d + 1) (by omega))
  have hx : sourceX p d a b = evenLaurent (ZMod p) Xt :=
    actual_source_z_x_eq_even_laurent p d characteristic a b
  have hK : Polynomial.aeval (sourceX p d a b) kernel =
      evenLaurent (ZMod p) Kt := by
    rw [hx]
    exact Polynomial.aeval_algHom_apply (evenLaurent (ZMod p)) Xt kernel
  have first : LaurentSeries.derivative (ZMod p) Kt / Kt =
      (H : LaurentSeries (ZMod p)) -
        (d : LaurentSeries (ZMod p)) * HahnSeries.single (-1) 1 :=
    actual_source_kernel_host_log_derivative p d a b point
  have second : LaurentSeries.derivative (ZMod p)
        (LaurentSeries.derivative (ZMod p) Kt / Kt) =
      ((PowerSeries.derivative H) : LaurentSeries (ZMod p)) +
        (d : LaurentSeries (ZMod p)) * HahnSeries.single (-2) 1 :=
    actual_source_kernel_host_second_log_derivative p d a b point
  rw [hK, log_derivative_even_laurent]
  exact even_second_log_with_pole
    (LaurentSeries.derivative (ZMod p) Kt / Kt) H d first second

theorem actual_source_z_kernel_host_even_cell
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) (k : ℕ) :
    let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let Kz := Polynomial.aeval (sourceX p d a b) kernel
    let H := cyclicLogDerivative p d a b point
      (actualSourceCoefficients a b (2 * d + 1) (by omega))
    (LaurentSeries.derivative (ZMod p)
      (LaurentSeries.derivative (ZMod p) Kz / Kz)).coeff
        ((2 * k : ℕ) : ℤ) =
      (2 : ZMod p) * PowerSeries.coeff k (evenSecondLogOperator H) := by
  dsimp only
  rw [actual_source_z_kernel_host_second p d characteristic a b point]
  have hidx : ((2 * k : ℕ) : ℤ) = 2 * (k : ℤ) := by omega
  rw [hidx, evenLaurent_coeff_double, HahnSeries.coeff_add]
  have hpole :
      (((2 * d : ℕ) : LaurentSeries (ZMod p)) *
        HahnSeries.single (-1) 1).coeff (k : ℤ) = 0 := by
    change (HahnSeries.single 0 ((2 * d : ℕ) : ZMod p) *
      HahnSeries.single (-1) 1 : LaurentSeries (ZMod p)).coeff (k : ℤ) = 0
    rw [HahnSeries.single_mul_single]
    simp
  rw [hpole, add_zero, PowerSeries.coeff_coe]
  have hn : ¬((k : ℤ) < 0) := by omega
  simp [hn, PowerSeries.coeff_C_mul]

end Cryptopals.SEAElkiesActualZHostSecond
