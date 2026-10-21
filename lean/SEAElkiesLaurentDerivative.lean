import Mathlib.RingTheory.LaurentSeries
import Mathlib.RingTheory.PowerSeries.Derivative

set_option autoImplicit false

/-! Compatibility of Laurent and power-series formal differentiation.
This is the first prerequisite for transporting the actual finite-field
curve's invariant differential into its Laurent completion. -/
namespace Cryptopals.SEAElkiesLaurentDerivative

theorem derivative_coe_power_series
    {F : Type*} [Field F] (U : PowerSeries F) :
    LaurentSeries.derivative F (U : LaurentSeries F) =
      ((PowerSeries.derivative U) : LaurentSeries F) := by
  ext n
  cases n with
  | ofNat n =>
      simp [LaurentSeries.derivative_apply,
        LaurentSeries.hasseDeriv_coeff,
        PowerSeries.coeff_coe, PowerSeries.coeff_derivative]
      have h0 : ¬((n : ℤ) < 0) := by omega
      have h1 : ¬((n : ℤ) + 1 < 0) := by omega
      simp [h0, h1, mul_comm]
      left
      congr 1
  | negSucc n =>
      cases n with
      | zero =>
          simp [LaurentSeries.derivative_apply,
            LaurentSeries.hasseDeriv_coeff,
            PowerSeries.coeff_coe]
      | succ n =>
          simp [LaurentSeries.derivative_apply,
            LaurentSeries.hasseDeriv_coeff,
            PowerSeries.coeff_coe]
          omega

theorem derivative_single_mul
    {F : Type*} [Field F] (e : ℤ) (V : LaurentSeries F) :
    LaurentSeries.derivative F (HahnSeries.single e 1 * V) =
      HahnSeries.single (e - 1) (e : F) * V +
        HahnSeries.single e 1 * LaurentSeries.derivative F V := by
  ext n
  simp only [LaurentSeries.derivative_apply,
    LaurentSeries.hasseDeriv_coeff, HahnSeries.coeff_single_mul,
    HahnSeries.coeff_add, Ring.choose_one_right, one_mul]
  have hidx : n + (1 : ℤ) - e = n - (e - 1) := by omega
  have hidx' : n - e + (1 : ℤ) = n + 1 - e := by omega
  norm_num only at *
  rw [← hidx, hidx']
  simp only [zsmul_eq_mul, Int.cast_add, Int.cast_sub, Int.cast_one]
  ring

end Cryptopals.SEAElkiesLaurentDerivative
