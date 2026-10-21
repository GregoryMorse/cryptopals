import SEAElkiesLaurentDerivative
import Mathlib.Tactic

set_option autoImplicit false

/-! The Leibniz rule for arbitrary Laurent series, reduced to a monomial
times a power series. This is independent of the finite-precision source
parameter; the latter only satisfies its curve differential to a prefix. -/
namespace Cryptopals.SEAElkiesLaurentDerivation

open SEAElkiesLaurentDerivative

theorem derivative_monomial_product
    {F : Type*} [Field F] (e f : ℤ) (V W : PowerSeries F) :
    LaurentSeries.derivative F
      ((HahnSeries.single e 1 : LaurentSeries F) * (V : LaurentSeries F) *
        ((HahnSeries.single f 1 : LaurentSeries F) * (W : LaurentSeries F))) =
      LaurentSeries.derivative F
          ((HahnSeries.single e 1 : LaurentSeries F) * (V : LaurentSeries F)) *
            ((HahnSeries.single f 1 : LaurentSeries F) * (W : LaurentSeries F)) +
        ((HahnSeries.single e 1 : LaurentSeries F) * (V : LaurentSeries F)) *
          LaurentSeries.derivative F
            ((HahnSeries.single f 1 : LaurentSeries F) * (W : LaurentSeries F)) := by
  have hmon : (HahnSeries.single e (1 : F) : LaurentSeries F) *
      HahnSeries.single f 1 = HahnSeries.single (e + f) 1 := by
    simp [HahnSeries.single_mul_single]
  have hlead :
      (HahnSeries.single (e + f - 1) ((e + f : ℤ) : F) : LaurentSeries F) =
        HahnSeries.single (e - 1) (e : F) * HahnSeries.single f 1 +
          HahnSeries.single e 1 * HahnSeries.single (f - 1) (f : F) := by
    rw [HahnSeries.single_mul_single, HahnSeries.single_mul_single]
    rw [show e - 1 + f = e + f - 1 by omega,
      show e + (f - 1) = e + f - 1 by omega,
      ← HahnSeries.single_add]
    simp [Int.cast_add]
  have hprod :
      ((HahnSeries.single e 1 : LaurentSeries F) * (V : LaurentSeries F)) *
          ((HahnSeries.single f 1 : LaurentSeries F) * (W : LaurentSeries F)) =
        HahnSeries.single (e + f) 1 * ((V * W : PowerSeries F) : LaurentSeries F) := by
    simp only [PowerSeries.coe_mul]
    rw [← hmon]
    ring
  rw [hprod, derivative_single_mul, derivative_single_mul,
    derivative_single_mul]
  rw [derivative_coe_power_series, derivative_coe_power_series,
    derivative_coe_power_series, PowerSeries.derivative.leibniz]
  simp only [PowerSeries.coe_mul, map_add]
  rw [← hmon, hlead]
  simp only [smul_eq_mul, PowerSeries.coe_mul]
  ring_nf

theorem derivative_mul
    {F : Type*} [Field F] (x y : LaurentSeries F) :
    LaurentSeries.derivative F (x * y) =
      LaurentSeries.derivative F x * y +
        x * LaurentSeries.derivative F y := by
  conv_lhs => rw [← x.single_order_mul_powerSeriesPart,
    ← y.single_order_mul_powerSeriesPart]
  conv_rhs => rw [← x.single_order_mul_powerSeriesPart,
    ← y.single_order_mul_powerSeriesPart]
  exact derivative_monomial_product x.order y.order
    x.powerSeriesPart y.powerSeriesPart

theorem derivative_one
    {F : Type*} [Field F] :
    LaurentSeries.derivative F (1 : LaurentSeries F) = 0 := by
  have h := derivative_mul (1 : LaurentSeries F) 1
  simp only [one_mul, mul_one] at h
  linear_combination -h

theorem derivative_inv
    {F : Type*} [Field F] (x : LaurentSeries F) (hx : x ≠ 0) :
    LaurentSeries.derivative F x⁻¹ =
      -(x⁻¹) ^ 2 * LaurentSeries.derivative F x := by
  have h := derivative_mul x x⁻¹
  rw [mul_inv_cancel₀ hx, derivative_one] at h
  have hh : x * LaurentSeries.derivative F x⁻¹ =
      -(LaurentSeries.derivative F x * x⁻¹) := by
    linear_combination -h
  calc
    LaurentSeries.derivative F x⁻¹ =
        (x * LaurentSeries.derivative F x⁻¹) * x⁻¹ := by
      calc
        _ = LaurentSeries.derivative F x⁻¹ * (x * x⁻¹) := by
          rw [mul_inv_cancel₀ hx, mul_one]
        _ = _ := by ring
    _ = -(LaurentSeries.derivative F x * x⁻¹) * x⁻¹ := by rw [hh]
    _ = -(x⁻¹) ^ 2 * LaurentSeries.derivative F x := by ring

theorem derivative_div
    {F : Type*} [Field F] (x y : LaurentSeries F) (hy : y ≠ 0) :
    LaurentSeries.derivative F (x / y) =
      (LaurentSeries.derivative F x * y -
        x * LaurentSeries.derivative F y) / y ^ 2 := by
  rw [div_eq_mul_inv, derivative_mul, derivative_inv y hy]
  field_simp
  ring

end Cryptopals.SEAElkiesLaurentDerivation
