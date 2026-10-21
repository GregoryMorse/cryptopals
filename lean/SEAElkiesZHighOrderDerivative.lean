import SEAElkiesLaurentDerivative
import Mathlib.Tactic

set_option autoImplicit false

/-! Differentiating a Laurent term with a power-series tail lowers its
visible order by exactly one. This controls the second logarithmic
derivative's finite-parameter discrepancy. -/
namespace Cryptopals.SEAElkiesZHighOrderDerivative

theorem derivative_monomial_power_series
    {F : Type*} [Field F] (n : ℤ) (U : PowerSeries F) :
    LaurentSeries.derivative F
        (HahnSeries.single n 1 * (U : LaurentSeries F)) =
      HahnSeries.single (n - 1) 1 *
        ((PowerSeries.C (n : F) * U +
          PowerSeries.X * PowerSeries.derivative U : PowerSeries F) :
            LaurentSeries F) := by
  rw [SEAElkiesLaurentDerivative.derivative_single_mul,
    SEAElkiesLaurentDerivative.derivative_coe_power_series]
  simp only [PowerSeries.coe_add, PowerSeries.coe_mul,
    PowerSeries.coe_C, PowerSeries.coe_X]
  have hlead :
      (HahnSeries.single (n - 1) (n : F) : LaurentSeries F) =
      HahnSeries.single (n - 1) 1 * HahnSeries.C (n : F) := by
    change (HahnSeries.single (n - 1) (n : F) : LaurentSeries F) =
      HahnSeries.single (n - 1) 1 * HahnSeries.single 0 (n : F)
    rw [HahnSeries.single_mul_single]
    simp
  have hshift :
      (HahnSeries.single n (1 : F) : LaurentSeries F) =
      HahnSeries.single (n - 1) 1 * HahnSeries.single 1 1 := by
    rw [HahnSeries.single_mul_single]
    simp
  rw [hlead, hshift]
  ring

end Cryptopals.SEAElkiesZHighOrderDerivative
