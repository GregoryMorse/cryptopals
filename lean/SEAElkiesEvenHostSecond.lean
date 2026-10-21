import SEAElkiesEvenLaurentDerivative
import SEAElkiesDerivativePrefix
import Mathlib.Tactic

set_option autoImplicit false

/-! The host's weighted even second-logarithmic operator is exactly the
geometric `z` second derivative after the substitution `t = z²`. -/
namespace Cryptopals.SEAElkiesEvenHostSecond

open SEAElkiesEvenLaurent SEAElkiesEvenLaurentDerivative
open SEAElkiesDerivativePrefix

theorem even_host_second_logarithmic_derivative
    {F : Type*} [Field F] (Q : PowerSeries F) :
    LaurentSeries.derivative F
      (HahnSeries.single 1 (2 : F) *
        evenLaurent F (Q : LaurentSeries F)) =
      evenLaurent F
        ((PowerSeries.C (2 : F) * evenSecondLogOperator Q :
          PowerSeries F) : LaurentSeries F) := by
  rw [derivative_even_log_operator]
  congr 1
  rw [SEAElkiesLaurentDerivative.derivative_coe_power_series]
  simp only [evenSecondLogOperator, PowerSeries.coe_mul,
    PowerSeries.coe_add, PowerSeries.coe_X, PowerSeries.coe_C]
  have hC2 : (HahnSeries.C (2 : F) : LaurentSeries F) = 2 := by
    change (HahnSeries.single 0 (2 : F) : LaurentSeries F) = 2
    exact HahnSeries.single_zero_ofNat 2
  rw [hC2]
  ring

end Cryptopals.SEAElkiesEvenHostSecond
