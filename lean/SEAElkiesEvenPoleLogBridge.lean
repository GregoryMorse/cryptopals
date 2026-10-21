import SEAElkiesEvenHostSecond
import SEAElkiesLaurentDerivative
import Mathlib.Tactic

set_option autoImplicit false

/-! A pole of degree `d` in the host parameter `t` contributes the
explicit `2d/t` term after two derivatives in `z`, where `t=z²`. -/
namespace Cryptopals.SEAElkiesEvenPoleLogBridge

open SEAElkiesEvenLaurent SEAElkiesEvenLaurentDerivative
open SEAElkiesDerivativePrefix

theorem even_second_log_with_pole
    {F : Type*} [Field F]
    (Q : LaurentSeries F) (H : PowerSeries F) (d : ℕ)
    (first : Q = (H : LaurentSeries F) -
      (d : LaurentSeries F) * HahnSeries.single (-1) 1)
    (second : LaurentSeries.derivative F Q =
      ((PowerSeries.derivative H) : LaurentSeries F) +
        (d : LaurentSeries F) * HahnSeries.single (-2) 1) :
    LaurentSeries.derivative F
      (HahnSeries.single 1 (2 : F) * evenLaurent F Q) =
    evenLaurent F
      (((PowerSeries.C (2 : F) * evenSecondLogOperator H :
        PowerSeries F) : LaurentSeries F) +
        ((2 * d : ℕ) : LaurentSeries F) * HahnSeries.single (-1) 1) := by
  rw [derivative_even_log_operator]
  congr 1
  rw [second, first]
  simp only [evenSecondLogOperator, PowerSeries.coe_mul,
    PowerSeries.coe_add, PowerSeries.coe_X, PowerSeries.coe_C]
  have ht : (HahnSeries.single 1 (1 : F) : LaurentSeries F) *
      HahnSeries.single (-2) 1 = HahnSeries.single (-1) 1 := by
    rw [HahnSeries.single_mul_single]
    norm_num
  have hC : (HahnSeries.C (2 : F) : LaurentSeries F) = 2 := by
    change (HahnSeries.single 0 (2 : F) : LaurentSeries F) = 2
    exact HahnSeries.single_zero_ofNat 2
  rw [hC]
  have hd : ((2 * d : ℕ) : LaurentSeries F) = 2 * (d : LaurentSeries F) := by
    push_cast
    ring
  rw [hd]
  have hterm :
      4 * (HahnSeries.single 1 1 : LaurentSeries F) *
          (d : LaurentSeries F) * HahnSeries.single (-2) 1 =
        4 * (d : LaurentSeries F) * HahnSeries.single (-1) 1 := by
    calc
      _ = 4 * (d : LaurentSeries F) *
          (HahnSeries.single 1 1 * HahnSeries.single (-2) 1) := by ring
      _ = _ := by rw [ht]
  have hterm2 :
      4 * (HahnSeries.single 1 1 : LaurentSeries F) *
          ((d : LaurentSeries F) * HahnSeries.single (-2) 1) =
        4 * (d : LaurentSeries F) * HahnSeries.single (-1) 1 := by
    calc
      _ = 4 * HahnSeries.single 1 1 * (d : LaurentSeries F) *
          HahnSeries.single (-2) 1 := by ring
      _ = _ := hterm
  calc
    2 * ((H : LaurentSeries F) -
        (d : LaurentSeries F) * HahnSeries.single (-1) 1) +
      4 * HahnSeries.single 1 1 *
        (((PowerSeries.derivative H) : LaurentSeries F) +
          (d : LaurentSeries F) * HahnSeries.single (-2) 1) =
      2 * (H : LaurentSeries F) +
        4 * HahnSeries.single 1 1 *
          ((PowerSeries.derivative H) : LaurentSeries F) +
        2 * (d : LaurentSeries F) * HahnSeries.single (-1) 1 := by
      rw [mul_add, hterm2]
      ring
    _ = _ := by ring

end Cryptopals.SEAElkiesEvenPoleLogBridge
