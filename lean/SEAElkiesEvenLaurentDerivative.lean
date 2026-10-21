import SEAElkiesEvenLaurent
import SEAElkiesLaurentDerivative
import SEAElkiesLaurentDerivation
import Mathlib.Tactic

set_option autoImplicit false

/-! Formal chain rule for the exact parameter substitution `t = z²` on
arbitrary Laurent series. The finite source-parameter approximation is a
separate bounded statement. -/
namespace Cryptopals.SEAElkiesEvenLaurentDerivative

open SEAElkiesEvenLaurent

theorem derivative_even_laurent
    {F : Type*} [Field F] (U : LaurentSeries F) :
    LaurentSeries.derivative F (evenLaurent F U) =
      HahnSeries.single 1 (2 : F) *
        evenLaurent F (LaurentSeries.derivative F U) := by
  ext n
  simp only [LaurentSeries.derivative_apply,
    LaurentSeries.hasseDeriv_coeff, HahnSeries.coeff_single_mul,
    Ring.choose_one_right, zsmul_eq_mul]
  norm_num only at *
  by_cases heven : n % 2 = 0
  · have hplus : (n + 1) % 2 = 1 := by omega
    have hminus : (n - 1) % 2 = 1 := by omega
    rw [evenLaurent_coeff_odd U (n + 1) hplus,
      evenLaurent_coeff_odd ((LaurentSeries.hasseDeriv F 1) U)
        (n - 1) hminus]
    simp
  · have hodd : n % 2 = 1 := by omega
    let k : ℤ := (n + 1) / 2
    have hplus : n + 1 = 2 * k := by omega
    have hminus : n - 1 = 2 * (k - 1) := by omega
    rw [hplus, hminus, evenLaurent_coeff_double,
      evenLaurent_coeff_double]
    simp only [LaurentSeries.hasseDeriv_coeff,
      Ring.choose_one_right, zsmul_eq_mul]
    have hcast : ((2 * k : ℤ) : F) = 2 * (k : F) := by push_cast; ring
    rw [hcast]
    ring

theorem derivative_even_log_operator
    {F : Type*} [Field F] (Q : LaurentSeries F) :
    LaurentSeries.derivative F
      (HahnSeries.single 1 (2 : F) * evenLaurent F Q) =
      evenLaurent F
        (2 * Q + 4 * HahnSeries.single 1 1 *
          LaurentSeries.derivative F Q) := by
  rw [SEAElkiesLaurentDerivation.derivative_mul]
  have hsingle : LaurentSeries.derivative F
      (HahnSeries.single 1 (2 : F) : LaurentSeries F) =
        HahnSeries.C (2 : F) := by
    rw [LaurentSeries.derivative_apply, LaurentSeries.hasseDeriv_single]
    simp [HahnSeries.C_apply]
  rw [hsingle, derivative_even_laurent]
  simp only [map_add, map_mul, evenLaurent_single]
  have hC : (HahnSeries.C (2 : F) : LaurentSeries F) = 2 := by
    change (HahnSeries.single 0 (2 : F) : LaurentSeries F) = 2
    exact HahnSeries.single_zero_ofNat 2
  rw [hC]
  simp only [map_ofNat]
  have hs : (HahnSeries.single 1 (2 : F) : LaurentSeries F) =
      2 * HahnSeries.single 1 1 := by
    change (HahnSeries.single 1 (2 : F) : LaurentSeries F) =
      HahnSeries.single 0 (2 : F) * HahnSeries.single 1 1
    rw [HahnSeries.single_mul_single]
    simp
  have hp : (HahnSeries.single 1 (1 : F) : LaurentSeries F) ^ 2 =
      HahnSeries.single 2 1 := by simp [HahnSeries.single_pow]
  norm_num only at *
  rw [hs, ← hp]
  ring

theorem log_derivative_even_laurent
    {F : Type*} [Field F] (K : LaurentSeries F) :
    LaurentSeries.derivative F (evenLaurent F K) /
        evenLaurent F K =
      HahnSeries.single 1 (2 : F) *
        evenLaurent F (LaurentSeries.derivative F K / K) := by
  rw [derivative_even_laurent]
  have hInv : evenLaurent F K⁻¹ = (evenLaurent F K)⁻¹ := by
    exact map_inv₀ (evenLaurent F) K
  simp only [div_eq_mul_inv, map_mul, hInv]
  ring

end Cryptopals.SEAElkiesEvenLaurentDerivative
