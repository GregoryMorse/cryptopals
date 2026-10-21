import SEAElkiesEvenLaurent
import SEAElkiesEvenParameter

set_option autoImplicit false

/-! The exponent-doubling Laurent map agrees with the host's explicit
even power-series substitution on regular series. -/
namespace Cryptopals.SEAElkiesEvenLaurentSeries

open SEAElkiesEvenLaurent SEAElkiesEvenParameter

theorem evenLaurent_coe_powerSeries
    {F : Type*} [Field F] (U : PowerSeries F) :
    evenLaurent F (U : LaurentSeries F) =
      (evenSubstitution U : LaurentSeries F) := by
  ext n
  cases n with
  | ofNat m =>
      by_cases heven : m % 2 = 0
      · have hindex : (m : ℤ) = 2 * ((m / 2 : ℕ) : ℤ) := by omega
        calc
          (evenLaurent F (U : LaurentSeries F)).coeff (m : ℤ) =
              (U : LaurentSeries F).coeff ((m / 2 : ℕ) : ℤ) := by
                rw [hindex, evenLaurent_coeff_double]
          _ = (evenSubstitution U : LaurentSeries F).coeff (m : ℤ) := by
                simp only [PowerSeries.coeff_coe, even_substitution_coefficient]
                all_goals
                  have hr : ¬((m : ℤ) < 0) := by omega
                  simp only [hr, ite_false, Int.natAbs_natCast, heven, ite_true]
                  simp
                  all_goals intro hbad; omega
      · have hodd : (m : ℤ) % 2 = 1 := by omega
        have hleft : (evenLaurent F (U : LaurentSeries F)).coeff (m : ℤ) = 0 :=
          evenLaurent_coeff_odd _ _ hodd
        have hright : (evenSubstitution U : LaurentSeries F).coeff (m : ℤ) = 0 := by
          simp [PowerSeries.coeff_coe, even_substitution_coefficient, heven]
        exact hleft.trans hright.symm
  | negSucc m =>
      by_cases hodd : (Int.negSucc m) % 2 = 1
      · rw [evenLaurent_coeff_odd _ _ hodd]
        simp [PowerSeries.coeff_coe]
      · have hindex : ∃ k : ℤ, Int.negSucc m = 2 * k := by
          refine ⟨(Int.negSucc m) / 2, ?_⟩
          omega
        obtain ⟨k, hk⟩ := hindex
        have hkneg : k < 0 := by omega
        rw [hk, evenLaurent_coeff_double]
        simp [PowerSeries.coeff_coe, hkneg]

end Cryptopals.SEAElkiesEvenLaurentSeries
