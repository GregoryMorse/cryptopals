import SEAEtaParameters
import Mathlib.Tactic

/-! The exact exponent arithmetic required by Newman's two eta-quotient
congruences for `(eta(z)/eta(ell*z))^(2*s)`. This does not import or assume
Newman's analytic modularity theorem. -/
namespace Cryptopals.SEAEtaNewmanConditions

open SEAEtaParameters

theorem source_twentyfour_divisibility (ell : ℕ) :
    24 ∣ 2 * sourceS ell * (ell - 1) := by
  refine ⟨sourceV ell, ?_⟩
  calc
    2 * sourceS ell * (ell - 1) =
        2 * (sourceS ell * (ell - 1)) := by ring
    _ = 2 * (12 * sourceV ell) := by
      rw [← source_v_pole_identity ell]
    _ = 24 * sourceV ell := by ring

theorem source_signed_newman_sums (ell : ℕ) (positive : 0 < ell) :
    (2 * (sourceS ell : ℤ) - 2 * (sourceS ell : ℤ) * (ell : ℤ) =
        -(24 * (sourceV ell : ℤ))) ∧
    (2 * (sourceS ell : ℤ) * (ell : ℤ) - 2 * (sourceS ell : ℤ) =
        24 * (sourceV ell : ℤ)) := by
  have h : (12 : ℤ) * sourceV ell =
      (sourceS ell : ℤ) * ((ell : ℤ) - 1) := by
    have source := source_v_pole_identity ell
    have castSource : (12 : ℤ) * sourceV ell =
        (sourceS ell : ℤ) * ((ell - 1 : ℕ) : ℤ) := by
      exact_mod_cast source
    have castSub : ((ell - 1 : ℕ) : ℤ) = (ell : ℤ) - 1 := by omega
    simpa only [castSub] using castSource
  constructor <;> nlinarith [h]

theorem source_newman_mod_twentyfour (ell : ℕ) (positive : 0 < ell) :
    (2 * (sourceS ell : ℤ) - 2 * (sourceS ell : ℤ) * (ell : ℤ)) % 24 = 0 ∧
    (2 * (sourceS ell : ℤ) * (ell : ℤ) - 2 * (sourceS ell : ℤ)) % 24 = 0 := by
  obtain ⟨first, second⟩ := source_signed_newman_sums ell positive
  rw [first, second]
  constructor <;> simp

/-- The level factor in the weight-zero Newman character is a rational
square: the source exponent at `ell` is `-2*s`. This is arithmetic only;
the analytic eta-multiplier theorem is a separate obligation. -/
theorem source_nebentypus_square (ell : ℕ) (_positive : 0 < ell) :
    (1 : ℚ) / (ell : ℚ) ^ (2 * sourceS ell) =
      ((1 : ℚ) / (ell : ℚ) ^ sourceS ell) ^ 2 := by
  rw [div_pow]
  simp only [one_pow]
  congr 1
  rw [← pow_mul]
  congr 1
  omega

end Cryptopals.SEAEtaNewmanConditions
