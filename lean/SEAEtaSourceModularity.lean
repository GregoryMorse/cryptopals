import SEAEtaModTwelve
import Mathlib.Tactic

/-! Complete the finite-character step for every source-selected exponent.
The only possible moduli are the six positive divisors of 12. -/
namespace Cryptopals.SEAEtaSourceModularity

open scoped MatrixGroups

theorem source_character_factors (ell : ℕ) :
    SEAEtaCongruenceBridge.CharacterPowerFactors ell := by
  have divides : SEAEtaCongruenceBridge.modulus ell ∣ 12 :=
    Nat.gcd_dvd_left 12 (ell - 1)
  have positive : 0 < SEAEtaCongruenceBridge.modulus ell := by
    unfold SEAEtaCongruenceBridge.modulus
    exact Nat.gcd_pos_of_pos_left (ell - 1) (by norm_num)
  have bound : SEAEtaCongruenceBridge.modulus ell ≤ 12 :=
    Nat.le_of_dvd (by norm_num) divides
  interval_cases h : SEAEtaCongruenceBridge.modulus ell <;>
    norm_num at divides
  · exact SEAEtaCongruenceBridge.character_power_factors_of_modulus_one ell h
  · exact SEAEtaModTwo.source_character_factors_mod_two ell h
  · exact SEAEtaModThree.source_character_factors_mod_three ell h
  · exact SEAEtaModFour.source_character_factors_mod_four ell h
  · exact SEAEtaModSix.source_character_factors_mod_six ell h
  · exact SEAEtaModTwelve.source_character_factors_mod_twelve ell h

theorem source_eta_factor_one (ell : ℕ) (positive : 0 < ell)
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 ell) :
    SEAEtaGamma0Character.etaFactor ell (SEAEtaParameters.sourceS ell) A = 1 :=
  SEAEtaCongruenceBridge.source_eta_factor_one_of_character_congruence
    ell positive (source_character_factors ell) A member

theorem source_quotient_gamma0 (ell : ℕ) (positive : 0 < ell)
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 ell)
    (z : UpperHalfPlane) :
    SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell)
        (A • z) =
      SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell) z :=
  SEAEtaCongruenceBridge.source_quotient_gamma0_of_character_congruence
    ell positive (source_character_factors ell) A member z

end Cryptopals.SEAEtaSourceModularity
