import SEAEtaModFour
import Mathlib.Tactic

/-! The eta-squared character itself factors through `SL₂(ℤ/12ℤ)`.
The third and fourth powers determine it, since 3 and 4 are coprime. -/
namespace Cryptopals.SEAEtaModTwelve

open scoped MatrixGroups

theorem eta_square_congruent_mod_twelve (A B : SL(2, ℤ))
    (equal : ∀ i j : Fin 2, (A i j : ZMod 12) = (B i j : ZMod 12)) :
    SEAEtaMultiplierSquare.etaSquareFactor A =
      SEAEtaMultiplierSquare.etaSquareFactor B := by
  have equalThree := SEAEtaModThree.eta_four_congruent A B
    (SEAEtaModSix.matrix_congruent_of_dvd 3 12 (by decide) A B equal)
  have equalFour := SEAEtaModFour.eta_three_congruent A B
    (SEAEtaModSix.matrix_congruent_of_dvd 4 12 (by decide) A B equal)
  have nonzeroB : SEAEtaMultiplierSquare.etaSquareFactor B ≠ 0 := by
    intro zero
    have root := SEAEtaMultiplierSquare.eta_square_character_pow_twelve B
    change (SEAEtaMultiplierSquare.etaSquareFactor B)^12 = 1 at root
    simp [zero] at root
  apply mul_right_cancel₀ (pow_ne_zero 3 nonzeroB)
  calc
    SEAEtaMultiplierSquare.etaSquareFactor A *
        (SEAEtaMultiplierSquare.etaSquareFactor B)^3 =
      SEAEtaMultiplierSquare.etaSquareFactor A *
        (SEAEtaMultiplierSquare.etaSquareFactor A)^3 := by rw [equalFour]
    _ = (SEAEtaMultiplierSquare.etaSquareFactor A)^4 := by ring
    _ = (SEAEtaMultiplierSquare.etaSquareFactor B)^4 := equalThree
    _ = SEAEtaMultiplierSquare.etaSquareFactor B *
        (SEAEtaMultiplierSquare.etaSquareFactor B)^3 := by ring

theorem source_character_factors_mod_twelve (ell : ℕ)
    (hmod : SEAEtaCongruenceBridge.modulus ell = 12) :
    SEAEtaCongruenceBridge.CharacterPowerFactors ell := by
  intro A B h
  have hs : SEAEtaParameters.sourceS ell = 1 := by
    rw [SEAEtaCongruenceBridge.source_s_eq_twelve_div_modulus, hmod]
  simpa only [hs, pow_one] using eta_square_congruent_mod_twelve A B (by
    intro i j
    have h12 := h i j
    rw [hmod] at h12
    exact h12)

theorem source_quotient_gamma0_modulus_twelve
    (ell : ℕ) (positive : 0 < ell)
    (hmod : SEAEtaCongruenceBridge.modulus ell = 12)
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 ell)
    (z : UpperHalfPlane) :
    SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell)
        (A • z) =
      SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell) z :=
  SEAEtaCongruenceBridge.source_quotient_gamma0_of_character_congruence
    ell positive (source_character_factors_mod_twelve ell hmod) A member z

theorem source_quotient_gamma0_level_thirteen
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 13)
    (z : UpperHalfPlane) :
    SEAEtaHolomorphic.quotientOnH 13 (SEAEtaParameters.sourceS 13)
        (A • z) =
      SEAEtaHolomorphic.quotientOnH 13 (SEAEtaParameters.sourceS 13) z := by
  exact source_quotient_gamma0_modulus_twelve 13 (by norm_num) (by decide)
    A member z

end Cryptopals.SEAEtaModTwelve
