import SEAEtaModThree
import Mathlib.Tactic

/-! The order-six character is determined by its order-two and order-three
powers. This combines the finite modulo-2 and modulo-3 certificates. -/
namespace Cryptopals.SEAEtaModSix

open scoped MatrixGroups

theorem matrix_congruent_of_dvd (d m : ℕ) (divides : d ∣ m)
    (A B : SL(2, ℤ))
    (equal : ∀ i j : Fin 2, (A i j : ZMod m) = (B i j : ZMod m)) :
    ∀ i j : Fin 2, (A i j : ZMod d) = (B i j : ZMod d) := by
  intro i j
  have integerDivides : (d : ℤ) ∣ (m : ℤ) := by exact_mod_cast divides
  have difference : (m : ℤ) ∣ B i j - A i j :=
    (ZMod.intCast_eq_intCast_iff_dvd_sub (A i j) (B i j) m).mp (equal i j)
  exact (ZMod.intCast_eq_intCast_iff_dvd_sub (A i j) (B i j) d).mpr
    (integerDivides.trans difference)

theorem eta_two_congruent_mod_six (A B : SL(2, ℤ))
    (equal : ∀ i j : Fin 2, (A i j : ZMod 6) = (B i j : ZMod 6)) :
    (SEAEtaMultiplierSquare.etaSquareFactor A)^2 =
      (SEAEtaMultiplierSquare.etaSquareFactor B)^2 := by
  have equalSix := SEAEtaModTwo.eta_six_congruent A B
    (matrix_congruent_of_dvd 2 6 (by decide) A B equal)
  have equalFour := SEAEtaModThree.eta_four_congruent A B
    (matrix_congruent_of_dvd 3 6 (by decide) A B equal)
  have nonzeroB : SEAEtaMultiplierSquare.etaSquareFactor B ≠ 0 := by
    intro zero
    have root := SEAEtaMultiplierSquare.eta_square_character_pow_twelve B
    change (SEAEtaMultiplierSquare.etaSquareFactor B)^12 = 1 at root
    simp [zero] at root
  apply mul_right_cancel₀ (pow_ne_zero 4 nonzeroB)
  calc
    (SEAEtaMultiplierSquare.etaSquareFactor A)^2 *
        (SEAEtaMultiplierSquare.etaSquareFactor B)^4 =
      (SEAEtaMultiplierSquare.etaSquareFactor A)^2 *
        (SEAEtaMultiplierSquare.etaSquareFactor A)^4 := by rw [equalFour]
    _ = (SEAEtaMultiplierSquare.etaSquareFactor A)^6 := by ring
    _ = (SEAEtaMultiplierSquare.etaSquareFactor B)^6 := equalSix
    _ = (SEAEtaMultiplierSquare.etaSquareFactor B)^2 *
        (SEAEtaMultiplierSquare.etaSquareFactor B)^4 := by ring

theorem source_character_factors_mod_six (ell : ℕ)
    (hmod : SEAEtaCongruenceBridge.modulus ell = 6) :
    SEAEtaCongruenceBridge.CharacterPowerFactors ell := by
  intro A B h
  have hs : SEAEtaParameters.sourceS ell = 2 := by
    rw [SEAEtaCongruenceBridge.source_s_eq_twelve_div_modulus, hmod]
  simpa only [hs] using eta_two_congruent_mod_six A B (by
    intro i j
    have h6 := h i j
    rw [hmod] at h6
    exact h6)

theorem source_quotient_gamma0_modulus_six
    (ell : ℕ) (positive : 0 < ell)
    (hmod : SEAEtaCongruenceBridge.modulus ell = 6)
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 ell)
    (z : UpperHalfPlane) :
    SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell)
        (A • z) =
      SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell) z :=
  SEAEtaCongruenceBridge.source_quotient_gamma0_of_character_congruence
    ell positive (source_character_factors_mod_six ell hmod) A member z

theorem source_quotient_gamma0_level_seven
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 7)
    (z : UpperHalfPlane) :
    SEAEtaHolomorphic.quotientOnH 7 (SEAEtaParameters.sourceS 7)
        (A • z) =
      SEAEtaHolomorphic.quotientOnH 7 (SEAEtaParameters.sourceS 7) z := by
  exact source_quotient_gamma0_modulus_six 7 (by norm_num) (by decide)
    A member z

end Cryptopals.SEAEtaModSix
