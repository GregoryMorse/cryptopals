import SEAEtaModFourTable
import Mathlib.Tactic

/-! Transport the finite `SL₂(ℤ/4ℤ)` character to the third power of the
global eta-squared multiplier. -/
namespace Cryptopals.SEAEtaModFour

open scoped MatrixGroups

noncomputable def root : ℂ :=
  (SEAEtaMultiplierSquare.etaSquareCharacter ModularGroup.T)^3

theorem root_fourth : root^4 = 1 := by
  rw [root, ← pow_mul]
  exact SEAEtaMultiplierSquare.eta_square_character_pow_twelve ModularGroup.T

private theorem fourth_root_pow_add (ζ : ℂ) (hζ : ζ^4 = 1)
    (a b : ZMod 4) : ζ^((a + b).val) = ζ^(a.val) * ζ^(b.val) := by
  have modPower (n : ℕ) : ζ^(n % 4) = ζ^n := by
    calc
      ζ^(n % 4) = ζ^(n % 4) * (ζ^4)^(n / 4) := by simp [hζ]
      _ = ζ^(n % 4 + 4 * (n / 4)) := by rw [← pow_mul, ← pow_add]
      _ = ζ^n := by rw [Nat.mod_add_div]
  rw [ZMod.val_add, modPower, pow_add]

noncomputable def finiteCharacter : SL(2, ZMod 4) →* ℂ where
  toFun A := root ^ (exponent A).val
  map_one' := by simp [exponent_one]
  map_mul' A B := by
    change root ^ (exponent (A * B)).val =
      root ^ (exponent A).val * root ^ (exponent B).val
    rw [exponent_mul]
    exact fourth_root_pow_add root root_fourth _ _

def reduction : SL(2, ℤ) →* SL(2, ZMod 4) :=
  Matrix.SpecialLinearGroup.map (Int.castRingHom (ZMod 4))

noncomputable def finiteOnInteger : SL(2, ℤ) →* ℂ :=
  finiteCharacter.comp reduction

noncomputable def etaThree : SL(2, ℤ) →* ℂ where
  toFun A := (SEAEtaMultiplierSquare.etaSquareCharacter A)^3
  map_one' := by simp
  map_mul' A B := by simp [map_mul, mul_pow]

theorem finite_on_integer_S : finiteOnInteger ModularGroup.S = root := by
  change root ^ (exponent (reduction ModularGroup.S)).val = root
  have h : exponent (reduction ModularGroup.S) = 1 := exponent_S
  rw [h]
  have valOne : (1 : ZMod 4).val = 1 := by decide
  rw [valOne]
  simp

theorem finite_on_integer_T : finiteOnInteger ModularGroup.T = root := by
  change root ^ (exponent (reduction ModularGroup.T)).val = root
  have h : exponent (reduction ModularGroup.T) = 1 := exponent_T
  rw [h]
  have valOne : (1 : ZMod 4).val = 1 := by decide
  rw [valOne]
  simp

theorem root_eq_I : root = Complex.I := by
  rw [root, SEAEtaMultiplierSquare.eta_square_character_T]
  have exponent : (6 : ℂ) * (2 * Real.pi * Complex.I / 24) =
      ((Real.pi : ℂ) / 2) * Complex.I := by ring
  calc
    ((Complex.exp (2 * Real.pi * Complex.I / 24))^2)^3 =
        (Complex.exp (2 * Real.pi * Complex.I / 24))^6 := by ring
    _ = Complex.exp ((6 : ℂ) * (2 * Real.pi * Complex.I / 24)) :=
      (Complex.exp_nat_mul _ 6).symm
    _ = Complex.exp (((Real.pi : ℂ) / 2) * Complex.I) := by rw [exponent]
    _ = Complex.I := Complex.exp_pi_div_two_mul_I

theorem eta_three_S : etaThree ModularGroup.S = root := by
  change (SEAEtaMultiplierSquare.etaSquareCharacter ModularGroup.S)^3 = root
  rw [SEAEtaMultiplierSquare.eta_square_character_S, root_eq_I]
  calc
    (-Complex.I)^3 = Complex.I := by
      rw [show (-Complex.I)^3 = -Complex.I^3 by ring]
      rw [show Complex.I^3 = -Complex.I by rw [pow_succ, Complex.I_sq]; ring]
      ring

theorem eta_three_T : etaThree ModularGroup.T = root := rfl

theorem eta_three_eq_finite : etaThree = finiteOnInteger := by
  apply MonoidHom.eq_of_eqOn_dense SpecialLinearGroup.SL2Z_generators
  intro A hA
  rcases hA with rfl | rfl
  · exact eta_three_S.trans finite_on_integer_S.symm
  · exact eta_three_T.trans finite_on_integer_T.symm

theorem eta_three_congruent (A B : SL(2, ℤ))
    (h : ∀ i j : Fin 2, (A i j : ZMod 4) = (B i j : ZMod 4)) :
    (SEAEtaMultiplierSquare.etaSquareFactor A)^3 =
      (SEAEtaMultiplierSquare.etaSquareFactor B)^3 := by
  have reduced : reduction A = reduction B := by
    ext i j
    change (A i j : ZMod 4) = (B i j : ZMod 4)
    exact h i j
  change etaThree A = etaThree B
  rw [eta_three_eq_finite]
  exact congrArg finiteCharacter reduced

theorem source_character_factors_mod_four (ell : ℕ)
    (hmod : SEAEtaCongruenceBridge.modulus ell = 4) :
    SEAEtaCongruenceBridge.CharacterPowerFactors ell := by
  intro A B h
  have hs : SEAEtaParameters.sourceS ell = 3 := by
    rw [SEAEtaCongruenceBridge.source_s_eq_twelve_div_modulus, hmod]
  simpa only [hs] using eta_three_congruent A B (by
    intro i j
    have h4 := h i j
    rw [hmod] at h4
    exact h4)

theorem source_quotient_gamma0_modulus_four
    (ell : ℕ) (positive : 0 < ell)
    (hmod : SEAEtaCongruenceBridge.modulus ell = 4)
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 ell)
    (z : UpperHalfPlane) :
    SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell)
        (A • z) =
      SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell) z :=
  SEAEtaCongruenceBridge.source_quotient_gamma0_of_character_congruence
    ell positive (source_character_factors_mod_four ell hmod) A member z

theorem source_quotient_gamma0_level_five
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 5)
    (z : UpperHalfPlane) :
    SEAEtaHolomorphic.quotientOnH 5 (SEAEtaParameters.sourceS 5)
        (A • z) =
      SEAEtaHolomorphic.quotientOnH 5 (SEAEtaParameters.sourceS 5) z := by
  exact source_quotient_gamma0_modulus_four 5 (by norm_num) (by decide)
    A member z

end Cryptopals.SEAEtaModFour
