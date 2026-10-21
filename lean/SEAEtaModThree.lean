import SEAEtaModThreeTable
import Mathlib.Tactic

/-! Transport the finite `SL₂(F₃)` character to the fourth power of the
global eta-squared multiplier. -/
namespace Cryptopals.SEAEtaModThree

open scoped MatrixGroups

noncomputable def root : ℂ :=
  (SEAEtaMultiplierSquare.etaSquareCharacter ModularGroup.T)^4

theorem root_cube : root^3 = 1 := by
  rw [root, ← pow_mul]
  exact SEAEtaMultiplierSquare.eta_square_character_pow_twelve ModularGroup.T

private theorem cube_root_pow_add (ζ : ℂ) (hζ : ζ^3 = 1)
    (a b : ZMod 3) : ζ^((a + b).val) = ζ^(a.val) * ζ^(b.val) := by
  have modPower (n : ℕ) : ζ^(n % 3) = ζ^n := by
    calc
      ζ^(n % 3) = ζ^(n % 3) * (ζ^3)^(n / 3) := by simp [hζ]
      _ = ζ^(n % 3 + 3 * (n / 3)) := by rw [← pow_mul, ← pow_add]
      _ = ζ^n := by rw [Nat.mod_add_div]
  rw [ZMod.val_add, modPower, pow_add]

noncomputable def finiteCharacter : SL(2, ZMod 3) →* ℂ where
  toFun A := root ^ (exponent A).val
  map_one' := by simp [exponent_one]
  map_mul' A B := by
    change root ^ (exponent (A * B)).val =
      root ^ (exponent A).val * root ^ (exponent B).val
    rw [exponent_mul]
    exact cube_root_pow_add root root_cube _ _

def reduction : SL(2, ℤ) →* SL(2, ZMod 3) :=
  Matrix.SpecialLinearGroup.map (Int.castRingHom (ZMod 3))

noncomputable def finiteOnInteger : SL(2, ℤ) →* ℂ :=
  finiteCharacter.comp reduction

noncomputable def etaFour : SL(2, ℤ) →* ℂ where
  toFun A := (SEAEtaMultiplierSquare.etaSquareCharacter A)^4
  map_one' := by simp
  map_mul' A B := by simp [map_mul, mul_pow]

theorem finite_on_integer_S : finiteOnInteger ModularGroup.S = 1 := by
  change root ^ (exponent (reduction ModularGroup.S)).val = 1
  have h : exponent (reduction ModularGroup.S) = 0 := exponent_S
  rw [h]
  simp

theorem finite_on_integer_T : finiteOnInteger ModularGroup.T = root := by
  change root ^ (exponent (reduction ModularGroup.T)).val = root
  have h : exponent (reduction ModularGroup.T) = 1 := exponent_T
  rw [h]
  norm_num [ZMod.val_one]

theorem eta_four_S : etaFour ModularGroup.S = 1 := by
  change (SEAEtaMultiplierSquare.etaSquareCharacter ModularGroup.S)^4 = 1
  rw [SEAEtaMultiplierSquare.eta_square_character_S]
  have square : (-Complex.I)^2 = (-1 : ℂ) := by
    calc
      _ = Complex.I ^ 2 := by ring
      _ = -1 := Complex.I_sq
  calc
    (-Complex.I)^4 = ((-Complex.I)^2)^2 := by ring
    _ = (-1 : ℂ)^2 := by rw [square]
    _ = 1 := by norm_num

theorem eta_four_T : etaFour ModularGroup.T = root := rfl

theorem eta_four_eq_finite : etaFour = finiteOnInteger := by
  apply MonoidHom.eq_of_eqOn_dense SpecialLinearGroup.SL2Z_generators
  intro A hA
  rcases hA with rfl | rfl
  · exact eta_four_S.trans finite_on_integer_S.symm
  · exact eta_four_T.trans finite_on_integer_T.symm

theorem eta_four_congruent (A B : SL(2, ℤ))
    (h : ∀ i j : Fin 2, (A i j : ZMod 3) = (B i j : ZMod 3)) :
    (SEAEtaMultiplierSquare.etaSquareFactor A)^4 =
      (SEAEtaMultiplierSquare.etaSquareFactor B)^4 := by
  have reduced : reduction A = reduction B := by
    ext i j
    change (A i j : ZMod 3) = (B i j : ZMod 3)
    exact h i j
  change etaFour A = etaFour B
  rw [eta_four_eq_finite]
  exact congrArg finiteCharacter reduced

theorem source_character_factors_mod_three (ell : ℕ)
    (hmod : SEAEtaCongruenceBridge.modulus ell = 3) :
    SEAEtaCongruenceBridge.CharacterPowerFactors ell := by
  intro A B h
  have hs : SEAEtaParameters.sourceS ell = 4 := by
    rw [SEAEtaCongruenceBridge.source_s_eq_twelve_div_modulus, hmod]
  simpa only [hs] using eta_four_congruent A B (by
    intro i j
    have h3 := h i j
    rw [hmod] at h3
    exact h3)

theorem source_quotient_gamma0_modulus_three
    (ell : ℕ) (positive : 0 < ell)
    (hmod : SEAEtaCongruenceBridge.modulus ell = 3)
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 ell)
    (z : UpperHalfPlane) :
    SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell)
        (A • z) =
      SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell) z :=
  SEAEtaCongruenceBridge.source_quotient_gamma0_of_character_congruence
    ell positive (source_character_factors_mod_three ell hmod) A member z

end Cryptopals.SEAEtaModThree
