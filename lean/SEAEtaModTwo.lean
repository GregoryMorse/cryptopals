import SEAEtaCongruenceBridge
import Mathlib.LinearAlgebra.Matrix.FixedDetMatrices
import Mathlib.Tactic

/-! The order-two quotient of the eta-squared character can be checked on
the six-element group `SL₂(F₂)`. -/
namespace Cryptopals.SEAEtaModTwo

open Matrix.SpecialLinearGroup
open scoped MatrixGroups

def parity (A : SL(2, ZMod 2)) : ZMod 2 :=
  if A = 1 ∨ A 0 0 + A 1 1 = 1 then 0 else 1

theorem parity_mul (A B : SL(2, ZMod 2)) :
    parity (A * B) = parity A + parity B := by
  decide +revert

def signTwo (A : SL(2, ZMod 2)) : ℂ :=
  if parity A = 0 then 1 else -1

theorem signTwo_one : signTwo (1 : SL(2, ZMod 2)) = 1 := by
  simp [signTwo, parity]

theorem signTwo_mul (A B : SL(2, ZMod 2)) :
    signTwo (A * B) = signTwo A * signTwo B := by
  rw [signTwo, signTwo, signTwo, parity_mul]
  have casesA : parity A = 0 ∨ parity A = 1 := by decide +revert
  have casesB : parity B = 0 ∨ parity B = 1 := by decide +revert
  rcases casesA with hA | hA <;> rcases casesB with hB | hB
  all_goals norm_num [hA, hB]
  all_goals decide

def signTwoHom : SL(2, ZMod 2) →* ℂ where
  toFun := signTwo
  map_one' := signTwo_one
  map_mul' := signTwo_mul

def reduction : SL(2, ℤ) →* SL(2, ZMod 2) :=
  Matrix.SpecialLinearGroup.map (Int.castRingHom (ZMod 2))

def signOnInteger : SL(2, ℤ) →* ℂ := signTwoHom.comp reduction

theorem parity_S : parity (reduction ModularGroup.S) = 1 := by decide

theorem parity_T : parity (reduction ModularGroup.T) = 1 := by decide

theorem sign_on_integer_S : signOnInteger ModularGroup.S = -1 := by
  simp [signOnInteger, signTwoHom, signTwo, parity_S]

theorem sign_on_integer_T : signOnInteger ModularGroup.T = -1 := by
  simp [signOnInteger, signTwoHom, signTwo, parity_T]

theorem sign_on_integer_congruent (A B : SL(2, ℤ))
    (h : ∀ i j : Fin 2, (A i j : ZMod 2) = (B i j : ZMod 2)) :
    signOnInteger A = signOnInteger B := by
  have equal : reduction A = reduction B := by
    ext i j
    change (A i j : ZMod 2) = (B i j : ZMod 2)
    exact h i j
  exact congrArg signTwoHom equal

noncomputable def etaSix : SL(2, ℤ) →* ℂ where
  toFun A := (SEAEtaMultiplierSquare.etaSquareCharacter A)^6
  map_one' := by simp
  map_mul' A B := by simp [map_mul, mul_pow]

theorem eta_six_S : etaSix ModularGroup.S = -1 := by
  change (SEAEtaMultiplierSquare.etaSquareCharacter ModularGroup.S)^6 = -1
  rw [SEAEtaMultiplierSquare.eta_square_character_S]
  have square : (-Complex.I)^2 = (-1 : ℂ) := by
    calc
      _ = Complex.I ^ 2 := by ring
      _ = -1 := Complex.I_sq
  calc
    (-Complex.I)^6 = ((-Complex.I)^2)^3 := by ring
    _ = (-1 : ℂ)^3 := by rw [square]
    _ = -1 := by norm_num

theorem eta_six_T : etaSix ModularGroup.T = -1 := by
  change (SEAEtaMultiplierSquare.etaSquareCharacter ModularGroup.T)^6 = -1
  rw [SEAEtaMultiplierSquare.eta_square_character_T]
  have exponent : (12 : ℂ) * (2 * Real.pi * Complex.I / 24) =
      (Real.pi : ℂ) * Complex.I := by
    ring
  calc
    ((Complex.exp (2 * Real.pi * Complex.I / 24))^2)^6 =
        (Complex.exp (2 * Real.pi * Complex.I / 24))^12 := by ring
    _ = Complex.exp ((12 : ℂ) * (2 * Real.pi * Complex.I / 24)) :=
      (Complex.exp_nat_mul _ 12).symm
    _ = Complex.exp ((Real.pi : ℂ) * Complex.I) := by rw [exponent]
    _ = -1 := Complex.exp_pi_mul_I

/-- The sixth power of the global eta-squared character is exactly the
sign character of `SL₂(F₂)`. Thus it depends only on entries modulo 2. -/
theorem eta_six_eq_sign : etaSix = signOnInteger := by
  apply MonoidHom.eq_of_eqOn_dense
    SpecialLinearGroup.SL2Z_generators
  intro A hA
  rcases hA with rfl | rfl
  · exact eta_six_S.trans sign_on_integer_S.symm
  · exact eta_six_T.trans sign_on_integer_T.symm

theorem eta_six_congruent (A B : SL(2, ℤ))
    (h : ∀ i j : Fin 2, (A i j : ZMod 2) = (B i j : ZMod 2)) :
    (SEAEtaMultiplierSquare.etaSquareFactor A)^6 =
      (SEAEtaMultiplierSquare.etaSquareFactor B)^6 := by
  change etaSix A = etaSix B
  rw [eta_six_eq_sign]
  exact sign_on_integer_congruent A B h

theorem source_character_factors_mod_two (ell : ℕ)
    (hmod : SEAEtaCongruenceBridge.modulus ell = 2) :
    SEAEtaCongruenceBridge.CharacterPowerFactors ell := by
  intro A B h
  have hs : SEAEtaParameters.sourceS ell = 6 := by
    rw [SEAEtaCongruenceBridge.source_s_eq_twelve_div_modulus, hmod]
  simpa only [hs] using eta_six_congruent A B (by
    intro i j
    have h2 := h i j
    rw [hmod] at h2
    exact h2)

theorem source_quotient_gamma0_modulus_two
    (ell : ℕ) (positive : 0 < ell)
    (hmod : SEAEtaCongruenceBridge.modulus ell = 2)
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 ell)
    (z : UpperHalfPlane) :
    SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell)
        (A • z) =
      SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell) z :=
  SEAEtaCongruenceBridge.source_quotient_gamma0_of_character_congruence
    ell positive (source_character_factors_mod_two ell hmod) A member z

theorem source_quotient_gamma0_level_three
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 3)
    (z : UpperHalfPlane) :
    SEAEtaHolomorphic.quotientOnH 3 (SEAEtaParameters.sourceS 3)
        (A • z) =
      SEAEtaHolomorphic.quotientOnH 3 (SEAEtaParameters.sourceS 3) z := by
  exact source_quotient_gamma0_modulus_two 3 (by norm_num) (by decide)
    A member z

end Cryptopals.SEAEtaModTwo
