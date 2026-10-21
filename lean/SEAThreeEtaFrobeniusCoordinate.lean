import SEAThreeEtaLineBijection

set_option autoImplicit false

/-! The rational inverse of the generic level-three eta classifier is
natural under field automorphisms. To obtain the one-step finite-field
Frobenius theorem, the point action must supply the corresponding
abscissa and subgroup transport. -/
namespace Cryptopals.SEAThreeEtaFrobeniusCoordinate

open Cryptopals.SEAThreeEtaParameter
open Cryptopals.SEAThreeGenericAutomorphism
open Cryptopals.SEAThreeOrderThreeLines
open Cryptopals.SEAThreeEtaLineBijection

theorem eta_coordinate_naturality
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728)
    (σ : F ≃+* F) (fixA : σ A = A)
    (L₁ L₂ : OrderThreeLines (shortModel A B).toAffine.Point)
    (P₁ P₂ : (shortModel A B).toAffine.Point)
    (member₁ : P₁ ∈ L₁.1) (member₂ : P₂ ∈ L₂.1)
    (nonzero₁ : P₁ ≠ 0) (nonzero₂ : P₂ ≠ 0)
    (xMap : P₂.xRep 0 = σ (P₁.xRep 0)) :
    (etaOfLine A B two three notZero not1728 L₂).1 =
      σ (etaOfLine A B two three notZero not1728 L₁).1 := by
  obtain ⟨_, formula₁⟩ := etaOfLine_formula_of_nonzero_member
    A B two three notZero not1728 L₁ P₁ member₁ nonzero₁
  obtain ⟨_, formula₂⟩ := etaOfLine_formula_of_nonzero_member
    A B two three notZero not1728 L₂ P₂ member₂ nonzero₂
  rw [formula₁, formula₂, xMap]
  simp only [map_div₀, map_neg, map_mul, map_add, map_pow,
    map_ofNat, fixA]

end Cryptopals.SEAThreeEtaFrobeniusCoordinate
