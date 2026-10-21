import SEAEtaMultiplierSquare
import Mathlib.Tactic

/-! The level-`ell` source eta quotient character is a ratio of the global
integer-weight `eta²` character at a `Gamma0(ell)` matrix and its integral
scaling conjugate. The remaining Newman theorem evaluates this ratio. -/
namespace Cryptopals.SEAEtaCharacterRatio

open UpperHalfPlane
open scoped MatrixGroups

theorem quotient_eq_square_ratio (ell s : ℕ) (positive : 0 < ell) (z : ℍ) :
    SEAEtaHolomorphic.quotientOnH ell s z =
      (SEAEtaMultiplierSquare.etaSquare z /
        SEAEtaMultiplierSquare.etaSquare
          (SEAEtaGamma0Matrix.scaleUpper ell positive z))^s := by
  simp [SEAEtaHolomorphic.quotientOnH,
    SEAEtaFricke.analyticEtaQuotient,
    SEAEtaMultiplierSquare.etaSquare,
    SEAEtaGamma0Matrix.scaleUpper,
    div_pow, ← pow_mul]

/-- The character ratio for any integral scaling conjugate with the same
Möbius denominator. This form lets the congruence proof choose an explicit
matrix witness instead of relying on an existential one. -/
theorem quotient_transform_for_scaled (ell s : ℕ) (positive : 0 < ell)
    (A B : SL(2, ℤ)) (z : ℍ)
    (action : SEAEtaGamma0Matrix.scaleUpper ell positive (A • z) =
      B • SEAEtaGamma0Matrix.scaleUpper ell positive z)
    (equalDenom :
      denom (B : GL (Fin 2) ℝ) (SEAEtaGamma0Matrix.scaleUpper ell positive z) =
        denom (A : GL (Fin 2) ℝ) z) :
    SEAEtaHolomorphic.quotientOnH ell s (A • z) =
      (SEAEtaMultiplierSquare.etaSquareFactor A /
        SEAEtaMultiplierSquare.etaSquareFactor B)^s *
        SEAEtaHolomorphic.quotientOnH ell s z := by
  rw [quotient_eq_square_ratio ell s positive (A • z),
    quotient_eq_square_ratio ell s positive z, action,
    SEAEtaMultiplierSquare.eta_square_transform A z,
    SEAEtaMultiplierSquare.eta_square_transform B
      (SEAEtaGamma0Matrix.scaleUpper ell positive z), equalDenom]
  have factorB : SEAEtaMultiplierSquare.etaSquareFactor B ≠ 0 := by
    intro zero
    have root := SEAEtaMultiplierSquare.factor_pow_twelve B UpperHalfPlane.I
    change (SEAEtaMultiplierSquare.etaSquareFactor B)^12 = 1 at root
    simp [zero] at root
  have denA : denom (A : GL (Fin 2) ℝ) z ≠ 0 := denom_ne_zero _ z
  have etaScaled : SEAEtaMultiplierSquare.etaSquare
      (SEAEtaGamma0Matrix.scaleUpper ell positive z) ≠ 0 :=
    SEAEtaMultiplierSquare.eta_square_nonzero _
  have base :
      (SEAEtaMultiplierSquare.etaSquareFactor A *
          denom (A : GL (Fin 2) ℝ) z *
          SEAEtaMultiplierSquare.etaSquare z) /
        (SEAEtaMultiplierSquare.etaSquareFactor B *
          denom (A : GL (Fin 2) ℝ) z *
          SEAEtaMultiplierSquare.etaSquare
            (SEAEtaGamma0Matrix.scaleUpper ell positive z)) =
      (SEAEtaMultiplierSquare.etaSquareFactor A /
          SEAEtaMultiplierSquare.etaSquareFactor B) *
        (SEAEtaMultiplierSquare.etaSquare z /
          SEAEtaMultiplierSquare.etaSquare
            (SEAEtaGamma0Matrix.scaleUpper ell positive z)) := by
    field_simp [factorB, denA, etaScaled]
  rw [base, mul_pow]

/-- Integral scaling conjugation reduces the source's entire residual
`Gamma0(ell)` character to two values of the global `eta²` character. -/
theorem gamma0_character_ratio (ell s : ℕ) (positive : 0 < ell)
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 ell)
    (z : ℍ) :
    ∃ B : SL(2, ℤ),
      SEAEtaGamma0Matrix.scaleUpper ell positive (A • z) =
        B • SEAEtaGamma0Matrix.scaleUpper ell positive z ∧
      SEAEtaHolomorphic.quotientOnH ell s (A • z) =
        (SEAEtaMultiplierSquare.etaSquareFactor A /
          SEAEtaMultiplierSquare.etaSquareFactor B)^s *
          SEAEtaHolomorphic.quotientOnH ell s z := by
  obtain ⟨B, action, equalDenom⟩ :=
    SEAEtaGamma0Discriminant.scaled_action_and_denom ell positive A member z
  exact ⟨B, action,
    quotient_transform_for_scaled ell s positive A B z action equalDenom⟩

theorem eta_factor_eq_for_scaled (ell s : ℕ) (positive : 0 < ell)
    (A B : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 ell)
    (action : SEAEtaGamma0Matrix.scaleUpper ell positive
        (A • UpperHalfPlane.I) =
      B • SEAEtaGamma0Matrix.scaleUpper ell positive UpperHalfPlane.I)
    (equalDenom :
      denom (B : GL (Fin 2) ℝ)
          (SEAEtaGamma0Matrix.scaleUpper ell positive UpperHalfPlane.I) =
        denom (A : GL (Fin 2) ℝ) UpperHalfPlane.I) :
    SEAEtaGamma0Character.etaFactor ell s A =
      (SEAEtaMultiplierSquare.etaSquareFactor A /
        SEAEtaMultiplierSquare.etaSquareFactor B)^s := by
  have transform := SEAEtaGamma0Character.eta_factor_transform
    ell s positive A member UpperHalfPlane.I
  have quotient := quotient_transform_for_scaled
    ell s positive A B UpperHalfPlane.I action equalDenom
  have nonzero : SEAEtaHolomorphic.quotientOnH ell s UpperHalfPlane.I ≠ 0 :=
    SEAEtaHolomorphic.quotient_nonzero _ ell s positive
  exact mul_right_cancel₀ nonzero (transform.symm.trans quotient)

theorem eta_factor_eq_character_ratio (ell s : ℕ) (positive : 0 < ell)
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 ell) :
    ∃ B : SL(2, ℤ),
      SEAEtaGamma0Matrix.scaleUpper ell positive (A • UpperHalfPlane.I) =
        B • SEAEtaGamma0Matrix.scaleUpper ell positive UpperHalfPlane.I ∧
      SEAEtaGamma0Character.etaFactor ell s A =
        (SEAEtaMultiplierSquare.etaSquareFactor A /
          SEAEtaMultiplierSquare.etaSquareFactor B)^s := by
  obtain ⟨B, action, equalDenom⟩ :=
    SEAEtaGamma0Discriminant.scaled_action_and_denom ell positive A member
      UpperHalfPlane.I
  exact ⟨B, action,
    eta_factor_eq_for_scaled ell s positive A B member action equalDenom⟩

end Cryptopals.SEAEtaCharacterRatio
