import Concrete61ScalarCoefficients
import ConcreteKeySelectionCriterion61
import ConcreteDuplicateECDSA61

set_option autoImplicit false
set_option Elab.async false

/-! The published original ECDSA data satisfy the exact variable-input
coordinate criterion used by the four-choice selector. -/
namespace Cryptopals.Concrete61OriginalCriterion

open ConcreteCurve ConcreteCyclicCoordinate61
open ConcreteDuplicateECDSA61 ConcreteDuplicateECDSA61Arithmetic

theorem original_criterion :
    ConcreteKeySelectionCriterion61.CoordinateCriterion
      (hash : Scalar) (r : Scalar) (s : Scalar)
      (1 : Scalar) (secret : Scalar) := by
  obtain ⟨coefficientU, coefficientV⟩ :=
    Concrete61ScalarCoefficients.fixed_coefficients
  have uValue : ((hash : Scalar) * (s : Scalar)⁻¹).val = u₁ := by
    rw [coefficientU, ZMod.val_natCast]
    exact Nat.mod_eq_of_lt (by decide : u₁ < order)
  have vValue : ((r : Scalar) * (s : Scalar)⁻¹).val = u₂ := by
    rw [coefficientV, ZMod.val_natCast]
    exact Nat.mod_eq_of_lt (by decide : u₂ < order)
  have baseValue : scalarPoint (1 : Scalar) = challenge60BasePoint := by
    change (1 : Scalar).val • challenge60BasePoint = challenge60BasePoint
    have oneValue : (1 : Scalar).val = 1 := by decide
    rw [oneValue, one_nsmul]
  have publicValue : scalarPoint (secret : Scalar) = originalPublic := by
    change (secret : Scalar).val • challenge60BasePoint =
      secret • challenge60BasePoint
    have secretValue : (secret : Scalar).val = secret := by decide
    rw [secretValue]
  refine ⟨by decide, by decide,
    (106562880298193415723938295415884019181 : F), ?_, ?_⟩
  · rw [uValue, vValue, baseValue, publicValue]
    change ConcreteCurveX61.xCoordinate verificationPoint = _
    rw [verification_point_has_signature_x.1]
    rfl
  · decide +kernel

end Cryptopals.Concrete61OriginalCriterion
