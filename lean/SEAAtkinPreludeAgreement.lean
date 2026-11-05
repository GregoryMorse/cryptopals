import SEAAtkinParentPreludeWork
import SEAAtkinWholeScaleWork

set_option autoImplicit false
set_option Elab.async false

/-! Literal argument exception, special-j deferral and canonical scalar
agreement before any eta generation. Host work prices may differ. -/
namespace Cryptopals.SEAAtkinPreludeAgreement

theorem curve_agreement (p : Nat) (positive : 0<p) (a b : Int) :
    (SEAElkiesCheckedGuards.curve false p a b).accepted=(SEAElkiesCheckedGuards.curve true p a b).accepted := by
  apply Bool.eq_iff_iff.mpr
  rw [SEAElkiesCheckedGuards.curve_accepted_iff false p positive,
    SEAElkiesCheckedGuards.curve_accepted_iff true p positive]

theorem j_inverse_agreement (p : Nat) (positive : 0<p) (a denominator : Int) :
    (SEAElkiesParentJInverseWork.compute false p a denominator).value=
      (SEAElkiesParentJInverseWork.compute true p a denominator).value := by
  unfold SEAElkiesParentJInverseWork.compute
  dsimp only
  rw [SEAFieldInverseWork.host_agreement]
  cases found : (SEAFieldInverseWork.compute true p denominator).value with
  | none => rfl
  | some inverse => exact congrArg some (SEAElkiesParentJRawWork.host_value_agreement p positive a inverse)

theorem prelude_agreement (p ell : Nat) (positive : 0<p) (a b : Int) :
    (SEAAtkinParentPreludeWork.compute false p ell a b).result=
      (SEAAtkinParentPreludeWork.compute true p ell a b).result := by
  have denominator : SEAAtkinParentPreludeWork.denominator false p a b=
      SEAAtkinParentPreludeWork.denominator true p a b :=
    SEAFieldScalarWork.normalization_host_agreement p positive _
  unfold SEAAtkinParentPreludeWork.compute
  dsimp only
  rw [SEAMembershipHeaderWork.host_value_agreement]
  split
  · rw [curve_agreement p positive a b]
    split
    · rw [denominator,j_inverse_agreement p positive]
      cases found : (SEAElkiesParentJInverseWork.compute true p a (SEAAtkinParentPreludeWork.denominator true p a b)).value with
      | none => rfl
      | some j =>
          dsimp only
          rw [SEAElkiesParentSpecialJWork.host_value_agreement]
    · rfl
  · rfl

theorem scale_agreement (p : Nat) (positive : 0<p) (j : Int) :
    (SEAAtkinWholeScaleWork.compute false p j).value=(SEAAtkinWholeScaleWork.compute true p j).value := by
  unfold SEAAtkinWholeScaleWork.compute
  dsimp only
  rw [SEAFieldInverseWork.host_agreement]
  cases found : (SEAFieldInverseWork.compute true p (j-1728)).value with
  | none => rfl
  | some inverse => exact congrArg some (SEAFieldScalarWork.normalization_host_agreement p positive (j*inverse))

end Cryptopals.SEAAtkinPreludeAgreement
