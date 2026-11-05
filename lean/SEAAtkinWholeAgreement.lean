import SEAAtkinWholeProgram
import SEAAtkinTargetAgreement
import SEAAtkinPreludeAgreement

set_option autoImplicit false
set_option Elab.async false

/-! Literal acceptance agreement of the independently executed whole-
fiber guards, including late boundary, shape and inverse failures. -/
namespace Cryptopals.SEAAtkinWholeAgreement

open SEAEtaNewtonLayout SEAAtkinWholeInput

attribute [local irreducible] SEAAtkinWholeHeaderWork.compute SEAElkiesSpecializeWork.compute
  SEAAtkinWholeScaleWork.compute SEAQuotientConstructionWork.execute SEAAtkinWholeTargetWork.run

theorem host_agreement (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (integerRelation : Bool) (verification : Nat) (leftRoute rightRoute : Route)
    (left : Input false p ell integerRelation verification leftRoute)
    (right : Input true p ell integerRelation verification rightRoute)
    (same : left.relation=right.relation) (j : Int) :
    (SEAAtkinWholeProgram.compute false p ell three integerRelation verification leftRoute left j).passed=
      (SEAAtkinWholeProgram.compute true p ell three integerRelation verification rightRoute right j).passed := by
  rcases left with ⟨relation,leftActual⟩
  rcases right with ⟨other,rightActual⟩
  change relation=other at same
  subst other
  let left : Input false p ell integerRelation verification leftRoute := ⟨relation,leftActual⟩
  let right : Input true p ell integerRelation verification rightRoute := ⟨relation,rightActual⟩
  have headers := SEAAtkinWholeHeaderWork.host_agreement p ell j
  by_cases accepted : (SEAAtkinWholeHeaderWork.compute true p ell j).accepted=true
  · have leftAccepted := headers.trans accepted
    have strict := (SEAAtkinWholeHeaderWork.accepted_boundaries true p ell j accepted).2
    let fiber := SEAAtkinWholeFiberWork.fiber false p ell integerRelation verification leftRoute left j
    have sameFiber : fiber=SEAAtkinWholeFiberWork.fiber true p ell integerRelation verification rightRoute right j := rfl
    by_cases shape : SEAAtkinDegreeInput.Shape p ell fiber
    · let quotient := SEAAtkinDegreeInput.quotient p ell fiber (by omega) shape
      have scaled := SEAAtkinPreludeAgreement.scale_agreement p (Fact.out : Nat.Prime p).pos j
      unfold SEAAtkinWholeProgram.compute
      dsimp only
      rw [dif_pos leftAccepted,dif_pos accepted]
      dsimp only
      rw [dif_pos shape,dif_pos (show SEAAtkinDegreeInput.Shape p ell
        (SEAAtkinWholeFiberWork.fiber true p ell integerRelation verification rightRoute right j) from sameFiber ▸ shape)]
      dsimp only
      rw [scaled]
      cases found : (SEAAtkinWholeScaleWork.compute true p j).value with
      | none => rfl
      | some scale =>
          have result := SEAAtkinTargetAgreement.run_agreement p quotient
            (SEAElkiesRelationWork.coefficientBits false p ell integerRelation verification) (SEAElkiesRelationWork.width ell)
            relation.coefficients (coefficient_bounds false p ell three strict integerRelation verification leftRoute left)
            ell relation.s (-3*scale) (-2*scale)
            (SEAAtkinWholeTargetWork.initialState false p quotient) (SEAAtkinWholeTargetWork.initialState true p quotient)
          exact congrArg Option.isSome result
    · have otherShape : ¬SEAAtkinDegreeInput.Shape p ell
          (SEAAtkinWholeFiberWork.fiber true p ell integerRelation verification rightRoute right j) := sameFiber ▸ shape
      simp only [SEAAtkinWholeProgram.compute,dif_pos leftAccepted,dif_pos accepted,dif_neg shape,dif_neg otherShape]
  · have leftRejected : (SEAAtkinWholeHeaderWork.compute false p ell j).accepted≠true := by
      rw [headers]
      exact accepted
    simp only [SEAAtkinWholeProgram.compute,dif_neg leftRejected,dif_neg accepted]

end Cryptopals.SEAAtkinWholeAgreement
