import SEAAtkinParentProgram
import SEAAtkinPreludeAgreement
import SEAAtkinGenerationAgreement
import SEAAtkinWholeAgreement
import SEAAtkinCandidatePublicMeaning

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1600000

/-! Literal original-input parent agreement: argument exceptions,
deferrals and complete ordered restrictions. Both Newton routes and
both host schedules are compared, including work discarded later. -/
namespace Cryptopals.SEAAtkinParentAgreement

open SEAEtaNewtonLayout SEAAtkinParentProgram

attribute [local irreducible] SEAAtkinParentPreludeWork.compute SEAElkiesGeneratedSpecializationWork.compute
  SEAAtkinDegreeWork.compute SEAAtkinWholeProgram.compute SEAAtkinCandidatePublicWork.compute

theorem host_agreement (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (leftRoute rightRoute : Route) :
    (compute false p ell a b integerRelation verification leftRoute).result=
      (compute true p ell a b integerRelation verification rightRoute).result := by
  cases leftReady : (SEAAtkinParentPreludeWork.compute false p ell a b).result with
  | none =>
      have rightReady := (SEAAtkinPreludeAgreement.prelude_agreement p ell (Fact.out : Nat.Prime p).pos a b).symm.trans leftReady
      simp only [compute,leftReady,rightReady]
  | some optionalJ =>
    cases optionalJ with
    | none =>
        have rightReady := (SEAAtkinPreludeAgreement.prelude_agreement p ell (Fact.out : Nat.Prime p).pos a b).symm.trans leftReady
        simp only [compute,leftReady,rightReady]
    | some j =>
      have rightReady := (SEAAtkinPreludeAgreement.prelude_agreement p ell (Fact.out : Nat.Prime p).pos a b).symm.trans leftReady
      have domain := SEAAtkinParentPreludeMeaning.returned_domain false p ell a b j leftReady
      let prime : Fact (Nat.Prime ell) := ⟨domain.1.2.2.1⟩
      have three : 3≤ell := domain.1.2.1
      cases leftMade : (SEAElkiesGeneratedSpecializationWork.compute false p ell integerRelation verification leftRoute j).value with
      | none =>
          have rightMade := (SEAAtkinGenerationAgreement.generated_agreement p ell three integerRelation verification leftRoute rightRoute j).symm.trans leftMade
          simp only [compute,leftReady,rightReady,leftMade,rightMade]
      | some value =>
          have rightMade := (SEAAtkinGenerationAgreement.generated_agreement p ell three integerRelation verification leftRoute rightRoute j).symm.trans leftMade
          let fiber := SEAAtkinParentGeneratedWork.degreeInput false p ell integerRelation verification leftRoute j value leftMade
          cases leftFound : (SEAAtkinDegreeWork.compute false p ell fiber (by omega)).value with
          | none =>
              have rightFound := (SEAAtkinDegreeMeaning.host_agreement p ell fiber (by omega)).symm.trans leftFound
              simp only [compute,leftReady,rightReady,leftMade,rightMade,leftFound,rightFound]
          | some order =>
              have rightFound := (SEAAtkinDegreeMeaning.host_agreement p ell fiber (by omega)).symm.trans leftFound
              have whole := SEAAtkinWholeAgreement.host_agreement p ell three integerRelation verification leftRoute rightRoute
                (SEAAtkinWholeInput.fromGenerated false p ell three integerRelation verification leftRoute j value leftMade)
                (SEAAtkinWholeInput.fromGenerated true p ell three integerRelation verification rightRoute j value rightMade) rfl j
              simp only [compute,leftReady,rightReady,leftMade,rightMade,leftFound,rightFound]
              rw [whole]
              split
              · rw [SEAAtkinCandidatePublicMeaning.host_agreement]
                cases choices : (SEAAtkinCandidatePublicWork.compute true ell (p : Int) order).values with
                | none => rfl
                | some values => rfl
              · rfl

end Cryptopals.SEAAtkinParentAgreement
