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
  have prelude := SEAAtkinPreludeAgreement.prelude_agreement p ell (Fact.out : Nat.Prime p).pos a b
  unfold compute
  dsimp only
  split
  · rename_i leftNone
    split
    · rfl
    · rename_i rightNone
      rw [leftNone,rightNone] at prelude
      contradiction
    · rename_i j rightReady
      rw [leftNone,rightReady] at prelude
      contradiction
  · rename_i leftNone
    split
    · rename_i rightNone
      rw [leftNone,rightNone] at prelude
      contradiction
    · rfl
    · rename_i j rightReady
      rw [leftNone,rightReady] at prelude
      contradiction
  · rename_i j leftReady
    split
    · rename_i rightNone
      rw [leftReady,rightNone] at prelude
      contradiction
    · rename_i rightNone
      rw [leftReady,rightNone] at prelude
      contradiction
    · rename_i k rightReady
      rw [leftReady,rightReady] at prelude
      have sameJ := Option.some.inj (Option.some.inj prelude)
      subst k
      have domain := SEAAtkinParentPreludeMeaning.returned_domain false p ell a b j leftReady
      let prime : Fact (Nat.Prime ell) := ⟨domain.1.2.2.1⟩
      have three : 3≤ell := domain.1.2.1
      have generated := SEAAtkinGenerationAgreement.generated_agreement p ell three integerRelation verification leftRoute rightRoute j
      split
      · rename_i leftNone
        split
        · rfl
        · rename_i value rightMade
          rw [leftNone,rightMade] at generated
          contradiction
      · rename_i value leftMade
        split
        · rename_i rightNone
          rw [leftMade,rightNone] at generated
          contradiction
        · rename_i other rightMade
          rw [leftMade,rightMade] at generated
          have sameValue := Option.some.inj generated
          subst other
          let fiber := SEAAtkinParentGeneratedWork.degreeInput false p ell integerRelation verification leftRoute j value leftMade
          have degree := SEAAtkinDegreeMeaning.host_agreement p ell fiber (by omega)
          split
          · rename_i leftNone
            split
            · rfl
            · rename_i order rightFound
              rw [leftNone,rightFound] at degree
              contradiction
          · rename_i order leftFound
            split
            · rename_i rightNone
              rw [leftFound,rightNone] at degree
              contradiction
            · rename_i otherOrder rightFound
              rw [leftFound,rightFound] at degree
              have sameOrder := Option.some.inj degree
              subst otherOrder
              have whole := SEAAtkinWholeAgreement.host_agreement p ell three integerRelation verification leftRoute rightRoute
                (SEAAtkinWholeInput.fromGenerated false p ell three integerRelation verification leftRoute j value leftMade)
                (SEAAtkinWholeInput.fromGenerated true p ell three integerRelation verification rightRoute j value rightMade) rfl j
              rw [whole]
              split
              · rw [SEAAtkinCandidatePublicMeaning.host_agreement]
                cases choices : (SEAAtkinCandidatePublicWork.compute true ell (p : Int) order).values with
                | none => rfl
                | some values => rfl
              · rfl

end Cryptopals.SEAAtkinParentAgreement
