import SEAAtkinParentProgram
import SEAAtkinPreludeAgreement
import SEAAtkinGenerationAgreement
import SEAAtkinWholeAgreement
import SEAAtkinCandidatePublicMeaning
import Mathlib.Tactic.FailIfNoProgress

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1600000

/-! Literal original-input parent agreement: argument exceptions,
deferrals and complete ordered restrictions. Both Newton routes and
both host schedules are compared, including work discarded later. -/
namespace Cryptopals.SEAAtkinParentAgreement

open SEAEtaNewtonLayout SEAAtkinParentProgram

/- Align repeated observations of the same source call using only
equality symmetry/transitivity and Option constructor injectivity. Normal
transparency compares canonical wrapper records; arithmetic stays opaque. -/
open Lean Meta Elab Tactic in
elab "align_atkin_some_values" : tactic => withMainContext do
  let context ← getLCtx
  for first in context do
    if !first.type.isAppOfArity ``Eq 3 then continue
    let firstResult := first.type.getArg! 1
    let firstValue := first.type.getArg! 2
    if !(firstValue.isAppOfArity ``Option.some 2 || firstValue.isAppOfArity ``Option.none 1 ||
        firstValue.isAppOfArity ``Bool.true 0 || firstValue.isAppOfArity ``Bool.false 0) then continue
    for second in context do
      if first.fvarId == second.fvarId || !second.type.isAppOfArity ``Eq 3 then continue
      let secondResult := second.type.getArg! 1
      let secondValue := second.type.getArg! 2
      if !(secondValue.isAppOfArity ``Option.some 2 || secondValue.isAppOfArity ``Option.none 1 ||
          secondValue.isAppOfArity ``Bool.true 0 || secondValue.isAppOfArity ``Bool.false 0) then continue
      if ← withTransparency .default (isDefEq firstValue secondValue) then continue
      unless ← withTransparency .default (isDefEq firstResult secondResult) do continue
      let equalOptions ← mkEqTrans (← mkEqSymm (mkFVar first.fvarId)) (mkFVar second.fvarId)
      let bothSome := firstValue.isAppOfArity ``Option.some 2 && secondValue.isAppOfArity ``Option.some 2
      if bothSome && !((firstValue.getArg! 1).isFVar || (secondValue.getArg! 1).isFVar) then continue
      let equalValues ← if bothSome then mkAppM ``Option.some.inj #[equalOptions] else pure equalOptions
      let goal ← (← getMainGoal).assert (← mkFreshUserName `samePayload) (← inferType equalValues) equalValues
      let (_,goal) ← goal.intro1
      replaceMainGoal [goal]
      if bothSome then evalTactic (← `(tactic| subst_vars)) else evalTactic (← `(tactic| contradiction))
      return
  throwError "No distinct outcomes of the same source call remain"

attribute [local irreducible] SEAAtkinParentPreludeWork.compute SEAElkiesGeneratedSpecializationWork.compute
  SEAAtkinDegreeWork.compute SEAAtkinWholeProgram.compute SEAAtkinCandidatePublicWork.compute

theorem host_agreement (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (leftRoute rightRoute : Route) :
    (compute false p ell a b integerRelation verification leftRoute).result=
      (compute true p ell a b integerRelation verification rightRoute).result := by
  cases leftReady : (SEAAtkinParentPreludeWork.compute false p ell a b).result with
  | none =>
      have rightReady := (SEAAtkinPreludeAgreement.prelude_agreement p ell (Fact.out : Nat.Prime p).pos a b).symm.trans leftReady
      unfold compute
      dsimp only
      repeat' first | align_atkin_some_values | fail_if_no_progress subst_vars | fail_if_no_progress simp_all [SEAAtkinParentGeneratedWork.degreeInput,SEAAtkinWholeInput.fromGenerated] | grind only
  | some optionalJ =>
    cases optionalJ with
    | none =>
        have rightReady := (SEAAtkinPreludeAgreement.prelude_agreement p ell (Fact.out : Nat.Prime p).pos a b).symm.trans leftReady
        unfold compute
        dsimp only
        repeat' first | align_atkin_some_values | fail_if_no_progress subst_vars | fail_if_no_progress simp_all [SEAAtkinParentGeneratedWork.degreeInput,SEAAtkinWholeInput.fromGenerated] | grind only
    | some j =>
      have rightReady := (SEAAtkinPreludeAgreement.prelude_agreement p ell (Fact.out : Nat.Prime p).pos a b).symm.trans leftReady
      have domain := SEAAtkinParentPreludeMeaning.returned_domain false p ell a b j leftReady
      let prime : Fact (Nat.Prime ell) := ⟨domain.1.2.2.1⟩
      have three : 3≤ell := domain.1.2.1
      cases leftMade : (SEAElkiesGeneratedSpecializationWork.compute false p ell integerRelation verification leftRoute j).value with
      | none =>
          have rightMade := (SEAAtkinGenerationAgreement.generated_agreement p ell three integerRelation verification leftRoute rightRoute j).symm.trans leftMade
          unfold compute
          dsimp only
          repeat' first | align_atkin_some_values | fail_if_no_progress subst_vars | fail_if_no_progress simp_all [SEAAtkinParentGeneratedWork.degreeInput,SEAAtkinWholeInput.fromGenerated] | grind only
      | some value =>
          have rightMade := (SEAAtkinGenerationAgreement.generated_agreement p ell three integerRelation verification leftRoute rightRoute j).symm.trans leftMade
          let fiber := SEAAtkinParentGeneratedWork.degreeInput false p ell integerRelation verification leftRoute j value leftMade
          cases leftFound : (SEAAtkinDegreeWork.compute false p ell fiber (by omega)).value with
          | none =>
              have rightFound := (SEAAtkinDegreeMeaning.host_agreement p ell fiber (by omega)).symm.trans leftFound
              unfold compute
              dsimp only
              repeat' first
                | align_atkin_some_values
                | fail_if_no_progress subst_vars
                | fail_if_no_progress simp_all [SEAAtkinParentGeneratedWork.degreeInput,
                    SEAAtkinWholeInput.fromGenerated]
                | grind only
                | split
          | some order =>
              have rightFound := (SEAAtkinDegreeMeaning.host_agreement p ell fiber (by omega)).symm.trans leftFound
              have whole := SEAAtkinWholeAgreement.host_agreement p ell three integerRelation verification leftRoute rightRoute
                (SEAAtkinWholeInput.fromGenerated false p ell three integerRelation verification leftRoute j value leftMade)
                (SEAAtkinWholeInput.fromGenerated true p ell three integerRelation verification rightRoute j value rightMade) rfl j
              have candidates := SEAAtkinCandidatePublicMeaning.host_agreement ell (p : Int) order
              unfold compute
              dsimp only
              repeat' first
                | align_atkin_some_values
                | fail_if_no_progress subst_vars
                | fail_if_no_progress simp_all [SEAAtkinParentGeneratedWork.degreeInput,
                    SEAAtkinWholeInput.fromGenerated]
                | grind only
                | split

end Cryptopals.SEAAtkinParentAgreement
