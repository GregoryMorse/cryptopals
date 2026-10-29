import SEAClassicControlWork
import SEAClassicTargetInputs

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! Accepted eta returns supply the actual complete classic target with
coefficient/shape envelopes from the original generator input. Cost depends
on coefficient height and dimensions, not the returned coefficient values. -/
namespace Cryptopals.SEAClassicControlInputs

open SEAEtaEntryChecks SEAEtaEntryData SEAClassicBranchFrames

abbrev parameters (generatorCsharp : Bool) (input : Input) (valid : Valid input)
    (relation : SEAEtaGeneratorWork.Relation) (csharp : Bool) (p : Nat) (a b g : Int) : Parameters :=
  ⟨csharp,p,SEAEtaNormalizedBounds.bits (inputContext generatorCsharp input valid) input.level.toNat input.verification.toNat,
    SEAEtaParameters.sourceV input.level.toNat+1,relation.coefficients,input.level.toNat,
    SEAEtaParameters.sourceS input.level.toNat,a,b,g⟩

theorem returned_metadata (generatorCsharp : Bool) (input : Input) (relation : SEAEtaGeneratorWork.Relation)
    (returned : (SEAEtaGeneratorWork.compute generatorCsharp input).relation=some relation)
    (valid : Valid input) (csharp : Bool) (p : Nat) (a b g : Int) :
    (parameters generatorCsharp input valid relation csharp p a b g).ell=relation.ell ∧
      (parameters generatorCsharp input valid relation csharp p a b g).s=relation.s := by
  have metadata := SEAEtaGeneratorResults.returned_metadata generatorCsharp input relation returned
  exact ⟨metadata.1.symm,metadata.2.1.symm⟩

theorem returned_complete_bounded (generatorCsharp : Bool) (input : Input) (relation : SEAEtaGeneratorWork.Relation)
    (returned : (SEAEtaGeneratorWork.compute generatorCsharp input).relation=some relation)
    (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b g : Int) :
    ∃ valid : Valid input,
      SEAStateResult.Bounded (SEAClassicControlWork.OutputsValid p) (fun _ => True)
        (SEAClassicControlWork.budget (parameters generatorCsharp input valid relation csharp p a b g))
        (SEAClassicControlWork.compute (parameters generatorCsharp input valid relation csharp p a b g)) ∧
      relation.coefficients.length=input.level.toNat+2 := by
  obtain ⟨valid,bounded,rows⟩ := SEAClassicTargetInputs.returned_input_bounds generatorCsharp input relation returned
  exact ⟨valid,SEAClassicControlWork.complete_bounded
    (parameters generatorCsharp input valid relation csharp p a b g) bounded,rows⟩

theorem budget_coefficient_irrelevance (q : Parameters) (replacement : List (List Int))
    (sameLength : replacement.length=q.coefficients.length) :
    SEAClassicControlWork.budget {q with coefficients:=replacement}=SEAClassicControlWork.budget q := by
  unfold SEAClassicControlWork.budget SEAClassicControlWork.branchAllowance
    SEAClassicControlWork.regularBudget SEAClassicControlWork.exceptionalBudget SEAClassicControlWork.afterRawBudget
    SEAClassicControlWork.callRootBudget SEAClassicControlWork.afterOptionalBudget SEAClassicControlWork.afterRootBudget
    SEAClassicControlWork.signsReturnBudget SEAClassicControlWork.guardBudget
    SEAClassicRootBoundary.rootBudget SEAClassicRootBoundary.argumentBits SEAClassicRootBoundary.argumentRegister
  simp only [prepareBudget,branchBudget,signsBudget,signsInputHeights,branchHeights,readyHeights,metadata,initialHeights,sameLength]

theorem returned_original_shape_budget (generatorCsharp : Bool) (input : Input) (relation : SEAEtaGeneratorWork.Relation)
    (returned : (SEAEtaGeneratorWork.compute generatorCsharp input).relation=some relation)
    (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b g : Int) :
    ∃ valid : Valid input,
      SEAStateResult.Bounded (SEAClassicControlWork.OutputsValid p) (fun _ => True)
        (SEAClassicControlWork.budget
          {(parameters generatorCsharp input valid relation csharp p a b g) with
            coefficients:=List.replicate (input.level.toNat+2) []})
        (SEAClassicControlWork.compute (parameters generatorCsharp input valid relation csharp p a b g)) := by
  obtain ⟨valid,bounded,rows⟩ := returned_complete_bounded generatorCsharp input relation returned csharp p a b g
  refine ⟨valid,?_⟩
  rw [budget_coefficient_irrelevance _ _ (by simpa only [List.length_replicate] using rows.symm)]
  exact bounded

end Cryptopals.SEAClassicControlInputs
