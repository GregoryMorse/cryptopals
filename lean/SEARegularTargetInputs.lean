import SEARegularTargetWork
import SEAElkiesPartialInputs

set_option autoImplicit false
set_option maxHeartbeats 1500000

/-! A returned eta relation supplies every dimension, coefficient and
positive-scale hypothesis of the complete regular-target cost theorem.
The budget depends on validated original arguments, not observed heights
or an assumed successful target execution. -/
namespace Cryptopals.SEARegularTargetInputs

-- Composition uses the proved interfaces, without expanding their literal
-- register bodies while elaborating the dependent input witnesses.
attribute [local irreducible] SEARegularTargetWork.compute SEARegularTargetWork.budget

open SEASeriesReductionWork SEAEtaNewtonLayout SEAEtaNewtonCoreResults
open SEAEtaEntryChecks SEAEtaEntryData

theorem returned_input_bounds (generatorCsharp : Bool) (input : Input) (relation : SEAEtaGeneratorWork.Relation)
    (returned : (SEAEtaGeneratorWork.compute generatorCsharp input).relation=some relation) :
    ∃ valid : Valid input,
      SEAElkiesPartialLayout.InputBounded relation.coefficients (SEAEtaParameters.sourceV input.level.toNat+1)
        (SEAEtaNormalizedBounds.bits (inputContext generatorCsharp input valid) input.level.toNat input.verification.toNat) ∧
      relation.coefficients.length=input.level.toNat+2 := by
  obtain ⟨valid,units,equal⟩ := SEAEtaGeneratorResults.returned_view generatorCsharp input relation returned
  refine ⟨valid,?_⟩
  let ready := data generatorCsharp input valid
  have entered := SEAEtaGeneratorResults.ready_returned generatorCsharp input valid
  have domain := returned_domain generatorCsharp input ready entered
  have : NeZero ready.ell := ⟨by have := domain.1; omega⟩
  have : Fact (Nat.Prime ready.ell) := ⟨domain.2.1⟩
  have admissible := (SEAEtaGeneratorResults.ready_units generatorCsharp input ready entered).mpr units
  rw [equal]
  exact ⟨SEAElkiesPartialInputs.normalized_bounds ready.context ready.route ready.ell ready.verification admissible,
    SEAElkiesPartialInputs.normalized_rows ready.context ready.route ready.ell ready.verification admissible⟩

theorem returned_positive_scale (generatorCsharp : Bool) (input : Input) (relation : SEAEtaGeneratorWork.Relation)
    (returned : (SEAEtaGeneratorWork.compute generatorCsharp input).relation=some relation) : 0<relation.s := by
  rw [(SEAEtaGeneratorResults.returned_metadata generatorCsharp input relation returned).2.1]
  exact SEAEtaParameters.source_s_positive _

theorem returned_bounded (generatorCsharp : Bool) (input : Input) (relation : SEAEtaGeneratorWork.Relation)
    (returned : (SEAEtaGeneratorWork.compute generatorCsharp input).relation=some relation)
    (csharp : Bool) (p : Nat) (positive : 0<p) (a b g : Int) :
    ∃ valid : Valid input,
      ∃ bounded : SEAElkiesPartialLayout.InputBounded relation.coefficients (SEAEtaParameters.sourceV input.level.toNat+1)
        (SEAEtaNormalizedBounds.bits (inputContext generatorCsharp input valid) input.level.toNat input.verification.toNat),
      SEAStateResult.Bounded (fun _ => True) (fun _ => True)
        (SEARegularTargetWork.budget csharp p
          (SEAEtaNormalizedBounds.bits (inputContext generatorCsharp input valid) input.level.toNat input.verification.toNat)
          (input.level.toNat+2) (SEAEtaParameters.sourceV input.level.toNat+1)
          input.level.toNat (SEAEtaParameters.sourceS input.level.toNat) a b g)
        (SEARegularTargetWork.compute csharp p positive _ _ relation.coefficients bounded relation.ell relation.s a b g) := by
  obtain ⟨valid,bounded,rows⟩ := returned_input_bounds generatorCsharp input relation returned
  refine ⟨valid,bounded,?_⟩
  have result := SEARegularTargetWork.complete_bounded csharp p positive _ _ relation.coefficients bounded relation.ell relation.s a b g
  have metadata := SEAEtaGeneratorResults.returned_metadata generatorCsharp input relation returned
  simpa only [rows,metadata.1,metadata.2.1] using result

end Cryptopals.SEARegularTargetInputs
