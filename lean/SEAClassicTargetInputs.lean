import SEAClassicTargetWork
import SEAElkiesPartialInputs

set_option autoImplicit false
set_option maxHeartbeats 1500000

/-! Actual eta-generator returns supply all raw scalar-stage coefficient,
dimension and positive-scale bounds. No measured output or successful
target transcript is a hypothesis of the composed cost theorem. -/
namespace Cryptopals.SEAClassicTargetInputs

open SEASeriesReductionWork SEAEtaNewtonLayout SEAEtaNewtonCoreResults
open SEAEtaEntryChecks SEAEtaEntryData SEAClassicTargetWork

attribute [local irreducible] SEAClassicTargetWork.compute SEAClassicTargetWork.scalarBudget SEAClassicTargetWork.scalarWidths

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

theorem returned_scalar_bounded (generatorCsharp : Bool) (input : Input) (relation : SEAEtaGeneratorWork.Relation)
    (returned : (SEAEtaGeneratorWork.compute generatorCsharp input).relation=some relation)
    (csharp regular : Bool) (p : Nat) (positive : 0<p) (a b g : Int) :
    ∃ valid : Valid input,
      SEAStateResult.Bounded
        (SEAHeightProgram.Within (scalarWidths csharp regular p
          (SEAEtaNormalizedBounds.bits (inputContext generatorCsharp input valid) input.level.toNat input.verification.toNat)
          (input.level.toNat+2) (SEAEtaParameters.sourceV input.level.toNat+1) input.level.toNat (SEAEtaParameters.sourceS input.level.toNat)
          a.natAbs.size b.natAbs.size g.natAbs.size)) (fun _ => True)
        (scalarBudget csharp regular p
          (SEAEtaNormalizedBounds.bits (inputContext generatorCsharp input valid) input.level.toNat input.verification.toNat)
          (input.level.toNat+2) (SEAEtaParameters.sourceV input.level.toNat+1) input.level.toNat (SEAEtaParameters.sourceS input.level.toNat)
          a.natAbs.size b.natAbs.size g.natAbs.size)
        (compute csharp regular p
          (SEAEtaNormalizedBounds.bits (inputContext generatorCsharp input valid) input.level.toNat input.verification.toNat)
          (SEAEtaParameters.sourceV input.level.toNat+1) relation.coefficients relation.ell relation.s a b g) := by
  obtain ⟨valid,bounded,rows⟩ := returned_input_bounds generatorCsharp input relation returned
  refine ⟨valid,?_⟩
  have body := complete_bounded csharp regular p _ _ positive relation.coefficients bounded relation.ell relation.s
    a.natAbs.size b.natAbs.size g.natAbs.size a b g (Nat.le_refl _) (Nat.le_refl _) (Nat.le_refl _)
  have metadata := SEAEtaGeneratorResults.returned_metadata generatorCsharp input relation returned
  simpa only [rows,metadata.1,metadata.2.1] using body

end Cryptopals.SEAClassicTargetInputs
