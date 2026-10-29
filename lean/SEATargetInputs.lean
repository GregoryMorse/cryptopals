import SEAScalarTargetWork
import SEAQuotientTargetWork
import SEASparsePartialInputs

set_option autoImplicit false

/-! Actual accepted eta inputs supply every coefficient/dimension parameter
of the whole generic target budget. The source's integer 12/s is defined
because the returned scale is positive. No output height is measured and
no successful target execution is assumed. -/
namespace Cryptopals.SEATargetInputs

open SEAEtaEntryChecks SEAEtaEntryData

theorem returned_scale_positive (generatorCsharp : Bool) (input : Input) (relation : SEAEtaGeneratorWork.Relation)
    (returned : (SEAEtaGeneratorWork.compute generatorCsharp input).relation=some relation) : 0 < relation.s := by
  rw [(SEAEtaGeneratorResults.returned_metadata generatorCsharp input relation returned).2.1]
  exact SEAEtaParameters.source_s_positive _

theorem scalar_from_generator (generatorCsharp : Bool) (input : Input) (relation : SEAEtaGeneratorWork.Relation)
    (returned : (SEAEtaGeneratorWork.compute generatorCsharp input).relation=some relation)
    (csharp : Bool) (p : Nat) (positive : 0 < p) (a b g : {value : Int // SEAScalarTargetWork.Valid p value}) :
    ∃ valid : Valid input,
      ∃ bounded : SEAElkiesPartialLayout.InputBounded relation.coefficients (SEAEtaParameters.sourceV input.level.toNat+1)
        (SEAEtaNormalizedBounds.bits (inputContext generatorCsharp input valid) input.level.toNat input.verification.toNat),
      SEAStateResult.Bounded (fun _ => True) (fun _ => True)
        (SEAGenericTargetProgram.budget (SEAScalarTargetWork.prices p
          (SEAEtaNormalizedBounds.bits (inputContext generatorCsharp input valid) input.level.toNat input.verification.toNat)
          (input.level.toNat+2) (SEAEtaParameters.sourceV input.level.toNat+1)) relation.ell relation.s)
        (SEAGenericTargetProgram.compute (SEAScalarTargetWork.arithmetic csharp p positive _ _ relation.coefficients bounded)
          relation.ell relation.s a b g) := by
  obtain ⟨valid,bounded,rows⟩ := SEASparsePartialInputs.returned_input_bounds generatorCsharp input relation returned
  refine ⟨valid,bounded,?_⟩
  have body := SEAScalarTargetWork.complete_bounded csharp p positive _ _ relation.coefficients bounded relation.ell relation.s a b g
  simpa only [rows] using body

theorem quotient_from_generator (generatorCsharp : Bool) (input : Input) (relation : SEAEtaGeneratorWork.Relation)
    (returned : (SEAEtaGeneratorWork.compute generatorCsharp input).relation=some relation)
    (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial : List Int) (canonical : SchoofCanonicalCoefficients.Canonical p initial) (positive : 0 < initial.length)
    (a b g : {value : List Int // SEAQuotientTargetWork.Valid p initial.length value}) :
    ∃ valid : Valid input,
      ∃ bounded : SEAElkiesPartialLayout.InputBounded relation.coefficients (SEAEtaParameters.sourceV input.level.toNat+1)
        (SEAEtaNormalizedBounds.bits (inputContext generatorCsharp input valid) input.level.toNat input.verification.toNat),
      SEAStateResult.Bounded (fun _ => True) (fun _ => True)
        (SEAGenericTargetProgram.budget (SEAQuotientTargetWork.prices csharp height initial.length
          (SEAEtaNormalizedBounds.bits (inputContext generatorCsharp input valid) input.level.toNat input.verification.toNat)
          (input.level.toNat+2) (SEAEtaParameters.sourceV input.level.toNat+1)) relation.ell relation.s)
        (SEAGenericTargetProgram.compute (SEAQuotientTargetWork.arithmetic csharp p height within initial canonical positive
          _ _ relation.coefficients bounded) relation.ell relation.s a b g) := by
  obtain ⟨valid,bounded,rows⟩ := SEASparsePartialInputs.returned_input_bounds generatorCsharp input relation returned
  refine ⟨valid,bounded,?_⟩
  have body := SEAQuotientTargetWork.complete_bounded csharp p height within initial canonical positive _ _ relation.coefficients bounded relation.ell relation.s a b g
  simpa only [rows] using body

end Cryptopals.SEATargetInputs
