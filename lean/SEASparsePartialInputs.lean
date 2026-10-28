import SEAQuotientPartialWork
import SEATangentPartialWork

set_option autoImplicit false

/-! Accepted eta-generator inputs supply the original coefficient and
dimension bounds to both actual stateful partial instances. A successful
partial execution or measured coefficient height is never an input. -/
namespace Cryptopals.SEASparsePartialInputs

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

theorem returned_quotient_bounded (generatorCsharp : Bool) (input : Input) (relation : SEAEtaGeneratorWork.Relation)
    (returned : (SEAEtaGeneratorWork.compute generatorCsharp input).relation=some relation)
    (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial : List Int) (canonical : SchoofCanonicalCoefficients.Canonical p initial) (positive : 0 < initial.length)
    (x y : List Int) (hx : SEAQuotientPartialInstance.Valid p initial.length x)
    (hy : SEAQuotientPartialInstance.Valid p initial.length y) (dx dy : Nat) :
    ∃ valid : Valid input,
      SEAStateResult.Bounded (SEAQuotientPartialInstance.Valid p initial.length)
        (SEAQuotientPartialInstance.Invariant p initial)
        (SEAQuotientPartialWork.budget csharp height initial.length
          (SEAEtaNormalizedBounds.bits (inputContext generatorCsharp input valid) input.level.toNat input.verification.toNat)
          (input.level.toNat+2) (SEAEtaParameters.sourceV input.level.toNat+1) dx dy)
        (SEAQuotientPartialWork.compute csharp p initial x y dx dy relation.coefficients) := by
  obtain ⟨valid,bounded,rows⟩ := returned_input_bounds generatorCsharp input relation returned
  refine ⟨valid,?_⟩
  have result := SEAQuotientPartialWork.complete_bounded csharp p height within initial canonical positive x y hx hy
    dx dy _ _ relation.coefficients bounded
  rwa [rows] at result

theorem returned_tangent_bounded (generatorCsharp : Bool) (input : Input) (relation : SEAEtaGeneratorWork.Relation)
    (returned : (SEAEtaGeneratorWork.compute generatorCsharp input).relation=some relation)
    (csharp : Bool) (p : Nat) (positive : 0 < p) (x y : Int×Int)
    (hx : SEATangentPartialInstance.Valid p x) (hy : SEATangentPartialInstance.Valid p y) (dx dy : Nat) :
    ∃ valid : Valid input,
      SEAStateResult.Bounded (SEATangentPartialInstance.Valid p) SEATangentPartialInstance.Invariant
        (SEATangentPartialWork.budget p
          (SEAEtaNormalizedBounds.bits (inputContext generatorCsharp input valid) input.level.toNat input.verification.toNat)
          (input.level.toNat+2) (SEAEtaParameters.sourceV input.level.toNat+1) dx dy)
        (SEATangentPartialWork.compute csharp p x y dx dy relation.coefficients) := by
  obtain ⟨valid,bounded,rows⟩ := returned_input_bounds generatorCsharp input relation returned
  refine ⟨valid,?_⟩
  have result := SEATangentPartialWork.complete_bounded csharp p positive x y hx hy dx dy _ _ relation.coefficients bounded
  rwa [rows] at result

end Cryptopals.SEASparsePartialInputs
