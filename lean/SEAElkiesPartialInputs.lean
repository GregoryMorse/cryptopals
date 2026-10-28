import SEAElkiesPartialWork
import SEAEtaGeneratorResults

set_option autoImplicit false

/-! Actual returned eta data supplies the partial evaluator's input bounds.
No measured coefficient height, successful partial transcript or external
primality certificate is required by the public-entry composition. -/
namespace Cryptopals.SEAElkiesPartialInputs

open SEASeriesReductionWork SEAEtaNewtonLayout SEAEtaNewtonCoreResults
open SEAElkiesPartialLayout SEAEtaEntryChecks SEAEtaEntryData

theorem normalized_bounds (context : Context) (route : Route) (ell verification : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (admissible : Admissible context ell) :
    InputBounded (SEAEtaNormalizedCore.normalized context route ell verification)
      (SEAEtaNormalizedBounds.width ell) (SEAEtaNormalizedBounds.bits context ell verification) := by
  have source := SEAEtaNormalizedBounds.original_input_bounds context route ell verification admissible
  intro row member
  change row∈(SEAEtaNormalizeWork.compute (outputs context route ell verification)).rows at member
  rw [SEAEtaNormalizeWork.values_exact] at member
  have mapped : row∈(outputs context route ell verification).map SEAEtaTrim.trim := by
    simpa only [SEAEtaTrim.rows,List.mem_reverse] using member
  obtain ⟨before,beforeMember,rfl⟩ := List.mem_map.mp mapped
  have input := source before beforeMember
  exact ⟨(SEAEtaTrim.length_bound before).trans input.1,SEAEtaTrim.bounds_preserved before _ input.2⟩

theorem normalized_rows (context : Context) (route : Route) (ell verification : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (admissible : Admissible context ell) :
    (SEAEtaNormalizedCore.normalized context route ell verification).length=ell+2 := by
  rw [SEAEtaNormalizedCore.normalized,SEAEtaNormalizeWork.row_count,
    SEAEtaNormalizedBounds.source_length context route ell verification admissible]

theorem normalized_capacity (context : Context) (route : Route) (ell verification : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (admissible : Admissible context ell) :
    cellCount (SEAEtaNormalizedCore.normalized context route ell verification) ≤
      (ell+2)*(SEAEtaParameters.sourceV ell+1) := by
  have count := cell_count_bound _ _ _ (normalized_bounds context route ell verification admissible)
  rw [normalized_rows context route ell verification admissible] at count
  exact count

theorem normalized_partial_cost (context : Context) (route : Route) (ell verification : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (admissible : Admissible context ell)
    (reduced csharp : Bool) (p xBits yBits dx dy : Nat) (positive : 0 < p) (x y : Int)
    (xb : x.natAbs.size ≤ xBits) (yb : y.natAbs.size ≤ yBits) :
    (SEAElkiesPartialWork.compute reduced csharp p x y dx dy
      (SEAEtaNormalizedCore.normalized context route ell verification)).work ≤
      SEAElkiesPartialWork.budget reduced p (SEAEtaNormalizedBounds.bits context ell verification) xBits yBits
        (ell+2) (SEAEtaParameters.sourceV ell+1) dx dy := by
  have result := SEAElkiesPartialWork.complete_cost reduced csharp p
    (SEAEtaNormalizedBounds.bits context ell verification) xBits yBits (SEAEtaParameters.sourceV ell+1) dx dy positive x y
    (SEAEtaNormalizedCore.normalized context route ell verification)
    (normalized_bounds context route ell verification admissible) xb yb
  rw [normalized_rows context route ell verification admissible] at result
  exact result

theorem returned_partial_cost (generatorCsharp : Bool) (input : Input) (relation : SEAEtaGeneratorWork.Relation)
    (returned : (SEAEtaGeneratorWork.compute generatorCsharp input).relation=some relation)
    (reduced csharp : Bool) (p xBits yBits dx dy : Nat) (positive : 0 < p) (x y : Int)
    (xb : x.natAbs.size ≤ xBits) (yb : y.natAbs.size ≤ yBits) :
    ∃ valid : Valid input,
      (SEAElkiesPartialWork.compute reduced csharp p x y dx dy relation.coefficients).work ≤
        SEAElkiesPartialWork.budget reduced p
          (SEAEtaNormalizedBounds.bits (inputContext generatorCsharp input valid) input.level.toNat input.verification.toNat)
          xBits yBits (input.level.toNat+2) (SEAEtaParameters.sourceV input.level.toNat+1) dx dy := by
  obtain ⟨valid,units,equal⟩ := SEAEtaGeneratorResults.returned_view generatorCsharp input relation returned
  refine ⟨valid,?_⟩
  let ready := data generatorCsharp input valid
  have entered := SEAEtaGeneratorResults.ready_returned generatorCsharp input valid
  have domain := returned_domain generatorCsharp input ready entered
  have : NeZero ready.ell := ⟨by have := domain.1; omega⟩
  have : Fact (Nat.Prime ready.ell) := ⟨domain.2.1⟩
  have admissible := (SEAEtaGeneratorResults.ready_units generatorCsharp input ready entered).mpr units
  rw [equal]
  exact normalized_partial_cost ready.context ready.route ready.ell ready.verification admissible
    reduced csharp p xBits yBits dx dy positive x y xb yb

end Cryptopals.SEAElkiesPartialInputs
