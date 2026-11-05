import SEAElkiesRelationInput

set_option autoImplicit false
set_option Elab.async false

/-! The actual parent's integer/field eta entry, with its fresh validation,
computed series/Newton output and complete original-parameter budget.
Success, widths, raw coefficient heights, canonicality, the leading row
and universal integral norm cells are derived, not supplied as an output
transcript. Both manual Newton orders and both host policies are retained. -/
namespace Cryptopals.SEAElkiesRelationWork

open SEASeriesReductionWork SEAEtaNewtonLayout SEAElkiesRelationInput

def compute (csharp : Bool) (p ell : Nat) (integerRelation : Bool) (verification : Nat) (route : Route) :
    SEAEtaGeneratorWork.Report := SEAEtaGeneratorWork.compute csharp (input p ell integerRelation verification route)

def relation (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (integerRelation : Bool)
    (verification : Nat) (route : Route) : SEAEtaGeneratorWork.Relation :=
  SEAEtaGeneratorWork.outputView (ready csharp p ell integerRelation verification route)

def budget (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (integerRelation : Bool)
    (verification : Nat) (route : Route) : Nat :=
  SEAEtaEntryData.budget (input p ell integerRelation verification route)+
    SEAEtaGeneratorWork.bodyBudget (ready csharp p ell integerRelation verification route)+2

def coefficientBits (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (integerRelation : Bool) (verification : Nat) : Nat :=
  SEAEtaNormalizedBounds.bits (context csharp p integerRelation) ell verification

def width (ell : Nat) : Nat := SEAEtaNormalizedBounds.width ell

theorem complete_cost (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (integerRelation : Bool) (verification : Nat) (route : Route) :
    (compute csharp p ell integerRelation verification route).work ≤ budget csharp p ell integerRelation verification route := by
  have entered := entry_returns csharp p ell three integerRelation verification route
  have cost := SEAEtaGeneratorWork.complete_cost csharp (input p ell integerRelation verification route)
  simpa only [compute,budget,SEAEtaGeneratorWork.budget,entered] using cost

theorem compute_returns (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (strict : ell < p) (integerRelation : Bool) (verification : Nat) (route : Route) :
    (compute csharp p ell integerRelation verification route).relation=some (relation csharp p ell integerRelation verification route) ∧
      (compute csharp p ell integerRelation verification route).failure=none := by
  have : NeZero ell := ⟨by omega⟩
  have : NeZero (ready csharp p ell integerRelation verification route).ell := ⟨by change ell≠0; omega⟩
  have : Fact (Nat.Prime (ready csharp p ell integerRelation verification route).ell) := ⟨(Fact.out : Nat.Prime ell)⟩
  have entered := entry_returns csharp p ell three integerRelation verification route
  have reached := SEAEtaGeneratorWork.returned_body csharp (input p ell integerRelation verification route) _ entered
  have returned := SEAEtaGeneratorWork.body_returns (ready csharp p ell integerRelation verification route)
    (admissible csharp p ell three strict integerRelation verification route)
  exact ⟨reached.1.trans returned.1,reached.2.1.trans returned.2⟩

theorem metadata (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (integerRelation : Bool) (verification : Nat) (route : Route) :
    (relation csharp p ell integerRelation verification route).ell=ell ∧
      (relation csharp p ell integerRelation verification route).s=SEAEtaParameters.sourceS ell ∧
      (relation csharp p ell integerRelation verification route).poleOrder=SEAEtaParameters.sourceV ell ∧
      (relation csharp p ell integerRelation verification route).modulus=(if integerRelation then none else some p) ∧
      (relation csharp p ell integerRelation verification route).checkedPositiveTerms=verification+1 := by
  have result := SEAEtaGeneratorWork.metadata_exact (ready csharp p ell integerRelation verification route)
    (SEAEtaNormalizedCore.normalized (context csharp p integerRelation) route ell verification)
  exact ⟨result.1,result.2.1,result.2.2.1,result.2.2.2.2.1,result.2.2.2.2.2⟩

theorem normalized_inputs_bounded (raw : List (List Int)) (rowWidth bits : Nat)
    (bounded : SEAEtaNormalizeWork.InputsBounded raw rowWidth bits) :
    SEAEtaNormalizeWork.InputsBounded (SEAEtaNormalizeWork.compute raw).rows rowWidth bits := by
  rw [SEAEtaNormalizeWork.values_exact,SEAEtaTrim.rows]
  intro row member
  rw [List.mem_reverse] at member
  obtain ⟨original,inside,rfl⟩ := List.mem_map.mp member
  have incoming := bounded original inside
  exact ⟨(SEAEtaTrim.length_bound original).trans incoming.1,SEAEtaTrim.bounds_preserved original bits incoming.2⟩

theorem row_count (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (strict : ell < p) (integerRelation : Bool) (verification : Nat) (route : Route) :
    (relation csharp p ell integerRelation verification route).coefficients.length=ell+2 := by
  have : NeZero ell := ⟨by omega⟩
  change (SEAEtaNormalizeWork.compute (SEAEtaNewtonCoreResults.outputs (context csharp p integerRelation) route ell verification)).rows.length=ell+2
  rw [SEAEtaNormalizeWork.row_count]
  exact SEAEtaNormalizedBounds.source_length (context csharp p integerRelation) route ell verification
    (admissible csharp p ell three strict integerRelation verification route)

theorem coefficient_bounds (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (strict : ell < p) (integerRelation : Bool) (verification : Nat) (route : Route) :
    SEAEtaNormalizeWork.InputsBounded (relation csharp p ell integerRelation verification route).coefficients
      (width ell) (coefficientBits csharp p ell integerRelation verification) := by
  have : NeZero ell := ⟨by omega⟩
  apply normalized_inputs_bounded
  exact SEAEtaNormalizedBounds.original_input_bounds (context csharp p integerRelation) route ell verification
    (admissible csharp p ell three strict integerRelation verification route)

theorem leading_row (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (strict : ell < p) (integerRelation : Bool) (verification : Nat) (route : Route) :
    ((relation csharp p ell integerRelation verification route).coefficients.getD (ell+1) [])=[1] := by
  have : NeZero ell := ⟨by omega⟩
  exact SEAEtaNormalizedCore.leading_row (context csharp p integerRelation) route ell verification
    (admissible csharp p ell three strict integerRelation verification route)

theorem integer_spec (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (verification : Nat) (route : Route) :
    SEAEtaNormalizedCore.Spec (RingHom.id Int) ell verification
      (relation csharp p ell true verification route).coefficients := by
  have : NeZero ell := ⟨by omega⟩
  exact SEAEtaNormalizedCore.integer_spec (context csharp p true) route ell verification rfl

theorem field_spec (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (strict : ell < p) (integerRelation : Bool) (verification : Nat) (route : Route) :
    SEAEtaNormalizedCore.Spec (Int.castRingHom (ZMod p)) ell verification
      (relation csharp p ell integerRelation verification route).coefficients := by
  have : NeZero ell := ⟨by omega⟩
  cases integerRelation
  · exact SEAEtaNormalizedCore.modular_spec (context csharp p false) route ell verification p rfl
      (fun index positive inside => newton_coprime p ell three strict index positive inside)
  · have result := integer_spec csharp p ell three verification route
    refine ⟨result.1,?_⟩
    intro x inside n
    exact congrArg (Int.castRingHom (ZMod p)) (result.2 x inside n)

theorem field_canonical (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (strict : ell < p) (verification : Nat) (route : Route) (x : Nat) (inside : x ≤ ell+1) :
    SEAEtaNewtonCanonical.Canonical p ((relation csharp p ell false verification route).coefficients.getD x []) := by
  have : NeZero ell := ⟨by omega⟩
  exact SEAEtaNormalizedCore.canonical (context csharp p false) route ell verification p x rfl
    (fun index positive within => newton_coprime p ell three strict index positive within) inside

theorem host_order_agreement (left right : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (strict : ell < p) (integerRelation : Bool) (verification : Nat) (leftRoute rightRoute : Route) :
    (relation left p ell integerRelation verification leftRoute).coefficients=
      (relation right p ell integerRelation verification rightRoute).coefficients := by
  have : NeZero ell := ⟨by omega⟩
  change (SEAEtaNormalizeWork.compute (SEAEtaNewtonCoreResults.outputs (context left p integerRelation) leftRoute ell verification)).rows=
    (SEAEtaNormalizeWork.compute (SEAEtaNewtonCoreResults.outputs (context right p integerRelation) rightRoute ell verification)).rows
  apply congrArg (fun raw => (SEAEtaNormalizeWork.compute raw).rows)
  cases integerRelation
  · exact SEAEtaNewtonCoreResults.modular_host_order_agreement (context left p false) (context right p false)
      leftRoute rightRoute ell verification p rfl rfl
      (fun index positive inside => newton_coprime p ell three strict index positive inside)
  · exact SEAEtaNewtonCoreResults.integer_host_order_agreement (context left p true) (context right p true)
      leftRoute rightRoute ell verification rfl rfl

end Cryptopals.SEAElkiesRelationWork
