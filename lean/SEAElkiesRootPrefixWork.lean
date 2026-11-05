import SEAElkiesFixedPrefixMeaning
import SEAElkiesRootExtractionMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Complete original-curve prefix through root extraction. The executed
fixed-root producer derives every downstream coefficient/width bound and
monic shape. Both ordinary square-root failure outcomes defer to Schoof;
the earlier argument-error outcome remains distinct. -/
namespace Cryptopals.SEAElkiesRootPrefixWork

open SEAEtaNewtonLayout

structure Value where
  source : SEAElkiesFixedPrefixWork.Value
  roots : List Int

structure Report where
  result : Option (Option Value)
  work : Nat

noncomputable def compute (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) : Report :=
  let before := SEAElkiesFixedPrefixWork.compute csharp p ell a b integerRelation verification route
  match before.result with
  | none => ⟨none,before.work+1⟩
  | some none => ⟨some none,before.work+2⟩
  | some (some value) =>
      let extracted := SEAElkiesRootExtractionWork.compute csharp p value.fixed
      match extracted.value with
      | none => ⟨some none,before.work+extracted.work+3⟩
      | some roots => ⟨some (some ⟨value,roots⟩),before.work+extracted.work+4⟩

def budget (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) : Nat :=
  SEAElkiesFixedPrefixWork.budget csharp p ell a b integerRelation verification route+
    SEAElkiesRootExtractionWork.budget csharp p (ell+2)+4

attribute [local irreducible] SEAElkiesFixedPrefixWork.compute SEAElkiesRootExtractionWork.compute

theorem complete_cost (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) :
    (compute csharp p ell a b integerRelation verification route).work≤budget csharp p ell a b integerRelation verification route := by
  have beforeCost := SEAElkiesFixedPrefixWork.complete_cost csharp p ell a b integerRelation verification route
  unfold compute
  dsimp only
  cases before : (SEAElkiesFixedPrefixWork.compute csharp p ell a b integerRelation verification route).result with
  | none => dsimp only; unfold budget; omega
  | some prior =>
      cases prior with
      | none => dsimp only; unfold budget; omega
      | some value =>
          have bounds := SEAElkiesFixedPrefixMeaning.returned_array_bounds csharp p ell a b integerRelation verification route value before
          have extractedCost := SEAElkiesRootExtractionWork.complete_cost csharp p (ell+2) value.fixed bounds.1 bounds.2.2
          dsimp only
          cases (SEAElkiesRootExtractionWork.compute csharp p value.fixed).value <;> dsimp only <;> unfold budget <;> omega

theorem argument_failure_prefix (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route)
    (failed : (SEAElkiesFixedPrefixWork.compute csharp p ell a b integerRelation verification route).result=none) :
    compute csharp p ell a b integerRelation verification route=
      ⟨none,(SEAElkiesFixedPrefixWork.compute csharp p ell a b integerRelation verification route).work+1⟩ := by
  simp only [compute,failed]

theorem ordinary_deferral_prefix (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route)
    (deferred : (SEAElkiesFixedPrefixWork.compute csharp p ell a b integerRelation verification route).result=some none) :
    compute csharp p ell a b integerRelation verification route=
      ⟨some none,(SEAElkiesFixedPrefixWork.compute csharp p ell a b integerRelation verification route).work+2⟩ := by
  simp only [compute,deferred]

theorem extraction_deferral_prefix (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : SEAElkiesFixedPrefixWork.Value)
    (before : (SEAElkiesFixedPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value))
    (deferred : (SEAElkiesRootExtractionWork.compute csharp p value.fixed).value=none) :
    compute csharp p ell a b integerRelation verification route=
      ⟨some none,(SEAElkiesFixedPrefixWork.compute csharp p ell a b integerRelation verification route).work+
        (SEAElkiesRootExtractionWork.compute csharp p value.fixed).work+3⟩ := by
  simp only [compute,before,deferred]

theorem ready_result (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : SEAElkiesFixedPrefixWork.Value) (roots : List Int)
    (before : (SEAElkiesFixedPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value))
    (extracted : (SEAElkiesRootExtractionWork.compute csharp p value.fixed).value=some roots) :
    (compute csharp p ell a b integerRelation verification route).result=some (some ⟨value,roots⟩) := by
  simp only [compute,before,extracted]

theorem returned_inputs (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    (SEAElkiesFixedPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value.source) ∧
      (SEAElkiesRootExtractionWork.compute csharp p value.source.fixed).value=some value.roots := by
  unfold compute at returned
  dsimp only at returned
  cases before : (SEAElkiesFixedPrefixWork.compute csharp p ell a b integerRelation verification route).result with
  | none => rw [before] at returned; cases returned
  | some prior =>
      cases prior with
      | none => rw [before] at returned; cases returned
      | some source =>
          rw [before] at returned
          dsimp only at returned
          cases extracted : (SEAElkiesRootExtractionWork.compute csharp p source.fixed).value with
          | none => rw [extracted] at returned; cases returned
          | some roots =>
              rw [extracted] at returned
              have equal := Option.some.inj (Option.some.inj returned)
              subst value
              exact ⟨rfl,extracted⟩

theorem returned_large (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) : 7<p := by
  have before := (returned_inputs csharp p ell a b integerRelation verification route value returned).1
  have relation := SEAElkiesFixedPrefixWork.returned_source csharp p ell a b integerRelation verification route value.source before
  have prelude := (SEAElkiesRelationPrefixWork.returned_inputs csharp p ell a b integerRelation verification route value.source.source relation).1
  have domain := SEAElkiesParentPreludeWork.returned_domain csharp p ell a b value.source.source.j prelude
  exact lt_of_le_of_lt (Nat.le_max_left 7 ell) domain.1

end Cryptopals.SEAElkiesRootPrefixWork
