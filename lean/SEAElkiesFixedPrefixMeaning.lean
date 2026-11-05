import SEAElkiesFixedPrefixWork
import SEAElkiesFixedRootMeaning
import SEAElkiesFixedArrayMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Original-curve correctness of the actually returned fixed-root array.
The executed producer supplies its monic input certificate. The filter is
canonical, squarefree, split and retains exactly the universal eta fiber's
prime-field roots. Literal returned arrays agree across both hosts,
coefficient routes and Newton orders. No selected root is a premise. -/
namespace Cryptopals.SEAElkiesFixedPrefixMeaning

open Polynomial SchoofFixedCanonicalArrays SEAEtaNewtonLayout SEAElkiesFixedPrefixWork

theorem returned_root_iff (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) (x : ZMod p) :
    (denote p value.fixed).IsRoot x ↔ (SEAEtaUniversalNewton59.fiber ell verification (value.source.j : ZMod p)).IsRoot x := by
  have before := returned_source csharp p ell a b integerRelation verification route value returned
  rw [returned_fixed csharp p ell a b integerRelation verification route value returned]
  have roots := SEAElkiesFixedRootMeaning.root_iff csharp p ell
    (inputFromReturn csharp p ell a b integerRelation verification route value.source before) x
  rwa [input_polynomial csharp p ell a b integerRelation verification route value.source before] at roots

theorem returned_original_curve_roots (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) (x : ZMod p) :
    (denote p value.fixed).IsRoot x ↔ (SEAEtaUniversalNewton59.fiber ell verification
      (6912*(a : ZMod p)^3/(4*(a : ZMod p)^3+27*(b : ZMod p)^2))).IsRoot x := by
  rw [returned_root_iff csharp p ell a b integerRelation verification route value returned,
    SEAElkiesRelationPrefixMeaning.returned_j csharp p ell a b integerRelation verification route value.source
      (returned_source csharp p ell a b integerRelation verification route value returned)]

theorem returned_monic (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    (denote p value.fixed).Monic := by
  rw [returned_fixed csharp p ell a b integerRelation verification route value returned]
  exact SEAElkiesFixedRootMeaning.output_monic csharp p ell _

theorem returned_squarefree (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    Squarefree (denote p value.fixed) := by
  rw [returned_fixed csharp p ell a b integerRelation verification route value returned]
  exact SEAElkiesFixedRootMeaning.output_squarefree csharp p ell _

theorem returned_splits (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    (denote p value.fixed).Splits := by
  rw [returned_fixed csharp p ell a b integerRelation verification route value returned]
  exact SEAElkiesFixedRootMeaning.output_splits csharp p ell _

theorem returned_degree_bound (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    (denote p value.fixed).natDegree ≤ ell+1 := by
  rw [returned_fixed csharp p ell a b integerRelation verification route value returned]
  exact SEAElkiesFixedRootMeaning.output_degree_bound csharp p ell _

theorem returned_distinct_root_count (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    (denote p value.fixed).roots.toFinset.card=(denote p value.fixed).natDegree := by
  rw [returned_fixed csharp p ell a b integerRelation verification route value returned]
  exact SEAElkiesFixedRootMeaning.distinct_root_count csharp p ell _

theorem returned_array_bounds (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    value.fixed.length ≤ ell+2 ∧ SchoofCanonicalCoefficients.Canonical p value.fixed ∧
      SEASeriesReductionWork.Bounded value.fixed p.size := by
  rw [returned_fixed csharp p ell a b integerRelation verification route value returned]
  exact ⟨SEAElkiesFixedRootWork.output_length csharp p ell _,SEAElkiesFixedRootWork.output_canonical csharp p ell _,
    SEAElkiesFixedRootWork.output_bits csharp p ell _⟩

theorem returned_linear_shape (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value))
    (length : value.fixed.length=2) : ∃ constant,value.fixed=[constant,1] := by
  rw [returned_fixed csharp p ell a b integerRelation verification route value returned] at length ⊢
  exact SEAElkiesFixedArrayMeaning.linear_shape csharp p ell _ length

theorem returned_quadratic_shape (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value))
    (length : value.fixed.length=3) : ∃ constant linear,value.fixed=[constant,linear,1] := by
  rw [returned_fixed csharp p ell a b integerRelation verification route value returned] at length ⊢
  exact SEAElkiesFixedArrayMeaning.quadratic_shape csharp p ell _ length

theorem input_ext (p ell : Nat) (left right : SEAElkiesFixedInput.Input p ell)
    (same : left.coefficients=right.coefficients) : left=right := by
  cases left
  cases right
  cases same
  rfl

theorem host_order_array_agreement (left right : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (leftInteger rightInteger : Bool) (verification : Nat) (leftRoute rightRoute : Route) (leftValue rightValue : Value)
    (leftReturned : (compute left p ell a b leftInteger verification leftRoute).result=some (some leftValue))
    (rightReturned : (compute right p ell a b rightInteger verification rightRoute).result=some (some rightValue)) :
    leftValue.fixed=rightValue.fixed := by
  have leftBefore := returned_source left p ell a b leftInteger verification leftRoute leftValue leftReturned
  have rightBefore := returned_source right p ell a b rightInteger verification rightRoute rightValue rightReturned
  have sameCoefficients := SEAElkiesRelationPrefixMeaning.host_order_array_agreement left right p ell a b
    leftInteger rightInteger verification leftRoute rightRoute leftValue.source rightValue.source leftBefore rightBefore
  let leftInput := inputFromReturn left p ell a b leftInteger verification leftRoute leftValue.source leftBefore
  let rightInput := inputFromReturn right p ell a b rightInteger verification rightRoute rightValue.source rightBefore
  have sameInput : leftInput=rightInput := input_ext p ell leftInput rightInput sameCoefficients
  rw [returned_fixed left p ell a b leftInteger verification leftRoute leftValue leftReturned,
    returned_fixed right p ell a b rightInteger verification rightRoute rightValue rightReturned]
  change (SEAElkiesFixedRootWork.compute left p ell leftInput).value=(SEAElkiesFixedRootWork.compute right p ell rightInput).value
  rw [sameInput]
  cases left <;> cases right
  · rfl
  · exact SEAElkiesFixedRootWork.host_agreement p ell rightInput
  · exact (SEAElkiesFixedRootWork.host_agreement p ell rightInput).symm
  · rfl

end Cryptopals.SEAElkiesFixedPrefixMeaning
