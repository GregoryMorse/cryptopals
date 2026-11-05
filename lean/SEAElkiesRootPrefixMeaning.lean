import SEAElkiesRootPrefixWork

set_option autoImplicit false
set_option Elab.async false

/-! Root extraction from original curve inputs, with a complete ordered
list of all prime-field eta-fiber roots whenever the bounded fast path
returns. Canonicality prevents distinct integers from hiding a duplicate
field root. No supplied discriminant square or selected root is assumed. -/
namespace Cryptopals.SEAElkiesRootPrefixMeaning

open Polynomial SchoofIntBridge SchoofFixedCanonicalArrays SEAEtaNewtonLayout SEAElkiesRootPrefixWork

theorem returned_fixed_root_set (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) (x : ZMod p) :
    x∈castCoefficients p value.roots ↔ (denote p value.source.fixed).IsRoot x := by
  have inputs := returned_inputs csharp p ell a b integerRelation verification route value returned
  have large := returned_large csharp p ell a b integerRelation verification route value returned
  exact SEAElkiesRootExtractionMeaning.returned_root_set csharp p (by omega) value.source.fixed value.roots
    (SEAElkiesFixedPrefixMeaning.returned_linear_shape csharp p ell a b integerRelation verification route value.source inputs.1)
    (SEAElkiesFixedPrefixMeaning.returned_quadratic_shape csharp p ell a b integerRelation verification route value.source inputs.1)
    inputs.2 x

theorem returned_root_set (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) (x : ZMod p) :
    x∈castCoefficients p value.roots ↔
      (SEAEtaUniversalNewton59.fiber ell verification (value.source.source.j : ZMod p)).IsRoot x := by
  rw [returned_fixed_root_set csharp p ell a b integerRelation verification route value returned x]
  exact SEAElkiesFixedPrefixMeaning.returned_root_iff csharp p ell a b integerRelation verification route value.source
    (returned_inputs csharp p ell a b integerRelation verification route value returned).1 x

theorem returned_original_curve_roots (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) (x : ZMod p) :
    x∈castCoefficients p value.roots ↔ (SEAEtaUniversalNewton59.fiber ell verification
      (6912*(a : ZMod p)^3/(4*(a : ZMod p)^3+27*(b : ZMod p)^2))).IsRoot x := by
  rw [returned_fixed_root_set csharp p ell a b integerRelation verification route value returned x]
  exact SEAElkiesFixedPrefixMeaning.returned_original_curve_roots csharp p ell a b integerRelation verification route value.source
    (returned_inputs csharp p ell a b integerRelation verification route value returned).1 x

theorem returned_canonical (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    SchoofCanonicalCoefficients.Canonical p value.roots :=
  SEAElkiesRootExtractionMeaning.returned_canonical csharp p value.source.fixed value.roots
    (returned_inputs csharp p ell a b integerRelation verification route value returned).2

theorem returned_ordered (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) : value.roots.SortedLT :=
  SEAElkiesRootExtractionMeaning.returned_ordered csharp p value.source.fixed value.roots
    (returned_inputs csharp p ell a b integerRelation verification route value returned).2

theorem returned_length (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    value.roots.length≤2 ∧ value.roots≠[] :=
  SEAElkiesRootExtractionMeaning.returned_length csharp p value.source.fixed value.roots
    (returned_inputs csharp p ell a b integerRelation verification route value returned).2

theorem returned_bits (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    SEASeriesReductionWork.Bounded value.roots p.size :=
  SEAElkiesRootExtractionMeaning.returned_bits csharp p value.source.fixed value.roots
    (returned_inputs csharp p ell a b integerRelation verification route value returned).2

theorem returned_field_nodup (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    (castCoefficients p value.roots).Nodup :=
  SEAElkiesRootExtractionMeaning.canonical_cast_nodup p value.roots
    (returned_canonical csharp p ell a b integerRelation verification route value returned)
    (returned_ordered csharp p ell a b integerRelation verification route value returned).nodup

theorem returned_root_count (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    value.roots.length=(denote p value.source.fixed).natDegree := by
  have before := (returned_inputs csharp p ell a b integerRelation verification route value returned).1
  have nonzero := (SEAElkiesFixedPrefixMeaning.returned_monic csharp p ell a b integerRelation verification route value.source before).ne_zero
  have same : (castCoefficients p value.roots).toFinset=(denote p value.source.fixed).roots.toFinset := by
    apply Finset.ext
    intro x
    simp only [List.mem_toFinset,Multiset.mem_toFinset,Polynomial.mem_roots nonzero]
    exact returned_fixed_root_set csharp p ell a b integerRelation verification route value returned x
  calc
    value.roots.length=(castCoefficients p value.roots).length := (castCoefficients_length p value.roots).symm
    _=(castCoefficients p value.roots).toFinset.card :=
      (List.toFinset_card_of_nodup (returned_field_nodup csharp p ell a b integerRelation verification route value returned)).symm
    _=(denote p value.source.fixed).roots.toFinset.card := by rw [same]
    _=(denote p value.source.fixed).natDegree :=
      SEAElkiesFixedPrefixMeaning.returned_distinct_root_count csharp p ell a b integerRelation verification route value.source before

theorem host_order_array_agreement (left right : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (leftInteger rightInteger : Bool) (verification : Nat) (leftRoute rightRoute : Route) (leftValue rightValue : Value)
    (leftReturned : (compute left p ell a b leftInteger verification leftRoute).result=some (some leftValue))
    (rightReturned : (compute right p ell a b rightInteger verification rightRoute).result=some (some rightValue)) :
    leftValue.roots=rightValue.roots := by
  have leftInputs := returned_inputs left p ell a b leftInteger verification leftRoute leftValue leftReturned
  have rightInputs := returned_inputs right p ell a b rightInteger verification rightRoute rightValue rightReturned
  have same := SEAElkiesFixedPrefixMeaning.host_order_array_agreement left right p ell a b leftInteger rightInteger
    verification leftRoute rightRoute leftValue.source rightValue.source leftInputs.1 rightInputs.1
  have outputs : (SEAElkiesRootExtractionWork.compute left p leftValue.source.fixed).value=
      (SEAElkiesRootExtractionWork.compute right p rightValue.source.fixed).value := by
    rw [same]
    cases left <;> cases right
    · rfl
    · exact SEAElkiesRootExtractionWork.host_agreement p _
    · exact (SEAElkiesRootExtractionWork.host_agreement p _).symm
    · rfl
  rw [leftInputs.2,rightInputs.2] at outputs
  exact Option.some.inj outputs

end Cryptopals.SEAElkiesRootPrefixMeaning
