import SEAElkiesRelationPrefixWork
import SEAElkiesSpecializationMeaning

set_option autoImplicit false
set_option Elab.async false

/-! From the actual original-curve prefix return to its exact universal
eta fiber, canonical array and monic degree. Auxiliary primality, raw j
meaning and ellipticity come from executed guards. Canonicality upgrades
the common field meaning to literal output-array agreement across both
hosts, coefficient routes and Newton orders. -/
namespace Cryptopals.SEAElkiesRelationPrefixMeaning

open Polynomial SchoofTorsionRing SchoofIntBridge SEAEtaNewtonLayout
open SEAElkiesRelationPrefixWork

theorem returned_domain (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    3 ≤ ell ∧ ell.Prime ∧ ell < p ∧
      (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic ∧
      (a : ZMod p)≠0 ∧ (b : ZMod p)≠0 := by
  have inputs := returned_inputs csharp p ell a b integerRelation verification route value returned
  have domain := reached_domain csharp p ell a b value.j inputs.1
  have elliptic := SEAElkiesParentPreludeWork.returned_elliptic csharp p ell a b value.j inputs.1
  have nonzero := SEAElkiesParentPreludeWork.returned_coefficients_nonzero csharp p ell a b value.j inputs.1
  exact ⟨domain.1,domain.2.1,domain.2.2.1,elliptic,nonzero⟩

theorem returned_j (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    (value.j : ZMod p)=6912*(a : ZMod p)^3/(4*(a : ZMod p)^3+27*(b : ZMod p)^2) :=
  SEAElkiesParentPreludeWork.returned_field csharp p ell a b value.j
    (returned_inputs csharp p ell a b integerRelation verification route value returned).1

theorem returned_special_j (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    (value.j : ZMod p)≠0 ∧ (value.j : ZMod p)≠1728 :=
  (SEAElkiesParentPreludeWork.returned_domain csharp p ell a b value.j
    (returned_inputs csharp p ell a b integerRelation verification route value returned).1).2.2

theorem returned_fiber (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    fromCoefficients (castCoefficients p value.specialized.coefficients)=
      SEAEtaUniversalNewton59.fiber ell verification (value.j : ZMod p) := by
  have inputs := returned_inputs csharp p ell a b integerRelation verification route value returned
  have domain := reached_domain csharp p ell a b value.j inputs.1
  have : Fact (Nat.Prime ell) := ⟨domain.2.1⟩
  exact SEAElkiesSpecializationMeaning.returned_polynomial csharp p ell domain.1 domain.2.2.1
    integerRelation verification route value.j value.specialized inputs.2

theorem returned_shape (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    value.specialized.coefficients.length=ell+2 ∧ SEASeriesReductionWork.Bounded value.specialized.coefficients p.size := by
  have inputs := returned_inputs csharp p ell a b integerRelation verification route value returned
  have domain := reached_domain csharp p ell a b value.j inputs.1
  have : Fact (Nat.Prime ell) := ⟨domain.2.1⟩
  exact SEAElkiesGeneratedSpecializationWork.returned_bounds csharp p ell domain.1 domain.2.2.1
    integerRelation verification route value.j value.specialized inputs.2

theorem returned_degree_monic (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    (fromCoefficients (castCoefficients p value.specialized.coefficients)).natDegree=ell+1 ∧
      (fromCoefficients (castCoefficients p value.specialized.coefficients)).Monic := by
  have inputs := returned_inputs csharp p ell a b integerRelation verification route value returned
  have domain := reached_domain csharp p ell a b value.j inputs.1
  have : Fact (Nat.Prime ell) := ⟨domain.2.1⟩
  exact SEAElkiesSpecializationMeaning.returned_degree_monic csharp p ell domain.1 domain.2.2.1
    integerRelation verification route value.j value.specialized inputs.2

theorem returned_canonical (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    ∀ coefficient∈value.specialized.coefficients,0 ≤ coefficient ∧ coefficient < (p : Int) := by
  have inputs := returned_inputs csharp p ell a b integerRelation verification route value returned
  have domain := reached_domain csharp p ell a b value.j inputs.1
  have : Fact (Nat.Prime ell) := ⟨domain.2.1⟩
  have exactValue := SEAElkiesGeneratedSpecializationWork.returned_exact csharp p ell domain.1 domain.2.2.1
    integerRelation verification route value.j value.specialized inputs.2
  rw [exactValue]
  exact SEAElkiesSpecializeWork.returned_canonical csharp p value.j _ _
    (SEAElkiesGeneratedSpecializationWork.generated_specializer_returns csharp p ell integerRelation verification route value.j)

theorem host_order_field_agreement (left right : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (leftInteger rightInteger : Bool) (verification : Nat) (leftRoute rightRoute : Route) (leftValue rightValue : Value)
    (leftReturned : (compute left p ell a b leftInteger verification leftRoute).result=some (some leftValue))
    (rightReturned : (compute right p ell a b rightInteger verification rightRoute).result=some (some rightValue)) :
    fromCoefficients (castCoefficients p leftValue.specialized.coefficients)=
      fromCoefficients (castCoefficients p rightValue.specialized.coefficients) := by
  rw [returned_fiber left p ell a b leftInteger verification leftRoute leftValue leftReturned,
    returned_fiber right p ell a b rightInteger verification rightRoute rightValue rightReturned,
    returned_j left p ell a b leftInteger verification leftRoute leftValue leftReturned,
    returned_j right p ell a b rightInteger verification rightRoute rightValue rightReturned]

theorem host_order_array_agreement (left right : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (leftInteger rightInteger : Bool) (verification : Nat) (leftRoute rightRoute : Route) (leftValue rightValue : Value)
    (leftReturned : (compute left p ell a b leftInteger verification leftRoute).result=some (some leftValue))
    (rightReturned : (compute right p ell a b rightInteger verification rightRoute).result=some (some rightValue)) :
    leftValue.specialized.coefficients=rightValue.specialized.coefficients := by
  have leftCount := (returned_shape left p ell a b leftInteger verification leftRoute leftValue leftReturned).1
  have rightCount := (returned_shape right p ell a b rightInteger verification rightRoute rightValue rightReturned).1
  have leftCanonical := returned_canonical left p ell a b leftInteger verification leftRoute leftValue leftReturned
  have rightCanonical := returned_canonical right p ell a b rightInteger verification rightRoute rightValue rightReturned
  have same := host_order_field_agreement left right p ell a b leftInteger rightInteger verification leftRoute rightRoute
    leftValue rightValue leftReturned rightReturned
  apply List.ext_getElem (leftCount.trans rightCount.symm)
  intro index leftInside rightInside
  have coefficient := congrArg (fun polynomial : (ZMod p)[X] => polynomial.coeff index) same
  rw [SEAElkiesSpecializationMeaning.coefficient_getD,SEAElkiesSpecializationMeaning.cast_getD,
    SEAElkiesSpecializationMeaning.coefficient_getD,SEAElkiesSpecializationMeaning.cast_getD] at coefficient
  apply SEAEtaNewtonCanonical.canonical_value_eq p _ _
    (leftCanonical _ (List.getElem_mem leftInside)) (rightCanonical _ (List.getElem_mem rightInside))
  simpa only [List.getD_eq_getElem _ _ leftInside,List.getD_eq_getElem _ _ rightInside] using coefficient

end Cryptopals.SEAElkiesRelationPrefixMeaning
