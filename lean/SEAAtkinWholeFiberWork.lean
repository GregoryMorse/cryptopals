import SEAAtkinWholeInput
import SEAElkiesSpecializationMeaning

set_option autoImplicit false
set_option Elab.async false

/-! The all-roots guard specializes the cached relation a second time.
This call is independently executed and priced, even though its canonical
output equals the fiber already used by the degree routine. -/
namespace Cryptopals.SEAAtkinWholeFiberWork

open SEAEtaNewtonLayout SEAAtkinWholeInput

def values (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (integerRelation : Bool)
    (verification : Nat) (route : Route) (input : Input host p ell integerRelation verification route) (j : Int) : List Int :=
  SEAEtaHostSpecialize.specializeRows p j input.relation.coefficients

theorem returns (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (integerRelation : Bool)
    (verification : Nat) (route : Route) (input : Input host p ell integerRelation verification route) (j : Int) :
    (SEAElkiesSpecializeWork.compute host p j input.relation).values=some (values host p ell integerRelation verification route input j) := by
  unfold values
  rw [input.actual]
  exact SEAElkiesGeneratedSpecializationWork.generated_specializer_returns host p ell integerRelation verification route j

def fiber (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (integerRelation : Bool)
    (verification : Nat) (route : Route) (input : Input host p ell integerRelation verification route) (j : Int) :
    SEAAtkinDegreeInput.Input p :=
  ⟨values host p ell integerRelation verification route input j,
    SEAElkiesSpecializeWork.returned_canonical host p j input.relation _ (returns host p ell integerRelation verification route input j)⟩

theorem length (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (strict : ell<p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input host p ell integerRelation verification route) (j : Int) :
    (fiber host p ell integerRelation verification route input j).cells.length=ell+2 :=
  (SEAElkiesSpecializeWork.returned_length host p j input.relation _
    (returns host p ell integerRelation verification route input j)).trans
      (SEAAtkinWholeInput.rows host p ell three strict integerRelation verification route input)

def budget (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (integerRelation : Bool) (verification jBits : Nat) : Nat :=
  SEAElkiesSpecializeWork.budget host p (ell+2) (SEAElkiesRelationWork.width ell)
    (SEAElkiesRelationWork.coefficientBits host p ell integerRelation verification) jBits p.size

theorem complete_cost (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (strict : ell<p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input host p ell integerRelation verification route) (j : Int) (jBits : Nat) (bounded : j.natAbs.size≤jBits) :
    (SEAElkiesSpecializeWork.compute host p j input.relation).work≤budget host p ell integerRelation verification jBits :=
  SEAElkiesSpecializeWork.complete_cost host p (ell+2) (SEAElkiesRelationWork.width ell)
    (SEAElkiesRelationWork.coefficientBits host p ell integerRelation verification) jBits p.size j bounded input.relation
    (by rw [input.actual]; exact SEAElkiesGeneratedSpecializationWork.generated_metadata_bound host p ell integerRelation verification route)
    (SEAAtkinWholeInput.coefficient_bounds host p ell three strict integerRelation verification route input)
    (SEAAtkinWholeInput.rows host p ell three strict integerRelation verification route input).le

theorem polynomial (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (strict : ell<p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input host p ell integerRelation verification route) (j : Int) :
    SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p
      (fiber host p ell integerRelation verification route input j).cells)=SEAEtaUniversalNewton59.fiber ell verification (j : ZMod p) := by
  change SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p
    (SEAEtaHostSpecialize.specializeRows p j input.relation.coefficients))=_
  rw [input.actual]
  exact SEAElkiesSpecializationMeaning.expected_polynomial host p ell three strict integerRelation verification route j

end Cryptopals.SEAAtkinWholeFiberWork
