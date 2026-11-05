import SEAAtkinParentRelationDomain
import SEAElkiesGeneratedSpecializationWork
import SEAAtkinDegreeInput

set_option autoImplicit false
set_option Elab.async false

/-! The original generator and first specialization, including unsupported
modular denominators and integer generation before the later boundary.
All relation envelopes are derived from the actual generator return. -/
namespace Cryptopals.SEAAtkinParentGeneratedWork

open SEAEtaNewtonLayout SEAElkiesGeneratedSpecializationWork SEAAtkinParentRelationDomain

attribute [local irreducible] SEAElkiesRelationWork.compute SEAElkiesSpecializeWork.compute

theorem complete_cost (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (integerRelation : Bool) (verification : Nat) (route : Route)
    (j : Int) (jBits : Nat) (bounded : j.natAbs.size≤jBits) :
    (compute host p ell integerRelation verification route j).work≤
      budget host p ell integerRelation verification route jBits := by
  have generationCost := SEAElkiesRelationWork.complete_cost host p ell three integerRelation verification route
  unfold compute
  dsimp only
  cases generated : (SEAElkiesRelationWork.compute host p ell integerRelation verification route).relation with
  | none => dsimp only; unfold budget; omega
  | some relation =>
      have actual := SEAAtkinParentRelationDomain.returned_exact host p ell three integerRelation verification route relation generated
      have allowed := (admissible_iff host p ell three integerRelation verification route).mp
        (returned_admissible host p ell three integerRelation verification route relation generated)
      have specializationCost := SEAElkiesSpecializeWork.complete_cost host p (ell+2) (SEAElkiesRelationWork.width ell)
        (SEAElkiesRelationWork.coefficientBits host p ell integerRelation verification) jBits p.size j bounded relation
        (by rw [actual]; exact generated_metadata_bound host p ell integerRelation verification route)
        (by rw [actual]; exact coefficient_bounds host p ell three integerRelation verification route allowed)
        (by rw [actual]; exact (row_count host p ell three integerRelation verification route allowed).le)
      dsimp only
      cases found : (SEAElkiesSpecializeWork.compute host p j relation).values with
      | none => dsimp only; unfold budget; omega
      | some coefficients => dsimp only; unfold budget; omega

theorem compute_returns (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (integerRelation : Bool) (verification : Nat) (route : Route) (j : Int)
    (allowed : Allowed p ell integerRelation) :
    (compute host p ell integerRelation verification route j).value=
      some (expected host p ell integerRelation verification route j) := by
  have generated := SEAAtkinParentRelationDomain.compute_returns host p ell three integerRelation verification route allowed
  have specialized := generated_specializer_returns host p ell integerRelation verification route j
  simp only [compute,generated,specialized,expected]

theorem returned_details (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (integerRelation : Bool) (verification : Nat) (route : Route) (j : Int) (value : Value)
    (returned : (compute host p ell integerRelation verification route j).value=some value) :
    (SEAElkiesRelationWork.compute host p ell integerRelation verification route).relation=some value.relation ∧
      (SEAElkiesSpecializeWork.compute host p j value.relation).values=some value.coefficients := by
  unfold compute at returned
  dsimp only at returned
  cases generated : (SEAElkiesRelationWork.compute host p ell integerRelation verification route).relation with
  | none => rw [generated] at returned; cases returned
  | some relation =>
      rw [generated] at returned
      dsimp only at returned
      cases specialized : (SEAElkiesSpecializeWork.compute host p j relation).values with
      | none => rw [specialized] at returned; cases returned
      | some coefficients =>
          rw [specialized] at returned
          have same := Option.some.inj returned
          subst value
          exact ⟨rfl,specialized⟩

theorem returned_allowed (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (integerRelation : Bool) (verification : Nat) (route : Route) (j : Int) (value : Value)
    (returned : (compute host p ell integerRelation verification route j).value=some value) : Allowed p ell integerRelation :=
  (admissible_iff host p ell three integerRelation verification route).mp
    (returned_admissible host p ell three integerRelation verification route value.relation
      (returned_details host p ell integerRelation verification route j value returned).1)

theorem returned_exact (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (integerRelation : Bool) (verification : Nat) (route : Route) (j : Int) (value : Value)
    (returned : (compute host p ell integerRelation verification route j).value=some value) :
    value=expected host p ell integerRelation verification route j := by
  have allowed := returned_allowed host p ell three integerRelation verification route j value returned
  exact (Option.some.inj ((compute_returns host p ell three integerRelation verification route j allowed).symm.trans returned)).symm

theorem returned_canonical (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (integerRelation : Bool) (verification : Nat) (route : Route) (j : Int) (value : Value)
    (returned : (compute host p ell integerRelation verification route j).value=some value) :
    SchoofCanonicalCoefficients.Canonical p value.coefficients :=
  SEAElkiesSpecializeWork.returned_canonical host p j value.relation value.coefficients
    (returned_details host p ell integerRelation verification route j value returned).2

theorem returned_length (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (integerRelation : Bool) (verification : Nat) (route : Route) (j : Int) (value : Value)
    (returned : (compute host p ell integerRelation verification route j).value=some value) :
    value.coefficients.length=ell+2 := by
  have details := returned_details host p ell integerRelation verification route j value returned
  have actual := SEAAtkinParentRelationDomain.returned_exact host p ell three integerRelation verification route value.relation details.1
  have shape := SEAElkiesSpecializeWork.returned_length host p j value.relation value.coefficients details.2
  rw [actual] at shape
  exact shape.trans (row_count host p ell three integerRelation verification route
    (returned_allowed host p ell three integerRelation verification route j value returned))

def degreeInput (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (integerRelation : Bool) (verification : Nat) (route : Route) (j : Int) (value : Value)
    (returned : (compute host p ell integerRelation verification route j).value=some value) : SEAAtkinDegreeInput.Input p :=
  ⟨value.coefficients,returned_canonical host p ell integerRelation verification route j value returned⟩

end Cryptopals.SEAAtkinParentGeneratedWork
