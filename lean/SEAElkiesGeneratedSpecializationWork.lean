import SEAElkiesRelationWork
import SEAElkiesSpecializeWork

set_option autoImplicit false
set_option Elab.async false

/-! Actual relation generation followed by the complete source specializer.
Every required relation envelope and metadata constraint is derived from
the original ell, field, verification and route. No relation object,
successful transcript, coefficient bound or local cost callback is supplied. -/
namespace Cryptopals.SEAElkiesGeneratedSpecializationWork

open SEASeriesReductionWork SEAEtaNewtonLayout

structure Value where
  relation : SEAEtaGeneratorWork.Relation
  coefficients : List Int

structure Report where
  value : Option Value
  work : Nat

def compute (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (integerRelation : Bool) (verification : Nat) (route : Route) (j : Int) : Report :=
  let generated := SEAElkiesRelationWork.compute csharp p ell integerRelation verification route
  match generated.relation with
  | none => ⟨none,generated.work+2⟩
  | some relation =>
      let specialized := SEAElkiesSpecializeWork.compute csharp p j relation
      match specialized.values with
      | none => ⟨none,generated.work+specialized.work+3⟩
      | some coefficients => ⟨some ⟨relation,coefficients⟩,generated.work+specialized.work+5⟩

def expected (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (integerRelation : Bool) (verification : Nat) (route : Route) (j : Int) : Value :=
  let relation := SEAElkiesRelationWork.relation csharp p ell integerRelation verification route
  ⟨relation,SEAEtaHostSpecialize.specializeRows p j relation.coefficients⟩

def budget (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (integerRelation : Bool) (verification : Nat) (route : Route) (jBits : Nat) : Nat :=
  SEAElkiesRelationWork.budget csharp p ell integerRelation verification route+
    SEAElkiesSpecializeWork.budget csharp p (ell+2) (SEAElkiesRelationWork.width ell)
      (SEAElkiesRelationWork.coefficientBits csharp p ell integerRelation verification) jBits p.size+5

theorem generated_metadata_bound (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (integerRelation : Bool) (verification : Nat) (route : Route) :
    ∀ q,(SEAElkiesRelationWork.relation csharp p ell integerRelation verification route).modulus=some q → q.size ≤ p.size := by
  intro q mode
  rw [(SEAElkiesRelationWork.metadata csharp p ell integerRelation verification route).2.2.2.1] at mode
  cases integerRelation
  · have equal : p=q := Option.some.inj mode
    subst q
    exact Nat.le_refl _
  · cases mode

theorem generated_header_accepted (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (integerRelation : Bool) (verification : Nat) (route : Route) :
    (SEAElkiesSpecializeHeader.compute p
      (SEAElkiesRelationWork.relation csharp p ell integerRelation verification route).modulus).accepted=true := by
  rw [(SEAElkiesRelationWork.metadata csharp p ell integerRelation verification route).2.2.2.1]
  exact SEAElkiesSpecializeHeader.generated_accepted p (Fact.out : Nat.Prime p).two_le integerRelation

theorem generated_specializer_returns (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (integerRelation : Bool) (verification : Nat) (route : Route) (j : Int) :
    (SEAElkiesSpecializeWork.compute csharp p j
      (SEAElkiesRelationWork.relation csharp p ell integerRelation verification route)).values=
      some (expected csharp p ell integerRelation verification route j).coefficients := by
  rw [SEAElkiesSpecializeWork.accepted_result csharp p j _
    (generated_header_accepted csharp p ell integerRelation verification route)]
  exact congrArg some (SEAElkiesSpecializeRowsWork.values_exact
    (SEAElkiesSpecializeWork.targetContext csharp p) p rfl j _)

theorem compute_returns (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (strict : ell < p) (integerRelation : Bool) (verification : Nat) (route : Route) (j : Int) :
    (compute csharp p ell integerRelation verification route j).value=
      some (expected csharp p ell integerRelation verification route j) := by
  have generated := (SEAElkiesRelationWork.compute_returns csharp p ell three strict integerRelation verification route).1
  have specialized := generated_specializer_returns csharp p ell integerRelation verification route j
  simp only [compute,generated,specialized,expected]

theorem complete_cost (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (strict : ell < p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (j : Int) (jBits : Nat) (jBound : j.natAbs.size ≤ jBits) :
    (compute csharp p ell integerRelation verification route j).work ≤
      budget csharp p ell integerRelation verification route jBits := by
  have generated := (SEAElkiesRelationWork.compute_returns csharp p ell three strict integerRelation verification route).1
  have generationCost := SEAElkiesRelationWork.complete_cost csharp p ell three integerRelation verification route
  have specializationCost := SEAElkiesSpecializeWork.complete_cost csharp p (ell+2) (SEAElkiesRelationWork.width ell)
    (SEAElkiesRelationWork.coefficientBits csharp p ell integerRelation verification) jBits p.size j jBound
    (SEAElkiesRelationWork.relation csharp p ell integerRelation verification route)
    (generated_metadata_bound csharp p ell integerRelation verification route)
    (SEAElkiesRelationWork.coefficient_bounds csharp p ell three strict integerRelation verification route)
    (SEAElkiesRelationWork.row_count csharp p ell three strict integerRelation verification route).le
  unfold compute
  dsimp only
  rw [generated]
  dsimp only
  cases found : (SEAElkiesSpecializeWork.compute csharp p j
      (SEAElkiesRelationWork.relation csharp p ell integerRelation verification route)).values with
  | none => dsimp only; unfold budget; omega
  | some coefficients => dsimp only; unfold budget; omega

theorem returned_exact (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (strict : ell < p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (j : Int) (value : Value) (returned : (compute csharp p ell integerRelation verification route j).value=some value) :
    value=expected csharp p ell integerRelation verification route j :=
  (Option.some.inj ((compute_returns csharp p ell three strict integerRelation verification route j).symm.trans returned)).symm

theorem returned_bounds (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (strict : ell < p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (j : Int) (value : Value) (returned : (compute csharp p ell integerRelation verification route j).value=some value) :
    value.coefficients.length=ell+2 ∧ Bounded value.coefficients p.size := by
  rw [returned_exact csharp p ell three strict integerRelation verification route j value returned]
  have specialized := generated_specializer_returns csharp p ell integerRelation verification route j
  have length := SEAElkiesSpecializeWork.returned_length csharp p j _ _ specialized
  have bits := SEAElkiesSpecializeWork.returned_bits csharp p j _ _ specialized
  exact ⟨length.trans (SEAElkiesRelationWork.row_count csharp p ell three strict integerRelation verification route),bits⟩

end Cryptopals.SEAElkiesGeneratedSpecializationWork
