import SEAAtkinParentGeneratedWork
import SEAAtkinWholeScaleWork
import SEAAtkinDegreeShapeWork
import SEAElkiesPartialLayout

set_option autoImplicit false
set_option Elab.async false

/-! Provenance and original envelopes for the all-roots call. The parent
constructs this record from its actual returned generator, without doing
another generation. Raw canonical-curve constants stay unreduced until
their actual quotient embeddings. -/
namespace Cryptopals.SEAAtkinWholeInput

open SEAEtaNewtonLayout SchoofCrtStepWork

structure Input (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (integerRelation : Bool) (verification : Nat) (route : Route) where
  relation : SEAEtaGeneratorWork.Relation
  actual : relation=SEAElkiesRelationWork.relation host p ell integerRelation verification route

def fromGenerated (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (integerRelation : Bool) (verification : Nat) (route : Route) (j : Int)
    (value : SEAElkiesGeneratedSpecializationWork.Value)
    (returned : (SEAElkiesGeneratedSpecializationWork.compute host p ell integerRelation verification route j).value=some value) :
    Input host p ell integerRelation verification route :=
  ⟨value.relation,SEAAtkinParentRelationDomain.returned_exact host p ell three integerRelation verification route value.relation
    (SEAAtkinParentGeneratedWork.returned_details host p ell integerRelation verification route j value returned).1⟩

theorem metadata (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (integerRelation : Bool) (verification : Nat) (route : Route) (input : Input host p ell integerRelation verification route) :
    input.relation.ell=ell ∧ input.relation.s=SEAEtaParameters.sourceS ell ∧
      input.relation.modulus=(if integerRelation then none else some p) := by
  rw [input.actual]
  have fields := SEAElkiesRelationWork.metadata host p ell integerRelation verification route
  exact ⟨fields.1,fields.2.1,fields.2.2.2.1⟩

theorem coefficient_bounds (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (strict : ell<p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input host p ell integerRelation verification route) :
    SEAElkiesPartialLayout.InputBounded input.relation.coefficients (SEAElkiesRelationWork.width ell)
      (SEAElkiesRelationWork.coefficientBits host p ell integerRelation verification) := by
  rw [input.actual]
  exact SEAElkiesRelationWork.coefficient_bounds host p ell three strict integerRelation verification route

theorem rows (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (strict : ell<p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input host p ell integerRelation verification route) : input.relation.coefficients.length=ell+2 := by
  rw [input.actual]
  exact SEAElkiesRelationWork.row_count host p ell three strict integerRelation verification route

def constantCost (scale : Int) : Nat := charge (-3) scale+charge (-2) scale+8
def constantBudget (p : Nat) : Nat := 2*(2*(p.size+3)+1)^2+8

theorem raw_constants (p : Nat) (scale : Int) (canonical : 0≤scale ∧ scale<p) :
    (-3*scale).natAbs.size≤p.size+3 ∧ (-2*scale).natAbs.size≤p.size+3 ∧ constantCost scale≤constantBudget p := by
  have bits := SchoofCrtStepWork.canonical_bits scale p p.size canonical (Nat.le_refl _)
  have a := signed_product_bits (-3) scale 2 p.size (by decide) bits
  have b := signed_product_bits (-2) scale 2 p.size (by decide) bits
  have hb : scale.natAbs.size≤p.size+3 := by omega
  have first := charge_bound (-3) scale (p.size+3) (by change 2≤p.size+3; omega) hb
  have second := charge_bound (-2) scale (p.size+3) (by change 2≤p.size+3; omega) hb
  unfold constantCost constantBudget
  exact ⟨by omega,by omega,by omega⟩

end Cryptopals.SEAAtkinWholeInput
