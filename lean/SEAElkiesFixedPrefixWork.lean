import SEAElkiesRelationPrefixMeaning
import SEAElkiesFixedRootWork

set_option autoImplicit false
set_option Elab.async false

/-! Whole parent prefix through the complete fixed-root gcd. The array
certificate is built from the executed relation/specialization return;
the principal cost theorem takes original curve inputs only. Argument
failure, ordinary deferral and readiness are preserved exactly. -/
namespace Cryptopals.SEAElkiesFixedPrefixWork

open SEAEtaNewtonLayout SEAElkiesFixedInput

def inputFromReturn (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : SEAElkiesRelationPrefixWork.Value)
    (returned : (SEAElkiesRelationPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    Input p ell := by
  refine ⟨value.specialized.coefficients,
    (SEAElkiesRelationPrefixMeaning.returned_shape csharp p ell a b integerRelation verification route value returned).1,
    SEAElkiesRelationPrefixMeaning.returned_canonical csharp p ell a b integerRelation verification route value returned,?_⟩
  have inputs := SEAElkiesRelationPrefixWork.returned_inputs csharp p ell a b integerRelation verification route value returned
  have domain := SEAElkiesRelationPrefixWork.reached_domain csharp p ell a b value.j inputs.1
  have : Fact (Nat.Prime ell) := ⟨domain.2.1⟩
  have actual := SEAElkiesGeneratedSpecializationWork.returned_exact csharp p ell domain.1 domain.2.2.1
    integerRelation verification route value.j value.specialized inputs.2
  rw [actual]
  exact SEAElkiesSpecializationMeaning.top_integer_coefficient csharp p ell domain.1 domain.2.2.1
    integerRelation verification route value.j

structure Value where
  source : SEAElkiesRelationPrefixWork.Value
  fixed : List Int

structure Report where
  result : Option (Option Value)
  work : Nat

noncomputable def compute (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) : Report :=
  let before := SEAElkiesRelationPrefixWork.compute csharp p ell a b integerRelation verification route
  match returned : before.result with
  | none => ⟨none,before.work+1⟩
  | some none => ⟨some none,before.work+2⟩
  | some (some value) =>
      let input := inputFromReturn csharp p ell a b integerRelation verification route value returned
      let fixed := SEAElkiesFixedRootWork.compute csharp p ell input
      ⟨some (some ⟨value,fixed.value⟩),before.work+fixed.work+4⟩

def budget (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) : Nat :=
  SEAElkiesRelationPrefixWork.budget csharp p ell a b integerRelation verification route+SEAElkiesFixedRootWork.budget p ell+4

attribute [local irreducible] SEAElkiesRelationPrefixWork.compute SEAElkiesFixedRootWork.compute

theorem complete_cost (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) :
    (compute csharp p ell a b integerRelation verification route).work ≤ budget csharp p ell a b integerRelation verification route := by
  have beforeCost := SEAElkiesRelationPrefixWork.complete_cost csharp p ell a b integerRelation verification route
  unfold compute
  dsimp only
  split
  · dsimp only; unfold budget; omega
  · dsimp only; unfold budget; omega
  · rename_i value before
    let input := inputFromReturn csharp p ell a b integerRelation verification route value before
    have fixedCost := SEAElkiesFixedRootWork.complete_cost csharp p ell input
    dsimp only
    change (SEAElkiesRelationPrefixWork.compute csharp p ell a b integerRelation verification route).work+
      (SEAElkiesFixedRootWork.compute csharp p ell input).work+4 ≤ _
    unfold budget
    omega

theorem erases_to_source (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) :
    (compute csharp p ell a b integerRelation verification route).result.map (Option.map Value.source)=
      (SEAElkiesRelationPrefixWork.compute csharp p ell a b integerRelation verification route).result := by
  unfold compute
  dsimp only
  split <;> (dsimp only [Option.map_some,Option.map_none]; symm; assumption)

theorem ready_result (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : SEAElkiesRelationPrefixWork.Value)
    (before : (SEAElkiesRelationPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    (compute csharp p ell a b integerRelation verification route).result=some (some ⟨value,
      (SEAElkiesFixedRootWork.compute csharp p ell (inputFromReturn csharp p ell a b integerRelation verification route value before)).value⟩) := by
  unfold compute
  dsimp only
  split
  · rename_i failed
    rw [before] at failed
    cases failed
  · rename_i deferred
    rw [before] at deferred
    cases deferred
  · rename_i actual actualReturned
    have equal := Option.some.inj (Option.some.inj (actualReturned.symm.trans before))
    subst actual
    rfl

theorem returned_source (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    (SEAElkiesRelationPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value.source) := by
  have erased := erases_to_source csharp p ell a b integerRelation verification route
  simp only [returned,Option.map_some] at erased
  exact erased.symm

theorem returned_fixed (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    value.fixed=(SEAElkiesFixedRootWork.compute csharp p ell (inputFromReturn csharp p ell a b integerRelation verification route value.source
      (returned_source csharp p ell a b integerRelation verification route value returned))).value := by
  have before := returned_source csharp p ell a b integerRelation verification route value returned
  have ready := ready_result csharp p ell a b integerRelation verification route value.source before
  have equal := Option.some.inj (Option.some.inj (ready.symm.trans returned))
  exact (congrArg Value.fixed equal).symm

theorem input_polynomial (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : SEAElkiesRelationPrefixWork.Value)
    (returned : (SEAElkiesRelationPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    polynomial p ell (inputFromReturn csharp p ell a b integerRelation verification route value returned)=
      SEAEtaUniversalNewton59.fiber ell verification (value.j : ZMod p) :=
  SEAElkiesRelationPrefixMeaning.returned_fiber csharp p ell a b integerRelation verification route value returned

end Cryptopals.SEAElkiesFixedPrefixWork
