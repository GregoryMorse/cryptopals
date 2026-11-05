import SEAElkiesParentPreludeWork
import SEAElkiesGeneratedSpecializationWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete parent prefix through generated relation specialization.
Original curve inputs supply every reached prime, height and precision
condition. Argument failure, ordinary deferral and a ready fiber remain
distinct; each source call, including repeated generator validation, is
computed and charged once. Root power/gcd and extraction follow later. -/
namespace Cryptopals.SEAElkiesRelationPrefixWork

open SEAEtaNewtonLayout

structure Value where
  j : Int
  specialized : SEAElkiesGeneratedSpecializationWork.Value

structure Report where
  result : Option (Option Value)
  work : Nat

def compute (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) : Report :=
  let before := SEAElkiesParentPreludeWork.compute csharp p ell a b
  match before.result with
  | none => ⟨none,before.work+1⟩
  | some none => ⟨some none,before.work+2⟩
  | some (some j) =>
      let made := SEAElkiesGeneratedSpecializationWork.compute csharp p ell integerRelation verification route j
      match made.value with
      | none => ⟨some none,before.work+made.work+3⟩
      | some value => ⟨some (some ⟨j,value⟩),before.work+made.work+4⟩

def budget (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) : Nat :=
  SEAElkiesParentPreludeWork.budget p ell a b+
    SEAElkiesGeneratedSpecializationWork.budget csharp p ell integerRelation verification route p.size+4

attribute [local irreducible] SEAElkiesParentPreludeWork.compute
  SEAElkiesGeneratedSpecializationWork.compute

theorem reached_domain (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b j : Int)
    (returned : (SEAElkiesParentPreludeWork.compute csharp p ell a b).result=some (some j)) :
    3 ≤ ell ∧ ell.Prime ∧ ell < p ∧ j.natAbs.size ≤ p.size := by
  have inputs := SEAElkiesParentPreludeWork.returned_inputs csharp p ell a b j returned
  have header := (SEAMembershipHeaderWork.accepted_iff csharp p ell).mp inputs.1
  have strict := SEAElkiesParentBoundaryWork.kernel_characteristic_domain csharp p ell inputs.2.2.1
  have canonical := SEAElkiesParentJInverseWork.returned_canonical csharp p a
    (SEAElkiesParentPreludeWork.denominator csharp p a b) j inputs.2.2.2.1
  exact ⟨header.2.1,header.2.2.1,strict,SchoofCrtStepWork.canonical_bits j p p.size canonical.2 (Nat.le_refl _)⟩

theorem complete_cost (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) :
    (compute csharp p ell a b integerRelation verification route).work ≤
      budget csharp p ell a b integerRelation verification route := by
  have beforeCost := SEAElkiesParentPreludeWork.complete_cost csharp p ell a b
  unfold compute
  dsimp only
  cases before : (SEAElkiesParentPreludeWork.compute csharp p ell a b).result with
  | none => dsimp only; unfold budget; omega
  | some prior =>
      cases prior with
      | none => dsimp only; unfold budget; omega
      | some j =>
          have domain := reached_domain csharp p ell a b j before
          have : Fact (Nat.Prime ell) := ⟨domain.2.1⟩
          have madeCost := SEAElkiesGeneratedSpecializationWork.complete_cost csharp p ell domain.1 domain.2.2.1
            integerRelation verification route j p.size domain.2.2.2
          dsimp only
          cases found : (SEAElkiesGeneratedSpecializationWork.compute csharp p ell integerRelation verification route j).value with
          | none => dsimp only; unfold budget; omega
          | some value => dsimp only; unfold budget; omega

theorem argument_failure_prefix (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route)
    (failed : (SEAElkiesParentPreludeWork.compute csharp p ell a b).result=none) :
    compute csharp p ell a b integerRelation verification route=
      ⟨none,(SEAElkiesParentPreludeWork.compute csharp p ell a b).work+1⟩ := by
  simp only [compute,failed]

theorem ordinary_deferral_prefix (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route)
    (deferred : (SEAElkiesParentPreludeWork.compute csharp p ell a b).result=some none) :
    compute csharp p ell a b integerRelation verification route=
      ⟨some none,(SEAElkiesParentPreludeWork.compute csharp p ell a b).work+2⟩ := by
  simp only [compute,deferred]

theorem ready_returns (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b j : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route)
    (ready : (SEAElkiesParentPreludeWork.compute csharp p ell a b).result=some (some j)) :
    (compute csharp p ell a b integerRelation verification route).result=
      some (some ⟨j,SEAElkiesGeneratedSpecializationWork.expected csharp p ell integerRelation verification route j⟩) := by
  have domain := reached_domain csharp p ell a b j ready
  have : Fact (Nat.Prime ell) := ⟨domain.2.1⟩
  have generated := SEAElkiesGeneratedSpecializationWork.compute_returns csharp p ell domain.1 domain.2.2.1
    integerRelation verification route j
  simp only [compute,ready,generated]

theorem returned_inputs (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    (SEAElkiesParentPreludeWork.compute csharp p ell a b).result=some (some value.j) ∧
      (SEAElkiesGeneratedSpecializationWork.compute csharp p ell integerRelation verification route value.j).value=some value.specialized := by
  unfold compute at returned
  dsimp only at returned
  cases before : (SEAElkiesParentPreludeWork.compute csharp p ell a b).result with
  | none => rw [before] at returned; cases returned
  | some prior =>
      cases prior with
      | none => rw [before] at returned; cases returned
      | some j =>
          rw [before] at returned
          dsimp only at returned
          cases generated : (SEAElkiesGeneratedSpecializationWork.compute csharp p ell integerRelation verification route j).value with
          | none => rw [generated] at returned; cases returned
          | some result =>
              rw [generated] at returned
              dsimp only at returned
              have equal := Option.some.inj (Option.some.inj returned)
              subst value
              exact ⟨rfl,generated⟩

end Cryptopals.SEAElkiesRelationPrefixWork
