import SEAObservationFastProgram
import SEAAtkinParentWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete original-input price for the actual fast-observation prefix.
Both closed parent budgets include their internal failed attempts, caches
and terminal work. No successful observation, ordinary curve, cheap caller
or successful coefficient-generation transcript is a price premise. -/
namespace Cryptopals.SEAObservationFastWork

open SEAObservationFastProgram SEAEtaNewtonLayout

attribute [local irreducible] SEAElkiesParentLoopWork.compute SEAElkiesParentLoopWork.budget
  SEAAtkinParentProgram.compute SEAAtkinParentProgram.budget
  SEAElkiesParentBoundaryWork.compute SEAElkiesParentBoundaryWork.budget

noncomputable def budget (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) : Nat :=
  SEAElkiesParentLoopWork.budget csharp p ell a b integerRelation verification route +
    SEAElkiesParentBoundaryWork.budget p ell +
    SEAAtkinParentProgram.budget csharp p ell a b integerRelation verification route + 6

theorem complete_cost (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route)
    (verifyObservations ordinary : Bool) :
    (compute csharp p ell a b integerRelation verification route verifyObservations ordinary).work ≤
      budget csharp p ell a b integerRelation verification route := by
  have first := SEAElkiesParentLoopWork.complete_cost csharp p ell a b integerRelation verification route
  have boundary := SEAElkiesParentBoundaryWork.complete_cost csharp p ell
  have second := SEAAtkinParentWork.complete_cost csharp p ell a b integerRelation verification route
  unfold compute
  dsimp only
  split
  · dsimp only; unfold budget; omega
  · dsimp only; unfold budget; omega
  · split
    · split <;> dsimp only <;> unfold budget <;> omega
    · dsimp only; unfold budget; omega

theorem elkies_prefix_paid (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route)
    (verifyObservations ordinary : Bool) :
    (SEAElkiesParentLoopWork.compute csharp p ell a b integerRelation verification route).work ≤
      (compute csharp p ell a b integerRelation verification route verifyObservations ordinary).work := by
  unfold compute
  dsimp only
  split
  · dsimp only; omega
  · dsimp only; omega
  · split
    · split <;> dsimp only <;> omega
    · dsimp only; omega

theorem exception_preserves_elkies_prefix (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route)
    (verifyObservations ordinary : Bool)
    (failed : (SEAElkiesParentLoopWork.compute csharp p ell a b integerRelation verification route).result = none) :
    compute csharp p ell a b integerRelation verification route verifyObservations ordinary =
      ⟨caught verifyObservations none,
        (SEAElkiesParentLoopWork.compute csharp p ell a b integerRelation verification route).work + 2⟩ := by
  simp only [compute, failed]

theorem atkin_attempt_paid_prefix (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (verifyObservations : Bool)
    (deferred : (SEAElkiesParentLoopWork.compute csharp p ell a b integerRelation verification route).result =
      some none) (boundary : (SEAElkiesParentBoundaryWork.compute csharp p ell).accepted = true) :
    (compute csharp p ell a b integerRelation verification route verifyObservations true).work =
      (SEAElkiesParentLoopWork.compute csharp p ell a b integerRelation verification route).work +
        (SEAElkiesParentBoundaryWork.compute csharp p ell).work +
        (SEAAtkinParentProgram.compute csharp p ell a b integerRelation verification route).work + 6 := by
  simp only [compute, deferred, boundary, ite_true]

theorem catch_policy_preserves_work (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (ordinary : Bool) :
    (compute csharp p ell a b integerRelation verification route false ordinary).work =
      (compute csharp p ell a b integerRelation verification route true ordinary).work := by
  unfold compute
  dsimp only
  split
  · rfl
  · rfl
  · split
    · split <;> rfl
    · rfl

end Cryptopals.SEAObservationFastWork
