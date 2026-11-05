import SEAElkiesParentLoopWork
import SEAAtkinParentProgram
import SEAElkiesParentBoundaryWork
import SEAControllerFallback

set_option autoImplicit false
set_option Elab.async false

/-! The actual paid fast-observation schedule. Elkies success stops;
ordinary/boundary checks and Atkin are reached only after Elkies defers.
The source's verified mode catches represented arithmetic/argument errors
and defers to exact Schoof, while unchecked mode propagates them. Nat-to-Int
candidate conversion below is a mathematical representation erasure: the
hosts reuse the returned tuple/array, rather than traversing it again. -/
namespace Cryptopals.SEAObservationFastProgram

open SEAEtaNewtonLayout

inductive Value where
  | elkies (value : SEAElkiesParentLoopWork.Value)
  | atkin (value : SEAAtkinParentProgram.Restriction)

def observation (ell : Nat) : Value → SEAControllerFallback.Observation
  | .elkies value => ⟨ell, [value.trace]⟩
  | .atkin value => ⟨ell, value.traces.map (fun (t : Nat) => (t : Int))⟩

structure Report where
  result : Option (Option Value)
  work : Nat

def caught (verifyObservations : Bool) (result : Option (Option Value)) : Option (Option Value) :=
  match result with
  | none => if verifyObservations then some none else none
  | some value => some value

def atkinResult : Option (Option SEAAtkinParentProgram.Restriction) → Option (Option Value)
  | none => none
  | some none => some none
  | some (some value) => some (some (.atkin value))

noncomputable def compute (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route)
    (verifyObservations ordinary : Bool) : Report :=
  let first := SEAElkiesParentLoopWork.compute csharp p ell a b integerRelation verification route
  match first.result with
  | none => ⟨caught verifyObservations none, first.work + 2⟩
  | some (some value) => ⟨some (some (.elkies value)), first.work + 3⟩
  | some none =>
      if ordinary then
        let boundary := SEAElkiesParentBoundaryWork.compute csharp p ell
        if boundary.accepted then
          let second := SEAAtkinParentProgram.compute csharp p ell a b integerRelation verification route
          ⟨caught verifyObservations (atkinResult second.result),
            first.work + boundary.work + second.work + 6⟩
        else ⟨some none, first.work + boundary.work + 4⟩
      else ⟨some none, first.work + 3⟩

attribute [local irreducible] SEAElkiesParentLoopWork.compute SEAAtkinParentProgram.compute
  SEAElkiesParentBoundaryWork.compute

theorem elkies_success_stops (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route)
    (verifyObservations ordinary : Bool) (value : SEAElkiesParentLoopWork.Value)
    (returned : (SEAElkiesParentLoopWork.compute csharp p ell a b integerRelation verification route).result =
      some (some value)) :
    compute csharp p ell a b integerRelation verification route verifyObservations ordinary =
      ⟨some (some (.elkies value)),
        (SEAElkiesParentLoopWork.compute csharp p ell a b integerRelation verification route).work + 3⟩ := by
  simp only [compute, returned]

theorem nonordinary_deferral (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (verifyObservations : Bool)
    (deferred : (SEAElkiesParentLoopWork.compute csharp p ell a b integerRelation verification route).result =
      some none) :
    compute csharp p ell a b integerRelation verification route verifyObservations false =
      ⟨some none, (SEAElkiesParentLoopWork.compute csharp p ell a b integerRelation verification route).work + 3⟩ := by
  simp only [compute, deferred, Bool.false_eq_true, ite_false]

theorem boundary_deferral (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (verifyObservations : Bool)
    (deferred : (SEAElkiesParentLoopWork.compute csharp p ell a b integerRelation verification route).result =
      some none) (rejected : (SEAElkiesParentBoundaryWork.compute csharp p ell).accepted = false) :
    compute csharp p ell a b integerRelation verification route verifyObservations true =
      ⟨some none, (SEAElkiesParentLoopWork.compute csharp p ell a b integerRelation verification route).work +
        (SEAElkiesParentBoundaryWork.compute csharp p ell).work + 4⟩ := by
  simp only [compute, deferred, ite_true, rejected, Bool.false_eq_true, ite_false]

theorem caught_accepts (verifyObservations : Bool) (result : Option (Option Value)) (value : Value) :
    caught verifyObservations result = some (some value) ↔ result = some (some value) := by
  cases result with
  | none => cases verifyObservations <;> simp [caught]
  | some result => simp [caught]

theorem atkin_result_accepts (result : Option (Option SEAAtkinParentProgram.Restriction))
    (value : SEAAtkinParentProgram.Restriction) :
    atkinResult result = some (some (.atkin value)) ↔ result = some (some value) := by
  cases result with
  | none => simp [atkinResult]
  | some result => cases result <;> simp [atkinResult]

theorem returned_elkies_source (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route)
    (verifyObservations ordinary : Bool) (value : SEAElkiesParentLoopWork.Value)
    (returned : (compute csharp p ell a b integerRelation verification route verifyObservations ordinary).result =
      some (some (.elkies value))) :
    (SEAElkiesParentLoopWork.compute csharp p ell a b integerRelation verification route).result =
      some (some value) := by
  unfold compute at returned
  dsimp only at returned
  split at returned
  · cases verifyObservations <;> simp [caught] at returned
  · rename_i other found
    have same : other = value := Value.elkies.inj (Option.some.inj (Option.some.inj returned))
    simpa only [same] using found
  · split at returned
    · split at returned
      · have source := (caught_accepts _ _ _).mp returned
        cases second : (SEAAtkinParentProgram.compute csharp p ell a b integerRelation verification route).result with
        | none => simp [second, atkinResult] at source
        | some result => cases result <;> simp [second, atkinResult] at source
      · cases returned
    · cases returned

theorem returned_atkin_source (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route)
    (verifyObservations ordinary : Bool) (value : SEAAtkinParentProgram.Restriction)
    (returned : (compute csharp p ell a b integerRelation verification route verifyObservations ordinary).result =
      some (some (.atkin value))) :
    (SEAElkiesParentLoopWork.compute csharp p ell a b integerRelation verification route).result = some none ∧
      ordinary = true ∧ (SEAElkiesParentBoundaryWork.compute csharp p ell).accepted = true ∧
      (SEAAtkinParentProgram.compute csharp p ell a b integerRelation verification route).result =
        some (some value) := by
  unfold compute at returned
  dsimp only at returned
  split at returned
  · cases verifyObservations <;> simp [caught] at returned
  · cases returned
  · rename_i deferred
    split at returned
    · rename_i ordinaryPresent
      split at returned
      · rename_i boundary
        exact ⟨deferred, ordinaryPresent, boundary,
          (atkin_result_accepts _ _).mp ((caught_accepts _ _ _).mp returned)⟩
      · cases returned
    · cases returned

theorem verified_never_propagates (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (ordinary : Bool) :
    (compute csharp p ell a b integerRelation verification route true ordinary).result ≠ none := by
  unfold compute
  dsimp only
  split
  · simp [caught]
  · simp
  · split
    · split
      · cases second : (SEAAtkinParentProgram.compute csharp p ell a b integerRelation verification route).result with
        | none => simp [atkinResult, caught]
        | some result => cases result <;> simp [atkinResult, caught]
      · simp
    · simp

end Cryptopals.SEAObservationFastProgram
