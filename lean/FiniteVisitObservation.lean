import FiniteVisitAssignment

set_option autoImplicit false
set_option Elab.async false

/-! Replacing finite indexed values by observationally equivalent values
preserves the observation at every index, including those not visited. -/
namespace Cryptopals.FiniteVisitObservation

open Cryptopals.FiniteVisitAssignment

theorem assigned_observation_eq {α β : Type*}
    (fallback : Nat → α) (observe : α → β)
    {visits : List Nat} {values : List α}
    (compatible : List.Forall₂
      (fun index value => observe value = observe (fallback index))
      visits values) (index : Nat) :
    observe (assign fallback visits values index) =
      observe (fallback index) := by
  induction compatible with
  | nil => simp [assign]
  | @cons visit value visits values pair rest ih =>
      by_cases same : index = visit
      · subst index
        simpa [assign] using pair
      · simpa [assign, same] using ih

end Cryptopals.FiniteVisitObservation
