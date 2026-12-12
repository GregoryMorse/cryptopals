import FiniteVisitAssignment

set_option autoImplicit false
set_option Elab.async false

/-! A causal adaptive controller selects its next slot from the outputs it
    has already seen. A sequential list of outputs can be installed at the
    distinct slots that controller visits; replay through the installed
    indexed source follows exactly the same schedule. -/
namespace Cryptopals.FiniteAdaptiveStreamReplay

open Cryptopals.FiniteVisitAssignment

def visitsFromValues {α : Type*} (next : List α → Option Nat)
    (history : List α) : List α → List Nat
  | [] => []
  | value :: rest =>
      match next history with
      | none => []
      | some slot => slot :: visitsFromValues next (history ++ [value]) rest

def visitsFromOracle {α : Type*} (next : List α → Option Nat)
    (oracle : Nat → α) (history : List α) : Nat → List Nat
  | 0 => []
  | fuel + 1 =>
      match next history with
      | none => []
      | some slot => slot ::
          visitsFromOracle next oracle (history ++ [oracle slot]) fuel

theorem visits_from_values_length_le {α : Type*}
    (next : List α → Option Nat) (history values : List α) :
    (visitsFromValues next history values).length ≤ values.length := by
  induction values generalizing history with
  | nil => simp [visitsFromValues]
  | cons value rest ih =>
      cases chosen : next history with
      | none => simp [visitsFromValues, chosen]
      | some slot =>
          simp only [visitsFromValues, chosen, List.length_cons]
          exact Nat.succ_le_succ (ih (history ++ [value]))

theorem replay_of_matching_values {α : Type*}
    (next : List α → Option Nat) (oracle : Nat → α)
    (history values : List α)
    (matching : (visitsFromValues next history values).map oracle =
      values.take (visitsFromValues next history values).length) :
    visitsFromOracle next oracle history values.length =
      visitsFromValues next history values := by
  induction values generalizing history with
  | nil => rfl
  | cons value rest ih =>
      cases chosen : next history with
      | none => simp [visitsFromOracle, visitsFromValues, chosen]
      | some slot =>
          have tailLength := visits_from_values_length_le next
            (history ++ [value]) rest
          have first : oracle slot = value := by
            simpa [visitsFromValues, chosen, List.take_succ_cons] using
              congrArg List.head? matching
          have tailMatches :
              (visitsFromValues next (history ++ [value]) rest).map oracle =
                rest.take
                  (visitsFromValues next (history ++ [value]) rest).length := by
            have mapped := matching
            simp only [visitsFromValues, chosen, List.map_cons,
              List.length_cons, List.take_succ_cons] at mapped
            exact List.cons.inj mapped |>.2
          simpa [visitsFromOracle, visitsFromValues, chosen, first] using
            congrArg (slot :: ·)
              (ih (history ++ [value]) tailMatches)

theorem sequential_values_admit_indexed_replay {α : Type*}
    (next : List α → Option Nat) (fallback : Nat → α)
    (history values : List α)
    (distinct : (visitsFromValues next history values).Nodup) :
    ∃ assigned : Nat → α,
      visitsFromOracle next assigned history values.length =
        visitsFromValues next history values ∧
      (visitsFromValues next history values).map assigned =
        values.take (visitsFromValues next history values).length ∧
      ∀ slot, slot ∉ visitsFromValues next history values →
        assigned slot = fallback slot := by
  let visits := visitsFromValues next history values
  let selected := values.take visits.length
  have selectedLength : visits.length = selected.length := by
    have bound : visits.length ≤ values.length :=
      visits_from_values_length_le next history values
    change visits.length = (values.take visits.length).length
    rw [List.length_take]
    exact (Nat.min_eq_left bound).symm
  let assigned := assign fallback visits selected
  have matched : visits.map assigned = selected :=
    assign_on_visits fallback visits selected distinct selectedLength
  refine ⟨assigned, ?_, matched, ?_⟩
  · exact replay_of_matching_values next assigned history values matched
  · intro slot unused
    exact assign_unvisited fallback visits selected slot unused

theorem sequential_values_admit_finite_indexed_replay
    {α : Type*} {slots : Nat}
    (next : List α → Option Nat) (fallback : Nat → α)
    (history values : List α)
    (distinct : (visitsFromValues next history values).Nodup)
    (within : ∀ slot ∈ visitsFromValues next history values,
      slot < slots) :
    ∃ assigned : Fin slots → α,
      visitsFromOracle next (atFin assigned fallback) history values.length =
        visitsFromValues next history values ∧
      (visitsFromValues next history values).map
        (atFin assigned fallback) =
        values.take (visitsFromValues next history values).length ∧
      ∀ slot : Fin slots,
        slot.val ∉ visitsFromValues next history values →
          assigned slot = fallback slot.val := by
  let visits := visitsFromValues next history values
  let selected := values.take visits.length
  have selectedLength : visits.length = selected.length := by
    have bound : visits.length ≤ values.length :=
      visits_from_values_length_le next history values
    change visits.length = (values.take visits.length).length
    rw [List.length_take]
    exact (Nat.min_eq_left bound).symm
  let assigned : Fin slots → α := assignFin fallback visits selected
  have matched : visits.map (atFin assigned fallback) = selected :=
    assign_fin_on_visits fallback visits selected distinct
      selectedLength within
  refine ⟨assigned, ?_, matched, ?_⟩
  · exact replay_of_matching_values next (atFin assigned fallback)
      history values matched
  · intro slot unused
    exact assign_fin_unvisited fallback visits selected slot unused

end Cryptopals.FiniteAdaptiveStreamReplay
