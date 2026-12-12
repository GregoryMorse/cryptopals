import Fault66CausalPointTableBridge
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false

/-! The concrete online controller never revisits a reserved table slot.
    This applies to every table transcript, not merely one precomputed run. -/
namespace Cryptopals.Fault66CausalControllerFreshness

open Cryptopals.Fault66CausalPointController
open Cryptopals.Fault66CausalTableController
open Cryptopals.Fault66FirstMissingActual
open Cryptopals.Fault66CausalPointTableBridge
open Cryptopals.FiniteAdaptiveStreamReplay
open Cryptopals.FiniteVisitAssignment

private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)

def ordinal (state : State) : Nat := state.1 * attempts + state.2

theorem ordinal_advance_strict {G : Type*}
    (target : Nat → G → Option Bool) (observe : Nat → G → Bool)
    (state : State) (point : G) (live : active state = true) :
    ordinal state < ordinal (advance target observe state point) := by
  have bounds : state.1 < 123 ∧ state.2 < attempts := by
    simpa only [active, Bool.and_eq_true, decide_eq_true_eq] using live
  cases classified : target state.1 point with
  | none =>
      simp [ordinal, advance, live, classified]
  | some bit =>
      cases accepted : observe state.1 point with
      | false => simp [ordinal, advance, live, classified, accepted]
      | true =>
          simp only [ordinal, advance, live, classified, accepted,
            ↓reduceIte]
          unfold attempts Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage at *
          omega

theorem chosen_slot_eq_ordinal {G : Type*}
    (target : Nat → G → Option Bool) (observe : Nat → G → Bool)
    (history : List G) (slot : Nat)
    (chosen : nextSlot target observe history = some slot) :
    active (stateAfter target observe history) = true ∧
      slot = ordinal (stateAfter target observe history) := by
  dsimp [nextSlot] at chosen
  split_ifs at chosen with live
  · exact ⟨live, by cases chosen; rfl⟩

theorem visits_lower_bound {G : Type*}
    (target : Nat → G → Option Bool) (observe : Nat → G → Bool)
    (history values : List G) (slot : Nat)
    (visited : slot ∈ visitsFromValues (nextSlot target observe)
      history values) :
    ordinal (stateAfter target observe history) ≤ slot := by
  induction values generalizing history with
  | nil => simp [visitsFromValues] at visited
  | cons point rest ih =>
      cases chosen : nextSlot target observe history with
      | none => simp [visitsFromValues, chosen] at visited
      | some head =>
          have info := chosen_slot_eq_ordinal target observe history head chosen
          simp only [visitsFromValues, chosen, List.mem_cons] at visited
          rcases visited with atHead | inTail
          · omega
          · have step := ordinal_advance_strict target observe
              (stateAfter target observe history) point info.1
            have later := ih (history ++ [point]) inTail
            rw [state_after_append] at later
            omega

theorem visits_nodup {G : Type*}
    (target : Nat → G → Option Bool) (observe : Nat → G → Bool)
    (history values : List G) :
    (visitsFromValues (nextSlot target observe) history values).Nodup := by
  induction values generalizing history with
  | nil => simp [visitsFromValues]
  | cons point rest ih =>
      cases chosen : nextSlot target observe history with
      | none => simp [visitsFromValues, chosen]
      | some head =>
          have info := chosen_slot_eq_ordinal target observe history head chosen
          have headFresh : head ∉ visitsFromValues
              (nextSlot target observe) (history ++ [point]) rest := by
            intro repeated
            have lower := visits_lower_bound target observe
              (history ++ [point]) rest head repeated
            rw [state_after_append] at lower
            have step := ordinal_advance_strict target observe
              (stateAfter target observe history) point info.1
            omega
          simpa only [visitsFromValues, chosen, List.nodup_cons] using
            And.intro headFresh (ih (history ++ [point]))

theorem visits_in_allocated_range
    (world : World) (full : List Bool)
    (history values : List RawTable) :
    ∀ slot ∈ visitsFromValues (nextTableSlot world full) history values,
      slot < requests := by
  induction values generalizing history with
  | nil => simp [visitsFromValues]
  | cons table rest ih =>
      cases chosen : nextTableSlot world full history with
      | none => simp [visitsFromValues, chosen]
      | some head =>
          simp only [visitsFromValues, chosen, List.mem_cons]
          intro slot member
          rcases member with headEq | later
          · subst slot
            exact next_table_slot_is_reserved world full history head chosen
          · exact ih (history ++ [table]) slot later

theorem arbitrary_tables_admit_causal_indexed_replay
    (world : World) (full : List Bool)
    (fallback : Nat → RawTable) (values : List RawTable) :
    ∃ assigned : Fin requests → RawTable,
      visitsFromOracle (nextTableSlot world full)
          (atFin assigned fallback) [] values.length =
        visitsFromValues (nextTableSlot world full) [] values ∧
      (visitsFromValues (nextTableSlot world full) [] values).map
          (atFin assigned fallback) =
        values.take (visitsFromValues
          (nextTableSlot world full) [] values).length ∧
      ∀ slot : Fin requests,
        slot.val ∉ visitsFromValues (nextTableSlot world full) [] values →
          assigned slot = fallback slot.val := by
  have distinct : (visitsFromValues (nextTableSlot world full) [] values).Nodup := by
    rw [visits_from_tables_eq_points]
    exact visits_nodup (actualTarget world full) (actualObserve world full)
      [] (values.map sampledPoint)
  exact sequential_values_admit_finite_indexed_replay
    (nextTableSlot world full) fallback [] values distinct
    (visits_in_allocated_range world full [] values)

end Cryptopals.Fault66CausalControllerFreshness
