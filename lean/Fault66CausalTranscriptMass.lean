import Fault66CausalRawRun
import FiniteAdaptiveTranscriptEvent

set_option autoImplicit false
set_option Elab.async false

/-! Specialize the generic finite causal transcript count to the actual
    Challenge 66 table controller. This is the indexed-source side of the
    stopped-word coupling; it does not identify overlapping lookahead windows
    with an independent product source. -/
namespace Cryptopals.Fault66CausalTranscriptMass

open Cryptopals.Fault66CausalRawRun
open Cryptopals.Fault66CausalTableController
open Cryptopals.Fault66CausalControllerFreshness
open Cryptopals.FiniteAdaptiveStreamReplay
open Cryptopals.FiniteAdaptiveTranscriptEvent
open Cryptopals.FiniteVisitAssignment
open Cryptopals.Fault66CausalPointTableBridge
open Cryptopals.Fault66CausalPointController
open Cryptopals.Fault66FirstMissingActual

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

private theorem requests_positive : 0 < requests := by
  unfold requests
  rw [Cryptopals.Fault66AdaptiveHazardBudget.allocated_trials_exact]
  decide

noncomputable def finiteNext (world : World) (full : List Bool)
    (history : List RawTable) : Option (Fin requests) :=
  (nextTableSlot world full history).map
    (fun slot => ⟨slot % requests, Nat.mod_lt slot requests_positive⟩)

theorem finite_requested_slots_val_eq_visits
    (world : World) (full : List Bool)
    (history values : List RawTable) :
    (requestedSlots (finiteNext world full) history values).map Fin.val =
      visitsFromValues (nextTableSlot world full) history values := by
  induction values generalizing history with
  | nil => rfl
  | cons table rest ih =>
      cases chosen : nextTableSlot world full history with
      | none => simp [requestedSlots, visitsFromValues, finiteNext, chosen]
      | some slot =>
          have inRange := next_table_slot_is_reserved world full history
            slot chosen
          simpa [requestedSlots, visitsFromValues, finiteNext, chosen,
            Nat.mod_eq_of_lt inRange, List.map_cons] using
              congrArg (slot :: ·) (ih (history ++ [table]))

theorem finite_requested_slots_full_for_run
    (world : World) (full : List Bool)
    (fuel : Nat) (stream : List Raw) :
    (requestedSlots (finiteNext world full) []
      (run world full fuel [] stream).tables).length =
        (run world full fuel [] stream).tables.length := by
  have mapped := finite_requested_slots_val_eq_visits world full []
    (run world full fuel [] stream).tables
  have sameLength := congrArg List.length mapped
  simp only [List.length_map] at sameLength
  exact sameLength.trans (run_visits_every_table world full fuel [] stream)

theorem finite_requested_slots_nodup
    (world : World) (full : List Bool)
    (history values : List RawTable) :
    (requestedSlots (finiteNext world full) history values).Nodup := by
  have naturalDistinct :
      (visitsFromValues (nextTableSlot world full) history values).Nodup := by
    rw [visits_from_tables_eq_points]
    exact visits_nodup (actualTarget world full) (actualObserve world full)
      (history.map sampledPoint) (values.map sampledPoint)
  have mapped := finite_requested_slots_val_eq_visits world full history values
  have mappedDistinct :
      ((requestedSlots (finiteNext world full) history values).map Fin.val).Nodup := by
    rw [mapped]
    exact naturalDistinct
  exact List.Nodup.of_map Fin.val mappedDistinct

theorem raw_run_transcript_has_indexed_assignment
    (world : World) (full : List Bool)
    (fallback : Nat → RawTable) (fuel : Nat) (stream : List Raw) :
    ∃ assigned : Fin requests → RawTable,
      (requestedSlots (finiteNext world full) []
        (run world full fuel [] stream).tables).map assigned =
          (run world full fuel [] stream).tables := by
  let values := (run world full fuel [] stream).tables
  obtain ⟨assigned, _, outputs, _⟩ :=
    arbitrary_tables_admit_causal_indexed_replay world full fallback values
  have fullNatural := run_visits_every_table world full fuel [] stream
  have outputsExact :
      (visitsFromValues (nextTableSlot world full) [] values).map
        (atFin assigned fallback) = values := by
    rw [fullNatural, List.take_length] at outputs
    exact outputs
  refine ⟨assigned, ?_⟩
  calc
    (requestedSlots (finiteNext world full) [] values).map assigned =
        (requestedSlots (finiteNext world full) [] values).map
          (fun slot => atFin assigned fallback slot.val) := by
            apply List.map_congr_left
            intro slot _
            simp [atFin]
    _ = ((requestedSlots (finiteNext world full) [] values).map Fin.val).map
          (atFin assigned fallback) := by simp [List.map_map]
    _ = (visitsFromValues (nextTableSlot world full) [] values).map
          (atFin assigned fallback) := by
            rw [finite_requested_slots_val_eq_visits]
    _ = values := outputsExact

theorem raw_run_transcript_indexed_source_count
    (world : World) (full : List Bool)
    (fallback : Nat → RawTable) (fuel : Nat) (stream : List Raw) :
    Fintype.card (Fin requests → RawTable) =
      Fintype.card RawTable ^ (run world full fuel [] stream).tables.length *
        Fintype.card {source : Fin requests → RawTable //
          observedFromOracle (finiteNext world full) source []
            (run world full fuel [] stream).tables.length =
              (run world full fuel [] stream).tables} := by
  classical
  obtain ⟨expected, expectedValues⟩ :=
    raw_run_transcript_has_indexed_assignment world full fallback fuel stream
  exact adaptive_exact_transcript_power (finiteNext world full) []
    (run world full fuel [] stream).tables
    (finite_requested_slots_full_for_run world full fuel stream)
    (finite_requested_slots_nodup world full []
      (run world full fuel [] stream).tables)
    expected expectedValues

end Cryptopals.Fault66CausalTranscriptMass
