import Fault66CausalTranscriptMass
import FiniteSequentialAdaptiveLaw

set_option autoImplicit false
set_option Elab.async false

/-! The concrete 66 controller sees exactly the same finite transcript mass
    under a uniform request-ordered table vector and a uniform indexed table
    oracle, on every full reached transcript. The source-splice proof supplies
    the former law from a sequential raw tape plus fresh synthetic filler. -/
namespace Cryptopals.Fault66SequentialTranscriptLaw

open Cryptopals.Fault66CausalTranscriptMass
open Cryptopals.Fault66CausalTableController
open Cryptopals.Fault66CausalControllerFreshness
open Cryptopals.FiniteAdaptiveTranscriptEvent
open Cryptopals.FiniteSequentialAdaptiveLaw
open Cryptopals.FiniteAdaptiveStreamReplay
open Cryptopals.FiniteVisitAssignment

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

theorem full_values_have_indexed_assignment
    (world : World) (full : List Bool)
    (fallback : Nat → RawTable) (values : List RawTable)
    (fullVisit : (requestedSlots (finiteNext world full) [] values).length =
      values.length) :
    ∃ assigned : Fin requests → RawTable,
      (requestedSlots (finiteNext world full) [] values).map assigned =
        values := by
  obtain ⟨assigned, _, outputs, _⟩ :=
    arbitrary_tables_admit_causal_indexed_replay world full fallback values
  have naturalFull :
      (visitsFromValues (nextTableSlot world full) [] values).length =
        values.length := by
    have mapped := finite_requested_slots_val_eq_visits world full [] values
    have lengthEq := congrArg List.length mapped
    simp only [List.length_map] at lengthEq
    exact lengthEq.symm.trans fullVisit
  have outputsExact :
      (visitsFromValues (nextTableSlot world full) [] values).map
        (atFin assigned fallback) = values := by
    rw [naturalFull, List.take_length] at outputs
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

theorem concrete_sequential_indexed_transcript_cross_count
    (world : World) (full : List Bool)
    (fallback : Nat → RawTable) (values : List RawTable)
    (within : values.length ≤ requests)
    (fullVisit : (requestedSlots (finiteNext world full) [] values).length =
      values.length) :
    Fintype.card (Fin requests → RawTable) *
        Fintype.card {source : List.Vector RawTable requests //
          observedFromSequence (finiteNext world full) [] values.length
            source.1 = values} =
      Fintype.card (List.Vector RawTable requests) *
        Fintype.card {source : Fin requests → RawTable //
          observedFromOracle (finiteNext world full) source []
            values.length = values} := by
  classical
  obtain ⟨expected, expectedValues⟩ :=
    full_values_have_indexed_assignment world full fallback values fullVisit
  exact sequential_indexed_transcript_cross_count
    (finiteNext world full) [] values requests within fullVisit
    (finite_requested_slots_nodup world full [] values)
    expected expectedValues

theorem concrete_observed_transcript_cross_count
    (world : World) (full : List Bool)
    (fallback : Nat → RawTable)
    (source : List.Vector RawTable requests) :
    let values := observedFromSequence (finiteNext world full) [] requests
      source.1
    Fintype.card (Fin requests → RawTable) *
        Fintype.card {other : List.Vector RawTable requests //
          observedFromSequence (finiteNext world full) [] values.length
            other.1 = values} =
      Fintype.card (List.Vector RawTable requests) *
        Fintype.card {other : Fin requests → RawTable //
          observedFromOracle (finiteNext world full) other []
            values.length = values} := by
  classical
  let values := observedFromSequence (finiteNext world full) [] requests
    source.1
  exact concrete_sequential_indexed_transcript_cross_count world full
    fallback values
    (observed_sequence_length_le (finiteNext world full) [] source.1 requests)
    (observed_sequence_requested_full (finiteNext world full) []
      source.1 requests)

theorem concrete_terminal_transcript_cross_count
    (world : World) (full : List Bool)
    (fallback : Nat → RawTable) (values : List RawTable)
    (within : values.length ≤ requests)
    (fullVisit : (requestedSlots (finiteNext world full) [] values).length =
      values.length) :
    Fintype.card (Fin requests → RawTable) *
        Fintype.card {source : List.Vector RawTable requests //
          observedFromSequence (finiteNext world full) [] requests
            source.1 = values} =
      Fintype.card (List.Vector RawTable requests) *
        Fintype.card {source : Fin requests → RawTable //
          observedFromOracle (finiteNext world full) source []
            requests = values} := by
  classical
  obtain ⟨expected, expectedValues⟩ :=
    full_values_have_indexed_assignment world full fallback values fullVisit
  exact sequential_indexed_terminal_cross_count
    (finiteNext world full) [] values requests within fullVisit
    (finite_requested_slots_nodup world full [] values)
    expected expectedValues

theorem concrete_observed_terminal_cross_count
    (world : World) (full : List Bool)
    (fallback : Nat → RawTable)
    (source : List.Vector RawTable requests) :
    let values := observedFromSequence (finiteNext world full) [] requests
      source.1
    Fintype.card (Fin requests → RawTable) *
        Fintype.card {other : List.Vector RawTable requests //
          observedFromSequence (finiteNext world full) [] requests
            other.1 = values} =
      Fintype.card (List.Vector RawTable requests) *
        Fintype.card {other : Fin requests → RawTable //
          observedFromOracle (finiteNext world full) other []
            requests = values} := by
  classical
  let values := observedFromSequence (finiteNext world full) [] requests
    source.1
  exact concrete_terminal_transcript_cross_count world full fallback values
    (observed_sequence_length_le (finiteNext world full) [] source.1 requests)
    (observed_sequence_requested_full (finiteNext world full) []
      source.1 requests)

theorem concrete_terminal_cross_count_all_values
    (world : World) (full : List Bool)
    (fallback : Nat → RawTable) (values : List RawTable) :
    Fintype.card (Fin requests → RawTable) *
        Fintype.card {source : List.Vector RawTable requests //
          observedFromSequence (finiteNext world full) [] requests
            source.1 = values} =
      Fintype.card (List.Vector RawTable requests) *
        Fintype.card {source : Fin requests → RawTable //
          observedFromOracle (finiteNext world full) source []
            requests = values} := by
  classical
  exact sequential_indexed_terminal_cross_count_all_values
    (finiteNext world full) [] requests
    (finite_requested_slots_nodup world full [])
    (fun values fullVisit =>
      full_values_have_indexed_assignment world full fallback values fullVisit)
    values

end Cryptopals.Fault66SequentialTranscriptLaw
