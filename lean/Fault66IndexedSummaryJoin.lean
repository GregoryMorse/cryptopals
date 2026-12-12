import Fault66ActualPointResult
import Fault66CausalTranscriptMass
import Fault66CausalStopEventTransport
import Fault66CausalResultLaw
import FiniteSequentialAdaptiveLaw

set_option autoImplicit false
set_option Elab.async false

/-! The concrete source-dependent native visit transcript is exactly the
    finite adaptive indexed-source transcript, through controller termination.
    The stopped sampler variant is joined separately on clean sources. -/
namespace Cryptopals.Fault66IndexedSummaryJoin

open Cryptopals.Fault66ActualNativeStreamCoupling
open Cryptopals.Fault66ActualNativeVisitFreshness
open Cryptopals.Fault66ActualPointResult
open Cryptopals.Fault66CausalPointTableBridge
open Cryptopals.Fault66CausalTranscriptMass
open Cryptopals.Fault66CausalTableController
open Cryptopals.Fault66CausalStopEventTransport
open Cryptopals.Fault66CausalResultLaw
open Cryptopals.Fault66CausalOrderedFill
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66SourceEventTotal
open Cryptopals.Fault66IndexedNativeStreamCoupling
open Cryptopals.FiniteSequentialStopOnValue
open Cryptopals.FiniteAdaptiveTranscriptEvent
open Cryptopals.FiniteSequentialAdaptiveLaw

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev Source := (Fin requests → RawTable) × World

theorem indexed_native_observed_transcript
    (templates : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (full : List Bool) (source : Source) :
    observedFromOracle (finiteNext source.2 full) source.1 [] requests =
      actualVisitedTables templates full source.1 source.2 := by
  let values := actualVisitedTables templates full source.1 source.2
  have slots := finite_requested_slots_val_eq_visits
    source.2 full [] values
  rw [actual_causal_table_visits_eq_native] at slots
  have fullSlots :
      (requestedSlots (finiteNext source.2 full) [] values).length =
        values.length := by
    have lengths := congrArg List.length slots
    simpa [values, actualVisitedTables] using lengths
  have sourceValues :
      (requestedSlots (finiteNext source.2 full) [] values).map
        source.1 = values := by
    calc
      (requestedSlots (finiteNext source.2 full) [] values).map
          source.1 =
        ((requestedSlots (finiteNext source.2 full) [] values).map
          Fin.val).map
            (visitTable (fun slot (_ : Unit) => source.1 slot) ()) := by
        simp only [List.map_map]
        apply List.map_congr_left
        intro slot _
        simp [visitTable]
      _ = (actualNativeVisits templates full source.1 source.2).map
            (visitTable (fun slot (_ : Unit) => source.1 slot) ()) := by
        rw [slots]
      _ = values := rfl
  have within : values.length ≤ requests := by
    have distinct := finite_requested_slots_nodup source.2 full [] values
    have bound := List.Nodup.length_le_card distinct
    simpa only [fullSlots, Fintype.card_fin] using bound
  have shortRun :
      observedFromOracle (finiteNext source.2 full) source.1 []
        values.length = values :=
    (observed_exact_iff_fixed_slots (finiteNext source.2 full)
      source.1 [] values fullSlots).mpr sourceValues
  have terminal :
      TerminalCondition (finiteNext source.2 full) [] values
        requests := by
    right
    have stop := actual_visited_controller_terminal templates full source
    simp [finiteNext, values, stop]
  exact (observed_oracle_terminal_iff_prefix
    (finiteNext source.2 full) source.1 [] values requests
    within fullSlots).mpr ⟨shortRun, terminal⟩

private theorem through_first_clean {α : Type*} (bad : α → Bool)
    (values : List α) (clean : ∀ value ∈ values, bad value = false) :
    throughFirst bad values = values := by
  induction values with
  | nil => rfl
  | cons value rest ih =>
      have head : bad value = false := clean value (by simp)
      have tail : ∀ item ∈ rest, bad item = false := by
        intro item member
        exact clean item (by simp [member])
      simp [throughFirst, head, ih tail]

private theorem visited_tables_clean
    (templates : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (full : List Bool) (source : Source)
    (clean : ∀ slot : Fin requests,
      chosenRaw (source.1 slot) ≠ none) :
    ∀ table ∈ actualVisitedTables templates full source.1 source.2,
      exhausted table = false := by
  intro table member
  obtain ⟨index, visited, rfl⟩ := List.mem_map.mp member
  have inRange := actual_native_visits_in_allocated_range
    templates full source.1 source.2 index visited
  have cleanSlot : exhausted (source.1 ⟨index, inRange⟩) = false := by
    cases accepted : chosenRaw (source.1 ⟨index, inRange⟩) with
    | none => exact False.elim (clean ⟨index, inRange⟩ accepted)
    | some raw => simp [exhausted, accepted]
  simpa [exhausted, visitTable, inRange] using cleanSlot

private theorem any_false_of_all {α : Type*} (bad : α → Bool)
    (values : List α) (clean : ∀ value ∈ values, bad value = false) :
    values.any bad = false := by
  induction values with
  | nil => rfl
  | cons value rest ih =>
      have head : bad value = false := clean value (by simp)
      have tail : ∀ item ∈ rest, bad item = false := by
        intro item member
        exact clean item (by simp [member])
      simp [head, ih tail]

theorem indexed_stopped_native_transcript_of_clean
    (templates : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (full : List Bool) (source : Source)
    (clean : ∀ slot : Fin requests,
      chosenRaw (source.1 slot) ≠ none) :
    observedFromOracle (stopAtExhaustion source.2 full) source.1 []
        requests =
      actualVisitedTables templates full source.1 source.2 := by
  rw [indexed_stopped_is_terminal_prefix,
    indexed_native_observed_transcript]
  apply through_first_clean
  exact visited_tables_clean templates full source clean

theorem indexed_native_result_eq_replayed_of_clean
    (templates : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (full : List Bool) (base publicPoint : Point)
    (source : Source)
    (clean : ∀ slot : Fin requests,
      chosenRaw (source.1 slot) ≠ none) :
    Cryptopals.Fault66ActualNativeResult.actualNativeScalarResult
        templates full base publicPoint source =
      replayedResult source.2 full base publicPoint
        (transcriptSummary source.2 full
          (observedFromOracle (stopAtExhaustion source.2 full)
            source.1 [] requests)) := by
  change
    Cryptopals.Fault66ActualNativeResult.actualNativeScalarResult
        templates full base publicPoint source =
      Cryptopals.Fault66PointStreamResult.streamScalarResult
        (Cryptopals.Fault66FirstMissingActual.actualTarget source.2 full)
        (Cryptopals.Fault66FirstMissingActual.actualObserve source.2 full)
        base publicPoint
        ((observedFromOracle (stopAtExhaustion source.2 full)
          source.1 [] requests).map sampledPoint)
  rw [indexed_stopped_native_transcript_of_clean templates full source clean]
  exact actual_native_scalar_result_from_visited_points
    templates full base publicPoint source

theorem clean_of_no_sampler_exhaustion
    (source : Source)
    (notExhausted : source ∉ samplerExhaustion
      (fun slot (sample : Source) => sample.1 slot)) :
    ∀ slot : Fin requests, chosenRaw (source.1 slot) ≠ none := by
  intro slot failed
  apply notExhausted
  apply Set.mem_iUnion.mpr
  refine ⟨slot, ?_⟩
  have predicateEq :
      (fun raw : Fin (2 * 2 ^ 124) =>
        decide (raw.val % (2 * 2 ^ 124) <
          Cryptopals.Fault66UniformScalarSampler.scalarBound)) =
        good := by
    funext raw
    simp only [good, Nat.mod_eq_of_lt raw.isLt]
  change Cryptopals.Rsa39FirstPrimeLaw.firstGood
    (fun raw : Fin (2 * 2 ^ 124) =>
      decide (raw.val % (2 * 2 ^ 124) <
        Cryptopals.Fault66UniformScalarSampler.scalarBound))
    (List.ofFn (source.1 slot)) = none
  rw [predicateEq]
  exact failed

theorem indexed_native_result_eq_replayed_without_exhaustion
    (templates : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (full : List Bool) (base publicPoint : Point)
    (source : Source)
    (notExhausted : source ∉ samplerExhaustion
      (fun slot (sample : Source) => sample.1 slot)) :
    Cryptopals.Fault66ActualNativeResult.actualNativeScalarResult
        templates full base publicPoint source =
      replayedResult source.2 full base publicPoint
        (transcriptSummary source.2 full
          (observedFromOracle (stopAtExhaustion source.2 full)
            source.1 [] requests)) := by
  exact indexed_native_result_eq_replayed_of_clean templates full
    base publicPoint source
    (clean_of_no_sampler_exhaustion source notExhausted)

theorem indexed_stopped_reason_controller_of_clean
    (templates : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (full : List Bool) (source : Source)
    (clean : ∀ slot : Fin requests,
      chosenRaw (source.1 slot) ≠ none) :
    (transcriptSummary source.2 full
      (observedFromOracle (stopAtExhaustion source.2 full)
        source.1 [] requests)).reason =
      Cryptopals.Fault66CausalRawRun.StopReason.controller := by
  rw [indexed_stopped_native_transcript_of_clean templates full source clean]
  have noBad := any_false_of_all exhausted
    (actualVisitedTables templates full source.1 source.2)
    (visited_tables_clean templates full source clean)
  have terminal := actual_visited_controller_terminal templates full source
  simp [transcriptSummary, Cryptopals.Fault66CausalOrderedFill.transcriptReason,
    noBad, terminal]

theorem indexed_stopped_host_eq_native_of_no_exhaustion
    (templates : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (full : List Bool) (base publicPoint : Point)
    (source : Source)
    (notExhausted : source ∉ samplerExhaustion
      (fun slot (sample : Source) => sample.1 slot)) :
    stoppedHostResult source.2 full base publicPoint
        (transcriptSummary source.2 full
          (observedFromOracle (stopAtExhaustion source.2 full)
            source.1 [] requests)) =
      Cryptopals.Fault66ActualNativeResult.actualNativeHostResult
        templates full base publicPoint source := by
  let clean := clean_of_no_sampler_exhaustion source notExhausted
  have reason := indexed_stopped_reason_controller_of_clean
    templates full source clean
  have replay := indexed_native_result_eq_replayed_of_clean
    templates full base publicPoint source clean
  have notAbort :
      Cryptopals.Fault66ActualSourceResultTransfer.syntheticAbort source =
        false := by
    simp [Cryptopals.Fault66ActualSourceResultTransfer.syntheticAbort,
      notExhausted]
  change
    (if (transcriptSummary source.2 full
        (observedFromOracle (stopAtExhaustion source.2 full)
          source.1 [] requests)).reason =
          Cryptopals.Fault66CausalRawRun.StopReason.sampler
      then none
      else (replayedResult source.2 full base publicPoint
        (transcriptSummary source.2 full
          (observedFromOracle (stopAtExhaustion source.2 full)
            source.1 [] requests))).1) =
      (if Cryptopals.Fault66ActualSourceResultTransfer.syntheticAbort source
        then none else
        (Cryptopals.Fault66ActualNativeResult.actualNativeScalarResult
          templates full base publicPoint source).1)
  rw [reason, notAbort]
  simpa using congrArg Prod.fst replay.symm

theorem indexed_stopped_bad_subset_native_bad
    (templates : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (full : List Bool) (base publicPoint : Point)
    (secret : Nat) :
    {source : Source |
      stoppedHostResult source.2 full base publicPoint
        (transcriptSummary source.2 full
          (observedFromOracle (stopAtExhaustion source.2 full)
            source.1 [] requests)) ≠ some secret} ⊆
      {source : Source |
        Cryptopals.Fault66ActualNativeResult.actualNativeHostResult
          templates full base publicPoint source ≠ some secret} := by
  intro source bad
  by_cases exhausted : source ∈ samplerExhaustion
    (fun slot (sample : Source) => sample.1 slot)
  · have abort :
        Cryptopals.Fault66ActualSourceResultTransfer.syntheticAbort source =
          true := by
      simp [Cryptopals.Fault66ActualSourceResultTransfer.syntheticAbort,
        exhausted]
    simp [Cryptopals.Fault66ActualNativeResult.actualNativeHostResult,
      abort]
  · simpa only [Set.mem_ofPred_eq,
      indexed_stopped_host_eq_native_of_no_exhaustion
        templates full base publicPoint source exhausted] using bad

end Cryptopals.Fault66IndexedSummaryJoin
