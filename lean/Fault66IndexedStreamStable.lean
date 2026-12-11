import Fault66IndexedCompatibleAssignment
import Fault66IndexedStreamAssignment
import Fault66IndexedNativeStreamCoupling

set_option autoImplicit false
set_option Elab.async false

/-! A sequential source whose accepted raw outputs match one indexed run can
replace that run's visited tables without changing its adaptive schedule.
The matching-output premise is explicit; proving it for an actual source
distribution and both native hosts remains separate. -/
namespace Cryptopals.Fault66IndexedStreamStable

open Cryptopals.FiniteVisitAssignment
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66IndexedNativeVisitSchedule
open Cryptopals.Fault66IndexedNativeVisitFreshness
open Cryptopals.Fault66IndexedCompatibleAssignment
open Cryptopals.Fault66NativeStreamWindows
open Cryptopals.Fault66IndexedNativeStreamCoupling
open Cryptopals.FirstAcceptedStreamCoupling

private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample

theorem compatible_stream_preserves_indexed_schedule
    {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (sample : Ω) (stream outputs suffix : List Raw)
    (cost : Nat)
    (original : List.Forall₂
      (fun index raw => chosenRaw
        (originalTableAt draws sample index) = some raw)
      (indexedNativeVisits frames draws worlds fullBits sample)
      outputs)
    (enough : 256 *
      (indexedNativeVisits frames draws worlds fullBits sample).length ≤
        stream.length)
    (sourceRun : consumeMany good 256
      (indexedNativeVisits frames draws worlds fullBits sample).length
        stream = some (outputs, suffix, cost)) :
    ∃ tables : List RawTable,
      List.Forall₂
        (fun table raw => chosenRaw table = some raw)
        tables outputs ∧
      (indexedNativeVisits frames draws worlds fullBits sample).map
        (atFin
          (fun slot => assignedDraws draws sample
            (indexedNativeVisits frames draws worlds fullBits sample)
            tables slot sample)
          (originalTableAt draws sample)) = tables ∧
      indexedNativeVisits frames
        (assignedDraws draws sample
          (indexedNativeVisits frames draws worlds fullBits sample)
          tables) worlds fullBits sample =
            indexedNativeVisits frames draws worlds fullBits sample ∧
      cost ≤ 256 *
        (indexedNativeVisits frames draws worlds fullBits sample).length := by
  let visits := indexedNativeVisits frames draws worlds fullBits sample
  obtain ⟨tables, tableLength, selected, _, budget⟩ :=
    successful_native_stream_has_reserved_tables visits.length
      stream outputs suffix cost enough sourceRun
  have distinct : visits.Nodup :=
    indexed_native_visits_nodup frames draws worlds fullBits sample
  have within : ∀ index ∈ visits, index < requests := by
    intro index member
    obtain ⟨stage, trial, equal⟩ :=
      indexed_native_visit_is_reserved_slot frames draws worlds
        fullBits sample index member
    rw [equal]
    exact (slot stage trial).isLt
  have sameLength : visits.length = tables.length :=
    tableLength.symm
  have installed : visits.map
      (atFin
        (fun slot => assignedDraws draws sample visits tables
          slot sample)
        (originalTableAt draws sample)) = tables := by
    simpa only [assignedDraws] using
      (assign_fin_on_visits (originalTableAt draws sample)
        visits tables distinct sameLength within)
  have stable := common_raw_outputs_preserve_indexed_visits
    frames draws worlds fullBits sample tables outputs
    original selected
  exact ⟨tables, selected, installed, stable, budget⟩

theorem modeled_nonexhausted_run_has_stable_sequential_source
    {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (sample : Ω)
    (notExhausted : sample ∉
      Cryptopals.Fault66SourceEventTotal.samplerExhaustion draws) :
    ∃ (stream outputs suffix : List Raw) (cost : Nat)
      (tables : List RawTable),
      consumeMany good 256
        (indexedNativeVisits frames draws worlds fullBits sample).length
        stream = some (outputs, suffix, cost) ∧
      (indexedNativeVisits frames draws worlds fullBits sample).map
        (atFin
          (fun slot => assignedDraws draws sample
            (indexedNativeVisits frames draws worlds fullBits sample)
            tables slot sample)
          (originalTableAt draws sample)) = tables ∧
      indexedNativeVisits frames
        (assignedDraws draws sample
          (indexedNativeVisits frames draws worlds fullBits sample)
          tables) worlds fullBits sample =
            indexedNativeVisits frames draws worlds fullBits sample ∧
      cost ≤ 256 *
        (indexedNativeVisits frames draws worlds fullBits sample).length := by
  let visits := indexedNativeVisits frames draws worlds fullBits sample
  let suffix : List Raw := List.replicate (256 * visits.length) 0
  obtain ⟨outputs, segments, selected, segmentLength, _,
    sourceRun, _⟩ :=
    indexed_visited_tables_on_sequential_stream frames draws worlds
      fullBits sample notExhausted suffix
  let stream := segments.flatten ++ suffix
  have enough : 256 * visits.length ≤ stream.length := by
    simp [stream, suffix, List.length_append]
  have original : List.Forall₂
      (fun index raw => chosenRaw
        (originalTableAt draws sample index) = some raw)
      visits outputs := by
    simp only [indexedVisitedTables,
      List.forall₂_map_left_iff] at selected
    simpa only [visits, visitTable, originalTableAt] using selected
  have sourceRun' : consumeMany good 256 visits.length stream =
      some (outputs, suffix, (segments.map List.length).sum) := by
    simpa only [stream, visits, indexedVisitedTables,
      List.length_map] using sourceRun
  obtain ⟨tables, _, installed, stable, budget⟩ :=
    compatible_stream_preserves_indexed_schedule frames draws worlds
      fullBits sample stream outputs suffix
      (segments.map List.length).sum original enough sourceRun'
  exact ⟨stream, outputs, suffix, (segments.map List.length).sum,
    tables, sourceRun', installed, stable, budget⟩

end Cryptopals.Fault66IndexedStreamStable
