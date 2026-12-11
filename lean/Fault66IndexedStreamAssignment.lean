import FiniteVisitAssignment
import Fault66NativeStreamWindows
import Fault66IndexedNativeVisitFreshness

set_option autoImplicit false
set_option Elab.async false

/-! Install a sequential raw stream's full bounded-draw windows at distinct
reserved visit indexes. The indexed visit list in the final theorem is the
schedule of the supplied model run; preservation of that schedule after
replacing its table function is a separate obligation. -/
namespace Cryptopals.Fault66IndexedStreamAssignment

open Cryptopals.FiniteVisitAssignment
open Cryptopals.Fault66NativeStreamWindows
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66IndexedNativeVisitSchedule
open Cryptopals.Fault66IndexedNativeVisitFreshness
open Cryptopals.FirstAcceptedStreamCoupling

private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample

theorem successful_stream_assigns_distinct_slots {slots : Nat}
    (fallback : Nat → RawTable) (visits : List Nat)
    (distinct : visits.Nodup)
    (within : ∀ index ∈ visits, index < slots)
    (stream outputs suffix : List Raw) (cost : Nat)
    (enough : 256 * visits.length ≤ stream.length)
    (run : consumeMany good 256 visits.length stream =
      some (outputs, suffix, cost)) :
    ∃ assigned : Fin slots → RawTable,
      List.Forall₂ (fun table output => chosenRaw table = some output)
        (visits.map (atFin assigned fallback)) outputs ∧
      (visits.map (atFin assigned fallback)).map
        (fun table => (sampledKey table).val + 1) =
          outputs.map (fun raw => raw.val + 1) ∧
      cost ≤ 256 * visits.length ∧
      ∀ slot : Fin slots, slot.val ∉ visits →
        assigned slot = fallback slot.val := by
  obtain ⟨tables, tableLength, selected, scalars, budget⟩ :=
    successful_native_stream_has_reserved_tables visits.length
      stream outputs suffix cost enough run
  let assigned : Fin slots → RawTable :=
    assignFin fallback visits tables
  have sameLength : visits.length = tables.length :=
    tableLength.symm
  have installed :
      visits.map (atFin assigned fallback) = tables :=
    assign_fin_on_visits fallback visits tables distinct
      sameLength within
  refine ⟨assigned, ?_, ?_, budget, ?_⟩
  · simpa only [installed] using selected
  · simpa only [installed] using scalars
  · intro slot unused
    exact assign_fin_unvisited fallback visits tables slot unused

theorem failed_stream_assigns_first_exhausted_slot {slots : Nat}
    (fallback : Nat → RawTable) (visits : List Nat)
    (distinct : visits.Nodup)
    (within : ∀ index ∈ visits, index < slots)
    (stream : List Raw)
    (enough : 256 * visits.length ≤ stream.length)
    (failed : consumeMany good 256 visits.length stream = none) :
    ∃ (succeeded : Nat) (assigned : Fin slots → RawTable)
      (tables : List RawTable) (exhausted : RawTable)
      (outputs beforeAbort afterAbort : List Raw) (cost : Nat),
      succeeded < visits.length ∧
      (visits.take (succeeded + 1)).map
        (atFin assigned fallback) = tables ++ [exhausted] ∧
      List.Forall₂ (fun table output => chosenRaw table = some output)
        tables outputs ∧
      chosenRaw exhausted = none ∧
      consumeMany good 256 succeeded stream =
        some (outputs, beforeAbort, cost) ∧
      consume good 256 beforeAbort =
        (none, afterAbort, 256) ∧
      cost + 256 ≤ 256 * visits.length ∧
      ∀ slot : Fin slots,
        slot.val ∉ visits.take (succeeded + 1) →
          assigned slot = fallback slot.val := by
  obtain ⟨succeeded, tables, outputs, beforeAbort,
    afterAbort, cost, full, short, tableLength, selected,
    prefixRun, noRaw, abort, _, budget⟩ :=
    failed_native_stream_reaches_exhausted_table
      visits.length stream enough failed
  let exhausted :=
    Cryptopals.Fault66NativeRawStreamWindow.rawWindow
      beforeAbort full
  let visitedPrefix := visits.take (succeeded + 1)
  have prefixDistinct : visitedPrefix.Nodup := by
    exact distinct.take
  have prefixWithin : ∀ index ∈ visitedPrefix, index < slots := by
    intro index member
    exact within index (List.mem_of_mem_take member)
  have prefixLength : visitedPrefix.length = succeeded + 1 := by
    simp [visitedPrefix, List.length_take, Nat.min_eq_left (by omega :
      succeeded + 1 ≤ visits.length)]
  have installedLength : visitedPrefix.length =
      (tables ++ [exhausted]).length := by
    simp [prefixLength, tableLength]
  let assigned : Fin slots → RawTable :=
    assignFin fallback visitedPrefix (tables ++ [exhausted])
  have installed : visitedPrefix.map (atFin assigned fallback) =
      tables ++ [exhausted] :=
    assign_fin_on_visits fallback visitedPrefix (tables ++ [exhausted])
      prefixDistinct installedLength prefixWithin
  refine ⟨succeeded, assigned, tables, exhausted, outputs,
    beforeAbort, afterAbort, cost, short, installed, selected,
    noRaw, prefixRun, abort, budget, ?_⟩
  intro slot unused
  exact assign_fin_unvisited fallback visitedPrefix
    (tables ++ [exhausted]) slot unused

theorem indexed_successful_stream_has_exact_visited_tables
    {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (sample : Ω) (fallback : Nat → RawTable)
    (stream outputs suffix : List Raw) (cost : Nat)
    (enough : 256 *
      (indexedNativeVisits frames draws worlds fullBits sample).length ≤
        stream.length)
    (run : consumeMany good 256
      (indexedNativeVisits frames draws worlds fullBits sample).length
        stream = some (outputs, suffix, cost)) :
    ∃ assigned : Fin requests → RawTable,
      List.Forall₂ (fun table output => chosenRaw table = some output)
        ((indexedNativeVisits frames draws worlds fullBits sample).map
          (atFin assigned fallback)) outputs ∧
      ((indexedNativeVisits frames draws worlds fullBits sample).map
        (atFin assigned fallback)).map
          (fun table => (sampledKey table).val + 1) =
            outputs.map (fun raw => raw.val + 1) ∧
      cost ≤ 256 *
        (indexedNativeVisits frames draws worlds fullBits sample).length ∧
      ∀ slot : Fin requests,
        slot.val ∉ indexedNativeVisits frames draws worlds fullBits sample →
          assigned slot = fallback slot.val := by
  let visits := indexedNativeVisits frames draws worlds fullBits sample
  have distinct : visits.Nodup :=
    indexed_native_visits_nodup frames draws worlds fullBits sample
  have within : ∀ index ∈ visits, index < requests := by
    intro index member
    obtain ⟨stage, trial, equal⟩ :=
      indexed_native_visit_is_reserved_slot frames draws worlds
        fullBits sample index member
    rw [equal]
    exact (slot stage trial).isLt
  exact successful_stream_assigns_distinct_slots fallback visits
    distinct within stream outputs suffix cost enough run

theorem indexed_failed_stream_has_first_exhausted_visited_table
    {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (sample : Ω) (fallback : Nat → RawTable)
    (stream : List Raw)
    (enough : 256 *
      (indexedNativeVisits frames draws worlds fullBits sample).length ≤
        stream.length)
    (failed : consumeMany good 256
      (indexedNativeVisits frames draws worlds fullBits sample).length
        stream = none) :
    ∃ (succeeded : Nat) (assigned : Fin requests → RawTable)
      (tables : List RawTable) (exhausted : RawTable)
      (outputs beforeAbort afterAbort : List Raw) (cost : Nat),
      succeeded <
        (indexedNativeVisits frames draws worlds fullBits sample).length ∧
      ((indexedNativeVisits frames draws worlds fullBits sample).take
        (succeeded + 1)).map (atFin assigned fallback) =
          tables ++ [exhausted] ∧
      List.Forall₂ (fun table output => chosenRaw table = some output)
        tables outputs ∧
      chosenRaw exhausted = none ∧
      consumeMany good 256 succeeded stream =
        some (outputs, beforeAbort, cost) ∧
      consume good 256 beforeAbort =
        (none, afterAbort, 256) ∧
      cost + 256 ≤ 256 *
        (indexedNativeVisits frames draws worlds fullBits sample).length ∧
      ∀ slot : Fin requests,
        slot.val ∉
          (indexedNativeVisits frames draws worlds fullBits sample).take
            (succeeded + 1) →
          assigned slot = fallback slot.val := by
  let visits := indexedNativeVisits frames draws worlds fullBits sample
  have distinct : visits.Nodup :=
    indexed_native_visits_nodup frames draws worlds fullBits sample
  have within : ∀ index ∈ visits, index < requests := by
    intro index member
    obtain ⟨stage, trial, equal⟩ :=
      indexed_native_visit_is_reserved_slot frames draws worlds
        fullBits sample index member
    rw [equal]
    exact (slot stage trial).isLt
  exact failed_stream_assigns_first_exhausted_slot fallback visits
    distinct within stream enough failed

end Cryptopals.Fault66IndexedStreamAssignment
