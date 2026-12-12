import Fault66FirstMissingActual
import Fault66IndexedNativeStreamCoupling

set_option autoImplicit false
set_option Elab.async false

/-! The source-dependent, observed-history model uses the same chronological
    bounded-stage visit schedule as the source-shaped host. On a clean raw
    table source, its visited tables can be supplied by one sequential stream;
    unvisited reserved slots consume no stream words. -/
namespace Cryptopals.Fault66ActualNativeStreamCoupling

open Cryptopals.Fault66FirstMissingActual
open Cryptopals.Fault66ActualGoodPairChild
open Cryptopals.Fault66IndexedNativeVisitSchedule
open Cryptopals.Fault66IndexedNativeStreamCoupling
open Cryptopals.Fault66NativeVisitSchedule
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66SourceEventTotal
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.FirstAcceptedStreamCoupling

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

noncomputable def actualNativeVisits
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World) : List Nat :=
  nativeVisits (actualLazyPoints templates full raw world)
    (actualTarget world full) (actualObserve world full) 123 0

theorem actual_native_visits_eq_indexed
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World) :
    actualNativeVisits templates full raw world =
      indexedNativeVisits (actualFrames templates full raw world)
        (fun slot (_ : Unit) => raw slot) (fun _ => world) full () := by
  rfl

noncomputable def actualVisitedTables
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World) :
    List RawTable :=
  (actualNativeVisits templates full raw world).map
    (visitTable (fun slot (_ : Unit) => raw slot) ())

theorem actual_visited_tables_eq_indexed
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World) :
    actualVisitedTables templates full raw world =
      indexedVisitedTables (actualFrames templates full raw world)
        (fun slot (_ : Unit) => raw slot) (fun _ => world) full () := by
  simp only [actualVisitedTables, indexedVisitedTables,
    actual_native_visits_eq_indexed]

theorem actual_visit_is_reserved_slot
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World)
    (index : Nat)
    (visited : index ∈ actualNativeVisits templates full raw world) :
    ∃ stage : Fin 123, ∃ trial : Fin attempts,
      index = (slot stage trial).val := by
  rw [actual_native_visits_eq_indexed] at visited
  exact indexed_native_visit_is_reserved_slot
    (actualFrames templates full raw world)
    (fun slot (_ : Unit) => raw slot) (fun _ => world) full ()
    index visited

theorem actual_visited_tables_on_sequential_stream
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World)
    (notExhausted : (raw, world) ∉
      samplerExhaustion (fun index (source : RawSource × World) =>
        source.1 index)) (suffix : List Raw) :
    ∃ (outputs : List Raw) (usedSegments : List (List Raw)),
      List.Forall₂ (fun table selected => chosenRaw table = some selected)
        (actualVisitedTables templates full raw world) outputs ∧
      usedSegments.length =
        (actualVisitedTables templates full raw world).length ∧
      List.Forall₂
        (fun table used =>
          ∃ unread, table = used ++ unread ∧ used.length ≤ 256)
        ((actualVisitedTables templates full raw world).map List.ofFn)
        usedSegments ∧
      consumeMany good 256
        (actualVisitedTables templates full raw world).length
        (usedSegments.flatten ++ suffix) =
          some (outputs, suffix, (usedSegments.map List.length).sum) ∧
      (actualVisitedTables templates full raw world).map
        (fun table => (sampledKey table).val + 1) =
          outputs.map (fun selected => selected.val + 1) := by
  have clean : () ∉ samplerExhaustion
      (fun index (_ : Unit) => raw index) := by
    intro exhausted
    apply notExhausted
    obtain ⟨index, failed⟩ := Set.mem_iUnion.mp exhausted
    exact Set.mem_iUnion.mpr ⟨index, failed⟩
  simpa only [actual_visited_tables_eq_indexed] using
    indexed_visited_tables_on_sequential_stream
      (actualFrames templates full raw world)
      (fun slot (_ : Unit) => raw slot) (fun _ => world)
      full () clean suffix

theorem actual_sequential_raw_draw_budget
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World)
    (notExhausted : (raw, world) ∉
      samplerExhaustion (fun index (source : RawSource × World) =>
        source.1 index)) (suffix : List Raw) :
    ∃ (outputs : List Raw) (usedSegments : List (List Raw)),
      consumeMany good 256
        (actualVisitedTables templates full raw world).length
        (usedSegments.flatten ++ suffix) =
          some (outputs, suffix, (usedSegments.map List.length).sum) ∧
      (usedSegments.map List.length).sum ≤ 256 * 123 * attempts := by
  have clean : () ∉ samplerExhaustion
      (fun index (_ : Unit) => raw index) := by
    intro exhausted
    apply notExhausted
    obtain ⟨index, failed⟩ := Set.mem_iUnion.mp exhausted
    exact Set.mem_iUnion.mpr ⟨index, failed⟩
  simpa only [actual_visited_tables_eq_indexed] using
    indexed_sequential_raw_draw_budget
      (actualFrames templates full raw world)
      (fun slot (_ : Unit) => raw slot) (fun _ => world)
      full () clean suffix

end Cryptopals.Fault66ActualNativeStreamCoupling
