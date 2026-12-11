import Fault66ActualPriorStateIndex

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! The actual indexed reached predicate gives the trace prefix required
by the deterministic next-child theorem. -/
namespace Cryptopals.Fault66ActualReachedTracePrefix

open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66NativeReachedPrefix
open Cryptopals.Fault66IdealOutcomeCount

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

theorem prefix_of_take {α : Type*} (trace history : List α)
    (same : trace.take history.length = history) :
    ∃ tail, trace = history ++ tail := by
  refine ⟨trace.drop history.length, ?_⟩
  calc
    trace = trace.take history.length ++ trace.drop history.length :=
      (List.take_append_drop history.length trace).symm
    _ = history ++ trace.drop history.length := by rw [same]

theorem actual_reached_trace_prefix
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (stage : Fin 123) (history : List Nat)
    (raw : RawSource) (world : World)
    (reached : actualReachedEvent templates full stage history raw world) :
    let completed := completedHistory templates
      (fun sourceSlot (_ : Unit) => raw sourceSlot)
      (fun _ => world) full ()
    let completedBound : ∀ previous,
        (completed previous).length ≤ attempts :=
      completed_history_bound templates
        (fun sourceSlot (_ : Unit) => raw sourceSlot)
        (fun _ => world) full ()
    let frames := globalFrames templates (sourceKeys raw)
      completed completedBound
    ∃ tail,
      indexedTrace frames (fun sourceSlot (_ : Unit) => raw sourceSlot)
        (fun _ => world) () stage = history ++ tail := by
  intro completed completedBound frames
  change indexedReachedHistory frames
    (fun sourceSlot (_ : Unit) => raw sourceSlot)
    (fun _ => world) full () stage history.length history at reached
  exact prefix_of_take _ history reached.2

end Cryptopals.Fault66ActualReachedTracePrefix
