import Fault66ObservedCompletedHistory
import Fault66ObservedPriorPairs
import Fault66IndexedPriorQuerySet

set_option autoImplicit false
set_option Elab.async false

/-! The completed earlier histories observed at a stage determine their
proposed-input pair sets, even across independently sampled raw sources. -/
namespace Cryptopals.Fault66ObservedEarlierPairs

open Cryptopals.Fault66ObservedCompletedHistory
open Cryptopals.Fault66ObservedPriorPairs
open Cryptopals.Fault66ActualObservedPriorTranscript
open Cryptopals.Fault66FinitePriorTranscript
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66GlobalPriorPairs
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IdealOutcomeCount

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

theorem completed_history_prefix
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World)
    (stage : Fin 123) :
    ∃ tail,
      Cryptopals.Fault66DirectConstructedTrace.hostTrace
        (templates stage) (sourceKeys raw stage) world attempts [] =
      completedHistory templates
        (fun slot (_ : Unit) => raw slot)
        (fun _ => world) full () stage ++ tail := by
  let draws : Fin requests → Unit → RawTable :=
    fun slot _ => raw slot
  let worlds : Unit → World := fun _ => world
  let trace := indexedTrace templates draws worlds () stage
  let count := (Cryptopals.Fault66IndexedLazyPoints.indexedLazyPoints
    templates draws worlds full () stage.val).length
  refine ⟨trace.drop count, ?_⟩
  change trace = trace.take count ++ trace.drop count
  exact (List.take_append_drop count trace).symm

theorem observed_fixes_earlier_pairs
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123)
    (firstRaw secondRaw : RawSource)
    (firstWorld secondWorld : World)
    (same : actualObservedPrior templates full stage
      firstRaw firstWorld =
      actualObservedPrior templates full stage
        secondRaw secondWorld) :
    ∀ previous : Fin stage.val,
      Cryptopals.Fault66ProposedHistoryPairs.historyPairs
        (templates (priorStage stage previous))
        (sourceKeys firstRaw (priorStage stage previous))
        (completedHistory templates
          (fun slot (_ : Unit) => firstRaw slot)
          (fun _ => firstWorld) full () (priorStage stage previous)) =
      Cryptopals.Fault66ProposedHistoryPairs.historyPairs
        (templates (priorStage stage previous))
        (sourceKeys secondRaw (priorStage stage previous))
        (completedHistory templates
          (fun slot (_ : Unit) => secondRaw slot)
          (fun _ => secondWorld) full () (priorStage stage previous)) := by
  intro previous
  have sameHistory := observed_fixes_earlier_completed
    templates full stage firstRaw secondRaw firstWorld secondWorld
    same previous
  rw [← sameHistory]
  exact reached_history_pairs_agree
    (templates (priorStage stage previous))
    (sourceKeys firstRaw (priorStage stage previous))
    (sourceKeys secondRaw (priorStage stage previous))
    firstWorld secondWorld attempts
    (completedHistory templates
      (fun slot (_ : Unit) => firstRaw slot)
      (fun _ => firstWorld) full () (priorStage stage previous))
    (completed_history_bound templates
      (fun slot (_ : Unit) => firstRaw slot)
      (fun _ => firstWorld) full () (priorStage stage previous))
    (completed_history_prefix templates full firstRaw firstWorld
      (priorStage stage previous))
    (by
      rw [sameHistory]
      exact completed_history_prefix templates full secondRaw
        secondWorld (priorStage stage previous))

theorem observed_fixes_previous_stage_pairs
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123)
    (firstRaw secondRaw : RawSource)
    (firstWorld secondWorld : World)
    (same : actualObservedPrior templates full stage
      firstRaw firstWorld =
      actualObservedPrior templates full stage
        secondRaw secondWorld) :
    previousStagePairs templates (sourceKeys firstRaw)
        (completedHistory templates
          (fun slot (_ : Unit) => firstRaw slot)
          (fun _ => firstWorld) full ()) stage =
      previousStagePairs templates (sourceKeys secondRaw)
        (completedHistory templates
          (fun slot (_ : Unit) => secondRaw slot)
          (fun _ => secondWorld) full ()) stage := by
  unfold previousStagePairs
  apply Finset.biUnion_congr rfl
  intro previous inEarlier
  have earlier : previous.val < stage.val :=
    (Finset.mem_filter.mp inEarlier).2
  let prior : Fin stage.val := ⟨previous.val, earlier⟩
  simpa only [prior, priorStage] using
    observed_fixes_earlier_pairs templates full stage firstRaw
      secondRaw firstWorld secondWorld same prior

end Cryptopals.Fault66ObservedEarlierPairs
