import Fault66ObservedEarlierPairs
import Fault66ActualReachedTracePrefix
import Fault66ActualFrameFiber

set_option autoImplicit false
set_option Elab.async false

/-! On two actual reached source worlds with the same bounded earlier
transcript and current choice history, the current global-prior frame is
identical. This is the deterministic state-fixed frame factor. -/
namespace Cryptopals.Fault66ObservedFrameEquality

open Cryptopals.Fault66ObservedEarlierPairs
open Cryptopals.Fault66ObservedPriorPairs
open Cryptopals.Fault66ActualObservedPriorTranscript
open Cryptopals.Fault66ActualReachedTracePrefix
open Cryptopals.Fault66ActualFrameFiber
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66GlobalFrameTraceInvariance
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66GlobalPriorPairs
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66DirectConstructedTrace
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

theorem actual_reached_template_prefix
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123) (history : List Nat)
    (raw : RawSource) (world : World)
    (reached : actualReachedEvent templates full stage history
      raw world) :
    ∃ tail,
      hostTrace (templates stage) (sourceKeys raw stage)
        world attempts [] = history ++ tail := by
  let draws : Fin requests → Unit → RawTable :=
    fun sourceSlot _ => raw sourceSlot
  let worlds : Unit → World := fun _ => world
  let completed := completedHistory templates draws worlds full ()
  let bound : ∀ previous, (completed previous).length ≤ attempts :=
    completed_history_bound templates draws worlds full ()
  obtain ⟨tail, sourcePrefix⟩ :=
    actual_reached_trace_prefix templates full stage history
      raw world reached
  have sameTrace := indexed_trace_global_frames_eq
    templates draws worlds () completed bound stage
  refine ⟨tail, ?_⟩
  change indexedTrace templates draws worlds () stage = history ++ tail
  exact sameTrace.symm.trans sourcePrefix

theorem observed_reached_fixes_global_prior
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123) (history : List Nat)
    (bounded : history.length ≤ attempts)
    (firstRaw secondRaw : RawSource)
    (firstWorld secondWorld : World)
    (sameObserved : actualObservedPrior templates full stage
      firstRaw firstWorld =
      actualObservedPrior templates full stage
        secondRaw secondWorld)
    (firstReached : actualReachedEvent templates full stage history
      firstRaw firstWorld)
    (secondReached : actualReachedEvent templates full stage history
      secondRaw secondWorld) :
    globalPrior templates (sourceKeys firstRaw)
      (completedHistory templates
        (fun slot (_ : Unit) => firstRaw slot)
        (fun _ => firstWorld) full ()) stage history =
    globalPrior templates (sourceKeys secondRaw)
      (completedHistory templates
        (fun slot (_ : Unit) => secondRaw slot)
        (fun _ => secondWorld) full ()) stage history := by
  have previousEq := observed_fixes_previous_stage_pairs
    templates full stage firstRaw secondRaw firstWorld secondWorld
    sameObserved
  have currentEq := reached_history_pairs_agree
    (templates stage) (sourceKeys firstRaw stage)
    (sourceKeys secondRaw stage) firstWorld secondWorld attempts
    history bounded
    (actual_reached_template_prefix templates full stage history
      firstRaw firstWorld firstReached)
    (actual_reached_template_prefix templates full stage history
      secondRaw secondWorld secondReached)
  exact congrArg₂ (· ∪ ·) previousEq currentEq

theorem observed_reached_fixes_global_frame
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (firstRaw secondRaw : RawSource)
    (firstWorld secondWorld : World)
    (sameObserved : actualObservedPrior templates full stage
      firstRaw firstWorld =
      actualObservedPrior templates full stage
        secondRaw secondWorld)
    (firstReached : actualReachedEvent templates full stage history
      firstRaw firstWorld)
    (secondReached : actualReachedEvent templates full stage history
      secondRaw secondWorld) :
    let firstCompleted := completedHistory templates
      (fun slot (_ : Unit) => firstRaw slot)
      (fun _ => firstWorld) full ()
    let secondCompleted := completedHistory templates
      (fun slot (_ : Unit) => secondRaw slot)
      (fun _ => secondWorld) full ()
    let firstBound : ∀ previous,
      (firstCompleted previous).length ≤ attempts :=
      completed_history_bound templates
        (fun slot (_ : Unit) => firstRaw slot)
        (fun _ => firstWorld) full ()
    let secondBound : ∀ previous,
      (secondCompleted previous).length ≤ attempts :=
      completed_history_bound templates
        (fun slot (_ : Unit) => secondRaw slot)
        (fun _ => secondWorld) full ()
    globalFrames templates (sourceKeys firstRaw) firstCompleted
        firstBound stage history =
      globalFrames templates (sourceKeys secondRaw) secondCompleted
        secondBound stage history := by
  intro firstCompleted secondCompleted firstBound secondBound
  exact global_frame_eq_of_prior_eq templates
    (sourceKeys firstRaw) (sourceKeys secondRaw)
    firstCompleted secondCompleted firstBound secondBound
    stage history (Nat.le_of_lt within)
    (observed_reached_fixes_global_prior templates full stage history
      (Nat.le_of_lt within) firstRaw secondRaw firstWorld secondWorld
      sameObserved firstReached secondReached)

end Cryptopals.Fault66ObservedFrameEquality
