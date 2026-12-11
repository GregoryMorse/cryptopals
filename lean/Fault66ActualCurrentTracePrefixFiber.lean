import Fault66ActualEarlierCompletedFiber
import Fault66RegeneratedOutputPrefixCausality
import Fault66NativeReachedPrefix

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! The current actual indexed trace-prefix event is fixed by the reached
raw/output projection. Each source world computes its own completed histories
and installs its own global-prior frames; no common completed array is supplied.
This is the trace part of the reached-history event, not its stopping test. -/
namespace Cryptopals.Fault66ActualCurrentTracePrefixFiber

open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66GlobalFrameTraceInvariance
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66RegeneratedOutputPrefixCausality
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66NativeReachedPrefix
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66IndexedLazyPoints

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev RawSource := Fin requests → RawTable

theorem actual_current_trace_prefix_iff_of_reached_prior
    (templates : Fin 123 → List Nat → SourceFrame)
    (firstRaw secondRaw : RawSource)
    (firstWorld secondWorld : World)
    (full : List Bool)
    (stage : Fin 123) (history : List Nat)
    (bounded : history.length ≤ attempts) :
    let firstDraws : Fin requests → Unit → RawTable :=
      fun sourceSlot _ => firstRaw sourceSlot
    let secondDraws : Fin requests → Unit → RawTable :=
      fun sourceSlot _ => secondRaw sourceSlot
    let firstWorlds : Unit → World := fun _ => firstWorld
    let secondWorlds : Unit → World := fun _ => secondWorld
    let firstCompleted :=
      completedHistory templates firstDraws firstWorlds full ()
    let secondCompleted :=
      completedHistory templates secondDraws secondWorlds full ()
    let firstBound : ∀ previous,
      (firstCompleted previous).length ≤ attempts :=
      completed_history_bound templates firstDraws firstWorlds full ()
    let secondBound : ∀ previous,
      (secondCompleted previous).length ≤ attempts :=
      completed_history_bound templates secondDraws secondWorlds full ()
    let firstKeys := sourceKeys firstRaw
    let secondKeys := sourceKeys secondRaw
    let firstFrames := globalFrames templates firstKeys
      firstCompleted firstBound
    let secondFrames := globalFrames templates secondKeys
      secondCompleted secondBound
    priorRawView stage history.length firstRaw =
      priorRawView stage history.length secondRaw →
    (∀ input ∈ priorQuerySet templates stage history.length
      firstCompleted history
      (priorRawView stage history.length firstRaw),
      firstWorld input = secondWorld input) →
    ((hostTrace (firstFrames stage) (firstKeys stage)
      firstWorld attempts []).take history.length = history ↔
    (hostTrace (secondFrames stage) (secondKeys stage)
      secondWorld attempts []).take history.length = history) := by
  intro firstDraws secondDraws firstWorlds secondWorlds
    firstCompleted secondCompleted firstBound secondBound
    firstKeys secondKeys firstFrames secondFrames same agree
  let interimSecondFrames :=
    globalFrames templates secondKeys firstCompleted firstBound
  have core := indexed_current_prefix_iff_of_regenerated_frames
    templates firstRaw secondRaw firstCompleted firstBound
    stage history bounded same firstWorld secondWorld agree
  have replacement :
      hostTrace (interimSecondFrames stage) (secondKeys stage)
        secondWorld attempts [] =
      hostTrace (secondFrames stage) (secondKeys stage)
        secondWorld attempts [] := by
    calc
      _ = hostTrace (templates stage) (secondKeys stage)
          secondWorld attempts [] :=
        host_trace_global_frames_eq templates secondKeys secondKeys
          firstCompleted firstBound stage secondWorld attempts []
      _ = _ :=
        (host_trace_global_frames_eq templates secondKeys secondKeys
          secondCompleted secondBound stage secondWorld attempts []).symm
  exact core.trans (by rw [replacement])

theorem indexed_reached_trial_global_frames_iff {Ω : Type*}
    (templates : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (full : List Bool)
    (run : Ω) (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (stage : Fin 123) (count : Nat) :
    indexedReachedTrial
      (globalFrames templates (sampledKeys draws run)
        completed completedBound)
      draws worlds full run stage count ↔
    indexedReachedTrial templates draws worlds full run
      stage count := by
  constructor
  · rintro ⟨earlierSuccess, currentCount⟩
    constructor
    · intro earlier before
      simpa only [indexed_lazy_points_global_frames_eq templates
        draws worlds full run completed completedBound earlier] using
        earlierSuccess earlier before
    · simpa only [indexed_lazy_points_global_frames_eq templates
        draws worlds full run completed completedBound stage] using
        currentCount
  · rintro ⟨earlierSuccess, currentCount⟩
    constructor
    · intro earlier before
      simpa only [indexed_lazy_points_global_frames_eq templates
        draws worlds full run completed completedBound earlier] using
        earlierSuccess earlier before
    · simpa only [indexed_lazy_points_global_frames_eq templates
        draws worlds full run completed completedBound stage] using
        currentCount

theorem indexed_reached_history_global_frames_iff {Ω : Type*}
    (templates : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (full : List Bool)
    (run : Ω) (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (stage : Fin 123) (count : Nat)
    (history : List Nat) :
    indexedReachedHistory
      (globalFrames templates (sampledKeys draws run)
        completed completedBound)
      draws worlds full run stage count history ↔
    indexedReachedHistory templates draws worlds full run
      stage count history := by
  constructor
  · rintro ⟨reached, observed⟩
    refine ⟨(indexed_reached_trial_global_frames_iff
      templates draws worlds full run completed completedBound
      stage count).mp reached, ?_⟩
    simpa only [indexed_trace_global_frames_eq] using observed
  · rintro ⟨reached, observed⟩
    refine ⟨(indexed_reached_trial_global_frames_iff
      templates draws worlds full run completed completedBound
      stage count).mpr reached, ?_⟩
    simpa only [indexed_trace_global_frames_eq] using observed

end Cryptopals.Fault66ActualCurrentTracePrefixFiber
