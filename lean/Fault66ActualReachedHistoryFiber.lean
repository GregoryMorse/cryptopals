import Fault66ActualEarlierSuccessFiber
import Fault66ActualCurrentStoppingFiber

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Factor the source-specific reached-history event into earlier success
results and the current trace/consumed-count event. -/
namespace Cryptopals.Fault66ActualReachedHistoryFiber

open Cryptopals.FaultOracle
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66IndexedLazyPoints
open Cryptopals.Fault66ConcreteObservationLaw
open Cryptopals.Fault66FirstSuccessCost
open Cryptopals.Fault66NativeReachedPrefix
open Cryptopals.Fault66ActualEarlierSuccessFiber
open Cryptopals.Fault66ActualCurrentStoppingFiber
open Cryptopals.Fault66ActualCurrentTracePrefixFiber
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66GlobalFrameTraceInvariance
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66IdealOutcomeCount

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev RawSource := Fin requests → RawTable

theorem indexed_reached_history_iff_prior_and_current {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (full : List Bool)
    (run : Ω) (stage : Fin 123) (history : List Nat) :
    indexedReachedHistory frames draws worlds full run stage
      history.length history ↔
    (∀ earlier : Fin 123, earlier.val < stage.val →
      ∃ bit,
        (scanWithCounts
          (stageTarget (fun sample => faultOf (worlds sample))
            (fun index => full.take index) run earlier.val)
          (stageObserve (fun sample => faultOf (worlds sample))
            full run earlier.val)
          (indexedLazyPoints frames draws worlds full run
            earlier.val)).1 = some bit) ∧
    currentStageReachedPrefix
      (indexedTrace frames draws worlds run stage)
      (indexedPoints frames draws worlds run stage.val)
      (stageTarget (fun sample => faultOf (worlds sample))
        (fun index => full.take index) run stage.val)
      (stageObserve (fun sample => faultOf (worlds sample))
        full run stage.val) history := by
  constructor
  · rintro ⟨⟨prior, count⟩, trace⟩
    exact ⟨prior, trace, count⟩
  · rintro ⟨prior, trace, count⟩
    exact ⟨⟨prior, count⟩, trace⟩

theorem earlier_lazy_result_global_frames_eq
    (templates : Fin 123 → List Nat → SourceFrame)
    (frameKeys : Fin 123 → List Nat →
      Fin (Cryptopals.ConcreteCurve.challenge60Order - 1))
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (raw : RawSource) (world : World) (full : List Bool)
    (earlier : Fin 123) :
    earlierLazyResult
      (globalFrames templates frameKeys completed completedBound)
      raw world full earlier =
    earlierLazyResult templates raw world full earlier := by
  simp only [earlierLazyResult, host_trace_global_frames_eq]

theorem actual_reached_history_iff_of_reached_prior
    (templates : Fin 123 → List Nat → SourceFrame)
    (firstRaw secondRaw : RawSource)
    (firstWorld secondWorld : World)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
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
    let firstFrames := globalFrames templates (sourceKeys firstRaw)
      firstCompleted firstBound
    let secondFrames := globalFrames templates (sourceKeys secondRaw)
      secondCompleted secondBound
    priorRawView stage history.length firstRaw =
      priorRawView stage history.length secondRaw →
    (∀ input ∈ priorQuerySet templates stage history.length
      firstCompleted history
      (priorRawView stage history.length firstRaw),
      firstWorld input = secondWorld input) →
    (indexedReachedHistory firstFrames firstDraws firstWorlds
      full () stage history.length history ↔
    indexedReachedHistory secondFrames secondDraws secondWorlds
      full () stage history.length history) := by
  intro firstDraws secondDraws firstWorlds secondWorlds
    firstCompleted secondCompleted firstBound secondBound
    firstFrames secondFrames samePrior agree
  have earlierEq (earlier : Fin 123)
      (before : earlier.val < stage.val) :
      earlierLazyResult firstFrames firstRaw firstWorld full earlier =
        earlierLazyResult secondFrames secondRaw secondWorld full earlier := by
    calc
      _ = earlierLazyResult templates firstRaw firstWorld full earlier :=
        earlier_lazy_result_global_frames_eq templates
          (sourceKeys firstRaw) firstCompleted firstBound
          firstRaw firstWorld full earlier
      _ = earlierLazyResult templates secondRaw secondWorld full earlier :=
        actual_earlier_lazy_result_eq_of_reached_prior
          templates firstRaw secondRaw firstWorld secondWorld full
          templateKnown templateFull stage history.length bounded
          history (le_refl _) earlier before samePrior agree
      _ = _ :=
        (earlier_lazy_result_global_frames_eq templates
          (sourceKeys secondRaw) secondCompleted secondBound
          secondRaw secondWorld full earlier).symm
  have firstNorm := indexed_reached_history_iff_prior_and_current
    firstFrames firstDraws firstWorlds full () stage history
  have secondNorm := indexed_reached_history_iff_prior_and_current
    secondFrames secondDraws secondWorlds full () stage history
  have priorIff :
      (∀ earlier : Fin 123, earlier.val < stage.val →
        ∃ bit, earlierLazyResult firstFrames firstRaw firstWorld
          full earlier = some bit) ↔
      (∀ earlier : Fin 123, earlier.val < stage.val →
        ∃ bit, earlierLazyResult secondFrames secondRaw secondWorld
          full earlier = some bit) := by
    constructor
    · intro prior earlier before
      obtain ⟨bit, hit⟩ := prior earlier before
      exact ⟨bit, (earlierEq earlier before).symm.trans hit⟩
    · intro prior earlier before
      obtain ⟨bit, hit⟩ := prior earlier before
      exact ⟨bit, (earlierEq earlier before).trans hit⟩
  have currentIff := actual_current_stage_reached_prefix_iff_of_reached_prior
    templates firstRaw secondRaw firstWorld secondWorld full
    templateKnown templateFull stage history bounded samePrior agree
  have firstTargetEq :
      stageTarget (fun sample => faultOf (firstWorlds sample))
        (fun index => full.take index) () stage.val =
      (fun point : Point => classify (faultOf firstWorld) point
        (full.take stage.val)) := by
    funext point
    simp only [stageTarget, stage.isLt, ite_true]
    rfl
  have secondTargetEq :
      stageTarget (fun sample => faultOf (secondWorlds sample))
        (fun index => full.take index) () stage.val =
      (fun point : Point => classify (faultOf secondWorld) point
        (full.take stage.val)) := by
    funext point
    simp only [stageTarget, stage.isLt, ite_true]
    rfl
  have firstObserveEq :
      stageObserve (fun sample => faultOf (firstWorlds sample))
        full () stage.val =
      (fun point : Point => oracle (faultOf firstWorld)
        point point full) := by
    funext point
    simp only [stageObserve, stage.isLt, ite_true]
    rfl
  have secondObserveEq :
      stageObserve (fun sample => faultOf (secondWorlds sample))
        full () stage.val =
      (fun point : Point => oracle (faultOf secondWorld)
        point point full) := by
    funext point
    simp only [stageObserve, stage.isLt, ite_true]
    rfl
  have indexedCurrentIff :
      currentStageReachedPrefix
        (indexedTrace firstFrames firstDraws firstWorlds () stage)
        (indexedPoints firstFrames firstDraws firstWorlds () stage.val)
        (stageTarget (fun sample => faultOf (firstWorlds sample))
          (fun index => full.take index) () stage.val)
        (stageObserve (fun sample => faultOf (firstWorlds sample))
          full () stage.val) history ↔
      currentStageReachedPrefix
        (indexedTrace secondFrames secondDraws secondWorlds () stage)
        (indexedPoints secondFrames secondDraws secondWorlds () stage.val)
        (stageTarget (fun sample => faultOf (secondWorlds sample))
          (fun index => full.take index) () stage.val)
        (stageObserve (fun sample => faultOf (secondWorlds sample))
          full () stage.val) history := by
    simp only [indexed_points_at_stage, indexedTrace,
      firstTargetEq, secondTargetEq,
      firstObserveEq, secondObserveEq]
    exact currentIff
  rw [firstNorm, secondNorm]
  constructor
  · rintro ⟨prior, current⟩
    refine ⟨?_, ?_⟩
    · have secondPrior := priorIff.mp (by
        intro earlier before
        obtain ⟨bit, hit⟩ := prior earlier before
        refine ⟨bit, ?_⟩
        rw [earlier_lazy_result_eq_indexed]
        exact hit)
      intro earlier before
      obtain ⟨bit, hit⟩ := secondPrior earlier before
      exact ⟨bit,
        (earlier_lazy_result_eq_indexed secondFrames secondRaw
          secondWorld full earlier).symm.trans hit⟩
    · exact indexedCurrentIff.mp current
  · rintro ⟨prior, current⟩
    refine ⟨?_, ?_⟩
    · have firstPrior := priorIff.mpr (by
        intro earlier before
        obtain ⟨bit, hit⟩ := prior earlier before
        refine ⟨bit, ?_⟩
        rw [earlier_lazy_result_eq_indexed]
        exact hit)
      intro earlier before
      obtain ⟨bit, hit⟩ := firstPrior earlier before
      exact ⟨bit,
        (earlier_lazy_result_eq_indexed firstFrames firstRaw
          firstWorld full earlier).symm.trans hit⟩
    · exact indexedCurrentIff.mpr current

end Cryptopals.Fault66ActualReachedHistoryFiber
