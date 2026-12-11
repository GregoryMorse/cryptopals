import Fault66ActualCompletedOneStageFiber
import Fault66ReachedPriorProjection
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! One reached-history prior projection fixes the actual completed histories
at every strictly earlier stage, even when both source worlds regenerate
their sampled keys and frames separately. No future stage is constrained. -/
namespace Cryptopals.Fault66ActualEarlierCompletedFiber

open Cryptopals.FaultOracle
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66FirstSuccessSplit
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66IndexedTapeLength
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66ActualCompletedStageForm
open Cryptopals.Fault66ActualCompletedOneStageFiber
open Cryptopals.Fault66ReachedPriorProjection
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IdealOutcomeCount

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev RawSource := Fin requests → RawTable

theorem actual_earlier_completed_eq_of_reached_prior
    (templates : Fin 123 → List Nat → SourceFrame)
    (firstRaw secondRaw : RawSource)
    (firstWorld secondWorld : World)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (current : Fin 123) (count : Nat)
    (countBound : count ≤ attempts)
    (currentHistory : List Nat)
    (historyBound : currentHistory.length ≤ count) :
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
    priorRawView current count firstRaw =
      priorRawView current count secondRaw →
    (∀ input ∈ priorQuerySet templates current count
      firstCompleted currentHistory
      (priorRawView current count firstRaw),
      firstWorld input = secondWorld input) →
    ∀ earlier : Fin 123, earlier.val < current.val →
      firstCompleted earlier = secondCompleted earlier := by
  intro firstDraws secondDraws firstWorlds secondWorlds
    firstCompleted secondCompleted same agree
    earlier earlierStage
  let firstBound : ∀ previous,
      (firstCompleted previous).length ≤ attempts :=
    completed_history_bound templates firstDraws firstWorlds full ()
  let firstKeys := sourceKeys firstRaw
  let firstFrames := globalFrames templates firstKeys
    firstCompleted firstBound
  let firstTrace := hostTrace (firstFrames earlier)
    (firstKeys earlier) firstWorld attempts []
  let firstPoints :=
    pathPoints (hostPoint (firstKeys earlier)) [] firstTrace
  let firstTarget : Point → Option Bool :=
    fun point => classify (faultOf firstWorld) point
      (full.take earlier.val)
  let firstObserve : Point → Bool :=
    fun point => oracle (faultOf firstWorld) point point full
  let firstUsed :=
    (firstSuccessSplit firstTarget firstObserve firstPoints).1
  have firstInvariant := completed_history_global_frames_eq
    templates firstDraws firstWorlds full () firstCompleted firstBound
  have firstDirect := completed_history_at_stage_direct
    firstFrames firstDraws firstWorlds full () earlier
  have firstEq : firstCompleted earlier =
      firstTrace.take firstUsed.length := by
    calc
      firstCompleted earlier =
          completedHistory firstFrames firstDraws firstWorlds
            full () earlier := (congrFun firstInvariant earlier).symm
      _ = firstTrace.take firstUsed.length := firstDirect
  have usedBound : firstUsed.length ≤ attempts := by
    have reconstructed := split_reconstructs
      firstTarget firstObserve firstPoints
    have lengths := congrArg List.length reconstructed
    have traceLength := host_trace_length
      (firstFrames earlier) (firstKeys earlier) firstWorld attempts []
    have pointsLength := path_points_length
      (hostPoint (firstKeys earlier)) [] firstTrace
    simp only [List.length_append] at lengths
    change firstUsed.length +
      (firstSuccessSplit firstTarget firstObserve firstPoints).2.length =
      firstPoints.length at lengths
    change firstPoints.length = firstTrace.length at pointsLength
    change firstTrace.length = attempts at traceLength
    omega
  have fiber := earlier_stage_fiber_of_reached_prior
    templates firstRaw secondRaw firstWorld secondWorld
    firstCompleted firstBound current earlier earlierStage
    firstUsed.length usedBound (firstTrace.take firstUsed.length)
    firstEq.symm (List.length_take_le _ _)
    count countBound currentHistory historyBound same agree
  exact actual_completed_stage_eq_of_fiber templates earlier
    firstRaw secondRaw firstWorld secondWorld full
    templateKnown templateFull fiber

end Cryptopals.Fault66ActualEarlierCompletedFiber
