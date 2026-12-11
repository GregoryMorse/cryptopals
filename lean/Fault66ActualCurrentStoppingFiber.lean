import Fault66ActualCurrentTracePrefixFiber
import Fault66FirstSuccessReachedPrefix
import Fault66PathPointQueryCoverage
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Conditional on a supplied current trace prefix actually matching the
first source world, its reached-prior raw/output projection determines whether
the first `count` candidate points are consumed in both source worlds. -/
namespace Cryptopals.Fault66ActualCurrentStoppingFiber

open Cryptopals.FaultOracle
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66CurveInputInjective
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66IndexedCurrentPrefixCausality
open Cryptopals.Fault66FirstSuccessCost
open Cryptopals.Fault66FirstSuccessSplit
open Cryptopals.Fault66FirstSuccessReachedPrefix
open Cryptopals.Fault66PathPointQueryCoverage
open Cryptopals.Fault66ProposedHistoryPairs
open Cryptopals.Fault66GlobalPriorPairs
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66ActualCurrentTracePrefixFiber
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

theorem actual_current_reach_count_iff_of_reached_prior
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
    let firstKeys := sourceKeys firstRaw
    let secondKeys := sourceKeys secondRaw
    let firstFrames := globalFrames templates firstKeys
      firstCompleted firstBound
    let secondFrames := globalFrames templates secondKeys
      secondCompleted secondBound
    let firstTrace := hostTrace (firstFrames stage)
      (firstKeys stage) firstWorld attempts []
    let secondTrace := hostTrace (secondFrames stage)
      (secondKeys stage) secondWorld attempts []
    let firstPoints :=
      pathPoints (hostPoint (firstKeys stage)) [] firstTrace
    let secondPoints :=
      pathPoints (hostPoint (secondKeys stage)) [] secondTrace
    let firstTarget : Point → Option Bool :=
      fun point => classify (faultOf firstWorld) point
        (full.take stage.val)
    let secondTarget : Point → Option Bool :=
      fun point => classify (faultOf secondWorld) point
        (full.take stage.val)
    let firstObserve : Point → Bool :=
      fun point => oracle (faultOf firstWorld) point point full
    let secondObserve : Point → Bool :=
      fun point => oracle (faultOf secondWorld) point point full
    firstTrace.take history.length = history →
    priorRawView stage history.length firstRaw =
      priorRawView stage history.length secondRaw →
    (∀ input ∈ priorQuerySet templates stage history.length
      firstCompleted history
      (priorRawView stage history.length firstRaw),
      firstWorld input = secondWorld input) →
    (history.length ≤ (scanWithCounts firstTarget firstObserve
        (firstSuccessSplit firstTarget firstObserve firstPoints).1).2.1 ↔
      history.length ≤ (scanWithCounts secondTarget secondObserve
        (firstSuccessSplit secondTarget secondObserve secondPoints).1).2.1) := by
  intro firstDraws secondDraws firstWorlds secondWorlds
    firstCompleted secondCompleted firstBound secondBound
    firstKeys secondKeys firstFrames secondFrames
    firstTrace secondTrace firstPoints secondPoints
    firstTarget secondTarget firstObserve secondObserve
    firstMatch samePrior agree
  have prefixIff := actual_current_trace_prefix_iff_of_reached_prior
    templates firstRaw secondRaw firstWorld secondWorld full
    stage history bounded samePrior agree
  have secondMatch : secondTrace.take history.length = history :=
    prefixIff.mp firstMatch
  have tracePrefixEq :
      firstTrace.take history.length =
        secondTrace.take history.length :=
    firstMatch.trans secondMatch.symm
  have sameRaw : ∀ sourceSlot : Fin requests,
      sourceSlot.val < stage.val * attempts + history.length →
      firstRaw sourceSlot = secondRaw sourceSlot := by
    intro sourceSlot before
    exact congrFun samePrior ⟨sourceSlot, before⟩
  have sameKeys : ∀ candidateHistory : List Nat,
      candidateHistory.length < history.length →
      firstKeys stage candidateHistory =
        secondKeys stage candidateHistory := by
    intro candidateHistory inside
    have trialBound : candidateHistory.length < attempts := by omega
    have before :
        (slot stage ⟨candidateHistory.length, trialBound⟩).val <
          stage.val * attempts + history.length := by
      change stage.val * attempts + candidateHistory.length <
        stage.val * attempts + history.length
      omega
    exact source_keys_eq_of_prior_raw firstRaw secondRaw stage
      candidateHistory trialBound
      (stage.val * attempts + history.length) before sameRaw
  have pointsPrefixEq :
      firstPoints.take history.length =
        secondPoints.take history.length := by
    change (pathPoints (hostPoint (firstKeys stage)) [] firstTrace).take
        history.length =
      (pathPoints (hostPoint (secondKeys stage)) [] secondTrace).take
        history.length
    rw [path_points_take, path_points_take, tracePrefixEq]
    apply path_points_eq_of_prior_point_values
    intro candidateHistory index inside
    have historyBound : candidateHistory.length < history.length := by
      have takeBound :
          (secondTrace.take history.length).length ≤ history.length :=
        List.length_take_le history.length secondTrace
      simp only [List.length_nil, Nat.zero_add] at inside
      omega
    unfold hostPoint
    exact congrArg scalarPoint (sameKeys candidateHistory historyBound)
  have firstPrefixPoints : firstPoints.take history.length =
      pathPoints (hostPoint (firstKeys stage)) [] history := by
    rw [path_points_take, firstMatch]
  have priorFactor := global_prior_factors_through_prior_raw_view
    templates firstRaw stage history.length bounded
    firstCompleted firstBound history (le_refl _)
  have historyPairsAgree : ∀ input ∈
      historyPairs (templates stage) (firstKeys stage) history,
      firstWorld input = secondWorld input := by
    intro input inHistory
    apply agree input
    rw [← priorFactor]
    exact current_stage_pairs_in_global templates firstKeys
      firstCompleted stage history inHistory
  have localAgree : ∀ point ∈ firstPoints.take history.length,
      firstTarget point = secondTarget point ∧
      firstObserve point = secondObserve point := by
    intro point member
    rw [firstPrefixPoints] at member
    exact host_path_observations_eq_of_history_pairs
      (templates stage) (firstKeys stage) history
      (full.take stage.val) full (templateKnown stage)
      (templateFull stage) firstWorld secondWorld
      historyPairsAgree point member
  exact lazy_scan_reaches_count_iff_of_prefix_agreement
    firstTarget secondTarget firstObserve secondObserve
    firstPoints secondPoints history.length pointsPrefixEq localAgree

def currentStageReachedPrefix {G : Type}
    (trace : List Nat) (points : List G)
    (target : G → Option Bool) (observe : G → Bool)
    (history : List Nat) : Prop :=
  trace.take history.length = history ∧
    history.length ≤ (scanWithCounts target observe
      (firstSuccessSplit target observe points).1).2.1

theorem actual_current_stage_reached_prefix_iff_of_reached_prior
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
    let firstKeys := sourceKeys firstRaw
    let secondKeys := sourceKeys secondRaw
    let firstFrames := globalFrames templates firstKeys
      firstCompleted firstBound
    let secondFrames := globalFrames templates secondKeys
      secondCompleted secondBound
    let firstTrace := hostTrace (firstFrames stage)
      (firstKeys stage) firstWorld attempts []
    let secondTrace := hostTrace (secondFrames stage)
      (secondKeys stage) secondWorld attempts []
    let firstPoints :=
      pathPoints (hostPoint (firstKeys stage)) [] firstTrace
    let secondPoints :=
      pathPoints (hostPoint (secondKeys stage)) [] secondTrace
    let firstTarget : Point → Option Bool :=
      fun point => classify (faultOf firstWorld) point
        (full.take stage.val)
    let secondTarget : Point → Option Bool :=
      fun point => classify (faultOf secondWorld) point
        (full.take stage.val)
    let firstObserve : Point → Bool :=
      fun point => oracle (faultOf firstWorld) point point full
    let secondObserve : Point → Bool :=
      fun point => oracle (faultOf secondWorld) point point full
    priorRawView stage history.length firstRaw =
      priorRawView stage history.length secondRaw →
    (∀ input ∈ priorQuerySet templates stage history.length
      firstCompleted history
      (priorRawView stage history.length firstRaw),
      firstWorld input = secondWorld input) →
    (currentStageReachedPrefix firstTrace firstPoints
      firstTarget firstObserve history ↔
      currentStageReachedPrefix secondTrace secondPoints
        secondTarget secondObserve history) := by
  intro firstDraws secondDraws firstWorlds secondWorlds
    firstCompleted secondCompleted firstBound secondBound
    firstKeys secondKeys firstFrames secondFrames
    firstTrace secondTrace firstPoints secondPoints
    firstTarget secondTarget firstObserve secondObserve
    samePrior agree
  have traceIff := actual_current_trace_prefix_iff_of_reached_prior
    templates firstRaw secondRaw firstWorld secondWorld full
    stage history bounded samePrior agree
  constructor
  · rintro ⟨firstMatch, firstReach⟩
    have reachIff := actual_current_reach_count_iff_of_reached_prior
      templates firstRaw secondRaw firstWorld secondWorld full
      templateKnown templateFull stage history bounded
      firstMatch samePrior agree
    exact ⟨traceIff.mp firstMatch, reachIff.mp firstReach⟩
  · rintro ⟨secondMatch, secondReach⟩
    have firstMatch := traceIff.mpr secondMatch
    have reachIff := actual_current_reach_count_iff_of_reached_prior
      templates firstRaw secondRaw firstWorld secondWorld full
      templateKnown templateFull stage history bounded
      firstMatch samePrior agree
    exact ⟨firstMatch, reachIff.mpr secondReach⟩

end Cryptopals.Fault66ActualCurrentStoppingFiber
