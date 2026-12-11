import Fault66CompletedPrefixOutputFiber
import Fault66RegeneratedOutputPrefixCausality
import Fault66ActualCompletedHistory
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! At one indexed stage, equality of earlier raw tables and of previously
revealed output values preserves the actual first-success completed path,
provided the completed histories supplied to the two regenerated frame
families agree. The whole-run proof must establish that supplied-history
premise inductively over earlier stages. -/
namespace Cryptopals.Fault66IndexedCompletedStageFiber

open Cryptopals.FaultOracle
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66CurveInputInjective
open Cryptopals.Fault66DirectRecordedPath
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66FirstSuccessSplit
open Cryptopals.Fault66FirstSuccessPrefixInvariance
open Cryptopals.Fault66ConsumedPathQueryCoverage
open Cryptopals.Fault66ProposedHistoryPairs
open Cryptopals.Fault66GlobalPriorPairs
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66IndexedCurrentPrefixCausality
open Cryptopals.Fault66RegeneratedOutputPrefixCausality
open Cryptopals.Fault66IndexedTapeLength
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IdealOutcomeCount

private abbrev order := Cryptopals.ConcreteCurve.challenge60Order
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev RawSource := Fin requests → RawTable

theorem completed_stage_eq_of_prior_raw_and_revealed_outputs
    (templates : Fin 123 → List Nat → SourceFrame)
    (firstRaw secondRaw : RawSource)
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (stage : Fin 123) (known full : List Bool)
    (templateKnown : ∀ history,
      (templates stage history).known = known)
    (templateFull : ∀ history,
      fullBits (templates stage history) = full)
    (firstWorld secondWorld : World) :
    let firstKeys := sourceKeys firstRaw
    let secondKeys := sourceKeys secondRaw
    let firstFrames := globalFrames templates firstKeys completed completedBound
    let secondFrames := globalFrames templates secondKeys completed completedBound
    let firstTrace := hostTrace (firstFrames stage) (firstKeys stage)
      firstWorld attempts []
    let secondTrace := hostTrace (secondFrames stage) (secondKeys stage)
      secondWorld attempts []
    let firstUsed := (firstSuccessSplit
      (fun point => classify (faultOf firstWorld) point known)
      (fun point => oracle (faultOf firstWorld) point point full)
      (pathPoints (hostPoint (firstKeys stage)) [] firstTrace)).1
    let secondUsed := (firstSuccessSplit
      (fun point => classify (faultOf secondWorld) point known)
      (fun point => oracle (faultOf secondWorld) point point full)
      (pathPoints (hostPoint (secondKeys stage)) [] secondTrace)).1
    let firstHistory := firstTrace.take firstUsed.length
    priorRawView stage firstUsed.length firstRaw =
      priorRawView stage firstUsed.length secondRaw →
    (∀ input ∈ priorQuerySet templates stage firstUsed.length
      completed firstHistory
      (priorRawView stage firstUsed.length firstRaw),
      firstWorld input = secondWorld input) →
    firstHistory = secondTrace.take secondUsed.length := by
  intro firstKeys secondKeys firstFrames secondFrames
    firstTrace secondTrace firstUsed secondUsed firstHistory samePrior agree
  let firstPoints :=
    pathPoints (hostPoint (firstKeys stage)) [] firstTrace
  let secondPoints :=
    pathPoints (hostPoint (secondKeys stage)) [] secondTrace
  let firstTarget : Point → Option Bool :=
    fun point => classify (faultOf firstWorld) point known
  let secondTarget : Point → Option Bool :=
    fun point => classify (faultOf secondWorld) point known
  let firstObserve : Point → Bool :=
    fun point => oracle (faultOf firstWorld) point point full
  let secondObserve : Point → Bool :=
    fun point => oracle (faultOf secondWorld) point point full
  have reconstructed := split_reconstructs firstTarget firstObserve firstPoints
  have countLe : firstUsed.length ≤ attempts := by
    have lengths := congrArg List.length reconstructed
    have traceLength := host_trace_length
      (firstFrames stage) (firstKeys stage) firstWorld attempts []
    have pointsLength := path_points_length
      (hostPoint (firstKeys stage)) [] firstTrace
    simp only [List.length_append] at lengths
    change firstUsed.length +
      (firstSuccessSplit firstTarget firstObserve firstPoints).2.length =
      firstPoints.length at lengths
    change firstPoints.length = firstTrace.length at pointsLength
    change firstTrace.length = attempts at traceLength
    omega
  have historyLength : firstHistory.length = firstUsed.length := by
    simp only [firstHistory, List.length_take]
    have traceLength := host_trace_length
      (firstFrames stage) (firstKeys stage) firstWorld attempts []
    change firstTrace.length = attempts at traceLength
    rw [traceLength, Nat.min_eq_left countLe]
  have rawAtHistory :
      priorRawView stage firstHistory.length firstRaw =
      priorRawView stage firstHistory.length secondRaw := by
    rw [historyLength]
    exact samePrior
  have agreeAtHistory : ∀ input ∈ priorQuerySet templates stage
      firstHistory.length completed firstHistory
        (priorRawView stage firstHistory.length firstRaw),
      firstWorld input = secondWorld input := by
    rw [historyLength]
    exact agree
  have firstHistoryPrefix :
      firstTrace.take firstHistory.length = firstHistory := by
    rw [historyLength]
  have traceIff := indexed_current_prefix_iff_of_regenerated_frames
    templates firstRaw secondRaw completed completedBound stage
    firstHistory (by rw [historyLength]; exact countLe)
    rawAtHistory firstWorld secondWorld agreeAtHistory
  have secondHistoryPrefix :
      secondTrace.take firstHistory.length = firstHistory :=
    traceIff.mp firstHistoryPrefix
  have tracePrefixEq :
      firstTrace.take firstUsed.length =
        secondTrace.take firstUsed.length := by
    simpa only [historyLength, firstHistory] using
      secondHistoryPrefix.symm
  have sameRaw : ∀ sourceSlot : Fin requests,
      sourceSlot.val < stage.val * attempts + firstUsed.length →
      firstRaw sourceSlot = secondRaw sourceSlot := by
    intro sourceSlot before
    exact congrFun samePrior ⟨sourceSlot, before⟩
  have sameKeys : ∀ history : List Nat,
      history.length < firstUsed.length →
      firstKeys stage history = secondKeys stage history := by
    intro history inside
    have trialBound : history.length < attempts := by omega
    have before :
        (slot stage ⟨history.length, trialBound⟩).val <
          stage.val * attempts + firstUsed.length := by
      change stage.val * attempts + history.length <
        stage.val * attempts + firstUsed.length
      omega
    exact source_keys_eq_of_prior_raw firstRaw secondRaw stage history
      trialBound (stage.val * attempts + firstUsed.length) before sameRaw
  have pointsPrefixEq :
      firstPoints.take firstUsed.length =
        secondPoints.take firstUsed.length := by
    change (pathPoints (hostPoint (firstKeys stage)) [] firstTrace).take
        firstUsed.length =
      (pathPoints (hostPoint (secondKeys stage)) [] secondTrace).take
        firstUsed.length
    rw [path_points_take, path_points_take, tracePrefixEq]
    apply path_points_eq_of_prior_point_values
    intro history index inside
    have historyBound : history.length < firstUsed.length := by
      have takeBound :
          (secondTrace.take firstUsed.length).length ≤ firstUsed.length :=
        List.length_take_le firstUsed.length secondTrace
      simp only [List.length_nil, Nat.zero_add] at inside
      omega
    unfold hostPoint
    exact congrArg scalarPoint (sameKeys history historyBound)
  have pointsLengthEq : firstPoints.length = secondPoints.length := by
    simp only [firstPoints, secondPoints, path_points_length]
    exact (host_trace_length (firstFrames stage) (firstKeys stage)
      firstWorld attempts []).trans
      (host_trace_length (secondFrames stage) (secondKeys stage)
        secondWorld attempts []).symm
  have firstKnown : ∀ history,
      (firstFrames stage history).known = known := by
    intro history
    rw [global_frames_known_eq]
    exact templateKnown history
  have firstFull : ∀ history,
      fullBits (firstFrames stage history) = full := by
    intro history
    rw [global_frames_full_bits_eq]
    exact templateFull history
  have agreeHistory : ∀ input ∈ historyPairs
      (firstFrames stage) (firstKeys stage) firstHistory,
      firstWorld input = secondWorld input := by
    intro input inHistory
    have inTemplate : input ∈ historyPairs
        (templates stage) (firstKeys stage) firstHistory := by
      rwa [history_pairs_global_frames_eq] at inHistory
    have inGlobal : input ∈ globalPrior templates firstKeys
        completed stage firstHistory :=
      current_stage_pairs_in_global templates firstKeys completed
        stage firstHistory inTemplate
    have priorEq := global_prior_factors_through_prior_raw_view
      templates firstRaw stage firstUsed.length countLe
      completed completedBound firstHistory
      (by simp only [historyLength]; exact Nat.le_refl _)
    apply agree input
    rw [← priorEq]
    exact inGlobal
  have localAgree : ∀ point ∈ firstUsed,
      firstTarget point = secondTarget point ∧
      firstObserve point = secondObserve point := by
    intro point member
    exact consumed_path_observations_eq_of_history_pairs
      (firstFrames stage) (firstKeys stage) firstTrace
      firstTarget firstObserve known full firstKnown firstFull
      firstWorld secondWorld agreeHistory point member
  have usedEq : firstUsed = secondUsed :=
    first_success_used_eq_of_consumed_prefix
      firstTarget secondTarget firstObserve secondObserve
      firstPoints secondPoints pointsLengthEq pointsPrefixEq localAgree
  simpa only [firstHistory, usedEq] using tracePrefixEq

end Cryptopals.Fault66IndexedCompletedStageFiber
