import Fault66TracePrefixQueryInvariance
import Fault66FirstSuccessPrefixInvariance
import Fault66IndexedTapeLength
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! For fixed stage frames and keys, agreement on exactly the output pairs
recorded by the first run's consumed path forces equal completed histories.
No equality of the unread trace suffix or its output values is assumed. -/
namespace Cryptopals.Fault66CompletedPrefixOutputFiber

open Cryptopals.FaultOracle
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66FirstSuccessSplit
open Cryptopals.Fault66FirstSuccessPrefixInvariance
open Cryptopals.Fault66TracePrefixQueryInvariance
open Cryptopals.Fault66ConsumedPathQueryCoverage
open Cryptopals.Fault66ProposedHistoryPairs
open Cryptopals.Fault66IndexedCurrentPrefixCausality
open Cryptopals.Fault66IndexedTapeLength
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IdealOutcomeCount

private abbrev order := Cryptopals.ConcreteCurve.challenge60Order
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample

theorem completed_path_eq_of_consumed_output_agreement
    (frames : List Nat → SourceFrame)
    (keys : List Nat → Fin (order - 1))
    (known full : List Bool)
    (knownEq : ∀ history, (frames history).known = known)
    (fullEq : ∀ history, fullBits (frames history) = full)
    (first second : World)
    (remaining : Nat) :
    let firstTrace := hostTrace frames keys first remaining []
    let secondTrace := hostTrace frames keys second remaining []
    let firstUsed := (firstSuccessSplit
      (fun point => classify (faultOf first) point known)
      (fun point => oracle (faultOf first) point point full)
      (pathPoints (hostPoint keys) [] firstTrace)).1
    let secondUsed := (firstSuccessSplit
      (fun point => classify (faultOf second) point known)
      (fun point => oracle (faultOf second) point point full)
      (pathPoints (hostPoint keys) [] secondTrace)).1
    (∀ input ∈ historyPairs frames keys
      (firstTrace.take firstUsed.length), first input = second input) →
    firstTrace.take firstUsed.length =
      secondTrace.take secondUsed.length := by
  intro firstTrace secondTrace firstUsed secondUsed agree
  let firstPoints := pathPoints (hostPoint keys) [] firstTrace
  let secondPoints := pathPoints (hostPoint keys) [] secondTrace
  let firstTarget : Point → Option Bool :=
    fun point => classify (faultOf first) point known
  let secondTarget : Point → Option Bool :=
    fun point => classify (faultOf second) point known
  let firstObserve : Point → Bool :=
    fun point => oracle (faultOf first) point point full
  let secondObserve : Point → Bool :=
    fun point => oracle (faultOf second) point point full
  have reconstructed := split_reconstructs firstTarget firstObserve firstPoints
  have countLe : firstUsed.length ≤ remaining := by
    have lengths := congrArg List.length reconstructed
    have traceLength := host_trace_length frames keys first remaining []
    have pointsLength := path_points_length (hostPoint keys) [] firstTrace
    simp only [List.length_append] at lengths
    change firstUsed.length +
      (firstSuccessSplit firstTarget firstObserve firstPoints).2.length =
      firstPoints.length at lengths
    change firstPoints.length = firstTrace.length at pointsLength
    change firstTrace.length = remaining at traceLength
    omega
  have tracePrefixEq :
      firstTrace.take firstUsed.length =
        secondTrace.take firstUsed.length :=
    host_trace_prefix_eq_of_history_pair_agreement
      frames keys first second remaining firstUsed.length countLe agree
  have pointsPrefixEq :
      firstPoints.take firstUsed.length =
        secondPoints.take firstUsed.length := by
    change (pathPoints (hostPoint keys) [] firstTrace).take
        firstUsed.length =
      (pathPoints (hostPoint keys) [] secondTrace).take
        firstUsed.length
    rw [path_points_take, path_points_take, tracePrefixEq]
  have pointsLengthEq : firstPoints.length = secondPoints.length := by
    simp only [firstPoints, secondPoints, path_points_length]
    exact (host_trace_length frames keys first remaining []).trans
      (host_trace_length frames keys second remaining []).symm
  have localAgree : ∀ point ∈ firstUsed,
      firstTarget point = secondTarget point ∧
      firstObserve point = secondObserve point := by
    intro point member
    exact consumed_path_observations_eq_of_history_pairs
      frames keys firstTrace firstTarget firstObserve known full
      knownEq fullEq first second agree point member
  have usedEq : firstUsed = secondUsed :=
    first_success_used_eq_of_consumed_prefix
      firstTarget secondTarget firstObserve secondObserve
      firstPoints secondPoints pointsLengthEq pointsPrefixEq localAgree
  simpa only [usedEq] using tracePrefixEq

end Cryptopals.Fault66CompletedPrefixOutputFiber
