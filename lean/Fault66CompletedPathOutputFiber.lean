import Fault66ConsumedPathQueryCoverage
import Fault66FirstSuccessObservationInvariance

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! For a fixed stage's frame/key functions, complete trace equality and
agreement of shared outputs on the first run's actually consumed history-pair
set force equality of the two consumed histories. The proof does not inspect
unread candidate outputs. The next indexed-source step must derive the trace
equality and query-set agreement from the finite past source fiber. -/
namespace Cryptopals.Fault66CompletedPathOutputFiber

open Cryptopals.FaultOracle
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66FirstSuccessSplit
open Cryptopals.Fault66FirstSuccessObservationInvariance
open Cryptopals.Fault66ConsumedPathQueryCoverage
open Cryptopals.Fault66ProposedHistoryPairs
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IdealOutcomeCount

private abbrev order := Cryptopals.ConcreteCurve.challenge60Order
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample

theorem completed_path_eq_of_history_output_agreement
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
    firstTrace = secondTrace →
    (∀ input ∈ historyPairs frames keys
      (firstTrace.take firstUsed.length), first input = second input) →
    firstTrace.take firstUsed.length =
      secondTrace.take secondUsed.length := by
  intro firstTrace secondTrace firstUsed secondUsed traceEq agree
  have localAgree : ∀ point ∈ firstUsed,
      classify (faultOf first) point known =
        classify (faultOf second) point known ∧
      oracle (faultOf first) point point full =
        oracle (faultOf second) point point full := by
    intro point member
    exact consumed_path_observations_eq_of_history_pairs
      frames keys firstTrace
      (fun candidate => classify (faultOf first) candidate known)
      (fun candidate => oracle (faultOf first) candidate candidate full)
      known full knownEq fullEq first second agree point member
  have splitEq := first_success_split_eq_of_consumed_agreement
    (fun point => classify (faultOf first) point known)
    (fun point => classify (faultOf second) point known)
    (fun point => oracle (faultOf first) point point full)
    (fun point => oracle (faultOf second) point point full)
    (pathPoints (hostPoint keys) [] firstTrace) localAgree
  have usedEq : firstUsed = secondUsed := by
    simpa only [firstUsed, secondUsed, traceEq] using
      congrArg Prod.fst splitEq
  rw [traceEq, usedEq]

end Cryptopals.Fault66CompletedPathOutputFiber
