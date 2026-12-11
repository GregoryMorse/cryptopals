import Fault66PathPointQueryCoverage
import Fault66IndexedCurrentPrefixCausality

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! The first-success consumed candidate list is exactly the constructed
point list of the corresponding truncated indexed path. Consequently,
agreement on the history-pair set for that truncated path determines every
classifier and victim observation the first run actually consumed. -/
namespace Cryptopals.Fault66ConsumedPathQueryCoverage

open Cryptopals.FaultOracle
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66FirstSuccessSplit
open Cryptopals.Fault66IndexedCurrentPrefixCausality
open Cryptopals.Fault66PathPointQueryCoverage
open Cryptopals.Fault66ProposedHistoryPairs
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IdealOutcomeCount

private abbrev order := Cryptopals.ConcreteCurve.challenge60Order
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample

theorem first_success_consumed_path_eq
    (keys : List Nat → Fin (order - 1))
    (target : Point → Option Bool) (observe : Point → Bool)
    (trace : List Nat) :
    let points := pathPoints (hostPoint keys) [] trace
    let used := (firstSuccessSplit target observe points).1
    used = pathPoints (hostPoint keys) [] (trace.take used.length) := by
  intro points used
  have reconstructed :
      used ++ (firstSuccessSplit target observe points).2 = points :=
    split_reconstructs target observe points
  have taken := congrArg (List.take used.length) reconstructed
  have takeEq : points.take used.length = used := by
    simpa only [List.take_append_of_le_length (Nat.le_refl used.length),
      List.take_length] using taken.symm
  rw [← path_points_take]
  exact takeEq.symm

theorem consumed_path_observations_eq_of_history_pairs
    (frames : List Nat → SourceFrame)
    (keys : List Nat → Fin (order - 1))
    (trace : List Nat)
    (target : Point → Option Bool) (observe : Point → Bool)
    (known full : List Bool)
    (knownEq : ∀ history, (frames history).known = known)
    (fullEq : ∀ history, fullBits (frames history) = full)
    (first second : World)
    (agree : ∀ input ∈
      historyPairs frames keys
        (trace.take
          ((firstSuccessSplit target observe
            (pathPoints (hostPoint keys) [] trace)).1.length)),
      first input = second input)
    (point : Point)
    (member : point ∈
      (firstSuccessSplit target observe
        (pathPoints (hostPoint keys) [] trace)).1) :
    classify (faultOf first) point known =
        classify (faultOf second) point known ∧
      oracle (faultOf first) point point full =
        oracle (faultOf second) point point full := by
  let used := (firstSuccessSplit target observe
    (pathPoints (hostPoint keys) [] trace)).1
  let completed := trace.take used.length
  have usedEq : used = pathPoints (hostPoint keys) [] completed :=
    first_success_consumed_path_eq keys target observe trace
  change point ∈ used at member
  rw [usedEq] at member
  exact host_path_observations_eq_of_history_pairs frames keys
    completed known full knownEq fullEq first second agree point member

end Cryptopals.Fault66ConsumedPathQueryCoverage
