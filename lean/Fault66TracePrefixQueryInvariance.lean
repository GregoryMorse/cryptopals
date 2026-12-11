import Fault66CompletedPathOutputFiber
import Fault66IndexedOutputPrefixCausality

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! A trace's first `count` choices need only the output pairs proposed on
that same prefix. Outputs on the unread suffix play no role. This is a
deterministic prefix interface for the actual completed-history fiber. -/
namespace Cryptopals.Fault66TracePrefixQueryInvariance

open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66HostTraceQueryInvariance
open Cryptopals.Fault66IndexedOutputPrefixCausality
open Cryptopals.Fault66ProposedHistoryPairs
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IdealOutcomeCount

private abbrev order := Cryptopals.ConcreteCurve.challenge60Order
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample

theorem host_trace_prefix_eq_of_history_pair_agreement
    (frames : List Nat → SourceFrame)
    (keys : List Nat → Fin (order - 1))
    (first second : World)
    (remaining count : Nat)
    (bounded : count ≤ remaining)
    (agree : ∀ input ∈ historyPairs frames keys
      ((hostTrace frames keys first remaining []).take count),
      first input = second input) :
    (hostTrace frames keys first remaining []).take count =
      (hostTrace frames keys second remaining []).take count := by
  have firstShort := host_trace_take_of_bounded
    frames keys first remaining [] count bounded
  have secondShort := host_trace_take_of_bounded
    frames keys second remaining [] count bounded
  have agreeQueries : ∀ input ∈ queryPairs frames keys first count [],
      first input = second input := by
    intro input queried
    have covered := query_pairs_subset_history_pairs
      frames keys first count [] queried
    apply agree input
    simpa only [List.nil_append, ← firstShort] using covered
  have shortEq := host_trace_eq_of_query_agreement
    frames keys first second count [] agreeQueries
  exact firstShort.trans (shortEq.trans secondShort.symm)

end Cryptopals.Fault66TracePrefixQueryInvariance
