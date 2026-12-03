import GCM64HostSuffixRowEquality
import GCM64SourceRankCertificate
import GCM65SourceFirstWindowTrace65

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The hosts keep raw appended knowledge rows, while the finite controller
canonicalizes after every accepted query. Equal kernels give equal ranks
before and after the same tweak. The source highest-pivot callback therefore
makes the same progress decision as the controller on its first window. -/
namespace Cryptopals.GCM65HostRankCallbackJoin65

open Cryptopals.GCM64CandidateBasis
open Cryptopals.GCM64KnowledgeKernelBridge
open Cryptopals.GCM64HostSuffixRowEquality
open Cryptopals.GCM64OptimizedSelection
open Cryptopals.GCM64OptimizedController
open Cryptopals.GCM64SourceRankCertificate
open Cryptopals.GCM65SourceFirstWindowTrace65
open Cryptopals.GCM65ControllerQueryTrace65

def hostRank (rows : List Nat) : Nat :=
  (Cryptopals.HighestPivotScan.independentRows 128 rows).length

theorem host_rank_eq_controller {hostRows controllerRows : List Nat}
    (same : SameKnowledge hostRows controllerRows) :
    hostRank hostRows =
      (Cryptopals.CompleteBinaryController.result 128 controllerRows.get).rank := by
  have hostCount := Cryptopals.BinaryFreeColumns.computed_count 128 hostRows.get
  have controllerCount :=
    Cryptopals.BinaryFreeColumns.computed_count 128 controllerRows.get
  change (Cryptopals.CompleteBinaryController.result 128 hostRows.get).rank +
      count hostRows = 128 at hostCount
  change (Cryptopals.CompleteBinaryController.result 128 controllerRows.get).rank +
      count controllerRows = 128 at controllerCount
  have sameCount := same_knowledge_count same
  rw [hostRank, highest_pivot_rank_eq_complete_rank]
  omega

def hostImproves {controllerRows : List Nat} (hostRows : List Nat)
    (window : Window controllerRows) (index : Nat) : Bool :=
  decide (hostRank (hostRows ++
    hostSuffix window.proposal.level (emitted window index)) >
      hostRank hostRows)

theorem host_improves_eq_model {hostRows controllerRows : List Nat}
    (same : SameKnowledge hostRows controllerRows)
    (window : Window controllerRows) (index : Nat) :
    hostImproves hostRows window index = improves window index := by
  have afterSame : SameKnowledge
      (hostRows ++ hostSuffix window.proposal.level (emitted window index))
      (appendSuffix controllerRows window.proposal.level (emitted window index)) := by
    rw [host_append_eq_controller_append]
    exact append_suffix_same_knowledge same window.proposal.level
      (emitted window index)
  have before := host_rank_eq_controller same
  have after := host_rank_eq_controller afterSame
  simp only [hostImproves, improves]
  rw [before, after]

def sourceHostTest {controllerRows : List Nat} (hostRows : List Nat)
    (window : Window controllerRows) (observe : Nat -> Bool)
    (index : Nat) : Bool :=
  observe (sourceTweak window index) && hostImproves hostRows window index

theorem source_host_test_eq_source_test {hostRows controllerRows : List Nat}
    (same : SameKnowledge hostRows controllerRows)
    (window : Window controllerRows) (observe : Nat -> Bool)
    (index : Nat) :
    sourceHostTest hostRows window observe index =
      sourceTest window observe index := by
  simp [sourceHostTest, sourceTest, host_improves_eq_model same window index]

private theorem search_indices_congr (testA testB : Nat -> Bool)
    (start fuel : Nat)
    (agree : forall index, start <= index -> index < start + fuel ->
      testA index = testB index) :
    searchIndices testA start fuel = searchIndices testB start fuel := by
  induction fuel generalizing start with
  | zero => rfl
  | succ fuel ih =>
      have first := agree start (by omega) (by omega)
      by_cases accepted : testB start = true
      . have leftAccepted : testA start = true := by rw [first]; exact accepted
        simp [searchIndices, leftAccepted, accepted]
      . have rightRejected : testB start = false := by
          cases value : testB start <;> simp_all
        have leftRejected : testA start = false := by
          rw [first]
          exact rightRejected
        have tailAgree (index : Nat) (lower : start + 1 <= index)
            (upper : index < start + 1 + fuel) : testA index = testB index :=
          agree index (by omega) (by omega)
        simpa [searchIndices, leftRejected, rightRejected] using
          ih (start + 1) tailAgree

def hostScanQueries {controllerRows : List Nat} (hostRows : List Nat)
    (window : Window controllerRows) (observe : Nat -> Bool) : List Nat :=
  (searchIndices (sourceHostTest hostRows window observe) 1
    (2 ^ window.proposal.entries.length - 1)).map (sourceTweak window)

theorem host_scan_queries_eq_controller {hostRows controllerRows : List Nat}
    (same : SameKnowledge hostRows controllerRows)
    (window : Window controllerRows) (observe : Nat -> Bool) :
    hostScanQueries hostRows window observe = scanQueries window observe := by
  have trace :
      searchIndices (sourceHostTest hostRows window observe) 1
        (2 ^ window.proposal.entries.length - 1) =
      searchIndices (sourceTest window observe) 1
        (2 ^ window.proposal.entries.length - 1) := by
    apply search_indices_congr
    intro index _ _
    exact source_host_test_eq_source_test same window observe index
  unfold hostScanQueries
  rw [trace]
  exact source_scan_queries_eq window observe

theorem host_scan_query_count {hostRows controllerRows : List Nat}
    (same : SameKnowledge hostRows controllerRows)
    (window : Window controllerRows) (observe : Nat -> Bool) :
    (hostScanQueries hostRows window observe).length =
      (scan window observe).queries := by
  rw [host_scan_queries_eq_controller same]
  exact scan_queries_length window observe

/- After any common sequence of accepted level/tweak actions, the raw
source rows and canonical controller rows still make identical first-window
rank-callback decisions and issue the same queries. -/
theorem host_scan_after_actions_eq_controller
    (actions : List (Level × Nat))
    (window : Window (controllerAfter (canonical []) actions))
    (observe : Nat -> Bool) :
    hostScanQueries (literalHostAfter [] actions) window observe =
      scanQueries window observe := by
  have initial : SameKnowledge [] (canonical []) := by
    unfold SameKnowledge
    rw [canonical_kernel]
  have retained := literal_shared_actions_preserve_knowledge
    actions [] (canonical []) initial
  exact host_scan_queries_eq_controller retained window observe

end Cryptopals.GCM65HostRankCallbackJoin65
