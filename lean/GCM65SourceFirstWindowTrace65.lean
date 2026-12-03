import GCM65ParametricControllerQueryTrace65
import GCM64VariableWindow

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The hosts' first strided window uses a running Gray XOR. For any
certified window, its queried tweaks and stop point equal the mathematical
finite controller's first-window scan. A correct observation guarantees this
first window contains progress, so later strided starts are unreachable. -/
namespace Cryptopals.GCM65SourceFirstWindowTrace65

open Cryptopals.GCM64OptimizedSelection
open Cryptopals.GCM64OptimizedController
open Cryptopals.GCM65ControllerQueryTrace65

def sourceTweak {rows : List Nat} (window : Window rows) (index : Nat) : Nat :=
  Cryptopals.GCM64VariableWindow.shortRunning (basis window) index

def sourceTest {rows : List Nat} (window : Window rows)
    (observe : Nat -> Bool) (index : Nat) : Bool :=
  observe (sourceTweak window index) && improves window index

def modelTest {rows : List Nat} (window : Window rows)
    (observe : Nat -> Bool) (index : Nat) : Bool :=
  observe (emitted window index) && improves window index

theorem source_tweak_eq_emitted {rows : List Nat} (window : Window rows)
    (index : Nat) (inside : index < 2 ^ window.proposal.entries.length) :
    sourceTweak window index = emitted window index := by
  have width := (window_width window).2
  exact (Cryptopals.GCM64VariableWindow.emitted_eq_short_running
    width (basis window) index inside).symm

theorem source_test_eq_model {rows : List Nat} (window : Window rows)
    (observe : Nat -> Bool) (index : Nat)
    (inside : index < 2 ^ window.proposal.entries.length) :
    sourceTest window observe index = modelTest window observe index := by
  simp [sourceTest, modelTest, source_tweak_eq_emitted window index inside]

private theorem source_search_eq {rows : List Nat} (window : Window rows)
    (observe : Nat -> Bool) (start fuel : Nat)
    (within : start + fuel <= 2 ^ window.proposal.entries.length) :
    (searchIndices (sourceTest window observe) start fuel).map
      (sourceTweak window) =
    (searchIndices (modelTest window observe) start fuel).map
      (emitted window) := by
  induction fuel generalizing start with
  | zero => simp [searchIndices]
  | succ fuel ih =>
      have inside : start < 2 ^ window.proposal.entries.length := by omega
      have sameTweak := source_tweak_eq_emitted window start inside
      have sameTest := source_test_eq_model window observe start inside
      by_cases accepted : modelTest window observe start = true
      . have sourceAccepted : sourceTest window observe start = true := by
          rw [sameTest]
          exact accepted
        simp [searchIndices, sourceAccepted, accepted, sameTweak]
      . have sourceRejected : sourceTest window observe start = false := by
          rw [sameTest]
          cases value : modelTest window observe start <;> simp_all
        simpa [searchIndices, sourceRejected, accepted, sameTweak] using
          ih (start + 1) (by omega)

def sourceScanQueries {rows : List Nat} (window : Window rows)
    (observe : Nat -> Bool) : List Nat :=
  (searchIndices (sourceTest window observe) 1
    (2 ^ window.proposal.entries.length - 1)).map (sourceTweak window)

theorem source_scan_queries_eq {rows : List Nat} (window : Window rows)
    (observe : Nat -> Bool) :
    sourceScanQueries window observe = scanQueries window observe := by
  have positive : 0 < 2 ^ window.proposal.entries.length := by positivity
  have within : 1 + (2 ^ window.proposal.entries.length - 1) <=
      2 ^ window.proposal.entries.length := by omega
  have trace := source_search_eq window observe 1
    (2 ^ window.proposal.entries.length - 1) within
  have testEq : modelTest window observe =
      (fun index => observe (emitted window index) && improves window index) := rfl
  rw [testEq] at trace
  simpa only [sourceScanQueries, scanQueries] using trace

theorem source_scan_queries_count {rows : List Nat} (window : Window rows)
    (observe : Nat -> Bool) :
    (sourceScanQueries window observe).length = (scan window observe).queries := by
  rw [source_scan_queries_eq]
  exact scan_queries_length window observe

end Cryptopals.GCM65SourceFirstWindowTrace65
