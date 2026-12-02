import PolynomialCheckedSourceSelectorBitWork63
import PolynomialCheckedSourceEdfAggregate63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000

/-! A single branch-sensitive trace of the checked source EDF tree. Its
charge joins selector field work, source quotient division, candidate-count
work, leaf append cells, and the split control on the same recursion. -/
namespace Cryptopals.PolynomialCheckedEdfExecutionTrace63

open GF128WordPolynomial GF128WordEDF EdfProperGcd63
open EdfSource63 EdfWork63
open PolynomialCheckedSourceSelectorBitWork63
open PolynomialCheckedSourceEdfQuotientBitWork63
open PolynomialCheckedSourceEdfAppendWork63

def runWithWork (state : EDFBucket) : EdfSource63.Result × Nat :=
  match found : selectSeed state with
  | none =>
      (⟨[state], 0⟩, selectorBitCharge state + selectionWork state)
  | some seed =>
      let children := construct state seed (select_sound state seed found)
      let left := runWithWork children.left
      let right := runWithWork children.right
      (⟨left.1.leaves ++ right.1.leaves,
        left.1.splits + right.1.splits + 1⟩,
        selectorBitCharge state + selectionWork state +
        sourceQuotientBitCharge state seed +
        left.2 + right.2 + left.1.leaves.length + 1)
  termination_by (denote state.value).natDegree
  decreasing_by
    · exact (construct state seed (select_sound state seed found)).left_strict
    · exact (construct state seed (select_sound state seed found)).right_strict

theorem run_result (state : EDFBucket) :
    (runWithWork state).1 = run state := by
  rw [runWithWork]
  split
  · rename_i exhausted
    rw [run_at_none state exhausted]
  · rename_i seed found
    let children := construct state seed (select_sound state seed found)
    rw [run_at_some state seed found]
    dsimp only
    rw [run_result children.left, run_result children.right]
  termination_by (denote state.value).natDegree
  decreasing_by
    all_goals first | exact children.left_strict | exact children.right_strict

theorem run_charge (state : EDFBucket) :
    (runWithWork state).2 =
      selectorTreeCharge state + quotientTreeWork state +
        sourceListedWork state := by
  rw [runWithWork]
  split
  · rename_i exhausted
    dsimp only
    rw [selector_tree_at_none state exhausted,
      quotient_tree_at_none state exhausted]
    unfold sourceListedWork
    rw [gcd_work_at_none state exhausted,
      append_work_at_none state exhausted,
      run_at_none state exhausted]
    simp only [selector_bit_charge_zero_at_none state exhausted,
      selection_work_zero state exhausted, Nat.add_zero]
  · rename_i seed found
    let children := construct state seed (select_sound state seed found)
    have left := run_charge children.left
    have right := run_charge children.right
    have leftResult := run_result children.left
    have leftLength := congrArg
      (fun result : EdfSource63.Result => result.leaves.length) leftResult
    have selectorEq := selector_tree_at_some state seed found
    change selectorTreeCharge state =
      selectorBitCharge state + selectorTreeCharge children.left +
        selectorTreeCharge children.right at selectorEq
    have quotientEq := quotient_tree_at_some state seed found
    change quotientTreeWork state =
      sourceQuotientBitCharge state seed +
        quotientTreeWork children.left + quotientTreeWork children.right at quotientEq
    have gcdEq := gcd_work_at_some state seed found
    change gcdWork state =
      selectionWork state + gcdWork children.left + gcdWork children.right at gcdEq
    have appendEq := append_work_at_some state seed found
    change appendWork state =
      (run children.left).leaves.length +
        appendWork children.left + appendWork children.right at appendEq
    have runEq := congrArg EdfSource63.Result.splits
      (run_at_some state seed found)
    change (run state).splits =
      (run children.left).splits + (run children.right).splits + 1 at runEq
    unfold sourceListedWork at left right ⊢
    dsimp only
    change selectorBitCharge state + selectionWork state +
        sourceQuotientBitCharge state seed +
        (runWithWork children.left).2 +
        (runWithWork children.right).2 +
        (runWithWork children.left).1.leaves.length + 1 =
      selectorTreeCharge state + quotientTreeWork state +
        (gcdWork state + appendWork state + (run state).splits)
    omega
  termination_by (denote state.value).natDegree
  decreasing_by
    all_goals first | exact children.left_strict | exact children.right_strict
end Cryptopals.PolynomialCheckedEdfExecutionTrace63