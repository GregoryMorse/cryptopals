import LllParameterDefault62

set_option autoImplicit false

/-! The source reducer leaves an already strictly size-reduced basis
unchanged when its Lovász tests pass. It still performs the forward visits. -/
namespace Cryptopals.LllStrictReduced62

open LllDescendingReduction62 LllParameterControl62 LllParameterTermination62
open LllReductionState62 LllSizeReduction62 LllStateInitialization62
open LllTermination62 (Result)

theorem nearest_eq_zero_iff (value : Rat) : nearest value = 0 ↔ |value| < (1 : Rat) / 2 := by
  constructor
  · intro rounded
    have closed : |value| ≤ (1 : Rat) / 2 := by
      simpa only [rounded, Int.cast_zero, sub_zero] using nearest_error_half value
    by_contra notStrict
    have boundary := closed.antisymm (le_of_not_gt notStrict)
    by_cases negative : value < 0
    · rw [abs_of_neg negative] at boundary
      have tie : value = -(1 : Rat) / 2 := by linarith
      rw [tie] at rounded
      exact (by decide +kernel : nearest (-(1 : Rat) / 2) ≠ 0) rounded
    · rw [abs_of_nonneg (le_of_not_gt negative)] at boundary
      rw [boundary] at rounded
      exact (by decide +kernel : nearest ((1 : Rat) / 2) ≠ 0) rounded
  · intro small
    obtain ⟨lower, upper⟩ := abs_lt.mp small
    obtain ⟨errorLower, errorUpper⟩ := abs_le.mp (nearest_error_half value)
    have roundLower : (-1 : Int) < nearest value := by
      exact_mod_cast (show (-1 : Rat) < (nearest value : Rat) by linarith)
    have roundUpper : nearest value < (1 : Int) := by
      exact_mod_cast (show (nearest value : Rat) < (1 : Rat) by linarith)
    omega

private theorem prefix_unchanged {m n : Nat} (state : State m n) (row : Fin m)
    (strict : ∀ column, column < row → |state.mu row column| < (1 : Rat) / 2)
    (count : Nat) (bounded : count ≤ row.val) : reducePrefix state row count bounded = state := by
  induction count with
  | zero => rfl
  | succ previous ih =>
    let column : Fin m := ⟨previous, by omega⟩
    have before : column < row := by change previous < row.val; omega
    have one : reduceNearest state row column = state := by
      rw [reduceNearest, (nearest_eq_zero_iff _).mpr (strict column before), zero_reduction]
    change reducePrefix (reduceNearest state row column) row previous (by omega) = _
    rw [one]
    exact ih (by omega)

theorem iteration_forward_unchanged (parameter : Parameter) {m n : Nat} (state : State m n)
    (index : Nat) (lower : 1 ≤ index) (upper : index < m)
    (strict : ∀ row column, column < row → |state.mu row column| < (1 : Rat) / 2)
    (lovasz : ∀ row : Fin m, 0 < row.val → passes parameter state row) :
    iteration parameter state index lower upper = (state, index + 1) := by
  let row : Fin m := ⟨index, upper⟩
  have unchanged := prefix_unchanged state row (strict row) index le_rfl
  have passed := lovasz row (by change 0 < index; omega)
  simp only [passes, row, LllReducedPrefix62.previous] at passed
  dsimp only [iteration]
  rw [unchanged]
  simp only [passed, ite_true]

theorem execution_unique (parameter : Parameter) {m n : Nat} {state first second : State m n}
    {index firstSteps secondSteps : Nat} (left : Execution parameter state index first firstSteps)
    (right : Execution parameter state index second secondSteps) :
    first = second ∧ firstSteps = secondSteps := by
  induction left generalizing second secondSteps with
  | done state index ended =>
    cases right with
    | done => exact ⟨rfl, rfl⟩
    | step state index lower upper finalState steps tail => omega
  | step state index lower upper finalState steps tail ih =>
    cases right with
    | done state index ended => omega
    | step state index lower' upper' finalState' steps' tail' =>
      obtain ⟨same, count⟩ := ih tail'
      exact ⟨same, congrArg (fun value => value + 1) count⟩

private theorem forward_execution (parameter : Parameter) {m n : Nat} (state : State m n)
    (strict : ∀ row column, column < row → |state.mu row column| < (1 : Rat) / 2)
    (lovasz : ∀ row : Fin m, 0 < row.val → passes parameter state row)
    (index : Nat) (lower : 1 ≤ index) : Execution parameter state index state (m - index) := by
  by_cases active : index < m
  · have next := forward_execution parameter state strict lovasz (index + 1) (by omega)
    have iterationResult := iteration_forward_unchanged parameter state index lower active strict lovasz
    have count : m - index = (m - (index + 1)) + 1 := by omega
    rw [count]
    apply Execution.step state index lower active
    simpa only [iterationResult] using next
  · rw [Nat.sub_eq_zero_of_le (Nat.le_of_not_lt active)]
    exact Execution.done state index (Nat.le_of_not_lt active)
termination_by m - index
decreasing_by omega

theorem finish_unchanged (parameter : Parameter) {m n : Nat} (state : State m n)
    (valid : Valid state) (index : Nat) (lower : 1 ≤ index) (upper : index ≤ m)
    (strict : ∀ row column, column < row → |state.mu row column| < (1 : Rat) / 2)
    (lovasz : ∀ row : Fin m, 0 < row.val → passes parameter state row) :
    finish parameter state valid index lower upper = ⟨state, m - index⟩ := by
  obtain ⟨same, count⟩ := execution_unique parameter
    (finish_execution parameter state valid index lower upper)
    (forward_execution parameter state strict lovasz index lower)
  exact congrArg₂ Result.mk same count

theorem reduction_unchanged (parameter : Parameter) {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (strict : ∀ row column, column < row → |(initialState basis).mu row column| < (1 : Rat) / 2)
    (lovasz : ∀ row : Fin m, 0 < row.val → passes parameter (initialState basis) row) :
    reduceIndependent parameter basis independent = ⟨initialState basis, m - 1⟩ := by
  by_cases nonempty : 1 ≤ m
  · simpa only [reduceIndependent, dite_eq_left nonempty] using
      finish_unchanged parameter (initialState basis) (initialized_valid basis independent)
        1 le_rfl nonempty strict lovasz
  · simp only [reduceIndependent, dite_eq_right nonempty, Nat.sub_eq_zero_of_le (by omega : m ≤ 1)]

theorem default_reduction_unchanged {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (strict : ∀ row column, column < row → |(initialState basis).mu row column| < (1 : Rat) / 2)
    (lovasz : ∀ row : Fin m, 0 < row.val → passes defaultParameter (initialState basis) row) :
    LllCompleteReduction62.reduceIndependent basis independent = ⟨initialState basis, m - 1⟩ := by
  rw [← LllParameterDefault62.reduction_default]
  exact reduction_unchanged defaultParameter basis independent strict lovasz

end Cryptopals.LllStrictReduced62
