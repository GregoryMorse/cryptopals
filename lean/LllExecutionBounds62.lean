import LllMagnitudeBits62

set_option autoImplicit false

/-! Bounds at every actually reached source state, and every internal
descending frontier starting at that state. Reachability uses the literal
outer iteration, including its branch test and index update. -/
namespace Cryptopals.LllExecutionBounds62

open LllReductionState62 LllGramSchmidtUpdates62 LllNormBounds62 LllRowBounds62
open LllWeightGrowth62 LllPartialReduction62 LllMagnitudeBits62 LllReducedPrefix62
open LllIteration62 LllTermination62 LllStateInitialization62 LllCompleteReduction62

inductive Reached {m n : Nat} (start : State m n) (startIndex : Nat) : State m n → Nat → Prop where
  | initial : Reached start startIndex start startIndex
  | next {state : State m n} {index : Nat} (prior : Reached start startIndex state index)
      (lower : 1 ≤ index) (upper : index < m) :
      Reached start startIndex (iteration state index lower upper).1 (iteration state index lower upper).2

theorem reached_invariants {m n : Nat} {start state : State m n} {startIndex index : Nat}
    (reached : Reached start startIndex state index) (bound : Rat)
    (valid : Valid start) (norms : NormBound start bound) (rows : RowBound start ((m : Rat) * bound))
    (processed : ReducedBefore start startIndex) :
    Valid state ∧ NormBound state bound ∧ RowBound state ((m : Rat) * bound) ∧ ReducedBefore state index := by
  induction reached with
  | initial => exact ⟨valid, norms, rows, processed⟩
  | next prior lower upper ih =>
    exact ⟨iteration_preserves_valid _ ih.1 _ lower upper,
      iteration_norm_bound _ ih.1 _ lower upper bound ih.2.1,
      iteration_row_bound _ ih.1 _ lower upper bound ih.2.1 ih.2.2.1,
      iteration_preserves_prefix _ _ lower upper ih.2.2.2⟩

theorem execution_reaches_end {m n : Nat} {start state finalState : State m n}
    {startIndex index steps : Nat} (execution : Execution state index finalState steps) :
    index ≤ m → Reached start startIndex state index → Reached start startIndex finalState m := by
  induction execution with
  | done state index ended =>
    intro upper prior
    have same : index = m := by omega
    simpa only [same] using prior
  | step state index lower upper finalState steps tail ih =>
    intro _ prior
    exact ih (iteration_index_bounds state index lower upper).2 (Reached.next prior lower upper)

theorem input_reached_invariants {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (state : State m n) (index : Nat) (reached : Reached (initialState basis) 1 state index) :
    Valid state ∧ NormBound state (inputBound n height) ∧
      RowBound state ((m : Rat) * inputBound n height) ∧ ReducedBefore state index := by
  exact reached_invariants reached _ (initialized_valid basis independent)
    (input_initial_norms basis independent height entries) (input_initial_rows basis height entries)
    (initial_prefix _)

theorem input_frontier_coordinates {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (state : State m n) (row : Fin m) (reached : Reached (initialState basis) 1 state row.val)
    (steps : Nat) (stepBound : steps ≤ row.val) (i : Fin m) (column : Fin n) :
    |(takeReductions state row row.val le_rfl steps).basis i column| ≤
      (2 : Int) ^ rowBits m (normBits n height) := by
  have facts := input_reached_invariants basis independent height entries state row.val reached
  exact intermediate_coordinate_binary state facts.1 row steps stepBound _ _
    (input_bound_one_le n height) (input_bound_binary n height) facts.2.1 facts.2.2.1
    (processed_earlier_reduced state row facts.2.2.2) i column

theorem input_frontier_multipliers {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (state : State m n) (row previous : Fin m) (before : previous < row)
    (reached : Reached (initialState basis) 1 state row.val)
    (steps : Nat) (stepBound : steps ≤ row.val) :
    |LllSizeReduction62.nearest ((takeReductions state row row.val le_rfl steps).mu row previous)| ≤
      (2 : Int) ^ multiplierBits m (normBits n height) := by
  have facts := input_reached_invariants basis independent height entries state row.val reached
  exact intermediate_multiplier_binary state facts.1 row previous before steps stepBound _ _
    (input_bound_one_le n height) (input_bound_binary n height) facts.2.1 facts.2.2.1
    (processed_earlier_reduced state row facts.2.2.2)

theorem input_frontier_coefficient_values {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (state : State m n) (row : Fin m) (reached : Reached (initialState basis) 1 state row.val)
    (steps : Nat) (stepBound : steps ≤ row.val) (i j : Fin m) (before : j < i) :
    |(takeReductions state row row.val le_rfl steps).mu i j| ≤
      (2 : Rat) ^ (m + coefficientBits m (normBits n height)) := by
  have facts := input_reached_invariants basis independent height entries state row.val reached
  exact intermediate_coefficient_value_binary state facts.1 row steps stepBound _ _
    (input_bound_one_le n height) (input_bound_binary n height) facts.2.1 facts.2.2.1
    (processed_earlier_reduced state row facts.2.2.2) i j before

theorem input_frontier_norms {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (state : State m n) (row : Fin m) (reached : Reached (initialState basis) 1 state row.val)
    (steps : Nat) (i : Fin m) :
    1 / (2 : Rat) ^ (normBits n height * m) ≤ (takeReductions state row row.val le_rfl steps).norms i ∧
      (takeReductions state row row.val le_rfl steps).norms i ≤ (2 : Rat) ^ normBits n height := by
  have facts := input_reached_invariants basis independent height entries state row.val reached
  rw [(take_keeps_geometry state row row.val le_rfl steps).2]
  exact orthogonal_value_binary state facts.1 _ _ (input_bound_one_le n height)
    (input_bound_binary n height) facts.2.1 i

theorem input_frontier_coordinate_arithmetic {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (state : State m n) (row previous : Fin m) (before : previous < row)
    (reached : Reached (initialState basis) 1 state row.val)
    (steps : Nat) (stepBound : steps ≤ row.val) (column : Fin n) :
    let current := takeReductions state row row.val le_rfl steps
    |current.basis row column - LllSizeReduction62.nearest (current.mu row previous) * current.basis previous column| ≤
      (2 : Int) ^ (rowBits m (normBits n height) + multiplierBits m (normBits n height) + 1) := by
  exact integer_reduce_coordinate_binary _ _ _ _ _
    (input_frontier_coordinates basis independent height entries state row reached steps stepBound row column)
    (input_frontier_coordinates basis independent height entries state row reached steps stepBound previous column)
    (input_frontier_multipliers basis independent height entries state row previous before reached steps stepBound)

theorem reduction_reached_end {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (nonempty : 1 ≤ m) :
    Reached (initialState basis) 1 (reduceIndependent basis independent).state m := by
  exact execution_reaches_end (nonempty_source_execution basis independent nonempty) nonempty Reached.initial

theorem reduction_norm_and_row_bounds {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) :
    NormBound (reduceIndependent basis independent).state (inputBound n height) ∧
      RowBound (reduceIndependent basis independent).state ((m : Rat) * inputBound n height) := by
  by_cases nonempty : 1 ≤ m
  · have facts := input_reached_invariants basis independent height entries _ _
      (reduction_reached_end basis independent nonempty)
    exact ⟨facts.2.1, facts.2.2.1⟩
  · simp only [reduceIndependent, dite_eq_right nonempty]
    exact ⟨input_initial_norms basis independent height entries, input_initial_rows basis height entries⟩

end Cryptopals.LllExecutionBounds62
