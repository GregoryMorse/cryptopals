import ConcreteLll62Termination
import LllExecutionBounds62

set_option autoImplicit false

/-! Instantiate the generic all-frontier bounds on the actual published
integer input. These theorems cover every reached source execution, not a
particular cached numerical trajectory. -/
namespace Cryptopals.ConcreteLll62MagnitudeBounds

open LllReductionState62 LllNormBounds62 LllPartialReduction62 LllMagnitudeBits62
open LllExecutionBounds62 LllReducedPrefix62 ConcreteLll62ReductionState
open ConcreteLll62Termination

theorem published_exponents :
    rowBits 22 (normBits 22 133) = 13696 ∧
      multiplierBits 22 (normBits 22 133) = 6693 ∧
      22 + coefficientBits 22 (normBits 22 133) = 6692 ∧
      normBits 22 133 * 22 = 6358 ∧ normBits 22 133 = 289 := by
  norm_num [rowBits, multiplierBits, coefficientBits, normBits]

theorem reached_properties (state : State 22 22) (index : Nat)
    (reached : Reached initial 1 state index) :
    Valid state ∧ NormBound state (inputBound 22 133) ∧
      RowBound state (22 * inputBound 22 133) ∧ ReducedBefore state index := by
  exact input_reached_invariants basis published_independent 133 input_entry_height state index reached

theorem frontier_coordinates (state : State 22 22) (row : Fin 22)
    (reached : Reached initial 1 state row.val) (steps : Nat) (stepBound : steps ≤ row.val)
    (i column : Fin 22) :
    |(takeReductions state row row.val le_rfl steps).basis i column| ≤ (2 : Int) ^ 13696 := by
  have bounded := input_frontier_coordinates basis published_independent 133 input_entry_height
    state row reached steps stepBound i column
  rw [published_exponents.1] at bounded
  exact bounded

theorem frontier_multipliers (state : State 22 22) (row previous : Fin 22) (before : previous < row)
    (reached : Reached initial 1 state row.val) (steps : Nat) (stepBound : steps ≤ row.val) :
    |LllSizeReduction62.nearest ((takeReductions state row row.val le_rfl steps).mu row previous)| ≤
      (2 : Int) ^ 6693 := by
  have bounded := input_frontier_multipliers basis published_independent 133 input_entry_height
    state row previous before reached steps stepBound
  rw [published_exponents.2.1] at bounded
  exact bounded

theorem frontier_coefficient_values (state : State 22 22) (row : Fin 22)
    (reached : Reached initial 1 state row.val) (steps : Nat) (stepBound : steps ≤ row.val)
    (i j : Fin 22) (before : j < i) :
    |(takeReductions state row row.val le_rfl steps).mu i j| ≤ (2 : Rat) ^ 6692 := by
  have bounded := input_frontier_coefficient_values basis published_independent 133 input_entry_height
    state row reached steps stepBound i j before
  rw [published_exponents.2.2.1] at bounded
  exact bounded

theorem frontier_norms (state : State 22 22) (row : Fin 22)
    (reached : Reached initial 1 state row.val) (steps : Nat) (i : Fin 22) :
    1 / (2 : Rat) ^ 6358 ≤ (takeReductions state row row.val le_rfl steps).norms i ∧
      (takeReductions state row row.val le_rfl steps).norms i ≤ (2 : Rat) ^ 289 := by
  have bounded := input_frontier_norms basis published_independent 133 input_entry_height state row reached steps i
  rw [published_exponents.2.2.2.1, published_exponents.2.2.2.2] at bounded
  exact bounded

theorem output_norm_and_row_bounds : NormBound output.state (inputBound 22 133) ∧
    RowBound output.state (22 * inputBound 22 133) := by
  rw [output]
  exact reduction_norm_and_row_bounds basis published_independent 133 input_entry_height

theorem frontier_coordinate_arithmetic (state : State 22 22) (row previous : Fin 22) (before : previous < row)
    (reached : Reached initial 1 state row.val) (steps : Nat) (stepBound : steps ≤ row.val) (column : Fin 22) :
    let current := takeReductions state row row.val le_rfl steps
    |current.basis row column - LllSizeReduction62.nearest (current.mu row previous) * current.basis previous column| ≤
      (2 : Int) ^ 20390 := by
  have bounded := input_frontier_coordinate_arithmetic basis published_independent 133 input_entry_height
    state row previous before reached steps stepBound column
  have exponent : rowBits 22 (normBits 22 133) + multiplierBits 22 (normBits 22 133) + 1 = 20390 := by
    rw [published_exponents.1, published_exponents.2.1]
  rw [exponent] at bounded
  exact bounded

end Cryptopals.ConcreteLll62MagnitudeBounds
