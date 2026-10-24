import LllNormBounds62

set_option autoImplicit false

/-! Every reached outer state has bounded integer rows. A fully reduced
row has bounded triangular weights; swaps merely permute integer rows.
The reciprocal orthogonal-norm bound then bounds all used coefficients. -/
namespace Cryptopals.LllRowBounds62

open LllReductionState62 LllGramSchmidtUpdates62 LllNormIdentities62 LllNormBounds62
open LllDescendingReduction62 LllAdjacentSwap62 LllIteration62 LllTermination62
open LllStateInitialization62

def coefficientBound (rows : Nat) (bound : Rat) : Rat := bound ^ rows * ((rows : Rat) * bound) + 1

theorem complete_descending_row_bound {m n : Nat} (state : State m n) (valid : Valid state)
    (row : Fin m) (bound : Rat) (norms : NormBound state bound)
    (rows : RowBound state ((m : Rat) * bound)) :
    RowBound (reducePrefix state row row.val le_rfl) ((m : Rat) * bound) := by
  have newValid := prefix_preserves_valid state valid row row.val le_rfl
  have newNorms := descending_norm_bound state row row.val le_rfl bound norms
  have weights := reduced_row_weights (reducePrefix state row row.val le_rfl) row
    (prefix_reduces_coefficients state row row.val le_rfl)
  intro other
  by_cases same : other = row
  · subst other
    simpa only [one_pow, mul_one] using
      row_norm_from_weights _ newValid row 1 bound (by norm_num) weights newNorms
  · rw [(prefix_other_row state row other same row.val le_rfl).1]
    exact rows other

theorem swap_row_bound {m n : Nat} (state : State m n) (left right : Fin m)
    (bound : Rat) (rows : RowBound state bound) : RowBound (swap state left right) bound := by
  intro row
  exact rows (Equiv.swap left right row)

theorem iteration_row_bound {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index < m) (bound : Rat)
    (norms : NormBound state bound) (rows : RowBound state ((m : Rat) * bound)) :
    RowBound (iteration state index lower upper).1 ((m : Rat) * bound) := by
  have reducedBound := complete_descending_row_bound state valid ⟨index, upper⟩ bound norms rows
  dsimp only [iteration]
  split
  · exact reducedBound
  · exact swap_row_bound _ _ _ _ reducedBound

theorem execution_row_bound {m n : Nat} {state finalState : State m n} {index steps : Nat}
    (execution : Execution state index finalState steps) (bound : Rat) :
    Valid state → NormBound state bound → RowBound state ((m : Rat) * bound) →
      RowBound finalState ((m : Rat) * bound) := by
  induction execution with
  | done => intro _ _ rows; exact rows
  | step state index lower upper finalState steps tail ih =>
    intro valid norms rows
    exact ih (iteration_preserves_valid state valid index lower upper)
      (iteration_norm_bound state valid index lower upper bound norms)
      (iteration_row_bound state valid index lower upper bound norms rows)

theorem input_initial_rows {m n : Nat} (basis : Fin m → Fin n → Int)
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) :
    RowBound (initialState basis) ((m : Rat) * inputBound n height) := by
  intro row
  have mPositive : (1 : Rat) ≤ (m : Rat) := by
    have naturalOne : 1 ≤ m := by have := row.isLt; omega
    exact_mod_cast naturalOne
  have bounded := input_row_bound basis height entries row
  have nonnegative : 0 ≤ inputBound n height := le_trans (by norm_num) (input_bound_one_le n height)
  exact le_trans bounded (by nlinarith)

theorem input_initial_norms {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) :
    NormBound (initialState basis) (inputBound n height) := by
  exact initialization_norm_bound basis independent _ (input_row_bound basis height entries)

theorem coefficient_bound_one_le (rows : Nat) (bound : Rat) (oneLe : 1 ≤ bound) :
    1 ≤ coefficientBound rows bound := by
  have positive : 0 ≤ bound := le_trans (by norm_num) oneLe
  have nonnegative : 0 ≤ bound ^ rows * ((rows : Rat) * bound) := by positivity
  unfold coefficientBound
  linarith

theorem used_coefficient_bound {m n : Nat} (state : State m n) (valid : Valid state)
    (bound : Rat) (oneLe : 1 ≤ bound) (norms : NormBound state bound)
    (rows : RowBound state ((m : Rat) * bound)) (row column : Fin m) (before : column < row) :
    |state.mu row column| ≤ coefficientBound m bound := by
  have nonnegative : 0 ≤ bound := le_trans (by norm_num) oneLe
  exact coefficient_abs_bound state valid row column before ((m : Rat) * bound) (bound ^ m)
    (by positivity) (pow_nonneg nonnegative _) (rows row)
    (reciprocal_norm_bound state valid bound oneLe norms column)

theorem all_row_weights_bound {m n : Nat} (state : State m n) (valid : Valid state)
    (bound : Rat) (oneLe : 1 ≤ bound) (norms : NormBound state bound)
    (rows : RowBound state ((m : Rat) * bound)) (row : Fin m) :
    RowWeights state row (coefficientBound m bound) := by
  intro column
  by_cases before : column < row
  · rw [triangular_below _ _ _ before]
    exact used_coefficient_bound state valid bound oneLe norms rows row column before
  · by_cases same : column = row
    · subst column
      simpa only [triangular_diagonal, abs_one] using coefficient_bound_one_le m bound oneLe
    · have later : row < column := by omega
      rw [triangular_above _ _ _ later, abs_zero]
      exact le_trans (by norm_num) (coefficient_bound_one_le m bound oneLe)

end Cryptopals.LllRowBounds62
