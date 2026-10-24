import ConcreteLll62MagnitudeBounds
import LllExecutionRationals62
import LllFreshChecker62

set_option autoImplicit false

/-! All-frontier rational representation bounds and fresh-checker success
for the actual 22-dimensional basis, from general theorems only. -/
namespace Cryptopals.ConcreteLll62RationalBounds

open LllReductionState62 LllPartialReduction62 LllMagnitudeBits62 LllExecutionBounds62
open LllExecutionRationals62 LllStateInitialization62 LllRationalDenominators62
open ConcreteLll62ReductionState ConcreteLll62Termination

theorem representation_exponents :
    normBits 22 133 * 22 = 6358 ∧
      normBits 22 133 + normBits 22 133 * 22 = 6647 ∧
      normBits 22 133 + 1 + normBits 22 133 * 22 = 6648 ∧
      22 + coefficientBits 22 (normBits 22 133) + normBits 22 133 * 22 = 13050 := by
  norm_num [normBits, coefficientBits]

theorem frontier_coefficient_representation (state : State 22 22) (row : Fin 22)
    (reached : Reached initial 1 state row.val) (steps : Nat) (stepBound : steps ≤ row.val)
    (i j : Fin 22) (before : j < i) :
    let value := (takeReductions state row row.val le_rfl steps).mu i j
    (value.den : Int) ≤ (2 : Int) ^ 6358 ∧ |value.num| ≤ (2 : Int) ^ 13050 := by
  have bounded := input_frontier_coefficient_representation basis published_independent 133 input_entry_height
    state row reached steps stepBound i j before
  rw [representation_exponents.2.2.2, representation_exponents.1] at bounded
  exact bounded

theorem frontier_norm_representation (state : State 22 22) (row : Fin 22)
    (reached : Reached initial 1 state row.val) (steps : Nat) (i : Fin 22) :
    let value := (takeReductions state row row.val le_rfl steps).norms i
    (value.den : Int) ≤ (2 : Int) ^ 6358 ∧ |value.num| ≤ (2 : Int) ^ 6647 := by
  have bounded := input_frontier_norm_representation basis published_independent 133 input_entry_height state row reached steps i
  rw [representation_exponents.2.1, representation_exponents.1] at bounded
  exact bounded

theorem frontier_orthogonal_representation (state : State 22 22) (row : Fin 22)
    (reached : Reached initial 1 state row.val) (steps : Nat) (i column : Fin 22) :
    let value := (takeReductions state row row.val le_rfl steps).orthogonal i column
    (value.den : Int) ≤ (2 : Int) ^ 6358 ∧ |value.num| ≤ (2 : Int) ^ 6648 := by
  have bounded := input_frontier_orthogonal_representation basis published_independent 133 input_entry_height
    state row reached steps i column
  rw [representation_exponents.2.2.1, representation_exponents.1] at bounded
  exact bounded

theorem initialization_projection_representation (count : Nat) (countBound : count ≤ 22) (row column : Fin 22) :
    let value := LllProjectionLoop62.projectLoop (rationalize (basis row))
      ((sourceData basis).orthogonal.take count) (rationalize (basis row)) column
    (value.den : Int) ≤ (2 : Int) ^ 6358 ∧ |value.num| ≤ (2 : Int) ^ 6648 := by
  have bounded := input_initialization_table_projection_representation basis published_independent 133 input_entry_height
    countBound row column
  have denom : normBits 22 133 * count ≤ 6358 := by norm_num [normBits]; omega
  have numerator : normBits 22 133 + 1 + normBits 22 133 * count ≤ 6648 := by norm_num [normBits]; omega
  exact ⟨le_trans bounded.1 (pow_le_pow_right₀ (by norm_num) denom),
    le_trans bounded.2 (pow_le_pow_right₀ (by norm_num) numerator)⟩

theorem output_fresh_checker : LllFreshChecker62.sourceCheck output.state.basis = some true := by
  rw [output]
  exact LllFreshChecker62.total_output_check basis published_independent (by norm_num) (by norm_num)

theorem output_norm_representation (row : Fin 22) :
    ((output.state.norms row).den : Int) ≤ (2 : Int) ^ 6358 ∧
      |(output.state.norms row).num| ≤ (2 : Int) ^ 6647 := by
  have bounded := norm_representation_binary output.state output_valid row _ _
    (LllNormBounds62.input_bound_one_le 22 133) (input_bound_binary 22 133)
    ConcreteLll62MagnitudeBounds.output_norm_and_row_bounds.1
  rw [representation_exponents.2.1, representation_exponents.1] at bounded
  exact bounded

end Cryptopals.ConcreteLll62RationalBounds
