import LllInitializationProjectionWork62
import LllReachedExpressionBounds62
import ConcreteLll62ArithmeticWork

set_option autoImplicit false

/-! The published matrix instantiates the literal dot/projection loop
and reached swap/size/Lovasz expression work bounds. -/
namespace Cryptopals.ConcreteLll62ExpressionWork

open LllReductionState62 LllStateInitialization62 LllExecutionBounds62 LllPartialReduction62
open LllSourceArithmeticBounds62 LllRawPairBounds62 LllScalarWork62
open LllInitializationOperandBounds62 LllInitializationProjectionWork62 LllReachedExpressionBounds62
open ConcreteLll62ReductionState ConcreteLll62Termination ConcreteLll62ArithmeticWork

theorem expression_exponents : 2 * sourceBits 22 22 133 = 27408 ∧
    3 * sourceBits 22 22 133 + 1 = 41113 ∧ 4 * sourceBits 22 22 133 + 1 = 54817 ∧
    10 * sourceBits 22 22 133 + 3 = 137043 ∧
    2 * (10 * sourceBits 22 22 133 + 3) + 1 = 274087 ∧
    2 * (3 * sourceBits 22 22 133 + 1) + 1 = 82227 ∧
    2 * (4 * sourceBits 22 22 133 + 1) + 1 = 109635 := by
  rw [arithmetic_exponents.1]
  decide +kernel

theorem published_dot_work (inputRow orthogonalRow : Fin 22) :
    LllDotWork62.work (List.ofFn (rationalize (basis inputRow)))
      (List.ofFn ((sourceData basis).orthogonal[orthogonalRow.val]!)) 0 ≤
      22 * LllDotWork62.stepBudget 13704 + 1 := by
  have result := initialization_dot_work basis published_independent 133 input_entry_height inputRow orthogonalRow
  rwa [arithmetic_exponents.1] at result

theorem published_squared_dot_work (row : Fin 22) :
    let values := (sourceData basis).orthogonal[row.val]!
    LllDotWork62.work (List.ofFn values) (List.ofFn values) 0 ≤ 22 * LllDotWork62.stepBudget 13704 + 1 := by
  have result := initialization_norm_dot_work basis published_independent 133 input_entry_height row
  dsimp only at result ⊢
  rwa [arithmetic_exponents.1] at result

theorem published_projection_work (count : Nat) (bounded : count ≤ 22) (row : Fin 22) :
    LllProjectionWork62.work (rationalize (basis row)) ((sourceData basis).orthogonal.take count)
      (rationalize (basis row)) ≤ count * LllProjectionWork62.stepBudget 22 13704 + 1 := by
  have result := initialization_projection_work basis published_independent 133 input_entry_height bounded row
  rwa [arithmetic_exponents.1] at result

theorem published_swap_work (state : State 22 22) (row previous : Fin 22) (before : previous < row)
    (reached : Reached initial 1 state row.val) (steps : Nat) (bounded : steps ≤ row.val) :
    swapWork (takeReductions state row row.val le_rfl steps) previous row ≤ 96 * scalarBudget 274087 := by
  have result := frontier_swap_work basis published_independent 133 input_entry_height state row previous before reached steps bounded
  rwa [expression_exponents.2.2.2.2.1] at result

theorem published_size_cell_work (state : State 22 22) (row previous column : Fin 22)
    (before : previous < row) (lower : column < previous)
    (reached : Reached initial 1 state row.val) (steps : Nat) (bounded : steps ≤ row.val) :
    let current := takeReductions state row row.val le_rfl steps
    LllExpressionCallWork62.callsCost (LllExpressionCallWork62.sizeCalls (current.mu row column) (current.mu previous column)
      ((LllSizeReduction62.nearest (current.mu row previous) : Int) : Rat)) ≤ 2 * scalarBudget 82227 := by
  have result := frontier_size_cell_work basis published_independent 133 input_entry_height state row previous column before lower reached steps bounded
  dsimp only at result ⊢
  rwa [expression_exponents.2.2.2.2.2.1] at result

theorem published_lovasz_work (state : State 22 22) (row previous : Fin 22) (before : previous < row)
    (reached : Reached initial 1 state row.val) (steps : Nat) (bounded : steps ≤ row.val) :
    let current := takeReductions state row row.val le_rfl steps
    LllExpressionCallWork62.callsCost (LllExpressionCallWork62.lovaszCalls LllIteration62.delta
      (current.mu row previous) (current.norms previous) (current.norms row)) ≤ 4 * scalarBudget 109635 := by
  have result := frontier_lovasz_work basis published_independent 133 input_entry_height state row previous before reached steps bounded
  dsimp only at result ⊢
  rwa [expression_exponents.2.2.2.2.2.2] at result

end Cryptopals.ConcreteLll62ExpressionWork
