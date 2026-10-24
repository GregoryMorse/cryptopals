import ConcreteLll62ReductionState
import LllInputHeight62

set_option autoImplicit false

/-! The actual 22-dimensional integer matrix instantiates total LLL and
its input-height work bound. No matrix output or successful branch trace
is supplied to these theorems, and no huge determinant is evaluated. -/
namespace Cryptopals.ConcreteLll62Termination

open LllReductionState62 LllReducedPrefix62 LllTermination62 LllCompleteReduction62
open ConcreteLll62ReductionState

@[irreducible] def output : Result 22 22 := reduceIndependent basis published_independent

theorem input_entry_height : ∀ i j : Fin 22, |basis i j| ≤ (2 : Int) ^ 133 := by
  decide +kernel

theorem output_valid : Valid output.state := by
  rw [output]
  exact (reduction_correct basis published_independent).1

theorem output_reduced : IsReduced output.state := by
  rw [output]
  exact reduction_returns_reduced basis published_independent

theorem output_lattice : IntegerLatticeRowOperations.lattice output.state.basis =
    IntegerLatticeRowOperations.lattice basis := by
  rw [output]
  exact reduction_preserves_lattice basis published_independent

theorem output_independent : LinearIndependent Rat (fun i => rationalize (output.state.basis i)) := by
  exact rational_basis_independent _ output_valid

theorem source_execution : Execution initial 1 output.state output.iterations := by
  rw [output]
  exact nonempty_source_execution basis published_independent (by norm_num)

theorem output_iteration_budget : output.iterations ≤ 30008221 := by
  rw [output]
  have bounded := LllInputHeight62.reduction_polynomial_iteration_bound
    basis published_independent 133 input_entry_height
  norm_num [LllInputHeight62.bitBudget] at bounded
  exact bounded

end Cryptopals.ConcreteLll62Termination
