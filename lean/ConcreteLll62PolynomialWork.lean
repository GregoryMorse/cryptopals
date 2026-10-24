import LllExpandedWorkPolynomial62
import ConcreteLll62ExpressionWork

set_option autoImplicit false

/-! Complete reducer plus fresh-checker bit-work for the actual published
basis. Input rank/height are proved; no successful trace or supplied
temporary bound occurs in these endpoints. -/
namespace Cryptopals.ConcreteLll62PolynomialWork

open LllReductionState62 LllCompleteReduction62 LllPolynomialWork62 LllExpandedWorkPolynomial62
open LllFinalBasisHeight62 LllSourceArithmeticBounds62 LllOuterWork62
open ConcreteLll62ReductionState ConcreteLll62Termination

theorem published_sizes : inputSize 22 22 133 = 178 ∧ finalHeight 22 22 133 = 312 ∧
    sourceBits 22 22 (finalHeight 22 22 133) = 30530 ∧ iterationCountBudget 22 22 133 = 30008221 := by
  norm_num [inputSize, finalHeight, LllMagnitudeBits62.normBits, sourceBits, LllMagnitudeBits62.rowBits,
    LllMagnitudeBits62.coefficientBits, iterationCountBudget, LllInputHeight62.bitBudget]

theorem published_program_cost : cost basis published_independent 133 ≤ coefficientSum * 178 ^ 11 := by
  have result := source_program_degree_eleven basis published_independent 133 input_entry_height
  rwa [published_sizes.1] at result

theorem published_reduced_checked_with_work :
    LllReducedPrefix62.IsReduced (reduceIndependent basis published_independent).state ∧
      LllFreshChecker62.sourceCheck (reduceIndependent basis published_independent).state.basis = some true ∧
      cost basis published_independent 133 ≤ coefficientSum * 178 ^ 11 := by
  exact ⟨reduction_returns_reduced basis published_independent,
    LllFreshChecker62.total_output_check basis published_independent (by norm_num) (by norm_num), published_program_cost⟩

end Cryptopals.ConcreteLll62PolynomialWork
