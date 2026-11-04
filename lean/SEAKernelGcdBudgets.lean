import SEAKernelGcdWork

set_option autoImplicit false
set_option Elab.async false

/-! Eliminate computed gcd-input lengths from the parent budget. These
monotonicity results lift the complete actual computation to a bound
derived from the original kernel length and the fixed cubic width. -/
namespace Cryptopals.SEAKernelGcdBudgets

open SchoofPolynomialArithmeticWork SEAKernelGcdWork

theorem multiplication_budget_mono (bits small large : Nat) (within : small ≤ large) :
    multiplicationBudget bits small ≤ multiplicationBudget bits large := by
  have width : convolutionBits bits small ≤ convolutionBits bits large := by
    have sizes := Nat.size_le_size within
    unfold convolutionBits
    omega
  have unit := unit_monotone _ _ width
  have raw := Nat.mul_le_mul (Nat.mul_le_mul_left 64 (Nat.pow_le_pow_left (Nat.add_le_add_right within 1) 2)) unit
  have normalized := Nat.mul_le_mul (Nat.mul_le_mul_left 2 within)
    (Nat.add_le_add_right (Nat.pow_le_pow_left (Nat.add_le_add_right (Nat.add_le_add_right width bits) 1) 2) 2)
  unfold multiplicationBudget
  dsimp only
  omega

theorem division_budget_mono (height inputBits small large : Nat) (within : small ≤ large) :
    SEAKernelGcdLoopWork.divisionBudget height inputBits small ≤ SEAKernelGcdLoopWork.divisionBudget height inputBits large := by
  have rows := Nat.mul_le_mul within (SchoofPolynomialEuclidWork.per_row_monotone height small large within)
  have normalization := Nat.mul_le_mul_right ((inputBits+height+1)^2+2+(2*height+1)^2+2+4) within
  unfold SEAKernelGcdLoopWork.divisionBudget
  omega

theorem budget_mono_right (p coefficientBits length small large : Nat) (within : small ≤ large) :
    budget p coefficientBits length small ≤ budget p coefficientBits length large := by
  have widths : width length small ≤ width length large := by unfold width; omega
  have rows := Nat.mul_le_mul within (Nat.add_le_add_right
    (division_budget_mono p.size (inputBits p coefficientBits) _ _ widths) 2)
  have finish := multiplication_budget_mono p.size _ _ widths
  unfold budget SEAKernelGcdLoopWork.budget canonicalFinishBudget
  omega

theorem complete_uniform_cost (skip : Bool) (p coefficientBits rightBound : Nat) [Fact (Nat.Prime p)]
    (low right : List Int) (canonical : SchoofIntBridge.normalizeFieldArray p right=right)
    (bounded : SEASeriesReductionWork.Bounded (SEAKernelGcdRawFinish.kernel low) coefficientBits)
    (length : right.length ≤ rightBound) :
    (compute skip p low right canonical).work ≤ budget p coefficientBits (SEAKernelGcdRawFinish.kernel low).length rightBound :=
  (complete_cost skip p coefficientBits low right canonical bounded).trans
    (budget_mono_right p coefficientBits _ right.length rightBound length)

end Cryptopals.SEAKernelGcdBudgets
