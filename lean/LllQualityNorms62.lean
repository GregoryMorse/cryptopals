import LllNormIdentities62
import LllReducedPrefix62

set_option autoImplicit false

/-! Quantitative norm comparison from the actual default source size and
Lovasz inequalities. Norm means squared Euclidean norm throughout. -/
namespace Cryptopals.LllQualityNorms62

open LllReductionState62 LllGramSchmidtUpdates62 LllReducedPrefix62

def rho : Rat := 37 / 50
def alpha : Rat := 50 / 37

theorem constants : 0 < rho ∧ rho < 1 ∧ 1 < alpha ∧ rho * alpha = 1 ∧
    LllIteration62.delta - (1 : Rat) / 4 = rho ∧ 1 + alpha / 4 ≤ alpha := by
  norm_num [rho, alpha, LllIteration62.delta]

theorem half_size_square (value : Rat) (bounded : |value| ≤ (1 : Rat) / 2) : value * value ≤ 1 / 4 := by
  have lower := neg_le_of_abs_le bounded
  have upper := le_of_abs_le bounded
  nlinarith

theorem general_lovasz_ratio (delta coefficient leftNorm rightNorm : Rat)
    (leftPositive : 0 < leftNorm) (size : |coefficient| ≤ (1 : Rat) / 2)
    (lovasz : (delta - coefficient * coefficient) * leftNorm ≤ rightNorm) :
    (delta - 1 / 4) * leftNorm ≤ rightNorm := by
  have square := half_size_square coefficient size
  nlinarith

theorem adjacent_lower {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced state)
    (row : Fin m) (positive : 0 < row.val) : rho * state.norms (previous row) ≤ state.norms row := by
  have before : previous row < row := by change row.val - 1 < row.val; omega
  have ratio := general_lovasz_ratio LllIteration62.delta (state.mu row (previous row))
    (state.norms (previous row)) (state.norms row) (valid.positive _) (reduced.1 row _ before) (reduced.2 row positive)
  simpa only [constants.2.2.2.2.1] using ratio

theorem adjacent_upper {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced state)
    (row : Fin m) (positive : 0 < row.val) : state.norms (previous row) ≤ alpha * state.norms row := by
  have lower := adjacent_lower state valid reduced row positive
  have scaled := mul_le_mul_of_nonneg_left lower (le_of_lt (lt_trans (by norm_num : (0 : Rat) < 1) constants.2.2.1))
  have reciprocal : alpha * rho = 1 := by rw [mul_comm]; exact constants.2.2.2.1
  simpa only [← mul_assoc, reciprocal, one_mul] using scaled

theorem pairwise_norms {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced state)
    (left right : Fin m) (order : left ≤ right) :
    state.norms left ≤ alpha ^ (right.val - left.val) * state.norms right := by
  generalize equation : right.val - left.val = distance
  induction distance generalizing right with
  | zero =>
    have same : left = right := Fin.ext (by omega)
    subst right
    simp only [pow_zero, one_mul]
    exact le_rfl
  | succ distance ih =>
    have positive : 0 < right.val := by omega
    have priorOrder : left ≤ previous right := by change left.val ≤ right.val - 1; omega
    have priorDistance : (previous right).val - left.val = distance := by change right.val - 1 - left.val = distance; omega
    have prior := ih (previous right) priorOrder priorDistance
    have adjacent := adjacent_upper state valid reduced right positive
    calc
      _ ≤ alpha ^ distance * state.norms (previous right) := prior
      _ ≤ alpha ^ distance * (alpha * state.norms right) := mul_le_mul_of_nonneg_left adjacent (pow_nonneg (by norm_num [alpha]) _)
      _ = alpha ^ (distance + 1) * state.norms right := by rw [pow_succ]; ring

def factor (count : Nat) : Rat := 1 + (1 / 4 : Rat) * ∑ i : Fin count, alpha ^ (count - i.val)

theorem factor_zero : factor 0 = 1 := by simp [factor]

theorem factor_succ (count : Nat) : factor (count + 1) = factor count + alpha ^ (count + 1) / 4 := by
  unfold factor
  rw [Fin.sum_univ_succ]
  have tail : (∑ i : Fin count, alpha ^ (count + 1 - i.succ.val)) = ∑ i : Fin count, alpha ^ (count - i.val) := by
    apply Finset.sum_congr rfl
    intro i _
    congr 1
    simp only [Fin.val_succ, Nat.add_sub_add_right]
  rw [tail]
  simp only [Fin.val_zero, Nat.sub_zero]
  ring

theorem factor_upper (count : Nat) : factor count ≤ alpha ^ count := by
  induction count with
  | zero => rw [factor_zero, pow_zero]
  | succ count ih =>
    rw [factor_succ, pow_succ]
    have powerNonnegative : (0 : Rat) ≤ alpha ^ count := pow_nonneg (by norm_num [alpha]) count
    have scaled := mul_le_mul_of_nonneg_left constants.2.2.2.2.2 powerNonnegative
    nlinarith

end Cryptopals.LllQualityNorms62
