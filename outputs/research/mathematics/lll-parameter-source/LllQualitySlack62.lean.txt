import LllParameterQuality62

set_option autoImplicit false

namespace Cryptopals.LllQualitySlack62

open LllGramSchmidtUpdates62 LllParameterControl62 LllParameterQuality62 LllReductionState62

variable (parameter : Parameter)

private theorem factor_geometric_identity (count : Nat) :
    (alpha parameter - 1) * (factor parameter count - 1) =
      alpha parameter / 4 * (alpha parameter ^ count - 1) := by
  induction count with
  | zero => simp [factor_zero]
  | succ count ih =>
    rw [factor_succ, pow_succ]
    linear_combination ih

/-- Exact difference between the geometric row factor and the usual power bound,
scaled by the positive denominator `alpha parameter - 1`. -/
theorem factor_slack (count : Nat) :
    (alpha parameter - 1) * (alpha parameter ^ count - factor parameter count) =
      (alpha parameter ^ count - 1) * (alpha parameter * (1 - parameter.value)) := by
  have reciprocal := (constants parameter).2.2.2.1
  have margin : alpha parameter - 1 - alpha parameter / 4 =
      alpha parameter * (1 - parameter.value) := by
    unfold rho at reciprocal
    linear_combination reciprocal
  linear_combination (alpha parameter ^ count - 1) * margin - factor_geometric_identity parameter count

theorem factor_lt_power {count : Nat} (positive : 0 < count) :
    factor parameter count < alpha parameter ^ count := by
  have alphaAbove := (constants parameter).2.2.1
  have powerAbove := one_lt_pow₀ alphaAbove (Nat.ne_of_gt positive)
  have margin := mul_pos (zero_lt_one.trans alphaAbove) (sub_pos.mpr parameter.upper)
  have slack : 0 < (alpha parameter - 1) * (alpha parameter ^ count - factor parameter count) := by
    rw [factor_slack]
    exact mul_pos (sub_pos.mpr powerAbove) margin
  exact sub_pos.mp (pos_of_mul_pos_right slack (sub_nonneg.mpr alphaAbove.le))

/-- Every row after the first has a strict upper bound on its squared norm. -/
theorem row_norm_lt_power {m n : Nat} (state : State m n) (valid : Valid state)
    (reduced : IsReduced parameter state) (row : Fin m) (positive : 0 < row.val) :
    norm (rationalize (state.basis row)) < alpha parameter ^ row.val * state.norms row :=
  (row_factor_bound parameter state valid reduced row).trans_lt
    (mul_lt_mul_of_pos_right (factor_lt_power parameter positive) (valid.positive row))

end Cryptopals.LllQualitySlack62
