import LllRowBounds62

set_option autoImplicit false

/-! A nearest-integer step grows the active row's triangular weights by
at most a factor of two when earlier rows are size reduced. All signs and
the half-integer rounding error are included. -/
namespace Cryptopals.LllWeightGrowth62

open LllReductionState62 LllSizeReduction62 LllNormIdentities62 LllReducedPrefix62

def EarlierReduced {m n : Nat} (state : State m n) (row : Fin m) : Prop :=
  ∀ previous, previous < row → ∀ column, column < previous →
    |state.mu previous column| ≤ (1 : Rat) / 2

theorem processed_earlier_reduced {m n : Nat} (state : State m n) (row : Fin m)
    (processed : ReducedBefore state row.val) : EarlierReduced state row := by
  intro previous before column lower
  exact processed.size previous before column lower

theorem nearest_abs_bound (value : Rat) : |(nearest value : Rat)| ≤ |value| + 1 / 2 := by
  have error := abs_le.mp (nearest_error_half value)
  apply abs_le.mpr
  constructor <;> linarith [le_abs_self value, neg_le_abs value]

theorem nearest_preserves_earlier {m n : Nat} (state : State m n) (row selected : Fin m)
    (earlier : EarlierReduced state row) : EarlierReduced (reduceNearest state row selected) row := by
  intro previous before column lower
  have different : previous ≠ row := ne_of_lt before
  simpa only [reduceNearest, reduce, reduced_mu_other_row _ _ _ _ _ _ different] using
    earlier previous before column lower

theorem nearest_weight_growth {m n : Nat} (state : State m n) (row previous : Fin m)
    (before : previous < row) (bound : Rat) (oneLe : 1 ≤ bound)
    (weights : RowWeights state row bound) (earlier : EarlierReduced state row) :
    RowWeights (reduceNearest state row previous) row (2 * bound) := by
  have selectedBound : |state.mu row previous| ≤ bound := by
    simpa only [triangular_below _ _ _ before] using weights previous
  have multipleBound : |(nearest (state.mu row previous) : Rat)| ≤ bound + 1 / 2 :=
    le_trans (nearest_abs_bound _) (add_le_add selectedBound le_rfl)
  intro column
  change |triangular (reduceMu state.mu row previous (nearest (state.mu row previous) : Rat)) row column| ≤ _
  rw [triangular_reduction _ _ _ _ _ _ before, ite_eq_left (rfl : row = row)]
  by_cases lower : column < previous
  · rw [triangular_below _ _ _ lower, triangular_below _ _ _ (lt_trans lower before)]
    have oldBound : |state.mu row column| ≤ bound := by
      simpa only [triangular_below _ _ _ (lt_trans lower before)] using weights column
    calc
      _ ≤ |state.mu row column| + |(nearest (state.mu row previous) : Rat) * state.mu previous column| :=
        abs_sub _ _
      _ = |state.mu row column| + |(nearest (state.mu row previous) : Rat)| * |state.mu previous column| := by
        rw [abs_mul]
      _ ≤ bound + (bound + 1 / 2) * (1 / 2) := add_le_add oldBound
        (mul_le_mul multipleBound (earlier previous before column lower) (abs_nonneg _) (by linarith))
      _ ≤ 2 * bound := by linarith
  · by_cases same : column = previous
    · subst column
      rw [triangular_below _ _ _ before, triangular_diagonal, mul_one]
      exact le_trans (nearest_error_half _) (by linarith)
    · have later : previous < column := by omega
      rw [triangular_above _ _ _ later, mul_zero, sub_zero]
      exact le_trans (weights column) (by linarith)

end Cryptopals.LllWeightGrowth62
