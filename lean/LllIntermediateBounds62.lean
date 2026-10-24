import LllPartialReduction62

set_option autoImplicit false

/-! Magnitude bounds for all intermediate rows, used coefficients and
selected integer multipliers inside the actual descending source loop. -/
namespace Cryptopals.LllIntermediateBounds62

open LllReductionState62 LllGramSchmidtUpdates62 LllNormIdentities62 LllNormBounds62
open LllRowBounds62 LllWeightGrowth62 LllPartialReduction62 LllReducedPrefix62

def rowMagnitude (rows : Nat) (bound : Rat) : Rat :=
  (rows : Rat) * bound * ((2 : Rat) ^ rows * coefficientBound rows bound) ^ 2 + 1

def multiplierMagnitude (rows : Nat) (bound : Rat) : Rat :=
  (2 : Rat) ^ rows * coefficientBound rows bound + 1

theorem take_active_row_bound {m n : Nat} (state : State m n) (valid : Valid state)
    (row : Fin m) (count : Nat) (countBound : count ≤ row.val) (steps : Nat)
    (normBound weightBound : Rat) (oneLe : 1 ≤ weightBound)
    (norms : NormBound state normBound) (weights : RowWeights state row weightBound)
    (earlier : EarlierReduced state row) :
    norm (rationalize ((takeReductions state row count countBound steps).basis row)) ≤
      (m : Rat) * normBound * ((2 : Rat) ^ steps * weightBound) ^ 2 := by
  have newNorms : NormBound (takeReductions state row count countBound steps) normBound := by
    intro i
    rw [(take_keeps_geometry state row count countBound steps).2]
    exact norms i
  have result := row_norm_from_weights _ (take_preserves_valid state valid row count countBound steps)
    row ((2 : Rat) ^ steps * weightBound) normBound (by positivity)
    (take_weight_growth state row count countBound steps weightBound oneLe weights earlier) newNorms
  nlinarith

theorem take_all_rows_bound {m n : Nat} (state : State m n) (valid : Valid state)
    (row : Fin m) (count : Nat) (countBound : count ≤ row.val) (steps : Nat)
    (normBound weightBound : Rat) (normOne : 1 ≤ normBound) (weightOne : 1 ≤ weightBound)
    (norms : NormBound state normBound) (rows : RowBound state ((m : Rat) * normBound))
    (weights : RowWeights state row weightBound) (earlier : EarlierReduced state row) :
    RowBound (takeReductions state row count countBound steps)
      ((m : Rat) * normBound * ((2 : Rat) ^ steps * weightBound) ^ 2) := by
  intro other
  by_cases same : other = row
  · subst other
    exact take_active_row_bound state valid row count countBound steps normBound weightBound weightOne norms weights earlier
  · rw [(take_other_row state row other same count countBound steps).1]
    have powerOne : (1 : Rat) ≤ 2 ^ steps := one_le_pow₀ (by norm_num)
    have factorOne : (1 : Rat) ≤ 2 ^ steps * weightBound :=
      one_le_mul_of_one_le_of_one_le powerOne weightOne
    have squareOne : (1 : Rat) ≤ (2 ^ steps * weightBound) ^ 2 := by nlinarith
    apply le_trans (rows other)
    exact le_mul_of_one_le_right (by positivity) squareOne

theorem take_uniform_coefficients {m n : Nat} (state : State m n) (valid : Valid state)
    (row : Fin m) (steps : Nat) (stepBound : steps ≤ row.val)
    (bound : Rat) (oneLe : 1 ≤ bound) (norms : NormBound state bound)
    (rows : RowBound state ((m : Rat) * bound)) (earlier : EarlierReduced state row)
    (i j : Fin m) (before : j < i) :
    |(takeReductions state row row.val le_rfl steps).mu i j| ≤
      (2 : Rat) ^ m * coefficientBound m bound := by
  have weights := all_row_weights_bound state valid bound oneLe norms rows row
  have coefficientOne := coefficient_bound_one_le m bound oneLe
  have coefficientNonnegative : 0 ≤ coefficientBound m bound := le_trans (by norm_num) coefficientOne
  have powerLe : (2 : Rat) ^ steps ≤ 2 ^ m := pow_le_pow_right₀ (by norm_num) (by omega)
  by_cases same : i = row
  · subst i
    have value := take_weight_growth state row row.val le_rfl steps _ coefficientOne weights earlier j
    rw [triangular_below _ _ _ before] at value
    exact le_trans value (mul_le_mul_of_nonneg_right powerLe coefficientNonnegative)
  · rw [(take_other_row state row i same row.val le_rfl steps).2]
    exact le_trans (used_coefficient_bound state valid bound oneLe norms rows i j before)
      (le_mul_of_one_le_left coefficientNonnegative (one_le_pow₀ (by norm_num)))

theorem take_uniform_coordinate_bound {m n : Nat} (state : State m n) (valid : Valid state)
    (row : Fin m) (steps : Nat) (stepBound : steps ≤ row.val)
    (bound : Rat) (oneLe : 1 ≤ bound) (norms : NormBound state bound)
    (rows : RowBound state ((m : Rat) * bound)) (earlier : EarlierReduced state row)
    (i : Fin m) (column : Fin n) :
    |((takeReductions state row row.val le_rfl steps).basis i column : Rat)| ≤ rowMagnitude m bound := by
  have coefficientOne := coefficient_bound_one_le m bound oneLe
  have weights := all_row_weights_bound state valid bound oneLe norms rows row
  have bounded := take_all_rows_bound state valid row row.val le_rfl steps bound _ oneLe coefficientOne
    norms rows weights earlier i
  have coordinate := coordinate_abs_bound _ _ bounded column
  have powerLe : (2 : Rat) ^ steps ≤ 2 ^ m := pow_le_pow_right₀ (by norm_num) (by omega)
  have weightLe := mul_le_mul_of_nonneg_right powerLe (le_trans (by norm_num) coefficientOne)
  have weightPositive : (0 : Rat) ≤ 2 ^ steps * coefficientBound m bound := by positivity
  have squareLe := pow_le_pow_left₀ weightPositive weightLe 2
  have scaled := mul_le_mul_of_nonneg_left squareLe (show (0 : Rat) ≤ (m : Rat) * bound by positivity)
  unfold rowMagnitude
  exact le_trans coordinate (add_le_add scaled le_rfl)

theorem take_uniform_multiplier_bound {m n : Nat} (state : State m n) (valid : Valid state)
    (row previous : Fin m) (before : previous < row) (steps : Nat) (stepBound : steps ≤ row.val)
    (bound : Rat) (oneLe : 1 ≤ bound) (norms : NormBound state bound)
    (rows : RowBound state ((m : Rat) * bound)) (earlier : EarlierReduced state row) :
    |(LllSizeReduction62.nearest ((takeReductions state row row.val le_rfl steps).mu row previous) : Rat)| ≤
      multiplierMagnitude m bound := by
  have value := take_uniform_coefficients state valid row steps stepBound bound oneLe norms rows earlier row previous before
  have rounded := nearest_abs_bound ((takeReductions state row row.val le_rfl steps).mu row previous)
  unfold multiplierMagnitude
  linarith

theorem take_uniform_orthogonal_bounds {m n : Nat} (state : State m n) (valid : Valid state)
    (row : Fin m) (steps : Nat) (bound : Rat) (oneLe : 1 ≤ bound) (norms : NormBound state bound)
    (i : Fin m) :
    1 / bound ^ m ≤ (takeReductions state row row.val le_rfl steps).norms i ∧
      (takeReductions state row row.val le_rfl steps).norms i ≤ bound := by
  rw [(take_keeps_geometry state row row.val le_rfl steps).2]
  exact ⟨reciprocal_norm_lower state valid bound oneLe norms i, norms i⟩

end Cryptopals.LllIntermediateBounds62
