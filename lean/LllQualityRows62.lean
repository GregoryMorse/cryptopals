import LllQualityNorms62
import LllGramDeterminant62

set_option autoImplicit false

/-! Every returned row's squared norm is bounded by its orthogonal norm
and the source alpha factor. No particular short-vector premise occurs. -/
namespace Cryptopals.LllQualityRows62

open LllReductionState62 LllGramSchmidtUpdates62 LllReducedPrefix62 LllNormIdentities62
open LllGramDeterminant62 LllQualityNorms62
open scoped BigOperators

theorem truncate_sum {m count : Nat} {A : Type*} [AddCommMonoid A] (values : Fin m → A)
    (bounded : count ≤ m) (vanish : ∀ i, count ≤ i.val → values i = 0) :
    (∑ i : Fin m, values i) = ∑ i : Fin count, values (i.castLE bounded) := by
  rw [prefix_sum bounded values, Finset.sum_filter]
  apply Finset.sum_congr rfl
  intro i _
  by_cases before : i.val < count
  · simp only [before, ite_true]
  · simp only [before, ite_false]
    exact vanish i (by omega)

theorem basis_norm_prefix {m n : Nat} (state : State m n) (valid : Valid state) (row : Fin m) :
    norm (rationalize (state.basis row)) = state.norms row +
      ∑ column : Fin row.val, state.mu row ⟨column.val, lt_trans column.isLt row.isLt⟩ *
        state.mu row ⟨column.val, lt_trans column.isLt row.isLt⟩ * state.norms ⟨column.val, lt_trans column.isLt row.isLt⟩ := by
  rw [basis_norm_sum state valid row]
  rw [truncate_sum (fun column => triangular state.mu row column * triangular state.mu row column * state.norms column)
    (Nat.succ_le_of_lt row.isLt) (by
      intro column after
      have above : row < column := by change row.val < column.val; omega
      rw [triangular_above _ _ _ above, zero_mul, zero_mul])]
  rw [Fin.sum_univ_castSucc]
  have last : (Fin.last row.val).castLE (Nat.succ_le_of_lt row.isLt) = row := Fin.ext rfl
  rw [last, triangular_diagonal, one_mul, one_mul, add_comm]
  congr 1
  apply Finset.sum_congr rfl
  intro column _
  rw [triangular_below _ _ _ (by change column.val < row.val; exact column.isLt)]
  have same : column.castSucc.castLE (Nat.succ_le_of_lt row.isLt) =
      (⟨column.val, lt_trans column.isLt row.isLt⟩ : Fin m) := Fin.ext rfl
  rw [same]

theorem weighted_coefficient_bound {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced state)
    (row column : Fin m) (before : column < row) :
    state.mu row column * state.mu row column * state.norms column ≤
      (1 / 4 : Rat) * alpha ^ (row.val - column.val) * state.norms row := by
  have square := half_size_square (state.mu row column) (reduced.1 row column before)
  have chain := pairwise_norms state valid reduced column row (le_of_lt before)
  have result := mul_le_mul square chain (le_of_lt (valid.positive column)) (by norm_num : (0 : Rat) ≤ 1 / 4)
  simpa only [mul_assoc] using result

theorem row_factor_bound {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced state) (row : Fin m) :
    norm (rationalize (state.basis row)) ≤ factor row.val * state.norms row := by
  have terms : (∑ column : Fin row.val, state.mu row ⟨column.val, lt_trans column.isLt row.isLt⟩ *
      state.mu row ⟨column.val, lt_trans column.isLt row.isLt⟩ * state.norms ⟨column.val, lt_trans column.isLt row.isLt⟩) ≤
      ∑ column : Fin row.val, (1 / 4 : Rat) * alpha ^ (row.val - column.val) * state.norms row := by
    apply Finset.sum_le_sum
    intro column _
    exact weighted_coefficient_bound state valid reduced row _ column.isLt
  have expansion : factor row.val * state.norms row =
      state.norms row + ∑ column : Fin row.val, (1 / 4 : Rat) * alpha ^ (row.val - column.val) * state.norms row := by
    simp only [factor, add_mul, one_mul, Finset.mul_sum, Finset.sum_mul, mul_assoc]
  rw [basis_norm_prefix state valid row, expansion]
  exact add_le_add le_rfl terms

theorem row_norm_bound {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced state) (row : Fin m) :
    norm (rationalize (state.basis row)) ≤ alpha ^ row.val * state.norms row := by
  exact le_trans (row_factor_bound state valid reduced row)
    (mul_le_mul_of_nonneg_right (factor_upper row.val) (le_of_lt (valid.positive row)))

theorem first_row_norm {m n : Nat} (state : State m n) (valid : Valid state) (first : Fin m) (zero : first.val = 0) :
    norm (rationalize (state.basis first)) = state.norms first := by
  have empty : (∑ column : Fin first.val, state.mu first ⟨column.val, lt_trans column.isLt first.isLt⟩ *
      state.mu first ⟨column.val, lt_trans column.isLt first.isLt⟩ * state.norms ⟨column.val, lt_trans column.isLt first.isLt⟩) = 0 := by
    apply Finset.sum_eq_zero
    intro column _
    have := column.isLt
    omega
  have formula := basis_norm_prefix state valid first
  simpa only [empty, add_zero] using formula

theorem row_norm_up_to {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced state)
    (row later : Fin m) (order : row ≤ later) :
    norm (rationalize (state.basis row)) ≤ alpha ^ later.val * state.norms later := by
  have initial := row_norm_bound state valid reduced row
  have chain := pairwise_norms state valid reduced row later order
  have powerNonnegative : (0 : Rat) ≤ alpha ^ row.val := pow_nonneg (by norm_num [alpha]) row.val
  have scaled := mul_le_mul_of_nonneg_left chain powerNonnegative
  have exponent : row.val + (later.val - row.val) = later.val := by omega
  calc
    _ ≤ alpha ^ row.val * (alpha ^ (later.val - row.val) * state.norms later) := le_trans initial scaled
    _ = alpha ^ later.val * state.norms later := by rw [← mul_assoc, ← pow_add, exponent]

end Cryptopals.LllQualityRows62
