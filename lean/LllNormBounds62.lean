import LllNormIdentities62
import LllInputHeight62

set_option autoImplicit false

/-! Uniform upper and reciprocal lower bounds for every stored orthogonal
norm during source execution. The lower bound uses integer Gram
determinants, not a supplied numerical conditioning assumption. -/
namespace Cryptopals.LllNormBounds62

open LllReductionState62 LllGramSchmidtUpdates62 LllNormIdentities62
open LllGramDeterminant62 LllDescendingReduction62 LllAdjacentSwap62
open LllIteration62 LllTermination62 LllStateInitialization62
open scoped BigOperators Matrix

def NormBound {m n : Nat} (state : State m n) (bound : Rat) : Prop :=
  ∀ row, state.norms row ≤ bound

def RowBound {m n : Nat} (state : State m n) (bound : Rat) : Prop :=
  ∀ row, norm (rationalize (state.basis row)) ≤ bound

def inputBound (columns height : Nat) : Rat := (columns : Rat) * 2 ^ (2 * height) + 1

theorem input_bound_one_le (columns height : Nat) : 1 ≤ inputBound columns height := by
  unfold inputBound
  have nonnegative : (0 : Rat) ≤ (columns : Rat) * 2 ^ (2 * height) := by positivity
  linarith

theorem input_row_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) :
    ∀ row, norm (rationalize (basis row)) ≤ inputBound n height := by
  intro row
  have integerBound := le_trans (le_abs_self (gram basis m le_rfl row row))
    (LllInputHeight62.gram_entry_bound basis height entries le_rfl row row)
  have rationalBound : ((gram basis m le_rfl row row : Int) : Rat) ≤
      (n : Rat) * 2 ^ (2 * height) := by exact_mod_cast integerBound
  have equality : ((gram basis m le_rfl row row : Int) : Rat) = norm (rationalize (basis row)) := by
    simp only [gram, Int.cast_sum, Int.cast_mul, Fin.castLE_refl, norm, rationalize, dotProduct]
  rw [equality] at rationalBound
  unfold inputBound
  linarith

theorem initialization_norm_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (bound : Rat) (rows : ∀ row, norm (rationalize (basis row)) ≤ bound) :
    NormBound (initialState basis) bound := by
  intro row
  exact le_trans (orthogonal_norm_le_basis _ (initialized_valid basis independent) row) (rows row)

theorem descending_norm_bound {m n : Nat} (state : State m n) (row : Fin m)
    (count : Nat) (countBound : count ≤ row.val) (bound : Rat) (bounded : NormBound state bound) :
    NormBound (reducePrefix state row count countBound) bound := by
  intro i
  rw [(prefix_keeps_geometry state row count countBound).2]
  exact bounded i

theorem failed_swap_norm_bound {m n : Nat} (state : State m n) (valid : Valid state)
    (left right : Fin m) (different : left ≠ right) (bound : Rat) (bounded : NormBound state bound)
    (failed : state.norms right < (delta - state.mu right left * state.mu right left) * state.norms left) :
    NormBound (swap state left right) bound := by
  have combinedPositive := combined_norm_positive state valid left right
  have combinedBelow : combinedNorm state left right < state.norms left := by
    have belowDelta := (div_lt_iff₀ (valid.positive left)).mp
      (failed_test_combined_ratio state valid left right failed)
    have deltaBelow := mul_lt_mul_of_pos_right delta_range.2 (valid.positive left)
    simpa only [one_mul] using lt_trans belowDelta deltaBelow
  have oldBelow : state.norms right ≤ combinedNorm state left right := by
    exact le_add_of_nonneg_right
      (mul_nonneg (mul_self_nonneg _) (le_of_lt (valid.positive left)))
  have rightBound : state.norms right * state.norms left / combinedNorm state left right ≤ state.norms left := by
    apply (div_le_iff₀ combinedPositive).mpr
    nlinarith [valid.positive left]
  intro i
  by_cases first : i = left
  · subst i
    simpa only [swap, ite_true] using le_trans (le_of_lt combinedBelow) (bounded left)
  · by_cases second : i = right
    · subst i
      simpa only [swap, different.symm, ite_false, ite_true] using le_trans rightBound (bounded left)
    · simpa only [swap, first, second, ite_false] using bounded i

theorem iteration_norm_bound {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index < m) (bound : Rat) (bounded : NormBound state bound) :
    NormBound (iteration state index lower upper).1 bound := by
  have reducedBound := descending_norm_bound state ⟨index, upper⟩ index le_rfl bound bounded
  have reducedValid := prefix_preserves_valid state valid ⟨index, upper⟩ index le_rfl
  dsimp only [iteration]
  split
  · exact reducedBound
  · rename_i failed
    exact failed_swap_norm_bound _ reducedValid _ _ (by intro same; have := congrArg Fin.val same; simp at this; omega)
      bound reducedBound (lt_of_not_ge failed)

theorem execution_norm_bound {m n : Nat} {state finalState : State m n} {index steps : Nat}
    (execution : Execution state index finalState steps) (bound : Rat) :
    Valid state → NormBound state bound → NormBound finalState bound := by
  induction execution with
  | done => intro _ bounded; exact bounded
  | step state index lower upper finalState steps tail ih =>
    intro valid bounded
    exact ih (iteration_preserves_valid state valid index lower upper)
      (iteration_norm_bound state valid index lower upper bound bounded)

theorem reciprocal_norm_bound {m n : Nat} (state : State m n) (valid : Valid state)
    (bound : Rat) (oneLe : 1 ≤ bound) (bounded : NormBound state bound) (row : Fin m) :
    1 ≤ bound ^ m * state.norms row := by
  have countBound : row.val + 1 ≤ m := Nat.succ_le_of_lt row.isLt
  have determinantOne : (1 : Rat) ≤ ((gram state.basis (row.val + 1) countBound).det : Rat) := by
    have positive := determinant_positive state valid countBound
    have integerOne : (1 : Int) ≤ (gram state.basis (row.val + 1) countBound).det := by omega
    exact_mod_cast integerOne
  have decomposition := determinant_eq_norm_product state valid countBound
  rw [Fin.prod_univ_castSucc] at decomposition
  change ((gram state.basis (row.val + 1) countBound).det : Rat) =
    (∏ i : Fin row.val, state.norms ⟨i.val, by omega⟩) * state.norms row at decomposition
  have productBound : (∏ i : Fin row.val, state.norms ⟨i.val, by omega⟩) ≤ bound ^ row.val := by
    calc
      _ ≤ ∏ _i : Fin row.val, bound := by
        apply Finset.prod_le_prod₀
        · intro i _; exact le_of_lt (valid.positive _)
        · intro i _; exact bounded _
      _ = _ := by simp
  calc
    (1 : Rat) ≤ ((gram state.basis (row.val + 1) countBound).det : Rat) := determinantOne
    _ = _ := decomposition
    _ ≤ bound ^ row.val * state.norms row := mul_le_mul_of_nonneg_right productBound (le_of_lt (valid.positive row))
    _ ≤ bound ^ m * state.norms row := mul_le_mul_of_nonneg_right
      (pow_le_pow_right₀ oneLe (Nat.le_of_lt row.isLt)) (le_of_lt (valid.positive row))

theorem reciprocal_norm_lower {m n : Nat} (state : State m n) (valid : Valid state)
    (bound : Rat) (oneLe : 1 ≤ bound) (bounded : NormBound state bound) (row : Fin m) :
    1 / bound ^ m ≤ state.norms row := by
  apply (div_le_iff₀ (pow_pos (lt_of_lt_of_le (by norm_num : (0 : Rat) < 1) oneLe) m)).mpr
  simpa only [mul_comm] using reciprocal_norm_bound state valid bound oneLe bounded row

end Cryptopals.LllNormBounds62
