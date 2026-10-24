import LllReductionState62

set_option autoImplicit false

/-! Exact squared-norm identities and elementary bounds over Rat. The
integer basis and all used coefficients are related by the global state
invariant; unused coefficient cells remain unconstrained. -/
namespace Cryptopals.LllNormIdentities62

open LllReductionState62 LllGramSchmidtUpdates62
open scoped BigOperators Matrix

def RowWeights {m n : Nat} (state : State m n) (row : Fin m) (bound : Rat) : Prop :=
  ∀ column, |triangular state.mu row column| ≤ bound

theorem combination_norm {m n : Nat} (weights : Fin m → Rat) (vectors : Fin m → Vector n)
    (orthogonal : ∀ i j, i ≠ j → vectors i ⬝ᵥ vectors j = 0) :
    norm (combination weights vectors) = ∑ i, weights i * weights i * norm (vectors i) := by
  unfold norm
  rw [show combination weights vectors = ∑ i, weights i • vectors i from rfl]
  rw [sum_dotProduct]
  apply Finset.sum_congr rfl
  intro i _
  rw [smul_dotProduct, dotProduct_comm]
  change weights i * (combination weights vectors ⬝ᵥ vectors i) =
    weights i * weights i * norm (vectors i)
  rw [combination_dot_orthogonal weights vectors orthogonal i]
  ring

theorem basis_norm_sum {m n : Nat} (state : State m n) (valid : Valid state) (row : Fin m) :
    norm (rationalize (state.basis row)) =
      ∑ column, triangular state.mu row column * triangular state.mu row column * state.norms column := by
  rw [valid.reconstruction row, combination_norm _ _ valid.orthogonal]
  simp only [valid.norm_eq]

theorem component_norm_le {m n : Nat} (state : State m n) (valid : Valid state)
    (row column : Fin m) :
    triangular state.mu row column * triangular state.mu row column * state.norms column ≤
      norm (rationalize (state.basis row)) := by
  rw [basis_norm_sum state valid row]
  exact Finset.single_le_sum (fun i _ => mul_nonneg (mul_self_nonneg _) (le_of_lt (valid.positive i)))
    (Finset.mem_univ column)

theorem orthogonal_norm_le_basis {m n : Nat} (state : State m n) (valid : Valid state) (row : Fin m) :
    state.norms row ≤ norm (rationalize (state.basis row)) := by
  simpa only [triangular_diagonal, one_mul] using component_norm_le state valid row row

theorem coefficient_square_bound {m n : Nat} (state : State m n) (valid : Valid state)
    (row column : Fin m) (before : column < row) :
    state.mu row column * state.mu row column * state.norms column ≤
      norm (rationalize (state.basis row)) := by
  simpa only [triangular_below _ _ _ before] using component_norm_le state valid row column

theorem coordinate_square_le_norm {n : Nat} (vector : Vector n) (column : Fin n) :
    vector column * vector column ≤ norm vector := by
  exact Finset.single_le_sum (fun i _ => mul_self_nonneg (vector i)) (Finset.mem_univ column)

theorem abs_le_square_budget (value bound : Rat) (nonnegative : 0 ≤ bound)
    (square : value * value ≤ bound) : |value| ≤ bound + 1 := by
  have squareAbs : |value| * |value| = value * value := by rw [← abs_mul, abs_of_nonneg (mul_self_nonneg _)]
  nlinarith [abs_nonneg value, sq_nonneg (|value| - 1)]

theorem coordinate_abs_bound {n : Nat} (vector : Vector n) (bound : Rat)
    (bounded : norm vector ≤ bound) (column : Fin n) : |vector column| ≤ bound + 1 := by
  exact abs_le_square_budget _ bound (le_trans (norm_nonnegative vector) bounded)
    (le_trans (coordinate_square_le_norm vector column) bounded)

theorem coefficient_abs_bound {m n : Nat} (state : State m n) (valid : Valid state)
    (row column : Fin m) (before : column < row) (rowBound inverseBound : Rat)
    (rowNonnegative : 0 ≤ rowBound) (inverseNonnegative : 0 ≤ inverseBound)
    (bounded : norm (rationalize (state.basis row)) ≤ rowBound)
    (lower : 1 ≤ inverseBound * state.norms column) :
    |state.mu row column| ≤ inverseBound * rowBound + 1 := by
  have square : state.mu row column * state.mu row column ≤ inverseBound * rowBound := by
    calc
      _ ≤ state.mu row column * state.mu row column * (inverseBound * state.norms column) :=
        le_mul_of_one_le_right (mul_self_nonneg _) lower
      _ = inverseBound * (state.mu row column * state.mu row column * state.norms column) := by ring
      _ ≤ inverseBound * rowBound := mul_le_mul_of_nonneg_left
        (le_trans (coefficient_square_bound state valid row column before) bounded) inverseNonnegative
  exact abs_le_square_budget _ _ (mul_nonneg inverseNonnegative rowNonnegative) square

theorem row_norm_from_weights {m n : Nat} (state : State m n) (valid : Valid state)
    (row : Fin m) (weightBound normBound : Rat) (weightNonnegative : 0 ≤ weightBound)
    (weights : RowWeights state row weightBound) (norms : ∀ i, state.norms i ≤ normBound) :
    norm (rationalize (state.basis row)) ≤ (m : Rat) * weightBound ^ 2 * normBound := by
  rw [basis_norm_sum state valid row]
  calc
    _ ≤ ∑ _i : Fin m, weightBound ^ 2 * normBound := by
      apply Finset.sum_le_sum
      intro i _
      have square : triangular state.mu row i * triangular state.mu row i ≤ weightBound ^ 2 := by
        have absolute := weights i
        have nonnegative := abs_nonneg (triangular state.mu row i)
        nlinarith [sq_abs (triangular state.mu row i)]
      exact mul_le_mul square (norms i) (le_of_lt (valid.positive i)) (sq_nonneg _)
    _ = _ := by simp only [Finset.sum_const, Finset.card_univ, Fintype.card_fin, nsmul_eq_mul]; ring

theorem reduced_row_weights {m n : Nat} (state : State m n) (row : Fin m)
    (reduced : ∀ column, column < row → |state.mu row column| ≤ (1 : Rat) / 2) :
    RowWeights state row 1 := by
  intro column
  by_cases before : column < row
  · rw [triangular_below _ _ _ before]
    linarith [reduced column before]
  · by_cases same : column = row
    · subst column; simp only [triangular_diagonal, abs_one, le_refl]
    · have later : row < column := by omega
      simp only [triangular_above _ _ _ later, abs_zero, zero_le_one]

end Cryptopals.LllNormIdentities62
