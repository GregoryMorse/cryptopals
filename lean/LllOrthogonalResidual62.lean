import LllPrefixSpan62
import LllGramDeterminant62

set_option autoImplicit false

/-! A unique orthogonal residual off every integer-row prefix, identified
both with the source finite projection loop and the stored orthogonal row. -/
namespace Cryptopals.LllOrthogonalResidual62

open LllGramSchmidtUpdates62 LllReductionState62 LllPrefixSpan62 LllFinitePrefixSums62
open LllGramDeterminant62 LllProjectionLoop62
open scoped BigOperators Matrix

def projectionWeights {m n : Nat} (state : State m n) (count : Nat) (original : Vector n) : Fin m → Rat :=
  fun i => if i.val < count then coefficient original (state.orthogonal i) else 0

def orthogonalResidual {m n : Nat} (state : State m n) (count : Nat) (original : Vector n) : Vector n :=
  original - combination (projectionWeights state count original) state.orthogonal

def prefixOrthogonal {m n : Nat} (state : State m n) (count : Nat) (bound : count ≤ m) : List (Vector n) :=
  List.ofFn (fun i : Fin count => state.orthogonal (i.castLE bound))

theorem residual_dot_orthogonal {m n : Nat} (state : State m n) (valid : Valid state)
    (count : Nat) (original : Vector n) (row : Fin m) (before : row.val < count) :
    orthogonalResidual state count original ⬝ᵥ state.orthogonal row = 0 := by
  have nonzero : norm (state.orthogonal row) ≠ 0 := by
    rw [← valid.norm_eq row]
    exact ne_of_gt (valid.positive row)
  unfold orthogonalResidual
  rw [sub_dotProduct, combination_dot_orthogonal _ _ valid.orthogonal row]
  simp only [projectionWeights, before, ite_true, coefficient, div_mul_cancel₀ _ nonzero, sub_self]

theorem residual_dot_basis {m n : Nat} (state : State m n) (valid : Valid state)
    (count : Nat) (original : Vector n) (row : Fin m) (before : row.val < count) :
    orthogonalResidual state count original ⬝ᵥ rationalize (state.basis row) = 0 := by
  exact dot_zero_on_prefix_span _ state.orthogonal count
    (residual_dot_orthogonal state valid count original) _
    (basis_mem_orthogonal_prefix state valid count row before)

theorem residual_difference_span {m n : Nat} (state : State m n) (valid : Valid state)
    (count : Nat) (original : Vector n) :
    original - orthogonalResidual state count original ∈
      prefixSpan (fun i => rationalize (state.basis i)) count := by
  rw [orthogonalResidual, sub_sub_cancel, prefix_spans_equal state valid count]
  apply combination_mem_prefix
  intro i outside
  simp only [projectionWeights, not_lt_of_ge outside, ite_false]

theorem residual_unique {m n : Nat} (state : State m n) (valid : Valid state)
    (count : Nat) (original candidate : Vector n)
    (difference : original - candidate ∈ prefixSpan (fun i => rationalize (state.basis i)) count)
    (orthogonal : ∀ row, row.val < count → candidate ⬝ᵥ rationalize (state.basis row) = 0) :
    candidate = orthogonalResidual state count original := by
  exact projection_unique _ count original candidate _ difference
    (residual_difference_span state valid count original) orthogonal
    (residual_dot_basis state valid count original)

theorem basis_difference_span {m n : Nat} (state : State m n) (valid : Valid state) (row : Fin m) :
    rationalize (state.basis row) - state.orthogonal row ∈
      prefixSpan (fun i => rationalize (state.basis i)) row.val := by
  rw [prefix_spans_equal state valid row.val]
  have reconstruction := valid.reconstruction row
  rw [triangular_combination, take_sum_ofFn _ _ (Nat.le_of_lt row.isLt)] at reconstruction
  rw [reconstruction, add_sub_cancel_left]
  apply Submodule.sum_mem
  intro i _
  split
  · rename_i before
    exact Submodule.smul_mem _ _ (prefix_member _ row.val i before)
  · exact Submodule.zero_mem _

theorem orthogonal_row_is_residual {m n : Nat} (state : State m n) (valid : Valid state) (row : Fin m) :
    state.orthogonal row = orthogonalResidual state row.val (rationalize (state.basis row)) := by
  apply residual_unique state valid row.val _ _ (basis_difference_span state valid row)
  intro previous before
  rw [dotProduct_comm, basis_dot_orthogonal state valid,
    triangular_above _ _ _ before, zero_mul]

theorem source_projection_is_residual {m n count : Nat} (state : State m n) (bound : count ≤ m)
    (original : Vector n) :
    projectLoop original (prefixOrthogonal state count bound) original = orthogonalResidual state count original := by
  rw [project_loop_value]
  simp only [prefixOrthogonal, List.map_ofFn, List.sum_ofFn, Function.comp_apply]
  rw [prefix_sum bound (fun i => coefficient original (state.orthogonal i) • state.orthogonal i)]
  simp only [orthogonalResidual, combination, projectionWeights, ite_smul, zero_smul, Finset.sum_filter]

theorem residual_empty_prefix {m n : Nat} (state : State m n) (original : Vector n) :
    orthogonalResidual state 0 original = original := by
  simp only [orthogonalResidual, combination, projectionWeights, Nat.not_lt_zero, ite_false,
    zero_smul, Finset.sum_const_zero, sub_zero]

end Cryptopals.LllOrthogonalResidual62
