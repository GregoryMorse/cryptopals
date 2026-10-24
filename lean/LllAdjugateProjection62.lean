import LllOrthogonalResidual62
import Mathlib.LinearAlgebra.Matrix.Adjugate

set_option autoImplicit false

/-! An integer adjugate numerator for projection off any valid integer-row
prefix. The adjugate is a mathematical witness; the source still computes
its manual Gram--Schmidt loop. No large determinant evaluation is needed. -/
namespace Cryptopals.LllAdjugateProjection62

open LllGramSchmidtUpdates62 LllReductionState62 LllGramDeterminant62
open LllPrefixSpan62 LllOrthogonalResidual62
open scoped BigOperators Matrix

def dots {m n count : Nat} (basis : Fin m → Fin n → Int) (bound : count ≤ m)
    (original : Fin n → Int) : Fin count → Int := fun i => basis (i.castLE bound) ⬝ᵥ original

def adjugateWeights {m n count : Nat} (basis : Fin m → Fin n → Int) (bound : count ≤ m)
    (original : Fin n → Int) : Fin count → Int := (gram basis count bound).adjugate *ᵥ dots basis bound original

def projectionNumerator {m n count : Nat} (basis : Fin m → Fin n → Int) (bound : count ≤ m)
    (original : Fin n → Int) : Fin n → Int :=
  (gram basis count bound).det • original -
    ∑ i : Fin count, adjugateWeights basis bound original i • basis (i.castLE bound)

def projectionResidual {m n count : Nat} (basis : Fin m → Fin n → Int) (bound : count ≤ m)
    (original : Fin n → Int) : Vector n :=
  ((gram basis count bound).det : Rat)⁻¹ • rationalize (projectionNumerator basis bound original)

theorem rational_dot_cast {n : Nat} (first second : Fin n → Int) :
    rationalize first ⬝ᵥ rationalize second = ((first ⬝ᵥ second : Int) : Rat) := by
  simp only [rationalize, dotProduct, Int.cast_sum, Int.cast_mul]

theorem gram_weight_equation {m n count : Nat} (basis : Fin m → Fin n → Int) (bound : count ≤ m)
    (original : Fin n → Int) :
    gram basis count bound *ᵥ adjugateWeights basis bound original =
      (gram basis count bound).det • dots basis bound original := by
  unfold adjugateWeights
  rw [Matrix.mulVec_mulVec, Matrix.mul_adjugate, Matrix.smul_mulVec, Matrix.one_mulVec]

theorem numerator_dot_basis {m n count : Nat} (basis : Fin m → Fin n → Int) (bound : count ≤ m)
    (original : Fin n → Int) (row : Fin count) :
    projectionNumerator basis bound original ⬝ᵥ basis (row.castLE bound) = 0 := by
  have equation := congrFun (gram_weight_equation basis bound original) row
  change (∑ i, gram basis count bound row i * adjugateWeights basis bound original i) =
    (gram basis count bound).det * dots basis bound original row at equation
  have term (i : Fin count) :
      adjugateWeights basis bound original i * (basis (i.castLE bound) ⬝ᵥ basis (row.castLE bound)) =
        gram basis count bound row i * adjugateWeights basis bound original i := by
    rw [dotProduct_comm]
    exact mul_comm _ _
  unfold projectionNumerator
  rw [sub_dotProduct, smul_dotProduct, sum_dotProduct]
  simp only [smul_dotProduct, smul_eq_mul]
  simp_rw [term]
  rw [equation, dotProduct_comm original]
  simp only [dots, sub_self]

theorem numerator_cast {m n count : Nat} (basis : Fin m → Fin n → Int) (bound : count ≤ m)
    (original : Fin n → Int) :
    rationalize (projectionNumerator basis bound original) =
      ((gram basis count bound).det : Rat) • rationalize original -
        ∑ i : Fin count, (adjugateWeights basis bound original i : Rat) • rationalize (basis (i.castLE bound)) := by
  funext column
  simp only [projectionNumerator, rationalize, Pi.sub_apply, Pi.smul_apply,
    Finset.sum_apply, smul_eq_mul, Int.cast_sub, Int.cast_mul, Int.cast_sum]

theorem projection_difference_span {m n count : Nat} (basis : Fin m → Fin n → Int) (bound : count ≤ m)
    (original : Fin n → Int) (nonzero : (gram basis count bound).det ≠ 0) :
    rationalize original - projectionResidual basis bound original ∈
      prefixSpan (fun i => rationalize (basis i)) count := by
  have castNonzero : ((gram basis count bound).det : Rat) ≠ 0 := by exact_mod_cast nonzero
  rw [projectionResidual, numerator_cast, smul_sub, smul_smul,
    inv_mul_cancel₀ castNonzero, one_smul, sub_sub_cancel]
  apply Submodule.smul_mem
  apply Submodule.sum_mem
  intro i _
  exact Submodule.smul_mem _ _ (prefix_member _ count (i.castLE bound) i.isLt)

theorem projection_dot_basis {m n count : Nat} (basis : Fin m → Fin n → Int) (bound : count ≤ m)
    (original : Fin n → Int) (row : Fin m) (before : row.val < count) :
    projectionResidual basis bound original ⬝ᵥ rationalize (basis row) = 0 := by
  let index : Fin count := ⟨row.val, before⟩
  have same : index.castLE bound = row := Fin.ext rfl
  have zero := numerator_dot_basis basis bound original index
  rw [same] at zero
  rw [projectionResidual, smul_dotProduct, rational_dot_cast, zero, Int.cast_zero, smul_zero]

theorem projection_is_residual {m n count : Nat} (state : State m n) (valid : Valid state)
    (bound : count ≤ m) (original : Fin n → Int) :
    projectionResidual state.basis bound original = orthogonalResidual state count (rationalize original) := by
  exact residual_unique state valid count _ _
    (projection_difference_span state.basis bound original (ne_of_gt (determinant_positive state valid bound)))
    (projection_dot_basis state.basis bound original)

theorem scaled_residual_integer {m n count : Nat} (state : State m n) (valid : Valid state)
    (bound : count ≤ m) (original : Fin n → Int) :
    ((gram state.basis count bound).det : Rat) • orthogonalResidual state count (rationalize original) =
      rationalize (projectionNumerator state.basis bound original) := by
  have nonzero : ((gram state.basis count bound).det : Rat) ≠ 0 := by
    exact_mod_cast ne_of_gt (determinant_positive state valid bound)
  rw [← projection_is_residual state valid bound original, projectionResidual,
    smul_smul, mul_inv_cancel₀ nonzero, one_smul]

theorem scaled_orthogonal_integer {m n : Nat} (state : State m n) (valid : Valid state) (row : Fin m) :
    ((gram state.basis row.val (Nat.le_of_lt row.isLt)).det : Rat) • state.orthogonal row =
      rationalize (projectionNumerator state.basis (Nat.le_of_lt row.isLt) (state.basis row)) := by
  rw [orthogonal_row_is_residual state valid row]
  exact scaled_residual_integer state valid _ _

theorem source_projection_scaled_integer {m n count : Nat} (state : State m n) (valid : Valid state)
    (bound : count ≤ m) (original : Fin n → Int) :
    ((gram state.basis count bound).det : Rat) •
        LllProjectionLoop62.projectLoop (rationalize original) (prefixOrthogonal state count bound) (rationalize original) =
      rationalize (projectionNumerator state.basis bound original) := by
  rw [source_projection_is_residual state bound]
  exact scaled_residual_integer state valid bound original

end Cryptopals.LllAdjugateProjection62
