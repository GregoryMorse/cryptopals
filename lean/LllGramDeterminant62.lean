import LllReductionState62
import Mathlib.LinearAlgebra.Matrix.Block
import Mathlib.Algebra.BigOperators.Fin

set_option autoImplicit false

/-! Integer Gram determinants of every basis prefix. This is an algebraic
factorization over the rationals; no real inner-product or numerical
determinant assumption is needed. The empty prefix has determinant one. -/
namespace Cryptopals.LllGramDeterminant62

open LllReductionState62 LllGramSchmidtUpdates62
open scoped BigOperators Matrix

def gram {m n : Nat} (basis : Fin m → Fin n → Int)
    (count : Nat) (bound : count ≤ m) : Matrix (Fin count) (Fin count) Int :=
  fun i j => ∑ c, basis (i.castLE bound) c * basis (j.castLE bound) c

def rows {m n : Nat} (state : State m n) (count : Nat) (bound : count ≤ m) :
    Matrix (Fin count) (Fin n) Rat :=
  fun i => rationalize (state.basis (i.castLE bound))

def orthogonalRows {m n : Nat} (state : State m n) (count : Nat) (bound : count ≤ m) :
    Matrix (Fin count) (Fin n) Rat := fun i => state.orthogonal (i.castLE bound)

def transformation {m n : Nat} (state : State m n) (count : Nat) (bound : count ≤ m) :
    Matrix (Fin count) (Fin count) Rat :=
  fun i j => triangular state.mu (i.castLE bound) (j.castLE bound)

theorem prefix_sum {m count : Nat} (bound : count ≤ m) {A : Type*} [AddCommMonoid A]
    (f : Fin m → A) :
    (∑ i : Fin count, f (i.castLE bound)) =
      ∑ i ∈ Finset.univ.filter (fun i : Fin m => i.val < count), f i := by
  classical
  apply Finset.sum_bij (fun i _ => i.castLE bound)
  · intro i _
    simp only [Finset.mem_filter, Finset.mem_univ, true_and, Fin.val_castLE]
    exact i.isLt
  · intro i _ j _ same
    exact Fin.ext (congrArg (fun z : Fin m => z.val) same)
  · intro i member
    have below : i.val < count := (Finset.mem_filter.mp member).2
    refine ⟨⟨i.val, below⟩, Finset.mem_univ _, ?_⟩
    exact Fin.ext rfl
  · intro i _
    rfl

theorem prefix_product {m count : Nat} (bound : count ≤ m) {A : Type*} [CommMonoid A]
    (f : Fin m → A) :
    (∏ i : Fin count, f (i.castLE bound)) =
      ∏ i ∈ Finset.univ.filter (fun i : Fin m => i.val < count), f i := by
  classical
  apply Finset.prod_bij (fun i _ => i.castLE bound)
  · intro i _
    simp only [Finset.mem_filter, Finset.mem_univ, true_and, Fin.val_castLE]
    exact i.isLt
  · intro i _ j _ same
    exact Fin.ext (congrArg (fun z : Fin m => z.val) same)
  · intro i member
    have below : i.val < count := (Finset.mem_filter.mp member).2
    refine ⟨⟨i.val, below⟩, Finset.mem_univ _, ?_⟩
    exact Fin.ext rfl
  · intro i _
    rfl

theorem reconstruction_prefix {m n count : Nat} (state : State m n) (valid : Valid state)
    (bound : count ≤ m) (row : Fin count) :
    rationalize (state.basis (row.castLE bound)) =
      ∑ i : Fin count, triangular state.mu (row.castLE bound) (i.castLE bound) •
        state.orthogonal (i.castLE bound) := by
  classical
  rw [valid.reconstruction]
  unfold combination
  rw [prefix_sum bound (fun i =>
    triangular state.mu (row.castLE bound) i • state.orthogonal i)]
  symm
  apply Finset.sum_subset (Finset.filter_subset _ _)
  intro i _ outside
  have later : row.castLE bound < i := by
    have notBelow : ¬i.val < count := by simpa using outside
    change row.val < i.val
    omega
  rw [triangular_above _ _ _ later, zero_smul]

theorem rows_factorization {m n count : Nat} (state : State m n) (valid : Valid state)
    (bound : count ≤ m) : rows state count bound =
      transformation state count bound * orthogonalRows state count bound := by
  ext i c
  have reconstruction := congrFun (reconstruction_prefix state valid bound i) c
  simpa only [rows, transformation, orthogonalRows, Matrix.mul_apply,
    Finset.sum_apply, Pi.smul_apply, smul_eq_mul] using reconstruction

theorem transformation_determinant {m n count : Nat} (state : State m n)
    (bound : count ≤ m) : (transformation state count bound).det = 1 := by
  have lower : (transformation state count bound).IsLowerTriangular := by
    intro i j above
    exact triangular_above _ _ _ above
  rw [Matrix.det_of_isLowerTriangular _ lower]
  simp only [transformation, triangular_diagonal, Finset.prod_const_one]

theorem orthogonal_gram {m n count : Nat} (state : State m n) (valid : Valid state)
    (bound : count ≤ m) :
    orthogonalRows state count bound * (orthogonalRows state count bound).transpose =
      Matrix.diagonal (fun i => state.norms (i.castLE bound)) := by
  classical
  ext i j
  by_cases same : i = j
  · subst j
    simpa only [orthogonalRows, Matrix.mul_apply, Matrix.transpose_apply,
      Matrix.diagonal_apply_eq, norm, dotProduct] using (valid.norm_eq (i.castLE bound)).symm
  · have different : i.castLE bound ≠ j.castLE bound := by
      intro equality
      apply same
      exact Fin.ext (congrArg (fun z : Fin m => z.val) equality)
    simpa only [orthogonalRows, Matrix.mul_apply, Matrix.transpose_apply,
      Matrix.diagonal_apply_ne _ same, dotProduct] using
        valid.orthogonal (i.castLE bound) (j.castLE bound) different

theorem integer_gram_cast {m n count : Nat} (state : State m n) (bound : count ≤ m) :
    (gram state.basis count bound).map (fun z => (z : Rat)) =
      rows state count bound * (rows state count bound).transpose := by
  ext i j
  simp only [gram, Matrix.map_apply, Matrix.mul_apply, Matrix.transpose_apply,
    rows, rationalize, Int.cast_sum, Int.cast_mul]

theorem determinant_eq_norm_product {m n count : Nat} (state : State m n)
    (valid : Valid state) (bound : count ≤ m) :
    ((gram state.basis count bound).det : Rat) =
      ∏ i : Fin count, state.norms (i.castLE bound) := by
  rw [Int.cast_det, integer_gram_cast, rows_factorization state valid bound,
    Matrix.transpose_mul, Matrix.mul_assoc, ← Matrix.mul_assoc (orthogonalRows state count bound),
    orthogonal_gram state valid bound, Matrix.det_mul, Matrix.det_mul,
    Matrix.det_transpose, transformation_determinant, Matrix.det_diagonal]
  ring

theorem determinant_positive {m n count : Nat} (state : State m n)
    (valid : Valid state) (bound : count ≤ m) :
    0 < (gram state.basis count bound).det := by
  have positive : (0 : Rat) < ((gram state.basis count bound).det : Rat) := by
    rw [determinant_eq_norm_product state valid bound]
    exact Finset.prod_pos (fun i _ => valid.positive (i.castLE bound))
  exact_mod_cast positive

theorem empty_determinant {m n : Nat} (basis : Fin m → Fin n → Int) :
    (gram basis 0 (Nat.zero_le m)).det = 1 := by
  exact Matrix.det_isEmpty

end Cryptopals.LllGramDeterminant62
