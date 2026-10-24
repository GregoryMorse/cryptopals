import LllGramSchmidtGuard62
import IntegerLatticeRowOperations
import Mathlib.LinearAlgebra.LinearIndependent.Lemmas
import Mathlib.Data.Finset.Max

set_option autoImplicit false

/-! Global mathematical LLL state. Only strictly-below-diagonal coefficient
cells are meaningful. Reconstruction uses an implicit unit diagonal and
zero upper triangle, independent of unused host array cells. -/
namespace Cryptopals.LllReductionState62

open LllGramSchmidtUpdates62

structure State (m n : Nat) where
  basis : Fin m → Fin n → Int
  orthogonal : Fin m → Vector n
  mu : Fin m → Fin m → Rat
  norms : Fin m → Rat

def rationalize {n : Nat} (v : Fin n → Int) : Vector n := fun i => (v i : Rat)

def triangular {m : Nat} (mu : Fin m → Fin m → Rat) (row column : Fin m) : Rat :=
  if column < row then mu row column else if column = row then 1 else 0

def combination {m n : Nat} (weights : Fin m → Rat) (vectors : Fin m → Vector n) : Vector n :=
  ∑ i, weights i • vectors i

structure Valid {m n : Nat} (state : State m n) : Prop where
  orthogonal : ∀ i j, i ≠ j → state.orthogonal i ⬝ᵥ state.orthogonal j = 0
  positive : ∀ i, 0 < state.norms i
  norm_eq : ∀ i, state.norms i = norm (state.orthogonal i)
  reconstruction : ∀ i,
    rationalize (state.basis i) = combination (triangular state.mu i) state.orthogonal

theorem triangular_diagonal {m : Nat} (mu : Fin m → Fin m → Rat) (row : Fin m) :
    triangular mu row row = 1 := by simp [triangular]

theorem triangular_below {m : Nat} (mu : Fin m → Fin m → Rat) (row column : Fin m)
    (below : column < row) : triangular mu row column = mu row column := by
  simp only [triangular, below, ite_true]

theorem triangular_above {m : Nat} (mu : Fin m → Fin m → Rat) (row column : Fin m)
    (above : row < column) : triangular mu row column = 0 := by
  have notBelow : ¬column < row := not_lt_of_gt above
  have different : column ≠ row := ne_of_gt above
  simp only [triangular, notBelow, different, ite_false]

theorem combination_sub {m n : Nat} (left right : Fin m → Rat)
    (vectors : Fin m → Vector n) (multiple : Rat) :
    combination (fun i => left i - multiple * right i) vectors =
      combination left vectors - multiple • combination right vectors := by
  simp only [combination, sub_smul, mul_smul, Finset.sum_sub_distrib, Finset.smul_sum]

theorem combination_dot_orthogonal {m n : Nat} (weights : Fin m → Rat)
    (vectors : Fin m → Vector n)
    (orthogonal : ∀ i j, i ≠ j → vectors i ⬝ᵥ vectors j = 0) (index : Fin m) :
    combination weights vectors ⬝ᵥ vectors index = weights index * norm (vectors index) := by
  simp only [combination, sum_dotProduct, smul_dotProduct, smul_eq_mul, norm]
  apply Finset.sum_eq_single index
  · intro other _ different
    rw [orthogonal other index different, mul_zero]
  · simp

theorem basis_dot_orthogonal {m n : Nat} (state : State m n) (valid : Valid state)
    (row column : Fin m) :
    rationalize (state.basis row) ⬝ᵥ state.orthogonal column =
      triangular state.mu row column * state.norms column := by
  rw [valid.reconstruction row,
    combination_dot_orthogonal _ _ valid.orthogonal column, valid.norm_eq column]

theorem used_coefficient_correct {m n : Nat} (state : State m n) (valid : Valid state)
    (row column : Fin m) (below : column < row) :
    coefficient (rationalize (state.basis row)) (state.orthogonal column) = state.mu row column := by
  unfold coefficient
  rw [basis_dot_orthogonal state valid, triangular_below _ _ _ below,
    ← valid.norm_eq column]
  simp [ne_of_gt (valid.positive column)]

theorem pivot_coefficient_one {m n : Nat} (state : State m n) (valid : Valid state)
    (row : Fin m) : coefficient (rationalize (state.basis row)) (state.orthogonal row) = 1 := by
  unfold coefficient
  rw [basis_dot_orthogonal state valid, triangular_diagonal, ← valid.norm_eq row]
  simp [ne_of_gt (valid.positive row)]

theorem later_coefficient_zero {m n : Nat} (state : State m n) (valid : Valid state)
    (row column : Fin m) (above : row < column) :
    coefficient (rationalize (state.basis row)) (state.orthogonal column) = 0 := by
  unfold coefficient
  rw [basis_dot_orthogonal state valid, triangular_above _ _ _ above]
  simp

theorem orthogonal_independent {m n : Nat} (state : State m n) (valid : Valid state) :
    LinearIndependent Rat state.orthogonal := by
  apply Fintype.linearIndependent_iff.mpr
  intro weights vanishes index
  have tested := congrArg (fun v : Vector n => v ⬝ᵥ state.orthogonal index) vanishes
  change combination weights state.orthogonal ⬝ᵥ state.orthogonal index = 0 ⬝ᵥ _ at tested
  rw [combination_dot_orthogonal _ _ valid.orthogonal, zero_dotProduct,
    ← valid.norm_eq index] at tested
  exact (mul_eq_zero.mp tested).resolve_right (ne_of_gt (valid.positive index))

theorem rational_basis_independent {m n : Nat} (state : State m n) (valid : Valid state) :
    LinearIndependent Rat (fun row => rationalize (state.basis row)) := by
  apply Fintype.linearIndependent_iff.mpr
  intro weights vanishes index
  by_contra nonzero
  let support := Finset.univ.filter (fun i => weights i ≠ 0)
  have inhabited : support.Nonempty := ⟨index, by simp [support, nonzero]⟩
  let largest := support.max' inhabited
  have alive : weights largest ≠ 0 := by
    have member := support.max'_mem inhabited
    simpa only [support, Finset.mem_filter, Finset.mem_univ, true_and] using member
  have aboveZero (i : Fin m) (above : largest < i) : weights i = 0 := by
    by_contra notZero
    have member : i ∈ support := by simp [support, notZero]
    have bound : i ≤ largest := support.le_max' i member
    exact (not_le_of_gt above) bound
  have collapse :
      (∑ i, weights i * (triangular state.mu i largest * state.norms largest)) =
        weights largest * state.norms largest := by
    calc
      _ = weights largest * (triangular state.mu largest largest * state.norms largest) := by
        apply Finset.sum_eq_single largest
        · intro i _ different
          by_cases above : largest < i
          · rw [aboveZero i above, zero_mul]
          · have before : i < largest := by omega
            rw [triangular_above _ _ _ before]
            ring
        · simp
      _ = _ := by rw [triangular_diagonal, one_mul]
  have tested := congrArg (fun v : Vector n => v ⬝ᵥ state.orthogonal largest) vanishes
  simp only [sum_dotProduct, smul_dotProduct, smul_eq_mul,
    basis_dot_orthogonal state valid, zero_dotProduct] at tested
  rw [collapse] at tested
  exact (mul_ne_zero alive (ne_of_gt (valid.positive largest))) tested

theorem rationalize_reduction {m n : Nat} (basis : Fin m → Fin n → Int)
    (row previous : Fin m) (multiple : Int) :
    rationalize (IntegerLatticeRowOperations.reduceRow basis row previous multiple row) =
      rationalize (basis row) - (multiple : Rat) • rationalize (basis previous) := by
  rw [IntegerLatticeRowOperations.reduce_row_at]
  funext column
  simp [rationalize, Pi.sub_apply, Pi.smul_apply, smul_eq_mul]

end Cryptopals.LllReductionState62
