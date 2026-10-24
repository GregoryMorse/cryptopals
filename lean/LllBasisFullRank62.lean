import Mathlib.LinearAlgebra.Matrix.Block

set_option autoImplicit false

/-! Full rank of the scaled integer-basis layout, over the rationals,
for arbitrary dimensions and arbitrary two final row prefixes. -/
namespace Cryptopals.LllBasisFullRank62

def matrix (n : Nat) (q scale : Rat) (t u : Fin n → Rat) :
    Matrix (Fin (n + 2)) (Fin (n + 2)) Rat := fun row column =>
  if row.val < n then
    if row.val = column.val then q * scale else 0
  else if row.val = n then
    if h : column.val < n then t ⟨column.val, h⟩ * scale
    else if column.val = n then 1 else 0
  else
    if h : column.val < n then u ⟨column.val, h⟩ * scale
    else if column.val = n + 1 then q else 0

theorem lower_triangular (n : Nat) (q scale : Rat) (t u : Fin n → Rat) :
    (matrix n q scale t u).IsLowerTriangular := by
  intro row column smaller
  have order : row.val < column.val := smaller
  by_cases first : row.val < n
  · have different : row.val ≠ column.val := Nat.ne_of_lt order
    simp only [matrix, first, ite_true, different, ite_false]
  · by_cases middle : row.val = n
    · have last : column.val = n + 1 := by omega
      have beyond : ¬column.val < n := by omega
      have different : column.val ≠ n := by omega
      simp [matrix, middle, beyond, different]
    · have last : row.val = n + 1 := by omega
      omega

theorem diagonal (n : Nat) (q scale : Rat) (t u : Fin n → Rat) (row : Fin (n + 2)) :
    matrix n q scale t u row row =
      if row.val < n then q * scale else if row.val = n then 1 else q := by
  by_cases first : row.val < n
  · simp only [matrix, first, ite_true]
  · by_cases middle : row.val = n
    · simp [matrix, middle]
    · have last : row.val = n + 1 := by omega
      simp [matrix, last]

theorem diagonal_nonzero (n : Nat) (q scale : Rat) (t u : Fin n → Rat)
    (hq : q ≠ 0) (hs : scale ≠ 0) (row : Fin (n + 2)) :
    matrix n q scale t u row row ≠ 0 := by
  rw [diagonal]
  split
  · exact mul_ne_zero hq hs
  · split
    · exact one_ne_zero
    · exact hq

theorem determinant_nonzero (n : Nat) (q scale : Rat) (t u : Fin n → Rat)
    (hq : q ≠ 0) (hs : scale ≠ 0) : (matrix n q scale t u).det ≠ 0 := by
  rw [Matrix.det_of_isLowerTriangular _ (lower_triangular n q scale t u)]
  exact Finset.prod_ne_zero_iff.mpr (fun row _ => diagonal_nonzero n q scale t u hq hs row)

theorem rows_linearly_independent (n : Nat) (q scale : Rat) (t u : Fin n → Rat)
    (hq : q ≠ 0) (hs : scale ≠ 0) :
    LinearIndependent Rat (fun row => matrix n q scale t u row) := by
  exact Matrix.linearIndependent_rows_of_det_ne_zero (determinant_nonzero n q scale t u hq hs)

end Cryptopals.LllBasisFullRank62
