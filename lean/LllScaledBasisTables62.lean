import LllDecisionTables62
import LllDecompositionUnique62

set_option autoImplicit false

/-! Closed-form Gram--Schmidt tables for the scaled diagonal/two-row
integer layout in every dimension. The explicit diagonal decomposition is
proved valid; uniqueness then identifies the actual source initialization.
This avoids evaluating the entire symbolic Gram--Schmidt fold numerically. -/
namespace Cryptopals.LllScaledBasisTables62

open LllReductionState62 LllGramSchmidtUpdates62 LllDecisionTables62
open LllDecompositionUnique62 LllStateInitialization62
open scoped BigOperators Matrix

def matrix (n : Nat) (q scale : Int) (t u : Fin n → Int) : Fin (n + 2) → Fin (n + 2) → Int := fun row column =>
  if row.val < n then if row.val = column.val then q * scale else 0
  else if row.val = n then
    if h : column.val < n then t ⟨column.val, h⟩ * scale else if column.val = n then 1 else 0
  else
    if h : column.val < n then u ⟨column.val, h⟩ * scale else if column.val = n + 1 then q else 0

def axis (n : Nat) (q scale : Int) (row : Fin (n + 2)) : Rat :=
  if row.val < n then (q : Rat) * (scale : Rat) else if row.val = n then 1 else (q : Rat)

def coefficients (n : Nat) (q : Int) (t u : Fin n → Int) (row column : Fin (n + 2)) : Rat :=
  if h : column.val < n then
    if row.val = n then (t ⟨column.val, h⟩ : Rat) / (q : Rat)
    else if row.val = n + 1 then (u ⟨column.val, h⟩ : Rat) / (q : Rat) else 0
  else 0

def diagonalVector {m : Nat} (axes : Fin m → Rat) (row : Fin m) : Vector m :=
  fun column => if column = row then axes row else 0

theorem diagonal_dot {m : Nat} (axes : Fin m → Rat) (left right : Fin m) :
    diagonalVector axes left ⬝ᵥ diagonalVector axes right = if left = right then (axes left) ^ 2 else 0 := by
  simp only [diagonalVector, dotProduct, ite_mul, zero_mul, Finset.sum_ite_eq', Finset.mem_univ, ite_true]
  by_cases same : left = right
  · subst right
    simp only [ite_true, pow_two]
  · simp only [same, ite_false, mul_zero]

theorem diagonal_combination {m : Nat} (weights axes : Fin m → Rat) (column : Fin m) :
    combination weights (diagonalVector axes) column = weights column * axes column := by
  simp only [combination, Finset.sum_apply, Pi.smul_apply, smul_eq_mul, diagonalVector,
    mul_ite, mul_zero, Finset.sum_ite_eq, Finset.mem_univ, ite_true]

theorem axis_nonzero (n : Nat) (q scale : Int) (hq : q ≠ 0) (hs : scale ≠ 0) (row : Fin (n + 2)) :
    axis n q scale row ≠ 0 := by
  have qRat : (q : Rat) ≠ 0 := by exact_mod_cast hq
  have sRat : (scale : Rat) ≠ 0 := by exact_mod_cast hs
  unfold axis
  split
  · exact mul_ne_zero qRat sRat
  · split
    · exact one_ne_zero
    · exact qRat

theorem matrix_expansion (n : Nat) (q scale : Int) (t u : Fin n → Int) (hq : q ≠ 0)
    (row column : Fin (n + 2)) :
    (matrix n q scale t u row column : Rat) = triangular (coefficients n q t u) row column * axis n q scale column := by
  have qRat : (q : Rat) ≠ 0 := by exact_mod_cast hq
  by_cases first : row.val < n
  · have notMiddle : row.val ≠ n := by omega
    have notLast : row.val ≠ n + 1 := by omega
    by_cases same : row = column
    · subst column
      simp only [matrix, first, ite_true, triangular_diagonal, one_mul, axis, Int.cast_mul]
    · have valuesDifferent : row.val ≠ column.val := by intro h; exact same (Fin.ext h)
      have reverse : column ≠ row := Ne.symm same
      simp [matrix, first, valuesDifferent, triangular, coefficients, notMiddle, notLast, reverse]
  · by_cases middle : row.val = n
    · by_cases before : column.val < n
      · have below : column < row := by change column.val < row.val; omega
        rw [triangular_below _ _ _ below]
        simp [matrix, middle, before, coefficients, axis]
        field_simp [qRat]
      · by_cases diagonal : column.val = n
        · have same : column = row := by apply Fin.ext; omega
          subst column
          simp [matrix, middle, triangular_diagonal, axis]
        · have above : row < column := by change row.val < column.val; have := column.isLt; omega
          rw [triangular_above _ _ _ above]
          simp [matrix, middle, before, diagonal]
    · have last : row.val = n + 1 := by have := row.isLt; omega
      by_cases before : column.val < n
      · have below : column < row := by change column.val < row.val; omega
        rw [triangular_below _ _ _ below]
        simp [matrix, last, before, coefficients, axis]
        field_simp [qRat]
      · by_cases earlier : column.val = n
        · have below : column < row := by change column.val < row.val; omega
          rw [triangular_below _ _ _ below]
          have notLast : column.val ≠ n + 1 := by omega
          simp [matrix, first, middle, before, coefficients, notLast]
        · have same : column = row := by apply Fin.ext; have := column.isLt; omega
          subst column
          simp [matrix, last, axis, triangular_diagonal]

def reference (n : Nat) (q scale : Int) (t u : Fin n → Int) : State (n + 2) (n + 2) :=
  { basis := matrix n q scale t u
    orthogonal := diagonalVector (axis n q scale)
    mu := coefficients n q t u
    norms := fun row => (axis n q scale row) ^ 2 }

theorem reference_valid (n : Nat) (q scale : Int) (t u : Fin n → Int) (hq : q ≠ 0) (hs : scale ≠ 0) :
    Valid (reference n q scale t u) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro i j different
    change diagonalVector (axis n q scale) i ⬝ᵥ diagonalVector (axis n q scale) j = 0
    rw [diagonal_dot]
    simp only [different, ite_false]
  · intro row
    change 0 < (axis n q scale row) ^ 2
    exact sq_pos_of_ne_zero (axis_nonzero n q scale hq hs row)
  · intro row
    change (axis n q scale row) ^ 2 = diagonalVector (axis n q scale) row ⬝ᵥ diagonalVector (axis n q scale) row
    rw [diagonal_dot]
    simp only [ite_true]
  · intro row
    funext column
    change (matrix n q scale t u row column : Rat) =
      combination (triangular (coefficients n q t u) row) (diagonalVector (axis n q scale)) column
    rw [diagonal_combination]
    exact matrix_expansion n q scale t u hq row column

theorem source_tables (n : Nat) (q scale : Int) (t u : Fin n → Int) (hq : q ≠ 0) (hs : scale ≠ 0) :
    project (initialState (matrix n q scale t u)) = project (reference n q scale t u) := by
  have valid := reference_valid n q scale t u hq hs
  have independent : LinearIndependent Rat (fun row => rationalize (matrix n q scale t u row)) :=
    rational_basis_independent (reference n q scale t u) valid
  have fresh : Valid (initialState (matrix n q scale t u)) := initialized_valid (matrix n q scale t u) independent
  change (⟨mask (initialState (matrix n q scale t u)).mu, (initialState (matrix n q scale t u)).norms⟩ : Tables (n + 2)) =
    ⟨mask (coefficients n q t u), fun row => (axis n q scale row) ^ 2⟩
  congr 1
  · funext row column
    by_cases before : column < row
    · simp only [mask, before, ite_true]
      exact used_coefficients_unique _ _ fresh valid rfl row column before
    · simp only [mask, before, ite_false]
  · funext row
    exact norms_unique _ _ fresh valid rfl row

end Cryptopals.LllScaledBasisTables62
