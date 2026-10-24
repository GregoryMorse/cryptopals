import Mathlib.LinearAlgebra.Span.Basic
import Mathlib.Tactic.Abel

set_option autoImplicit false

/-! Integer size reduction and row permutation preserve the entire lattice.
These statements hold for every coefficient, independently of how a lattice
reduction algorithm selects its next operation. -/
namespace Cryptopals.IntegerLatticeRowOperations

variable {ι V : Type*} [DecidableEq ι] [AddCommGroup V]

def lattice (basis : ι → V) : Submodule ℤ V := Submodule.span ℤ (Set.range basis)

def reduceRow (basis : ι → V) (row previous : ι) (multiple : ℤ) : ι → V :=
  Function.update basis row (basis row - multiple • basis previous)

theorem reduce_row_at (basis : ι → V) (row previous : ι) (multiple : ℤ) :
    reduceRow basis row previous multiple row = basis row - multiple • basis previous := by
  simp [reduceRow]

theorem reduce_row_other (basis : ι → V) (row previous index : ι) (multiple : ℤ)
    (different : index ≠ row) : reduceRow basis row previous multiple index = basis index := by
  simp [reduceRow, different]

theorem reduce_row_inverse (basis : ι → V) (row previous : ι) (multiple : ℤ)
    (different : row ≠ previous) :
    reduceRow (reduceRow basis row previous multiple) row previous (-multiple) = basis := by
  funext index
  by_cases selected : index = row
  · subst index
    rw [reduce_row_at, reduce_row_at, reduce_row_other basis row previous previous multiple different.symm]
    simp only [neg_smul]
    abel
  · rw [reduce_row_other _ row previous index (-multiple) selected,
      reduce_row_other basis row previous index multiple selected]

theorem reduce_row_lattice_le (basis : ι → V) (row previous : ι) (multiple : ℤ) :
    lattice (reduceRow basis row previous multiple) ≤ lattice basis := by
  apply Submodule.span_le.mpr
  rintro value ⟨index, rfl⟩
  by_cases selected : index = row
  · subst index
    rw [reduce_row_at]
    have old : basis row ∈ lattice basis := Submodule.subset_span ⟨row, rfl⟩
    have prior : basis previous ∈ lattice basis := Submodule.subset_span ⟨previous, rfl⟩
    exact (lattice basis).sub_mem old ((lattice basis).smul_mem multiple prior)
  · rw [reduce_row_other basis row previous index multiple selected]
    exact Submodule.subset_span ⟨index, rfl⟩

theorem reduce_row_preserves_lattice (basis : ι → V) (row previous : ι) (multiple : ℤ)
    (different : row ≠ previous) :
    lattice (reduceRow basis row previous multiple) = lattice basis := by
  apply le_antisymm (reduce_row_lattice_le basis row previous multiple)
  have inverse := reduce_row_lattice_le (reduceRow basis row previous multiple) row previous (-multiple)
  rw [reduce_row_inverse basis row previous multiple different] at inverse
  exact inverse

omit [DecidableEq ι] in
theorem permutation_preserves_lattice (basis : ι → V) (permutation : ι ≃ ι) :
    lattice (basis ∘ permutation) = lattice basis := by
  apply le_antisymm
  · apply Submodule.span_le.mpr
    rintro value ⟨index, rfl⟩
    exact Submodule.subset_span ⟨permutation index, rfl⟩
  · apply Submodule.span_le.mpr
    rintro value ⟨index, rfl⟩
    exact Submodule.subset_span ⟨permutation.symm index, by simp⟩

inductive Operation (ι : Type*) where
  | reduce (row previous : ι) (multiple : ℤ)
  | swap (left right : ι)

def Valid : Operation ι → Prop
  | .reduce row previous _ => row ≠ previous
  | .swap _ _ => True

def applyOperation (basis : ι → V) : Operation ι → ι → V
  | .reduce row previous multiple => reduceRow basis row previous multiple
  | .swap left right => basis ∘ Equiv.swap left right

theorem operation_preserves_lattice (basis : ι → V) (operation : Operation ι)
    (valid : Valid operation) : lattice (applyOperation basis operation) = lattice basis := by
  cases operation with
  | reduce row previous multiple => exact reduce_row_preserves_lattice basis row previous multiple valid
  | swap left right => exact permutation_preserves_lattice basis (Equiv.swap left right)

def replay (basis : ι → V) (operations : List (Operation ι)) : ι → V :=
  operations.foldl applyOperation basis

theorem replay_preserves_lattice (basis : ι → V) (operations : List (Operation ι))
    (valid : ∀ operation ∈ operations, Valid operation) : lattice (replay basis operations) = lattice basis := by
  induction operations generalizing basis with
  | nil => rfl
  | cons operation rest ih =>
      change lattice (replay (applyOperation basis operation) rest) = lattice basis
      rw [ih _ (fun step member => valid step (by simp [member])),
        operation_preserves_lattice basis operation (valid operation (by simp))]

end Cryptopals.IntegerLatticeRowOperations
