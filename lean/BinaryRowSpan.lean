import GCM64RowProvenanceCertificate
import Mathlib.LinearAlgebra.Span.Basic

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Exact row-space and source-provenance semantics of elementary binary
row operations. These statements apply in every finite matrix dimension. -/
namespace Cryptopals.BinaryRowSpan

open Cryptopals.GCM64RrefNullspace
open Cryptopals.GCM64RowProvenanceCertificate

def rowSpan {rows columns : Nat} (matrix : Fin rows → Fin columns → ZMod 2) :
    Submodule (ZMod 2) (Fin columns → ZMod 2) :=
  Submodule.span (ZMod 2) (Set.range matrix)

theorem row_mem_span {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (index : Fin rows) :
    matrix index ∈ rowSpan matrix := Submodule.subset_span ⟨index, rfl⟩

theorem xor_row_span_le {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (target pivot : Fin rows) :
    rowSpan (xorRow matrix target pivot) ≤ rowSpan matrix := by
  apply Submodule.span_le.mpr
  rintro vector ⟨row, rfl⟩
  change xorRow matrix target pivot row ∈ rowSpan matrix
  by_cases same : row = target
  · rw [xorRow, ite_eq_left same]
    exact (rowSpan matrix).add_mem (row_mem_span matrix target) (row_mem_span matrix pivot)
  · rw [xorRow, ite_eq_right same]
    exact row_mem_span matrix row

theorem xor_row_involutive {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (target pivot : Fin rows)
    (different : target ≠ pivot) :
    xorRow (xorRow matrix target pivot) target pivot = matrix := by
  funext row column
  by_cases same : row = target
  · subst row
    simp only [xorRow, ite_true, Ne.symm different, ite_false, Pi.add_apply]
    rw [add_assoc, CharTwo.add_self_eq_zero, add_zero]
  · simp only [xorRow, same, ite_false]

theorem xor_row_span {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (target pivot : Fin rows)
    (different : target ≠ pivot) :
    rowSpan (xorRow matrix target pivot) = rowSpan matrix := by
  apply le_antisymm (xor_row_span_le matrix target pivot)
  have reverse := xor_row_span_le (xorRow matrix target pivot) target pivot
  rwa [xor_row_involutive matrix target pivot different] at reverse

theorem swap_row_span_le {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (left right : Fin rows) :
    rowSpan (swapRows matrix left right) ≤ rowSpan matrix := by
  apply Submodule.span_le.mpr
  rintro vector ⟨row, rfl⟩
  unfold swapRows
  split
  · exact row_mem_span matrix right
  · split
    · exact row_mem_span matrix left
    · exact row_mem_span matrix row

theorem swap_row_span {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (left right : Fin rows) :
    rowSpan (swapRows matrix left right) = rowSpan matrix := by
  apply le_antisymm (swap_row_span_le matrix left right)
  have reverse := swap_row_span_le (swapRows matrix left right) left right
  rwa [swapRows_involutive] at reverse

theorem swap_keeps_equal_column {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (left right : Fin rows)
    (column : Fin columns) (equal : matrix left column = matrix right column)
    (row : Fin rows) :
    swapRows matrix left right row column = matrix row column := by
  by_cases atLeft : row = left
  · subst row
    simp only [swapRows, ite_true]
    exact equal.symm
  · by_cases atRight : row = right
    · subst row
      simp only [swapRows, atLeft, ite_false, ite_true]
      exact equal
    · simp only [swapRows, atLeft, atRight, ite_false]

theorem operation_preserves_span {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (operation : RowOperation rows) :
    rowSpan (applyOperation matrix operation) = rowSpan matrix := by
  cases operation with
  | swap left right => exact swap_row_span matrix left right
  | xor target pivot different => exact xor_row_span matrix target pivot different

theorem operations_preserve_span {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (operations : List (RowOperation rows)) :
    rowSpan (applyOperations matrix operations) = rowSpan matrix := by
  induction operations generalizing matrix with
  | nil => rfl
  | cons operation rest ih =>
      exact (ih (applyOperation matrix operation)).trans
        (operation_preserves_span matrix operation)

theorem swap_combined {sourceRows rows columns : Nat}
    (source : Fin sourceRows → Fin columns → ZMod 2)
    (coefficients : Fin rows → Fin sourceRows → ZMod 2) (left right : Fin rows) :
    swapRows (combinedRows source coefficients) left right =
      combinedRows source (swapRows coefficients left right) := by
  funext row column
  by_cases atLeft : row = left
  · simp only [swapRows, atLeft, ite_true, combinedRows]
  · by_cases atRight : row = right
    · subst row
      simp only [swapRows, atLeft, ite_false, ite_true, combinedRows]
    · simp only [swapRows, atLeft, atRight, ite_false, combinedRows]

theorem xor_combined {sourceRows rows columns : Nat}
    (source : Fin sourceRows → Fin columns → ZMod 2)
    (coefficients : Fin rows → Fin sourceRows → ZMod 2) (target pivot : Fin rows) :
    xorRow (combinedRows source coefficients) target pivot =
      combinedRows source (xorRow coefficients target pivot) := by
  funext row column
  by_cases selected : row = target
  · subst row
    simp only [xorRow, ite_true, Pi.add_apply, combinedRows, add_mul,
      Finset.sum_add_distrib]
  · simp only [xorRow, selected, ite_false, combinedRows]

theorem operation_combined {sourceRows rows columns : Nat}
    (source : Fin sourceRows → Fin columns → ZMod 2)
    (coefficients : Fin rows → Fin sourceRows → ZMod 2) (operation : RowOperation rows) :
    applyOperation (combinedRows source coefficients) operation =
      combinedRows source (applyOperation coefficients operation) := by
  cases operation with
  | swap left right => exact swap_combined source coefficients left right
  | xor target pivot _ => exact xor_combined source coefficients target pivot

theorem operations_combined {sourceRows rows columns : Nat}
    (source : Fin sourceRows → Fin columns → ZMod 2)
    (coefficients : Fin rows → Fin sourceRows → ZMod 2)
    (operations : List (RowOperation rows)) :
    applyOperations (combinedRows source coefficients) operations =
      combinedRows source (applyOperations coefficients operations) := by
  induction operations generalizing coefficients with
  | nil => rfl
  | cons operation rest ih =>
      change applyOperations (applyOperation (combinedRows source coefficients) operation)
        rest = _
      rw [operation_combined, ih]
      rfl

def identityCoefficients (rows : Nat) : Fin rows → Fin rows → ZMod 2 :=
  fun row source => if source = row then 1 else 0

theorem identity_combined {rows columns : Nat}
    (source : Fin rows → Fin columns → ZMod 2) :
    combinedRows source (identityCoefficients rows) = source := by
  funext row column
  simp [combinedRows, identityCoefficients]

theorem computed_provenance {rows columns : Nat}
    (source : Fin rows → Fin columns → ZMod 2) (operations : List (RowOperation rows)) :
    applyOperations source operations =
      combinedRows source (applyOperations (identityCoefficients rows) operations) := by
  rw [← operations_combined, identity_combined]

end Cryptopals.BinaryRowSpan
