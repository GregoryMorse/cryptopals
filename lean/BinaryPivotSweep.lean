import BinaryRowSpan

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The actual conditional all-row XOR sweep of binary Gaussian elimination.
Its finite recursion computes the operation trace; no trace is supplied as
a premise. It clears the selected column and preserves earlier zero pivot
coordinates, exact row space, kernel and source-row provenance. -/
namespace Cryptopals.BinaryPivotSweep

open Cryptopals.GCM64RrefNullspace
open Cryptopals.GCM64RowProvenanceCertificate
open Cryptopals.BinaryRowSpan

theorem binary_ne_one_zero (value : ZMod 2) (notOne : value ≠ 1) : value = 0 := by
  fin_cases value
  · rfl
  · exact (notOne rfl).elim

def clearOne {rows columns : Nat} (matrix : Fin rows → Fin columns → ZMod 2)
    (pivot target : Fin rows) (column : Fin columns) :
    Fin rows → Fin columns → ZMod 2 :=
  if target ≠ pivot ∧ matrix target column = 1 then xorRow matrix target pivot else matrix

def sweep {rows columns : Nat} (matrix : Fin rows → Fin columns → ZMod 2)
    (pivot : Fin rows) (column : Fin columns) :
    List (Fin rows) → Fin rows → Fin columns → ZMod 2
  | [] => matrix
  | target :: rest => sweep (clearOne matrix pivot target column) pivot column rest

theorem clear_one_pivot {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (pivot target : Fin rows) (column : Fin columns) :
    clearOne matrix pivot target column pivot = matrix pivot := by
  unfold clearOne
  split
  · rename_i active
    simp only [xorRow, Ne.symm active.1, ite_false]
  · rfl

theorem clear_one_other {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (pivot target row : Fin rows) (column : Fin columns) (different : row ≠ target) :
    clearOne matrix pivot target column row = matrix row := by
  unfold clearOne
  split
  · simp only [xorRow, different, ite_false]
  · rfl

theorem clear_one_column {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (pivot target : Fin rows) (column : Fin columns)
    (pivotOne : matrix pivot column = 1) (different : target ≠ pivot) :
    clearOne matrix pivot target column target column = 0 := by
  by_cases one : matrix target column = 1
  · rw [clearOne, ite_eq_left ⟨different, one⟩]
    simp only [xorRow, ite_true, Pi.add_apply, one, pivotOne, CharTwo.add_self_eq_zero]
  · simp only [clearOne, one, and_false, ite_false]
    exact binary_ne_one_zero _ one

theorem clear_one_zero_preserved {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (pivot target row : Fin rows) (column : Fin columns)
    (zero : matrix row column = 0) :
    clearOne matrix pivot target column row column = 0 := by
  by_cases same : row = target
  · subst row
    simp only [clearOne, zero, zero_ne_one, and_false, ite_false]
  · rw [clear_one_other matrix pivot target row column same]
    exact zero

theorem clear_one_keeps_column {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (pivot target : Fin rows) (column previous : Fin columns)
    (zero : matrix pivot previous = 0) (row : Fin rows) :
    clearOne matrix pivot target column row previous = matrix row previous := by
  unfold clearOne
  split
  · by_cases same : row = target
    · subst row
      simp only [xorRow, ite_true, Pi.add_apply, zero, add_zero]
    · simp only [xorRow, same, ite_false]
  · rfl

theorem sweep_pivot {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (pivot : Fin rows) (column : Fin columns) (targets : List (Fin rows)) :
    sweep matrix pivot column targets pivot = matrix pivot := by
  induction targets generalizing matrix with
  | nil => rfl
  | cons target rest ih =>
      rw [sweep, ih, clear_one_pivot]

theorem sweep_zero_preserved {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (pivot row : Fin rows) (column : Fin columns) (targets : List (Fin rows))
    (zero : matrix row column = 0) :
    sweep matrix pivot column targets row column = 0 := by
  induction targets generalizing matrix with
  | nil => exact zero
  | cons target rest ih =>
      exact ih _ (clear_one_zero_preserved matrix pivot target row column zero)

theorem sweep_clears_member {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (pivot row : Fin rows) (column : Fin columns) (targets : List (Fin rows))
    (pivotOne : matrix pivot column = 1) (different : row ≠ pivot)
    (member : row ∈ targets) :
    sweep matrix pivot column targets row column = 0 := by
  induction targets generalizing matrix with
  | nil => simp at member
  | cons target rest ih =>
      rcases List.mem_cons.mp member with same | tail
      · subst target
        exact sweep_zero_preserved _ pivot row column rest
          (clear_one_column matrix pivot row column pivotOne different)
      · apply ih _ _ tail
        rw [clear_one_pivot]
        exact pivotOne

theorem sweep_keeps_column {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (pivot : Fin rows) (column previous : Fin columns) (targets : List (Fin rows))
    (zero : matrix pivot previous = 0) (row : Fin rows) :
    sweep matrix pivot column targets row previous = matrix row previous := by
  induction targets generalizing matrix with
  | nil => rfl
  | cons target rest ih =>
      have stillZero : clearOne matrix pivot target column pivot previous = 0 := by
        rw [clear_one_pivot]
        exact zero
      exact (ih _ stillZero).trans
        (clear_one_keeps_column matrix pivot target column previous zero row)

def allRows {rows columns : Nat} (matrix : Fin rows → Fin columns → ZMod 2)
    (pivot : Fin rows) (column : Fin columns) : Fin rows → Fin columns → ZMod 2 :=
  sweep matrix pivot column (List.finRange rows)

theorem all_rows_pivot_column {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (pivot : Fin rows) (column : Fin columns) (pivotOne : matrix pivot column = 1)
    (row : Fin rows) :
    allRows matrix pivot column row column = if row = pivot then 1 else 0 := by
  by_cases same : row = pivot
  · subst row
    rw [allRows, sweep_pivot]
    simp only [pivotOne, ite_true]
  · simp only [same, ite_false]
    exact sweep_clears_member matrix pivot row column (List.finRange rows)
      pivotOne same (List.mem_finRange row)

theorem all_rows_preserves_prior_column {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (pivot : Fin rows) (column previous : Fin columns)
    (zero : matrix pivot previous = 0) :
    (fun row => allRows matrix pivot column row previous) =
      fun row => matrix row previous := by
  funext row
  exact sweep_keeps_column matrix pivot column previous (List.finRange rows) zero row

def trace {rows columns : Nat} (matrix : Fin rows → Fin columns → ZMod 2)
    (pivot : Fin rows) (column : Fin columns) : List (Fin rows) → List (RowOperation rows)
  | [] => []
  | target :: rest =>
      if active : target ≠ pivot ∧ matrix target column = 1 then
        .xor target pivot active.1 :: trace (xorRow matrix target pivot) pivot column rest
      else trace matrix pivot column rest

theorem computed_trace_exec {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (pivot : Fin rows) (column : Fin columns) (targets : List (Fin rows)) :
    applyOperations matrix (trace matrix pivot column targets) =
      sweep matrix pivot column targets := by
  induction targets generalizing matrix with
  | nil => rfl
  | cons target rest ih =>
      by_cases active : target ≠ pivot ∧ matrix target column = 1
      · rw [trace, dite_eq_left active, applyOperations, applyOperation,
          sweep, clearOne, ite_eq_left active]
        exact ih (xorRow matrix target pivot)
      · rw [trace, dite_eq_right active, sweep, clearOne, ite_eq_right active]
        exact ih matrix

theorem sweep_preserves_kernel {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (pivot : Fin rows) (column : Fin columns) (targets : List (Fin rows)) :
    LinearMap.ker (rowMap (sweep matrix pivot column targets)) =
      LinearMap.ker (rowMap matrix) := by
  rw [← computed_trace_exec]
  exact applyOperations_preserves_kernel matrix _

theorem sweep_preserves_span {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (pivot : Fin rows) (column : Fin columns) (targets : List (Fin rows)) :
    rowSpan (sweep matrix pivot column targets) = rowSpan matrix := by
  rw [← computed_trace_exec]
  exact operations_preserve_span matrix _

theorem sweep_computed_provenance {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (pivot : Fin rows) (column : Fin columns) (targets : List (Fin rows)) :
    sweep matrix pivot column targets =
      combinedRows matrix (applyOperations (identityCoefficients rows)
        (trace matrix pivot column targets)) := by
  rw [← computed_trace_exec]
  exact computed_provenance matrix _

theorem trace_length_le {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (pivot : Fin rows) (column : Fin columns) (targets : List (Fin rows)) :
    (trace matrix pivot column targets).length ≤ targets.length := by
  induction targets generalizing matrix with
  | nil => simp [trace]
  | cons target rest ih =>
      by_cases active : target ≠ pivot ∧ matrix target column = 1
      · rw [trace, dite_eq_left active, List.length_cons, List.length_cons]
        exact Nat.succ_le_succ (ih (xorRow matrix target pivot))
      · rw [trace, dite_eq_right active, List.length_cons]
        exact (ih matrix).trans (Nat.le_succ _)

theorem all_rows_work_bound {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (pivot : Fin rows) (column : Fin columns) :
    (trace matrix pivot column (List.finRange rows)).length ≤ rows := by
  simpa only [List.length_finRange] using trace_length_le matrix pivot column (List.finRange rows)

end Cryptopals.BinaryPivotSweep
