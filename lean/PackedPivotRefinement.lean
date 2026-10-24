import PackedMatrixSemantics
import BinaryPivotSearch

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Unsigned integer Gaussian pivot operations refine the finite binary
matrix operations, including the saved pivot value of the literal sweep.
All results are parametric in row count and bit width. -/
namespace Cryptopals.PackedPivotRefinement

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64RrefNullspace
open Cryptopals.GCM64RowProvenanceCertificate
open Cryptopals.BinaryRowSpan
open Cryptopals.BinaryPivotSweep
open Cryptopals.BinaryPivotSearch

private theorem bool_encoding_injective (left right : Bool)
    (same : (if left then (1 : ZMod 2) else 0) = if right then 1 else 0) :
    left = right := by
  cases left <;> cases right <;> simp_all

def unpackMatrix {rows : Nat} (width : Nat) (matrix : Fin rows → Nat) :
    Fin rows → Fin width → ZMod 2 := fun row => unpackBits width (matrix row)

def packedXor {rows : Nat} (matrix : Fin rows → Nat) (target pivot : Fin rows) :
    Fin rows → Nat := fun row => if row = target then matrix target ^^^ matrix pivot else matrix row

def packedSwap {rows : Nat} (matrix : Fin rows → Nat) (left right : Fin rows) :
    Fin rows → Nat := fun row =>
  if row = left then matrix right else if row = right then matrix left else matrix row

theorem unpack_xor (width : Nat) {rows : Nat}
    (matrix : Fin rows → Nat) (target pivot : Fin rows) :
    unpackMatrix width (packedXor matrix target pivot) =
      xorRow (unpackMatrix width matrix) target pivot := by
  funext row
  by_cases same : row = target
  · simp only [unpackMatrix, packedXor, xorRow, same, ite_true, unpackBits_xor]
  · simp only [unpackMatrix, packedXor, xorRow, same, ite_false]

theorem unpack_swap (width : Nat) {rows : Nat}
    (matrix : Fin rows → Nat) (left right : Fin rows) :
    unpackMatrix width (packedSwap matrix left right) =
      swapRows (unpackMatrix width matrix) left right := by
  funext row
  by_cases atLeft : row = left
  · simp only [unpackMatrix, packedSwap, swapRows, atLeft, ite_true]
  · by_cases atRight : row = right
    · subst row
      simp only [unpackMatrix, packedSwap, swapRows, atLeft, ite_false, ite_true]
    · simp only [unpackMatrix, packedSwap, swapRows, atLeft, atRight, ite_false]

theorem unpack_entry_one {rows width : Nat}
    (matrix : Fin rows → Nat) (row : Fin rows) (column : Fin width) :
    unpackMatrix width matrix row column = 1 ↔ (matrix row).testBit column.val = true := by
  cases bit : (matrix row).testBit column.val <;> simp [unpackMatrix, unpackBits, bit]

theorem shifted_guard {rows width : Nat}
    (matrix : Fin rows → Nat) (row : Fin rows) (column : Fin width) :
    (((matrix row >>> column.val) &&& 1) = 1) ↔
      unpackMatrix width matrix row column = 1 := by
  rw [Cryptopals.GCMLengthExtension.shiftedBit_eq_testBit, unpack_entry_one]
  cases (matrix row).testBit column.val <;> decide

def packedClearOne {rows width : Nat} (matrix : Fin rows → Nat)
    (pivot target : Fin rows) (column : Fin width) : Fin rows → Nat :=
  if target ≠ pivot ∧ (matrix target).testBit column.val = true
  then packedXor matrix target pivot else matrix

theorem unpack_clear_one {rows width : Nat} (matrix : Fin rows → Nat)
    (pivot target : Fin rows) (column : Fin width) :
    unpackMatrix width (packedClearOne matrix pivot target column) =
      clearOne (unpackMatrix width matrix) pivot target column := by
  have guard :
      (target ≠ pivot ∧ (matrix target).testBit column.val = true) ↔
      (target ≠ pivot ∧ unpackMatrix width matrix target column = 1) := by
    rw [unpack_entry_one]
  by_cases active : target ≠ pivot ∧ (matrix target).testBit column.val = true
  · rw [packedClearOne, ite_eq_left active, clearOne, ite_eq_left (guard.mp active)]
    exact unpack_xor width matrix target pivot
  · rw [packedClearOne, ite_eq_right active, clearOne,
      ite_eq_right (fun h => active (guard.mpr h))]

theorem packed_clear_pivot {rows width : Nat} (matrix : Fin rows → Nat)
    (pivot target : Fin rows) (column : Fin width) :
    packedClearOne matrix pivot target column pivot = matrix pivot := by
  unfold packedClearOne
  split
  · rename_i active
    simp only [packedXor, Ne.symm active.1, ite_false]
  · rfl

def packedSweep {rows width : Nat} (matrix : Fin rows → Nat)
    (pivot : Fin rows) (column : Fin width) : List (Fin rows) → Fin rows → Nat
  | [] => matrix
  | target :: rest => packedSweep (packedClearOne matrix pivot target column) pivot column rest

theorem unpack_sweep {rows width : Nat} (matrix : Fin rows → Nat)
    (pivot : Fin rows) (column : Fin width) (targets : List (Fin rows)) :
    unpackMatrix width (packedSweep matrix pivot column targets) =
      sweep (unpackMatrix width matrix) pivot column targets := by
  induction targets generalizing matrix with
  | nil => rfl
  | cons target rest ih =>
      rw [packedSweep, ih, unpack_clear_one]
      rfl

/-- The host saves the pivot integer before visiting every target row. -/
def savedSweep {rows width : Nat} (matrix : Fin rows → Nat)
    (pivotValue : Nat) (pivot : Fin rows) (column : Fin width) :
    List (Fin rows) → Fin rows → Nat
  | [] => matrix
  | target :: rest =>
      let changed := if target ≠ pivot ∧ (matrix target).testBit column.val = true
        then (fun row => if row = target then matrix target ^^^ pivotValue else matrix row)
        else matrix
      savedSweep changed pivotValue pivot column rest

theorem saved_sweep_eq {rows width : Nat} (matrix : Fin rows → Nat)
    (pivotValue : Nat) (pivot : Fin rows) (column : Fin width) (targets : List (Fin rows))
    (saved : matrix pivot = pivotValue) :
    savedSweep matrix pivotValue pivot column targets = packedSweep matrix pivot column targets := by
  induction targets generalizing matrix with
  | nil => rfl
  | cons target rest ih =>
      have same :
          (if target ≠ pivot ∧ (matrix target).testBit column.val = true
            then (fun row => if row = target then matrix target ^^^ pivotValue else matrix row)
            else matrix) = packedClearOne matrix pivot target column := by
        by_cases active : target ≠ pivot ∧ (matrix target).testBit column.val = true
        · rw [ite_eq_left active, packedClearOne, ite_eq_left active]
          funext row
          change (if row = target then matrix target ^^^ pivotValue else matrix row) =
            (if row = target then matrix target ^^^ matrix pivot else matrix row)
          rw [saved]
        · rw [ite_eq_right active, packedClearOne, ite_eq_right active]
      rw [savedSweep, same, packedSweep]
      apply ih
      rw [packed_clear_pivot, saved]

theorem unpack_saved_sweep {rows width : Nat} (matrix : Fin rows → Nat)
    (pivot : Fin rows) (column : Fin width) (targets : List (Fin rows)) :
    unpackMatrix width (savedSweep matrix (matrix pivot) pivot column targets) =
      sweep (unpackMatrix width matrix) pivot column targets := by
  rw [saved_sweep_eq matrix (matrix pivot) pivot column targets rfl, unpack_sweep]

def packedFind {rows width : Nat} (matrix : Fin rows → Nat)
    (column : Fin width) (start : Nat) : List (Fin rows) → Option (Fin rows)
  | [] => none
  | row :: rest =>
      if start ≤ row.val ∧ (matrix row).testBit column.val = true then some row
      else packedFind matrix column start rest

theorem packed_find_refines {rows width : Nat} (matrix : Fin rows → Nat)
    (column : Fin width) (start : Nat) (items : List (Fin rows)) :
    packedFind matrix column start items =
      find (unpackMatrix width matrix) column start items := by
  induction items with
  | nil => rfl
  | cons row rest ih =>
      simp only [packedFind, find, eligible, unpack_entry_one, ih]

def packedStage {rows width : Nat} (matrix : Fin rows → Nat)
    (pivot : Fin rows) (column : Fin width) : Fin rows → Nat :=
  match packedFind matrix column pivot.val (List.finRange rows) with
  | none => matrix
  | some selected =>
      let swapped := packedSwap matrix pivot selected
      savedSweep swapped (swapped pivot) pivot column (List.finRange rows)

theorem packed_stage_refines {rows width : Nat} (matrix : Fin rows → Nat)
    (pivot : Fin rows) (column : Fin width) :
    unpackMatrix width (packedStage matrix pivot column) =
      stage (unpackMatrix width matrix) pivot column := by
  unfold packedStage
  rw [packed_find_refines]
  cases result : find (unpackMatrix width matrix) column pivot.val (List.finRange rows) with
  | none => simp only [stage, first, result]
  | some selected =>
      simp only [stage, first, result, allRows, unpack_saved_sweep, unpack_swap]

theorem packed_sweep_bounded {rows width : Nat} (matrix : Fin rows → Nat)
    (pivot : Fin rows) (column : Fin width) (targets : List (Fin rows))
    (bounded : ∀ row, matrix row < 2 ^ width) :
    ∀ row, packedSweep matrix pivot column targets row < 2 ^ width := by
  induction targets generalizing matrix with
  | nil => exact bounded
  | cons target rest ih =>
      apply ih
      intro row
      unfold packedClearOne
      split
      · unfold packedXor
        split
        · exact Nat.xor_lt_two_pow (bounded target) (bounded pivot)
        · exact bounded row
      · exact bounded row

theorem packed_stage_bounded {rows width : Nat} (matrix : Fin rows → Nat)
    (pivot : Fin rows) (column : Fin width) (bounded : ∀ row, matrix row < 2 ^ width) :
    ∀ row, packedStage matrix pivot column row < 2 ^ width := by
  unfold packedStage
  cases result : packedFind matrix column pivot.val (List.finRange rows) with
  | none => exact bounded
  | some selected =>
      dsimp only []
      rw [saved_sweep_eq _ _ _ _ _ rfl]
      apply packed_sweep_bounded
      intro row
      unfold packedSwap
      split
      · exact bounded selected
      · split
        · exact bounded pivot
        · exact bounded row

theorem packed_stage_kernel {rows width : Nat} (matrix : Fin rows → Nat)
    (pivot : Fin rows) (column : Fin width) :
    LinearMap.ker (rowMap (unpackMatrix width (packedStage matrix pivot column))) =
      LinearMap.ker (rowMap (unpackMatrix width matrix)) := by
  rw [packed_stage_refines]
  exact stage_preserves_kernel _ pivot column

theorem packed_stage_span {rows width : Nat} (matrix : Fin rows → Nat)
    (pivot : Fin rows) (column : Fin width) :
    rowSpan (unpackMatrix width (packedStage matrix pivot column)) =
      rowSpan (unpackMatrix width matrix) := by
  rw [packed_stage_refines]
  exact stage_preserves_span _ pivot column

theorem packed_stage_provenance {rows width : Nat} (matrix : Fin rows → Nat)
    (pivot : Fin rows) (column : Fin width) :
    unpackMatrix width (packedStage matrix pivot column) =
      combinedRows (unpackMatrix width matrix)
        (applyOperations (identityCoefficients rows)
          (stageTrace (unpackMatrix width matrix) pivot column)) := by
  rw [packed_stage_refines]
  exact stage_computed_provenance _ pivot column

theorem packed_stage_column {rows width : Nat} (matrix : Fin rows → Nat)
    (pivot selected : Fin rows) (column : Fin width)
    (result : packedFind matrix column pivot.val (List.finRange rows) = some selected)
    (row : Fin rows) :
    (packedStage matrix pivot column row).testBit column.val = decide (row = pivot) := by
  have found : first (unpackMatrix width matrix) column pivot.val = some selected := by
    rw [first, ← packed_find_refines]
    exact result
  have coordinate := stage_pivot_column (unpackMatrix width matrix) pivot column selected found row
  rw [← packed_stage_refines] at coordinate
  change (if (packedStage matrix pivot column row).testBit column.val then (1 : ZMod 2) else 0) =
    (if row = pivot then 1 else 0) at coordinate
  apply bool_encoding_injective
  simpa only [decide_eq_true_eq] using coordinate

theorem packed_stage_prior_column {rows width : Nat} (matrix : Fin rows → Nat)
    (pivot : Fin rows) (column previous : Fin width)
    (tailZero : ∀ row : Fin rows, pivot.val ≤ row.val → (matrix row).testBit previous.val = false)
    (row : Fin rows) :
    (packedStage matrix pivot column row).testBit previous.val = (matrix row).testBit previous.val := by
  have zero : ∀ row : Fin rows, pivot.val ≤ row.val → unpackMatrix width matrix row previous = 0 := by
    intro row after
    simp only [unpackMatrix, unpackBits, tailZero row after, Bool.false_eq_true, ite_false]
  have coordinate := stage_keeps_prior_column (unpackMatrix width matrix) pivot column previous zero row
  rw [← packed_stage_refines] at coordinate
  change (if (packedStage matrix pivot column row).testBit previous.val then (1 : ZMod 2) else 0) =
    (if (matrix row).testBit previous.val then 1 else 0) at coordinate
  exact bool_encoding_injective _ _ coordinate

end Cryptopals.PackedPivotRefinement
