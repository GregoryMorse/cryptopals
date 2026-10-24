import PackedColumnController
import BinaryInputPreparation
import BinaryControllerWork

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Computed masking/filtering, full packed elimination, actual rank and
original-row provenance compose without an assumed preprocessing or RREF
certificate. Kernel-vector extraction is a separate subsequent subgate. -/
namespace Cryptopals.CompleteBinaryController

open Cryptopals.GCM64RrefNullspace
open Cryptopals.GCM64RowProvenanceCertificate
open Cryptopals.PackedPivotRefinement
open Cryptopals.BinaryRowSpan
open Cryptopals.BinaryInputPreparation

def result {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    Cryptopals.PackedColumnController.PackedState (kept width source).length width :=
  Cryptopals.PackedColumnController.packedReduce (prepared width source) width

def semantic {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    Cryptopals.BinaryColumnController.State (kept width source).length width :=
  Cryptopals.BinaryColumnController.reduce (unpackMatrix width (prepared width source)) width

def applyMaskOperation {rows : Nat} (masks : Fin rows → Nat) : RowOperation rows → Fin rows → Nat
  | .swap left right => packedSwap masks left right
  | .xor target pivot _ => packedXor masks target pivot

def applyMasks {rows : Nat} (masks : Fin rows → Nat) : List (RowOperation rows) → Fin rows → Nat
  | [] => masks
  | operation :: rest => applyMasks (applyMaskOperation masks operation) rest

theorem unpack_mask_operation (width : Nat) {rows : Nat} (masks : Fin rows → Nat)
    (operation : RowOperation rows) :
    unpackMatrix width (applyMaskOperation masks operation) =
      applyOperation (unpackMatrix width masks) operation := by
  cases operation with
  | swap left right => exact unpack_swap width masks left right
  | xor target pivot _ => exact Cryptopals.PackedPivotRefinement.unpack_xor width masks target pivot

theorem unpack_masks (width : Nat) {rows : Nat} (masks : Fin rows → Nat)
    (operations : List (RowOperation rows)) :
    unpackMatrix width (applyMasks masks operations) =
      applyOperations (unpackMatrix width masks) operations := by
  induction operations generalizing masks with
  | nil => rfl
  | cons operation rest ih =>
      rw [applyMasks, ih, unpack_mask_operation]
      rfl

theorem mask_operation_bounded (width : Nat) {rows : Nat} (masks : Fin rows → Nat)
    (operation : RowOperation rows) (bounded : ∀ row, masks row < 2 ^ width) :
    ∀ row, applyMaskOperation masks operation row < 2 ^ width := by
  intro row
  cases operation with
  | swap left right =>
      unfold applyMaskOperation packedSwap
      dsimp only []
      split
      · exact bounded right
      · split
        · exact bounded left
        · exact bounded row
  | xor target pivot _ =>
      unfold applyMaskOperation packedXor
      dsimp only []
      split
      · exact Nat.xor_lt_two_pow (bounded target) (bounded pivot)
      · exact bounded row

theorem masks_bounded (width : Nat) {rows : Nat} (masks : Fin rows → Nat)
    (operations : List (RowOperation rows)) (bounded : ∀ row, masks row < 2 ^ width) :
    ∀ row, applyMasks masks operations row < 2 ^ width := by
  induction operations generalizing masks with
  | nil => exact bounded
  | cons operation rest ih => exact ih _ (mask_operation_bounded width masks operation bounded)

def resultMasks {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    Fin (kept width source).length → Nat :=
  applyMasks (provenanceMask width source) (semantic width source).operations

theorem initial_mask_embedding {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    unpackMatrix rows (provenanceMask width source) = embedding width source := by
  funext row
  exact unpack_provenance_mask width source row

theorem result_mask_coefficients {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    unpackMatrix rows (resultMasks width source) =
      applyOperations (embedding width source) (semantic width source).operations := by
  rw [resultMasks, unpack_masks, initial_mask_embedding]

theorem result_masks_bounded {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    ∀ row, resultMasks width source row < 2 ^ rows :=
  masks_bounded rows _ _ (provenance_mask_bounded width source)

theorem result_executes {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    unpackMatrix width (result width source).matrix =
      applyOperations (unpackMatrix width (prepared width source)) (semantic width source).operations :=
  Cryptopals.PackedColumnController.reduce_executes (prepared width source) width

theorem result_provenance {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    unpackMatrix width (result width source).matrix =
      combinedRows (unpackMatrix width source) (unpackMatrix rows (resultMasks width source)) := by
  rw [result_executes, result_mask_coefficients, ← operations_combined]
  have preparedEquality :
      combinedRows (unpackMatrix width source) (embedding width source) =
        unpackMatrix width (prepared width source) := prepared_combination width source
  rw [preparedEquality]

theorem result_bounded {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    ∀ row, (result width source).matrix row < 2 ^ width :=
  Cryptopals.PackedColumnController.reduce_bounded (prepared width source) width
    (prepared_bounded width source)

theorem result_prefix {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    Cryptopals.BinaryColumnInvariant.Prefix
      (Cryptopals.PackedColumnController.view (result width source)) width :=
  Cryptopals.PackedColumnController.reduce_prefix (prepared width source) width (Nat.le_refl width)

theorem result_span {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    rowSpan (unpackMatrix width (result width source).matrix) = rowSpan (unpackMatrix width source) := by
  rw [result_executes, operations_preserve_span]
  exact prepared_span width source

theorem result_kernel {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    LinearMap.ker (rowMap (unpackMatrix width (result width source).matrix)) =
      LinearMap.ker (rowMap (unpackMatrix width source)) := by
  rw [result_executes, applyOperations_preserves_kernel]
  exact prepared_kernel width source

theorem result_rank_exact {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    Module.finrank (ZMod 2) (LinearMap.range (rowMap (unpackMatrix width source))) =
      (result width source).rank := by
  exact (prepared_rank width source).symm.trans
    (Cryptopals.PackedColumnController.reduce_full_rank (prepared width source))

theorem result_rank_bounds {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    (result width source).rank ≤ rows ∧ (result width source).rank ≤ width := by
  have bounds := Cryptopals.PackedColumnController.reduce_rank_bounds
    (prepared width source) width (Nat.le_refl width)
  exact ⟨bounds.1.trans (kept_length_le width source), bounds.2⟩

theorem result_unit_minor {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (index : Nat) (inside : index < (result width source).pivots.length)
    (row : Fin (kept width source).length) :
    unpackMatrix width (result width source).matrix row (result width source).pivots[index] =
      if row.val = index then 1 else 0 := (result_prefix width source).minor index inside row

theorem result_leading_zero {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (index : Nat) (inside : index < (result width source).pivots.length)
    (row : Fin (kept width source).length) (atIndex : row.val = index)
    (column : Fin width) (before : column.val < (result width source).pivots[index].val) :
    unpackMatrix width (result width source).matrix row column = 0 :=
  (result_prefix width source).leading index inside row atIndex column before

theorem result_tail_zero {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (row : Fin (kept width source).length) (after : (result width source).rank ≤ row.val) :
    (result width source).matrix row = 0 := by
  apply Cryptopals.GCM64PackedSignatureSpan.unpackBits_injective_bounded width _ _
    (result_bounded width source row) (by positivity)
  rw [Cryptopals.PackedMatrixSemantics.unpack_zero]
  funext column
  exact (result_prefix width source).tail row after column column.isLt

theorem result_pivots_ordered {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    (result width source).pivots.Pairwise (fun left right => left.val < right.val) :=
  (result_prefix width source).ordered

theorem result_pivots_nodup {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    (result width source).pivots.Nodup := by
  change List.Pairwise (fun left right => left ≠ right) _
  exact (result_pivots_ordered width source).imp
    (fun {left right} before same => (Nat.ne_of_lt before) (congrArg Fin.val same))

theorem result_operation_bound {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    (semantic width source).operations.length ≤ width * (rows + 1) := by
  exact (Cryptopals.BinaryColumnController.reduce_operation_bound _ width).trans
    (Nat.mul_le_mul_left width (Nat.succ_le_succ (kept_length_le width source)))

theorem result_visit_bound {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    let counted := Cryptopals.BinaryControllerWork.compute
      (Cryptopals.BinaryColumnController.initial (unpackMatrix width (prepared width source))) 0 width
    counted.visited ≤ width ∧ counted.searchTests + counted.sweepVisits ≤ 2 * width * rows := by
  have bounded := Cryptopals.BinaryControllerWork.reduce_visit_bounds
    (unpackMatrix width (prepared width source)) width
  exact ⟨bounded.1, bounded.2.trans (Nat.mul_le_mul_left (2 * width) (kept_length_le width source))⟩

end Cryptopals.CompleteBinaryController
