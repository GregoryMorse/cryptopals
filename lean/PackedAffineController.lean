import PackedAffineInput
import PackedColumnController
import BinaryControllerWork

set_option autoImplicit false

/-! The augmented controller pivots on coefficient coordinates only. The
RHS goes through the identical computed row operations and cannot become
a pivot candidate. Input preparation and both empty dimensions are exact. -/
namespace Cryptopals.PackedAffineController

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64RrefNullspace
open Cryptopals.PackedPivotRefinement
open Cryptopals.BinaryInputPreparation
open Cryptopals.BinaryAffineSemantics
open Cryptopals.PackedAffineInput

def preparedRows {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :=
  prepared (columns + 1) (source columns matrix values)

def result {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :=
  Cryptopals.PackedColumnController.packedReduce (width := columns + 1) (preparedRows columns matrix values) columns

def semantic {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :=
  Cryptopals.BinaryColumnController.reduce
    (unpackMatrix (columns + 1) (preparedRows columns matrix values)) columns

theorem result_refines {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :
    Cryptopals.PackedColumnController.Refines (result columns matrix values) (semantic columns matrix values) :=
  Cryptopals.PackedColumnController.reduce_refines _ columns

theorem result_executes {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :
    unpackMatrix (columns + 1) (result columns matrix values).matrix =
      applyOperations (unpackMatrix (columns + 1) (preparedRows columns matrix values))
        (semantic columns matrix values).operations :=
  Cryptopals.PackedColumnController.reduce_executes _ columns

theorem result_prefix {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :
    Cryptopals.BinaryColumnInvariant.Prefix
      (Cryptopals.PackedColumnController.view (result columns matrix values)) columns :=
  Cryptopals.PackedColumnController.reduce_prefix _ columns (by omega)

theorem result_bounded {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat)
    (row : Fin (kept (columns + 1) (source columns matrix values)).length) :
    (result columns matrix values).matrix row < 2 ^ (columns + 1) :=
  Cryptopals.PackedColumnController.reduce_bounded _ columns (prepared_bounded _ _) row

theorem result_kernel {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :
    LinearMap.ker (rowMap (unpackMatrix (columns + 1) (result columns matrix values).matrix)) =
      LinearMap.ker (rowMap (fun row => unpackBits (columns + 1) (source columns matrix values row))) := by
  rw [result_executes, applyOperations_preserves_kernel]
  exact prepared_kernel _ _

theorem result_equations {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat)
    (vector : Fin columns → ZMod 2) :
    Solves (unpackMatrix (columns + 1) (result columns matrix values).matrix) vector ↔
      rowMap (fun row => unpackBits columns (matrix row)) vector = fun row => (values row : ZMod 2) :=
  (equal_kernel_same_solutions _ _ (result_kernel columns matrix values) vector).trans
    (original_equations columns matrix values vector)

theorem result_coefficient_kernel {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :
    LinearMap.ker (rowMap (coefficients (unpackMatrix (columns + 1) (result columns matrix values).matrix))) =
      LinearMap.ker (rowMap (fun row => unpackBits columns (matrix row))) := by
  have same := equal_augmented_kernel_coefficient_kernel _ _ (result_kernel columns matrix values)
  rw [source_unpacks, augment_coefficients] at same
  exact same

theorem result_rank_exact {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :
    Module.finrank (ZMod 2) (LinearMap.range (rowMap (fun row => unpackBits columns (matrix row)))) =
      (result columns matrix values).rank := by
  have rank := Cryptopals.BinaryColumnRank.prefix_rank_exact
    (Cryptopals.PackedColumnController.view (result columns matrix values)) columns (by omega)
      (result_prefix columns matrix values)
  have same : Cryptopals.BinaryColumnRank.coefficientRows
      (Cryptopals.PackedColumnController.view (result columns matrix values)) columns (by omega) =
      coefficients (unpackMatrix (columns + 1) (result columns matrix values).matrix) := rfl
  rw [same] at rank
  have finalRank : Module.finrank (ZMod 2) (LinearMap.range (rowMap
      (coefficients (unpackMatrix (columns + 1) (result columns matrix values).matrix)))) =
      (result columns matrix values).rank := rank
  have before := (rowMap (fun row => unpackBits columns (matrix row))).finrank_range_add_finrank_ker
  have after := (rowMap (coefficients (unpackMatrix (columns + 1)
    (result columns matrix values).matrix))).finrank_range_add_finrank_ker
  rw [result_coefficient_kernel, finalRank, Module.finrank_fin_fun] at after
  rw [Module.finrank_fin_fun] at before
  omega

theorem result_rank_bounds {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :
    (result columns matrix values).rank ≤ rows ∧ (result columns matrix values).rank ≤ columns := by
  have bound := Cryptopals.PackedColumnController.reduce_rank_bounds
    (width := columns + 1) (preparedRows columns matrix values) columns (by omega)
  exact ⟨bound.1.trans (kept_length_le _ _), bound.2⟩

theorem pivots_below_rhs {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat)
    (pivot : Fin (columns + 1)) (member : pivot ∈ (result columns matrix values).pivots) :
    pivot.val < columns := (result_prefix columns matrix values).below pivot member

theorem result_tail_coefficients {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat)
    (row : Fin (kept (columns + 1) (source columns matrix values)).length)
    (after : (result columns matrix values).rank ≤ row.val) (column : Fin columns) :
    coefficients (unpackMatrix (columns + 1) (result columns matrix values).matrix) row column = 0 :=
  (result_prefix columns matrix values).tail row after column.castSucc column.isLt

theorem operation_bound {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :
    (semantic columns matrix values).operations.length ≤ columns * (rows + 1) := by
  exact (Cryptopals.BinaryColumnController.reduce_operation_bound _ columns).trans
    (Nat.mul_le_mul_left columns (Nat.succ_le_succ (kept_length_le _ _)))

theorem visit_bound {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :
    let counted := Cryptopals.BinaryControllerWork.compute
      (Cryptopals.BinaryColumnController.initial
        (unpackMatrix (columns + 1) (preparedRows columns matrix values))) 0 columns
    counted.visited ≤ columns ∧ counted.searchTests + counted.sweepVisits ≤ 2 * columns * rows := by
  have bounded := Cryptopals.BinaryControllerWork.reduce_visit_bounds
    (unpackMatrix (columns + 1) (preparedRows columns matrix values)) columns
  exact ⟨bounded.1, bounded.2.trans (Nat.mul_le_mul_left (2 * columns) (kept_length_le _ _))⟩

end Cryptopals.PackedAffineController
