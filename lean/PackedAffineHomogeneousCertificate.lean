import PackedAffineProvenance
import BinaryKernelCertificate
import PackedAffineBasisFreeMinor

set_option autoImplicit false
set_option maxRecDepth 20000
set_option maxHeartbeats 1000000

/-! The partial-column packed affine solver's generated output passes the
homogeneous basis certificate for every bounded matrix, including empty and
redundant systems. Its own provenance masks are replayed; no independent
second reducer or assumed row certificate is used. -/
namespace Cryptopals.PackedAffineHomogeneousCertificate

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64RrefNullspace
open Cryptopals.PackedAffineKernel
open Cryptopals.BinaryFreeColumns
open Cryptopals.BinaryKernelCertificate
open Cryptopals.BinaryProvenanceReplay
open Cryptopals.PackedAffineProvenance

def state {rows : Nat} (columns : Nat) (matrix : Fin rows → Nat) :=
  Cryptopals.PackedAffineController.result columns matrix (fun _ => 0)

theorem solverPrefix {rows : Nat} (columns : Nat) (matrix : Fin rows → Nat) :
    Cryptopals.BinaryColumnInvariant.Prefix
      (Cryptopals.PackedColumnController.view (state columns matrix))
      columns :=
  Cryptopals.PackedAffineController.result_prefix columns matrix (fun _ => 0)

def freeCount {rows : Nat} (columns : Nat) (matrix : Fin rows → Nat) : Nat :=
  (freeList (pivots (state columns matrix) (solverPrefix columns matrix))).length

def freeColumns {rows : Nat} (columns : Nat) (matrix : Fin rows → Nat) :
    Fin (freeCount columns matrix) → Fin columns :=
  freeColumn (state columns matrix) (solverPrefix columns matrix)

def vectors {rows : Nat} (columns : Nat) (matrix : Fin rows → Nat) :
    Fin (freeCount columns matrix) → Nat :=
  basis (state columns matrix) (solverPrefix columns matrix)

def data {rows : Nat} (columns : Nat) (matrix : Fin rows → Nat) :
    Data rows columns (state columns matrix).rank (freeCount columns matrix) where
  pivots := Cryptopals.BinaryAffineReadout.pivot
    (Cryptopals.PackedColumnController.view (state columns matrix))
    (solverPrefix columns matrix)
  pivotRows := activeRows (state columns matrix) (solverPrefix columns matrix)
  provenance := fun index => PackedAffineProvenance.resultMasks columns
    matrix (fun _ => 0)
      (Fin.castLE (solverPrefix columns matrix).rankBound index)
  free := freeColumns columns matrix
  vectors := vectors columns matrix

theorem zero_source_eq {rows : Nat} (columns : Nat)
    (matrix : Fin rows → Nat)
    (bounded : ∀ row, matrix row < 2 ^ columns) :
    Cryptopals.PackedAffineInput.source columns matrix (fun _ => 0) =
      matrix := by
  funext row
  change (Cryptopals.BinaryInputPreparation.masked columns (matrix row) |||
    ((0 &&& 1) <<< columns)) = matrix row
  simp only [Nat.zero_and, Nat.zero_shiftLeft, Nat.or_zero]
  rw [Cryptopals.BinaryInputPreparation.masked_eq_mod]
  exact Nat.mod_eq_of_lt (bounded row)

theorem pivot_replay {rows : Nat} (columns : Nat)
    (matrix : Fin rows → Nat)
    (bounded : ∀ row, matrix row < 2 ^ columns)
    (index : Fin (state columns matrix).rank) :
    recompute matrix ((data columns matrix).provenance index) =
      (data columns matrix).pivotRows index := by
  have replay := PackedAffineProvenance.replay_result columns matrix
    (fun _ => 0) (Fin.castLE (solverPrefix columns matrix).rankBound index)
  have sameRecompute (mask : Nat) :
      recompute (Cryptopals.PackedAffineInput.source columns matrix
          (fun _ => 0)) mask = recompute matrix mask := by
    congr 1
    exact zero_source_eq columns matrix bounded
  exact (sameRecompute _).symm.trans replay

theorem pivot_bounded {rows : Nat} (columns : Nat)
    (matrix : Fin rows → Nat)
    (bounded : ∀ row, matrix row < 2 ^ columns)
    (index : Fin (state columns matrix).rank) :
    (data columns matrix).pivotRows index < 2 ^ columns := by
  rw [← pivot_replay columns matrix bounded index]
  exact recompute_bounded columns matrix _ bounded

theorem vectors_annihilate {rows : Nat} (columns : Nat)
    (matrix : Fin rows → Nat)
    (index : Fin (freeCount columns matrix)) (row : Fin rows) :
    Cryptopals.GCMLengthExtension.manualPackedDot columns
      (matrix row) (vectors columns matrix index) = 0 := by
  have spans := generated_original_kernel columns matrix (fun _ => 0)
  have inSpan : unpackBits columns (vectors columns matrix index) ∈
      Submodule.span (ZMod 2)
        (Set.range (fun free => unpackBits columns
          (vectors columns matrix free))) :=
    Submodule.subset_span (Set.mem_range_self index)
  have inKernel : unpackBits columns (vectors columns matrix index) ∈
      LinearMap.ker (rowMap (fun source => unpackBits columns (matrix source))) := by
    rw [← spans]
    exact inSpan
  exact (Cryptopals.PackedMatrixSemantics.manual_dot_zero_iff columns
    (matrix row) (vectors columns matrix index)).mpr
      ((rowMap_zero_iff _ _).mp inKernel row)

theorem check_generated {rows : Nat} (columns : Nat)
    (matrix : Fin rows → Nat)
    (bounded : ∀ row, matrix row < 2 ^ columns) :
    check matrix (data columns matrix) = true := by
  apply (check_iff matrix (data columns matrix)).mpr
  refine ⟨rank_nullity (state columns matrix) (solverPrefix columns matrix),
    bounded, ?_, ?_, ?_, ?_, vectors_annihilate columns matrix⟩
  · intro index
    refine ⟨pivot_bounded columns matrix bounded index, ?_,
      pivot_replay columns matrix bounded index, ?_⟩
    · exact PackedAffineProvenance.result_masks_bounded columns
        matrix (fun _ => 0)
          (Fin.castLE (solverPrefix columns matrix).rankBound index)
    · intro other
      have minor := active_minor (state columns matrix)
        (solverPrefix columns matrix) index other
      change (if ((data columns matrix).pivotRows index).testBit
          ((data columns matrix).pivots other).val then (1 : ZMod 2) else 0) =
        (if index = other then 1 else 0) at minor
      by_cases bit : ((data columns matrix).pivotRows index).testBit
          ((data columns matrix).pivots other).val
      · by_cases eq : index = other <;>
          simp [bit, eq] at minor ⊢; exact minor
      · by_cases eq : index = other <;>
          simp [bit, eq] at minor ⊢; exact minor
  · apply List.nodup_ofFn.mpr
    intro left right same
    apply Cryptopals.BinaryAffineReadout.pivot_injective
      (Cryptopals.PackedColumnController.view (state columns matrix))
      (solverPrefix columns matrix)
    exact Fin.ext same
  · apply List.nodup_ofFn.mpr
    intro left right same
    apply free_index_injective (pivots (state columns matrix)
      (solverPrefix columns matrix))
    exact Fin.ext same
  · intro index
    exact ⟨basis_bounded (state columns matrix) (solverPrefix columns matrix) index,
      Cryptopals.PackedAffineBasisFreeMinor.basis_free_bit
        (state columns matrix) (solverPrefix columns matrix) index⟩

end Cryptopals.PackedAffineHomogeneousCertificate
