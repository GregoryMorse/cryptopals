import BinaryFreeColumns
import PackedFreeVector

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Extract the actual complete kernel basis from the computed packed RREF.
Rank, pivot identities, free coordinates and provenance come from the
controller, not from a supplied matrix certificate. -/
namespace Cryptopals.ComputedBinaryKernel

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64RrefNullspace
open Cryptopals.PackedPivotRefinement
open Cryptopals.CompleteBinaryController
open Cryptopals.BinaryFreeColumns

def pivotColumn {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    Fin (result width source).rank → Fin width := (result width source).pivots.get

def pivotRows {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    Fin (result width source).rank → Nat :=
  fun index => (result width source).matrix (Fin.castLE (result_prefix width source).rankBound index)

def freeColumn {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    Fin (freeList (result width source).pivots).length → Fin width :=
  freeIndex (result width source).pivots

theorem pivot_injective {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    Function.Injective (pivotColumn width source) := (result_pivots_nodup width source).injective_get

theorem free_injective {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    Function.Injective (freeColumn width source) := free_index_injective _

theorem free_not_pivot {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (free : Fin (freeList (result width source).pivots).length) (index : Fin (result width source).rank) :
    freeColumn width source free ≠ pivotColumn width source index := by
  intro same
  apply free_index_not_pivot (result width source).pivots free
  change freeColumn width source free ∈ (result width source).pivots
  rw [same]
  exact List.get_mem (result width source).pivots index

theorem pivot_minor {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (row column : Fin (result width source).rank) :
    unpackBits width (pivotRows width source row) (pivotColumn width source column) =
      if row = column then 1 else 0 := by
  exact (result_unit_minor width source column.val column.isLt
    (Fin.castLE (result_prefix width source).rankBound row)).trans
      (by simp only [Fin.ext_iff]; rfl)

theorem pivot_kernel_original {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    LinearMap.ker (rowMap (unpackMatrix width (pivotRows width source))) =
      LinearMap.ker (rowMap (unpackMatrix width source)) := by
  exact (Cryptopals.BinaryColumnRank.active_kernel_eq
    (Cryptopals.PackedColumnController.view (result width source)) width (Nat.le_refl width)
    (result_prefix width source)).trans (result_kernel width source)

def basis {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    Fin (freeList (result width source).pivots).length → Nat :=
  fun free => Cryptopals.PackedFreeVector.build (pivotRows width source)
    (pivotColumn width source) (freeColumn width source free)

theorem unpack_basis {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (free : Fin (freeList (result width source).pivots).length) :
    unpackBits width (basis width source free) =
      freeVector (unpackMatrix width (pivotRows width source)) (pivotColumn width source)
        (freeColumn width source free) :=
  Cryptopals.PackedFreeVector.unpack_build _ _ (pivot_injective width source) _
    (free_not_pivot width source free)

theorem basis_bounded {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (free : Fin (freeList (result width source).pivots).length) :
    basis width source free < 2 ^ width := Cryptopals.PackedFreeVector.build_bounded _ _ _

theorem basis_in_kernel {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (free : Fin (freeList (result width source).pivots).length) :
    unpackBits width (basis width source free) ∈ LinearMap.ker (rowMap (unpackMatrix width source)) := by
  rw [← pivot_kernel_original]
  change rowMap (unpackMatrix width (pivotRows width source)) (unpackBits width (basis width source free)) = 0
  rw [rowMap_zero_iff, unpack_basis]
  intro row
  exact freeVector_kernel _ (pivotColumn width source) _ (pivot_minor width source) row

theorem basis_independent {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    LinearIndependent (ZMod 2) (fun free => unpackBits width (basis width source free)) := by
  have same : (fun free => unpackBits width (basis width source free)) =
      fun free => freeVector (unpackMatrix width (pivotRows width source)) (pivotColumn width source)
        (freeColumn width source free) := by funext free; exact unpack_basis width source free
  rw [same]
  exact freeVectors_independent _ _ _ (free_injective width source) (free_not_pivot width source)

theorem basis_spans_kernel {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    Submodule.span (ZMod 2) (Set.range (fun free => unpackBits width (basis width source free))) =
      LinearMap.ker (rowMap (unpackMatrix width source)) := by
  have same : (fun free => unpackBits width (basis width source free)) =
      fun free => freeVector (unpackMatrix width (pivotRows width source)) (pivotColumn width source)
        (freeColumn width source free) := by funext free; exact unpack_basis width source free
  rw [same]
  exact (freeVectors_span_kernel (unpackMatrix width (pivotRows width source))
    (pivotColumn width source) (freeColumn width source) (computed_count width source)
    (pivot_minor width source) (free_injective width source) (free_not_pivot width source)).trans
      (pivot_kernel_original width source)

theorem basis_free_identity {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (free other : Fin (freeList (result width source).pivots).length) :
    unpackBits width (basis width source free) (freeColumn width source other) =
      if free = other then 1 else 0 := by
  rw [unpack_basis, freeVector_at_nonpivot _ _ _ _ (free_not_pivot width source other)]
  simp only [(free_injective width source).eq_iff, eq_comm]

private theorem bool_encoding_injective (left right : Bool)
    (same : (if left then (1 : ZMod 2) else 0) = if right then 1 else 0) : left = right := by
  cases left <;> cases right <;> simp_all

theorem basis_free_bit {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (free other : Fin (freeList (result width source).pivots).length) :
    (basis width source free).testBit (freeColumn width source other).val = decide (free = other) := by
  apply bool_encoding_injective
  simpa only [unpackBits, decide_eq_true_eq] using basis_free_identity width source free other

theorem basis_nonzero {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (free : Fin (freeList (result width source).pivots).length) : basis width source free ≠ 0 := by
  intro zero
  have bit := basis_free_bit width source free free
  simp only [zero, Nat.zero_testBit, decide_true] at bit
  cases bit

theorem basis_manual_dot_zero {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (free : Fin (freeList (result width source).pivots).length) (row : Fin rows) :
    Cryptopals.GCMLengthExtension.manualPackedDot width (source row) (basis width source free) = 0 := by
  apply (Cryptopals.PackedMatrixSemantics.manual_dot_zero_iff width _ _).mpr
  exact (rowMap_zero_iff _ _).mp (basis_in_kernel width source free) row

def vectorList {rows : Nat} (width : Nat) (source : Fin rows → Nat) : List Nat :=
  (freeList (result width source).pivots).map
    (Cryptopals.PackedFreeVector.build (pivotRows width source) (pivotColumn width source))

theorem vector_list_ofFn {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    vectorList width source = List.ofFn (basis width source) := by
  have mapped := congrArg (List.map (Cryptopals.PackedFreeVector.build
      (pivotRows width source) (pivotColumn width source)))
    (List.ofFn_get (freeList (result width source).pivots))
  rw [List.map_ofFn] at mapped
  exact mapped.symm

theorem vector_list_length {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    (vectorList width source).length = (freeList (result width source).pivots).length :=
  List.length_map _

theorem output_rank_nullity {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    (result width source).rank + (vectorList width source).length = width := by
  rw [vector_list_length]
  exact computed_count width source

theorem output_empty_iff_full_rank {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    vectorList width source = [] ↔ (result width source).rank = width := by
  have count := output_rank_nullity width source
  rw [← List.length_eq_zero_iff]
  omega

theorem output_zero_width {rows : Nat} (source : Fin rows → Nat) : vectorList 0 source = [] := by
  have count := output_rank_nullity 0 source
  apply List.eq_nil_of_length_eq_zero
  omega

theorem basis_zero_rank {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (zeroRank : (result width source).rank = 0)
    (free : Fin (freeList (result width source).pivots).length) :
    basis width source free = 1 <<< (freeColumn width source free).val := by
  have empty : List.finRange (result width source).rank = [] := by
    apply List.eq_nil_of_length_eq_zero
    rw [List.length_finRange, zeroRank]
  rw [basis, Cryptopals.PackedFreeVector.build, empty, List.foldl_nil]

end Cryptopals.ComputedBinaryKernel
