import PackedAffineController
import BinaryAffineReadout
import BinaryFreeColumns
import PackedFreeVector

set_option autoImplicit false

/-! Extract the source's actual free-column vectors from the augmented
RREF, ignoring its RHS coordinate. They form the entire original
homogeneous kernel, with the count derived from the computed rank. -/
namespace Cryptopals.PackedAffineKernel

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64RrefNullspace
open Cryptopals.PackedPivotRefinement
open Cryptopals.BinaryFreeColumns
open Cryptopals.BinaryAffineSemantics

def pivots {rows columns : Nat} (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1))
    (valid : Cryptopals.BinaryColumnInvariant.Prefix (Cryptopals.PackedColumnController.view state) columns) :
    List (Fin columns) := List.ofFn (Cryptopals.BinaryAffineReadout.pivot _ valid)

theorem pivot_list_length {rows columns : Nat}
    (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1))
    (valid : Cryptopals.BinaryColumnInvariant.Prefix (Cryptopals.PackedColumnController.view state) columns) :
    (pivots state valid).length = state.rank := List.length_ofFn

theorem pivot_list_nodup {rows columns : Nat}
    (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1))
    (valid : Cryptopals.BinaryColumnInvariant.Prefix (Cryptopals.PackedColumnController.view state) columns) :
    (pivots state valid).Nodup := List.nodup_ofFn.2 (Cryptopals.BinaryAffineReadout.pivot_injective _ valid)

theorem pivot_list_exact {rows columns : Nat}
    (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1))
    (valid : Cryptopals.BinaryColumnInvariant.Prefix (Cryptopals.PackedColumnController.view state) columns) :
    (pivots state valid).map Fin.castSucc = state.pivots := by
  rw [pivots, List.map_ofFn]
  have same : (fun index => (Cryptopals.BinaryAffineReadout.pivot
      (Cryptopals.PackedColumnController.view state) valid index).castSucc) = state.pivots.get := by
    funext index
    exact Fin.ext rfl
  change List.ofFn (fun index => (Cryptopals.BinaryAffineReadout.pivot
    (Cryptopals.PackedColumnController.view state) valid index).castSucc) = state.pivots
  rw [same]
  exact List.ofFn_get state.pivots

def activeRows {rows columns : Nat}
    (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1))
    (valid : Cryptopals.BinaryColumnInvariant.Prefix (Cryptopals.PackedColumnController.view state) columns) :
    Fin state.rank → Nat :=
  fun index => state.matrix (Cryptopals.BinaryAffineReadout.activeIndex
    (Cryptopals.PackedColumnController.view state) valid index)

def freeColumn {rows columns : Nat}
    (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1))
    (valid : Cryptopals.BinaryColumnInvariant.Prefix (Cryptopals.PackedColumnController.view state) columns) :
    Fin (freeList (pivots state valid)).length → Fin columns := freeIndex (pivots state valid)

theorem free_nonpivot {rows columns : Nat}
    (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1))
    (valid : Cryptopals.BinaryColumnInvariant.Prefix (Cryptopals.PackedColumnController.view state) columns)
    (free : Fin (freeList (pivots state valid)).length) (index : Fin state.rank) :
    freeColumn state valid free ≠ Cryptopals.BinaryAffineReadout.pivot _ valid index := by
  intro same
  have absent := free_index_not_pivot (pivots state valid) free
  apply absent
  rw [show freeIndex (pivots state valid) free = Cryptopals.BinaryAffineReadout.pivot _ valid index from same]
  exact List.mem_ofFn.2 ⟨index, rfl⟩

theorem active_minor {rows columns : Nat}
    (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1))
    (valid : Cryptopals.BinaryColumnInvariant.Prefix (Cryptopals.PackedColumnController.view state) columns)
    (row index : Fin state.rank) :
    unpackBits columns (activeRows state valid row) (Cryptopals.BinaryAffineReadout.pivot _ valid index) =
      if row = index then 1 else 0 := by
  exact (Cryptopals.BinaryAffineReadout.pivot_minor (Cryptopals.PackedColumnController.view state) valid
    (Cryptopals.BinaryAffineReadout.activeIndex _ valid row) index).trans
      (by simp only [Fin.ext_iff]; rfl)

theorem active_kernel {rows columns : Nat}
    (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1))
    (valid : Cryptopals.BinaryColumnInvariant.Prefix (Cryptopals.PackedColumnController.view state) columns) :
    LinearMap.ker (rowMap (unpackMatrix columns (activeRows state valid))) =
      LinearMap.ker (rowMap (coefficients (Cryptopals.PackedColumnController.view state).matrix)) :=
  Cryptopals.BinaryColumnRank.active_kernel_eq (Cryptopals.PackedColumnController.view state) columns (by omega) valid

def basis {rows columns : Nat}
    (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1))
    (valid : Cryptopals.BinaryColumnInvariant.Prefix (Cryptopals.PackedColumnController.view state) columns) :
    Fin (freeList (pivots state valid)).length → Nat :=
  fun free => Cryptopals.PackedFreeVector.build (activeRows state valid)
    (Cryptopals.BinaryAffineReadout.pivot _ valid) (freeColumn state valid free)

theorem unpack_basis {rows columns : Nat}
    (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1))
    (valid : Cryptopals.BinaryColumnInvariant.Prefix (Cryptopals.PackedColumnController.view state) columns)
    (free : Fin (freeList (pivots state valid)).length) :
    unpackBits columns (basis state valid free) = freeVector (unpackMatrix columns (activeRows state valid))
      (Cryptopals.BinaryAffineReadout.pivot _ valid) (freeColumn state valid free) :=
  Cryptopals.PackedFreeVector.unpack_build _ _
    (Cryptopals.BinaryAffineReadout.pivot_injective _ valid) _ (free_nonpivot state valid free)

theorem rank_nullity {rows columns : Nat}
    (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1))
    (valid : Cryptopals.BinaryColumnInvariant.Prefix (Cryptopals.PackedColumnController.view state) columns) :
    state.rank + (freeList (pivots state valid)).length = columns := by
  have count := rank_add_nullity (pivots state valid) (pivot_list_nodup state valid)
  rw [pivot_list_length] at count
  exact count

theorem basis_bounded {rows columns : Nat}
    (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1))
    (valid : Cryptopals.BinaryColumnInvariant.Prefix (Cryptopals.PackedColumnController.view state) columns)
    (free : Fin (freeList (pivots state valid)).length) : basis state valid free < 2 ^ columns :=
  Cryptopals.PackedFreeVector.build_bounded _ _ _

theorem basis_independent {rows columns : Nat}
    (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1))
    (valid : Cryptopals.BinaryColumnInvariant.Prefix (Cryptopals.PackedColumnController.view state) columns) :
    LinearIndependent (ZMod 2) (fun free => unpackBits columns (basis state valid free)) := by
  have same : (fun free => unpackBits columns (basis state valid free)) =
      fun free => freeVector (unpackMatrix columns (activeRows state valid))
        (Cryptopals.BinaryAffineReadout.pivot _ valid) (freeColumn state valid free) :=
    funext (unpack_basis state valid)
  rw [same]
  exact freeVectors_independent _ _ _ (free_index_injective _) (free_nonpivot state valid)

theorem basis_spans_kernel {rows columns : Nat}
    (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1))
    (valid : Cryptopals.BinaryColumnInvariant.Prefix (Cryptopals.PackedColumnController.view state) columns) :
    Submodule.span (ZMod 2) (Set.range (fun free => unpackBits columns (basis state valid free))) =
      LinearMap.ker (rowMap (coefficients (Cryptopals.PackedColumnController.view state).matrix)) := by
  have same : (fun free => unpackBits columns (basis state valid free)) =
      fun free => freeVector (unpackMatrix columns (activeRows state valid))
        (Cryptopals.BinaryAffineReadout.pivot _ valid) (freeColumn state valid free) :=
    funext (unpack_basis state valid)
  rw [same]
  exact (freeVectors_span_kernel _ _ _ (rank_nullity state valid) (active_minor state valid)
    (free_index_injective _) (free_nonpivot state valid)).trans (active_kernel state valid)

theorem generated_original_kernel {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :
    let state := Cryptopals.PackedAffineController.result columns matrix values
    let valid := Cryptopals.PackedAffineController.result_prefix columns matrix values
    Submodule.span (ZMod 2) (Set.range (fun free => unpackBits columns (basis state valid free))) =
      LinearMap.ker (rowMap (fun row => unpackBits columns (matrix row))) :=
  (basis_spans_kernel _ _).trans (Cryptopals.PackedAffineController.result_coefficient_kernel columns matrix values)

end Cryptopals.PackedAffineKernel
