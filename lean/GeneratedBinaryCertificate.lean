import ComputedBinaryKernel
import BinaryKernelCertificate

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The controller and literal free-coordinate extraction generate a
certificate accepted by the finite checker. Original input row bounds are
the source checker's unsigned-width domain, not a supplied rank/RREF/basis
certificate. Exported arrays match the source scan and prefix operations. -/
namespace Cryptopals.GeneratedBinaryCertificate

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64RrefNullspace
open Cryptopals.CompleteBinaryController
open Cryptopals.ComputedBinaryKernel
open Cryptopals.BinaryFreeColumns
open Cryptopals.BinaryProvenanceReplay

def generated {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    Cryptopals.BinaryKernelCertificate.Data rows width (result width source).rank
      (freeList (result width source).pivots).length :=
  ⟨pivotColumn width source, pivotRows width source, pivotMask width source,
    freeColumn width source, basis width source⟩

private theorem bool_encoding_injective (left right : Bool)
    (same : (if left then (1 : ZMod 2) else 0) = if right then 1 else 0) : left = right := by
  cases left <;> cases right <;> simp_all

theorem generated_pivot_bit {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (index other : Fin (result width source).rank) :
    (pivotRows width source index).testBit (pivotColumn width source other).val = decide (index = other) := by
  apply bool_encoding_injective
  simpa only [unpackBits, decide_eq_true_eq] using pivot_minor width source index other

theorem generated_pivot_bounded {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (index : Fin (result width source).rank) : pivotRows width source index < 2 ^ width :=
  result_bounded width source _

theorem generated_pivot_replays {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (bounded : ∀ row, source row < 2 ^ width) (index : Fin (result width source).rank) :
    recompute source (pivotMask width source index) = pivotRows width source index :=
  replay_result width source bounded _

theorem generated_pivot_nodup {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    (List.ofFn (fun index => (pivotColumn width source index).val)).Nodup := by
  have original := (result_pivots_nodup width source).map Fin.val_injective
  have same : List.ofFn (pivotColumn width source) = (result width source).pivots := List.ofFn_get _
  rw [← same, List.map_ofFn] at original
  exact original

theorem generated_free_nodup {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    (List.ofFn (fun index => (freeColumn width source index).val)).Nodup := by
  have original := (free_nodup (result width source).pivots).map Fin.val_injective
  have same : List.ofFn (freeColumn width source) = freeList (result width source).pivots := List.ofFn_get _
  rw [← same, List.map_ofFn] at original
  exact original

theorem generated_checks {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (bounded : ∀ row, source row < 2 ^ width) :
    Cryptopals.BinaryKernelCertificate.Checks source (generated width source) := by
  refine ⟨computed_count width source, bounded, ?_, generated_pivot_nodup width source,
    generated_free_nodup width source, ?_, basis_manual_dot_zero width source⟩
  · intro index
    exact ⟨generated_pivot_bounded width source index, pivot_mask_bounded width source index,
      generated_pivot_replays width source bounded index, generated_pivot_bit width source index⟩
  · intro index
    exact ⟨basis_bounded width source index, basis_free_bit width source index⟩

theorem generated_accepted {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (bounded : ∀ row, source row < 2 ^ width) :
    Cryptopals.BinaryKernelCertificate.check source (generated width source) = true :=
  (Cryptopals.BinaryKernelCertificate.check_iff source _).mpr (generated_checks width source bounded)

theorem generated_shape_accepted {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    Cryptopals.BinaryKernelCertificate.shapeCheck (generated width source) = true :=
  Cryptopals.BinaryKernelCertificate.exported_shape_valid _

theorem generated_source_checks {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (bounded : ∀ row, source row < 2 ^ width) :
    (Cryptopals.BinaryKernelCertificate.shapeCheck (generated width source) &&
      Cryptopals.BinaryKernelCertificate.check source (generated width source)) = true := by
  rw [generated_shape_accepted, generated_accepted width source bounded]
  rfl

def scan {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    List (Fin width) → List (Fin width × Nat)
  | [] => []
  | column :: rest =>
      if column ∈ (result width source).pivots then scan width source rest
      else (column, Cryptopals.PackedFreeVector.build (pivotRows width source)
        (pivotColumn width source) column) :: scan width source rest

theorem scan_eq_filter {rows : Nat} (width : Nat) (source : Fin rows → Nat) (items : List (Fin width)) :
    scan width source items =
      (items.filter (fun column => decide (column ∉ (result width source).pivots))).map
        (fun column => (column, Cryptopals.PackedFreeVector.build (pivotRows width source)
          (pivotColumn width source) column)) := by
  induction items with
  | nil => rfl
  | cons column rest ih =>
      by_cases pivot : column ∈ (result width source).pivots <;> simp [scan, pivot, ih]

theorem scanned_free_columns {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    (scan width source (List.finRange width)).map Prod.fst = freeList (result width source).pivots := by
  rw [scan_eq_filter, List.map_map]
  exact List.map_id _

theorem scanned_vectors {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    (scan width source (List.finRange width)).map Prod.snd = vectorList width source := by
  rw [scan_eq_filter, List.map_map]
  rfl

theorem scanned_length {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    (scan width source (List.finRange width)).length =
      (freeList (result width source).pivots).length := by
  have lengths := congrArg List.length (scanned_free_columns width source)
  simpa only [List.length_map] using lengths

theorem scanned_nullity {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    (result width source).rank + (scan width source (List.finRange width)).length = width := by
  rw [scanned_length]
  exact computed_count width source

theorem prefix_ofFn {α : Type} {count rank : Nat} (values : Fin count → α) (within : rank ≤ count) :
    List.ofFn (fun index : Fin rank => values (Fin.castLE within index)) = (List.ofFn values).take rank := by
  apply List.ext_getElem
  · simp only [List.length_ofFn, List.length_take, Nat.min_eq_left within]
  · intro index leftBound rightBound
    simp only [List.getElem_ofFn, List.getElem_take]
    rfl

theorem exported_pivot_prefix {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    List.ofFn (pivotRows width source) =
      (List.ofFn (result width source).matrix).take (result width source).rank :=
  prefix_ofFn _ (result_prefix width source).rankBound

theorem exported_provenance_prefix {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    List.ofFn (pivotMask width source) =
      (List.ofFn (resultMasks width source)).take (result width source).rank :=
  prefix_ofFn _ (result_prefix width source).rankBound

theorem exported_pivots {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    List.ofFn (generated width source).pivots = (result width source).pivots := List.ofFn_get _

theorem exported_free {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    List.ofFn (generated width source).free = freeList (result width source).pivots := List.ofFn_get _

theorem exported_vectors {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    List.ofFn (generated width source).vectors = vectorList width source :=
  (vector_list_ofFn width source).symm

theorem extraction_work_bound {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    (freeList (result width source).pivots).length * (result width source).rank ≤ width * width := by
  have count := computed_count width source
  apply Nat.mul_le_mul
  · omega
  · omega

theorem complete_generated_basis {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (bounded : ∀ row, source row < 2 ^ width) :
    Cryptopals.BinaryKernelCertificate.check source (generated width source) = true ∧
      LinearIndependent (ZMod 2) (fun free => unpackBits width (basis width source free)) ∧
      Submodule.span (ZMod 2) (Set.range (fun free => unpackBits width (basis width source free))) =
        LinearMap.ker (rowMap (fun row => unpackBits width (source row))) ∧
      (result width source).rank + (vectorList width source).length = width :=
  ⟨generated_accepted width source bounded, basis_independent width source,
    basis_spans_kernel width source, output_rank_nullity width source⟩

end Cryptopals.GeneratedBinaryCertificate
