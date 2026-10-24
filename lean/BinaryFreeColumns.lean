import CompleteBinaryController
import Mathlib.Data.Finset.Card

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The source scans all coordinates in order and retains exactly those
absent from the computed pivot list. Counts and independence indices are
derived from that scan, including empty and full pivot sets. -/
namespace Cryptopals.BinaryFreeColumns

def freeList {width : Nat} (pivots : List (Fin width)) : List (Fin width) :=
  (List.finRange width).filter (fun column => decide (column ∉ pivots))

theorem mem_free_iff {width : Nat} (pivots : List (Fin width)) (column : Fin width) :
    column ∈ freeList pivots ↔ column ∉ pivots := by simp [freeList]

theorem free_nodup {width : Nat} (pivots : List (Fin width)) :
    (freeList pivots).Nodup := (List.nodup_finRange width).filter _

theorem free_toFinset {width : Nat} (pivots : List (Fin width)) :
    (freeList pivots).toFinset = Finset.univ \ pivots.toFinset := by
  ext column
  simp [mem_free_iff]

theorem rank_add_nullity {width : Nat} (pivots : List (Fin width)) (distinct : pivots.Nodup) :
    pivots.length + (freeList pivots).length = width := by
  have counts := Finset.card_sdiff_add_card_eq_card (Finset.subset_univ pivots.toFinset)
  rw [← free_toFinset, List.toFinset_card_of_nodup (free_nodup pivots),
    List.toFinset_card_of_nodup distinct, Finset.card_univ, Fintype.card_fin] at counts
  omega

def freeIndex {width : Nat} (pivots : List (Fin width)) :
    Fin (freeList pivots).length → Fin width := (freeList pivots).get

theorem free_index_injective {width : Nat} (pivots : List (Fin width)) :
    Function.Injective (freeIndex pivots) := (free_nodup pivots).injective_get

theorem free_index_not_pivot {width : Nat} (pivots : List (Fin width))
    (index : Fin (freeList pivots).length) : freeIndex pivots index ∉ pivots :=
  (mem_free_iff pivots _).mp (List.get_mem _ _)

theorem free_index_covers {width : Nat} (pivots : List (Fin width))
    (column : Fin width) (nonpivot : column ∉ pivots) :
    ∃ index : Fin (freeList pivots).length, freeIndex pivots index = column :=
  List.mem_iff_get.mp ((mem_free_iff pivots column).mpr nonpivot)

theorem free_ordered {width : Nat} (pivots : List (Fin width)) :
    (freeList pivots).Pairwise (fun left right => left.val < right.val) := by
  have all : (List.finRange width).Pairwise (fun left right => left.val < right.val) := by
    rw [List.pairwise_iff_getElem]
    intro left right leftBound rightBound before
    simpa only [List.getElem_finRange, Fin.val_cast, Fin.val_mk] using before
  exact all.filter _

theorem no_pivots (width : Nat) : freeList ([] : List (Fin width)) = List.finRange width := by
  simp [freeList]

theorem no_free_iff {width : Nat} (pivots : List (Fin width)) (distinct : pivots.Nodup) :
    freeList pivots = [] ↔ pivots.length = width := by
  have counts := rank_add_nullity pivots distinct
  rw [← List.length_eq_zero_iff]
  omega

theorem free_zero_width (pivots : List (Fin 0)) : freeList pivots = [] := by simp [freeList]

theorem computed_count {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    (Cryptopals.CompleteBinaryController.result width source).rank +
      (freeList (Cryptopals.CompleteBinaryController.result width source).pivots).length = width :=
  rank_add_nullity _ (Cryptopals.CompleteBinaryController.result_pivots_nodup width source)

end Cryptopals.BinaryFreeColumns
