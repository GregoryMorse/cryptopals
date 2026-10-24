import PackedMatrixSemantics
import BinaryRowSpan

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The actual unsigned width mask and zero-row filter preserve the input
system. Retained rows carry their original indices and computed one-bit
provenance masks. No preprocessing certificate is supplied. -/
namespace Cryptopals.BinaryInputPreparation

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64RrefNullspace
open Cryptopals.GCM64RowProvenanceCertificate
open Cryptopals.PackedMatrixSemantics
open Cryptopals.BinaryRowSpan

def masked (width value : Nat) : Nat := value &&& (2 ^ width - 1)

theorem masked_eq_mod (width value : Nat) : masked width value = value % 2 ^ width :=
  Nat.and_two_pow_sub_one_eq_mod value width

theorem masked_bounded (width value : Nat) : masked width value < 2 ^ width := by
  rw [masked_eq_mod]
  exact Nat.mod_lt _ (by positivity)

theorem unpack_masked (width value : Nat) :
    unpackBits width (masked width value) = unpackBits width value := by
  rw [masked_eq_mod, unpack_mod]

def kept {rows : Nat} (width : Nat) (source : Fin rows → Nat) : List (Fin rows) :=
  (List.finRange rows).filter (fun row => decide (masked width (source row) ≠ 0))

theorem kept_mem_iff {rows : Nat} (width : Nat) (source : Fin rows → Nat) (row : Fin rows) :
    row ∈ kept width source ↔ masked width (source row) ≠ 0 := by simp [kept]

theorem kept_nodup {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    (kept width source).Nodup := (List.nodup_finRange rows).filter _

theorem kept_length_le {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    (kept width source).length ≤ rows := by
  simpa only [kept, List.length_finRange] using
    (List.filter_sublist (p := fun row => decide (masked width (source row) ≠ 0))
      (l := List.finRange rows)).length_le

def sourceIndex {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    Fin (kept width source).length → Fin rows := (kept width source).get

theorem source_index_injective {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    Function.Injective (sourceIndex width source) := (kept_nodup width source).injective_get

def prepared {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    Fin (kept width source).length → Nat :=
  fun row => masked width (source (sourceIndex width source row))

theorem prepared_bounded {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (row : Fin (kept width source).length) : prepared width source row < 2 ^ width :=
  masked_bounded _ _

theorem prepared_nonzero {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (row : Fin (kept width source).length) : prepared width source row ≠ 0 :=
  (kept_mem_iff width source _).mp (List.get_mem _ _)

theorem unpack_prepared {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (row : Fin (kept width source).length) :
    unpackBits width (prepared width source row) =
      unpackBits width (source (sourceIndex width source row)) := unpack_masked _ _

theorem masked_zero_row {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (row : Fin rows) (zero : masked width (source row) = 0) :
    unpackBits width (source row) = 0 := by
  rw [← unpack_masked, zero, unpack_zero]

theorem prepared_span {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    rowSpan (fun row => unpackBits width (prepared width source row)) =
      rowSpan (fun row => unpackBits width (source row)) := by
  apply le_antisymm
  · apply Submodule.span_le.mpr
    rintro vector ⟨row, rfl⟩
    change unpackBits width (prepared width source row) ∈ rowSpan (fun row => unpackBits width (source row))
    rw [unpack_prepared]
    exact row_mem_span _ _
  · apply Submodule.span_le.mpr
    rintro vector ⟨row, rfl⟩
    change unpackBits width (source row) ∈ rowSpan (fun row => unpackBits width (prepared width source row))
    by_cases zero : masked width (source row) = 0
    · rw [masked_zero_row width source row zero]
      exact Submodule.zero_mem _
    · have member := (kept_mem_iff width source row).mpr zero
      obtain ⟨selected, same⟩ := List.mem_iff_get.mp member
      have contained := row_mem_span (fun row => unpackBits width (prepared width source row)) selected
      rw [unpack_prepared] at contained
      exact same ▸ contained

theorem prepared_kernel {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    LinearMap.ker (rowMap (fun row => unpackBits width (prepared width source row))) =
      LinearMap.ker (rowMap (fun row => unpackBits width (source row))) := by
  ext vector
  change rowMap (fun row => unpackBits width (prepared width source row)) vector = 0 ↔
    rowMap (fun row => unpackBits width (source row)) vector = 0
  rw [rowMap_zero_iff, rowMap_zero_iff]
  constructor
  · intro zero row
    by_cases missing : masked width (source row) = 0
    · rw [masked_zero_row width source row missing]
      simp [dot]
    · have member := (kept_mem_iff width source row).mpr missing
      obtain ⟨selected, same⟩ := List.mem_iff_get.mp member
      have atRow := zero selected
      rw [unpack_prepared] at atRow
      exact same ▸ atRow
  · intro zero row
    rw [unpack_prepared]
    exact zero _

theorem prepared_rank {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    Module.finrank (ZMod 2) (LinearMap.range
      (rowMap (fun row => unpackBits width (prepared width source row)))) =
    Module.finrank (ZMod 2) (LinearMap.range
      (rowMap (fun row => unpackBits width (source row)))) := by
  have before := (rowMap (fun row => unpackBits width (source row))).finrank_range_add_finrank_ker
  have after := (rowMap (fun row => unpackBits width (prepared width source row))).finrank_range_add_finrank_ker
  rw [prepared_kernel, Module.finrank_fin_fun] at after
  rw [Module.finrank_fin_fun] at before
  omega

def embedding {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    Fin (kept width source).length → Fin rows → ZMod 2 :=
  fun row original => if original = sourceIndex width source row then 1 else 0

theorem prepared_combination {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    combinedRows (fun row => unpackBits width (source row)) (embedding width source) =
      fun row => unpackBits width (prepared width source row) := by
  funext row column
  rw [unpack_prepared]
  simp [combinedRows, embedding]

def provenanceMask {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (row : Fin (kept width source).length) : Nat := 1 <<< (sourceIndex width source row).val

theorem provenance_mask_bounded {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (row : Fin (kept width source).length) : provenanceMask width source row < 2 ^ rows := by
  rw [provenanceMask, Nat.shiftLeft_eq, one_mul]
  exact Nat.pow_lt_pow_right (by decide) (sourceIndex width source row).isLt

theorem provenance_mask_bit {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (row : Fin (kept width source).length) (original : Fin rows) :
    (provenanceMask width source row).testBit original.val =
      decide (original = sourceIndex width source row) := by
  simp only [provenanceMask, Nat.shiftLeft_eq, one_mul, Nat.testBit_two_pow, Fin.ext_iff, eq_comm]

theorem unpack_provenance_mask {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (row : Fin (kept width source).length) :
    unpackBits rows (provenanceMask width source row) = embedding width source row := by
  funext original
  simp only [unpackBits, provenance_mask_bit, decide_eq_true_eq, embedding]

def sourceList {rows : Nat} (width : Nat) (source : Fin rows → Nat) : List (Nat × Nat) :=
  (List.finRange rows).filterMap (fun row =>
    if masked width (source row) = 0 then none
    else some (masked width (source row), 1 <<< row.val))

theorem source_list_filter {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (items : List (Fin rows)) :
    items.filterMap (fun row => if masked width (source row) = 0 then none
      else some (masked width (source row), 1 <<< row.val)) =
    (items.filter (fun row => decide (masked width (source row) ≠ 0))).map
      (fun row => (masked width (source row), 1 <<< row.val)) := by
  induction items with
  | nil => rfl
  | cons row rest ih =>
      by_cases zero : masked width (source row) = 0 <;> simp [zero, ih]

theorem source_list_prepared {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    sourceList width source = List.ofFn (fun row =>
      (prepared width source row, provenanceMask width source row)) := by
  rw [sourceList, source_list_filter]
  have mapped := congrArg (List.map (fun row : Fin rows =>
      (masked width (source row), 1 <<< row.val))) (List.ofFn_get (kept width source))
  rw [List.map_ofFn] at mapped
  exact mapped.symm

theorem kept_zero_width {rows : Nat} (source : Fin rows → Nat) : kept 0 source = [] := by
  simp [kept, masked_eq_mod, Nat.mod_one]

end Cryptopals.BinaryInputPreparation
