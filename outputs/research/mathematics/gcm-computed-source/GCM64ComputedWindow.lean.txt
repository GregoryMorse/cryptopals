import ComputedBinaryKernel
import SourceSelectedWindow64

set_option autoImplicit false

/-! Compose actual packed elimination with the actual selected window.
All kernel-basis/certificate premises are derived from computation. The
independent candidate-space and XOR-linear observation domain stays explicit. -/
namespace Cryptopals.GCM64ComputedWindow

open GCM64HostSignatureRows GCM64PackedBasisCertificate GCM64RrefNullspace
open GCM64SourceWindow SourceSelectedWindow64 GCM64HostGrayAccumulator
open GCM64PackedSignatureEffect

abbrev freeCount {count : Nat} (rows : Fin count → GF128Bit.Word) : Nat :=
  (BinaryFreeColumns.freeList
    (CompleteBinaryController.result 2176 (forcedRows rows)).pivots).length

def kernelVectors {count : Nat} (rows : Fin count → GF128Bit.Word) :
    Fin (freeCount rows) → Nat := ComputedBinaryKernel.basis 2176 (forcedRows rows)

def kernelFreeColumns {count : Nat} (rows : Fin count → GF128Bit.Word) :
    Fin (freeCount rows) → Fin 2176 := ComputedBinaryKernel.freeColumn 2176 (forcedRows rows)

theorem computed_vectors_bounded {count : Nat} (rows : Fin count → GF128Bit.Word)
    (index : Fin (freeCount rows)) : kernelVectors rows index < 2 ^ 2176 :=
  ComputedBinaryKernel.basis_bounded 2176 (forcedRows rows) index

theorem computed_vectors_annihilate {count : Nat} (rows : Fin count → GF128Bit.Word)
    (index : Fin (freeCount rows)) (row : Fin (16 * count)) :
    GCMLengthExtension.manualPackedDot 2176 (forcedRows rows row) (kernelVectors rows index) = 0 :=
  ComputedBinaryKernel.basis_manual_dot_zero 2176 (forcedRows rows) index row

theorem computed_free_identity {count : Nat} (rows : Fin count → GF128Bit.Word)
    (left right : Fin (freeCount rows)) :
    (kernelVectors rows left).testBit (kernelFreeColumns rows right).val = decide (left = right) :=
  ComputedBinaryKernel.basis_free_bit 2176 (forcedRows rows) left right

theorem computed_rank_nullity {count : Nat} (rows : Fin count → GF128Bit.Word) :
    Module.finrank (ZMod 2) (LinearMap.range (rowMap (unpackRows (forcedRows rows)))) +
      freeCount rows = 2176 := by
  have rank : Module.finrank (ZMod 2)
      (LinearMap.range (rowMap (unpackRows (forcedRows rows)))) =
      (CompleteBinaryController.result 2176 (forcedRows rows)).rank :=
    CompleteBinaryController.result_rank_exact 2176 (forcedRows rows)
  rw [rank]
  exact BinaryFreeColumns.computed_count 2176 (forcedRows rows)

theorem computed_vector_list {count : Nat} (rows : Fin count → GF128Bit.Word) :
    List.ofFn (kernelVectors rows) = ComputedBinaryKernel.vectorList 2176 (forcedRows rows) :=
  (ComputedBinaryKernel.vector_list_ofFn 2176 (forcedRows rows)).symm

theorem computed_window_has_seventeen {count : Nat} (atLeastTwo : 2 ≤ count)
    (rows : Fin count → GF128Bit.Word)
    (independent : LinearIndependent (ZMod 2) (fun index => GF128Rabin.wordToField (rows index))) :
    (returnedWindow rows (kernelVectors rows)).length = 17 := by
  exact returned_window_has_seventeen atLeastTwo rows independent
    (kernelVectors rows) (kernelFreeColumns rows) (computed_vectors_bounded rows)
    (computed_vectors_annihilate rows) (computed_free_identity rows) (computed_rank_nullity rows)

theorem computed_selected_window_coverage {count : Nat} (atLeastTwo : 2 ≤ count)
    (rows : Fin count → GF128Bit.Word)
    (independent : LinearIndependent (ZMod 2) (fun index => GF128Rabin.wordToField (rows index)))
    (constraint : BitVec 2176 → BitVec 16)
    (constraintXor : ∀ left right, constraint (left ^^^ right) = constraint left ^^^ constraint right) :
    ∃ enough : (returnedWindow rows (kernelVectors rows)).length = 17,
      ∃ index : Nat, 0 < index ∧ index ≤ 131071 ∧
        0 < hostNatTweak (selectedWindow rows (kernelVectors rows) enough) index ∧
        hostNatTweak (selectedWindow rows (kernelVectors rows) enough) index < 2 ^ 2176 ∧
        constraint (BitVec.ofNat 2176
          (hostNatTweak (selectedWindow rows (kernelVectors rows) enough) index)) = 0 ∧
        sourceRowSignature rows
          (hostNatTweak (selectedWindow rows (kernelVectors rows) enough) index) ≠ 0 := by
  exact complete_selected_window atLeastTwo rows independent
    (kernelVectors rows) (kernelFreeColumns rows) (computed_vectors_bounded rows)
    (computed_vectors_annihilate rows) (computed_free_identity rows) (computed_rank_nullity rows)
    constraint constraintXor

end Cryptopals.GCM64ComputedWindow
