import GCM64SparseGHASHJoin64
import GF128Bytes

set_option autoImplicit false
set_option maxRecDepth 10000
set_option exponentiation.threshold 4096

/-! The 17 source edit groups use powers 1 through 17 and write disjoint
16-byte ciphertext blocks. The host byte encoders are the proved 128-bit
reversal loops. This module joins those source-shaped edits to the sparse
message-plus-length GHASH list; the controller loop remains separate. -/
namespace Cryptopals.GCM64ByteEditLayout64

open GF128Rabin GCM64SmallCandidateRank
open GCM64SparsePacketPolynomial64 GCM64GHASHListPolynomial64
open GCM64SparseGHASHJoin64 GCM64PacketProjection64
open Cryptopals.TruncatedGCM

abbrev Word := GF128Bit.Word

def sourcePowerIndex (group : Fin 17) : Nat := group.val + 1

def sourceBlockIndex (group : Fin 17) : Nat :=
  messageBlocks + 1 - 2 ^ sourcePowerIndex group

theorem source_block_index_eq (group : Fin 17) :
    sourceBlockIndex group = editableBlockIndex group := rfl

theorem source_block_index_valid (group : Fin 17) :
    sourceBlockIndex group < messageBlocks := by
  rw [source_block_index_eq]
  exact editable_block_index_valid group

theorem source_block_index_injective : Function.Injective sourceBlockIndex := by
  intro left right same
  have leftBound : 2 ^ sourcePowerIndex left ≤ messageBlocks := by
    exact Nat.pow_le_pow_right (by decide : 0 < 2) (by
      change left.val + 1 ≤ 17
      omega)
  have rightBound : 2 ^ sourcePowerIndex right ≤ messageBlocks := by
    exact Nat.pow_le_pow_right (by decide : 0 < 2) (by
      change right.val + 1 ≤ 17
      omega)
  have powerEq : 2 ^ sourcePowerIndex left = 2 ^ sourcePowerIndex right := by
    unfold sourceBlockIndex at same
    omega
  have indexEq := Nat.pow_right_injective (by decide : 1 < 2) powerEq
  exact Fin.ext (by simpa only [sourcePowerIndex, Nat.add_right_cancel_iff] using indexEq)

def pythonEncodedEdit (delta : Word) : Word := GF128Bytes.reverseByBytes delta

def csharpEncodedEdit (delta : Word) : Word :=
  GF128Bytes.reverseByCSharpByteLoop delta

theorem source_edit_encoding (delta : Word) :
    GF128Bit.blockToField (pythonEncodedEdit delta) = delta ∧
      GF128Bit.blockToField (csharpEncodedEdit delta) = delta := by
  constructor
  · rw [pythonEncodedEdit, GF128Bytes.reverseByBytes_eq_fieldToBlock,
      GF128Bit.blockToField_fieldToBlock]
  · rw [csharpEncodedEdit,
      GF128Bytes.reverseByCSharpByteLoop_eq_blockToField]
    exact GF128Bit.blockToField_fieldToBlock delta

private local instance : CharP GCMField 2 :=
  charP_of_injective_algebraMap' (ZMod 2) 2

noncomputable def pythonSourceDelta (edits : Fin 17 → Word)
    (block : Fin (messageBlocks + 1)) : GCMField :=
  ∑ group : Fin 17,
    if block.val = sourceBlockIndex group then
      wordToField (GF128Bit.blockToField (pythonEncodedEdit (edits group))) else 0

noncomputable def csharpSourceDelta (edits : Fin 17 → Word)
    (block : Fin (messageBlocks + 1)) : GCMField :=
  ∑ group : Fin 17,
    if block.val = sourceBlockIndex group then
      wordToField (GF128Bit.blockToField (csharpEncodedEdit (edits group))) else 0

theorem source_deltas_eq_sparse (edits : Fin 17 → Word)
    (block : Fin (messageBlocks + 1)) :
    pythonSourceDelta edits block =
        sparseDelta (fun group => wordToField (edits group)) block ∧
      csharpSourceDelta edits block =
        sparseDelta (fun group => wordToField (edits group)) block := by
  constructor
  · simp only [pythonSourceDelta, sparseDelta, ← source_block_index_eq,
      (source_edit_encoding _).1]
    rfl
  · simp only [csharpSourceDelta, sparseDelta, ← source_block_index_eq,
      (source_edit_encoding _).2]
    rfl

theorem source_sparse_ghash_invisible (actual : Word) :
    firstThirtyTwoCoordinates
      (ghash (wordToField actual)
        (List.ofFn (pythonSourceDelta (retainedEdits actual)))) = 0 ∧
    firstThirtyTwoCoordinates
      (ghash (wordToField actual)
        (List.ofFn (csharpSourceDelta (retainedEdits actual)))) = 0 := by
  have python : pythonSourceDelta (retainedEdits actual) =
      sparseDelta (fun group => wordToField (retainedEdits actual group)) := by
    funext block
    exact (source_deltas_eq_sparse (retainedEdits actual) block).1
  have csharp : csharpSourceDelta (retainedEdits actual) =
      sparseDelta (fun group => wordToField (retainedEdits actual group)) := by
    funext block
    exact (source_deltas_eq_sparse (retainedEdits actual) block).2
  constructor
  · rw [python]
    simpa only [retainedDeltaBlocks] using retained_sparse_ghash_invisible actual
  · rw [csharp]
    simpa only [retainedDeltaBlocks] using retained_sparse_ghash_invisible actual

theorem source_edit_blocks_disjoint (left right : Fin 17)
    (sameBlock : sourceBlockIndex left = sourceBlockIndex right) :
    left = right := source_block_index_injective sameBlock

theorem source_edits_leave_length_block_zero (edits : Fin 17 → Word) :
    pythonSourceDelta edits ⟨messageBlocks, by omega⟩ = 0 ∧
      csharpSourceDelta edits ⟨messageBlocks, by omega⟩ = 0 := by
  constructor
  · rw [(source_deltas_eq_sparse edits _).1]
    exact sparse_delta_length_zero _
  · rw [(source_deltas_eq_sparse edits _).2]
    exact sparse_delta_length_zero _

/-- For every baseline field-word packet, the full manual GHASH recurrence
    gives the same 32-bit tag after the retained source-shaped byte edits. -/
theorem source_forged_packet_tag (actual : Word) (mask : GCMField)
    (baseline : List GCMField) (aligned : baseline.length = messageBlocks + 1) :
    firstThirtyTwoCoordinates
      (mask + ghash (wordToField actual)
        (List.zipWith (· + ·) baseline
          (List.ofFn (pythonSourceDelta (retainedEdits actual))))) =
        firstThirtyTwoCoordinates
          (mask + ghash (wordToField actual) baseline) ∧
    firstThirtyTwoCoordinates
      (mask + ghash (wordToField actual)
        (List.zipWith (· + ·) baseline
          (List.ofFn (csharpSourceDelta (retainedEdits actual))))) =
        firstThirtyTwoCoordinates
          (mask + ghash (wordToField actual) baseline) := by
  have sameLength (delta : Fin (messageBlocks + 1) → GCMField) :
      baseline.length = (List.ofFn delta).length := by
    simpa only [List.length_ofFn] using aligned
  have invisible := source_sparse_ghash_invisible actual
  constructor
  · rw [ghash_add _ _ _ (sameLength _), ← add_assoc,
      firstThirtyTwoCoordinates_add, invisible.1, add_zero]
  · rw [ghash_add _ _ _ (sameLength _), ← add_assoc,
      firstThirtyTwoCoordinates_add, invisible.2, add_zero]

end Cryptopals.GCM64ByteEditLayout64
