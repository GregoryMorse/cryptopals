import GCM64ByteEditLayout64
import GCM64ByteArrayXor64

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Join literal 16-byte XOR edits to the source-shaped field-word GHASH
delta, without enumerating the 2^17 message blocks. -/
namespace Cryptopals.GCM64ByteArrayFieldJoin64

open GF128Rabin GCM64ByteEditLayout64 GCM64ByteArrayXor64
open GCM64SmallCandidateRank GCM64PacketProjection64
open ByteBlock128 Cryptopals.TruncatedGCM

theorem block_to_field_xor (left right : GF128Bit.Word) :
    GF128Bit.blockToField (left ^^^ right) =
      GF128Bit.blockToField left ^^^ GF128Bit.blockToField right := by
  apply BitVec.eq_of_getLsbD_eq
  intro position
  by_cases inside : position < 128
  · simp only [GF128Bit.blockToField, BitVec.getLsbD_xor,
      BitVec.getLsbD_reverse, BitVec.getMsbD_eq_getLsbD]
    simp [inside]
  · have beyond : 128 ≤ position := by omega
    simp [BitVec.getLsbD_of_ge _ _ beyond]

noncomputable def decodedField (bytes : Fin 16 → Byte) : GCMField :=
  wordToField (GF128Bit.blockToField (pack16 bytes))

theorem decoded_field_xor (left right : Fin 16 → Byte) :
    decodedField (fun index => left index ^^^ right index) =
      decodedField left + decodedField right := by
  unfold decodedField
  rw [pack16_xor, block_to_field_xor, word_xor_refines_field]

theorem decoded_field_foldl_xor (edits : List (Fin 16 → Byte))
    (base : Fin 16 → Byte) :
    decodedField (edits.foldl (fun state edit index => state index ^^^ edit index) base) =
      decodedField base + (edits.map decodedField).sum := by
  induction edits generalizing base with
  | nil => simp
  | cons edit rest ih =>
      simp only [List.foldl_cons, List.map_cons, List.sum_cons]
      rw [ih, decoded_field_xor]
      ac_rfl

theorem pack16_zero : pack16 (fun _ => 0) = 0 := by
  have zeroBytes : bytesOfWord 0 = (fun _ => 0) := by
    funext index
    simp [bytesOfWord]
  rw [← zeroBytes, pack16_bytesOfWord]

theorem decoded_field_zero : decodedField (fun _ => 0) = 0 := by
  simp only [decodedField, pack16_zero]
  exact (wordToField_eq_zero_iff 0).2 rfl

def byteUpdate (encode : GF128Bit.Word → GF128Bit.Word)
    (edits : Fin 17 → GF128Bit.Word)
    (block : Fin (messageBlocks + 1)) (group : Fin 17) : Fin 16 → Byte :=
  fun index => if block.val = sourceBlockIndex group then
    bytesOfWord (encode (edits group)) index else 0

def sourceByteMutation (encode : GF128Bit.Word → GF128Bit.Word)
    (edits : Fin 17 → GF128Bit.Word)
    (block : Fin (messageBlocks + 1)) (base : Fin 16 → Byte) : Fin 16 → Byte :=
  ((List.finRange 17).map (byteUpdate encode edits block)).foldl
    (fun state update index => state index ^^^ update index) base

noncomputable def sourceWordDelta (encode : GF128Bit.Word → GF128Bit.Word)
    (edits : Fin 17 → GF128Bit.Word)
    (block : Fin (messageBlocks + 1)) : GCMField :=
  ∑ group : Fin 17,
    if block.val = sourceBlockIndex group then
      wordToField (GF128Bit.blockToField (encode (edits group))) else 0

private theorem decoded_byte_update (encode : GF128Bit.Word → GF128Bit.Word)
    (edits : Fin 17 → GF128Bit.Word)
    (block : Fin (messageBlocks + 1)) (group : Fin 17) :
    decodedField (byteUpdate encode edits block group) =
      if block.val = sourceBlockIndex group then
        wordToField (GF128Bit.blockToField (encode (edits group))) else 0 := by
  by_cases selected : block.val = sourceBlockIndex group
  · have shape : byteUpdate encode edits block group =
        bytesOfWord (encode (edits group)) := by
      funext index
      simp [byteUpdate, selected]
    rw [shape]
    simp only [decodedField, pack16_bytesOfWord, ite_eq_left selected]
  · have shape : byteUpdate encode edits block group = (fun _ => 0) := by
      funext index
      simp [byteUpdate, selected]
    rw [shape, decoded_field_zero]
    simp [selected]

theorem decoded_source_byte_mutation (encode : GF128Bit.Word → GF128Bit.Word)
    (edits : Fin 17 → GF128Bit.Word)
    (block : Fin (messageBlocks + 1)) (base : Fin 16 → Byte) :
    decodedField (sourceByteMutation encode edits block base) =
      decodedField base + sourceWordDelta encode edits block := by
  unfold sourceByteMutation
  rw [decoded_field_foldl_xor, List.map_map]
  simp only [Function.comp_def]
  have mapped :
      (List.finRange 17).map
          (fun group => decodedField (byteUpdate encode edits block group)) =
        (List.finRange 17).map
          (fun group => if block.val = sourceBlockIndex group then
            wordToField (GF128Bit.blockToField (encode (edits group))) else 0) := by
    congr 1
    funext group
    exact decoded_byte_update encode edits block group
  rw [mapped]
  rw [← List.sum_toFinset _ (List.nodup_finRange 17),
    List.toFinset_finRange]
  rfl

theorem python_byte_mutation_field (edits : Fin 17 → GF128Bit.Word)
    (block : Fin (messageBlocks + 1)) (base : Fin 16 → Byte) :
    decodedField (sourceByteMutation pythonEncodedEdit edits block base) =
      decodedField base + pythonSourceDelta edits block := by
  exact decoded_source_byte_mutation pythonEncodedEdit edits block base

theorem csharp_byte_mutation_field (edits : Fin 17 → GF128Bit.Word)
    (block : Fin (messageBlocks + 1)) (base : Fin 16 → Byte) :
    decodedField (sourceByteMutation csharpEncodedEdit edits block base) =
      decodedField base + csharpSourceDelta edits block := by
  exact decoded_source_byte_mutation csharpEncodedEdit edits block base

private theorem ofFn_add {n : Nat} (left right : Fin n → GCMField) :
    List.ofFn (fun index => left index + right index) =
      List.zipWith (· + ·) (List.ofFn left) (List.ofFn right) := by
  induction n with
  | zero => rfl
  | succ n ih =>
      simp only [List.ofFn_succ, List.zipWith_cons_cons]
      congr 1
      exact ih (fun index => left index.succ) (fun index => right index.succ)

theorem byte_packet_tag_of_invisible (actual : GF128Bit.Word)
    (edits : Fin 17 → GF128Bit.Word) (mask : GCMField)
    (baseline : Fin (messageBlocks + 1) → Fin 16 → Byte)
    (invisible : firstThirtyTwoCoordinates
      (ghash (wordToField actual)
        (List.ofFn (GCM64SparsePacketPolynomial64.sparseDelta
          (fun group => wordToField (edits group))))) = 0) :
    firstThirtyTwoCoordinates
      (mask + ghash (wordToField actual)
        (List.ofFn (fun block => decodedField
          (sourceByteMutation pythonEncodedEdit edits
            block (baseline block))))) =
        firstThirtyTwoCoordinates
          (mask + ghash (wordToField actual)
            (List.ofFn (fun block => decodedField (baseline block)))) ∧
    firstThirtyTwoCoordinates
      (mask + ghash (wordToField actual)
        (List.ofFn (fun block => decodedField
          (sourceByteMutation csharpEncodedEdit edits
            block (baseline block))))) =
        firstThirtyTwoCoordinates
          (mask + ghash (wordToField actual)
            (List.ofFn (fun block => decodedField (baseline block)))) := by
  let baseField : Fin (messageBlocks + 1) → GCMField :=
    fun block => decodedField (baseline block)
  have python :
      (fun block => decodedField
        (sourceByteMutation pythonEncodedEdit edits
          block (baseline block))) =
        (fun block => baseField block +
          pythonSourceDelta edits block) := by
    funext block
    exact python_byte_mutation_field edits block (baseline block)
  have csharp :
      (fun block => decodedField
        (sourceByteMutation csharpEncodedEdit edits
          block (baseline block))) =
        (fun block => baseField block +
          csharpSourceDelta edits block) := by
    funext block
    exact csharp_byte_mutation_field edits block (baseline block)
  have pythonDelta : pythonSourceDelta edits =
      GCM64SparsePacketPolynomial64.sparseDelta
        (fun group => wordToField (edits group)) := by
    funext block
    exact (source_deltas_eq_sparse edits block).1
  have csharpDelta : csharpSourceDelta edits =
      GCM64SparsePacketPolynomial64.sparseDelta
        (fun group => wordToField (edits group)) := by
    funext block
    exact (source_deltas_eq_sparse edits block).2
  rw [python, csharp, ofFn_add, ofFn_add]
  rw [pythonDelta, csharpDelta]
  have aligned : (List.ofFn baseField).length =
      (List.ofFn (GCM64SparsePacketPolynomial64.sparseDelta
        (fun group => wordToField (edits group)))).length := by
    simp only [List.length_ofFn]
  constructor
  · rw [ghash_add _ _ _ aligned, ← add_assoc,
      firstThirtyTwoCoordinates_add, invisible, add_zero]
  · rw [ghash_add _ _ _ aligned, ← add_assoc,
      firstThirtyTwoCoordinates_add, invisible, add_zero]

/-- The retained edit keeps the visible tag for every aligned baseline. -/
theorem source_byte_packet_tag (actual : GF128Bit.Word) (mask : GCMField)
    (baseline : Fin (messageBlocks + 1) → Fin 16 → Byte) :
    firstThirtyTwoCoordinates
      (mask + ghash (wordToField actual)
        (List.ofFn (fun block => decodedField
          (sourceByteMutation pythonEncodedEdit (retainedEdits actual)
            block (baseline block))))) =
        firstThirtyTwoCoordinates
          (mask + ghash (wordToField actual)
            (List.ofFn (fun block => decodedField (baseline block)))) ∧
    firstThirtyTwoCoordinates
      (mask + ghash (wordToField actual)
        (List.ofFn (fun block => decodedField
          (sourceByteMutation csharpEncodedEdit (retainedEdits actual)
            block (baseline block))))) =
        firstThirtyTwoCoordinates
          (mask + ghash (wordToField actual)
            (List.ofFn (fun block => decodedField (baseline block)))) := by
  apply byte_packet_tag_of_invisible actual (retainedEdits actual) mask baseline
  simpa only [GCM64SparseGHASHJoin64.retainedDeltaBlocks] using
    GCM64SparseGHASHJoin64.retained_sparse_ghash_invisible actual

end Cryptopals.GCM64ByteArrayFieldJoin64
