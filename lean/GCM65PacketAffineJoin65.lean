import GCM64ByteArrayFieldJoin64
import GCM65ByteObservationJoin65

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000
set_option exponentiation.threshold 4096

/-! Compose the byte-level sparse ciphertext mutation with the eight-byte
length extension. The packet premises expose the exact block alignment of
the extended baseline; the result covers every field word and affine edit. -/
namespace Cryptopals.GCM65PacketAffineJoin65

open GF128Rabin GCMLengthExtension GCM65ByteObservationJoin65
open GCM64ByteArrayFieldJoin64 GCM64ByteArrayXor64 GCM64ByteEditLayout64
open GCM64SparsePacketPolynomial64 GCM64GHASHListPolynomial64
open Cryptopals.TruncatedGCM
open ByteBlock128 PackedAffineLength65 GCMNonceReuse

private theorem ofFn_add {n : Nat} (left right : Fin n → GCMField) :
    List.ofFn (fun index => left index + right index) =
      List.zipWith (· + ·) (List.ofFn left) (List.ofFn right) := by
  induction n with
  | zero => rfl
  | succ n ih =>
      simp only [List.ofFn_succ, List.zipWith_cons_cons]
      congr 1
      exact ih (fun index => left index.succ) (fun index => right index.succ)

noncomputable def packetFields
    (baseline : Fin (messageBlocks + 1) → Fin 16 → Byte) : List GCMField :=
  List.ofFn (fun block => decodedField (baseline block))

/-- The alignment premise has concrete witnesses for every vector of packet
words. The host byte encoder is checked separately. -/
theorem packet_fields_realizable
    (words : Fin (messageBlocks + 1) → GF128Bit.Word) :
    packetFields (fun block => bytesOfWord (GF128Bit.fieldToBlock (words block))) =
      List.ofFn (fun block => wordToField (words block)) := by
  have same : (fun block : Fin (messageBlocks + 1) =>
      decodedField (bytesOfWord (GF128Bit.fieldToBlock (words block)))) =
      (fun block => wordToField (words block)) := by
    funext block
    simp only [decodedField, pack16_bytesOfWord,
      GF128Bit.blockToField_fieldToBlock]
  exact congrArg List.ofFn same

noncomputable def pythonEditedFields (edit : Nat)
    (baseline : Fin (messageBlocks + 1) → Fin 16 → Byte) : List GCMField :=
  List.ofFn (fun block => decodedField
    (sourceByteMutation pythonEncodedEdit (PackedAffineUnique65.decode edit)
      block (baseline block)))

noncomputable def csharpEditedFields (edit : Nat)
    (baseline : Fin (messageBlocks + 1) → Fin 16 → Byte) : List GCMField :=
  List.ofFn (fun block => decodedField
    (sourceByteMutation csharpEncodedEdit (PackedAffineUnique65.decode edit)
      block (baseline block)))

private theorem edit_hash_delta (word : GF128Bit.Word)
    (edit : Nat) (baseline : Fin (messageBlocks + 1) → Fin 16 → Byte) :
    ghash (wordToField word) (pythonEditedFields edit baseline) =
        ghash (wordToField word) (packetFields baseline) +
          wordToField (sourceWordMap (PackedAffineUnique65.decode edit) word) ∧
      ghash (wordToField word) (csharpEditedFields edit baseline) =
        ghash (wordToField word) (packetFields baseline) +
          wordToField (sourceWordMap (PackedAffineUnique65.decode edit) word) := by
  let edits := PackedAffineUnique65.decode edit
  let delta := sparseDelta (fun group => wordToField (edits group))
  have pythonBlock (block : Fin (messageBlocks + 1)) :
      decodedField (sourceByteMutation pythonEncodedEdit edits block (baseline block)) =
        decodedField (baseline block) + delta block := by
    rw [python_byte_mutation_field]
    exact congrArg (decodedField (baseline block) + ·)
      (source_deltas_eq_sparse edits block).1
  have csharpBlock (block : Fin (messageBlocks + 1)) :
      decodedField (sourceByteMutation csharpEncodedEdit edits block (baseline block)) =
        decodedField (baseline block) + delta block := by
    rw [csharp_byte_mutation_field]
    exact congrArg (decodedField (baseline block) + ·)
      (source_deltas_eq_sparse edits block).2
  have pythonList : pythonEditedFields edit baseline =
      List.zipWith (· + ·) (packetFields baseline) (List.ofFn delta) := by
    change List.ofFn (fun block => decodedField
      (sourceByteMutation pythonEncodedEdit edits block (baseline block))) = _
    have same : (fun block => decodedField
        (sourceByteMutation pythonEncodedEdit edits block (baseline block))) =
        (fun block => decodedField (baseline block) + delta block) := by
      funext block
      exact pythonBlock block
    rw [same, ofFn_add]
    rfl
  have csharpList : csharpEditedFields edit baseline =
      List.zipWith (· + ·) (packetFields baseline) (List.ofFn delta) := by
    change List.ofFn (fun block => decodedField
      (sourceByteMutation csharpEncodedEdit edits block (baseline block))) = _
    have same : (fun block => decodedField
        (sourceByteMutation csharpEncodedEdit edits block (baseline block))) =
        (fun block => decodedField (baseline block) + delta block) := by
      funext block
      exact csharpBlock block
    rw [same, ofFn_add]
    rfl
  have sameLength : (packetFields baseline).length = (List.ofFn delta).length := by
    simp [packetFields]
  have source : ghash (wordToField word) (List.ofFn delta) =
      wordToField (sourceWordMap edits word) := by
    rw [sparse_ghash_eq_packet_polynomial]
    exact (source_word_map_eq_packet_polynomial edits word).symm
  constructor
  · rw [pythonList, ghash_add _ _ _ sameLength, source]
  · rw [csharpList, ghash_add _ _ _ sameLength, source]

def oldWords (encode : List UInt8 → GF128Bit.Word)
    (full : List (List UInt8)) (half : List UInt8) : List GF128Bit.Word :=
  (paddedChunks16 (full.length + 1) (full.flatten ++ half)).map encode ++
    [encode officialOldLengthBytes]

def newWords (encode : List UInt8 → GF128Bit.Word)
    (full : List (List UInt8)) (half : List UInt8) : List GF128Bit.Word :=
  (paddedChunks16 (full.length + 1)
    (full.flatten ++ half ++ List.replicate 8 0)).map encode ++
    [encode officialNewLengthBytes]

theorem packet_affine_field_join (word : GF128Bit.Word) (edit : Nat)
    (full : List (List UInt8)) (half : List UInt8)
    (_halfLength : half.length = 8)
    (_fullLength : ∀ block ∈ full, block.length = 16)
    (baseline : Fin (messageBlocks + 1) → Fin 16 → Byte)
    (pythonAligned : packetFields baseline =
      (newWords pythonBlockToField full half).map wordToField)
    (csharpAligned : packetFields baseline =
      (newWords csharpBlockToField full half).map wordToField) :
    wordToField (GCMNonceReuse.ghashWords word (oldWords pythonBlockToField full half)) +
        ghash (wordToField word) (pythonEditedFields edit baseline) =
      wordToField (pythonByteResidual word edit full half) ∧
    wordToField (GCMNonceReuse.ghashWords word (oldWords csharpBlockToField full half)) +
        ghash (wordToField word) (csharpEditedFields edit baseline) =
      wordToField (csharpByteResidual word edit full half) := by
  have deltas := edit_hash_delta word edit baseline
  constructor
  · rw [deltas.1, pythonAligned]
    unfold pythonByteResidual
    rw [word_xor_refines_field]
    unfold byteDifference
    rw [word_xor_refines_field]
    simp only [ghashWords_refines_field, oldWords, newWords, List.append_assoc]
    ac_rfl
  · rw [deltas.2, csharpAligned]
    unfold csharpByteResidual
    rw [word_xor_refines_field]
    unfold byteDifference
    rw [word_xor_refines_field]
    simp only [ghashWords_refines_field, oldWords, newWords, List.append_assoc]
    ac_rfl

end Cryptopals.GCM65PacketAffineJoin65
