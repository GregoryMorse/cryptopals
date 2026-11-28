import GCM65SourcePacketConstruct65

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000

/-! Remove the packet-alignment premise from the Challenge 65 affine GHASH
join by constructing the literal byte blocks from the source ciphertext. -/
namespace Cryptopals.GCM65SourcePacketJoin65

open Cryptopals.GCM65SourcePacketConstruct65
open Cryptopals.GCM65PacketSourceAlignment65
open Cryptopals.GCM65PacketAffineJoin65
open Cryptopals.GCM65ByteObservationJoin65
open Cryptopals.GCM65CompleteComposition
open Cryptopals.GCMLengthExtension
open Cryptopals.ByteBlock128
open Cryptopals.TruncatedGCM
open Cryptopals.GF128Rabin
open Cryptopals.GCMNonceReuse

theorem source_packet_affine_join (ciphertext : List UInt8)
    (size : ciphertext.length = 16 * messageBlocks - 8)
    (word : GF128Bit.Word) (edit : Nat) :
    ∃ (full : List (List UInt8)) (half : List UInt8)
        (source : Fin (messageBlocks + 1) → Fin 16 → UInt8),
      ciphertext = full.flatten ++ half ∧
      List.ofFn (fun block => List.ofFn (source block)) =
        paddedChunks16 messageBlocks (ciphertext ++ List.replicate 8 0) ++
          [officialNewLengthBytes] ∧
      let baseline : Fin (messageBlocks + 1) → Fin 16 → Byte :=
        fun block index => byteWord (source block index)
      (wordToField (ghashWords word (oldWords pythonBlockToField full half)) +
          ghash (wordToField word) (pythonEditedFields edit baseline) =
        wordToField (affineResidual word edit)) ∧
      (wordToField (ghashWords word (oldWords csharpBlockToField full half)) +
          ghash (wordToField word) (csharpEditedFields edit baseline) =
        wordToField (affineResidual word edit)) := by
  obtain ⟨full, half, source, halfLength, fullLength, input, literal, aligned⟩ :=
    source_packet_alignment ciphertext size
  let baseline : Fin (messageBlocks + 1) → Fin 16 → Byte :=
    fun block index => byteWord (source block index)
  have alignedPair :
      packetFields baseline =
        (newWords pythonBlockToField full half).map wordToField ∧
      packetFields baseline =
        (newWords csharpBlockToField full half).map wordToField := by
    simpa only [baseline] using aligned
  have packet := packet_affine_field_join word edit full half halfLength
    fullLength baseline alignedPair.1 alignedPair.2
  have pythonResidual :=
    python_byte_residual_eq_affine word edit full half halfLength fullLength
  have csharpResidual :=
    csharp_byte_residual_eq_affine word edit full half halfLength fullLength
  refine ⟨full, half, source, input, literal, ?_, ?_⟩
  · simpa only [pythonResidual] using packet.1
  · simpa only [csharpResidual] using packet.2

end Cryptopals.GCM65SourcePacketJoin65
