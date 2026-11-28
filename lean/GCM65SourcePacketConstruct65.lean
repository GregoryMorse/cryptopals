import GCM65PacketSourceAlignment65

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000

namespace Cryptopals.GCM65SourcePacketConstruct65

open Cryptopals.GCM65PacketSourceAlignment65
open Cryptopals.GCM65PacketAffineJoin65
open Cryptopals.GCM65BaselineDecomposition65
open Cryptopals.GCM65BlockListVector65
open Cryptopals.GCMLengthExtension
open Cryptopals.ByteBlock128
open Cryptopals.TruncatedGCM
open Cryptopals.GF128Rabin

theorem source_packet_alignment (ciphertext : List UInt8)
    (size : ciphertext.length = 16 * messageBlocks - 8) :
    ∃ (full : List (List UInt8)) (half : List UInt8)
        (source : Fin (messageBlocks + 1) → Fin 16 → UInt8),
      half.length = 8 ∧
      (∀ block ∈ full, block.length = 16) ∧
      ciphertext = full.flatten ++ half ∧
      List.ofFn (fun block => List.ofFn (source block)) =
        paddedChunks16 messageBlocks (ciphertext ++ List.replicate 8 0) ++
          [officialNewLengthBytes] ∧
      let baseline : Fin (messageBlocks + 1) → Fin 16 → Byte :=
        fun block index => byteWord (source block index)
      packetFields baseline =
        (newWords pythonBlockToField full half).map wordToField ∧
      packetFields baseline =
        (newWords csharpBlockToField full half).map wordToField := by
  obtain ⟨full, half, count, halfLength, fullLength, input⟩ :=
    source_baseline_decomposition ciphertext size
  let tail := half ++ List.replicate 8 (0 : UInt8)
  let packet := paddedChunks16 (full.length + 1)
    (full.flatten ++ half ++ List.replicate 8 0) ++
    [officialNewLengthBytes]
  have tailLength : tail.length = 16 := by simp [tail, halfLength]
  have chunks : paddedChunks16 (full.length + 1)
      (full.flatten ++ half ++ List.replicate 8 0) =
      full ++ [tail] := by
    rw [List.append_assoc]
    exact paddedChunks16_full_tail full tail (by omega) (by omega) fullLength |>.trans
      (by simp [padBlock16, tailLength])
  have packetLength : packet.length = messageBlocks + 1 := by
    simp only [packet, chunks, List.length_append, List.length_singleton]
    omega
  have packetBlocks : ∀ block ∈ packet, block.length = 16 := by
    intro block member
    dsimp only [packet] at member
    rw [chunks] at member
    rcases List.mem_append.mp member with data | footer
    · rcases List.mem_append.mp data with inFull | inTail
      · exact fullLength block inFull
      · have same : block = tail := List.mem_singleton.mp inTail
        simpa [same] using tailLength
    · have same : block = officialNewLengthBytes := List.mem_singleton.mp footer
      simpa [same] using official_length_byte_shapes.2
  obtain ⟨source, sourceBlocks⟩ :=
    list_blocks_as_vector packet packetLength packetBlocks
  let baseline : Fin (messageBlocks + 1) → Fin 16 → Byte :=
    fun block index => byteWord (source block index)
  have alignment := vector_packet_alignment source
  have pythonBlocks :
      List.ofFn (fun block => pythonBlockToField (List.ofFn (source block))) =
        packet.map pythonBlockToField := by
    simpa only [List.map_ofFn, Function.comp_def] using
      congrArg (List.map pythonBlockToField) sourceBlocks
  have csharpBlocks :
      List.ofFn (fun block => csharpBlockToField (List.ofFn (source block))) =
        packet.map csharpBlockToField := by
    simpa only [List.map_ofFn, Function.comp_def] using
      congrArg (List.map csharpBlockToField) sourceBlocks
  have pythonWords : packet.map pythonBlockToField =
      newWords pythonBlockToField full half := by
    change (paddedChunks16 (full.length + 1)
      (full.flatten ++ half ++ List.replicate 8 0) ++
      [officialNewLengthBytes]).map pythonBlockToField = _
    simp only [List.map_append, List.map_singleton]
    rfl
  have csharpWords : packet.map csharpBlockToField =
      newWords csharpBlockToField full half := by
    change (paddedChunks16 (full.length + 1)
      (full.flatten ++ half ++ List.replicate 8 0) ++
      [officialNewLengthBytes]).map csharpBlockToField = _
    simp only [List.map_append, List.map_singleton]
    rfl
  have actualPacket : packet =
      paddedChunks16 messageBlocks (ciphertext ++ List.replicate 8 0) ++
        [officialNewLengthBytes] := by
    dsimp only [packet]
    rw [count, ← input]
  have sourceLiteral : List.ofFn (fun block => List.ofFn (source block)) =
      paddedChunks16 messageBlocks (ciphertext ++ List.replicate 8 0) ++
        [officialNewLengthBytes] := sourceBlocks.trans actualPacket
  refine ⟨full, half, source, halfLength, fullLength, input, sourceLiteral, ?_, ?_⟩
  · simpa only [pythonBlocks, pythonWords] using alignment.1
  · simpa only [csharpBlocks, csharpWords] using alignment.2

end Cryptopals.GCM65SourcePacketConstruct65
