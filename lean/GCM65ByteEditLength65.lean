import GCM65PacketCallJoin65
import GCM64ByteEditLayout64

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000

namespace Cryptopals.GCM65ByteEditLength65

open Cryptopals.GCM65PacketCallJoin65
open Cryptopals.GCM64ByteEditLayout64
open Cryptopals.TruncatedGCM
open Cryptopals.GCM65AESPacketWork65
open Cryptopals.GCM65PacketWork65

/-- The literal host loop writes sixteen bytes in each of the seventeen
editable ciphertext blocks. Its block index is already checked by the
Challenge 64 source layout. -/
def sourceByteIndex (group : Fin 17) (byte : Fin 16) : Nat :=
  16 * sourceBlockIndex group + byte.val

theorem source_byte_index_valid (group : Fin 17) (byte : Fin 16) :
    sourceByteIndex group byte < 16 * messageBlocks := by
  have block := source_block_index_valid group
  have byteBound := byte.isLt
  dsimp only [sourceByteIndex]
  omega

def xorAt (bytes : List UInt8) (index : Nat) (delta : UInt8) : List UInt8 :=
  bytes.set index ((bytes[index]?.getD 0) ^^^ delta)

theorem xor_at_length (bytes : List UInt8) (index : Nat) (delta : UInt8) :
    (xorAt bytes index delta).length = bytes.length := by
  simp [xorAt]

def writeByte (edits : Fin 17 → Fin 16 → UInt8)
    (bytes : List UInt8) (position : Fin 17 × Fin 16) : List UInt8 :=
  xorAt bytes (sourceByteIndex position.1 position.2)
    (edits position.1 position.2)

def editPositions : List (Fin 17 × Fin 16) :=
  (List.ofFn (fun group : Fin 17 =>
    List.ofFn (fun byte : Fin 16 => (group, byte)))).flatten

theorem edit_positions_length : editPositions.length = 272 := by
  decide

theorem edit_positions_complete (group : Fin 17) (byte : Fin 16) :
    (group, byte) ∈ editPositions := by
  unfold editPositions
  apply List.mem_flatten.mpr
  refine ⟨List.ofFn (fun item : Fin 16 => (group, item)), ?_, ?_⟩
  · exact List.mem_ofFn.mpr ⟨group, rfl⟩
  · exact List.mem_ofFn.mpr ⟨byte, rfl⟩

def sourceEditBytes (edits : Fin 17 → Fin 16 → UInt8)
    (bytes : List UInt8) : List UInt8 :=
  editPositions.foldl (writeByte edits) bytes

theorem prefix_edit_length (edits : Fin 17 → Fin 16 → UInt8)
    (steps : List (Fin 17 × Fin 16)) (bytes : List UInt8) :
    (steps.foldl (writeByte edits) bytes).length = bytes.length := by
  induction steps generalizing bytes with
  | nil => rfl
  | cons position rest ih =>
      change (rest.foldl (writeByte edits) (writeByte edits bytes position)).length =
        bytes.length
      rw [ih]
      exact xor_at_length bytes _ _

theorem source_edit_length (edits : Fin 17 → Fin 16 → UInt8)
    (bytes : List UInt8) :
    (sourceEditBytes edits bytes).length = bytes.length := by
  exact prefix_edit_length edits editPositions bytes

theorem source_edit_prefix_indices_valid
    (edits : Fin 17 → Fin 16 → UInt8)
    (bytes : List UInt8) (size : bytes.length = 16 * messageBlocks)
    (steps : List (Fin 17 × Fin 16))
    (group : Fin 17) (byte : Fin 16) :
    sourceByteIndex group byte <
      (steps.foldl (writeByte edits) bytes).length := by
  rw [prefix_edit_length, size]
  exact source_byte_index_valid group byte

theorem extended_short_length (short : List UInt8)
    (size : short.length = 16 * messageBlocks - 8) :
    (short ++ List.replicate 8 0).length = 16 * messageBlocks := by
  have positive : 8 ≤ 16 * messageBlocks := by decide
  simp only [List.length_append, List.length_replicate]
  omega

/-- The affine edit begins after appending eight zero bytes; the fallback
edit begins from the full public packet. Both source-shaped byte loops keep
the required full ciphertext length on every accepted branch. -/
theorem edited_challenge_packet_bit_units_cap
    (encode : List UInt8 → GF128Bit.Word) (key : GF128Bit.Word)
    (short fullBaseline : List UInt8)
    (affineEdits fallbackEdits : Fin 17 → Fin 16 → UInt8)
    (affineAccepted : Bool)
    (shortSize : short.length = 16 * messageBlocks - 8)
    (baselineSize : fullBaseline.length = 16 * messageBlocks) :
    challengeManualAesBitUnits +
        packetGhashUnits key (packetCalls encode short
          (challengeFullCalls fullBaseline
            (sourceEditBytes affineEdits (short ++ List.replicate 8 0))
            (sourceEditBytes fallbackEdits fullBaseline) affineAccepted)) +
        challengePacketAuxBitUnits ≤ 1748000000000 := by
  apply challenge_packet_bit_units_cap encode key short fullBaseline
    (sourceEditBytes affineEdits (short ++ List.replicate 8 0))
    (sourceEditBytes fallbackEdits fullBaseline) affineAccepted shortSize
    baselineSize
  · rw [source_edit_length]
    exact extended_short_length short shortSize
  · rw [source_edit_length]
    exact baselineSize

end Cryptopals.GCM65ByteEditLength65
