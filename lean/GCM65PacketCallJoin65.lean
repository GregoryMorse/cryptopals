import GCM65AESPacketWork65
import GCM65BaselineDecomposition65

set_option autoImplicit false

namespace Cryptopals.GCM65PacketCallJoin65

open Cryptopals.GCM65AESPacketWork65
open Cryptopals.GCM65PacketWork65
open Cryptopals.GCM65BaselineDecomposition65
open Cryptopals.GCMLengthExtension
open Cryptopals.TruncatedGCM

/-- The source chunk loop consumes one aligned block per unit of fuel. -/
theorem full_chunks_count (count : Nat) (bytes : List UInt8)
    (size : bytes.length = 16 * count) :
    (paddedChunks16 count bytes).length = count := by
  induction count generalizing bytes with
  | zero => simp [paddedChunks16]
  | succ count ih =>
      cases bytes with
      | nil => simp at size
      | cons byte tail =>
          have rest : (List.drop 16 (byte :: tail)).length = 16 * count := by
            simp only [List.length_drop, List.length_cons]
            simp only [List.length_cons] at size
            omega
          simp only [paddedChunks16, List.length_cons]
          rw [ih _ rest]

def shortPacket (encode : List UInt8 → GF128Bit.Word)
    (ciphertext : List UInt8) : List GF128Bit.Word :=
  (paddedChunks16 messageBlocks ciphertext ++ [officialOldLengthBytes]).map encode

def fullPacket (encode : List UInt8 → GF128Bit.Word)
    (ciphertext : List UInt8) : List GF128Bit.Word :=
  (paddedChunks16 messageBlocks ciphertext ++ [officialNewLengthBytes]).map encode

theorem short_packet_length (encode : List UInt8 → GF128Bit.Word)
    (ciphertext : List UInt8)
    (size : ciphertext.length = 16 * messageBlocks - 8) :
    (shortPacket encode ciphertext).length = 131073 := by
  obtain ⟨full, half, count, halfLength, fullLength, input, old, new⟩ :=
    source_baseline_chunks ciphertext size
  simp only [shortPacket, List.length_map, List.length_append,
    List.length_singleton, old]
  have numeric : messageBlocks = 131072 := by decide
  omega

theorem full_packet_length (encode : List UInt8 → GF128Bit.Word)
    (ciphertext : List UInt8)
    (size : ciphertext.length = 16 * messageBlocks) :
    (fullPacket encode ciphertext).length = 131073 := by
  simp only [fullPacket, List.length_map, List.length_append,
    List.length_singleton]
  rw [full_chunks_count messageBlocks ciphertext size]
  decide

/-- One short baseline creation and up to six full-packet GHASH calls.
The list may be shorter when a host Boolean conjunction stops early. -/
def packetCalls (encode : List UInt8 → GF128Bit.Word)
    (short : List UInt8) (fulls : List (List UInt8)) :
    List (List GF128Bit.Word) :=
  shortPacket encode short :: fulls.map (fullPacket encode)

theorem packet_calls_length (encode : List UInt8 → GF128Bit.Word)
    (short : List UInt8) (fulls : List (List UInt8))
    (atMostSix : fulls.length ≤ 6) :
    (packetCalls encode short fulls).length ≤ 7 := by
  simp [packetCalls]
  omega

theorem packet_calls_block_bound (encode : List UInt8 → GF128Bit.Word)
    (short : List UInt8) (fulls : List (List UInt8))
    (shortSize : short.length = 16 * messageBlocks - 8)
    (fullSize : ∀ bytes ∈ fulls, bytes.length = 16 * messageBlocks) :
    ∀ blocks ∈ packetCalls encode short fulls, blocks.length ≤ 131073 := by
  intro blocks member
  rcases List.mem_cons.mp member with first | rest
  · subst blocks
    exact le_of_eq (short_packet_length encode short shortSize)
  · rcases List.mem_map.mp rest with ⟨bytes, inFulls, rfl⟩
    exact le_of_eq (full_packet_length encode bytes (fullSize bytes inFulls))

/-- The two source byte encoders share the same packet-shape cost theorem.
Only the host call-tree correspondence and unrelated recovery work remain. -/
theorem source_packet_bit_units_cap (encode : List UInt8 → GF128Bit.Word)
    (key : GF128Bit.Word) (short : List UInt8)
    (fulls : List (List UInt8))
    (shortSize : short.length = 16 * messageBlocks - 8)
    (atMostSix : fulls.length ≤ 6)
    (fullSize : ∀ bytes ∈ fulls, bytes.length = 16 * messageBlocks) :
    challengeManualAesBitUnits +
        packetGhashUnits key (packetCalls encode short fulls) +
        challengePacketAuxBitUnits ≤ 1748000000000 := by
  exact source_shape_packet_bit_units_cap key _
    (packet_calls_length encode short fulls atMostSix)
    (packet_calls_block_bound encode short fulls shortSize fullSize)

/-- Full-packet call positions in the source: public baseline creation,
baseline admission, affine admission, fallback admission, independent affine
audit, and final selected-packet audit. Short-circuiting may omit a suffix. -/
def challengeFullCalls (fullBaseline affine forged : List UInt8)
    (affineAccepted : Bool) : List (List UInt8) :=
  [fullBaseline, fullBaseline, affine, forged, affine,
    if affineAccepted then affine else forged]

theorem challenge_full_calls_length (fullBaseline affine forged : List UInt8)
    (affineAccepted : Bool) :
    (challengeFullCalls fullBaseline affine forged affineAccepted).length = 6 := by
  cases affineAccepted <;> simp [challengeFullCalls]

theorem challenge_full_calls_size (fullBaseline affine forged : List UInt8)
    (affineAccepted : Bool)
    (baselineSize : fullBaseline.length = 16 * messageBlocks)
    (affineSize : affine.length = 16 * messageBlocks)
    (forgedSize : forged.length = 16 * messageBlocks) :
    ∀ bytes ∈ challengeFullCalls fullBaseline affine forged affineAccepted,
      bytes.length = 16 * messageBlocks := by
  cases affineAccepted <;> simp [challengeFullCalls, baselineSize,
    affineSize, forgedSize]

theorem challenge_packet_bit_units_cap (encode : List UInt8 → GF128Bit.Word)
    (key : GF128Bit.Word) (short fullBaseline affine forged : List UInt8)
    (affineAccepted : Bool)
    (shortSize : short.length = 16 * messageBlocks - 8)
    (baselineSize : fullBaseline.length = 16 * messageBlocks)
    (affineSize : affine.length = 16 * messageBlocks)
    (forgedSize : forged.length = 16 * messageBlocks) :
    challengeManualAesBitUnits +
        packetGhashUnits key (packetCalls encode short
          (challengeFullCalls fullBaseline affine forged affineAccepted)) +
        challengePacketAuxBitUnits ≤ 1748000000000 := by
  exact source_packet_bit_units_cap encode key short _ shortSize
    (le_of_eq (challenge_full_calls_length fullBaseline affine forged affineAccepted))
    (challenge_full_calls_size fullBaseline affine forged affineAccepted
      baselineSize affineSize forgedSize)

end Cryptopals.GCM65PacketCallJoin65
