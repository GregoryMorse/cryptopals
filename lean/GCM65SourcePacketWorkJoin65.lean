import GCM65PacketWork65
import GCM65BaselineDecomposition65

set_option autoImplicit false

namespace Cryptopals.GCM65SourcePacketWorkJoin65

open Cryptopals.GCM65PacketWork65
open Cryptopals.GCM65BaselineDecomposition65
open Cryptopals.GCMLengthExtension
open Cryptopals.TruncatedGCM

theorem counted_ghash_eq_source (key state : GF128Bit.Word)
    (blocks : List GF128Bit.Word) :
    (ghashWithWork key state blocks).1 =
      GCMNonceReuse.ghashWordsAcc key state blocks := by
  rw [ghash_with_work_result]
  induction blocks generalizing state with
  | nil => rfl
  | cons block rest ih =>
      simp only [GCM65PacketWork65.ghashWords,
        GCMNonceReuse.ghashWordsAcc]
      exact ih (GF128Bit.multiply (state ^^^ block) key)

theorem counted_packet_ghash_eq_source (key : GF128Bit.Word)
    (blocks : List GF128Bit.Word) :
    (ghashWithWork key 0 blocks).1 = GCMNonceReuse.ghashWords key blocks := by
  exact counted_ghash_eq_source key 0 blocks

/-- The literal Python and C# byte-block lists from an admitted source
ciphertext each fit the checked 2^17-block GHASH cost. The existing source
decomposition supplies the block count without importing the much larger
packet-array alignment chain. -/
theorem source_packet_ghash_cost (ciphertext : List UInt8)
    (size : ciphertext.length = 16 * messageBlocks - 8)
    (key : GF128Bit.Word) :
    let packet := paddedChunks16 messageBlocks
      (ciphertext ++ List.replicate 8 0) ++ [officialNewLengthBytes]
    packet.length = messageBlocks + 1 ∧
      (ghashWithWork key 0 (packet.map pythonBlockToField)).2 ≤
        12935332224 ∧
      (ghashWithWork key 0 (packet.map csharpBlockToField)).2 ≤
        12935332224 := by
  obtain ⟨full, half, count, _halfLength, _fullLength, _input,
      _old, new⟩ := source_baseline_chunks ciphertext size
  let packet := paddedChunks16 messageBlocks
    (ciphertext ++ List.replicate 8 0) ++ [officialNewLengthBytes]
  have packetLength : packet.length = messageBlocks + 1 := by
    dsimp only [packet]
    rw [new]
    simp only [List.length_append, List.length_singleton]
    omega
  have numeric : messageBlocks + 1 = 131073 := by decide
  have pythonCount : (packet.map pythonBlockToField).length ≤ 131073 := by
    simp only [List.length_map, packetLength]
    omega
  have csharpCount : (packet.map csharpBlockToField).length ≤ 131073 := by
    simp only [List.length_map, packetLength]
    omega
  exact ⟨packetLength,
    full_packet_ghash_bit_units key 0 _ pythonCount,
    full_packet_ghash_bit_units key 0 _ csharpCount⟩

end Cryptopals.GCM65SourcePacketWorkJoin65
