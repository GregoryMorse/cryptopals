import GCM65PacketAffineJoin65
import GCM65ByteSourceCodec65
import GCM65BaselineDecomposition65
import GCM65BlockListVector65

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000

/-! Build packet-wide GHASH alignment from the literal 16-byte host blocks. -/
namespace Cryptopals.GCM65PacketSourceAlignment65

open Cryptopals.GCM65PacketAffineJoin65
open Cryptopals.GCM65ByteSourceCodec65
open Cryptopals.GCM65BaselineDecomposition65
open Cryptopals.GCM65BlockListVector65
open Cryptopals.GCMLengthExtension
open Cryptopals.GCM64ByteArrayFieldJoin64
open Cryptopals.GCM64ByteArrayXor64
open Cryptopals.ByteBlock128
open Cryptopals.TruncatedGCM
open Cryptopals.GF128Rabin

theorem vector_packet_alignment
    (source : Fin (messageBlocks + 1) → Fin 16 → UInt8) :
    let baseline : Fin (messageBlocks + 1) → Fin 16 → Byte :=
      fun block index => byteWord (source block index)
    packetFields baseline =
      (List.ofFn (fun block =>
        pythonBlockToField (List.ofFn (source block)))).map wordToField ∧
    packetFields baseline =
      (List.ofFn (fun block =>
        csharpBlockToField (List.ofFn (source block)))).map wordToField := by
  dsimp only
  have pythonCell (block : Fin (messageBlocks + 1)) :
      decodedField (fun index => byteWord (source block index)) =
        wordToField (pythonBlockToField (List.ofFn (source block))) := by
    rw [python_source_block_field]
    rfl
  have csharpCell (block : Fin (messageBlocks + 1)) :
      decodedField (fun index => byteWord (source block index)) =
        wordToField (csharpBlockToField (List.ofFn (source block))) := by
    rw [csharp_source_block_field]
    rfl
  constructor
  · change List.ofFn (fun block =>
        decodedField (fun index => byteWord (source block index))) =
        (List.ofFn (fun block =>
          pythonBlockToField (List.ofFn (source block)))).map wordToField
    rw [List.map_ofFn]
    exact congrArg List.ofFn (funext pythonCell)
  · change List.ofFn (fun block =>
        decodedField (fun index => byteWord (source block index))) =
        (List.ofFn (fun block =>
          csharpBlockToField (List.ofFn (source block)))).map wordToField
    rw [List.map_ofFn]
    exact congrArg List.ofFn (funext csharpCell)

end Cryptopals.GCM65PacketSourceAlignment65
