import GCM64ByteArrayXor64
import GF128Bytes

set_option autoImplicit false

/-! The network-order 16-byte packet representation is a two-sided inverse
of the packed 128-bit word representation. -/
namespace Cryptopals.GCM65ByteCodec65

open GCM64ByteArrayXor64 ByteBlock128

theorem bytes_of_pack16 (source : Fin 16 → Byte) :
    bytesOfWord (pack16 source) = source := by
  funext index
  apply BitVec.eq_of_getLsbD_eq
  intro bit
  by_cases inside : bit < 8
  · simp only [bytesOfWord, BitVec.getLsbD_setWidth,
      BitVec.getLsbD_ushiftRight]
    rw [pack16_bit source index.val bit index.isLt inside]
    simp [inside]
  · have beyond : 8 ≤ bit := by omega
    simp [BitVec.getLsbD_of_ge _ _ beyond]

private theorem reversed_word_bytes (value : Word) :
    (List.ofFn (bytesOfWord value)).reverse =
      (List.range 16).map (fun index => (value >>> (8 * index)).truncate 8) := by
  rfl

def reverseEncodedBlock (block : List Byte) : Word :=
  block.reverse.foldl (fun value byte =>
    (value <<< 8) ||| (byte.reverse).zeroExtend 128) 0

theorem reverse_encoder_of_packed_bytes (value : Word) :
    reverseEncodedBlock (List.ofFn (bytesOfWord value)) =
      GF128Bit.blockToField value := by
  calc
    reverseEncodedBlock (List.ofFn (bytesOfWord value)) =
        GF128Bytes.reverseByBytes value := by
      unfold reverseEncodedBlock
      rw [reversed_word_bytes, List.foldl_map]
      exact (GF128Bytes.reverseByBytes_eq_rangeFold value).symm
    _ = GF128Bit.blockToField value :=
      GF128Bytes.reverseByBytes_eq_blockToField value

theorem reverse_encoder_eq_packed_field (source : Fin 16 → Byte) :
    reverseEncodedBlock (List.ofFn source) =
      GF128Bit.blockToField (pack16 source) := by
  calc
    reverseEncodedBlock (List.ofFn source) =
        reverseEncodedBlock (List.ofFn (bytesOfWord (pack16 source))) :=
      congrArg (fun block => reverseEncodedBlock (List.ofFn block))
        (bytes_of_pack16 source).symm
    _ = GF128Bit.blockToField (pack16 source) :=
      reverse_encoder_of_packed_bytes (pack16 source)

end Cryptopals.GCM65ByteCodec65
