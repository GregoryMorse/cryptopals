import GCM65ByteCodec65
import GCM65ByteEncoding

set_option autoImplicit false

/-! The literal UInt8 encoders used by the two hosts agree with packing the
same sixteen bytes as a network-order word and reversing its field bits. -/
namespace Cryptopals.GCM65ByteSourceCodec65

open ByteBlock128 GCM64ByteArrayXor64 GCM65ByteCodec65 GCMLengthExtension

theorem python_source_block_field (source : Fin 16 → UInt8) :
    pythonBlockToField (List.ofFn source) =
      GF128Bit.blockToField
        (pack16 (fun index => byteWord (source index))) := by
  have literal : pythonBlockToField (List.ofFn source) =
      reverseEncodedBlock (List.ofFn (fun index => byteWord (source index))) := by
    rfl
  rw [literal]
  exact reverse_encoder_eq_packed_field (fun index => byteWord (source index))

theorem csharp_source_block_field (source : Fin 16 → UInt8) :
    csharpBlockToField (List.ofFn source) =
      GF128Bit.blockToField
        (pack16 (fun index => byteWord (source index))) := by
  rw [source_byte_encoders_agree]
  exact python_source_block_field source

end Cryptopals.GCM65ByteSourceCodec65
