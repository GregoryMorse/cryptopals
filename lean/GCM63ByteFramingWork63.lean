import ByteBlock128
import GF128HostConversionWork63
import GHashFraming

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! Exact charged byte packing followed by the manual 128-bit host
conversion of the AAD, ciphertext and length blocks. -/
namespace Cryptopals.GCM63ByteFramingWork63

open ByteBlock128 GF128HostConversionWork63
open GCM63FramedPolynomial

abbrev Byte := ByteBlock128.Byte
abbrev Word := GF128Bit.Word

def framedWithSteps (aad ciphertext : List Byte) :
    List Word × Nat :=
  let aadPacked := blocksWithSteps aad
  let ciphertextPacked := blocksWithSteps ciphertext
  let framed := csharpFramedWithSteps aadPacked.1 ciphertextPacked.1
    aad.length ciphertext.length
  (framed.1, aadPacked.2 + ciphertextPacked.2 + framed.2 + 1)

theorem framed_result (aad ciphertext : List Byte) :
    (framedWithSteps aad ciphertext).1 =
      pythonFramed (blocks aad) (blocks ciphertext)
        aad.length ciphertext.length := by
  unfold framedWithSteps
  dsimp only
  rw [blocks_with_steps_result, blocks_with_steps_result,
    framed_with_steps_python_result]

theorem framed_charge (aad ciphertext : List Byte) :
    (framedWithSteps aad ciphertext).2 =
      161 * ((aad.length + 15) / 16 +
        (ciphertext.length + 15) / 16) + 145 := by
  unfold framedWithSteps
  dsimp only
  rw [blocks_with_steps_result, blocks_with_steps_result,
    blocks_with_steps_count, blocks_with_steps_count,
    csharp_framed_with_steps_cost,
    ByteBlock128.block_count, ByteBlock128.block_count]
  omega

theorem chosen_framed_charge (aad ciphertext : List Byte)
    (aadLength : aad.length = 9)
    (ciphertextLength : ciphertext.length = 48) :
    (framedWithSteps aad ciphertext).2 = 789 := by
  rw [framed_charge, aadLength, ciphertextLength]

theorem chosen_two_framed_charge
    (aad left right : List Byte)
    (aadLength : aad.length = 9)
    (leftLength : left.length = 48)
    (rightLength : right.length = 48) :
    (framedWithSteps aad left).2 +
      (framedWithSteps aad right).2 = 1578 := by
  rw [chosen_framed_charge aad left aadLength leftLength,
    chosen_framed_charge aad right aadLength rightLength]

theorem chosen_length_word :
    GHashFraming.encodeLengthBlock 9 48 =
      some (GCMLengthExtension.lengthWord 9 48) := by
  decide +kernel

end Cryptopals.GCM63ByteFramingWork63