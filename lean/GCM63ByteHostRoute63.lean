import GCM63PolynomialConstructionWork63
import PolynomialCheckedHostReadoutTrace63

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! Feed two raw byte transcripts through the charged manual packer,
framing conversion, tag conversion, polynomial builder and checked host
candidate readout. -/
namespace Cryptopals.GCM63ByteHostRoute63

open GCM63ByteFramingWork63
open GCM63PolynomialConstructionWork63
open PolynomialCheckedHostReadoutTrace63
open GF128HostConversionWork63
open GF128WordPolynomial

abbrev Byte := ByteBlock128.Byte
abbrev Word := GF128Bit.Word

def byteCoefficientsWithWork
    (aad left right : List Byte) (leftTag rightTag : Word) :
    List Word × Nat :=
  let leftFrame := framedWithSteps aad left
  let rightFrame := framedWithSteps aad right
  let leftConverted := reverseBlockWithSteps leftTag
  let rightConverted := reverseBlockWithSteps rightTag
  let coefficients := authenticationPolynomialWithWork
    leftFrame.1 rightFrame.1
    (leftConverted.1 ^^^ rightConverted.1)
  (coefficients.1,
    leftFrame.2 + rightFrame.2 +
    leftConverted.2 + rightConverted.2 + coefficients.2)

theorem byte_coefficients_result
    (aad left right : List Byte) (leftTag rightTag : Word) :
    (byteCoefficientsWithWork aad left right leftTag rightTag).1 =
      GCMNonceReuse.authenticationPolynomialWords
        (GCM63FramedPolynomial.pythonFramed
          (ByteBlock128.blocks aad) (ByteBlock128.blocks left)
          aad.length left.length)
        (GCM63FramedPolynomial.pythonFramed
          (ByteBlock128.blocks aad) (ByteBlock128.blocks right)
          aad.length right.length)
        (GF128Bit.blockToField leftTag ^^^
          GF128Bit.blockToField rightTag) := by
  unfold byteCoefficientsWithWork
  dsimp only
  rw [authentication_polynomial_result,
    framed_result, framed_result,
    reverse_block_with_steps_result, reverse_block_with_steps_result,
    GF128Bytes.reverseByCSharpByteLoop_eq_blockToField,
    GF128Bytes.reverseByCSharpByteLoop_eq_blockToField]

theorem chosen_byte_coefficients_charge
    (aad left right : List Byte) (leftTag rightTag : Word)
    (aadLength : aad.length = 9)
    (leftLength : left.length = 48)
    (rightLength : right.length = 48) :
    (byteCoefficientsWithWork aad left right leftTag rightTag).2 =
      2645 := by
  have leftFrameLength : (framedWithSteps aad left).1.length = 5 := by
    rw [framed_result]
    simp [GCM63FramedPolynomial.pythonFramed,
      GCM63FramedPolynomial.rawFramed, ByteBlock128.block_count,
      aadLength, leftLength]
  have rightFrameLength : (framedWithSteps aad right).1.length = 5 := by
    rw [framed_result]
    simp [GCM63FramedPolynomial.pythonFramed,
      GCM63FramedPolynomial.rawFramed, ByteBlock128.block_count,
      aadLength, rightLength]
  unfold byteCoefficientsWithWork
  dsimp only
  rw [chosen_framed_charge aad left aadLength leftLength,
    chosen_framed_charge aad right aadLength rightLength,
    reverse_block_with_steps_cost, reverse_block_with_steps_cost,
    chosen_authentication_polynomial_charge _ _ _
      leftFrameLength rightFrameLength]

def hostFromBytesWithWork
    (aad left right : List Byte) (leftTag rightTag : Word)
    (nonempty : trimWords
      (byteCoefficientsWithWork aad left right leftTag rightTag).1 ≠ []) :
    Option (List Word) × Nat :=
  let coefficients := byteCoefficientsWithWork
    aad left right leftTag rightTag
  let host := hostBlocksWithWork coefficients.1 nonempty
  (host.1, coefficients.2 + host.2)

theorem host_from_bytes_result
    (aad left right : List Byte) (leftTag rightTag : Word)
    (nonempty : trimWords
      (byteCoefficientsWithWork aad left right leftTag rightTag).1 ≠ []) :
    (hostFromBytesWithWork aad left right leftTag rightTag nonempty).1 =
      PolynomialWordRootReadout63.computedHostBlocks
        (byteCoefficientsWithWork aad left right leftTag rightTag).1 := by
  exact host_blocks_result _ _

theorem chosen_host_from_bytes_charge
    (aad left right : List Byte) (leftTag rightTag : Word)
    (aadLength : aad.length = 9)
    (leftLength : left.length = 48)
    (rightLength : right.length = 48)
    (nonempty : trimWords
      (byteCoefficientsWithWork aad left right leftTag rightTag).1 ≠ []) :
    (hostFromBytesWithWork aad left right leftTag rightTag nonempty).2 =
      2645 +
        (hostBlocksWithWork
          (byteCoefficientsWithWork aad left right leftTag rightTag).1
          nonempty).2 := by
  change (byteCoefficientsWithWork aad left right leftTag rightTag).2 +
    (hostBlocksWithWork
      (byteCoefficientsWithWork aad left right leftTag rightTag).1
      nonempty).2 = _
  rw [chosen_byte_coefficients_charge _ _ _ _ _ aadLength
    leftLength rightLength]

theorem host_from_bytes_public_result
    (aad left right : List Byte) (leftTag rightTag : Word)
    (nonempty : trimWords
      (byteCoefficientsWithWork aad left right leftTag rightTag).1 ≠ []) :
    (hostFromBytesWithWork aad left right leftTag rightTag nonempty).1 =
      PolynomialWordRootReadout63.computedHostBlocks
        (GCMNonceReuse.authenticationPolynomialWords
          (GCM63FramedPolynomial.pythonFramed
            (ByteBlock128.blocks aad) (ByteBlock128.blocks left)
            aad.length left.length)
          (GCM63FramedPolynomial.pythonFramed
            (ByteBlock128.blocks aad) (ByteBlock128.blocks right)
            aad.length right.length)
          (GF128Bit.blockToField leftTag ^^^
            GF128Bit.blockToField rightTag)) := by
  rw [host_from_bytes_result, byte_coefficients_result]

theorem chosen_byte_host_cap
    (aad left right : List Byte) (leftTag rightTag : Word)
    (aadWord left₁ left₂ left₃ right₁ right₂ right₃ : Word)
    (aadLength : aad.length = 9)
    (leftLength : left.length = 48)
    (rightLength : right.length = 48)
    (aadBlocks : ByteBlock128.blocks aad = [aadWord])
    (leftBlocks : ByteBlock128.blocks left = [left₁, left₂, left₃])
    (rightBlocks : ByteBlock128.blocks right = [right₁, right₂, right₃])
    (different : left₁ ≠ right₁) :
    ∃ (nonempty : trimWords
        (byteCoefficientsWithWork aad left right leftTag rightTag).1 ≠ []),
      (hostFromBytesWithWork aad left right leftTag rightTag nonempty).1 =
        PolynomialWordRootReadout63.computedHostBlocks
          (byteCoefficientsWithWork aad left right leftTag rightTag).1 ∧
      (hostFromBytesWithWork aad left right leftTag rightTag nonempty).2 ≤
        2544555801310450 := by
  let tag := GF128Bit.blockToField leftTag ^^^
    GF128Bit.blockToField rightTag
  let coefficients := GCMNonceReuse.authenticationPolynomialWords
    (GCM63FramedPolynomial.pythonFramed [aadWord]
      [left₁, left₂, left₃] 9 48)
    (GCM63FramedPolynomial.csharpFramed [aadWord]
      [right₁, right₂, right₃] 9 48) tag
  have coefficientsEq :
      (byteCoefficientsWithWork aad left right leftTag rightTag).1 =
        coefficients := by
    rw [byte_coefficients_result, aadBlocks, leftBlocks,
      rightBlocks, aadLength, leftLength, rightLength]
    exact congrArg
      (fun framed => GCMNonceReuse.authenticationPolynomialWords
        (GCM63FramedPolynomial.pythonFramed [aadWord]
          [left₁, left₂, left₃] 9 48) framed tag)
      (GCM63FramedPolynomial.host_field_words_agree
        [aadWord] [right₁, right₂, right₃] 9 48)
  obtain ⟨sourceNonempty, _, sourceCap⟩ :=
    PolynomialCheckedRouteTerminalWork63.chosen_checked_route_terminal
      aadWord left₁ left₂ left₃ right₁ right₂ right₃ tag
      9 48 different
  have nonempty : trimWords
      (byteCoefficientsWithWork aad left right leftTag rightTag).1 ≠ [] := by
    rw [coefficientsEq]
    exact sourceNonempty
  refine ⟨nonempty, host_from_bytes_result _ _ _ _ _ _, ?_⟩
  have byteCost := chosen_host_from_bytes_charge
    aad left right leftTag rightTag aadLength leftLength rightLength
      nonempty
  have hostCost := host_blocks_charge_le_terminal
    (byteCoefficientsWithWork aad left right leftTag rightTag).1
      nonempty
  have cap : PolynomialCheckedRouteTerminalWork63.terminalExtendedCharge
      (byteCoefficientsWithWork aad left right leftTag rightTag).1
      nonempty ≤ 2544555801307804 := by
    simpa only [coefficientsEq,
      PolynomialCheckedRouteTerminalWork63.terminal_extended_cap_six_four_value]
      using sourceCap
  rw [byteCost]
  omega
end Cryptopals.GCM63ByteHostRoute63