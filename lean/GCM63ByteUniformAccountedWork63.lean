import GCM63ByteRootValidationJoin63
import GCM63ByteAdmission63
import PolynomialCheckedRouteUniformBitWork63

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! Lift the thirteen-term checked polynomial bit account through raw-byte
framing and the accepted root-remainder checks. This is still an accounted
source-operation model, not an operational Python/C# equivalence theorem. -/
namespace Cryptopals.GCM63ByteUniformAccountedWork63

open GF128WordPolynomial
open GCM63ByteHostRoute63 GCM63ByteRootValidationJoin63
open PolynomialCheckedRouteUniformBitWork63
open PolynomialRootValidationBitWork63
open PolynomialWordRootReadout63

abbrev Byte := ByteBlock128.Byte
abbrev Word := GF128Bit.Word

noncomputable def byteUniformCharge
    (aad left right : List Byte) (leftTag rightTag : Word)
    (nonempty : trimWords
      (byteCoefficientsWithWork aad left right leftTag rightTag).1 ≠ []) : Nat :=
  let coefficients := (byteCoefficientsWithWork aad left right leftTag rightTag).1
  let roots := (rootsOfResultWord
    (PolynomialFinalSort63.factorNonzero coefficients nonempty)).map Prod.fst
  1024 * (byteCoefficientsWithWork aad left right leftTag rightTag).2 +
    fullAccountedBitCharge coefficients nonempty +
    validationBitCharge coefficients roots +
    validationCellBitCharge coefficients roots +
    128 * roots.length

theorem chosen_byte_uniform_result_and_cap
    (aad left right : List Byte) (leftTag rightTag : Word)
    (aadWord left1 left2 left3 right1 right2 right3 : Word)
    (aadLength : aad.length = 9)
    (leftLength : left.length = 48)
    (rightLength : right.length = 48)
    (aadBlocks : ByteBlock128.blocks aad = [aadWord])
    (leftBlocks : ByteBlock128.blocks left = [left1, left2, left3])
    (rightBlocks : ByteBlock128.blocks right = [right1, right2, right3])
    (different : left1 ≠ right1) :
    ∃ (nonempty : trimWords
        (byteCoefficientsWithWork aad left right leftTag rightTag).1 ≠ []),
      (hostFromBytesWithValidationWork
        aad left right leftTag rightTag nonempty).1 =
          computedHostBlocks
            (byteCoefficientsWithWork aad left right leftTag rightTag).1 ∧
      byteUniformCharge aad left right leftTag rightTag nonempty <=
        2544559966253199 := by
  let tag := GF128Bit.blockToField leftTag ^^^
    GF128Bit.blockToField rightTag
  let coefficients := GCMNonceReuse.authenticationPolynomialWords
    (GCM63FramedPolynomial.pythonFramed [aadWord]
      [left1, left2, left3] 9 48)
    (GCM63FramedPolynomial.csharpFramed [aadWord]
      [right1, right2, right3] 9 48) tag
  have coefficientsEq :
      (byteCoefficientsWithWork aad left right leftTag rightTag).1 =
        coefficients := by
    rw [byte_coefficients_result, aadBlocks, leftBlocks,
      rightBlocks, aadLength, leftLength, rightLength]
    exact congrArg
      (fun framed => GCMNonceReuse.authenticationPolynomialWords
        (GCM63FramedPolynomial.pythonFramed [aadWord]
          [left1, left2, left3] 9 48) framed tag)
      (GCM63FramedPolynomial.host_field_words_agree
        [aadWord] [right1, right2, right3] 9 48)
  have nonempty : trimWords
      (byteCoefficientsWithWork aad left right leftTag rightTag).1 ≠ [] := by
    rw [coefficientsEq]
    exact GCM63FieldDegreeCap.equal_frame_three_block_nonempty
      aadWord left1 left2 left3 right1 right2 right3 tag 9 48 different
  have width : (byteCoefficientsWithWork
      aad left right leftTag rightTag).1.length <= 6 := by
    rw [coefficientsEq]
    dsimp only [coefficients]
    rw [GCM63FieldDegreeCap.equal_frame_three_block_coefficients]
    simp
  have degree : (denote (byteCoefficientsWithWork
      aad left right leftTag rightTag).1).natDegree <= 4 := by
    rw [coefficientsEq]
    exact GCM63FieldDegreeCap.equal_frame_three_block_degree_le_four
      aadWord left1 left2 left3 right1 right2 right3 tag 9 48
  have full := full_accounted_bit_charge_le
    (byteCoefficientsWithWork aad left right leftTag rightTag).1
    nonempty degree
  have fullCap := full_bit_cap_le_four _ degree
  have fullNumeric : fullAccountedBitCharge
      (byteCoefficientsWithWork aad left right leftTag rightTag).1
      nonempty <= 2544558742900363 := by
    have lengthSix : (byteCoefficientsWithWork
        aad left right leftTag rightTag).1.length = 6 := by
      rw [coefficientsEq]
      dsimp only [coefficients]
      rw [GCM63FieldDegreeCap.equal_frame_three_block_coefficients]
      simp
    rw [lengthSix] at full
    exact (full.trans fullCap).trans_eq
      full_accounted_bit_cap_six_four_value
  have bytes := chosen_byte_coefficients_charge aad left right
    leftTag rightTag aadLength leftLength rightLength
  have validation := admitted_validation_bit_cap
    (byteCoefficientsWithWork aad left right leftTag rightTag).1
    nonempty width degree
  have cells := admitted_validation_cell_bit_cap
    (byteCoefficientsWithWork aad left right leftTag rightTag).1
    nonempty width degree
  have roots := accepted_roots_count_le_degree
    (byteCoefficientsWithWork aad left right leftTag rightTag).1 nonempty
  simp only [List.length_map] at roots
  refine ⟨nonempty, ?_, ?_⟩
  · exact (byte_host_result aad left right leftTag rightTag nonempty).trans
      (host_from_bytes_result aad left right leftTag rightTag nonempty)
  · unfold byteUniformCharge
    dsimp only
    rw [bytes]
    simp only [List.length_map]
    omega

private theorem one_shape {α : Type} (xs : List α)
    (length : xs.length = 1) : ∃ a, xs = [a] := by
  cases xs with
  | nil => simp at length
  | cons a rest =>
      cases rest with
      | nil => exact ⟨a, rfl⟩
      | cons b tail => simp at length

private theorem three_shape {α : Type} (xs : List α)
    (length : xs.length = 3) : ∃ a b c, xs = [a, b, c] := by
  cases xs with
  | nil => simp at length
  | cons a rest =>
      cases rest with
      | nil => simp at length
      | cons b rest =>
          cases rest with
          | nil => simp at length
          | cons c rest =>
              cases rest with
              | nil => exact ⟨a, b, c, rfl⟩
              | cons d tail => simp at length

theorem chosen_byte_uniform_cap_from_first_byte
    (aad left right : List Byte) (leftTag rightTag : Word)
    (aadLength : aad.length = 9)
    (leftLength : left.length = 48)
    (rightLength : right.length = 48)
    (different : left[0]'(by omega) ≠ right[0]'(by omega)) :
    ∃ (nonempty : trimWords
        (byteCoefficientsWithWork aad left right leftTag rightTag).1 ≠ []),
      (hostFromBytesWithValidationWork
        aad left right leftTag rightTag nonempty).1 =
          computedHostBlocks
            (byteCoefficientsWithWork aad left right leftTag rightTag).1 ∧
      byteUniformCharge aad left right leftTag rightTag nonempty <=
        2544559966253199 := by
  have aadCount : (ByteBlock128.blocks aad).length = 1 := by
    rw [ByteBlock128.block_count, aadLength]
  have leftCount : (ByteBlock128.blocks left).length = 3 := by
    rw [ByteBlock128.block_count, leftLength]
  have rightCount : (ByteBlock128.blocks right).length = 3 := by
    rw [ByteBlock128.block_count, rightLength]
  obtain ⟨aadWord, aadBlocks⟩ := one_shape _ aadCount
  obtain ⟨left1, left2, left3, leftBlocks⟩ :=
    three_shape _ leftCount
  obtain ⟨right1, right2, right3, rightBlocks⟩ :=
    three_shape _ rightCount
  have firstDifferent : left1 ≠ right1 :=
    GCM63ByteAdmission63.first_packed_word_ne
      left right left1 right1 [left2, left3] [right2, right3]
      (by omega) (by omega) leftBlocks rightBlocks different
  exact chosen_byte_uniform_result_and_cap aad left right leftTag rightTag
    aadWord left1 left2 left3 right1 right2 right3
    aadLength leftLength rightLength aadBlocks leftBlocks rightBlocks
    firstDifferent

theorem chosen_byte_uniform_cap_from_common_stream
    (aad left right : List Byte) (leftTag rightTag : Word)
    (stream : Byte)
    (aadLength : aad.length = 9)
    (leftLength : left.length = 48)
    (rightLength : right.length = 48)
    (leftFirst : left[0]'(by omega) = (84 : Byte) ^^^ stream)
    (rightFirst : right[0]'(by omega) = (65 : Byte) ^^^ stream) :
    ∃ (nonempty : trimWords
        (byteCoefficientsWithWork aad left right leftTag rightTag).1 ≠ []),
      (hostFromBytesWithValidationWork
        aad left right leftTag rightTag nonempty).1 =
          computedHostBlocks
            (byteCoefficientsWithWork aad left right leftTag rightTag).1 ∧
      byteUniformCharge aad left right leftTag rightTag nonempty <=
        2544559966253199 := by
  apply chosen_byte_uniform_cap_from_first_byte aad left right
    leftTag rightTag aadLength leftLength rightLength
  rw [leftFirst, rightFirst]
  exact GCM63ByteAdmission63.chosen_first_cipher_byte_ne stream

end Cryptopals.GCM63ByteUniformAccountedWork63
