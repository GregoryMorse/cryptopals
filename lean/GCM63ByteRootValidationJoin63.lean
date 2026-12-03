import GCM63ByteHostRoute63
import PolynomialCheckedRootValidationTrace63

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! Compose the source-shaped root remainder check with the actual raw-byte
host entry, preserving its accepted candidate blocks and adding the repeated
division charge to the already checked six-coefficient route. -/
namespace Cryptopals.GCM63ByteRootValidationJoin63

open GF128WordPolynomial
open GCM63ByteHostRoute63
open PolynomialCheckedRootValidationTrace63
open PolynomialRootValidationBitWork63
open PolynomialWordRootReadout63

abbrev Byte := ByteBlock128.Byte
abbrev Word := GF128Bit.Word

def hostFromBytesWithValidationWork
    (aad left right : List Byte) (leftTag rightTag : Word)
    (nonempty : trimWords
      (byteCoefficientsWithWork aad left right leftTag rightTag).1 ≠ []) :
    Option (List Word) × Nat :=
  let coefficients := byteCoefficientsWithWork
    aad left right leftTag rightTag
  let host := hostWithRootValidationWork coefficients.1 nonempty
  (host.1, coefficients.2 + host.2)

theorem byte_host_result (aad left right : List Byte)
    (leftTag rightTag : Word)
    (nonempty : trimWords
      (byteCoefficientsWithWork aad left right leftTag rightTag).1 ≠ []) :
    (hostFromBytesWithValidationWork
      aad left right leftTag rightTag nonempty).1 =
      (hostFromBytesWithWork aad left right leftTag rightTag nonempty).1 := by
  unfold hostFromBytesWithValidationWork
  dsimp only
  rw [admitted_host_result]
  exact (host_from_bytes_result aad left right leftTag rightTag nonempty).symm

theorem byte_host_charge (aad left right : List Byte)
    (leftTag rightTag : Word)
    (nonempty : trimWords
      (byteCoefficientsWithWork aad left right leftTag rightTag).1 ≠ []) :
    (hostFromBytesWithValidationWork
      aad left right leftTag rightTag nonempty).2 =
      (hostFromBytesWithWork aad left right leftTag rightTag nonempty).2 +
      validationBitCharge
        (byteCoefficientsWithWork aad left right leftTag rightTag).1
        ((rootsOfResultWord (PolynomialFinalSort63.factorNonzero
          (byteCoefficientsWithWork aad left right leftTag rightTag).1
          nonempty)).map Prod.fst) +
      validationCellBitCharge
        (byteCoefficientsWithWork aad left right leftTag rightTag).1
        ((rootsOfResultWord (PolynomialFinalSort63.factorNonzero
          (byteCoefficientsWithWork aad left right leftTag rightTag).1
          nonempty)).map Prod.fst) +
      128 * (rootsOfResultWord (PolynomialFinalSort63.factorNonzero
        (byteCoefficientsWithWork aad left right leftTag rightTag).1
        nonempty)).length := by
  unfold hostFromBytesWithValidationWork hostFromBytesWithWork
  dsimp only
  rw [admitted_host_charge]
  omega

theorem chosen_byte_host_with_validation_cap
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
      (hostFromBytesWithValidationWork
        aad left right leftTag rightTag nonempty).1 =
          PolynomialWordRootReadout63.computedHostBlocks
            (byteCoefficientsWithWork aad left right leftTag rightTag).1 ∧
      (hostFromBytesWithValidationWork
        aad left right leftTag rightTag nonempty).2 ≤
          2544557021954806 := by
  obtain ⟨nonempty, oldResult, oldCap⟩ :=
    chosen_byte_host_cap aad left right leftTag rightTag
      aadWord left₁ left₂ left₃ right₁ right₂ right₃
      aadLength leftLength rightLength aadBlocks leftBlocks rightBlocks different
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
  have width : (byteCoefficientsWithWork
      aad left right leftTag rightTag).1.length ≤ 6 := by
    rw [coefficientsEq]
    dsimp only [coefficients]
    rw [GCM63FieldDegreeCap.equal_frame_three_block_coefficients]
    simp
  have degree : (denote (byteCoefficientsWithWork
      aad left right leftTag rightTag).1).natDegree ≤ 4 := by
    rw [coefficientsEq]
    exact GCM63FieldDegreeCap.equal_frame_three_block_degree_le_four
      aadWord left₁ left₂ left₃ right₁ right₂ right₃ tag 9 48
  refine ⟨nonempty, ?_, ?_⟩
  · exact (byte_host_result aad left right leftTag rightTag nonempty).trans
      oldResult
  · have validation := admitted_validation_bit_cap
      (byteCoefficientsWithWork aad left right leftTag rightTag).1
      nonempty width degree
    have cells := admitted_validation_cell_bit_cap
      (byteCoefficientsWithWork aad left right leftTag rightTag).1
      nonempty width degree
    have roots := accepted_roots_count_le_degree
      (byteCoefficientsWithWork aad left right leftTag rightTag).1 nonempty
    simp only [List.length_map] at roots
    rw [byte_host_charge]
    omega

end Cryptopals.GCM63ByteRootValidationJoin63