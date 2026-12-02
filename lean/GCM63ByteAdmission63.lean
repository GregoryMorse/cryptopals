import GCM63ByteHostRoute63

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! Derive the admitted three-block shape from raw byte lengths and a
single differing ciphertext byte, rather than assuming block lists. -/
namespace Cryptopals.GCM63ByteAdmission63

open GCM63ByteHostRoute63

private theorem one_shape {α : Type} (xs : List α)
    (length : xs.length = 1) : ∃ a, xs = [a] := by
  cases xs with
  | nil => simp at length
  | cons a rest =>
      cases rest with
      | nil => exact ⟨a, rfl⟩
      | cons b tail => simp at length

private theorem three_shape {α : Type} (xs : List α)
    (length : xs.length = 3) :
    ∃ a b c, xs = [a, b, c] := by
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

theorem first_packed_word_ne
    (left right : List Byte) (leftWord rightWord : Word)
    (leftTail rightTail : List Word)
    (leftNonempty : 0 < left.length)
    (rightNonempty : 0 < right.length)
    (leftBlocks : ByteBlock128.blocks left = leftWord :: leftTail)
    (rightBlocks : ByteBlock128.blocks right = rightWord :: rightTail)
    (different : left[0]'leftNonempty ≠ right[0]'rightNonempty) :
    leftWord ≠ rightWord := by
  intro equal
  apply different
  apply BitVec.eq_of_getLsbD_eq
  intro bit inside
  have leftBit : leftWord.getLsbD (120 + bit) =
      (left[0]'leftNonempty).getLsbD bit := by
    simpa [leftBlocks] using
      (ByteBlock128.payload_bit left 0 bit leftNonempty inside)
  have rightBit : rightWord.getLsbD (120 + bit) =
      (right[0]'rightNonempty).getLsbD bit := by
    simpa [rightBlocks] using
      (ByteBlock128.payload_bit right 0 bit rightNonempty inside)
  rw [← leftBit, ← rightBit, equal]

theorem chosen_byte_host_cap_from_first_byte
    (aad left right : List Byte) (leftTag rightTag : Word)
    (aadLength : aad.length = 9)
    (leftLength : left.length = 48)
    (rightLength : right.length = 48)
    (different : left[0]'(by omega) ≠ right[0]'(by omega)) :
    ∃ (nonempty : GF128WordPolynomial.trimWords
        (byteCoefficientsWithWork aad left right leftTag rightTag).1 ≠ []),
      (hostFromBytesWithWork aad left right leftTag rightTag nonempty).1 =
        PolynomialWordRootReadout63.computedHostBlocks
          (byteCoefficientsWithWork aad left right leftTag rightTag).1 ∧
      (hostFromBytesWithWork aad left right leftTag rightTag nonempty).2 ≤
        2544555801310450 := by
  have aadCount : (ByteBlock128.blocks aad).length = 1 := by
    rw [ByteBlock128.block_count, aadLength]
  have leftCount : (ByteBlock128.blocks left).length = 3 := by
    rw [ByteBlock128.block_count, leftLength]
  have rightCount : (ByteBlock128.blocks right).length = 3 := by
    rw [ByteBlock128.block_count, rightLength]
  obtain ⟨aadWord, aadBlocks⟩ := one_shape _ aadCount
  obtain ⟨left₁, left₂, left₃, leftBlocks⟩ :=
    three_shape _ leftCount
  obtain ⟨right₁, right₂, right₃, rightBlocks⟩ :=
    three_shape _ rightCount
  have firstDifferent : left₁ ≠ right₁ :=
    first_packed_word_ne left right left₁ right₁
      [left₂, left₃] [right₂, right₃]
      (by omega) (by omega) leftBlocks rightBlocks different
  exact chosen_byte_host_cap aad left right leftTag rightTag
    aadWord left₁ left₂ left₃ right₁ right₂ right₃
    aadLength leftLength rightLength aadBlocks
    leftBlocks rightBlocks firstDifferent

theorem chosen_first_cipher_byte_ne (stream : Byte) :
    ((84 : Byte) ^^^ stream) ≠ ((65 : Byte) ^^^ stream) := by
  intro equal
  have recovered := congrArg (· ^^^ stream) equal
  have raw : (84 : Byte) = (65 : Byte) := by
    simpa only [BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero]
      using recovered
  have distinct : (84 : Byte) ≠ (65 : Byte) := by decide
  exact distinct raw

theorem chosen_byte_host_cap_from_common_stream
    (aad left right : List Byte) (leftTag rightTag : Word)
    (stream : Byte)
    (aadLength : aad.length = 9)
    (leftLength : left.length = 48)
    (rightLength : right.length = 48)
    (leftFirst : left[0]'(by omega) = (84 : Byte) ^^^ stream)
    (rightFirst : right[0]'(by omega) = (65 : Byte) ^^^ stream) :
    ∃ (nonempty : GF128WordPolynomial.trimWords
        (byteCoefficientsWithWork aad left right leftTag rightTag).1 ≠ []),
      (hostFromBytesWithWork aad left right leftTag rightTag nonempty).1 =
        PolynomialWordRootReadout63.computedHostBlocks
          (byteCoefficientsWithWork aad left right leftTag rightTag).1 ∧
      (hostFromBytesWithWork aad left right leftTag rightTag nonempty).2 ≤
        2544555801310450 := by
  apply chosen_byte_host_cap_from_first_byte aad left right leftTag rightTag
    aadLength leftLength rightLength
  rw [leftFirst, rightFirst]
  exact chosen_first_cipher_byte_ne stream
end Cryptopals.GCM63ByteAdmission63