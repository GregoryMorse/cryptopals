import GCM63FramedPolynomial

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The source-shaped equal-format three-block transcript has a degree-four
field polynomial. The leading AAD and trailing length differences vanish. -/
namespace Cryptopals.GCM63FieldDegreeCap

open GF128WordPolynomial GCMNonceReuse GCM63FramedPolynomial
open Polynomial GF128Rabin

private theorem word_field_zero : wordToField 0 = 0 :=
  (wordToField_eq_zero_iff 0).2 rfl

theorem denote_append_zero (coefficients : List GF128Bit.Word) :
    denote (coefficients ++ [0]) = denote coefficients := by
  induction coefficients with
  | nil => simp only [List.nil_append, denote, word_field_zero,
      map_zero, mul_zero, add_zero]
  | cons first rest ih =>
      simp only [List.cons_append, denote, ih]

theorem denote_natDegree_le_length (coefficients : List GF128Bit.Word) :
    (denote coefficients).natDegree ≤ coefficients.length - 1 := by
  induction coefficients with
  | nil => simp [denote]
  | cons first rest ih =>
      cases rest with
      | nil => simp [denote, Polynomial.natDegree_C]
      | cons second tail =>
          have add := Polynomial.natDegree_add_le
            (C (wordToField first)) (X * denote (second :: tail))
          have mul := Polynomial.natDegree_mul_le
            (p := (X : Polynomial GCMField))
            (q := denote (second :: tail))
          have constant : (C (wordToField first) : Polynomial GCMField).natDegree ≤ 0 := by
            simp
          have variableDegree : (X : Polynomial GCMField).natDegree ≤ 1 :=
            Polynomial.natDegree_X_le
          have tailBound : (denote (second :: tail)).natDegree ≤ tail.length := by
            simpa only [List.length_cons, Nat.succ_eq_add_one,
              Nat.add_sub_cancel_right] using ih
          have product : (X * denote (second :: tail)).natDegree ≤ tail.length + 1 :=
            mul.trans (by omega)
          change (C (wordToField first) + X * denote (second :: tail)).natDegree ≤
            tail.length + 1
          exact add.trans (by omega)

theorem equal_frame_three_block_coefficients
    (aad left₁ left₂ left₃ right₁ right₂ right₃ tag : GF128Bit.Word)
    (aadBytes ciphertextBytes : Nat) :
    authenticationPolynomialWords
      (pythonFramed [aad] [left₁, left₂, left₃] aadBytes ciphertextBytes)
      (csharpFramed [aad] [right₁, right₂, right₃] aadBytes ciphertextBytes)
      tag =
      [tag, 0,
        GF128Bytes.reverseByBytes left₃ ^^^ GF128Bytes.reverseByCSharpByteLoop right₃,
        GF128Bytes.reverseByBytes left₂ ^^^ GF128Bytes.reverseByCSharpByteLoop right₂,
        GF128Bytes.reverseByBytes left₁ ^^^ GF128Bytes.reverseByCSharpByteLoop right₁,
        0] := by
  simp [authenticationPolynomialWords, pythonFramed, csharpFramed,
    rawFramed, GF128Bytes.reverseByBytes_eq_blockToField,
    GF128Bytes.reverseByCSharpByteLoop_eq_blockToField]

theorem equal_frame_three_block_degree_le_four
    (aad left₁ left₂ left₃ right₁ right₂ right₃ tag : GF128Bit.Word)
    (aadBytes ciphertextBytes : Nat) :
    (denote (authenticationPolynomialWords
      (pythonFramed [aad] [left₁, left₂, left₃] aadBytes ciphertextBytes)
      (csharpFramed [aad] [right₁, right₂, right₃] aadBytes ciphertextBytes)
      tag)).natDegree ≤ 4 := by
  rw [equal_frame_three_block_coefficients, show [tag, 0,
      GF128Bytes.reverseByBytes left₃ ^^^ GF128Bytes.reverseByCSharpByteLoop right₃,
      GF128Bytes.reverseByBytes left₂ ^^^ GF128Bytes.reverseByCSharpByteLoop right₂,
      GF128Bytes.reverseByBytes left₁ ^^^ GF128Bytes.reverseByCSharpByteLoop right₁,
      0] = [tag, 0,
      GF128Bytes.reverseByBytes left₃ ^^^ GF128Bytes.reverseByCSharpByteLoop right₃,
      GF128Bytes.reverseByBytes left₂ ^^^ GF128Bytes.reverseByCSharpByteLoop right₂,
      GF128Bytes.reverseByBytes left₁ ^^^ GF128Bytes.reverseByCSharpByteLoop right₁] ++ [0] by rfl,
    denote_append_zero]
  simpa using denote_natDegree_le_length [tag, 0,
    GF128Bytes.reverseByBytes left₃ ^^^ GF128Bytes.reverseByCSharpByteLoop right₃,
    GF128Bytes.reverseByBytes left₂ ^^^ GF128Bytes.reverseByCSharpByteLoop right₂,
    GF128Bytes.reverseByBytes left₁ ^^^ GF128Bytes.reverseByCSharpByteLoop right₁]

theorem first_ciphertext_difference_nonzero (left right : GF128Bit.Word)
    (different : left ≠ right) :
    GF128Bytes.reverseByBytes left ^^^
      GF128Bytes.reverseByCSharpByteLoop right ≠ 0 := by
  rw [GF128Bytes.reverseByBytes_eq_blockToField,
    GF128Bytes.reverseByCSharpByteLoop_eq_blockToField]
  intro zero
  have encodedEqual := (BitVec.xor_eq_zero_iff).mp zero
  have rawEqual := congrArg GF128Bit.fieldToBlock encodedEqual
  simp only [GF128Bit.fieldToBlock_blockToField] at rawEqual
  exact different rawEqual

theorem common_keystream_preserves_difference
    (left right keystream : GF128Bit.Word) (different : left ≠ right) :
    left ^^^ keystream ≠ right ^^^ keystream := by
  intro equal
  have recovered := congrArg (· ^^^ keystream) equal
  have raw : left = right := by
    simpa only [BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero] using recovered
  exact different raw

theorem equal_frame_three_block_nonempty
    (aad left₁ left₂ left₃ right₁ right₂ right₃ tag : GF128Bit.Word)
    (aadBytes ciphertextBytes : Nat) (different : left₁ ≠ right₁) :
    trimWords (authenticationPolynomialWords
      (pythonFramed [aad] [left₁, left₂, left₃] aadBytes ciphertextBytes)
      (csharpFramed [aad] [right₁, right₂, right₃] aadBytes ciphertextBytes)
      tag) ≠ [] := by
  rw [equal_frame_three_block_coefficients]
  have leading := first_ciphertext_difference_nonzero left₁ right₁ different
  have unequal : GF128Bytes.reverseByBytes left₁ ≠
      GF128Bytes.reverseByCSharpByteLoop right₁ := by
    intro same
    exact leading ((BitVec.xor_eq_zero_iff).mpr same)
  simp [trimWords, unequal]

end Cryptopals.GCM63FieldDegreeCap
