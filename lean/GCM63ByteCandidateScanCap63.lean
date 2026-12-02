import GCM63ByteCheckedAttack63
import GCM63CandidateScanBitWork63

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! Transfer the candidate-scan charge from four roots and five-block
packets to the actual equal-format 9/48-byte transcript shape. -/
namespace Cryptopals.GCM63ByteCandidateScanCap63

abbrev Byte := ByteBlock128.Byte
abbrev Word := GF128Bit.Word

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

theorem byte_coefficients_degree_le_four
    (aad left right : List Byte) (leftTag rightTag : Word)
    (aadLength : aad.length = 9)
    (leftLength : left.length = 48)
    (rightLength : right.length = 48) :
    (GF128WordPolynomial.denote
      (GCM63ByteHostRoute63.byteCoefficientsWithWork
        aad left right leftTag rightTag).1).natDegree ≤ 4 := by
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
  let tag := GF128Bit.blockToField leftTag ^^^
    GF128Bit.blockToField rightTag
  have coefficientsEq :
      (GCM63ByteHostRoute63.byteCoefficientsWithWork
        aad left right leftTag rightTag).1 =
      GCMNonceReuse.authenticationPolynomialWords
        (GCM63FramedPolynomial.pythonFramed [aadWord]
          [left₁, left₂, left₃] 9 48)
        (GCM63FramedPolynomial.csharpFramed [aadWord]
          [right₁, right₂, right₃] 9 48) tag := by
    rw [GCM63ByteHostRoute63.byte_coefficients_result,
      aadBlocks, leftBlocks, rightBlocks,
      aadLength, leftLength, rightLength]
    exact congrArg
      (fun framed => GCMNonceReuse.authenticationPolynomialWords
        (GCM63FramedPolynomial.pythonFramed [aadWord]
          [left₁, left₂, left₃] 9 48) framed tag)
      (GCM63FramedPolynomial.host_field_words_agree
        [aadWord] [right₁, right₂, right₃] 9 48)
  rw [coefficientsEq]
  exact GCM63FieldDegreeCap.equal_frame_three_block_degree_le_four
    aadWord left₁ left₂ left₃ right₁ right₂ right₃ tag 9 48

theorem framed_length_five (aad ciphertext : List Byte)
    (aadLength : aad.length = 9)
    (ciphertextLength : ciphertext.length = 48)
    (tag : Word) :
    (GCM63ByteCheckedAttack63.packetFromBytes
      aad ciphertext tag).blocks.length = 5 := by
  simp only [GCM63ByteCheckedAttack63.packetFromBytes]
  rw [GCM63ByteFramingWork63.framed_result]
  simp [GCM63FramedPolynomial.pythonFramed,
    GCM63FramedPolynomial.rawFramed,
    ByteBlock128.block_count, aadLength, ciphertextLength]

theorem byte_checked_candidate_scan_cap
    (aad left right third : List Byte)
    (leftTag rightTag thirdTag certificate : Word)
    (aadLength : aad.length = 9)
    (leftLength : left.length = 48)
    (rightLength : right.length = 48)
    (thirdLength : third.length = 48)
    (nonempty : GF128WordPolynomial.trimWords
      (GCM63ByteHostRoute63.byteCoefficientsWithWork
        aad left right leftTag rightTag).1 ≠ []) :
    (GCM63CandidateScanBitWork63.recoverCheckedWithBitWork
      (GCM63ByteCheckedAttack63.packetFromBytes
        aad left leftTag).blocks
      (GCM63ByteCheckedAttack63.packetFromBytes
        aad right rightTag).blocks
      (GCM63ByteCheckedAttack63.packetFromBytes
        aad third thirdTag).blocks
      (GCM63ByteCheckedAttack63.packetFromBytes
        aad left leftTag).tag
      (GCM63ByteCheckedAttack63.packetFromBytes
        aad right rightTag).tag
      (GCM63ByteCheckedAttack63.packetFromBytes
        aad third thirdTag).tag
      certificate).2 ≤ 6925440 := by
  let coefficients := (GCM63ByteHostRoute63.byteCoefficientsWithWork
    aad left right leftTag rightTag).1
  let result := PolynomialFinalSort63.factorNonzero coefficients nonempty
  have accepted : PolynomialPostcondition63.factor coefficients =
      some result :=
    PolynomialPostcondition63.factor_accepts coefficients nonempty
  have degree := byte_coefficients_degree_le_four aad left right
    leftTag rightTag aadLength leftLength rightLength
  have abstractLength := PolynomialComputedRoots.result_length_bound accepted
  have wordLength :=
    PolynomialWordRootReadout63.word_roots_length_eq_abstract result
      (PolynomialWordRootReadout63.accepted_factor_good accepted)
  have rootCount :
      (PolynomialWordRootReadout63.rootsOfResultWord result).length ≤ 4 := by
    rw [wordLength]
    exact abstractLength.trans degree
  have found : PolynomialWordRootReadout63.computedWordRoots
      (GCM63CheckedCertificate63.checkedCoefficients
        (GCM63ByteCheckedAttack63.packetFromBytes
          aad left leftTag).blocks
        (GCM63ByteCheckedAttack63.packetFromBytes
          aad right rightTag).blocks
        (GCM63ByteCheckedAttack63.packetFromBytes
          aad left leftTag).tag
        (GCM63ByteCheckedAttack63.packetFromBytes
          aad right rightTag).tag) =
      some (PolynomialWordRootReadout63.rootsOfResultWord result) := by
    rw [GCM63ByteCheckedAttack63.checked_coefficients_eq_byte_route]
    exact PolynomialWordRootReadout63.computed_word_roots_nonzero
      coefficients nonempty
  exact GCM63CandidateScanBitWork63.recover_checked_scan_cap
    (GCM63ByteCheckedAttack63.packetFromBytes
      aad left leftTag).blocks
    (GCM63ByteCheckedAttack63.packetFromBytes
      aad right rightTag).blocks
    (GCM63ByteCheckedAttack63.packetFromBytes
      aad third thirdTag).blocks
    (GCM63ByteCheckedAttack63.packetFromBytes
      aad left leftTag).tag
    (GCM63ByteCheckedAttack63.packetFromBytes
      aad right rightTag).tag
    (GCM63ByteCheckedAttack63.packetFromBytes
      aad third thirdTag).tag
    certificate _ found rootCount
    (by rw [framed_length_five aad left aadLength leftLength leftTag])
    (by rw [framed_length_five aad right aadLength rightLength rightTag])
    (by rw [framed_length_five aad third aadLength thirdLength thirdTag])

end Cryptopals.GCM63ByteCandidateScanCap63