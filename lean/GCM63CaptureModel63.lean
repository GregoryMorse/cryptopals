import GCM63ChosenByteMutation63
import Solution3_18

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! A finite full-tag GCM transcript model using one deterministic CTR
stream. The stream can be instantiated by the manual AES counter schedule;
the source-language control-flow refinement is recorded separately. -/
namespace Cryptopals.GCM63CaptureModel63

abbrev Byte := ByteBlock128.Byte
abbrev Word := GF128Bit.Word

def ciphertext (stream : Nat → Byte) (plaintext : List Byte) : List Byte :=
  CTR.applyStream stream 0 plaintext

def tagBlock (key mask : Word) (aad ciphertext : List Byte) : Word :=
  GF128Bit.fieldToBlock
    (mask ^^^ GCMNonceReuse.ghashWords key
      (GCM63ByteCheckedAttack63.packetFromBytes aad ciphertext 0).blocks)

def capture (stream : Nat → Byte) (key mask : Word)
    (aad plaintext : List Byte) : GCM63Forgery.Packet :=
  GCM63ByteCheckedAttack63.packetFromBytes aad
    (ciphertext stream plaintext)
    (tagBlock key mask aad (ciphertext stream plaintext))

theorem ciphertext_length (stream : Nat → Byte) (plaintext : List Byte) :
    (ciphertext stream plaintext).length = plaintext.length :=
  CTR.applyStream_length stream 0 plaintext

theorem ciphertext_first (stream : Nat → Byte) (plaintext : List Byte)
    (nonempty : 0 < plaintext.length) :
    (ciphertext stream plaintext)[0]'(by rw [ciphertext_length]; exact nonempty) =
      plaintext[0]'nonempty ^^^ stream 0 := by
  cases plaintext with
  | nil => simp at nonempty
  | cons first rest => rfl

theorem packet_tag (aad ciphertext : List Byte) (tag : Word) :
    (GCM63ByteCheckedAttack63.packetFromBytes aad ciphertext tag).tag =
      GF128Bit.blockToField tag := by
  unfold GCM63ByteCheckedAttack63.packetFromBytes
  simp only
  rw [GF128HostConversionWork63.reverse_block_with_steps_result,
    GF128Bytes.reverseByCSharpByteLoop_eq_blockToField]

theorem capture_authentic (stream : Nat → Byte) (key mask : Word)
    (aad plaintext : List Byte) :
    GCM63Forgery.authentic key mask
      (capture stream key mask aad plaintext) := by
  unfold GCM63Forgery.authentic capture tagBlock
  rw [packet_tag, GF128Bit.blockToField_fieldToBlock]
  rfl

theorem chosen_capture_first_bytes (stream : Nat → Byte)
    (left right : List Byte)
    (leftLength : left.length = 48)
    (rightLength : right.length = 48)
    (leftFirst : left[0]'(by omega) = (84 : Byte))
    (rightFirst : right[0]'(by omega) = (65 : Byte)) :
    (ciphertext stream left)[0]'(by rw [ciphertext_length]; omega) =
      (84 : Byte) ^^^ stream 0 ∧
    (ciphertext stream right)[0]'(by rw [ciphertext_length]; omega) =
      (65 : Byte) ^^^ stream 0 := by
  constructor
  · rw [ciphertext_first stream left (by omega), leftFirst]
  · rw [ciphertext_first stream right (by omega), rightFirst]

theorem chosen_captured_attack_with_actual_flip
    (stream : Nat → Byte) (key mask : Word)
    (aad leftPlain rightPlain thirdPlain : List Byte)
    (aadLength : aad.length = 9)
    (leftLength : leftPlain.length = 48)
    (rightLength : rightPlain.length = 48)
    (thirdLength : thirdPlain.length = 48)
    (leftFirst : leftPlain[0]'(by omega) = (84 : Byte))
    (rightFirst : rightPlain[0]'(by omega) = (65 : Byte))
    (chosenAad chosenLeft chosenRight chosenLength : Word)
    (chosenDistinct : chosenLeft ≠ chosenRight) :
    ∃ forged : GCM63Forgery.Packet,
      GCM63CheckedCertificate63.attackChecked
        (capture stream key mask aad leftPlain)
        (capture stream key mask aad rightPlain)
        (capture stream key mask aad thirdPlain)
        (GCM63ByteCheckedAttack63.packetFromBytes aad
          (GCM63ChosenByteMutation63.flipFirst
            (ciphertext stream leftPlain))
          (tagBlock key mask aad (ciphertext stream leftPlain))).blocks
        (mask ^^^ GCMNonceReuse.ghashWords key
          [chosenAad, chosenLeft, chosenLength])
        (mask ^^^ GCMNonceReuse.ghashWords key
          [chosenAad, chosenRight, chosenLength])
        (GF128Power.inverseWord (chosenLeft ^^^ chosenRight)) =
          some forged ∧
      GCM63Forgery.authentic key mask forged ∧
      forged ≠ capture stream key mask aad leftPlain := by
  let left := ciphertext stream leftPlain
  let right := ciphertext stream rightPlain
  let third := ciphertext stream thirdPlain
  let leftTag := tagBlock key mask aad left
  let rightTag := tagBlock key mask aad right
  let thirdTag := tagBlock key mask aad third
  have leftSize : left.length = 48 := by
    simpa [left] using (ciphertext_length stream leftPlain).trans leftLength
  have rightSize : right.length = 48 := by
    simpa [right] using (ciphertext_length stream rightPlain).trans rightLength
  have thirdSize : third.length = 48 := by
    simpa [third] using (ciphertext_length stream thirdPlain).trans thirdLength
  obtain ⟨firstLeft, firstRight⟩ :=
    chosen_capture_first_bytes stream leftPlain rightPlain
      leftLength rightLength leftFirst rightFirst
  have authenticLeft : GCM63Forgery.authentic key mask
      (GCM63ByteCheckedAttack63.packetFromBytes aad left leftTag) := by
    exact capture_authentic stream key mask aad leftPlain
  have authenticRight : GCM63Forgery.authentic key mask
      (GCM63ByteCheckedAttack63.packetFromBytes aad right rightTag) := by
    exact capture_authentic stream key mask aad rightPlain
  have authenticThird : GCM63Forgery.authentic key mask
      (GCM63ByteCheckedAttack63.packetFromBytes aad third thirdTag) := by
    exact capture_authentic stream key mask aad thirdPlain
  exact GCM63ChosenByteMutation63.chosen_byte_attack_with_actual_flip
    aad left right third leftTag rightTag thirdTag key mask
    (stream 0) aadLength leftSize rightSize thirdSize
    firstLeft firstRight authenticLeft authenticRight authenticThird
    chosenAad chosenLeft chosenRight chosenLength chosenDistinct

private theorem one_shape {α : Type} (xs : List α)
    (length : xs.length = 1) : ∃ a, xs = [a] := by
  cases xs with
  | nil => simp at length
  | cons a rest =>
      cases rest with
      | nil => exact ⟨a, rfl⟩
      | cons b tail => simp at length

theorem distinct_captured_one_block_words
    (stream : Nat → Byte) (leftPlain rightPlain : List Byte)
    (leftLength : leftPlain.length = 16)
    (rightLength : rightPlain.length = 16)
    (firstDifferent : leftPlain[0]'(by omega) ≠
      rightPlain[0]'(by omega)) :
    ∃ leftWord rightWord : Word,
      ByteBlock128.blocks (ciphertext stream leftPlain) = [leftWord] ∧
      ByteBlock128.blocks (ciphertext stream rightPlain) = [rightWord] ∧
      GF128Bit.blockToField leftWord ≠
        GF128Bit.blockToField rightWord := by
  have leftSize : (ciphertext stream leftPlain).length = 16 := by
    rw [ciphertext_length, leftLength]
  have rightSize : (ciphertext stream rightPlain).length = 16 := by
    rw [ciphertext_length, rightLength]
  have leftCount : (ByteBlock128.blocks
      (ciphertext stream leftPlain)).length = 1 := by
    rw [ByteBlock128.block_count, leftSize]
  have rightCount : (ByteBlock128.blocks
      (ciphertext stream rightPlain)).length = 1 := by
    rw [ByteBlock128.block_count, rightSize]
  obtain ⟨leftWord, leftBlocks⟩ := one_shape _ leftCount
  obtain ⟨rightWord, rightBlocks⟩ := one_shape _ rightCount
  have firstCipherNe :
      (ciphertext stream leftPlain)[0]'(by omega) ≠
      (ciphertext stream rightPlain)[0]'(by omega) := by
    rw [ciphertext_first stream leftPlain (by omega),
      ciphertext_first stream rightPlain (by omega)]
    intro equal
    apply firstDifferent
    have reversed := congrArg (· ^^^ stream 0) equal
    simpa only [BitVec.xor_assoc, BitVec.xor_self,
      BitVec.xor_zero] using reversed
  have wordNe : leftWord ≠ rightWord :=
    GCM63ByteAdmission63.first_packed_word_ne
      (ciphertext stream leftPlain)
      (ciphertext stream rightPlain)
      leftWord rightWord [] []
      (by omega) (by omega) leftBlocks rightBlocks firstCipherNe
  refine ⟨leftWord, rightWord, leftBlocks, rightBlocks, ?_⟩
  intro fieldEq
  apply wordNe
  have rawEq := congrArg GF128Bit.fieldToBlock fieldEq
  simpa only [GF128Bit.fieldToBlock_blockToField] using rawEq

def chosenZero : List Byte := List.replicate 16 0
def chosenHigh : List Byte := (128 : Byte) :: List.replicate 15 0

theorem chosen_one_block_words_distinct (stream : Nat → Byte) :
    ∃ leftWord rightWord : Word,
      ByteBlock128.blocks (ciphertext stream chosenZero) = [leftWord] ∧
      ByteBlock128.blocks (ciphertext stream chosenHigh) = [rightWord] ∧
      GF128Bit.blockToField leftWord ≠
        GF128Bit.blockToField rightWord := by
  have zeroLength : chosenZero.length = 16 := by simp [chosenZero]
  have highLength : chosenHigh.length = 16 := by simp [chosenHigh]
  have firstDifferent :
      chosenZero[0]'(by omega) ≠ chosenHigh[0]'(by omega) := by
    simp [chosenZero, chosenHigh]
  exact distinct_captured_one_block_words stream chosenZero chosenHigh
    zeroLength highLength firstDifferent

theorem captured_one_block_frames
    (stream : Nat → Byte) (key mask : Word) (aad : List Byte)
    (aadLength : aad.length = 9) :
    ∃ aadWord leftWord rightWord lengthWord : Word,
      (capture stream key mask aad chosenZero).blocks =
        [aadWord, leftWord, lengthWord] ∧
      (capture stream key mask aad chosenHigh).blocks =
        [aadWord, rightWord, lengthWord] ∧
      leftWord ≠ rightWord := by
  have aadCount : (ByteBlock128.blocks aad).length = 1 := by
    rw [ByteBlock128.block_count, aadLength]
  obtain ⟨aadRaw, aadBlocks⟩ := one_shape _ aadCount
  obtain ⟨leftRaw, rightRaw, leftBlocks, rightBlocks, rawNe⟩ :=
    chosen_one_block_words_distinct stream
  let aadWord := GF128Bit.blockToField aadRaw
  let leftWord := GF128Bit.blockToField leftRaw
  let rightWord := GF128Bit.blockToField rightRaw
  let lengthWord := GF128Bit.blockToField
    (GCMLengthExtension.lengthWord 9 16)
  refine ⟨aadWord, leftWord, rightWord, lengthWord, ?_, ?_, rawNe⟩
  · change (GCM63ByteFramingWork63.framedWithSteps aad
      (ciphertext stream chosenZero)).1 =
        [aadWord, leftWord, lengthWord]
    rw [GCM63ByteFramingWork63.framed_result,
      aadBlocks, leftBlocks, aadLength]
    simp [GCM63FramedPolynomial.pythonFramed,
      GCM63FramedPolynomial.rawFramed,
      GF128Bytes.reverseByBytes_eq_blockToField,
      ciphertext_length, chosenZero,
      aadWord, leftWord, lengthWord]
  · change (GCM63ByteFramingWork63.framedWithSteps aad
      (ciphertext stream chosenHigh)).1 =
        [aadWord, rightWord, lengthWord]
    rw [GCM63ByteFramingWork63.framed_result,
      aadBlocks, rightBlocks, aadLength]
    simp [GCM63FramedPolynomial.pythonFramed,
      GCM63FramedPolynomial.rawFramed,
      GF128Bytes.reverseByBytes_eq_blockToField,
      ciphertext_length, chosenHigh,
      aadWord, rightWord, lengthWord]

theorem chosen_pair_recovers_key_with_work
    (stream : Nat → Byte) (key mask : Word) (aad : List Byte)
    (aadLength : aad.length = 9) :
    ∃ aadWord leftWord rightWord lengthWord : Word,
      (capture stream key mask aad chosenZero).blocks =
        [aadWord, leftWord, lengthWord] ∧
      (capture stream key mask aad chosenHigh).blocks =
        [aadWord, rightWord, lengthWord] ∧
      leftWord ≠ rightWord ∧
      (GCM63OneBlockBitWork63.recoverOneBlockWithFullWork
        leftWord rightWord
        (capture stream key mask aad chosenZero).tag
        (capture stream key mask aad chosenHigh).tag).1 = key ∧
      (GCM63OneBlockBitWork63.recoverOneBlockWithFullWork
        leftWord rightWord
        (capture stream key mask aad chosenZero).tag
        (capture stream key mask aad chosenHigh).tag).2 ≤
          44220672 := by
  obtain ⟨aadWord, leftWord, rightWord, lengthWord,
    leftFrame, rightFrame, distinct⟩ :=
      captured_one_block_frames stream key mask aad aadLength
  have leftTag :
      (capture stream key mask aad chosenZero).tag =
        mask ^^^ GCMNonceReuse.ghashWords key
          [aadWord, leftWord, lengthWord] := by
    have h := capture_authentic stream key mask aad chosenZero
    rw [GCM63Forgery.authentic, leftFrame] at h
    exact h
  have rightTag :
      (capture stream key mask aad chosenHigh).tag =
        mask ^^^ GCMNonceReuse.ghashWords key
          [aadWord, rightWord, lengthWord] := by
    have h := capture_authentic stream key mask aad chosenHigh
    rw [GCM63Forgery.authentic, rightFrame] at h
    exact h
  refine ⟨aadWord, leftWord, rightWord, lengthWord,
    leftFrame, rightFrame, distinct, ?_, ?_⟩
  · rw [leftTag, rightTag]
    exact GCM63OneBlockBitWork63.recovered_one_block_key
      aadWord leftWord rightWord lengthWord mask key distinct
  · exact GCM63OneBlockBitWork63.recover_one_block_charge_le
      leftWord rightWord
      (capture stream key mask aad chosenZero).tag
      (capture stream key mask aad chosenHigh).tag

theorem captured_chosen_attack_recovers_and_forges
    (stream : Nat → Byte) (key mask : Word)
    (aad leftPlain rightPlain thirdPlain : List Byte)
    (aadLength : aad.length = 9)
    (leftLength : leftPlain.length = 48)
    (rightLength : rightPlain.length = 48)
    (thirdLength : thirdPlain.length = 48)
    (leftFirst : leftPlain[0]'(by omega) = (84 : Byte))
    (rightFirst : rightPlain[0]'(by omega) = (65 : Byte)) :
    ∃ leftWord rightWord : Word,
      ∃ forged : GCM63Forgery.Packet,
        (GCM63OneBlockBitWork63.recoverOneBlockWithFullWork
          leftWord rightWord
          (capture stream key mask aad chosenZero).tag
          (capture stream key mask aad chosenHigh).tag).1 = key ∧
        (GCM63OneBlockBitWork63.recoverOneBlockWithFullWork
          leftWord rightWord
          (capture stream key mask aad chosenZero).tag
          (capture stream key mask aad chosenHigh).tag).2 ≤ 44220672 ∧
        GCM63CheckedCertificate63.attackChecked
          (capture stream key mask aad leftPlain)
          (capture stream key mask aad rightPlain)
          (capture stream key mask aad thirdPlain)
          (GCM63ByteCheckedAttack63.packetFromBytes aad
            (GCM63ChosenByteMutation63.flipFirst
              (ciphertext stream leftPlain))
            (tagBlock key mask aad
              (ciphertext stream leftPlain))).blocks
          (capture stream key mask aad chosenZero).tag
          (capture stream key mask aad chosenHigh).tag
          (GF128Power.inverseWord (leftWord ^^^ rightWord)) =
            some forged ∧
        GCM63Forgery.authentic key mask forged ∧
        forged ≠ capture stream key mask aad leftPlain := by
  obtain ⟨aadWord, leftWord, rightWord, lengthWord,
    zeroFrame, highFrame, distinct, recovered, certificateCap⟩ :=
      chosen_pair_recovers_key_with_work stream key mask aad aadLength
  have zeroTag :
      (capture stream key mask aad chosenZero).tag =
        mask ^^^ GCMNonceReuse.ghashWords key
          [aadWord, leftWord, lengthWord] := by
    have h := capture_authentic stream key mask aad chosenZero
    rw [GCM63Forgery.authentic, zeroFrame] at h
    exact h
  have highTag :
      (capture stream key mask aad chosenHigh).tag =
        mask ^^^ GCMNonceReuse.ghashWords key
          [aadWord, rightWord, lengthWord] := by
    have h := capture_authentic stream key mask aad chosenHigh
    rw [GCM63Forgery.authentic, highFrame] at h
    exact h
  obtain ⟨forged, result, accepted, fresh⟩ :=
    chosen_captured_attack_with_actual_flip
      stream key mask aad leftPlain rightPlain thirdPlain
      aadLength leftLength rightLength thirdLength
      leftFirst rightFirst aadWord leftWord rightWord
      lengthWord distinct
  have actualResult :
      GCM63CheckedCertificate63.attackChecked
        (capture stream key mask aad leftPlain)
        (capture stream key mask aad rightPlain)
        (capture stream key mask aad thirdPlain)
        (GCM63ByteCheckedAttack63.packetFromBytes aad
          (GCM63ChosenByteMutation63.flipFirst
            (ciphertext stream leftPlain))
          (tagBlock key mask aad
            (ciphertext stream leftPlain))).blocks
        (capture stream key mask aad chosenZero).tag
        (capture stream key mask aad chosenHigh).tag
        (GF128Power.inverseWord (leftWord ^^^ rightWord)) =
          some forged := by
    rw [zeroTag, highTag]
    exact result
  exact ⟨leftWord, rightWord, forged, recovered, certificateCap,
    actualResult, accepted, fresh⟩

end Cryptopals.GCM63CaptureModel63