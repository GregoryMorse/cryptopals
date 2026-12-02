import GCM63ByteFullCostJoin63

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! Source-shaped first-ciphertext-byte mutation and the shared CTR byte. -/
namespace Cryptopals.GCM63ChosenByteMutation63

abbrev Byte := ByteBlock128.Byte
abbrev Word := GF128Bit.Word

def flipFirst : List Byte → List Byte
  | [] => []
  | first :: rest => (first ^^^ (128 : Byte)) :: rest

theorem flip_first_length (ciphertext : List Byte) :
    (flipFirst ciphertext).length = ciphertext.length := by
  cases ciphertext <;> rfl

theorem flip_first_ne (ciphertext : List Byte)
    (nonempty : 0 < ciphertext.length) :
    (flipFirst ciphertext)[0]'(by rw [flip_first_length]; exact nonempty) ≠
      ciphertext[0]'nonempty := by
  cases ciphertext with
  | nil => simp at nonempty
  | cons first rest =>
      simp only [flipFirst, List.getElem_cons_zero]
      intro equal
      have reversed := congrArg (fun x : Byte => first ^^^ x) equal
      have contradiction : (128 : Byte) = (0#8 : Byte) := by
        simpa only [← BitVec.xor_assoc, BitVec.xor_self,
          BitVec.zero_xor] using reversed
      exact (by decide : (128 : Byte) ≠ (0#8 : Byte)) contradiction

theorem shared_stream_first_ne (stream : Byte) :
    ((84 : Byte) ^^^ stream) ≠ ((65 : Byte) ^^^ stream) :=
  GCM63ByteAdmission63.chosen_first_cipher_byte_ne stream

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

theorem flip_first_framed_ne (aad ciphertext : List Byte)
    (aadLength : aad.length = 9)
    (ciphertextLength : ciphertext.length = 48) :
    (GCM63ByteFramingWork63.framedWithSteps aad
      (flipFirst ciphertext)).1 ≠
    (GCM63ByteFramingWork63.framedWithSteps aad ciphertext).1 := by
  have aadCount : (ByteBlock128.blocks aad).length = 1 := by
    rw [ByteBlock128.block_count, aadLength]
  have sourceCount : (ByteBlock128.blocks ciphertext).length = 3 := by
    rw [ByteBlock128.block_count, ciphertextLength]
  have changedCount :
      (ByteBlock128.blocks (flipFirst ciphertext)).length = 3 := by
    rw [ByteBlock128.block_count, flip_first_length, ciphertextLength]
  obtain ⟨aadWord, aadBlocks⟩ := one_shape _ aadCount
  obtain ⟨source₁, source₂, source₃, sourceBlocks⟩ :=
    three_shape _ sourceCount
  obtain ⟨changed₁, changed₂, changed₃, changedBlocks⟩ :=
    three_shape _ changedCount
  have sourceFirstNe : changed₁ ≠ source₁ :=
    GCM63ByteAdmission63.first_packed_word_ne
      (flipFirst ciphertext) ciphertext changed₁ source₁
      [changed₂, changed₃] [source₂, source₃]
      (by rw [flip_first_length]; omega) (by omega)
      changedBlocks sourceBlocks
      (flip_first_ne ciphertext (by omega))
  intro framedEq
  rw [GCM63ByteFramingWork63.framed_result,
    GCM63ByteFramingWork63.framed_result] at framedEq
  have fieldEq :
      GF128Bytes.reverseByBytes changed₁ =
        GF128Bytes.reverseByBytes source₁ := by
    have byteOne := congrArg (fun xs : List Word => xs[1]?) framedEq
    simpa [GCM63FramedPolynomial.pythonFramed,
      GCM63FramedPolynomial.rawFramed,
      aadBlocks, changedBlocks, sourceBlocks,
      flip_first_length] using byteOne
  apply sourceFirstNe
  have rawEq := congrArg GF128Bit.fieldToBlock fieldEq
  simpa [GF128Bytes.reverseByBytes_eq_blockToField,
    GF128Bit.fieldToBlock_blockToField] using rawEq

theorem flip_first_packet_length_and_change
    (aad ciphertext : List Byte) (tag : Word)
    (aadLength : aad.length = 9)
    (ciphertextLength : ciphertext.length = 48) :
    (GCM63ByteCheckedAttack63.packetFromBytes aad
      (flipFirst ciphertext) tag).blocks.length = 5 ∧
    (GCM63ByteCheckedAttack63.packetFromBytes aad
      (flipFirst ciphertext) tag).blocks ≠
    (GCM63ByteCheckedAttack63.packetFromBytes aad
      ciphertext tag).blocks := by
  constructor
  · exact GCM63ByteCandidateScanCap63.framed_length_five
      aad (flipFirst ciphertext) aadLength
      (by rw [flip_first_length]; exact ciphertextLength) tag
  · exact flip_first_framed_ne aad ciphertext aadLength ciphertextLength

theorem chosen_byte_attack_with_actual_flip
    (aad left right third : List Byte)
    (leftTag rightTag thirdTag : Word)
    (key mask : Word) (stream : Byte)
    (aadLength : aad.length = 9)
    (leftLength : left.length = 48)
    (rightLength : right.length = 48)
    (thirdLength : third.length = 48)
    (leftFirst : left[0]'(by omega) = (84 : Byte) ^^^ stream)
    (rightFirst : right[0]'(by omega) = (65 : Byte) ^^^ stream)
    (leftAuthentic : GCM63Forgery.authentic key mask
      (GCM63ByteCheckedAttack63.packetFromBytes aad left leftTag))
    (rightAuthentic : GCM63Forgery.authentic key mask
      (GCM63ByteCheckedAttack63.packetFromBytes aad right rightTag))
    (thirdAuthentic : GCM63Forgery.authentic key mask
      (GCM63ByteCheckedAttack63.packetFromBytes aad third thirdTag))
    (chosenAad chosenLeft chosenRight chosenLength : Word)
    (chosenDistinct : chosenLeft ≠ chosenRight) :
    ∃ forged : GCM63Forgery.Packet,
      GCM63CheckedCertificate63.attackChecked
        (GCM63ByteCheckedAttack63.packetFromBytes aad left leftTag)
        (GCM63ByteCheckedAttack63.packetFromBytes aad right rightTag)
        (GCM63ByteCheckedAttack63.packetFromBytes aad third thirdTag)
        (GCM63ByteCheckedAttack63.packetFromBytes aad
          (flipFirst left) leftTag).blocks
        (mask ^^^ GCMNonceReuse.ghashWords key
          [chosenAad, chosenLeft, chosenLength])
        (mask ^^^ GCMNonceReuse.ghashWords key
          [chosenAad, chosenRight, chosenLength])
        (GF128Power.inverseWord (chosenLeft ^^^ chosenRight)) =
          some forged ∧
      GCM63Forgery.authentic key mask forged ∧
      forged ≠ GCM63ByteCheckedAttack63.packetFromBytes
        aad left leftTag := by
  obtain ⟨newLength, different⟩ :=
    flip_first_packet_length_and_change
      aad left leftTag aadLength leftLength
  obtain ⟨_, forged, result, accepted, fresh, _, _, _, _, _, _⟩ :=
    GCM63ByteFullCostJoin63.chosen_byte_attack_with_charged_scan_and_certificate
      aad left right third leftTag rightTag thirdTag
      key mask
      (GCM63ByteCheckedAttack63.packetFromBytes aad
        (flipFirst left) leftTag).blocks
      stream aadLength leftLength rightLength thirdLength
      leftFirst rightFirst leftAuthentic rightAuthentic
      thirdAuthentic different chosenAad chosenLeft chosenRight
      chosenLength chosenDistinct newLength
  exact ⟨forged, result, accepted, fresh⟩

end Cryptopals.GCM63ChosenByteMutation63