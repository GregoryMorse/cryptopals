import GCM63FourStageUniformCost63
import GCM63AesCounterModel63

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! Instantiate the uniform accounted four-stage charge with the manual
AES-128 counter capture and the full-tag receiver. -/
namespace Cryptopals.GCM63AesUniformCostJoin63

open GCM63CaptureModel63 GCM63AesCounterModel63
open GCM63FourStageUniformCost63

abbrev Byte := ByteBlock128.Byte
abbrev Word := GF128Bit.Word
abbrev State := AES128.State

theorem aes_chosen_forgery_accepted_with_uniform_cost
    (key : State) (nonce : Vector Byte 12)
    (aad leftPlain rightPlain thirdPlain : List Byte)
    (aadLength : aad.length = 9)
    (leftLength : leftPlain.length = 48)
    (rightLength : rightPlain.length = 48)
    (thirdLength : thirdPlain.length = 48)
    (leftFirst : leftPlain[0]'(by omega) = (84 : Byte))
    (rightFirst : rightPlain[0]'(by omega) = (65 : Byte)) :
    let stream := aesStream key nonce
    let auth := authenticationKey key
    let mask := tagMask key nonce
    let left := ciphertext stream leftPlain
    let right := ciphertext stream rightPlain
    let third := ciphertext stream thirdPlain
    let leftTag := tagBlock auth mask aad left
    let rightTag := tagBlock auth mask aad right
    let thirdTag := tagBlock auth mask aad third
    let changed := GCM63ChosenByteMutation63.flipFirst left
    let newBlocks := (GCM63ByteCheckedAttack63.packetFromBytes
      aad changed leftTag).blocks
    ∃ (nonempty : GF128WordPolynomial.trimWords
        (GCM63ByteHostRoute63.byteCoefficientsWithWork
          aad left right leftTag rightTag).1 ≠ [])
      (chosenAad chosenLeft chosenRight chosenLength : Word)
      (forged : GCM63Forgery.Packet),
      GCM63CheckedCertificate63.attackChecked
        (capture key nonce aad leftPlain)
        (capture key nonce aad rightPlain)
        (capture key nonce aad thirdPlain)
        newBlocks
        (capture key nonce aad chosenZero).tag
        (capture key nonce aad chosenHigh).tag
        (GF128Power.inverseWord (chosenLeft ^^^ chosenRight)) =
          some forged ∧
      receiverAccepts key nonce aad changed
        (GF128Bit.fieldToBlock forged.tag) = true ∧
      forged ≠ capture key nonce aad leftPlain ∧
      fourStageBitCharge aad left right third
        leftTag rightTag thirdTag auth mask newBlocks
        chosenAad chosenLeft chosenRight chosenLength nonempty <=
          2544560012052751 := by
  dsimp only
  let stream := aesStream key nonce
  let auth := authenticationKey key
  let mask := tagMask key nonce
  let left := ciphertext stream leftPlain
  let right := ciphertext stream rightPlain
  let third := ciphertext stream thirdPlain
  let leftTag := tagBlock auth mask aad left
  let rightTag := tagBlock auth mask aad right
  let thirdTag := tagBlock auth mask aad third
  let changed := GCM63ChosenByteMutation63.flipFirst left
  let newBlocks := (GCM63ByteCheckedAttack63.packetFromBytes
    aad changed leftTag).blocks
  obtain ⟨chosenAad, chosenLeft, chosenRight, chosenLength,
    zeroFrame, highFrame, distinct⟩ :=
    captured_one_block_frames stream auth mask aad aadLength
  have zeroTag :
      (capture key nonce aad chosenZero).tag =
        mask ^^^ GCMNonceReuse.ghashWords auth
          [chosenAad, chosenLeft, chosenLength] := by
    have h := capture_authentic stream auth mask aad chosenZero
    rw [GCM63Forgery.authentic, zeroFrame] at h
    exact h
  have highTag :
      (capture key nonce aad chosenHigh).tag =
        mask ^^^ GCMNonceReuse.ghashWords auth
          [chosenAad, chosenRight, chosenLength] := by
    have h := capture_authentic stream auth mask aad chosenHigh
    rw [GCM63Forgery.authentic, highFrame] at h
    exact h
  have leftSize : left.length = 48 := by
    simpa [left] using (ciphertext_length stream leftPlain).trans leftLength
  have rightSize : right.length = 48 := by
    simpa [right] using (ciphertext_length stream rightPlain).trans rightLength
  have thirdSize : third.length = 48 := by
    simpa [third] using (ciphertext_length stream thirdPlain).trans thirdLength
  obtain ⟨firstLeft, firstRight⟩ :=
    chosen_capture_first_bytes stream leftPlain rightPlain
      leftLength rightLength leftFirst rightFirst
  have authenticLeft : GCM63Forgery.authentic auth mask
      (GCM63ByteCheckedAttack63.packetFromBytes aad left leftTag) := by
    exact capture_authentic stream auth mask aad leftPlain
  have authenticRight : GCM63Forgery.authentic auth mask
      (GCM63ByteCheckedAttack63.packetFromBytes aad right rightTag) := by
    exact capture_authentic stream auth mask aad rightPlain
  have authenticThird : GCM63Forgery.authentic auth mask
      (GCM63ByteCheckedAttack63.packetFromBytes aad third thirdTag) := by
    exact capture_authentic stream auth mask aad thirdPlain
  obtain ⟨nonempty, forged, result, authentic, fresh, charge⟩ :=
    chosen_attack_with_actual_flip_and_uniform_cap
      aad left right third leftTag rightTag thirdTag auth mask
      (stream 0) aadLength leftSize rightSize thirdSize
      firstLeft firstRight authenticLeft authenticRight authenticThird
      chosenAad chosenLeft chosenRight chosenLength distinct
  have actualResult :
      GCM63CheckedCertificate63.attackChecked
        (capture key nonce aad leftPlain)
        (capture key nonce aad rightPlain)
        (capture key nonce aad thirdPlain)
        newBlocks
        (capture key nonce aad chosenZero).tag
        (capture key nonce aad chosenHigh).tag
        (GF128Power.inverseWord (chosenLeft ^^^ chosenRight)) =
          some forged := by
    rw [zeroTag, highTag]
    exact result
  have blocksEq := checked_attack_some_blocks
    (capture key nonce aad leftPlain)
    (capture key nonce aad rightPlain)
    (capture key nonce aad thirdPlain)
    newBlocks
    (capture key nonce aad chosenZero).tag
    (capture key nonce aad chosenHigh).tag
    (GF128Power.inverseWord (chosenLeft ^^^ chosenRight))
    forged actualResult
  have blocksZero : forged.blocks =
      (GCM63ByteCheckedAttack63.packetFromBytes aad changed 0).blocks := by
    simpa [newBlocks, GCM63ByteCheckedAttack63.packetFromBytes] using blocksEq
  have acceptedRaw := receiver_accepts_authentic_packet
    key nonce aad changed forged blocksZero authentic
  exact ⟨nonempty, chosenAad, chosenLeft, chosenRight,
    chosenLength, forged, actualResult, acceptedRaw, fresh, charge⟩

end Cryptopals.GCM63AesUniformCostJoin63
