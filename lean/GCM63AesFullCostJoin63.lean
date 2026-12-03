import GCM63AesCounterModel63
import GCM63ByteFullCostJoin63

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! All named Challenge 63 work categories on one actual AES-generated
transcript and its accepted fresh packet. The host category remains mixed
bit-position and controller-cell units; no conversion is assumed. -/
namespace Cryptopals.GCM63AesFullCostJoin63

open GCM63AesCounterModel63

abbrev Byte := ByteBlock128.Byte
abbrev Word := GF128Bit.Word
abbrev State := AES128.State

theorem captured_full_accounted_route
    (key : State) (nonce : Vector Byte 12)
    (aad leftPlain rightPlain thirdPlain : List Byte)
    (aadLength : aad.length = 9)
    (leftLength : leftPlain.length = 48)
    (rightLength : rightPlain.length = 48)
    (thirdLength : thirdPlain.length = 48)
    (leftFirst : leftPlain[0]'(by omega) = (84 : Byte))
    (rightFirst : rightPlain[0]'(by omega) = (65 : Byte)) :
    let stream := aesStream key nonce
    let left := GCM63CaptureModel63.ciphertext stream leftPlain
    let right := GCM63CaptureModel63.ciphertext stream rightPlain
    let changed := GCM63ChosenByteMutation63.flipFirst left
    let leftTag := GCM63CaptureModel63.tagBlock
      (authenticationKey key) (tagMask key nonce) aad left
    let rightTag := GCM63CaptureModel63.tagBlock
      (authenticationKey key) (tagMask key nonce) aad right
    let newBlocks := (GCM63ByteCheckedAttack63.packetFromBytes
      aad changed leftTag).blocks
    ∃ (nonempty : GF128WordPolynomial.trimWords
        (GCM63ByteHostRoute63.byteCoefficientsWithWork
          aad left right leftTag rightTag).1 ≠ []),
      ∃ (chosenLeft chosenRight : Word),
        ∃ (forged : GCM63Forgery.Packet),
          (GCM63ByteHostRoute63.hostFromBytesWithWork
            aad left right leftTag rightTag nonempty).2 ≤
              2544555801310450 ∧
          (GCM63CandidateScanBitWork63.recoverCheckedWithBitWork
            (capture key nonce aad leftPlain).blocks
            (capture key nonce aad rightPlain).blocks
            (capture key nonce aad thirdPlain).blocks
            (capture key nonce aad leftPlain).tag
            (capture key nonce aad rightPlain).tag
            (capture key nonce aad thirdPlain).tag
            (authenticationKey key)).2 ≤ 6925440 ∧
          (GCM63OneBlockBitWork63.recoverOneBlockWithFullWork
            chosenLeft chosenRight
            (capture key nonce aad GCM63CaptureModel63.chosenZero).tag
            (capture key nonce aad GCM63CaptureModel63.chosenHigh).tag).1 =
              authenticationKey key ∧
          (GCM63OneBlockBitWork63.recoverOneBlockWithFullWork
            chosenLeft chosenRight
            (capture key nonce aad GCM63CaptureModel63.chosenZero).tag
            (capture key nonce aad GCM63CaptureModel63.chosenHigh).tag).2 ≤
              44220672 ∧
          (GCM63ForgeBitWork63.forgeWithBitWork
            (authenticationKey key)
            (capture key nonce aad leftPlain) newBlocks).1 = forged ∧
          (GCM63ForgeBitWork63.forgeWithBitWork
            (authenticationKey key)
            (capture key nonce aad leftPlain) newBlocks).2 ≤ 1153792 ∧
          GCM63CheckedCertificate63.attackChecked
            (capture key nonce aad leftPlain)
            (capture key nonce aad rightPlain)
            (capture key nonce aad thirdPlain)
            newBlocks
            (capture key nonce aad GCM63CaptureModel63.chosenZero).tag
            (capture key nonce aad GCM63CaptureModel63.chosenHigh).tag
            (GF128Power.inverseWord (chosenLeft ^^^ chosenRight)) =
              some forged ∧
          receiverAccepts key nonce aad changed
            (GF128Bit.fieldToBlock forged.tag) = true ∧
          forged ≠ capture key nonce aad leftPlain := by
  dsimp only
  let stream := aesStream key nonce
  let h := authenticationKey key
  let mask := tagMask key nonce
  let left := GCM63CaptureModel63.ciphertext stream leftPlain
  let right := GCM63CaptureModel63.ciphertext stream rightPlain
  let third := GCM63CaptureModel63.ciphertext stream thirdPlain
  let changed := GCM63ChosenByteMutation63.flipFirst left
  let leftTag := GCM63CaptureModel63.tagBlock h mask aad left
  let rightTag := GCM63CaptureModel63.tagBlock h mask aad right
  let thirdTag := GCM63CaptureModel63.tagBlock h mask aad third
  let newBlocks :=
    (GCM63ByteCheckedAttack63.packetFromBytes aad changed leftTag).blocks
  have leftSize : left.length = 48 := by
    simpa [left, stream] using
      (GCM63CaptureModel63.ciphertext_length stream leftPlain).trans
        leftLength
  have rightSize : right.length = 48 := by
    simpa [right, stream] using
      (GCM63CaptureModel63.ciphertext_length stream rightPlain).trans
        rightLength
  have thirdSize : third.length = 48 := by
    simpa [third, stream] using
      (GCM63CaptureModel63.ciphertext_length stream thirdPlain).trans
        thirdLength
  obtain ⟨firstLeft, firstRight⟩ :=
    GCM63CaptureModel63.chosen_capture_first_bytes
      stream leftPlain rightPlain leftLength rightLength
      leftFirst rightFirst
  have authenticLeft : GCM63Forgery.authentic h mask
      (GCM63ByteCheckedAttack63.packetFromBytes aad left leftTag) := by
    exact capture_authentic key nonce aad leftPlain
  have authenticRight : GCM63Forgery.authentic h mask
      (GCM63ByteCheckedAttack63.packetFromBytes aad right rightTag) := by
    exact capture_authentic key nonce aad rightPlain
  have authenticThird : GCM63Forgery.authentic h mask
      (GCM63ByteCheckedAttack63.packetFromBytes aad third thirdTag) := by
    exact capture_authentic key nonce aad thirdPlain
  obtain ⟨aadWord, chosenLeft, chosenRight, lengthWord,
    zeroFrame, highFrame, distinct, recoveredPair, certificatePairCap⟩ :=
    GCM63CaptureModel63.chosen_pair_recovers_key_with_work
      stream h mask aad aadLength
  have zeroTag :
      (capture key nonce aad GCM63CaptureModel63.chosenZero).tag =
        mask ^^^ GCMNonceReuse.ghashWords h
          [aadWord, chosenLeft, lengthWord] := by
    have genuine := capture_authentic key nonce aad
      GCM63CaptureModel63.chosenZero
    unfold GCM63Forgery.authentic at genuine
    change (GCM63CaptureModel63.capture stream h mask aad
      GCM63CaptureModel63.chosenZero).tag =
        mask ^^^ GCMNonceReuse.ghashWords h
          (GCM63CaptureModel63.capture stream h mask aad
            GCM63CaptureModel63.chosenZero).blocks at genuine
    rw [zeroFrame] at genuine
    exact genuine
  have highTag :
      (capture key nonce aad GCM63CaptureModel63.chosenHigh).tag =
        mask ^^^ GCMNonceReuse.ghashWords h
          [aadWord, chosenRight, lengthWord] := by
    have genuine := capture_authentic key nonce aad
      GCM63CaptureModel63.chosenHigh
    unfold GCM63Forgery.authentic at genuine
    change (GCM63CaptureModel63.capture stream h mask aad
      GCM63CaptureModel63.chosenHigh).tag =
        mask ^^^ GCMNonceReuse.ghashWords h
          (GCM63CaptureModel63.capture stream h mask aad
            GCM63CaptureModel63.chosenHigh).blocks at genuine
    rw [highFrame] at genuine
    exact genuine
  obtain ⟨newLength, different⟩ :=
    GCM63ChosenByteMutation63.flip_first_packet_length_and_change
      aad left leftTag aadLength leftSize
  obtain ⟨nonempty, forged, result, authentic, fresh, hostCap,
    scanCap, certificateCap, recovered, forgedEq, forgeCap⟩ :=
    GCM63ByteFullCostJoin63.chosen_byte_attack_with_charged_scan_and_certificate
      aad left right third leftTag rightTag thirdTag h mask newBlocks
      (stream 0) aadLength leftSize rightSize thirdSize
      firstLeft firstRight authenticLeft authenticRight authenticThird
      different aadWord chosenLeft chosenRight lengthWord distinct newLength
  have blocksEq := GCM63AesCounterModel63.checked_attack_some_blocks
    (capture key nonce aad leftPlain)
    (capture key nonce aad rightPlain)
    (capture key nonce aad thirdPlain)
    newBlocks
    (mask ^^^ GCMNonceReuse.ghashWords h
      [aadWord, chosenLeft, lengthWord])
    (mask ^^^ GCMNonceReuse.ghashWords h
      [aadWord, chosenRight, lengthWord])
    (GF128Power.inverseWord (chosenLeft ^^^ chosenRight))
    forged result
  have blocksZero :
      forged.blocks =
        (GCM63ByteCheckedAttack63.packetFromBytes aad changed 0).blocks := by
    simpa [newBlocks, GCM63ByteCheckedAttack63.packetFromBytes] using blocksEq
  have acceptedRaw :=
    GCM63AesCounterModel63.receiver_accepts_authentic_packet
      key nonce aad changed forged blocksZero authentic
  have actualResult :
      GCM63CheckedCertificate63.attackChecked
        (capture key nonce aad leftPlain)
        (capture key nonce aad rightPlain)
        (capture key nonce aad thirdPlain) newBlocks
        (capture key nonce aad GCM63CaptureModel63.chosenZero).tag
        (capture key nonce aad GCM63CaptureModel63.chosenHigh).tag
        (GF128Power.inverseWord (chosenLeft ^^^ chosenRight)) =
          some forged := by
    rw [zeroTag, highTag]
    exact result
  exact ⟨nonempty, chosenLeft, chosenRight, forged,
    hostCap, scanCap, recoveredPair, certificatePairCap,
    forgedEq, forgeCap, actualResult, acceptedRaw, fresh⟩

end Cryptopals.GCM63AesFullCostJoin63