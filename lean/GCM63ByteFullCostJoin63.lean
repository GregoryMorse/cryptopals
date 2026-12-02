import GCM63ByteCandidateScanCap63
import GCM63OneBlockBitWork63
import GCM63ForgeBitWork63

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! One admitted transcript theorem joins the checked polynomial route,
full candidate mask scan, deterministic one-block certificate and fresh
packet result. The host factorization charge still has mixed units and
byte mutation and host source correspondence remain open. -/
namespace Cryptopals.GCM63ByteFullCostJoin63

abbrev Byte := ByteBlock128.Byte
abbrev Word := GF128Bit.Word

theorem attack_checked_returns_costed_forge
    (left right third : GCM63Forgery.Packet)
    (newBlocks : List Word) (key mask : Word)
    (sameLength : left.blocks.length = right.blocks.length)
    (leftAuthentic : GCM63Forgery.authentic key mask left)
    (rightAuthentic : GCM63Forgery.authentic key mask right)
    (thirdAuthentic : GCM63Forgery.authentic key mask third)
    (nonempty : GF128WordPolynomial.trimWords
      (GCM63CheckedCertificate63.checkedCoefficients
        left.blocks right.blocks left.tag right.tag) ≠ [])
    (aad chosenLeft chosenRight length : Word)
    (distinct : chosenLeft ≠ chosenRight) :
    GCM63CheckedCertificate63.attackChecked left right third newBlocks
      (mask ^^^ GCMNonceReuse.ghashWords key
        [aad, chosenLeft, length])
      (mask ^^^ GCMNonceReuse.ghashWords key
        [aad, chosenRight, length])
      (GF128Power.inverseWord (chosenLeft ^^^ chosenRight)) =
        some (GCM63ForgeBitWork63.forgeWithBitWork
          key left newBlocks).1 := by
  have differenceNonzero : chosenLeft ^^^ chosenRight ≠ 0 := by
    intro zero
    exact distinct (BitVec.xor_eq_zero_iff.mp zero)
  have certificate := GF128WordRoot.chosenOneBlockCertificate_correct
    aad chosenLeft chosenRight length mask key
    (GF128Power.inverseWord (chosenLeft ^^^ chosenRight))
    (GF128Power.inverseWord_correct
      (chosenLeft ^^^ chosenRight) differenceNonzero)
  have recovered := GCM63CheckedCertificate63.recover_checked_correct
    left.blocks right.blocks third.blocks left.tag right.tag third.tag
    mask key sameLength leftAuthentic rightAuthentic
    thirdAuthentic nonempty
  simp [GCM63CheckedCertificate63.attackChecked,
    certificate, recovered, GCM63ForgeBitWork63.forge_result]
theorem chosen_byte_attack_with_charged_scan_and_certificate
    (aad left right third : List Byte)
    (leftTag rightTag thirdTag : Word)
    (key mask : Word) (newBlocks : List Word)
    (stream : Byte)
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
    (different : newBlocks ≠
      (GCM63ByteCheckedAttack63.packetFromBytes
        aad left leftTag).blocks)
    (chosenAad chosenLeft chosenRight chosenLength : Word)
    (chosenDistinct : chosenLeft ≠ chosenRight)
    (newLength : newBlocks.length = 5) :
    ∃ (nonempty : GF128WordPolynomial.trimWords
        (GCM63ByteHostRoute63.byteCoefficientsWithWork
          aad left right leftTag rightTag).1 ≠ [])
      (forged : GCM63Forgery.Packet),
      GCM63CheckedCertificate63.attackChecked
        (GCM63ByteCheckedAttack63.packetFromBytes aad left leftTag)
        (GCM63ByteCheckedAttack63.packetFromBytes aad right rightTag)
        (GCM63ByteCheckedAttack63.packetFromBytes aad third thirdTag)
        newBlocks
        (mask ^^^ GCMNonceReuse.ghashWords key
          [chosenAad, chosenLeft, chosenLength])
        (mask ^^^ GCMNonceReuse.ghashWords key
          [chosenAad, chosenRight, chosenLength])
        (GF128Power.inverseWord (chosenLeft ^^^ chosenRight)) =
          some forged ∧
      GCM63Forgery.authentic key mask forged ∧
      forged ≠ GCM63ByteCheckedAttack63.packetFromBytes
        aad left leftTag ∧
      (GCM63ByteHostRoute63.hostFromBytesWithWork
        aad left right leftTag rightTag nonempty).2 ≤
          2544555801310450 ∧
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
        key).2 ≤ 6925440 ∧
      (GCM63OneBlockBitWork63.recoverOneBlockWithFullWork
        chosenLeft chosenRight
        (mask ^^^ GCMNonceReuse.ghashWords key
          [chosenAad, chosenLeft, chosenLength])
        (mask ^^^ GCMNonceReuse.ghashWords key
          [chosenAad, chosenRight, chosenLength])).2 ≤
            44220672 ∧
      (GCM63OneBlockBitWork63.recoverOneBlockWithFullWork
        chosenLeft chosenRight
        (mask ^^^ GCMNonceReuse.ghashWords key
          [chosenAad, chosenLeft, chosenLength])
        (mask ^^^ GCMNonceReuse.ghashWords key
          [chosenAad, chosenRight, chosenLength])).1 = key ∧
      (GCM63ForgeBitWork63.forgeWithBitWork key
        (GCM63ByteCheckedAttack63.packetFromBytes
          aad left leftTag) newBlocks).1 = forged ∧
      (GCM63ForgeBitWork63.forgeWithBitWork key
        (GCM63ByteCheckedAttack63.packetFromBytes
          aad left leftTag) newBlocks).2 ≤ 1153792 := by
  have differenceNonzero : chosenLeft ^^^ chosenRight ≠ 0 := by
    intro zero
    exact chosenDistinct (BitVec.xor_eq_zero_iff.mp zero)
  have inverseCorrect := GF128Power.inverseWord_correct
    (chosenLeft ^^^ chosenRight) differenceNonzero
  obtain ⟨nonempty, forged, result, accepted, fresh, hostCap⟩ :=
    GCM63ByteCheckedAttack63.byte_checked_attack_accepts_fresh
      aad left right third leftTag rightTag thirdTag key mask
      newBlocks stream aadLength leftLength rightLength
      leftFirst rightFirst leftAuthentic rightAuthentic
      thirdAuthentic different chosenAad chosenLeft chosenRight
      chosenLength (GF128Power.inverseWord
        (chosenLeft ^^^ chosenRight)) inverseCorrect
  have candidateCap :=
    GCM63ByteCandidateScanCap63.byte_checked_candidate_scan_cap
      aad left right third leftTag rightTag thirdTag key
      aadLength leftLength rightLength thirdLength nonempty
  have certificateCap :=
    GCM63OneBlockBitWork63.recover_one_block_charge_le
      chosenLeft chosenRight
      (mask ^^^ GCMNonceReuse.ghashWords key
        [chosenAad, chosenLeft, chosenLength])
      (mask ^^^ GCMNonceReuse.ghashWords key
        [chosenAad, chosenRight, chosenLength])
  have certificateResult :=
    GCM63OneBlockBitWork63.recovered_one_block_key
      chosenAad chosenLeft chosenRight chosenLength mask key
      chosenDistinct
  have forgeCap := GCM63ForgeBitWork63.forge_charge_le key
    (GCM63ByteCheckedAttack63.packetFromBytes aad left leftTag)
    newBlocks
    (GCM63ByteCandidateScanCap63.framed_length_five
      aad left aadLength leftLength leftTag) newLength
  have checkedNonempty : GF128WordPolynomial.trimWords
      (GCM63CheckedCertificate63.checkedCoefficients
        (GCM63ByteCheckedAttack63.packetFromBytes
          aad left leftTag).blocks
        (GCM63ByteCheckedAttack63.packetFromBytes
          aad right rightTag).blocks
        (GCM63ByteCheckedAttack63.packetFromBytes
          aad left leftTag).tag
        (GCM63ByteCheckedAttack63.packetFromBytes
          aad right rightTag).tag) ≠ [] := by
    rw [GCM63ByteCheckedAttack63.checked_coefficients_eq_byte_route]
    exact nonempty
  have sameLength :
      (GCM63ByteCheckedAttack63.packetFromBytes
        aad left leftTag).blocks.length =
      (GCM63ByteCheckedAttack63.packetFromBytes
        aad right rightTag).blocks.length := by
    simpa [GCM63ByteCheckedAttack63.packetFromBytes] using
      GCM63ByteCheckedAttack63.chosen_framed_lengths
        aad left right aadLength leftLength rightLength
  have forgeExact := attack_checked_returns_costed_forge
    (GCM63ByteCheckedAttack63.packetFromBytes aad left leftTag)
    (GCM63ByteCheckedAttack63.packetFromBytes aad right rightTag)
    (GCM63ByteCheckedAttack63.packetFromBytes aad third thirdTag)
    newBlocks key mask sameLength leftAuthentic rightAuthentic
    thirdAuthentic checkedNonempty chosenAad chosenLeft chosenRight
    chosenLength chosenDistinct
  have forgedIsCosted :
      (GCM63ForgeBitWork63.forgeWithBitWork key
        (GCM63ByteCheckedAttack63.packetFromBytes
          aad left leftTag) newBlocks).1 = forged :=
    (Option.some.inj (result.symm.trans forgeExact)).symm
  exact ⟨nonempty, forged, result, accepted, fresh, hostCap,
    candidateCap, certificateCap, certificateResult,
    forgedIsCosted, forgeCap⟩

end Cryptopals.GCM63ByteFullCostJoin63