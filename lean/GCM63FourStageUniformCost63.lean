import GCM63ByteFullCostJoin63
import GCM63ChosenByteMutation63
import GCM63ByteUniformAccountedWork63

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! One accepted forged packet with a uniform accounted bit charge for raw
byte factorization, candidate scan, one-block key certificate and forging. -/
namespace Cryptopals.GCM63FourStageUniformCost63

open GCM63ByteUniformAccountedWork63

abbrev Byte := ByteBlock128.Byte
abbrev Word := GF128Bit.Word

noncomputable def fourStageBitCharge
    (aad left right third : List Byte)
    (leftTag rightTag thirdTag key mask : Word)
    (newBlocks : List Word)
    (chosenAad chosenLeft chosenRight chosenLength : Word)
    (nonempty : GF128WordPolynomial.trimWords
      (GCM63ByteHostRoute63.byteCoefficientsWithWork
        aad left right leftTag rightTag).1 ≠ []) : Nat :=
  byteUniformCharge aad left right leftTag rightTag nonempty +
  (GCM63CandidateScanBitWork63.recoverCheckedWithBitWork
    (GCM63ByteCheckedAttack63.packetFromBytes aad left leftTag).blocks
    (GCM63ByteCheckedAttack63.packetFromBytes aad right rightTag).blocks
    (GCM63ByteCheckedAttack63.packetFromBytes aad third thirdTag).blocks
    (GCM63ByteCheckedAttack63.packetFromBytes aad left leftTag).tag
    (GCM63ByteCheckedAttack63.packetFromBytes aad right rightTag).tag
    (GCM63ByteCheckedAttack63.packetFromBytes aad third thirdTag).tag
    key).2 +
  (GCM63OneBlockBitWork63.recoverOneBlockWithFullWork
    chosenLeft chosenRight
    (mask ^^^ GCMNonceReuse.ghashWords key
      [chosenAad, chosenLeft, chosenLength])
    (mask ^^^ GCMNonceReuse.ghashWords key
      [chosenAad, chosenRight, chosenLength])).2 +
  (GCM63ForgeBitWork63.forgeWithBitWork key
    (GCM63ByteCheckedAttack63.packetFromBytes aad left leftTag)
    newBlocks).2

theorem chosen_attack_with_four_stage_uniform_cap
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
      forged ≠ GCM63ByteCheckedAttack63.packetFromBytes aad left leftTag ∧
      (GCM63ForgeBitWork63.forgeWithBitWork key
        (GCM63ByteCheckedAttack63.packetFromBytes
          aad left leftTag) newBlocks).1 = forged ∧
      fourStageBitCharge aad left right third
        leftTag rightTag thirdTag key mask newBlocks
        chosenAad chosenLeft chosenRight chosenLength nonempty <=
          2544560018553103 := by
  obtain ⟨nonempty, forged, result, authentic, fresh, _hostCap,
    candidateCap, certificateCap, _certificateResult,
    forgeResult, forgeCap⟩ :=
    GCM63ByteFullCostJoin63.chosen_byte_attack_with_charged_scan_and_certificate
      aad left right third leftTag rightTag thirdTag key mask
      newBlocks stream aadLength leftLength rightLength thirdLength
      leftFirst rightFirst leftAuthentic rightAuthentic thirdAuthentic
      different chosenAad chosenLeft chosenRight chosenLength
      chosenDistinct newLength
  obtain ⟨uniformNonempty, _hostResult, uniformCap⟩ :=
    chosen_byte_uniform_cap_from_common_stream
      aad left right leftTag rightTag stream
      aadLength leftLength rightLength leftFirst rightFirst
  have sameCap : byteUniformCharge aad left right leftTag rightTag nonempty <=
      2544559966253199 := by
    simpa using uniformCap
  refine ⟨nonempty, forged, result, authentic, fresh, forgeResult, ?_⟩
  unfold fourStageBitCharge
  omega

theorem chosen_attack_with_actual_flip_and_uniform_cap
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
    ∃ (nonempty : GF128WordPolynomial.trimWords
        (GCM63ByteHostRoute63.byteCoefficientsWithWork
          aad left right leftTag rightTag).1 ≠ [])
      (forged : GCM63Forgery.Packet),
      GCM63CheckedCertificate63.attackChecked
        (GCM63ByteCheckedAttack63.packetFromBytes aad left leftTag)
        (GCM63ByteCheckedAttack63.packetFromBytes aad right rightTag)
        (GCM63ByteCheckedAttack63.packetFromBytes aad third thirdTag)
        (GCM63ByteCheckedAttack63.packetFromBytes aad
          (GCM63ChosenByteMutation63.flipFirst left) leftTag).blocks
        (mask ^^^ GCMNonceReuse.ghashWords key
          [chosenAad, chosenLeft, chosenLength])
        (mask ^^^ GCMNonceReuse.ghashWords key
          [chosenAad, chosenRight, chosenLength])
        (GF128Power.inverseWord (chosenLeft ^^^ chosenRight)) =
          some forged ∧
      GCM63Forgery.authentic key mask forged ∧
      forged ≠ GCM63ByteCheckedAttack63.packetFromBytes aad left leftTag ∧
      fourStageBitCharge aad left right third
        leftTag rightTag thirdTag key mask
        (GCM63ByteCheckedAttack63.packetFromBytes aad
          (GCM63ChosenByteMutation63.flipFirst left) leftTag).blocks
        chosenAad chosenLeft chosenRight chosenLength nonempty <=
          2544560018553103 := by
  obtain ⟨newLength, different⟩ :=
    GCM63ChosenByteMutation63.flip_first_packet_length_and_change
      aad left leftTag aadLength leftLength
  obtain ⟨nonempty, forged, result, authentic, fresh, _, charge⟩ :=
    chosen_attack_with_four_stage_uniform_cap
      aad left right third leftTag rightTag thirdTag key mask
      (GCM63ByteCheckedAttack63.packetFromBytes aad
        (GCM63ChosenByteMutation63.flipFirst left) leftTag).blocks
      stream aadLength leftLength rightLength thirdLength
      leftFirst rightFirst leftAuthentic rightAuthentic thirdAuthentic
      different chosenAad chosenLeft chosenRight chosenLength
      chosenDistinct newLength
  exact ⟨nonempty, forged, result, authentic, fresh, charge⟩

end Cryptopals.GCM63FourStageUniformCost63
