import GCM63ByteAdmission63
import GCM63CheckedCertificate63

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! Compose the byte-derived challenge transcript with checked factorization,
its one-block certificate and the accepted fresh packet result. -/
namespace Cryptopals.GCM63ByteCheckedAttack63

abbrev Byte := ByteBlock128.Byte
abbrev Word := GF128Bit.Word

def packetFromBytes (aad ciphertext : List Byte) (tag : Word) :
    GCM63Forgery.Packet :=
  ⟨(GCM63ByteFramingWork63.framedWithSteps aad ciphertext).1,
    (GF128HostConversionWork63.reverseBlockWithSteps tag).1⟩

theorem checked_coefficients_eq_byte_route
    (aad left right : List Byte) (leftTag rightTag : Word) :
    GCM63CheckedCertificate63.checkedCoefficients
      (packetFromBytes aad left leftTag).blocks
      (packetFromBytes aad right rightTag).blocks
      (packetFromBytes aad left leftTag).tag
      (packetFromBytes aad right rightTag).tag =
    (GCM63ByteHostRoute63.byteCoefficientsWithWork
      aad left right leftTag rightTag).1 := by
  unfold packetFromBytes GCM63ByteHostRoute63.byteCoefficientsWithWork
    GCM63CheckedCertificate63.checkedCoefficients
  dsimp only
  rw [GCM63PolynomialConstructionWork63.authentication_polynomial_result]

theorem chosen_framed_lengths
    (aad left right : List Byte)
    (aadLength : aad.length = 9)
    (leftLength : left.length = 48)
    (rightLength : right.length = 48) :
    (packetFromBytes aad left 0).blocks.length =
      (packetFromBytes aad right 0).blocks.length := by
  simp only [packetFromBytes]
  rw [GCM63ByteFramingWork63.framed_result,
    GCM63ByteFramingWork63.framed_result]
  simp [GCM63FramedPolynomial.pythonFramed,
    GCM63FramedPolynomial.rawFramed,
    ByteBlock128.block_count, aadLength, leftLength, rightLength]

theorem byte_checked_attack_accepts_fresh
    (aad left right third : List Byte)
    (leftTag rightTag thirdTag : Word)
    (key mask : Word) (newBlocks : List Word)
    (stream : Byte)
    (aadLength : aad.length = 9)
    (leftLength : left.length = 48)
    (rightLength : right.length = 48)
    (leftFirst : left[0]'(by omega) = (84 : Byte) ^^^ stream)
    (rightFirst : right[0]'(by omega) = (65 : Byte) ^^^ stream)
    (leftAuthentic : GCM63Forgery.authentic key mask
      (packetFromBytes aad left leftTag))
    (rightAuthentic : GCM63Forgery.authentic key mask
      (packetFromBytes aad right rightTag))
    (thirdAuthentic : GCM63Forgery.authentic key mask
      (packetFromBytes aad third thirdTag))
    (different : newBlocks ≠ (packetFromBytes aad left leftTag).blocks)
    (chosenAad chosenLeft chosenRight chosenLength inverse : Word)
    (inverseCorrect :
      GF128Bit.multiply (chosenLeft ^^^ chosenRight) inverse = 1) :
    ∃ (nonempty : GF128WordPolynomial.trimWords
        (GCM63ByteHostRoute63.byteCoefficientsWithWork
          aad left right leftTag rightTag).1 ≠ [])
      (forged : GCM63Forgery.Packet),
      GCM63CheckedCertificate63.attackChecked
        (packetFromBytes aad left leftTag)
        (packetFromBytes aad right rightTag)
        (packetFromBytes aad third thirdTag) newBlocks
        (mask ^^^ GCMNonceReuse.ghashWords key
          [chosenAad, chosenLeft, chosenLength])
        (mask ^^^ GCMNonceReuse.ghashWords key
          [chosenAad, chosenRight, chosenLength]) inverse = some forged ∧
      GCM63Forgery.authentic key mask forged ∧
      forged ≠ packetFromBytes aad left leftTag ∧
      (GCM63ByteHostRoute63.hostFromBytesWithWork
        aad left right leftTag rightTag nonempty).2 ≤
          2544555801310450 := by
  obtain ⟨nonempty, _, cap⟩ :=
    GCM63ByteAdmission63.chosen_byte_host_cap_from_common_stream
      aad left right leftTag rightTag stream
      aadLength leftLength rightLength leftFirst rightFirst
  have checkedNonempty : GF128WordPolynomial.trimWords
      (GCM63CheckedCertificate63.checkedCoefficients
        (packetFromBytes aad left leftTag).blocks
        (packetFromBytes aad right rightTag).blocks
        (packetFromBytes aad left leftTag).tag
        (packetFromBytes aad right rightTag).tag) ≠ [] := by
    rw [checked_coefficients_eq_byte_route]
    exact nonempty
  have sameLength : (packetFromBytes aad left leftTag).blocks.length =
      (packetFromBytes aad right rightTag).blocks.length := by
    simpa [packetFromBytes] using
      chosen_framed_lengths aad left right aadLength leftLength rightLength
  obtain ⟨forged, result, accepted, fresh⟩ :=
    GCM63CheckedCertificate63.attack_checked_accepts_fresh
      (packetFromBytes aad left leftTag)
      (packetFromBytes aad right rightTag)
      (packetFromBytes aad third thirdTag) newBlocks
      key mask sameLength leftAuthentic rightAuthentic
      thirdAuthentic checkedNonempty different
      chosenAad chosenLeft chosenRight chosenLength inverse inverseCorrect
  exact ⟨nonempty, forged, result, accepted, fresh, cap⟩

end Cryptopals.GCM63ByteCheckedAttack63