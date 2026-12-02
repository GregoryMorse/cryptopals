import GCM63Forgery
import PolynomialWordRootReadout63

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! The checked source factorizer, rather than the separate reference
factorizer, contains the true GCM key among its computed linear roots. -/
namespace Cryptopals.GCM63CheckedCertificate63

open GF128WordPolynomial
open PolynomialWordRootReadout63
open GF128WordRoot
open GCM63Forgery

abbrev Word := GF128Bit.Word

def checkedCoefficients (left right : List Word)
    (leftTag rightTag : Word) : List Word :=
  GCMNonceReuse.authenticationPolynomialWords
    left right (leftTag ^^^ rightTag)

theorem true_key_in_checked_roots
    (left right : List Word) (leftTag rightTag mask key : Word)
    (sameLength : left.length = right.length)
    (leftAuthentic : leftTag = mask ^^^ GCMNonceReuse.ghashWords key left)
    (rightAuthentic : rightTag = mask ^^^ GCMNonceReuse.ghashWords key right)
    (nonempty : trimWords
      (checkedCoefficients left right leftTag rightTag) ≠ []) :
    ∃ roots,
      computedWordRoots (checkedCoefficients left right leftTag rightTag) =
        some roots ∧
      key ∈ roots.map Prod.fst := by
  let coefficients := checkedCoefficients left right leftTag rightTag
  let result := PolynomialFinalSort63.factorNonzero coefficients nonempty
  have accepted : PolynomialPostcondition63.factor coefficients =
      some result :=
    PolynomialPostcondition63.factor_accepts coefficients nonempty
  have keyRoot : (denote coefficients).IsRoot
      (GF128Rabin.wordToField key) := by
    change (denote coefficients).eval (GF128Rabin.wordToField key) = 0
    exact GF128WordRoot.true_key_denote_root left right
      leftTag rightTag mask key sameLength leftAuthentic rightAuthentic
  obtain ⟨exponent, rootMember⟩ :=
    (PolynomialComputedRoots.result_root_iff accepted
      (GF128Rabin.wordToField key)).mp keyRoot
  have mapped := roots_of_result_word_refines result
    (accepted_factor_good accepted)
  have mappedMember : (GF128Rabin.wordToField key, exponent) ∈
      (rootsOfResultWord result).map
        (fun entry => (GF128Rabin.wordToField entry.1, entry.2)) := by
    rw [mapped]
    exact rootMember
  obtain ⟨entry, entryMember, entryEqual⟩ :=
    List.mem_map.mp mappedMember
  have wordEqual : entry.1 = key :=
    GF128Rabin.wordToField_injective (by
      simpa using congrArg Prod.fst entryEqual)
  refine ⟨rootsOfResultWord result, ?_, ?_⟩
  · exact computed_word_roots_nonzero coefficients nonempty
  · exact List.mem_map.mpr ⟨entry, entryMember, wordEqual⟩

def recoverChecked (left right third : List Word)
    (leftTag rightTag thirdTag certificate : Word) : Option Word :=
  let coefficients := checkedCoefficients left right leftTag rightTag
  (computedWordRoots coefficients).bind fun roots =>
    let matching := (roots.map Prod.fst).filter fun candidate =>
      candidateConsistent candidate (left, leftTag)
        [(right, rightTag), (third, thirdTag)]
    if decide (certificate ∈ matching) then some certificate else none

theorem recover_checked_correct
    (left right third : List Word)
    (leftTag rightTag thirdTag mask key : Word)
    (sameLength : left.length = right.length)
    (leftAuthentic : leftTag = mask ^^^ GCMNonceReuse.ghashWords key left)
    (rightAuthentic : rightTag = mask ^^^ GCMNonceReuse.ghashWords key right)
    (thirdAuthentic : thirdTag = mask ^^^ GCMNonceReuse.ghashWords key third)
    (nonempty : trimWords
      (checkedCoefficients left right leftTag rightTag) ≠ []) :
    recoverChecked left right third leftTag rightTag thirdTag key =
      some key := by
  obtain ⟨roots, rootsResult, member⟩ :=
    true_key_in_checked_roots left right leftTag rightTag mask key
      sameLength leftAuthentic rightAuthentic nonempty
  have othersAuthentic : ∀ packet ∈
      [(right, rightTag), (third, thirdTag)],
      packet.2 = mask ^^^ GCMNonceReuse.ghashWords key packet.1 := by
    intro packet listed
    simp at listed
    rcases listed with first | last
    · subst packet
      exact rightAuthentic
    · subst packet
      exact thirdAuthentic
  have consistent := candidateConsistent_true_key key mask
    (left, leftTag) [(right, rightTag), (third, thirdTag)]
    leftAuthentic othersAuthentic
  simp [recoverChecked, rootsResult, member, consistent]

def attackChecked (left right third : Packet)
    (newBlocks : List Word)
    (chosenLeftTag chosenRightTag inverse : Word) : Option Packet :=
  (recoverChecked left.blocks right.blocks third.blocks
    left.tag right.tag third.tag
    (chosenOneBlockCertificate chosenLeftTag chosenRightTag inverse)).map
      (fun key => forge key left newBlocks)

theorem attack_checked_accepts_fresh
    (left right third : Packet) (newBlocks : List Word)
    (key mask : Word)
    (sameLength : left.blocks.length = right.blocks.length)
    (leftAuthentic : authentic key mask left)
    (rightAuthentic : authentic key mask right)
    (thirdAuthentic : authentic key mask third)
    (nonempty : trimWords
      (checkedCoefficients left.blocks right.blocks left.tag right.tag) ≠ [])
    (different : newBlocks ≠ left.blocks)
    (aad chosenLeft chosenRight length inverse : Word)
    (inverseCorrect :
      GF128Bit.multiply (chosenLeft ^^^ chosenRight) inverse = 1) :
    ∃ forged,
      attackChecked left right third newBlocks
        (mask ^^^ GCMNonceReuse.ghashWords key
          [aad, chosenLeft, length])
        (mask ^^^ GCMNonceReuse.ghashWords key
          [aad, chosenRight, length]) inverse = some forged ∧
      authentic key mask forged ∧ forged ≠ left := by
  have certificate := chosenOneBlockCertificate_correct
    aad chosenLeft chosenRight length mask key inverse inverseCorrect
  have recovered : recoverChecked left.blocks right.blocks third.blocks
      left.tag right.tag third.tag
      (chosenOneBlockCertificate
        (mask ^^^ GCMNonceReuse.ghashWords key
          [aad, chosenLeft, length])
        (mask ^^^ GCMNonceReuse.ghashWords key
          [aad, chosenRight, length]) inverse) = some key := by
    rw [certificate]
    exact recover_checked_correct left.blocks right.blocks third.blocks
      left.tag right.tag third.tag mask key sameLength
      leftAuthentic rightAuthentic thirdAuthentic nonempty
  refine ⟨forge key left newBlocks, ?_,
    forge_authentic key mask left newBlocks leftAuthentic,
    forge_fresh key left newBlocks different⟩
  simp [attackChecked, recovered]

end Cryptopals.GCM63CheckedCertificate63