import GF128WordRoot

namespace Cryptopals.GF128WordRoot

open GF128WordPolynomial
open GF128WordFullFactorization

/-- Distinct one-block ciphertexts with the same AAD and length determine the
    key uniquely: no third packet or probabilistic root disambiguation is needed. -/
theorem oneBlock_consistent_implies_key
    (aad left right length mask key candidate : Word)
    (distinct : left ≠ right)
    (consistent :
      recoveredMask candidate
        ([aad, left, length],
          mask ^^^ GCMNonceReuse.ghashWords key [aad, left, length]) =
      recoveredMask candidate
        ([aad, right, length],
          mask ^^^ GCMNonceReuse.ghashWords key [aad, right, length])) :
    candidate = key := by
  have relation :
      GCMNonceReuse.ghashWords key [aad, left, length] ^^^
        GCMNonceReuse.ghashWords key [aad, right, length] =
      GCMNonceReuse.ghashWords candidate [aad, left, length] ^^^
        GCMNonceReuse.ghashWords candidate [aad, right, length] := by
    apply GF128Rabin.wordToField_injective
    have h := congrArg GF128Rabin.wordToField consistent
    simp only [recoveredMask, GF128Rabin.word_xor_refines_field] at h ⊢
    have twoZero : (2 : Field) = 0 := CharTwo.two_eq_zero
    linear_combination h +
      (GF128Rabin.wordToField (GCMNonceReuse.ghashWords key [aad, right, length]) -
        GF128Rabin.wordToField (GCMNonceReuse.ghashWords candidate [aad, left, length])) *
          twoZero
  have keyDifference :
      GCMNonceReuse.ghashWords key [aad, left, length] ^^^
        GCMNonceReuse.ghashWords key [aad, right, length] =
      GF128Bit.multiply (left ^^^ right) (GF128Bit.multiply key key) := by
    simpa using GCMNonceReuse.ghashWords_one_block_difference
      aad left right length 0 key
  have candidateDifference :
      GCMNonceReuse.ghashWords candidate [aad, left, length] ^^^
        GCMNonceReuse.ghashWords candidate [aad, right, length] =
      GF128Bit.multiply (left ^^^ right)
        (GF128Bit.multiply candidate candidate) := by
    simpa using GCMNonceReuse.ghashWords_one_block_difference
      aad left right length 0 candidate
  rw [keyDifference, candidateDifference] at relation
  have differenceNonzero : left ^^^ right ≠ 0 := by
    intro zero
    exact distinct (BitVec.xor_eq_zero_iff.mp zero)
  have fieldDifferenceNonzero :
      GF128Rabin.wordToField (left ^^^ right) ≠ 0 := by
    intro zero
    exact differenceNonzero ((GF128Rabin.wordToField_eq_zero_iff _).mp zero)
  have fieldRelation := congrArg GF128Rabin.wordToField relation
  simp only [GF128Rabin.word_multiply_refines_field] at fieldRelation
  have squareEqual :
      GF128Rabin.wordToField (GF128Bit.multiply candidate candidate) =
        GF128Rabin.wordToField (GF128Bit.multiply key key) := by
    simp only [GF128Rabin.word_multiply_refines_field]
    exact (mul_left_cancel₀ fieldDifferenceNonzero fieldRelation).symm
  apply GF128Rabin.word_squaring_injective
  exact GF128Rabin.wordToField_injective squareEqual

/-- The executable candidate predicate inherits deterministic uniqueness as
    soon as the comparison list includes the distinct one-block packet. -/
theorem candidateConsistent_oneBlock_unique
    (aad left right length mask key candidate : Word)
    (others : List (List Word × Word))
    (distinct : left ≠ right)
    (member :
      ([aad, right, length],
        mask ^^^ GCMNonceReuse.ghashWords key [aad, right, length]) ∈ others)
    (consistent :
      candidateConsistent candidate
        ([aad, left, length],
          mask ^^^ GCMNonceReuse.ghashWords key [aad, left, length])
        others = true) :
    candidate = key := by
  apply oneBlock_consistent_implies_key aad left right length mask key candidate
    distinct
  change decide (∀ packet ∈ others,
    recoveredMask candidate packet =
      recoveredMask candidate
        ([aad, left, length],
          mask ^^^ GCMNonceReuse.ghashWords key [aad, left, length])) = true
    at consistent
  exact ((decide_eq_true_eq.mp consistent) _ member).symm

theorem oneBlock_difference_nonempty (aad left right length tagDifference : Word)
    (distinct : left ≠ right) :
    trimWords (GCMNonceReuse.authenticationPolynomialWords
      [aad, left, length] [aad, right, length] tagDifference) ≠ [] := by
  simp [GCMNonceReuse.authenticationPolynomialWords, trimWords, distinct]

/-- For the chosen one-block transcript pair, the complete factor-and-select
    pipeline returns the true key whenever its difference polynomial is nonzero.
    The third authentic packet imposes no additional uniqueness premise. -/
theorem recoverKeyFromThree_oneBlock_correct
    (aad left right length mask key leftTag rightTag thirdTag : Word)
    (third : List Word)
    (distinct : left ≠ right)
    (leftAuthentic : leftTag =
      mask ^^^ GCMNonceReuse.ghashWords key [aad, left, length])
    (rightAuthentic : rightTag =
      mask ^^^ GCMNonceReuse.ghashWords key [aad, right, length])
    (thirdAuthentic : thirdTag =
      mask ^^^ GCMNonceReuse.ghashWords key third)
    (nonempty : trimWords (GCMNonceReuse.authenticationPolynomialWords
      [aad, left, length] [aad, right, length]
        (leftTag ^^^ rightTag)) ≠ []) :
    recoverKeyFromThree [aad, left, length] [aad, right, length] third
      leftTag rightTag thirdTag nonempty = some key := by
  subst leftTag
  subst rightTag
  apply recoverKeyFromThree_correct
    [aad, left, length] [aad, right, length] third
    (mask ^^^ GCMNonceReuse.ghashWords key [aad, left, length])
    (mask ^^^ GCMNonceReuse.ghashWords key [aad, right, length])
    thirdTag mask key rfl rfl rfl thirdAuthentic nonempty
  intro candidate _ consistent
  exact candidateConsistent_oneBlock_unique aad left right length mask key
    candidate _ distinct (by simp) consistent

theorem recoverKeyFromThree_oneBlock_total
    (aad left right length mask key leftTag rightTag thirdTag : Word)
    (third : List Word)
    (distinct : left ≠ right)
    (leftAuthentic : leftTag =
      mask ^^^ GCMNonceReuse.ghashWords key [aad, left, length])
    (rightAuthentic : rightTag =
      mask ^^^ GCMNonceReuse.ghashWords key [aad, right, length])
    (thirdAuthentic : thirdTag =
      mask ^^^ GCMNonceReuse.ghashWords key third) :
    recoverKeyFromThree [aad, left, length] [aad, right, length] third
      leftTag rightTag thirdTag
      (oneBlock_difference_nonempty aad left right length
        (leftTag ^^^ rightTag) distinct) = some key := by
  exact recoverKeyFromThree_oneBlock_correct aad left right length mask key
    leftTag rightTag thirdTag third distinct leftAuthentic rightAuthentic
    thirdAuthentic
      (oneBlock_difference_nonempty aad left right length
        (leftTag ^^^ rightTag) distinct)

/-- Host-shaped hybrid: factor the rich multi-block equation, then use a
    separately chosen one-block differential as an exact root certificate. -/
def recoverKeyWithCertificate (left right third : List Word)
    (leftTag rightTag thirdTag certificate : Word)
    (nonempty : trimWords (GCMNonceReuse.authenticationPolynomialWords
      left right (leftTag ^^^ rightTag)) ≠ []) : Option Word :=
  let coefficients := GCMNonceReuse.authenticationPolynomialWords
    left right (leftTag ^^^ rightTag)
  let candidates := linearCandidateWords (factorWords coefficients nonempty)
  if decide (certificate ∈ candidates) &&
      candidateConsistent certificate (left, leftTag)
        [(right, rightTag), (third, thirdTag)]
    then some certificate else none

theorem recoverKeyWithCertificate_correct
    (left right third : List Word)
    (leftTag rightTag thirdTag mask key : Word)
    (sameLength : left.length = right.length)
    (leftAuthentic : leftTag = mask ^^^ GCMNonceReuse.ghashWords key left)
    (rightAuthentic : rightTag = mask ^^^ GCMNonceReuse.ghashWords key right)
    (thirdAuthentic : thirdTag = mask ^^^ GCMNonceReuse.ghashWords key third)
    (nonempty : trimWords (GCMNonceReuse.authenticationPolynomialWords
      left right (leftTag ^^^ rightTag)) ≠ []) :
    recoverKeyWithCertificate left right third
      leftTag rightTag thirdTag key nonempty = some key := by
  have member := true_key_in_linear_candidates left right
    leftTag rightTag mask key sameLength leftAuthentic
      rightAuthentic nonempty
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
  simp [recoverKeyWithCertificate, member, consistent]

def chosenOneBlockCertificate (leftTag rightTag inverse : Word) : Word :=
  GF128Bit.squareIter 127
    (GF128Bit.multiply (leftTag ^^^ rightTag) inverse)

theorem chosenOneBlockCertificate_correct
    (aad left right length mask key inverse : Word)
    (inverseCorrect :
      GF128Bit.multiply (left ^^^ right) inverse = 1) :
    chosenOneBlockCertificate
      (mask ^^^ GCMNonceReuse.ghashWords key [aad, left, length])
      (mask ^^^ GCMNonceReuse.ghashWords key [aad, right, length])
      inverse = key := by
  simp only [chosenOneBlockCertificate,
    GCMNonceReuse.ghashWords_one_block_difference]
  rw [GF128Rabin.word_multiply_comm (left ^^^ right)
    (GF128Bit.multiply key key), GF128Rabin.word_multiply_assoc,
    inverseCorrect, GF128Bit.multiply_one_right]
  apply GF128Rabin.word_squaring_injective
  exact GF128Rabin.square_root_correct (GF128Bit.multiply key key)

/-- The multi-block factorization plus an independently chosen one-block
    differential returns the key without assuming the third transcript
    distinguishes the other algebraic roots. -/
theorem recoverKeyWithChosenPair_correct
    (left right third : List Word)
    (leftTag rightTag thirdTag mask key : Word)
    (sameLength : left.length = right.length)
    (leftAuthentic : leftTag = mask ^^^ GCMNonceReuse.ghashWords key left)
    (rightAuthentic : rightTag = mask ^^^ GCMNonceReuse.ghashWords key right)
    (thirdAuthentic : thirdTag = mask ^^^ GCMNonceReuse.ghashWords key third)
    (nonempty : trimWords (GCMNonceReuse.authenticationPolynomialWords
      left right (leftTag ^^^ rightTag)) ≠ [])
    (aad chosenLeft chosenRight length inverse : Word)
    (inverseCorrect :
      GF128Bit.multiply (chosenLeft ^^^ chosenRight) inverse = 1) :
    recoverKeyWithCertificate left right third leftTag rightTag thirdTag
      (chosenOneBlockCertificate
        (mask ^^^ GCMNonceReuse.ghashWords key
          [aad, chosenLeft, length])
        (mask ^^^ GCMNonceReuse.ghashWords key
          [aad, chosenRight, length]) inverse) nonempty = some key := by
  rw [chosenOneBlockCertificate_correct aad chosenLeft chosenRight
    length mask key inverse inverseCorrect]
  exact recoverKeyWithCertificate_correct left right third
    leftTag rightTag thirdTag mask key sameLength
    leftAuthentic rightAuthentic thirdAuthentic nonempty

end Cryptopals.GF128WordRoot
