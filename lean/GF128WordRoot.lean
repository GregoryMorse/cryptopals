import GF128WordFullFactorization
import Solution8_63

/-! The repeated-nonce GHASH coefficient list denotes the polynomial whose
    evaluation is checked by the executable 128-bit Horner loop. -/
namespace Cryptopals.GF128WordRoot

open Polynomial
open GF128WordPolynomial
open GF128WordDivision
open GF128WordFullFactorization

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField

theorem polynomialAt_refines_eval (coefficients : List Word) (h : Word) :
    GF128Rabin.wordToField
      (GCMNonceReuse.polynomialAt coefficients GF128Bit.multiply h) =
      (denote coefficients).eval (GF128Rabin.wordToField h) := by
  induction coefficients with
  | nil =>
      simpa [GCMNonceReuse.polynomialAt, denote] using
        (GF128Rabin.wordToField_eq_zero_iff (0#128)).2 rfl
  | cons coefficient rest inductionHypothesis =>
      change GF128Rabin.wordToField
          (coefficient ^^^ GF128Bit.multiply
            (GCMNonceReuse.polynomialAt rest GF128Bit.multiply h) h) =
        (denote (coefficient :: rest)).eval (GF128Rabin.wordToField h)
      rw [GF128Rabin.word_xor_refines_field,
        GF128Rabin.word_multiply_refines_field, inductionHypothesis]
      simp only [denote, eval_add, eval_C, eval_mul, eval_X]
      ring

/-- The true GCM authentication key is an algebraic root of the exact word
    polynomial passed to the factorization pipeline. -/
theorem true_key_denote_root
    (left right : List Word) (leftTag rightTag mask key : Word)
    (sameLength : left.length = right.length)
    (leftAuthentic : leftTag = mask ^^^ GCMNonceReuse.ghashWords key left)
    (rightAuthentic : rightTag = mask ^^^ GCMNonceReuse.ghashWords key right) :
    (denote (GCMNonceReuse.authenticationPolynomialWords
      left right (leftTag ^^^ rightTag))).eval
        (GF128Rabin.wordToField key) = 0 := by
  rw [← polynomialAt_refines_eval]
  rw [GCMNonceReuse.authenticationPolynomialWords_true_key_root
    left right leftTag rightTag mask key sameLength
    leftAuthentic rightAuthentic]
  exact (GF128Rabin.wordToField_eq_zero_iff 0).2 rfl

theorem factorProduct_root_has_leaf (factors : List (GF128WordEDF.EDFBucket × Nat))
    (h : Field) (root : (factorProduct factors).eval h = 0) :
    ∃ entry ∈ factors, (denote entry.1.value).eval h = 0 := by
  induction factors with
  | nil =>
      simp [factorProduct] at root
  | cons entry rest inductionHypothesis =>
      change (denote entry.1.value ^ entry.2 * factorProduct rest).eval h = 0
        at root
      rw [eval_mul, eval_pow] at root
      rcases mul_eq_zero.mp root with first | later
      · have factorZero : (denote entry.1.value).eval h = 0 := by
          by_contra nonzero
          exact (pow_ne_zero _ nonzero) first
        exact ⟨entry, by simp, factorZero⟩
      · obtain ⟨found, member, zero⟩ := inductionHypothesis later
        exact ⟨found, by simp [member], zero⟩

theorem monic_root_is_linear (value : List Word) (key : Word)
    (monic : (denote value).Monic)
    (degreeOne : (denote value).natDegree = 1)
    (root : (denote value).eval (GF128Rabin.wordToField key) = 0) :
    denote value = X - C (GF128Rabin.wordToField key) := by
  have divides : X - C (GF128Rabin.wordToField key) ∣ denote value :=
    (dvd_iff_isRoot).mpr root
  have small : (denote value).natDegree ≤
      (X - C (GF128Rabin.wordToField key)).natDegree := by
    simp [degreeOne]
  have sameLeading :
      (X - C (GF128Rabin.wordToField key)).leadingCoeff =
        (denote value).leadingCoeff := by
    exact (monic_X_sub_C _).trans monic.symm
  exact (eq_of_dvd_of_natDegree_le_of_leadingCoeff
    divides small sameLeading).symm

/-- Once the linear factor is normalized, its two coefficient words are
    `[key, 1]` in the host's characteristic-two representation. -/
theorem monic_linear_factor_extracts_key (value : List Word) (key : Word)
    (monic : (denote value).Monic)
    (degreeOne : (denote value).natDegree = 1)
    (root : (denote value).eval (GF128Rabin.wordToField key) = 0) :
    (trimWords value).length = 2 ∧
      (trimWords value).headD 0 = key := by
  have nonempty := trimWords_nonempty_of_denote_nonzero value monic.ne_zero
  have length := canonical_length_eq_degree_add_one value nonempty
  rw [denote_trimWords, degreeOne] at length
  have two : (trimWords value).length = 2 := by omega
  have linear := monic_root_is_linear value key monic degreeOne root
  constructor
  · exact two
  · cases normalized : trimWords value with
    | nil => exact False.elim (nonempty normalized)
    | cons constant rest =>
        have polynomial : denote (constant :: rest) =
            X - C (GF128Rabin.wordToField key) := by
          rw [← normalized, denote_trimWords]
          exact linear
        have coefficient := congrArg
          (fun p : Polynomial Field => p.coeff 0) polynomial
        have same : GF128Rabin.wordToField constant =
            GF128Rabin.wordToField key := by
          simpa [denote, CharTwo.neg_eq] using coefficient
        exact GF128Rabin.wordToField_injective same

/-- The true authentication key evaluates at least one returned irreducible
    factor to zero, assuming the repeated-nonce difference polynomial is
    nonzero. This connects the attack transcript to executable factorization. -/
theorem true_key_in_factor_words
    (left right : List Word) (leftTag rightTag mask key : Word)
    (sameLength : left.length = right.length)
    (leftAuthentic : leftTag = mask ^^^ GCMNonceReuse.ghashWords key left)
    (rightAuthentic : rightTag = mask ^^^ GCMNonceReuse.ghashWords key right)
    (nonempty : trimWords (GCMNonceReuse.authenticationPolynomialWords
      left right (leftTag ^^^ rightTag)) ≠ []) :
    ∃ entry ∈ factorWords
        (GCMNonceReuse.authenticationPolynomialWords
          left right (leftTag ^^^ rightTag)) nonempty,
      (denote entry.1.value).eval (GF128Rabin.wordToField key) = 0 := by
  let coefficients := GCMNonceReuse.authenticationPolynomialWords
    left right (leftTag ^^^ rightTag)
  have keyRoot := true_key_denote_root left right
    leftTag rightTag mask key sameLength leftAuthentic rightAuthentic
  have reconstructed := (factorWords_correct coefficients nonempty).1
  rw [← reconstructed, eval_mul, eval_C] at keyRoot
  have leadingNonzero : GF128Rabin.wordToField
      ((trimWords coefficients).getLast nonempty) ≠ 0 := by
    have top := canonical_getLast_nonzero (trimWords coefficients)
      (trimWords_idempotent coefficients) nonempty
    intro zero
    exact top ((GF128Rabin.wordToField_eq_zero_iff _).mp zero)
  have productRoot := (mul_eq_zero.mp keyRoot).resolve_left leadingNonzero
  exact factorProduct_root_has_leaf _ _ productRoot

/-- The factor containing the true key is necessarily linear. Thus the
    complete factorization cannot lose the key in a higher-degree component. -/
theorem true_key_in_linear_factor
    (left right : List Word) (leftTag rightTag mask key : Word)
    (sameLength : left.length = right.length)
    (leftAuthentic : leftTag = mask ^^^ GCMNonceReuse.ghashWords key left)
    (rightAuthentic : rightTag = mask ^^^ GCMNonceReuse.ghashWords key right)
    (nonempty : trimWords (GCMNonceReuse.authenticationPolynomialWords
      left right (leftTag ^^^ rightTag)) ≠ []) :
    ∃ entry ∈ factorWords
        (GCMNonceReuse.authenticationPolynomialWords
          left right (leftTag ^^^ rightTag)) nonempty,
      (denote entry.1.value).natDegree = 1 ∧
        (denote entry.1.value).eval (GF128Rabin.wordToField key) = 0 := by
  obtain ⟨entry, member, root⟩ := true_key_in_factor_words
    left right leftTag rightTag mask key sameLength
      leftAuthentic rightAuthentic nonempty
  have irreducible := (factorWords_correct
    (GCMNonceReuse.authenticationPolynomialWords
      left right (leftTag ^^^ rightTag)) nonempty).2 entry member |>.1
  have degreeOne := Polynomial.natDegree_eq_of_degree_eq_some
    (Polynomial.degree_eq_one_of_irreducible_of_root irreducible root)
  exact ⟨entry, member, degreeOne, root⟩

/-- Candidate extraction uses the already-canonical raw factor arrays,
    matching the Python/C# two-word length and constant-coefficient checks. -/
def linearCandidateWords (factors : List (GF128WordEDF.EDFBucket × Nat)) :
    List Word :=
  (factors.filter fun entry =>
    entry.1.value.length == 2).map fun entry =>
      entry.1.value.headD 0

theorem true_key_in_linear_candidates
    (left right : List Word) (leftTag rightTag mask key : Word)
    (sameLength : left.length = right.length)
    (leftAuthentic : leftTag = mask ^^^ GCMNonceReuse.ghashWords key left)
    (rightAuthentic : rightTag = mask ^^^ GCMNonceReuse.ghashWords key right)
    (nonempty : trimWords (GCMNonceReuse.authenticationPolynomialWords
      left right (leftTag ^^^ rightTag)) ≠ []) :
    key ∈ linearCandidateWords
      (factorWords (GCMNonceReuse.authenticationPolynomialWords
        left right (leftTag ^^^ rightTag)) nonempty) := by
  obtain ⟨entry, member, degreeOne, root⟩ := true_key_in_linear_factor
    left right leftTag rightTag mask key sameLength
      leftAuthentic rightAuthentic nonempty
  have extracted := monic_linear_factor_extracts_key entry.1.value key
    entry.1.monic degreeOne root
  rw [entry.1.canonical] at extracted
  apply List.mem_map.mpr
  refine ⟨entry, ?_, extracted.2⟩
  apply List.mem_filter.mpr
  refine ⟨member, ?_⟩
  simp [extracted.1]

def recoveredMask (candidate : Word) (packet : List Word × Word) : Word :=
  packet.2 ^^^ GCMNonceReuse.ghashWords candidate packet.1

/-- A candidate is transcript-consistent exactly when all its recovered
    encrypted-counter masks equal the reference packet's mask. -/
def candidateConsistent (candidate : Word) (reference : List Word × Word)
    (others : List (List Word × Word)) : Bool :=
  decide (∀ packet ∈ others,
    recoveredMask candidate packet = recoveredMask candidate reference)

theorem candidateConsistent_true_key (key mask : Word)
    (reference : List Word × Word) (others : List (List Word × Word))
    (referenceAuthentic : reference.2 =
      mask ^^^ GCMNonceReuse.ghashWords key reference.1)
    (othersAuthentic : ∀ packet ∈ others,
      packet.2 = mask ^^^ GCMNonceReuse.ghashWords key packet.1) :
    candidateConsistent key reference others = true := by
  change decide (∀ packet ∈ others,
    recoveredMask key packet = recoveredMask key reference) = true
  simp only [decide_eq_true_eq]
  intro packet member
  have authentic := othersAuthentic packet member
  simp only [recoveredMask, referenceAuthentic, authentic]
  simp only [BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero]

/-- Duplicates are harmless: accept the first consistent word only when
    every other consistent word is equal to it. -/
def selectUniqueConsistent (candidates : List Word)
    (reference : List Word × Word) (others : List (List Word × Word)) :
    Option Word :=
  match candidates.filter (candidateConsistent · reference others) with
  | [] => none
  | candidate :: rest =>
      if rest.all (· == candidate) then some candidate else none

theorem selectUniqueConsistent_correct (candidates : List Word)
    (reference : List Word × Word) (others : List (List Word × Word))
    (key : Word) (member : key ∈ candidates)
    (consistent : candidateConsistent key reference others = true)
    (unique : ∀ candidate ∈ candidates,
      candidateConsistent candidate reference others = true → candidate = key) :
    selectUniqueConsistent candidates reference others = some key := by
  have keyMember : key ∈
      candidates.filter (candidateConsistent · reference others) :=
    List.mem_filter.mpr ⟨member, consistent⟩
  cases found : candidates.filter (candidateConsistent · reference others) with
  | nil =>
      rw [found] at keyMember
      contradiction
  | cons first rest =>
      have firstMember : first ∈
          candidates.filter (candidateConsistent · reference others) := by
        rw [found]
        simp
      have firstValid := List.mem_filter.mp firstMember
      have firstKey := unique first firstValid.1 firstValid.2
      simp [selectUniqueConsistent, found, firstKey]
      intro other otherMember
      have otherInMatches : other ∈
          candidates.filter (candidateConsistent · reference others) := by
        rw [found]
        simp [otherMember]
      have otherValid := List.mem_filter.mp otherInMatches
      exact unique other otherValid.1 otherValid.2

/-- If an authentic key is present and consistent, the selector can never
    return a different word. Lack of a unique candidate yields `none`. -/
theorem selectUniqueConsistent_sound (candidates : List Word)
    (reference : List Word × Word) (others : List (List Word × Word))
    (key returned : Word) (member : key ∈ candidates)
    (consistent : candidateConsistent key reference others = true)
    (result : selectUniqueConsistent candidates reference others =
      some returned) : returned = key := by
  have keyMember : key ∈
      candidates.filter (candidateConsistent · reference others) :=
    List.mem_filter.mpr ⟨member, consistent⟩
  unfold selectUniqueConsistent at result
  cases filtered : candidates.filter (candidateConsistent · reference others) with
  | nil => simp [filtered] at result
  | cons first rest =>
      rw [filtered] at result keyMember
      by_cases unique : rest.all (· == first) = true
      · simp [unique] at result
        have returnedEq : returned = first := result.symm
        simp only [List.mem_cons] at keyMember
        rcases keyMember with same | inRest
        · exact returnedEq.trans same.symm
        · have restSame : ∀ candidate ∈ rest, candidate = first := by
            simpa using unique
          exact returnedEq.trans (restSame key inRest).symm
      · simp [unique] at result

/-- The executable repeated-nonce path factors the first two transcripts,
    extracts normalized linear candidates, and selects the unique word whose
    recovered mask is shared by all three packets. -/
def recoverKeyFromThree (left right third : List Word)
    (leftTag rightTag thirdTag : Word)
    (nonempty : trimWords (GCMNonceReuse.authenticationPolynomialWords
      left right (leftTag ^^^ rightTag)) ≠ []) : Option Word :=
  let coefficients := GCMNonceReuse.authenticationPolynomialWords
    left right (leftTag ^^^ rightTag)
  let candidates := linearCandidateWords (factorWords coefficients nonempty)
  selectUniqueConsistent candidates (left, leftTag)
    [(right, rightTag), (third, thirdTag)]

theorem recoverKeyFromThree_correct
    (left right third : List Word)
    (leftTag rightTag thirdTag mask key : Word)
    (sameLength : left.length = right.length)
    (leftAuthentic : leftTag = mask ^^^ GCMNonceReuse.ghashWords key left)
    (rightAuthentic : rightTag = mask ^^^ GCMNonceReuse.ghashWords key right)
    (thirdAuthentic : thirdTag = mask ^^^ GCMNonceReuse.ghashWords key third)
    (nonempty : trimWords (GCMNonceReuse.authenticationPolynomialWords
      left right (leftTag ^^^ rightTag)) ≠ [])
    (unique : ∀ candidate ∈ linearCandidateWords
      (factorWords (GCMNonceReuse.authenticationPolynomialWords
        left right (leftTag ^^^ rightTag)) nonempty),
      candidateConsistent candidate (left, leftTag)
        [(right, rightTag), (third, thirdTag)] = true → candidate = key) :
    recoverKeyFromThree left right third
      leftTag rightTag thirdTag nonempty = some key := by
  have keyMember := true_key_in_linear_candidates left right
    leftTag rightTag mask key sameLength leftAuthentic
      rightAuthentic nonempty
  have othersAuthentic : ∀ packet ∈
      [(right, rightTag), (third, thirdTag)],
      packet.2 = mask ^^^ GCMNonceReuse.ghashWords key packet.1 := by
    intro packet member
    simp at member
    rcases member with first | last
    · subst packet
      exact rightAuthentic
    · subst packet
      exact thirdAuthentic
  have keyConsistent := candidateConsistent_true_key key mask
    (left, leftTag) [(right, rightTag), (third, thirdTag)]
    leftAuthentic othersAuthentic
  exact selectUniqueConsistent_correct _ _ _ key keyMember
    keyConsistent unique

/-- The three-transcript pipeline never returns a wrong authentication key
    for authentic packets. Its remaining failure mode is returning `none`. -/
theorem recoverKeyFromThree_sound
    (left right third : List Word)
    (leftTag rightTag thirdTag mask key returned : Word)
    (sameLength : left.length = right.length)
    (leftAuthentic : leftTag = mask ^^^ GCMNonceReuse.ghashWords key left)
    (rightAuthentic : rightTag = mask ^^^ GCMNonceReuse.ghashWords key right)
    (thirdAuthentic : thirdTag = mask ^^^ GCMNonceReuse.ghashWords key third)
    (nonempty : trimWords (GCMNonceReuse.authenticationPolynomialWords
      left right (leftTag ^^^ rightTag)) ≠ [])
    (result : recoverKeyFromThree left right third
      leftTag rightTag thirdTag nonempty = some returned) :
    returned = key := by
  have keyMember := true_key_in_linear_candidates left right
    leftTag rightTag mask key sameLength leftAuthentic
      rightAuthentic nonempty
  have othersAuthentic : ∀ packet ∈
      [(right, rightTag), (third, thirdTag)],
      packet.2 = mask ^^^ GCMNonceReuse.ghashWords key packet.1 := by
    intro packet member
    simp at member
    rcases member with first | last
    · subst packet
      exact rightAuthentic
    · subst packet
      exact thirdAuthentic
  have keyConsistent := candidateConsistent_true_key key mask
    (left, leftTag) [(right, rightTag), (third, thirdTag)]
    leftAuthentic othersAuthentic
  exact selectUniqueConsistent_sound _ _ _ key returned
    keyMember keyConsistent result

end Cryptopals.GF128WordRoot
