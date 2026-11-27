import PolynomialRootHostEncoding63

set_option autoImplicit false
set_option Elab.async false

/-! Executable extraction of roots from the word-coefficient factors.
In characteristic two, the root of a monic linear factor X + a is a. -/
namespace Cryptopals.PolynomialWordRootReadout63

open Polynomial GF128WordPolynomial GF128WordDivision

abbrev Word := GF128Bit.Word
abbrev Entry := PolynomialNormalization63.Entry
abbrev Result := PolynomialNormalization63.Result

def linearRootWord (coefficients : List Word) : Option Word :=
  if coefficients.length = 2 then some (coefficients.getD 0 0) else none

theorem denote_coeff_zero (coefficients : List Word)
    (nonempty : coefficients ≠ []) :
    (denote coefficients).coeff 0 =
      GF128Rabin.wordToField (coefficients.getD 0 0) := by
  cases coefficients with
  | nil => contradiction
  | cons constant rest => simp [denote, Polynomial.coeff_add]

theorem neg_word_to_field_eq (word : Word) :
    -GF128Rabin.wordToField word = GF128Rabin.wordToField word := by
  have sumZero : GF128Rabin.wordToField word +
      GF128Rabin.wordToField word = 0 := by
    calc
      GF128Rabin.wordToField word + GF128Rabin.wordToField word =
          GF128Rabin.wordToField (word ^^^ word) :=
        (GF128Rabin.word_xor_refines_field word word).symm
      _ = 0 := (GF128Rabin.wordToField_eq_zero_iff _).2
        BitVec.xor_self
  apply add_right_cancel (c := GF128Rabin.wordToField word)
  calc
    -GF128Rabin.wordToField word + GF128Rabin.wordToField word = 0 :=
      neg_add_cancel _
    _ = GF128Rabin.wordToField word + GF128Rabin.wordToField word :=
      sumZero.symm

theorem linear_root_word_refines (coefficients : List Word)
    (canonical : trimWords coefficients = coefficients)
    (positive : 0 < (denote coefficients).natDegree) :
    (linearRootWord coefficients).map GF128Rabin.wordToField =
      PolynomialFactorRoots.linearRoot (denote coefficients) := by
  have nonempty : trimWords coefficients ≠ [] := by
    intro empty
    have original : coefficients = [] := canonical.symm.trans empty
    subst coefficients
    simp [denote] at positive
  have lengthEq : coefficients.length = (denote coefficients).natDegree + 1 := by
    simpa only [canonical] using canonical_length_eq_degree_add_one
      coefficients nonempty
  by_cases degreeOne : (denote coefficients).natDegree = 1
  · have lengthTwo : coefficients.length = 2 := by omega
    simp only [linearRootWord, PolynomialFactorRoots.linearRoot,
      lengthTwo, degreeOne, ↓reduceIte, Option.map_some]
    rw [denote_coeff_zero coefficients (by intro empty; simp [empty] at lengthTwo),
      neg_word_to_field_eq]
  · have lengthNotTwo : coefficients.length ≠ 2 := by omega
    simp [linearRootWord, PolynomialFactorRoots.linearRoot,
      lengthNotTwo, degreeOne]

def rootsOfResultWord (result : Result) : List (Word × Nat) :=
  result.entries.filterMap fun entry =>
    (linearRootWord entry.1).map fun root => (root, entry.2)

private theorem roots_word_entries_refines (entries : List Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    (entries.filterMap fun entry =>
      (linearRootWord entry.1).map fun root => (root, entry.2)).map
      (fun entry => (GF128Rabin.wordToField entry.1, entry.2)) =
        PolynomialFactorRoots.entries
          (PolynomialComputedRoots.denoteEntries entries) := by
  induction entries with
  | nil => simp [PolynomialFactorRoots.entries,
      PolynomialComputedRoots.denoteEntries]
  | cons head rest ih =>
      have headGood := good head (List.mem_cons_self ..)
      have restGood : ∀ entry ∈ rest, SquareFreeSource63.Good entry := by
        intro entry member
        exact good entry (List.mem_cons_of_mem head member)
      have rootRefines := linear_root_word_refines head.1
        headGood.2.1 headGood.2.2.2.1
      cases found : linearRootWord head.1 with
      | none =>
          simp [found] at rootRefines
          simp only [PolynomialComputedRoots.denoteEntries,
            PolynomialFactorRoots.entries, List.map_cons, List.filterMap_cons]
          rw [← rootRefines]
          simp [found, ih restGood]
          simp [PolynomialFactorRoots.entries,
            PolynomialComputedRoots.denoteEntries]
      | some root =>
          simp [found] at rootRefines
          simp only [PolynomialComputedRoots.denoteEntries,
            PolynomialFactorRoots.entries, List.map_cons, List.filterMap_cons]
          rw [← rootRefines]
          simp [found, ih restGood]
          simp [PolynomialFactorRoots.entries,
            PolynomialComputedRoots.denoteEntries]

theorem roots_of_result_word_refines (result : Result)
    (good : ∀ entry ∈ result.entries, SquareFreeSource63.Good entry) :
    (rootsOfResultWord result).map
      (fun entry => (GF128Rabin.wordToField entry.1, entry.2)) =
        PolynomialComputedRoots.rootsOfResult result := by
  exact roots_word_entries_refines result.entries good

def encodedCandidateBlocksWord (result : Result) : List Word :=
  (GF128HostConversionWork63.reverseWordsWithSteps
    ((rootsOfResultWord result).map Prod.fst)).1

def encodedCandidateStepsWord (result : Result) : Nat :=
  (GF128HostConversionWork63.reverseWordsWithSteps
    ((rootsOfResultWord result).map Prod.fst)).2

theorem encoded_candidate_blocks_word_eq_abstract (result : Result)
    (good : ∀ entry ∈ result.entries, SquareFreeSource63.Good entry) :
    encodedCandidateBlocksWord result =
      PolynomialRootHostEncoding63.encodedCandidateBlocks result := by
  rw [encodedCandidateBlocksWord,
    GF128HostConversionWork63.reverse_words_with_steps_result,
    PolynomialRootHostEncoding63.encoded_candidate_blocks_eq_map,
    ← roots_of_result_word_refines result good]
  simp only [List.map_map]
  apply List.map_congr_left
  intro entry _
  simp only [Function.comp_apply, PolynomialRootHostEncoding63.hostBlock,
    PolynomialRootHostEncoding63.word_to_field_roundtrip]

theorem word_roots_length_eq_abstract (result : Result)
    (good : ∀ entry ∈ result.entries, SquareFreeSource63.Good entry) :
    (rootsOfResultWord result).length =
      (PolynomialComputedRoots.rootsOfResult result).length := by
  have mapped := congrArg List.length (roots_of_result_word_refines result good)
  simpa using mapped

theorem encoded_candidate_steps_word_le_degree
    {coefficients : List Word} {result : Result}
    (accepted : PolynomialPostcondition63.factor coefficients = some result)
    (good : ∀ entry ∈ result.entries, SquareFreeSource63.Good entry) :
    encodedCandidateStepsWord result ≤
      144 * (denote coefficients).natDegree := by
  have lengthBound := PolynomialComputedRoots.result_length_bound accepted
  have wordsBound : ((rootsOfResultWord result).map Prod.fst).length ≤
      (denote coefficients).natDegree := by
    simp only [List.length_map]
    rw [word_roots_length_eq_abstract result good]
    exact lengthBound
  exact GF128HostConversionWork63.encoded_candidates_conversion_le
    ((rootsOfResultWord result).map Prod.fst) _ wordsBound

theorem accepted_factor_good {coefficients : List Word} {result : Result}
    (accepted : PolynomialPostcondition63.factor coefficients = some result) :
    ∀ entry ∈ result.entries, SquareFreeSource63.Good entry := by
  have nonzero : denote coefficients ≠ 0 := by
    intro zero
    rw [(PolynomialPostcondition63.factor_rejects_iff coefficients).mpr zero]
      at accepted
    cases accepted
  have nonempty := trimWords_nonempty_of_denote_nonzero coefficients nonzero
  have same : result = PolynomialFinalSort63.factorNonzero coefficients nonempty :=
    Option.some.inj (accepted.symm.trans
      (PolynomialPostcondition63.factor_accepts coefficients nonempty))
  subst result
  exact PolynomialFinalSort63.factor_good coefficients nonempty

theorem accepted_word_roots_exact {coefficients : List Word} {result : Result}
    (accepted : PolynomialPostcondition63.factor coefficients = some result) :
    (denote coefficients).roots =
      PolynomialFactorRoots.expand
        ((rootsOfResultWord result).map
          (fun entry => (GF128Rabin.wordToField entry.1, entry.2))) := by
  rw [PolynomialComputedRoots.result_roots accepted,
    roots_of_result_word_refines result (accepted_factor_good accepted)]

theorem accepted_word_roots_nodup {coefficients : List Word} {result : Result}
    (accepted : PolynomialPostcondition63.factor coefficients = some result) :
    ((rootsOfResultWord result).map Prod.fst).Nodup := by
  have distinct := PolynomialComputedRoots.result_nodup accepted
  rw [← roots_of_result_word_refines result (accepted_factor_good accepted)]
    at distinct
  have fieldDistinct :
      (((rootsOfResultWord result).map Prod.fst).map
        GF128Rabin.wordToField).Nodup := by
    simpa only [List.map_map, Function.comp_def] using distinct
  exact List.Nodup.of_map _ fieldDistinct

theorem accepted_candidate_blocks_word_eq_abstract
    {coefficients : List Word} {result : Result}
    (accepted : PolynomialPostcondition63.factor coefficients = some result) :
    encodedCandidateBlocksWord result =
      PolynomialRootHostEncoding63.encodedCandidateBlocks result :=
  encoded_candidate_blocks_word_eq_abstract result (accepted_factor_good accepted)

theorem accepted_candidate_blocks_word_nodup
    {coefficients : List Word} {result : Result}
    (accepted : PolynomialPostcondition63.factor coefficients = some result) :
    (encodedCandidateBlocksWord result).Nodup := by
  rw [accepted_candidate_blocks_word_eq_abstract accepted]
  exact PolynomialRootHostEncoding63.encoded_candidate_blocks_nodup accepted

theorem accepted_candidate_steps_word_le_degree
    {coefficients : List Word} {result : Result}
    (accepted : PolynomialPostcondition63.factor coefficients = some result) :
    encodedCandidateStepsWord result ≤
      144 * (denote coefficients).natDegree :=
  encoded_candidate_steps_word_le_degree accepted (accepted_factor_good accepted)

def computedWordRoots (coefficients : List Word) : Option (List (Word × Nat)) :=
  (PolynomialPostcondition63.factor coefficients).map rootsOfResultWord

def computedHostBlocks (coefficients : List Word) : Option (List Word) :=
  (PolynomialPostcondition63.factor coefficients).map encodedCandidateBlocksWord

theorem computed_word_roots_zero (coefficients : List Word)
    (zero : denote coefficients = 0) :
    computedWordRoots coefficients = none := by
  simp [computedWordRoots,
    (PolynomialPostcondition63.factor_rejects_iff coefficients).mpr zero]

theorem computed_host_blocks_zero (coefficients : List Word)
    (zero : denote coefficients = 0) :
    computedHostBlocks coefficients = none := by
  simp [computedHostBlocks,
    (PolynomialPostcondition63.factor_rejects_iff coefficients).mpr zero]

theorem computed_word_roots_nonzero (coefficients : List Word)
    (nonempty : trimWords coefficients ≠ []) :
    computedWordRoots coefficients = some
      (rootsOfResultWord
        (PolynomialFinalSort63.factorNonzero coefficients nonempty)) := by
  simp [computedWordRoots,
    PolynomialPostcondition63.factor_accepts coefficients nonempty]

theorem computed_host_blocks_nonzero (coefficients : List Word)
    (nonempty : trimWords coefficients ≠ []) :
    computedHostBlocks coefficients = some
      (encodedCandidateBlocksWord
        (PolynomialFinalSort63.factorNonzero coefficients nonempty)) := by
  simp [computedHostBlocks,
    PolynomialPostcondition63.factor_accepts coefficients nonempty]

theorem computed_word_roots_constant (coefficients : List Word)
    (nonempty : trimWords coefficients ≠ [])
    (constant : (denote coefficients).natDegree = 0) :
    computedWordRoots coefficients = some [] := by
  rw [computedWordRoots,
    PolynomialPostcondition63.factor_constant coefficients nonempty constant]
  rfl

theorem computed_host_blocks_constant (coefficients : List Word)
    (nonempty : trimWords coefficients ≠ [])
    (constant : (denote coefficients).natDegree = 0) :
    computedHostBlocks coefficients = some [] := by
  rw [computedHostBlocks,
    PolynomialPostcondition63.factor_constant coefficients nonempty constant]
  rfl

end Cryptopals.PolynomialWordRootReadout63
