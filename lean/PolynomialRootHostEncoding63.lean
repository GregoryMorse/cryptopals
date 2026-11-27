import GF128HostConversionWork63
import PolynomialComputedRoots

set_option autoImplicit false
set_option Elab.async false

/-! Mathematical encoding of computed field roots as host-order blocks.
The field-to-word inverse is selected from the proved finite bijection;
this file does not claim an executable inverse implementation. -/
namespace Cryptopals.PolynomialRootHostEncoding63

open GF128WordPolynomial GF128WordDivision

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField

noncomputable def fieldToWord (value : Field) : Word :=
  Classical.choose (GF128Rabin.wordToField_bijective.2 value)

theorem field_to_word_roundtrip (value : Field) :
    GF128Rabin.wordToField (fieldToWord value) = value := by
  exact Classical.choose_spec (GF128Rabin.wordToField_bijective.2 value)

theorem word_to_field_roundtrip (value : Word) :
    fieldToWord (GF128Rabin.wordToField value) = value := by
  apply GF128Rabin.wordToField_injective
  exact field_to_word_roundtrip _

noncomputable def hostBlock (value : Field) : Word :=
  GF128Bytes.reverseByCSharpByteLoop (fieldToWord value)

theorem host_block_decodes (value : Field) :
    GF128Rabin.wordToField (GF128Bit.blockToField (hostBlock value)) = value := by
  unfold hostBlock
  rw [GF128Bytes.reverseByCSharpByteLoop_eq_blockToField]
  change GF128Rabin.wordToField
    (GF128Bit.blockToField (GF128Bit.fieldToBlock (fieldToWord value))) = value
  rw [GF128Bit.blockToField_fieldToBlock]
  exact field_to_word_roundtrip value

theorem host_block_injective : Function.Injective hostBlock := by
  intro left right equal
  calc
    left = GF128Rabin.wordToField (GF128Bit.blockToField (hostBlock left)) :=
      (host_block_decodes left).symm
    _ = GF128Rabin.wordToField (GF128Bit.blockToField (hostBlock right)) := by
      rw [equal]
    _ = right := host_block_decodes right

theorem host_block_unique (value : Field) (block : Word)
    (decodes : GF128Rabin.wordToField (GF128Bit.blockToField block) = value) :
    block = hostBlock value := by
  have internal : GF128Bit.blockToField block = fieldToWord value := by
    apply GF128Rabin.wordToField_injective
    exact decodes.trans (field_to_word_roundtrip value).symm
  calc
    block = GF128Bit.fieldToBlock (GF128Bit.blockToField block) :=
      (GF128Bit.fieldToBlock_blockToField block).symm
    _ = GF128Bit.fieldToBlock (fieldToWord value) := by rw [internal]
    _ = hostBlock value := by
      rw [hostBlock, GF128Bytes.reverseByCSharpByteLoop_eq_blockToField]
      rfl

noncomputable def candidateWords (result : PolynomialComputedRoots.Result) : List Word :=
  (PolynomialComputedRoots.rootsOfResult result).map fun entry => fieldToWord entry.1

noncomputable def encodedCandidateBlocks (result : PolynomialComputedRoots.Result) :
    List Word :=
  (GF128HostConversionWork63.reverseWordsWithSteps (candidateWords result)).1

theorem candidate_words_length (result : PolynomialComputedRoots.Result) :
    (candidateWords result).length =
      (PolynomialComputedRoots.rootsOfResult result).length := by
  simp [candidateWords]

theorem encoded_candidate_blocks_eq_map (result : PolynomialComputedRoots.Result) :
    encodedCandidateBlocks result =
      (PolynomialComputedRoots.rootsOfResult result).map
        (fun entry => hostBlock entry.1) := by
  simp [encodedCandidateBlocks,
    GF128HostConversionWork63.reverse_words_with_steps_result,
    candidateWords, hostBlock, List.map_map]

theorem every_computed_root_has_host_block
    (result : PolynomialComputedRoots.Result) (root : Field) (multiplicity : Nat)
    (member : (root, multiplicity) ∈ PolynomialComputedRoots.rootsOfResult result) :
    ∃ block ∈ encodedCandidateBlocks result,
      GF128Rabin.wordToField (GF128Bit.blockToField block) = root := by
  refine ⟨hostBlock root, ?_, host_block_decodes root⟩
  rw [encoded_candidate_blocks_eq_map]
  exact List.mem_map.mpr ⟨(root, multiplicity), member, rfl⟩

theorem encoded_candidate_blocks_nodup
    {coefficients : List Word} {result : PolynomialComputedRoots.Result}
    (accepted : PolynomialPostcondition63.factor coefficients = some result) :
    (encodedCandidateBlocks result).Nodup := by
  rw [encoded_candidate_blocks_eq_map]
  have roots := PolynomialComputedRoots.result_nodup accepted
  simpa only [List.map_map, Function.comp_def] using roots.map host_block_injective

noncomputable def encodedCandidateSteps
    (result : PolynomialComputedRoots.Result) : Nat :=
  (GF128HostConversionWork63.reverseWordsWithSteps (candidateWords result)).2

theorem encoded_candidate_steps_le_degree
    {coefficients : List Word} {result : PolynomialComputedRoots.Result}
    (accepted : PolynomialPostcondition63.factor coefficients = some result) :
    encodedCandidateSteps result ≤
      144 * (denote coefficients).natDegree := by
  have lengthBound := PolynomialComputedRoots.result_length_bound accepted
  have wordsBound : (candidateWords result).length ≤
      (denote coefficients).natDegree := by
    rw [candidate_words_length]
    exact lengthBound
  exact GF128HostConversionWork63.encoded_candidates_conversion_le
    (candidateWords result) _ wordsBound

end Cryptopals.PolynomialRootHostEncoding63
