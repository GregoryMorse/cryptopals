import Base64Inverse
import FixedXorHexInverse
import Solution1_4
import Solution1_5

set_option autoImplicit false

/-! Complete manual entry compositions. Score optimality is an algorithmic
claim, not a premise that every English message is identifiable. No correct
key, successful scan or candidate list is supplied to the entry programs. -/
namespace Cryptopals.Set1Entry

open FixedXor SingleByteXor DetectXor

theorem hex_conversion_lossless (text : String) (bytes : List Nat)
    (parsed : decodeHex text.toList = some bytes) :
    (HexToBase64.hexToBase64 text).bind (fun output => HexToBase64.decode64 output.toList) = some bytes := by
  simpa only [HexToBase64.hexToBase64, parsed, Option.map_some, Option.bind_some,
    String.toList_ofList] using
      HexToBase64.decode64_encode bytes (HexToBase64.decoded_hex_values_are_bytes text.toList bytes parsed)

theorem hex_conversion_rejection_iff (text : String) :
    HexToBase64.hexToBase64 text = none ↔ decodeHex text.toList = none := by
  cases parsed : decodeHex text.toList <;> simp only [HexToBase64.hexToBase64, parsed,
    Option.map_none, Option.map_some, reduceCtorEq]

theorem fixed_xor_formatted (left right : List Byte) (sameLength : left.length = right.length) :
    xorHex (encode left) (encode right) = some (encode (xorBytes left right)) := by
  simp [xorHex, decode_encode, fixedXor, sameLength]

theorem fixed_xor_formatted_lossless (left right : List Byte) (sameLength : left.length = right.length) :
    (xorHex (encode left) (encode right)).bind decode = some (xorBytes left right) := by
  rw [fixed_xor_formatted left right sameLength]
  exact decode_encode _

theorem fixed_xor_formatted_inverse (left right : List Byte) (sameLength : left.length = right.length) :
    (xorHex (encode left) (encode right)).bind (fun result => xorHex result (encode right)) = some (encode left) := by
  rw [fixed_xor_formatted left right sameLength]
  simp only [Option.bind_some]
  rw [fixed_xor_formatted _ right (by rw [xorBytes_length left right sameLength, sameLength]),
    xorBytes_twice left right sameLength]

theorem fixed_xor_formatted_rejects (left right : List Byte) (unequal : left.length ≠ right.length) :
    xorHex (encode left) (encode right) = none := by
  simp [xorHex, decode_encode, fixedXor, unequal]

def lineCandidate (data : List Byte) (index : Nat) (key : Byte) : Candidate :=
  ⟨index, key, singleByteXor data key⟩

theorem recovered_integer_score_maximal (data : List Byte) (key : Byte) :
    englishScore (singleByteXor data key) ≤ englishScore (singleByteXor data (recover data)) := by
  have unit (value : Int) : mkRat value 1 = (value : Rat) := by
    rw [← Rat.normalize_eq_mkRat (by decide : (1 : Nat) ≠ 0)]
    exact Rat.normalize_eq_mk' value 1 (by decide) (by simp)
  simpa only [score, unit, Rat.intCast_le_intCast] using recover_optimal data key

theorem recovered_mean_score_maximal (data : List Byte) (index : Nat) (key : Byte) :
    normalizedScore (lineCandidate data index key) ≤
      normalizedScore (lineCandidate data index (recover data)) := by
  by_cases empty : data = []
  · subst data
    simp only [lineCandidate, normalizedScore, singleByteXor, List.map_nil]
    exact Rat.le_refl
  · have positive : 0 < data.length :=
      Nat.pos_of_ne_zero (fun zero => empty (List.length_eq_zero_iff.mp zero))
    have candidateLength (key : Byte) : (lineCandidate data index key).plaintext.length = data.length :=
      singleByteXor_length data key
    have reversed : ¬ normalizedScore (lineCandidate data index (recover data)) <
        normalizedScore (lineCandidate data index key) := by
      intro lower
      have crossing := (normalizedScore_lt_iff_cross _ _
        (by rw [candidateLength]; exact positive) (by rw [candidateLength]; exact positive)).1 lower
      simp only [lineCandidate, singleByteXor_length] at crossing
      have integers := Int.mul_le_mul_of_nonneg_right (recovered_integer_score_maximal data key)
        (Int.natCast_nonneg data.length)
      exact (Int.not_lt.mpr integers) crossing
    exact Rat.not_lt.mp reversed

theorem detect_lines_whole (lines : List (List Byte)) (nonempty : lines ≠ []) (valid : [] ∉ lines) :
    ∃ output, detectLines lines = some output ∧
      (∃ data index, (data, index) ∈ lines.zipIdx ∧ output = lineCandidate data index (recover data)) ∧
      (∀ data index, (data, index) ∈ lines.zipIdx → ∀ key : Byte,
        normalizedScore (lineCandidate data index key) ≤ normalizedScore output) := by
  have count : (candidates lines).length = lines.length := by simp [candidates]
  cases formed : candidates lines with
  | nil =>
      have zero : lines.length = 0 := by simpa only [formed, List.length_nil] using count.symm
      exact False.elim (nonempty (List.length_eq_zero_iff.mp zero))
  | cons first rest =>
      have selected := detected_is_input first rest
      have selectedMember : detect first rest ∈ candidates lines := by simpa only [formed] using selected
      obtain ⟨⟨data, index⟩, member, equal⟩ := List.mem_map.mp selectedMember
      refine ⟨detect first rest, ?_, ⟨data, index, member, equal.symm⟩, ?_⟩
      · simp only [detectLines, valid, ↓reduceIte, formed]
      · intro data index present key
        have candidateMember : lineCandidate data index (recover data) ∈ candidates lines :=
          List.mem_map.mpr ⟨(data, index), present, rfl⟩
        rw [formed] at candidateMember
        exact Rat.le_trans (recovered_mean_score_maximal data index key)
          (detected_ge_every_line first _ rest candidateMember)

theorem detect_lines_rejection_iff (lines : List (List Byte)) :
    detectLines lines = none ↔ lines = [] ∨ [] ∈ lines := by
  constructor
  · intro rejected
    by_cases empty : lines = []
    · exact Or.inl empty
    · by_cases bad : [] ∈ lines
      · exact Or.inr bad
      · obtain ⟨output, returned, _⟩ := detect_lines_whole lines empty bad
        rw [returned] at rejected
        cases rejected
  · rintro (rfl | bad)
    · exact rejects_no_lines
    · exact rejects_empty_line lines bad

theorem detect_lines_recovers_unique (lines : List (List Byte)) (nonempty : lines ≠ []) (valid : [] ∉ lines)
    (data : List Byte) (index : Nat) (key : Byte) (present : (data, index) ∈ lines.zipIdx)
    (unique : ∀ otherData otherIndex, (otherData, otherIndex) ∈ lines.zipIdx → ∀ otherKey : Byte,
      lineCandidate otherData otherIndex otherKey ≠ lineCandidate data index key →
        normalizedScore (lineCandidate otherData otherIndex otherKey) < normalizedScore (lineCandidate data index key)) :
    detectLines lines = some (lineCandidate data index key) := by
  obtain ⟨output, returned, ⟨otherData, otherIndex, origin, same⟩, maximal⟩ := detect_lines_whole lines nonempty valid
  have trueBound := maximal data index present key
  by_cases equal : output = lineCandidate data index key
  · simpa only [equal] using returned
  · have different : lineCandidate otherData otherIndex (recover otherData) ≠ lineCandidate data index key := by
      simpa only [same] using equal
    have strict := unique otherData otherIndex origin (recover otherData) different
    rw [← same] at strict
    exact False.elim ((Rat.not_lt.mpr trueBound) strict)

end Cryptopals.Set1Entry
